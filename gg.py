import csv
import json
import xml.etree.ElementTree as ET
import os
import re
import math
import hashlib
from datetime import datetime, timezone
from typing import List, Union, Optional, Dict, Any, Iterable, Tuple
from statistics import mean, median, stdev
from concurrent.futures import ThreadPoolExecutor, as_completed
from collections import defaultdict, Counter, namedtuple

# A single huge function that performs ingestion, normalization, validation,
# deduplication, aggregation, anomaly detection, reporting and export.
def mega_process(
    input_paths: List[str],
    *,
    required_fields: Optional[List[str]] = None,
    timestamp_fields: Optional[List[str]] = None,
    dedupe_key: Optional[str] = None,
    anomaly_std_threshold: float = 3.0,
    regex_anomaly_rules: Optional[Dict[str, str]] = None,
    export_dir: Optional[str] = "/tmp/mega_process_exports",
    max_workers: int = 4,
) -> Dict[str, Any]:
    """
    Super-complex processing pipeline in a single function.

    Args:
      input_paths: list of local file paths to read (CSV, JSON, NDJSON, XML, .log, .txt supported).
      required_fields: list of fields that must appear in the normalized output (default: ["id","timestamp","value"])
      timestamp_fields: names to try when parsing timestamp (default common names)
      dedupe_key: field name to use for deduplication; if None, dedupe by full-record hash.
      anomaly_std_threshold: numeric threshold (std dev multiplier) for statistical anomalies.
      regex_anomaly_rules: mapping rule_name -> regex (if matched, mark record anomalous)
      export_dir: directory to store cleaned/aggregated exports
      max_workers: concurrency for file parsing.

    Returns:
      A dict with keys:
        - cleaned_count, raw_count
        - cleaned_data (list of normalized records, limited preview)
        - aggregates (per-minute and per-hour stats)
        - anomalies (list)
        - report (text)
        - export_paths (dict)
    """

    # ---- default parameters ----
    if required_fields is None:
        required_fields = ["id", "timestamp", "value"]

    if timestamp_fields is None:
        timestamp_fields = ["timestamp", "ts", "time", "created_at", "date"]

    if regex_anomaly_rules is None:
        regex_anomaly_rules = {
            "err_keywords": r"\b(ERROR|CRITICAL|FAIL|EXCEPTION)\b",
        }

    os.makedirs(export_dir, exist_ok=True)

    # ---- Helper nested functions ----

    def _file_type(path: str) -> str:
        _ext = os.path.splitext(path)[1].lower()
        if _ext in (".json",):
            return "json"
        if _ext in (".ndjson", ".ndjsonl", ".jsonl"):
            return "ndjson"
        if _ext in (".csv",):
            return "csv"
        if _ext in (".xml",):
            return "xml"
        if _ext in (".log", ".txt"):
            return "log"
        # fallback
        return "unknown"

    def _read_text(path: str) -> str:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read()

    def _hash_record(rec: Dict[str, Any]) -> str:
        # Stable hash based on sorted keys and JSON dump
        s = json.dumps(rec, sort_keys=True, default=str, separators=(",", ":"))
        return hashlib.sha256(s.encode("utf-8")).hexdigest()

    def _parse_json(path: str) -> Iterable[Dict[str, Any]]:
        text = _read_text(path).strip()
        if not text:
            return []
        try:
            data = json.loads(text)
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, dict):
                        yield item
                    else:
                        yield {"value": item}
            elif isinstance(data, dict):
                # maybe top-level with objects
                yield data
            else:
                yield {"value": data}
        except json.JSONDecodeError:
            # fallback: try line-delimited JSON (ndjson) parsing
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    j = json.loads(line)
                    yield j if isinstance(j, dict) else {"value": j}
                except json.JSONDecodeError:
                    # give a guess: try eval-like fallback (dangerous in general; safe-ish on sanitized logs)
                    yield {"raw": line}

    def _parse_ndjson(path: str) -> Iterable[Dict[str, Any]]:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    j = json.loads(line)
                    yield j if isinstance(j, dict) else {"value": j}
                except json.JSONDecodeError:
                    yield {"raw": line}

    def _parse_csv(path: str) -> Iterable[Dict[str, Any]]:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            reader = csv.DictReader(f)
            for row in reader:
                yield dict(row)

    def _parse_xml(path: str) -> Iterable[Dict[str, Any]]:
        text = _read_text(path)
        if not text:
            return []
        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            # forgiving: wrap with root and try again
            try:
                root = ET.fromstring(f"<root>{text}</root>")
            except ET.ParseError:
                # bail out with raw text
                return [{"raw_xml": text}]
        # convert each child element to dict
        for child in root:
            d = {}
            # attributes
            d.update(child.attrib)
            # subelements
            for sub in child:
                if list(sub):
                    d[sub.tag] = ET.tostring(sub, encoding="unicode", method="xml")
                else:
                    d[sub.tag] = sub.text
            # text direct
            if child.text and child.text.strip():
                d["_text"] = child.text.strip()
            yield d

    def _parse_log(path: str) -> Iterable[Dict[str, Any]]:
        # Heuristic: parse lines with timestamp-like prefix
        ts_regex = re.compile(r"^\s*(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+\-]\d{2}:?\d{2})?)")
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.rstrip("\n")
                if not line:
                    continue
                m = ts_regex.match(line)
                rec = {"raw": line}
                if m:
                    rec["timestamp"] = m.group(1)
                    # attempt to split off a level or key after timestamp
                    rest = line[m.end():].strip()
                    # try level like "INFO", "ERROR" etc.
                    level_m = re.match(r"^(INFO|WARN|WARNING|ERROR|CRITICAL|DEBUG)\b[:\-]?\s*", rest, re.I)
                    if level_m:
                        rec["level"] = level_m.group(1).upper()
                        rec["message"] = rest[level_m.end():].strip()
                    else:
                        rec["message"] = rest
                else:
                    rec["message"] = line
                yield rec

    def _coerce_timestamp(value: Any) -> Optional[datetime]:
        if value is None:
            return None
        if isinstance(value, datetime):
            return value.astimezone(timezone.utc)
        s = str(value).strip()
        if not s:
            return None
        # common formats, attempt parsing
        # 1. ISO 8601 variations
        iso_try = [
            "%Y-%m-%dT%H:%M:%S.%f%z",
            "%Y-%m-%dT%H:%M:%S%z",
            "%Y-%m-%d %H:%M:%S.%f%z",
            "%Y-%m-%d %H:%M:%S%z",
            "%Y-%m-%dT%H:%M:%S.%f",
            "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%d",
        ]
        for fmt in iso_try:
            try:
                dt = datetime.strptime(s, fmt)
                # if naive, assume UTC
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                else:
                    dt = dt.astimezone(timezone.utc)
                return dt
            except Exception:
                continue
        # fallback: look for epoch integer/float
        try:
            if re.match(r"^\d{10,}$", s):  # seconds or milliseconds
                n = int(s)
                # guess: if > 10**11 it's ms
                if n > 10**11:
                    return datetime.fromtimestamp(n / 1000.0, tz=timezone.utc)
                return datetime.fromtimestamp(n, tz=timezone.utc)
            if re.match(r"^\d+\.\d+$", s):
                val = float(s)
                if val > 1e11:  # milliseconds float
                    return datetime.fromtimestamp(val / 1000.0, tz=timezone.utc)
                return datetime.fromtimestamp(val, tz=timezone.utc)
        except Exception:
            pass
        # last attempt: find digits in text
        m = re.search(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?)", s)
        if m:
            try:
                dt = datetime.fromisoformat(m.group(1))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.astimezone(timezone.utc)
            except Exception:
                pass
        return None

    def _coerce_number(value: Any) -> Optional[float]:
        if value is None:
            return None
        if isinstance(value, (int, float)):
            return float(value)
        s = str(value).strip()
        if not s:
            return None
        # remove commas and currency symbols
        s = re.sub(r"[,$€£₹]", "", s)
        # allow parentheses as negative numbers
        if s.startswith("(") and s.endswith(")"):
            s = "-" + s[1:-1]
        try:
            return float(s)
        except Exception:
            # try to extract a number inside text
            m = re.search(r"-?\d+(\.\d+)?", s)
            if m:
                try:
                    return float(m.group(0))
                except Exception:
                    return None
        return None

    def _normalize_record(raw: Dict[str, Any], source_path: str) -> Optional[Dict[str, Any]]:
        """
        Convert arbitrary dict into normalized schema:
          {
            "id": str,
            "timestamp": datetime (UTC),
            "value": float or None,
            "category": str or None,
            "metadata": dict,
            "source": source_path
          }
        If required fields missing after coercion, may return None.
        """
        rec = {}
        rec["source"] = source_path
        metadata = {}
        # copy all raw keys into metadata except the conventional ones
        # but attempt to map common names
        id_val = None
        ts_val = None
        value_val = None
        category_val = None

        # common ID keys
        for k in ("id", "uuid", "uid", "identifier"):
            if k in raw and raw[k] not in (None, ""):
                id_val = raw[k]
                break

        # timestamp detection
        for k in ( *timestamp_fields, ):
            if k in raw and raw[k] not in (None, ""):
                ts_val = raw[k]
                break
        # value detection
        for k in ("value", "val", "amount", "price", "size", "count", "qty"):
            if k in raw and raw[k] not in (None, ""):
                value_val = raw[k]
                break
        # category detection
        for k in ("category", "type", "level", "event"):
            if k in raw and raw[k] not in (None, ""):
                category_val = raw[k]
                break

        # If common keys not present, attempt heuristics
        # If there is a single numeric field beside timestamp, treat as value
        numeric_candidates = []
        for k, v in raw.items():
            if k in ("id", "uuid", "timestamp", "ts", "time", "created_at"):
                continue
            if isinstance(v, (int, float)):
                numeric_candidates.append((k, v))
            else:
                # try to parse as number quickly
                try:
                    if re.match(r"^-?\d+(\.\d+)?$", str(v).strip()):
                        numeric_candidates.append((k, v))
                except Exception:
                    pass
        if value_val is None and len(numeric_candidates) == 1:
            value_val = numeric_candidates[0][1]

        # assemble metadata as everything except canonical fields
        for k, v in raw.items():
            if k in ("id", "uuid", "uid", "identifier"):
                continue
            if k in timestamp_fields:
                continue
            if k in ("value", "val", "amount", "price", "size", "count", "qty"):
                continue
            metadata[k] = v

        # coerce types
        rec["id"] = str(id_val) if id_val is not None else None
        rec["timestamp"] = _coerce_timestamp(ts_val)
        rec["value"] = _coerce_number(value_val)
        rec["category"] = str(category_val) if category_val is not None else None
        rec["metadata"] = metadata

        # Best-effort: if id missing, compute id from hash of metadata+timestamp
        if not rec["id"]:
            # stable-ish id based on timestamp and some metadata keys
            h_source = {}
            if rec["timestamp"]:
                h_source["t"] = rec["timestamp"].isoformat()
            # include a subset of metadata keys that are short
            for k, v in metadata.items():
                if isinstance(v, (str, int, float)) and len(str(v)) < 50:
                    h_source[k] = v
            rec["id"] = hashlib.sha1(json.dumps(h_source, sort_keys=True, default=str).encode("utf-8")).hexdigest()

        # Validation: if timestamp missing, but metadata contains epoch
        if not rec["timestamp"]:
            # check metadata for epoch-like fields
            for k, v in metadata.items():
                if isinstance(v, (int, float)) or (isinstance(v, str) and re.match(r"^\d{10,13}$", v.strip())):
                    t = _coerce_timestamp(v)
                    if t:
                        rec["timestamp"] = t
                        break

        # final required fields check: if required_fields includes timestamp and value and they are missing, drop unless only value missing is allowed
        missing = [f for f in required_fields if rec.get(f) in (None, "", [])]
        if missing:
            # allow missing 'value' but still keep record if there's 'message' in metadata
            if missing == ["value"] and ("message" in rec["metadata"] or "raw" in rec["metadata"]):
                pass
            else:
                # insufficient: return None (drop record)
                return None

        return rec

    # ---- parse files concurrently ----
    RawResult = namedtuple("RawResult", ["path", "records", "error"])

    def _parse_single(path: str) -> RawResult:
        t = _file_type(path)
        try:
            if t == "json":
                records = list(_parse_json(path))
            elif t == "ndjson":
                records = list(_parse_ndjson(path))
            elif t == "csv":
                records = list(_parse_csv(path))
            elif t == "xml":
                records = list(_parse_xml(path))
            elif t == "log":
                records = list(_parse_log(path))
            else:
                # fallback: read lines and emit as raw messages
                content = _read_text(path)
                records = [{"raw": line} for line in content.splitlines() if line.strip()]
            return RawResult(path=path, records=records, error=None)
        except Exception as e:
            return RawResult(path=path, records=[], error=str(e))

    raw_results: List[RawResult] = []
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = {ex.submit(_parse_single, p): p for p in input_paths}
        for fut in as_completed(futures):
            res = fut.result()
            raw_results.append(res)

    # ---- normalize and filter ----
    normalized: List[Dict[str, Any]] = []
    raw_count = 0
    parse_errors = []
    for rr in raw_results:
        if rr.error:
            parse_errors.append({"path": rr.path, "error": rr.error})
            continue
        for r in rr.records:
            raw_count += 1
            try:
                n = _normalize_record(r, rr.path)
                if n:
                    normalized.append(n)
            except Exception as e:
                # swallow individual record errors but record them
                parse_errors.append({"path": rr.path, "record": r, "error": str(e)})

    # ---- deduplicate ----
    seen = set()
    deduped: List[Dict[str, Any]] = []
    for rec in normalized:
        if dedupe_key and dedupe_key in rec and rec[dedupe_key] is not None:
            key = f"key:{rec[dedupe_key]}"
        else:
            key = _hash_record(rec)
        if key in seen:
            continue
        seen.add(key)
        deduped.append(rec)

    cleaned_count = len(deduped)

    # ---- sort by timestamp for downstream time-series work ----
    def _ts_sort_key(r: Dict[str, Any]) -> float:
        t = r.get("timestamp")
        if not t:
            return 0.0
        return t.timestamp()

    deduped.sort(key=_ts_sort_key)

    # ---- build time buckets (minute and hour) and compute aggregates ----
    per_minute: Dict[str, List[float]] = defaultdict(list)
    per_hour: Dict[str, List[float]] = defaultdict(list)
    category_counter = Counter()
    values: List[float] = []
    value_count = 0

    for r in deduped:
        t = r.get("timestamp")
        v = r.get("value")
        cat = r.get("category")
        if cat:
            category_counter[cat] += 1
        if t:
            minute_key = t.strftime("%Y-%m-%dT%H:%M")
            hour_key = t.strftime("%Y-%m-%dT%H")
        else:
            minute_key = "unknown"
            hour_key = "unknown"
        if v is not None:
            per_minute[minute_key].append(v)
            per_hour[hour_key].append(v)
            values.append(v)
            value_count += 1

    def _compute_stats(lst: List[float]) -> Dict[str, Any]:
        if not lst:
            return {"count": 0, "sum": 0.0, "mean": None, "median": None, "stdev": None, "min": None, "max": None}
        c = len(lst)
        s = sum(lst)
        mn = mean(lst)
        med = median(lst)
        try:
            sd = stdev(lst) if c > 1 else 0.0
        except Exception:
            sd = 0.0
        return {"count": c, "sum": s, "mean": mn, "median": med, "stdev": sd, "min": min(lst), "max": max(lst)}

    minute_aggregates = {k: _compute_stats(v) for k, v in per_minute.items()}
    hour_aggregates = {k: _compute_stats(v) for k, v in per_hour.items()}

    global_stats = _compute_stats(values)

    # ---- anomaly detection: statistical + regex rules ----
    anomalies = []

    # statistical anomalies: value more than mean + threshold * stdev (applied to global mean)
    if global_stats["mean"] is not None and global_stats["stdev"] is not None:
        gm = global_stats["mean"]
        gs = global_stats["stdev"] or 0.0
        threshold = anomaly_std_threshold
        for r in deduped:
            v = r.get("value")
            if v is None:
                continue
            # if stdev is zero, detect extreme value relative to median
            is_anom = False
            score = 0.0
            if gs > 0:
                z = (v - gm) / gs
                score = abs(z)
                if abs(z) >= threshold:
                    is_anom = True
            else:
                # gs == 0: if value deviates from median by arithmetic factor or absolute delta
                med = global_stats["median"] if global_stats["median"] is not None else gm
                if med is not None and med != 0:
                    ratio = abs(v / med)
                    if ratio > 10:  # arbitrary cutoff when no dispersion
                        is_anom = True
                        score = ratio
                elif med is not None and abs(v - med) > 1e6:
                    is_anom = True
                    score = abs(v - med)

            if is_anom:
                anomalies.append({
                    "type": "statistical",
                    "id": r["id"],
                    "timestamp": r.get("timestamp").isoformat() if r.get("timestamp") else None,
                    "value": v,
                    "score": score,
                    "source": r.get("source"),
                })

    # regex-based anomalies: check metadata/raw/message fields
    regex_compiled = {name: re.compile(pat, re.I) for name, pat in regex_anomaly_rules.items()}
    fields_to_check = ("message", "raw", "_text")
    for r in deduped:
        meta = r.get("metadata", {})
        for name, pat in regex_compiled.items():
            matched = False
            for f in fields_to_check:
                v = None
                if f in meta:
                    v = str(meta[f])
                elif f in r:
                    v = str(r[f])
                if v:
                    if pat.search(v):
                        anomalies.append({
                            "type": "regex",
                            "rule": name,
                            "id": r["id"],
                            "timestamp": r.get("timestamp").isoformat() if r.get("timestamp") else None,
                            "message_snippet": (v[:300] + "...") if len(v) > 300 else v,
                            "source": r.get("source"),
                        })
                        matched = True
                        break
            if matched:
                break

    # ---- simple rule engine for custom heuristic anomalies ----
    # example heuristics: negative values when category indicates 'sales', very large spikes between consecutive records
    # detect abrupt change per consecutive timestamp for same category
    last_by_category: Dict[str, Tuple[Optional[datetime], Optional[float]]] = {}
    for r in deduped:
        cat = r.get("category") or "_"
        t = r.get("timestamp")
        v = r.get("value")
        if v is None:
            continue
        if cat not in last_by_category:
            last_by_category[cat] = (t, v)
            continue
        last_t, last_v = last_by_category[cat]
        if last_v is not None and last_v != 0:
            # relative jump
            try:
                rel = abs((v - last_v) / (last_v if last_v != 0 else 1))
                if rel > 20:  # 2000% change
                    anomalies.append({
                        "type": "heuristic_jump",
                        "category": cat,
                        "id": r["id"],
                        "timestamp": t.isoformat() if t else None,
                        "value": v,
                        "previous": last_v,
                        "relative_change": rel
                    })
            except Exception:
                pass
        # negative value rule
        if v < 0 and (str(cat).lower().startswith("sales") or str(cat).lower().startswith("revenue")):
            anomalies.append({
                "type": "heuristic_negative",
                "category": cat,
                "id": r["id"],
                "timestamp": t.isoformat() if t else None,
                "value": v,
                "note": "negative value for sales/revenue-like category"
            })
        last_by_category[cat] = (t, v)

    # ---- build textual report ----
    lines = []
    lines.append("MEGA PROCESS REPORT")
    lines.append("=" * 80)
    lines.append(f"Input files processed: {len(input_paths)}")
    lines.append(f"Raw records parsed: {raw_count}")
    lines.append(f"Normalized & deduplicated records: {cleaned_count}")
    lines.append(f"Records with numeric 'value': {value_count}")
    lines.append(f"Distinct categories: {len(category_counter)}")
    lines.append("")
    lines.append("Top categories:")
    for cat, cnt in category_counter.most_common(10):
        lines.append(f"  - {cat}: {cnt}")
    lines.append("")
    lines.append("Global numeric stats:")
    lines.append(json.dumps(global_stats, default=str, indent=2))
    lines.append("")
    lines.append(f"Statistical anomaly threshold: mean + {anomaly_std_threshold} * stdev")
    lines.append(f"Anomalies detected (total): {len(anomalies)}")
    lines.append("")
    if parse_errors:
        lines.append("Parse/Normalization errors encountered:")
        for e in parse_errors[:10]:
            lines.append(f"  - {json.dumps(e, default=str)[:200]}")
        if len(parse_errors) > 10:
            lines.append(f"  ... and {len(parse_errors)-10} more")
    lines.append("=" * 80)
    report_text = "\n".join(lines)

    # ---- export cleaned data and aggregates ----
    export_paths = {}
    # cleaned JSON export (full)
    cleaned_path = os.path.join(export_dir, "cleaned.json")
    with open(cleaned_path, "w", encoding="utf-8") as f:
        json.dump(deduped, f, default=lambda o: o.isoformat() if isinstance(o, datetime) else str(o), indent=2)
    export_paths["cleaned_json"] = cleaned_path

    # write a preview CSV: id,timestamp,value,category,source
    preview_path = os.path.join(export_dir, "cleaned_preview.csv")
    with open(preview_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["id", "timestamp", "value", "category", "source"])
        for r in deduped[:1000]:  # limit preview
            ts = r.get("timestamp").isoformat() if r.get("timestamp") else ""
            writer.writerow([r.get("id"), ts, r.get("value"), r.get("category"), r.get("source")])
    export_paths["cleaned_preview_csv"] = preview_path

    # aggregates JSON
    agg_path = os.path.join(export_dir, "aggregates.json")
    with open(agg_path, "w", encoding="utf-8") as f:
        json.dump({
            "minute_aggregates": minute_aggregates,
            "hour_aggregates": hour_aggregates,
            "global_stats": global_stats
        }, f, default=str, indent=2)
    export_paths["aggregates_json"] = agg_path

    # anomalies JSON
    anom_path = os.path.join(export_dir, "anomalies.json")
    with open(anom_path, "w", encoding="utf-8") as f:
        json.dump(anomalies, f, default=str, indent=2)
    export_paths["anomalies_json"] = anom_path

    # small text report
    report_path = os.path.join(export_dir, "report.txt")
    with open(report_path, "w", encoding="utf-8") as f:
        f.write(report_text)
    export_paths["report_txt"] = report_path

    # ---- result object ----
    result = {
        "input_files": input_paths,
        "raw_count": raw_count,
        "cleaned_count": cleaned_count,
        "parse_errors": parse_errors,
        "global_stats": global_stats,
        "minute_aggregates_count": len(minute_aggregates),
        "hour_aggregates_count": len(hour_aggregates),
        "anomalies_count": len(anomalies),
        "anomalies_preview": anomalies[:50],
        "cleaned_preview": deduped[:50],
        "report": report_text,
        "export_paths": export_paths,
    }

    return result


# -----------------------------
# Example usage (self-contained)
# -----------------------------
if __name__ == "__main__":
    # Create some small sample files to exercise the function
    import tempfile
    tmpdir = tempfile.mkdtemp(prefix="mega_sample_")
    # sample CSV
    csv_path = os.path.join(tmpdir, "sample.csv")
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["id", "timestamp", "value", "category"])
        writer.writerow(["a1", "2025-10-01T10:00:00Z", "100", "sales"])
        writer.writerow(["a2", "2025-10-01T10:01:00Z", "200", "sales"])
        writer.writerow(["a3", "2025-10-01T10:02:00Z", "300000", "sales"])  # big spike

    # sample ndjson
    ndjson_path = os.path.join(tmpdir, "sample.ndjson")
    with open(ndjson_path, "w", encoding="utf-8") as f:
        f.write(json.dumps({"id": "n1", "timestamp": "2025-10-01T10:00:30Z", "value": 150, "category": "sales"}) + "\n")
        f.write(json.dumps({"id": "n2", "timestamp": "2025-10-01T10:02:30Z", "value": 250, "category": "sales"}) + "\n")

    # sample log
    log_path = os.path.join(tmpdir, "sample.log")
    with open(log_path, "w", encoding="utf-8") as f:
        f.write("2025-10-01T10:00:00Z INFO: Started processing\n")
        f.write("2025-10-01T10:03:00Z ERROR: Something failed in module X\n")

    res = mega_process(
        [csv_path, ndjson_path, log_path],
        required_fields=["id", "timestamp", "value"],
        dedupe_key="id",
        anomaly_std_threshold=2.5,
        regex_anomaly_rules={"err": r"ERROR|FAIL|CRITICAL"},
        export_dir=os.path.join(tmpdir, "exports"),
        max_workers=3
    )

    print("Report excerpt:")
    print(res["report"])
    print("Exported files:")
    for k, p in res["export_paths"].items():
        print(f"  - {k}: {p}")
