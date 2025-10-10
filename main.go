package main

import (
	"fmt"
	"unsafe"
)

func derefSafe[T any](ptr *T, def T) T {
	if ptr == nil {
		return def
	}
	return *ptr
}

func callSafe(fn func()) {
	if fn != nil {
		fn()
	}
}

func main() {
	var s *string
	fmt.Println("Safe:", derefSafe(s, "default"))

	var fn func()
	callSafe(fn)

	defer func() {
		if r := recover(); r != nil {
			fmt.Println("Recovered:", r)
		}
	}()
	fmt.Println("Medium:", *s)

	var x *int
	fmt.Println("Unsafe pointer:", (*int)(unsafe.Pointer(uintptr(0))))

	fmt.Println("Execution completed")
}
