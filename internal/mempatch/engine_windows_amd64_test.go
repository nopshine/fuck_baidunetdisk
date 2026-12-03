//go:build windows && amd64

package mempatch

import (
	"testing"
	"unsafe"
)

func TestWin32StructLayouts(t *testing.T) {
	if got := unsafe.Sizeof(moduleEntry32W{}); got != 1080 {
		t.Fatalf("MODULEENTRY32W size=%d, want 1080", got)
	}
	var me moduleEntry32W
	if off := unsafe.Offsetof(me.ModBaseAddr); off != 24 {
		t.Fatalf("modBaseAddr offset=%d, want 24", off)
	}
	if off := unsafe.Offsetof(me.ModBaseSize); off != 32 {
		t.Fatalf("modBaseSize offset=%d, want 32", off)
	}
	if off := unsafe.Offsetof(me.HModule); off != 40 {
		t.Fatalf("hModule offset=%d, want 40", off)
	}
	if off := unsafe.Offsetof(me.SzModule); off != 48 {
		t.Fatalf("szModule offset=%d, want 48", off)
	}
	if off := unsafe.Offsetof(me.SzExePath); off != 560 {
		t.Fatalf("szExePath offset=%d, want 560", off)
	}
	if got := unsafe.Sizeof(threadEntry32{}); got != 28 {
		t.Fatalf("THREADENTRY32 size=%d, want 28", got)
	}
	if got := unsafe.Sizeof(processEntry32W{}); got != 568 {
		t.Fatalf("PROCESSENTRY32W size=%d, want 568", got)
	}
}
