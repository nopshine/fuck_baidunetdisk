package mempatch

import (
	"bytes"
	"os"
	"testing"
)

func TestBuildNopJmpFromJE(t *testing.T) {
	orig := []byte{0x0F, 0x84, 0x40, 0x03, 0x00, 0x00}
	got, err := buildNopJmpFromJE(orig)
	if err != nil {
		t.Fatalf("buildNopJmpFromJE failed: %v", err)
	}
	want := []byte{0x90, 0xE9, 0x40, 0x03, 0x00, 0x00}
	if string(got) != string(want) {
		t.Fatalf("got % X, want % X", got, want)
	}
	if _, err := buildNopJmpFromJE([]byte{0x0F, 0x85, 0, 0, 0, 0}); err == nil {
		t.Fatal("expected error for non-JE opcode")
	}
}

func TestPEImageHelpersSynthetic(t *testing.T) {
	img := &PEImage{
		textVA: 0x1000,
		textData: []byte{
			// 0x1000: func0: call 0x1020; nop; ret
			0xE8, 0x1B, 0x00, 0x00, 0x00, 0x90, 0xC3,
			// 0x1007: lea rax, [rip + 0x1FF9] -> next=0x100E, target=0x3007
			0x48, 0x8D, 0x05, 0xF9, 0x1F, 0x00, 0x00, 0xC3,
			// padding 0x100F..0x101F
			0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
			// 0x1020: jmp 0x1030; int3
			0xE9, 0x0B, 0x00, 0x00, 0x00, 0xCC,
			// 0x1026..0x102F
			0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
			// 0x1030: mov al, [rcx+0x1f8]; ret
			0x8A, 0x81, 0xF8, 0x01, 0x00, 0x00, 0xC3,
		},
		rdataVA:   0x3000,
		rdataData: []byte("ignore\x00hello\x00"),
		funcs: []FuncRange{
			{Begin: 0x1000, End: 0x100F},
			{Begin: 0x1030, End: 0x1037},
		},
	}

	sRVAs := img.FindStringInRdata("hello", true, true)
	if len(sRVAs) != 1 || sRVAs[0] != 0x3007 {
		t.Fatalf("FindStringInRdata got %v, want [0x3007]", sRVAs)
	}

	xrefs := img.FindLeaXrefsInText(sRVAs)
	if len(xrefs) != 1 || xrefs[0].LeaRVA != 0x1007 || xrefs[0].Func.Begin != 0x1000 {
		t.Fatalf("FindLeaXrefsInText got %+v", xrefs)
	}

	thunk, err := img.findUniqueThunkTo(0x1030)
	if err != nil || thunk != 0x1020 {
		t.Fatalf("findUniqueThunkTo got 0x%x err=%v", thunk, err)
	}

	calls := img.FindCallsInFunc(img.funcs[0], 0x1020)
	if len(calls) != 1 || calls[0] != 0x1000 {
		t.Fatalf("FindCallsInFunc got %v, want [0x1000]", calls)
	}
}

func TestResolveLocalBaiduDLLs(t *testing.T) {
	kernelPath := `D:\BaiduNetdisk\kernel.dll`
	if _, err := os.Stat(kernelPath); err != nil {
		t.Skipf("local Baidu Netdisk kernel.dll not found (%v), skipping real-DLL resolution check", err)
	}

	kimg, err := LoadPE(kernelPath)
	if err != nil {
		t.Fatalf("LoadPE(kernel.dll) failed: %v", err)
	}
	patches, err := ResolveKernelPatches(kimg, 0x180000000)
	if err != nil {
		t.Fatalf("ResolveKernelPatches failed: %v", err)
	}
	if len(patches) != 20 {
		t.Fatalf("got %d kernel patches, want 20", len(patches))
	}

	idxByName := make(map[string]int, len(patches))
	icfGetterOrig := []byte{0x8B, 0x41, 0x08, 0xC3}
	for i, p := range patches {
		idxByName[p.Name] = i
		if p.RVA == 0 || len(p.ExpectedOrig) == 0 || len(p.PatchBytes) == 0 {
			t.Fatalf("invalid patch entry %+v", p)
		}
		if len(p.ExpectedOrig) >= len(icfGetterOrig) && bytes.Equal(p.ExpectedOrig[:len(icfGetterOrig)], icfGetterOrig) {
			t.Fatalf("regression: patch %s targets ICF-folded short getter (% X) @0x%08x", p.Name, p.ExpectedOrig, p.RVA)
		}
	}

	p9Idx, ok := idxByName["P9:is_try_speedup"]
	if !ok {
		t.Fatal("missing P9:is_try_speedup")
	}
	for _, mustBefore := range []string{
		"P10a:suppress_sup1_param",
		"P10b:keep_normal_locatedownload",
		"P10c:keep_normal_method_download",
		"P10d:keep_normal_p2p_cfg_query",
		"P10e:keep_normal_upload_report",
		"P1g_cdn:Kernel::get_cdn_speed_limit",
		"P1g_total:Kernel::get_total_speed_limit",
	} {
		idx, exists := idxByName[mustBefore]
		if !exists {
			t.Fatalf("missing %s", mustBefore)
		}
		if idx >= p9Idx {
			t.Fatalf("safety ordering violated: %s (idx=%d) must come before P9 (idx=%d)", mustBefore, idx, p9Idx)
		}
	}

	for _, mp := range []string{
		`D:\BaiduNetdisk\minosagent.dll`,
		`D:\BaiduNetdisk\module\BrowserEngine\minosagent.dll`,
	} {
		if _, err := os.Stat(mp); err != nil {
			continue
		}
		mimg, err := LoadPE(mp)
		if err != nil {
			t.Fatalf("LoadPE(%s) failed: %v", mp, err)
		}
		spec, err := ResolveMinosPatch(mimg, 0x180000000)
		if err != nil {
			t.Fatalf("ResolveMinosPatch(%s) failed: %v", mp, err)
		}
		if spec.RVA == 0 || len(spec.ExpectedOrig) != 3 {
			t.Fatalf("invalid minos patch %+v", spec)
		}
	}
}
