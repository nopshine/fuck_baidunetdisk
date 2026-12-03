package mempatch

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
)

// FuncRange describes an x64 function entry from the PE .pdata exception directory.
type FuncRange struct {
	Begin uint32
	End   uint32
}

// ErrUnsupportedPlatform reports that pure-memory patching is only supported on Windows x64.
var ErrUnsupportedPlatform = errors.New("纯内存提速模式仅支持 Windows x64")

// XrefHit records a RIP-relative LEA instruction referencing a string in .rdata and its enclosing function.
type XrefHit struct {
	LeaRVA uint32
	Func   FuncRange
}

// PatchSpec describes a single reversible in-memory byte patch in a loaded module.
type PatchSpec struct {
	Name         string
	ModuleName   string
	ModuleBase   uintptr
	RVA          uint32
	ExpectedOrig []byte
	PatchBytes   []byte
	Applied      bool
}

// RemoteVA returns the live target virtual address in the remote process.
func (p PatchSpec) RemoteVA() uintptr {
	return p.ModuleBase + uintptr(p.RVA)
}

// PEImage parses a 64-bit PE binary from disk for pattern and string-xref resolution.
type PEImage struct {
	textVA    uint32
	textData  []byte
	rdataVA   uint32
	rdataData []byte
	funcs     []FuncRange
}

// LoadPE parses an x64 PE binary at path and loads its .text, .rdata, and .pdata tables.
func LoadPE(path string) (*PEImage, error) {
	f, err := pe.Open(path)
	if err != nil {
		return nil, fmt.Errorf("打开 PE 文件 %s 失败: %w", path, err)
	}
	defer f.Close()

	if f.Machine != pe.IMAGE_FILE_MACHINE_AMD64 {
		return nil, fmt.Errorf("%s 不是 x64 PE 模块 (machine=0x%x)", path, f.Machine)
	}
	if _, ok := f.OptionalHeader.(*pe.OptionalHeader64); !ok {
		return nil, fmt.Errorf("%s 缺少 PE32+ 可选头", path)
	}

	textSec := f.Section(".text")
	rdataSec := f.Section(".rdata")
	pdataSec := f.Section(".pdata")
	if textSec == nil || rdataSec == nil || pdataSec == nil {
		return nil, fmt.Errorf("%s 缺少 .text/.rdata/.pdata 节", path)
	}

	textData, err := textSec.Data()
	if err != nil {
		return nil, fmt.Errorf("读取 %s .text 失败: %w", path, err)
	}
	rdataData, err := rdataSec.Data()
	if err != nil {
		return nil, fmt.Errorf("读取 %s .rdata 失败: %w", path, err)
	}
	pdataData, err := pdataSec.Data()
	if err != nil {
		return nil, fmt.Errorf("读取 %s .pdata 失败: %w", path, err)
	}

	funcs := make([]FuncRange, 0, len(pdataData)/12)
	for off := 0; off+12 <= len(pdataData); off += 12 {
		begin := binary.LittleEndian.Uint32(pdataData[off : off+4])
		end := binary.LittleEndian.Uint32(pdataData[off+4 : off+8])
		if begin == 0 && end == 0 {
			break
		}
		if end > begin {
			funcs = append(funcs, FuncRange{Begin: begin, End: end})
		}
	}
	sort.Slice(funcs, func(i, j int) bool {
		if funcs[i].Begin != funcs[j].Begin {
			return funcs[i].Begin < funcs[j].Begin
		}
		return funcs[i].End < funcs[j].End
	})

	return &PEImage{
		textVA:    textSec.VirtualAddress,
		textData:  textData,
		rdataVA:   rdataSec.VirtualAddress,
		rdataData: rdataData,
		funcs:     funcs,
	}, nil
}

// ReadBytesAtRVA reads length bytes from the parsed .text or .rdata section at the given RVA.
func (img *PEImage) ReadBytesAtRVA(rva uint32, length int) ([]byte, error) {
	if length < 0 {
		return nil, errors.New("读取长度不能为负")
	}
	if rva >= img.textVA {
		off := int(rva - img.textVA)
		if off >= 0 && off+length <= len(img.textData) {
			out := make([]byte, length)
			copy(out, img.textData[off:off+length])
			return out, nil
		}
	}
	if rva >= img.rdataVA {
		off := int(rva - img.rdataVA)
		if off >= 0 && off+length <= len(img.rdataData) {
			out := make([]byte, length)
			copy(out, img.rdataData[off:off+length])
			return out, nil
		}
	}
	return nil, fmt.Errorf("RVA 0x%08x (len=%d) 超出 .text/.rdata 范围", rva, length)
}

// FindEnclosingFunc finds the .pdata runtime function containing rva.
func (img *PEImage) FindEnclosingFunc(rva uint32) (FuncRange, bool) {
	idx := sort.Search(len(img.funcs), func(i int) bool {
		return img.funcs[i].Begin > rva
	})
	if idx == 0 {
		return FuncRange{}, false
	}
	fn := img.funcs[idx-1]
	if rva >= fn.Begin && rva < fn.End {
		return fn, true
	}
	return FuncRange{}, false
}

// FindAOBInText returns all RVAs in .text matching the exact byte pattern.
func (img *PEImage) FindAOBInText(pattern []byte) []uint32 {
	if len(pattern) == 0 || len(img.textData) < len(pattern) {
		return nil
	}
	var hits []uint32
	for pos := 0; pos+len(pattern) <= len(img.textData); {
		idx := bytes.Index(img.textData[pos:], pattern)
		if idx < 0 {
			break
		}
		abs := pos + idx
		hits = append(hits, img.textVA+uint32(abs))
		pos = abs + 1
	}
	return hits
}

// FindAOBInRange searches .text strictly within [startRVA, endRVA) for pattern.
func (img *PEImage) FindAOBInRange(pattern []byte, startRVA, endRVA uint32) []uint32 {
	if len(pattern) == 0 || endRVA <= startRVA {
		return nil
	}
	lo := 0
	if startRVA > img.textVA {
		lo = int(startRVA - img.textVA)
	}
	hi := int(endRVA - img.textVA)
	if hi > len(img.textData) {
		hi = len(img.textData)
	}
	if lo >= hi || hi-lo < len(pattern) {
		return nil
	}
	sub := img.textData[lo:hi]
	var hits []uint32
	for pos := 0; pos+len(pattern) <= len(sub); {
		idx := bytes.Index(sub[pos:], pattern)
		if idx < 0 {
			break
		}
		abs := lo + pos + idx
		hits = append(hits, img.textVA+uint32(abs))
		pos += idx + 1
	}
	return hits
}

// FindStringInRdata returns all .rdata RVAs of needle honoring leading/trailing NUL constraints.
func (img *PEImage) FindStringInRdata(needle string, reqLeadNull, reqTrailNull bool) []uint32 {
	b := []byte(needle)
	if len(b) == 0 || len(img.rdataData) < len(b) {
		return nil
	}
	var hits []uint32
	for pos := 0; pos+len(b) <= len(img.rdataData); {
		idx := bytes.Index(img.rdataData[pos:], b)
		if idx < 0 {
			break
		}
		abs := pos + idx
		pos = abs + 1
		if reqLeadNull && abs > 0 && img.rdataData[abs-1] != 0 {
			continue
		}
		if reqTrailNull && (abs+len(b) >= len(img.rdataData) || img.rdataData[abs+len(b)] != 0) {
			continue
		}
		hits = append(hits, img.rdataVA+uint32(abs))
	}
	return hits
}

// FindLeaXrefsInText finds RIP-relative LEA instructions in .text targeting any RVA in targetRVAs.
func (img *PEImage) FindLeaXrefsInText(targetRVAs []uint32) []XrefHit {
	if len(targetRVAs) == 0 || len(img.textData) < 7 {
		return nil
	}
	targets := make(map[uint32]struct{}, len(targetRVAs))
	for _, r := range targetRVAs {
		targets[r] = struct{}{}
	}
	var hits []XrefHit
	limit := len(img.textData) - 6
	for i := 1; i < limit; i++ {
		if img.textData[i] == 0x8D && (img.textData[i+1]&0xC7) == 0x05 && (img.textData[i-1]&0xF0) == 0x40 {
			disp := int32(binary.LittleEndian.Uint32(img.textData[i+2 : i+6]))
			nextRVA := int64(img.textVA) + int64(i+6)
			tgt := uint32(nextRVA + int64(disp))
			if _, ok := targets[tgt]; ok {
				instrRVA := img.textVA + uint32(i-1)
				if fn, ok := img.FindEnclosingFunc(instrRVA); ok {
					hits = append(hits, XrefHit{LeaRVA: instrRVA, Func: fn})
				}
			}
		}
	}
	return hits
}

// FindCallsInFunc returns RVAs of E8 rel32 call instructions within fn targeting targetRVA.
func (img *PEImage) FindCallsInFunc(fn FuncRange, targetRVA uint32) []uint32 {
	if fn.End <= fn.Begin+5 || fn.Begin < img.textVA {
		return nil
	}
	chunk, err := img.ReadBytesAtRVA(fn.Begin, int(fn.End-fn.Begin))
	if err != nil {
		return nil
	}
	var calls []uint32
	for k := 0; k+5 <= len(chunk); k++ {
		if chunk[k] == 0xE8 {
			disp := int32(binary.LittleEndian.Uint32(chunk[k+1 : k+5]))
			tgt := uint32(int64(fn.Begin) + int64(k) + 5 + int64(disp))
			if tgt == targetRVA {
				calls = append(calls, fn.Begin+uint32(k))
			}
		}
	}
	return calls
}

func (img *PEImage) resolveMultiFuncByString(needle string, reqLeadNull, reqTrailNull bool, expectedCount int) ([]FuncRange, error) {
	strRVAs := img.FindStringInRdata(needle, reqLeadNull, reqTrailNull)
	if len(strRVAs) == 0 {
		return nil, fmt.Errorf("未在 .rdata 中找到特征字符串 %q", needle)
	}
	xrefs := img.FindLeaXrefsInText(strRVAs)
	seen := make(map[uint32]FuncRange)
	for _, x := range xrefs {
		seen[x.Func.Begin] = x.Func
	}
	out := make([]FuncRange, 0, len(seen))
	for _, fn := range seen {
		out = append(out, fn)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Begin < out[j].Begin })
	if len(out) != expectedCount {
		return nil, fmt.Errorf("字符串 %q 定位到 %d 个函数（期望 %d）", needle, len(out), expectedCount)
	}
	return out, nil
}

func (img *PEImage) resolveUniqueFuncByString(needle string, reqLeadNull, reqTrailNull bool) (FuncRange, error) {
	fns, err := img.resolveMultiFuncByString(needle, reqLeadNull, reqTrailNull, 1)
	if err != nil {
		return FuncRange{}, err
	}
	return fns[0], nil
}

func (img *PEImage) findUniqueThunkTo(targetRVA uint32) (uint32, error) {
	if len(img.textData) < 6 {
		return 0, errors.New(".text 过短")
	}
	var hits []uint32
	for i := 0; i+6 <= len(img.textData); i++ {
		if img.textData[i] == 0xE9 && img.textData[i+5] == 0xCC {
			disp := int32(binary.LittleEndian.Uint32(img.textData[i+1 : i+5]))
			tgt := uint32(int64(img.textVA) + int64(i) + 5 + int64(disp))
			if tgt == targetRVA {
				hits = append(hits, img.textVA+uint32(i))
			}
		}
	}
	if len(hits) != 1 {
		return 0, fmt.Errorf("指向 0x%08x 的 thunk 数量=%d（期望 1）", targetRVA, len(hits))
	}
	return hits[0], nil
}

// buildNopJmpFromJE converts `0F 84 rel32` into `90 E9 rel32` preserving the exact branch target.
func buildNopJmpFromJE(orig []byte) ([]byte, error) {
	if len(orig) != 6 || orig[0] != 0x0F || orig[1] != 0x84 {
		return nil, fmt.Errorf("期望 6 字节 0F 84 <rel32>，实际为 % X", orig)
	}
	patch := make([]byte, 6)
	patch[0] = 0x90
	patch[1] = 0xE9
	copy(patch[2:], orig[2:6])
	return patch, nil
}

// resolveKernelSpeedLimitThunk locates a unique two-hop Kernel speed-limit getter thunk
// inside caller: `call t1` -> `jmp t2; int3` -> `<innerPrefix> jmp tb1GetRateRVA; int3`.
// We patch t1 directly rather than TB1::get_rate because MSVC /OPT:ICF folds TB1::get_rate
// with unrelated 4-byte struct getters (e.g. piece request offset getters).
func (img *PEImage) resolveKernelSpeedLimitThunk(name string, caller FuncRange, tb1GetRateRVA uint32, innerPrefix []byte) (PatchSpec, error) {
	if caller.End <= caller.Begin+5 || caller.Begin < img.textVA {
		return PatchSpec{}, fmt.Errorf("%s 调用函数范围无效: 0x%x..0x%x", name, caller.Begin, caller.End)
	}
	chunk, err := img.ReadBytesAtRVA(caller.Begin, int(caller.End-caller.Begin))
	if err != nil {
		return PatchSpec{}, fmt.Errorf("%s 读取调用函数失败: %w", name, err)
	}
	innerLen := len(innerPrefix) + 6
	seen := make(map[uint32]struct{})
	var matches []uint32

	for k := 0; k+5 <= len(chunk); k++ {
		if chunk[k] != 0xE8 {
			continue
		}
		disp := int32(binary.LittleEndian.Uint32(chunk[k+1 : k+5]))
		t1Signed := int64(caller.Begin) + int64(k) + 5 + int64(disp)
		if t1Signed < int64(img.textVA) || t1Signed+6 > int64(img.textVA)+int64(len(img.textData)) {
			continue
		}
		t1 := uint32(t1Signed)
		b1, err := img.ReadBytesAtRVA(t1, 6)
		if err != nil || b1[0] != 0xE9 || b1[5] != 0xCC {
			continue
		}
		disp1 := int32(binary.LittleEndian.Uint32(b1[1:5]))
		t2Signed := int64(t1) + 5 + int64(disp1)
		if t2Signed < int64(img.textVA) || t2Signed+int64(innerLen) > int64(img.textVA)+int64(len(img.textData)) {
			continue
		}
		t2 := uint32(t2Signed)
		b2, err := img.ReadBytesAtRVA(t2, innerLen)
		if err != nil {
			continue
		}
		if len(innerPrefix) > 0 && !bytes.Equal(b2[:len(innerPrefix)], innerPrefix) {
			continue
		}
		jmpOff := len(innerPrefix)
		if b2[jmpOff] != 0xE9 || b2[jmpOff+5] != 0xCC {
			continue
		}
		disp2 := int32(binary.LittleEndian.Uint32(b2[jmpOff+1 : jmpOff+5]))
		t3Signed := int64(t2) + int64(jmpOff) + 5 + int64(disp2)
		if t3Signed == int64(tb1GetRateRVA) {
			if _, ok := seen[t1]; !ok {
				seen[t1] = struct{}{}
				matches = append(matches, t1)
			}
		}
	}

	if len(matches) != 1 {
		return PatchSpec{}, fmt.Errorf("%s 匹配 thunk 数量=%d（期望 1）", name, len(matches))
	}
	targetRVA := matches[0]
	orig, err := img.ReadBytesAtRVA(targetRVA, 6)
	if err != nil {
		return PatchSpec{}, err
	}
	return PatchSpec{
		Name:         name,
		ModuleName:   "kernel.dll",
		RVA:          targetRVA,
		ExpectedOrig: orig,
		PatchBytes:   []byte{0xB8, 0x00, 0x00, 0x40, 0x1F, 0xC3}, // mov eax, 0x1F400000; ret
	}, nil
}

// ResolveKernelPatches dynamically resolves all 20 Route-B Mode-B5 stealth patches in kernel.dll
// without any hardcoded RVAs, ordered so network-quarantine sites (P10a..P10e) and dedicated
// Kernel speed-limit getter thunks (P1g_cdn, P1g_total) apply before P9.
// Never patch TokenBucket1::get_rate directly because MSVC /OPT:ICF folds it with unrelated
// 4-byte field getters (such as piece-request offset getters).
func ResolveKernelPatches(img *PEImage, moduleBase uintptr) ([]PatchSpec, error) {
	if img == nil {
		return nil, errors.New("kernel PEImage 为空")
	}
	out := make([]PatchSpec, 0, 20)

	// 1. P1: TokenBucket::set_rate
	p1AOB := []byte{
		0x85, 0xD2, 0x74, 0x14, 0x89, 0x51, 0x20, 0x81, 0xFA, 0x00, 0x40, 0x00, 0x00,
		0xB8, 0x00, 0x40, 0x00, 0x00, 0x0F, 0x47, 0xC2, 0x89, 0x41, 0x08, 0xC3,
	}
	p1Hits := img.FindAOBInText(p1AOB)
	if len(p1Hits) != 1 {
		return nil, fmt.Errorf("P1:TokenBucket::set_rate 匹配数=%d（期望 1）", len(p1Hits))
	}
	p1RVA := p1Hits[0]
	setRatePatch := []byte{
		0xBA, 0x00, 0x00, 0x40, 0x1F, 0x89, 0x51, 0x20, 0x89, 0x51, 0x08, 0xC3,
		0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
	}
	out = append(out, PatchSpec{
		Name: "P1:TokenBucket::set_rate", ModuleName: "kernel.dll", ModuleBase: moduleBase, RVA: p1RVA,
		ExpectedOrig: append([]byte(nil), p1AOB...), PatchBytes: append([]byte(nil), setRatePatch...),
	})

	// 2. P2: TokenBucket2::set_rate
	p2AOB := []byte{
		0x85, 0xD2, 0x74, 0x14, 0x89, 0x51, 0x20, 0x81, 0xFA, 0x00, 0x70, 0x00, 0x00,
		0xB8, 0x00, 0x70, 0x00, 0x00, 0x0F, 0x47, 0xC2, 0x89, 0x41, 0x08, 0xC3,
	}
	p2Hits := img.FindAOBInText(p2AOB)
	if len(p2Hits) != 1 {
		return nil, fmt.Errorf("P2:TokenBucket2::set_rate 匹配数=%d（期望 1）", len(p2Hits))
	}
	p2RVA := p2Hits[0]
	out = append(out, PatchSpec{
		Name: "P2:TokenBucket2::set_rate", ModuleName: "kernel.dll", ModuleBase: moduleBase, RVA: p2RVA,
		ExpectedOrig: append([]byte(nil), p2AOB...), PatchBytes: append([]byte(nil), setRatePatch...),
	})

	// 3-4. TokenBucket*::refill around P1 and P2
	refillPrefix := []byte{0x56, 0x57, 0x48, 0x83, 0xEC, 0x28, 0x48, 0x89, 0xCE, 0x48, 0x8B, 0x79, 0x18, 0xE8}
	refillPatch := []byte{0x48, 0xC7, 0x41, 0x10, 0x00, 0x00, 0x40, 0x1F, 0xC3}
	resolveRefills := func(anchor uint32, names [2]string) error {
		lo := uint32(0)
		if anchor > 0x200 {
			lo = anchor - 0x200
		}
		hits := img.FindAOBInRange(refillPrefix, lo, anchor+0x200)
		if len(hits) != 2 {
			return fmt.Errorf("%s/%s 附近 refill 匹配数=%d（期望 2）", names[0], names[1], len(hits))
		}
		for i, rva := range hits {
			orig, err := img.ReadBytesAtRVA(rva, 9)
			if err != nil {
				return err
			}
			out = append(out, PatchSpec{
				Name: names[i], ModuleName: "kernel.dll", ModuleBase: moduleBase, RVA: rva,
				ExpectedOrig: orig, PatchBytes: append([]byte(nil), refillPatch...),
			})
		}
		return nil
	}
	if err := resolveRefills(p1RVA, [2]string{"P1r:TB1_base::refill", "P1dr:TB1_drv::refill"}); err != nil {
		return nil, err
	}
	if err := resolveRefills(p2RVA, [2]string{"P2r:TB2_base::refill", "P2dr:TB2_drv::refill"}); err != nil {
		return nil, err
	}

	// 5. P3: apply_normal_user_speed_limit
	p3Fn, err := img.resolveUniqueFuncByString("apply_normal_user_speed_limit", true, true)
	if err != nil {
		return nil, err
	}
	p3Orig, err := img.ReadBytesAtRVA(p3Fn.Begin, 1)
	if err != nil {
		return nil, err
	}
	out = append(out, PatchSpec{
		Name: "P3:apply_normal_user_speed_limit", ModuleName: "kernel.dll", ModuleBase: moduleBase, RVA: p3Fn.Begin,
		ExpectedOrig: p3Orig, PatchBytes: []byte{0xC3},
	})

	// 6. P4: restore_normal_user_total_speed_limit
	p4Fn, err := img.resolveUniqueFuncByString("restore_normal_user_total_speed_limit", true, true)
	if err != nil {
		return nil, err
	}
	p4Orig, err := img.ReadBytesAtRVA(p4Fn.Begin, 1)
	if err != nil {
		return nil, err
	}
	out = append(out, PatchSpec{
		Name: "P4:restore_normal_user_total_sl", ModuleName: "kernel.dll", ModuleBase: moduleBase, RVA: p4Fn.Begin,
		ExpectedOrig: p4Orig, PatchBytes: []byte{0xC3},
	})

	// 7. P8a/P8b: get_download_token & get_download_token_v2
	tokenFns, err := img.resolveMultiFuncByString("get_download_token", true, true, 2)
	if err != nil {
		return nil, err
	}
	tokenNames := [2]string{"P8a:get_download_token", "P8b:get_download_token_v2"}
	tokenExpected := []byte{0x55, 0x41, 0x57}
	tokenPatch := []byte{0x89, 0xD0, 0xC3}
	for i, fn := range tokenFns {
		orig, err := img.ReadBytesAtRVA(fn.Begin, 3)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(orig, tokenExpected) {
			return nil, fmt.Errorf("%s @0x%08x 序言不匹配: % X", tokenNames[i], fn.Begin, orig)
		}
		out = append(out, PatchSpec{
			Name: tokenNames[i], ModuleName: "kernel.dll", ModuleBase: moduleBase, RVA: fn.Begin,
			ExpectedOrig: orig, PatchBytes: append([]byte(nil), tokenPatch...),
		})
	}

	// 8. Locate P9 (is_try_speedup) and its jump thunk (applied LAST among stealth sites, AFTER P10a..P10e + P1g_cdn/P1g_total)
	p9AOB := []byte{0x8A, 0x81, 0xF8, 0x01, 0x00, 0x00, 0xC3}
	p9Hits := img.FindAOBInText(p9AOB)
	if len(p9Hits) != 1 {
		return nil, fmt.Errorf("P9:is_try_speedup 匹配数=%d（期望 1）", len(p9Hits))
	}
	p9RVA := p9Hits[0]
	thunkRVA, err := img.findUniqueThunkTo(p9RVA)
	if err != nil {
		return nil, fmt.Errorf("定位 is_try_speedup thunk 失败: %w", err)
	}

	resolveTestAlJeAfterCall := func(name string, callRVA uint32) (PatchSpec, error) {
		after, err := img.ReadBytesAtRVA(callRVA+5, 8)
		if err != nil {
			return PatchSpec{}, err
		}
		if after[0] != 0x84 || after[1] != 0xC0 || after[2] != 0x0F || after[3] != 0x84 {
			return PatchSpec{}, fmt.Errorf("%s call @0x%08x 后并非 test al,al; je (% X)", name, callRVA, after)
		}
		jeRVA := callRVA + 7
		orig := append([]byte(nil), after[2:8]...)
		patch, err := buildNopJmpFromJE(orig)
		if err != nil {
			return PatchSpec{}, err
		}
		return PatchSpec{
			Name: name, ModuleName: "kernel.dll", ModuleBase: moduleBase, RVA: jeRVA,
			ExpectedOrig: orig, PatchBytes: patch,
		}, nil
	}

	// 9. P10a: suppress &sup=1 parameter
	supStrs := img.FindStringInRdata("&sup=1", true, true)
	supXrefs := img.FindLeaXrefsInText(supStrs)
	if len(supXrefs) != 1 {
		return nil, fmt.Errorf("P10a &sup=1 xref 数量=%d（期望 1）", len(supXrefs))
	}
	supWinStart := supXrefs[0].Func.Begin
	if supXrefs[0].LeaRVA > supXrefs[0].Func.Begin+64 {
		supWinStart = supXrefs[0].LeaRVA - 64
	}
	supCalls := img.FindCallsInFunc(FuncRange{Begin: supWinStart, End: supXrefs[0].LeaRVA}, thunkRVA)
	if len(supCalls) != 1 {
		return nil, fmt.Errorf("P10a &sup=1 前 call thunk 数量=%d（期望 1）", len(supCalls))
	}
	p10a, err := resolveTestAlJeAfterCall("P10a:suppress_sup1_param", supCalls[0])
	if err != nil {
		return nil, err
	}
	out = append(out, p10a)

	// 10. P10b & P10c: preserve normal user access path in get_locatedownload_url & get_method_download_url
	svipFns, err := img.resolveMultiFuncByString("svip user use svip access to speed up", true, true, 2)
	if err != nil {
		return nil, err
	}
	svipNames := [2]string{"P10b:keep_normal_locatedownload", "P10c:keep_normal_method_download"}
	for i, fn := range svipFns {
		calls := img.FindCallsInFunc(fn, thunkRVA)
		if len(calls) != 1 {
			return nil, fmt.Errorf("%s 内 call thunk 数量=%d（期望 1）", svipNames[i], len(calls))
		}
		spec, err := resolveTestAlJeAfterCall(svipNames[i], calls[0])
		if err != nil {
			return nil, err
		}
		out = append(out, spec)
	}

	// helper for P10d / P10e: replace single `call thunkRVA` (E8 rel32) with `xor eax, eax; nop*3`
	resolveZeroCallByString := func(name, needle string) (PatchSpec, error) {
		strRVAs := img.FindStringInRdata(needle, true, true)
		if len(strRVAs) == 0 {
			return PatchSpec{}, fmt.Errorf("%s 未找到字符串 %q", name, needle)
		}
		xrefs := img.FindLeaXrefsInText(strRVAs)
		seenFn := make(map[uint32]FuncRange)
		for _, x := range xrefs {
			seenFn[x.Func.Begin] = x.Func
		}
		var matchedCalls []uint32
		for _, fn := range seenFn {
			matchedCalls = append(matchedCalls, img.FindCallsInFunc(fn, thunkRVA)...)
		}
		sort.Slice(matchedCalls, func(i, j int) bool { return matchedCalls[i] < matchedCalls[j] })
		if len(matchedCalls) != 1 {
			return PatchSpec{}, fmt.Errorf("%s (%q) call thunk 数量=%d（期望 1）", name, needle, len(matchedCalls))
		}
		callRVA := matchedCalls[0]
		orig, err := img.ReadBytesAtRVA(callRVA, 5)
		if err != nil {
			return PatchSpec{}, err
		}
		if orig[0] != 0xE8 {
			return PatchSpec{}, fmt.Errorf("%s @0x%08x 首字节不是 E8 (% X)", name, callRVA, orig)
		}
		return PatchSpec{
			Name: name, ModuleName: "kernel.dll", ModuleBase: moduleBase, RVA: callRVA,
			ExpectedOrig: orig, PatchBytes: []byte{0x31, 0xC0, 0x90, 0x90, 0x90},
		}, nil
	}

	// 11. P10d: format_url_query (&cfg=p2p_switch_param)
	p10d, err := resolveZeroCallByString("P10d:keep_normal_p2p_cfg_query", "&cfg=p2p_switch_param")
	if err != nil {
		return nil, err
	}
	out = append(out, p10d)

	// 12. P10e: report_upload_common
	p10e, err := resolveZeroCallByString("P10e:keep_normal_upload_report", "report_upload_common")
	if err != nil {
		return nil, err
	}
	out = append(out, p10e)

	// 13. Locate TokenBucket1::get_rate ONLY as an anchor (never patch it directly due to MSVC ICF),
	// then resolve the dedicated, non-ICF Kernel::get_cdn_speed_limit & Kernel::get_total_speed_limit thunks.
	p1gLo := uint32(0)
	if p1RVA > 0x200 {
		p1gLo = p1RVA - 0x200
	}
	p1gAOB := []byte{0x8B, 0x41, 0x08, 0xC3, 0xCC, 0xCC}
	p1gHits := img.FindAOBInRange(p1gAOB, p1gLo, p1RVA)
	if len(p1gHits) != 1 {
		return nil, fmt.Errorf("TB1::get_rate 锚点匹配数=%d（期望 1）", len(p1gHits))
	}
	tb1GetRateRVA := p1gHits[0]

	cdnFn, err := img.resolveUniqueFuncByString("use_svip_download_strategy", true, true)
	if err != nil {
		return nil, fmt.Errorf("定位 cdn_speed_limit_dispatch 失败: %w", err)
	}
	p1gCdn, err := img.resolveKernelSpeedLimitThunk("P1g_cdn:Kernel::get_cdn_speed_limit", cdnFn, tb1GetRateRVA, nil)
	if err != nil {
		return nil, err
	}
	p1gCdn.ModuleBase = moduleBase
	out = append(out, p1gCdn)

	p1gTotal, err := img.resolveKernelSpeedLimitThunk("P1g_total:Kernel::get_total_speed_limit", tokenFns[0], tb1GetRateRVA, []byte{0x48, 0x83, 0xC1, 0x70})
	if err != nil {
		return nil, err
	}
	p1gTotal.ModuleBase = moduleBase
	out = append(out, p1gTotal)

	// 14. P9: is_try_speedup — MUST be appended strictly AFTER P10a..P10e and P1g_cdn/P1g_total
	out = append(out, PatchSpec{
		Name: "P9:is_try_speedup", ModuleName: "kernel.dll", ModuleBase: moduleBase, RVA: p9RVA,
		ExpectedOrig: append([]byte(nil), p9AOB...), PatchBytes: []byte{0xB0, 0x01, 0xC3},
	})

	// 15. P6: report_download_common
	p6Fn, err := img.resolveUniqueFuncByString("op=p2p@#type=download_common@#", true, false)
	if err != nil {
		return nil, err
	}
	p6Orig, err := img.ReadBytesAtRVA(p6Fn.Begin, 1)
	if err != nil {
		return nil, err
	}
	out = append(out, PatchSpec{
		Name: "P6:report_download_common", ModuleName: "kernel.dll", ModuleBase: moduleBase, RVA: p6Fn.Begin,
		ExpectedOrig: p6Orig, PatchBytes: []byte{0xC3},
	})

	// 16. P6b: report_download_qingluan
	p6bFn, err := img.resolveUniqueFuncByString("op=p2p@#type=download_common_qingluan@#", true, false)
	if err != nil {
		return nil, err
	}
	p6bOrig, err := img.ReadBytesAtRVA(p6bFn.Begin, 1)
	if err != nil {
		return nil, err
	}
	out = append(out, PatchSpec{
		Name: "P6b:report_download_qingluan", ModuleName: "kernel.dll", ModuleBase: moduleBase, RVA: p6bFn.Begin,
		ExpectedOrig: p6bOrig, PatchBytes: []byte{0xC3},
	})

	return out, nil
}

// ResolveMinosPatch resolves ClientRunningLogDevice::do_log_report in minosagent.dll.
func ResolveMinosPatch(img *PEImage, moduleBase uintptr) (PatchSpec, error) {
	if img == nil {
		return PatchSpec{}, errors.New("minos PEImage 为空")
	}
	fn, err := img.resolveUniqueFuncByString("ClientRunningLogDevice::do_log_report", true, false)
	if err != nil {
		return PatchSpec{}, err
	}
	orig, err := img.ReadBytesAtRVA(fn.Begin, 3)
	if err != nil {
		return PatchSpec{}, err
	}
	return PatchSpec{
		Name: "P7:minos_do_log_report", ModuleName: "minosagent.dll", ModuleBase: moduleBase, RVA: fn.Begin,
		ExpectedOrig: orig, PatchBytes: []byte{0x31, 0xC0, 0xC3},
	}, nil
}
