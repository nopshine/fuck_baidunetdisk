//go:build windows && amd64

package mempatch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// Options configures pure-memory probing and patching.
type Options struct {
	Duration   time.Duration
	ProbeOnly  bool
	NoMinos    bool
	AutoLaunch bool
	ClientExe  string
	Logf       func(string, ...any)
}

// Supported reports whether the current platform/arch supports pure-memory patching.
func Supported() bool { return true }

var (
	modKernel32                  = syscall.NewLazyDLL("kernel32.dll")
	procCreateToolhelp32Snapshot = modKernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW          = modKernel32.NewProc("Process32FirstW")
	procProcess32NextW           = modKernel32.NewProc("Process32NextW")
	procModule32FirstW           = modKernel32.NewProc("Module32FirstW")
	procModule32NextW            = modKernel32.NewProc("Module32NextW")
	procThread32First            = modKernel32.NewProc("Thread32First")
	procThread32Next             = modKernel32.NewProc("Thread32Next")
	procOpenProcess              = modKernel32.NewProc("OpenProcess")
	procOpenThread               = modKernel32.NewProc("OpenThread")
	procSuspendThread            = modKernel32.NewProc("SuspendThread")
	procResumeThread             = modKernel32.NewProc("ResumeThread")
	procReadProcessMemory        = modKernel32.NewProc("ReadProcessMemory")
	procWriteProcessMemory       = modKernel32.NewProc("WriteProcessMemory")
	procVirtualProtectEx         = modKernel32.NewProc("VirtualProtectEx")
	procFlushInstructionCache    = modKernel32.NewProc("FlushInstructionCache")
	procWaitForSingleObject      = modKernel32.NewProc("WaitForSingleObject")
	procCloseHandle              = modKernel32.NewProc("CloseHandle")
)

const (
	th32csSnapProcess  = 0x00000002
	th32csSnapThread   = 0x00000004
	th32csSnapModule   = 0x00000008
	th32csSnapModule32 = 0x00000010

	processVMOperation = 0x0008
	processVMRead      = 0x0010
	processVMWrite     = 0x0020
	processQueryInfo   = 0x0400
	synchronize        = 0x00100000
	// Explicitly omit PROCESS_CREATE_THREAD: Mode-B5 never spawns remote threads.
	processPatchAccess = processVMOperation | processVMRead | processVMWrite | processQueryInfo | synchronize
	processReadAccess  = processVMRead | processQueryInfo | synchronize

	threadSuspendResume = 0x0002
	pageExecuteRW       = 0x40
	waitObject0         = 0x00000000
	waitTimeout         = 0x00000102
	errorBadLength      = syscall.Errno(24)
	invalidHandleValue  = ^uintptr(0)
)

type processEntry32W struct {
	Size              uint32
	Usage             uint32
	ProcessID         uint32
	DefaultHeapID     uintptr
	ModuleID          uint32
	Threads           uint32
	ParentProcessID   uint32
	PriClassBase      int32
	Flags             uint32
	ExeFile           [260]uint16
}

type moduleEntry32W struct {
	Size         uint32
	ModuleID     uint32
	ProcessID    uint32
	GlblcntUsage uint32
	ProccntUsage uint32
	ModBaseAddr  uintptr
	ModBaseSize  uint32
	HModule      uintptr
	SzModule     [256]uint16
	SzExePath    [260]uint16
}

type threadEntry32 struct {
	Size           uint32
	Usage          uint32
	ThreadID       uint32
	OwnerProcessID uint32
	BasePri        int32
	DeltaPri       int32
	Flags          uint32
}

type moduleLocation struct {
	Base uintptr
	Size uint32
	Path string
}

type discoveredMod struct {
	PID      uint32
	ProcName string
	IsKernel bool
	Mod      moduleLocation
}

type targetProcess struct {
	PID      uint32
	ProcName string
	IsKernel bool
	Handle   uintptr
	Patches  []PatchSpec
	Exited   bool
}

func findProcessesByName(targetName string) []uint32 {
	snap, _, _ := procCreateToolhelp32Snapshot.Call(th32csSnapProcess, 0)
	if snap == 0 || snap == invalidHandleValue {
		return nil
	}
	defer procCloseHandle.Call(snap)

	var pe processEntry32W
	pe.Size = uint32(unsafe.Sizeof(pe))
	ret, _, _ := procProcess32FirstW.Call(snap, uintptr(unsafe.Pointer(&pe)))
	var pids []uint32
	for ret != 0 {
		name := syscall.UTF16ToString(pe.ExeFile[:])
		if strings.EqualFold(name, targetName) {
			pids = append(pids, pe.ProcessID)
		}
		ret, _, _ = procProcess32NextW.Call(snap, uintptr(unsafe.Pointer(&pe)))
	}
	return pids
}

func findModuleInPID(pid uint32, modName string) (moduleLocation, bool) {
	for attempt := 0; attempt < 5; attempt++ {
		snap, _, callErr := procCreateToolhelp32Snapshot.Call(th32csSnapModule|th32csSnapModule32, uintptr(pid))
		if snap == 0 || snap == invalidHandleValue {
			if callErr == errorBadLength {
				time.Sleep(20 * time.Millisecond)
				continue
			}
			return moduleLocation{}, false
		}
		var me moduleEntry32W
		me.Size = uint32(unsafe.Sizeof(me))
		ret, _, _ := procModule32FirstW.Call(snap, uintptr(unsafe.Pointer(&me)))
		for ret != 0 {
			name := syscall.UTF16ToString(me.SzModule[:])
			if strings.EqualFold(name, modName) {
				loc := moduleLocation{
					Base: me.ModBaseAddr,
					Size: me.ModBaseSize,
					Path: syscall.UTF16ToString(me.SzExePath[:]),
				}
				procCloseHandle.Call(snap)
				return loc, true
			}
			ret, _, _ = procModule32NextW.Call(snap, uintptr(unsafe.Pointer(&me)))
		}
		procCloseHandle.Call(snap)
		return moduleLocation{}, false
	}
	return moduleLocation{}, false
}

func readRemote(hProc, va uintptr, size int) ([]byte, error) {
	if size == 0 {
		return nil, nil
	}
	buf := make([]byte, size)
	var got uintptr
	ret, _, callErr := procReadProcessMemory.Call(
		hProc,
		va,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(size),
		uintptr(unsafe.Pointer(&got)),
	)
	if ret == 0 || int(got) != size {
		return nil, fmt.Errorf("ReadProcessMemory(0x%x, len=%d) 失败 (got=%d): %w", va, size, got, callErr)
	}
	return buf, nil
}

func writeRemote(hProc, va uintptr, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	var oldProt uint32
	ret, _, callErr := procVirtualProtectEx.Call(
		hProc,
		va,
		uintptr(len(data)),
		pageExecuteRW,
		uintptr(unsafe.Pointer(&oldProt)),
	)
	if ret == 0 {
		return fmt.Errorf("VirtualProtectEx(RWX, 0x%x) 失败: %w", va, callErr)
	}

	var written uintptr
	wRet, _, wErr := procWriteProcessMemory.Call(
		hProc,
		va,
		uintptr(unsafe.Pointer(&data[0])),
		uintptr(len(data)),
		uintptr(unsafe.Pointer(&written)),
	)

	var dummy uint32
	procVirtualProtectEx.Call(
		hProc,
		va,
		uintptr(len(data)),
		uintptr(oldProt),
		uintptr(unsafe.Pointer(&dummy)),
	)
	procFlushInstructionCache.Call(hProc, va, uintptr(len(data)))

	if wRet == 0 || int(written) != len(data) {
		return fmt.Errorf("WriteProcessMemory(0x%x, len=%d) 失败 (written=%d): %w", va, len(data), written, wErr)
	}
	return nil
}

func suspendProcessThreads(pid uint32) func() {
	snap, _, _ := procCreateToolhelp32Snapshot.Call(th32csSnapThread, 0)
	if snap == 0 || snap == invalidHandleValue {
		return func() {}
	}
	defer procCloseHandle.Call(snap)

	var handles []uintptr
	var te threadEntry32
	te.Size = uint32(unsafe.Sizeof(te))
	ret, _, _ := procThread32First.Call(snap, uintptr(unsafe.Pointer(&te)))
	for ret != 0 {
		if te.OwnerProcessID == pid {
			ht, _, _ := procOpenThread.Call(threadSuspendResume, 0, uintptr(te.ThreadID))
			if ht != 0 {
				sr, _, _ := procSuspendThread.Call(ht)
				if uint32(sr) != ^uint32(0) {
					handles = append(handles, ht)
				} else {
					procCloseHandle.Call(ht)
				}
			}
		}
		ret, _, _ = procThread32Next.Call(snap, uintptr(unsafe.Pointer(&te)))
	}

	return func() {
		for _, ht := range handles {
			procResumeThread.Call(ht)
			procCloseHandle.Call(ht)
		}
	}
}

func formatBytesHex(b []byte) string {
	var sb strings.Builder
	for i, v := range b {
		if i > 0 {
			sb.WriteByte(' ')
		}
		fmt.Fprintf(&sb, "%02X", v)
	}
	return sb.String()
}

func discoverCurrentMods(noMinos bool) (kernelHosts, mainMinos, uniteMinos []discoveredMod) {
	for _, pid := range findProcessesByName("baidunetdiskhost.exe") {
		if km, ok := findModuleInPID(pid, "kernel.dll"); ok {
			kernelHosts = append(kernelHosts, discoveredMod{
				PID: pid, ProcName: "baidunetdiskhost.exe", IsKernel: true, Mod: km,
			})
		}
	}
	if !noMinos {
		for _, pid := range findProcessesByName("BaiduNetdisk.exe") {
			if mm, ok := findModuleInPID(pid, "minosagent.dll"); ok {
				mainMinos = append(mainMinos, discoveredMod{
					PID: pid, ProcName: "BaiduNetdisk.exe", IsKernel: false, Mod: mm,
				})
			}
		}
		for _, pid := range findProcessesByName("BaiduNetdiskUnite.exe") {
			if mm, ok := findModuleInPID(pid, "minosagent.dll"); ok {
				uniteMinos = append(uniteMinos, discoveredMod{
					PID: pid, ProcName: "BaiduNetdiskUnite.exe", IsKernel: false, Mod: mm,
				})
			}
		}
	}
	return kernelHosts, mainMinos, uniteMinos
}

func openAndVerifyTarget(d discoveredMod, access uint32, peCache map[string]*PEImage, logf func(string, ...any), verbose bool) (*targetProcess, error) {
	key := strings.ToLower(d.Mod.Path)
	img, ok := peCache[key]
	if !ok {
		loaded, err := LoadPE(d.Mod.Path)
		if err != nil {
			return nil, err
		}
		peCache[key] = loaded
		img = loaded
	}

	var patches []PatchSpec
	if d.IsKernel {
		resolved, err := ResolveKernelPatches(img, d.Mod.Base)
		if err != nil {
			return nil, fmt.Errorf("解析 %s 补丁失败: %w", d.Mod.Path, err)
		}
		patches = resolved
	} else {
		p, err := ResolveMinosPatch(img, d.Mod.Base)
		if err != nil {
			return nil, fmt.Errorf("解析 %s 补丁失败: %w", d.Mod.Path, err)
		}
		patches = []PatchSpec{p}
	}

	h, _, callErr := procOpenProcess.Call(uintptr(access), 0, uintptr(d.PID))
	if h == 0 {
		return nil, fmt.Errorf("OpenProcess(pid=%d, %s) 失败: %w", d.PID, d.ProcName, callErr)
	}

	tp := &targetProcess{
		PID:      d.PID,
		ProcName: d.ProcName,
		IsKernel: d.IsKernel,
		Handle:   h,
		Patches:  patches,
	}

	if verbose {
		logf("[OPEN] pid=%-6d %-22s (%d sites, mod=%s base=0x%x)", d.PID, d.ProcName, len(patches), filepath.Base(d.Mod.Path), d.Mod.Base)
	}

	for _, p := range tp.Patches {
		live, err := readRemote(tp.Handle, p.RemoteVA(), len(p.ExpectedOrig))
		if err != nil {
			procCloseHandle.Call(tp.Handle)
			return nil, fmt.Errorf("pid=%d %s 读取失败: %w", tp.PID, p.Name, err)
		}
		match := bytes.Equal(live, p.ExpectedOrig)
		if verbose {
			status := "OK"
			if !match {
				status = "MISMATCH"
			}
			logf("  %-32s %-14s RVA=0x%08x VA=0x%x match=%s orig=[%s]",
				p.Name, p.ModuleName, p.RVA, p.RemoteVA(), status, formatBytesHex(live))
		}
		if !match {
			procCloseHandle.Call(tp.Handle)
			return nil, fmt.Errorf("pid=%d %s 字节校验不匹配: 实测 [%s] 期望 [%s]",
				tp.PID, p.Name, formatBytesHex(live), formatBytesHex(p.ExpectedOrig))
		}
	}

	return tp, nil
}

func applyTargetPatches(t *targetProcess, logf func(string, ...any)) error {
	var applied []PatchSpec
	var applyErr error

	// Zero logging inside suspended critical section to avoid blocking any pipe/console lock.
	func() {
		resume := suspendProcessThreads(t.PID)
		defer resume()
		for i := range t.Patches {
			p := &t.Patches[i]
			if err := writeRemote(t.Handle, p.RemoteVA(), p.PatchBytes); err != nil {
				applyErr = err
				return
			}
			p.Applied = true
			applied = append(applied, *p)
		}
	}()

	for _, p := range applied {
		logf("[PATCH]   pid=%-6d %-32s @0x%x -> [%s]",
			t.PID, p.Name, p.RemoteVA(), formatBytesHex(p.PatchBytes))
	}
	return applyErr
}

func restoreTargetPatches(t *targetProcess, logf func(string, ...any)) error {
	if t.Handle == 0 {
		return nil
	}
	anyApplied := false
	for i := range t.Patches {
		if t.Patches[i].Applied {
			anyApplied = true
			break
		}
	}
	if !anyApplied {
		return nil
	}
	ret, _, _ := procWaitForSingleObject.Call(t.Handle, 0)
	if uint32(ret) != waitTimeout {
		t.Exited = true
		logf("[INFO] pid=%d (%s) 已退出，跳过内存还原", t.PID, t.ProcName)
		return nil
	}

	type restoreRec struct {
		name string
		va   uintptr
		err  error
	}
	var recs []restoreRec
	var firstErr error

	func() {
		resume := suspendProcessThreads(t.PID)
		defer resume()
		for i := len(t.Patches) - 1; i >= 0; i-- {
			p := &t.Patches[i]
			if !p.Applied {
				continue
			}
			if err := writeRemote(t.Handle, p.RemoteVA(), p.ExpectedOrig); err != nil {
				recs = append(recs, restoreRec{name: p.Name, va: p.RemoteVA(), err: err})
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			verify, err := readRemote(t.Handle, p.RemoteVA(), len(p.ExpectedOrig))
			if err != nil {
				recs = append(recs, restoreRec{name: p.Name, va: p.RemoteVA(), err: err})
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			if !bytes.Equal(verify, p.ExpectedOrig) {
				merr := fmt.Errorf("还原校验不一致: [%s]", formatBytesHex(verify))
				recs = append(recs, restoreRec{name: p.Name, va: p.RemoteVA(), err: merr})
				if firstErr == nil {
					firstErr = merr
				}
				continue
			}
			p.Applied = false
			recs = append(recs, restoreRec{name: p.Name, va: p.RemoteVA()})
		}
	}()

	for _, r := range recs {
		if r.err != nil {
			logf("[ERR]     restore pid=%-6d %-32s @0x%x: %v", t.PID, r.name, r.va, r.err)
		} else {
			logf("[RESTORE] pid=%-6d %-32s @0x%x OK", t.PID, r.name, r.va)
		}
	}
	return firstErr
}

func closeTarget(t *targetProcess) {
	if t.Handle != 0 {
		procCloseHandle.Call(t.Handle)
		t.Handle = 0
	}
}

// Probe verifies target processes, dynamic PE resolution, and live original bytes without writing memory.
func Probe(opts Options) error {
	opts.ProbeOnly = true
	return Run(context.Background(), opts)
}

// Run discovers Baidu Netdisk processes, verifies original bytes, applies Route-B Mode-B5 stealth patches,
// monitors worker spawns, and cleanly restores every byte on exit or cancellation.
func Run(ctx context.Context, opts Options) error {
	logf := opts.Logf
	if logf == nil {
		logf = func(format string, args ...any) {
			fmt.Printf(format+"\n", args...)
		}
	}

	existingMain := findProcessesByName("BaiduNetdisk.exe")
	launched := false
	if len(existingMain) == 0 && !opts.ProbeOnly && opts.AutoLaunch && opts.ClientExe != "" {
		cmd := exec.Command(opts.ClientExe)
		cmd.Dir = filepath.Dir(opts.ClientExe)
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("启动百度网盘客户端失败: %w", err)
		}
		launched = true
		logf("[LAUNCH] 已启动 %s (pid=%d)", opts.ClientExe, cmd.Process.Pid)
		_ = cmd.Process.Release()
	}

	extraUniteWait := 300 * time.Millisecond
	if launched {
		extraUniteWait = 2500 * time.Millisecond
	}

	var kernelHosts, mainMinos, uniteMinos []discoveredMod
	discoverDeadline := time.Now().Add(20 * time.Second)
	var primaryFoundAt time.Time
	for time.Now().Before(discoverDeadline) {
		if err := ctx.Err(); err != nil {
			return err
		}
		kernelHosts, mainMinos, uniteMinos = discoverCurrentMods(opts.NoMinos)
		primaryReady := len(kernelHosts) > 0 && (opts.NoMinos || len(mainMinos) > 0)
		if primaryReady {
			if primaryFoundAt.IsZero() {
				primaryFoundAt = time.Now()
			}
			if opts.NoMinos || len(uniteMinos) > 0 || time.Since(primaryFoundAt) >= extraUniteWait {
				break
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}

	if len(kernelHosts) == 0 {
		return errors.New("未找到加载 kernel.dll 的 baidunetdiskhost.exe（请确认百度网盘客户端已启动，或使用 -launch）")
	}
	if !opts.NoMinos && len(mainMinos) == 0 {
		return errors.New("未找到加载 minosagent.dll 的 BaiduNetdisk.exe")
	}

	peCache := make(map[string]*PEImage)
	var targets []*targetProcess
	trackedPIDs := make(map[uint32]bool)

	access := uint32(processPatchAccess)
	if opts.ProbeOnly {
		access = uint32(processReadAccess)
	}

	defer func() {
		for i := len(targets) - 1; i >= 0; i-- {
			closeTarget(targets[i])
		}
	}()

	var allDisc []discoveredMod
	allDisc = append(allDisc, kernelHosts...)
	allDisc = append(allDisc, mainMinos...)
	allDisc = append(allDisc, uniteMinos...)

	for _, d := range allDisc {
		tp, err := openAndVerifyTarget(d, access, peCache, logf, true)
		if err != nil {
			return err
		}
		targets = append(targets, tp)
		trackedPIDs[d.PID] = true
	}

	if opts.ProbeOnly {
		logf("[PROBE] SUCCESS: 全部 %d 个进程内存字节校验通过（零写入）。", len(targets))
		return nil
	}

	var restoreErr error
	defer func() {
		var anyErr error
		for i := len(targets) - 1; i >= 0; i-- {
			if err := restoreTargetPatches(targets[i], logf); err != nil && anyErr == nil {
				anyErr = err
			}
		}
		restoreErr = anyErr
	}()

	for _, tp := range targets {
		if err := applyTargetPatches(tp, logf); err != nil {
			return fmt.Errorf("写入内存补丁失败: %w", err)
		}
	}

	logf("纯内存隐身模式（Mode-B5）已生效：共注入 %d 个进程，零证书、零代理、零伪造网盘请求。", len(targets))
	if opts.Duration > 0 {
		logf("将在 %s 后自动无痕还原并退出（按 Ctrl+C 可提前安全还原退出）。", opts.Duration)
	} else {
		logf("持续守护运行中（按 Ctrl+C 或关闭窗口自动无痕还原并退出）。")
	}

	var deadline time.Time
	if opts.Duration > 0 {
		deadline = time.Now().Add(opts.Duration)
	}
	ticks := 0
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		if opts.Duration > 0 && !time.Now().Before(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			goto done
		case <-ticker.C:
			ticks++
			kernelAlive := 0
			for _, tp := range targets {
				if tp.Exited || tp.Handle == 0 {
					continue
				}
				ret, _, _ := procWaitForSingleObject.Call(tp.Handle, 0)
				if uint32(ret) == waitObject0 {
					tp.Exited = true
					closeTarget(tp)
					logf("[INFO] pid=%d (%s) 已退出", tp.PID, tp.ProcName)
				} else if tp.IsKernel {
					kernelAlive++
				}
			}

			// Every 2 seconds, attach newly spawned workers (e.g. BaiduNetdiskUnite or restarted host).
			if ticks%4 == 0 {
				kh, mm, um := discoverCurrentMods(opts.NoMinos)
				var fresh []discoveredMod
				fresh = append(fresh, kh...)
				fresh = append(fresh, mm...)
				fresh = append(fresh, um...)
				for _, d := range fresh {
					if trackedPIDs[d.PID] {
						continue
					}
					tp, err := openAndVerifyTarget(d, access, peCache, logf, false)
					if err != nil {
						logf("[WARN] 动态附加新进程 pid=%d (%s) 跳过: %v", d.PID, d.ProcName, err)
						trackedPIDs[d.PID] = true
						continue
					}
					if err := applyTargetPatches(tp, logf); err != nil {
						logf("[WARN] 新进程 pid=%d 注入失败，已跳过: %v", d.PID, err)
						_ = restoreTargetPatches(tp, logf)
						closeTarget(tp)
						trackedPIDs[d.PID] = true
						continue
					}
					targets = append(targets, tp)
					trackedPIDs[d.PID] = true
					if tp.IsKernel {
						kernelAlive++
					}
				}
			}

			if kernelAlive == 0 {
				logf("[INFO] 所有下载内核进程已退出，准备清理并退出。")
				goto done
			}
		}
	}

done:
	// Explicitly run restore before returning so callers see any restore error immediately.
	var rerr error
	for i := len(targets) - 1; i >= 0; i-- {
		if err := restoreTargetPatches(targets[i], logf); err != nil && rerr == nil {
			rerr = err
		}
	}
	if rerr != nil {
		return rerr
	}
	return restoreErr
}
