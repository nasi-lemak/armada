package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"os/exec"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/nasi-lemak/armada/internal/api"
)

func platformChecks() []builtinCheck {
	return []builtinCheck{
		{"storage", 10 * time.Minute, checkStorageScan},
		{"disk-space", time.Minute, checkDiskSpaceWindows},
		{"windows", 15 * time.Minute, func(ctx context.Context, cfg *HealthConfig) []api.CheckResult {
			return windowsChecks(ctx, cfg, time.Now(), runPowerShell)
		}},
	}
}

// runPowerShell runs a script with Windows PowerShell (always installed),
// passed encoded so no quoting or multi-line stdin quirks apply.
func runPowerShell(ctx context.Context, script string) ([]byte, error) {
	u := utf16.Encode([]rune(script))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-EncodedCommand", base64.StdEncoding.EncodeToString(b))
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	// After a timeout, don't wait on output pipes a stray child process
	// still holds.
	cmd.WaitDelay = 5 * time.Second
	var out bytes.Buffer
	errb := &lockedBuffer{}
	cmd.Stdout, cmd.Stderr = &out, errb
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			// stderr says how far the probe got.
			return nil, fmt.Errorf("%v: %s", err, bytes.TrimSpace(errb.Bytes()))
		}
		return out.Bytes(), nil
	case <-ctx.Done():
	}
	// Killing it should end Wait within WaitDelay; if Windows won't let
	// the process go, say how far it got rather than hang the health round.
	select {
	case err := <-done:
		return nil, fmt.Errorf("timed out (%v): %s", err, bytes.TrimSpace(errb.Bytes()))
	case <-time.After(15 * time.Second):
		return nil, fmt.Errorf("timed out, and PowerShell (pid %d) didn't exit when stopped: %s", cmd.Process.Pid, bytes.TrimSpace(errb.Bytes()))
	}
}

// lockedBuffer is a bytes.Buffer safe to read while a process writes it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) Bytes() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]byte(nil), l.b.Bytes()...)
}

var (
	kernel32            = syscall.NewLazyDLL("kernel32.dll")
	procGetDriveType    = kernel32.NewProc("GetDriveTypeW")
	procGetDiskFreeSpEx = kernel32.NewProc("GetDiskFreeSpaceExW")
)

const driveFixed = 3

// checkDiskSpaceWindows reports every fixed drive (C:\, D:\…).
func checkDiskSpaceWindows(ctx context.Context, cfg *HealthConfig) []api.CheckResult {
	var out []api.CheckResult
	for l := 'C'; l <= 'Z'; l++ {
		root := string(l) + `:\`
		p, err := syscall.UTF16PtrFromString(root)
		if err != nil {
			continue
		}
		if t, _, _ := procGetDriveType.Call(uintptr(unsafe.Pointer(p))); t != driveFixed {
			continue
		}
		var avail, total, free uint64
		ok, _, _ := procGetDiskFreeSpEx.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&avail)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&free)))
		if ok == 0 || total == 0 {
			continue
		}
		out = append(out, diskSpaceResult(cfg, root, total, avail))
	}
	return out
}
