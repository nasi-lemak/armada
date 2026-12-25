package agent

import (
	"context"
	"strings"
	"testing"
	"time"
)

// TestWindowsChecksLive runs the real probe through PowerShell. It only
// reads (BitLocker, Defender and certificate status, the System log), so it
// runs wherever the tests run on Windows; the Platforms workflow runs it on
// a hosted Windows VM.
func TestWindowsChecksLive(t *testing.T) {
	start := time.Now()
	raw, err := runPowerShell(context.Background(), windowsProbeScript)
	t.Logf("raw probe (%s, err %v): %.4000s", time.Since(start).Round(time.Millisecond), err, raw)
	start = time.Now()
	res := windowsChecks(context.Background(), &HealthConfig{}, time.Now(), runPowerShell)
	t.Logf("probe took %s", time.Since(start).Round(time.Millisecond))
	m := byName(t, res)
	for _, r := range res {
		t.Logf("%-32s %-8s %s %v", r.Name, r.Status, r.Message, r.Details)
	}
	if r, ok := m["windows"]; ok {
		t.Fatalf("the probe failed: %s", r.Message)
	}
	for _, n := range []string{"defender", "eventlog disk", "eventlog shutdown", "eventlog crash", "eventlog hardware", certStoreName} {
		if _, ok := m[n]; !ok {
			t.Errorf("no %q check", n)
		}
	}
	bl := false
	for n := range m {
		bl = bl || strings.HasPrefix(n, "bitlocker")
	}
	if !bl {
		t.Error("no BitLocker check")
	}
}
