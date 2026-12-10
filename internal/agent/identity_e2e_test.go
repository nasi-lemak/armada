package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/server"
)

// TestCopiedIdentityIsCaught copies an enrolled agent's state to a second
// agent, as a cloned disk image would, and checks the server notices,
// blocks both, and after an admin clears it, only one copy keeps working.
func TestCopiedIdentityIsCaught(t *testing.T) {
	h := newHarness(t, func(c *server.Config) { c.DeviceCloneAction = server.CloneBlock })
	dirA := t.TempDir()
	a := newTestAgent(t, h, &Config{EnrollmentToken: h.token(), StateDir: dirA})
	if err := a.Enroll(context.Background()); err != nil {
		t.Fatal(err)
	}
	checkIn(t, a)
	checkIn(t, a)

	// Restarting is not copying: a new run raises the epoch.
	a = newTestAgent(t, h, &Config{StateDir: dirA})
	checkIn(t, a)
	if got := a.state.get().Epoch; got != 2 {
		t.Fatalf("epoch after a restart: %d", got)
	}

	// The clone starts from a copy of the state.
	dirB := t.TempDir()
	b, err := os.ReadFile(filepath.Join(dirA, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirB, "state.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	clone := newTestAgent(t, h, &Config{StateDir: dirB})
	id := clone.DeviceID()
	identity := func() *api.IdentityAlert {
		var det struct{ Identity *api.IdentityAlert }
		h.admin("GET", "/api/v1/devices/"+id, nil, &det)
		return det.Identity
	}
	var refused error
	for i := 0; i < 4 && refused == nil; i++ {
		checkIn(t, clone) // starts a later epoch, so it's always ahead
		refused = a.CheckIn(context.Background())
		a.Wait()
	}
	if !IsStatus(refused, 403) || !strings.Contains(refused.Error(), "identity is in question") {
		t.Fatalf("the original copy wasn't refused: %v", refused)
	}
	if al := identity(); al == nil || !strings.Contains(al.Reason, "went back in sequence") {
		t.Fatalf("identity: %+v", al)
	}
	if err := clone.CheckIn(context.Background()); !IsStatus(err, 403) {
		t.Fatalf("the clone wasn't refused: %v", err)
	}

	// The admin turns the original off and clears the alert; the clone gets
	// the new key, and the original's copy of the old key stops working.
	h.admin("POST", "/api/v1/devices/"+id+"/identity/clear", api.IdentityClearRequest{Reason: "original kiosk scrapped"}, nil)
	checkIn(t, clone) // receives the new key
	checkIn(t, clone) // uses it: the old key is retired
	if err := a.CheckIn(context.Background()); !IsStatus(err, 401) {
		t.Fatalf("the old copy still works after the key rotation: %v", err)
	}
	checkIn(t, clone)
	if al := identity(); al != nil {
		t.Fatalf("identity alert came back: %+v", al)
	}
}
