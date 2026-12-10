package server

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/eventchain"
	"github.com/nasi-lemak/armada/internal/store"
)

func TestActivityLogCheckpoints(t *testing.T) {
	dir := t.TempDir()
	s, ts := setupWith(t, func(c *Config) { c.CheckpointDir = dir })
	ctx := t.Context()
	var before []api.Event // the server records some at start
	call(t, ts, admin, "GET", "/api/v1/events", nil, &before)
	base := int64(len(before))
	for _, m := range []string{"a", "b", "c"} {
		s.event(ctx, "test.happened", "", "", m)
	}
	type made struct {
		Created    bool                 `json:"created"`
		Checkpoint *api.EventCheckpoint `json:"checkpoint"`
	}
	var m made
	m = made{}
	if code := call(t, ts, admin, "POST", "/api/v1/events/checkpoints", nil, &m); code != 201 || !m.Created || m.Checkpoint.Seq != 1 || m.Checkpoint.Events != base+3 || m.Checkpoint.HeadID != base+3 {
		t.Fatalf("first checkpoint: %d %+v", code, *m.Checkpoint)
	}
	cp1 := *m.Checkpoint
	var list api.EventCheckpoints
	call(t, ts, admin, "GET", "/api/v1/events/checkpoints", nil, &list)
	pub, err := eventchain.ParsePublicKey(list.PublicKey)
	if err != nil || len(list.Checkpoints) != 1 || list.Checkpoints[0] != cp1 || list.KeyID != cp1.KeyID {
		t.Fatalf("list: %v %+v", err, list)
	}
	if err := cp1.Verify(pub); err != nil {
		t.Fatal(err)
	}
	// The key comes from the signing key: the same after a restart.
	if !pub.Equal(eventchain.DeriveKey(s.signKey.Seed()).Public().(ed25519.PublicKey)) || pub.Equal(s.pubKey) {
		t.Error("audit key isn't derived from (and different from) the signing key")
	}
	// The checkpoint is an event (webhooks and syslog carry it off) ...
	var evs []api.Event
	call(t, ts, admin, "GET", "/api/v1/events?type="+store.CheckpointEventType, nil, &evs)
	if len(evs) != 1 || !strings.Contains(evs[0].Message, fmt.Sprintf("Checkpoint 1 signed: events up to #%d", base+3)) {
		t.Fatalf("checkpoint event: %+v", evs)
	}
	// ... which alone doesn't call for another checkpoint.
	m = made{}
	if code := call(t, ts, admin, "POST", "/api/v1/events/checkpoints", nil, &m); code != 200 || m.Created || m.Checkpoint.Seq != 1 {
		t.Fatalf("nothing new: %d %+v", code, m)
	}
	// It's in the export file.
	exported := func() []eventchain.Checkpoint {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, checkpointFile))
		if err != nil {
			t.Fatal(err)
		}
		var out []eventchain.Checkpoint
		for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			var c eventchain.Checkpoint
			if err := json.Unmarshal([]byte(line), &c); err != nil {
				t.Fatal(err)
			}
			out = append(out, c)
		}
		return out
	}
	if got := exported(); len(got) != 1 || got[0] != cp1 {
		t.Fatalf("exported %+v", got)
	}

	s.event(ctx, "test.happened", "", "", "d")
	m = made{}
	call(t, ts, admin, "POST", "/api/v1/events/checkpoints", nil, &m)
	if !m.Created || m.Checkpoint.Seq != 2 || m.Checkpoint.Prev != cp1.Hash || m.Checkpoint.HeadID <= cp1.HeadID {
		t.Fatalf("second checkpoint: %+v", m)
	}
	cp2 := *m.Checkpoint
	if got := exported(); len(got) != 2 || got[1] != cp2 {
		t.Fatalf("exported %+v", got)
	}
	integrity := func() (st api.EventChainStatus) {
		t.Helper()
		call(t, ts, admin, "POST", "/api/v1/events/integrity", nil, &st)
		return st
	}
	var st api.EventChainStatus
	if st = integrity(); !st.Intact || st.Checkpoints != 2 || st.CheckpointsMatched != 2 || st.LastCheckpoint == nil || *st.LastCheckpoint != cp2 || len(st.Warnings) != 0 {
		t.Fatalf("integrity with checkpoints: %+v", st)
	}

	// The chain page an outside verifier reads.
	var page api.EventChain
	call(t, ts, admin, "GET", fmt.Sprintf("/api/v1/events/chain?after=%d&limit=2", base+2), nil, &page)
	if page.StartsAfterID != 0 || len(page.Events) != 2 || page.Events[0].ID != base+3 || page.Events[0].Hash != cp1.HeadHash {
		t.Fatalf("chain page: %+v", page)
	}

	// Retention removes old events; the next checkpoint attests the new
	// start, so the server's own check has nothing to warn about.
	clock := time.Now().Add(time.Hour)
	s.now = func() time.Time { return clock }
	if pruned, err := s.store.PruneEvents(ctx, clock.Add(-time.Minute)); err != nil || !pruned {
		t.Fatalf("prune: %v %v", pruned, err)
	}
	st = integrity()
	if !st.Intact || len(st.Warnings) != 1 || !strings.Contains(st.Warnings[0], "removed after the newest checkpoint") {
		t.Fatalf("pruned, not yet attested: %+v", st)
	}
	m = made{}
	if code := call(t, ts, admin, "POST", "/api/v1/events/checkpoints", nil, &m); code != 201 || m.Checkpoint.StartsAfterID == 0 {
		t.Fatalf("checkpoint after pruning: %d %+v", code, m)
	}
	st = integrity()
	if !st.Intact || len(st.Warnings) != 0 || st.CheckpointsMatched != 1 {
		t.Fatalf("pruned and attested: %+v", st)
	}

	// Events removed from the end: the chain alone can't tell, the
	// checkpoints can, and no checkpoint is signed over it.
	s.event(ctx, "test.happened", "", "", "e")
	m = made{}
	call(t, ts, admin, "POST", "/api/v1/events/checkpoints", nil, &m)
	last := *m.Checkpoint
	if _, err := s.store.DB().Exec(`DELETE FROM events WHERE id >= ?`, last.HeadID); err != nil {
		t.Fatal(err)
	}
	st = integrity()
	if st.Intact || !strings.Contains(st.Problem, "removed from the end") {
		t.Fatalf("truncation not found: %+v", st)
	}
	if code := call(t, ts, admin, "POST", "/api/v1/events/checkpoints", nil, nil); code != 409 {
		t.Fatalf("checkpoint over a broken chain: %d", code)
	}
	if _, err := s.makeCheckpoint(ctx); err == nil || !strings.Contains(err.Error(), "is missing") {
		t.Fatalf("checkpoint over a broken chain: %v", err)
	}

	// Operators can't read or make checkpoints.
	call(t, ts, admin, "POST", "/api/v1/users", api.CreateUserRequest{Email: "ops@vendor.com", Role: api.RoleOperator, Password: "operator-password"}, nil)
	var login api.LoginResponse
	call(t, ts, "", "POST", "/api/v1/auth/login", api.LoginRequest{Email: "ops@vendor.com", Password: "operator-password"}, &login)
	for _, r := range [][2]string{{"GET", "/api/v1/events/checkpoints"}, {"POST", "/api/v1/events/checkpoints"}, {"GET", "/api/v1/events/chain"}} {
		if code := call(t, ts, login.Token, r[0], r[1], nil, nil); code != 403 {
			t.Errorf("operator %s %s: %d", r[0], r[1], code)
		}
	}
}

// TestCheckpointExportRefusesFork: after a restore from an older backup the
// export file holds checkpoints the server doesn't; appending would fork it.
func TestCheckpointExportRefusesFork(t *testing.T) {
	dir := t.TempDir()
	s, ts := setupWith(t, func(c *Config) { c.CheckpointDir = dir })
	ctx := t.Context()
	s.event(ctx, "test.happened", "", "", "a")
	if _, err := s.makeCheckpoint(ctx); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, checkpointFile)
	before, _ := os.ReadFile(path)
	// The file holds a checkpoint 2 the database lost.
	lost := eventchain.Checkpoint{Seq: 2, Time: time.Now(), HeadID: 9, HeadHash: strings.Repeat("b", 64)}
	lost.Sign(s.auditKey)
	b, _ := json.Marshal(lost)
	os.WriteFile(path, append(before, append(b, '\n')...), 0o644)
	s.checkpoints.exported = -1 // as after a restart

	s.event(ctx, "test.happened", "", "", "b")
	if _, err := s.makeCheckpoint(ctx); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path)
	if string(after) != string(before)+string(b)+"\n" {
		t.Error("the server appended to a file that continues another history")
	}
	err := s.checkpointExportError()
	if err == nil || !strings.Contains(err.Error(), "which this server doesn't have") {
		t.Fatalf("export error: %v", err)
	}
	var rep api.SetupReport
	call(t, ts, admin, "GET", "/api/v1/setup-check", nil, &rep)
	for _, c := range rep.Checks {
		if c.ID == "audit-copy" && (c.Status != api.SetupWarn || !strings.Contains(c.Detail, "can't be written")) {
			t.Errorf("setup check: %+v", c)
		}
	}
	if _, body := getMetrics(t, ts.URL, admin); !strings.Contains(body, "armada_activity_log_checkpoint_export_ok 0\n") {
		t.Error("metrics don't show the failed export")
	}
	// Moving the file aside starts a new one.
	os.Rename(path, path+".old")
	s.exportCheckpoints(ctx)
	if s.checkpointExportError() != nil {
		t.Fatal(s.checkpointExportError())
	}
	if b, _ := os.ReadFile(path); strings.Count(string(b), "\n") != 2 {
		t.Errorf("new file: %s", b)
	}
}

func TestAuditCopySetupCheck(t *testing.T) {
	check := func(mod func(*Config)) api.SetupCheck {
		t.Helper()
		_, ts := setupWith(t, mod)
		var rep api.SetupReport
		call(t, ts, admin, "GET", "/api/v1/setup-check", nil, &rep)
		for _, c := range rep.Checks {
			if c.ID == "audit-copy" {
				return c
			}
		}
		t.Fatal("no audit-copy check")
		return api.SetupCheck{}
	}
	if c := check(nil); c.Status != api.SetupInfo || !strings.Contains(c.Detail, "stay on this server") {
		t.Errorf("default: %+v", c)
	}
	if c := check(func(c *Config) { c.CheckpointEvery = 0 }); c.Status != api.SetupWarn {
		t.Errorf("off: %+v", c)
	}
	dir := t.TempDir()
	if c := check(func(c *Config) { c.CheckpointDir = dir }); c.Status != api.SetupOK || !strings.Contains(c.Detail, dir) {
		t.Errorf("with a folder: %+v", c)
	}
}

// syslogCollector accepts connections and decodes octet-counted messages.
type syslogCollector struct {
	ln   net.Listener
	msgs chan string
	errs chan error
	conn chan net.Conn
}

func newCollector(t *testing.T, cfg *tls.Config) *syslogCollector {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if cfg != nil {
		ln = tls.NewListener(ln, cfg)
	}
	c := &syslogCollector{ln: ln, msgs: make(chan string, 1000), errs: make(chan error, 10), conn: make(chan net.Conn, 10)}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			c.conn <- conn
			go func() {
				r := bufio.NewReader(conn)
				for {
					n, err := r.ReadString(' ')
					if err != nil {
						return
					}
					size, err := strconv.Atoi(strings.TrimSuffix(n, " "))
					if err != nil {
						c.errs <- err
						return
					}
					buf := make([]byte, size)
					if _, err := io.ReadFull(r, buf); err != nil {
						return
					}
					c.msgs <- string(buf)
				}
			}()
		}
	}()
	return c
}

// next decodes the next message: its header fields and the event.
func (c *syslogCollector) next(t *testing.T) ([]string, eventchain.Event) {
	t.Helper()
	select {
	case m := <-c.msgs:
		parts := strings.SplitN(m, " ", 8)
		if len(parts) != 8 {
			t.Fatalf("message %q", m)
		}
		var e eventchain.Event
		if err := json.Unmarshal([]byte(parts[7]), &e); err != nil {
			t.Fatalf("message body %q: %v", parts[7], err)
		}
		return parts[:7], e
	case err := <-c.errs:
		t.Fatal(err)
	case <-time.After(10 * time.Second):
		t.Fatal("no syslog message")
	}
	return nil, eventchain.Event{}
}

func selfSigned(t *testing.T) (tls.Certificate, string) {
	key, _, _ := func() (ed25519.PrivateKey, ed25519.PublicKey, error) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		return priv, pub, err
	}()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "collector"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, ca
}

func TestSyslogForwarding(t *testing.T) {
	cert, caFile := selfSigned(t)
	col := newCollector(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	dataDir := t.TempDir()
	start := func() (*Server, func()) {
		cfg := DefaultConfig()
		cfg.DataDir = dataDir
		cfg.AdminTokens = []string{admin}
		cfg.Logger = setupLogger()
		cfg.Syslog = SyslogConfig{URL: "tls://" + col.ln.Addr().String(), CA: caFile, Hostname: "fleet one"}
		s, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return s, func() { s.Close() }
	}
	s, stop := start()
	ctx := t.Context()
	s.event(ctx, "test.happened", "dev-1", "", "first")
	s.event(ctx, "device.identity_suspect", "dev-1", "", "second")
	h, e1 := col.next(t)
	if h[0] != "<109>1" || h[2] != "fleetone" || h[3] != "armada" || h[4] != "-" || h[5] != "test.happened" || h[6] != "-" {
		t.Errorf("header %q", h)
	}
	if ts, err := time.Parse(time.RFC3339Nano, h[1]); err != nil || !ts.Equal(e1.Time) {
		t.Errorf("timestamp %q vs %v", h[1], e1.Time)
	}
	h, e2 := col.next(t)
	if h[0] != "<108>1" || e1.Message != "first" || e1.DeviceID != "dev-1" || e2.Message != "second" {
		t.Errorf("messages %q %+v %+v", h, e1, e2)
	}
	// The collector holds a copy of the chain it can check.
	if e1.Hash != e1.ComputeHash("") || e2.Hash != e2.ComputeHash(e1.Hash) {
		t.Error("forwarded events don't chain")
	}

	// The collector drops the connection: the next event goes over a new one.
	(<-col.conn).Close()
	time.Sleep(50 * time.Millisecond)
	s.event(ctx, "test.happened", "", "", "third")
	_, e3 := col.next(t)
	if e3.Message != "third" {
		t.Errorf("after reconnecting: %+v", e3)
	}
	// The position is saved right after the write (even when stopping).
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if pos, _ := s.store.ForwarderPosition(ctx, forwarderSyslog); pos == e3.ID {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("position %d, want %d", pos, e3.ID)
		}
	}
	stop()

	// Events recorded while the server can't reach the collector, then a
	// restart: forwarding resumes after the last event sent, in order.
	st, err := store.Open(filepath.Join(dataDir, "armada.db"))
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"fourth", "fifth"} {
		if err := st.RecordEvent(ctx, &api.Event{Type: "test.happened", Message: m}); err != nil {
			t.Fatal(err)
		}
	}
	st.Close()
	s, stop = start()
	defer stop()
	for _, want := range []string{"fourth", "fifth"} {
		if _, e := col.next(t); e.Message != want {
			t.Fatalf("after restart got %q, want %q", e.Message, want)
		}
	}
	select {
	case m := <-col.msgs:
		t.Errorf("unexpected message %q", m)
	case <-time.After(200 * time.Millisecond):
	}
	if on, lastErr := s.forwardStatus(); !on || lastErr != "" {
		t.Errorf("status %v %q", on, lastErr)
	}
}

func TestSyslogForwardingFailures(t *testing.T) {
	cert, _ := selfSigned(t)
	col := newCollector(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	// Without the collector's CA the TLS handshake fails, and the error
	// shows in the setup check; nothing is marked sent.
	s, ts := setupWith(t, func(c *Config) { c.Syslog.URL = "tls://" + col.ln.Addr().String() })
	s.event(t.Context(), "test.happened", "", "", "x")
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, e := s.forwardStatus(); e != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no forwarding error")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if pos, _ := s.store.ForwarderPosition(t.Context(), forwarderSyslog); pos != 0 {
		t.Errorf("position moved to %d without a connection", pos)
	}
	var rep api.SetupReport
	call(t, ts, admin, "GET", "/api/v1/setup-check", nil, &rep)
	for _, c := range rep.Checks {
		if c.ID == "audit-copy" && (c.Status != api.SetupWarn || !strings.Contains(c.Detail, "syslog")) {
			t.Errorf("setup check: %+v", c)
		}
	}
	if _, body := getMetrics(t, ts.URL, admin); !strings.Contains(body, "armada_syslog_forward_ok 0\n") {
		t.Error("metrics don't show the failure")
	}

	for _, bad := range []SyslogConfig{{URL: "udp://127.0.0.1:514"}, {URL: "tls://host"}, {URL: "http://x:1/"}, {URL: "tcp://127.0.0.1:514", CA: "/ca.pem"}, {URL: "tls://127.0.0.1:6514", CA: "/does/not/exist"}} {
		cfg := DefaultConfig()
		cfg.DataDir = t.TempDir()
		cfg.Logger = setupLogger()
		cfg.Syslog = bad
		if s, err := New(cfg); err == nil {
			s.Close()
			t.Errorf("%+v accepted", bad)
		}
	}
}

func TestSyslogMessageFormat(t *testing.T) {
	e := &eventchain.Event{ID: 7, Time: time.Date(2026, 12, 10, 8, 30, 0, 123e6, time.UTC), Type: strings.Repeat("x", 40), Message: "a\nb", Hash: hex.EncodeToString(make([]byte, 32))}
	m := string(syslogMessage(syslogHostname("héllo world"), e))
	want := "<109>1 2026-12-10T08:30:00.123Z hllowor" + "ld armada - " + strings.Repeat("x", 32) + " - {"
	if !strings.HasPrefix(m, want) || strings.Count(m, "\n") != 0 {
		t.Errorf("message %q", m)
	}
}
