package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/eventchain"
	"github.com/nasi-lemak/armada/internal/server"
	"github.com/nasi-lemak/armada/internal/store"
)

type auditEnv struct {
	t       *testing.T
	url     string
	dataDir string
	exports string
	st      *store.Store // a second handle on the server's database
}

func newAuditEnv(t *testing.T) *auditEnv {
	cfg := server.DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.AdminTokens = []string{"cli-admin"}
	cfg.CheckpointDir = t.TempDir()
	cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := server.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	st, err := store.Open(filepath.Join(cfg.DataDir, "armada.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ts.Close(); srv.Close(); st.Close() })
	return &auditEnv{t: t, url: ts.URL, dataDir: cfg.DataDir, exports: cfg.CheckpointDir, st: st}
}

func (e *auditEnv) run(args ...string) (string, string, error) {
	var out, errOut bytes.Buffer
	c := &cli{server: e.url, token: "cli-admin", out: &out, errOut: &errOut}
	err := c.run(args)
	return out.String(), errOut.String(), err
}

func (e *auditEnv) ok(args ...string) string {
	e.t.Helper()
	out, _, err := e.run(args...)
	if err != nil {
		e.t.Fatalf("armadactl %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func (e *auditEnv) fails(want string, args ...string) string {
	e.t.Helper()
	out, _, err := e.run(args...)
	if err == nil || !strings.Contains(out+err.Error(), want) {
		e.t.Fatalf("armadactl %s: %v\n%s\nwant %q", strings.Join(args, " "), err, out, want)
	}
	return out
}

func (e *auditEnv) record(msgs ...string) {
	e.t.Helper()
	for _, m := range msgs {
		if err := e.st.RecordEvent(context.Background(), &api.Event{Type: "device.enrolled", Message: m, Actor: "ops@example.com"}); err != nil {
			e.t.Fatal(err)
		}
	}
}

// auditKey is the server's audit key, as someone with the data directory
// could derive it.
func (e *auditEnv) auditKey() ed25519.PrivateKey {
	b, err := os.ReadFile(filepath.Join(e.dataDir, "signing.key"))
	if err != nil {
		e.t.Fatal(err)
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		e.t.Fatal(err)
	}
	return eventchain.DeriveKey(seed)
}

// TestAuditCheckpoints saves checkpoints away from the server and shows
// they catch what the server's own checks can't: a log rewritten whole,
// with its checkpoints re-signed by someone holding the server's keys.
func TestAuditCheckpoints(t *testing.T) {
	e := newAuditEnv(t)
	saved := filepath.Join(t.TempDir(), "checkpoints.jsonl")
	key := strings.Fields(e.ok("audit", "key"))[0]

	e.fails("holds no checkpoints", "audit", "verify", "--checkpoints", saved, "--key", key)
	e.record("a", "b", "c")
	if out := e.ok("audit", "checkpoint"); !strings.Contains(out, "signed checkpoint 1") {
		t.Fatalf("checkpoint: %s", out)
	}
	if out := e.ok("audit", "checkpoint"); !strings.Contains(out, "nothing new since checkpoint 1") {
		t.Fatalf("second checkpoint: %s", out)
	}
	// The first save trusts the server's key, and says so.
	out, warn, err := e.run("audit", "checkpoints", "--save", saved)
	if err != nil || !strings.Contains(out, "saved 1 new checkpoint(s)") || !strings.Contains(warn, "Trusting the server's audit key") {
		t.Fatalf("first save: %v %s %s", err, out, warn)
	}
	if out := e.ok("audit", "checkpoints", "--save", saved, "--key", key); !strings.Contains(out, "is up to date (checkpoint 1)") {
		t.Fatalf("second save: %s", out)
	}
	e.record("d", "e")
	e.ok("audit", "checkpoint")
	if out := e.ok("audit", "checkpoints", "--save", saved); !strings.Contains(out, "saved 1 new checkpoint(s)") || !strings.Contains(out, "up to checkpoint 2") {
		t.Fatalf("third save: %s", out)
	}
	// The copy the server wrote to its export folder is the same.
	mine, _ := os.ReadFile(saved)
	theirs, _ := os.ReadFile(filepath.Join(e.exports, "armada-checkpoints.jsonl"))
	if string(mine) != string(theirs) || strings.Count(string(mine), "\n") != 2 {
		t.Fatalf("saved copy differs from the export:\n%s\n%s", mine, theirs)
	}
	// printing them gives the same lines
	if out := e.ok("audit", "checkpoints"); out != string(mine) {
		t.Errorf("audit checkpoints printed:\n%s", out)
	}

	out = e.ok("audit", "verify", "--checkpoints", saved, "--key", key)
	if !strings.Contains(out, "2 checkpoints: 2 matched") || !strings.HasSuffix(out, "intact\n") {
		t.Fatalf("verify: %s", out)
	}
	var rep eventchain.Report
	jout, _, err := (func() (string, string, error) {
		var o bytes.Buffer
		err := (&cli{server: e.url, token: "cli-admin", out: &o, errOut: io.Discard, json: true}).run([]string{"audit", "verify", "--checkpoints", saved, "--key", key})
		return o.String(), "", err
	})()
	if err != nil || json.Unmarshal([]byte(jout), &rep) != nil || !rep.OK() || rep.Matched != 2 {
		t.Fatalf("verify --json: %v %s", err, jout)
	}
	e.fails("not an Ed25519 public key", "audit", "verify", "--checkpoints", saved, "--key", "abcd")
	other := eventchain.DeriveKey([]byte("someone else")).Public().(ed25519.PublicKey)
	e.fails("signed by key", "audit", "verify", "--checkpoints", saved, "--key", hex.EncodeToString(other))

	// A checkpoint that doesn't follow the last saved one isn't saved.
	ak := e.auditKey()
	var cp2Hash string
	e.st.DB().QueryRow(`SELECT hash FROM event_checkpoints WHERE seq = 2`).Scan(&cp2Hash)
	bogus := eventchain.Checkpoint{Seq: 3, HeadID: 1, HeadHash: strings.Repeat("c", 64), Events: 1, Prev: strings.Repeat("0", 64)}
	bogus.Sign(ak)
	insertCheckpoint(t, e.st, bogus)
	before, _ := os.ReadFile(saved)
	e.fails("checkpoint 3 doesn't follow checkpoint 2", "audit", "checkpoints", "--save", saved, "--key", key)
	if after, _ := os.ReadFile(saved); string(after) != string(before) {
		t.Error("the saved copy changed")
	}
	e.st.DB().Exec(`DELETE FROM event_checkpoints WHERE seq = 3`)
	// Nor one signed with another key, even if it follows.
	forged := eventchain.Checkpoint{Seq: 3, HeadID: 1, HeadHash: strings.Repeat("c", 64), Events: 1, Prev: cp2Hash}
	forged.Sign(eventchain.DeriveKey([]byte("someone else")))
	insertCheckpoint(t, e.st, forged)
	e.fails("checkpoint 3 is signed by key", "audit", "checkpoints", "--save", saved, "--key", key)
	e.st.DB().Exec(`DELETE FROM event_checkpoints WHERE seq = 3`)

	// The strongest attacker: edits an event, recomputes every hash after
	// it, and replaces the checkpoints with new ones signed by the server's
	// own key. Everything on the server checks out ...
	db := e.st.DB()
	if _, err := db.Exec(`UPDATE events SET message = 'nothing to see' WHERE message = 'b'`); err != nil {
		t.Fatal(err)
	}
	rows, err := db.Query(`SELECT id, time, type, device_id, deployment_id, message, actor FROM events ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	type row struct {
		id, at                       int64
		typ, dev, dep, msg, actor, h string
	}
	var all []row
	for rows.Next() {
		var r row
		rows.Scan(&r.id, &r.at, &r.typ, &r.dev, &r.dep, &r.msg, &r.actor)
		all = append(all, r)
	}
	rows.Close()
	prev := ""
	for i := range all {
		r := &all[i]
		r.h = eventchain.EventHash(prev, r.id, r.at, r.typ, r.dev, r.dep, r.msg, r.actor)
		prev = r.h
		db.Exec(`UPDATE events SET hash = ? WHERE id = ?`, r.h, r.id)
	}
	db.Exec(`DELETE FROM event_checkpoints`)
	var last *eventchain.Checkpoint
	for _, head := range []int{3, len(all) - 1} { // two checkpoints, as before
		c := eventchain.Checkpoint{Seq: 1, HeadID: all[head].id, HeadHash: all[head].h, Events: int64(head + 1)}
		if last != nil {
			c.Seq, c.Prev = last.Seq+1, last.Hash
		}
		c.Sign(ak)
		insertCheckpoint(t, e.st, c)
		last = &c
	}
	if out := e.ok("events", "verify"); !strings.Contains(out, "intact") {
		t.Fatalf("the server's own check should pass a rewrite: %s", out)
	}
	if out := e.ok("audit", "verify", "--key", key); !strings.HasSuffix(out, "intact\n") {
		t.Fatalf("against the server's own checkpoints: %s", out)
	}
	// ... but not against the copy kept elsewhere.
	out = e.fails("doesn't match its checkpoints", "audit", "verify", "--checkpoints", saved, "--key", key)
	if !strings.Contains(out, "PROBLEM: event") || !strings.Contains(out, "the log was rewritten") {
		t.Errorf("rewrite report: %s", out)
	}
	// Saving more refuses to continue a different history, and keeps the file.
	before, _ = os.ReadFile(saved)
	e.fails("differs from the one saved", "audit", "checkpoints", "--save", saved, "--key", key)
	if after, _ := os.ReadFile(saved); string(after) != string(before) {
		t.Error("the saved copy changed")
	}
}

// TestAuditTruncation: events removed from the end and the checkpoint
// table rolled back to match, as after restoring an old backup.
func TestAuditTruncation(t *testing.T) {
	e := newAuditEnv(t)
	saved := filepath.Join(t.TempDir(), "checkpoints.jsonl")
	key := strings.Fields(e.ok("audit", "key"))[0]
	e.record("a", "b")
	e.ok("audit", "checkpoint")
	e.record("c", "d")
	e.ok("audit", "checkpoint")
	e.ok("audit", "checkpoints", "--save", saved, "--key", key)
	var cp1Head int64
	e.st.DB().QueryRow(`SELECT head_id FROM event_checkpoints WHERE seq = 1`).Scan(&cp1Head)
	e.st.DB().Exec(`DELETE FROM events WHERE id > ?`, cp1Head)
	e.st.DB().Exec(`DELETE FROM event_checkpoints WHERE seq > 1`)
	if out := e.ok("events", "verify"); !strings.Contains(out, "intact") {
		t.Fatalf("server check: %s", out)
	}
	out := e.fails("doesn't match", "audit", "verify", "--checkpoints", saved, "--key", key)
	if !strings.Contains(out, "attests events up to") || !strings.Contains(out, "removed from the end") {
		t.Errorf("truncation report: %s", out)
	}
	e.fails("no longer has checkpoint 2", "audit", "checkpoints", "--save", saved, "--key", key)
	e.fails("usage: armadactl audit", "audit", "nonsense")
}

func insertCheckpoint(t *testing.T, st *store.Store, c eventchain.Checkpoint) {
	t.Helper()
	if _, err := st.DB().Exec(`INSERT INTO event_checkpoints (seq, at, head_id, head_hash, starts_after_id, start_hash, events, prev, hash, key_id, signature) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		c.Seq, c.Time.UnixMilli(), c.HeadID, c.HeadHash, c.StartsAfterID, c.StartHash, c.Events, c.Prev, c.Hash, c.KeyID, c.Signature); err != nil {
		t.Fatal(err)
	}
}
