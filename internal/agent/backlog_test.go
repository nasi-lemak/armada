package agent

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

func TestBacklog(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	path := filepath.Join(t.TempDir(), "backlog.json")
	b := loadBacklog(path, log)
	t0 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	b.add(api.BacklogSample{At: t0})
	b.add(api.BacklogSample{At: t0.Add(time.Minute)}) // too soon: one reading per 5 minutes
	for i := 1; i <= 4; i++ {
		b.add(api.BacklogSample{At: t0.Add(time.Duration(i) * backlogEvery)})
	}
	if b.pending() != 5 {
		t.Fatalf("pending %d", b.pending())
	}
	// It survives a restart.
	b = loadBacklog(path, log)
	if b.pending() != 5 {
		t.Fatalf("after reload: %d", b.pending())
	}
	batch := b.batch(3)
	if len(batch) != 3 || !batch[0].At.Equal(t0) {
		t.Fatalf("batch: %+v", batch)
	}
	b.sent(len(batch))
	if got := b.batch(10); len(got) != 2 || !got[0].At.Equal(t0.Add(3*backlogEvery)) {
		t.Fatalf("rest: %+v", got)
	}
	b.sent(2)
	if loadBacklog(path, log).pending() != 0 {
		t.Fatal("sent readings came back after a reload")
	}
	// Capped at a week: the oldest go.
	for i := 0; i < backlogMax+10; i++ {
		b.add(api.BacklogSample{At: t0.Add(time.Duration(i) * backlogEvery)})
	}
	if got := b.batch(1); b.pending() != backlogMax || !got[0].At.Equal(t0.Add(10*backlogEvery)) {
		t.Fatalf("cap: %d, oldest %v", b.pending(), got[0].At)
	}
}

// The file is appended to, not rewritten; one with a torn last line, or
// from an older agent, still loads.
func TestBacklogFile(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	path := filepath.Join(t.TempDir(), "backlog.json")
	t0 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	at := func(i int) api.BacklogSample { return api.BacklogSample{At: t0.Add(time.Duration(i) * backlogEvery)} }
	b := loadBacklog(path, log)
	b.add(at(0))
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i < 50; i++ {
		b.add(at(i))
	}
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(before, after) {
		t.Errorf("the file was replaced (%v)", err)
	}
	// Power fails in the middle of a write.
	data, _ := os.ReadFile(path)
	if err := os.WriteFile(path, data[:len(data)-10], 0o600); err != nil {
		t.Fatal(err)
	}
	b = loadBacklog(path, log)
	if b.pending() != 49 {
		t.Errorf("after a torn write: %d", b.pending())
	}
	b.add(at(60))
	if b = loadBacklog(path, log); b.pending() != 50 || !b.samples[49].At.Equal(at(60).At) {
		t.Errorf("after adding to a torn file: %d", b.pending())
	}
	// It doesn't grow for ever.
	for i := 100; i < 100+2*backlogMax; i++ {
		b.add(at(i))
	}
	data, _ = os.ReadFile(path)
	if n := bytes.Count(data, []byte("\n")); n < backlogMax || n > backlogMax+backlogSlack {
		t.Errorf("%d lines", n)
	}
	if b = loadBacklog(path, log); b.batch(backlogMax)[b.pending()-1].At != at(99+2*backlogMax).At {
		t.Error("the newest is missing")
	}
	old, _ := json.Marshal([]api.BacklogSample{at(1), at(2)})
	os.WriteFile(path, old, 0o600)
	if b = loadBacklog(path, log); b.pending() != 2 {
		t.Errorf("an older agent's file: %d", b.pending())
	}
	b.add(at(3))
	if b = loadBacklog(path, log); b.pending() != 3 {
		t.Errorf("added to an older agent's file: %d", b.pending())
	}
	// The clock was years ahead and is set right: readings go on.
	b.add(api.BacklogSample{At: t0.AddDate(9, 0, 0)})
	b.add(at(5))
	if b.pending() != 5 {
		t.Errorf("after the clock was set back: %d", b.pending())
	}
}
