package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/disk"
)

// While the agent can't reach the server it keeps one reading every
// backlogEvery (check results and metrics), up to backlogMax of them (a
// week), saved to disk so a restart doesn't lose them. Once the server is
// back they go up a batch per heartbeat, so the device's charts have no
// hole where the outage was.
//
// The file has one reading per line. A new one is appended, so a device
// that is cut off for days doesn't wear out its flash with a rewrite of
// megabytes every five minutes.
const (
	backlogEvery = 5 * time.Minute
	backlogMax   = 7 * 24 * 12
	// backlogSlack is how many outdated lines the file may have before it
	// is rewritten.
	backlogSlack = 24 * 12
)

type backlog struct {
	mu      sync.Mutex
	path    string
	log     *slog.Logger
	samples []api.BacklogSample
	lines   int // in the file; -1: rewrite it (unknown, or a write failed)
}

func loadBacklog(path string, log *slog.Logger) *backlog {
	b := &backlog{path: path, log: log, lines: -1}
	if data, err := os.ReadFile(path); err == nil {
		var bad int
		if b.samples, bad = parseBacklog(data); bad > 0 {
			log.Warn("ignoring unreadable readings in the backlog", "file", path, "count", bad)
		}
		b.samples = b.samples[max(0, len(b.samples)-backlogMax):]
	}
	return b
}

// parseBacklog reads a backlog file: a reading per line, or one array as
// older agents wrote it. bad counts what couldn't be read, such as a line
// cut short by a power failure.
func parseBacklog(data []byte) (samples []api.BacklogSample, bad int) {
	if json.Unmarshal(data, &samples) == nil {
		return samples, 0
	}
	samples = nil
	for line := range bytes.Lines(data) {
		var s api.BacklogSample
		if line = bytes.TrimSpace(line); len(line) == 0 {
			continue
		}
		if err := json.Unmarshal(line, &s); err != nil {
			bad++
			continue
		}
		samples = append(samples, s)
	}
	return samples, bad
}

// add keeps a reading if the last one is old enough (or from the future: the
// clock has been set back since).
func (b *backlog) add(s api.BacklogSample) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if n := len(b.samples); n > 0 {
		if since := s.At.Sub(b.samples[n-1].At); since >= 0 && since < backlogEvery {
			return
		}
	}
	b.samples = append(b.samples, s)
	if len(b.samples) > backlogMax {
		b.samples = append([]api.BacklogSample(nil), b.samples[len(b.samples)-backlogMax:]...)
	}
	b.appendLocked(s)
}

// batch returns up to n of the oldest readings, to send.
func (b *backlog) batch(n int) []api.BacklogSample {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]api.BacklogSample(nil), b.samples[:min(n, len(b.samples))]...)
}

// sent drops the n oldest readings once the server has them.
func (b *backlog) sent(n int) {
	if b == nil || n == 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.samples = b.samples[min(n, len(b.samples)):]
	b.saveLocked()
}

func (b *backlog) pending() int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.samples)
}

// appendLocked adds the newest reading to the file.
func (b *backlog) appendLocked(s api.BacklogSample) {
	if b.path == "" {
		return
	}
	if b.lines < 0 || b.lines >= backlogMax+backlogSlack {
		b.saveLocked()
		return
	}
	line, err := json.Marshal(s)
	if err == nil {
		var f *os.File
		if f, err = os.OpenFile(b.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600); err == nil {
			_, err = f.Write(append(line, '\n'))
			err = errors.Join(err, f.Close())
		}
	}
	b.lines++
	if err != nil {
		b.lines = -1
		b.log.Warn("could not save backlog", "err", err)
	}
}

// saveLocked writes the whole file.
func (b *backlog) saveLocked() {
	if b.path == "" {
		return
	}
	b.lines = len(b.samples)
	if len(b.samples) == 0 {
		os.Remove(b.path)
		return
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf) // which ends each with a newline
	var err error
	for _, s := range b.samples {
		if err = enc.Encode(s); err != nil {
			break
		}
	}
	if err == nil {
		tmp := b.path + ".tmp"
		if err = os.WriteFile(tmp, buf.Bytes(), 0o600); err == nil {
			err = disk.Rename(tmp, b.path)
		}
	}
	if err != nil {
		b.lines = -1
		b.log.Warn("could not save backlog", "err", err)
	}
}
