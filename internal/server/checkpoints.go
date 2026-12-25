package server

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/eventchain"
	"github.com/nasi-lemak/armada/internal/store"
)

// Signed checkpoints of the activity log (package eventchain): every
// CheckpointEvery, and right after retention removes old events, the server
// checks the events since the last checkpoint and signs the chain's head
// with its audit key. Each checkpoint is also recorded as an event (so
// event webhooks and syslog forwarding carry it off the server) and, with
// -audit-checkpoint-dir, appended to a file there. A copy kept where the
// server's administrators can't change it is what shows, later, that
// events up to a checkpoint were removed or rewritten.

const checkpointFile = "armada-checkpoints.jsonl"

type checkpointState struct {
	mu        sync.Mutex
	last      time.Time // last attempt
	exported  int64     // last seq in the export file; -1 until read
	exportErr error
}

func (s *Server) auditPublicKey() ed25519.PublicKey {
	return s.auditKey.Public().(ed25519.PublicKey)
}

// noteChainStatus remembers a check's result and reports a newly broken
// chain once.
func (s *Server) noteChainStatus(ctx context.Context, st *api.EventChainStatus) {
	s.eventChain.mu.Lock()
	prev := s.eventChain.last
	s.eventChain.last = st
	s.eventChain.mu.Unlock()
	if !st.Intact {
		s.log.Error("activity log hash chain is broken: events were changed outside Armada", "problem", st.Problem, "event", st.BrokenAtID)
		if prev == nil || prev.Intact || prev.BrokenAtID != st.BrokenAtID || prev.Problem != st.Problem {
			s.event(ctx, "activity_log.broken", "", "", st.Problem)
		}
	}
}

// errChainBroken: no checkpoint is signed over a broken chain.
type errChainBroken struct{ st *api.EventChainStatus }

func (e errChainBroken) Error() string {
	return "the activity log's hash chain is broken: " + e.st.Problem
}

// makeCheckpoint signs a checkpoint if anything happened since the last,
// records it and exports it. It returns nil if there was nothing new.
func (s *Server) makeCheckpoint(ctx context.Context) (*eventchain.Checkpoint, error) {
	s.eventChain.run.Lock()
	cp, broken, err := s.store.MakeCheckpoint(ctx, s.auditKey, s.now())
	s.eventChain.run.Unlock()
	s.checkpoints.mu.Lock()
	s.checkpoints.last = time.Now()
	s.checkpoints.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if broken != nil {
		s.noteChainStatus(ctx, broken)
		return nil, errChainBroken{broken}
	}
	if cp != nil {
		s.event(ctx, store.CheckpointEventType, "", "", fmt.Sprintf("Checkpoint %d signed: events up to #%d (hash %s), %d in the log, audit key %s.",
			cp.Seq, cp.HeadID, shortHash(cp.HeadHash), cp.Events, cp.KeyID))
		s.metrics.checkpoints.Add(1)
	}
	s.exportCheckpoints(ctx)
	return cp, nil
}

// checkpointTick makes a checkpoint every CheckpointEvery.
func (s *Server) checkpointTick(ctx context.Context) {
	if s.cfg.CheckpointEvery <= 0 {
		return
	}
	s.checkpoints.mu.Lock()
	due := time.Since(s.checkpoints.last) >= s.cfg.CheckpointEvery
	s.checkpoints.mu.Unlock()
	if !due {
		return
	}
	if _, err := s.makeCheckpoint(ctx); err != nil && ctx.Err() == nil && !errors.As(err, new(errChainBroken)) {
		s.log.Error("activity log checkpoint failed", "err", err)
	}
}

// exportCheckpoints appends checkpoints the export file lacks.
func (s *Server) exportCheckpoints(ctx context.Context) {
	if s.cfg.CheckpointDir == "" {
		return
	}
	s.checkpoints.mu.Lock()
	defer s.checkpoints.mu.Unlock()
	err := s.appendCheckpoints(ctx)
	if err != nil && (s.checkpoints.exportErr == nil || s.checkpoints.exportErr.Error() != err.Error()) {
		s.log.Error("exporting activity log checkpoints failed", "dir", s.cfg.CheckpointDir, "err", err)
	}
	s.checkpoints.exportErr = err
}

func (s *Server) appendCheckpoints(ctx context.Context) error {
	path := filepath.Join(s.cfg.CheckpointDir, checkpointFile)
	if s.checkpoints.exported < 0 {
		last, err := lastCheckpointInFile(path)
		if err != nil {
			return err
		}
		if last != nil {
			// The file must continue this server's history: after a restore
			// from an older backup it doesn't, and appending would fork it.
			mine, err := s.store.Checkpoints(ctx, last.Seq-1, 1)
			if err != nil {
				return err
			}
			if len(mine) == 0 || mine[0].Seq != last.Seq || mine[0].Hash != last.Hash {
				return fmt.Errorf("%s holds checkpoint %d, which this server doesn't have (restored from an older backup?); it shows what was lost, so keep it: move it aside and a new file starts", path, last.Seq)
			}
			s.checkpoints.exported = last.Seq
		} else {
			s.checkpoints.exported = 0
		}
	}
	cps, err := s.store.Checkpoints(ctx, s.checkpoints.exported, 0)
	if err != nil || len(cps) == 0 {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	for _, c := range cps {
		b, _ := json.Marshal(c)
		w.Write(append(b, '\n'))
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	s.checkpoints.exported = cps[len(cps)-1].Seq
	return nil
}

// lastCheckpointInFile reads the last checkpoint in a JSON-lines file.
func lastCheckpointInFile(path string) (*eventchain.Checkpoint, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// Read the tail only: the file grows by a line an hour.
	const tail = 64 << 10
	if st, err := f.Stat(); err == nil && st.Size() > tail {
		f.Seek(st.Size()-tail, io.SeekStart)
	}
	var last *eventchain.Checkpoint
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 4096), tail)
	for sc.Scan() {
		var c eventchain.Checkpoint
		if json.Unmarshal(sc.Bytes(), &c) == nil && c.Seq > 0 {
			last = &c
		}
	}
	return last, sc.Err()
}

func (s *Server) checkpointExportError() error {
	s.checkpoints.mu.Lock()
	defer s.checkpoints.mu.Unlock()
	return s.checkpoints.exportErr
}

// ---- API ----

const chainPageMax = 5000

func (s *Server) handleListCheckpoints(w http.ResponseWriter, r *http.Request) {
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > chainPageMax {
		limit = chainPageMax
	}
	cps, err := s.store.Checkpoints(r.Context(), after, limit)
	if err != nil {
		s.internalError(w, err)
		return
	}
	pub := s.auditPublicKey()
	writeJSON(w, http.StatusOK, api.EventCheckpoints{PublicKey: hex.EncodeToString(pub), KeyID: eventchain.KeyID(pub), Checkpoints: cps})
}

func (s *Server) handleMakeCheckpoint(w http.ResponseWriter, r *http.Request) {
	cp, err := s.makeCheckpoint(r.Context())
	var broken errChainBroken
	switch {
	case errors.As(err, &broken):
		writeError(w, http.StatusConflict, broken.Error())
		return
	case err != nil:
		s.internalError(w, err)
		return
	}
	if cp == nil {
		if cp, err = s.store.LastCheckpoint(r.Context()); err != nil {
			s.internalError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"created": false, "checkpoint": cp})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"created": true, "checkpoint": cp})
}

func (s *Server) handleEventChain(w http.ResponseWriter, r *http.Request) {
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > chainPageMax {
		limit = chainPageMax
	}
	start, hash, err := s.store.ChainStart(r.Context())
	if err != nil {
		s.internalError(w, err)
		return
	}
	evs, err := s.store.ChainEvents(r.Context(), after, limit)
	if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, api.EventChain{StartsAfterID: start, StartHash: hash, Events: evs})
}
