package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/nasi-lemak/armada/internal/disk"
	"github.com/nasi-lemak/armada/internal/store"
)

// What a power cut or a kill may and may not undo.

// durable has next's changes on disk before its answer goes out: whoever is
// told that something is done can rely on it after a power cut. Check-ins
// don't wait (the next one replaces a lost one), except where they hand out
// something of value; see handleHeartbeat.
func (s *Server) durable(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions || r.URL.Path == "/api/v1/agent/heartbeat" {
			next.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(&durableWriter{ResponseWriter: w, s: s}, r)
	})
}

// durableWriter flushes the database before the first byte of an answer
// that reports success.
type durableWriter struct {
	http.ResponseWriter
	s     *Server
	begun bool
	bad   bool // the flush failed, and the answer says so instead
}

func (w *durableWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *durableWriter) WriteHeader(status int) {
	if w.begun {
		if !w.bad {
			w.ResponseWriter.WriteHeader(status)
		}
		return
	}
	w.begun = true
	if status < 400 && status != http.StatusSwitchingProtocols {
		if err := w.s.flush(); err != nil {
			w.bad = true
			w.s.log.Error("a change was made but couldn't be flushed to disk; it may not survive a power cut", "err", err)
			// Those headers described the answer that isn't sent (the
			// compressing writer sits inside this one).
			for _, k := range []string{"Content-Length", "Content-Encoding", "Content-Disposition", "Location", "Set-Cookie"} {
				w.Header().Del(k)
			}
			writeError(w.ResponseWriter, http.StatusInternalServerError,
				"the change was made but the server's disk didn't confirm it, so a power cut could undo it: check the server's disk, then check whether the change is there before repeating it")
			return
		}
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *durableWriter) Write(b []byte) (int, error) {
	if !w.begun {
		w.WriteHeader(http.StatusOK)
	}
	if w.bad {
		return len(b), nil
	}
	return w.ResponseWriter.Write(b)
}

// writeFileDurable creates or replaces a file so that after a power cut it
// has its old content or all of the new.
func writeFileDurable(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := disk.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// syncFile flushes a file that was written elsewhere.
func syncFile(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	err = f.Sync()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// syncDir makes the names in dir durable. Windows has no such call (NTFS
// journals renames), and some network filesystems refuse it.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	_ = d.Sync()
	return nil
}

// restoreMarker is in a data directory while a backup is being restored
// into it, and stays there if that is cut short.
const restoreMarker = "RESTORE-INCOMPLETE"

func checkRestoreMarker(dataDir string) error {
	if _, err := os.Stat(filepath.Join(dataDir, restoreMarker)); err == nil {
		return fmt.Errorf("restoring a backup into %s was interrupted, so it isn't complete: run the restore again", dataDir)
	}
	return nil
}

// serverKeys are the key files of a data directory, and what is lost
// without them.
var serverKeys = map[string]string{
	"signing.key": "devices only trust releases signed with it",
	"license.key": "apps only accept licenses signed with it",
	"secrets.key": "stored passwords and tokens can't be read without it",
}

const metaServerKeys = "server_keys" // file name → fingerprint

// checkServerKeys refuses to go on without a key this data directory had:
// making a new one, as on a first start, would hide the loss and break the
// fleet's trust in the server.
func checkServerKeys(ctx context.Context, st *store.Store, dataDir string) error {
	had := map[string]string{}
	if v, err := st.GetMeta(ctx, metaServerKeys); err != nil {
		return err
	} else if v != "" {
		if err := json.Unmarshal([]byte(v), &had); err != nil {
			return fmt.Errorf("%s: %w", metaServerKeys, err)
		}
	} else if n, err := st.CountDevicesAndReleases(ctx); err != nil {
		return err
	} else if n > 0 {
		had["signing.key"] = "" // written by a version that didn't note them
	}
	for name, why := range serverKeys {
		if _, ok := had[name]; !ok {
			continue
		}
		if _, err := os.Stat(filepath.Join(dataDir, name)); errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%s is missing from %s, which has data made with it (%s): put it back from a backup (armada-server -restore)", name, dataDir, why)
		} else if err != nil {
			return err
		}
	}
	return nil
}

// noteServerKeys records which keys the data was made with.
func noteServerKeys(ctx context.Context, st *store.Store, dataDir string, log *slog.Logger) error {
	was := map[string]string{}
	if v, err := st.GetMeta(ctx, metaServerKeys); err != nil {
		return err
	} else if v != "" {
		_ = json.Unmarshal([]byte(v), &was)
	}
	now := map[string]string{}
	for name, why := range serverKeys {
		b, err := os.ReadFile(filepath.Join(dataDir, name))
		if err != nil {
			return err
		}
		sum := sha256.Sum256([]byte("armada-key-id\x00" + strings.TrimSpace(string(b))))
		now[name] = hex.EncodeToString(sum[:8])
		if old := was[name]; old != "" && old != now[name] {
			log.Warn("a server key was replaced since the last start: "+why, "file", name)
		}
	}
	b, _ := json.Marshal(now)
	return st.SetMeta(ctx, metaServerKeys, string(b))
}

// removeLeftovers deletes the unfinished files of a server that was killed:
// uploads and backups, each as large as an artifact or the database, that
// nothing would ever finish.
func removeLeftovers(cfg Config, artifactDir string, log *slog.Logger) {
	pats := []string{
		filepath.Join(artifactDir, "upload-*"), filepath.Join(artifactDir, "*.chunks.json.tmp"),
		filepath.Join(cfg.DataDir, "backup-*.db"), filepath.Join(cfg.DataDir, "backup-*.db-*"),
		filepath.Join(cfg.DataDir, ".backup-*.tmp"), filepath.Join(cfg.DataDir, ".*.key-*.tmp"),
	}
	if cfg.Backup.Dir != "" {
		pats = append(pats, filepath.Join(cfg.Backup.Dir, ".backup-*.tmp"))
	}
	for _, p := range pats {
		files, _ := filepath.Glob(p)
		for _, f := range files {
			if st, err := os.Lstat(f); err != nil || !st.Mode().IsRegular() {
				continue
			}
			if err := os.Remove(f); err != nil {
				log.Warn("couldn't remove an unfinished file left by an earlier run", "file", f, "err", err)
				continue
			}
			log.Info("removed an unfinished file left by an earlier run", "file", f)
		}
	}
}
