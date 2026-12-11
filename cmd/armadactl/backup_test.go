package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestBackupNamesEncryptedDownloads checks the file armadactl writes is
// named for what the server sent: .tar.gz.age when it encrypted it.
func TestBackupNamesEncryptedDownloads(t *testing.T) {
	encrypted := false
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/backup" {
			http.NotFound(w, r)
			return
		}
		if encrypted {
			w.Header().Set("X-Armada-Backup-Encrypted", "age")
		}
		w.Write([]byte("archive"))
	}))
	defer ts.Close()
	t.Chdir(t.TempDir())
	run := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		c := &cli{server: ts.URL, token: "t", out: &out}
		if err := c.run(append([]string{"backup"}, args...)); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}

	if out := run(); !strings.Contains(out, "contains the signing keys") {
		t.Errorf("plain: %q", out)
	}
	encrypted = true
	if out := run(); !strings.Contains(out, ".tar.gz.age") || !strings.Contains(out, "-backup-identity") {
		t.Errorf("encrypted: %q", out)
	}
	plain, _ := filepath.Glob("armada-backup-*.tar.gz")
	aged, _ := filepath.Glob("armada-backup-*.tar.gz.age")
	if len(plain) != 1 || len(aged) != 1 {
		t.Fatalf("files: %v %v", plain, aged)
	}
	if fi, err := os.Stat(aged[0]); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 { // Windows has no Unix modes
		t.Errorf("mode: %v %v", fi.Mode(), err)
	}
	// An explicit name is kept.
	run("-o", "mine.bin")
	if _, err := os.Stat("mine.bin"); err != nil {
		t.Error(err)
	}
}
