package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/nasi-lemak/armada/internal/api"
)

// fakeS3 keeps objects in memory and checks each request is signed and
// carries its body's SHA-256.
type fakeS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
	fail    bool
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKID/") || r.Header.Get("x-amz-date") == "" {
		http.Error(w, "<Error><Code>AccessDenied</Code><Message>unsigned</Message></Error>", 403)
		return
	}
	if f.fail {
		http.Error(w, "<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>", 403)
		return
	}
	switch r.Method {
	case "PUT":
		b, _ := io.ReadAll(r.Body)
		sum := sha256.Sum256(b)
		if r.Header.Get("x-amz-content-sha256") != hex.EncodeToString(sum[:]) {
			http.Error(w, "<Error><Code>XAmzContentSHA256Mismatch</Code></Error>", 400)
			return
		}
		f.objects[r.URL.Path] = b
	case "DELETE":
		delete(f.objects, r.URL.Path)
		w.WriteHeader(204)
	case "GET":
		prefix := "/" + strings.Trim(r.URL.Path, "/") + "/" + r.URL.Query().Get("prefix")
		var keys []string
		for k := range f.objects {
			if strings.HasPrefix(k, prefix) {
				keys = append(keys, strings.TrimPrefix(k, "/backups/"))
			}
		}
		sort.Strings(keys)
		fmt.Fprint(w, "<ListBucketResult>")
		for _, k := range keys {
			fmt.Fprintf(w, "<Contents><Key>%s</Key><Size>1</Size><LastModified>2026-11-10T00:00:00Z</LastModified></Contents>", k)
		}
		fmt.Fprint(w, "</ListBucketResult>")
	}
}

func TestAutomaticBackups(t *testing.T) {
	fs := &fakeS3{objects: map[string][]byte{}}
	s3srv := httptest.NewServer(fs)
	defer s3srv.Close()
	dir := filepath.Join(t.TempDir(), "backups")
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	s, ts := setupWith(t, func(c *Config) {
		c.Backup = BackupConfig{Dir: dir, Keep: 2, S3URL: s3srv.URL + "/backups/armada/", S3AccessKey: "AKID", S3SecretKey: "secret",
			EncryptTo: []age.Recipient{id.Recipient()}}
	})
	clock := time.Date(2026, 11, 10, 3, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return clock }

	var st api.BackupStatus
	for i := 0; i < 3; i++ {
		if code := call(t, ts, admin, "POST", "/api/v1/backup/run", nil, &st); code != 200 || st.LastError != "" || st.LastOKAt == nil {
			t.Fatalf("run %d: %d %+v", i, code, st)
		}
		clock = clock.Add(24 * time.Hour)
	}
	// Two kept in each place, the newest.
	files, _ := filepath.Glob(filepath.Join(dir, "armada-backup-*.tar.gz.age"))
	if len(files) != 2 || !strings.Contains(files[0], "20261111-030000") || !strings.Contains(files[1], "20261112-030000") {
		t.Fatalf("dir: %v", files)
	}
	up := fs.objects["/backups/armada/armada-backup-20261112-030000.tar.gz.age"]
	if len(fs.objects) != 2 || !bytes.HasPrefix(up, []byte("age-encryption.org/v1")) {
		t.Fatalf("s3: %v", keysOf(fs.objects))
	}
	// Encrypted: no key, no restore; with it, it verifies.
	if _, err := MaybeDecrypt(bytes.NewReader(up), nil); err == nil || !strings.Contains(err.Error(), "-backup-identity") {
		t.Fatalf("no identity: %v", err)
	}
	r, err := MaybeDecrypt(bytes.NewReader(up), []byte(id.String()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBackup(r, t.TempDir()); err != nil {
		t.Fatalf("backup doesn't verify: %v", err)
	}
	// The folder copy is encrypted too.
	f, _ := os.Open(files[1])
	_, err = MaybeDecrypt(f, nil)
	f.Close() // now: a backup held open can't be pruned on Windows
	if err == nil {
		t.Fatal("encrypted file opened without a key")
	}

	// S3 refusing: the folder copy is still made, and the failure shows.
	fs.mu.Lock()
	fs.fail = true
	fs.mu.Unlock()
	call(t, ts, admin, "POST", "/api/v1/backup/run", nil, &st)
	if !strings.Contains(st.LastError, "Access Denied") || !strings.Contains(st.Warning, "failed") {
		t.Fatalf("failure: %+v", st)
	}
	var sum api.FleetSummary
	call(t, ts, admin, "GET", "/api/v1/summary", nil, &sum)
	if sum.Backup == nil || sum.Backup.Warning == "" {
		t.Fatalf("summary: %+v", sum.Backup)
	}
	// The tick retries within the hour after a failure, once S3 works again.
	fs.mu.Lock()
	fs.fail = false
	fs.mu.Unlock()
	clock = clock.Add(61 * time.Minute)
	s.backupTick(t.Context(), clock)
	s.bg.Wait()
	st = api.BackupStatus{}
	call(t, ts, admin, "GET", "/api/v1/backup/status", nil, &st)
	if st.LastError != "" || st.Warning != "" {
		t.Fatalf("retry: %+v", st)
	}
}

func TestBackupsOffWarns(t *testing.T) {
	_, ts := setup(t)
	var st api.BackupStatus
	call(t, ts, admin, "GET", "/api/v1/backup/status", nil, &st)
	if st.Enabled || !strings.Contains(st.Warning, "-backup-dir") {
		t.Fatalf("off: %+v", st)
	}
	if code := call(t, ts, admin, "POST", "/api/v1/backup/run", nil, nil); code != 400 {
		t.Fatalf("run while off: %d", code)
	}
}

func keysOf(m map[string][]byte) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestSecureURL(t *testing.T) {
	for u, want := range map[string]bool{
		"https://s3.example.com/b/": true, "http://localhost:9000/b/": true, "http://127.0.0.1:9000/b/": true, "http://[::1]/b": true,
		"http://minio.lan:9000/b/": false, "http://10.0.0.5/b": false, "ftp://x/b": false, "not a url": false,
	} {
		if got := SecureURL(u); got != want {
			t.Errorf("%s: %v", u, got)
		}
	}
}

// A backup downloaded by hand is encrypted like the automatic ones, and a
// dashboard session needs a recent sign-in to download one: it holds the
// server's keys.
func TestBackupDownloadEncrypted(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	r := newStepUpRig(t, func(c *Config) {
		c.Backup = BackupConfig{Dir: t.TempDir(), EncryptTo: []age.Recipient{id.Recipient()}}
	})
	get := func(token string) *http.Response {
		req, _ := http.NewRequest("GET", r.ts.URL+"/api/v1/backup", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	resp := get(r.sess)
	archive, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get(backupEncryptedHeader) != "age" ||
		!strings.HasSuffix(resp.Header.Get("Content-Disposition"), `.tar.gz.age"`) {
		t.Fatalf("download: %d %v", resp.StatusCode, resp.Header)
	}
	if bytes.Contains(archive, []byte("armada.db")) {
		t.Fatal("the archive is readable without the identity")
	}
	// Without the identity it can't be restored; with it, it can.
	if _, err := MaybeDecrypt(bytes.NewReader(archive), nil); err == nil || !strings.Contains(err.Error(), "-backup-identity") {
		t.Fatalf("no identity: %v", err)
	}
	plain, err := MaybeDecrypt(bytes.NewReader(archive), []byte(id.String()))
	if err != nil {
		t.Fatal(err)
	}
	if info, err := VerifyBackup(plain, t.TempDir()); err != nil || len(info.SigningKey) == 0 {
		t.Fatalf("verify: %+v %v", info, err)
	}
	if evs := r.events("server.backup"); len(evs) != 1 || !strings.Contains(evs[0].Message, "encrypted for the backup recipients") {
		t.Fatalf("events: %+v", evs)
	}

	// A stale session must confirm first; the CLI's token doesn't.
	r.wait(11 * time.Minute)
	var su api.StepUpRequired
	if c := r.do("GET", "/api/v1/backup", nil, &su); c != 403 || !su.StepUpRequired || !strings.Contains(su.Action, "download a backup") {
		t.Fatalf("stale session: %d %+v", c, su)
	}
	if resp := get(admin); resp.StatusCode != 200 {
		t.Fatalf("admin token: %d", resp.StatusCode)
	} else {
		resp.Body.Close()
	}

	// Without recipients it stays a plain .tar.gz, as before.
	_, ts := setup(t)
	req, _ := http.NewRequest("GET", ts.URL+"/api/v1/backup", nil)
	req.Header.Set("Authorization", "Bearer "+admin)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get(backupEncryptedHeader) != "" || resp.Header.Get("Content-Type") != "application/gzip" {
		t.Fatalf("plain download: %d %v", resp.StatusCode, resp.Header)
	}
}
