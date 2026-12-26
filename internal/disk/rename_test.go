package disk

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A file that someone reads for a moment is replaced all the same.
func TestRenameOverAnOpenFile(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "new"), filepath.Join(dir, "record")
	for p, s := range map[string]string{src: "new", dst: "old"} {
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f, err := os.Open(dst)
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	go func() {
		time.Sleep(200 * time.Millisecond)
		f.Close()
		close(closed)
	}()
	if err := Rename(src, dst); err != nil {
		t.Fatal(err)
	}
	<-closed
	if b, _ := os.ReadFile(dst); string(b) != "new" {
		t.Errorf("holds %q", b)
	}
	if err := Rename(src, dst); err == nil {
		t.Error("renaming a file that isn't there worked")
	}
}
