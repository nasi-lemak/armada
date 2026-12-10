package agent

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// Files the agent writes for the server (managed config, certificates) go
// into folders that other users may be able to write to: an application's
// own config folder, say. The agent runs as root, so it must not follow a
// link someone else put there. Each write goes through an os.Root for the
// file's folder (which refuses links that lead out of it), into a temporary
// file created exclusively under a random name, with permissions and owner
// set on the open file, then renamed over the target (which replaces a link
// rather than following it).

// maxManagedFile bounds what the agent reads back from a managed file.
const maxManagedFile = 16 << 20

// writeFileSafe replaces path with b. uid and gid, if not -1, set the owner.
func writeFileSafe(path string, b []byte, mode fs.FileMode, uid, gid int) error {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer root.Close()
	name := filepath.Base(path)
	var rnd [8]byte
	rand.Read(rnd[:])
	tmp := "." + name + ".armada-" + hex.EncodeToString(rnd[:])
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode&0o777)
	if err != nil {
		return explainReadOnly(err, filepath.Dir(path))
	}
	fail := func(err error) error {
		f.Close()
		root.Remove(tmp)
		return err
	}
	if _, err := f.Write(b); err != nil {
		return fail(err)
	}
	if err := f.Chmod(mode & 0o777); err != nil { // umask may have narrowed it
		return fail(err)
	}
	if uid >= 0 {
		if err := f.Chown(uid, gid); err != nil {
			return fail(err)
		}
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		root.Remove(tmp)
		return err
	}
	if err := root.Rename(tmp, name); err != nil {
		root.Remove(tmp)
		return err
	}
	return nil
}

// errNotRegular: something other than a plain file is where the agent
// manages one.
var errNotRegular = errors.New("is not a regular file")

// readFileSafe reads a managed file, if there is one. A link, folder or
// anything else there is an error: the agent doesn't read or replace what
// it didn't write.
func readFileSafe(path string) (data []byte, mode fs.FileMode, exists bool, err error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, false, nil
	}
	if err != nil {
		return nil, 0, false, err
	}
	defer root.Close()
	name := filepath.Base(path)
	fi, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, false, nil
	}
	if err != nil {
		return nil, 0, false, err
	}
	if !fi.Mode().IsRegular() {
		return nil, 0, false, fmt.Errorf("%s %w (a link or folder?); the agent only replaces files it can read safely", path, errNotRegular)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, 0, false, err
	}
	defer f.Close()
	// It may have been swapped since Lstat: check what was opened.
	if fi, err = f.Stat(); err != nil {
		return nil, 0, false, err
	}
	if !fi.Mode().IsRegular() {
		return nil, 0, false, fmt.Errorf("%s %w", path, errNotRegular)
	}
	if fi.Size() > maxManagedFile {
		return nil, 0, false, fmt.Errorf("%s is larger than %d MB", path, maxManagedFile>>20)
	}
	data, err = io.ReadAll(io.LimitReader(f, maxManagedFile+1))
	if err != nil {
		return nil, 0, false, err
	}
	if len(data) > maxManagedFile {
		return nil, 0, false, fmt.Errorf("%s is larger than %d MB", path, maxManagedFile>>20)
	}
	return data, fi.Mode().Perm(), true, nil
}
