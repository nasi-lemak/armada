//go:build !linux

package agent

import (
	"io/fs"
	"path/filepath"
)

// flushTree has everything under dir on disk.
func flushTree(dir string) error {
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir():
			return syncDir(p)
		case !d.Type().IsRegular():
			return nil
		}
		return flushFile(p)
	})
}

// flushDisks: only Linux promises that everything is on disk when sync
// returns; elsewhere installers flush what they write themselves.
func flushDisks() {}
