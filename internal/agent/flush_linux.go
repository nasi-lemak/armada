package agent

import (
	"os"

	"golang.org/x/sys/unix"
)

// flushTree has everything under dir on disk.
func flushTree(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := unix.Syncfs(int(d.Fd())); err != nil {
		return os.NewSyscallError("syncfs", err)
	}
	return nil
}

// flushDisks has everything written so far, by anyone, on disk.
func flushDisks() { unix.Sync() }
