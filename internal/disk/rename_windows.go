package disk

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// Rename replaces dst with src. Windows refuses that while anyone has the
// file open, which a virus scanner, a backup or a reader does for moments at
// a time, so it is tried for two seconds.
func Rename(src, dst string) error {
	wait := 5 * time.Millisecond
	for end := time.Now().Add(2 * time.Second); ; {
		err := os.Rename(src, dst)
		if err == nil || !inUse(err) || time.Now().After(end) {
			return err
		}
		time.Sleep(wait)
		wait = min(2*wait, 200*time.Millisecond)
	}
}

func inUse(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_SHARING_VIOLATION) ||
		errors.Is(err, windows.ERROR_LOCK_VIOLATION) || errors.Is(err, windows.ERROR_USER_MAPPED_FILE)
}
