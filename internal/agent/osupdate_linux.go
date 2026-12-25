package agent

import (
	"errors"
	"syscall"
)

// systemReadOnly reports whether /usr can't be written whoever asks: a
// service sandbox (ProtectSystem) or an image-based system.
func systemReadOnly() bool {
	return errors.Is(syscall.Access("/usr", 2 /* W_OK */), syscall.EROFS)
}
