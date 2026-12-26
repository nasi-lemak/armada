// Package disk tells how much room a file system has, and when it ran out.
package disk

import (
	"errors"
	"strings"
	"syscall"
)

// Full reports whether err says that there is no room left.
func Full(err error) bool {
	return err != nil && (errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) ||
		strings.Contains(err.Error(), "not enough space on the disk")) // Windows
}
