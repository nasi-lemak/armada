//go:build !unix && !windows

package server

import (
	"errors"
	"os"
)

func tryLock(*os.File) error { return errors.ErrUnsupported }
