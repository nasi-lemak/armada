//go:build !windows

package disk

import "os"

// Rename replaces dst with src. Only Windows minds that someone has the file
// open.
func Rename(src, dst string) error { return os.Rename(src, dst) }
