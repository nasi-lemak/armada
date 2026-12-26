//go:build !unix && !windows

package disk

import "errors"

func Space(string) (uint64, uint64, error) {
	return 0, 0, errors.New("not supported on this system")
}
