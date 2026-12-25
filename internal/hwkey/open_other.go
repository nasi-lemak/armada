//go:build !linux && !windows

package hwkey

import (
	"errors"

	"github.com/google/go-tpm/tpm2/transport"
)

// SystemDevice is empty: there is no TPM support here. Macs have a Secure
// Enclave instead, which only signed apps with an entitlement may use.
const SystemDevice = ""

var errUnsupported = errors.New("hardware keys need a TPM, on Linux or Windows")

func openSystem() (transport.TPMCloser, error) { return nil, errUnsupported }

func openDevice(string) (transport.TPMCloser, error) { return nil, errUnsupported }
