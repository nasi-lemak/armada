package hwkey

import (
	"errors"
	"os"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

// SystemDevice is the kernel's TPM device. The "rm" one shares the TPM
// between programs and frees what each leaves loaded.
const SystemDevice = "/dev/tpmrm0"

func openSystem() (transport.TPMCloser, error) {
	t, err := linuxtpm.Open(SystemDevice)
	if errors.Is(err, os.ErrNotExist) {
		if _, serr := os.Stat("/dev/tpm0"); serr == nil {
			return nil, errors.New("this TPM is a 1.2 one, or the kernel is older than 4.12 (there is a /dev/tpm0 but no " + SystemDevice + ")")
		}
	}
	return t, err
}

func openDevice(path string) (transport.TPMCloser, error) { return linuxtpm.Open(path) }
