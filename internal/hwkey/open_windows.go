package hwkey

import (
	"errors"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/windowstpm"
)

// SystemDevice names the TPM for messages: Windows shares it through its
// TPM Base Services.
const SystemDevice = "TPM Base Services"

func openSystem() (transport.TPMCloser, error) {
	t, err := windowstpm.Open()
	if err != nil {
		return nil, err // t isn't nil then
	}
	return t, nil
}

func openDevice(string) (transport.TPMCloser, error) {
	return nil, errors.New("on Windows only the system's TPM or a socket can be used")
}
