package hwkey

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// open connects to the TPM. device is a device file, a Unix socket (a
// software TPM such as swtpm), or "" for the system's TPM.
func open(device string) (transport.TPMCloser, error) {
	if device == "" {
		t, err := openSystem()
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrNoTPM, err)
		}
		return t, nil
	}
	fi, err := os.Stat(device)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoTPM, err)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		t, err := openDevice(device)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrNoTPM, err)
		}
		return t, nil
	}
	conn, err := net.DialTimeout("unix", device, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoTPM, err)
	}
	t := &socketTPM{conn: conn}
	// Nothing has started a software TPM yet, unlike the system's.
	if _, err := (tpm2.Startup{StartupType: tpm2.TPMSUClear}).Execute(t); err != nil && !errors.Is(err, tpm2.TPMRCInitialize) {
		t.Close()
		return nil, fmt.Errorf("%w: start %s: %w", ErrNoTPM, device, err)
	}
	return t, nil
}

// socketTPM speaks plain TPM commands and responses over a stream.
type socketTPM struct{ conn net.Conn }

// socketTimeout bounds one command: software TPMs answer at once.
const socketTimeout = 30 * time.Second

const maxTPMResponse = 64 << 10

func (s *socketTPM) Send(cmd []byte) ([]byte, error) {
	if err := s.conn.SetDeadline(time.Now().Add(socketTimeout)); err != nil {
		return nil, err
	}
	if _, err := s.conn.Write(cmd); err != nil {
		return nil, err
	}
	hdr := make([]byte, 10) // tag, size, response code
	if _, err := io.ReadFull(s.conn, hdr); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[2:])
	if n < 10 || n > maxTPMResponse {
		return nil, fmt.Errorf("the TPM sent a response of %d bytes", n)
	}
	resp := append(hdr, make([]byte, n-10)...)
	_, err := io.ReadFull(s.conn, resp[10:])
	return resp, err
}

func (s *socketTPM) Close() error { return s.conn.Close() }
