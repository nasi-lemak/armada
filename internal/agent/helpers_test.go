package agent

import (
	"crypto/ed25519"
	"testing"
	"time"
)

func testTime(h, m int) time.Time { return time.Date(2026, 1, 1, h, m, 0, 0, time.Local) }

type (
	edKey = ed25519.PrivateKey
	edPub = ed25519.PublicKey
)

func edSign(k edKey, msg []byte) []byte { return ed25519.Sign(k, msg) }

// The supervisor and the agent must use the same folder when the config
// doesn't name one.
func TestParseConfigStateDir(t *testing.T) {
	for in, want := range map[string]string{"": DefaultStateDir(), `{"server_url":"https://x"}`: DefaultStateDir(), `{"state_dir":"/x"}`: "/x"} {
		if c, err := ParseConfig([]byte(in)); err != nil || c.StateDir != want {
			t.Errorf("%q: %+v %v", in, c, err)
		}
	}
}
