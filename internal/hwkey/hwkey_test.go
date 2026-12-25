package hwkey

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nasi-lemak/armada/internal/hwkey/tpmtest"
)

func verify(t *testing.T, k *Key, msg string, sig []byte) {
	t.Helper()
	pub, err := ParsePublicKey(k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(msg))
	if !ecdsa.VerifyASN1(pub, sum[:], sig) {
		t.Fatal("signature doesn't verify")
	}
}

func TestKey(t *testing.T) {
	tpm := tpmtest.New(t)
	k, err := Create(tpm.Path)
	if err != nil {
		t.Fatal(err)
	}
	if k.Kind != KindTPM || k.Maker != "TEST" || k.Parent != parentOwner {
		t.Fatalf("key: %+v", k)
	}
	// As the agent does: save it, read it back.
	b, err := json.Marshal(k)
	if err != nil {
		t.Fatal(err)
	}
	var saved Key
	if err := json.Unmarshal(b, &saved); err != nil {
		t.Fatal(err)
	}
	sig, err := saved.Sign(tpm.Path, []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	verify(t, k, "hello", sig)
	if n := tpm.Loaded(); n != 0 {
		t.Errorf("%d keys left loaded in the TPM", n)
	}

	// The copy on another machine is worth nothing.
	other := tpmtest.New(t)
	if _, err := saved.Sign(other.Path, []byte("hello")); !errors.Is(err, ErrOtherTPM) {
		t.Errorf("another TPM: %v", err)
	}
	if n := other.Loaded(); n != 0 || other.Signed() != 0 {
		t.Errorf("the other TPM: %d loaded, %d signed", n, other.Signed())
	}
	tpm.Clear()
	if _, err := saved.Sign(tpm.Path, []byte("hello")); !errors.Is(err, ErrOtherTPM) {
		t.Errorf("a cleared TPM: %v", err)
	}
}

func TestKeyUnderSRK(t *testing.T) {
	tpm := tpmtest.New(t)
	tpm.LockOwner()
	k, err := Create(tpm.Path)
	if err != nil {
		t.Fatal(err)
	}
	if k.Parent != parentSRK {
		t.Fatalf("parent %q", k.Parent)
	}
	sig, err := k.Sign(tpm.Path, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	verify(t, k, "x", sig)
}

func TestNoTPM(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nothing")
	if _, err := Create(missing); !errors.Is(err, ErrNoTPM) {
		t.Errorf("no device: %v", err)
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Probe(file); !errors.Is(err, ErrNoTPM) {
		t.Errorf("an ordinary file: %v", err)
	}
	tpm := tpmtest.New(t)
	tpm.Break(true)
	if _, err := Probe(tpm.Path); !errors.Is(err, ErrNoTPM) {
		t.Errorf("a broken TPM: %v", err)
	}
}

func TestDamagedKey(t *testing.T) {
	tpm := tpmtest.New(t)
	k, err := Create(tpm.Path)
	if err != nil {
		t.Fatal(err)
	}
	other, err := Create(tpm.Path)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(k *Key){
		"private cut short": func(k *Key) { k.Private = k.Private[:5] },
		"public cut short":  func(k *Key) { k.Public = k.Public[:5] },
		"private changed": func(k *Key) {
			k.Private = append([]byte{}, k.Private...)
			k.Private[10] ^= 1
		},
		"another key's public half": func(k *Key) { k.PublicKey = other.PublicKey },
		"kind":                      func(k *Key) { k.Kind = "software" },
		"parent":                    func(k *Key) { k.Parent = "" },
		"no public key":             func(k *Key) { k.PublicKey = "" },
	} {
		c := *k
		change(&c)
		if sig, err := c.Sign(tpm.Path, []byte("x")); err == nil {
			t.Errorf("%s: signed (%d bytes)", name, len(sig))
		}
	}
	if _, err := (*Key)(nil).Sign(tpm.Path, nil); err == nil {
		t.Error("a nil key signed")
	}
}

// TestRealTPM runs against a real TPM 2.0 (or swtpm, as in CI): set
// ARMADA_TEST_TPM to its device file or socket, or "system". With
// ARMADA_TEST_TPM2, a second one, it checks a copied key is refused there.
func TestRealTPM(t *testing.T) {
	dev := os.Getenv("ARMADA_TEST_TPM")
	if dev == "" {
		t.Skip("ARMADA_TEST_TPM isn't set")
	}
	dev = strings.TrimPrefix(dev, "system")
	k, err := Create(dev)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("TPM by %q, key under %q", k.Maker, k.Parent)
	for range 5 { // more than a TPM has room for, if any were left loaded
		sig, err := k.Sign(dev, []byte("armada"))
		if err != nil {
			t.Fatal(err)
		}
		verify(t, k, "armada", sig)
	}
	second := os.Getenv("ARMADA_TEST_TPM2")
	if second == "" {
		return
	}
	if _, err := Create(second); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Sign(second, []byte("armada")); !errors.Is(err, ErrOtherTPM) {
		t.Fatalf("a second TPM and a copied key: %v", err)
	}
}
