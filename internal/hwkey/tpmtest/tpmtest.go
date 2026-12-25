// Package tpmtest is a stand-in TPM for tests: it answers, over a Unix
// socket, the few TPM 2.0 commands internal/hwkey sends. Each TPM has its
// own seed, and like a real one refuses keys another made. The real thing
// is tested against swtpm in CI (scripts/ci.sh test_tpm).
package tpmtest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

// TPM is a stand-in TPM.
type TPM struct {
	// Path is the socket to give as the TPM device.
	Path string

	mu     sync.Mutex
	seed   []byte
	auth   bool // the owner hierarchy has a password
	broken bool
	keys   map[tpm2.TPMHandle]*ecdsa.PrivateKey // nil for a storage key
	next   tpm2.TPMHandle
	signed int
}

// New starts a TPM that stops with the test.
func New(t testing.TB) *TPM {
	t.Helper()
	dir, err := os.MkdirTemp("", "tpm") // short: socket paths are limited
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	tpm := &TPM{Path: filepath.Join(dir, "sock"), seed: make([]byte, 32), keys: map[tpm2.TPMHandle]*ecdsa.PrivateKey{}, next: 0x80000000}
	rand.Read(tpm.seed)
	l, err := net.Listen("unix", tpm.Path)
	if err != nil {
		t.Skip("no Unix sockets here: ", err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go tpm.serve(c)
		}
	}()
	return tpm
}

// Clear does what clearing a TPM in the firmware does: every key it made
// is gone.
func (t *TPM) Clear() { t.set(func() { rand.Read(t.seed) }) }

// LockOwner gives the owner hierarchy a password.
func (t *TPM) LockOwner() { t.set(func() { t.auth = true }) }

// Break makes every command fail (or work again).
func (t *TPM) Break(broken bool) { t.set(func() { t.broken = broken }) }

// Signed is how many signatures it made; Loaded, how many keys were left
// in it.
func (t *TPM) Signed() (n int) { t.set(func() { n = t.signed }); return }
func (t *TPM) Loaded() (n int) { t.set(func() { n = len(t.keys) }); return }

func (t *TPM) set(fn func()) {
	t.mu.Lock()
	defer t.mu.Unlock()
	fn()
}

func (t *TPM) serve(c net.Conn) {
	defer c.Close()
	for {
		hdr := make([]byte, 10)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return
		}
		body := make([]byte, binary.BigEndian.Uint32(hdr[2:])-10)
		if _, err := io.ReadFull(c, body); err != nil {
			return
		}
		t.mu.Lock()
		resp := t.answer(tpm2.TPMST(binary.BigEndian.Uint16(hdr)), tpm2.TPMCC(binary.BigEndian.Uint32(hdr[6:])), body)
		t.mu.Unlock()
		if _, err := c.Write(resp); err != nil {
			return
		}
	}
}

func fail(rc tpm2.TPMRC) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(tpm2.TPMSTNoSessions))
	b = binary.BigEndian.AppendUint32(b, 10)
	return binary.BigEndian.AppendUint32(b, uint32(rc))
}

// ok builds a response: handles, then parameters (their size first, and a
// password session's acknowledgement after, if the command had a session).
func ok(tag tpm2.TPMST, handles, params []byte) []byte {
	body := append([]byte{}, handles...)
	if tag == tpm2.TPMSTSessions {
		body = binary.BigEndian.AppendUint32(body, uint32(len(params)))
		body = append(body, params...)
		body = append(body, 0, 0, 1, 0, 0) // no nonce, continueSession, no HMAC
	} else {
		body = append(body, params...)
	}
	b := binary.BigEndian.AppendUint16(nil, uint16(tag))
	b = binary.BigEndian.AppendUint32(b, uint32(10+len(body)))
	b = binary.BigEndian.AppendUint32(b, 0)
	return append(b, body...)
}

func handle(h tpm2.TPMHandle) []byte { return binary.BigEndian.AppendUint32(nil, uint32(h)) }

// params unmarshals a command's parameters. tpm2.UnmarshalCommand wants the
// names of the handles before them; any well-formed ones do.
func params[C tpm2.Command[R, *R], R any](cc tpm2.TPMCC, handles int, body []byte) (C, bool) {
	b := binary.BigEndian.AppendUint32(nil, uint32(cc))
	for range handles {
		b = append(b, handle(tpm2.TPMRHOwner)...)
	}
	cmd, err := tpm2.UnmarshalCommand[C](append(b, body...))
	return cmd, err == nil
}

// template is the public template of a Create or CreatePrimary command
// (nil if it can't be read), after its sensitive part.
func template(body []byte) *tpm2.TPMTPublic {
	if len(body) < 2 || len(body) < 2+int(binary.BigEndian.Uint16(body)) {
		return nil
	}
	body = body[2+binary.BigEndian.Uint16(body):]
	if len(body) < 2 || len(body) < 2+int(binary.BigEndian.Uint16(body)) {
		return nil
	}
	b, err := tpm2.Unmarshal[tpm2.TPM2BPublic](body[:2+binary.BigEndian.Uint16(body)])
	if err != nil {
		return nil
	}
	pub, err := b.Contents()
	if err != nil {
		return nil
	}
	return pub
}

func result[C tpm2.Command[R, *R], R any](cmd C, r *R) []byte {
	b, err := tpm2.MarshalResponse(cmd, r)
	if err != nil {
		panic(err)
	}
	return b[8:] // after the response and command codes
}

func (t *TPM) answer(tag tpm2.TPMST, cc tpm2.TPMCC, body []byte) []byte {
	if t.broken {
		return fail(tpm2.TPMRCFailure)
	}
	var h tpm2.TPMHandle
	if tag == tpm2.TPMSTSessions { // one handle, then the authorization area
		h = tpm2.TPMHandle(binary.BigEndian.Uint32(body))
		n := binary.BigEndian.Uint32(body[4:])
		body = body[8+n:]
	}
	switch cc {
	case tpm2.TPMCCStartup:
		return fail(tpm2.TPMRCInitialize) // already started
	case tpm2.TPMCCGetCapability:
		cmd := tpm2.GetCapability{}
		return ok(tag, nil, result(cmd, &tpm2.GetCapabilityResponse{CapabilityData: tpm2.TPMSCapabilityData{
			Capability: tpm2.TPMCapTPMProperties,
			Data: tpm2.NewTPMUCapabilities(tpm2.TPMCapTPMProperties, &tpm2.TPMLTaggedTPMProperty{
				TPMProperty: []tpm2.TPMSTaggedProperty{{Property: tpm2.TPMPTManufacturer, Value: binary.BigEndian.Uint32([]byte("TEST"))}}}),
		}}))
	case tpm2.TPMCCFlushContext:
		delete(t.keys, tpm2.TPMHandle(binary.BigEndian.Uint32(body)))
		return ok(tag, nil, nil)
	case tpm2.TPMCCReadPublic:
		if tpm2.TPMHandle(binary.BigEndian.Uint32(body)) != 0x81000001 {
			return fail(tpm2.TPMRCHandle)
		}
		return ok(tag, nil, result(tpm2.ReadPublic{}, &tpm2.ReadPublicResponse{OutPublic: tpm2.New2B(tpm2.ECCSRKTemplate), Name: name(tpm2.ECCSRKTemplate)}))
	case tpm2.TPMCCCreatePrimary:
		if t.auth {
			return fail(tpm2.TPMRCBadAuth)
		}
		pub := template(body)
		if pub == nil || h != tpm2.TPMRHOwner {
			return fail(tpm2.TPMRCValue)
		}
		if !pub.ObjectAttributes.Restricted || !pub.ObjectAttributes.Decrypt {
			return fail(tpm2.TPMRCAttributes)
		}
		return ok(tag, handle(t.load(nil)), result(tpm2.CreatePrimary{}, &tpm2.CreatePrimaryResponse{OutPublic: tpm2.New2B(*pub), CreationTicket: ticket, Name: name(*pub)}))
	case tpm2.TPMCCCreate:
		pub := template(body)
		if pub == nil || !t.parent(h) {
			return fail(tpm2.TPMRCValue)
		}
		// What makes the key safe to rely on: it can't leave this TPM.
		if a := pub.ObjectAttributes; !a.FixedTPM || !a.FixedParent || !a.SensitiveDataOrigin || !a.SignEncrypt || a.Restricted {
			return fail(tpm2.TPMRCAttributes)
		}
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return fail(tpm2.TPMRCFailure)
		}
		d, _ := key.Bytes()
		pt, _ := key.PublicKey.Bytes() // 04 || X || Y
		pub.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{X: tpm2.TPM2BECCParameter{Buffer: pt[1:33]}, Y: tpm2.TPM2BECCParameter{Buffer: pt[33:]}})
		out := tpm2.New2B(*pub)
		return ok(tag, nil, result(tpm2.Create{}, &tpm2.CreateResponse{OutPrivate: tpm2.TPM2BPrivate{Buffer: t.wrap(d, out)}, OutPublic: out, CreationTicket: ticket}))
	case tpm2.TPMCCLoad:
		cmd, good := params[tpm2.Load](cc, 1, body)
		if !good || !t.parent(h) {
			return fail(tpm2.TPMRCValue)
		}
		b := cmd.InPrivate.Buffer
		if len(b) != 64 || !hmac.Equal(b, t.wrap(b[32:], cmd.InPublic)) {
			return fail(tpm2.TPMRCIntegrity)
		}
		key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), b[32:])
		if err != nil {
			return fail(tpm2.TPMRCSensitive)
		}
		pub, err := cmd.InPublic.Contents()
		if err != nil {
			return fail(tpm2.TPMRCValue)
		}
		return ok(tag, handle(t.load(key)), result(cmd, &tpm2.LoadResponse{Name: name(*pub)}))
	case tpm2.TPMCCSign:
		cmd, good := params[tpm2.Sign](cc, 1, body)
		key := t.keys[h]
		if !good || key == nil {
			return fail(tpm2.TPMRCHandle)
		}
		r, s, err := ecdsa.Sign(rand.Reader, key, cmd.Digest.Buffer)
		if err != nil {
			return fail(tpm2.TPMRCFailure)
		}
		t.signed++
		return ok(tag, nil, result(cmd, &tpm2.SignResponse{Signature: tpm2.TPMTSignature{SigAlg: tpm2.TPMAlgECDSA,
			Signature: tpm2.NewTPMUSignature(tpm2.TPMAlgECDSA, &tpm2.TPMSSignatureECC{Hash: tpm2.TPMAlgSHA256,
				SignatureR: tpm2.TPM2BECCParameter{Buffer: r.FillBytes(make([]byte, 32))}, SignatureS: tpm2.TPM2BECCParameter{Buffer: s.FillBytes(make([]byte, 32))}})}}))
	}
	return fail(tpm2.TPMRCCommandCode)
}

var ticket = tpm2.TPMTTKCreation{Tag: tpm2.TPMSTCreation, Hierarchy: tpm2.TPMRHOwner}

func (t *TPM) load(k *ecdsa.PrivateKey) tpm2.TPMHandle {
	t.next++
	t.keys[t.next] = k
	return t.next
}

// parent reports whether h is a storage key.
func (t *TPM) parent(h tpm2.TPMHandle) bool {
	k, loaded := t.keys[h]
	return h == 0x81000001 || loaded && k == nil
}

// wrap is the private key after a MAC of it and its public half under this
// TPM's seed (not encrypted: this is a test double).
func (t *TPM) wrap(d []byte, pub tpm2.TPM2BPublic) []byte {
	m := hmac.New(sha256.New, t.seed)
	m.Write(d)
	m.Write(tpm2.Marshal(pub))
	return append(m.Sum(nil), bytes.Clone(d)...)
}

func name(pub tpm2.TPMTPublic) tpm2.TPM2BName {
	n, err := tpm2.ObjectName(&pub)
	if err != nil {
		panic(err)
	}
	return *n
}
