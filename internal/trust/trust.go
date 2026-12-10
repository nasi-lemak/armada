// Package trust is Armada's release trust: who may sign releases, and how a
// device checks that a release was signed by them. It follows the ideas of
// The Update Framework (TUF), cut down to what a fleet needs:
//
//   - Root: a small set of keys kept offline (on a laptop, a hardware token,
//     a safe). The root document lists them and how many must sign
//     (threshold). Each new root is signed by the previous root's keys and
//     by its own, so devices follow a key rotation without being touched.
//   - Delegations: signed by the root, they name the keys allowed to sign
//     releases (the server's online key, a CI key), optionally only for some
//     packages, and expire. Each new list has a higher version; devices
//     never go back to an older one, so a removed key stays removed.
//   - Release manifest: signed by a delegated key, it binds a release's
//     package, version, digest, size, platform and security version.
//     Devices refuse a release whose security version is below one they
//     have already accepted for that package (anti-rollback).
//
// Every document travels as an Envelope: the signed JSON plus signatures
// over a domain-separated message ("armada-trust-v1", the document type,
// the document in canonical form), so a signature on one kind of document
// can't be passed off as another. The canonical form (keys sorted, no
// spaces, numbers as written) means storing, pretty-printing or
// re-encoding a document changes neither its signatures nor its hash.
package trust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"
)

// Document types.
const (
	TypeRoot        = "root"
	TypeDelegations = "delegations"
	TypeRelease     = "release"
)

// Limits on what a document may hold (they come from the server, which a
// device does not trust).
const (
	maxKeys       = 32
	maxSignatures = 32
	maxPackages   = 256
	maxDocBytes   = 64 << 10
)

// Key is a public key and its ID (hex SHA-256 of the key, first 16 bytes).
type Key struct {
	ID     string `json:"id"`
	Public string `json:"public"` // base64 ed25519
}

// KeyFor returns the Key for an ed25519 public key.
func KeyFor(pub ed25519.PublicKey) Key {
	return Key{ID: KeyID(pub), Public: base64.StdEncoding.EncodeToString(pub)}
}

// KeyID is the ID of an ed25519 public key.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:16])
}

func (k Key) public() (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(k.Public)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("key %s: not an ed25519 public key", k.ID)
	}
	if KeyID(b) != k.ID {
		return nil, fmt.Errorf("key %s: ID doesn't match the key", k.ID)
	}
	return b, nil
}

// Root lists the root keys. Threshold of them must sign the delegations and
// the next root.
type Root struct {
	Type      string    `json:"type"`
	Version   int       `json:"version"`
	Keys      []Key     `json:"keys"`
	Threshold int       `json:"threshold"`
	Created   time.Time `json:"created"`
}

// Delegation allows a key to sign releases: of the listed packages, or of
// every package when Packages is empty.
type Delegation struct {
	Name     string   `json:"name"`
	Key      Key      `json:"key"`
	Packages []string `json:"packages,omitempty"`
}

// Covers reports whether the delegation lets its key sign pkg.
func (d Delegation) Covers(pkg string) bool {
	return len(d.Packages) == 0 || slices.Contains(d.Packages, pkg)
}

// Delegations is the root-signed list of release keys.
type Delegations struct {
	Type    string       `json:"type"`
	Version int          `json:"version"`
	Expires time.Time    `json:"expires"`
	Keys    []Delegation `json:"keys"`
}

// Find returns the delegation for a key ID.
func (d *Delegations) Find(keyID string) (Delegation, bool) {
	for _, k := range d.Keys {
		if k.Key.ID == keyID {
			return k, true
		}
	}
	return Delegation{}, false
}

// Manifest describes one release artifact.
type Manifest struct {
	Type    string `json:"type"`
	Package string `json:"package"`
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
	OS      string `json:"os,omitempty"`
	Arch    string `json:"arch,omitempty"`
	// SecurityVersion only goes up: a device refuses a release of the
	// package with a lower one than it has already accepted.
	SecurityVersion int64 `json:"security_version"`
	// VersionCode is the Android versionCode for APKs.
	VersionCode int64 `json:"version_code,omitempty"`
}

// Signature is one key's signature over an envelope.
type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"` // base64
}

// Envelope is a signed document: the exact bytes signed and the signatures.
type Envelope struct {
	Signed     json.RawMessage `json:"signed"`
	Signatures []Signature     `json:"signatures"`
}

// canonical is the document's canonical form: decoded and encoded again
// with Go's encoder (object keys sorted, no insignificant space, numbers
// kept exactly as written).
func canonical(signed []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(signed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after the document")
	}
	return json.Marshal(v)
}

func message(typ string, signed []byte) ([]byte, error) {
	c, err := canonical(signed)
	if err != nil {
		return nil, err
	}
	return append([]byte("armada-trust-v1\n"+typ+"\n"), c...), nil
}

// Sign encodes doc (which must have its Type set to typ) and signs it with
// each key.
func Sign(typ string, doc any, keys ...ed25519.PrivateKey) (*Envelope, error) {
	b, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	var head struct{ Type string }
	if json.Unmarshal(b, &head) != nil || head.Type != typ {
		return nil, fmt.Errorf("document type is %q, not %q", head.Type, typ)
	}
	e := &Envelope{Signed: b}
	for _, k := range keys {
		if err := e.AddSignature(typ, k); err != nil {
			return nil, err
		}
	}
	return e, nil
}

// AddSignature signs the envelope with one more key (replacing an earlier
// signature by the same key).
func (e *Envelope) AddSignature(typ string, k ed25519.PrivateKey) error {
	msg, err := message(typ, e.Signed)
	if err != nil {
		return err
	}
	id := KeyID(k.Public().(ed25519.PublicKey))
	e.Signatures = slices.DeleteFunc(e.Signatures, func(s Signature) bool { return s.KeyID == id })
	e.Signatures = append(e.Signatures, Signature{KeyID: id, Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(k, msg))})
	return nil
}

// Hash identifies an envelope's document ("sha256:<hex>" of its canonical
// form). Signatures aren't part of it, so adding one doesn't change it.
func (e *Envelope) Hash() string {
	b, err := canonical(e.Signed)
	if err != nil {
		b = e.Signed // not a document; its hash matches no real one
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// checkSigned verifies that threshold distinct keys among keys signed e.
func (e *Envelope) checkSigned(typ string, keys []Key, threshold int) error {
	if len(e.Signed) > maxDocBytes || len(e.Signatures) > maxSignatures {
		return errors.New("document too large")
	}
	if threshold < 1 {
		return errors.New("threshold must be at least 1")
	}
	msg, err := message(typ, e.Signed)
	if err != nil {
		return fmt.Errorf("%s document: %w", typ, err)
	}
	good := map[string]bool{}
	for _, s := range e.Signatures {
		i := slices.IndexFunc(keys, func(k Key) bool { return k.ID == s.KeyID })
		if i < 0 || good[s.KeyID] {
			continue
		}
		pub, err := keys[i].public()
		if err != nil {
			continue
		}
		sig, err := base64.StdEncoding.DecodeString(s.Sig)
		if err == nil && ed25519.Verify(pub, msg, sig) {
			good[s.KeyID] = true
		}
	}
	if len(good) < threshold {
		return fmt.Errorf("%s needs %d valid signature(s) from its keys, has %d", typ, threshold, len(good))
	}
	return nil
}

// decode reads the signed document, checking its type. Unknown fields are
// refused: a document a device doesn't fully understand isn't trusted.
func decode(e *Envelope, typ string, v any) error {
	if e == nil || len(e.Signed) == 0 {
		return fmt.Errorf("no %s document", typ)
	}
	if len(e.Signed) > maxDocBytes {
		return errors.New("document too large")
	}
	dec := json.NewDecoder(bytes.NewReader(e.Signed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%s document: %w", typ, err)
	}
	var head struct{ Type string }
	_ = json.Unmarshal(e.Signed, &head)
	if head.Type != typ {
		return fmt.Errorf("expected a %s document, got %q", typ, head.Type)
	}
	return nil
}

func checkKeys(keys []Key) error {
	if len(keys) == 0 || len(keys) > maxKeys {
		return fmt.Errorf("1 to %d keys required", maxKeys)
	}
	seen := map[string]bool{}
	for _, k := range keys {
		if _, err := k.public(); err != nil {
			return err
		}
		if seen[k.ID] {
			return fmt.Errorf("key %s listed twice", k.ID)
		}
		seen[k.ID] = true
	}
	return nil
}

// ParseRoot reads a root document and checks it is well formed and signed
// by its own keys (threshold of them).
func ParseRoot(e *Envelope) (*Root, error) {
	var r Root
	if err := decode(e, TypeRoot, &r); err != nil {
		return nil, err
	}
	if r.Version < 1 {
		return nil, errors.New("root version must be 1 or more")
	}
	if err := checkKeys(r.Keys); err != nil {
		return nil, fmt.Errorf("root: %w", err)
	}
	if r.Threshold < 1 || r.Threshold > len(r.Keys) {
		return nil, fmt.Errorf("root threshold must be between 1 and %d", len(r.Keys))
	}
	if err := e.checkSigned(TypeRoot, r.Keys, r.Threshold); err != nil {
		return nil, err
	}
	return &r, nil
}

// NextRoot checks that next is the root that follows cur: the next version,
// signed by cur's threshold of cur's keys and by its own.
func NextRoot(cur *Root, next *Envelope) (*Root, error) {
	r, err := ParseRoot(next)
	if err != nil {
		return nil, err
	}
	if r.Version != cur.Version+1 {
		return nil, fmt.Errorf("root version %d doesn't follow %d", r.Version, cur.Version)
	}
	if err := next.checkSigned(TypeRoot, cur.Keys, cur.Threshold); err != nil {
		return nil, fmt.Errorf("root %d isn't signed by root %d: %w", r.Version, cur.Version, err)
	}
	return r, nil
}

// VerifyDelegations checks a delegations document against the root: signed
// by its threshold, not expired at now, version at least minVersion, and
// well formed.
func VerifyDelegations(root *Root, e *Envelope, now time.Time, minVersion int) (*Delegations, error) {
	var d Delegations
	if err := decode(e, TypeDelegations, &d); err != nil {
		return nil, err
	}
	if err := e.checkSigned(TypeDelegations, root.Keys, root.Threshold); err != nil {
		return nil, err
	}
	if d.Version < 1 || d.Version < minVersion {
		return nil, fmt.Errorf("delegations version %d is older than %d (a replayed list)", d.Version, minVersion)
	}
	if !now.Before(d.Expires) {
		return nil, fmt.Errorf("delegations expired at %s", d.Expires.UTC().Format(time.RFC3339))
	}
	if len(d.Keys) > maxKeys {
		return nil, errors.New("too many delegated keys")
	}
	keys := make([]Key, len(d.Keys))
	for i, k := range d.Keys {
		keys[i] = k.Key
		if len(k.Packages) > maxPackages {
			return nil, errors.New("too many packages in a delegation")
		}
	}
	if len(keys) > 0 {
		if err := checkKeys(keys); err != nil {
			return nil, fmt.Errorf("delegations: %w", err)
		}
	}
	return &d, nil
}

// VerifyRelease checks a release manifest: signed by a delegated key that
// covers the manifest's package.
func VerifyRelease(d *Delegations, e *Envelope) (*Manifest, error) {
	var m Manifest
	if err := decode(e, TypeRelease, &m); err != nil {
		return nil, err
	}
	var keys []Key
	for _, k := range d.Keys {
		if k.Covers(m.Package) {
			keys = append(keys, k.Key)
		}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("no key is allowed to sign %s", m.Package)
	}
	if err := e.checkSigned(TypeRelease, keys, 1); err != nil {
		return nil, fmt.Errorf("release manifest: %w", err)
	}
	if m.SecurityVersion < 0 {
		return nil, errors.New("security version can't be negative")
	}
	return &m, nil
}

// Matches reports how the manifest differs from what is about to be
// installed ("" if it doesn't).
func (m *Manifest) Matches(pkg, version, sha256hex string, size int64) string {
	switch {
	case m.Package != pkg:
		return fmt.Sprintf("manifest is for package %q, not %q", m.Package, pkg)
	case m.Version != version:
		return fmt.Sprintf("manifest is for version %q, not %q", m.Version, version)
	case m.SHA256 != sha256hex:
		return "manifest digest doesn't match the artifact"
	case m.Size != size:
		return "manifest size doesn't match the artifact"
	}
	return ""
}
