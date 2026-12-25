// Package hwkey keeps a signing key in a device's TPM 2.0 chip.
//
// The key (NIST P-256) is made inside the TPM and marked so it can't leave
// it. What is stored on disk is the TPM's own wrapped form of it, which no
// other TPM can load: a copied disk or state directory can't sign.
package hwkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// KindTPM is the only kind of key this package makes.
const KindTPM = "tpm"

// Key is a key as kept on disk. Nothing in it is secret on its own: it
// needs the TPM that made it.
type Key struct {
	Kind string `json:"kind"`
	// PublicKey is the public half, base64 PKIX DER.
	PublicKey string `json:"public_key"`
	// Maker is what the TPM says about its manufacturer, e.g. "INTC", or
	// "IBM" for the swtpm emulator and "MSFT" for Hyper-V's virtual TPM.
	Maker string `json:"maker,omitempty"`
	// Parent is the TPM key it is wrapped by: parentOwner or parentSRK.
	Parent string `json:"parent"`
	// Public and Private are the TPM2B_PUBLIC and TPM2B_PRIVATE.
	Public  []byte `json:"tpm_public"`
	Private []byte `json:"tpm_private"`
}

const (
	// parentOwner is the TCG's standard P-256 storage key, derived by the
	// TPM from its owner seed each time (the same every time until the TPM
	// is cleared).
	parentOwner = "owner"
	// parentSRK is the storage key already kept in the TPM, for TPMs whose
	// owner hierarchy has a password.
	parentSRK = "srk"

	srkHandle = tpm2.TPMHandle(0x81000001)
)

var (
	// ErrNoTPM: the machine has no TPM this process can use.
	ErrNoTPM = errors.New("no usable TPM 2.0")
	// ErrOtherTPM: the key was made by another TPM, or this TPM was cleared.
	ErrOtherTPM = errors.New("this machine's TPM can't load the key: it was made by another TPM (the files were copied, or the board was replaced), or the TPM was cleared since")
)

// mu: one use of the TPM at a time in this process.
var mu sync.Mutex

// signTemplate is a P-256 signing key that can't leave the TPM or be moved
// to another parent. NoDA: a wrong password for something else in the TPM
// (its lockout) doesn't stop it.
var signTemplate = tpm2.TPMTPublic{
	Type:    tpm2.TPMAlgECC,
	NameAlg: tpm2.TPMAlgSHA256,
	ObjectAttributes: tpm2.TPMAObject{
		FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true,
		UserWithAuth: true, NoDA: true, SignEncrypt: true,
	},
	Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
		CurveID: tpm2.TPMECCNistP256,
		Scheme: tpm2.TPMTECCScheme{
			Scheme:  tpm2.TPMAlgECDSA,
			Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256}),
		},
	}),
}

// Probe opens the TPM and returns its manufacturer.
func Probe(device string) (maker string, err error) {
	mu.Lock()
	defer mu.Unlock()
	t, err := open(device)
	if err != nil {
		return "", err
	}
	defer t.Close()
	return manufacturer(t)
}

// Create makes a new key. device names the TPM ("" for the system's).
func Create(device string) (*Key, error) {
	mu.Lock()
	defer mu.Unlock()
	t, err := open(device)
	if err != nil {
		return nil, err
	}
	defer t.Close()
	maker, err := manufacturer(t)
	if err != nil {
		return nil, err
	}
	k := &Key{Kind: KindTPM, Maker: maker, Parent: parentOwner}
	parent, done, err := loadParent(t, k.Parent)
	if ownerLocked(err) {
		k.Parent = parentSRK
		parent, done, err = loadParent(t, k.Parent)
	}
	if err != nil {
		return nil, fmt.Errorf("TPM storage key: %w", err)
	}
	defer done()
	made, err := tpm2.Create{ParentHandle: parent, InPublic: tpm2.New2B(signTemplate)}.Execute(t)
	if err != nil {
		return nil, fmt.Errorf("make a key in the TPM: %w", err)
	}
	k.Public, k.Private = tpm2.Marshal(made.OutPublic), tpm2.Marshal(made.OutPrivate)
	pub, err := made.OutPublic.Contents()
	if err != nil {
		return nil, err
	}
	any, err := tpm2.Pub(*pub)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(any)
	if err != nil {
		return nil, err
	}
	k.PublicKey = base64.StdEncoding.EncodeToString(der)
	return k, nil
}

// Sign signs the SHA-256 of msg: a DER-encoded ECDSA signature, checked
// against the key's public half before it is returned.
func (k *Key) Sign(device string, msg []byte) ([]byte, error) {
	if k == nil || k.Kind != KindTPM {
		return nil, errors.New("no hardware key")
	}
	pub, err := ParsePublicKey(k.PublicKey)
	if err != nil {
		return nil, err
	}
	inPub, err := tpm2.Unmarshal[tpm2.TPM2BPublic](k.Public)
	if err != nil {
		return nil, fmt.Errorf("the saved hardware key is damaged: %w", err)
	}
	inPriv, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](k.Private)
	if err != nil {
		return nil, fmt.Errorf("the saved hardware key is damaged: %w", err)
	}
	mu.Lock()
	defer mu.Unlock()
	t, err := open(device)
	if err != nil {
		return nil, err
	}
	defer t.Close()
	parent, done, err := loadParent(t, k.Parent)
	if err != nil {
		return nil, fmt.Errorf("TPM storage key: %w", err)
	}
	defer done()
	key, err := tpm2.Load{ParentHandle: parent, InPrivate: *inPriv, InPublic: *inPub}.Execute(t)
	if errors.Is(err, tpm2.TPMRCIntegrity) {
		return nil, ErrOtherTPM
	} else if err != nil {
		return nil, fmt.Errorf("load the key into the TPM: %w", err)
	}
	defer flush(t, key.ObjectHandle)
	sum := sha256.Sum256(msg)
	res, err := tpm2.Sign{
		KeyHandle:  tpm2.NamedHandle{Handle: key.ObjectHandle, Name: key.Name},
		Digest:     tpm2.TPM2BDigest{Buffer: sum[:]},
		InScheme:   tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgECDSA, Details: tpm2.NewTPMUSigScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSchemeHash{HashAlg: tpm2.TPMAlgSHA256})},
		Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck},
	}.Execute(t)
	if err != nil {
		return nil, fmt.Errorf("sign with the TPM: %w", err)
	}
	ec, err := res.Signature.Signature.ECDSA()
	if err != nil {
		return nil, err
	}
	sig, err := asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(ec.SignatureR.Buffer), new(big.Int).SetBytes(ec.SignatureS.Buffer)})
	if err != nil {
		return nil, err
	}
	if !ecdsa.VerifyASN1(pub, sum[:], sig) {
		return nil, errors.New("the TPM's signature doesn't match the saved public key")
	}
	return sig, nil
}

// ParsePublicKey reads a P-256 public key (base64 PKIX DER).
func ParsePublicKey(b64 string) (*ecdsa.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("public key: not a P-256 key")
	}
	return ec, nil
}

// loadParent makes the storage key that wraps ours available. done frees it.
func loadParent(t transport.TPM, which string) (h tpm2.NamedHandle, done func(), err error) {
	switch which {
	case parentOwner:
		p, err := tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate)}.Execute(t)
		if err != nil {
			return h, nil, err
		}
		return tpm2.NamedHandle{Handle: p.ObjectHandle, Name: p.Name}, func() { flush(t, p.ObjectHandle) }, nil
	case parentSRK:
		p, err := tpm2.ReadPublic{ObjectHandle: srkHandle}.Execute(t)
		if err != nil {
			return h, nil, err
		}
		return tpm2.NamedHandle{Handle: srkHandle, Name: p.Name}, func() {}, nil
	}
	return h, nil, fmt.Errorf("unknown storage key %q", which)
}

// ownerLocked: the owner hierarchy has a password, or is turned off.
func ownerLocked(err error) bool {
	return errors.Is(err, tpm2.TPMRCBadAuth) || errors.Is(err, tpm2.TPMRCAuthFail) || errors.Is(err, tpm2.TPMRCHierarchy)
}

func flush(t transport.TPM, h tpm2.TPMHandle) {
	_, _ = tpm2.FlushContext{FlushHandle: h}.Execute(t)
}

func manufacturer(t transport.TPM) (string, error) {
	res, err := tpm2.GetCapability{Capability: tpm2.TPMCapTPMProperties, Property: uint32(tpm2.TPMPTManufacturer), PropertyCount: 1}.Execute(t)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrNoTPM, err)
	}
	props, err := res.CapabilityData.Data.TPMProperties()
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrNoTPM, err)
	}
	if len(props.TPMProperty) == 0 || props.TPMProperty[0].Property != tpm2.TPMPTManufacturer {
		return "", nil
	}
	b := binary.BigEndian.AppendUint32(nil, props.TPMProperty[0].Value)
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return -1
		}
		return r
	}, string(b))), nil
}
