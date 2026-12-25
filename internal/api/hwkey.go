package api

import "time"

// Hardware-bound device keys. A device can bind its identity to a signing
// key its hardware holds and won't give out (a TPM, Android's Keystore).
// From then on the device key alone is worth nothing: every request also
// needs a session, which the server gives only for a signature by that key
// over a challenge it just made.
//
//	GET  /api/v1/agent/session       a challenge
//	PUT  /api/v1/agent/hardware-key  bind a key (HardwareKeyBind)
//	POST /api/v1/agent/session       signature in, session out
//
// The agent sends the session in the SessionHeader of its requests, next
// to the device key. It keeps it in memory only.

// SessionHeader carries a bound device's session.
const SessionHeader = "X-Armada-Session"

// ProofHeader is "required" on a 401 for want of a (current) session.
const ProofHeader = "X-Armada-Proof"

// Kinds of hardware key.
const (
	HardwareKeyTPM      = "tpm"
	HardwareKeyKeystore = "android-keystore"
)

// Policies for hardware keys (-device-hardware-keys).
const (
	HardwareKeysOptional = "optional"
	HardwareKeysRequired = "required"
)

// DeviceHardwareKey is the hardware key a device is bound to.
type DeviceHardwareKey struct {
	Kind string `json:"kind"` // tpm | android-keystore
	// Detail is what the device says holds it: the TPM's manufacturer, or
	// the Keystore's security level.
	Detail string `json:"detail,omitempty"`
	// PublicKey is base64 PKIX DER (P-256).
	PublicKey string `json:"public_key"`
	// Attested: the key was proved to be in secure hardware (Android key
	// attestation at enrollment). Otherwise the device says so.
	Attested bool      `json:"attested,omitempty"`
	BoundAt  time.Time `json:"bound_at"`
	// ProvedAt is when the device last proved it holds the key.
	ProvedAt time.Time `json:"proved_at"`
	// Refused is the last time its device key was used without this key.
	Refused *HardwareKeyRefusal `json:"refused,omitempty"`
}

// HardwareKeyRefusal: a device key was used without the hardware key it is
// bound to. Either it was copied, or the device can't use its hardware any
// more (a board replaced, a TPM cleared).
type HardwareKeyRefusal struct {
	At     time.Time `json:"at"`
	Since  time.Time `json:"since"` // the first of this run of refusals
	From   string    `json:"from,omitempty"`
	Reason string    `json:"reason"`
}

// SessionChallenge answers GET /api/v1/agent/session.
type SessionChallenge struct {
	Challenge string `json:"challenge"`
	// PublicKey is the key the device is bound to ("" if it isn't).
	PublicKey string `json:"public_key,omitempty"`
}

// HardwareKeyBind binds a device to a hardware key. The signature (DER,
// base64) is over HardwareKeyBindInput. Repeating it for the same key is fine.
type HardwareKeyBind struct {
	Kind      string `json:"kind"`
	Detail    string `json:"detail,omitempty"`
	PublicKey string `json:"public_key"`
	Challenge string `json:"challenge"`
	Signature string `json:"signature"`
}

// SessionRequest asks for a session. The signature (DER, base64) is over
// SessionInput. A device that can't sign says why in Failure instead: the
// server refuses it, and can tell people what is wrong.
type SessionRequest struct {
	Challenge string `json:"challenge"`
	Signature string `json:"signature,omitempty"`
	Failure   string `json:"failure,omitempty"`
}

// SessionResponse is a session, good for this device and key.
type SessionResponse struct {
	Session   string `json:"session"`
	ExpiresIn int    `json:"expires_in"` // seconds
}

// HardwareKeyInputPrefix starts everything a device's hardware key signs
// for these requests.
const HardwareKeyInputPrefix = "armada-device-"

// SessionInput is what a hardware key signs for a session.
func SessionInput(deviceID, challenge string) []byte {
	return []byte(HardwareKeyInputPrefix + "session-v1\n" + deviceID + "\n" + challenge + "\n")
}

// HardwareKeyBindInput is what a hardware key signs to be bound.
func HardwareKeyBindInput(deviceID, challenge, publicKey string) []byte {
	return []byte(HardwareKeyInputPrefix + "bind-v1\n" + deviceID + "\n" + challenge + "\n" + publicKey + "\n")
}

// HardwareKeyResetRequest unbinds a device from its hardware key.
type HardwareKeyResetRequest struct {
	Reason string `json:"reason"`
}
