package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/hwkey"
	"github.com/nasi-lemak/armada/internal/store"
)

// Hardware-bound device keys (internal/api/hwkey.go, ADR-8). Challenges
// and sessions are not stored: each is a MAC under a key derived from the
// server's signing key, so they survive a restart and cost no memory
// however large the fleet.

const (
	deviceChallengeTTL = 2 * time.Minute
	// deviceSessionTTL bounds what a session taken from a running agent's
	// memory is worth elsewhere.
	deviceSessionTTL = time.Hour
	// refusalWindow: how long after the last one a refusal counts as an
	// identity in question.
	refusalWindow = 24 * time.Hour
	// refusalEvery spaces the writes a stream of refusals causes.
	refusalEvery = time.Minute
	// bindGrace: requests sent just before a device was bound arrive without
	// a session, and mean nothing.
	bindGrace = time.Minute
)

func (s *Server) deviceMAC(what string, parts ...string) []byte {
	m := hmac.New(sha256.New, s.deviceMACKey)
	for _, p := range append([]string{what}, parts...) {
		fmt.Fprintf(m, "%d:%s\n", len(p), p)
	}
	return m.Sum(nil)
}

// timedToken is a time, 16 random bytes and a MAC over both and parts.
func (s *Server) timedToken(what string, at time.Time, parts ...string) string {
	b := binary.BigEndian.AppendUint64(nil, uint64(at.Unix()))
	b = append(b, make([]byte, 16)...)
	rand.Read(b[8:])
	b = append(b, s.deviceMAC(what, append(parts, string(b))...)...)
	return base64.RawURLEncoding.EncodeToString(b)
}

// readTimedToken returns a token's time if its MAC is right.
func (s *Server) readTimedToken(what, tok string, parts ...string) (time.Time, bool) {
	b, err := base64.RawURLEncoding.DecodeString(tok)
	if err != nil || len(b) != 8+16+sha256.Size {
		return time.Time{}, false
	}
	if !hmac.Equal(b[24:], s.deviceMAC(what, append(parts, string(b[:24]))...)) {
		return time.Time{}, false
	}
	return time.Unix(int64(binary.BigEndian.Uint64(b)), 0), true
}

func (s *Server) deviceChallenge(dev *api.Device) string {
	return s.timedToken("challenge", s.now().Add(deviceChallengeTTL), dev.ID)
}

func (s *Server) deviceChallengeOK(dev *api.Device, ch string) bool {
	until, ok := s.readTimedToken("challenge", ch, dev.ID)
	return ok && s.now().Before(until)
}

func (s *Server) deviceSession(dev *api.Device, k *api.DeviceHardwareKey) api.SessionResponse {
	return api.SessionResponse{Session: s.timedToken("session", s.now().Add(deviceSessionTTL), dev.ID, k.PublicKey), ExpiresIn: int(deviceSessionTTL.Seconds())}
}

func (s *Server) deviceSessionOK(dev *api.Device, tok string) bool {
	until, ok := s.readTimedToken("session", tok, dev.ID, dev.HardwareKey.PublicKey)
	return ok && s.now().Before(until)
}

// proved checks that a request with a device's key also comes from its
// hardware, if the device is bound to it (or the server wants every device
// to be). It answers the request if not.
func (s *Server) proved(w http.ResponseWriter, r *http.Request, dev *api.Device) bool {
	k := dev.HardwareKey
	if k == nil {
		if s.cfg.DeviceHardwareKeys != api.HardwareKeysRequired {
			return true
		}
		w.Header().Set(api.ProofHeader, "bind")
		writeError(w, http.StatusForbidden, "this server only serves devices bound to a hardware key (-device-hardware-keys required): the device needs a TPM and \"hardware_key\": true in the agent's config")
		return false
	}
	tok := r.Header.Get(api.SessionHeader)
	if tok != "" && s.deviceSessionOK(dev, tok) {
		return true
	}
	if tok == "" && s.now().Sub(k.BoundAt) > bindGrace {
		// An agent with the hardware key never does this: it is another
		// program with a copy of the device key, or an agent too old to know.
		s.keyRefused(r, dev, "its device key was used without the hardware key it is bound to")
	}
	w.Header().Set(api.ProofHeader, "required")
	writeError(w, http.StatusUnauthorized, "this device's key only works together with the hardware key it is bound to")
	return false
}

var errKeepKey = errors.New("no change")

// keyRefused records that a bound device's key was used without its
// hardware key, and says so in the activity log the first time.
func (s *Server) keyRefused(r *http.Request, dev *api.Device, reason string) {
	now := s.now()
	recent := func(k *api.DeviceHardwareKey) bool {
		return k == nil || k.Refused != nil && now.Sub(k.Refused.At) < refusalEvery
	}
	if recent(dev.HardwareKey) {
		return
	}
	// Recorded even if whoever sent it hangs up.
	ctx := context.WithoutCancel(r.Context())
	first := false
	_, err := s.store.UpdateHardwareKey(ctx, dev.ID, func(k *api.DeviceHardwareKey) (*api.DeviceHardwareKey, error) {
		if recent(k) {
			return nil, errKeepKey
		}
		ref := &api.HardwareKeyRefusal{At: now, Since: now, From: s.clientIP(r), Reason: reason}
		if first = !refusedLately(k, now); !first {
			ref.Since = k.Refused.Since
		}
		k.Refused = ref
		return k, nil
	})
	if errors.Is(err, errKeepKey) || errors.Is(err, store.ErrNotFound) {
		return
	} else if err != nil {
		s.log.Error("record a refused device key", "device", dev.ID, "err", err)
		return
	}
	if first {
		s.log.Warn("device key refused", "device", dev.ID, "from", s.clientIP(r), "reason", reason)
		s.event(ctx, "device.hardware_key_refused", dev.ID, "", fmt.Sprintf("%s: refused, from %s: %s", dev.Name, s.clientIP(r), reason))
	}
}

func refusedLately(k *api.DeviceHardwareKey, now time.Time) bool {
	return k != nil && k.Refused != nil && now.Sub(k.Refused.At) < refusalWindow
}

// identityAlerts are the devices whose identity is in question: those
// checkIdentity marked, and those whose key was lately refused for want of
// their hardware key. (The latter never block the device itself: it proves
// who it is.)
func (s *Server) identityAlerts(ctx context.Context, devs []*api.Device) (map[string]*api.IdentityAlert, error) {
	out, err := s.store.IdentityAlerts(ctx)
	if err != nil {
		return nil, err
	}
	for _, d := range devs {
		if a := s.refusalAlert(d); a != nil && out[d.ID] == nil {
			out[d.ID] = a
		}
	}
	return out, nil
}

func (s *Server) refusalAlert(d *api.Device) *api.IdentityAlert {
	if !refusedLately(d.HardwareKey, s.now()) {
		return nil
	}
	ref := d.HardwareKey.Refused
	reason := ref.Reason
	if ref.From != "" {
		reason += " (from " + ref.From + ")"
	}
	return &api.IdentityAlert{Reason: reason, Since: ref.Since.UTC()}
}

func verifyDeviceKey(pub *ecdsa.PublicKey, msg []byte, sigB64 string) bool {
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return false
	}
	sum := sha256.Sum256(msg)
	return ecdsa.VerifyASN1(pub, sum[:], sig)
}

func (s *Server) handleSessionChallenge(w http.ResponseWriter, _ *http.Request, dev *api.Device) {
	c := api.SessionChallenge{Challenge: s.deviceChallenge(dev)}
	if dev.HardwareKey != nil {
		c.PublicKey = dev.HardwareKey.PublicKey
	}
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request, dev *api.Device) {
	var req api.SessionRequest
	if !readJSONLimit(w, r, &req, 16<<10) {
		return
	}
	if dev.HardwareKey == nil {
		writeError(w, http.StatusConflict, "this device isn't bound to a hardware key")
		return
	}
	refuse := func(reason, msg string) {
		s.keyRefused(r, dev, reason)
		w.Header().Set(api.ProofHeader, "required")
		writeError(w, http.StatusUnauthorized, msg)
	}
	if req.Failure != "" {
		refuse("the agent can't use the hardware key it is bound to: "+cleanLine(req.Failure, 300),
			"this device's key only works together with the hardware key it is bound to; if its hardware was replaced, an administrator can unbind it on the device's page")
		return
	}
	if !s.deviceChallengeOK(dev, req.Challenge) {
		writeError(w, http.StatusBadRequest, "unknown or expired challenge")
		return
	}
	pub, err := hwkey.ParsePublicKey(dev.HardwareKey.PublicKey)
	if err != nil || !verifyDeviceKey(pub, api.SessionInput(dev.ID, req.Challenge), req.Signature) {
		refuse("its device key was used with another hardware key", "that isn't a signature by the hardware key this device is bound to")
		return
	}
	k, err := s.store.UpdateHardwareKey(r.Context(), dev.ID, func(k *api.DeviceHardwareKey) (*api.DeviceHardwareKey, error) {
		if k == nil || k.PublicKey != dev.HardwareKey.PublicKey {
			return nil, errKeepKey
		}
		k.ProvedAt = s.now()
		return k, nil
	})
	if errors.Is(err, errKeepKey) || errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusConflict, "the device was unbound just now")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.deviceSession(dev, k))
}

// cleanLine makes a device's text safe to show on one line.
func cleanLine(t string, max int) string {
	return truncate(strings.Join(strings.FieldsFunc(t, func(r rune) bool { return r <= ' ' || r == 0x7f }), " "), max)
}

func (s *Server) handleBindHardwareKey(w http.ResponseWriter, r *http.Request, dev *api.Device) {
	var req api.HardwareKeyBind
	if !readJSONLimit(w, r, &req, 16<<10) {
		return
	}
	ctx := r.Context()
	if req.Kind != api.HardwareKeyTPM && req.Kind != api.HardwareKeyKeystore {
		writeError(w, http.StatusBadRequest, "kind must be "+api.HardwareKeyTPM+" or "+api.HardwareKeyKeystore)
		return
	}
	pub, err := hwkey.ParsePublicKey(req.PublicKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.deviceChallengeOK(dev, req.Challenge) {
		writeError(w, http.StatusBadRequest, "unknown or expired challenge")
		return
	}
	if !verifyDeviceKey(pub, api.HardwareKeyBindInput(dev.ID, req.Challenge, req.PublicKey), req.Signature) {
		writeError(w, http.StatusForbidden, "that isn't a signature by this key")
		return
	}
	attested, err := s.store.DeviceHardwareKey(ctx, dev.ID)
	if err != nil {
		s.internalError(w, err)
		return
	}
	if attested != "" && !samePublicKey(attested, pub) {
		writeError(w, http.StatusForbidden, "this device proved another hardware key when it enrolled")
		return
	}
	now := s.now()
	next := api.DeviceHardwareKey{Kind: req.Kind, Detail: cleanLine(req.Detail, 60), PublicKey: req.PublicKey, Attested: attested != "", BoundAt: now, ProvedAt: now}
	errOther := errors.New("another key")
	bound := false
	k, err := s.store.UpdateHardwareKey(ctx, dev.ID, func(cur *api.DeviceHardwareKey) (*api.DeviceHardwareKey, error) {
		bound = cur == nil
		if cur == nil {
			return &next, nil
		}
		if old, err := hwkey.ParsePublicKey(cur.PublicKey); err != nil || !old.Equal(pub) {
			return nil, errOther
		}
		cur.ProvedAt = now // sent again: the first answer got lost
		return cur, nil
	})
	switch {
	case errors.Is(err, errOther):
		s.keyRefused(r, dev, "another hardware key tried to take the place of the one it is bound to")
		w.Header().Set(api.ProofHeader, "required")
		writeError(w, http.StatusConflict, "this device is bound to another hardware key; if its hardware was replaced, an administrator can unbind it on the device's page")
		return
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusUnauthorized, "unknown device key")
		return
	case err != nil:
		s.internalError(w, err)
		return
	}
	if bound {
		s.event(ctx, "device.hardware_key_bound", dev.ID, "", fmt.Sprintf("%s: its device key now only works together with a key held by its %s", dev.Name, hardwareName(k)))
	}
	writeJSON(w, http.StatusOK, s.deviceSession(dev, k))
}

func hardwareName(k *api.DeviceHardwareKey) string {
	name := "TPM"
	if k.Kind == api.HardwareKeyKeystore {
		name = "Android Keystore"
	}
	if k.Detail != "" {
		name += " (" + k.Detail + ")"
	}
	return name
}

// samePublicKey compares a key (base64 PKIX DER) whatever its encoding.
func samePublicKey(b64 string, pub *ecdsa.PublicKey) bool {
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return false
	}
	k, err := x509.ParsePKIXPublicKey(der)
	return err == nil && pub.Equal(k)
}

// handleResetHardwareKey unbinds a device, for when its board was replaced
// or its TPM cleared. The next key it offers is taken.
func (s *Server) handleResetHardwareKey(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d, ok := s.loadDevice(w, r)
	if !ok {
		return
	}
	var req api.HardwareKeyResetRequest
	if !readJSON(w, r, &req) {
		return
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if len(req.Reason) < 3 || len(req.Reason) > 500 {
		writeError(w, http.StatusBadRequest, "give a reason (3 to 500 characters): it goes in the activity log")
		return
	}
	_, err := s.store.UpdateHardwareKey(ctx, d.ID, func(k *api.DeviceHardwareKey) (*api.DeviceHardwareKey, error) {
		if k == nil {
			return nil, errKeepKey
		}
		return nil, nil
	})
	if errors.Is(err, errKeepKey) || errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusConflict, "the device isn't bound to a hardware key")
		return
	} else if err != nil {
		s.internalError(w, err)
		return
	}
	s.logEvent(ctx, "device.hardware_key_reset", d.ID, "", d.Name+": no longer bound to its hardware key: "+req.Reason)
	writeJSON(w, http.StatusOK, map[string]any{"reset": true})
}
