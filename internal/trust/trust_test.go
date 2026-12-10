package trust

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pub(k ed25519.PrivateKey) Key { return KeyFor(k.Public().(ed25519.PublicKey)) }

func mustSign(t *testing.T, typ string, doc any, keys ...ed25519.PrivateKey) *Envelope {
	t.Helper()
	e, err := Sign(typ, doc, keys...)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

var now = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

type world struct {
	t        *testing.T
	root1    ed25519.PrivateKey
	rootEnv  *Envelope
	root     *Root
	release  ed25519.PrivateKey
	delEnv   *Envelope
	bundle   *Bundle
	manifest Manifest
}

func newWorld(t *testing.T) *world {
	w := &world{t: t, root1: newKey(t), release: newKey(t)}
	w.root = &Root{Type: TypeRoot, Version: 1, Keys: []Key{pub(w.root1)}, Threshold: 1, Created: now}
	w.rootEnv = mustSign(t, TypeRoot, w.root, w.root1)
	w.delEnv = mustSign(t, TypeDelegations, Delegations{Type: TypeDelegations, Version: 1, Expires: now.Add(90 * 24 * time.Hour),
		Keys: []Delegation{{Name: "ci", Key: pub(w.release)}}}, w.root1)
	w.bundle = &Bundle{Roots: []*Envelope{w.rootEnv}, Delegations: w.delEnv}
	w.manifest = Manifest{Type: TypeRelease, Package: "myapp", Version: "1.2.0", SHA256: strings.Repeat("ab", 32), Size: 10, SecurityVersion: 3}
	return w
}

func (w *world) release1() *Envelope { return mustSign(w.t, TypeRelease, w.manifest, w.release) }

func TestVerifyRelease(t *testing.T) {
	w := newWorld(t)
	var s State
	if changed, err := s.Update(w.bundle, "", now); err != nil || !changed {
		t.Fatalf("update: %v %v", changed, err)
	}
	m, err := s.Verify(w.release1(), now)
	if err != nil {
		t.Fatal(err)
	}
	if m.Matches("myapp", "1.2.0", strings.Repeat("ab", 32), 10) != "" {
		t.Fatalf("manifest %+v", m)
	}
	for _, c := range []struct {
		pkg, ver, sum string
		size          int64
	}{{"other", "1.2.0", strings.Repeat("ab", 32), 10}, {"myapp", "1.2.1", strings.Repeat("ab", 32), 10},
		{"myapp", "1.2.0", strings.Repeat("cd", 32), 10}, {"myapp", "1.2.0", strings.Repeat("ab", 32), 11}} {
		if m.Matches(c.pkg, c.ver, c.sum, c.size) == "" {
			t.Errorf("manifest matches %+v", c)
		}
	}

	// Tampering with any signed byte breaks it.
	e := w.release1()
	e.Signed = []byte(strings.Replace(string(e.Signed), `"1.2.0"`, `"9.9.9"`, 1))
	if _, err := s.Verify(e, now); err == nil {
		t.Error("tampered manifest verified")
	}
	// A key that isn't delegated, or a root key signing directly, isn't enough.
	for _, k := range []ed25519.PrivateKey{newKey(t), w.root1} {
		if _, err := s.Verify(mustSign(t, TypeRelease, w.manifest, k), now); err == nil {
			t.Error("manifest signed by an undelegated key verified")
		}
	}
	// A release key's signature on another document type is useless as a
	// manifest, and vice versa (domain separation).
	mb, _ := json.Marshal(w.manifest)
	cross := &Envelope{Signed: mb}
	cross.AddSignature(TypeDelegations, w.release)
	if _, err := s.Verify(cross, now); err == nil {
		t.Error("signature made for another document type accepted")
	}
	same := &Envelope{Signed: mb}
	same.AddSignature(TypeRelease, w.release)
	if _, err := s.Verify(same, now); err != nil {
		t.Errorf("control: %v", err)
	}
	// Unknown fields aren't trusted.
	odd := mustSign(t, TypeRelease, map[string]any{"type": TypeRelease, "package": "myapp", "version": "1", "sha256": "x", "size": 1, "security_version": 0, "install_as": "root"}, w.release)
	if _, err := s.Verify(odd, now); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Errorf("manifest with an unknown field: %v", err)
	}
	// Once delegations expire, nothing verifies.
	if _, err := s.Verify(w.release1(), now.Add(91*24*time.Hour)); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("after expiry: %v", err)
	}
}

func TestAntiRollback(t *testing.T) {
	w := newWorld(t)
	var s State
	if _, err := s.Update(w.bundle, "", now); err != nil {
		t.Fatal(err)
	}
	m, err := s.Verify(w.release1(), now)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Accept(m) || s.Accept(m) {
		t.Fatal("Accept should raise the floor once")
	}
	old := w.manifest
	old.Version, old.SecurityVersion = "1.1.0", 2
	if _, err := s.Verify(mustSign(t, TypeRelease, old, w.release), now); err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("older security version: %v", err)
	}
	// The same security version is fine (a rebuild, a rollback within it),
	// and other packages have their own floor.
	old.SecurityVersion = 3
	if _, err := s.Verify(mustSign(t, TypeRelease, old, w.release), now); err != nil {
		t.Fatal(err)
	}
	other := w.manifest
	other.Package, other.SecurityVersion = "agent", 0
	if _, err := s.Verify(mustSign(t, TypeRelease, other, w.release), now); err != nil {
		t.Fatal(err)
	}
}

func TestDelegations(t *testing.T) {
	w := newWorld(t)
	var s State
	if _, err := s.Update(w.bundle, "", now); err != nil {
		t.Fatal(err)
	}
	ci, server := newKey(t), newKey(t)
	v2 := mustSign(t, TypeDelegations, Delegations{Type: TypeDelegations, Version: 2, Expires: now.Add(time.Hour),
		Keys: []Delegation{{Name: "ci", Key: pub(ci)}, {Name: "server", Key: pub(server), Packages: []string{"kiosk-config"}}}}, w.root1)
	if _, err := s.Update(&Bundle{Roots: w.bundle.Roots, Delegations: v2}, "", now); err != nil {
		t.Fatal(err)
	}
	// The old release key was removed: its releases no longer verify.
	if _, err := s.Verify(w.release1(), now); err == nil {
		t.Error("removed key still trusted")
	}
	// The server key only signs its package.
	if _, err := s.Verify(mustSign(t, TypeRelease, w.manifest, server), now); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Errorf("server key outside its packages: %v", err)
	}
	cfg := w.manifest
	cfg.Package = "kiosk-config"
	if _, err := s.Verify(mustSign(t, TypeRelease, cfg, server), now); err != nil {
		t.Fatal(err)
	}
	// Replaying the older list (which trusted the removed key) is refused.
	if _, err := s.Update(w.bundle, "", now); err == nil || !strings.Contains(err.Error(), "replayed") {
		t.Fatalf("replayed delegations: %v", err)
	}
	if s.DelegationsVersion != 2 {
		t.Fatal("delegations went back")
	}
	if _, err := s.Verify(w.release1(), now); err == nil {
		t.Error("replay brought the removed key back")
	}
	// Delegations not signed by the root, or expired, aren't taken.
	bad := mustSign(t, TypeDelegations, Delegations{Type: TypeDelegations, Version: 3, Expires: now.Add(time.Hour), Keys: []Delegation{{Name: "x", Key: pub(newKey(t))}}}, ci)
	if _, err := s.Update(&Bundle{Roots: w.bundle.Roots, Delegations: bad}, "", now); err == nil {
		t.Error("delegations signed by a release key accepted")
	}
	expired := mustSign(t, TypeDelegations, Delegations{Type: TypeDelegations, Version: 3, Expires: now.Add(-time.Second)}, w.root1)
	if _, err := s.Update(&Bundle{Roots: w.bundle.Roots, Delegations: expired}, "", now); err == nil {
		t.Error("expired delegations accepted")
	}
}

func TestRootRotation(t *testing.T) {
	w := newWorld(t)
	var s State
	if _, err := s.Update(w.bundle, w.rootEnv.Hash(), now); err != nil {
		t.Fatal(err)
	}
	// Root 2: two new keys, both must sign; signed by root 1 too.
	a, b := newKey(t), newKey(t)
	r2 := mustSign(t, TypeRoot, Root{Type: TypeRoot, Version: 2, Keys: []Key{pub(a), pub(b)}, Threshold: 2, Created: now}, w.root1, a, b)
	d2 := mustSign(t, TypeDelegations, Delegations{Type: TypeDelegations, Version: 2, Expires: now.Add(time.Hour), Keys: []Delegation{{Name: "ci", Key: pub(w.release)}}}, a, b)
	if changed, err := s.Update(&Bundle{Roots: []*Envelope{w.rootEnv, r2}, Delegations: d2}, "", now); err != nil || !changed {
		t.Fatalf("rotation: %v %v", changed, err)
	}
	if s.Root.Hash() != r2.Hash() {
		t.Fatal("not on root 2")
	}
	if _, err := s.Verify(w.release1(), now); err != nil {
		t.Fatal(err)
	}
	// The old root key alone can no longer sign delegations.
	d3 := mustSign(t, TypeDelegations, Delegations{Type: TypeDelegations, Version: 3, Expires: now.Add(time.Hour), Keys: []Delegation{{Name: "evil", Key: pub(newKey(t))}}}, w.root1)
	if _, err := s.Update(&Bundle{Roots: []*Envelope{w.rootEnv, r2}, Delegations: d3}, "", now); err == nil {
		t.Error("old root key still signs delegations")
	}
	// Nor can one of two new keys (threshold 2).
	d3 = mustSign(t, TypeDelegations, Delegations{Type: TypeDelegations, Version: 3, Expires: now.Add(time.Hour)}, a)
	if _, err := s.Update(&Bundle{Roots: []*Envelope{w.rootEnv, r2}, Delegations: d3}, "", now); err == nil || !strings.Contains(err.Error(), "needs 2") {
		t.Errorf("below threshold: %v", err)
	}
	// A root 3 the old keys didn't sign isn't followed.
	c := newKey(t)
	r3 := mustSign(t, TypeRoot, Root{Type: TypeRoot, Version: 3, Keys: []Key{pub(c)}, Threshold: 1}, c)
	if _, err := s.Update(&Bundle{Roots: []*Envelope{w.rootEnv, r2, r3}}, "", now); err == nil {
		t.Error("unsigned rotation followed")
	}
	if s.Root.Hash() != r2.Hash() {
		t.Error("left root 2")
	}
	// A device that only knows root 1 follows the chain in one go.
	var fresh State
	if _, err := fresh.Update(&Bundle{Roots: []*Envelope{r2, w.rootEnv}, Delegations: d2}, w.rootEnv.Hash(), now); err != nil {
		t.Fatal(err)
	}
	if fresh.Root.Hash() != r2.Hash() {
		t.Fatal("fresh device didn't follow the chain")
	}
	// A pinned root the server doesn't offer is an error, not a fallback.
	var pinned State
	if _, err := pinned.Update(&Bundle{Roots: []*Envelope{w.rootEnv}}, "sha256:00", now); err == nil || pinned.Active() {
		t.Error("unknown pin accepted")
	}
}

func TestParseRootRejects(t *testing.T) {
	k := newKey(t)
	for name, doc := range map[string]Root{
		"version 0":        {Type: TypeRoot, Version: 0, Keys: []Key{pub(k)}, Threshold: 1},
		"no keys":          {Type: TypeRoot, Version: 1, Threshold: 1},
		"threshold 0":      {Type: TypeRoot, Version: 1, Keys: []Key{pub(k)}},
		"threshold > keys": {Type: TypeRoot, Version: 1, Keys: []Key{pub(k)}, Threshold: 2},
		"duplicate key":    {Type: TypeRoot, Version: 1, Keys: []Key{pub(k), pub(k)}, Threshold: 1},
		"wrong key ID":     {Type: TypeRoot, Version: 1, Keys: []Key{{ID: "00", Public: pub(k).Public}}, Threshold: 1},
	} {
		if _, err := ParseRoot(mustSign(t, TypeRoot, doc, k)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Signed by someone else.
	other := newKey(t)
	if _, err := ParseRoot(mustSign(t, TypeRoot, Root{Type: TypeRoot, Version: 1, Keys: []Key{pub(k)}, Threshold: 1}, other)); err == nil {
		t.Error("root not signed by its own key accepted")
	}
	// A duplicated signature doesn't count twice.
	k2 := newKey(t)
	e := mustSign(t, TypeRoot, Root{Type: TypeRoot, Version: 1, Keys: []Key{pub(k), pub(k2)}, Threshold: 2}, k)
	e.Signatures = append(e.Signatures, e.Signatures[0])
	if _, err := ParseRoot(e); err == nil {
		t.Error("one key counted twice towards the threshold")
	}
	// One key listed twice under made-up IDs doesn't count twice either.
	twice := Root{Type: TypeRoot, Version: 1, Keys: []Key{{ID: strings.Repeat("a", 32), Public: pub(k).Public}, {ID: strings.Repeat("b", 32), Public: pub(k).Public}}, Threshold: 2}
	tb, _ := json.Marshal(twice)
	sig := &Envelope{Signed: tb}
	sig.AddSignature(TypeRoot, k)
	one := sig.Signatures[0]
	sig.Signatures = []Signature{{KeyID: twice.Keys[0].ID, Sig: one.Sig}, {KeyID: twice.Keys[1].ID, Sig: one.Sig}}
	if _, err := ParseRoot(sig); err == nil {
		t.Error("one key under two IDs met a threshold of 2")
	}
	if _, err := Sign(TypeRoot, Delegations{Type: TypeDelegations}, k); err == nil {
		t.Error("Sign accepted a document of another type")
	}
}

func TestTrustOnFirstUse(t *testing.T) {
	w := newWorld(t)
	var s State
	if _, err := s.Update(&Bundle{}, "", now); err != ErrNoRoot {
		t.Fatalf("empty bundle: %v", err)
	}
	if _, err := s.Update(w.bundle, "", now); err != nil || s.Root.Hash() != w.rootEnv.Hash() {
		t.Fatalf("first use: %v", err)
	}
	// From then on another root isn't taken, whatever the server sends.
	k := newKey(t)
	other := mustSign(t, TypeRoot, Root{Type: TypeRoot, Version: 1, Keys: []Key{pub(k)}, Threshold: 1}, k)
	otherDel := mustSign(t, TypeDelegations, Delegations{Type: TypeDelegations, Version: 5, Expires: now.Add(time.Hour), Keys: []Delegation{{Name: "evil", Key: pub(k)}}}, k)
	if _, err := s.Update(&Bundle{Roots: []*Envelope{other}, Delegations: otherDel}, "", now); err == nil {
		t.Error("a different root's delegations accepted")
	}
	if _, err := s.Verify(mustSign(t, TypeRelease, w.manifest, k), now); err == nil {
		t.Error("release signed under a different root accepted")
	}
	// An empty bundle later changes nothing.
	if changed, err := s.Update(&Bundle{}, "", now); err != nil || changed {
		t.Errorf("empty bundle after: %v %v", changed, err)
	}
}

// Storing, pretty-printing or re-encoding a document (jq, Go's HTML
// escaping of "<" and "&") keeps its signatures and hash; changing a value
// doesn't.
func TestReformattedDocumentsStillVerify(t *testing.T) {
	root := newKey(t)
	r := Root{Type: TypeRoot, Version: 1, Keys: []Key{pub(root)}, Threshold: 1}
	rootEnv := mustSign(t, TypeRoot, r, root)
	d := mustSign(t, TypeDelegations, Delegations{Type: TypeDelegations, Version: 1, Expires: now.Add(time.Hour),
		Keys: []Delegation{{Name: "build <ci> & release", Key: pub(newKey(t))}}}, root)
	wantHash := d.Hash()

	// Pretty-printed with unescaped characters and keys in another order.
	var generic map[string]any
	json.Unmarshal(d.Signed, &generic)
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "    ")
	enc.Encode(generic)
	pretty := &Envelope{Signed: json.RawMessage(buf.String()), Signatures: d.Signatures}
	// And through Go's own envelope encoding (which escapes < > &).
	stored, _ := json.Marshal(d)
	var back Envelope
	json.Unmarshal(stored, &back)
	for name, e := range map[string]*Envelope{"pretty": pretty, "stored": &back} {
		if e.Hash() != wantHash {
			t.Errorf("%s: hash changed", name)
		}
		if _, err := VerifyDelegations(&r, e, now, 1); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The signed bytes have "<" escaped; the pretty copy has it plain.
	if !strings.Contains(string(d.Signed), "\\u003cci\\u003e") || !strings.Contains(buf.String(), "<ci>") {
		t.Fatal("test doesn't exercise escaping differences")
	}
	// A changed value (not just its formatting) fails.
	changed := &Envelope{Signed: json.RawMessage(strings.Replace(buf.String(), "build", "Build", 1)), Signatures: d.Signatures}
	if _, err := VerifyDelegations(&r, changed, now, 1); err == nil {
		t.Error("changed document verified")
	}
	// Trailing data isn't a document.
	if _, err := ParseRoot(&Envelope{Signed: append(append([]byte{}, rootEnv.Signed...), []byte(`{"type":"root"}`)...), Signatures: rootEnv.Signatures}); err == nil {
		t.Error("trailing data accepted")
	}
}
