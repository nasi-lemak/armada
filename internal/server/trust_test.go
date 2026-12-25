package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/trust"
)

func trustKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func signed(t *testing.T, typ string, doc any, keys ...ed25519.PrivateKey) *trust.Envelope {
	t.Helper()
	e, err := trust.Sign(typ, doc, keys...)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// releaseCheck is the setup check's verdict on release signing.
func releaseCheck(t *testing.T, s *Server) string {
	t.Helper()
	rep, err := s.setupCheck(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range rep.Checks {
		if c.ID == "release-trust" {
			return c.Status
		}
	}
	t.Fatal("no release-trust check")
	return ""
}

func TestTrustSetup(t *testing.T) {
	r := newPermRig(t)
	clock := time.Now().UTC().Truncate(time.Millisecond)
	r.s.now = func() time.Time { return clock }
	rootKey := trustKey(t)
	rootPub := trust.KeyFor(rootKey.Public().(ed25519.PublicKey))
	ops := r.user("ops@vendor.com", api.Grant{Role: api.RoleOperator})
	viewer := r.user("v@vendor.com", api.Grant{Role: api.RoleViewer})
	limited := r.user("boss@vendor.com", api.Grant{Role: api.RoleAdmin, Permissions: []string{api.PermAccess}})
	client := r.user("it@acme.com", api.Grant{Role: api.RoleOperator, Scope: acmeScope})

	var st api.TrustStatus
	call(t, r.ts, viewer, "GET", "/api/v1/trust", nil, &st)
	if st.RootVersion != 0 || st.ServerKeyID != trust.KeyID(r.s.pubKey) || st.ServerKeyDelegated {
		t.Fatalf("before a root: %+v", st)
	}
	if c := releaseCheck(t, r.s); c != api.SetupInfo {
		t.Errorf("setup check before a root: %s", c)
	}
	if c := r.do(client, "GET", "/api/v1/trust", nil, nil); c != 403 {
		t.Errorf("client account reading trust: %d", c)
	}

	root1 := signed(t, trust.TypeRoot, trust.Root{Type: trust.TypeRoot, Version: 1, Keys: []trust.Key{rootPub}, Threshold: 1}, rootKey)
	for who, tok := range map[string]string{"operator": ops, "admin without releases": limited} {
		if c := r.do(tok, "PUT", "/api/v1/trust/root", root1, nil); c != 403 {
			t.Errorf("%s setting the root: %d", who, c)
		}
	}
	// The first root must be version 1 and self-signed.
	if c := r.do(admin, "PUT", "/api/v1/trust/root", signed(t, trust.TypeRoot, trust.Root{Type: trust.TypeRoot, Version: 2, Keys: []trust.Key{rootPub}, Threshold: 1}, rootKey), nil); c != 400 {
		t.Errorf("first root at version 2: %d", c)
	}
	if c := r.do(admin, "PUT", "/api/v1/trust/root", signed(t, trust.TypeRoot, trust.Root{Type: trust.TypeRoot, Version: 1, Keys: []trust.Key{rootPub}, Threshold: 1}, trustKey(t)), nil); c != 400 {
		t.Errorf("root not signed by its key: %d", c)
	}
	// Delegations before a root: refused.
	del := func(v int, exp time.Duration, keys ...trust.Delegation) *trust.Envelope {
		return signed(t, trust.TypeDelegations, trust.Delegations{Type: trust.TypeDelegations, Version: v, Expires: clock.Add(exp), Keys: keys}, rootKey)
	}
	server := trust.Delegation{Name: "server", Key: trust.KeyFor(r.s.pubKey)}
	if c := r.do(admin, "PUT", "/api/v1/trust/delegations", del(1, time.Hour, server), nil); c != 409 {
		t.Errorf("delegations without a root: %d", c)
	}
	call(t, r.ts, admin, "PUT", "/api/v1/trust/root", root1, &st)
	if c := releaseCheck(t, r.s); c != api.SetupFail {
		t.Errorf("setup check with a root and no release keys: %s", c)
	}
	if st.RootVersion != 1 || st.FirstRootHash != root1.Hash() || len(st.Warnings) == 0 || !strings.Contains(st.Warnings[0], "no release keys") {
		t.Fatalf("after the root: %+v", st)
	}
	// A release uploaded now has no manifest: the status says devices with the root refuse it.
	rel := upload(t, r.ts, "app", "1.0.0")
	if len(rel.Manifest) != 0 {
		t.Fatal("manifest without a delegation")
	}

	call(t, r.ts, admin, "PUT", "/api/v1/trust/delegations", del(1, 10*24*time.Hour, server), &st)
	if !st.ServerKeyDelegated || st.DelegationsVersion != 1 || len(st.Delegated) != 1 {
		t.Fatalf("after delegating: %+v", st)
	}
	if !strings.Contains(strings.Join(st.Warnings, "|"), "expire in 10 days") {
		t.Errorf("no expiry warning: %v", st.Warnings)
	}
	if c := releaseCheck(t, r.s); c != api.SetupWarn {
		t.Errorf("setup check 10 days before expiry: %s", c)
	}
	// Replays and expired lists are refused by the server too.
	for name, e := range map[string]*trust.Envelope{
		"same version":  del(1, 90*24*time.Hour, server),
		"older version": del(0, 90*24*time.Hour, server),
		"expired":       del(2, -time.Second, server),
		"not by root":   signed(t, trust.TypeDelegations, trust.Delegations{Type: trust.TypeDelegations, Version: 2, Expires: clock.Add(time.Hour)}, r.s.signKey),
	} {
		if c := r.do(admin, "PUT", "/api/v1/trust/delegations", e, nil); c != 400 {
			t.Errorf("%s: %d", name, c)
		}
	}
	// The earlier release gets its manifest when offered; the list says who signed.
	got, err := r.s.store.GetRelease(t.Context(), rel.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.s.ensureManifest(t.Context(), got); err != nil || len(got.Manifest) == 0 {
		t.Fatalf("lazy manifest: %v", err)
	}
	var rels []*api.Release
	call(t, r.ts, viewer, "GET", "/api/v1/releases", nil, &rels)
	if len(rels) != 1 || rels[0].SignedBy != "server" {
		t.Fatalf("releases: %+v", rels)
	}

	var evs []*api.Event
	call(t, r.ts, admin, "GET", "/api/v1/events?type=trust.delegations", nil, &evs)
	if len(evs) != 1 || !strings.Contains(evs[0].Message, "server "+trust.KeyID(r.s.pubKey)) {
		t.Fatalf("delegation event: %+v", evs)
	}
	call(t, r.ts, admin, "GET", "/api/v1/events?type=trust.root", nil, &evs)
	if len(evs) != 1 || !strings.Contains(evs[0].Message, root1.Hash()) {
		t.Fatalf("root event: %+v", evs)
	}

	// Devices get the bundle with their key; nobody else does.
	if c := r.do("", "GET", "/api/v1/agent/trust", nil, nil); c != 401 {
		t.Errorf("bundle without a device key: %d", c)
	}

	// Once the delegations lapse, the status says so (after the cache).
	clock = clock.Add(11 * 24 * time.Hour)
	st = api.TrustStatus{}
	// (Sessions have lapsed too after 11 days: ask with the admin token.)
	if c := call(t, r.ts, admin, "GET", "/api/v1/trust", nil, &st); c != 200 {
		t.Fatalf("status after expiry: %d", c)
	}
	if st.ServerKeyDelegated || !strings.Contains(strings.Join(st.Warnings, "|"), "expired") {
		t.Fatalf("after expiry: %+v", st)
	}
	if c := releaseCheck(t, r.s); c != api.SetupFail {
		t.Errorf("setup check after expiry: %s", c)
	}
}
