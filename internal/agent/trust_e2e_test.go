package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/trust"
)

// trustRig is a server, an agent installing package "app", and the keys an
// owner would keep offline.
type trustRig struct {
	*harness
	t      *testing.T
	a      *Agent
	devID  string
	appDir string
	root   ed25519.PrivateKey
	ci     ed25519.PrivateKey
	delVer int
}

func genKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newTrustRig(t *testing.T, cfg *Config) *trustRig {
	h := newHarness(t)
	r := &trustRig{harness: h, t: t, appDir: t.TempDir(), root: genKey(t), ci: genKey(t)}
	if cfg == nil {
		cfg = &Config{}
	}
	f := false
	cfg.EnrollmentToken, cfg.StateDir, cfg.AllowReboot = h.token(), t.TempDir(), &f
	cfg.Packages = map[string]PackageConfig{"app": {
		InstallCommand: []string{"/bin/sh", "-c", `cp "$ARMADA_ARTIFACT" "` + r.appDir + `/current" && echo "$ARMADA_VERSION" > "` + r.appDir + `/version"`},
		VersionCommand: []string{"cat", r.appDir + "/version"},
	}}
	r.a = newTestAgent(t, h, cfg)
	if err := r.a.Enroll(context.Background()); err != nil {
		t.Fatal(err)
	}
	var devs []api.Device
	h.admin("GET", "/api/v1/devices", nil, &devs)
	r.devID = devs[0].ID
	return r
}

// put sends a signed document to the server and returns the status code
// and error message.
func (r *trustRig) put(path string, e *trust.Envelope) (int, string) {
	b, _ := json.Marshal(e)
	req, _ := http.NewRequest("PUT", r.ts.URL+path, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	var er api.ErrorResponse
	json.NewDecoder(resp.Body).Decode(&er)
	return resp.StatusCode, er.Error
}

func (r *trustRig) mustPut(path string, e *trust.Envelope) {
	r.t.Helper()
	if c, msg := r.put(path, e); c != 200 {
		r.t.Fatalf("PUT %s: %d %s", path, c, msg)
	}
}

func (r *trustRig) serverKey() trust.Key {
	var st api.TrustStatus
	r.admin("GET", "/api/v1/trust", nil, &st)
	return trust.Key{ID: st.ServerKeyID, Public: st.ServerKeyPublic}
}

// delegate signs and uploads the next delegations with the root key(s).
func (r *trustRig) delegate(keys []trust.Delegation, roots ...ed25519.PrivateKey) {
	r.t.Helper()
	r.delVer++
	if len(roots) == 0 {
		roots = []ed25519.PrivateKey{r.root}
	}
	e, err := trust.Sign(trust.TypeDelegations, trust.Delegations{Type: trust.TypeDelegations, Version: r.delVer,
		Expires: time.Now().Add(30 * 24 * time.Hour), Keys: keys}, roots...)
	if err != nil {
		r.t.Fatal(err)
	}
	r.mustPut("/api/v1/trust/delegations", e)
}

// upload sends a release with extra form fields; it returns the status and
// the release (or error message).
func (r *trustRig) upload(version string, content []byte, fields map[string]string) (int, *api.Release, string) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	mw.WriteField("package", "app")
	mw.WriteField("version", version)
	for k, v := range fields {
		mw.WriteField(k, v)
	}
	fw, _ := mw.CreateFormFile("file", "artifact")
	fw.Write(content)
	mw.Close()
	req, _ := http.NewRequest("POST", r.ts.URL+"/api/v1/releases", &buf)
	req.Header.Set("Authorization", "Bearer "+adminToken)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var res struct{ Release api.Release }
	var er api.ErrorResponse
	json.Unmarshal(b, &res)
	json.Unmarshal(b, &er)
	return resp.StatusCode, &res.Release, er.Error
}

func (r *trustRig) mustUpload(version string, content []byte, fields map[string]string) *api.Release {
	r.t.Helper()
	c, rel, msg := r.upload(version, content, fields)
	if c != http.StatusCreated {
		r.t.Fatalf("upload %s: %d %s", version, c, msg)
	}
	return rel
}

// ciManifest signs a manifest for content the way armadactl does with
// --signing-key.
func (r *trustRig) ciManifest(key ed25519.PrivateKey, version string, content []byte, sv int64) string {
	m := trust.Manifest{Type: trust.TypeRelease, Package: "app", Version: version, SHA256: sha256hex(content), Size: int64(len(content)), SecurityVersion: sv}
	e, err := trust.Sign(trust.TypeRelease, m, key)
	if err != nil {
		r.t.Fatal(err)
	}
	b, _ := json.Marshal(e)
	return string(b)
}

// install deploys rel and has the agent check in until it settles; it
// returns the device's update record for rel.
func (r *trustRig) install(rel *api.Release) *api.DeviceUpdate {
	r.t.Helper()
	r.deploy(rel)
	checkIn(r.t, r.a)
	checkIn(r.t, r.a)
	for _, u := range r.deviceUpdates(r.devID) {
		if u.ReleaseID == rel.ID {
			return u
		}
	}
	r.t.Fatalf("no update record for %s", rel.Version)
	return nil
}

func (r *trustRig) expectInstalled(rel *api.Release) {
	r.t.Helper()
	if u := r.install(rel); u.Status != api.UpdateSucceeded {
		r.t.Fatalf("%s: %s %q", rel.Version, u.Status, u.Message)
	}
	if v := readFile(r.t, r.appDir+"/version"); v != rel.Version {
		r.t.Fatalf("installed %q, want %s", v, rel.Version)
	}
}

func (r *trustRig) expectRefused(rel *api.Release, why string) {
	r.t.Helper()
	before, _ := os.ReadFile(r.appDir + "/version")
	if u := r.install(rel); u.Status != api.UpdateFailed || !strings.Contains(u.Message, why) {
		r.t.Fatalf("%s: %s %q, want failed with %q", rel.Version, u.Status, u.Message, why)
	}
	if after, _ := os.ReadFile(r.appDir + "/version"); !bytes.Equal(before, after) {
		r.t.Fatalf("%s was installed anyway", rel.Version)
	}
}

func sha256hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestReleaseTrustEndToEnd(t *testing.T) {
	r := newTrustRig(t, nil)
	ctx := context.Background()

	// Before any root, releases are checked against the server key.
	r.expectInstalled(r.mustUpload("0.9.0", []byte("legacy"), nil))

	// The owner sets up a root. The agent takes it (first use).
	root1, err := trust.Sign(trust.TypeRoot, trust.Root{Type: trust.TypeRoot, Version: 1, Keys: []trust.Key{trust.KeyFor(r.root.Public().(ed25519.PublicKey))}, Threshold: 1, Created: time.Now()}, r.root)
	if err != nil {
		t.Fatal(err)
	}
	r.mustPut("/api/v1/trust/root", root1)
	if err := r.a.refreshTrust(ctx); err != nil {
		t.Fatal(err)
	}
	if st, _ := r.a.trust.get(); !st.Active() || st.Root.Hash() != root1.Hash() {
		t.Fatal("agent didn't take the root")
	}
	// No keys are delegated yet: nothing installs, not even with the server key's signature.
	r.expectRefused(r.mustUpload("1.0.0", []byte("v1.0.0"), nil), "no signed manifest")

	// The root delegates the server's key for "app": the server signs
	// manifests, including for releases uploaded earlier.
	server := r.serverKey()
	r.delegate([]trust.Delegation{{Name: "server", Key: server, Packages: []string{"app"}}})
	rel := r.mustUpload("1.0.1", []byte("v1.0.1"), map[string]string{"security_version": "2"})
	if len(rel.Manifest) == 0 || rel.SignedBy != "server" || rel.SecurityVersion != 2 {
		t.Fatalf("release not signed by the server: %+v", rel)
	}
	r.expectInstalled(rel)
	if st, _ := r.a.trust.get(); st.SecurityVersions["app"] != 2 {
		t.Fatalf("security floor %v", st.SecurityVersions)
	}

	// An older security version is refused (rollback).
	r.expectRefused(r.mustUpload("1.0.2", []byte("v1.0.2"), map[string]string{"security_version": "1"}), "rollback")

	// Releases from CI: an undelegated key's manifest is refused at upload.
	content := []byte("v1.1.0 from ci")
	if c, _, msg := r.upload("1.1.0", content, map[string]string{"security_version": "2", "manifest": r.ciManifest(r.ci, "1.1.0", content, 2)}); c != 400 || !strings.Contains(msg, "signature") {
		t.Fatalf("undelegated CI key: %d %s", c, msg)
	}
	// A manifest that doesn't match the upload is refused too.
	if c, _, msg := r.upload("1.1.0", content, map[string]string{"security_version": "3", "manifest": r.ciManifest(r.ci, "1.1.0", content, 2)}); c != 400 {
		t.Fatalf("mismatched manifest: %d %s", c, msg)
	}
	// The owner moves signing to CI and takes the server key out.
	r.delegate([]trust.Delegation{{Name: "ci", Key: trust.KeyFor(r.ci.Public().(ed25519.PublicKey))}})
	ciRel := r.mustUpload("1.1.0", content, map[string]string{"security_version": "2", "manifest": r.ciManifest(r.ci, "1.1.0", content, 2)})
	if ciRel.SignedBy != "ci" {
		t.Fatalf("signed by %q", ciRel.SignedBy)
	}
	r.expectInstalled(ciRel)
	// Without the server key delegated, an unsigned upload stays unsigned
	// and devices refuse it: a compromised server can't sign one.
	unsigned := r.mustUpload("1.1.1", []byte("from a compromised server"), map[string]string{"security_version": "9"})
	if len(unsigned.Manifest) != 0 {
		t.Fatal("server signed a manifest without a delegation")
	}
	r.expectRefused(unsigned, "no signed manifest")

	// Root rotation: root 2 signed by the old and the new key; the
	// delegations re-signed by the new root. The agent follows.
	root2Key := genKey(t)
	root2, _ := trust.Sign(trust.TypeRoot, trust.Root{Type: trust.TypeRoot, Version: 2, Keys: []trust.Key{trust.KeyFor(root2Key.Public().(ed25519.PublicKey))}, Threshold: 1}, r.root, root2Key)
	// A root 2 the old key didn't sign is refused by the server.
	bogus, _ := trust.Sign(trust.TypeRoot, trust.Root{Type: trust.TypeRoot, Version: 2, Keys: []trust.Key{trust.KeyFor(root2Key.Public().(ed25519.PublicKey))}, Threshold: 1}, root2Key)
	if c, msg := r.put("/api/v1/trust/root", bogus); c != 400 {
		t.Fatalf("unsigned rotation: %d %s", c, msg)
	}
	r.mustPut("/api/v1/trust/root", root2)
	var st api.TrustStatus
	r.admin("GET", "/api/v1/trust", nil, &st)
	if st.RootVersion != 2 || len(st.Warnings) == 0 {
		t.Fatalf("after rotation: %+v", st)
	}
	r.delegate([]trust.Delegation{{Name: "ci", Key: trust.KeyFor(r.ci.Public().(ed25519.PublicKey))}}, root2Key)
	content = []byte("v1.2.0")
	r.expectInstalled(r.mustUpload("1.2.0", content, map[string]string{"security_version": "3", "manifest": r.ciManifest(r.ci, "1.2.0", content, 3)}))
	if s, _ := r.a.trust.get(); s.Root.Hash() != root2.Hash() || s.SecurityVersions["app"] != 3 {
		t.Fatalf("agent trust after rotation: %s %v", s.Root.Hash(), s.SecurityVersions)
	}
	// A server that pairs a genuine manifest with another artifact (or
	// version) gets nothing installed.
	for _, u := range []api.UpdateInstruction{
		{Package: "app", Version: "1.2.0", SHA256: sha256hex([]byte("evil")), Size: int64(len(content))},
		{Package: "app", Version: "1.3.0", SHA256: sha256hex(content), Size: int64(len(content))},
		{Package: "other", Version: "1.2.0", SHA256: sha256hex(content), Size: int64(len(content))},
	} {
		u.Manifest = []byte(r.ciManifest(r.ci, "1.2.0", content, 3))
		if _, err := r.a.fetchArtifact(ctx, u); err == nil || !strings.Contains(err.Error(), "manifest") {
			t.Errorf("%s %s %s: %v", u.Package, u.Version, u.SHA256[:8], err)
		}
	}
	// The old root key alone can't delegate any more.
	old, _ := trust.Sign(trust.TypeDelegations, trust.Delegations{Type: trust.TypeDelegations, Version: r.delVer + 1, Expires: time.Now().Add(time.Hour)}, r.root)
	if c, _ := r.put("/api/v1/trust/delegations", old); c != 400 {
		t.Fatalf("old root delegating: %d", c)
	}

	// The trust state survives starting over: removing state.json (to
	// enroll again) doesn't drop the root.
	if err := os.Remove(filepath.Join(r.a.cfg.StateDir, "state.json")); err != nil {
		t.Fatal(err)
	}
	r.a.cfg.EnrollmentToken = r.token()
	again := newTestAgent(t, r.harness, r.a.cfg)
	if s, err := again.trust.get(); err != nil || !s.Active() || s.SecurityVersions["app"] != 3 {
		t.Fatalf("trust after re-enrolling: %v %v", s, err)
	}
}

func TestReleaseTrustPinnedAndDamaged(t *testing.T) {
	// A pinned root the server doesn't have: nothing installs, not even
	// releases the server key signed.
	r := newTrustRig(t, &Config{ReleaseRoot: "sha256:" + strings.Repeat("0", 64)})
	r.expectRefused(r.mustUpload("1.0.0", []byte("v1"), nil), "pinned")

	// Pinned to the server's root: installs once a key is delegated.
	r2 := newTrustRig(t, nil)
	root, _ := trust.Sign(trust.TypeRoot, trust.Root{Type: trust.TypeRoot, Version: 1, Keys: []trust.Key{trust.KeyFor(r2.root.Public().(ed25519.PublicKey))}, Threshold: 1}, r2.root)
	r2.mustPut("/api/v1/trust/root", root)
	r2.delegate([]trust.Delegation{{Name: "server", Key: r2.serverKey()}})
	r2.a.cfg.ReleaseRoot = root.Hash()
	r2.expectInstalled(r2.mustUpload("1.0.0", []byte("v1"), nil))

	// A damaged trust.json fails closed (no fallback to the server key).
	path := filepath.Join(r2.a.cfg.StateDir, "trust.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := newTestAgent(t, r2.harness, r2.a.cfg)
	_, err := a.fetchArtifact(context.Background(), api.UpdateInstruction{Package: "app", Version: "2", SHA256: strings.Repeat("0", 64), Signature: base64.StdEncoding.EncodeToString(make([]byte, 64))})
	if err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Fatalf("damaged trust.json: %v", err)
	}
	checks := Doctor(context.Background(), a.cfg, filepath.Join(t.TempDir(), "none.json"))
	found := false
	for _, c := range checks {
		if c.Title == "Release trust" {
			found = c.Status == DoctorFail
		}
	}
	if !found {
		t.Fatalf("doctor doesn't flag the damaged trust.json: %+v", checks)
	}
}
