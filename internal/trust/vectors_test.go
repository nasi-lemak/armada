package trust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The Android agent has its own implementation of this package
// (ReleaseTrust.kt). These scenarios are run here, with every outcome
// written to a file its unit tests replay, so the two can't drift apart.
//
//	go test ./internal/trust -run TestVectors -update
var updateVectors = flag.Bool("update", false, "rewrite trust_vectors.json from this code")

var vectorsFile = filepath.Join("..", "..", "android", "agent", "src", "test", "resources", "trust_vectors.json")

type vectors struct {
	Comment   string           `json:"comment"`
	Canonical []canonicalCase  `json:"canonical"`
	Scenarios []vectorScenario `json:"scenarios"`
}

type canonicalCase struct {
	Doc  string `json:"doc"` // as text: each side parses it itself
	Hash string `json:"hash"`
}

type vectorScenario struct {
	Name  string       `json:"name"`
	Steps []vectorStep `json:"steps"`
}

// vectorStep is an update (Bundle set) or the check of a manifest, on the
// state the earlier steps left. A manifest that passes is accepted.
type vectorStep struct {
	Note     string          `json:"note"`
	Now      time.Time       `json:"now"`
	Bundle   *Bundle         `json:"bundle,omitempty"`
	Pin      string          `json:"pin,omitempty"`
	Manifest json.RawMessage `json:"manifest,omitempty"`

	OK                 bool             `json:"ok"`
	Changed            bool             `json:"changed"`
	RootHash           string           `json:"root_hash"`
	DelegationsVersion int              `json:"delegations_version"`
	SecurityVersions   map[string]int64 `json:"security_versions"`
}

// vectorRun plays a scenario. Each step says whether it must pass, so a
// wrong expectation shows up here and not as an agreed mistake.
type vectorRun struct {
	t  *testing.T
	s  State
	at time.Time
	vectorScenario
}

func (r *vectorRun) add(st vectorStep, want bool, err error) {
	r.t.Helper()
	if (err == nil) != want {
		r.t.Errorf("%s: %s: err %v, want ok=%v", r.Name, st.Note, err, want)
	}
	st.OK, st.Now, st.DelegationsVersion = err == nil, r.at, r.s.DelegationsVersion
	if r.s.Root != nil {
		st.RootHash = r.s.Root.Hash()
	}
	st.SecurityVersions = map[string]int64{}
	for k, v := range r.s.SecurityVersions {
		st.SecurityVersions[k] = v
	}
	r.Steps = append(r.Steps, st)
}

func (r *vectorRun) update(note string, want bool, pin string, del *Envelope, roots ...*Envelope) {
	r.t.Helper()
	b := &Bundle{Roots: roots, Delegations: del}
	changed, err := r.s.Update(b, pin, r.at)
	r.add(vectorStep{Note: note, Bundle: b, Pin: pin, Changed: changed}, want, err)
}

func (r *vectorRun) check(note string, want bool, e *Envelope) {
	r.t.Helper()
	raw, err := json.Marshal(e)
	if err != nil {
		r.t.Fatal(err)
	}
	m, err := r.s.Verify(e, r.at)
	changed := err == nil && r.s.Accept(m)
	r.add(vectorStep{Note: note, Manifest: raw, Changed: changed}, want, err)
}

func buildVectors(t *testing.T) vectors {
	// Fixed keys, so the file only changes when behaviour does.
	key := func(name string) ed25519.PrivateKey {
		seed := sha256.Sum256([]byte("armada test vector key: " + name))
		return ed25519.NewKeyFromSeed(seed[:])
	}
	rootA, rootB, rootC := key("root a"), key("root b"), key("root c")
	ci, server, stranger := key("ci"), key("server"), key("stranger")
	day := 24 * time.Hour
	root := func(version, threshold int, keys []ed25519.PrivateKey, signers ...ed25519.PrivateKey) *Envelope {
		r := Root{Type: TypeRoot, Version: version, Threshold: threshold, Created: now}
		for _, k := range keys {
			r.Keys = append(r.Keys, pub(k))
		}
		return mustSign(t, TypeRoot, r, signers...)
	}
	K := func(k ...ed25519.PrivateKey) []ed25519.PrivateKey { return k }
	dels := func(version int, expires time.Time, keys []Delegation, signers ...ed25519.PrivateKey) *Envelope {
		return mustSign(t, TypeDelegations, Delegations{Type: TypeDelegations, Version: version, Expires: expires, Keys: keys}, signers...)
	}
	allCI := []Delegation{{Name: "ci", Key: pub(ci)}}
	man := Manifest{Type: TypeRelease, Package: "com.acme.app", Version: "2.1.0", SHA256: strings.Repeat("ab", 32), Size: 1234, OS: "android", VersionCode: 210}
	rel := func(edit func(*Manifest), signers ...ed25519.PrivateKey) *Envelope {
		m := man
		if edit != nil {
			edit(&m)
		}
		return mustSign(t, TypeRelease, m, signers...)
	}
	sec := func(v int64) func(*Manifest) { return func(m *Manifest) { m.SecurityVersion = v } }

	v := vectors{Comment: "Generated from the Go code by internal/trust/vectors_test.go. Don't edit."}
	for _, doc := range []string{
		`{}`, `{"b":1,"a":[true,false,null,-5,{"z":"","y":[]}]}`,
		` { "pretty" : [ 1 , 2 ] } `,
		`{"html":"<a href='x'>&amp;</a>","slash":"a\/b","quote":"\"\\"}`,
		`{"ctl":"\b\f\n\r\t\u0000\u001f\u007f","sep":"\u2028\u2029"}`,
		`{"é":"ü","text":"日本語 😀 \ud83d\ude00","lone":"a\ud800b\udc00c"}`,
		`{"\uffff":1,"\ud83d\ude00":2,"z":3,"Z":4,"aa":5,"a":6}`, // UTF-8 and UTF-16 order differ
		`{"big":9223372036854775807,"small":-9223372036854775808,"int":2147483648}`,
	} {
		v.Canonical = append(v.Canonical, canonicalCase{Doc: doc, Hash: (&Envelope{Signed: []byte(doc)}).Hash()})
	}

	play := func(name string, fn func(r *vectorRun)) {
		r := &vectorRun{t: t, at: now, vectorScenario: vectorScenario{Name: name}}
		fn(r)
		v.Scenarios = append(v.Scenarios, r.vectorScenario)
	}
	root1 := root(1, 1, K(rootA), rootA)
	root2 := root(2, 1, K(rootB), rootA, rootB)
	root3 := root(3, 2, K(rootA, rootB, rootC), rootB, rootC)
	d1 := dels(1, now.Add(90*day), allCI, rootA)

	play("first use and anti-rollback", func(r *vectorRun) {
		r.check("no root yet", false, rel(nil, ci))
		r.update("a server without a root", false, "", nil)
		r.update("the first root is taken", true, "", d1, root1)
		r.update("the same again", true, "", d1, root1)
		r.update("a server that lost its root", true, "", nil)
		r.check("security version 0", true, rel(nil, ci))
		r.check("raises the floor to 3", true, rel(sec(3), ci))
		r.check("below the floor", false, rel(sec(2), ci))
		r.check("at the floor", true, rel(sec(3), ci))
		r.check("another package has its own floor", true, rel(func(m *Manifest) { m.Package, m.SecurityVersion = "com.acme.other", 1 }, ci))
		r.check("negative", false, rel(func(m *Manifest) { m.Package, m.SecurityVersion = "com.acme.third", -1 }, ci))
		r.at = now.Add(90 * day)
		r.check("the delegations expired", false, rel(sec(4), ci))
	})
	play("who may sign a release", func(r *vectorRun) {
		r.update("start", true, "", dels(1, now.Add(day), []Delegation{
			{Name: "ci", Key: pub(ci)}, {Name: "server", Key: pub(server), Packages: []string{"com.acme.app", "tool"}}}, rootA), root1)
		r.check("a key nobody delegated", false, rel(nil, stranger))
		r.check("the root key itself", false, rel(nil, rootA))
		r.check("nobody", false, rel(nil))
		r.check("a stranger and a delegated key", true, rel(nil, stranger, ci))
		r.check("a limited key, its package", true, rel(nil, server))
		r.check("a limited key, another package", false, rel(func(m *Manifest) { m.Package = "com.acme.other" }, server))
		tampered := rel(nil, ci)
		tampered.Signed = bytes.Replace(tampered.Signed, []byte(`"2.1.0"`), []byte(`"9.9.9"`), 1)
		r.check("changed after signing", false, tampered)
		renamed := rel(nil, stranger)
		renamed.Signatures[0].KeyID = pub(ci).ID
		r.check("a stranger's signature under a delegated key's name", false, renamed)
		garbled := rel(nil, ci)
		garbled.Signatures[0].Sig = "not base64!"
		r.check("a garbled signature", false, garbled)
		short := rel(nil, ci)
		short.Signatures[0].Sig = short.Signatures[0].Sig[:20]
		r.check("a signature cut short", false, short)
		cross := &Envelope{Signed: rel(nil).Signed}
		if err := cross.AddSignature(TypeDelegations, ci); err != nil {
			t.Fatal(err)
		}
		r.check("a signature made for another kind of document", false, cross)
		mislabelled := &Envelope{Signed: bytes.Replace(rel(nil).Signed, []byte(`"type":"release"`), []byte(`"type":"root"`), 1)}
		if err := mislabelled.AddSignature(TypeRelease, ci); err != nil {
			t.Fatal(err)
		}
		r.check("a document that says it is another kind", false, mislabelled)
		r.check("a delegations document as a manifest", false, dels(1, now.Add(day), allCI, ci))
		r.check("a field this version doesn't know", false, mustSign(t, TypeRelease, map[string]any{
			"type": TypeRelease, "package": "com.acme.app", "version": "1", "sha256": "x", "size": 1, "security_version": 0, "install_as": "root"}, ci))
		r.check("a size that isn't a number", false, mustSign(t, TypeRelease, map[string]any{
			"type": TypeRelease, "package": "com.acme.app", "version": "1", "sha256": "x", "size": "1", "security_version": 0}, ci))
		r.check("a size with a fraction", false, mustSign(t, TypeRelease, map[string]any{
			"type": TypeRelease, "package": "com.acme.app", "version": "1", "sha256": "x", "size": 1.5, "security_version": 0}, ci))
		var nice bytes.Buffer
		if err := json.Indent(&nice, rel(nil).Signed, "", "    "); err != nil {
			t.Fatal(err)
		}
		pretty := rel(nil, ci)
		pretty.Signed = nice.Bytes()
		r.check("laid out differently", true, pretty)
		r.check("text that needs escaping", true, rel(func(m *Manifest) { m.Package, m.Version = "a<b>&é😀\u2028\"\\", "\t1" }, ci))
	})
	play("pinned root", func(r *vectorRun) {
		r.update("the server offers another root", false, root1.Hash(), nil, root(1, 1, K(stranger), stranger))
		r.update("the pinned root is later in the chain", true, root2.Hash(), nil, root1, root2)
		r.check("nothing delegated yet", false, rel(nil, ci))
		r.update("delegations", true, root2.Hash(), dels(1, now.Add(day), allCI, rootB), root1, root2)
		r.check("a release", true, rel(nil, ci))
		r.update("once taken, another pin changes nothing", true, root1.Hash(), nil, root1, root2)
	})
	play("root rotation", func(r *vectorRun) {
		r.update("start", true, "", d1, root1)
		r.update("root 2 not signed by root 1", false, "", nil, root1, root(2, 1, K(rootB), rootB))
		r.update("root 2 not signed by itself", false, "", nil, root1, root(2, 1, K(rootB), rootA))
		r.update("root 3 without root 2 is ignored", true, "", nil, root1, root3)
		r.update("two at once, in any order", true, "", dels(2, now.Add(day), allCI, rootA, rootC), root3, root2, root1)
		r.check("a release under root 3", true, rel(nil, ci))
		r.update("the old root alone can't sign delegations", false, "", dels(3, now.Add(day), allCI, rootA), root1, root2, root3)
		twice := dels(3, now.Add(day), allCI, rootA)
		twice.Signatures = append(twice.Signatures, twice.Signatures[0])
		r.update("one key signing twice isn't two", false, "", twice, root1, root2, root3)
		r.update("an older root changes nothing", true, "", nil, root1)
	})
	play("progress before an error is kept", func(r *vectorRun) {
		r.update("start", true, "", d1, root1)
		r.update("a good root 2 with expired delegations", false, "", dels(2, now, allCI, rootB), root1, root2)
		r.check("the old delegations aren't root 2's", false, rel(nil, ci))
		r.update("good delegations", true, "", dels(2, now.Add(time.Second), allCI, rootB), root1, root2)
		r.check("a release", true, rel(nil, ci))
	})
	play("delegations", func(r *vectorRun) {
		r.update("start at version 5", true, "", dels(5, now.Add(day), allCI, rootA), root1)
		r.update("an older list", false, "", dels(4, now.Add(day), allCI, rootA), root1)
		r.update("signed by a stranger", false, "", dels(6, now.Add(day), allCI, stranger), root1)
		r.update("a key listed twice", false, "", dels(6, now.Add(day), append(allCI, allCI...), rootA), root1)
		wrong := pub(ci)
		wrong.ID = pub(server).ID
		r.update("a key under another's ID", false, "", dels(6, now.Add(day), []Delegation{{Name: "x", Key: wrong}}, rootA), root1)
		r.update("no expiry", false, "", dels(6, time.Time{}, allCI, rootA), root1)
		r.check("still version 5", true, rel(nil, ci))
		r.update("the CI key removed, a time with an offset", true, "", dels(6, now.Add(day).In(time.FixedZone("", 7*3600)), []Delegation{{Name: "server", Key: pub(server)}}, rootA), root1)
		r.check("the removed key", false, rel(nil, ci))
		r.check("its replacement", true, rel(nil, server))
		r.update("nobody delegated", true, "", dels(7, now.Add(day), nil, rootA), root1)
		r.check("nobody may sign", false, rel(nil, server))
	})
	play("malformed roots", func(r *vectorRun) {
		r.update("threshold 0", false, "", nil, root(1, 0, K(rootA), rootA))
		r.update("threshold above the keys", false, "", nil, root(1, 2, K(rootA), rootA))
		r.update("no keys", false, "", nil, root(1, 1, nil, rootA))
		r.update("version 0", false, "", nil, root(0, 1, K(rootA), rootA))
		r.update("a key twice", false, "", nil, root(1, 1, K(rootA, rootA), rootA))
		r.update("too few signatures", false, "", nil, root(1, 2, K(rootA, rootB), rootA))
		r.update("a good one", true, "", nil, root(1, 2, K(rootA, rootB), rootA, rootB))
	})
	return v
}

func TestVectors(t *testing.T) {
	v := buildVectors(t)
	if t.Failed() {
		return
	}
	n := 0
	for _, s := range v.Scenarios {
		n += len(s.Steps)
	}
	if n < 50 {
		t.Fatalf("only %d steps", n)
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetIndent("", " ")
	if err := enc.Encode(v); err != nil {
		t.Fatal(err)
	}
	if *updateVectors {
		if err := os.MkdirAll(filepath.Dir(vectorsFile), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vectorsFile, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		fmt.Println("wrote", vectorsFile, n, "steps")
		return
	}
	got, err := os.ReadFile(vectorsFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.ReplaceAll(got, []byte("\r\n"), []byte("\n")), out.Bytes()) {
		t.Fatalf("%s is out of date with this code. If the change is meant, run\n\tgo test ./internal/trust -run TestVectors -update\nand make ReleaseTrust.kt agree with it", vectorsFile)
	}
}
