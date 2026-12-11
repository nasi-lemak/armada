package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/trust"
)

// Release trust: the root and release keys live in files on the machine
// running armadactl (keep root keys offline); only signed documents and
// public keys go to the server.

const defaultDelegationExpiry = 180 * 24 * time.Hour

// readKey reads a private key file: a base64 ed25519 seed, the format of
// armadactl trust keygen and of the server's signing.key.
func readKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%s: no such key file", path) // the same words on every system
	}
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s is not a key file (armadactl trust keygen makes one)", path)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func readKeys(paths []string) ([]ed25519.PrivateKey, error) {
	var keys []ed25519.PrivateKey
	for _, p := range paths {
		k, err := readKey(p)
		if err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, nil
}

func publicOf(k ed25519.PrivateKey) trust.Key { return trust.KeyFor(k.Public().(ed25519.PublicKey)) }

// keyAndPackages reads KEY[:package+package]. KEY may be a Windows path
// (C:\keys\ci.key), so the packages are what follows the last colon, and
// only when what comes before it is a key.
func keyAndPackages(s string) (trust.Key, []string, error) {
	if pub, err := parsePublic(s); err == nil {
		return pub, nil, nil
	}
	if i := strings.LastIndex(s, ":"); i > 0 && !strings.ContainsAny(s[i+1:], `/\`) {
		if pub, err := parsePublic(s[:i]); err == nil {
			var pkgs []string
			if s[i+1:] != "" {
				pkgs = strings.Split(s[i+1:], "+")
			}
			return pub, pkgs, nil
		}
	}
	return trust.Key{}, nil, fmt.Errorf("%q is neither a base64 public key nor a key file (optionally followed by :package+package)", s)
}

// parsePublic reads a public key given as base64 or as a key file (whose
// public half is used).
func parsePublic(s string) (trust.Key, error) {
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
		return trust.KeyFor(b), nil
	}
	k, err := readKey(s)
	if err != nil {
		return trust.Key{}, fmt.Errorf("%q is neither a base64 public key nor a key file", s)
	}
	return publicOf(k), nil
}

// parseExpiry reads "180d", "12h" or "2027-06-30".
func parseExpiry(s string, now time.Time) (time.Time, error) {
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t, nil
	}
	if n, ok := strings.CutSuffix(s, "d"); ok {
		if days, err := strconv.Atoi(n); err == nil && days > 0 {
			return now.Add(time.Duration(days) * 24 * time.Hour), nil
		}
	}
	if d, err := time.ParseDuration(s); err == nil && d > 0 {
		return now.Add(d), nil
	}
	return time.Time{}, fmt.Errorf("--expires %q: use e.g. 180d, 720h or 2027-06-30", s)
}

func (c *cli) trustStatus() (*api.TrustStatus, error) {
	var st api.TrustStatus
	if err := c.do("GET", "/api/v1/trust", nil, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// currentDelegations decodes the server's current delegations (nil if none).
func currentDelegations(st *api.TrustStatus) (*trust.Delegations, error) {
	if len(st.Delegations) == 0 {
		return nil, nil
	}
	var e trust.Envelope
	if err := json.Unmarshal(st.Delegations, &e); err != nil {
		return nil, err
	}
	var d trust.Delegations
	if err := json.Unmarshal(e.Signed, &d); err != nil {
		return nil, err
	}
	return &d, nil
}

func (c *cli) trust(verb string, args []string) error {
	switch verb {
	case "", "status":
		st, err := c.trustStatus()
		if err != nil {
			return err
		}
		if c.json {
			return c.printJSON(st)
		}
		c.printTrust(st)
		return nil
	case "keygen":
		fs := flag.NewFlagSet("trust keygen", flag.ContinueOnError)
		out := fs.String("out", "", "")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		if *out == "" {
			return errors.New("say where to write the key: --out FILE (keep root keys offline)")
		}
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err // never overwrite a key
		}
		if _, err := fmt.Fprintln(f, base64.StdEncoding.EncodeToString(k.Seed())); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		pub := publicOf(k)
		fmt.Fprintf(c.out, "key %s written to %s\npublic key: %s\n", pub.ID, *out, pub.Public)
		return nil
	case "init":
		fs := flag.NewFlagSet("trust init", flag.ContinueOnError)
		var rootKeys multiFlag
		fs.Var(&rootKeys, "root-key", "")
		threshold := fs.Int("threshold", 1, "")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		keys, err := readKeys(rootKeys)
		if err != nil {
			return err
		}
		if len(keys) == 0 {
			return errors.New("give the root key file(s): --root-key FILE (make one with armadactl trust keygen)")
		}
		root := trust.Root{Type: trust.TypeRoot, Version: 1, Threshold: *threshold, Created: time.Now().UTC()}
		for _, k := range keys {
			root.Keys = append(root.Keys, publicOf(k))
		}
		e, err := trust.Sign(trust.TypeRoot, root, keys...)
		if err != nil {
			return err
		}
		var st api.TrustStatus
		if err := c.do("PUT", "/api/v1/trust/root", e, &st); err != nil {
			return err
		}
		fmt.Fprintf(c.out, "release root set (%d of %d keys must sign).\n", root.Threshold, len(root.Keys))
		fmt.Fprintf(c.out, "To pin it on devices, put this in the agent config:\n  \"release_root\": %q\n", e.Hash())
		fmt.Fprintln(c.out, "Next: armadactl trust delegate --root-key ... --server (or --key for a CI key).")
		return nil
	case "delegate":
		return c.trustDelegate(args)
	case "rotate-root":
		return c.trustRotateRoot(args)
	case "sign":
		fs := flag.NewFlagSet("trust sign", flag.ContinueOnError)
		key := fs.String("signing-key", "", "")
		fields := map[string]*string{}
		for _, f := range []string{"package", "version", "os", "arch", "version-code", "security-version"} {
			fields[f] = fs.String(f, "", "")
		}
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		if err := need(pos, 1, "artifact file"); err != nil {
			return err
		}
		if *key == "" || *fields["package"] == "" || *fields["version"] == "" {
			return errors.New("--signing-key, --package and --version are required")
		}
		m, err := signManifest(*key, fields, pos[0])
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(c.out, m)
		return err
	}
	return fmt.Errorf("unknown trust command %q (status, keygen, init, delegate, rotate-root, sign)", verb)
}

func (c *cli) printTrust(st *api.TrustStatus) {
	fmt.Fprintf(c.out, "server key:   %s", st.ServerKeyID)
	switch {
	case st.ServerKeyDelegated && len(st.ServerKeyPackages) > 0:
		fmt.Fprintf(c.out, " (signs %s)\n", strings.Join(st.ServerKeyPackages, ", "))
	case st.ServerKeyDelegated:
		fmt.Fprintln(c.out, " (signs every package)")
	default:
		fmt.Fprintln(c.out, " (not delegated)")
	}
	if st.RootVersion == 0 {
		fmt.Fprintln(c.out, "release root: none. Devices check releases against the server key only.")
		fmt.Fprintln(c.out, "Set one up: armadactl trust keygen --out root.key, then armadactl trust init --root-key root.key")
		return
	}
	fmt.Fprintf(c.out, "release root: version %d, %d of %s\n", st.RootVersion, st.RootThreshold, strings.Join(st.RootKeys, ", "))
	fmt.Fprintf(c.out, "pin on devices: \"release_root\": %q\n", st.FirstRootHash)
	if st.DelegationsVersion > 0 {
		fmt.Fprintf(c.out, "release keys: version %d, until %s\n", st.DelegationsVersion, st.DelegationsExpire.Format("2006-01-02"))
		var rows [][]string
		for _, d := range st.Delegated {
			rows = append(rows, []string{d.Name, d.KeyID, dash(strings.Join(d.Packages, ", "))})
		}
		c.table("NAME\tKEY\tPACKAGES", rows)
	}
	fmt.Fprintf(c.out, "releases without a signed manifest: %d\n", st.ReleasesWithoutManifest)
	for _, w := range st.Warnings {
		fmt.Fprintln(c.out, "warning:", w)
	}
}

func (c *cli) trustDelegate(args []string) error {
	fs := flag.NewFlagSet("trust delegate", flag.ContinueOnError)
	var rootKeys, keys multiFlag
	fs.Var(&rootKeys, "root-key", "")
	fs.Var(&keys, "key", "")
	server := fs.Bool("server", false, "")
	serverPkgs := fs.String("server-packages", "", "")
	renew := fs.Bool("renew", false, "")
	expires := fs.String("expires", "", "")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	signers, err := readKeys(rootKeys)
	if err != nil {
		return err
	}
	if len(signers) == 0 {
		return errors.New("the root signs delegations: --root-key FILE (as many as the root's threshold)")
	}
	st, err := c.trustStatus()
	if err != nil {
		return err
	}
	if st.RootVersion == 0 {
		return errors.New("the server has no release root yet: armadactl trust init")
	}
	cur, err := currentDelegations(st)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	d := trust.Delegations{Type: trust.TypeDelegations, Version: 1, Expires: now.Add(defaultDelegationExpiry)}
	if cur != nil {
		d.Version = cur.Version + 1
	}
	if *expires != "" {
		if d.Expires, err = parseExpiry(*expires, now); err != nil {
			return err
		}
	}
	switch {
	case *renew:
		if cur == nil {
			return errors.New("nothing to renew: no keys are delegated yet")
		}
		if *server || len(keys) > 0 {
			return errors.New("--renew keeps the current keys; leave out --server and --key")
		}
		d.Keys = cur.Keys
	default:
		if *server {
			sd := trust.Delegation{Name: "server", Key: trust.Key{ID: st.ServerKeyID, Public: st.ServerKeyPublic}}
			if *serverPkgs != "" {
				sd.Packages = strings.Split(*serverPkgs, ",")
			}
			d.Keys = append(d.Keys, sd)
		}
		// --key NAME=KEY[:pkg+pkg], KEY being a base64 public key or a key file.
		for _, k := range keys {
			name, rest, ok := strings.Cut(k, "=")
			if !ok || name == "" {
				return fmt.Errorf("--key %q: use NAME=PUBLIC-KEY-OR-FILE[:package+package]", k)
			}
			pub, pkgs, err := keyAndPackages(rest)
			if err != nil {
				return err
			}
			d.Keys = append(d.Keys, trust.Delegation{Name: name, Key: pub, Packages: pkgs})
		}
		if len(d.Keys) == 0 {
			return errors.New("delegate at least one key (--server, --key) or keep the current ones with --renew; this list replaces the current one")
		}
	}
	e, err := trust.Sign(trust.TypeDelegations, d, signers...)
	if err != nil {
		return err
	}
	if err := c.do("PUT", "/api/v1/trust/delegations", e, st); err != nil {
		return err
	}
	if c.json {
		return c.printJSON(st)
	}
	fmt.Fprintf(c.out, "release keys version %d delegated until %s.\n", d.Version, d.Expires.Format("2006-01-02"))
	c.printTrust(st)
	return nil
}

func (c *cli) trustRotateRoot(args []string) error {
	fs := flag.NewFlagSet("trust rotate-root", flag.ContinueOnError)
	var oldKeys, newKeys multiFlag
	fs.Var(&oldKeys, "root-key", "")
	fs.Var(&newKeys, "new-root-key", "")
	threshold := fs.Int("threshold", 1, "")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	olds, err := readKeys(oldKeys)
	if err != nil {
		return err
	}
	news, err := readKeys(newKeys)
	if err != nil {
		return err
	}
	if len(olds) == 0 || len(news) == 0 {
		return errors.New("give the current root key(s) with --root-key and the new one(s) with --new-root-key")
	}
	st, err := c.trustStatus()
	if err != nil {
		return err
	}
	if st.RootVersion == 0 {
		return errors.New("the server has no release root yet: armadactl trust init")
	}
	root := trust.Root{Type: trust.TypeRoot, Version: st.RootVersion + 1, Threshold: *threshold, Created: time.Now().UTC()}
	for _, k := range news {
		root.Keys = append(root.Keys, publicOf(k))
	}
	e, err := trust.Sign(trust.TypeRoot, root, append(slices.Clone(olds), news...)...)
	if err != nil {
		return err
	}
	if err := c.do("PUT", "/api/v1/trust/root", e, st); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "release root rotated to version %d. Devices follow it at their next update.\n", root.Version)
	// The delegations were signed by the old root: sign them again with the
	// new one, same keys, so updates keep flowing.
	cur, err := currentDelegations(st)
	if err != nil || cur == nil {
		return err
	}
	cur.Version++
	if cur.Expires.Before(time.Now().Add(trustRenewMargin)) {
		cur.Expires = time.Now().UTC().Add(defaultDelegationExpiry)
	}
	de, err := trust.Sign(trust.TypeDelegations, cur, news...)
	if err != nil {
		return err
	}
	if err := c.do("PUT", "/api/v1/trust/delegations", de, st); err != nil {
		return fmt.Errorf("root rotated, but signing the release keys again failed (run armadactl trust delegate --renew with the new root key): %w", err)
	}
	fmt.Fprintf(c.out, "release keys signed again by the new root (version %d).\n", cur.Version)
	return nil
}

// trustRenewMargin: rotating the root renews delegations that would expire
// within this.
const trustRenewMargin = 14 * 24 * time.Hour

// signManifest hashes the artifact and returns its signed manifest (JSON).
func signManifest(keyPath string, fields map[string]*string, path string) (string, error) {
	key, err := readKey(keyPath)
	if err != nil {
		return "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", err
	}
	m := trust.Manifest{Type: trust.TypeRelease, Package: *fields["package"], Version: *fields["version"], SHA256: hex.EncodeToString(h.Sum(nil)), Size: n,
		OS: strings.ToLower(*fields["os"]), Arch: strings.ToLower(*fields["arch"])}
	if v := *fields["security-version"]; v != "" {
		if m.SecurityVersion, err = strconv.ParseInt(v, 10, 64); err != nil || m.SecurityVersion < 0 {
			return "", fmt.Errorf("--security-version %q: a whole number, 0 or more", v)
		}
	}
	if v := *fields["version-code"]; v != "" {
		if m.VersionCode, err = strconv.ParseInt(v, 10, 64); err != nil {
			return "", fmt.Errorf("--version-code %q: a whole number", v)
		}
	}
	e, err := trust.Sign(trust.TypeRelease, m, key)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(e)
	return string(b), err
}
