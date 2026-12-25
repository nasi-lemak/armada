package agent

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// The OS package inventory: what the package manager says is installed,
// read from its database (dpkg, apk) or rpm itself, and sent to the server
// only when it changed, for vulnerability matching.

// softwareRescan is how often the inventory is read again even if the
// package database looks unchanged.
const softwareRescan = 6 * time.Hour

type softwareTracker struct {
	root string // "/" except in tests
	mu   sync.Mutex
	inv  *api.SoftwareInventory
	hash string
	// stamp is the package database's modification time at the last scan.
	stamp      time.Time
	scannedAt  time.Time
	serverHash string // what the server last said it holds
	// unsupported: the server didn't acknowledge an inventory it was sent
	// (an older server), so stop sending it until the agent restarts.
	unsupported bool
	// refused is an inventory the server turned away as too large: don't
	// send that one again (a different one is tried).
	refused string
	err     error
}

// dbStamp is the package database's modification time, to notice installs
// without reading it.
func (t *softwareTracker) dbStamp() time.Time {
	for _, p := range []string{"var/lib/dpkg/status", "lib/apk/db/installed", "var/lib/rpm/rpmdb.sqlite", "var/lib/rpm/Packages", "usr/lib/sysimage/rpm/rpmdb.sqlite"} {
		if st, err := os.Stat(filepath.Join(t.root, p)); err == nil {
			return st.ModTime()
		}
	}
	return time.Time{}
}

// current rescans if the database changed or the last scan is old, and
// returns the inventory and its hash (nil if there's none).
func (t *softwareTracker) current(ctx context.Context, now time.Time) (*api.SoftwareInventory, string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	stamp := t.dbStamp()
	if t.scannedAt.IsZero() || !stamp.Equal(t.stamp) || now.Sub(t.scannedAt) >= softwareRescan {
		inv, err := collectSoftware(ctx, t.root)
		t.scannedAt, t.stamp, t.err = now, stamp, err
		if err == nil && inv != nil {
			t.inv, t.hash = inv, inv.Hash()
		}
	}
	return t.inv, t.hash
}

// attach fills the heartbeat's software fields: always the hash, and the
// list when the server's copy differs.
func (t *softwareTracker) attach(ctx context.Context, req *api.HeartbeatRequest, now time.Time) {
	inv, hash := t.current(ctx, now)
	if inv == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.unsupported {
		return
	}
	req.SoftwareHash = hash
	if t.serverHash != "" && t.serverHash != hash && hash != t.refused {
		req.Software = inv
	}
}

// acknowledge records what the server holds after a heartbeat.
func (t *softwareTracker) acknowledge(req *api.HeartbeatRequest, resp *api.HeartbeatResponse) {
	if req.SoftwareHash == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	switch {
	case resp.SoftwareHash != "":
		t.serverHash = resp.SoftwareHash
	case req.Software != nil:
		t.unsupported = true // sent it, and the server didn't say it has it
	default:
		// An older server says nothing: send the list once to find out.
		t.serverHash = "none"
	}
}

// failed notes a heartbeat that carried the inventory and failed. Too
// large is the only failure the inventory itself causes; anything else is
// retried as usual.
func (t *softwareTracker) failed(req *api.HeartbeatRequest, err error) bool {
	if req.Software == nil || !IsStatus(err, http.StatusRequestEntityTooLarge) {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.refused = req.SoftwareHash
	return true
}

// CollectSoftware reads this machine's OS package inventory as the agent
// reports it (nil if there is no dpkg, apk or rpm database).
func CollectSoftware(ctx context.Context) (*api.SoftwareInventory, error) {
	return collectSoftware(ctx, "/")
}

// collectSoftware reads the installed packages, or returns nil if this
// system has no package manager Armada reads.
func collectSoftware(ctx context.Context, root string) (*api.SoftwareInventory, error) {
	osr := readOSRelease(root)
	inv := &api.SoftwareInventory{Ecosystem: ecosystemFor(osr), OS: osr["PRETTY_NAME"]}
	var err error
	switch {
	case exists(filepath.Join(root, "var/lib/dpkg/status")):
		inv.Format = "dpkg"
		inv.Packages, err = readPackages(filepath.Join(root, "var/lib/dpkg/status"), parseDpkgStatus)
	case exists(filepath.Join(root, "lib/apk/db/installed")):
		inv.Format = "apk"
		inv.Packages, err = readPackages(filepath.Join(root, "lib/apk/db/installed"), parseAPKInstalled)
	case root == "/" && hasRPM():
		inv.Format = "rpm"
		inv.Packages, err = listRPM(ctx)
	default:
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(inv.Packages) > api.MaxSoftwarePackages {
		inv.Packages = inv.Packages[:api.MaxSoftwarePackages]
	}
	inv.Normalize()
	return inv, nil
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func hasRPM() bool {
	_, err := exec.LookPath("rpm")
	return err == nil && (exists("/var/lib/rpm") || exists("/usr/lib/sysimage/rpm"))
}

func readPackages(path string, parse func(io.Reader) ([]api.OSPackage, error)) ([]api.OSPackage, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parse(f)
}

// readOSRelease parses /etc/os-release (or /usr/lib/os-release).
func readOSRelease(root string) map[string]string {
	out := map[string]string{}
	for _, p := range []string{"etc/os-release", "usr/lib/os-release"} {
		b, err := os.ReadFile(filepath.Join(root, p))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
			if !ok || strings.HasPrefix(k, "#") {
				continue
			}
			out[k] = strings.Trim(v, `"'`)
		}
		break
	}
	return out
}

// ecosystemFor names the release the way OSV does: "Debian:12",
// "Ubuntu:24.04", "Alpine:v3.19", "AlmaLinux:9", "Rocky Linux:9".
// Raspberry Pi OS (raspbian) is matched as the Debian release it follows.
func ecosystemFor(osr map[string]string) string {
	id, ver := osr["ID"], osr["VERSION_ID"]
	if ver == "" {
		return ""
	}
	major, _, _ := strings.Cut(ver, ".")
	switch id {
	case "debian", "raspbian":
		return "Debian:" + major
	case "ubuntu":
		return "Ubuntu:" + ver
	case "alpine":
		parts := strings.SplitN(ver, ".", 3)
		if len(parts) < 2 {
			return ""
		}
		return "Alpine:v" + parts[0] + "." + parts[1]
	case "almalinux":
		return "AlmaLinux:" + major
	case "rocky":
		return "Rocky Linux:" + major
	}
	return ""
}

// parseDpkgStatus reads /var/lib/dpkg/status: stanzas of "Field: value"
// lines; continuation lines start with a space. Only installed packages
// count.
func parseDpkgStatus(r io.Reader) ([]api.OSPackage, error) {
	var out []api.OSPackage
	var p api.OSPackage
	installed := false
	flush := func() {
		if installed && p.Name != "" && p.Version != "" {
			if p.Source == p.Name {
				p.Source = ""
			}
			if p.SourceVersion == p.Version {
				p.SourceVersion = ""
			}
			out = append(out, p)
		}
		p, installed = api.OSPackage{}, false
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "Package":
			p.Name = v
		case "Version":
			p.Version = v
		case "Architecture":
			p.Arch = v
		case "Source":
			// "openssl" or "openssl (3.0.11-1~deb12u2)"
			name, ver, _ := strings.Cut(v, " (")
			p.Source = name
			p.SourceVersion = strings.TrimSuffix(ver, ")")
		case "Status":
			f := strings.Fields(v)
			installed = len(f) == 3 && f[2] == "installed"
		}
	}
	flush()
	return out, sc.Err()
}

// parseAPKInstalled reads /lib/apk/db/installed: stanzas of "X:value"
// lines (P name, V version, A arch, o origin).
func parseAPKInstalled(r io.Reader) ([]api.OSPackage, error) {
	var out []api.OSPackage
	var p api.OSPackage
	flush := func() {
		if p.Name != "" && p.Version != "" {
			if p.Source == p.Name {
				p.Source = ""
			}
			out = append(out, p)
		}
		p = api.OSPackage{}
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		if len(line) < 2 || line[1] != ':' {
			continue
		}
		v := line[2:]
		switch line[0] {
		case 'P':
			p.Name = v
		case 'V':
			p.Version = v
		case 'A':
			p.Arch = v
		case 'o':
			p.Source = v
		}
	}
	flush()
	return out, sc.Err()
}

// listRPM asks rpm for the installed packages.
func listRPM(ctx context.Context) ([]api.OSPackage, error) {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	out, code, err := runCommand(cctx, []string{"rpm", "-qa", "--qf", `%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{SOURCERPM}\t%{ARCH}\n`}, nil)
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, errors.New("rpm -qa failed: " + firstLine(out))
	}
	return parseRPMList(out), nil
}

// parseRPMList reads rpm -qa output in the format listRPM asks for.
func parseRPMList(s string) []api.OSPackage {
	var out []api.OSPackage
	for _, line := range strings.Split(s, "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 4 || f[0] == "" || f[0] == "gpg-pubkey" {
			continue
		}
		p := api.OSPackage{Name: f[0], Version: strings.TrimPrefix(f[1], "0:"), Arch: f[3]}
		if src := srpmName(f[2]); src != "" && src != p.Name {
			p.Source = src
		}
		out = append(out, p)
	}
	return out
}

// srpmName is the package name in "openssl-3.0.7-24.el9.src.rpm".
func srpmName(s string) string {
	s = strings.TrimSuffix(strings.TrimSuffix(s, ".rpm"), ".src")
	for range 2 {
		i := strings.LastIndexByte(s, '-')
		if i <= 0 {
			return ""
		}
		s = s[:i]
	}
	return s
}
