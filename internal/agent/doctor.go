package agent

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/hwkey"
)

// Doctor checks what the agent needs on this device, for whoever installs
// it: the config, the state directory, enrollment, reaching the server,
// trusting its certificate, the clock, and the programs and folders the
// config names. It changes nothing (it writes and removes one test file in
// each folder it checks), and is safe to run while the agent runs.

// Doctor statuses.
const (
	DoctorOK   = "ok"
	DoctorInfo = "info"
	DoctorWarn = "warn"
	DoctorFail = "fail"
)

// DoctorCheck is one result of Doctor.
type DoctorCheck struct {
	Status string `json:"status"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
}

// Clock skew limits: beyond the first, certificates and signed URLs start
// failing in odd ways.
const (
	skewFail = 5 * time.Minute
	skewWarn = time.Minute
)

// Doctor runs the checks. configPath is where the config was read from
// (for messages); cfg has flags and environment applied but need not be
// validated.
func Doctor(ctx context.Context, cfg *Config, configPath string) []DoctorCheck {
	var out []DoctorCheck
	add := func(status, title, detail, fix string) {
		out = append(out, DoctorCheck{Status: status, Title: title, Detail: detail, Fix: fix})
	}

	// The config file.
	if _, err := os.Stat(configPath); err != nil {
		add(DoctorInfo, "Config file", "No config file at "+configPath+"; using flags and environment only.", "")
	} else {
		add(DoctorOK, "Config file", "Read "+configPath+".", "")
	}
	if err := cfg.Validate(); err != nil {
		add(DoctorFail, "Settings", err.Error()+".", "Fix it in "+configPath+" (or the matching flag or environment variable).")
		return out
	}
	srv, _ := url.Parse(cfg.ServerURL)
	if srv.Scheme == "http" && !loopbackHost(srv.Hostname()) {
		add(DoctorWarn, "Server URL", cfg.ServerURL+" is plain HTTP: the device key and updates travel unencrypted.",
			"Use the server's https:// address.")
	} else {
		add(DoctorOK, "Server URL", cfg.ServerURL+".", "")
	}

	// State directory: holds the device key.
	st, stateOK := doctorStateDir(cfg.StateDir, add)

	if cfg.RunAs != "" {
		doctorSplit(cfg, add)
	}
	doctorSelfUpdate(cfg.rootDir(), time.Now(), add)
	doctorTrust(cfg, time.Now(), add)

	// Enrollment.
	enrolled := st.DeviceID != "" && st.DeviceKey != ""
	switch {
	case enrolled:
		add(DoctorOK, "Enrollment", "Enrolled as "+st.DeviceID+".", "")
	case cfg.EnrollmentToken != "":
		add(DoctorInfo, "Enrollment", "Not enrolled yet; the agent enrolls with its token when it starts.", "")
	case stateOK:
		add(DoctorFail, "Enrollment", "Not enrolled, and there's no enrollment token.",
			"Create a token on the server (Enroll, or armadactl tokens create) and set enrollment_token, -token or ARMADA_ENROLLMENT_TOKEN.")
	}

	// The server: reachable, trusted, and on time.
	cl, err := newClient(cfg, func() string { return st.DeviceKey })
	if err != nil {
		add(DoctorFail, "Server", err.Error()+".", "Check ca_cert in "+configPath+".")
		return append(out, doctorLocal(cfg)...)
	}
	if proxy, err := http.ProxyFromEnvironment(&http.Request{URL: srv}); err == nil && proxy != nil {
		add(DoctorInfo, "Proxy", "Connects through "+redactURL(proxy)+" (HTTPS_PROXY).", "")
	}
	cl.prover = newProver(cfg, cl, func() rootOps { return &localOps{cfg: cfg} }, func() string { return st.DeviceID }, slog.New(slog.DiscardHandler))
	cl.prover.quiet = true
	if stateOK {
		doctorHardwareKey(cfg, cl.prover, add)
	}
	reachable := doctorServer(ctx, cl, cfg, add)
	if reachable && enrolled {
		var who api.AgentWhoami
		var hk *hardwareKeyError
		switch err := cl.do(ctx, "GET", "/api/v1/agent/whoami", nil, &who); {
		case errors.As(err, &hk), proofWanted(err) == "required":
			why := "there is no " + hardwareKeyFile + " in " + cfg.StateDir
			if hk != nil {
				why = hk.err.Error()
			}
			add(DoctorFail, "Device key", "The server has bound this device to a hardware key, which this machine can't use: "+why+".",
				"If this is the right device (its board was replaced, its TPM cleared), an administrator can unbind it on its page in the dashboard, or with armadactl devices reset-hardware-key.")
		case proofWanted(err) == "bind":
			add(DoctorFail, "Device key", "The server only serves devices bound to a hardware key, and this one isn't.",
				"Set \"hardware_key\": true in the agent's config and restart it. The device needs a TPM 2.0.")
		case err == nil:
			detail := fmt.Sprintf("The server knows this device as %s (%s).", who.Name, who.DeviceID)
			if who.Lifecycle != "" && who.Lifecycle != api.LifecycleActive {
				detail += " It is marked " + who.Lifecycle + "."
			}
			add(DoctorOK, "Device key", detail, "")
		case IsStatus(err, http.StatusUnauthorized):
			add(DoctorFail, "Device key", "The server doesn't accept this device's key: the device was deleted there, or this state directory was copied from another device.",
				"Enroll again: stop the agent, move "+filepath.Join(cfg.StateDir, "state.json")+" aside, and start it with an enrollment token.")
		case IsStatus(err, http.StatusNotFound):
			add(DoctorInfo, "Device key", "The server is too old to check the key.", "")
		default:
			add(DoctorWarn, "Device key", "Couldn't check the key: "+err.Error()+".", "")
		}
	}
	return append(out, doctorLocal(cfg)...)
}

// doctorStateDir checks the state directory and reads the state in it.
func doctorStateDir(dir string, add func(status, title, detail, fix string)) (State, bool) {
	var st State
	const title = "State directory"
	fi, err := os.Stat(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if werr := writableDir(filepath.Dir(dir)); werr != nil {
			add(DoctorFail, title, dir+" doesn't exist and can't be created: "+werr.Error()+".", "Create it, owned by the user the agent runs as, mode 700.")
			return st, false
		}
		add(DoctorInfo, title, dir+" doesn't exist yet; the agent creates it.", "")
		return st, true
	case err != nil:
		add(DoctorFail, title, err.Error()+".", "")
		return st, false
	case !fi.IsDir():
		add(DoctorFail, title, dir+" isn't a directory.", "Point state_dir at a directory.")
		return st, false
	}
	if err := writableDir(dir); err != nil {
		add(DoctorFail, title, "Can't write to "+dir+": "+err.Error()+".", "Run the agent as the directory's owner, or fix its permissions.")
		return st, false
	}
	if b, err := os.ReadFile(filepath.Join(dir, "state.json")); err == nil {
		if err := json.Unmarshal(b, &st); err != nil {
			bak, berr := os.ReadFile(filepath.Join(dir, "state.json.bak"))
			if berr == nil && json.Unmarshal(bak, &st) == nil {
				add(DoctorWarn, title, "state.json is damaged ("+err.Error()+"); the agent restores it from state.json.bak when it starts.",
					"Restart the agent. If this keeps happening, check the disk.")
				return st, true
			} else {
				add(DoctorFail, title, "state.json and its backup are damaged: "+err.Error()+". The agent starts fresh (keeping the device identity if it can be read) and keeps the damaged files as state.json.corrupt-*.",
					"Restart the agent; if it can't recover its identity, start it with an enrollment token.")
				return st, false
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		add(DoctorFail, title, "Can't read state.json: "+err.Error()+".", "Run the agent (and this check) as the directory's owner.")
		return st, false
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		add(DoctorWarn, title, fmt.Sprintf("%s is readable by other users (mode %o), and it holds the device key.", dir, fi.Mode().Perm()),
			"chmod 700 "+dir)
		return st, true
	}
	add(DoctorOK, title, dir+" is writable and private.", "")
	return st, true
}

// doctorServer fetches /healthz: reachable, a certificate this device
// trusts, and a clock that agrees with the server's.
func doctorServer(ctx context.Context, cl *client, cfg *Config, add func(status, title, detail, fix string)) bool {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", cfg.ServerURL+"/healthz", nil)
	if err != nil {
		add(DoctorFail, "Server", err.Error()+".", "")
		return false
	}
	// Don't follow redirects: a captive portal or proxy login page should
	// show up as itself.
	hc := *cl.api
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	start := time.Now()
	resp, err := hc.Do(req)
	took := time.Since(start)
	if err != nil {
		status, detail, fix := explainConnError(err, cfg)
		add(status, "Server", detail, fix)
		return false
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		add(DoctorFail, "Server", fmt.Sprintf("%s/healthz answered %s: something other than Armada may be at that address (a proxy or captive portal).", cfg.ServerURL, resp.Status),
			"Check server_url, and any proxy in between.")
		return false
	}
	detail := fmt.Sprintf("Reached in %d ms", took.Milliseconds())
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		c := resp.TLS.PeerCertificates[0]
		days := int(time.Until(c.NotAfter).Hours() / 24)
		detail += fmt.Sprintf("; its certificate (%s) is trusted and good for %d more days", c.Subject.CommonName, days)
	}
	add(DoctorOK, "Server", detail+".", "")

	if date, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
		// The Date header has second precision; allow for the round trip.
		skew := time.Since(date) - took/2
		abs := skew
		if abs < 0 {
			abs = -abs
		}
		// Positive skew: this device's clock reads later than the server's.
		dir := "ahead of"
		if skew < 0 {
			dir = "behind"
		}
		amount := fmt.Sprintf("%d seconds", int(abs.Round(time.Second)/time.Second))
		if abs >= time.Minute {
			amount = fmt.Sprintf("about %d minutes", int(abs.Round(time.Minute)/time.Minute))
		}
		msg := fmt.Sprintf("This device's clock is %s %s the server's.", amount, dir)
		fix := "Turn on time sync (NTP): timedatectl set-ntp true, or your OS's equivalent."
		switch {
		case abs >= skewFail:
			add(DoctorFail, "Clock", msg+" Certificates and signed downloads fail when clocks are this far apart.", fix)
		case abs >= skewWarn:
			add(DoctorWarn, "Clock", msg, fix)
		default:
			add(DoctorOK, "Clock", "Within a minute of the server's.", "")
		}
	}
	return true
}

// explainConnError turns a connection failure into what to do about it.
func explainConnError(err error, cfg *Config) (status, detail, fix string) {
	var unknownCA x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var certErr x509.CertificateInvalidError
	var dnsErr *net.DNSError
	var opErr *net.OpError
	switch {
	case errors.As(err, &unknownCA):
		fix := "Set ca_cert in the config to the CA certificate that signed the server's, or give the server a certificate from a public CA."
		if cfg.CACert != "" {
			fix = "ca_cert (" + cfg.CACert + ") isn't the CA that signed the server's certificate."
		}
		return DoctorFail, "The server's certificate isn't signed by a CA this device trusts.", fix
	case errors.As(err, &hostErr):
		return DoctorFail, "The server's certificate is for another name: " + hostErr.Error() + ".",
			"Use the name on the certificate in server_url, or add this name to the certificate."
	case errors.As(err, &certErr) && certErr.Reason == x509.Expired:
		return DoctorFail, "The server's certificate is expired or not yet valid: " + certErr.Error() + ".",
			"If the device's clock is wrong, fix it (time sync); otherwise renew the server's certificate."
	case errors.As(err, &dnsErr):
		return DoctorFail, "Can't look up " + dnsErr.Name + ": " + dnsErr.Err + ".", "Check server_url and this device's DNS settings."
	case errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err):
		return DoctorFail, "No answer from " + cfg.ServerURL + " within 15 seconds.", "Check the network path: firewall, proxy (HTTPS_PROXY) or VPN."
	case errors.As(err, &opErr) && opErr.Op == "dial":
		return DoctorFail, "Can't connect to " + cfg.ServerURL + ": " + opErr.Err.Error() + ".", "Check the address and port, and that a firewall allows it."
	}
	return DoctorFail, "Can't reach " + cfg.ServerURL + ": " + err.Error() + ".", "Check server_url and the network path."
}

// doctorLocal checks what the config needs on this device: managed-config
// folders and the programs packages run.
func doctorLocal(cfg *Config) []DoctorCheck {
	out := doctorSandbox(cfg, serviceSandbox())
	if cfg.AllowOSUpdates {
		out = append(out, doctorOSUpdates(cfg, runtime.GOOS, exec.LookPath))
	}
	names := sortedKeysOf(cfg.ManagedConfig)
	for _, name := range names {
		dir := cfg.ManagedConfig[name].Dir
		target := dir
		if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
			target = filepath.Dir(dir)
		}
		title := "Managed config " + name
		if err := writableDir(target); err != nil {
			out = append(out, DoctorCheck{DoctorFail, title, "Can't write to " + target + ": " + err.Error() + ".", "Create " + dir + " writable by the agent's user."})
		} else {
			out = append(out, DoctorCheck{DoctorOK, title, dir + " is writable.", ""})
		}
	}
	for _, name := range sortedKeysOf(cfg.Packages) {
		p := cfg.Packages[name]
		var missing []string
		cmds := [][]string{p.InstallCommand, p.HealthCommand, p.RollbackCommand, p.VersionCommand, p.ConfirmCommand}
		if p.Installer == "msi" {
			cmds = append(cmds, []string{"msiexec.exe"})
		}
		if d := p.Deploy; d != nil {
			cmds = append(cmds, d.RestartCommand)
			if d.Service != "" && len(d.RestartCommand) == 0 {
				cmds = append(cmds, serviceCommand("restart", d.Service))
			}
		}
		for _, cmd := range cmds {
			if len(cmd) == 0 {
				continue
			}
			if _, err := exec.LookPath(cmd[0]); err != nil {
				missing = append(missing, cmd[0])
			}
		}
		title := "Package " + name
		if d := p.Deploy; d != nil && len(missing) == 0 {
			if err := d.checkCurrent(); err != nil {
				out = append(out, DoctorCheck{DoctorFail, title, "Deploy can't switch releases: " + err.Error() + ".", "Move it into the releases folder and make current a link to it."})
				continue
			}
			parent := d.Dir
			for {
				if _, err := os.Stat(parent); err == nil || filepath.Dir(parent) == parent {
					break
				}
				parent = filepath.Dir(parent) // created on the first install
			}
			if err := writableDir(parent); err != nil {
				out = append(out, DoctorCheck{DoctorFail, title, "Can't write to " + parent + " for deploy: " + err.Error() + ".", "Make " + d.Dir + " writable by the agent's user."})
				continue
			}
		}
		if len(missing) > 0 {
			out = append(out, DoctorCheck{DoctorFail, title, "Can't find " + strings.Join(missing, ", ") + ".", "Install it, or use its full path in the config."})
		} else {
			out = append(out, DoctorCheck{DoctorOK, title, "Its commands are installed.", ""})
		}
	}
	return out
}

// doctorOSUpdates checks what the os-update action needs.
func doctorOSUpdates(cfg *Config, goos string, look func(string) (string, error)) DoctorCheck {
	const title = "OS updates"
	if goos != "linux" {
		return DoctorCheck{DoctorWarn, title, "allow_os_updates only works on Linux.", "Remove it from the config."}
	}
	if cfg.SoftwareInventory != nil && !*cfg.SoftwareInventory {
		return DoctorCheck{DoctorFail, title, "allow_os_updates needs the package list, and software_inventory is off.", "Turn software_inventory on, or allow_os_updates off."}
	}
	for _, pm := range []string{"apt-get", "apk", "dnf"} {
		if _, err := look(pm); err == nil {
			return DoctorCheck{DoctorOK, title, "The server may have " + pm + " update packages with known vulnerabilities.", ""}
		}
	}
	return DoctorCheck{DoctorFail, title, "allow_os_updates is set, but there is no apt-get, apk or dnf here.", "Turn allow_os_updates off, or install the package manager."}
}

func sortedKeysOf[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// writableDir checks dir accepts a new file.
func writableDir(dir string) error {
	f, err := os.CreateTemp(dir, ".armada-doctor-*")
	if err != nil {
		var pe *os.PathError
		if errors.As(err, &pe) {
			return pe.Err
		}
		return err
	}
	name := f.Name()
	f.Close()
	return os.Remove(name)
}

func loopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// redactURL drops a password from a proxy URL.
func redactURL(u *url.URL) string {
	return u.Redacted()
}

// doctorSelfUpdate reports which agent binary the supervisor runs and how
// the last self-update went.
func doctorSelfUpdate(stateDir string, now time.Time, add func(status, title, detail, fix string)) {
	const title = "Self-update"
	st, err := ReadSlotState(stateDir)
	switch {
	case err != nil:
		add(DoctorWarn, title, err.Error()+".", "The supervisor sets it aside and runs the installed agent when it next starts.")
		return
	case st == nil:
		add(DoctorInfo, title, "The supervisor hasn't run here yet (or the agent runs with -no-supervisor): self-updates replace the binary in place.", "")
		return
	}
	running := "the installed agent"
	if st.Active != slotBase {
		running = fmt.Sprintf("agent %s from slot %s (in %s)", st.ActiveVersion, st.Active, filepath.Join(supervisorDir(stateDir), "slots"))
	}
	if st.Pending != nil {
		add(DoctorInfo, title, fmt.Sprintf("Trying agent %s (boot %d); otherwise running %s.", st.Pending.Version, st.Pending.Boots, running), "")
		return
	}
	if l := st.Last; l != nil && l.Status == "rolled_back" && now.Sub(l.At) < 7*24*time.Hour {
		add(DoctorWarn, title, fmt.Sprintf("Running %s. The update to %s was rolled back %s: %s.", running, l.Version, l.At.Local().Format(time.DateTime), l.Message),
			"Check that release on a test device; the agent's log has its output.")
		return
	}
	add(DoctorOK, title, "Running "+running+"; a failed self-update goes back to it.", "")
}

// doctorHardwareKey checks the TPM and the key in it.
func doctorHardwareKey(cfg *Config, p *prover, add func(status, title, detail, fix string)) {
	const title = "Hardware key"
	bound := p.boundLocked()
	maker, err := hwkey.Probe(cfg.TPMDevice)
	if maker != "" {
		maker = " (" + maker + ")"
	}
	switch {
	case !cfg.HardwareKey && !bound:
		if err == nil {
			add(DoctorInfo, title, "Not used. This device has a TPM"+maker+": with it, a copy of the agent's state can't pass for this device.",
				"To use it, set \"hardware_key\": true in the agent's config and restart it (docs/security.md, Hardware-bound device keys).")
		}
	case err != nil && bound:
		add(DoctorFail, title, "This device is bound to a key in its TPM, and the TPM can't be used: "+err.Error()+".",
			"Check the TPM in the firmware settings, and that the agent's service may open "+tpmName(cfg)+". Until then the device can't check in.")
	case err != nil:
		add(DoctorWarn, title, "hardware_key is set, but there is no TPM to use: "+err.Error()+". The device key alone identifies this device.",
			"Turn the TPM on in the firmware settings (Intel PTT, AMD fTPM), or give the virtual machine one.")
	case !bound:
		add(DoctorInfo, title, "The TPM"+maker+" works. The agent binds this device to a key in it when it next checks in.", "")
	default:
		if _, err := p.key.Sign(cfg.TPMDevice, []byte(api.HardwareKeyInputPrefix+"doctor\n")); err != nil {
			add(DoctorFail, title, "This device is bound to a key it can't use: "+err.Error()+".",
				"If the board was replaced or the TPM cleared, an administrator can unbind the device on its page in the dashboard; the agent then makes a new key.")
			return
		}
		add(DoctorOK, title, "Bound to a key in the TPM"+maker+": a copy of the agent's state can't check in.", "")
	}
}

func tpmName(cfg *Config) string {
	if cfg.TPMDevice != "" {
		return cfg.TPMDevice
	}
	return hwkey.SystemDevice
}
