package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/nasi-lemak/armada/internal/api"
)

// WindowsHealthConfig tunes the Windows checks (BitLocker, Defender, the
// System event log and the machine certificate store).
type WindowsHealthConfig struct {
	// EncryptionOptional reports drives without BitLocker as ok, for fleets
	// that don't use it.
	EncryptionOptional bool `json:"encryption_optional,omitempty"`
	// DefenderOptional reports a missing or disabled Microsoft Defender as
	// ok, for machines protected by another product that turns it off
	// completely (most leave it in passive mode, which is ok anyway).
	DefenderOptional bool `json:"defender_optional,omitempty"`
	// CertWarnDays flags certificates in LocalMachine\My expiring within
	// this many days (default 30; 7 or fewer is critical).
	CertWarnDays int `json:"certificate_warn_days,omitempty"`
	// IgnoreCertificates skips certificates whose subject contains one of
	// these strings or whose thumbprint is one of them.
	IgnoreCertificates []string `json:"ignore_certificates,omitempty"`
}

// windowsProbeScript gathers everything in one PowerShell run (Windows
// PowerShell 5.1 and PowerShell 7). Each section fails on its own: a
// missing cmdlet (BitLocker on Home editions) or a stopped service is
// reported as that section's error, not the whole run's. Values are cast
// to strings and numbers so the JSON is the same on every version (5.1
// writes enums as numbers and dates as "/Date(…)/").
const windowsProbeScript = `$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}
$r = [ordered]@{}
$sw = [Diagnostics.Stopwatch]::StartNew()
$t = [ordered]@{}
[Console]::Error.WriteLine("probe started")
try {
  $r.bitlocker = @(Get-BitLockerVolume | ForEach-Object {
    [ordered]@{ mount = [string]$_.MountPoint; type = [string]$_.VolumeType; protection = [string]$_.ProtectionStatus; status = [string]$_.VolumeStatus; percent = [double]$_.EncryptionPercentage }
  })
} catch { $r.bitlocker_error = $_.Exception.Message }
$t.bitlocker = $sw.ElapsedMilliseconds
[Console]::Error.WriteLine("bitlocker done at $($sw.ElapsedMilliseconds) ms")
try {
  $d = Get-MpComputerStatus
  $r.defender = [ordered]@{ service = [bool]$d.AMServiceEnabled; antivirus = [bool]$d.AntivirusEnabled; realtime = [bool]$d.RealTimeProtectionEnabled; mode = [string]$d.AMRunningMode; signature_age_days = [int]$d.AntivirusSignatureAge; signature_version = [string]$d.AntivirusSignatureVersion }
} catch { $r.defender_error = $_.Exception.Message }
$t.defender = $sw.ElapsedMilliseconds
[Console]::Error.WriteLine("defender done at $($sw.ElapsedMilliseconds) ms")
try {
  $r.events = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Level = 1, 2; StartTime = (Get-Date).AddHours(-24) } -MaxEvents 300 | ForEach-Object {
    $m = [string]$_.Message
    if ($m.Length -gt 200) { $m = $m.Substring(0, 200) }
    [ordered]@{ provider = [string]$_.ProviderName; id = [int]$_.Id; level = [int]$_.Level; time = $_.TimeCreated.ToUniversalTime().ToString('o'); message = $m }
  })
} catch {
  if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $r.events = @() } else { $r.events_error = $_.Exception.Message }
}
$t.events = $sw.ElapsedMilliseconds
[Console]::Error.WriteLine("events done at $($sw.ElapsedMilliseconds) ms")
try {
  # The X509Store API, not the Cert: drive: that drive only exists once
  # its module has loaded, which -NoProfile doesn't do.
  $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('My', 'LocalMachine')
  $store.Open('ReadOnly, OpenExistingOnly')
  try {
    $r.certificates = @($store.Certificates | Where-Object { $_.HasPrivateKey } | ForEach-Object {
      [ordered]@{ subject = [string]$_.Subject; thumbprint = [string]$_.Thumbprint; not_after = $_.NotAfter.ToUniversalTime().ToString('o') }
    })
  } finally { $store.Close() }
} catch { $r.certificates_error = $_.Exception.Message }
$t.certificates = $sw.ElapsedMilliseconds
$r.elapsed_ms = $t
$r | ConvertTo-Json -Depth 4 -Compress
`

type winProbe struct {
	BitLocker         jsonList[winVolume] `json:"bitlocker"`
	BitLockerError    string              `json:"bitlocker_error"`
	Defender          *winDefender        `json:"defender"`
	DefenderError     string              `json:"defender_error"`
	Events            jsonList[winEvent]  `json:"events"`
	EventsError       string              `json:"events_error"`
	Certificates      jsonList[winCert]   `json:"certificates"`
	CertificatesError string              `json:"certificates_error"`
}

type winVolume struct {
	Mount      string  `json:"mount"`
	Type       string  `json:"type"`       // OperatingSystem, Data (FixedData on some versions), Removable
	Protection string  `json:"protection"` // On, Off, Unknown
	Status     string  `json:"status"`     // FullyEncrypted, FullyDecrypted, EncryptionInProgress…
	Percent    float64 `json:"percent"`
}

type winDefender struct {
	Service          bool   `json:"service"`
	Antivirus        bool   `json:"antivirus"`
	Realtime         bool   `json:"realtime"`
	Mode             string `json:"mode"` // Normal, Passive Mode, SxS Passive Mode, EDR Block Mode
	SignatureAgeDays int    `json:"signature_age_days"`
	SignatureVersion string `json:"signature_version"`
}

type winEvent struct {
	Provider string    `json:"provider"`
	ID       int       `json:"id"`
	Level    int       `json:"level"` // 1 critical, 2 error
	Time     time.Time `json:"time"`
	Message  string    `json:"message"`
}

type winCert struct {
	Subject    string    `json:"subject"`
	Thumbprint string    `json:"thumbprint"`
	NotAfter   time.Time `json:"not_after"`
}

// jsonList accepts a JSON array or a single object: PowerShell writes a
// one-element collection as the bare object in some places.
type jsonList[T any] []T

func (l *jsonList[T]) UnmarshalJSON(b []byte) error {
	b = []byte(strings.TrimSpace(string(b)))
	if len(b) > 0 && b[0] == '{' {
		var one T
		if err := json.Unmarshal(b, &one); err != nil {
			return err
		}
		*l = []T{one}
		return nil
	}
	var many []T
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*l = many
	return nil
}

// winProbeTimeout bounds the probe (it takes about 2 seconds): every
// health check's results wait for the slowest one in the same round.
const winProbeTimeout = time.Minute

// windowsChecks runs the probe and turns its output into check results.
// run executes a PowerShell script and returns its standard output.
func windowsChecks(ctx context.Context, cfg *HealthConfig, now time.Time, run func(context.Context, string) ([]byte, error)) []api.CheckResult {
	ctx, cancel := context.WithTimeout(ctx, winProbeTimeout)
	defer cancel()
	out, err := run(ctx, windowsProbeScript)
	if err != nil {
		return []api.CheckResult{{Name: "windows", Kind: "windows", Status: api.HealthUnknown,
			Message: "Windows checks failed: " + truncateMsg(err.Error())}}
	}
	return evalWindowsProbe(out, &cfg.Windows, now)
}

func evalWindowsProbe(out []byte, cfg *WindowsHealthConfig, now time.Time) []api.CheckResult {
	if !utf8.Valid(out) {
		out = []byte(strings.ToValidUTF8(string(out), "?"))
	}
	var p winProbe
	if err := json.Unmarshal(out, &p); err != nil {
		return []api.CheckResult{{Name: "windows", Kind: "windows", Status: api.HealthUnknown,
			Message: "Windows checks returned output that could not be read: " + truncateMsg(err.Error())}}
	}
	var res []api.CheckResult
	res = append(res, evalBitLocker(p, cfg)...)
	res = append(res, evalDefender(p, cfg))
	res = append(res, evalEventLog(p, now)...)
	res = append(res, evalCertStore(p, cfg, now))
	return res
}

func truncateMsg(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 300 {
		s = strings.ToValidUTF8(s[:300], "") + "…"
	}
	return s
}

// ---- BitLocker ----

func evalBitLocker(p winProbe, cfg *WindowsHealthConfig) []api.CheckResult {
	if p.BitLockerError != "" {
		return []api.CheckResult{{Name: "bitlocker", Kind: "encryption", Status: api.HealthUnknown,
			Message: "BitLocker status unavailable: " + truncateMsg(p.BitLockerError)}}
	}
	var out []api.CheckResult
	for _, v := range p.BitLocker {
		if v.Type == "Removable" || v.Mount == "" {
			continue
		}
		r := api.CheckResult{Name: "bitlocker " + v.Mount, Kind: "encryption", Value: float(round1(v.Percent)), Unit: "%",
			Details: map[string]string{"protection": v.Protection, "volume_status": v.Status, "volume_type": v.Type}}
		r.Status, r.Message = bitLockerState(v)
		if cfg.EncryptionOptional && r.Status != api.HealthOK {
			r.Status = api.HealthOK
			r.Message += " (encryption is optional on this device)"
		}
		out = append(out, r)
	}
	if len(out) == 0 {
		out = append(out, api.CheckResult{Name: "bitlocker", Kind: "encryption", Status: api.HealthUnknown,
			Message: "BitLocker reported no fixed drives"})
	}
	return out
}

func bitLockerState(v winVolume) (string, string) {
	switch {
	case v.Status == "EncryptionInProgress":
		return api.HealthOK, fmt.Sprintf("%s is being encrypted (%.0f%%)", v.Mount, v.Percent)
	case v.Status == "DecryptionInProgress":
		return api.HealthWarning, fmt.Sprintf("%s is being decrypted (%.0f%% still encrypted)", v.Mount, v.Percent)
	case v.Protection == "On":
		return api.HealthOK, v.Mount + " is encrypted and protected by BitLocker"
	case v.Status == "FullyEncrypted":
		// Encrypted with protection suspended: the key is stored in the
		// clear on the drive until protection resumes (Windows suspends it
		// for some updates and normally resumes after the restart).
		return api.HealthWarning, "BitLocker protection on " + v.Mount + " is suspended"
	case v.Status == "FullyDecrypted":
		return api.HealthWarning, v.Mount + " is not encrypted (BitLocker is off)"
	default:
		return api.HealthWarning, fmt.Sprintf("%s: BitLocker protection is %s (%s)", v.Mount, blOrUnknown(v.Protection), blOrUnknown(v.Status))
	}
}

func blOrUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

// ---- Defender ----

const defenderStaleDays = 7

func evalDefender(p winProbe, cfg *WindowsHealthConfig) api.CheckResult {
	r := api.CheckResult{Name: "defender", Kind: "antivirus"}
	optional := func(status, msg string) api.CheckResult {
		r.Status, r.Message = status, msg
		if cfg.DefenderOptional && status != api.HealthOK {
			r.Status = api.HealthOK
			r.Message += " (Defender is optional on this device)"
		}
		return r
	}
	if p.DefenderError != "" || p.Defender == nil {
		msg := p.DefenderError
		if msg == "" {
			msg = "no status returned"
		}
		return optional(api.HealthWarning, "Microsoft Defender status unavailable: "+truncateMsg(msg))
	}
	d := p.Defender
	r.Details = map[string]string{"mode": d.Mode, "signature_version": d.SignatureVersion}
	if strings.Contains(d.Mode, "Passive") || strings.Contains(d.Mode, "EDR Block") {
		r.Status, r.Message = api.HealthOK, "Microsoft Defender is in passive mode (another antivirus product is active)"
		return r
	}
	if !d.Service || !d.Antivirus {
		return optional(api.HealthCritical, "Microsoft Defender antivirus is turned off")
	}
	r.Value, r.Unit = float(float64(d.SignatureAgeDays)), "days"
	switch {
	case !d.Realtime:
		return optional(api.HealthWarning, "Microsoft Defender real-time protection is off")
	case d.SignatureAgeDays > defenderStaleDays:
		return optional(api.HealthWarning, fmt.Sprintf("Microsoft Defender virus definitions are %d days old", d.SignatureAgeDays))
	}
	r.Status = api.HealthOK
	r.Message = "Microsoft Defender is on, definitions " + defenderAge(d.SignatureAgeDays)
	return r
}

func defenderAge(days int) string {
	switch days {
	case 0:
		return "from today"
	case 1:
		return "1 day old"
	}
	return fmt.Sprintf("%d days old", days)
}

// ---- System event log ----

// eventClass is a kind of System log error worth a check of its own. The
// rest of the log is noise on most machines (a driver that fails to load,
// a service timeout), so it is counted but not flagged.
type eventClass struct {
	key   string
	none  string // message when there are none
	some  func(n int) string
	match func(e winEvent) bool
	// critAt makes the check critical at this many events (0 = never);
	// crit makes any matching event critical.
	critAt int
	crit   func(e winEvent) bool
}

// storageProviders log errors about the disk itself or its file system.
// (Not volmgr or partmgr: their errors are about crash dump setup and
// partition signatures, seen on healthy machines.)
var storageProviders = map[string]bool{"disk": true, "ntfs": true, "microsoft-windows-ntfs": true, "storahci": true,
	"stornvme": true, "iastora": true, "iastoravc": true, "iastorv": true}

var eventClasses = []eventClass{
	{key: "disk", none: "no disk or file system errors in the System log in the last 24 hours",
		some: func(n int) string {
			return countOf(n, "disk or file system error", "disk or file system errors") + " in the System log in the last 24 hours"
		},
		match: func(e winEvent) bool { return storageProviders[strings.ToLower(e.Provider)] }, critAt: 20},
	{key: "shutdown", none: "no unexpected shutdowns in the last 24 hours",
		some: func(n int) string {
			return countOf(n, "unexpected shutdown", "unexpected shutdowns") + " (power loss or hang) in the last 24 hours"
		},
		match: func(e winEvent) bool {
			return (e.Provider == "Microsoft-Windows-Kernel-Power" && e.ID == 41) || (e.Provider == "EventLog" && e.ID == 6008)
		}},
	{key: "crash", none: "no system crashes in the last 24 hours",
		some: func(n int) string {
			return "Windows stopped with an error (blue screen) " + countOf(n, "time", "times") + " in the last 24 hours"
		},
		match: func(e winEvent) bool {
			return e.ID == 1001 && (e.Provider == "BugCheck" || e.Provider == "Microsoft-Windows-WER-SystemErrorReporting")
		}},
	{key: "hardware", none: "no hardware errors reported in the last 24 hours",
		some: func(n int) string {
			return countOf(n, "hardware error", "hardware errors") + " reported by Windows (WHEA) in the last 24 hours"
		},
		match: func(e winEvent) bool { return e.Provider == "Microsoft-Windows-WHEA-Logger" },
		crit:  func(e winEvent) bool { return e.Level == 1 }},
}

func evalEventLog(p winProbe, now time.Time) []api.CheckResult {
	if p.EventsError != "" {
		return []api.CheckResult{{Name: "eventlog", Kind: "eventlog", Status: api.HealthUnknown,
			Message: "System event log unavailable: " + truncateMsg(p.EventsError)}}
	}
	since := now.Add(-24 * time.Hour)
	var out []api.CheckResult
	for _, c := range eventClasses {
		var hits []winEvent
		crit := false
		for _, e := range p.Events {
			if !e.Time.IsZero() && e.Time.Before(since) {
				continue
			}
			if c.match(e) {
				hits = append(hits, e)
				crit = crit || (c.crit != nil && c.crit(e))
			}
		}
		n := len(hits)
		if c.key == "shutdown" {
			n = unexpectedShutdowns(hits)
		}
		r := api.CheckResult{Name: "eventlog " + c.key, Kind: "eventlog", Value: float(float64(n)), Unit: "events"}
		switch {
		case n == 0:
			r.Status, r.Message = api.HealthOK, c.none
		case crit || (c.critAt > 0 && n >= c.critAt):
			r.Status, r.Message = api.HealthCritical, c.some(n)
		default:
			r.Status, r.Message = api.HealthWarning, c.some(n)
		}
		if n > 0 {
			last := hits[0]
			for _, e := range hits[1:] {
				if e.Time.After(last.Time) {
					last = e
				}
			}
			r.Details = map[string]string{"last_source": fmt.Sprintf("%s %d", last.Provider, last.ID),
				"last_at": last.Time.UTC().Format(time.RFC3339), "last_message": firstLine(last.Message)}
		}
		out = append(out, r)
	}
	return out
}

// unexpectedShutdowns counts one per shutdown: Windows usually logs both
// Kernel-Power 41 and EventLog 6008 for the same one.
func unexpectedShutdowns(hits []winEvent) int {
	kp, el := 0, 0
	for _, e := range hits {
		if e.ID == 41 {
			kp++
		} else {
			el++
		}
	}
	return max(kp, el)
}

// ---- certificate store ----

const certStoreName = `certificates LocalMachine\My`

func evalCertStore(p winProbe, cfg *WindowsHealthConfig, now time.Time) api.CheckResult {
	r := api.CheckResult{Name: certStoreName, Kind: "certificate"}
	if p.CertificatesError != "" {
		r.Status, r.Message = api.HealthUnknown, "Certificate store unavailable: "+truncateMsg(p.CertificatesError)
		return r
	}
	warnDays := cfg.CertWarnDays
	if warnDays <= 0 {
		warnDays = 30
	}
	// A renewed certificate leaves the old one behind: only the latest per
	// subject counts.
	latest := map[string]winCert{}
	for _, c := range p.Certificates {
		if ignoredCert(c, cfg.IgnoreCertificates) {
			continue
		}
		if cur, ok := latest[c.Subject]; !ok || c.NotAfter.After(cur.NotAfter) {
			latest[c.Subject] = c
		}
	}
	if len(latest) == 0 {
		r.Status, r.Message = api.HealthOK, "no certificates with private keys"
		return r
	}
	certs := make([]winCert, 0, len(latest))
	for _, c := range latest {
		certs = append(certs, c)
	}
	sort.Slice(certs, func(i, j int) bool { return certs[i].NotAfter.Before(certs[j].NotAfter) })
	first := certs[0]
	days := first.NotAfter.Sub(now).Hours() / 24
	r.Value, r.Unit = float(round1(days)), "days"
	r.Details = map[string]string{"certificates": fmt.Sprint(len(certs)), "first_expiring": first.Subject,
		"thumbprint": first.Thumbprint, "not_after": first.NotAfter.UTC().Format(time.RFC3339)}
	var soon []string
	worst := api.HealthOK
	for _, c := range certs {
		d := c.NotAfter.Sub(now).Hours() / 24
		if d > float64(warnDays) {
			break
		}
		if d <= 7 {
			worst = api.HealthCritical
		} else if worst == api.HealthOK {
			worst = api.HealthWarning
		}
		soon = append(soon, c.Subject+" ("+certWhen(c.NotAfter, now)+")")
	}
	if len(soon) == 0 {
		r.Status = api.HealthOK
		r.Message = fmt.Sprintf("%s; the first expires %s", countOf(len(certs), "certificate", "certificates"), certWhen(first.NotAfter, now))
		return r
	}
	r.Status = worst
	shown := soon
	if len(shown) > 3 {
		shown = append(shown[:3:3], fmt.Sprintf("%d more", len(soon)-3))
	}
	r.Message = fmt.Sprintf("%s expire within %d days or have expired: %s", countOf(len(soon), "certificate", "certificates"),
		warnDays, strings.Join(shown, ", "))
	if len(soon) == 1 {
		r.Message = fmt.Sprintf("1 certificate expires within %d days or has expired: %s", warnDays, soon[0])
	}
	return r
}

func certWhen(t, now time.Time) string {
	d := t.Sub(now)
	days := int(d.Hours() / 24)
	switch {
	case d < 0 && -d < 24*time.Hour:
		return "expired today"
	case days == -1:
		return "expired 1 day ago"
	case d < 0:
		return fmt.Sprintf("expired %d days ago", -days)
	case days == 0:
		return "expires today"
	case days == 1:
		return "in 1 day"
	}
	return fmt.Sprintf("in %d days", days)
}

func ignoredCert(c winCert, ignore []string) bool {
	for _, s := range ignore {
		if s == "" {
			continue
		}
		if strings.EqualFold(s, c.Thumbprint) || strings.Contains(c.Subject, s) {
			return true
		}
	}
	return false
}

// countOf writes "1 thing" or "3 things".
func countOf(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
