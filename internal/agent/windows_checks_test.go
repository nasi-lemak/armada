package agent

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/nasi-lemak/armada/internal/api"
)

// The probe's output in the shape Windows PowerShell 5.1 writes it (one
// line, compressed). Recorded shapes, not a real machine's output: the
// live run is TestWindowsChecksLive, on Windows.
const winSample = `{"bitlocker":[
 {"mount":"C:","type":"OperatingSystem","protection":"On","status":"FullyEncrypted","percent":100},
 {"mount":"D:","type":"Data","protection":"Off","status":"FullyDecrypted","percent":0},
 {"mount":"E:","type":"Removable","protection":"Off","status":"FullyDecrypted","percent":0},
 {"mount":"F:","type":"FixedData","protection":"Off","status":"FullyEncrypted","percent":100},
 {"mount":"G:","type":"FixedData","protection":"Off","status":"EncryptionInProgress","percent":42.5}],
"defender":{"service":true,"antivirus":true,"realtime":true,"mode":"Normal","signature_age_days":1,"signature_version":"1.403.1234.0"},
"events":[
 {"provider":"Microsoft-Windows-Kernel-Power","id":41,"level":1,"time":"2026-12-11T02:00:00.0000000Z","message":"The system has rebooted without cleanly shutting down first.\r\nThis error could be caused if the system stopped responding."},
 {"provider":"EventLog","id":6008,"level":2,"time":"2026-12-11T02:00:05.0000000Z","message":"The previous system shutdown at 1:59:00 AM was unexpected."},
 {"provider":"disk","id":7,"level":2,"time":"2026-12-11T03:00:00.0000000Z","message":"The device, \\Device\\Harddisk0\\DR0, has a bad block."},
 {"provider":"disk","id":7,"level":2,"time":"2026-12-11T05:00:00.0000000Z","message":"The device, \\Device\\Harddisk0\\DR0, has a bad block (latest)."},
 {"provider":"Ntfs","id":55,"level":2,"time":"2026-12-11T04:00:00.0000000Z","message":"A corruption was discovered in the file system structure on volume C:."},
 {"provider":"disk","id":7,"level":2,"time":"2026-12-09T03:00:00.0000000Z","message":"older than a day: not counted"},
 {"provider":"Service Control Manager","id":7000,"level":2,"time":"2026-12-11T03:00:00.0000000Z","message":"The Foo service failed to start."},
 {"provider":"volmgr","id":46,"level":2,"time":"2026-12-11T03:00:00.0000000Z","message":"Crash dump initialization failed!"},
 {"provider":"Microsoft-Windows-WHEA-Logger","id":18,"level":1,"time":"2026-12-11T06:00:00.0000000Z","message":"A fatal hardware error has occurred."}],
"certificates":[
 {"subject":"CN=kiosk.example.com","thumbprint":"AA11","not_after":"2026-11-01T00:00:00.0000000Z"},
 {"subject":"CN=kiosk.example.com","thumbprint":"BB22","not_after":"2027-06-01T00:00:00.0000000Z"},
 {"subject":"CN=mqtt-client","thumbprint":"CC33","not_after":"2026-12-16T12:00:00.0000000Z"},
 {"subject":"CN=old-test","thumbprint":"DD44","not_after":"2026-01-01T00:00:00.0000000Z"}]}`

var winNow = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

func byName(t *testing.T, res []api.CheckResult) map[string]api.CheckResult {
	t.Helper()
	m := map[string]api.CheckResult{}
	for _, r := range res {
		if _, dup := m[r.Name]; dup {
			t.Errorf("duplicate check name %q", r.Name)
		}
		m[r.Name] = r
	}
	return m
}

func want(t *testing.T, m map[string]api.CheckResult, name, status, msg string) api.CheckResult {
	t.Helper()
	r, ok := m[name]
	if !ok {
		t.Fatalf("no %q check; have %v", name, sortedNames(m))
	}
	if r.Status != status || !strings.Contains(r.Message, msg) {
		t.Errorf("%s = %s %q; want %s containing %q", name, r.Status, r.Message, status, msg)
	}
	return r
}

func sortedNames(m map[string]api.CheckResult) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestWindowsChecks(t *testing.T) {
	cfg := &WindowsHealthConfig{IgnoreCertificates: []string{"dd44"}}
	m := byName(t, evalWindowsProbe([]byte(winSample), cfg, winNow))

	want(t, m, "bitlocker C:", api.HealthOK, "C: is encrypted and protected by BitLocker")
	want(t, m, "bitlocker D:", api.HealthWarning, "D: is not encrypted (BitLocker is off)")
	want(t, m, "bitlocker F:", api.HealthWarning, "BitLocker protection on F: is suspended")
	g := want(t, m, "bitlocker G:", api.HealthOK, "G: is being encrypted (42%)")
	if g.Value == nil || *g.Value != 42.5 || g.Unit != "%" {
		t.Errorf("bitlocker G: value %v %s", g.Value, g.Unit)
	}
	if _, ok := m["bitlocker E:"]; ok {
		t.Error("a removable drive was reported")
	}

	d := want(t, m, "defender", api.HealthOK, "Microsoft Defender is on, definitions 1 day old")
	if d.Details["signature_version"] != "1.403.1234.0" || d.Kind != "antivirus" {
		t.Errorf("defender details %+v kind %s", d.Details, d.Kind)
	}

	disk := want(t, m, "eventlog disk", api.HealthWarning, "3 disk or file system errors in the System log in the last 24 hours")
	if disk.Details["last_source"] != "disk 7" || !strings.Contains(disk.Details["last_message"], "(latest)") {
		t.Errorf("disk details %+v", disk.Details)
	}
	sd := want(t, m, "eventlog shutdown", api.HealthWarning, "1 unexpected shutdown (power loss or hang)")
	if sd.Details["last_message"] != "The previous system shutdown at 1:59:00 AM was unexpected." {
		t.Errorf("shutdown details %+v", sd.Details)
	}
	want(t, m, "eventlog crash", api.HealthOK, "no system crashes")
	want(t, m, "eventlog hardware", api.HealthCritical, "1 hardware error reported by Windows (WHEA)")

	// The renewed kiosk certificate counts, not the expired one it replaced;
	// the ignored test certificate doesn't count at all.
	c := want(t, m, `certificates LocalMachine\My`, api.HealthCritical,
		"1 certificate expires within 30 days or has expired: CN=mqtt-client (in 5 days)")
	if c.Details["certificates"] != "2" || c.Details["thumbprint"] != "CC33" {
		t.Errorf("certificate details %+v", c.Details)
	}
	if len(m) != 10 {
		t.Errorf("%d checks: %v", len(m), sortedNames(m))
	}
}

func TestWindowsChecksStates(t *testing.T) {
	type tc struct {
		name, out    string
		cfg          WindowsHealthConfig
		check        string
		status, text string
	}
	for _, c := range []tc{
		// PowerShell writes a single volume as a bare object.
		{"one volume", `{"bitlocker":{"mount":"C:","type":"OperatingSystem","protection":"On","status":"FullyEncrypted","percent":100}}`,
			WindowsHealthConfig{}, "bitlocker C:", api.HealthOK, "protected by BitLocker"},
		{"decrypting", `{"bitlocker":[{"mount":"C:","type":"OperatingSystem","protection":"Off","status":"DecryptionInProgress","percent":60}]}`,
			WindowsHealthConfig{}, "bitlocker C:", api.HealthWarning, "C: is being decrypted (60% still encrypted)"},
		{"encryption optional", `{"bitlocker":[{"mount":"C:","type":"OperatingSystem","protection":"Off","status":"FullyDecrypted","percent":0}]}`,
			WindowsHealthConfig{EncryptionOptional: true}, "bitlocker C:", api.HealthOK, "(encryption is optional on this device)"},
		{"no BitLocker (Home edition)", `{"bitlocker_error":"The term 'Get-BitLockerVolume' is not recognized"}`,
			WindowsHealthConfig{}, "bitlocker", api.HealthUnknown, "BitLocker status unavailable: The term 'Get-BitLockerVolume'"},
		{"no fixed drives", `{"bitlocker":[]}`, WindowsHealthConfig{}, "bitlocker", api.HealthUnknown, "no fixed drives"},

		{"defender passive", `{"defender":{"service":true,"antivirus":false,"realtime":false,"mode":"Passive Mode"}}`,
			WindowsHealthConfig{}, "defender", api.HealthOK, "passive mode"},
		{"defender off", `{"defender":{"service":true,"antivirus":false,"realtime":false,"mode":"Normal"}}`,
			WindowsHealthConfig{}, "defender", api.HealthCritical, "Microsoft Defender antivirus is turned off"},
		{"defender off, optional", `{"defender":{"service":false,"antivirus":false,"mode":""}}`,
			WindowsHealthConfig{DefenderOptional: true}, "defender", api.HealthOK, "(Defender is optional on this device)"},
		{"realtime off", `{"defender":{"service":true,"antivirus":true,"realtime":false,"mode":"Normal","signature_age_days":0}}`,
			WindowsHealthConfig{}, "defender", api.HealthWarning, "real-time protection is off"},
		{"stale definitions", `{"defender":{"service":true,"antivirus":true,"realtime":true,"mode":"Normal","signature_age_days":12}}`,
			WindowsHealthConfig{}, "defender", api.HealthWarning, "virus definitions are 12 days old"},
		{"fresh definitions", `{"defender":{"service":true,"antivirus":true,"realtime":true,"mode":"Normal","signature_age_days":0}}`,
			WindowsHealthConfig{}, "defender", api.HealthOK, "definitions from today"},
		{"defender missing", `{"defender_error":"Operation failed with the following error: 0x800106ba"}`,
			WindowsHealthConfig{}, "defender", api.HealthWarning, "Microsoft Defender status unavailable: Operation failed"},

		{"no events", `{"events":[]}`, WindowsHealthConfig{}, "eventlog disk", api.HealthOK, "no disk or file system errors"},
		{"event log error", `{"events_error":"Access is denied"}`, WindowsHealthConfig{}, "eventlog", api.HealthUnknown, "System event log unavailable: Access is denied"},
		{"many disk errors", `{"events":[` + strings.TrimSuffix(strings.Repeat(`{"provider":"stornvme","id":11,"level":2,"time":"2026-12-11T10:00:00Z"},`, 20), ",") + `]}`,
			WindowsHealthConfig{}, "eventlog disk", api.HealthCritical, "20 disk or file system errors"},
		{"blue screen", `{"events":[{"provider":"Microsoft-Windows-WER-SystemErrorReporting","id":1001,"level":2,"time":"2026-12-11T10:00:00Z","message":"The computer has rebooted from a bugcheck."}]}`,
			WindowsHealthConfig{}, "eventlog crash", api.HealthWarning, "Windows stopped with an error (blue screen) 1 time"},
		{"corrected hardware error", `{"events":[{"provider":"Microsoft-Windows-WHEA-Logger","id":17,"level":2,"time":"2026-12-11T10:00:00Z"}]}`,
			WindowsHealthConfig{}, "eventlog hardware", api.HealthWarning, "1 hardware error"},

		{"no certificates", `{"certificates":[]}`, WindowsHealthConfig{}, `certificates LocalMachine\My`, api.HealthOK, "no certificates with private keys"},
		{"healthy certificates", `{"certificates":[{"subject":"CN=a","thumbprint":"1","not_after":"2027-12-11T12:00:00Z"},{"subject":"CN=b","thumbprint":"2","not_after":"2027-03-11T12:00:00Z"}]}`,
			WindowsHealthConfig{}, `certificates LocalMachine\My`, api.HealthOK, "2 certificates; the first expires in 90 days"},
		{"renewed, listed before the old one", `{"certificates":[{"subject":"CN=a","thumbprint":"new","not_after":"2027-12-11T12:00:00Z"},{"subject":"CN=a","thumbprint":"old","not_after":"2026-12-01T12:00:00Z"}]}`,
			WindowsHealthConfig{}, `certificates LocalMachine\My`, api.HealthOK, "1 certificate; the first expires in 365 days"},
		{"one certificate", `{"certificates":{"subject":"CN=a","thumbprint":"1","not_after":"2026-12-31T12:00:00Z"}}`,
			WindowsHealthConfig{}, `certificates LocalMachine\My`, api.HealthWarning, "1 certificate expires within 30 days or has expired: CN=a (in 20 days)"},
		{"custom warning days", `{"certificates":{"subject":"CN=a","thumbprint":"1","not_after":"2027-01-31T12:00:00Z"}}`,
			WindowsHealthConfig{CertWarnDays: 60}, `certificates LocalMachine\My`, api.HealthWarning, "within 60 days"},
		{"expired certificates", `{"certificates":[{"subject":"CN=a","thumbprint":"1","not_after":"2026-12-01T12:00:00Z"},{"subject":"CN=b","thumbprint":"2","not_after":"2026-12-11T08:00:00Z"},{"subject":"CN=c","thumbprint":"3","not_after":"2026-12-20T12:00:00Z"},{"subject":"CN=d","thumbprint":"4","not_after":"2026-12-25T12:00:00Z"},{"subject":"CN=e","thumbprint":"5","not_after":"2029-12-25T12:00:00Z"}]}`,
			WindowsHealthConfig{}, `certificates LocalMachine\My`, api.HealthCritical,
			"4 certificates expire within 30 days or have expired: CN=a (expired 10 days ago), CN=b (expired today), CN=c (in 9 days), 1 more"},
		{"certificate store error", `{"certificates_error":"Cannot find drive. A drive with the name 'Cert' does not exist."}`,
			WindowsHealthConfig{}, `certificates LocalMachine\My`, api.HealthUnknown, "Certificate store unavailable: Cannot find drive"},

		{"not JSON", `Get-MpComputerStatus : something went wrong`, WindowsHealthConfig{}, "windows", api.HealthUnknown, "could not be read"},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := byName(t, evalWindowsProbe([]byte(c.out), &c.cfg, winNow))
			want(t, m, c.check, c.status, c.text)
		})
	}
}

func TestWindowsChecksRunner(t *testing.T) {
	cfg := &HealthConfig{}
	var got string
	res := windowsChecks(context.Background(), cfg, winNow, func(ctx context.Context, script string) ([]byte, error) {
		got = script
		if _, ok := ctx.Deadline(); !ok {
			t.Error("the probe runs without a deadline")
		}
		return []byte(winSample), nil
	})
	if got != windowsProbeScript || len(res) != 10 {
		t.Errorf("script passed %v, %d results", got == windowsProbeScript, len(res))
	}
	res = windowsChecks(context.Background(), cfg, winNow, func(context.Context, string) ([]byte, error) {
		return nil, errors.New("exec: \"powershell.exe\": executable file not found in %PATH%")
	})
	if len(res) != 1 || res[0].Name != "windows" || res[0].Status != api.HealthUnknown || !strings.Contains(res[0].Message, "Windows checks failed: exec") {
		t.Errorf("runner failure: %+v", res)
	}

	// The script goes on the command line, UTF-16 and base64 encoded:
	// Windows allows 32,767 characters.
	enc := base64.StdEncoding.EncodeToString(make([]byte, 2*len(utf16.Encode([]rune(windowsProbeScript)))))
	if len(enc) > 30000 {
		t.Errorf("encoded script is %d characters", len(enc))
	}
	for _, s := range []string{"bitlocker_error", "defender_error", "events_error", "certificates_error", "NoMatchingEventsFound", "ConvertTo-Json -Depth 4 -Compress"} {
		if !strings.Contains(windowsProbeScript, s) {
			t.Errorf("script lacks %q", s)
		}
	}
}

func TestCertWhen(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	for d, want := range map[time.Duration]string{
		-50 * time.Hour: "expired 2 days ago", -30 * time.Hour: "expired 1 day ago", -time.Hour: "expired today",
		time.Hour: "expires today", 30 * time.Hour: "in 1 day", 80 * time.Hour: "in 3 days",
	} {
		if got := certWhen(now.Add(d), now); got != want {
			t.Errorf("%s: %q, want %q", d, got, want)
		}
	}
}
