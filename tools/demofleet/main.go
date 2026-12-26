// Command demofleet fills a running Armada server with a made-up fleet:
// four customers, their sites, five kinds of devices, and things that are
// wrong with some of them. It then checks in as every device until it is
// stopped. For looking at the dashboard, never for a server in use.
//
//	armada-server -data-dir /tmp/demo -admin-token demo-token-for-localhost -offline-after 40s -heartbeat-interval 10s -android-allow-unattested -rollout-approval off
//	go run ./tools/demofleet -server http://localhost:8080 -token demo-token-for-localhost
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"mime/multipart"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

var (
	server = flag.String("server", "http://localhost:8080", "the server to fill")
	token  = flag.String("token", os.Getenv("ARMADA_ADMIN_TOKEN"), "its admin token")
	every  = flag.Duration("interval", 10*time.Second, "how often each device checks in")
	extra  = flag.Int("extra", 0, "add this many healthy devices of a fifth customer")
)

const password = "demo-fleet-password"

type device struct {
	name, customer, project, site, kind string
	info                                api.DeviceInfo
	packages                            map[string]string
	key                                 string
	id                                  string
	seq                                 int64
	epoch                               int64
	uptime                              int64
	health                              []api.CheckResult
	certs                               []api.CertReport
	silent                              bool // stopped checking in
	breaks                              bool // the new release doesn't start on it
	mu                                  sync.Mutex
}

func call(tok, method, path string, in, out any) error {
	var body io.Reader
	ct := "application/json"
	switch b := in.(type) {
	case nil:
	case *form:
		body, ct = &b.buf, b.ct
	default:
		j, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(j)
	}
	req, err := http.NewRequest(method, *server+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", ct)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s: %d %s", method, path, resp.StatusCode, b)
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

type form struct {
	buf bytes.Buffer
	ct  string
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func num(v float64) *float64 { return &v }

func check(name, kind, status, msg string, v *float64, unit string) api.CheckResult {
	return api.CheckResult{Name: name, Kind: kind, Status: status, Message: msg, Value: v, Unit: unit, CheckedAt: time.Now()}
}

// healthy is what a device of a kind reports when all is well. n varies it.
func healthy(kind string, n int) []api.CheckResult {
	disk, temp := float64(35+n%40), float64(41+n%14)
	switch kind {
	case "kiosk":
		return []api.CheckResult{check("battery", "battery", "ok", "charging", num(100), "%"), check("storage", "disk_space", "ok", fmt.Sprintf("%.0f%% used", disk), num(disk), "%")}
	case "till", "workstation":
		return []api.CheckResult{check("disk C:", "disk_space", "ok", fmt.Sprintf("%.0f%% used", disk), num(disk), "%"),
			check("BitLocker C:", "encryption", "ok", "protection on", nil, ""), check("antivirus", "antivirus", "ok", "Defender is on and up to date", nil, "")}
	}
	return []api.CheckResult{check("disk /", "disk_space", "ok", fmt.Sprintf("%.0f%% used", disk), num(disk), "%"),
		check("temperature cpu", "temperature", "ok", fmt.Sprintf("%.0f °C", temp), num(temp), "°C"),
		check("memory", "memory", "ok", "38% used", num(38), "%"), check("systemd", "systemd", "ok", "no failed units", nil, "")}
}

func (d *device) set(c api.CheckResult) {
	for i := range d.health {
		if d.health[i].Name == c.Name {
			d.health[i] = c
			return
		}
	}
	d.health = append(d.health, c)
}

func newDevice(customer, project, site, kind string, n int) *device {
	d := &device{name: fmt.Sprintf("%s-%s-%02d", site, kind, n), customer: customer, project: project, site: site, kind: kind, epoch: time.Now().UnixNano(), uptime: int64(3+n%60) * 86400, health: healthy(kind, n*7+len(site))}
	in := api.DeviceInfo{Hostname: d.name, OS: "linux", Arch: "arm64", Kernel: "6.6.31-v8+", AgentVersion: "1.4.0", Serial: strings.ToUpper(fmt.Sprintf("%.3s%.3s%05d", customer, site, 10000+n*37+len(kind))),
		IPs: []string{fmt.Sprintf("10.%d.%d.%d", len(customer), len(site)*7%250, 10+n)}, MachineID: fmt.Sprintf("%x", customer+site+kind+fmt.Sprint(n)), OSUpdates: true}
	d.packages = map[string]string{"armada-agent": "1.4.0"}
	switch kind {
	case "till", "workstation":
		in.OS, in.Arch, in.Kernel, in.OSUpdates = "windows", "amd64", "Windows 11 IoT Enterprise 23H2 (22631.4460)", false
		d.packages["pos-app"] = "4.2.1"
	case "kiosk":
		in.OS, in.Kernel, in.OSUpdates = "android", "Android 14 (API 34, patch 2026-10-05)", false
		d.packages["com.example.kiosk"] = "2.8.0"
	case "menuboard":
		d.packages["signage-player"] = "3.1.4"
	default:
		in.Arch = "amd64"
		in.Kernel = "6.1.0-26-amd64"
		d.packages["edge-gateway"] = "1.9.2"
	}
	d.info = in
	return d
}

func fleet() []*device {
	var ds []*device
	add := func(customer, project, site string, kinds map[string]int) {
		for _, k := range []string{"till", "kiosk", "menuboard", "gateway", "workstation"} {
			for n := 1; n <= kinds[k]; n++ {
				ds = append(ds, newDevice(customer, project, site, k, n))
			}
		}
	}
	for _, s := range []string{"hamburg-altona", "hamburg-mitte", "bremen", "hannover", "berlin-mitte", "berlin-spandau", "leipzig", "dresden"} {
		add("northwind-coffee", "stores", s, map[string]int{"till": 2, "kiosk": 2, "menuboard": 3, "gateway": 1})
	}
	for _, s := range []string{"rotterdam", "antwerp", "felixstowe"} {
		add("harbour-logistics", "terminals", s, map[string]int{"gateway": 8, "workstation": 3})
	}
	for _, s := range []string{"ward-a", "ward-b", "reception"} {
		add("st-clement-clinics", "check-in", s, map[string]int{"kiosk": 3, "workstation": 4})
	}
	for _, s := range []string{"substation-1", "substation-2", "waterworks"} {
		add("lindau-utilities", "telemetry", s, map[string]int{"gateway": 6})
	}
	for n := 1; n <= *extra; n++ {
		ds = append(ds, newDevice("metro-lockers", "lockers", fmt.Sprintf("station-%03d", n/12+1), "gateway", n))
	}
	return ds
}

// trouble gives the fleet its problems.
func trouble(ds []*device) {
	for _, d := range ds {
		switch {
		case d.site == "dresden":
			d.silent = true // the whole store: a line or power outage
		case d.name == "bremen-kiosk-02", d.name == "ward-b-workstation-03", d.name == "substation-2-gateway-05":
			d.silent = true
		case d.site == "antwerp" && d.kind == "gateway" && strings.HasSuffix(d.name, "3"):
			d.set(check("disk /", "disk_space", "critical", "97% used, 1.1 GB free", num(97), "%"))
		case d.site == "antwerp" && d.kind == "gateway":
			d.set(check("disk /", "disk_space", "warning", "88% used, 6.0 GB free", num(88), "%"))
		case d.name == "rotterdam-gateway-04":
			d.set(check("storage /dev/sda", "storage", "critical", "drive reports it is failing (SMART), 214 reallocated sectors", num(214), "sectors"))
		case d.name == "felixstowe-gateway-02":
			d.set(check("temperature cpu", "temperature", "warning", "84 °C", num(84), "°C"))
		case d.name == "leipzig-kiosk-01":
			d.set(check("battery", "battery", "warning", "battery at 14%, not charging", num(14), "%"))
		case d.site == "waterworks" && d.kind == "gateway":
			d.set(check("systemd", "systemd", "critical", "1 failed unit: telemetry-uplink.service", nil, ""))
		case d.name == "reception-workstation-02":
			d.set(check("antivirus", "antivirus", "critical", "Defender real-time protection is off", nil, ""))
		}
		d.breaks = d.kind == "till" && strings.HasPrefix(d.site, "h")
		if d.kind == "gateway" && d.customer != "metro-lockers" {
			days := 200
			if d.site == "substation-1" {
				days = 9
			}
			now := time.Now()
			d.certs = []api.CertReport{{Target: "mqtt", Info: &api.CertInfo{Subject: "CN=" + d.name, CommonName: d.name, DNSNames: []string{d.name + ".example"}, Issuer: "CN=Armada Demo Issuing CA", Serial: fmt.Sprintf("%X", len(d.name)*7919),
				KeyType: "ecdsa-p256", KeyMatches: true, NotBefore: now.AddDate(0, 0, days-365), NotAfter: now.AddDate(0, 0, days)}}}
		}
	}
}

func (d *device) enroll(tokens map[string]string) error {
	var r api.EnrollResponse
	if err := call("", "POST", "/api/v1/agent/enroll", api.EnrollRequest{Token: tokens[d.customer], Name: d.name, Info: d.info}, &r); err != nil {
		return err
	}
	d.id, d.key = r.DeviceID, r.DeviceKey
	return nil
}

// past are the readings of the last week, so that the charts have a shape.
func (d *device) past(from, n int) (out []api.BacklogSample) {
	now := time.Now()
	for i := range n {
		ago := time.Duration(from-i) * 90 * time.Minute
		at := now.Add(-ago)
		day := math.Sin(float64(at.Hour()-6) / 24 * 2 * math.Pi)
		s := api.BacklogSample{At: at, Metrics: d.metrics(day)}
		for _, c := range d.health {
			if c.Value == nil {
				continue
			}
			v := *c.Value
			switch c.Kind {
			case "temperature":
				v += 4*day - 2
			case "disk_space":
				v -= ago.Hours() / 24 * map[bool]float64{true: 2.1, false: .1}[v > 80] // the full ones filled up fast
			}
			c.Value, c.Status = num(math.Round(v*10)/10), "ok"
			s.Health = append(s.Health, c)
		}
		out = append(out, s)
	}
	return out
}

func (d *device) metrics(day float64) api.Metrics {
	return api.Metrics{UptimeSeconds: d.uptime, Load1: math.Round((0.6+0.4*day)*100) / 100, NumCPU: 4, MemTotalBytes: 4 << 30, MemAvailableBytes: 5 << 29, DiskTotalBytes: 32 << 30, DiskFreeBytes: 18 << 30, DiskUsedBytes: 14 << 30}
}

func (d *device) beat(backlog []api.BacklogSample) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.seq++
	d.uptime += int64(every.Seconds())
	now := time.Now()
	req := api.HeartbeatRequest{Capabilities: []string{api.CapActionAck}, Info: d.info, SentAt: &now, Metrics: d.metrics(0), Packages: d.packages, Health: d.health, Config: []api.ConfigState{},
		Certs: d.certs, Number: &api.CheckInNumber{Epoch: d.epoch, Seq: d.seq}, Backlog: backlog}
	var resp api.HeartbeatResponse
	if err := call(d.key, "POST", "/api/v1/agent/heartbeat", req, &resp); err != nil {
		return err
	}
	if u := resp.Update; u != nil {
		rep := api.UpdateReport{DeploymentID: u.DeploymentID, ReleaseID: u.ReleaseID, Status: api.UpdateSucceeded}
		if d.breaks {
			rep.Status, rep.Message = api.UpdateRolledBack, "health check failed: pos-app.service exited with status 3 (license database locked); went back to "+d.packages[u.Package]
		} else {
			d.packages[u.Package] = u.Version
		}
		if err := call(d.key, "POST", "/api/v1/agent/updates", rep, nil); err != nil {
			return err
		}
	}
	for _, a := range resp.Actions {
		if err := call(d.key, "POST", "/api/v1/agent/actions/"+a.ID+"/result", api.ActionResult{Status: api.ActionSucceeded, Output: "done (demo)"}, nil); err != nil {
			return err
		}
	}
	return nil
}

func release(pkg, version, osName, arch, notes string) string {
	f := &form{}
	mw := multipart.NewWriter(&f.buf)
	for k, v := range map[string]string{"package": pkg, "version": version, "os": osName, "arch": arch, "notes": notes} {
		if v != "" {
			mw.WriteField(k, v)
		}
	}
	w, _ := mw.CreateFormFile("file", pkg+"-"+version+".bin")
	fmt.Fprintf(w, "demo %s %s", pkg, version)
	mw.Close()
	f.ct = mw.FormDataContentType()
	var out struct{ Release api.Release }
	if err := call(*token, "POST", "/api/v1/releases", f, &out); err != nil {
		var plain api.Release
		log.Printf("release %s: %v", pkg, err)
		return plain.ID
	}
	return out.Release.ID
}

func each(ds []*device, f func(*device) error) {
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for _, d := range ds {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			if err := f(d); err != nil {
				log.Printf("%s: %v", d.name, err)
			}
		})
	}
	wg.Wait()
}

func main() {
	flag.Parse()
	ds := fleet()
	trouble(ds)
	tokens := map[string]string{}
	for _, d := range ds {
		if tokens[d.customer] == "" {
			var t api.EnrollmentToken
			must(call(*token, "POST", "/api/v1/tokens", api.CreateTokenRequest{Description: d.customer, Labels: map[string]string{"customer": d.customer, "project": d.project}}, &t))
			tokens[d.customer] = t.Token
		}
	}
	each(ds, func(d *device) error { return d.enroll(tokens) })
	each(ds, func(d *device) error {
		labels := map[string]string{"site": d.site, "role": d.kind}
		if err := call(*token, "PATCH", "/api/v1/devices/"+d.id, map[string]any{"set_labels": labels}, nil); err != nil {
			return err
		}
		if d.customer == "metro-lockers" {
			return d.beat(nil)
		}
		return d.beat(d.past(100, 100))
	})
	log.Printf("%d devices", len(ds))

	var ch api.NotificationChannel
	must(call(*token, "POST", "/api/v1/channels", api.NotificationChannel{Name: "Operations desk", Type: "webhook", Webhook: &api.WebhookConfig{URL: "https://hooks.example.invalid/ops"}}, &ch))
	for _, r := range []api.AlertRule{
		{Name: "Device offline", Condition: api.ConditionDeviceOffline, OfflineMinutes: 1},
		{Name: "Site down", Condition: "site_outage", OfflineMinutes: 1, GroupBy: "site"},
		{Name: "Device unhealthy", Condition: "health", MinSeverity: "warning"},
		{Name: "Certificate expiring", Condition: "cert_expiry", ExpiryDays: 30},
		{Name: "Update failed", Condition: "update_failed"},
		{Name: "Rollout paused", Condition: "deployment_paused"},
	} {
		r.Enabled, r.Channels = true, []string{ch.ID}
		must(call(*token, "POST", "/api/v1/alert-rules", r, nil))
	}
	for _, u := range []api.CreateUserRequest{
		{Email: "noor@vendor.example", Name: "Noor", Role: api.RoleAdmin},
		{Email: "sam@vendor.example", Name: "Sam", Role: api.RoleOperator},
		{Email: "field@vendor.example", Name: "Field team", Role: api.RoleSupport},
		{Email: "it@northwind.example", Name: "Northwind IT", Role: api.RoleViewer, Scope: api.Selector{Labels: map[string]string{"customer": "northwind-coffee"}}},
	} {
		u.Password = password
		must(call(*token, "POST", "/api/v1/users", u, nil))
	}
	must(call(*token, "POST", "/api/v1/service-plans", api.ServicePlan{Name: "Clean kiosk screens and vents", Enabled: true, Every: 3, Unit: "months", FirstDue: time.Now().AddDate(0, 0, 5).Format("2006-01-02"),
		Selector: api.Selector{Labels: map[string]string{"role": "kiosk"}}, Checklist: []string{"Screen", "Vents", "Cable strain relief"}}, nil))
	must(call(*token, "POST", "/api/v1/groups", map[string]any{"name": "All tills", "labels": map[string]string{"role": "till"}}, nil))
	stages := &api.Strategy{Stages: []int{100}, AutoAdvance: true, MaxFailureRate: 0.2, MinSamples: 3}
	deploy := func(rel, name string, sel api.Selector) {
		if rel == "" {
			return
		}
		if err := call(*token, "POST", "/api/v1/deployments", api.CreateDeploymentRequest{ReleaseID: rel, Name: name, Selector: sel, Strategy: stages}, nil); err != nil {
			log.Print(err)
		}
	}
	deploy(release("signage-player", "3.2.0", "linux", "arm64", "Smoother transitions."), "Signage player 3.2.0", api.Selector{Labels: map[string]string{"role": "menuboard"}})
	release("pos-app", "4.2.1", "windows", "amd64", "Receipt printer fix.") // still here to go back to
	deploy(release("pos-app", "4.3.0", "windows", "amd64", "New loyalty screen. Needs the license service restarted."), "POS 4.3.0 for Northwind", api.Selector{Labels: map[string]string{"role": "till"}})
	release("edge-gateway", "1.10.0", "linux", "amd64", "Buffered uplink.")

	fmt.Printf("ready: %s, users noor@, sam@, field@vendor.example and it@northwind.example, password %s\n", *server, password)
	for {
		t0 := time.Now()
		each(ds, func(d *device) error {
			if d.silent {
				return nil
			}
			return d.beat(nil)
		})
		time.Sleep(*every - time.Since(t0))
	}
}
