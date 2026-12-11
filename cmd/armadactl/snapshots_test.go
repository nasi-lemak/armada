package main

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log/slog"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/agent"
	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/certs"
	"github.com/nasi-lemak/armada/internal/server"
)

// TestReplaceAndRestore replaces a device running a real agent with
// another real agent, with armadactl: the replacement installs the exact
// version the old one ran, makes a CSR for the old certificate's names, and
// once the signed certificate is installed a dry run finds nothing to do.
func TestReplaceAndRestore(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("install commands use sh")
	}
	const token = "test-admin-token"
	cfg := server.DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.AdminTokens = []string{token}
	cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg.HeartbeatInterval = time.Second
	srv, err := server.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() { ts.CloseClientConnections(); ts.Close(); srv.Close() })
	newCLI := func() (*cli, *syncBuffer) {
		out := &syncBuffer{}
		return &cli{server: ts.URL, token: token, out: out, errOut: &syncBuffer{}}, out
	}
	admin, _ := newCLI()

	// A test CA and a certificate for the device in the field.
	caKey, _ := certs.GenerateKey("ecdsa-p256")
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour)}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	ca, _ := x509.ParseCertificate(caDER)
	issue := func(pub any, subj pkix.Name, dns []string) *x509.Certificate {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: subj, DNSNames: dns,
			NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, pub, caKey)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c
	}

	// startAgent runs an agent with an "app" package (its version kept in
	// a file) and a managed "mqtt" certificate.
	startAgent := func(version string, subj pkix.Name, dns []string, labels map[string]string) (*agent.Agent, string) {
		dir := t.TempDir()
		vfile := filepath.Join(dir, "app-version")
		os.WriteFile(vfile, []byte(version), 0o644)
		key, _ := certs.GenerateKey("ecdsa-p256")
		kpem, _ := certs.EncodeKey(key)
		os.WriteFile(filepath.Join(dir, "mqtt.key"), kpem, 0o600)
		os.WriteFile(filepath.Join(dir, "mqtt.crt"), certs.EncodeCerts(issue(key.Public(), subj, dns)), 0o644)
		var tok api.EnrollmentToken
		if err := admin.do("POST", "/api/v1/tokens", api.CreateTokenRequest{Labels: labels}, &tok); err != nil {
			t.Fatal(err)
		}
		a, err := agent.New(&agent.Config{ServerURL: ts.URL, EnrollmentToken: tok.Token, StateDir: t.TempDir(),
			Health:            agent.HealthConfig{Disabled: true},
			SoftwareInventory: new(bool),
			Packages: map[string]agent.PackageConfig{"app": {
				InstallCommand: []string{"sh", "-c", `printf %s "$ARMADA_VERSION" > ` + vfile},
				VersionCommand: []string{"cat", vfile},
			}},
			ManagedCerts: map[string]agent.ManagedCert{"mqtt": {Cert: filepath.Join(dir, "mqtt.crt"), Key: filepath.Join(dir, "mqtt.key")}},
		}, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatal(err)
		}
		ctx, stop := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); a.Run(ctx) }()
		t.Cleanup(func() { stop(); <-done })
		eventually(t, "enrollment", func() bool { return a.DeviceID() != "" })
		return a, vfile
	}
	certOf := func(id string) *api.DeviceCert {
		var list []api.DeviceCert
		admin.do("GET", "/api/v1/certificates?device_id="+id, nil, &list)
		for i := range list {
			if list[i].DeviceID == id && list[i].Target == "mqtt" {
				return &list[i]
			}
		}
		return nil
	}
	device := func(id string) api.Device {
		var det struct{ Device api.Device }
		admin.do("GET", "/api/v1/devices/"+id, nil, &det)
		return det.Device
	}

	oldSubj := pkix.Name{CommonName: "till-3.acme.example", Organization: []string{"Acme"}}
	oldDNS := []string{"till-3.acme.example", "mqtt.orchard.acme.example"}
	oldAgent, _ := startAgent("1.2.0", oldSubj, oldDNS, map[string]string{"customer": "acme"})
	old := oldAgent.DeviceID()
	eventually(t, "the old device's report", func() bool {
		c := certOf(old)
		return device(old).Packages["app"] == "1.2.0" && c != nil && c.Installed != nil
	})
	admin.do("PATCH", "/api/v1/devices/"+old, map[string]any{"inventory": api.Inventory{Location: "Orchard, till 3"}}, nil)
	c, out := newCLI()
	if err := c.run([]string{"releases", "upload", "--package", "app", "--version", "1.2.0", writeTemp(t, "app-1.2.0.bin", "build 1.2.0")}); err != nil {
		t.Fatal(err)
	}

	// A snapshot by hand.
	c, out = newCLI()
	if err := c.run([]string{"devices", "snapshot", old, "--note", "before the RMA"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "packages, 1 certificates") {
		t.Fatalf("snapshot: %s", out)
	}

	// The spare: older app, factory certificate. Replace and restore.
	spareAgent, spareVersion := startAgent("1.0.0", pkix.Name{CommonName: "factory"}, nil, nil)
	spare := spareAgent.DeviceID()
	eventually(t, "the spare's report", func() bool { return certOf(spare) != nil && device(spare).Packages["app"] == "1.0.0" })
	c, out = newCLI()
	if err := c.run([]string{"devices", "replace", old, "--with", spare, "--note", "RMA 9", "--restore"}); err != nil {
		t.Fatal(err)
	}
	t.Logf("armadactl devices replace --restore:\n%s", out)
	for _, want := range []string{"now replaces " + old, "1.0.0 → 1.2.0  install", "CN till-3.acme.example  renew", `"Orchard, till 3" (device: -)  copy`} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("replace --restore output lacks %q:\n%s", want, out)
		}
	}

	// The replacement installs exactly 1.2.0 and makes a CSR for the old names.
	eventually(t, "the restored version", func() bool {
		b, _ := os.ReadFile(spareVersion)
		return string(b) == "1.2.0" && device(spare).Packages["app"] == "1.2.0"
	})
	var csr *x509.CertificateRequest
	eventually(t, "the CSR", func() bool {
		cert := certOf(spare)
		if cert == nil || cert.Renewal == nil || cert.Renewal.CSR == "" {
			return false
		}
		csr, err = certs.ParseCSR([]byte(cert.Renewal.CSR))
		return err == nil
	})
	if csr.Subject.CommonName != oldSubj.CommonName || strings.Join(csr.Subject.Organization, ",") != "Acme" || strings.Join(csr.DNSNames, ",") != strings.Join(oldDNS, ",") {
		t.Fatalf("CSR asks for %v %v", csr.Subject, csr.DNSNames)
	}
	signed := issue(csr.PublicKey, csr.Subject, csr.DNSNames)
	var up api.UploadCertsResponse
	if err := admin.do("POST", "/api/v1/certificates/upload", api.UploadCertsRequest{PEM: string(certs.EncodeCerts(signed))}, &up); err != nil || len(up.Installing) != 1 {
		t.Fatalf("upload: %+v %v", up, err)
	}
	eventually(t, "the certificate installed", func() bool {
		cert := certOf(spare)
		return cert != nil && cert.Installed != nil && cert.Installed.CommonName == oldSubj.CommonName
	})

	// Nothing left to do.
	snap := device(spare).LifecycleInfo.Snapshot
	c, out = newCLI()
	if err := c.run([]string{"devices", "restore", spare, "--snapshot", snap, "--all", "--dry-run"}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Plan to restore", "1.2.0 → 1.2.0  same", "CN till-3.acme.example  same"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("final dry run lacks %q:\n%s", want, out)
		}
	}
	c, out = newCLI()
	if err := c.run([]string{"devices", "snapshots", old}); err != nil {
		t.Fatal(err)
	}
	if lines := strings.Count(out.String(), "\n"); lines != 3 || !strings.Contains(out.String(), "replacement") || !strings.Contains(out.String(), "before the RMA") {
		t.Errorf("snapshot list:\n%s", out)
	}
	// What armadactl refuses before asking the server.
	c, _ = newCLI()
	if err := c.run([]string{"devices", "restore", spare, "--snapshot", snap}); err == nil || !strings.Contains(err.Error(), "say what to restore") {
		t.Errorf("restore with nothing asked: %v", err)
	}
}

func writeTemp(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}
