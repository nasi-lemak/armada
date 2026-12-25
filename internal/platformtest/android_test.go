package platformtest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	androidAgent = "dev.armada.agent"
	androidApp   = "dev.armada.testapp"
)

// TestAndroid runs the Android agent on the running emulator, against a real
// server with a release root:
//
//	scripts/android-emulator.sh build && scripts/android-emulator.sh start && scripts/android-emulator.sh test
//
// ARMADA_ANDROID_TEST is the directory with the APKs. An emulator has no
// attested hardware key and nobody to scan a QR code, so the server accepts
// unattested devices and adb hands over what the QR code holds.
func TestAndroid(t *testing.T) {
	apks := os.Getenv("ARMADA_ANDROID_TEST")
	if apks == "" {
		t.Skip("set ARMADA_ANDROID_TEST (see scripts/android-emulator.sh); it takes over the emulator adb is connected to")
	}
	if adb(t, "shell", "getprop", "ro.kernel.qemu") != "1" && adb(t, "shell", "getprop", "ro.boot.qemu") != "1" {
		t.Fatal("adb is connected to something that isn't an emulator; this test takes the device over")
	}
	t.Logf("Android %s (API %s)", adb(t, "shell", "getprop", "ro.build.version.release"), adb(t, "shell", "getprop", "ro.build.version.sdk"))
	e := &env{t: t, mode: "android", dir: t.TempDir(), logs: &bytes.Buffer{}}
	ctl := e.build("armadactl", "")
	e.startServer(e.build("armada-server", ""), "-android-allow-unattested", "-android-allow-adb", "-attestation-status-url", "")
	port := e.url[strings.LastIndex(e.url, ":")+1:]
	reverse := func() { adb(t, "reverse", "tcp:"+port, "tcp:"+port) }
	reverse()
	armadactl := func(args ...string) string {
		t.Helper()
		return run(t, ctl, append([]string{"-server", e.url, "-token", adminToken}, args...)...)
	}

	// A release root, with one key for releases. The server's own key isn't
	// delegated, so nothing the server signs alone may be installed.
	rootKey, releaseKey := filepath.Join(e.dir, "root.key"), filepath.Join(e.dir, "release.key")
	armadactl("trust", "keygen", "--out", rootKey)
	armadactl("trust", "keygen", "--out", releaseKey)
	armadactl("trust", "init", "--root-key", rootKey)
	armadactl("trust", "delegate", "--root-key", rootKey, "--key", "ci="+releaseKey)
	signer, err := os.ReadFile(filepath.Join(apks, "signer.txt"))
	if err != nil {
		t.Fatal(err)
	}
	for _, pkg := range []string{androidAgent, androidApp} {
		armadactl("apps", "set", pkg, "--name", pkg, "--signer", strings.TrimSpace(string(signer)))
	}
	upload := func(pkg, apk string, n int, signed bool) string {
		t.Helper()
		args := []string{"-json", "releases", "upload", "--package", pkg, "--version", fmt.Sprintf("1.0.%d", n), "--version-code", fmt.Sprint(n), "--os", "android"}
		if signed {
			args = append(args, "--signing-key", releaseKey)
		}
		var out struct{ Release struct{ ID string } }
		text := armadactl(append(args, filepath.Join(apks, fmt.Sprintf("%s-%d.apk", apk, n)))...)
		if err := json.Unmarshal([]byte(text), &out); err != nil || out.Release.ID == "" {
			t.Fatalf("upload %s %d: %v\n%s", apk, n, err, text)
		}
		return out.Release.ID
	}
	// deploy sends a release to the device and waits until the update ends
	// with the status; it returns the device's message.
	deploy := func(release, want string) string {
		t.Helper()
		var dep struct{ ID string }
		e.call("POST", "/api/v1/deployments", map[string]any{"name": "test " + release, "release_id": release,
			"selector": map[string]any{"device_ids": []string{e.device}}, "strategy": map[string]any{"stages": []int{100}}}, &dep, 201)
		msg := ""
		e.waitFor("the update to be "+want, func() bool {
			var det struct {
				Updates []struct{ Status, Message string }
			}
			e.call("GET", "/api/v1/deployments/"+dep.ID, nil, &det, 200)
			for _, u := range det.Updates {
				msg = u.Message
				if u.Status == want {
					return true
				}
				if u.Status == "failed" || u.Status == "succeeded" {
					t.Fatalf("the update %s: %s; want %s\nagent log:\n%s", u.Status, u.Message, want, agentLog(e))
				}
			}
			return false
		})
		return msg
	}
	installed := func(pkg string) string {
		for _, l := range strings.Split(adb(t, "shell", "dumpsys", "package", pkg), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(l), "versionName="); ok {
				return v
			}
		}
		return ""
	}
	wantInstalled := func(pkg, want string) {
		t.Helper()
		if got := installed(pkg); got != want {
			t.Fatalf("Android has %s %q installed, want %q", pkg, got, want)
		}
	}

	// 1. Set the device up with what the QR code holds, and enroll.
	upload(androidAgent, "agent", 1, true)
	var tok struct{ Token string }
	e.call("POST", "/api/v1/tokens", map[string]any{"labels": map[string]string{"test": "android"}}, &tok, 201)
	var res struct{ Payload string }
	e.call("POST", "/api/v1/android/provisioning", map[string]any{"enrollment_token": tok.Token}, &res, 200)
	var qr struct {
		Component string            `json:"android.app.extra.PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME"`
		Extras    map[string]string `json:"android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE"`
	}
	if err := json.Unmarshal([]byte(res.Payload), &qr); err != nil {
		t.Fatalf("QR code: %v\n%s", err, res.Payload)
	}
	broadcast := []string{"shell", "am", "broadcast", "-n", androidAgent + "/.TestProvisioningReceiver"}
	for _, k := range []string{"server_url", "enrollment_token", "release_root"} {
		v := qr.Extras[k]
		if v == "" {
			t.Fatalf("the QR code has no %s: %v", k, res.Payload)
		}
		broadcast = append(broadcast, "--es", k, v)
	}
	adb(t, "install", filepath.Join(apks, "agent-1.apk"))
	t.Log(adb(t, "shell", "dpm", "set-device-owner", qr.Component))
	adb(t, broadcast...)
	start := time.Now()
	e.waitFor("the device to enroll and check in", func() bool {
		var devs []map[string]any
		e.call("GET", "/api/v1/devices", nil, &devs, 200)
		for _, d := range devs {
			if pk, _ := d["packages"].(map[string]any); pk[androidAgent] == "1.0.1" && d["status"] == "online" {
				e.device = d["id"].(string)
				return true
			}
		}
		return false
	})
	t.Logf("enrolled %s in %s", e.device, time.Since(start).Round(time.Second))
	if a := e.getDevice()["attestation"]; a != nil {
		t.Errorf("the server took an emulator's key for an attested one: %v", a)
	}

	// The emulator's Keystore holds the key the server binds it to.
	hardwareKey := func() string {
		t.Helper()
		k, _ := e.getDevice()["hardware_key"].(map[string]any)
		if k == nil || k["kind"] != "android-keystore" || k["refused"] != nil {
			t.Fatalf("hardware key: %v\nagent log:\n%s", k, agentLog(e))
		}
		t.Logf("bound to a key in its Keystore (%v)", k["detail"])
		s, _ := k["public_key"].(string)
		return s
	}
	// (Enrolling already shows the device as online; it binds right after.)
	e.waitFor("the device to be bound to its hardware key", func() bool { return e.getDevice()["hardware_key"] != nil })
	bound := hardwareKey()

	// 2. Install and update an app without anybody touching the device.
	t.Log(deploy(upload(androidApp, "testapp", 1, true), "succeeded"))
	wantInstalled(androidApp, "1.0.1")
	t.Log(deploy(upload(androidApp, "testapp", 2, true), "succeeded"))
	wantInstalled(androidApp, "1.0.2")
	if out, err := exec.Command("adb", "shell", "pm", "uninstall", androidApp).CombinedOutput(); err == nil && strings.Contains(string(out), "Success") {
		t.Errorf("a managed app could be uninstalled: %s", out)
	}
	wantInstalled(androidApp, "1.0.2")

	// 3. Releases it must refuse: one only the server signed, and one whose
	// APK is signed with a certificate nobody registered.
	if msg := deploy(upload(androidApp, "testapp", 3, false), "failed"); !strings.Contains(msg, "no signed manifest") {
		t.Errorf("refused a release without a manifest with %q", msg)
	}
	if msg := deploy(upload(androidApp, "testapp", 4, true), "failed"); !strings.Contains(msg, "not signed with a registered certificate") {
		t.Errorf("refused an APK from another signer with %q", msg)
	}
	wantInstalled(androidApp, "1.0.2")
	t.Log("refused a release only the server signed, and an APK signed by somebody else")

	// 4. Restart the agent from the dashboard, then update the agent itself.
	action := func(typ string) {
		t.Helper()
		var act struct{ ID string }
		e.call("POST", "/api/v1/devices/"+e.device+"/actions", map[string]any{"type": typ}, &act, 201)
		e.waitFor("the "+typ+" action to succeed", func() bool {
			var acts []map[string]any
			e.call("GET", "/api/v1/devices/"+e.device+"/actions", nil, &acts, 200)
			for _, a := range acts {
				if a["id"] == act.ID {
					return a["status"] == "succeeded"
				}
			}
			return false
		})
	}
	checksIn := func(what string) {
		t.Helper()
		since := time.Now().Add(time.Second)
		e.waitFor("a check-in "+what, func() bool { return e.seenSince(since) })
	}
	action("restart-agent")
	checksIn("after restarting the agent")
	t.Log(deploy(upload(androidAgent, "agent", 2, true), "succeeded"))
	wantInstalled(androidAgent, "1.0.2")
	checksIn("with the updated agent")

	// 5. With a screen lock, restart the device and don't unlock it: it must
	// still check in and install updates.
	adb(t, "shell", "locksettings", "set-pin", "1234")
	bootID := func() string {
		out, err := exec.Command("adb", "shell", "cat", "/proc/sys/kernel/random/boot_id").Output()
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(out))
	}
	before := bootID()
	action("reboot")
	e.waitFor("the device to restart", func() bool {
		id := bootID()
		if id == "" || id == before {
			return false
		}
		out, _ := exec.Command("adb", "shell", "getprop", "sys.boot_completed").Output()
		return strings.TrimSpace(string(out)) == "1"
	})
	reverse()
	locked := func() {
		t.Helper()
		if st := adb(t, "shell", "am", "get-started-user-state", "0"); !strings.Contains(st, "RUNNING_LOCKED") {
			t.Fatalf("the device should still be locked since it started, but its user is %s", st)
		}
	}
	locked()
	checksIn("after a restart, before the first unlock")
	t.Log(deploy(upload(androidApp, "testapp", 5, true), "succeeded"))
	wantInstalled(androidApp, "1.0.5")
	locked()
	t.Log("checked in and installed an update before the first unlock")
	if k := hardwareKey(); k != bound {
		t.Errorf("bound to another key after the updates and the restart")
	}

	if out := adb(t, "logcat", "-d", "-b", "crash"); strings.Contains(out, androidAgent) {
		t.Errorf("the agent crashed:\n%s", out)
	}
}

// adb runs an adb command and returns its trimmed output.
func adb(t *testing.T, args ...string) string {
	t.Helper()
	return strings.TrimSpace(run(t, "adb", args...))
}
