package agent

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nasi-lemak/armada/internal/api"
)

// between is a proxy in front of the harness's server that can answer a
// request in its place, or lose the server's answer.
type between struct {
	*httptest.Server
	// meddle returns true if it answered.
	meddle atomic.Pointer[func(w http.ResponseWriter, r *http.Request, pass http.Handler) bool]
}

func newBetween(t *testing.T, h *harness) *between {
	u, _ := url.Parse(h.ts.URL)
	p := httputil.NewSingleHostReverseProxy(u)
	b := &between{}
	b.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f := b.meddle.Load(); f != nil && (*f)(w, r, p) {
			return
		}
		p.ServeHTTP(w, r)
	}))
	t.Cleanup(b.Close)
	return b
}

func (b *between) set(f func(w http.ResponseWriter, r *http.Request, pass http.Handler) bool) {
	if f == nil {
		b.meddle.Store(nil)
		return
	}
	b.meddle.Store(&f)
}

// lose has the server do the request, and drops its answer.
func lose(w http.ResponseWriter, r *http.Request, pass http.Handler) bool {
	pass.ServeHTTP(httptest.NewRecorder(), r)
	c, _, _ := w.(http.Hijacker).Hijack()
	c.Close()
	return true
}

func answer(status int, contentType, body string) func(http.ResponseWriter, *http.Request, http.Handler) bool {
	return func(w http.ResponseWriter, r *http.Request, _ http.Handler) bool {
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		io.WriteString(w, body)
		return true
	}
}

// What answers in the server's place: none of it is the server's word.
var impostors = map[string]func(http.ResponseWriter, *http.Request, http.Handler) bool{
	"sign-in page, 403": answer(403, "text/html", "<html>Please sign in</html>"),
	"sign-in page, 200": answer(200, "text/html", "\n<html>Welcome</html>"),
	"proxy, 404":        answer(404, "text/plain", "no such site"),
	"proxy, 400":        answer(400, "text/html", "<html>bad request</html>"),
	"proxy, 407":        answer(407, "text/plain", "proxy authentication required"),
	"gateway, 502":      answer(502, "text/html", "<html>bad gateway</html>"),
}

// A one-use token isn't spent by an enrollment whose reply is lost, whether
// on the way or because the agent stopped before saving it.
func TestEnrollmentReplyLost(t *testing.T) {
	h := newHarness(t)
	b := newBetween(t, h)
	var tok api.EnrollmentToken
	h.admin("POST", "/api/v1/tokens", api.CreateTokenRequest{MaxUses: 1}, &tok)
	cfg := &Config{EnrollmentToken: tok.Token, StateDir: t.TempDir(), Name: "kiosk"}
	mk := func() *Agent {
		a := newTestAgent(t, h, cfg)
		a.client.base = b.URL
		return a
	}
	var tries atomic.Int32
	b.set(func(w http.ResponseWriter, r *http.Request, pass http.Handler) bool {
		return tries.Add(1) <= 1 && lose(w, r, pass)
	})
	if err := mk().Enroll(t.Context()); err != nil {
		t.Fatalf("enroll again after a lost reply: %v", err)
	}
	// The agent stops before saving what it got: the disk is full.
	id := mustLoad(t, cfg.StateDir).get().DeviceID
	h.admin("POST", "/api/v1/tokens", api.CreateTokenRequest{MaxUses: 1}, &tok)
	cfg = &Config{EnrollmentToken: tok.Token, StateDir: t.TempDir(), Name: "kiosk-2"}
	a := mk()
	a.state.writeFile = func(p string, b []byte) error {
		if bytes.Contains(b, []byte(`"dk_`)) {
			return errors.New("no space left on device")
		}
		return writeFileDurable(p, b)
	}
	if err := a.Enroll(t.Context()); err == nil {
		t.Fatal("enrolled without saving it")
	}
	a = mk()
	if err := a.Enroll(t.Context()); err != nil {
		t.Fatalf("enroll again after a crash: %v", err)
	}
	checkIn(t, a)
	if st := a.state.get(); st.EnrollAttempt != "" || st.DeviceID == id {
		t.Fatalf("state after enrolling: %+v", st)
	}
	var devs []api.Device
	h.admin("GET", "/api/v1/devices", nil, &devs)
	if len(devs) != 2 {
		t.Fatalf("%d devices for 2 real ones", len(devs))
	}
	// Someone else's enrollment still needs a token of its own.
	if err := newTestAgent(t, h, &Config{EnrollmentToken: tok.Token, StateDir: t.TempDir()}).Enroll(t.Context()); err == nil || !strings.Contains(err.Error(), "used up") {
		t.Fatalf("another device with the used token: %v", err)
	}
}

// Whatever answers in the server's place doesn't end an enrollment.
func TestEnrollmentThroughImpostors(t *testing.T) {
	h := newHarness(t)
	for name, f := range impostors {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newBetween(t, h)
			var n atomic.Int32
			b.set(func(w http.ResponseWriter, r *http.Request, pass http.Handler) bool {
				return n.Add(1) == 1 && f(w, r, pass)
			})
			a := newTestAgent(t, h, &Config{EnrollmentToken: h.token(), StateDir: t.TempDir()})
			a.client.base = b.URL
			if err := a.Enroll(t.Context()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// An update's outcome and an action's result are kept until the server
// itself has them (or itself refuses them for good).
func TestResultsSurviveImpostors(t *testing.T) {
	h := newHarness(t)
	b := newBetween(t, h)
	a := newTestAgent(t, h, &Config{EnrollmentToken: h.token(), StateDir: t.TempDir()})
	if err := a.Enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	a.client.base = b.URL
	answers := map[string]func(http.ResponseWriter, *http.Request, http.Handler) bool{
		// The server's own, but not about the report.
		"identity in question, 403": answer(403, "application/json", `{"error":"this device's identity is in question"}`),
		"not signed in, 401":        answer(401, "application/json", `{"error":"unauthorized"}`),
		"too many requests, 429":    answer(429, "application/json", `{"error":"slow down"}`),
		"in trouble, 500":           answer(500, "application/json", `{"error":"internal error"}`),
	}
	maps.Copy(answers, impostors)
	rep := api.UpdateReport{DeploymentID: "dep_1", ReleaseID: "rel_1", Status: api.UpdateSucceeded}
	for name, f := range answers {
		t.Run(name, func(t *testing.T) {
			b.set(f)
			a.state.update(func(s *State) { s.Outbox = nil })
			a.report(t.Context(), rep)
			if n := len(a.state.get().Outbox); n != 1 {
				t.Fatalf("%d reports kept after sending", n)
			}
			a.flushOutbox(t.Context())
			if n := len(a.state.get().Outbox); n != 1 {
				t.Fatalf("%d reports kept after sending again", n)
			}
			if a.sendActionResult(t.Context(), "act_1", api.ActionResult{Status: api.ActionSucceeded}) {
				t.Fatal("an action's result counts as delivered")
			}
		})
	}
	// The server knows neither: nobody to tell.
	b.set(nil)
	a.flushOutbox(t.Context())
	if n := len(a.state.get().Outbox); n != 0 {
		t.Fatalf("%d reports kept that the server refused", n)
	}
	if !a.sendActionResult(t.Context(), "act_1", api.ActionResult{Status: api.ActionSucceeded}) {
		t.Fatal("a result for an unknown action is sent forever")
	}
}

// updateRig is an enrolled agent behind a proxy, with an update waiting.
func updateRig(t *testing.T, size int) (*harness, *between, *Agent, *api.Deployment) {
	h := newHarness(t)
	b := newBetween(t, h)
	out := filepath.Join(t.TempDir(), "installed")
	a := newTestAgent(t, h, &Config{EnrollmentToken: h.token(), StateDir: t.TempDir(), DisableDelta: true, Packages: map[string]PackageConfig{
		"app": {InstallCommand: []string{"/bin/sh", "-c", `cp "$ARMADA_ARTIFACT" ` + out}}}})
	if err := a.Enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	a.client.base = b.URL
	return h, b, a, h.deploy(h.upload("app", "2.0", bytes.Repeat([]byte("0123456789abcdef"), size/16)))
}

func (h *harness) update(dep string) *api.DeviceUpdate {
	h.t.Helper()
	var det struct{ Updates []*api.DeviceUpdate }
	h.admin("GET", "/api/v1/deployments/"+dep, nil, &det)
	if len(det.Updates) != 1 {
		h.t.Fatalf("updates: %+v", det.Updates)
	}
	return det.Updates[0]
}

// A download that keeps breaking off goes on where it stopped, at later
// check-ins, and the update never counts as failed meanwhile.
func TestDownloadBreaksOff(t *testing.T) {
	h, b, a, dep := updateRig(t, 1<<20)
	var got atomic.Int64
	b.set(func(w http.ResponseWriter, r *http.Request, pass http.Handler) bool {
		if !strings.HasSuffix(r.URL.Path, "/artifact") {
			return false
		}
		rec := httptest.NewRecorder()
		pass.ServeHTTP(rec, r)
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		n := min(100_000, rec.Body.Len())
		got.Add(int64(n))
		w.Write(rec.Body.Bytes()[:n])
		if n < 100_000 {
			return true
		}
		panic(http.ErrAbortHandler)
	})
	for i := 1; ; i++ {
		checkIn(t, a)
		u := h.update(dep.ID)
		if u.Status == api.UpdateSucceeded {
			if i < 11 {
				t.Fatalf("done after %d check-ins; the download was to break off 10 times", i)
			}
			break
		}
		if u.Status != api.UpdateDownloading || !strings.Contains(u.Message, "interrupted at") {
			t.Fatalf("check-in %d: %s %q", i, u.Status, u.Message)
		}
		if i > 15 {
			t.Fatal("no end to it")
		}
	}
	if got.Load() != 1<<20 {
		t.Fatalf("sent %d bytes for a file of %d", got.Load(), 1<<20)
	}
}

// A download that never gets anywhere does fail in the end, saying so.
func TestDownloadGetsNowhere(t *testing.T) {
	for name, f := range impostors {
		t.Run(name, func(t *testing.T) {
			h, b, a, dep := updateRig(t, 1<<16)
			b.set(func(w http.ResponseWriter, r *http.Request, pass http.Handler) bool {
				return strings.HasSuffix(r.URL.Path, "/artifact") && f(w, r, pass)
			})
			for i := 1; i < maxDownloadTries; i++ {
				checkIn(t, a)
				if u := h.update(dep.ID); u.Status != api.UpdateDownloading {
					t.Fatalf("try %d: %s %q", i, u.Status, u.Message)
				}
			}
			checkIn(t, a)
			if u := h.update(dep.ID); u.Status != api.UpdateFailed || !strings.Contains(u.Message, "10 tries in a row") {
				t.Fatalf("%s %q", u.Status, u.Message)
			}
		})
	}
}

// A file that is complete and wrong is fetched afresh once, not ten times.
func TestDownloadWrongFile(t *testing.T) {
	h, b, a, dep := updateRig(t, 1<<16)
	var n atomic.Int32
	b.set(func(w http.ResponseWriter, r *http.Request, _ http.Handler) bool {
		if !strings.HasSuffix(r.URL.Path, "/artifact") {
			return false
		}
		n.Add(1)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(make([]byte, 1<<16))
		return true
	})
	checkIn(t, a)
	if u := h.update(dep.ID); u.Status != api.UpdateDownloading {
		t.Fatalf("%s %q", u.Status, u.Message)
	}
	checkIn(t, a)
	if u := h.update(dep.ID); u.Status != api.UpdateFailed || !strings.Contains(u.Message, "mismatch") || n.Load() != 2 {
		t.Fatalf("%s %q after %d downloads", u.Status, u.Message, n.Load())
	}
}

// Stopping the agent in the middle of a download or an install isn't a
// failure of the release: the next run finishes the update.
func TestAgentStoppedDuringUpdate(t *testing.T) {
	t.Run("download", func(t *testing.T) {
		h, b, a, dep := updateRig(t, 1<<16)
		ctx, stop := context.WithCancel(t.Context())
		b.set(func(w http.ResponseWriter, r *http.Request, _ http.Handler) bool {
			if !strings.HasSuffix(r.URL.Path, "/artifact") {
				return false
			}
			stop()
			<-r.Context().Done()
			return true
		})
		a.CheckIn(ctx)
		a.Wait()
		b.set(nil)
		if q := a.state.get().Outbox; len(q) != 0 {
			t.Fatalf("queued %+v", q)
		}
		checkIn(t, a)
		if u := h.update(dep.ID); u.Status != api.UpdateSucceeded {
			t.Fatalf("%s %q", u.Status, u.Message)
		}
	})
	t.Run("install", func(t *testing.T) {
		h, _, a, dep := updateRig(t, 1<<16)
		dir := t.TempDir()
		sh := func(c string) []string { return []string{"/bin/sh", "-c", "cd " + dir + "; " + c} }
		os.WriteFile(filepath.Join(dir, "version"), []byte("1.0"), 0o600)
		os.WriteFile(filepath.Join(dir, "block"), nil, 0o600)
		a.cfg.Packages["app"] = PackageConfig{
			VersionCommand:  sh("cat version"),
			InstallCommand:  sh("printf half > version; touch started; [ ! -e block ] || exec sleep 20; printf 2.0 > version"),
			RollbackCommand: sh(`printf %s "$ARMADA_PREVIOUS_VERSION" > version`),
		}
		ctx, stop := context.WithCancel(t.Context())
		a.CheckIn(ctx)
		for range 1000 {
			if _, err := os.Stat(filepath.Join(dir, "started")); err == nil {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		stop()
		a.Wait()
		if v := readFile(t, filepath.Join(dir, "version")); v != "1.0" {
			t.Fatalf("left with %q", v)
		}
		if q := a.state.get().Outbox; len(q) != 0 {
			t.Fatalf("queued %+v", q)
		}
		os.Remove(filepath.Join(dir, "block"))
		checkIn(t, a)
		if u := h.update(dep.ID); u.Status != api.UpdateSucceeded || readFile(t, filepath.Join(dir, "version")) != "2.0" {
			t.Fatalf("%s %q", u.Status, u.Message)
		}
	})
}

// Without a supervisor the agent replaces its own binary. Wherever that is
// cut short, there is an agent that starts, and the outcome is reported.
func TestSelfUpdateSwapFailpoints(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("needs /bin/sh")
	}
	defer func(v string) { Version = v }(Version)
	oldBin, newBin := "#!/bin/sh\necho armada-agent 1.0.0", "#!/bin/sh\necho armada-agent 9.9.9"
	rig := func(t *testing.T) (*Agent, string, string) {
		Version = "1.0.0"
		dir := t.TempDir()
		exe, dl := filepath.Join(dir, "armada-agent"), filepath.Join(dir, "download")
		os.WriteFile(exe, []byte(oldBin), 0o755)
		os.WriteFile(dl, []byte(newBin), 0o755)
		a, err := New(&Config{ServerURL: "http://127.0.0.1:1", StateDir: filepath.Join(dir, "state")}, quietLog())
		if err != nil {
			t.Fatal(err)
		}
		a.ExePath = exe
		return a, exe, dl
	}
	for point, runs := range map[string]string{"selfupdate-swap": oldBin, "selfupdate-swapped": newBin} {
		t.Run(point+"/crash", func(t *testing.T) {
			a, exe, dl := rig(t)
			injectFault(t, point, nil)
			if !crashed(func() { a.selfUpdate(t.Context(), apiUpdate("9.9.9"), dl) }) {
				t.Fatal("did not reach the failpoint")
			}
			clearFaults()
			if got := readFile(t, exe); got != runs {
				t.Fatalf("the agent that starts next is %q", got)
			}
			if runs == newBin {
				Version = "9.9.9"
			}
			// It never manages a check-in, start after start.
			for range maxSelfUpdateStarts + 1 {
				a2, err := New(a.cfg, quietLog())
				if err != nil {
					t.Fatal(err)
				}
				a2.ExePath, a2.Reexec = exe, func(string) error { return nil }
				if err := a2.checkSelfUpdateOnStart(); err != nil {
					t.Fatal(err)
				}
			}
			if got := readFile(t, exe); got != oldBin {
				t.Fatalf("left with %q", got)
			}
			st := mustLoad(t, a.cfg.StateDir).get()
			if st.SelfUpdate != nil || len(st.Outbox) != 1 || st.Outbox[0].Status != api.UpdateRolledBack {
				t.Fatalf("state %+v", st)
			}
		})
		t.Run(point+"/error", func(t *testing.T) {
			a, exe, dl := rig(t)
			injectFault(t, point, errors.New("injected"))
			if err := a.selfUpdate(t.Context(), apiUpdate("9.9.9"), dl); err == nil {
				t.Fatal("no error")
			}
			if got := readFile(t, exe); got != oldBin || a.state.get().SelfUpdate != nil {
				t.Fatalf("left with %q, %+v", got, a.state.get().SelfUpdate)
			}
		})
	}
}
