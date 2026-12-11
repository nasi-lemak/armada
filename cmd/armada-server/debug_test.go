package main

import (
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
)

func TestDebugListenerLoopbackOnly(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, bad := range []string{":6060", "0.0.0.0:6060", "192.0.2.1:6060", "example.com:6060", "nonsense"} {
		if _, err := startDebug(bad, log); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
	addr, err := startDebug("127.0.0.1:0", log)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get("http://" + addr.String() + "/debug/pprof/mutex?debug=1")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(b), "mutex") {
		t.Fatalf("profile: %d %.200s", resp.StatusCode, b)
	}
}
