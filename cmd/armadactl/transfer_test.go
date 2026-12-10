package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nasi-lemak/armada/internal/api"
)

// TestDevicesTransfer checks what armadactl sends and prints for a
// transfer. The server's side (who may, what is cancelled and hidden) is
// tested in internal/server.
func TestDevicesTransfer(t *testing.T) {
	var got []api.TransferRequest
	var paths []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req api.TransferRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("body: %v", err)
		}
		got = append(got, req)
		paths = append(paths, r.Method+" "+r.URL.Path)
		n := 0
		if req.Customer != "" {
			n = 2
		}
		_ = json.NewEncoder(w).Encode(api.TransferResult{Device: &api.Device{ID: "dev_1", Name: "till-7"}, CancelledActions: n})
	}))
	defer ts.Close()
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		c := &cli{server: ts.URL, token: "t", out: &out}
		err := c.run(append([]string{"devices", "transfer"}, args...))
		return out.String(), err
	}

	for _, bad := range [][]string{
		{"dev_1", "--reason", "sold"},                                       // no destination
		{"dev_1", "--customer", "globex", "--no-customer", "--reason", "x"}, // both
		{"dev_1", "--customer", "globex"},                                   // no reason
		{"--customer", "globex", "--reason", "sold"},                        // no device
	} {
		if _, err := run(bad...); err == nil {
			t.Errorf("%v: no error", bad)
		}
	}
	if len(got) != 0 {
		t.Fatalf("invalid commands reached the server: %v", got)
	}

	out, err := run("dev_1", "--customer", "globex", "--reason", "sold to Globex")
	if err != nil {
		t.Fatal(err)
	}
	if want := "till-7 (dev_1) now belongs to customer globex (2 waiting actions cancelled)\n"; out != want {
		t.Errorf("output %q, want %q", out, want)
	}
	out, err = run("dev_1", "--no-customer", "--reason", "back to stock")
	if err != nil {
		t.Fatal(err)
	}
	if want := "till-7 (dev_1) no longer belongs to a customer\n"; out != want {
		t.Errorf("output %q, want %q", out, want)
	}
	if len(got) != 2 || got[0] != (api.TransferRequest{Customer: "globex", Reason: "sold to Globex"}) || got[1] != (api.TransferRequest{Reason: "back to stock"}) {
		t.Errorf("requests %+v", got)
	}
	for _, p := range paths {
		if !strings.HasPrefix(p, "POST /api/v1/devices/dev_1/transfer") {
			t.Errorf("request to %s", p)
		}
	}
}
