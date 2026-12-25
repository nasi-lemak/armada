package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestNoRedirectOffTLS: a redirect from HTTPS to plain HTTP isn't followed,
// so the token isn't sent in the clear.
func TestNoRedirectOffTLS(t *testing.T) {
	var leaked []string
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked = append(leaked, r.Header.Get("Authorization"))
		w.Write([]byte(`{}`))
	}))
	defer plain.Close()
	tlsSrv := httptest.NewTLSServer(http.RedirectHandler(plain.URL+"/api/v1/status", http.StatusFound))
	defer tlsSrv.Close()
	saved := httpClient.Transport
	httpClient.Transport = tlsSrv.Client().Transport
	defer func() { httpClient.Transport = saved }()
	c := &cli{server: tlsSrv.URL, token: "secret-token", out: io.Discard}
	err := c.run([]string{"status"})
	if err == nil || !strings.Contains(err.Error(), "gives up TLS") {
		t.Errorf("redirect off TLS: %v", err)
	}
	if len(leaked) != 0 {
		t.Errorf("the token reached the plain-HTTP server: %q", leaked)
	}
}
