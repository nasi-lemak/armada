package attestation_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/nasi-lemak/armada/internal/attestation"
)

// TestRevocationListIsBounded: a server that never stops sending can't make
// the fetch read (and hold) an unbounded amount.
func TestRevocationListIsBounded(t *testing.T) {
	var sent atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"entries":{"`)
		chunk := strings.Repeat("a", 1<<16)
		for sent.Load() < 256<<20 {
			n, err := io.WriteString(w, chunk)
			sent.Add(int64(n))
			if err != nil {
				return
			}
		}
	}))
	defer srv.Close()
	var l attestation.RevocationList
	err := l.Fetch(context.Background(), srv.Client(), srv.URL)
	if err == nil || !strings.Contains(err.Error(), "larger than 32 MB") {
		t.Fatalf("endless revocation list: %v", err)
	}
	if n := sent.Load(); n >= 256<<20 {
		t.Errorf("the client read all %d bytes", n)
	}
}
