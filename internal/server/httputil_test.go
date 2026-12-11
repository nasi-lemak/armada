package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A request whose client went away is not an internal error: no ERROR line
// (operators alert on those), and not a 500.
func TestInternalErrorCancelledRequest(t *testing.T) {
	var logs bytes.Buffer
	s := &Server{log: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	for _, c := range []struct {
		err   error
		code  int
		level string
	}{
		{fmt.Errorf("listing devices: %w", context.Canceled), http.StatusServiceUnavailable, "level=DEBUG"},
		{context.DeadlineExceeded, http.StatusInternalServerError, "level=ERROR"},
		{errors.New("disk I/O error"), http.StatusInternalServerError, "level=ERROR"},
	} {
		logs.Reset()
		w := httptest.NewRecorder()
		s.internalError(w, c.err)
		if w.Code != c.code || !strings.Contains(logs.String(), c.level) {
			t.Errorf("%v: %d, logged %q; want %d at %s", c.err, w.Code, logs.String(), c.code, c.level)
		}
	}
}
