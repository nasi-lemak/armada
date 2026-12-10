package server

import (
	"io/fs"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/web"
)

// Runbooks: what to do about each kind of alert, by support tier. They
// ship inside the server (web/runbooks), so the dashboard can show them on
// sites without internet access, and notifications link to them.

type runbook struct {
	Name     string `json:"name"` // the alert condition
	Title    string `json:"title"`
	Markdown string `json:"markdown,omitempty"`
}

func readRunbook(name string) (*runbook, bool) {
	if name == "" || strings.ContainsAny(name, "/\\.") {
		return nil, false
	}
	b, err := fs.ReadFile(web.Runbooks, "runbooks/"+name+".md")
	if err != nil {
		return nil, false
	}
	md := string(b)
	title, _, _ := strings.Cut(md, "\n")
	return &runbook{Name: name, Title: strings.TrimSpace(strings.TrimPrefix(title, "# ")), Markdown: md}, true
}

func hasRunbook(condition string) bool {
	_, ok := readRunbook(condition)
	return ok
}

func (s *Server) handleListRunbooks(w http.ResponseWriter, r *http.Request) {
	files, _ := fs.Glob(web.Runbooks, "runbooks/*.md")
	out := []runbook{}
	for _, f := range files {
		if rb, ok := readRunbook(strings.TrimSuffix(path.Base(f), ".md")); ok {
			out = append(out, runbook{Name: rb.Name, Title: rb.Title})
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleGetRunbook(w http.ResponseWriter, r *http.Request) {
	rb, ok := readRunbook(r.PathValue("name"))
	if !ok {
		writeError(w, http.StatusNotFound, "no runbook by that name")
		return
	}
	writeJSON(w, http.StatusOK, rb)
}

// runbookURL is where to read about an alert from this rule: the rule's
// own runbook (your wiki), or the built-in one in this dashboard. base is
// the server's public URL; without it, built-in links are relative.
func runbookURL(r *api.AlertRule, base string) string {
	if r != nil && r.RunbookURL != "" {
		return r.RunbookURL
	}
	if r == nil || !hasRunbook(r.Condition) {
		return ""
	}
	return strings.TrimRight(base, "/") + "/#/runbooks/" + r.Condition
}

func validRunbookURL(u string) bool {
	if u == "" {
		return true
	}
	p, err := url.Parse(u)
	return err == nil && len(u) <= 500 && (p.Scheme == "https" || p.Scheme == "http") && p.Host != ""
}
