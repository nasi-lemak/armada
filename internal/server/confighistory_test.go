package server

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/nasi-lemak/armada/internal/api"
)

func TestUnifiedDiff(t *testing.T) {
	a := strings.Split("a\nb\nc\nd\ne\nf\ng\nh\ni\nj", "\n")
	b := strings.Split("a\nb\nC\nd\ne\nf\ng\nh\ni\nj\nk", "\n")
	got := unifiedDiff("old", "new", a, b, 1)
	want := "--- old\n+++ new\n@@ -2,3 +2,3 @@\n b\n-c\n+C\n d\n@@ -10 +10,2 @@\n j\n+k\n"
	if got != want {
		t.Errorf("diff:\n%s\nwant:\n%s", got, want)
	}
	if d := unifiedDiff("x", "y", a, a, 3); d != "" {
		t.Errorf("same text: %q", d)
	}
	if d := unifiedDiff("x", "y", nil, []string{"one"}, 3); d != "--- x\n+++ y\n@@ -0,0 +1 @@\n+one\n" {
		t.Errorf("from nothing: %q", d)
	}
	// Too big to compare line by line: the changed middle is replaced whole.
	big := make([]string, 3000)
	for i := range big {
		big[i] = strings.Repeat("x", i%7)
	}
	other := append([]string{"first"}, big[1:2999]...)
	other = append(other, "last")
	if d := unifiedDiff("x", "y", big, other, 0); !strings.Contains(d, "+first") || !strings.Contains(d, "+last") {
		t.Errorf("big diff: %.200s", d)
	}
}

func TestConfigProfileHistory(t *testing.T) {
	s, ts := setup(t)
	ctx := t.Context()
	p := api.ConfigProfile{Name: "kiosk", Kind: api.ConfigFiles, Target: "kiosk", Enabled: true,
		Files: []api.ConfigFile{{Name: "kiosk.conf", Content: "url = https://shop.example\ntimeout = 30\n"}}}
	call(t, ts, admin, "POST", "/api/v1/config-profiles", p, &p)
	p.Files[0].Content = "url = https://shop.example\ntimeout = 60\n"
	p.Priority = 5
	call(t, ts, admin, "PUT", "/api/v1/config-profiles/"+p.ID, p, nil)

	var vs []api.ConfigProfileVersion
	call(t, ts, admin, "GET", "/api/v1/config-profiles/"+p.ID+"/versions", nil, &vs)
	if len(vs) != 2 || vs[0].Version != 2 || vs[0].Note != "priority 0 → 5; kiosk.conf changed" || vs[1].Note != "created" || vs[0].SavedBy == "" || vs[0].Profile != nil {
		t.Fatalf("versions: %+v", vs)
	}
	var d api.ConfigProfileDiff
	call(t, ts, admin, "GET", "/api/v1/config-profiles/"+p.ID+"/versions/2/diff", nil, &d)
	if d.From != 1 || !strings.Contains(d.Diff, "-timeout = 30\n+timeout = 60\n") || !strings.Contains(d.Diff, "-priority: 0\n+priority: 5\n") {
		t.Fatalf("diff:\n%s", d.Diff)
	}

	// Restore version 1: saved as version 3.
	var restored api.ConfigProfile
	if code := call(t, ts, admin, "POST", "/api/v1/config-profiles/"+p.ID+"/versions/1/restore", nil, &restored); code != 200 || restored.Priority != 0 ||
		!strings.Contains(restored.Files[0].Content, "timeout = 30") {
		t.Fatalf("restore: %d %+v", code, restored)
	}
	call(t, ts, admin, "GET", "/api/v1/config-profiles/"+p.ID+"/versions", nil, &vs)
	if len(vs) != 3 || vs[0].Note != "restored version 1" {
		t.Fatalf("after restore: %+v", vs)
	}

	// A deleted profile can be brought back from its history.
	call(t, ts, admin, "DELETE", "/api/v1/config-profiles/"+p.ID, nil, nil)
	if code := call(t, ts, admin, "POST", "/api/v1/config-profiles/"+p.ID+"/versions/4/restore", nil, &restored); code != 200 || restored.ID != p.ID {
		t.Fatalf("undelete: %d %+v", code, restored)
	}
	if _, err := s.store.GetConfigProfile(ctx, p.ID); err != nil {
		t.Fatal("not brought back")
	}
	call(t, ts, admin, "GET", "/api/v1/config-profiles/"+p.ID+"/versions", nil, &vs)
	if vs[0].Note != "restored version 4 (the profile had been deleted)" || vs[1].Note != "deleted" {
		t.Errorf("after undelete: %+v", vs[:2])
	}
	if code := call(t, ts, admin, "GET", "/api/v1/config-profiles/"+p.ID+"/versions/99", nil, nil); code != 404 {
		t.Errorf("missing version: %d", code)
	}

	// A profile from before history was kept: its old state is kept first.
	old := &api.ConfigProfile{ID: "cfg_old", Name: "old", Kind: api.ConfigAgent, Enabled: true, Agent: &api.AgentSettings{AutoUpdate: new(bool)}}
	s.store.UpsertConfigProfile(ctx, old)
	old.Enabled = false
	call(t, ts, admin, "PUT", "/api/v1/config-profiles/cfg_old", old, nil)
	call(t, ts, admin, "GET", "/api/v1/config-profiles/cfg_old/versions", nil, &vs)
	if len(vs) != 2 || vs[1].Note != "as it was before history was kept" || vs[0].Note != "disabled" {
		t.Errorf("pre-history profile: %+v", vs)
	}
}

// The diff always rebuilds both texts.
func TestDiffLinesRebuilds(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	words := []string{"a", "b", "c", "d", ""}
	text := func() []string {
		out := make([]string, r.IntN(30))
		for i := range out {
			out[i] = words[r.IntN(len(words))]
		}
		return out
	}
	for range 500 {
		a, b := text(), text()
		var ra, rb []string
		for _, o := range diffLines(a, b) {
			if o.kind != '+' {
				ra = append(ra, o.text)
			}
			if o.kind != '-' {
				rb = append(rb, o.text)
			}
		}
		if !slices.Equal(ra, a) || !slices.Equal(rb, b) {
			t.Fatalf("a=%q b=%q gave %q %q", a, b, ra, rb)
		}
	}
}
