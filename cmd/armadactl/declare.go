package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
)

// Declarative configuration: a JSON file holds alert rules, channels,
// device groups and other settings; plan compares it with the server and
// apply makes the server match, through the same API as everything else.
// See docs/declarative.md.

// declKind is one section of the file: an API collection whose objects are
// matched by name.
type declKind struct {
	key  string // the file's section, e.g. "alert_rules"
	path string // the API collection, e.g. "/api/v1/alert-rules"
	what string // for messages, e.g. "alert rule"
	// noUpdate: the API has no update, so a change removes the object and
	// adds it again.
	noUpdate bool
	// immutable fields can't change in place: a difference makes a replace.
	immutable []string
	// server fields are the server's own (counters, status), never compared
	// or exported, besides commonServerFields.
	server []string
	// secrets are paths ("webhook.secret") the server never returns: they
	// are left out of comparisons.
	secrets []string
	// refs converts the names this kind refers to ↔ IDs, through conv.
	refs func(o map[string]any, conv func(kind, v string) string)
}

var commonServerFields = []string{"id", "created_at", "updated_at", "created_by"}

// groupRef converts a selector's device group.
func groupRef(o map[string]any, conv func(kind, v string) string) {
	if sel, ok := o["selector"].(map[string]any); ok {
		if g, ok := sel["group"].(string); ok && g != "" {
			sel["group"] = conv("groups", g)
		}
	}
}

// convList converts a list of names or IDs in place.
func convList(v any, kind string, conv func(kind, v string) string) {
	list, ok := v.([]any)
	if !ok {
		return
	}
	for i, x := range list {
		if s, ok := x.(string); ok && s != "" {
			list[i] = conv(kind, s)
		}
	}
}

// declKinds in the order apply creates them: what others refer to first.
var declKinds = []declKind{
	{key: "groups", path: "/api/v1/groups", what: "device group", server: []string{"devices"}},
	{key: "channels", path: "/api/v1/channels", what: "channel", immutable: []string{"client_scope"},
		server:  []string{"on_call_now", "quiet_now"},
		secrets: []string{"webhook.secret", "webhook.headers", "slack.webhook_url", "email.password"},
		refs: func(o map[string]any, conv func(kind, v string) string) {
			if r, ok := o["rotation"].(map[string]any); ok {
				convList(r["members"], "channels", conv)
			}
		}},
	{key: "monitors", path: "/api/v1/monitors", what: "monitor", refs: groupRef},
	{key: "config_profiles", path: "/api/v1/config-profiles", what: "configuration profile", server: []string{"compliance"}, refs: groupRef},
	{key: "cert_policies", path: "/api/v1/cert-policies", what: "certificate policy", server: []string{"last_run_at"}, refs: groupRef},
	{key: "self_healing", path: "/api/v1/self-healing", what: "self-healing rule", refs: groupRef},
	{key: "scheduled_actions", path: "/api/v1/scheduled-actions", what: "scheduled action", server: []string{"next_run_at", "last_run", "matches"}, refs: groupRef},
	{key: "service_plans", path: "/api/v1/service-plans", what: "service plan", immutable: []string{"client_scope"}, server: []string{"counts"}, refs: groupRef},
	{key: "alert_rules", path: "/api/v1/alert-rules", what: "alert rule", refs: func(o map[string]any, conv func(kind, v string) string) {
		groupRef(o, conv)
		convList(o["channels"], "channels", conv)
		if steps, ok := o["escalation"].([]any); ok {
			for _, s := range steps {
				if step, ok := s.(map[string]any); ok {
					convList(step["channels"], "channels", conv)
				}
			}
		}
	}},
	{key: "event_hooks", path: "/api/v1/event-hooks", what: "event webhook",
		server: []string{"secret", "has_secret", "rotate_secret", "last_delivery", "failures", "disabled_reason"}},
	{key: "artifact_caches", path: "/api/v1/artifact-caches", what: "site cache", noUpdate: true,
		server: []string{"device_name", "report", "report_at", "devices", "online"}},
}

// redactedMark is how the server shows a secret it won't return.
const redactedMark = "********"

// errChanges is plan --detailed-exitcode's "the server differs" (exit 2).
var errChanges = errors.New("the server differs from the file")

// declFile is a parsed file: section → objects.
type declFile map[string][]map[string]any

func readDeclFile(path string) (declFile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var raw map[string]any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%s: more than one JSON value", path)
	}
	var missing []string
	raw = expandEnv(raw, &missing).(map[string]any)
	if len(missing) > 0 {
		return nil, fmt.Errorf("%s uses environment variables that aren't set: %s", path, strings.Join(dedupe(missing), ", "))
	}
	f := declFile{}
	for key, v := range raw {
		if key == "$schema" || key == "version" {
			continue
		}
		var k *declKind
		for i := range declKinds {
			if declKinds[i].key == key {
				k = &declKinds[i]
			}
		}
		if k == nil {
			return nil, fmt.Errorf("%s: unknown section %q (sections: %s)", path, key, strings.Join(declKeys(), ", "))
		}
		list, ok := v.([]any)
		if !ok && v != nil {
			return nil, fmt.Errorf("%s: %s must be a list", path, key)
		}
		seen := map[string]bool{}
		objs := []map[string]any{}
		for i, x := range list {
			o, ok := x.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("%s: %s[%d] must be an object", path, key, i)
			}
			name, _ := o["name"].(string)
			if strings.TrimSpace(name) == "" {
				return nil, fmt.Errorf("%s: %s[%d] has no name", path, key, i)
			}
			if _, ok := o["id"]; ok {
				return nil, fmt.Errorf("%s: %s %q has an id: objects are matched by name, leave id out", path, k.what, name)
			}
			if seen[name] {
				return nil, fmt.Errorf("%s: two %ss named %q", path, k.what, name)
			}
			seen[name] = true
			objs = append(objs, o)
		}
		f[key] = objs
	}
	return f, nil
}

func declKeys() []string {
	var keys []string
	for _, k := range declKinds {
		keys = append(keys, k.key)
	}
	return keys
}

func dedupe(xs []string) []string {
	sort.Strings(xs)
	out := xs[:0]
	for i, x := range xs {
		if i == 0 || x != xs[i-1] {
			out = append(out, x)
		}
	}
	return out
}

var envRef = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// expandEnv replaces ${VAR} in every string with the environment variable,
// noting the ones that aren't set.
func expandEnv(v any, missing *[]string) any {
	switch t := v.(type) {
	case string:
		return envRef.ReplaceAllStringFunc(t, func(m string) string {
			name := m[2 : len(m)-1]
			val, ok := os.LookupEnv(name)
			if !ok {
				*missing = append(*missing, name)
			}
			return val
		})
	case map[string]any:
		for k, x := range t {
			t[k] = expandEnv(x, missing)
		}
	case []any:
		for i, x := range t {
			t[i] = expandEnv(x, missing)
		}
	}
	return v
}

// normalize is a deep copy in the form a file decodes to (numbers as
// json.Number), so the server's objects and the file's compare alike.
func normalize(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		return v
	}
	var out any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if dec.Decode(&out) != nil {
		return v
	}
	return out
}

// covers reports whether current has everything desired gives: maps may
// have more keys (server defaults, fields set elsewhere), lists must match
// item by item, and a value the file gives as empty matches one the server
// leaves out.
func covers(desired, current any) bool {
	switch d := desired.(type) {
	case map[string]any:
		c, ok := current.(map[string]any)
		if !ok {
			return len(d) == 0 && current == nil
		}
		for k, dv := range d {
			if !covers(dv, c[k]) {
				return false
			}
		}
		return true
	case []any:
		c, ok := current.([]any)
		if !ok {
			return len(d) == 0 && current == nil
		}
		if len(c) != len(d) {
			return false
		}
		for i := range d {
			if !covers(d[i], c[i]) {
				return false
			}
		}
		return true
	case json.Number:
		df, e1 := d.Float64()
		if current == nil {
			return e1 == nil && df == 0
		}
		c, ok := current.(json.Number)
		if !ok {
			return false
		}
		cf, e2 := c.Float64()
		return e1 == nil && e2 == nil && df == cf
	case string:
		c, ok := current.(string)
		return (ok && c == d) || (!ok && d == "" && current == nil)
	case bool:
		c, ok := current.(bool)
		return (ok && c == d) || (!ok && !d && current == nil)
	case nil:
		return isZero(current)
	}
	return false
}

func isZero(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return t == ""
	case bool:
		return !t
	case json.Number:
		f, err := t.Float64()
		return err == nil && f == 0
	case map[string]any:
		return len(t) == 0
	case []any:
		return len(t) == 0
	}
	return false
}

// withoutPaths is a copy of o without the dotted paths.
func withoutPaths(o map[string]any, paths []string) map[string]any {
	out := normalize(o).(map[string]any)
	for _, p := range paths {
		removePath(out, strings.Split(p, "."))
	}
	return out
}

func removePath(m map[string]any, path []string) {
	if len(path) == 1 {
		delete(m, path[0])
		return
	}
	if sub, ok := m[path[0]].(map[string]any); ok {
		removePath(sub, path[1:])
	}
}

// declChange is one step of a plan.
type declChange struct {
	kind   *declKind
	op     string // create, update, replace, delete
	name   string
	id     string
	fields []string // what differs (update, replace)
	body   map[string]any
}

type declPlan struct {
	changes   []declChange
	unchanged map[string]int
}

// declState is what the server has, by kind and name, and the name ↔ ID
// maps references go through.
type declState struct {
	objects map[string]map[string]map[string]any // kind → name → object
	ids     map[string]map[string]string         // kind → name → id
	names   map[string]map[string]string         // kind → id → name
	// Names the server has twice, in kinds read only for references: a
	// reference to one can't be resolved.
	ambiguous map[string]map[string]bool
}

func (c *cli) declState(kinds []string) (*declState, error) {
	st := &declState{objects: map[string]map[string]map[string]any{}, ids: map[string]map[string]string{}, names: map[string]map[string]string{}, ambiguous: map[string]map[string]bool{}}
	for _, k := range declKinds {
		// References need groups and channels even when they aren't declared.
		if !containsKey(kinds, k.key) && k.key != "groups" && k.key != "channels" {
			continue
		}
		var list []map[string]any
		if err := c.do("GET", k.path, nil, &list); err != nil {
			return nil, fmt.Errorf("reading %ss: %w", k.what, err)
		}
		st.objects[k.key], st.ids[k.key], st.names[k.key], st.ambiguous[k.key] = map[string]map[string]any{}, map[string]string{}, map[string]string{}, map[string]bool{}
		for _, o := range list {
			name, _ := o["name"].(string)
			id, _ := o["id"].(string)
			if _, dup := st.objects[k.key][name]; dup {
				if containsKey(kinds, k.key) {
					return nil, fmt.Errorf("the server has two %ss named %q; rename one before managing %s from a file", k.what, name, k.key)
				}
				st.ambiguous[k.key][name] = true
			}
			st.objects[k.key][name], st.ids[k.key][name], st.names[k.key][id] = o, id, name
		}
	}
	return st, nil
}

func containsKey(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// toIDs resolves names in o to the server's IDs. A name with no object yet
// (created earlier in the same apply, or not at all in a plan) becomes
// "(new NAME)", which never matches.
func (st *declState) toIDs(k *declKind, o map[string]any) map[string]any {
	o = normalize(o).(map[string]any)
	if k.refs != nil {
		k.refs(o, func(kind, v string) string {
			if st.ambiguous[kind][v] {
				return "(two named " + v + ")"
			}
			if id, ok := st.ids[kind][v]; ok {
				return id
			}
			if _, isID := st.names[kind][v]; isID {
				return v // already an ID
			}
			return "(new " + v + ")"
		})
	}
	return o
}

// plan compares the file with the server.
func (st *declState) plan(f declFile, prune bool) *declPlan {
	p := &declPlan{unchanged: map[string]int{}}
	for i := range declKinds {
		k := &declKinds[i]
		want, ok := f[k.key]
		if !ok {
			continue
		}
		have := st.objects[k.key]
		wanted := map[string]bool{}
		for _, o := range want {
			name := o["name"].(string)
			wanted[name] = true
			desired := st.toIDs(k, o)
			cur, exists := have[name]
			if !exists {
				p.changes = append(p.changes, declChange{kind: k, op: "create", name: name, body: desired})
				continue
			}
			var diff []string
			cmpDesired := withoutPaths(desired, append(append([]string{}, k.server...), commonServerFields...))
			cmpCurrent := normalize(cur).(map[string]any)
			keys := make([]string, 0, len(cmpDesired))
			for key := range cmpDesired {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				if !covers(withoutSecrets(k, key, cmpDesired[key]), withoutSecrets(k, key, cmpCurrent[key])) {
					diff = append(diff, key)
				}
			}
			if len(diff) == 0 {
				p.unchanged[k.key]++
				continue
			}
			op := "update"
			if k.noUpdate {
				op = "replace"
			}
			for _, f := range diff {
				if containsKey(k.immutable, f) {
					op = "replace"
				}
			}
			p.changes = append(p.changes, declChange{kind: k, op: op, name: name, id: st.ids[k.key][name], fields: diff, body: mergeForUpdate(cur, desired, k)})
		}
		if prune {
			var gone []string
			for name := range have {
				if !wanted[name] {
					gone = append(gone, name)
				}
			}
			sort.Strings(gone)
			for _, name := range gone {
				p.changes = append(p.changes, declChange{kind: k, op: "delete", name: name, id: st.ids[k.key][name]})
			}
		}
	}
	return p
}

// withoutSecrets drops a kind's secret paths under one top-level field, for
// comparing.
func withoutSecrets(k *declKind, key string, v any) any {
	m, ok := v.(map[string]any)
	if !ok {
		return v
	}
	var sub []string
	for _, s := range k.secrets {
		if first, rest, ok := strings.Cut(s, "."); ok && first == key {
			sub = append(sub, rest)
		}
	}
	if len(sub) == 0 {
		return v
	}
	return withoutPaths(m, sub)
}

// mergeForUpdate is what an update sends: the server's object with the
// file's fields over it (a field left out of the file keeps its value).
func mergeForUpdate(cur, desired map[string]any, k *declKind) map[string]any {
	out := normalize(cur).(map[string]any)
	for _, f := range append(append([]string{}, k.server...), commonServerFields...) {
		delete(out, f)
	}
	for key, v := range desired {
		out[key] = v
	}
	return out
}

func (p *declPlan) counts() (create, update, del int) {
	for _, ch := range p.changes {
		switch ch.op {
		case "create":
			create++
		case "update", "replace":
			update++
		case "delete":
			del++
		}
	}
	return
}

func (c *cli) printPlan(p *declPlan) {
	for _, ch := range p.changes {
		switch ch.op {
		case "create":
			fmt.Fprintf(c.out, "+ create %s %q\n", ch.kind.what, ch.name)
		case "update":
			fmt.Fprintf(c.out, "~ update %s %q: %s\n", ch.kind.what, ch.name, strings.Join(ch.fields, ", "))
		case "replace":
			fmt.Fprintf(c.out, "± replace %s %q (removed and added again: %s)\n", ch.kind.what, ch.name, replaceWhy(ch))
		case "delete":
			fmt.Fprintf(c.out, "- delete %s %q\n", ch.kind.what, ch.name)
		}
	}
	same := 0
	for _, n := range p.unchanged {
		same += n
	}
	if same > 0 {
		fmt.Fprintf(c.out, "= %d unchanged\n", same)
	}
	if len(p.changes) == 0 {
		fmt.Fprintln(c.out, "No changes: the server matches the file.")
		return
	}
	a, b, d := p.counts()
	fmt.Fprintf(c.out, "Plan: %d to create, %d to change, %d to delete.\n", a, b, d)
}

func replaceWhy(ch declChange) string {
	if ch.kind.noUpdate {
		return ch.kind.what + "s can't be changed in place; " + strings.Join(ch.fields, ", ") + " changed"
	}
	return strings.Join(ch.fields, ", ") + " can't be changed in place"
}

// declare runs plan or apply.
func (c *cli) declare(cmd string, args []string) error {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	file := fs.String("f", "", "")
	prune := fs.Bool("prune", false, "")
	detailed := fs.Bool("detailed-exitcode", false, "")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *file == "" && len(pos) == 1 {
		*file = pos[0]
	} else if len(pos) > 0 {
		return fmt.Errorf("unexpected %q", pos[0])
	}
	if *file == "" {
		return fmt.Errorf("usage: armadactl %s -f FILE [--prune]", cmd)
	}
	f, err := readDeclFile(*file)
	if err != nil {
		return err
	}
	var kinds []string
	for key := range f {
		kinds = append(kinds, key)
	}
	st, err := c.declState(kinds)
	if err != nil {
		return err
	}
	p := st.plan(f, *prune)
	c.printPlan(p)
	if cmd == "plan" {
		if *detailed && len(p.changes) > 0 {
			return errChanges
		}
		return nil
	}
	if len(p.changes) == 0 {
		return nil
	}
	return c.applyPlan(st, f, p)
}

// declArgs puts back the word run() took as the verb ("plan -f x.json":
// the verb is "-f").
func declArgs(verb string, rest []string) []string {
	if verb == "" {
		return rest
	}
	return append([]string{verb}, rest...)
}

func (c *cli) applyPlan(st *declState, f declFile, p *declPlan) error {
	done := 0
	fail := func(ch declChange, err error) error {
		return fmt.Errorf("%s %s %q: %w (%d of %d changes made; run plan again to see the rest)", ch.op, ch.kind.what, ch.name, err, done, len(p.changes))
	}
	// Creations and updates, kind by kind in dependency order, resolving
	// names to the IDs of objects just made.
	for i := range declKinds {
		k := &declKinds[i]
		for _, ch := range p.changes {
			if ch.kind.key != k.key || ch.op == "delete" {
				continue
			}
			// Resolve again: a referenced object may have been created above.
			var src map[string]any
			for _, o := range f[k.key] {
				if o["name"] == ch.name {
					src = o
				}
			}
			body := st.toIDs(k, src)
			if ch.op == "update" {
				body = mergeForUpdate(st.objects[k.key][ch.name], body, k)
			}
			if ch.op != "update" && hasRedacted(body) {
				return fail(ch, errors.New("a secret in the file is ******** (as export writes it), and there is no current secret to keep; put the secret or ${VAR} in its place"))
			}
			if unresolved := findUnresolved(body); strings.HasPrefix(unresolved, "(two named ") {
				return fail(ch, fmt.Errorf("refers to %s, and the server has two with that name; rename one", strings.TrimSuffix(strings.TrimPrefix(unresolved, "(two named "), ")")))
			} else if unresolved != "" {
				return fail(ch, fmt.Errorf("refers to %s, which doesn't exist and isn't in the file", strings.TrimSuffix(strings.TrimPrefix(unresolved, "(new "), ")")))
			}
			switch ch.op {
			case "update":
				var out map[string]any
				based, _ := st.objects[k.key][ch.name]["updated_at"].(string)
				if err := c.doBased("PUT", k.path+"/"+ch.id, based, body, &out); err != nil {
					return fail(ch, err)
				}
			case "replace":
				if err := c.do("DELETE", k.path+"/"+ch.id, nil, nil); err != nil {
					return fail(ch, err)
				}
				fallthrough
			case "create":
				var out map[string]any
				if err := c.do("POST", k.path, body, &out); err != nil {
					return fail(ch, err)
				}
				id, _ := out["id"].(string)
				st.ids[k.key][ch.name], st.names[k.key][id] = id, ch.name
				if secret, _ := out["secret"].(string); secret != "" && k.key == "event_hooks" {
					fmt.Fprintf(c.out, "event webhook %q signing secret (shown once): %s\n", ch.name, secret)
				}
			}
			done++
		}
	}
	// Deletions last, those that others refer to (groups, channels) after
	// the rest.
	for i := len(declKinds) - 1; i >= 0; i-- {
		k := &declKinds[i]
		for _, ch := range p.changes {
			if ch.kind.key != k.key || ch.op != "delete" {
				continue
			}
			if err := c.do("DELETE", k.path+"/"+ch.id, nil, nil); err != nil {
				return fail(ch, err)
			}
			done++
		}
	}
	fmt.Fprintf(c.out, "Applied %d changes.\n", done)
	return nil
}

func hasRedacted(v any) bool {
	switch t := v.(type) {
	case string:
		return strings.Contains(t, redactedMark)
	case map[string]any:
		for _, x := range t {
			if hasRedacted(x) {
				return true
			}
		}
	case []any:
		for _, x := range t {
			if hasRedacted(x) {
				return true
			}
		}
	}
	return false
}

func findUnresolved(v any) string {
	switch t := v.(type) {
	case string:
		if strings.HasPrefix(t, "(new ") || strings.HasPrefix(t, "(two named ") {
			return t
		}
	case map[string]any:
		for _, x := range t {
			if s := findUnresolved(x); s != "" {
				return s
			}
		}
	case []any:
		for _, x := range t {
			if s := findUnresolved(x); s != "" {
				return s
			}
		}
	}
	return ""
}

// export writes the server's objects as a file plan and apply accept:
// server fields left out, IDs turned into names, secrets as ********.
func (c *cli) export(args []string) error {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	only := fs.String("only", "", "")
	if _, err := parse(fs, args); err != nil {
		return err
	}
	kinds := declKeys()
	if *only != "" {
		kinds = nil
		for _, k := range strings.Split(*only, ",") {
			k = strings.TrimSpace(k)
			if !containsKey(declKeys(), k) {
				return fmt.Errorf("unknown section %q (sections: %s)", k, strings.Join(declKeys(), ", "))
			}
			kinds = append(kinds, k)
		}
	}
	st, err := c.declState(kinds)
	if err != nil {
		return err
	}
	out := map[string]any{"version": 1}
	for i := range declKinds {
		k := &declKinds[i]
		if !containsKey(kinds, k.key) {
			continue
		}
		names := make([]string, 0, len(st.objects[k.key]))
		for name := range st.objects[k.key] {
			names = append(names, name)
		}
		sort.Strings(names)
		list := []any{}
		for _, name := range names {
			o := withoutPaths(st.objects[k.key][name], append(append([]string{}, k.server...), commonServerFields...))
			if k.refs != nil {
				k.refs(o, func(kind, id string) string {
					if n, ok := st.names[kind][id]; ok {
						return n
					}
					return id
				})
			}
			dropEmpty(o)
			list = append(list, o)
		}
		out[k.key] = list
	}
	enc := json.NewEncoder(c.out)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(out)
}

// dropEmpty removes empty strings, maps, lists and nulls (the server's
// defaults), keeping false and 0, which can differ from a default.
func dropEmpty(m map[string]any) {
	for k, v := range m {
		switch t := v.(type) {
		case map[string]any:
			dropEmpty(t)
			if len(t) == 0 {
				delete(m, k)
			}
		case []any:
			if len(t) == 0 {
				delete(m, k)
			}
			for _, x := range t {
				if sub, ok := x.(map[string]any); ok {
					dropEmpty(sub)
				}
			}
		case string:
			if t == "" {
				delete(m, k)
			}
		case nil:
			delete(m, k)
		}
	}
}
