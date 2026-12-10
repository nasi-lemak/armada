package main

import (
	"bufio"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/nasi-lemak/armada/internal/api"
	"github.com/nasi-lemak/armada/internal/eventchain"
)

// audit: the activity log's signed checkpoints, kept and checked away from
// the server.
func (c *cli) audit(verb string, args []string) error {
	switch verb {
	case "key":
		cps, err := c.serverCheckpoints(0, 1)
		if err != nil {
			return err
		}
		if c.json {
			return c.printJSON(map[string]string{"public_key": cps.PublicKey, "key_id": cps.KeyID})
		}
		fmt.Fprintf(c.out, "%s  (key %s)\n", cps.PublicKey, cps.KeyID)
		return nil
	case "checkpoint":
		var res struct {
			Created    bool                 `json:"created"`
			Checkpoint *api.EventCheckpoint `json:"checkpoint"`
		}
		if err := c.do("POST", "/api/v1/events/checkpoints", nil, &res); err != nil {
			return err
		}
		if c.json {
			return c.printJSON(res)
		}
		switch {
		case res.Checkpoint == nil:
			fmt.Fprintln(c.out, "the activity log is empty: nothing to sign")
		case res.Created:
			fmt.Fprintf(c.out, "signed checkpoint %d: events up to %d (%s)\n", res.Checkpoint.Seq, res.Checkpoint.HeadID, res.Checkpoint.HeadHash)
		default:
			fmt.Fprintf(c.out, "nothing new since checkpoint %d (events up to %d)\n", res.Checkpoint.Seq, res.Checkpoint.HeadID)
		}
		return nil
	case "checkpoints":
		fs := flag.NewFlagSet("audit checkpoints", flag.ContinueOnError)
		save := fs.String("save", "", "")
		key := fs.String("key", os.Getenv("ARMADA_AUDIT_KEY"), "")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		if *save == "" {
			return c.printCheckpoints()
		}
		return c.saveCheckpoints(*save, *key)
	case "verify":
		fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
		file := fs.String("checkpoints", "", "")
		key := fs.String("key", os.Getenv("ARMADA_AUDIT_KEY"), "")
		if _, err := parse(fs, args); err != nil {
			return err
		}
		return c.verifyAudit(*file, *key)
	}
	return errors.New("usage: armadactl audit key | checkpoint | checkpoints [--save FILE] [--key K] | verify [--checkpoints FILE] [--key K]")
}

func (c *cli) serverCheckpoints(after int64, limit int) (*api.EventCheckpoints, error) {
	q := url.Values{"after": {strconv.FormatInt(after, 10)}}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	var res api.EventCheckpoints
	if err := c.do("GET", "/api/v1/events/checkpoints?"+q.Encode(), nil, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// allServerCheckpoints pages through the server's checkpoints after seq.
func (c *cli) allServerCheckpoints(after int64) (*api.EventCheckpoints, error) {
	all, err := c.serverCheckpoints(after, 0)
	if err != nil {
		return nil, err
	}
	for page := all.Checkpoints; len(page) > 0; {
		next, err := c.serverCheckpoints(page[len(page)-1].Seq, 0)
		if err != nil {
			return nil, err
		}
		page = next.Checkpoints
		all.Checkpoints = append(all.Checkpoints, page...)
	}
	return all, nil
}

func (c *cli) printCheckpoints() error {
	all, err := c.allServerCheckpoints(0)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(c.out)
	for _, cp := range all.Checkpoints {
		if err := enc.Encode(cp); err != nil {
			return err
		}
	}
	return nil
}

// readCheckpointFile reads a JSON-lines file of checkpoints (a missing file
// is empty).
func readCheckpointFile(path string) ([]eventchain.Checkpoint, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []eventchain.Checkpoint
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var cp eventchain.Checkpoint
		if err := json.Unmarshal([]byte(line), &cp); err != nil || cp.Seq <= 0 {
			return nil, fmt.Errorf("%s line %d isn't a checkpoint", path, n)
		}
		out = append(out, cp)
	}
	return out, sc.Err()
}

// auditKey returns the key to check checkpoints with: the one given, or
// the server's (which must match what the saved checkpoints were signed with).
func (c *cli) auditKey(given string, saved []eventchain.Checkpoint) (ed25519.PublicKey, error) {
	if given != "" {
		return eventchain.ParsePublicKey(given)
	}
	res, err := c.serverCheckpoints(0, 1)
	if err != nil {
		return nil, err
	}
	pub, err := eventchain.ParsePublicKey(res.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("the server's audit key: %w", err)
	}
	if len(saved) > 0 && saved[len(saved)-1].KeyID != eventchain.KeyID(pub) {
		return nil, fmt.Errorf("the saved checkpoints are signed with key %s, but the server now uses %s: give the key you trust with --key", saved[len(saved)-1].KeyID, eventchain.KeyID(pub))
	}
	if len(saved) == 0 {
		fmt.Fprintf(c.stderr(), "Trusting the server's audit key %s; pin it with --key %s (or ARMADA_AUDIT_KEY).\n", eventchain.KeyID(pub), res.PublicKey)
	}
	return pub, nil
}

// saveCheckpoints appends the server's new checkpoints to a file, after
// checking they continue what the file holds.
func (c *cli) saveCheckpoints(path, key string) error {
	saved, err := readCheckpointFile(path)
	if err != nil {
		return err
	}
	pub, err := c.auditKey(key, saved)
	if err != nil {
		return err
	}
	var last *eventchain.Checkpoint
	var after int64
	if n := len(saved); n > 0 {
		last = &saved[n-1]
		after = last.Seq - 1 // fetch the last saved one again, to compare
	}
	res, err := c.allServerCheckpoints(after)
	if err != nil {
		return err
	}
	fresh := res.Checkpoints
	if last != nil {
		if len(fresh) == 0 || fresh[0].Seq != last.Seq {
			return fmt.Errorf("the server no longer has checkpoint %d, the newest saved in %s: its activity log was restored from an older backup or replaced; keep this file as evidence and start a new one", last.Seq, path)
		}
		if fresh[0].Hash != last.Hash {
			return fmt.Errorf("the server's checkpoint %d differs from the one saved in %s: its activity log was replaced; keep this file as evidence", last.Seq, path)
		}
		fresh = fresh[1:]
	}
	prev := last
	for i := range fresh {
		cp := &fresh[i]
		if err := cp.Verify(pub); err != nil {
			return fmt.Errorf("%w; nothing saved", err)
		}
		if prev != nil && (cp.Seq != prev.Seq+1 || cp.Prev != prev.Hash) {
			return fmt.Errorf("checkpoint %d doesn't follow checkpoint %d: the server's history was replaced; nothing saved", cp.Seq, prev.Seq)
		}
		if prev == nil && cp.Seq != 1 && len(saved) == 0 {
			fmt.Fprintf(c.stderr(), "The server's checkpoints start at %d.\n", cp.Seq)
		}
		prev = cp
	}
	if len(fresh) == 0 {
		fmt.Fprintf(c.out, "%s is up to date (checkpoint %d)\n", path, lastSeq(saved))
		return nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(f)
	for _, cp := range fresh {
		if err := enc.Encode(cp); err != nil {
			f.Close()
			return err
		}
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	end := fresh[len(fresh)-1]
	fmt.Fprintf(c.out, "saved %d new checkpoint(s) to %s, up to checkpoint %d (events up to %d)\n", len(fresh), path, end.Seq, end.HeadID)
	return nil
}

func lastSeq(cps []eventchain.Checkpoint) int64 {
	if len(cps) == 0 {
		return 0
	}
	return cps[len(cps)-1].Seq
}

// verifyAudit checks the server's whole activity log, here, against saved
// checkpoints (or, without a file, the server's own).
func (c *cli) verifyAudit(path, key string) error {
	var cps []eventchain.Checkpoint
	var err error
	if path != "" {
		if cps, err = readCheckpointFile(path); err != nil {
			return err
		}
		if len(cps) == 0 {
			return fmt.Errorf("%s holds no checkpoints", path)
		}
	}
	pub, err := c.auditKey(key, cps)
	if err != nil {
		return err
	}
	if path == "" {
		res, err := c.allServerCheckpoints(0)
		if err != nil {
			return err
		}
		cps = res.Checkpoints
		fmt.Fprintln(c.stderr(), "Checking against the server's own checkpoints; a copy kept elsewhere (--checkpoints) is what shows a rewrite.")
	}
	var v *eventchain.Verifier
	var after int64
	for {
		var page api.EventChain
		q := url.Values{"after": {strconv.FormatInt(after, 10)}}
		if err := c.do("GET", "/api/v1/events/chain?"+q.Encode(), nil, &page); err != nil {
			return err
		}
		if v == nil {
			v = eventchain.NewVerifier(page.StartsAfterID, page.StartHash, cps, pub)
		}
		if len(page.Events) == 0 {
			break
		}
		ok := true
		for i := range page.Events {
			if ok = v.Add(&page.Events[i]); !ok {
				break
			}
		}
		if !ok {
			break
		}
		after = page.Events[len(page.Events)-1].ID
	}
	r := v.Finish()
	if c.json {
		if err := c.printJSON(r); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(c.out, "%d events checked, newest %d %s\n", r.Events, r.HeadID, r.HeadHash)
		fmt.Fprintf(c.out, "%d checkpoints: %d matched, %d older than the log (removed by retention)\n", r.Checkpoints, r.Matched, r.Pruned)
		for _, w := range r.Warnings {
			fmt.Fprintf(c.out, "warning: %s\n", w)
		}
		for _, p := range r.Problems {
			fmt.Fprintf(c.out, "PROBLEM: %s\n", p)
		}
	}
	if !r.OK() {
		return errors.New("the activity log doesn't match its checkpoints")
	}
	if !c.json {
		fmt.Fprintln(c.out, "intact")
	}
	return nil
}
