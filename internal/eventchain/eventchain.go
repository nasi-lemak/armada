// Package eventchain holds the activity log's hash chain and its signed
// checkpoints, shared by the server (which keeps them) and armadactl (which
// checks them against a copy kept elsewhere).
//
// Each event's hash covers its contents and the previous event's hash, so
// editing, inserting or deleting an event changes every hash after it. A
// checkpoint is the chain's head at a moment, signed by the server's audit
// key and chained to the checkpoint before it. Copies of checkpoints kept
// off the server (a folder on other storage, a SIEM) let anyone show later
// that events up to that head were removed or rewritten, which the chain
// alone can't show against someone who rewrites it whole.
package eventchain

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// EventHash computes an event's hash from the previous event's hash and the
// event's stored fields (at is in Unix milliseconds).
func EventHash(prev string, id, at int64, typ, device, deployment, message, actor string) string {
	return hashFields("armada-event-v1", prev, strconv.FormatInt(id, 10), strconv.FormatInt(at, 10), typ, device, deployment, message, actor)
}

// hashFields hashes length-prefixed fields, so no two different field lists
// encode the same.
func hashFields(fields ...string) string {
	h := sha256.New()
	for _, f := range fields {
		fmt.Fprintf(h, "%d:%s\n", len(f), f)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Checkpoint attests the activity log's hash chain at a moment.
type Checkpoint struct {
	// Seq numbers checkpoints from 1, without gaps.
	Seq  int64     `json:"seq"`
	Time time.Time `json:"time"`
	// HeadID and HeadHash are the newest event at the time.
	HeadID   int64  `json:"head_id"`
	HeadHash string `json:"head_hash"`
	// StartsAfterID and StartHash are where the chain started at the time
	// (events up to it had been removed by retention).
	StartsAfterID int64  `json:"starts_after_id"`
	StartHash     string `json:"start_hash"`
	// Events is how many events the chain held.
	Events int64 `json:"events"`
	// Prev is the previous checkpoint's hash (empty for the first).
	Prev string `json:"prev"`
	// Hash covers every field above; Signature signs it with the key KeyID
	// names (the first 16 hex digits of SHA-256 of the public key).
	Hash      string `json:"hash"`
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}

// ComputeHash returns the hash of the checkpoint's attested fields.
func (c *Checkpoint) ComputeHash() string {
	return hashFields("armada-checkpoint-v1",
		strconv.FormatInt(c.Seq, 10), strconv.FormatInt(c.Time.UnixMilli(), 10),
		strconv.FormatInt(c.HeadID, 10), c.HeadHash,
		strconv.FormatInt(c.StartsAfterID, 10), c.StartHash,
		strconv.FormatInt(c.Events, 10), c.Prev)
}

func signedMessage(hash string) []byte { return []byte("armada-checkpoint-v1\n" + hash) }

// KeyID names a public key.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// Sign sets the checkpoint's hash, key and signature.
func (c *Checkpoint) Sign(key ed25519.PrivateKey) {
	c.Time = c.Time.Truncate(time.Millisecond)
	c.Hash = c.ComputeHash()
	c.KeyID = KeyID(key.Public().(ed25519.PublicKey))
	c.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, signedMessage(c.Hash)))
}

// Verify checks the checkpoint's hash and signature against pub.
func (c *Checkpoint) Verify(pub ed25519.PublicKey) error {
	if c.Hash != c.ComputeHash() {
		return fmt.Errorf("checkpoint %d: its contents don't match its hash", c.Seq)
	}
	if c.KeyID != KeyID(pub) {
		return fmt.Errorf("checkpoint %d is signed by key %s, not %s", c.Seq, c.KeyID, KeyID(pub))
	}
	sig, err := base64.StdEncoding.DecodeString(c.Signature)
	if err != nil || !ed25519.Verify(pub, signedMessage(c.Hash), sig) {
		return fmt.Errorf("checkpoint %d: bad signature", c.Seq)
	}
	return nil
}

// DeriveKey derives the audit key from the server's signing key seed, so it
// needs no file of its own and a restored backup signs with the same key.
func DeriveKey(seed []byte) ed25519.PrivateKey {
	sum := sha256.Sum256(append([]byte("armada-audit-key-v1\x00"), seed...))
	return ed25519.NewKeyFromSeed(sum[:])
}

// ParsePublicKey reads a public key in hex or base64.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	if b, err := hex.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	return nil, errors.New("not an Ed25519 public key (hex or base64)")
}

// Event is one event as the chain hashes it.
type Event struct {
	ID           int64     `json:"id"`
	Time         time.Time `json:"time"`
	Type         string    `json:"type"`
	DeviceID     string    `json:"device_id,omitempty"`
	DeploymentID string    `json:"deployment_id,omitempty"`
	Message      string    `json:"message"`
	Actor        string    `json:"actor,omitempty"`
	Hash         string    `json:"hash"`
}

// ComputeHash computes the event's hash after prev.
func (e *Event) ComputeHash(prev string) string {
	return EventHash(prev, e.ID, e.Time.UnixMilli(), e.Type, e.DeviceID, e.DeploymentID, e.Message, e.Actor)
}

// Report is the result of checking a chain against checkpoints.
type Report struct {
	// Events is how many events were checked; HeadID/HeadHash the newest.
	Events   int64  `json:"events"`
	HeadID   int64  `json:"head_id"`
	HeadHash string `json:"head_hash"`
	// Checkpoints is how many checkpoints were given; Matched how many the
	// chain still contains; Pruned how many attest events since removed by
	// retention.
	Checkpoints int `json:"checkpoints"`
	Matched     int `json:"matched"`
	Pruned      int `json:"pruned"`
	// BrokenAtID is the first event that doesn't match, if any.
	BrokenAtID int64 `json:"broken_at_id,omitempty"`
	// Problems mean the log was changed outside Armada; Warnings are
	// things that can't be confirmed either way.
	Problems []string `json:"problems,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// OK reports whether no problem was found.
func (r *Report) OK() bool { return len(r.Problems) == 0 }

// Verifier checks a chain, given event by event in ID order from where it
// starts, against checkpoints (the server's own, or copies kept elsewhere).
type Verifier struct {
	r         Report
	start     int64
	startHash string
	prev      string
	cps       []Checkpoint // sorted by Seq, verified
	pending   []int        // indexes into cps of checkpoints still ahead, by HeadID
	broken    bool
}

// NewVerifier starts a check of a chain that starts after startsAfter
// (hash startHash). Checkpoints are checked against pub now; each that
// fails is a problem and is left out.
func NewVerifier(startsAfter int64, startHash string, cps []Checkpoint, pub ed25519.PublicKey) *Verifier {
	v := &Verifier{start: startsAfter, startHash: startHash, prev: startHash}
	v.r.Checkpoints = len(cps)
	sorted := append([]Checkpoint(nil), cps...)
	sortCheckpoints(sorted)
	for i := range sorted {
		c := sorted[i]
		if err := c.Verify(pub); err != nil {
			v.problem("%v", err)
			continue
		}
		if n := len(v.cps); n > 0 {
			last := v.cps[n-1]
			switch {
			case c.Seq == last.Seq:
				if c.Hash != last.Hash {
					v.problem("two different checkpoints numbered %d: the server's history was replaced", c.Seq)
				}
				continue
			case c.Seq == last.Seq+1 && c.Prev != last.Hash:
				v.problem("checkpoint %d doesn't follow checkpoint %d: the server's history was replaced", c.Seq, last.Seq)
			case c.Seq > last.Seq+1:
				v.warn("checkpoints %d to %d are missing from this copy", last.Seq+1, c.Seq-1)
			}
			if c.HeadID < last.HeadID || c.StartsAfterID < last.StartsAfterID {
				v.problem("checkpoint %d goes back from checkpoint %d", c.Seq, last.Seq)
			}
		}
		v.cps = append(v.cps, c)
	}
	// Where the chain starts now must be one a checkpoint attested, or later
	// than every checkpoint (removed by retention since the newest one).
	attested, newest := false, int64(0)
	for _, c := range v.cps {
		newest = max(newest, c.StartsAfterID)
		if (c.StartsAfterID == startsAfter && c.StartHash == startHash) || (c.HeadID == startsAfter && c.HeadHash == startHash) {
			attested = true
		}
		if c.StartsAfterID == startsAfter && c.StartHash != startHash {
			v.problem("the log starts after event %d with hash %s, but checkpoint %d says %s", startsAfter, short(startHash), c.Seq, short(c.StartHash))
		}
	}
	switch {
	case len(v.cps) == 0:
	case startsAfter < newest:
		v.problem("the log starts after event %d, earlier than checkpoint %d attested (after event %d): its history was replaced", startsAfter, v.cps[len(v.cps)-1].Seq, newest)
	case attested:
	default:
		v.warn("events up to %d were removed after the newest checkpoint here; retention removes old events, but this copy can't confirm that's what happened", startsAfter)
	}
	for i, c := range v.cps {
		if c.HeadID <= startsAfter {
			v.r.Pruned++
			continue
		}
		v.pending = append(v.pending, i)
	}
	sortByHead(v.pending, v.cps)
	return v
}

func (v *Verifier) problem(f string, a ...any) {
	v.r.Problems = append(v.r.Problems, fmt.Sprintf(f, a...))
}
func (v *Verifier) warn(f string, a ...any) {
	v.r.Warnings = append(v.r.Warnings, fmt.Sprintf(f, a...))
}

func short(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

// Add checks the next event. It returns false once the chain is broken;
// later events aren't checked.
func (v *Verifier) Add(e *Event) bool {
	if v.broken {
		return false
	}
	if e.ID <= v.start || (v.r.HeadID != 0 && e.ID <= v.r.HeadID) {
		v.breakAt(e.ID, "event %d is out of order", e.ID)
		return false
	}
	// Checkpoints whose head lies before this event must have been seen.
	for len(v.pending) > 0 && v.cps[v.pending[0]].HeadID < e.ID {
		c := v.cps[v.pending[0]]
		v.breakAt(e.ID, "event %d, the newest when checkpoint %d was signed, is missing: events were removed", c.HeadID, c.Seq)
		return false
	}
	if want := e.ComputeHash(v.prev); e.Hash != want {
		v.breakAt(e.ID, "event %d doesn't match the chain: it, or an event just before it, was changed, removed or added outside Armada", e.ID)
		return false
	}
	for len(v.pending) > 0 && v.cps[v.pending[0]].HeadID == e.ID {
		c := v.cps[v.pending[0]]
		v.pending = v.pending[1:]
		if c.HeadHash != e.Hash {
			v.breakAt(e.ID, "event %d isn't the one checkpoint %d attested: the log was rewritten", e.ID, c.Seq)
			return false
		}
		v.r.Matched++
	}
	v.prev = e.Hash
	v.r.Events++
	v.r.HeadID, v.r.HeadHash = e.ID, e.Hash
	return true
}

func (v *Verifier) breakAt(id int64, f string, a ...any) {
	v.broken = true
	v.r.BrokenAtID = id
	v.problem(f, a...)
}

// Finish returns the report.
func (v *Verifier) Finish() Report {
	if !v.broken {
		if v.r.Events == 0 {
			v.r.HeadID, v.r.HeadHash = v.start, v.startHash
		}
		if len(v.pending) > 0 {
			c := v.cps[v.pending[len(v.pending)-1]]
			v.problem("checkpoint %d attests events up to %d, but the log ends at %d: events were removed from the end", c.Seq, c.HeadID, v.r.HeadID)
		}
	}
	return v.r
}
