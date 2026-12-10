package eventchain

import (
	"crypto/ed25519"
	"fmt"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

// chain builds events 1..n chained after start (hash startHash).
func chain(start int64, startHash string, n int) []Event {
	var evs []Event
	prev := startHash
	for i := int64(1); i <= int64(n); i++ {
		e := Event{ID: start + i, Time: t0.Add(time.Duration(i) * time.Minute), Type: "device.enrolled", Message: fmt.Sprintf("event %d", start+i), Actor: "ops@example.com"}
		e.Hash = e.ComputeHash(prev)
		prev = e.Hash
		evs = append(evs, e)
	}
	return evs
}

func rehash(evs []Event, startHash string) {
	prev := startHash
	for i := range evs {
		evs[i].Hash = evs[i].ComputeHash(prev)
		prev = evs[i].Hash
	}
}

// checkpoint signs a checkpoint of evs up to head (index), after prev.
func checkpoint(key ed25519.PrivateKey, prev *Checkpoint, start int64, startHash string, head *Event, events int64) Checkpoint {
	c := Checkpoint{Seq: 1, Time: t0.Add(time.Hour), StartsAfterID: start, StartHash: startHash, Events: events}
	if head != nil {
		c.HeadID, c.HeadHash = head.ID, head.Hash
	}
	if prev != nil {
		c.Seq, c.Prev = prev.Seq+1, prev.Hash
	}
	c.Sign(key)
	return c
}

func check(start int64, startHash string, evs []Event, cps []Checkpoint, pub ed25519.PublicKey) Report {
	v := NewVerifier(start, startHash, cps, pub)
	for i := range evs {
		if !v.Add(&evs[i]) {
			break
		}
	}
	return v.Finish()
}

func wantProblem(t *testing.T, name string, r Report, sub string) {
	t.Helper()
	if r.OK() || !strings.Contains(strings.Join(r.Problems, "\n"), sub) {
		t.Errorf("%s: want a problem containing %q, got %+v", name, sub, r)
	}
}

func TestVerifier(t *testing.T) {
	key := DeriveKey([]byte("0123456789abcdef0123456789abcdef"))
	pub := key.Public().(ed25519.PublicKey)
	other := DeriveKey([]byte("another seed"))

	evs := chain(0, "", 10)
	c1 := checkpoint(key, nil, 0, "", &evs[3], 4)
	c2 := checkpoint(key, &c1, 0, "", &evs[7], 8)
	cps := []Checkpoint{c2, c1} // any order

	r := check(0, "", evs, cps, pub)
	if !r.OK() || r.Events != 10 || r.Matched != 2 || r.HeadID != 10 || r.HeadHash != evs[9].Hash || len(r.Warnings) != 0 {
		t.Fatalf("intact chain: %+v", r)
	}
	// Round trip of the signed time.
	if c1.Verify(pub) != nil || c1.Time != c1.Time.Truncate(time.Millisecond) {
		t.Fatal("checkpoint doesn't verify")
	}

	// An edited event.
	bad := append([]Event(nil), evs...)
	bad[5].Message = "nothing to see"
	r = check(0, "", bad, cps, pub)
	wantProblem(t, "edit", r, "event 6 doesn't match")
	if r.BrokenAtID != 6 {
		t.Errorf("edit broken at %d", r.BrokenAtID)
	}

	// Events removed from the end, past a checkpoint.
	wantProblem(t, "truncated", check(0, "", evs[:6], cps, pub), "attests events up to 8, but the log ends at 6")
	// Removed from the end but not past a checkpoint: can't be told apart
	// from a log that hasn't grown.
	if r := check(0, "", evs[:9], cps, pub); !r.OK() {
		t.Errorf("tail after the newest checkpoint: %+v", r)
	}

	// The whole chain rewritten (hashes recomputed) after an edit.
	rewritten := append([]Event(nil), evs...)
	rewritten[2].Actor = "someone else"
	rehash(rewritten, "")
	wantProblem(t, "rewrite", check(0, "", rewritten, cps, pub), "isn't the one checkpoint 1 attested")

	// The head event of a checkpoint deleted and the rest rechained.
	gap := append(append([]Event(nil), evs[:7]...), evs[8:]...)
	rehash(gap, "")
	wantProblem(t, "deleted head", check(0, "", gap, cps, pub), "event 8, the newest when checkpoint 2 was signed, is missing")

	// A forged or damaged checkpoint.
	forged := c2
	forged.HeadHash = evs[6].Hash
	wantProblem(t, "forged", check(0, "", evs, []Checkpoint{c1, forged}, pub), "don't match its hash")
	recount := c2
	recount.Events = 99
	wantProblem(t, "event count", check(0, "", evs, []Checkpoint{c1, recount}, pub), "don't match its hash")
	restart := c2
	restart.StartsAfterID = 1
	wantProblem(t, "start", check(0, "", evs, []Checkpoint{c1, restart}, pub), "don't match its hash")
	wantProblem(t, "wrong key", check(0, "", evs, []Checkpoint{checkpoint(other, nil, 0, "", &evs[3], 4)}, pub), "signed by key")
	sigless := c1
	sigless.Signature = c2.Signature
	wantProblem(t, "bad signature", check(0, "", evs, []Checkpoint{sigless}, pub), "bad signature")

	// The server signing a different history (both validly signed).
	fork := checkpoint(key, &c1, 0, "", &evs[6], 7)
	fork.Seq = 2
	wantProblem(t, "same number", check(0, "", evs, []Checkpoint{c1, c2, fork}, pub), "two different checkpoints numbered 2")
	c2b := c2
	c2b.Prev = strings.Repeat("0", 64)
	c2b.Sign(key)
	wantProblem(t, "fork", check(0, "", evs, []Checkpoint{c1, c2b}, pub), "doesn't follow checkpoint 1")
	back := checkpoint(key, &c2, 0, "", &evs[2], 3)
	wantProblem(t, "backwards", check(0, "", evs, []Checkpoint{c1, c2, back}, pub), "goes back")

	// A gap in the copy is only a warning.
	c3 := checkpoint(key, &c2, 0, "", &evs[9], 10)
	if r := check(0, "", evs, []Checkpoint{c1, c3}, pub); !r.OK() || len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "checkpoints 2 to 2 are missing") || r.Matched != 2 {
		t.Errorf("gap: %+v", r)
	}

	// Retention removed events 1..4; a checkpoint signed after that
	// attests the new start.
	c3p := checkpoint(key, &c2, evs[3].ID, evs[3].Hash, &evs[9], 6)
	all := []Checkpoint{c1, c2, c3p}
	if r := check(4, evs[3].Hash, evs[4:], all, pub); !r.OK() || r.Pruned != 1 || r.Matched != 2 || len(r.Warnings) != 0 {
		t.Errorf("pruned and attested: %+v", r)
	}
	// Cut exactly at a checkpoint's head: attested by that checkpoint.
	if r := check(4, evs[3].Hash, evs[4:], cps, pub); !r.OK() || len(r.Warnings) != 0 {
		t.Errorf("pruned at a head: %+v", r)
	}
	// Removed after every checkpoint here: a warning.
	if r := check(6, evs[5].Hash, evs[6:], cps, pub); !r.OK() || len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "removed after the newest checkpoint") {
		t.Errorf("pruned later: %+v", r)
	}
	// The start moved back before what a checkpoint attested.
	wantProblem(t, "start back", check(0, "", evs, all, pub), "earlier than checkpoint 3 attested")
	// The start claimed at an attested place with another hash.
	wantProblem(t, "start hash", check(4, strings.Repeat("a", 64), evs[4:], all, pub), "but checkpoint 3 says")
	// Pruned past a checkpoint's head but the chain then deleted.
	wantProblem(t, "empty", check(4, evs[3].Hash, nil, all, pub), "attests events up to 10, but the log ends at 4")

	// Events out of order.
	swapped := []Event{evs[1], evs[0]}
	wantProblem(t, "order", check(0, "", swapped, nil, pub), "doesn't match")
	wantProblem(t, "repeat", check(0, "", []Event{evs[0], evs[0]}, nil, pub), "out of order")

	// No checkpoints: only the chain is checked.
	if r := check(0, "", evs, nil, pub); !r.OK() || r.Events != 10 {
		t.Errorf("no checkpoints: %+v", r)
	}
}

func TestParsePublicKey(t *testing.T) {
	key := DeriveKey([]byte("x"))
	pub := key.Public().(ed25519.PublicKey)
	for _, s := range []string{fmt.Sprintf("%x", []byte(pub))} {
		if got, err := ParsePublicKey(s); err != nil || !got.Equal(pub) {
			t.Errorf("%s: %v", s, err)
		}
	}
	if _, err := ParsePublicKey("abcd"); err == nil {
		t.Error("short key accepted")
	}
	if KeyID(pub) == KeyID(DeriveKey([]byte("y")).Public().(ed25519.PublicKey)) {
		t.Error("key IDs collide")
	}
}
