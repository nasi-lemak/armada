package trust

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

// Bundle is what the server hands devices: every root since the first (so
// a device can follow each rotation) and the current delegations.
type Bundle struct {
	Roots       []*Envelope `json:"roots"`
	Delegations *Envelope   `json:"delegations,omitempty"`
}

// State is what a device remembers between updates. It only moves forward:
// a newer root replaces the old one only when the old one signed it, the
// delegations version never goes down, and neither do security versions.
type State struct {
	Root               *Envelope        `json:"root,omitempty"`
	Delegations        *Envelope        `json:"delegations,omitempty"`
	DelegationsVersion int              `json:"delegations_version,omitempty"`
	SecurityVersions   map[string]int64 `json:"security_versions,omitempty"`
}

// Active reports whether the device has a root (and so checks releases
// against it rather than the legacy single key).
func (s *State) Active() bool { return s.Root != nil }

// ErrNoRoot is returned by Update when the bundle has no root to start from.
var ErrNoRoot = errors.New("the server has no release root")

// Update brings the state forward with a bundle from the server. A state
// without a root starts from the root whose Hash is pin, or, with no pin,
// from the bundle's first root (trust on first use). It returns whether
// anything changed. Progress made before an error (a newer root) is kept.
func (s *State) Update(b *Bundle, pin string, now time.Time) (bool, error) {
	if b == nil || len(b.Roots) == 0 {
		if s.Root == nil {
			return false, ErrNoRoot
		}
		return false, nil
	}
	roots := slices.Clone(b.Roots)
	changed := false
	var cur *Root
	if s.Root == nil {
		start := roots[0]
		if pin != "" {
			i := slices.IndexFunc(roots, func(e *Envelope) bool { return e != nil && e.Hash() == pin })
			if i < 0 {
				return false, fmt.Errorf("the server's roots don't include the pinned root %s", pin)
			}
			start = roots[i]
		}
		r, err := ParseRoot(start)
		if err != nil {
			return false, fmt.Errorf("starting root: %w", err)
		}
		s.Root, cur, changed = start, r, true
	} else {
		r, err := ParseRoot(s.Root)
		if err != nil {
			return false, fmt.Errorf("stored root: %w", err)
		}
		cur = r
	}
	// Follow rotations: each root must be signed by the one before.
	for {
		var next *Envelope
		for _, e := range roots {
			var head struct{ Version int }
			if e != nil && decodeVersion(e, &head) == nil && head.Version == cur.Version+1 {
				next = e
				break
			}
		}
		if next == nil {
			break
		}
		r, err := NextRoot(cur, next)
		if err != nil {
			return changed, err
		}
		s.Root, cur, changed = next, r, true
	}
	if b.Delegations == nil {
		return changed, nil
	}
	d, err := VerifyDelegations(cur, b.Delegations, now, s.DelegationsVersion)
	if err != nil {
		return changed, err
	}
	if s.Delegations == nil || s.Delegations.Hash() != b.Delegations.Hash() || d.Version != s.DelegationsVersion {
		s.Delegations, s.DelegationsVersion, changed = b.Delegations, d.Version, true
	}
	return changed, nil
}

func decodeVersion(e *Envelope, v *struct{ Version int }) error {
	var r Root
	if err := decode(e, TypeRoot, &r); err != nil {
		return err
	}
	v.Version = r.Version
	return nil
}

// Verify checks a release manifest against the state: a delegated key
// signed it, the delegations haven't expired, and its security version
// isn't below one already accepted for the package.
func (s *State) Verify(e *Envelope, now time.Time) (*Manifest, error) {
	if s.Root == nil {
		return nil, ErrNoRoot
	}
	root, err := ParseRoot(s.Root)
	if err != nil {
		return nil, fmt.Errorf("stored root: %w", err)
	}
	if s.Delegations == nil {
		return nil, errors.New("no release keys are delegated yet")
	}
	d, err := VerifyDelegations(root, s.Delegations, now, s.DelegationsVersion)
	if err != nil {
		return nil, err
	}
	m, err := VerifyRelease(d, e)
	if err != nil {
		return nil, err
	}
	if floor := s.SecurityVersions[m.Package]; m.SecurityVersion < floor {
		return nil, fmt.Errorf("%s %s has security version %d, below %d already accepted (a rollback)", m.Package, m.Version, m.SecurityVersion, floor)
	}
	return m, nil
}

// Accept raises the package's security-version floor to the manifest's.
// It returns whether that changed anything.
func (s *State) Accept(m *Manifest) bool {
	if m.SecurityVersion <= s.SecurityVersions[m.Package] {
		return false
	}
	if s.SecurityVersions == nil {
		s.SecurityVersions = map[string]int64{}
	}
	s.SecurityVersions[m.Package] = m.SecurityVersion
	return true
}
