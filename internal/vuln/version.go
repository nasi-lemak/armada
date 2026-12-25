// Package vuln matches the OS packages devices report against vulnerability
// records in the OSV format (https://ossf.github.io/osv-schema/), imported
// offline. It knows the version orderings of the distributions it supports:
// dpkg (Debian, Ubuntu), apk (Alpine) and rpm (AlmaLinux, Rocky Linux).
package vuln

import (
	"strconv"
	"strings"
)

// Version orderings, one per package format. Each returns <0, 0 or >0.

// CompareDpkg orders Debian package versions ([epoch:]upstream[-revision])
// the way dpkg does (Debian Policy 5.6.12).
func CompareDpkg(a, b string) int {
	ea, ua, ra := splitDpkg(a)
	eb, ub, rb := splitDpkg(b)
	if ea != eb {
		if ea < eb {
			return -1
		}
		return 1
	}
	if c := verrevcmp(ua, ub); c != 0 {
		return c
	}
	return verrevcmp(ra, rb)
}

func splitDpkg(v string) (epoch int, upstream, revision string) {
	v = strings.TrimSpace(v)
	if i := strings.IndexByte(v, ':'); i >= 0 {
		epoch, _ = strconv.Atoi(v[:i])
		v = v[i+1:]
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return epoch, v[:i], v[i+1:]
	}
	return epoch, v, ""
}

// dpkgOrder is the weight of one non-digit character: '~' sorts before
// everything, even the end of the string; letters before other symbols.
func dpkgOrder(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return 0
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		return int(c)
	case c == '~':
		return -1
	case c != 0:
		return int(c) + 256
	}
	return 0
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// verrevcmp is dpkg's comparison of an upstream version or revision.
func verrevcmp(a, b string) int {
	at := func(s string, i int) byte {
		if i < len(s) {
			return s[i]
		}
		return 0
	}
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		firstDiff := 0
		for (i < len(a) && !isDigit(a[i])) || (j < len(b) && !isDigit(b[j])) {
			ac, bc := dpkgOrder(at(a, i)), dpkgOrder(at(b, j))
			if ac != bc {
				return sign(ac - bc)
			}
			i++
			j++
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		for i < len(a) && j < len(b) && isDigit(a[i]) && isDigit(b[j]) {
			if firstDiff == 0 {
				firstDiff = int(a[i]) - int(b[j])
			}
			i++
			j++
		}
		if i < len(a) && isDigit(a[i]) {
			return 1
		}
		if j < len(b) && isDigit(b[j]) {
			return -1
		}
		if firstDiff != 0 {
			return sign(firstDiff)
		}
	}
	return 0
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

// CompareRPM orders [epoch:]version[-release] the way rpm does
// (rpmvercmp on version, then release; a missing epoch is 0).
func CompareRPM(a, b string) int {
	ea, va, ra := splitRPM(a)
	eb, vb, rb := splitRPM(b)
	if ea != eb {
		if ea < eb {
			return -1
		}
		return 1
	}
	if c := rpmvercmp(va, vb); c != 0 {
		return c
	}
	// A version without a release matches any release of it (as rpm
	// does when one side has none).
	if ra == "" || rb == "" {
		return 0
	}
	return rpmvercmp(ra, rb)
}

func splitRPM(v string) (epoch int, version, release string) {
	v = strings.TrimSpace(v)
	if i := strings.IndexByte(v, ':'); i >= 0 {
		epoch, _ = strconv.Atoi(v[:i])
		v = v[i+1:]
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return epoch, v[:i], v[i+1:]
	}
	return epoch, v, ""
}

func isAlpha(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
func isAlnum(c byte) bool { return isDigit(c) || isAlpha(c) }

// rpmvercmp is rpm's segment comparison: runs of digits compare as
// numbers and beat runs of letters; '~' sorts before anything (even the
// end); '^' sorts after the end but before anything else.
func rpmvercmp(a, b string) int {
	if a == b {
		return 0
	}
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for i < len(a) && !isAlnum(a[i]) && a[i] != '~' && a[i] != '^' {
			i++
		}
		for j < len(b) && !isAlnum(b[j]) && b[j] != '~' && b[j] != '^' {
			j++
		}
		ca, cb := byte(0), byte(0)
		if i < len(a) {
			ca = a[i]
		}
		if j < len(b) {
			cb = b[j]
		}
		if ca == '~' || cb == '~' {
			if ca != '~' {
				return 1
			}
			if cb != '~' {
				return -1
			}
			i++
			j++
			continue
		}
		if ca == '^' || cb == '^' {
			if i >= len(a) {
				return -1
			}
			if j >= len(b) {
				return 1
			}
			if ca != '^' {
				return 1
			}
			if cb != '^' {
				return -1
			}
			i++
			j++
			continue
		}
		if i >= len(a) || j >= len(b) {
			break
		}
		si, sj := i, j
		numeric := isDigit(a[i])
		if numeric {
			for i < len(a) && isDigit(a[i]) {
				i++
			}
			for j < len(b) && isDigit(b[j]) {
				j++
			}
		} else {
			for i < len(a) && isAlpha(a[i]) {
				i++
			}
			for j < len(b) && isAlpha(b[j]) {
				j++
			}
		}
		sa, sb := a[si:i], b[sj:j]
		if sb == "" {
			// Different kinds of segment: numbers are newer.
			if numeric {
				return 1
			}
			return -1
		}
		if numeric {
			sa, sb = strings.TrimLeft(sa, "0"), strings.TrimLeft(sb, "0")
			if len(sa) != len(sb) {
				return sign(len(sa) - len(sb))
			}
		}
		if c := strings.Compare(sa, sb); c != 0 {
			return c
		}
	}
	switch {
	case i >= len(a) && j >= len(b):
		return 0
	case i >= len(a):
		return -1
	}
	return 1
}

// CompareAPK orders Alpine package versions:
// number(.number)*[letter](_suffix[number])*[~hash][-rN].
// Pre-release suffixes (_alpha, _beta, _pre, _rc) sort before the plain
// version, post-release ones (_cvs, _svn, _git, _hg, _p) after it.
func CompareAPK(a, b string) int {
	pa, pb := parseAPK(a), parseAPK(b)
	for k := 0; k < len(pa.nums) || k < len(pb.nums); k++ {
		switch {
		case k >= len(pa.nums):
			return -1
		case k >= len(pb.nums):
			return 1
		}
		if c := compareNumStr(pa.nums[k], pb.nums[k], k > 0); c != 0 {
			return c
		}
	}
	if pa.letter != pb.letter {
		return sign(int(pa.letter) - int(pb.letter))
	}
	for k := 0; k < len(pa.suffixes) || k < len(pb.suffixes); k++ {
		var sa, sb apkSuffix
		if k < len(pa.suffixes) {
			sa = pa.suffixes[k]
		}
		if k < len(pb.suffixes) {
			sb = pb.suffixes[k]
		}
		if sa.rank != sb.rank {
			return sign(sa.rank - sb.rank)
		}
		if c := compareNumStr(sa.num, sb.num, false); c != 0 {
			return c
		}
	}
	return compareNumStr(pa.rev, pb.rev, false)
}

type apkSuffix struct {
	rank int // <0 pre-release, 0 none, >0 post-release
	num  string
}

type apkVersion struct {
	nums     []string
	letter   byte
	suffixes []apkSuffix
	rev      string
}

var apkSuffixRank = map[string]int{"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}

func parseAPK(v string) apkVersion {
	var p apkVersion
	v = strings.TrimSpace(v)
	if i := strings.LastIndex(v, "-r"); i >= 0 {
		p.rev, v = v[i+2:], v[:i]
	}
	if i := strings.IndexByte(v, '~'); i >= 0 {
		v = v[:i] // commit hash: not ordered
	}
	parts := strings.Split(v, "_")
	core := parts[0]
	if n := len(core); n > 0 && isAlpha(core[n-1]) {
		p.letter, core = core[n-1], core[:n-1]
	}
	p.nums = strings.Split(core, ".")
	for _, s := range parts[1:] {
		k := 0
		for k < len(s) && isAlpha(s[k]) {
			k++
		}
		p.suffixes = append(p.suffixes, apkSuffix{rank: apkSuffixRank[s[:k]], num: s[k:]})
	}
	return p
}

// compareNumStr compares digit strings as numbers. In apk, a component
// after the first with a leading zero compares as a decimal fraction
// ("1.01" < "1.1").
func compareNumStr(a, b string, fractional bool) int {
	if fractional && (strings.HasPrefix(a, "0") || strings.HasPrefix(b, "0")) {
		return strings.Compare(a, b)
	}
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return sign(len(a) - len(b))
	}
	return strings.Compare(a, b)
}
