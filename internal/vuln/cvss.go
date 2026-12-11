package vuln

import (
	"errors"
	"math"
	"strings"
)

// Severity ratings, worst first.
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityNone     = "none"
	SeverityUnknown  = "unknown"
)

// SeverityRank orders ratings: higher is worse; unknown sits between low
// and medium, so it is neither hidden nor treated as urgent.
func SeverityRank(s string) int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityUnknown, "":
		return 2
	case SeverityLow:
		return 1
	}
	return 0
}

// RatingForScore maps a CVSS base score to its qualitative rating.
func RatingForScore(score float64) string {
	switch {
	case score >= 9:
		return SeverityCritical
	case score >= 7:
		return SeverityHigh
	case score >= 4:
		return SeverityMedium
	case score > 0:
		return SeverityLow
	}
	return SeverityNone
}

// CVSS3BaseScore computes the base score of a CVSS v3.0 or v3.1 vector
// ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" → 9.8).
func CVSS3BaseScore(vector string) (float64, error) {
	parts := strings.Split(vector, "/")
	if len(parts) < 9 || !strings.HasPrefix(parts[0], "CVSS:3.") {
		return 0, errors.New("not a CVSS v3 vector")
	}
	m := map[string]string{}
	for _, p := range parts[1:] {
		k, v, ok := strings.Cut(p, ":")
		if !ok {
			return 0, errors.New("malformed metric " + p)
		}
		m[k] = v
	}
	scope := m["S"]
	weights := map[string]map[string]float64{
		"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
		"AC": {"L": 0.77, "H": 0.44},
		"UI": {"N": 0.85, "R": 0.62},
		"C":  {"H": 0.56, "L": 0.22, "N": 0},
		"I":  {"H": 0.56, "L": 0.22, "N": 0},
		"A":  {"H": 0.56, "L": 0.22, "N": 0},
	}
	if scope == "C" {
		weights["PR"] = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	} else {
		weights["PR"] = map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	}
	v := map[string]float64{}
	for k, w := range weights {
		x, ok := w[m[k]]
		if !ok {
			return 0, errors.New("missing or invalid metric " + k)
		}
		v[k] = x
	}
	if scope != "U" && scope != "C" {
		return 0, errors.New("missing or invalid metric S")
	}
	iss := 1 - (1-v["C"])*(1-v["I"])*(1-v["A"])
	var impact float64
	if scope == "U" {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0, nil
	}
	exploitability := 8.22 * v["AV"] * v["AC"] * v["PR"] * v["UI"]
	if scope == "U" {
		return roundUp(math.Min(impact+exploitability, 10)), nil
	}
	return roundUp(math.Min(1.08*(impact+exploitability), 10)), nil
}

// roundUp is CVSS 3.1's Roundup: the smallest number with one decimal
// place at or above x, computed so floating-point noise doesn't add 0.1.
func roundUp(x float64) float64 {
	i := int64(math.Round(x * 100000))
	if i%10000 == 0 {
		return float64(i) / 100000
	}
	return float64(i/10000+1) / 10
}
