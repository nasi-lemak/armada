package server

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
)

// scrubbed stands where a secret was.
const scrubbed = "[removed]"

// Secrets that turn up in logs, command output and settings. They must be
// recognisable by their form or by the word in front of them: a password in
// the middle of a sentence is not.
var secretPatterns = []struct {
	re   *regexp.Regexp
	with string
}{
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`), scrubbed},
	// Authorization: Bearer xyz, and the bare scheme with a long value.
	{regexp.MustCompile(`(?i)\b(authorization["']?\s*[:=]\s*["']?(?:bearer|basic|token|digest)?\s*)[^\s"',;]+`), "${1}" + scrubbed},
	{regexp.MustCompile(`(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{12,}`), "${1}" + scrubbed},
	{regexp.MustCompile(`(?i)\b((?:set-)?cookie["']?\s*:\s*)[^\r\n]+`), "${1}" + scrubbed},
	// scheme://user:password@host
	{regexp.MustCompile(`(\b[A-Za-z][A-Za-z0-9+.-]*://[^\s/:@]*:)[^\s/@]+(@)`), "${1}" + scrubbed + "${2}"},
	// password=x, "api_key": "x", DB_PASSWORD: x, --token x
	{regexp.MustCompile(`(?i)([A-Za-z0-9_.-]*(?:password|passwd|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credentials?|psk)["']?\s*[:=]\s*)("[^"\r\n]*"|'[^'\r\n]*'|[^\s"',;&]+)`), "${1}" + scrubbed},
	{regexp.MustCompile(`(?i)(--?(?:password|passwd|passphrase|secret|token|api-?key)\s+)("[^"\r\n]*"|'[^'\r\n]*'|[^\s"'-][^\s"']*)`), "${1}" + scrubbed},
	// Well-known forms: JSON web tokens, AWS, GitHub, Slack, Armada's own.
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`), scrubbed},
	{regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`), scrubbed},
	{regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}\b`), scrubbed},
	{regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}`), scrubbed},
}

// secretKey is the name of a setting whose value is a secret. Names that
// only say something about one (token_expires) aren't.
var secretKey = regexp.MustCompile(`(?i)(?:^|[_.-])(?:password|passwd|passphrase|pwd|secret|token|api_?key|access_?key|private_?key|credentials?|psk)$`)

// scrubText replaces the secrets it recognises and counts them.
func scrubText(v string) (string, int) {
	n := 0
	for _, p := range secretPatterns {
		v = p.re.ReplaceAllStringFunc(v, func(m string) string {
			out := p.re.ReplaceAllString(m, p.with)
			if out != m {
				n++
			}
			return out
		})
	}
	return v, n
}

// scrubbedJSON is v as indented JSON without the secrets in its text.
func scrubbedJSON(v any) ([]byte, int, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, 0, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, 0, err
	}
	n := 0
	var walk func(any) any
	walk = func(x any) any {
		switch x := x.(type) {
		case string:
			s, k := scrubText(x)
			n += k
			return s
		case []any:
			for i := range x {
				x[i] = walk(x[i])
			}
		case map[string]any:
			for k, e := range x {
				if s, ok := e.(string); ok && strings.TrimSpace(s) != "" && secretKey.MatchString(k) {
					x[k] = scrubbed
					n++
					continue
				}
				x[k] = walk(e)
			}
		}
		return x
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	err = enc.Encode(walk(doc))
	return out.Bytes(), n, err
}
