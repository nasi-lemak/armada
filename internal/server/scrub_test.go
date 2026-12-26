package server

import (
	"strings"
	"testing"

	"github.com/nasi-lemak/armada/internal/api"
)

func TestScrubText(t *testing.T) {
	for in, want := range map[string]string{
		"db password=hunter2 host=db1":                                                 "db password=[removed] host=db1",
		`{"api_key": "abc def", "port": 5432}`:                                         `{"api_key": [removed], "port": 5432}`,
		"DB_PASSWORD: 'x y' rest":                                                      "DB_PASSWORD: [removed] rest",
		"GET /cb?token=abc123&page=2":                                                  "GET /cb?token=[removed]&page=2",
		"Authorization: Bearer abc.def":                                                "Authorization: Bearer [removed]",
		"sent bearer 0123456789abcdef ok":                                              "sent bearer [removed] ok",
		"mqtts://till:s3cr3t@broker.example:8883/x":                                    "mqtts://till:[removed]@broker.example:8883/x",
		"tool --token abcd run":                                                        "tool --token [removed] run",
		"key AKIAABCDEFGHIJKLMNOP used":                                                "key [removed] used",
		"jwt eyJhbGciOiJI.eyJzdWIiOiIx.SflKxwRJSM done":                                "jwt [removed] done",
		"a\n-----BEGIN RSA PRIVATE KEY-----\nMII\nx\n-----END RSA PRIVATE KEY-----\nb": "a\n[removed]\nb",
		"-----BEGIN PRIVATE KEY-----\nMII cut short":                                   "[removed]",
		// Nothing secret in these: they must stay readable.
		"password incorrect for user till":                            "password incorrect for user till",
		"the token expired at 12:00":                                  "the token expired at 12:00",
		"https://armada.example:8443/a@b":                             "https://armada.example:8443/a@b",
		"check-in failed: timeout after 10s":                          "check-in failed: timeout after 10s",
		"-----BEGIN CERTIFICATE-----\nMII\n-----END CERTIFICATE-----": "-----BEGIN CERTIFICATE-----\nMII\n-----END CERTIFICATE-----",
	} {
		got, n := scrubText(in)
		if got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
		if (n > 0) != (in != want) {
			t.Errorf("%q: %d replacements", in, n)
		}
	}
}

func TestScrubbedJSON(t *testing.T) {
	b, n, err := scrubbedJSON(map[string]any{
		"psk": "coffee-shop", "wifi_password": "beans", "token_expires": "2027-01-01", "password": "", "n": int64(9007199254740993),
		"actions": []api.Action{{ID: "act_1", Args: []string{"sh", "-c", "curl -H 'Authorization: Bearer zzzzzz' https://x"}, Output: "<ok> password=beans"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, gone := range []string{"coffee-shop", "beans", "zzzzzz"} {
		if strings.Contains(s, gone) {
			t.Errorf("%q is still there: %s", gone, s)
		}
	}
	for _, kept := range []string{"2027-01-01", "9007199254740993", "act_1", "<ok>", `"password": ""`} {
		if !strings.Contains(s, kept) {
			t.Errorf("%q is gone: %s", kept, s)
		}
	}
	if n != 4 {
		t.Errorf("%d replaced", n)
	}
}
