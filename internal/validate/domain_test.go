package validate

import "testing"

func TestDomain(t *testing.T) {
	for typed, want := range map[string]string{
		"example.com":         "example.com",
		"EXAMPLE.com.":        "example.com",
		"a.b.example.co.uk":   "a.b.example.co.uk",
		"someone.github.io":   "someone.github.io",
		"b\u00fccher.example": "xn--bcher-kva.example",
		"8.8.8.8":             "8.8.8.8",
		"[2606:4700::1111]":   "2606:4700::1111",
		// Shared by many separate sites.
		"com": "", "co.uk": "", "github.io": "", "example": "",
		// Not just a domain.
		"": "", "https://example.com": "", "example.com/page": "", "example.com:80": "", "me@example.com": "",
		"example.com?q": "", "example.com#x": "", "*.example.com": "", "exa mple.com": "", "10.0.0.1": "", "%65xample.com": "",
	} {
		got, err := Domain(typed)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("Domain(%q) = %q, %v; want %q", typed, got, err, want)
		}
	}
}
