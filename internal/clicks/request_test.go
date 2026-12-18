package clicks

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestReferrerHost(t *testing.T) {
	tests := []struct {
		referer string
		want    string
	}{
		{"", HostDirect},
		{"https://News.Example.org/story?id=42&email=a@b.c", "news.example.org"},
		{"https://www.example.com:8443/path", "www.example.com"},
		{"https://example.com./", "example.com"},
		{"android-app://com.google.android.gm/", "com.google.android.gm"},
		{"http://[2001:db8::1]/x", "2001:db8::1"},
		{"http://192.0.2.10/", "192.0.2.10"},
		{"https://localhost/", HostOther},
		{"https://direct/", HostOther},
		{"not a url at all", HostOther},
		{"https://ex%41mple.com/", HostOther},
		{"https://xn--80ak6aa92e.com/", "xn--80ak6aa92e.com"},
		{"https://bad_host!.com/", HostOther},
		{"https://" + strings.Repeat("a.", 130) + "com/", HostOther},
		{"/relative/path", HostOther},
	}
	for _, tt := range tests {
		if got := referrerHost(tt.referer); got != tt.want {
			t.Errorf("referrerHost(%q) = %q, want %q", tt.referer, got, tt.want)
		}
	}
}

func TestIsPreview(t *testing.T) {
	bots := []string{"whatsapp", "discordbot"}
	tests := []struct {
		ua   string
		want bool
	}{
		{"WhatsApp/2.23.20.0", true},
		{"Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)", true},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Safari/604.1", false},
		{"", false},
	}
	for _, tt := range tests {
		if got := isPreview(bots, tt.ua); got != tt.want {
			t.Errorf("isPreview(%q) = %v, want %v", tt.ua, got, tt.want)
		}
	}
}

func TestParsePreviewBots(t *testing.T) {
	bots, err := parsePreviewBots(strings.NewReader("# comment\n\n  WhatsApp  \nSlackbot\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(bots) != 2 || bots[0] != "whatsapp" || bots[1] != "slackbot" {
		t.Errorf("bots = %q", bots)
	}

	for name, input := range map[string]string{
		"too short": "WhatsApp\nbot\n",
		"empty":     "# nothing here\n",
	} {
		if _, err := parsePreviewBots(strings.NewReader(input)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestShippedPreviewBotListLoads(t *testing.T) {
	bots, err := LoadPreviewBots(filepath.Join("..", "..", "config", "preview-bots.txt"))
	if err != nil {
		t.Fatal(err)
	}
	for _, ua := range []string{
		"WhatsApp/2.23.20.0",
		"Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
		"Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)",
		"Twitterbot/1.0",
		"LinkedInBot/1.0 (compatible; Mozilla/5.0; Apache-HttpClient +http://www.linkedin.com)",
		"facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
		"TelegramBot (like TwitterBot)",
	} {
		if !isPreview(bots, ua) {
			t.Errorf("%q not treated as a preview", ua)
		}
	}
	for _, ua := range []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
		"Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
	} {
		if isPreview(bots, ua) {
			t.Errorf("browser %q treated as a preview", ua)
		}
	}
}

func TestLoadPreviewBotsMissingFile(t *testing.T) {
	_, err := LoadPreviewBots(filepath.Join(t.TempDir(), "nope.txt"))
	if err == nil || !strings.Contains(err.Error(), "preview bot list") {
		t.Errorf("error = %v", err)
	}
}
