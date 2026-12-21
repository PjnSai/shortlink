package clicks

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	"github.com/PjnSai/shortlink/internal/store"
)

// Referrer hosts that aren't real host names. "other" also holds hosts
// past the daily limit, which the store applies.
const (
	HostDirect = store.ReferrerDirect
	HostOther  = store.ReferrerOther
)

const maxHostLength = 253

// referrerHost keeps only the host of the Referer header. Paths and queries
// can hold personal details, so they're never kept.
func referrerHost(raw string) string {
	if raw == "" {
		return HostDirect
	}
	u, err := url.Parse(raw)
	if err != nil {
		return HostOther
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if !plainHost(host) {
		return HostOther
	}
	return host
}

// plainHost accepts dotted ASCII names and IP addresses. Single labels
// (localhost, intranet names) go under "other", which also stops a host
// called "direct" or "other" mixing with those buckets.
func plainHost(h string) bool {
	if h == "" || len(h) > maxHostLength || !strings.ContainsAny(h, ".:") {
		return false
	}
	for _, c := range h {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '-' && c != ':' {
			return false
		}
	}
	return true
}

func isPreview(bots []string, userAgent string) bool {
	if userAgent == "" {
		return false
	}
	ua := strings.ToLower(userAgent)
	for _, b := range bots {
		if strings.Contains(ua, b) {
			return true
		}
	}
	return false
}

// shortestBotName stops a line like "a" from turning every visit into a preview.
const shortestBotName = 4

// LoadPreviewBots reads one User-Agent substring per line. Blank lines and
// lines starting with # are skipped. Matching ignores case.
func LoadPreviewBots(path string) ([]string, error) {
	f, err := os.Open(path) //nolint:gosec // path comes from the operator's own PREVIEW_BOTS_FILE setting
	if err != nil {
		return nil, fmt.Errorf("reading preview bot list: %w", err)
	}
	defer func() { _ = f.Close() }()
	return parsePreviewBots(f)
}

func parsePreviewBots(r io.Reader) ([]string, error) {
	var bots []string
	sc := bufio.NewScanner(r)
	line := 0
	for sc.Scan() {
		line++
		s := strings.TrimSpace(sc.Text())
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if len(s) < shortestBotName {
			return nil, fmt.Errorf("preview bot list line %d: %q is too short to match safely", line, s)
		}
		bots = append(bots, strings.ToLower(s))
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("reading preview bot list: %w", err)
	}
	if len(bots) == 0 {
		return nil, errors.New("preview bot list is empty")
	}
	return bots, nil
}
