package validate

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

// LoadBlocklist reads one domain per line. Blank lines and lines starting
// with # are skipped.
func LoadBlocklist(path string) ([]string, error) {
	f, err := os.Open(path) //nolint:gosec // path comes from the operator's own BLOCKLIST_FILE setting
	if err != nil {
		return nil, fmt.Errorf("reading blocklist: %w", err)
	}
	defer func() { _ = f.Close() }()
	return parseBlocklist(f)
}

func parseBlocklist(r io.Reader) ([]string, error) {
	var domains []string
	sc := bufio.NewScanner(r)
	line := 0
	for sc.Scan() {
		line++
		s := strings.TrimSpace(sc.Text())
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		ascii, err := toASCII(strings.TrimSuffix(s, "."))
		if err != nil || ascii == "" || strings.ContainsAny(ascii, "/: ") {
			return nil, fmt.Errorf("blocklist line %d: %q is not a domain name", line, s)
		}
		domains = append(domains, ascii)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("reading blocklist: %w", err)
	}
	return domains, nil
}
