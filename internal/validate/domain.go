package validate

import (
	"net/netip"
	"net/url"

	"golang.org/x/net/publicsuffix"
)

// Domain reads a domain the admin wants to block and returns it the way link
// hosts are stored. Names that many unrelated sites share, such as co.uk and
// github.io, are refused.
func Domain(typed string) (string, error) {
	u, err := url.Parse("https://" + typed)
	if err != nil || u.Host != typed || u.Port() != "" {
		return "", invalid("Enter only a domain, like example.com.")
	}
	host, err := normaliseHost(u)
	if err != nil {
		return "", err
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return host, nil
	}
	if _, err := publicsuffix.EffectiveTLDPlusOne(host); err != nil {
		return "", notAllowed("Many separate sites share this domain. Enter one site's own domain, like someone.github.io.")
	}
	return host, nil
}
