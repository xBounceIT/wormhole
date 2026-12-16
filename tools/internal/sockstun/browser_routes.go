package sockstun

import (
	"net"
	"net/netip"
	"strings"

	"golang.org/x/net/publicsuffix"
)

type browserRoute struct {
	prefix netip.Prefix
	direct bool
}

type BrowserRoutes struct {
	domains          []string
	rules            []browserRoute
	protected        []netip.Prefix
	splitV4, splitV6 bool
}

// Only an explicit VPN route establishes split routing for destinations outside
// that prefix. An exclusions-only profile permits just its explicit exclusions.
func ParseBrowserRoutes(snapshot string, dns []netip.Addr) *BrowserRoutes {
	p := &BrowserRoutes{}
	for line := range strings.Lines(snapshot) {
		kind, cidr, ok := strings.Cut(strings.TrimSuffix(line, "\n"), " ")
		if kind == "domain" {
			if !ok || !p.ProtectDomains(cidr) {
				return nil
			}
			continue
		}
		prefix, err := netip.ParsePrefix(cidr)
		if !ok || err != nil || prefix.Addr().Is4In6() {
			return nil
		}
		switch kind {
		case "protect":
			p.protected = append(p.protected, prefix.Masked())
		case "vpn", "direct":
			if prefix != prefix.Masked() {
				return nil
			}
			p.add(prefix, kind == "direct")
		default:
			return nil
		}
	}
	if len(p.rules) == 0 {
		return nil
	}
	for _, addr := range dns {
		if !addr.IsValid() {
			continue
		}
		p.protected = append(p.protected, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return p
}

func (p *BrowserRoutes) add(prefix netip.Prefix, direct bool) {
	p.rules = append(p.rules, browserRoute{prefix.Masked(), direct})
	if !direct && prefix.Bits() > 0 {
		if prefix.Addr().Is4() {
			p.splitV4 = true
		} else {
			p.splitV6 = true
		}
	}
}

// IsGlobalUnicast also accepts shared, reserved and documentation space.
var nonPublicNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

var globalIPv6Unicast = netip.MustParsePrefix("2000::/3")

func (p *BrowserRoutes) Direct(ip netip.Addr) bool {
	if ip.Zone() != "" || ip.Is4In6() || !ip.IsGlobalUnicast() || ip.IsPrivate() || (ip.Is6() && !globalIPv6Unicast.Contains(ip)) {
		return false
	}
	for _, prefix := range nonPublicNetworks {
		if prefix.Contains(ip) {
			return false
		}
	}
	for _, prefix := range p.protected {
		if prefix.Contains(ip) {
			return false
		}
	}
	direct := ip.Is4() && p.splitV4 || ip.Is6() && p.splitV6
	best := -1
	for _, r := range p.rules {
		if r.prefix.Contains(ip) && (r.prefix.Bits() > best || r.prefix.Bits() == best && !r.direct) {
			best, direct = r.prefix.Bits(), r.direct
		}
	}
	return direct
}

func PublicDNSName(host string) bool {
	// Single-label names, private suffixes (.local/.internal/.corp), literals and
	// reverse zones must stay with the VPN's own DNS. An ICANN suffix alone is not
	// a host; require a registrable domain as well.
	host = strings.ToLower(host)
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range []byte(label) {
			if c != '-' && c != '_' && (c < 'a' || c > 'z') && (c < '0' || c > '9') {
				return false
			}
		}
	}
	if _, err := netip.ParseAddr(host); err == nil || strings.HasSuffix(host, ".arpa") || strings.HasSuffix(host, ".onion") {
		return false
	}
	suffix, icann := publicsuffix.PublicSuffix(host)
	// Public hosting/CDN suffixes (cloudfront.net, github.io, etc.) are in the
	// PSL's PRIVATE section. Their parent ICANN suffix still makes them public.
	for !icann {
		_, parent, found := strings.Cut(suffix, ".")
		if !found {
			return false
		}
		suffix, icann = publicsuffix.PublicSuffix(parent)
	}
	return host != suffix
}

func (p *BrowserRoutes) Protect(prefix netip.Prefix) {
	p.protected = append(p.protected, prefix.Masked())
}

// SelectTargets classifies the original DNS address family before normalizing for
// TCP. A protected answer takes precedence over every off-tunnel candidate.
func (p *BrowserRoutes) SelectTargets(ips []netip.Addr, port string) ([]string, bool) {
	direct := p != nil && len(ips) > 0
	var protected []netip.Addr
	if p != nil {
		for _, ip := range ips {
			if !p.Direct(ip) {
				protected = append(protected, ip)
			}
		}
		if len(protected) != 0 {
			ips, direct = protected, false
		}
	}
	seen := make(map[netip.Addr]bool, len(ips))
	targets := make([]string, 0, len(ips))
	for _, ip := range ips {
		ip = ip.Unmap()
		if !seen[ip] {
			seen[ip] = true
			targets = append(targets, net.JoinHostPort(ip.String(), port))
		}
	}
	return targets, direct
}

// ProtectDomains records VPN-owned DNS suffixes, including public corporate names.
func (p *BrowserRoutes) ProtectDomains(value string) bool {
	domains := strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' || r == ';' || r == '\t' })
	if len(domains) == 0 {
		return false
	}
	for _, suffix := range domains {
		suffix = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(suffix), "*."), "."), ".")
		if len(suffix) == 0 || len(suffix) > 253 {
			return false
		}
		for _, label := range strings.Split(suffix, ".") {
			if len(label) == 0 || len(label) > 63 {
				return false
			}
			for _, ch := range label {
				if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_') {
					return false
				}
			}
		}
		p.domains = append(p.domains, suffix)
	}
	return true
}
func (p *BrowserRoutes) ProtectsName(host string) bool {
	host = strings.ToLower(host)
	for _, domain := range p.domains {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return true
		}
	}
	return false
}
