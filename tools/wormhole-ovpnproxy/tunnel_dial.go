package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/xBounceIT/wormhole/tools/internal/sockstun"
)

// Keep address selection outside the CGO adapter so production tunnel dialing is
// exercised by the portable tests. Both SOCKS endpoints use the VPN's DNS.
type tunnelDialer struct {
	tunnel        sockstun.Dialer
	resolver      tunnelDNSResolver
	browserRoutes *sockstun.BrowserRoutes
	direct        sockstun.Dialer
}

func (d tunnelDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Unmap().Is4() {
			if !d.resolver.hasV4 {
				return nil, tunnelDialFailure{stage: dialStageAddressFamily, err: fmt.Errorf("IPv4 destination %s requested but tunnel is IPv6-only", host)}
			}
		} else if !d.resolver.hasV6 {
			return nil, tunnelDialFailure{stage: dialStageAddressFamily, err: fmt.Errorf("IPv6 destination %s requested but tunnel is IPv4-only", host)}
		}
		return d.connect(ctx, network, port, []netip.Addr{ip}, true)
	}

	host = strings.TrimSuffix(host, ".")
	publicHost := sockstun.PublicDNSName(host) && (d.browserRoutes == nil || !d.browserRoutes.ProtectsName(host))
	if !publicHost {
		d.resolver.fallback = false
	}
	addrs, err := d.resolver.LookupContextHost(ctx, host)
	if err != nil {
		return nil, tunnelDialFailure{stage: dialStageDNS, err: fmt.Errorf("resolve %s through tunnel DNS: %w", host, err)}
	}
	var targets []netip.Addr
	for _, address := range addrs {
		ip, err := netip.ParseAddr(address)
		if err != nil || ip.Unmap().Is4() && !d.resolver.hasV4 || ip.Unmap().Is6() && !d.resolver.hasV6 {
			continue
		}
		targets = append(targets, ip)
	}
	if len(targets) == 0 {
		return nil, tunnelDialFailure{stage: dialStageAddressFamily, err: fmt.Errorf("no addresses of installed family (v4=%v v6=%v) for %s", d.resolver.hasV4, d.resolver.hasV6, host)}
	}
	return d.connect(ctx, network, port, targets, publicHost)
}

func (d tunnelDialer) connect(ctx context.Context, network, port string, ips []netip.Addr, publicHost bool) (net.Conn, error) {
	policy := d.browserRoutes
	if !publicHost {
		policy = nil
	}
	targets, direct := policy.SelectTargets(ips, port)
	if direct {
		d.tunnel = d.direct
	}
	conn, err := sockstun.DialTargets(ctx, d.tunnel, network, targets)
	if err != nil {
		return conn, tunnelDialFailure{stage: dialStageConnect, err: err}
	}
	return conn, nil
}
