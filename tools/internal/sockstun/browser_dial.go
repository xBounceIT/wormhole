package sockstun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// BrowserDialers keeps the existing SOCKS endpoint strict even when another
// lease on the same sidecar is an integrated browser.
type BrowserDialers struct {
	Dialer
	Browser Dialer
}

type DialFunc func(context.Context, string, string) (net.Conn, error)

func (f DialFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

// RoutesFromPrefixes consumes an entire provider policy. One invalid route
// disables split routing for that session instead of dropping a protected subnet.
func RoutesFromPrefixes(include, exclude []netip.Prefix, protected []netip.Addr) *BrowserRoutes {
	p := &BrowserRoutes{}
	full4, full6 := false, false
	for _, group := range []struct {
		prefixes []netip.Prefix
		direct   bool
	}{{include, false}, {exclude, true}} {
		for _, prefix := range group.prefixes {
			if !prefix.IsValid() || prefix.Addr().Is4In6() {
				return nil
			}
			p.add(prefix, group.direct)
			if !group.direct && prefix.Bits() == 0 {
				if prefix.Addr().Is4() {
					full4 = true
				} else {
					full6 = true
				}
			}
		}
	}
	if len(exclude) == 0 && (!p.splitV4 || full4) && (!p.splitV6 || full6) {
		return nil
	}
	for _, addr := range protected {
		if addr.IsValid() {
			p.Protect(netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return p
}

// IPv4Route accepts both CIDR lengths and contiguous dotted masks.
func IPv4Route(address, mask string) netip.Prefix {
	if p, err := netip.ParsePrefix(address + "/" + mask); err == nil && p.Addr().Is4() {
		return p.Masked()
	}
	ip, err := netip.ParseAddr(address)
	m, e := netip.ParseAddr(mask)
	if err != nil || e != nil || !ip.Is4() || !m.Is4() {
		return netip.Prefix{}
	}
	bits, size := net.IPMask(m.AsSlice()).Size()
	if size != 32 {
		return netip.Prefix{}
	}
	return netip.PrefixFrom(ip, bits).Masked()
}

// LookupBrowserDNS reads the supported address families before selecting the route. The caller
// supplies a VPN socket for both DNS transports. No OS resolver participates.
func LookupBrowserDNS(dns Dialer, servers []netip.Addr, ipv4, ipv6 bool) func(context.Context, string) ([]string, error) {
	var types []dnsmessage.Type
	if ipv4 {
		types = append(types, dnsmessage.TypeA)
	}
	if ipv6 {
		types = append(types, dnsmessage.TypeAAAA)
	}
	return func(ctx context.Context, host string) ([]string, error) {
		for _, server := range servers {
			if !server.IsValid() || (server.Is4() && !ipv4) || (server.Is6() && !ipv6) {
				continue
			}
			endpoint := net.JoinHostPort(server.String(), "53")
			var addresses []string
			complete := true
			for _, family := range types {
				query, cancel := context.WithTimeout(ctx, time.Second)
				answers, err := lookupDNSFamilyOver(query, dns, endpoint, host, family, "udp")
				cancel()
				if err != nil && !errors.Is(err, errDNSNameNotFound) && !errors.Is(err, errNoDNSAddress) && ctx.Err() == nil {
					query, cancel = context.WithTimeout(ctx, 2*time.Second)
					answers, err = lookupDNSFamilyOver(query, dns, endpoint, host, family, "tcp")
					cancel()
				}
				if errors.Is(err, errDNSNameNotFound) {
					return nil, err
				}
				if err != nil && !errors.Is(err, errNoDNSAddress) {
					complete = false
					break
				}
				addresses = append(addresses, answers...)
			}
			if !complete && len(addresses) > 0 {
				return nil, errors.New("incomplete answer from VPN DNS")
			}
			if complete {
				if len(addresses) == 0 {
					return nil, errNoDNSAddress
				}
				return addresses, nil
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
		return nil, errors.New("no usable answer from VPN DNS")
	}
}

// DirectGate revokes current off-tunnel streams on peer expiry or reauthentication.
// A later successful authentication starts a separate generation.
type DirectGate struct {
	mu     sync.Mutex
	ctx    context.Context
	cancel context.CancelFunc
}

func (g *DirectGate) Set(parent context.Context, allowed bool) context.Context {
	return g.SetUntil(parent, allowed, time.Time{})
}
func (g *DirectGate) SetUntil(parent context.Context, allowed bool, expiry time.Time) context.Context {
	g.mu.Lock()
	defer g.mu.Unlock()
	if parent.Err() != nil || (!expiry.IsZero() && !time.Now().Before(expiry)) {
		allowed = false
	}
	if g.ctx != nil {
		deadline, _ := g.ctx.Deadline()
		if !allowed || (!expiry.IsZero() && !expiry.Equal(deadline)) {
			g.cancel()
			g.ctx = nil
		}
	}
	if allowed && g.ctx == nil {
		if expiry.IsZero() {
			g.ctx, g.cancel = context.WithCancel(parent)
		} else {
			g.ctx, g.cancel = context.WithDeadline(parent, expiry)
		}
	}
	return g.ctx
}

type scopedConn struct {
	net.Conn
	stop func() bool
}

func (c *scopedConn) Close() error { c.stop(); return c.Conn.Close() }
func (c *scopedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func WithBrowserRoutes(vpn Dialer, routes *BrowserRoutes, lookup func(context.Context, string) ([]string, error), directContext func(context.Context) context.Context) BrowserDialers {
	if routes == nil {
		return BrowserDialers{Dialer: vpn}
	}
	return BrowserDialers{vpn, browserDialer{vpn, &net.Dialer{}, routes, lookup, directContext}}
}

type browserDialer struct {
	vpn, direct   Dialer
	routes        *BrowserRoutes
	lookup        func(context.Context, string) ([]string, error)
	directContext func(context.Context) context.Context
}

func (d browserDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	var addresses []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		addresses = append(addresses, ip)
	} else {
		host = strings.TrimSuffix(host, ".")
		if !PublicDNSName(host) || d.routes.ProtectsName(host) {
			return d.vpn.DialContext(ctx, network, address)
		}
		answers, err := d.lookup(ctx, host)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			// Preserve the provider's in-tunnel DNS path for inconclusive replies.
			return d.vpn.DialContext(ctx, network, address)
		}
		for _, answer := range answers {
			ip, err := netip.ParseAddr(answer)
			if err != nil {
				return nil, errors.New("invalid VPN DNS address")
			}
			addresses = append(addresses, ip)
		}
	}
	targets, direct := d.routes.SelectTargets(addresses, port)
	if !direct {
		return DialTargets(ctx, d.vpn, network, targets)
	}
	active := d.directContext(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if active == nil || active.Err() != nil {
		return nil, errors.New("browser VPN route is inactive")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(active, cancel)
	defer stop()
	conn, err := DialTargets(ctx, d.direct, network, targets)
	if err != nil {
		return nil, err
	}
	if err = active.Err(); err != nil {
		conn.Close()
		return nil, err
	}
	return &scopedConn{conn, context.AfterFunc(active, func() { conn.Close() })}, nil
}

type browserEndpointKey struct{}

// ServeEndpoints publishes both ports atomically and retires all accepted
// streams before the caller destroys the underlying VPN stack.
func ServeEndpoints(ctx context.Context, output io.Writer, vpn Dialer, arm func(), serve func(context.Context, net.Listener, Dialer) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	strict, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer strict.Close()
	ports := fmt.Sprint(strict.Addr().(*net.TCPAddr).Port)
	pair, split := vpn.(BrowserDialers)
	split = split && pair.Browser != nil
	var browser net.Listener
	if split {
		browser, err = net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return err
		}
		defer browser.Close()
		ports += fmt.Sprintf(" %d", browser.Addr().(*net.TCPAddr).Port)
	}
	if _, err = fmt.Fprintf(output, "READY %s\n", ports); err != nil {
		return err
	}
	if arm != nil {
		arm()
	}
	run := func(ctx context.Context, ln net.Listener, d Dialer) error {
		stop := context.AfterFunc(ctx, func() { ln.Close() })
		defer stop()
		return serve(ctx, ln, d)
	}
	if split {
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer cancel()
			run(context.WithValue(ctx, browserEndpointKey{}, true), browser, pair.Browser)
		}()
		defer func() { cancel(); <-done }()
	}
	return run(ctx, strict, vpn)
}
