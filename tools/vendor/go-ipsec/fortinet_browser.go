package ipsec

import (
	"context"
	"net"
	"net/netip"
	"slices"

	"github.com/n0madic/go-ipsec/internal/ikev1"
)

// FortinetBrowserNetwork returns the authenticated route assignment for the current
// sidecar lifetime. DNS and protected destinations always use the inner VPN client.
type FortinetBrowserNetwork struct {
	Tunnel         FortinetClient
	Subnets, Local []netip.Prefix
	DNS            []netip.Addr
	Lifetime       context.Context
}

func BrowserNetwork(ctx context.Context, client FortinetClient) FortinetBrowserNetwork {
	if lan, ok := client.(*localLANClient); ok {
		client = lan.FortinetClient
	}
	n := FortinetBrowserNetwork{Tunnel: client, Lifetime: ctx}
	switch c := client.(type) {
	case *Client:
		s := c.curSession()
		if s == nil || c.cfg.AutoReconnect == nil || *c.cfg.AutoReconnect || c.cfg.AddressAssignment != 0 {
			return n
		}
		a := s.Assigned()
		n.Subnets = slices.Clone(a.Subnets)
		n.Local = []netip.Prefix{localPrefix(a.IP, net.IPMask(a.Netmask.AsSlice())), a.IP6}
		n.DNS = append(slices.Clone(a.DNS), a.DNS6...)
	case *legacyClient:
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.cfg.FortinetOptions == nil || c.cfg.FortinetOptions.AddressAssignment != 0 || len(c.browserSubnets) == 0 {
			return n
		}
		if c.retireBrowser != nil {
			c.retireBrowser()
		}
		n.Lifetime, c.retireBrowser = context.WithCancel(ctx)
		n.Subnets = slices.Clone(c.browserSubnets)
		n.Local = []netip.Prefix{c.browserLocal}
		n.DNS = slices.Clone(c.dns)
	}
	return n
}

func localPrefix(ip netip.Addr, mask net.IPMask) netip.Prefix {
	bits, size := mask.Size()
	if size != ip.BitLen() || len(mask) == 0 {
		bits = ip.BitLen()
	}
	return netip.PrefixFrom(ip, bits)
}
func legacyBrowserSubnets(cfg *ikev1.ModeCfgReply, address netip.Addr) ([]netip.Prefix, netip.Prefix) {
	if cfg == nil || cfg.InvalidSplitInclude {
		return nil, netip.Prefix{}
	}
	var routes []netip.Prefix
	for _, network := range cfg.SplitInclude {
		ip, ok := netip.AddrFromSlice(network.IP.To4())
		bits, size := network.Mask.Size()
		if !ok || size != 32 {
			return nil, netip.Prefix{}
		}
		routes = append(routes, netip.PrefixFrom(ip, bits).Masked())
	}
	return routes, localPrefix(address, net.IPMask(cfg.Netmask.To4()))
}

// Caller holds c.mu while installing the new security association.
func (c *legacyClient) updateBrowserSubnets(cfg *ikev1.ModeCfgReply, address netip.Addr, dns []netip.Addr) {
	subnets, local := legacyBrowserSubnets(cfg, address)
	if c.retireBrowser != nil && (!slices.Equal(c.browserSubnets, subnets) || c.browserLocal != local || !slices.Equal(c.dns, dns)) {
		c.retireBrowser()
		c.retireBrowser = nil
	}
	c.browserSubnets, c.browserLocal = subnets, local
}
