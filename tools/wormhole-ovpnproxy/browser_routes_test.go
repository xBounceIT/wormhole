package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xBounceIT/wormhole/tools/internal/sockstun"
)

func TestBrowserSplitRouteSelection(t *testing.T) {
	const split = "vpn 10.0.0.0/8\nvpn 8.0.0.0/8\nprotect 9.9.9.7/24\n"
	for _, tc := range []struct {
		policy, ip string
		direct     bool
	}{
		{split, "1.1.1.1", true}, {split, "8.8.8.8", false}, {split, "9.9.9.9", false},
		{split, "4.4.4.4", false}, // pushed resolver
		{split, "10.1.2.3", false}, {split, "172.20.1.2", false}, {split, "127.0.0.1", false},
		{split, "169.254.169.254", false}, {split, "100.64.1.1", false},
		{split, "0.1.2.3", false}, {split, "224.1.2.3", false}, {split, "255.255.255.255", false},
		{split, "2606:4700::1111", false},
		{"vpn fd00::/8\n", "2606:4700::1111", true}, {"vpn fd00::/8\n", "fd01::1", false},
		{"vpn fd00::/8\n", "64:ff9b::a00:1", false}, {"vpn fd00::/8\n", "fe80::1", false},
		{split + "vpn 0.0.0.0/0\n", "1.1.1.1", false},
		{"vpn 0.0.0.0/1\nvpn 128.0.0.0/1\n", "151.101.1.1", false},
		{split + "direct 8.8.8.0/24\n", "8.8.8.8", true},
		{split + "direct 8.0.0.0/8\n", "8.8.8.8", false},
		{"direct 1.1.1.1/32\n", "1.1.1.2", false},
		{"direct 1.1.1.1/32\n", "1.1.1.1", true},
		{"", "1.1.1.1", false}, {"protect 10.0.0.2/32\n", "1.1.1.1", false},
		{split + "vpn bad/24\n", "1.1.1.1", false}, {split + "unknown 8.8.8.8/32\n", "1.1.1.1", false},
		{split + "vpn 8.0.0.1/8\n", "1.1.1.1", false},
	} {
		p := sockstun.ParseBrowserRoutes(tc.policy, []netip.Addr{netip.MustParseAddr("4.4.4.4")})
		if got := p != nil && p.Direct(netip.MustParseAddr(tc.ip)); got != tc.direct {
			t.Errorf("routes %q for %s: direct=%v, want %v", tc.policy, tc.ip, got, tc.direct)
		}
	}
}

func TestBrowserSOCKSServesInternalPageAndExternalResource(t *testing.T) {
	// Each network has its own HTTP server. The dialers translate only the
	// numeric addresses that are reachable on that network into local fixtures.
	const cdn = "http://cdn.example.com/image.svg"
	const page = `<html><title>Portal</title><img src="` + cdn + `"></html>`
	const image = `<svg xmlns="http://www.w3.org/2000/svg" width="17" height="9"/>`
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, page)
	}))
	defer internal.Close()
	external := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		fmt.Fprint(w, image)
	}))
	defer external.Close()
	var tunnelCDNAttempts atomic.Int32
	tunnelDial := tunnelDNSDialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "151.101.1.1:80" {
			tunnelCDNAttempts.Add(1)
		}
		if addr == "151.101.1.2:80" {
			t.Error("failed direct connection retried through the tunnel")
		}
		if addr != "10.0.0.12:80" {
			return nil, errors.New("unreachable through VPN")
		}
		return (&net.Dialer{}).DialContext(ctx, network, internal.Listener.Addr().String())
	})
	osDial := tunnelDNSDialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "151.101.1.2:80" {
			return nil, errors.New("CDN offline")
		}
		if addr != "151.101.1.1:80" {
			t.Errorf("unexpected off-tunnel target %s", addr)
			return nil, errors.New("unexpected target")
		}
		return (&net.Dialer{}).DialContext(ctx, network, external.Listener.Addr().String())
	})
	primary := func(_ context.Context, host string) ([]string, error) {
		switch host {
		case "portal.internal":
			return []string{"10.0.0.12"}, nil
		case "cdn.example.com", "cdn.internal", "images.corp.example.com":
			return []string{"151.101.1.1"}, nil
		case "offline.example.com":
			return []string{"151.101.1.2"}, nil
		case "mixed.example.com":
			return []string{"151.101.1.1", "10.0.0.99"}, nil
		default:
			return nil, errors.New("DNS unavailable")
		}
	}
	vpn := tunnelDialer{tunnel: tunnelDial, resolver: tunnelDNSResolver{primary: primary, hasV4: true}}
	browser := vpn
	browser.browserRoutes = sockstun.ParseBrowserRoutes("vpn 10.0.0.0/8\ndomain corp.example.com\n", nil)
	browser.direct = osDial
	if conn, err := browser.DialContext(context.Background(), "tcp", "[::ffff:151.101.1.3]:80"); err == nil {
		conn.Close()
		t.Fatal("mapped IPv6 literal left the tunnel")
	}
	ctx, cancel := context.WithCancel(context.Background())
	pr, pw := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		pw.CloseWithError(serveVPN(ctx, vpnDialers{vpn, browser}, false, pw))
	}()
	defer cancel()
	defer pr.Close()
	var ready string
	var vpnPort, browserPort int
	if _, err := fmt.Fscanln(bufio.NewReader(pr), &ready, &vpnPort, &browserPort); err != nil || ready != "READY" || vpnPort == browserPort {
		t.Fatalf("readiness %s %d %d, %v", ready, vpnPort, browserPort, err)
	}
	client := func(port int) *http.Client {
		proxy := &url.URL{Scheme: "socks5", Host: fmt.Sprintf("127.0.0.1:%d", port)}
		transport := &http.Transport{Proxy: http.ProxyURL(proxy)}
		t.Cleanup(transport.CloseIdleConnections)
		return &http.Client{Transport: transport, Timeout: 3 * time.Second}
	}
	get := func(c *http.Client, target string) string {
		t.Helper()
		resp, err := c.Get(target)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	web, strict := client(browserPort), client(vpnPort)
	if get(web, "http://portal.internal/") != page || get(web, cdn) != image || get(strict, "http://portal.internal/") != page {
		t.Fatal("wrong network served the portal or its CDN resource")
	}
	// The Electron suite supplies its installed executable. Go-only builds
	// exercise the same listeners and servers with the HTTP client above.
	if electron := os.Getenv("WORMHOLE_TEST_SPLIT_ELECTRON"); electron != "" {
		probeCtx, stop := context.WithTimeout(ctx, 30*time.Second)
		defer stop()
		cmd := exec.CommandContext(probeCtx, electron, "--no-sandbox", "../../tests/fixtures/browser-split-route.cjs", strconv.Itoa(browserPort), t.TempDir())
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("Chromium CDN load: %v\n%s", err, output)
		}
	}
	if tunnelCDNAttempts.Load() != 0 {
		t.Fatal("browser tried to reach the CDN through the tunnel")
	}
	for _, host := range []string{"mixed.example.com", "cdn.internal", "images.corp.example.com", "missing.example.com", "offline.example.com"} {
		if resp, err := web.Get("http://" + host); err == nil {
			resp.Body.Close()
			t.Fatalf("unexpected off-tunnel access for %s", host)
		}
	}
	if resp, err := strict.Get(cdn); err == nil {
		resp.Body.Close()
		t.Fatal("ordinary VPN lease used the browser route")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("VPN shutdown did not close the SOCKS connections")
	}
	if resp, err := web.Get(cdn); err == nil {
		resp.Body.Close()
		t.Fatal("CDN stream survived VPN shutdown")
	}
}

func TestOpenVPNProtectedSuffixUsesOnlyPushedDNS(t *testing.T) {
	d := tunnelDialer{
		browserRoutes: sockstun.ParseBrowserRoutes("vpn 10.0.0.0/8\ndomain corp.example.com\n", nil),
		resolver: tunnelDNSResolver{hasV4: true, fallback: true,
			primary: func(context.Context, string) ([]string, error) { return nil, errors.New("VPN DNS unavailable") },
			tunnel: tunnelDNSDialFunc(func(context.Context, string, string) (net.Conn, error) {
				t.Fatal("protected name reached the fallback resolver")
				return nil, nil
			}),
		},
	}
	if _, err := d.DialContext(context.Background(), "tcp", "Assets.Corp.Example.Com.:443"); err == nil {
		t.Fatal("protected DNS failure was ignored")
	}
}
