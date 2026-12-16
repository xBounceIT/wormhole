package sockstun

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
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type silentBrowserLog struct{}

func (silentBrowserLog) Logf(string, ...any) {}

func TestBrowserProviderEndpoints(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<title>Portal</title><img src="http://cdn.example.com/image.svg">`)
	}))
	defer origin.Close()
	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		fmt.Fprint(w, `<svg xmlns="http://www.w3.org/2000/svg" width="17" height="9"/>`)
	}))
	defer cdn.Close()
	vpn := DialFunc(func(ctx context.Context, n, a string) (net.Conn, error) {
		if a != "portal.internal:80" && a != "10.1.1.1:80" {
			return nil, errors.New("unreachable through VPN")
		}
		return (&net.Dialer{}).DialContext(ctx, n, origin.Listener.Addr().String())
	})
	direct := DialFunc(func(ctx context.Context, n, a string) (net.Conn, error) {
		if a != "151.101.1.1:80" {
			t.Errorf("unexpected off-tunnel destination %s", a)
			return nil, errors.New("unexpected address")
		}
		return (&net.Dialer{}).DialContext(ctx, n, cdn.Listener.Addr().String())
	})
	lookup := func(ctx context.Context, h string) ([]string, error) {
		switch h {
		case "cdn.example.com":
			return []string{"151.101.1.1"}, nil
		case "mixed.example.com":
			return []string{"151.101.1.1", "10.1.1.1"}, nil
		}
		return nil, errors.New("DNS unavailable")
	}
	routes := RoutesFromPrefixes([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, nil, nil)
	pair := WithBrowserRoutes(vpn, routes, lookup, func(context.Context) context.Context { return ctx })
	browser := pair.Browser.(browserDialer)
	browser.direct = direct
	pair.Browser = browser
	r, w := io.Pipe()
	defer r.Close()
	done := make(chan error, 1)
	go func() {
		err := ServeEndpoints(ctx, w, pair, nil, func(ctx context.Context, l net.Listener, d Dialer) error { return Serve(ctx, l, d, silentBrowserLog{}) })
		w.CloseWithError(err)
		done <- err
	}()
	var ready string
	var strictPort, browserPort int
	if _, err := fmt.Fscanln(bufio.NewReader(r), &ready, &strictPort, &browserPort); err != nil || ready != "READY" || strictPort == browserPort {
		t.Fatalf("invalid readiness: %v", err)
	}
	get := func(port int, host string) (string, error) {
		tr := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "socks5", Host: fmt.Sprintf("127.0.0.1:%d", port)})}
		defer tr.CloseIdleConnections()
		client := http.Client{Transport: tr, Timeout: 3 * time.Second}
		resp, err := client.Get("http://" + host + "/")
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		return string(body), err
	}
	for _, tc := range []struct {
		port       int
		host, body string
	}{{browserPort, "portal.internal", "Portal"}, {browserPort, "mixed.example.com", "Portal"}, {browserPort, "cdn.example.com", "<svg"}, {strictPort, "portal.internal", "Portal"}} {
		got, err := get(tc.port, tc.host)
		if err != nil || !strings.Contains(got, tc.body) {
			t.Fatalf("GET %s: %q, %v", tc.host, got, err)
		}
	}
	if _, err := get(strictPort, "cdn.example.com"); err == nil {
		t.Fatal("strict endpoint reached external CDN")
	}
	if binary := os.Getenv("WORMHOLE_TEST_SPLIT_ELECTRON"); binary != "" {
		command := exec.CommandContext(ctx, binary, "--no-sandbox", "../../../tests/fixtures/browser-split-route.cjs", fmt.Sprint(browserPort), t.TempDir())
		if out, err := command.CombinedOutput(); err != nil {
			t.Fatalf("Chromium: %v %s", err, out)
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("browser listeners did not retire")
	}
}
func TestDirectGateClosesStreamsAndRejectsFutureDials(t *testing.T) {
	var gate DirectGate
	ctx := context.Background()
	live := gate.Set(ctx, true)
	left, right := net.Pipe()
	defer right.Close()
	d := browserDialer{direct: DialFunc(func(context.Context, string, string) (net.Conn, error) { return left, nil }), routes: ParseBrowserRoutes("vpn 10.0.0.0/8", nil), directContext: func(context.Context) context.Context { return live }}
	stream, err := d.DialContext(ctx, "tcp", "1.1.1.1:443")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	gate.Set(ctx, false)
	right.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := right.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("stale direct connection: %v", err)
	}
	if _, err := d.DialContext(ctx, "tcp", "1.1.1.1:443"); err == nil {
		t.Fatal("expired peer used direct socket")
	}
	if renewed := gate.Set(ctx, true); renewed == live || renewed.Err() != nil {
		t.Fatal("new authentication did not create a fresh authorization")
	}
	gate.Set(ctx, false)
}

func TestBrowserProtectsDNSDomainsAndAddresses(t *testing.T) {
	p := ParseBrowserRoutes("vpn 10.0.0.0/8", nil)
	if !p.ProtectDomains("*.corp.example.com,second.example.com") || !p.ProtectsName("A.CORP.EXAMPLE.COM") || !p.ProtectsName("corp.example.com") || p.ProtectsName("notcorp.example.com") || p.ProtectDomains("mal*formed") {
		t.Fatal("invalid DNS suffix handling")
	}
	for _, ip := range []string{"::ffff:8.8.8.8", "2606:4700::1%12"} {
		if p.Direct(netip.MustParseAddr(ip)) {
			t.Fatal("ambiguous address allowed direct")
		}
	}
}

func TestBrowserDNSNeedsAllSupportedFamilies(t *testing.T) {
	for _, answer := range []string{"mixed", "empty-v6", "invalid-v6"} {
		peer := tunnelDNSPeer(t, func(_ string, q dnsmessage.Question) dnsmessage.Message {
			if q.Type == dnsmessage.TypeAAAA {
				if answer == "empty-v6" {
					return dnsmessage.Message{}
				}
				if answer == "invalid-v6" {
					return dnsmessage.Message{Header: dnsmessage.Header{RCode: dnsmessage.RCodeServerFailure}}
				}
			}
			return tunnelDNSAnswer(q)
		})
		lookup := LookupBrowserDNS(peer, []netip.Addr{netip.MustParseAddr("10.0.0.53")}, true, true)
		got, err := lookup(context.Background(), "cdn.example.com")
		if answer == "invalid-v6" {
			if err == nil || len(got) != 0 {
				t.Fatal("incomplete DNS authorized an off-tunnel destination")
			}
			continue
		}
		want := 1
		if answer == "mixed" {
			want = 2
		}
		if err != nil || len(got) != want {
			t.Fatalf("%s: %v %v", answer, got, err)
		}
	}
}

func TestBrowserDNSRespectsNegativeAnswerFromPreferredResolver(t *testing.T) {
	servers := []netip.Addr{netip.MustParseAddr("10.0.0.53"), netip.MustParseAddr("10.0.0.54")}
	for _, code := range []dnsmessage.RCode{dnsmessage.RCodeSuccess, dnsmessage.RCodeNameError} {
		peer := tunnelDNSPeer(t, func(endpoint string, q dnsmessage.Question) dnsmessage.Message {
			if endpoint != "10.0.0.53:53" {
				t.Error("authoritative negative answer retried on another resolver")
				return tunnelDNSAnswer(q)
			}
			return dnsmessage.Message{Header: dnsmessage.Header{RCode: code}}
		})
		if ips, err := LookupBrowserDNS(peer, servers, true, false)(context.Background(), "portal.example.com"); err == nil || len(ips) != 0 {
			t.Fatalf("negative DNS result: %v %v", ips, err)
		}
	}
}

func TestBrowserDNSRetriesTruncationOnlyOnce(t *testing.T) {
	udp := tunnelDNSPeer(t, func(_ string, _ dnsmessage.Question) dnsmessage.Message {
		return dnsmessage.Message{Header: dnsmessage.Header{Truncated: true}}
	})
	var calls []string
	peer := DialFunc(func(ctx context.Context, network, endpoint string) (net.Conn, error) {
		calls = append(calls, network)
		if network == "udp" {
			return udp(ctx, network, endpoint)
		}
		return nil, errors.New("TCP unavailable")
	})
	lookup := LookupBrowserDNS(peer, []netip.Addr{netip.MustParseAddr("10.0.0.53")}, true, false)
	if _, err := lookup(context.Background(), "cdn.example.com"); err == nil || strings.Join(calls, ",") != "udp,tcp" {
		t.Fatalf("DNS retries: %v, %v", calls, err)
	}
}
