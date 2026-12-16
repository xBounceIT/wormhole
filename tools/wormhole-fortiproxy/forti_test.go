package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

// Both FortiGate XML layouts are seen in the wild. A previous parser that bound the
// assigned IP exclusively to the attribute form silently failed on the nested-element
// form (and vice versa), surfacing as "no assigned IPv4 address" even on successful
// logins. Lock both in.
func TestParseTunnelConfigXML_AttributeLayout(t *testing.T) {
	xml := []byte(`<sslvpn-tunnel mtu="1500" dpd-retry-interval="3">
		<ipv4 assigned-addr="10.212.134.205">
			<dns ip="10.0.0.1"/>
			<dns ip="10.0.0.2"/>
		</ipv4>
	</sslvpn-tunnel>`)
	got, err := parseTunnelConfigXML(xml)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.AssignedIP.String() != "10.212.134.205" {
		t.Errorf("assigned IP: got %q want 10.212.134.205", got.AssignedIP)
	}
	if got.MTU != 1500 {
		t.Errorf("mtu: got %d want 1500", got.MTU)
	}
	if len(got.DNS) != 2 {
		t.Errorf("dns count: got %d want 2", len(got.DNS))
	}
}

func TestParseTunnelConfigXML_NestedElementLayout(t *testing.T) {
	xml := []byte(`<sslvpn-tunnel mtu="1400">
		<ipv4>
			<assigned-addr ipv4="10.212.134.205"/>
			<dns ip="10.0.0.1"/>
		</ipv4>
	</sslvpn-tunnel>`)
	got, err := parseTunnelConfigXML(xml)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.AssignedIP.String() != "10.212.134.205" {
		t.Errorf("assigned IP: got %q want 10.212.134.205", got.AssignedIP)
	}
	if got.MTU != 1400 {
		t.Errorf("mtu: got %d want 1400", got.MTU)
	}
}

func TestParseTunnelConfigXML_NestedElementAddrAttr(t *testing.T) {
	// Some firmwares use `addr` instead of `ipv4` on the nested element.
	xml := []byte(`<sslvpn-tunnel>
		<ipv4>
			<assigned-addr addr="10.10.10.10"/>
		</ipv4>
	</sslvpn-tunnel>`)
	got, err := parseTunnelConfigXML(xml)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.AssignedIP.String() != "10.10.10.10" {
		t.Errorf("assigned IP: got %q want 10.10.10.10", got.AssignedIP)
	}
	if got.MTU != 1500 {
		t.Errorf("mtu default: got %d want 1500", got.MTU)
	}
}

func TestParseTunnelConfigXML_MissingAddress(t *testing.T) {
	xml := []byte(`<sslvpn-tunnel mtu="1500"><ipv4><dns ip="1.1.1.1"/></ipv4></sslvpn-tunnel>`)
	_, err := parseTunnelConfigXML(xml)
	if err == nil {
		t.Fatal("expected error for missing assigned IP, got nil")
	}
}

func TestParseChallenge_TextForm(t *testing.T) {
	body := `ret=2,reqid=1234,polid=5,grp=Engineering,portal=Main,magic=abc123,tokeninfo=`
	c := parseChallenge(body)
	if c == nil {
		t.Fatal("expected non-nil challenge for text form")
	}
	if c.form.Get("magic") != "abc123" {
		t.Errorf("magic: got %q want abc123", c.form.Get("magic"))
	}
	if c.form.Get("reqid") != "1234" {
		t.Errorf("reqid: got %q", c.form.Get("reqid"))
	}
	if c.form.Get("polid") != "5" {
		t.Errorf("polid: got %q", c.form.Get("polid"))
	}
}

func TestParseChallenge_HTMLForm(t *testing.T) {
	// Realistic FortiGate HTML 2FA prompt — attributes in various orders, double + single
	// quotes mixed, extra whitespace.
	body := `<html><body>
<form method="post" action="/remote/logincheck">
<input type="hidden" name="reqid" value="1234"/>
<input  type='hidden'  name='polid'  value='5' />
<input name="grp"     value="Engineering" type="hidden">
<input type="hidden" name="portal" value="Main"/>
<input type="hidden" name="magic" value="abc123"/>
<input type="text" name="code" placeholder="Code"/>
<input type="submit" value="Verify"/>
</form>
</body></html>`
	c := parseChallenge(body)
	if c == nil {
		t.Fatal("expected non-nil challenge for HTML form")
	}
	if c.form.Get("magic") != "abc123" {
		t.Errorf("magic: got %q want abc123", c.form.Get("magic"))
	}
	if c.form.Get("reqid") != "1234" {
		t.Errorf("reqid: got %q want 1234", c.form.Get("reqid"))
	}
	if c.form.Get("polid") != "5" {
		t.Errorf("polid: got %q want 5", c.form.Get("polid"))
	}
	if c.form.Get("grp") != "Engineering" {
		t.Errorf("grp: got %q want Engineering", c.form.Get("grp"))
	}
}

func TestParseChallenge_HTMLForm_SpacedAttributes(t *testing.T) {
	// Valid HTML: whitespace around `=` is allowed by the HTML spec. Locks W10 against
	// regression to a substring-based type=hidden check that misses this form.
	body := `<form>
<input  type = "hidden"   name = "reqid"   value = "9"  />
<input  type = 'hidden'   name = 'magic'   value = 'm1' />
<input  name = "polid"   value = "5"  type = "hidden" >
</form>`
	c := parseChallenge(body)
	if c == nil {
		t.Fatal("expected non-nil challenge for spaced-attribute HTML")
	}
	if c.form.Get("magic") != "m1" {
		t.Errorf("magic: got %q want m1", c.form.Get("magic"))
	}
	if c.form.Get("reqid") != "9" {
		t.Errorf("reqid: got %q want 9", c.form.Get("reqid"))
	}
	if c.form.Get("polid") != "5" {
		t.Errorf("polid: got %q want 5", c.form.Get("polid"))
	}
}

func TestChallengeRespond_TextUsesCodeField(t *testing.T) {
	body := `ret=2,reqid=1,magic=m`
	c := parseChallenge(body)
	if c == nil {
		t.Fatal("expected non-nil challenge")
	}
	cfg := config{Username: "alice"}
	c.respond("123456", cfg)
	if c.form.Get("code") != "123456" {
		t.Errorf("text form should write OTP to 'code'; got code=%q credential=%q",
			c.form.Get("code"), c.form.Get("credential"))
	}
	if c.form.Get("credential") != "" {
		t.Errorf("text form should NOT set credential; got %q", c.form.Get("credential"))
	}
}

func TestChallengeRespond_HTMLUsesCredentialField(t *testing.T) {
	body := `<form><input type="hidden" name="magic" value="m"/></form>`
	c := parseChallenge(body)
	if c == nil {
		t.Fatal("expected non-nil challenge")
	}
	cfg := config{Username: "alice"}
	c.respond("123456", cfg)
	if c.form.Get("credential") != "123456" {
		t.Errorf("HTML form should write OTP to 'credential'; got credential=%q code=%q",
			c.form.Get("credential"), c.form.Get("code"))
	}
	if c.form.Get("code") != "" {
		t.Errorf("HTML form should NOT set code; got %q", c.form.Get("code"))
	}
}

func TestParseChallenge_HTMLForm_ForwardsGrpid(t *testing.T) {
	// FortiGate HTML challenge typically uses `grpid` rather than `grp` — must be echoed
	// back or the challenge POST is rejected.
	body := `<form><input type="hidden" name="reqid" value="9"/>` +
		`<input type="hidden" name="grpid" value="7"/>` +
		`<input type="hidden" name="magic" value="m1"/></form>`
	c := parseChallenge(body)
	if c == nil {
		t.Fatal("expected non-nil challenge")
	}
	if c.form.Get("grpid") != "7" {
		t.Errorf("grpid: got %q want 7", c.form.Get("grpid"))
	}
}

func TestParseChallenge_HTMLWithoutMagic_NotAChallenge(t *testing.T) {
	// Plain login page with hidden inputs but no `magic` — should NOT be treated as a
	// challenge response, because that would cause us to POST a meaningless second
	// logincheck for every login page in the wild.
	body := `<html><body>
<form><input type="hidden" name="csrf_token" value="xyz"/></form>
</body></html>`
	c := parseChallenge(body)
	if c != nil {
		t.Errorf("expected nil (no magic field), got %v", c.form)
	}
}

func TestParseChallenge_NeitherFormat(t *testing.T) {
	// SVPNCOOKIE-success body has neither ret= nor hidden inputs.
	if parseChallenge(`<html><body>Welcome</body></html>`) != nil {
		t.Error("expected nil for non-challenge HTML")
	}
	if parseChallenge(`ret=1,error=bad-creds`) != nil {
		t.Error("expected nil for ret=1 (not a challenge)")
	}
	if parseChallenge(``) != nil {
		t.Error("expected nil for empty body")
	}
}

func TestStripHostBrackets(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"vpn.example.com", "vpn.example.com"}, // hostname unchanged
		{"10.0.0.1", "10.0.0.1"},               // IPv4 unchanged
		{"[2001:db8::1]", "2001:db8::1"},       // bracketed v6 stripped
		{"[::1]", "::1"},                       // shortest bracketed v6
		{"2001:db8::1", "2001:db8::1"},         // bare v6 unchanged (works with JoinHostPort)
		{"  [::1]  ", "::1"},                   // surrounding whitespace
		{"", ""},                               // empty
		{"[", "["},                             // unmatched bracket: pass-through
		{"]", "]"},
	}
	for _, tc := range cases {
		got := stripHostBrackets(tc.in)
		if got != tc.want {
			t.Errorf("stripHostBrackets(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestClassifyLoginBody(t *testing.T) {
	cases := []struct {
		name string
		body string
		want []string
	}{
		{"empty", ``, nil},
		{"login-page", `<html><body><form action="/remote/logincheck" method="post">` +
			`<input type="text" name="username"/>` +
			`<input type="password" name="credential"/></form></body></html>`,
			[]string{"login-page"}},
		{"saml", `<html><body><form action="https://idp.example.com/sso" method="post">` +
			`<input type="hidden" name="SAMLRequest" value="b64"/></form></body></html>`,
			[]string{"saml"}},
		{"ret-success", `ret=1,redir=/remote/portal`, []string{"ret=1"}},
		{"ret-fail", `ret=0,error=permission denied`, []string{"ret=0", "auth-error"}},
		{"challenge", `ret=2,reqid=1,polid=2,magic=abc`, []string{"ret=2", "has-magic"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyLoginBody([]byte(tc.body))
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("classifyLoginBody(%q) = %v, want %v", tc.body, got, tc.want)
			}
		})
	}
}

func TestRedactBody_ScrubsCredentials(t *testing.T) {
	authID := "opaque+auth/id="
	cookie := "opaque-cookie"
	cfg := config{Username: "alice", Password: "s3cr3t-pw", SamlAuthID: &authID, SvpnCookie: &cookie}
	body := "Hello alice, password s3cr3t-pw, auth opaque+auth/id=, query ?id=" + url.QueryEscape(authID) + ", cookie opaque-cookie\n\n   please retry"
	got := redactBody([]byte(body), cfg)
	if strings.Contains(got, "alice") {
		t.Errorf("username leaked into excerpt: %q", got)
	}
	if strings.Contains(got, "s3cr3t-pw") {
		t.Errorf("password leaked into excerpt: %q", got)
	}
	if strings.Contains(got, authID) || strings.Contains(got, url.QueryEscape(authID)) || strings.Contains(got, cookie) {
		t.Errorf("SAML material leaked into excerpt: %q", got)
	}
	if strings.Contains(got, "\n") {
		t.Errorf("whitespace not collapsed: %q", got)
	}
}

func TestRedactBody_Caps(t *testing.T) {
	got := redactBody([]byte(strings.Repeat("a", 1000)), config{})
	if r := []rune(got); len(r) > 256+len([]rune("…(truncated)")) {
		t.Errorf("excerpt not capped: %d runes", len(r))
	}
}

func TestRedactBody_ScrubsChallengeTokens(t *testing.T) {
	cfg := config{Username: "alice", Password: "s3cr3tpw"}
	// AJAX/text challenge tokens, an HTML hidden magic input, and a SAML blob — none of these
	// may survive into the excerpt even though they aren't the configured username/password.
	body := `ret=2,reqid=1234,magic=SECRET_MAGIC,tokeninfo=TInfo ` +
		`<input type="hidden" name="magic" value="HTML_MAGIC"/> ` +
		`<input type="hidden" name="SAMLResponse" value="BASE64SAML=="/> ` +
		`welcome alice your pw s3cr3tpw`
	got := redactBody([]byte(body), cfg)
	for _, leak := range []string{"SECRET_MAGIC", "TInfo", "HTML_MAGIC", "BASE64SAML", "alice", "s3cr3tpw"} {
		if strings.Contains(got, leak) {
			t.Errorf("secret %q leaked into excerpt: %q", leak, got)
		}
	}
	// Non-secret structure stays visible for diagnosis.
	if !strings.Contains(got, "ret=2") {
		t.Errorf("ret code should remain visible: %q", got)
	}
	if !strings.Contains(got, `name="magic"`) {
		t.Errorf("field name should remain visible: %q", got)
	}
}

func TestRedactBody_StructuralRedactionRunsBeforeCredScrub(t *testing.T) {
	// A credential that is a substring of HTML markup ("value", "name") must not corrupt the
	// markup before the structural value="…" redaction runs — otherwise the token leaks. Locks
	// the redaction ordering inside redactBody against a future reorder.
	cfg := config{Username: "value", Password: "name"}
	body := `<input type="hidden" name="magic" value="LIVE_TOKEN"/>`
	got := redactBody([]byte(body), cfg)
	if strings.Contains(got, "LIVE_TOKEN") {
		t.Errorf("token leaked when a credential overlaps markup: %q", got)
	}
}

func TestObtainFortinetCookie_SamlAuthIDExchange(t *testing.T) {
	authID := "alpha+beta/gamma="
	var gotPath, gotID string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotID = r.URL.Query().Get("id")
		http.SetCookie(w, &http.Cookie{Name: "SVPNCOOKIE", Value: "session-cookie", Path: "/remote"})
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	baseURL, _ := url.Parse(server.URL)
	baseURL.Path = "/"
	tunnelURL := baseURL.JoinPath("remote", "sslvpn-tunnel")
	jar, _ := cookiejar.New(nil)
	client := server.Client()
	client.Jar = jar
	cfg := config{SamlAuthID: &authID}

	if err := obtainFortinetCookie(context.Background(), client, jar, baseURL, tunnelURL, cfg); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotPath != "/remote/saml/auth_id" {
		t.Fatalf("path: got %q", gotPath)
	}
	if gotID != authID {
		t.Fatalf("auth ID: got %q want %q", gotID, authID)
	}
	if !hasSvpnCookie(jar, tunnelURL) {
		t.Fatal("SVPNCOOKIE was not stored for the tunnel path")
	}
}

func TestObtainFortinetCookie_SamlAuthIDIsAbsentFromErrors(t *testing.T) {
	authID := "opaque-secret-auth-id"
	baseURL, _ := url.Parse("https://vpn.example.com/")
	tunnelURL := baseURL.JoinPath("remote", "sslvpn-tunnel")
	jar, _ := cookiejar.New(nil)
	client := &http.Client{
		Jar: jar,
		Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
			return nil, fmt.Errorf("simulated failure for %s", request.URL)
		}),
	}

	err := obtainFortinetCookie(
		context.Background(), client, jar, baseURL, tunnelURL, config{SamlAuthID: &authID})
	if err == nil {
		t.Fatal("expected exchange failure")
	}
	if strings.Contains(err.Error(), authID) {
		t.Fatalf("auth ID leaked into error: %v", err)
	}
}

func TestFortinetSAMLReportsGatewayRejection(t *testing.T) {
	for _, tc := range []struct {
		name, redirect, want string
		status               int
	}{
		{"invalid ID", "", "SAML authentication ID exchange failed (HTTP 401)", http.StatusUnauthorized},
		{"host check", "/remote/hostcheck_install?user=private-user", "denied SSL VPN host check (HTTP 403)", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/remote/saml/auth_id" && tc.redirect != "" {
					http.Redirect(w, r, tc.redirect, http.StatusFound)
					return
				}
				http.Error(w, "private gateway response", tc.status)
			}))
			defer server.Close()
			base, err := url.Parse(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			jar, _ := cookiejar.New(nil)
			client := server.Client()
			client.Jar = jar
			authID := "private-id"
			err = obtainFortinetCookie(context.Background(), client, jar, base,
				base.JoinPath("remote", "sslvpn-tunnel"), config{SamlAuthID: &authID})
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "private") {
				t.Fatalf("expected a sanitized gateway rejection, got %v", err)
			}
		})
	}
}

func TestFortinetSAMLDiagnosticsLogOnlyResponseMetadata(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	stderr, debug := os.Stderr, debugLog
	os.Stderr, debugLog = writer, true
	t.Cleanup(func() { os.Stderr, debugLog = stderr, debug })
	id := "fixture-id"
	logResponseDiagnostics("saml-auth-id", &http.Response{
		StatusCode: 200, Header: http.Header{"Set-Cookie": {"fixture-cookie-name=fixture-value"}},
	}, []byte("private-browser-response ret=1234567"), config{SamlAuthID: &id})
	_ = writer.Close()
	log, err := io.ReadAll(reader)
	if err != nil || !strings.Contains(string(log), "status=200") ||
		strings.Contains(string(log), "private-browser-response") ||
		strings.Contains(string(log), "1234567") || strings.Contains(string(log), "fixture-cookie-name") {
		t.Fatal("expected only response metadata for browser authentication")
	}
}

func TestFortinetSAMLConfigurationErrorsOmitGatewayValues(t *testing.T) {
	const privateValue = "private-response-field"
	for _, tc := range []struct {
		name, location, want string
	}{
		{"redirect", "/%GG" + privateValue, "could not fetch FortiGate SSL VPN tunnel configuration"},
		{"XML", "", "FortiGate returned invalid SSL VPN tunnel configuration"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/remote/saml/auth_id":
					http.SetCookie(w, &http.Cookie{Name: "SVPNCOOKIE", Value: "fixture", Path: "/remote"})
					w.WriteHeader(http.StatusOK)
				case "/remote/fortisslvpn_xml":
					if tc.location != "" {
						w.Header().Set("Location", tc.location)
						w.WriteHeader(http.StatusFound)
						return
					}
					_, _ = fmt.Fprintf(w, "<config><ipv4 assigned-addr=%q/></config>", privateValue)
				default:
					t.Error("unexpected gateway endpoint")
				}
			}))
			defer server.Close()
			address := server.Listener.Addr().(*net.TCPAddr)
			authID := "fixture-id"
			_, err := fortiLogin(context.Background(), config{
				Host: address.IP.String(), Port: address.Port, SamlAuthID: &authID, TrustServerCertificate: true,
			})
			if err == nil || err.Error() != tc.want {
				t.Fatal("expected a fixed configuration diagnostic")
			}
		})
	}
}

func TestFortinetSAMLRedirectKeepsBrowserCredentialsAtTheGateway(t *testing.T) {
	authID := "private-one-shot-id"
	cookie := "private-session-cookie"
	var reachedFinish, reachedConfig, outside atomic.Bool
	unrelated := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		outside.Store(true)
	}))
	defer unrelated.Close()
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/remote/saml/auth_id":
			if r.URL.Query().Get("id") != authID {
				t.Error("auth ID missing from the gateway exchange")
			}
			http.Redirect(w, r, "/finish", http.StatusFound)
		case "/finish":
			reachedFinish.Store(true)
			if r.Referer() != "" {
				t.Error("auth ID exchange leaked its URL as a Referer")
			}
			http.Redirect(w, r, unrelated.URL, http.StatusFound)
		case "/remote/fortisslvpn_xml":
			reachedConfig.Store(true)
			if supplied, err := r.Cookie("SVPNCOOKIE"); err != nil || supplied.Value != cookie {
				t.Error("browser cookie missing from the gateway request")
			}
			http.Redirect(w, r, unrelated.URL+"/remote/fortisslvpn_xml", http.StatusFound)
		default:
			t.Error("unexpected gateway endpoint")
		}
	}))
	defer gateway.Close()
	host, port, err := net.SplitHostPort(gateway.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	_, err = fortiLogin(context.Background(), config{
		Host: host, Port: portNumber, SamlAuthID: &authID, TrustServerCertificate: true,
	})
	if err == nil || !reachedFinish.Load() || outside.Load() || strings.Contains(err.Error(), authID) {
		t.Fatalf("expected a sanitized exchange failure without contacting the unrelated server: %v", err)
	}
	_, err = fortiLogin(context.Background(), config{
		Host: host, Port: portNumber, SvpnCookie: &cookie, TrustServerCertificate: true,
	})
	if err == nil || !reachedConfig.Load() || outside.Load() || strings.Contains(err.Error(), cookie) {
		t.Fatalf("expected a sanitized configuration failure without contacting the unrelated server: %v", err)
	}
}

func TestObtainFortinetCookie_PreAuthenticatedCookieSkipsNetwork(t *testing.T) {
	baseURL, _ := url.Parse("https://vpn.example.com/")
	tunnelURL := baseURL.JoinPath("remote", "sslvpn-tunnel")
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	cookie := "embedded-session"

	if err := obtainFortinetCookie(context.Background(), client, jar, baseURL, tunnelURL, config{SvpnCookie: &cookie}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !hasSvpnCookie(jar, tunnelURL) {
		t.Fatal("supplied SVPNCOOKIE was not stored for the tunnel path")
	}
}

func TestObtainFortinetCookie_TraditionalCredentialsRemainSupported(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/remote/logincheck" {
			t.Fatalf("path: got %q", r.URL.Path)
		}
		if err := r.ParseForm(); err != nil {
			t.Fatalf("parse form: %v", err)
		}
		if r.Form.Get("username") != "alice" || r.Form.Get("credential") != "secret" {
			t.Fatal("traditional credentials were not posted")
		}
		http.SetCookie(w, &http.Cookie{Name: "SVPNCOOKIE", Value: "traditional-session", Path: "/remote"})
		_, _ = w.Write([]byte("ret=1"))
	}))
	defer server.Close()

	baseURL, _ := url.Parse(server.URL)
	baseURL.Path = "/"
	tunnelURL := baseURL.JoinPath("remote", "sslvpn-tunnel")
	jar, _ := cookiejar.New(nil)
	client := server.Client()
	client.Jar = jar
	cfg := config{Username: "alice", Password: "secret"}

	if err := obtainFortinetCookie(context.Background(), client, jar, baseURL, tunnelURL, cfg); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestStartFortinet_RejectsAmbiguousSamlCredentialsBeforeNetwork(t *testing.T) {
	authID := "opaque-auth-id"
	cookie := "opaque-cookie"
	tests := []config{
		{Host: "vpn.example.com", Port: 443, SamlAuthID: &authID, SvpnCookie: &cookie},
		{Host: "vpn.example.com", Port: 443, SamlAuthID: &authID, Username: "alice", Password: "secret"},
	}
	for _, cfg := range tests {
		_, _, _, err := startFortinet(context.Background(), func() {}, cfg)
		if err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
			t.Fatalf("expected mutual-exclusion error, got %v", err)
		}
	}
}

func TestFortiLoginCompletesAuthConfigAndTunnelUpgrade(t *testing.T) {
	paths := make(chan string, 4)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths <- r.URL.Path
		if r.UserAgent() != fortinetUserAgent {
			t.Errorf("user agent = %q", r.UserAgent())
		}
		switch r.URL.Path {
		case "/remote/logincheck":
			http.SetCookie(w, &http.Cookie{Name: "SVPNCOOKIE", Value: "session", Path: "/remote"})
			_, _ = io.WriteString(w, "ret=1")
		case "/remote/fortisslvpn_xml":
			_, _ = io.WriteString(w, `<sslvpn-tunnel mtu="1400"><ipv4 assigned-addr="10.0.0.2"><dns ip="10.0.0.1"/></ipv4></sslvpn-tunnel>`)
		case "/remote/sslvpn-tunnel":
			if !strings.Contains(r.Header.Get("Cookie"), "SVPNCOOKIE=session") {
				t.Errorf("tunnel cookie = %q", r.Header.Get("Cookie"))
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	serverURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, portText, err := net.SplitHostPort(serverURL.Host)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(portText)
	got, err := fortiLogin(context.Background(), config{
		Host:                   host,
		Port:                   port,
		Username:               "alice",
		Password:               "secret",
		TrustServerCertificate: true,
	})
	if err != nil {
		t.Fatalf("fortiLogin returned %v", err)
	}
	defer got.Conn.Close()
	if got.AssignedIP.String() != "10.0.0.2" || got.MTU != 1400 || len(got.DNS) != 1 {
		t.Fatalf("session = %#v", got)
	}
	for _, want := range []string{"/remote/logincheck", "/remote/fortisslvpn_xml", "/remote/sslvpn-tunnel"} {
		select {
		case path := <-paths:
			if path != want {
				t.Fatalf("path = %q, want %q", path, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("missing request for %s", want)
		}
	}
}

func TestBuildTLSConfigModesAndPinVerification(t *testing.T) {
	cfg, err := buildTLSConfig(config{Host: "vpn.example.test"})
	if err != nil || cfg.ServerName != "vpn.example.test" || cfg.MinVersion != tls.VersionTLS12 || cfg.InsecureSkipVerify {
		t.Fatalf("default TLS config = %#v, %v", cfg, err)
	}
	cfg, err = buildTLSConfig(config{Host: "vpn.example.test", TrustServerCertificate: true})
	if err != nil || !cfg.InsecureSkipVerify {
		t.Fatalf("trusted TLS config = %#v, %v", cfg, err)
	}

	invalid := "not-hex"
	if _, err := buildTLSConfig(config{ServerCertSha256Pin: &invalid}); err == nil {
		t.Fatal("invalid certificate pin was accepted")
	}
	short := "0102"
	if _, err := buildTLSConfig(config{ServerCertSha256Pin: &short}); err == nil {
		t.Fatal("short certificate pin was accepted")
	}

	rawCertificate := []byte("certificate bytes")
	want := sha256.Sum256(rawCertificate)
	pin := hex.EncodeToString(want[:])
	cfg, err = buildTLSConfig(config{Host: "vpn.example.test", ServerCertSha256Pin: &pin})
	if err != nil || cfg.VerifyConnection == nil || !cfg.InsecureSkipVerify {
		t.Fatalf("pinned TLS config = %#v, %v", cfg, err)
	}
	if err := cfg.VerifyConnection(tls.ConnectionState{}); err == nil {
		t.Fatal("pin verifier accepted no peer certificate")
	}
	if err := cfg.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Raw: []byte("wrong")}}}); err == nil {
		t.Fatal("pin verifier accepted the wrong certificate")
	}
	if err := cfg.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Raw: rawCertificate}}}); err != nil {
		t.Fatalf("pin verifier rejected matching certificate: %v", err)
	}
}

func TestBytesEqual(t *testing.T) {
	if !bytesEqual([]byte{1, 2}, []byte{1, 2}) || bytesEqual([]byte{1}, []byte{1, 2}) || bytesEqual([]byte{1, 2}, []byte{1, 3}) {
		t.Fatal("bytesEqual returned an incorrect result")
	}
}

func TestCookieDiagnosticsAndHeader(t *testing.T) {
	jar, _ := cookiejar.New(nil)
	target, _ := url.Parse("https://vpn.example.test/remote/sslvpn-tunnel")
	if hasSvpnCookie(jar, target) {
		t.Fatal("empty cookie jar reported an SVPNCOOKIE")
	}
	jar.SetCookies(target, []*http.Cookie{{Name: "first", Value: "one", Path: "/remote"}, {Name: "SVPNCOOKIE", Value: "session", Path: "/remote"}})
	if got := cookieHeader(jar, target); got != "first=one; SVPNCOOKIE=session" {
		t.Fatalf("cookieHeader = %q", got)
	}
	if got := cookieNames(jar, target); !reflect.DeepEqual(got, []string{"first", "SVPNCOOKIE"}) {
		t.Fatalf("cookieNames = %#v", got)
	}
}

func TestReadBoundedBodyAcceptsLimitAndRejectsOverflow(t *testing.T) {
	got, err := readBoundedBody(strings.NewReader(strings.Repeat("a", maxResponseBody)), "test")
	if err != nil || len(got) != maxResponseBody {
		t.Fatalf("exact limit = %d bytes, %v", len(got), err)
	}
	if _, err := readBoundedBody(strings.NewReader(strings.Repeat("a", maxResponseBody+1)), "test"); err == nil {
		t.Fatal("overflowing body was accepted")
	}
	if _, err := readBoundedBody(errorReader{}, "test"); err == nil {
		t.Fatal("reader error was ignored")
	}
}

func TestObtainFortinetCookieHandlesTOTPChallenge(t *testing.T) {
	requests := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if requests == 1 {
			_, _ = io.WriteString(w, "ret=2,reqid=1234,magic=challenge")
			return
		}
		if len(r.Form.Get("code")) != 6 || r.Form.Get("magic") != "challenge" {
			t.Errorf("challenge form = %#v", r.Form)
		}
		http.SetCookie(w, &http.Cookie{Name: "SVPNCOOKIE", Value: "session", Path: "/remote"})
		_, _ = io.WriteString(w, "ret=1")
	}))
	defer server.Close()
	baseURL, _ := url.Parse(server.URL)
	baseURL.Path = "/"
	tunnelURL := baseURL.JoinPath("remote", "sslvpn-tunnel")
	jar, _ := cookiejar.New(nil)
	client := server.Client()
	client.Jar = jar
	secret := "JBSWY3DPEHPK3PXP"
	err := obtainFortinetCookie(context.Background(), client, jar, baseURL, tunnelURL, config{Username: "alice", Password: "secret", TotpSecret: &secret})
	if err != nil || requests != 2 {
		t.Fatalf("obtainFortinetCookie = %v after %d requests", err, requests)
	}
}

func TestObtainFortinetCookieRejectsMissingOrInvalidTOTP(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ret=2,reqid=1234,magic=challenge")
	}))
	defer server.Close()
	baseURL, _ := url.Parse(server.URL)
	baseURL.Path = "/"
	tunnelURL := baseURL.JoinPath("remote", "sslvpn-tunnel")
	for _, secret := range []*string{nil, func() *string { value := "not base32!"; return &value }()} {
		jar, _ := cookiejar.New(nil)
		client := server.Client()
		client.Jar = jar
		err := obtainFortinetCookie(context.Background(), client, jar, baseURL, tunnelURL, config{Username: "alice", Password: "secret", TotpSecret: secret})
		if err == nil {
			t.Fatal("invalid TOTP configuration was accepted")
		}
	}
}

func TestHTTPHelpersSurfaceTransportStatusAndBodyErrors(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("transport failed")
	})}
	if _, err := postForm(context.Background(), client, "post", ":", url.Values{}, config{}); err == nil {
		t.Fatal("postForm accepted an invalid URL")
	}
	if _, err := httpGet(context.Background(), client, "get", ":", config{}); err == nil {
		t.Fatal("httpGet accepted an invalid URL")
	}
	if _, err := postForm(context.Background(), client, "post", "https://example.test", url.Values{}, config{}); err == nil {
		t.Fatal("postForm ignored transport error")
	}
	if _, err := httpGet(context.Background(), client, "get", "https://example.test", config{}); err == nil {
		t.Fatal("httpGet ignored transport error")
	}

	client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 500, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("failure"))}, nil
	})
	if _, err := httpGet(context.Background(), client, "get", "https://example.test", config{}); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("httpGet status error = %v", err)
	}

	client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(errorReader{})}, nil
	})
	if _, err := postForm(context.Background(), client, "post", "https://example.test", url.Values{}, config{}); err == nil {
		t.Fatal("postForm ignored body read error")
	}
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

func TestBrowserFortinetAdvertisedRoutes(t *testing.T) {
	for _, tc := range []struct {
		block string
		split bool
	}{
		{`<split-tunnel-info><addr ip="10.0.0.0" mask="255.0.0.0"/></split-tunnel-info>`, true},
		{`<split-tunnel-info negate="1"><addr ip="1.1.1.0" mask="255.255.255.0"/></split-tunnel-info>`, true},
		{`<split-tunnel-info><addr ip="0.0.0.0" mask="0.0.0.0"/></split-tunnel-info>`, false},
		{`<split-tunnel-info><addr ip="10.0.0.0" mask="255.0.0.0"/><addr ip="1.2.3.4" mask="bad"/></split-tunnel-info>`, false},
		{`<split-tunnel-info negate="unrecognized"><addr ip="10.0.0.0" mask="255.0.0.0"/></split-tunnel-info>`, false},
	} {
		conf, err := parseTunnelConfigXML([]byte(`<sslvpn-tunnel><ipv4 assigned-addr="10.0.0.2"><dns ip="8.8.8.8"/>` + tc.block + "</ipv4></sslvpn-tunnel>"))
		if err != nil {
			t.Fatal(err)
		}
		if (conf.browserRoutes != nil) != tc.split || tc.split && (!conf.browserRoutes.Direct(netip.MustParseAddr("1.1.1.1")) || conf.browserRoutes.Direct(netip.MustParseAddr("8.8.8.8"))) {
			t.Fatalf("wrong policy for %s", tc.block)
		}
	}
}
