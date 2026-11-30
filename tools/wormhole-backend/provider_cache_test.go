package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func providerCacheTestSnapshots(t *testing.T) (tunnelConfigSnapshot, tunnelConfigSnapshot) {
	t.Helper()
	dir := t.TempDir()
	const id = "11111111-2222-3333-8444-555555555555"
	return tunnelConfigSnapshot{databasePath: filepath.Join(dir, "first.db"), id: id},
		tunnelConfigSnapshot{databasePath: filepath.Join(dir, "second.db"), id: id}
}

func TestWatchguardDownloadedProfilesFollowWorkspaceAndAccount(t *testing.T) {
	for _, boundary := range []string{"workspace", "account"} {
		t.Run(boundary, func(t *testing.T) {
			first, second := providerCacheTestSnapshots(t)
			secondUser := "alice"
			if boundary == "account" {
				second, secondUser = first, "bob"
			}
			bundles := [][]byte{}
			for _, cert := range []string{"FIRST-CERT", "SECOND-CERT"} {
				bundles = append(bundles, testWatchguardBundle(t, map[string]string{
					"client.ovpn": "client\ndev tun\nca ca.crt\ncert client.crt\nkey client.pem\nremote firebox.example.test 443 tcp\n",
					"ca.crt":      "CA", "client.crt": cert, "client.pem": "KEY",
				}))
			}
			var downloads atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				switch req.URL.Query().Get("action") {
				case "sslvpn_logon":
					w.Header().Set("Content-Type", "application/xml")
					_, _ = w.Write([]byte(`<resp><logon_status>1</logon_status></resp>`))
				case "sslvpn_download":
					index := int(downloads.Add(1)) - 1
					if index >= len(bundles) {
						t.Error("warm reconnect attempted another profile download")
						http.Error(w, "extra download", http.StatusConflict)
						return
					}
					_, _ = w.Write(bundles[index])
				default:
					http.NotFound(w, req)
				}
			}))
			defer server.Close()
			address, _ := url.Parse(server.URL)
			port := mustTestPort(t, address.Port())
			for _, attempt := range []struct {
				snapshot tunnelConfigSnapshot
				account  string
				cert     string
				warm     bool
			}{
				{first, "alice", "FIRST-CERT", false},
				{second, secondUser, "SECOND-CERT", false},
				{first, "alice", "FIRST-CERT", true},
				{second, secondUser, "SECOND-CERT", true},
			} {
				raw, _ := json.Marshal(map[string]any{"Server": address.Hostname(), "Port": port, "AuthMode": 1,
					"Username": attempt.account, "Password": "synthetic-password", "TrustServerCertificate": true})
				prompted := false
				ctx := withTunnelPromptHandler(context.Background(), func(context.Context, tunnelPrompt) (string, error) {
					prompted = true
					return "123456", nil
				})
				prepared, err := prepareTunnelAuthentication(ctx, 3, raw, attempt.snapshot)
				if err != nil {
					t.Fatal(err)
				}
				_, data, err := tunnelSidecarCommand(3, prepared)
				if err != nil {
					t.Fatal(err)
				}
				var config map[string]json.RawMessage
				if err := json.Unmarshal(data, &config); err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(tunnelSettingString(config, "profile_ovpn"), attempt.cert) ||
					tunnelSettingString(config, "username") != attempt.account ||
					prompted != attempt.warm || (attempt.warm && tunnelSettingString(config, "challenge_response") != "123456") {
					t.Fatalf("wrong profile or ordinary challenge behavior for %s (warm=%v)", attempt.account, attempt.warm)
				}
			}
			if got := downloads.Load(); got != 2 {
				t.Fatalf("portal downloads = %d, want one per profile", got)
			}
		})
	}
}

func TestAzureRefreshSignInFollowsWorkspaceWithSameProfileIdentity(t *testing.T) {
	first, second := providerCacheTestSnapshots(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if err := req.ParseForm(); err != nil {
			t.Error(err)
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		var account string
		switch req.Form.Get("grant_type") {
		case "authorization_code":
			account = strings.TrimPrefix(req.Form.Get("code"), "code-")
		case "refresh_token":
			account = strings.TrimPrefix(req.Form.Get("refresh_token"), "refresh-")
		}
		if account != "first" && account != "second" {
			t.Error("unexpected synthetic sign-in request")
			http.Error(w, "bad sign-in", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(azureTokenResult{AccessToken: "access-" + account, RefreshToken: "refresh-" + account})
	}))
	defer server.Close()
	previousAuthority := azureOAuthAuthority
	azureOAuthAuthority = server.URL
	t.Cleanup(func() { azureOAuthAuthority = previousAuthority })
	raw := json.RawMessage(`{"Servers":["azure-gateway.example.test"],"TenantId":"tenant","Audience":"client-id"}`)
	for _, attempt := range []struct {
		snapshot tunnelConfigSnapshot
		account  string
		prompt   bool
	}{
		{first, "first", true},
		{second, "second", true},
		{first, "first", false},
		{second, "second", false},
	} {
		prompted := false
		ctx := withTunnelPromptHandler(context.Background(), func(_ context.Context, p tunnelPrompt) (string, error) {
			prompted = true
			result, err := json.Marshal(azureBrowserResult{Code: "code-" + attempt.account, State: p.ExpectedState})
			return string(result), err
		})
		prepared, err := prepareTunnelAuthentication(ctx, 5, raw, attempt.snapshot)
		if err != nil {
			t.Fatal(err)
		}
		_, data, err := tunnelSidecarCommand(5, prepared)
		if err != nil {
			t.Fatal(err)
		}
		var config map[string]json.RawMessage
		if err := json.Unmarshal(data, &config); err != nil {
			t.Fatal(err)
		}
		if prompted != attempt.prompt || tunnelSettingString(config, "password") != "access-"+attempt.account {
			t.Fatalf("wrong Microsoft sign-in for %s (prompt=%v, want %v)", attempt.account, prompted, attempt.prompt)
		}
	}
}
