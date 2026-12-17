package main

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Provider-specific schemas exclude temporary import references, SSO session
// material, native editor handles and fields belonging to other providers.
var transferFields = [...]string{
	"InterfaceAddress InterfacePrivateKey Mtu Dns PeerPublicKey PeerPresharedKey PeerEndpoint AllowedIps PersistentKeepaliveSeconds",
	"ProfileOvpn Username Password",
	"Host Port Realm Username Password UseSingleSignOn TotpSecret TrustServerCertificate ServerCertSha256Pin",
	"Server Port AuthMode UseSingleSignOn Username Password Domain CaPem ClientCertPem ClientKeyPem ProfileOvpn VerifyX509Name TrustServerCertificate",
	"Server Port Mode Description UseOtp Username Password ProfileOvpn CaPem TrustServerCertificate OpenVpnTransportOverride OpenVpnCompressionFramingOverride AppToken",
	"Servers Protocol TenantId Audience ApplicationId Issuer CaPem ServerSecretHex",
	"Host Port Group Username Password TotpSecret SecondaryPassword TrustServerCertificate ServerCertSha256Pin",
	"Host Port Username Password ServerCertSha256Pin Mtu TrustServerCertificate",
}

func (t portableTunnel) sshCredentialID() string {
	if t.Kind != 8 || tunnelSettingString(t.Settings, "Mode") != "manual" {
		return ""
	}
	return normalizeTunnelID(tunnelSettingString(t.Settings, "CredentialId"))
}

func (t portableTunnel) fallbackID() string {
	return normalizeTunnelID(tunnelSettingString(t.Settings, "FallbackTunnelId"))
}

func (b *tunnelBundle) valid() bool {
	used := b.validateTunnels()
	if used == nil || b.Credentials == nil || len(used) != len(b.Credentials) {
		return false
	}
	for id := range used {
		if c := b.Credentials[id]; c == nil || !c.valid() {
			return false
		}
	}
	return true
}

// Establish the complete set of direct dependencies before reading any vault entry.
// An empty set is valid, nil means the tunnel data is invalid.
func (b *tunnelBundle) validateTunnels() map[string]bool {
	if len(b.Tunnels) == 0 || len(b.Tunnels) > maxTransferTunnels {
		return nil
	}
	names := map[string]bool{}
	kinds := map[string]int64{}
	used := map[string]bool{}
	for _, t := range b.Tunnels {
		name := strings.ToLower(t.Name)
		if _, found := kinds[t.ID]; found || t.ID == "" || normalizeTunnelID(t.ID) != t.ID || names[name] ||
			name == "" || strings.TrimSpace(name) != name || utf8.RuneCountInString(t.Name) > 128 || strings.IndexFunc(name, unicode.IsControl) >= 0 ||
			!t.validSettings() {
			return nil
		}
		kinds[t.ID] = t.Kind
		names[name] = true
		if id := t.sshCredentialID(); id != "" {
			used[id] = true
		}
	}
	for _, t := range b.Tunnels {
		if t.Kind == 9 {
			id := t.fallbackID()
			if kind, included := kinds[id]; included && kind != 2 {
				return nil
			}
		}
	}
	return used
}

func (t portableTunnel) validSettings() bool {
	if t.Kind < 0 || t.Kind > 9 || len(t.Settings) == 0 {
		return false
	}
	raw, err := json.Marshal(t.Settings)
	defer clearBytes(raw)
	if err != nil || len(raw) > backendMaxTunnelRequestBytes {
		return false
	}
	for _, value := range t.Settings {
		if bytes.Equal(value, []byte("null")) {
			return false
		}
	}
	// SSH jump and Fortinet IPsec already enforce closed schemas in their validators.
	if t.Kind < 8 {
		fields := strings.Fields(transferFields[t.Kind])
		for key, value := range t.Settings {
			if !slices.Contains(fields, key) {
				return false
			}
			switch key {
			case "Mtu":
				if validateOptionalTunnelInteger(t.Settings, key, 576, 65535) != nil {
					return false
				}
			case "PersistentKeepaliveSeconds":
				if validateOptionalTunnelInteger(t.Settings, key, 0, 65535) != nil {
					return false
				}
			case "Port":
				if validateOptionalTunnelInteger(t.Settings, key, 1, 65535) != nil {
					return false
				}
			case "Dns", "AllowedIps", "Servers":
				var items []string
				if json.Unmarshal(value, &items) != nil || len(items) > 256 {
					return false
				}
				for _, item := range items {
					if strings.TrimSpace(item) == "" || len(item) > 1024 || strings.IndexFunc(item, unicode.IsControl) >= 0 {
						return false
					}
				}
			case "AuthMode", "Mode", "Protocol", "OpenVpnTransportOverride", "OpenVpnCompressionFramingOverride", "UseOtp", "UseSingleSignOn", "TrustServerCertificate":
			// Ranges and boolean types checked below by the normal provider validator.
			default:
				var s string
				if json.Unmarshal(value, &s) != nil || strings.ContainsRune(s, 0) {
					return false
				}
				switch key {
				case "ProfileOvpn", "CaPem", "ClientCertPem", "ClientKeyPem":
				default:
					if len(s) > 64*1024 {
						return false
					}
				}
			}
		}
	}
	return validateTunnelSettings(t.Kind, t.Settings) == nil
}
