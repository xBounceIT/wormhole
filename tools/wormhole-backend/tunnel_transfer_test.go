package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func createTransferTunnel(t *testing.T, path, name string, kind int64, raw string) string {
	t.Helper()
	tunnel, err := createTunnel(path, tunnelWriteRequest{Name: name, Kind: kind, Settings: json.RawMessage(raw)})
	if err != nil {
		t.Fatal(err)
	}
	return tunnel.ID
}

func transferFile(t *testing.T, path string, ids ...string) tunnelTransferRequest {
	t.Helper()
	request := tunnelTransferRequest{Path: filepath.Join(t.TempDir(), "lab.wormhole-tunnels"), Password: "test portabilité", IDs: ids}
	result, err := exportTunnels(path, request)
	if err != nil || result.Count != len(ids) {
		t.Fatalf("export failed: %v", err)
	}
	request.IDs = nil
	return request
}

func TestTunnelTransferAllProvidersAndRouteIsolation(t *testing.T) {
	source := filepath.Join(t.TempDir(), "source.db")
	target := filepath.Join(t.TempDir(), "target.db")
	for _, path := range []string{source, target} {
		if err := ensureElectronWorkspaceSchema(path); err != nil {
			t.Fatal(err)
		}
	}
	samples := []string{
		`{"InterfaceAddress":"192.0.2.1/32","InterfacePrivateKey":"wg-private","PeerPublicKey":"wg-public","PeerPresharedKey":"wg-psk","PeerEndpoint":"peer.example.test:51820","AllowedIps":["192.0.2.0/24"],"Dns":["192.0.2.53"],"PersistentKeepaliveSeconds":25}`,
		`{"ProfileOvpn":"client\nremote vpn.example.test 1194\n<key>test-ovpn-key</key>","Password":"ovpn-secret"}`,
		`{"Host":"ssl.example.test","Port":10443,"Username":"alex","Password":"forti-private","TotpSecret":"synthetic-otp"}`,
		`{"Server":"wg.example.test","AuthMode":1,"Username":"alex","Password":"watch-private","ClientKeyPem":"test-pem"}`,
		`{"Server":"sns.example.test","Username":"alex","Password":"sns-private","AppToken":"portal-setting","Mode":0}`,
		`{"Servers":["azure.example.test"],"TenantId":"demo","Audience":"test","ServerSecretHex":"` + strings.Repeat("a", 512) + `"}`,
		`{"Host":"cisco.example.test","Username":"alex","Password":"primary","SecondaryPassword":"secondary","Group":"test"}`,
		`{"Host":"force.example.test","Username":"alex","Password":"force-private","Mtu":1390}`,
		`{"Mode":"connection","JumpConnectionId":"` + jumpNodeID + `","KeepaliveSeconds":60}`,
	}
	var ids []string
	for i, s := range samples {
		ids = append(ids, createTransferTunnel(t, source, fmt.Sprintf("Lab %d", i), int64(i), s))
	}
	ids = append(ids, createTransferTunnel(t, source, "Lab 9", 9, `{"Host":"ipsec.example.test","UserAuth":0,"PreSharedKey":"ipsec-private","FallbackTunnelId":"`+ids[2]+`"}`))
	createTransferTunnel(t, source, "Excluded", 1, `{"ProfileOvpn":"not-selected"}`)
	snapshot := func(i int) tunnelConfigSnapshot {
		return tunnelConfigSnapshot{databasePath: source, id: ids[i], kind: int64(i)}
	}
	hash := strings.Repeat("a", 64)
	for _, err := range []error{
		writeWatchguardCachedProfile(snapshot(3), hash, "cached-watch-profile"),
		writeStormshieldCachedProfile(snapshot(4), hash, "config", "cached-storm-profile"),
		writeAzureRefreshToken(snapshot(5), hash, "cached-refresh-token"),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	existing := createTransferTunnel(t, target, "Unchanged", 1, `{"ProfileOvpn":"original-profile"}`)
	for path, id := range map[string]string{source: ids[1], target: existing} {
		jumpExec(t, path, `INSERT INTO Nodes (Id,Name,Kind,Protocol,TunnelEnabled,TunnelConfigId,CreatedAt,UpdatedAt) VALUES (?, ?, 1, 0,1,?,'now','now')`, jumpNodeID, "Node "+filepath.Base(path), id)
	}
	request := transferFile(t, source, ids...)
	encoded, err := os.ReadFile(request.Path)
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{request.Password, ids[0], "Lab 0", "wg-private", "example.test", "Password", "ipsec-private"} {
		if bytes.Contains(encoded, []byte(marker)) {
			t.Fatal("cleartext leaked to file")
		}
	}
	var b tunnelBundle
	defer b.clear()
	if err := openTunnelBundle(request, &b); err != nil {
		t.Fatal(err)
	}
	plain, _ := json.Marshal(b)
	defer clearBytes(plain)
	for _, marker := range []string{request.Password, "not-selected", "Node source.db", "cached-watch-profile", "cached-storm-profile", "cached-refresh-token"} {
		if bytes.Contains(plain, []byte(marker)) {
			t.Fatal("unrelated data in payload")
		}
	}
	if len(b.Tunnels) != 10 || len(b.Credentials) != 0 {
		t.Fatal("unexpected archive scope")
	}
	plan, err := importTunnels(target, request, true)
	if err != nil || plan.Count != 10 || plan.Relink != 1 || !plan.Preview[8].Relink {
		t.Fatalf("invalid preview: %v", err)
	}
	request.Plan = plan.Plan
	result, err := importTunnels(target, request, false)
	if err != nil || result.Count != 10 || result.Skipped != 0 {
		t.Fatalf("import failed: %v", err)
	}
	rows, err := loadTunnelSummaries(target)
	if err != nil || len(rows) != 11 {
		t.Fatalf("unexpected result: %v", err)
	}
	for i, row := range rows[:10] {
		if row.ID == ids[i] {
			t.Fatal("reused a source identifier")
		}
		actual := transferSnapshot(t, target, row.ID)
		switch i {
		case 8:
			if bytes.Contains(actual.settings, []byte(jumpNodeID)) {
				t.Fatal("jump bound to existing connection")
			}
			if _, err := resolveSSHJumpTarget(actual); err == nil {
				t.Fatal("unlinked SSH jump did not fail closed")
			}
		case 9:
			if fortinetFallbackID(actual.settings) != rows[2].ID || !bytes.Contains(actual.settings, []byte("ipsec-private")) {
				t.Fatal("lost fallback or IPsec key")
			}
		default:
			original := transferSnapshot(t, source, ids[i])
			if !bytes.Equal(original.settings, actual.settings) {
				t.Fatalf("provider %d settings changed", i)
			}
		}
	}
	for path, id := range map[string]string{source: ids[1], target: existing} {
		got, enabled, err := resolveNodeTunnel(path, jumpNodeID)
		if err != nil || !enabled || got != id {
			t.Fatal("changed route")
		}
	}
	repeated, err := importTunnels(target, request, true)
	if err != nil || repeated.Count != 0 || repeated.Skipped != 10 {
		t.Fatal("missing duplicate report")
	}
	if _, err := importTunnels(target, request, false); !errors.Is(err, errInvalidTunnelFile) {
		t.Fatal("accepted stale preview")
	}
}

func TestTunnelTransferPasswordLengthUsesBackupNormalization(t *testing.T) {
	r := tunnelTransferRequest{Path: filepath.Join(t.TempDir(), "test.wormhole-tunnels")}
	for _, n := range []int{7, 8, 128, 129} {
		r.Password = strings.Repeat("e\u0301", n)
		if r.valid() != (n >= 8 && n <= 128) {
			t.Fatalf("incorrect bound after normalization for %d characters", n)
		}
	}
}

func TestTunnelTransferRejectsInvalidFilesBeforeWrites(t *testing.T) {
	snapshot, ssl := fallbackFixture(t)
	r := transferFile(t, snapshot.databasePath, ssl, snapshot.id)
	path := filepath.Join(t.TempDir(), "untouched.db")
	encoded, _ := os.ReadFile(r.Path)
	var doc tunnelDocument
	if err := json.Unmarshal(encoded, &doc); err != nil {
		t.Fatal(err)
	}
	wrong := r
	wrong.Password = "wrong-pass"
	if _, err := importTunnels(path, wrong, true); !errors.Is(err, errTunnelPassword) {
		t.Fatal("accepted wrong password")
	}
	for _, edit := range []func(*tunnelDocument){
		func(d *tunnelDocument) { d.Version++ },
		func(d *tunnelDocument) { d.Encryption = "none" },
		func(d *tunnelDocument) { d.Payload.Iterations = 0 },
		func(d *tunnelDocument) { d.Payload.Iterations = backupMaxAcceptedIterations + 1 },
		func(d *tunnelDocument) { d.Payload.KDF = "other" },
		func(d *tunnelDocument) { d.Payload.SaltB64 = "YQ==" },
		func(d *tunnelDocument) { d.Payload.NonceB64 = "!" },
		func(d *tunnelDocument) { d.Payload.CiphertextB64 += "\n" },
		func(d *tunnelDocument) { d.Payload.TagB64 = d.Payload.TagB64[:16] },
		func(d *tunnelDocument) { d.Payload.CiphertextB64 = "AAAA" + d.Payload.CiphertextB64[4:] },
	} {
		modified := doc
		edit(&modified)
		data, _ := json.Marshal(modified)
		if err := os.WriteFile(r.Path, data, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := importTunnels(path, r, true); err == nil {
			t.Fatal("accepted modified envelope")
		}
	}
	for _, raw := range [][]byte{[]byte("{bad"), append([]byte(`{"version":1,`), encoded[1:]...), append(encoded, '{')} {
		if err := os.WriteFile(r.Path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := importTunnels(path, r, true); err == nil {
			t.Fatal("accepted invalid file")
		}
	}
	if err := os.Truncate(r.Path, backupMaxFileBytes+1); err != nil {
		t.Fatal(err)
	}
	if _, err := importTunnels(path, r, true); err == nil {
		t.Fatal("accepted oversized file")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created database on failure")
	}
	for _, ids := range [][]string{nil, {"invalid"}, {ssl, ssl}, make([]string, maxTransferTunnels+1)} {
		r.IDs = ids
		if _, err := exportTunnels(snapshot.databasePath, r); err == nil {
			t.Fatal("invalid selection accepted")
		}
	}
	r.IDs = []string{ssl}
	r.Password = ""
	if _, err := exportTunnels(snapshot.databasePath, r); err == nil {
		t.Fatal("accepted empty password")
	}
}

func TestTunnelTransferSSHAndAtomicRollback(t *testing.T) {
	source := filepath.Join(t.TempDir(), "src.db")
	target := filepath.Join(t.TempDir(), "dst.db")
	for _, path := range []string{source, target} {
		if err := ensureElectronWorkspaceSchema(path); err != nil {
			t.Fatal(err)
		}
	}
	cred, err := createCredential(source, credentialCreateRequest{Name: "Lab", Protocol: "ssh", Username: "ops", Password: "saved-password"})
	if err != nil {
		t.Fatal(err)
	}
	stale, err := createCredential(target, credentialCreateRequest{Name: "Lab", Protocol: "ssh", Username: "ops", Password: "untouched"})
	if err != nil {
		t.Fatal(err)
	}
	key := testSshPrivateKey(t, "key-pass")
	// Seed the protected store directly. No plaintext key fixture is written to disk.
	signer, err := ssh.ParsePrivateKeyWithPassphrase(key, []byte("key-pass"))
	if err != nil {
		t.Fatal(err)
	}
	certificate, _ := testSSHCertificate(t, signer, ssh.UserCert, 0, ssh.CertTimeInfinity)
	certLine := bytes.TrimSpace(ssh.MarshalAuthorizedKey(certificate))
	keyID := newTunnelID()
	jumpExec(t, source, `INSERT INTO CredentialProfiles (Id,Name,Kind,Protocol,SecretProvider,CreatedAt,SshCertificate) VALUES (?,'Key',1,0,0,'now',?)`, keyID, string(certLine))
	if err := protectFile(credentialPrivateKeyPath(source, keyID), key); err != nil {
		t.Fatal(err)
	}
	secret, encoding, err := storeCredentialSecret(keyID, "", "key-pass")
	if err != nil {
		t.Fatal(err)
	}
	jumpExec(t, source, "INSERT INTO CredentialSecrets (Id,Secret,Encoding,UpdatedAt) VALUES (?,?,?,'now')", keyID, secret, encoding)
	var ids []string
	for i, id := range []string{cred.ID, cred.ID, keyID} {
		ids = append(ids, createTransferTunnel(t, source, fmt.Sprintf("Jump %d", i), 8, `{"Mode":"manual","Host":"jump.example.test","Port":22,"Username":"ops","CredentialId":"`+id+`"}`))
	}
	// A missing final selection must abort before reading the first jump's password.
	originalRead := backupUnprotectStoredSecret
	t.Cleanup(func() { backupUnprotectStoredSecret = originalRead })
	backupUnprotectStoredSecret = func(string, string, string, ...string) ([]byte, error) {
		t.Fatal("vault accessed before validating the whole selection")
		return nil, os.ErrPermission
	}
	invalid := tunnelTransferRequest{Path: filepath.Join(t.TempDir(), "invalid.wormhole-tunnels"), Password: "invalid-selection", IDs: []string{ids[0], newTunnelID()}}
	if _, err := exportTunnels(source, invalid); !errors.Is(err, errTunnelExport) {
		t.Fatal("accepted missing tunnel")
	}
	backupUnprotectStoredSecret = originalRead
	r := transferFile(t, source, ids...)
	plan, err := importTunnels(target, r, true)
	if err != nil || plan.Credentials != 2 {
		t.Fatalf("SSH preview: %v", err)
	}
	r.Plan = plan.Plan
	original := privateFileDirectorySync
	t.Cleanup(func() { privateFileDirectorySync = original })
	writes := 0
	privateFileDirectorySync = func(path string) error {
		if filepath.Base(path) == "tunnels" {
			writes++
			if writes == 2 {
				return os.ErrPermission
			}
		}
		return original(path)
	}
	_, err = importTunnels(target, r, false)
	privateFileDirectorySync = original
	if !errors.Is(err, errTunnelImport) || writes != 2 {
		t.Fatalf("did not simulate failure on second file: %d %v", writes, err)
	}
	for _, subdir := range []string{"tunnels", "keys"} {
		entries, _ := os.ReadDir(filepath.Join(filepath.Dir(target), subdir))
		if len(entries) != 0 {
			t.Fatalf("orphaned %s files", subdir)
		}
	}
	db, err := openDatabase(target, true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for table, want := range map[string]int{"CredentialProfiles": 1, "CredentialSecrets": 1, "CredentialSecretOperations": 0, "CredentialPrivateKeyOperations": 0, "TunnelConfigs": 0} {
		var n int
		if err := db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&n); err != nil || n != want {
			t.Fatalf("rollback %s: %d %v", table, n, err)
		}
	}
	if _, err := importTunnels(target, r, false); err != nil {
		t.Fatal(err)
	}
	rows, err := loadTunnelSummaries(target)
	if err != nil || len(rows) != 3 {
		t.Fatal("missing SSH jumps")
	}
	var shared string
	for i, row := range rows {
		resolved, err := resolveSSHJumpTarget(jumpSnapshot(t, target, row.ID))
		if err != nil {
			t.Fatal(err)
		}
		if i == 2 {
			if !bytes.Equal(resolved.privateKey, key) || resolved.keyPassphrase != "key-pass" || !bytes.Equal(resolved.certificate, certLine) {
				t.Fatal("SSH key mismatch")
			}
		} else {
			if resolved.password != "saved-password" || resolved.credentialID == cred.ID || resolved.credentialID == stale.ID || i == 1 && resolved.credentialID != shared {
				t.Fatal("invalid SSH credential mapping")
			}
			shared = resolved.credentialID
		}
	}
	if got, _, err := readBackupPassword(db, stale.ID); err != nil || got != "untouched" {
		t.Fatal("credential overwritten")
	}
}

func transferSnapshot(t *testing.T, path, id string) tunnelConfigSnapshot {
	t.Helper()
	snapshot, err := loadTunnelSnapshot(path, id)
	if err == nil {
		snapshot, err = loadTunnelSnapshotSettings(snapshot)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clearBytes(snapshot.settings) })
	return snapshot
}

func TestTunnelTransferStrictPayload(t *testing.T) {
	base := portableTunnel{ID: newTunnelID(), Name: "Example", Kind: 6}
	for _, raw := range []string{
		`{"Host":"vpn","Username":"a","Password":"x","Port":0}`,
		`{"Host":"vpn","Username":"a","Password":"x","Port":65536}`,
		`{"Host":"vpn","Username":"a","Password":"x","Port":"443"}`,
		`{"Host":"vpn","Username":"a","Password":"x","Group":{}}`,
		`{"Host":"vpn","Username":"a","Password":"x","Group":null}`,
		`{"Host":"vpn","Username":"a","Password":"x","ServerSecretRef":"tunnel:other"}`,
		`{"Host":"vpn","Username":"a","Password":"x","SamlToken":"runtime"}`,
		`{"Host":"vpn","Username":"a","Password":"x","CredentialId":"other"}`,
	} {
		entry := base
		if json.Unmarshal([]byte(raw), &entry.Settings) != nil {
			t.Fatal("invalid fixture")
		}
		if entry.validSettings() {
			t.Fatal("accepted invalid field")
		}
	}
	if boundedTunnelJSON([]byte("[[[[[[]]]]]]")) || boundedTunnelJSON([]byte("[[]")) {
		t.Fatal("malformed input")
	}
	if json.Unmarshal([]byte(`{"Host":"vpn","Username":"a","Password":"x"}`), &base.Settings) != nil {
		t.Fatal("invalid fixture")
	}
	bundle := tunnelBundle{Tunnels: []portableTunnel{base}, Credentials: map[string]*tunnelSSHCredential{}}
	if !bundle.valid() {
		t.Fatal("invalid test baseline")
	}
	bundle.Credentials[jumpCredentialID] = &tunnelSSHCredential{Name: "foreign", Username: "x", Secret: "x"}
	if bundle.valid() {
		t.Fatal("accepted unrelated credential")
	}
	delete(bundle.Credentials, jumpCredentialID)
	copy := base
	copy.ID = newTunnelID()
	copy.Name = "EXAMPLE"
	bundle.Tunnels = append(bundle.Tunnels, copy)
	if bundle.valid() {
		t.Fatal("accepted duplicate names")
	}
}

func TestTunnelTransferDuplicateNameAndMissingFallback(t *testing.T) {
	snapshot, ssl := fallbackFixture(t)
	target := filepath.Join(t.TempDir(), "target.db")
	original := createTransferTunnel(t, target, "sSl", 1, `{"ProfileOvpn":"protected"}`)
	r := transferFile(t, snapshot.databasePath, ssl, snapshot.id)
	p, err := importTunnels(target, r, true)
	if err != nil || p.Count != 1 || p.Skipped != 1 || p.Relink != 1 {
		t.Fatal("missing skip/relink warning", err)
	}
	r.Plan = p.Plan
	if _, err := importTunnels(target, r, false); err != nil {
		t.Fatal(err)
	}
	rows, err := loadTunnelSummaries(target)
	if err != nil || len(rows) != 2 {
		t.Fatal("unexpected tunnels")
	}
	for _, row := range rows {
		snap := transferSnapshot(t, target, row.ID)
		if row.ID == original {
			if !bytes.Contains(snap.settings, []byte("protected")) {
				t.Fatal("changed existing tunnel")
			}
		} else if fortinetFallbackID(snap.settings) != "" {
			t.Fatal("bound a skipped fallback")
		}
	}
}

func TestTunnelTransferBindsConfirmationToAuthenticatedContents(t *testing.T) {
	source := filepath.Join(t.TempDir(), "source.db")
	target := filepath.Join(t.TempDir(), "untouched.db")
	id := createTransferTunnel(t, source, "Gateway", 6, `{"Host":"vpn.example.test","Username":"demo","Password":"local-fixture"}`)
	r := transferFile(t, source, id)
	preview, err := importTunnels(target, r, true)
	if err != nil {
		t.Fatal(err)
	}
	r.Plan = preview.Plan
	// A replacement made with the same password and even the same IDs and
	// names must not be able to change the reviewed gateway before commit.
	var bundle tunnelBundle
	defer bundle.clear()
	if err := openTunnelBundle(r, &bundle); err != nil {
		t.Fatal(err)
	}
	write := func() {
		t.Helper()
		raw, err := json.Marshal(bundle)
		if err != nil {
			t.Fatal(err)
		}
		defer clearBytes(raw)
		sealed, err := sealBackupPayloadWithAAD(raw, r.Password, []byte(tunnelTransferAAD))
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(tunnelDocument{"wormhole-tunnels", 1, backupEncryptionAESGCM, sealed})
		if err != nil || writeBackupFile(r.Path, data) != nil {
			t.Fatal("writing sealed fixture")
		}
	}
	bundle.Tunnels[0].Settings["Host"] = json.RawMessage(`"changed.example.test"`)
	write()
	if _, err := importTunnels(target, r, false); !errors.Is(err, errInvalidTunnelFile) {
		t.Fatal("accepted a different authenticated file")
	}
	bundle.Tunnels[0].Settings["SamlToken"] = json.RawMessage(`"runtime-only"`)
	write()
	if _, err := importTunnels(target, r, true); !errors.Is(err, errInvalidTunnelFile) {
		t.Fatal("accepted an authenticated file with runtime data")
	}
	if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created database before confirmation")
	}
	r.IDs = []string{id}
	for _, reserved := range []string{source, source + "-wal", legacyTunnelSecretPath(source, id), credentialPrivateKeyPath(source, id)} {
		r.Path = reserved
		if _, err := exportTunnels(source, r); !errors.Is(err, errTunnelExport) {
			t.Fatal("allowed export into protected workspace storage")
		}
	}
}
