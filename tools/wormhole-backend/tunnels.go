package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Tunnel settings are deliberately accepted as an opaque JSON object at the IPC boundary. The
// renderer can display and edit every provider without learning how secrets are persisted; the
// backend validates the provider's required fields, DPAPI-protects the exact compatible legacy
// shape, and only returns it after the native authentication gate has admitted the request.
type tunnelWriteRequest struct {
	ForgetJumpHostKeySha256 string          `json:"forgetJumpHostKeySha256,omitempty"`
	ID                      string          `json:"id"`
	Name                    string          `json:"name"`
	Kind                    int64           `json:"kind"`
	Settings                json.RawMessage `json:"settings"`
}

type tunnelReadRequest struct {
	ID string `json:"id"`
}

type tunnelDeleteRequest struct {
	ID string `json:"id"`
}

type tunnelDetails struct {
	JumpHostKeySha256 string          `json:"jumpHostKeySha256,omitempty"`
	ID                string          `json:"id"`
	Name              string          `json:"name"`
	Kind              int64           `json:"kind"`
	Endpoint          string          `json:"endpoint,omitempty"`
	Settings          json.RawMessage `json:"settings"`
}

func tunnelEndpointSummary(kind int64, raw json.RawMessage) string {
	var settings map[string]json.RawMessage
	if err := json.Unmarshal(raw, &settings); err != nil || settings == nil {
		return ""
	}
	defer clearTunnelSettingsMap(settings)

	hostPort := func(host string, port int64) string {
		if port == 0 {
			port = 443
		}
		return formatTunnelEndpoint(host, fmt.Sprint(port))
	}
	profileEndpoint := func() string {
		remotes := extractOpenVPNTransportRemotes(tunnelSettingString(settings, "ProfileOvpn"))
		if len(remotes) == 0 {
			return ""
		}
		return formatTunnelEndpoint(remotes[0].Host, remotes[0].Port)
	}

	switch kind {
	case 0:
		return normalizeTunnelEndpoint(tunnelSettingString(settings, "PeerEndpoint"))
	case 9:
		port := tunnelSettingNumber(settings, "Port")
		if port == 0 {
			port = 500
		}
		return hostPort(tunnelSettingString(settings, "Host"), port)
	case 1:
		return profileEndpoint()
	case 2, 6, 7:
		return hostPort(tunnelSettingString(settings, "Host"), tunnelSettingNumber(settings, "Port"))
	case 3:
		return hostPort(tunnelSettingString(settings, "Server"), tunnelSettingNumber(settings, "Port"))
	case 4:
		if tunnelSettingNumber(settings, "Mode") == 1 {
			return profileEndpoint()
		}
		return hostPort(tunnelSettingString(settings, "Server"), tunnelSettingNumber(settings, "Port"))
	case 5:
		servers := stringListSetting(settings, "Servers")
		if len(servers) == 0 {
			return ""
		}
		return formatTunnelEndpoint(servers[0], "443")
	case 8:
		if tunnelSettingString(settings, "Mode") == "connection" {
			return "" // The referenced connection can move or be renamed independently.
		}
		return sanitizeTunnelEndpoint(tunnelSettingString(settings, "Username") + "@" +
			formatTunnelEndpoint(tunnelSettingString(settings, "Host"), fmt.Sprint(tunnelSettingNumber(settings, "Port"))))
	default:
		return ""
	}
}

func normalizeTunnelEndpoint(value string) string {
	value = strings.TrimSpace(value)
	host, port, err := net.SplitHostPort(value)
	if err != nil {
		return ""
	}
	return formatTunnelEndpoint(host, port)
}

func formatTunnelEndpoint(host, port string) string {
	host = strings.TrimSpace(host)
	port = strings.TrimSpace(port)
	if host == "" || port == "" {
		return ""
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return ""
	}
	if _, err := buildWebURL("https", host, portNumber); err != nil {
		return ""
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	return sanitizeTunnelEndpoint(net.JoinHostPort(host, strconv.Itoa(portNumber)))
}

func sanitizeTunnelEndpoint(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 512 || strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return ""
	}
	return value
}

const tunnelSecretPrefix = "tunnel:"
const maxTunnelProtectedBytes = backendMaxTunnelRequestBytes + 64*1024

// providerCacheIdentityKey domain-separates the provider cache HMAC from every other
// SHA-256 use in the backend. It is a fixed key (not a secret): the identity must be
// stable across restarts because it names persisted cache files, and HMAC — not plain
// SHA-256 — is the correct construction when the input may include credential material.
var providerCacheIdentityKey = []byte("wormhole-provider-cache-identity-v1")

// A tunnel save spans both SQLite and a protected sidecar file. This mutex orders
// in-process readers/writers; the file lock also covers the separate editor backend.
var tunnelMutationMu sync.RWMutex

func tunnelConfigurationLockPath(databasePath string) string {
	return filepath.Join(filepath.Dir(filepath.Clean(databasePath)), ".tunnels.lock")
}

func acquireTunnelConfigurationLock(ctx context.Context, databasePath string) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(databasePath) == "" {
		return nil, errors.New("tunnel database path is required")
	}
	path := filepath.Clean(databasePath)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, errors.New("could not prepare VPN tunnel storage")
	}
	bounded, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	release, err := acquireExclusiveFileLockContext(bounded, tunnelConfigurationLockPath(path))
	if err != nil {
		if bounded.Err() != nil {
			return nil, bounded.Err()
		}
		return nil, errors.New("could not lock VPN tunnel storage")
	}
	return release, nil
}

func acquireTunnelMutationLock(databasePath string) (func(), error) {
	return acquireTunnelConfigurationLock(context.Background(), databasePath)
}

// Node credential bindings and ancestry participate in SSH tunnel references.
// Serialize their validation and commit with tunnel writes and guarded deletion,
// before taking any credential lock or opening a SQLite transaction.
func acquireTunnelReferenceMutationLock(databasePath string) (func(), error) {
	tunnelMutationMu.Lock()
	release, err := acquireTunnelMutationLock(databasePath)
	if err != nil {
		tunnelMutationMu.Unlock()
		return nil, err
	}
	return func() {
		release()
		tunnelMutationMu.Unlock()
	}, nil
}

func createTunnel(databasePath string, request tunnelWriteRequest) (tunnelDetails, error) {
	request.ID = newTunnelID()
	return writeTunnel(databasePath, request, true)
}

func updateTunnel(databasePath string, request tunnelWriteRequest) (tunnelDetails, error) {
	return writeTunnel(databasePath, request, false)
}

func writeTunnel(databasePath string, request tunnelWriteRequest, create bool) (tunnelDetails, error) {
	tunnelMutationMu.Lock()
	defer tunnelMutationMu.Unlock()

	if err := validateTunnelWriteRequest(&request, !create); err != nil {
		return tunnelDetails{}, err
	}
	release, err := acquireTunnelConfigurationLock(context.Background(), databasePath)
	if err != nil {
		return tunnelDetails{}, err
	}
	defer release()

	database, err := openDatabase(databasePath, false)
	if err != nil {
		return tunnelDetails{}, err
	}
	defer database.Close()
	if err := ensureMigrationSchema(database); err != nil {
		return tunnelDetails{}, err
	}
	if exists, err := tableExists(database, "TunnelConfigs"); err != nil {
		return tunnelDetails{}, err
	} else if !exists {
		return tunnelDetails{}, errors.New("the Wormhole database schema does not support VPN tunnels")
	}
	importedAzureKey := ""
	if request.Kind == 9 {
		request.Settings, err = resolveFortinetIPsecWriteSettings(database, databasePath, request.ID, request.Settings, create)
		if err != nil {
			return tunnelDetails{}, err
		}
		defer clearBytes(request.Settings)
	}
	if request.Kind == 5 {
		request.Settings, importedAzureKey, err = resolveAzureVPNServerSecret(database, databasePath, request.Settings)
		if err != nil {
			return tunnelDetails{}, err
		}
		defer clearBytes(request.Settings)
	}
	if err := preserveSSHJumpTrust(database, databasePath, &request); err != nil {
		return tunnelDetails{}, err
	}
	editorSettings, err := tunnelEditorSettings(request.Kind, request.ID, request.Settings)
	if err != nil {
		return tunnelDetails{}, err
	}
	pinOwner, pin := sshJumpHostKeyInfo(database, request.Kind, request.Settings)
	if request.ForgetJumpHostKeySha256 != "" && pinOwner != "" && (create || pin != request.ForgetJumpHostKeySha256) {
		return tunnelDetails{}, errors.New("SSH jump host key changed; reload the tunnel before forgetting its pin")
	}

	secretPath := legacyTunnelSecretPath(databasePath, request.ID)
	previousKind := int64(-1)
	cacheIdentityChanged := true
	if !create {
		_ = database.QueryRow("SELECT Kind FROM TunnelConfigs WHERE lower(Id) = lower(?);", request.ID).Scan(&previousKind)
		if previousSettings, readErr := readTunnelSettings(database, databasePath, request.ID); readErr == nil {
			defer clearBytes(previousSettings)
			var previousObject map[string]json.RawMessage
			var nextObject map[string]json.RawMessage
			previousErr := json.Unmarshal(previousSettings, &previousObject)
			nextErr := json.Unmarshal(request.Settings, &nextObject)
			defer clearTunnelSettingsMap(previousObject)
			defer clearTunnelSettingsMap(nextObject)
			if previousErr == nil && nextErr == nil {
				cacheIdentityChanged = tunnelProviderCacheMustClear(previousKind, request.Kind, previousObject, nextObject)
			}
		}
	}
	previousSecret, previousSecretErr := readTunnelProtectedFile(secretPath)
	defer clearBytes(previousSecret)
	previousSecretExists := previousSecretErr == nil
	if previousSecretErr != nil && !errors.Is(previousSecretErr, os.ErrNotExist) {
		return tunnelDetails{}, errors.New("could not read the existing VPN tunnel settings")
	}
	transaction, err := database.Begin()
	if err != nil {
		return tunnelDetails{}, fmt.Errorf("could not save VPN tunnel: %w", err)
	}
	committed := false
	secretWritten := false
	defer func() {
		if !committed {
			_ = transaction.Rollback()
			if secretWritten {
				if previousSecretExists {
					_ = writePrivateFileAtomic(secretPath, previousSecret)
				} else {
					if err := os.Remove(secretPath); err == nil || errors.Is(err, os.ErrNotExist) {
						deleteFileProtectionKey(secretPath)
					}
				}
			}
		}
	}()

	var conflictingID string
	err = transaction.QueryRow(
		"SELECT Id FROM TunnelConfigs WHERE lower(Name) = lower(?) AND lower(Id) <> lower(?) LIMIT 1;",
		request.Name, request.ID,
	).Scan(&conflictingID)
	if err == nil {
		return tunnelDetails{}, errors.New("a VPN tunnel with this name already exists")
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return tunnelDetails{}, fmt.Errorf("could not validate the VPN tunnel name: %w", err)
	}

	timestamp := time.Now().UTC().Format(time.RFC3339Nano)
	if create {
		_, err = transaction.Exec(
			"INSERT INTO TunnelConfigs (Id, Name, Kind, CreatedAt, UpdatedAt) VALUES (?, ?, ?, ?, ?);",
			request.ID, request.Name, request.Kind, timestamp, timestamp,
		)
	} else {
		result, updateErr := transaction.Exec(
			"UPDATE TunnelConfigs SET Name = ?, Kind = ?, UpdatedAt = ? WHERE lower(Id) = lower(?);",
			request.Name, request.Kind, timestamp, request.ID,
		)
		if updateErr == nil {
			var affected int64
			affected, updateErr = result.RowsAffected()
			if updateErr == nil && affected == 0 {
				updateErr = errors.New("VPN tunnel was not found")
			}
		}
		err = updateErr
	}
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return tunnelDetails{}, errors.New("a VPN tunnel with this name already exists")
		}
		return tunnelDetails{}, fmt.Errorf("could not save VPN tunnel: %w", err)
	}

	if err := protectFile(secretPath, request.Settings); err != nil {
		// The atomic writer can fail to synchronize the directory after its rename has already
		// replaced the destination. Record that side effect so rollback restores the protected
		// payload alongside the SQLite metadata.
		secretWritten = privateFileDestinationWasReplaced(err)
		return tunnelDetails{}, errors.New("could not protect VPN tunnel settings")
	}
	secretWritten = true
	// Remove payloads produced by early Electron development builds. Tunnel payloads belong in
	// the dedicated DPAPI file store; CredentialSecrets remains reserved for migrated passwords.
	if _, err := transaction.Exec("DELETE FROM CredentialSecrets WHERE Id = ?;", tunnelSecretID(request.ID)); err != nil {
		return tunnelDetails{}, fmt.Errorf("could not clean up legacy VPN tunnel settings: %w", err)
	}
	if request.ForgetJumpHostKeySha256 != "" && pinOwner != "" {
		result, err := transaction.Exec("UPDATE Nodes SET SshKnownHostFingerprint = NULL, UpdatedAt = ? WHERE lower(Id) = ? AND SshKnownHostFingerprint = ?;", timestamp, pinOwner, request.ForgetJumpHostKeySha256)
		if err != nil {
			return tunnelDetails{}, errors.New("could not forget the SSH jump host key")
		}
		count, err := result.RowsAffected()
		if err != nil || count != 1 {
			return tunnelDetails{}, errors.New("SSH jump host key changed; reload the tunnel")
		}
		pin = ""
	}
	if err := transaction.Commit(); err != nil {
		return tunnelDetails{}, fmt.Errorf("could not save VPN tunnel: %w", err)
	}
	committed = true
	if request.ForgetJumpHostKeySha256 != "" {
		_, pin = sshJumpHostKeyInfo(database, request.Kind, request.Settings)
	}
	if !create && cacheIdentityChanged {
		clearTunnelProviderCaches(databasePath, request.ID, previousKind, request.Kind)
	}
	if importedAzureKey != "" {
		removeAzureImportKey(databasePath, importedAzureKey)
	}
	return tunnelDetails{
		JumpHostKeySha256: pin,
		ID:                request.ID, Name: request.Name, Kind: request.Kind,
		Endpoint: tunnelEndpointSummaryForDatabase(database, request.Kind, request.Settings), Settings: editorSettings,
	}, nil
}

func readTunnel(databasePath string, request tunnelReadRequest) (tunnelDetails, error) {
	tunnelMutationMu.RLock()
	defer tunnelMutationMu.RUnlock()
	details, err := readTunnelUnlocked(databasePath, request)
	if err != nil || (details.Kind != 2 && details.Kind != 5 && details.Kind != 9) {
		return details, err
	}
	defer clearBytes(details.Settings)
	details.Settings, err = tunnelEditorSettings(details.Kind, details.ID, details.Settings)
	return details, err
}

func readTunnelUnlocked(databasePath string, request tunnelReadRequest) (tunnelDetails, error) {
	id := normalizeTunnelID(request.ID)
	if id == "" {
		return tunnelDetails{}, errors.New("VPN tunnel id is invalid")
	}
	database, err := openDatabase(databasePath, true)
	if err != nil {
		return tunnelDetails{}, err
	}
	if database == nil {
		return tunnelDetails{}, errors.New("VPN tunnel was not found")
	}
	defer database.Close()

	var result tunnelDetails
	if err := database.QueryRow("SELECT Id, Name, Kind FROM TunnelConfigs WHERE lower(Id) = lower(?);", id).
		Scan(&result.ID, &result.Name, &result.Kind); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return tunnelDetails{}, errors.New("VPN tunnel was not found")
		}
		return tunnelDetails{}, fmt.Errorf("could not read VPN tunnel: %w", err)
	}
	result.ID = id
	settings, err := readTunnelSettings(database, databasePath, result.ID)
	if err != nil {
		return tunnelDetails{}, err
	}
	result.Settings = settings
	_, result.JumpHostKeySha256 = sshJumpHostKeyInfo(database, result.Kind, settings)
	result.Endpoint = tunnelEndpointSummaryForDatabase(database, result.Kind, result.Settings)
	return result, nil
}

func deleteTunnel(databasePath string, request tunnelDeleteRequest) error {
	tunnelMutationMu.Lock()
	defer tunnelMutationMu.Unlock()

	id := normalizeTunnelID(request.ID)
	if id == "" {
		return errors.New("VPN tunnel id is invalid")
	}
	release, err := acquireTunnelConfigurationLock(context.Background(), databasePath)
	if err != nil {
		return err
	}
	defer release()
	database, err := openDatabase(databasePath, false)
	if err != nil {
		return err
	}
	defer database.Close()
	if err := ensureMigrationSchema(database); err != nil {
		return err
	}
	if exists, err := tableExists(database, "TunnelConfigs"); err != nil {
		return err
	} else if !exists {
		return errors.New("VPN tunnel was not found")
	}
	columns, err := tableColumns(database, "Nodes")
	if err != nil {
		return err
	}

	transaction, err := database.Begin()
	if err != nil {
		return fmt.Errorf("could not delete VPN tunnel: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = transaction.Rollback()
		}
	}()
	if _, hasTunnelID := columns["TunnelConfigId"]; hasTunnelID {
		var used int
		err = transaction.QueryRow(
			"SELECT 1 FROM Nodes WHERE lower(TunnelConfigId) = lower(?) LIMIT 1;", id,
		).Scan(&used)
		if err == nil {
			return errors.New("this VPN tunnel is still assigned to a connection or folder")
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("could not check VPN tunnel references: %w", err)
		}
	}
	result, err := transaction.Exec("DELETE FROM TunnelConfigs WHERE lower(Id) = lower(?);", id)
	if err != nil {
		return fmt.Errorf("could not delete VPN tunnel: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return errors.New("VPN tunnel was not found")
	}
	if _, err := transaction.Exec("DELETE FROM CredentialSecrets WHERE Id = ?;", tunnelSecretID(id)); err != nil {
		return fmt.Errorf("could not delete VPN tunnel settings: %w", err)
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("could not delete VPN tunnel: %w", err)
	}
	committed = true
	// The legacy WinUI app already has no row to reach this blob after a delete. Leaving its
	// DPAPI file in place would retain credentials needlessly, so remove only the exact file.
	secretPath := legacyTunnelSecretPath(databasePath, id)
	if err := os.Remove(secretPath); err == nil || errors.Is(err, os.ErrNotExist) {
		deleteFileProtectionKey(secretPath)
	}
	snapshot := tunnelConfigSnapshot{databasePath: databasePath, id: id}
	stormshieldCache.clear(snapshot)
	removeProtectedTunnelFile(winUIStormshieldCachePath(snapshot))
	clearStormshieldOTPGuard(id)
	watchguardCache.clear(snapshot)
	removeProtectedTunnelFile(winUIWatchguardCachePath(snapshot))
	azureCache.clear(snapshot)
	removeProtectedTunnelFile(winUIAzureRefreshPath(snapshot))
	return nil
}

func removeProtectedTunnelFile(path string) {
	if err := os.Remove(path); err == nil || errors.Is(err, os.ErrNotExist) {
		deleteFileProtectionKey(path)
	}
}

func removeProtectedTunnelFileIfCurrent(snapshot tunnelConfigSnapshot, path string) {
	if path == "" {
		return
	}
	tunnelMutationMu.Lock()
	defer tunnelMutationMu.Unlock()
	if snapshot.updatedAt != "" {
		current, err := loadTunnelSnapshot(snapshot.databasePath, snapshot.id)
		if err != nil || current.kind != snapshot.kind || current.updatedAt != snapshot.updatedAt {
			return
		}
	}
	removeProtectedTunnelFile(path)
}

// Only protected, scoped cache namespaces are read. Older ID-only slots
// cannot prove which database and effective identity wrote them.
type scopedProviderCache struct {
	directory string
	suffix    string
}

func (cache scopedProviderCache) location(snapshot tunnelConfigSnapshot) (directory, scope string) {
	id := normalizeTunnelID(snapshot.id)
	if id == "" || snapshot.databasePath == "" {
		return "", ""
	}
	database, err := filepath.Abs(snapshot.databasePath)
	if err != nil {
		return "", ""
	}
	root := filepath.Dir(database)
	if runtime.GOOS == "windows" {
		database = strings.ToLower(database)
	}
	digest := sha256.Sum256([]byte(database + "\x00" + id))
	scope = hex.EncodeToString(digest[:])
	return filepath.Join(root, cache.directory, scope), scope
}

func validProviderCacheKey(value string) bool {
	if len(value) != sha256.Size*2 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func (cache scopedProviderCache) path(snapshot tunnelConfigSnapshot, settingsHash string) string {
	directory, _ := cache.location(snapshot)
	if directory == "" || !validProviderCacheKey(settingsHash) {
		return ""
	}
	return filepath.Join(directory, settingsHash+cache.suffix)
}

func (cache scopedProviderCache) clear(snapshot tunnelConfigSnapshot) {
	directory, _ := cache.location(snapshot)
	if directory == "" {
		return
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() {
		return
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return
	}
	for _, entry := range entries {
		name, match := strings.CutSuffix(entry.Name(), cache.suffix)
		if match && validProviderCacheKey(name) && !entry.IsDir() {
			removeProtectedTunnelFile(filepath.Join(directory, entry.Name()))
		}
	}
	// Do not recursively remove this directory or touch any other profile scope.
	_ = os.Remove(directory)
}

func tunnelProviderCachePath(snapshot tunnelConfigSnapshot, directory, suffix string) string {
	compact := strings.ReplaceAll(normalizeTunnelID(snapshot.id), "-", "")
	return filepath.Join(filepath.Dir(snapshot.databasePath), directory, compact+suffix)
}

func clearTunnelProviderCaches(databasePath, id string, kinds ...int64) {
	snapshot := tunnelConfigSnapshot{databasePath: databasePath, id: id}
	seen := make(map[int64]bool)
	for _, kind := range kinds {
		if seen[kind] {
			continue
		}
		seen[kind] = true
		switch kind {
		case 3:
			watchguardCache.clear(snapshot)
		case 4:
			stormshieldCache.clear(snapshot)
			clearStormshieldOTPGuard(id)
		case 5:
			azureCache.clear(snapshot)
		}
	}
}

func tunnelProviderCacheMustClear(
	previousKind int64,
	nextKind int64,
	previous map[string]json.RawMessage,
	next map[string]json.RawMessage,
) bool {
	if previousKind != nextKind {
		return true
	}
	return providerCacheState(previousKind, previous) != providerCacheState(nextKind, next)
}

func providerCacheState(kind int64, settings map[string]json.RawMessage) string {
	state := providerCacheIdentity(kind, settings)
	switch kind {
	case 3:
		return fmt.Sprintf("%s\n%d\n%t\n%t\n%t", state, tunnelSettingNumber(settings, "AuthMode"),
			tunnelSettingBool(settings, "UseSingleSignOn"),
			watchguardHasManualMaterial(settings), strings.TrimSpace(tunnelSettingString(settings, "ProfileOvpn")) != "")
	case 4:
		return fmt.Sprintf("%s\n%d\n%t", state, tunnelSettingNumber(settings, "Mode"), tunnelSettingBool(settings, "UseOtp"))
	default:
		return state
	}
}

func persistTunnelCacheIfCurrent(
	snapshot tunnelConfigSnapshot,
	kind int64,
	state string,
	write func() error,
) error {
	if snapshot.updatedAt == "" {
		return write()
	}
	tunnelMutationMu.Lock()
	defer tunnelMutationMu.Unlock()
	details, err := readTunnelUnlocked(snapshot.databasePath, tunnelReadRequest{ID: snapshot.id})
	if err != nil {
		return errors.New("VPN tunnel changed while authentication was in progress")
	}
	defer clearBytes(details.Settings)
	if details.Kind != kind {
		return errors.New("VPN tunnel changed while authentication was in progress")
	}
	var current map[string]json.RawMessage
	unmarshalErr := json.Unmarshal(details.Settings, &current)
	defer clearTunnelSettingsMap(current)
	if unmarshalErr != nil || providerCacheState(kind, current) != state {
		return errors.New("VPN tunnel changed while authentication was in progress")
	}
	return write()
}

func providerCacheIdentity(kind int64, settings map[string]json.RawMessage) string {
	port := tunnelSettingNumber(settings, "Port")
	if port == 0 {
		port = 443
	}
	boolText := func(name string) string {
		if tunnelSettingBool(settings, name) {
			return "1"
		}
		return "0"
	}
	var material []string
	switch kind {
	case 3:
		material = []string{
			tunnelSettingString(settings, "Server"), fmt.Sprint(port), tunnelSettingString(settings, "Username"),
			strings.TrimSpace(tunnelSettingString(settings, "Domain")),
			boolText("TrustServerCertificate"), tunnelSettingString(settings, "CaPem"),
		}
	case 4:
		appToken := strings.TrimSpace(tunnelSettingString(settings, "AppToken"))
		if appToken == "" {
			appToken = "sslclient"
		}
		material = []string{
			tunnelSettingString(settings, "Server"), fmt.Sprint(port), tunnelSettingString(settings, "Username"),
			appToken, strings.TrimSpace(tunnelSettingString(settings, "Domain")),
			strings.TrimSpace(tunnelSettingString(settings, "Realm")),
			boolText("TrustServerCertificate"), tunnelSettingString(settings, "CaPem"),
		}
	case 5:
		applicationID := strings.TrimSpace(tunnelSettingString(settings, "ApplicationId"))
		if applicationID == "" {
			applicationID = strings.TrimSpace(tunnelSettingString(settings, "Audience"))
		}
		material = []string{
			tunnelSettingString(settings, "TenantId"), tunnelSettingString(settings, "Audience"), applicationID,
		}
	default:
		return ""
	}
	// Use a structured tuple; one field cannot be confused with several fields.
	// HMAC-SHA-256 (not plain SHA-256) because the settings map may carry credential
	// material alongside the fields below; the fixed key keeps the identity stable
	// across restarts so persisted cache paths remain valid.
	encoded, _ := json.Marshal(material)
	mac := hmac.New(sha256.New, providerCacheIdentityKey)
	_, _ = mac.Write(encoded)
	return hex.EncodeToString(mac.Sum(nil))
}

func readTunnelSettings(database *sql.DB, databasePath, id string) (json.RawMessage, error) {
	secretPath := legacyTunnelSecretPath(databasePath, id)
	if info, statErr := os.Stat(secretPath); statErr == nil && info.Size() > maxTunnelProtectedBytes {
		return nil, errors.New("VPN tunnel settings are invalid")
	} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return nil, errors.New("VPN tunnel settings could not be read")
	}
	legacy, legacyErr := unprotectFile(secretPath)
	if legacyErr == nil {
		return validateStoredTunnelSettings(legacy)
	}
	if !errors.Is(legacyErr, os.ErrNotExist) {
		return nil, errors.New("VPN tunnel settings could not be decrypted")
	}

	// Compatibility fallback for short-lived Electron development builds that wrote tunnel
	// payloads to CredentialSecrets before the native file-store contract was restored.
	var encoded, encoding string
	err := database.QueryRow("SELECT Secret, Encoding FROM CredentialSecrets WHERE Id = ?;", tunnelSecretID(id)).
		Scan(&encoded, &encoding)
	if err == nil {
		plaintext, unprotectErr := unprotectStoredSecret(tunnelSecretID(id), encoded, encoding)
		if unprotectErr != nil {
			return nil, errors.New("VPN tunnel settings could not be decrypted")
		}
		return validateStoredTunnelSettings(plaintext)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		if strings.Contains(strings.ToLower(err.Error()), "no such table") {
			// A pre-Electron database may not have been through the credential migration yet.
		} else {
			return nil, fmt.Errorf("could not read VPN tunnel settings: %w", err)
		}
	}

	return nil, errors.New("VPN tunnel settings are missing")
}

func validateStoredTunnelSettings(settings []byte) (json.RawMessage, error) {
	if len(settings) == 0 || len(settings) > backendMaxTunnelRequestBytes {
		return nil, errors.New("VPN tunnel settings are invalid")
	}
	var value map[string]json.RawMessage
	err := json.Unmarshal(settings, &value)
	defer clearTunnelSettingsMap(value)
	if err != nil || value == nil {
		return nil, errors.New("VPN tunnel settings are invalid")
	}
	return append(json.RawMessage(nil), settings...), nil
}

func validateTunnelWriteRequest(request *tunnelWriteRequest, requireID bool) error {
	request.ID = normalizeTunnelID(request.ID)
	request.Name = strings.TrimSpace(request.Name)
	if requireID && request.ID == "" {
		return errors.New("VPN tunnel id is invalid")
	}
	if request.Name == "" || len([]rune(request.Name)) > 128 {
		return errors.New("VPN tunnel name is required and must be 128 characters or fewer")
	}
	if request.Kind < 0 || request.Kind > 9 {
		return errors.New("VPN tunnel type is invalid")
	}
	if request.ForgetJumpHostKeySha256 != "" && (request.Kind != 8 || !requireID || !validSSHFingerprint(request.ForgetJumpHostKeySha256)) {
		return errors.New("SSH tunnel pin reset is invalid")
	}
	if len(request.Settings) == 0 || len(request.Settings) > backendMaxTunnelRequestBytes {
		return errors.New("VPN tunnel settings are invalid")
	}
	var settings map[string]json.RawMessage
	err := json.Unmarshal(request.Settings, &settings)
	defer clearTunnelSettingsMap(settings)
	if err != nil || settings == nil {
		return errors.New("VPN tunnel settings must be a JSON object")
	}
	if request.Kind == 9 {
		err = validateFortinetIPsecWriteSettings(settings)
	} else {
		err = validateTunnelSettings(request.Kind, settings)
	}
	if err != nil {
		return err
	}
	canonical, err := json.Marshal(settings)
	if err != nil {
		return errors.New("VPN tunnel settings are invalid")
	}
	request.Settings = canonical
	return nil
}

func validateTunnelSettings(kind int64, settings map[string]json.RawMessage) error {
	if kind == 9 {
		return validateFortinetIPsecSettings(settings)
	}
	if kind == 8 {
		return validateSSHJumpSettings(settings)
	}
	required := func(names ...string) error {
		for _, name := range names {
			if strings.TrimSpace(tunnelSettingString(settings, name)) == "" {
				return fmt.Errorf("VPN tunnel setting %q is required", name)
			}
		}
		return nil
	}
	if kind == 2 || kind == 3 || kind == 4 || kind == 6 || kind == 7 {
		if err := validateOptionalTunnelPort(settings, "Port"); err != nil {
			return err
		}
	}
	if kind == 2 {
		delete(settings, "UseExternalBrowser")
		delete(settings, "SamlRedirectPort")
		clearFortinetSSLCredentials(settings)
	}
	boolFields := map[int64][]string{
		2: {"UseSingleSignOn", "UseSamlCallback", "TrustServerCertificate"},
		3: {"UseSingleSignOn", "TrustServerCertificate"},
		4: {"UseSingleSignOn", "UseOtp", "TrustServerCertificate"},
		6: {"TrustServerCertificate"},
		7: {"TrustServerCertificate"},
	}
	for _, name := range boolFields[kind] {
		if err := validateOptionalTunnelBool(settings, name); err != nil {
			return err
		}
	}
	if kind == 3 {
		if err := validateOptionalTunnelInteger(settings, "AuthMode", 0, 2); err != nil {
			return err
		}
	}
	if kind == 4 {
		if err := validateOptionalTunnelInteger(settings, "Mode", 0, 1); err != nil {
			return err
		}
		if err := validateOptionalTunnelInteger(settings, "OpenVpnTransportOverride", 0, 2); err != nil {
			return err
		}
		if err := validateOptionalTunnelInteger(settings, "OpenVpnCompressionFramingOverride", 0, 1); err != nil {
			return err
		}
	}
	if kind == 5 {
		if err := validateOptionalTunnelInteger(settings, "Protocol", 0, 1); err != nil {
			return err
		}
	}
	switch kind {
	case 0:
		return required("InterfacePrivateKey", "InterfaceAddress", "PeerPublicKey", "PeerEndpoint")
	case 1:
		return required("ProfileOvpn")
	case 2:
		if err := required("Host"); err != nil {
			return err
		}
		useSSO := tunnelSettingBool(settings, "UseSingleSignOn")
		if !useSSO {
			delete(settings, "UseSamlCallback")
			return required("Username", "Password")
		}
		if tunnelSettingBool(settings, "UseSamlCallback") && strings.TrimSpace(tunnelSettingString(settings, "Realm")) != "" {
			return errors.New("Fortinet SAML callback requires a tunnel without a realm")
		}
		if strings.TrimSpace(tunnelSettingString(settings, "ServerCertSha256Pin")) != "" {
			return errors.New("dedicated-browser Fortinet single sign-on cannot enforce a server certificate pin")
		}
	case 3:
		if err := required("Server"); err != nil {
			return err
		}
		useSSO := watchguardUsesSingleSignOn(settings)
		delete(settings, "UseSingleSignOn")
		if useSSO {
			settings["AuthMode"] = json.RawMessage("2")
			delete(settings, "Username")
			delete(settings, "Password")
		} else {
			settings["AuthMode"] = json.RawMessage("1")
		}
		if hasTunnelDirectiveDelimiter(tunnelSettingString(settings, "Server"), false) ||
			hasTunnelDirectiveDelimiter(tunnelSettingString(settings, "VerifyX509Name"), false) {
			return errors.New("WatchGuard server and certificate subject contain a forbidden character")
		}
		for _, name := range []string{"CaPem", "ClientCertPem", "ClientKeyPem"} {
			if strings.ContainsAny(tunnelSettingString(settings, name), "<>") {
				return errors.New("WatchGuard PEM material contains an invalid angle bracket")
			}
		}
		if !useSSO {
			return required("Username", "Password")
		}
	case 4:
		delete(settings, "UseSingleSignOn")
		if tunnelSettingNumber(settings, "Mode") == 1 {
			return required("ProfileOvpn")
		}
		if err := required("Server"); err != nil {
			return err
		}
		return required("Username", "Password")
	case 5:
		if err := required("TenantId", "Audience"); err != nil {
			return err
		}
		servers := stringListSetting(settings, "Servers")
		if len(servers) == 0 || strings.TrimSpace(servers[0]) == "" {
			return errors.New("VPN tunnel setting \"Servers\" requires at least one gateway")
		}
		for _, server := range servers {
			if hasTunnelDirectiveDelimiter(server, true) {
				return errors.New("Azure VPN gateway entries must be bare host names")
			}
		}
		if strings.ContainsAny(tunnelSettingString(settings, "CaPem"), "<>") {
			return errors.New("Azure VPN CA certificate contains an invalid angle bracket")
		}
		if secret := strings.Join(strings.Fields(tunnelSettingString(settings, "ServerSecretHex")), ""); secret != "" {
			if len(secret) != 512 {
				return errors.New("VPN tunnel setting \"ServerSecretHex\" must contain 512 hexadecimal characters")
			}
			if _, err := hex.DecodeString(secret); err != nil {
				return errors.New("VPN tunnel setting \"ServerSecretHex\" must contain 512 hexadecimal characters")
			}
			settings["ServerSecretHex"], _ = json.Marshal(secret)
		}
	case 6:
		return required("Host", "Username", "Password")
	case 7:
		if err := required("Host", "Username", "Password"); err != nil {
			return err
		}
		if host := tunnelSettingString(settings, "Host"); len(host) > 253 || strings.ContainsAny(host, "/\\?#@ \t\r\n\x00") {
			return errors.New("Forcepoint gateway must be a bare host name or IP address")
		}
		for _, name := range []string{"Username", "Password"} {
			value := tunnelSettingString(settings, name)
			if len(value) > 255 || strings.ContainsRune(value, 0) {
				return errors.New("Forcepoint credentials must be at most 255 UTF-8 bytes without NUL")
			}
		}
		if tunnelSettingBool(settings, "TrustServerCertificate") {
			return errors.New("Forcepoint requires certificate verification or a SHA-256 certificate pin")
		}
		if err := validateOptionalTunnelInteger(settings, "Mtu", 576, 16384); err != nil {
			return err
		}
		if raw, present := settings["ServerCertSha256Pin"]; present && string(raw) != "null" {
			var pin string
			if err := json.Unmarshal(raw, &pin); err != nil {
				return errors.New("Forcepoint certificate pin must be a string")
			}
			pin = strings.ReplaceAll(strings.Join(strings.Fields(pin), ""), ":", "")
			if pin != "" {
				decoded, err := hex.DecodeString(pin)
				if err != nil || len(decoded) != 32 {
					return errors.New("Forcepoint certificate pin must contain 64 hexadecimal characters")
				}
			}
			settings["ServerCertSha256Pin"], _ = json.Marshal(pin)
		}
	}
	return nil
}

func hasTunnelDirectiveDelimiter(value string, rejectSpace bool) bool {
	return strings.IndexFunc(value, func(character rune) bool {
		return character == '\'' || character == '"' ||
			(rejectSpace && (character == ' ' || character == '\t')) || unicode.IsControl(character)
	}) >= 0
}

func validateOptionalTunnelBool(settings map[string]json.RawMessage, name string) error {
	raw, present := settings[name]
	if !present || strings.TrimSpace(string(raw)) == "null" {
		return nil
	}
	var value bool
	if err := json.Unmarshal(raw, &value); err != nil {
		return fmt.Errorf("VPN tunnel setting %q must be true or false", name)
	}
	return nil
}

func validateOptionalTunnelInteger(
	settings map[string]json.RawMessage,
	name string,
	minimum int64,
	maximum int64,
) error {
	raw, present := settings[name]
	if !present || strings.TrimSpace(string(raw)) == "null" {
		return nil
	}
	var value int64
	if err := json.Unmarshal(raw, &value); err != nil || value < minimum || value > maximum {
		return fmt.Errorf("VPN tunnel setting %q is invalid", name)
	}
	return nil
}

func validateOptionalTunnelPort(settings map[string]json.RawMessage, name string) error {
	raw, present := settings[name]
	if !present || strings.TrimSpace(string(raw)) == "null" {
		return nil
	}
	var empty string
	if json.Unmarshal(raw, &empty) == nil && strings.TrimSpace(empty) == "" {
		return nil
	}
	var port int64
	if err := json.Unmarshal(raw, &port); err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("VPN tunnel setting %q must be a port between 1 and 65535", name)
	}
	return nil
}

func tunnelSettingString(settings map[string]json.RawMessage, name string) string {
	value := settings[name]
	var result string
	_ = json.Unmarshal(value, &result)
	return result
}

func tunnelSettingBool(settings map[string]json.RawMessage, name string) bool {
	var result bool
	_ = json.Unmarshal(settings[name], &result)
	return result
}

func tunnelSettingNumber(settings map[string]json.RawMessage, name string) int64 {
	var result int64
	_ = json.Unmarshal(settings[name], &result)
	return result
}

func clearTunnelSettingsMap(settings map[string]json.RawMessage) {
	for key, value := range settings {
		clearBytes(value)
		delete(settings, key)
	}
}

func tunnelSecretID(id string) string {
	return tunnelSecretPrefix + normalizeTunnelID(id)
}

func normalizeTunnelID(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return ""
	}
	compact := strings.ReplaceAll(value, "-", "")
	if len(compact) != 32 {
		return ""
	}
	if _, err := hex.DecodeString(compact); err != nil {
		return ""
	}
	return value
}

func newTunnelID() string {
	var bytes [16]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		panic("could not generate VPN tunnel id")
	}
	bytes[6] = (bytes[6] & 0x0f) | 0x40
	bytes[8] = (bytes[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(bytes[:])
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:]
}

func legacyTunnelSecretPath(databasePath, id string) string {
	compact := strings.ReplaceAll(normalizeTunnelID(id), "-", "")
	return filepath.Join(filepath.Dir(databasePath), "tunnels", compact+".dpapi")
}

func writePrivateFileAtomic(path string, contents []byte) error {
	return writePrivateFileAtomicWithTemporaryPattern(
		path,
		".tunnel-*.tmp",
		func(temporary *os.File) error {
			_, err := temporary.Write(contents)
			return err
		},
		nil,
	)
}

var privateFileDirectorySync = syncPrivateFileDirectory

type privateFileDestinationReplacedError struct {
	err error
}

func (err *privateFileDestinationReplacedError) Error() string {
	return err.err.Error()
}

func (err *privateFileDestinationReplacedError) Unwrap() error {
	return err.err
}

func privateFileDestinationWasReplaced(err error) bool {
	var replaced *privateFileDestinationReplacedError
	return errors.As(err, &replaced)
}

func writePrivateFileAtomicWithTemporaryPattern(
	path, pattern string,
	writeContents func(*os.File) error,
	onAbort func(),
) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(directory, pattern)
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	committed := false
	defer func() {
		_ = temporary.Close()
		if !committed {
			if onAbort != nil {
				onAbort()
			}
			if os.Remove(temporaryPath) == nil {
				_ = privateFileDirectorySync(directory)
			}
		}
	}()
	if err := temporary.Chmod(0o600); err != nil {
		return err
	}
	if err := writeContents(temporary); err != nil {
		return err
	}
	if err := temporary.Sync(); err != nil {
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := replaceFileWithWriteThrough(temporaryPath, path); err != nil {
		return err
	}
	if err := privateFileDirectorySync(directory); err != nil {
		return &privateFileDestinationReplacedError{err: err}
	}
	committed = true
	return nil
}

func readTunnelProtectedFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	contents, err := io.ReadAll(io.LimitReader(file, maxTunnelProtectedBytes+1))
	if err != nil {
		return nil, err
	}
	if len(contents) > maxTunnelProtectedBytes {
		return nil, errors.New("protected VPN tunnel settings are too large")
	}
	return contents, nil
}
