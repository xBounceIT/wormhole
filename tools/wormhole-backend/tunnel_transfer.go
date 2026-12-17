package main

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

// This format is deliberately distinct from a workspace backup. Authenticate its
// purpose and version as well as the contents so neither reader accepts the other.
const (
	tunnelTransferAAD    = "wormhole-tunnels/v1/aes-gcm"
	maxTransferTunnels   = 256
	maxTransferPlaintext = 32 << 20
)

var (
	errInvalidTunnelFile = errors.New("Invalid or unsupported tunnel file.")
	errTunnelPassword    = errors.New("Incorrect master password or damaged tunnel file.")
	errTunnelExport      = errors.New("Could not export the selected tunnels.")
	errTunnelImport      = errors.New("Could not store imported tunnels.")
)

type tunnelTransferRequest struct {
	Path     string   `json:"path"`
	Password string   `json:"password"`
	Plan     string   `json:"plan,omitempty"`
	IDs      []string `json:"ids,omitempty"`
}
type tunnelTransferItem struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Skip   bool   `json:"skip"`
	Relink bool   `json:"relink"`
}

type tunnelTransferResult struct {
	Preview     []tunnelTransferItem `json:"preview,omitempty"`
	Plan        string               `json:"plan,omitempty"`
	Count       int                  `json:"count"`
	Skipped     int                  `json:"skipped"`
	Relink      int                  `json:"relink"`
	Credentials int                  `json:"credentials"`
}
type tunnelDocument struct {
	Format     string                 `json:"format"`
	Version    int                    `json:"version"`
	Encryption string                 `json:"encryption"`
	Payload    backupEncryptedPayload `json:"encryptedPayload"`
}
type portableTunnel struct {
	ID       string                     `json:"id"`
	Name     string                     `json:"name"`
	Kind     int64                      `json:"kind"`
	Settings map[string]json.RawMessage `json:"settings"`
}
type tunnelBundle struct {
	digest      [sha256.Size]byte
	Tunnels     []portableTunnel                `json:"tunnels"`
	Credentials map[string]*tunnelSSHCredential `json:"credentials"`
}

func (b *tunnelBundle) clear() {
	for _, t := range b.Tunnels {
		clearTunnelSettingsMap(t.Settings)
	}
	for _, c := range b.Credentials {
		if c != nil {
			clearBytes(c.Key)
		}
	}
}

func (r tunnelTransferRequest) valid() bool {
	return validateBackupRequest(backupRequest{Path: r.Path, Password: r.Password}, true) == nil &&
		strings.TrimSpace(r.Password) != "" && utf8.RuneCountInString(r.Password) >= 8 && utf8.RuneCountInString(r.Password) <= 128
}

func exportTunnels(databasePath string, request tunnelTransferRequest) (tunnelTransferResult, error) {
	var result tunnelTransferResult
	store, settings := authPaths(databasePath)
	if !request.valid() || len(request.IDs) == 0 || len(request.IDs) > maxTransferTunnels ||
		isBackupWorkspaceStoragePath(databasePath, request.Path) || sameBackupFile(store, request.Path) || sameBackupFile(settings, request.Path) ||
		backupPathWithinDirectory(canonicalBackupPath(filepath.Join(filepath.Dir(databasePath), "tunnels")), canonicalBackupPath(request.Path)) {
		return result, errTunnelExport
	}
	bundle := tunnelBundle{Credentials: make(map[string]*tunnelSSHCredential)}
	defer bundle.clear()
	if err := bundle.collect(databasePath, request.IDs); err != nil || !bundle.valid() {
		return result, errTunnelExport
	}
	plaintext, err := json.Marshal(bundle)
	defer clearBytes(plaintext)
	if err != nil || len(plaintext) > maxTransferPlaintext || !boundedTunnelJSON(plaintext) {
		return result, errTunnelExport
	}
	sealed, err := sealBackupPayloadWithAAD(plaintext, request.Password, []byte(tunnelTransferAAD))
	if err != nil {
		return result, errTunnelExport
	}
	encoded, err := json.Marshal(tunnelDocument{"wormhole-tunnels", 1, backupEncryptionAESGCM, sealed})
	if err != nil || int64(len(encoded)) > backupMaxFileBytes || writeBackupFile(request.Path, encoded) != nil {
		return result, errTunnelExport
	}
	result.Count = len(bundle.Tunnels)
	result.Credentials = len(bundle.Credentials)
	return result, nil
}

func (b *tunnelBundle) collect(databasePath string, ids []string) error {
	release, err := acquireTunnelReferenceMutationLock(databasePath)
	if err != nil {
		return err
	}
	defer release()
	db, err := openDatabase(databasePath, true)
	if err != nil || db == nil {
		return errTunnelExport
	}
	defer db.Close()
	total := 0
	seen := map[string]bool{}
	for _, id := range ids {
		id = normalizeTunnelID(id)
		if id == "" || seen[id] {
			return errTunnelExport
		}
		seen[id] = true
		t := portableTunnel{ID: id}
		if err := db.QueryRow("SELECT Name, Kind FROM TunnelConfigs WHERE lower(Id)=?", id).Scan(&t.Name, &t.Kind); err != nil {
			return err
		}
		raw, err := readTunnelSettings(db, databasePath, id)
		if err != nil {
			return err
		}
		total += len(raw)
		err = json.Unmarshal(raw, &t.Settings)
		clearBytes(raw)
		b.Tunnels = append(b.Tunnels, t)
		if err != nil || total > maxTransferPlaintext {
			return errTunnelExport
		}
		if t.Kind != 8 || tunnelSettingString(t.Settings, "Mode") != "manual" {
			continue
		}
		credentialID := normalizeTunnelID(tunnelSettingString(t.Settings, "CredentialId"))
		if credentialID == "" {
			return errTunnelExport
		}
		if _, ok := b.Credentials[credentialID]; ok {
			continue
		}
		credential, err := readTunnelSSHCredential(db, databasePath, credentialID)
		if err != nil {
			return err
		}
		b.Credentials[credentialID] = credential
		total += len(credential.Key) + len(credential.Secret) + len(credential.Certificate)
		if total > maxTransferPlaintext {
			return errTunnelExport
		}
	}
	return nil
}

// V1 writes compact, deterministic JSON. Round-tripping it also rejects extra,
// missing, duplicate and case-aliased properties (encoding/json accepts those).
func decodeTunnelJSON(data []byte, target any) bool {
	if !utf8.Valid(data) || json.Unmarshal(data, target) != nil {
		return false
	}
	canonical, err := json.Marshal(target)
	defer clearBytes(canonical)
	return err == nil && bytes.Equal(canonical, data)
}

func openTunnelBundle(r tunnelTransferRequest, b *tunnelBundle) error {
	encoded, err := readBackupFile(r.Path)
	defer clearBytes(encoded)
	var doc tunnelDocument
	if err != nil || !decodeTunnelJSON(encoded, &doc) || doc.Format != "wormhole-tunnels" || doc.Version != 1 || doc.Encryption != backupEncryptionAESGCM {
		return errInvalidTunnelFile
	}
	b.digest = sha256.Sum256(encoded)
	p := doc.Payload
	if p.KDF != backupKDFPBKDF2SHA256 || p.Iterations != backupPBKDF2Iterations ||
		len(p.CiphertextB64) > base64.StdEncoding.EncodedLen(maxTransferPlaintext) || p.CiphertextB64 == "" {
		return errInvalidTunnelFile
	}
	for _, part := range []struct {
		value string
		size  int
	}{{p.SaltB64, backupSaltLength}, {p.NonceB64, backupNonceLength}, {p.TagB64, backupTagLength}, {p.CiphertextB64, 0}} {
		decoded, err := base64.StdEncoding.Strict().DecodeString(part.value)
		if err != nil || strings.ContainsAny(part.value, "\r\n") || (part.size > 0 && len(decoded) != part.size) || len(decoded) > maxTransferPlaintext {
			return errInvalidTunnelFile
		}
	}
	plaintext, err := unsealBackupPayloadWithAAD(p, r.Password, []byte(tunnelTransferAAD))
	defer clearBytes(plaintext)
	if err != nil {
		return errTunnelPassword
	}
	if !boundedTunnelJSON(plaintext) || !decodeTunnelJSON(plaintext, b) || !b.valid() {
		return errInvalidTunnelFile
	}
	return nil
}

// Bound allocation before unmarshalling a potentially adversarial array/map.
func boundedTunnelJSON(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	depth := 0
	for n := 0; ; n++ {
		if n > maxTransferTunnels*640 {
			return false
		}
		token, err := dec.Token()
		if err == io.EOF {
			return depth == 0
		}
		if err != nil {
			return false
		}
		switch token {
		case json.Delim('['), json.Delim('{'):
			depth++
		case json.Delim(']'), json.Delim('}'):
			depth--
		}
		if depth > 5 {
			return false
		}
	}
}

func importTunnels(databasePath string, r tunnelTransferRequest, preview bool) (tunnelTransferResult, error) {
	var result tunnelTransferResult
	if !r.valid() || len(r.IDs) != 0 {
		return result, errInvalidTunnelFile
	}
	var bundle tunnelBundle
	defer bundle.clear()
	if err := openTunnelBundle(r, &bundle); err != nil {
		return result, err
	}
	// Preview is read-only. Verify the file and duplicate decisions again
	// under the writer lock before staging any local secrets.
	if !preview {
		if len(r.Plan) != sha256.Size*2 {
			return result, errInvalidTunnelFile
		}
		release, err := acquireTunnelReferenceMutationLock(databasePath)
		if err != nil {
			return result, errTunnelImport
		}
		defer release()
	}
	db, err := openDatabase(databasePath, true)
	if err != nil {
		return result, errTunnelImport
	}
	existing := map[string]bool{}
	if db != nil {
		rows, err := loadTunnelRows(db)
		db.Close()
		if err != nil {
			return result, errTunnelImport
		}
		for _, row := range rows {
			existing[strings.ToLower(strings.TrimSpace(row.Name))] = true
		}
	}
	plan := bundle.plan(existing)
	if preview {
		return plan, nil
	}
	if plan.Plan != r.Plan {
		return result, errInvalidTunnelFile
	}
	if plan.Count > 0 {
		db, err := openDatabase(databasePath, false)
		if err != nil {
			return result, errTunnelImport
		}
		defer db.Close()
		if ensureMigrationSchema(db) != nil || bundle.restore(db, databasePath, plan.Preview) != nil {
			return result, errTunnelImport
		}
	}
	plan.Preview = nil
	plan.Plan = ""
	return plan, nil
}

func (b *tunnelBundle) plan(existing map[string]bool) tunnelTransferResult {
	var result tunnelTransferResult
	included := map[string]bool{}
	for _, t := range b.Tunnels {
		included[t.ID] = !existing[strings.ToLower(t.Name)]
	}
	credentials := map[string]bool{}
	hash := sha256.New()
	hash.Write(b.digest[:])
	for _, t := range b.Tunnels {
		item := tunnelTransferItem{Name: t.Name, Kind: tunnelName(t.Kind), Skip: !included[t.ID]}
		if item.Skip {
			result.Skipped++
			hash.Write([]byte(t.ID))
		} else {
			result.Count++
			switch t.Kind {
			case 8:
				if tunnelSettingString(t.Settings, "Mode") == "manual" {
					credentials[normalizeTunnelID(tunnelSettingString(t.Settings, "CredentialId"))] = true
				} else {
					item.Relink = true
				}
			case 9:
				fallback := normalizeTunnelID(tunnelSettingString(t.Settings, "FallbackTunnelId"))
				item.Relink = fallback != "" && !included[fallback]
			}
			if item.Relink {
				result.Relink++
			}
		}
		result.Preview = append(result.Preview, item)
	}
	result.Credentials = len(credentials)
	result.Plan = hex.EncodeToString(hash.Sum(nil))
	return result
}

func (b *tunnelBundle) restore(db *sql.DB, path string, preview []tunnelTransferItem) error {
	// Never bind an existing route, credential or dangling reference to file-supplied IDs.
	ids := map[string]string{}
	credentials := map[string]*tunnelSSHCredential{}
	for i, t := range b.Tunnels {
		if preview[i].Skip {
			continue
		}
		ids[t.ID] = newTunnelID()
		if t.Kind == 8 && tunnelSettingString(t.Settings, "Mode") == "manual" {
			id := normalizeTunnelID(tunnelSettingString(t.Settings, "CredentialId"))
			credentials[id] = b.Credentials[id]
		}
	}
	if len(credentials) > 0 {
		release, err := acquireRecoveredCredentialPrivateKeyLock(path)
		if err != nil {
			return err
		}
		defer release()
		if err := ensureCredentialWriteSchema(db); err != nil {
			return err
		}
	}
	committed := false
	var files []string
	defer func() {
		if !committed {
			for _, file := range files {
				removeProtectedTunnelFile(file)
			}
			for _, c := range credentials {
				c.rollback(db)
			}
		}
	}()
	for _, c := range credentials {
		if err := c.prepare(db); err != nil {
			return err
		}
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, c := range credentials {
		if err := c.insert(tx, path, now); err != nil {
			return err
		}
	}
	for _, t := range b.Tunnels {
		id := ids[t.ID]
		if id == "" {
			continue
		}
		if t.Kind == 8 {
			if tunnelSettingString(t.Settings, "Mode") == "manual" {
				c := credentials[normalizeTunnelID(tunnelSettingString(t.Settings, "CredentialId"))]
				t.Settings["CredentialId"], _ = json.Marshal(c.id)
				delete(t.Settings, "HostKeySha256") // Trust is established locally.
			} else {
				// A saved connection is not part of this archive. Keep the editor's
				// missing-reference state and fail closed until the user chooses one.
				t.Settings["JumpConnectionId"], _ = json.Marshal(newTunnelID())
			}
		}
		if t.Kind == 9 {
			if old := normalizeTunnelID(tunnelSettingString(t.Settings, "FallbackTunnelId")); old != "" {
				if mapped := ids[old]; mapped != "" {
					t.Settings["FallbackTunnelId"], _ = json.Marshal(mapped)
				} else {
					delete(t.Settings, "FallbackTunnelId")
				}
			}
		}
		_, err := tx.Exec("INSERT INTO TunnelConfigs (Id,Name,Kind,CreatedAt,UpdatedAt) VALUES (?,?,?,?,?)", id, t.Name, t.Kind, now, now)
		if err != nil {
			return err
		}
		file := legacyTunnelSecretPath(path, id)
		if _, err := os.Lstat(file); !errors.Is(err, os.ErrNotExist) {
			return errTunnelImport
		}
		files = append(files, file)
		raw, err := json.Marshal(t.Settings)
		if err == nil {
			err = protectFile(file, raw)
		}
		clearBytes(raw)
		if err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	committed = true
	for _, c := range credentials {
		if c.keyWrite != nil {
			if err := finalizeCommittedCredentialPrivateKeyWrite(db, c.keyWrite); err != nil {
				return err
			}
		}
	}
	return nil
}
