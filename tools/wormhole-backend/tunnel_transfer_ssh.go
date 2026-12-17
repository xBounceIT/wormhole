package main

import (
	"database/sql"
	"strings"
	"unicode/utf8"
)

// Only manual jump hosts directly own an SSH credential dependency. A jump
// through a saved connection never traverses its node, ancestors or vault.
type tunnelSSHCredential struct {
	Name        string `json:"name"`
	Username    string `json:"username"`
	Secret      string `json:"secret"` // Password or optional key passphrase.
	Key         []byte `json:"key,omitempty"`
	Certificate string `json:"certificate,omitempty"`

	id          string
	secretWrite *stagedCredentialSecretWrite
	keyWrite    *stagedCredentialPrivateKeyWrite
}

func readTunnelSSHCredential(db *sql.DB, path, id string) (*tunnelSSHCredential, error) {
	release, err := acquireRecoveredCredentialPrivateKeyLock(path)
	if err != nil {
		return nil, err
	}
	defer release()
	c := &tunnelSSHCredential{}
	var kind int
	if err := db.QueryRow(`SELECT Name, coalesce(Username,''), Kind, coalesce(SshCertificate,'')
 FROM CredentialProfiles WHERE lower(Id)=? AND SecretProvider=0 AND Protocol=0 AND Kind IN (0,1)`, id).Scan(&c.Name, &c.Username, &kind, &c.Certificate); err != nil {
		return nil, err
	}
	c.Secret, _, err = readBackupPassword(db, id)
	if err != nil {
		return nil, err
	}
	if kind == 1 {
		c.Key, err = credentialPrivateKeyUnprotect(credentialPrivateKeyPath(path, id))
		if err != nil || len(c.Key) == 0 {
			clearBytes(c.Key)
			return nil, errTunnelExport
		}
	}
	return c, nil
}

func (c *tunnelSSHCredential) valid() bool {
	if strings.TrimSpace(c.Name) == "" || !validCredentialText(c.Name, maxCredentialNameLength) || !validCredentialText(c.Username, maxCredentialUsernameLength) ||
		utf8.RuneCountInString(c.Secret) > maxStoredCredentialPassword || len(c.Key) > maxSshPrivateKeyBytes || len(c.Certificate) > maxSSHCertificateBytes {
		return false
	}
	if len(c.Key) == 0 {
		return c.Secret != "" && c.Certificate == "" && strings.TrimSpace(c.Username) != ""
	}
	if validateSshPrivateKey(c.Key, c.Secret) != nil {
		return false
	}
	if c.Certificate != "" {
		line := []byte(c.Certificate)
		cert, err := parseSSHUserCertificate(line)
		if err != nil || validateSSHCertificateKey(cert, c.Key, c.Secret) != nil {
			return false
		}
		c.Certificate = canonicalSSHCertificate(cert, line)
	}
	return true
}

func (c *tunnelSSHCredential) prepare(db *sql.DB) error {
	id, err := newCredentialID()
	if err != nil {
		return err
	}
	c.id = id
	if c.Secret != "" {
		c.secretWrite, err = stageCredentialSecretWrite(db, id, c.Secret)
	}
	return err
}
func (c *tunnelSSHCredential) rollback(db *sql.DB) {
	if c.secretWrite != nil {
		c.secretWrite.rollback(db)
	}
	if c.keyWrite != nil {
		c.keyWrite.rollbackCreation()
	}
}

func (c *tunnelSSHCredential) insert(tx *sql.Tx, path, now string) error {
	// Never reuse a same-named local credential. Use an unambiguous new name.
	var exists bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM CredentialProfiles WHERE lower(Name)=lower(?))", c.Name).Scan(&exists); err != nil {
		return err
	}
	name := c.Name
	if exists {
		runes := []rune(name)
		name = string(runes[:min(len(runes), maxCredentialNameLength-11)]) + " (" + c.id[:8] + ")"
	}
	kind, keyName, certName := 0, "", ""
	if len(c.Key) > 0 {
		kind, keyName = 1, "SSH key"
	}
	if c.Certificate != "" {
		certName = "SSH certificate"
	}
	_, err := tx.Exec(`INSERT INTO CredentialProfiles
 (Id,Name,Username,Kind,Protocol,SecretProvider,CreatedAt,PrivateKeyFileName,SshCertificate,SshCertificateFileName)
 VALUES (?,?,?,?,0,0,?,?,?,?)`, c.id, name, nullableCredentialField(c.Username), kind, now, nullableCredentialField(keyName), nullableCredentialField(c.Certificate), nullableCredentialField(certName))
	if err != nil {
		return err
	}
	if c.secretWrite != nil {
		if err := upsertCredentialSecret(tx, c.id, c.secretWrite.encoded, c.secretWrite.encoding); err != nil {
			return err
		}
		if err := c.secretWrite.complete(tx); err != nil {
			return err
		}
	}
	if kind == 1 {
		c.keyWrite, err = stageCredentialPrivateKeyWrite(path, c.id, c.Key)
		if err != nil {
			return err
		}
		return recordCredentialPrivateKeyCreation(tx, c.keyWrite)
	}
	return nil
}
