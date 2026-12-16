package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	_ "modernc.org/sqlite"
)

const (
	windowsCredentialMigrationID = "windows-credential-manager-to-sqlite-v1"
	tunnelConfigMigrationID      = "0003_add_tunnel_config"
	credentialPrefix             = "Wormhole:"
	mcpTokenCredentialID         = "a7f3c1e2-9b6d-4e8a-bf21-7c0d2e5a4b91"
	credentialReaderTimeout      = 15 * time.Second
	credentialReaderMaxOutput    = 16 * 1024 * 1024
	backendMaxRequestBytes       = 64 * 1024
	backendMaxTunnelRequestBytes = 4 * 1024 * 1024
	maxCredentialTargetLength    = 256
	maxCredentialAccountLength   = 513
	maxCredentialPasswordUnits   = 1280
)

type migrationResult struct {
	Status   string `json:"status"`
	Migrated int    `json:"migrated"`
	Missing  int    `json:"missing"`
}

type credentialReaderEntry struct {
	Target   string `json:"target"`
	Account  string `json:"account"`
	Password string `json:"password"`
}

type workspaceSnapshot struct {
	Tree              []*treeNode                   `json:"tree"`
	Credentials       []credentialRecord            `json:"credentials"`
	CredentialOptions map[string][]credentialRecord `json:"credentialOptions"`
	Tunnels           []tunnelRecord                `json:"tunnels"`
}

type appSettingsSnapshot struct {
	SshTerminalTheme          string                        `json:"sshTerminalTheme"`
	Theme                     applicationTheme              `json:"theme"`
	PromptBeforeTunnelConnect bool                          `json:"promptBeforeTunnelConnect"`
	AutoCopyOnSelect          bool                          `json:"autoCopyOnSelect"`
	ConfirmOnTabClose         bool                          `json:"confirmOnTabClose"`
	ConfirmOnWindowClose      bool                          `json:"confirmOnWindowClose"`
	SidebarWidth              int                           `json:"sidebarWidth"`
	SidebarPinned             bool                          `json:"sidebarPinned"`
	ConnectionTreeExpansion   *connectionTreeExpansionState `json:"connectionTreeExpansion"`
	AutoCheckForUpdates       bool                          `json:"autoCheckForUpdates"`
	LastUpdateCheck           *string                       `json:"lastUpdateCheck"`
	SkippedUpdateVersion      *string                       `json:"skippedUpdateVersion"`
}

// startupSnapshot deliberately returns the workspace only while app authentication is disabled.
// A configured workspace crosses the process boundary only after startupUnlock has verified the
// user's secret. Combining these reads in one process avoids paying the Windows process, logging,
// settings, and SQLite initialization costs several times during every launch.
type startupSnapshot struct {
	Auth            authStateResponse    `json:"auth"`
	Workspace       *workspaceSnapshot   `json:"workspace,omitempty"`
	Settings        appSettingsSnapshot  `json:"settings"`
	ThemeMigration  themeMigrationResult `json:"themeMigration"`
	Migration       migrationResult      `json:"migration"`
	MigrationFailed bool                 `json:"migrationFailed"`
}

type startupRequest struct {
	LegacyTheme *string `json:"legacyTheme"`
}

type startupUnlockSnapshot struct {
	Succeeded bool               `json:"succeeded"`
	Message   string             `json:"message"`
	Workspace *workspaceSnapshot `json:"workspace,omitempty"`
}

type treeNode struct {
	ID                   string                 `json:"id"`
	RowVersion           string                 `json:"rowVersion,omitempty"`
	Name                 string                 `json:"name"`
	Kind                 string                 `json:"kind"`
	Protocol             string                 `json:"protocol,omitempty"`
	Host                 string                 `json:"host,omitempty"`
	Port                 int                    `json:"port,omitempty"`
	Username             string                 `json:"username,omitempty"`
	HasInlineCredential  bool                   `json:"hasInlineCredential,omitempty"`
	RDP                  *workspaceRdpSettings  `json:"rdp,omitempty"`
	SerialBaudRate       *int                   `json:"serialBaudRate,omitempty"`
	SerialDataBits       *int                   `json:"serialDataBits,omitempty"`
	SerialStopBits       *int                   `json:"serialStopBits,omitempty"`
	SerialParity         *int                   `json:"serialParity,omitempty"`
	SerialFlowControl    *int                   `json:"serialFlowControl,omitempty"`
	HTTPIgnoreCertErrors *bool                  `json:"httpIgnoreCertErrors,omitempty"`
	HTTPPath             string                 `json:"httpPath,omitempty"`
	BrowserBookmark      *browserBookmark       `json:"browserBookmark,omitempty"`
	BrowserBookmarks     []savedBrowserBookmark `json:"browserBookmarks,omitempty"`
	Children             []*treeNode            `json:"children,omitempty"`
	SshAutoSudo          *bool                  `json:"sshAutoSudo,omitempty"`
	TunnelEnabled        *bool                  `json:"tunnelEnabled,omitempty"`
	TunnelConfigID       string                 `json:"tunnelConfigId,omitempty"`
	CredentialMode       *int                   `json:"credentialMode,omitempty"`
	CredentialID         string                 `json:"credentialId,omitempty"`
	Persisted            bool                   `json:"persisted,omitempty"`
}

type workspaceNodeSshSettingsRequest struct {
	NodeID      string `json:"nodeId"`
	SshAutoSudo *bool  `json:"sshAutoSudo"`
}

type workspaceNodeWebSettingsRequest struct {
	NodeID               string `json:"nodeId"`
	HTTPIgnoreCertErrors *bool  `json:"httpIgnoreCertErrors"`
}

type workspaceNodeTunnelSettingsRequest struct {
	NodeID         string `json:"nodeId"`
	TunnelEnabled  *bool  `json:"tunnelEnabled"`
	TunnelConfigID string `json:"tunnelConfigId"`
}

type workspaceNodeCredentialSettingsRequest struct {
	NodeID       string `json:"nodeId"`
	Mode         int    `json:"mode"`
	CredentialID string `json:"credentialId"`
}

type workspaceNodeInlineCredentialRequest struct {
	NodeID   string `json:"nodeId"`
	Protocol string `json:"protocol"`
	Username string `json:"username"`
	Domain   string `json:"domain"`
	Password string `json:"password"`
}

type credentialsForProtocolRequest struct {
	Protocol string `json:"protocol"`
}

type credentialRecord struct {
	RowVersion          string                  `json:"rowVersion,omitempty"`
	ID                  string                  `json:"id"`
	Name                string                  `json:"name"`
	Protocol            string                  `json:"protocol"`
	Kind                string                  `json:"kind"`
	Username            string                  `json:"username"`
	Domain              string                  `json:"domain,omitempty"`
	Provider            string                  `json:"provider"`
	CanEdit             bool                    `json:"canEdit"`
	CanDelete           bool                    `json:"canDelete"`
	BitwardenItemID     string                  `json:"bitwardenItemId,omitempty"`
	BitwardenItemName   string                  `json:"bitwardenItemName,omitempty"`
	PrivateKeyFileName  string                  `json:"privateKeyFileName,omitempty"`
	HasCertificate      bool                    `json:"hasCertificate,omitempty"`
	CertificateFileName string                  `json:"certificateFileName,omitempty"`
	Certificate         *sshCertificateMetadata `json:"certificate,omitempty"`
	IsVirtualBitwarden  bool                    `json:"isVirtualBitwarden,omitempty"`
}

type credentialBindingMetadata struct {
	protocol int64
	kind     int64
	username string
	domain   string
}

type credentialMetadataQueryer interface {
	QueryRow(query string, args ...any) *sql.Row
	Query(query string, args ...any) (*sql.Rows, error)
}

type tunnelRecord struct {
	RowVersion string `json:"rowVersion,omitempty"`
	ID         string `json:"id"`
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	Endpoint   string `json:"endpoint,omitempty"`
}

type nodeRow struct {
	ID                   string
	ParentID             sql.NullString
	Name                 string
	Kind                 int64
	SortOrder            int64
	Protocol             sql.NullInt64
	Host                 sql.NullString
	Port                 sql.NullInt64
	Username             sql.NullString
	UseInlinePassword    sql.NullInt64
	SshAutoSudo          sql.NullInt64
	HTTPIgnoreCertErrors sql.NullInt64
	HTTPPath             sql.NullString
	TunnelEnabled        sql.NullInt64
	TunnelConfigID       sql.NullString
	CredentialMode       sql.NullInt64
	CredentialID         sql.NullString
}

type credentialRow struct {
	ID       string
	Name     string
	Username sql.NullString
	Domain   sql.NullString
	Protocol int64
	Provider int64
	Kind     int64
}

type tunnelRow struct {
	ID   string
	Name string
	Kind int64
}

func operationNeedsWorkspaceInitialization(operation string) bool {
	switch operation {
	case "mcp-status", "logs-info", "open-log-file", "open-logs-folder",
		"settings-set-log-level", "settings-set-log-retention", "visual-changelog-claim",
		"browser-bookmark-icons-read", "browser-bookmark-icon-save":
		return false
	default:
		return true
	}
}

func main() {
	var releaseWorkspace func()
	// os.Exit deliberately skips this defer. Keep the native handle reachable
	// until process death, including cancelled workers still finishing I/O.
	defer func() {
		if releaseWorkspace != nil {
			releaseWorkspace()
		}
	}()
	os.Exit(runBackendCLIWithOwnership(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, &releaseWorkspace))
}

func runBackendCLI(args []string, input io.Reader, output io.Writer, errorOutput io.Writer) int {
	var releaseWorkspace func()
	defer func() {
		if releaseWorkspace != nil {
			releaseWorkspace()
		}
	}()
	return runBackendCLIWithOwnership(args, input, output, errorOutput, &releaseWorkspace)
}

// The caller retains the lease until its native process exits, or releases it
// explicitly when embedding a synchronous invocation in tests.
func runBackendCLIWithOwnership(args []string, input io.Reader, output io.Writer, errorOutput io.Writer, releaseWorkspace *func()) int {
	flags := flag.NewFlagSet("wormhole-backend", flag.ContinueOnError)
	flags.SetOutput(errorOutput)
	operation := flags.String("operation", "workspace", "backend operation: export-shared-schema-upgrade, startup, startup-unlock, workspace, workspace-duplicate-node, workspace-delete-node, workspace-delete-nodes, workspace-show-credentials, backup-*, credential-*, tunnel-*, workspace-node-*, workspace-update-node-*, web-target, migrate, mcp-status, ssh, serial, ssh-trust-host-key, logs-info, settings-set-log-retention, settings-set-log-level, open-log-file, open-logs-folder, serve, rdp, extension-*, bitwarden-*, or auth-*")
	databasePath := flags.String("database", "", "path to the Wormhole SQLite database")
	electronUserDataPath := flags.String("electron-user-data", "", "path to the Electron user-data directory")
	migrationSessionData := flags.String("migration-session-data", "", "isolated native Chromium session-data directory for migration")
	touchIDChannel := flags.Bool("touch-id-channel", false, "inherit the private Touch ID connection on descriptor 3")
	sealedSSHBitwarden := flags.Bool("sealed-ssh-bitwarden", false, "resolve one sealed SSH Bitwarden ticket in serve")
	sealedVNCBitwarden := flags.Bool("sealed-vnc-bitwarden", false, "resolve one sealed VNC Bitwarden ticket in serve")
	sealedRDPBitwarden := flags.Bool("sealed-rdp-bitwarden", false, "resolve one sealed RDP Bitwarden ticket in serve")
	sealedBitwardenCLIUnlock := flags.Bool("sealed-bitwarden-unlock", false, "unlock the CLI with one sealed password in serve")
	credentialReader := flags.String("credential-reader", "", "path to the Windows Credential Manager reader")
	rdpHost := flags.String("rdp-host", "", "path to the Windows ActiveX RDP host")
	freerdpPath := flags.String("freerdp", "", "path to the FreeRDP client")
	processID := flags.Uint64("process-id", 0, "owned child PID for native exit proof")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *operation == "process-exit-proof" {
		return runProcessExitProof(*processID, output, errorOutput)
	}
	if *operation == "export-shared-schema-upgrade" {
		return exportSharedSchemaUpgrade(input, output, errorOutput)
	}
	decodeInput := func(target any) error {
		return decodeInputReader(input, target)
	}
	decodeOptionalInput := func(target any) error {
		return decodeOptionalInputReader(input, target)
	}

	if *operation == "browser-relay" {
		if err := serveBrowserRelays(input, output); err != nil {
			writeErrorTo(errorOutput, err.Error())
			return 1
		}
		return 0
	}
	if *operation == "tunnel-capabilities" {
		if json.NewEncoder(output).Encode(readTunnelCapabilities(context.Background())) != nil {
			return 1
		}
		return 0
	}
	if *operation == "vault-session-monitor" {
		return runVaultSessionMonitor(input, output)
	}
	if *operation == "vault-touch-id-broker" {
		return runVaultTouchIDBroker(errorOutput)
	}
	if *operation == "serve" {
		modes := 0
		for _, enabled := range []bool{*sealedSSHBitwarden, *sealedVNCBitwarden, *sealedRDPBitwarden, *sealedBitwardenCLIUnlock} {
			if enabled {
				modes++
			}
		}
		if modes > 1 {
			writeErrorTo(errorOutput, "vault_bitwarden_unavailable")
			return 1
		}
		if *sealedSSHBitwarden {
			return runVaultConnectionBitwardenServe(*databasePath, input, output, errorOutput, "ssh")
		}
		if *sealedVNCBitwarden {
			return runVaultConnectionBitwardenServe(*databasePath, input, output, errorOutput, "vnc")
		}
		if *sealedRDPBitwarden {
			return runVaultConnectionBitwardenServe(*databasePath, input, output, errorOutput, "rdp")
		}
		if *sealedBitwardenCLIUnlock {
			return runVaultBitwardenCLIUnlock(*databasePath, input, output, errorOutput)
		}
	}
	if *operation == "tunnel-sealed" {
		return runSealedTunnelCLI(input, output, errorOutput)
	}
	if *operation == "tunnel-fallback-sealed" {
		return runSealedTunnelModeCLI(input, output, errorOutput, true)
	}
	if *operation == "tunnel-primary-sealed" {
		return runSealedTunnelActorCLI(input, output, errorOutput, openSealedTunnelConfiguration, true)
	}
	if *operation == "vault-vpn-browser" {
		return runVPNSSOBrowserCLI(input, output, errorOutput)
	}
	if *operation == "ssh-host-probe" {
		return runSSHHostProbeCLI(input, output, errorOutput)
	}
	if *operation == "vnc-manual-sealed" {
		return runSealedVNCModeCLI(input, output, errorOutput, true)
	}
	if *operation == "rdp-manual-sealed" {
		return runSealedRDPModeCLI(input, output, errorOutput, true)
	}
	if *operation == "rdp-sealed" {
		return runSealedRDPCLI(input, output, errorOutput)
	}
	if *operation == "serial-sealed" {
		return runSealedSerialCLI(input, output, errorOutput)
	}
	if *operation == "vnc-sealed" {
		return runSealedVNCCLI(input, output, errorOutput)
	}
	if *operation == "ssh-sealed" || *operation == "ssh-manual-account-sealed" || *operation == "ssh-manual-passphrase-sealed" {
		options := sealedSFTPEditOptions{UserDataPath: *electronUserDataPath}
		if *databasePath != "" {
			_, options.SettingsPath = authPaths(*databasePath)
		}
		mode := ""
		if *operation == "ssh-manual-account-sealed" {
			mode = "account"
		}
		if *operation == "ssh-manual-passphrase-sealed" {
			mode = "passphrase"
		}
		return runSealedSSHModeCLI(input, output, errorOutput, mode, options)
	}
	if *databasePath == "" {
		writeErrorTo(errorOutput, "database path is required")
		return 1
	}
	// The vault has its own lifecycle and must never run legacy startup migrations
	// or initialize logs before an authenticated database open.
	if *operation == "vault-startup" {
		return runVaultStartupCLI(*databasePath, output, errorOutput)
	}
	if *operation == "vault-migration" {
		if *migrationSessionData == "" {
			writeErrorTo(errorOutput, "vault_service_stopped")
			return 1
		}
		return runVaultLaunchCLI(*databasePath, input, output, errorOutput, vaultLaunchOptions{userDataPath: *electronUserDataPath, migrationSessionData: *migrationSessionData, touchIDChannel: *touchIDChannel})
	}
	if *operation == "vault" {
		return runVaultLaunchCLI(*databasePath, input, output, errorOutput, vaultLaunchOptions{userDataPath: *electronUserDataPath, touchIDChannel: *touchIDChannel})
	}
	// Release preferences, transport and the installer cache are independent of SQL ownership.
	switch *operation {
	case "visual-changelog-claim":
		var request struct {
			AppVersion   string `json:"appVersion"`
			HasChangelog bool   `json:"hasChangelog"`
		}
		if err := decodeInputLimit(input, &request, 1024); err != nil {
			writeErrorTo(errorOutput, err.Error())
			return 1
		}
		claimed, err := claimVisualChangelog(*databasePath, request.AppVersion, request.HasChangelog)
		if err != nil {
			writeErrorTo(errorOutput, err.Error())
			return 1
		}
		if json.NewEncoder(output).Encode(claimed) != nil {
			return 1
		}
		return 0
	case "update-check-release":
		var request updateCheckRequest
		if err := decodeInputLimit(input, &request, 1024); err != nil {
			writeErrorTo(errorOutput, err.Error())
			return 1
		}
		result, err := checkVaultUpdateRelease(*databasePath, request)
		if err != nil {
			writeErrorTo(errorOutput, err.Error())
			return 1
		}
		if err := json.NewEncoder(output).Encode(result); err != nil {
			return 1
		}
		return 0
	case "update-download":
		if err := serveUpdateDownload(*databasePath, input, output); err != nil {
			// Only legacy workspaces own a plaintext diagnostics directory.
			if release, lockErr := acquireWorkspaceOwnership(*databasePath, false); lockErr == nil {
				defer release()
				if requireLegacyWorkspace(*databasePath) == nil {
					logger := newAppLogger(*databasePath, errorOutput)
					logger.write("ERR", "update-download failed (cause=%s)", diagnosticCause(err))
					logger.close()
				}
			}
			writeErrorTo(errorOutput, err.Error())
			return 1
		}
		return 0
	case "update-install-windows":
		if err := serveWindowsUpdateHandoff(*databasePath, input, output); err != nil {
			writeErrorTo(errorOutput, err.Error())
			return 1
		}
		return 0
	case "update-verify-installer":
		result, err := verifyCachedUpdate(*databasePath, input)
		if err != nil {
			writeErrorTo(errorOutput, err.Error())
			return 1
		}
		if err := json.NewEncoder(output).Encode(result); err != nil {
			return 1
		}
		return 0
	}
	lease, ownershipErr := acquireWorkspaceOwnership(*databasePath, false)
	if ownershipErr != nil {
		writeErrorTo(errorOutput, ownershipErr.Error())
		return 1
	}
	*releaseWorkspace = lease
	if err := requireLegacyWorkspace(*databasePath); err != nil {
		writeErrorTo(errorOutput, err.Error())
		return 1
	}
	fail := func(stage string, err error) int {
		logOperationFailure(stage, err)
		writeErrorTo(errorOutput, err.Error())
		return 1
	}
	if *operation != "mcp-status" {
		appLog = newAppLogger(*databasePath, errorOutput)
		defer appLog.close()
	}
	if operationNeedsWorkspaceInitialization(*operation) {
		if err := ensureElectronWorkspaceSchema(*databasePath); err != nil {
			return fail("workspace schema initialization", err)
		}
		if err := recoverCredentialPrivateKeyOperations(*databasePath); err != nil {
			return fail("credential private-key recovery", err)
		}
	}
	if *operation == "ssh" {
		logInfo("SSH service started")
		if err := serveSSH(*databasePath, input, output, *electronUserDataPath); err != nil {
			return fail("SSH service", err)
		}
		logInfo("SSH service stopped")
		return 0
	}
	if *operation == "serial" {
		logInfo("serial service started")
		if err := serveSerial(*databasePath, input, output, *electronUserDataPath); err != nil {
			return fail("serial service", err)
		}
		logInfo("serial service stopped")
		return 0
	}
	var result any
	var err error
	switch *operation {
	case "startup":
		var request startupRequest
		err = decodeOptionalInput(&request)
		if err == nil {
			result, err = loadStartupSnapshot(*databasePath, *credentialReader, request.LegacyTheme)
		}
	case "startup-unlock":
		var request authVerifyRequest
		err = decodeInput(&request)
		if err == nil {
			result, err = unlockStartup(*databasePath, request)
		}
	case "workspace":
		result, err = loadWorkspace(*databasePath)
		if err == nil {
			if workspace, ok := result.(workspaceSnapshot); ok {
				logInfo("workspace loaded: %d roots, %d credentials, %d tunnels", len(workspace.Tree), len(workspace.Credentials), len(workspace.Tunnels))
			}
		}
	case "workspace-node-notes":
		var request workspaceNodeRequest
		err = decodeInput(&request)
		if err == nil {
			result, err = loadWorkspaceNodeNotes(*databasePath, request)
		}
	case "tunnel-list":
		result, err = loadTunnelSummaries(*databasePath)
	case "workspace-move-nodes":
		var request workspaceMoveNodesRequest
		err = decodeInputLimit(input, &request, workspaceDeleteNodesMaxRequestBytes)
		if err == nil {
			err = moveWorkspaceNodes(*databasePath, request)
		}
		result = map[string]bool{"moved": err == nil}
	case "workspace-duplicate-node":
		var request workspaceNodeRequest
		err = decodeInput(&request)
		if err == nil {
			result, err = duplicateWorkspaceNode(*databasePath, request)
		}
	case "workspace-delete-node":
		var request workspaceNodeRequest
		err = decodeInput(&request)
		if err == nil {
			result, err = deleteWorkspaceNode(*databasePath, request)
		}
	case "workspace-delete-nodes":
		var request workspaceNodesRequest
		err = decodeInputLimit(input, &request, workspaceDeleteNodesMaxRequestBytes)
		if err == nil {
			result, err = deleteWorkspaceNodes(*databasePath, request)
		}
	case "workspace-show-credentials":
		var request workspaceNodeRequest
		err = decodeInput(&request)
		if err == nil {
			result, err = showWorkspaceNodeCredentials(*databasePath, request, *electronUserDataPath)
		}
	case "mremote-import-inspect":
		var request mremoteImportRequest
		err = decodeInput(&request)
		if err == nil {
			result, err = inspectMRemoteImport(request)
		}
	case "mremote-import-analyze":
		var request mremoteImportRequest
		err = decodeInput(&request)
		if err == nil {
			request.ElectronUserDataPath = *electronUserDataPath
			result, err = analyzeMRemoteImport(*databasePath, request)
		}
	case "mremote-import-commit":
		var request mremoteImportRequest
		err = decodeInput(&request)
		if err == nil {
			request.ElectronUserDataPath = *electronUserDataPath
			result, err = commitMRemoteImport(*databasePath, request)
		}
	case "backup-inspect":
		var request backupRequest
		err = decodeInput(&request)
		if err == nil {
			result, err = inspectBackup(request)
		}
	case "backup-export":
		var request backupRequest
		err = decodeInput(&request)
		if err == nil {
			result, err = exportBackup(*databasePath, request)
		}
	case "backup-import":
		var request backupRequest
		err = decodeInput(&request)
		if err == nil {
			result, err = importBackup(*databasePath, request)
		}
	case "web-target":
		var request webTargetRequest
		err = decodeInput(&request)
		if err == nil {
			result, err = resolveWebTarget(*databasePath, request)
		}
	case "browser-bookmark-icons-read":
		result = readBookmarkIcons(bookmarkIconCachePath(*databasePath, *electronUserDataPath))
	case "browser-bookmark-icon-save":
		var request bookmarkIcon
		if err = decodeInput(&request); err == nil {
			err = saveBookmarkIcon(bookmarkIconCachePath(*databasePath, *electronUserDataPath), request)
			result = struct{}{}
		}
	case "browser-bookmark-save":
		var request browserBookmarkRequest
		err = decodeInput(&request)
		if err == nil {
			var id string
			var originChanged bool
			id, originChanged, err = saveBrowserBookmark(*databasePath, request)
			if err == nil {
				result = struct {
					ID            string `json:"id"`
					OriginChanged bool   `json:"originChanged"`
				}{id, originChanged}
			}
		}
	case "watchguard-import":
		var request watchguardImportRequest
		err = decodeInput(&request)
		if err == nil {
			result, err = importWatchguardFile(request)
		}
	case "azure-vpn-import":
		var request azureImportRequest
		err = decodeInput(&request)
		if err == nil {
			result, err = importAzureVPNFile(*databasePath, request)
		}
	case "rdp-external-client-requirement":
		var request rdpExternalClientRequirementRequest
		err = decodeInput(&request)
		if err == nil {
			result, err = rdpExternalClientRequirement(*databasePath, request)
		}
	case "cisco-profile-import":
		var request ciscoImportRequest
		err = decodeInput(&request)
		if err == nil {
			result, err = importCiscoProfileFile(request)
		}
	case "ovpn-file-import":
		var request ovpnImportRequest
		err = decodeInput(&request)
		if err == nil {
			result, err = importOvpnFile(request)
		}
	case "credential-create":
		var request credentialCreateRequest
		err = decodeInput(&request)
		if err == nil {
			result, err = createCredential(*databasePath, request)
		}
	case "credential-update":
		var request credentialUpdateRequest
		err = decodeInput(&request)
		if err == nil {
			result, err = updateCredential(*databasePath, request, *electronUserDataPath)
		}
	case "credential-delete":
		var request credentialDeleteRequest
		err = decodeInput(&request)
		if err == nil {
			err = deleteCredential(*databasePath, request)
			if err == nil {
				result = map[string]bool{"deleted": true}
			}
		}
	case "credentials-for-protocol":
		var request credentialsForProtocolRequest
		err = decodeInput(&request)
		if err == nil {
			result, err = loadCredentialsForProtocol(*databasePath, request.Protocol)
		}
	case "workspace-update-node":
		var request workspaceNodeSshSettingsRequest
		err = decodeInput(&request)
		if err == nil {
			err = updateWorkspaceNodeSshSettings(*databasePath, request)
			if err == nil {
				result = map[string]bool{"updated": true}
			}
		}
	case "workspace-update-node-web-settings":
		var request workspaceNodeWebSettingsRequest
		err = decodeInput(&request)
		if err == nil {
			err = updateWorkspaceNodeWebSettings(*databasePath, request)
			if err == nil {
				result = map[string]bool{"updated": true}
			}
		}
	case "workspace-update-node-tunnel":
		var request workspaceNodeTunnelSettingsRequest
		err = decodeInput(&request)
		if err == nil {
			err = updateWorkspaceNodeTunnelSettings(*databasePath, request)
			if err == nil {
				result = map[string]bool{"updated": true}
			}
		}
	case "workspace-update-node-credential":
		var request workspaceNodeCredentialSettingsRequest
		err = decodeInput(&request)
		if err == nil {
			err = updateWorkspaceNodeCredentialSettings(*databasePath, request)
			if err == nil {
				result = map[string]bool{"updated": true}
			}
		}
	case "workspace-update-node-inline-credential":
		var request workspaceNodeInlineCredentialRequest
		err = decodeInput(&request)
		if err == nil {
			err = updateWorkspaceNodeInlineCredential(*databasePath, request)
			if err == nil {
				result = map[string]bool{"updated": true}
			}
		}
	case "workspace-node-create":
		var request workspaceNodeWriteRequest
		err = decodeInputLimit(input, &request, workspaceNodeWriteMaxRequestBytes)
		if err == nil {
			var nodeID string
			nodeID, err = createWorkspaceNode(*databasePath, request)
			if err == nil {
				result = map[string]string{"nodeId": nodeID}
			}
		}
	case "workspace-node-update":
		var request workspaceNodeWriteRequest
		err = decodeInputLimit(input, &request, workspaceNodeWriteMaxRequestBytes)
		if err == nil {
			err = updateWorkspaceNode(*databasePath, request)
			if err == nil {
				result = map[string]bool{"updated": true}
			}
		}
	case "tunnel-create":
		var request tunnelWriteRequest
		err = decodeInputLimit(input, &request, backendMaxTunnelRequestBytes)
		if err == nil {
			result, err = createTunnel(*databasePath, request)
		}
	case "tunnel-read":
		var request tunnelReadRequest
		err = decodeInput(&request)
		if err == nil {
			result, err = readTunnel(*databasePath, request)
		}
	case "tunnel-update":
		var request tunnelWriteRequest
		err = decodeInputLimit(input, &request, backendMaxTunnelRequestBytes)
		if err == nil {
			result, err = updateTunnel(*databasePath, request)
		}
	case "tunnel-delete":
		var request tunnelDeleteRequest
		err = decodeInput(&request)
		if err == nil {
			err = deleteTunnel(*databasePath, request)
			if err == nil {
				result = map[string]bool{"deleted": true}
			}
		}
	case "migrate":
		result, err = migrateCredentials(*databasePath, *credentialReader)
		if err == nil {
			if migration, ok := result.(migrationResult); ok {
				logInfo("credential migration completed: %d migrated, %d missing", migration.Migrated, migration.Missing)
			}
		}
	case "mcp-status":
		result, err = loadPersistedMcpStatus(*databasePath)
	case "auth-status":
		result, err = authState(*databasePath)
	case "auth-verify":
		var request authVerifyRequest
		err = decodeInput(&request)
		if err == nil {
			result, err = authVerify(*databasePath, request)
		}
	case "auth-set-secret":
		var request authSetSecretRequest
		err = decodeInput(&request)
		if err == nil {
			result, err = authSetSecret(*databasePath, request)
		}
	case "auth-update-settings":
		var request authSettingsRequest
		err = decodeInput(&request)
		if err == nil {
			result, err = authUpdateSettings(*databasePath, request)
		}
	case "settings-file-transfer-read":
		result, err = readSftpEditorSettings(*databasePath)
	case "settings-file-transfer-write":
		var settings sftpEditorSettings
		err = decodeInput(&settings)
		if err == nil {
			err = writeSftpEditorSettings(*databasePath, settings)
			if err == nil {
				result = map[string]bool{"updated": true}
			}
		}
	case "settings-read":
		var settings appSettingsValues
		settings, err = readAppSettings(*databasePath)
		if err == nil {
			result = map[string]any{
				"theme":                     settings.Theme,
				"sshTerminalTheme":          settings.SshTerminalTheme,
				"promptBeforeTunnelConnect": settings.PromptBeforeTunnelConnect,
				"autoCopyOnSelect":          settings.AutoCopyOnSelect,
				"confirmOnTabClose":         settings.ConfirmOnTabClose,
				"confirmOnWindowClose":      settings.ConfirmOnWindowClose,
				"sidebarWidth":              settings.SidebarWidth,
				"sidebarPinned":             settings.SidebarPinned,
				"connectionTreeExpansion":   settings.ConnectionTreeExpansion,
				"autoCheckForUpdates":       settings.AutoCheckForUpdates,
				"lastUpdateCheck":           settings.LastUpdateCheck,
				"skippedUpdateVersion":      settings.SkippedUpdateVersion,
			}
		}
	case "settings-migrate":
		result, err = persistLegacySettingsMigration(*databasePath)
	case "settings-set-ssh-terminal-theme":
		var request struct {
			Theme string `json:"theme"`
		}
		err = decodeInput(&request)
		if err == nil {
			err = writeSshTerminalTheme(*databasePath, request.Theme)
			if err == nil {
				result = map[string]bool{"updated": true}
			}
		}
	case "settings-set-theme":
		var request struct {
			Theme string `json:"theme"`
		}
		err = decodeInput(&request)
		if err == nil {
			var theme applicationTheme
			var valid bool
			theme, valid = parseApplicationTheme(request.Theme)
			if !valid {
				err = errors.New("application theme is invalid")
			} else {
				err = writeApplicationTheme(*databasePath, theme)
				if err == nil {
					result = map[string]bool{"updated": true}
				}
			}
		}
	case "settings-set-prompt-before-tunnel":
		var request struct {
			Enabled bool `json:"enabled"`
		}
		err = decodeInput(&request)
		if err == nil {
			err = writePromptBeforeTunnelConnect(*databasePath, request.Enabled)
			if err == nil {
				result = map[string]bool{"updated": true}
			}
		}
	case "settings-set-auto-copy-on-select":
		var request struct {
			Enabled bool `json:"enabled"`
		}
		err = decodeInput(&request)
		if err == nil {
			err = writeAutoCopyOnSelect(*databasePath, request.Enabled)
			if err == nil {
				result = map[string]bool{"updated": true}
			}
		}
	case "settings-set-confirm-on-tab-close":
		var request struct {
			Enabled *bool `json:"enabled"`
		}
		err = decodeInput(&request)
		if err == nil && request.Enabled == nil {
			err = errors.New("connected-tab close setting is invalid")
		}
		if err == nil && request.Enabled != nil {
			err = writeConfirmOnTabClose(*databasePath, *request.Enabled)
			if err == nil {
				result = map[string]bool{"updated": true}
			}
		}
	case "settings-set-confirm-on-window-close":
		var request struct {
			Enabled *bool `json:"enabled"`
		}
		err = decodeInput(&request)
		if err == nil && request.Enabled == nil {
			err = errors.New("window close setting is invalid")
		}
		if err == nil && request.Enabled != nil {
			err = writeConfirmOnWindowClose(*databasePath, *request.Enabled)
			if err == nil {
				result = map[string]bool{"updated": true}
			}
		}
	case "settings-set-sidebar-pinned":
		var request struct {
			Pinned *bool `json:"pinned"`
		}
		err = decodeInput(&request)
		if err == nil && request.Pinned == nil {
			err = errors.New("sidebar pin setting is invalid")
		}
		if err == nil && request.Pinned != nil {
			err = writeSidebarPinned(*databasePath, *request.Pinned)
			if err == nil {
				result = map[string]bool{"updated": true}
			}
		}
	case "settings-set-sidebar-width":
		var request struct {
			Width *int `json:"width"`
		}
		err = decodeInput(&request)
		if err == nil && request.Width == nil {
			err = errors.New("sidebar width is invalid")
		}
		if err == nil && request.Width != nil {
			err = writeSidebarWidth(*databasePath, *request.Width)
			if err == nil {
				result = map[string]any{"updated": true, "sidebarWidth": clampSidebarWidth(*request.Width)}
			}
		}
	case "settings-set-connection-tree-expansion":
		var request connectionTreeExpansionState
		err = decodeInputLimit(input, &request, authMaxSettingsBytes)
		if err == nil && request.FolderIDs == nil {
			err = errors.New("connection tree expansion setting is invalid")
		}
		if err == nil {
			err = writeConnectionTreeExpansion(*databasePath, request)
			if err == nil {
				result = map[string]bool{"updated": true}
			}
		}
	case "settings-set-update-preferences":
		var request struct {
			AutoCheckForUpdates  *bool           `json:"autoCheckForUpdates"`
			SkippedUpdateVersion json.RawMessage `json:"skippedUpdateVersion"`
		}
		err = decodeInput(&request)
		if err == nil {
			values := map[string]any{}
			if request.AutoCheckForUpdates != nil {
				values[autoCheckForUpdatesKey] = *request.AutoCheckForUpdates
			}
			if len(request.SkippedUpdateVersion) > 0 {
				var skipped *string
				if string(request.SkippedUpdateVersion) != "null" {
					var value string
					if json.Unmarshal(request.SkippedUpdateVersion, &value) != nil {
						err = errors.New("update preferences are invalid")
					} else {
						skipped = &value
					}
				}
				if err == nil {
					values[skippedUpdateVersionKey] = skipped
				}
			}
			if err == nil {
				err = writeSettingsValues(*databasePath, values)
			}
			if err == nil {
				result = map[string]bool{"updated": true}
			}
		}
	case "update-check":
		var request updateCheckRequest
		err = decodeInput(&request)
		if err == nil {
			result, err = checkForUpdate(*databasePath, request)
		}
	case "logs-info":
		result, err = logsInfo(*databasePath)
	case "settings-set-log-retention":
		var request struct {
			Days int `json:"days"`
		}
		err = decodeInput(&request)
		if err == nil {
			var days int
			days, err = writeLogRetentionDays(*databasePath, request.Days)
			if err == nil {
				result = map[string]any{"updated": true, "logRetentionDays": days}
				appLog.refreshSettings()
				logInfo("log retention changed (days=%d)", days)
			}
		}
	case "settings-set-log-level":
		var request struct {
			Level string `json:"level"`
		}
		err = decodeInput(&request)
		if err == nil {
			var level string
			level, err = writeLogLevel(*databasePath, request.Level)
			if err == nil {
				result = map[string]any{"updated": true, "logLevel": level}
				appLog.refreshSettings()
				logInfo("log level changed (level=%s)", level)
			}
		}
	case "open-log-file":
		err = openCurrentDayLogFile(*databasePath)
		if err == nil {
			result = map[string]bool{"opened": true}
		}
	case "open-logs-folder":
		err = openLogsDirectory(*databasePath)
		if err == nil {
			result = map[string]bool{"opened": true}
		}
	case "bitwarden-onboarding-read":
		var request struct {
			AppVersion string `json:"appVersion"`
		}
		err = decodeInput(&request)
		if err == nil {
			result, err = readBitwardenOnboardingNotice(*databasePath, request.AppVersion)
		}
	case "bitwarden-onboarding-dismiss":
		err = dismissBitwardenOnboardingNotice(*databasePath)
		if err == nil {
			result = map[string]bool{"updated": true}
		}
	case "extension-read":
		result, err = readBitwardenExtensionState(*databasePath)
	case "extension-set-enabled":
		var request struct {
			Enabled bool `json:"enabled"`
		}
		err = decodeInput(&request)
		if err == nil {
			result, err = setBitwardenExtensionEnabled(*databasePath, request.Enabled)
		}
	case "extension-install":
		result, err = installBitwardenExtensionLatest(*databasePath)
	case "extension-ensure-installed":
		result, err = ensureBitwardenExtensionInstalled(*databasePath)
	case "extension-import-zip":
		var request struct {
			Path string `json:"path"`
		}
		err = decodeInput(&request)
		if err == nil {
			result, err = importBitwardenExtensionZip(*databasePath, request.Path)
		}
	case "extension-import-folder":
		var request struct {
			Path string `json:"path"`
		}
		err = decodeInput(&request)
		if err == nil {
			result, err = importBitwardenExtensionFolder(*databasePath, request.Path)
		}
	case "extension-update-if-stale":
		result, err = updateBitwardenExtensionIfStale(*databasePath)
	case "auth-hello-status":
		result = checkWindowsHello()
	case "auth-hello-verify":
		var request authHelloVerifyRequest
		err = decodeInput(&request)
		if err == nil {
			result = verifyWindowsHello(request)
		}
	case "auth-system-idle":
		result = map[string]int64{"seconds": systemIdleSeconds()}
	case "ssh-trust-host-key":
		var request sshHostKeyTrustRequest
		err = decodeInput(&request)
		if err == nil {
			err = trustSSHFingerprint(*databasePath, request)
			if err == nil {
				result = map[string]bool{"updated": true}
			}
		}
	case "serve":
		logInfo("VNC service started")
		if err := serveBackendIO(*databasePath, input, output, *electronUserDataPath); err != nil {
			return fail("native backend service", err)
		}
		logInfo("VNC service stopped")
		return 0
	case "rdp":
		err = runRdpController(*databasePath, *rdpHost, *freerdpPath)
	default:
		err = fmt.Errorf("unsupported operation %q", *operation)
		return fail("unsupported backend operation", err)
	}

	if err != nil {
		if *operation == "mcp-status" {
			appLog = newAppLogger(*databasePath, errorOutput)
			defer appLog.close()
		}
		return fail("service operation "+*operation, err)
	}

	if err := json.NewEncoder(output).Encode(result); err != nil {
		logOperationFailure("write response for "+*operation, err)
		writeErrorTo(errorOutput, "Wormhole could not complete the request")
		return 1
	}
	logDebug("service operation %s completed", *operation)
	return 0
}

func decodeOptionalInputReader(reader io.Reader, target any) error {
	contents, err := io.ReadAll(io.LimitReader(reader, backendMaxRequestBytes+1))
	if err != nil || len(contents) > backendMaxRequestBytes {
		return errors.New("Wormhole request was invalid")
	}
	if len(bytes.TrimSpace(contents)) == 0 {
		return nil
	}
	if err := json.Unmarshal(contents, target); err != nil {
		return errors.New("Wormhole request was invalid")
	}
	return nil
}

func decodeInputReader(reader io.Reader, target any) error {
	return decodeInputLimit(reader, target, backendMaxRequestBytes)
}

func decodeInputLimit(reader io.Reader, target any, limit int64) error {
	contents, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil || len(contents) > int(limit) {
		return errors.New("Wormhole request was invalid")
	}
	if err := json.Unmarshal(contents, target); err != nil {
		return errors.New("Wormhole request was invalid")
	}
	return nil
}

// rdpOutputMu is deliberately process-wide. The RDP controller writes events from the
// FreeRDP wait goroutine and from the Windows helper's event reader while the command loop may
// also be writing acknowledgements. Interleaved JSON lines would make the IPC stream
// unrecoverable for the Electron main process.
var rdpOutputMu sync.Mutex

func writeError(message string) {
	writeErrorTo(os.Stderr, message)
}

func writeErrorTo(writer io.Writer, message string) {
	// Backend errors are intentionally generic at the process boundary. In particular, never
	// include a credential value or a helper's raw output in stderr.
	_, _ = fmt.Fprintln(writer, message)
}

func openDatabase(databasePath string, readOnly bool) (*sql.DB, error) {
	if err := requireLegacyWorkspace(databasePath); err != nil {
		return nil, err
	}
	if readOnly {
		if _, err := os.Stat(databasePath); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, nil
			}
			return nil, fmt.Errorf("cannot inspect the Wormhole database: %w", err)
		}
	} else if err := os.MkdirAll(filepath.Dir(databasePath), 0o700); err != nil {
		return nil, fmt.Errorf("cannot create the Wormhole data directory: %w", err)
	}

	database, err := sql.Open("sqlite", databasePath)
	if err != nil {
		return nil, fmt.Errorf("cannot open the Wormhole database: %w", err)
	}
	database.SetMaxOpenConns(1)
	database.SetMaxIdleConns(1)
	if _, err := database.Exec("PRAGMA busy_timeout = 5000;"); err != nil {
		database.Close()
		return nil, fmt.Errorf("cannot configure the Wormhole database: %w", err)
	}
	if readOnly {
		if _, err := database.Exec("PRAGMA query_only = ON;"); err != nil {
			database.Close()
			return nil, fmt.Errorf("cannot configure read-only database access: %w", err)
		}
	}
	return database, nil
}

func ensureMigrationSchema(database *sql.DB) error {
	_, err := database.Exec(`
CREATE TABLE IF NOT EXISTS CredentialSecrets (
    Id        TEXT PRIMARY KEY NOT NULL,
    Secret    TEXT NOT NULL,
    Encoding  TEXT NOT NULL,
    UpdatedAt TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ElectronMigrations (
    Id            TEXT PRIMARY KEY NOT NULL,
    AppliedAt     TEXT NOT NULL,
    Status        TEXT NOT NULL,
    MigratedCount INTEGER NOT NULL DEFAULT 0,
    MissingCount  INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS TunnelConfigs (
    Id         TEXT PRIMARY KEY NOT NULL,
    Name       TEXT NOT NULL,
    Kind       INTEGER NOT NULL,
    CreatedAt  TEXT NOT NULL,
    UpdatedAt  TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS UX_TunnelConfigs_Name ON TunnelConfigs(Name);`)
	if err != nil {
		return fmt.Errorf("cannot create migration tables: %w", err)
	}
	nodesExist, err := tableExists(database, "Nodes")
	if err != nil {
		return err
	}
	if !nodesExist {
		return nil
	}
	columns, err := tableColumns(database, "Nodes")
	if err != nil {
		return err
	}
	for _, column := range []struct{ name, statement string }{
		{"TunnelEnabled", "ALTER TABLE Nodes ADD COLUMN TunnelEnabled INTEGER NULL;"},
		{"TunnelConfigId", "ALTER TABLE Nodes ADD COLUMN TunnelConfigId TEXT NULL;"},
	} {
		if _, exists := columns[column.name]; exists {
			continue
		}
		if _, err := database.Exec(column.statement); err != nil {
			refreshed, inspectErr := tableColumns(database, "Nodes")
			if inspectErr != nil {
				return inspectErr
			}
			if _, concurrentlyAdded := refreshed[column.name]; !concurrentlyAdded {
				return fmt.Errorf("cannot add VPN tunnel support: %w", err)
			}
		}
	}
	if _, err := database.Exec("CREATE INDEX IF NOT EXISTS IX_Nodes_TunnelConfigId ON Nodes(TunnelConfigId) WHERE TunnelConfigId IS NOT NULL;"); err != nil {
		return fmt.Errorf("cannot index VPN tunnel assignments: %w", err)
	}
	// Keep the legacy .NET runner interoperable while Go takes ownership of Electron migrations.
	// Without this marker, a later WinUI launch would replay 0003 and fail on duplicate columns.
	if _, err := database.Exec(`
CREATE TABLE IF NOT EXISTS __migration_history (
    Id TEXT PRIMARY KEY NOT NULL,
    AppliedAtUtc TEXT NOT NULL
);
INSERT OR IGNORE INTO __migration_history (Id, AppliedAtUtc) VALUES (?, ?);`,
		tunnelConfigMigrationID, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		return fmt.Errorf("cannot record the VPN tunnel migration: %w", err)
	}
	return nil
}

func migrateCredentials(databasePath, readerPath string) (migrationResult, error) {
	return migrateCredentialsWithReader(databasePath, readerPath, readWindowsCredentials)
}

func loadStartupSnapshot(
	databasePath string,
	readerPath string,
	legacyTheme *string,
) (startupSnapshot, error) {
	settingsMigration, settingsMigrationErr := persistLegacySettingsMigration(databasePath)
	if settingsMigrationErr != nil {
		// Every settings reader applies the compatibility transform in memory. Persisting the
		// upgraded document remains best-effort and must not make the application unusable.
		logWarn("legacy settings migration could not be persisted (cause=%s)", diagnosticCause(settingsMigrationErr))
	} else if settingsMigration.Updated {
		logInfo("legacy settings migrated to the current schema")
	}

	migration, migrationErr := migrateCredentials(databasePath, readerPath)
	if migrationErr != nil {
		// Credential migration is retryable and has never been allowed to make the application
		// unusable. Keep the bootstrap useful while recording the failure in the native log.
		logOperationFailure("startup credential migration", migrationErr)
	}

	themeMigration, err := migrateLegacyElectronTheme(databasePath, legacyTheme)
	if err != nil {
		return startupSnapshot{}, err
	}
	auth, err := authState(databasePath)
	if err != nil {
		return startupSnapshot{}, err
	}
	settings, err := loadAppSettingsSnapshot(databasePath)
	if err != nil {
		return startupSnapshot{}, err
	}
	result := startupSnapshot{
		Auth:            auth,
		Settings:        settings,
		ThemeMigration:  themeMigration,
		Migration:       migration,
		MigrationFailed: migrationErr != nil,
	}
	if auth.Configured {
		return result, nil
	}
	workspace, err := loadWorkspace(databasePath)
	if err != nil {
		return startupSnapshot{}, err
	}
	result.Workspace = &workspace
	return result, nil
}

func unlockStartup(databasePath string, request authVerifyRequest) (startupUnlockSnapshot, error) {
	verification, err := authVerify(databasePath, request)
	if err != nil {
		return startupUnlockSnapshot{}, err
	}
	result := startupUnlockSnapshot{
		Succeeded: verification.Succeeded,
		Message:   verification.Message,
	}
	if !verification.Succeeded {
		return result, nil
	}
	workspace, err := loadWorkspace(databasePath)
	if err != nil {
		return startupUnlockSnapshot{}, err
	}
	result.Workspace = &workspace
	return result, nil
}

func loadAppSettingsSnapshot(databasePath string) (appSettingsSnapshot, error) {
	settings, err := readAppSettings(databasePath)
	if err != nil {
		return appSettingsSnapshot{}, err
	}
	return appSettingsSnapshot{
		SshTerminalTheme:          settings.SshTerminalTheme,
		Theme:                     settings.Theme,
		PromptBeforeTunnelConnect: settings.PromptBeforeTunnelConnect,
		AutoCopyOnSelect:          settings.AutoCopyOnSelect,
		ConfirmOnTabClose:         settings.ConfirmOnTabClose,
		ConfirmOnWindowClose:      settings.ConfirmOnWindowClose,
		SidebarWidth:              settings.SidebarWidth,
		SidebarPinned:             settings.SidebarPinned,
		ConnectionTreeExpansion:   settings.ConnectionTreeExpansion,
		AutoCheckForUpdates:       settings.AutoCheckForUpdates,
		LastUpdateCheck:           settings.LastUpdateCheck,
		SkippedUpdateVersion:      settings.SkippedUpdateVersion,
	}, nil
}

func migrateCredentialsWithReader(
	databasePath string,
	readerPath string,
	reader func(string) ([]credentialReaderEntry, error),
) (migrationResult, error) {
	if !isWindowsRuntime() {
		return migrationResult{Status: "skipped-non-windows"}, nil
	}

	database, err := openDatabase(databasePath, false)
	if err != nil {
		return migrationResult{}, err
	}
	defer database.Close()

	// The completed markers are the overwhelmingly common launch path. Checking them first
	// avoids replaying CREATE/ALTER/INDEX statements and schema introspection on every startup.
	// Older databases without both markers still take the full idempotent migration path.
	completed, err := startupMigrationsAlreadyApplied(database)
	if err != nil {
		return migrationResult{}, err
	}
	if completed {
		return migrationResult{Status: "already-completed"}, nil
	}

	if err := ensureMigrationSchema(database); err != nil {
		return migrationResult{}, err
	}
	completed, err = hasCompletedMigration(database)
	if err != nil {
		return migrationResult{}, err
	}
	if completed {
		return migrationResult{Status: "already-completed"}, nil
	}

	candidateIDs, err := readCandidateIDs(database)
	if err != nil {
		return migrationResult{}, err
	}
	if strings.TrimSpace(readerPath) == "" {
		return migrationResult{}, errors.New("Credential Manager reader is missing")
	}
	entries, err := reader(readerPath)
	if err != nil {
		return migrationResult{}, err
	}
	passwords := credentialPasswords(entries)

	secrets := make([]secretToStore, 0, len(candidateIDs))
	missing := 0
	for _, id := range candidateIDs {
		password, found := passwords[normalizeID(id)]
		if !found {
			missing++
			continue
		}
		secrets = append(secrets, secretToStore{ID: normalizeID(id), Value: password})
	}

	if _, err := database.Exec("BEGIN IMMEDIATE;"); err != nil {
		return migrationResult{}, fmt.Errorf("cannot lock the Wormhole database for migration: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = database.Exec("ROLLBACK;")
		}
	}()

	completed, err = hasCompletedMigration(database)
	if err != nil {
		return migrationResult{}, err
	}
	if completed {
		if _, err := database.Exec("ROLLBACK;"); err != nil {
			return migrationResult{}, fmt.Errorf("cannot release migration lock: %w", err)
		}
		committed = true
		return migrationResult{Status: "already-completed"}, nil
	}

	timestamp := time.Now().UTC().Format(time.RFC3339Nano)
	for _, secret := range secrets {
		protected, err := protectSecret(secret.Value)
		if err != nil {
			return migrationResult{}, fmt.Errorf("cannot protect a migrated credential: %w", err)
		}
		if _, err := database.Exec(`
INSERT INTO CredentialSecrets (Id, Secret, Encoding, UpdatedAt)
VALUES (?, ?, ?, ?)
ON CONFLICT(Id) DO NOTHING;`, secret.ID, protected, protectedSecretEncoding, timestamp); err != nil {
			return migrationResult{}, fmt.Errorf("cannot store migrated credentials: %w", err)
		}
	}

	if _, err := database.Exec(`
INSERT INTO ElectronMigrations (Id, AppliedAt, Status, MigratedCount, MissingCount)
VALUES (?, ?, 'completed', ?, ?)
ON CONFLICT(Id) DO UPDATE SET
    AppliedAt = excluded.AppliedAt,
    Status = excluded.Status,
    MigratedCount = excluded.MigratedCount,
    MissingCount = excluded.MissingCount;`, windowsCredentialMigrationID, timestamp, len(secrets), missing); err != nil {
		return migrationResult{}, fmt.Errorf("cannot record credential migration: %w", err)
	}

	if _, err := database.Exec("COMMIT;"); err != nil {
		return migrationResult{}, fmt.Errorf("cannot commit credential migration: %w", err)
	}
	committed = true
	return migrationResult{Status: "completed", Migrated: len(secrets), Missing: missing}, nil
}

func startupMigrationsAlreadyApplied(database *sql.DB) (bool, error) {
	for _, table := range []string{"ElectronMigrations", "__migration_history"} {
		exists, err := tableExists(database, table)
		if err != nil {
			return false, err
		}
		if !exists {
			return false, nil
		}
	}
	credentialMigrationComplete, err := hasCompletedMigration(database)
	if err != nil || !credentialMigrationComplete {
		return false, err
	}
	var schemaMigrationPresent int
	err = database.QueryRow(
		`SELECT 1 FROM __migration_history WHERE Id = ? LIMIT 1;`,
		tunnelConfigMigrationID,
	).Scan(&schemaMigrationPresent)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("cannot read the VPN tunnel migration status: %w", err)
	}
	return schemaMigrationPresent == 1, nil
}

type secretToStore struct {
	ID    string
	Value string
}

func hasCompletedMigration(database *sql.DB) (bool, error) {
	var present int
	err := database.QueryRow(`SELECT 1 FROM ElectronMigrations WHERE Id = ? AND Status = 'completed' LIMIT 1;`, windowsCredentialMigrationID).Scan(&present)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("cannot read migration status: %w", err)
	}
	return present == 1, nil
}

func readCandidateIDs(database *sql.DB) ([]string, error) {
	ids := map[string]struct{}{}
	if exists, err := tableExists(database, "CredentialProfiles"); err != nil {
		return nil, err
	} else if exists {
		columns, err := tableColumns(database, "CredentialProfiles")
		if err != nil {
			return nil, err
		}
		query := "SELECT Id FROM CredentialProfiles;"
		if _, ok := columns["SecretProvider"]; ok {
			query = "SELECT Id FROM CredentialProfiles WHERE SecretProvider IS NULL OR SecretProvider = 0;"
		}
		rows, err := database.Query(query)
		if err != nil {
			return nil, fmt.Errorf("cannot read credential profiles: %w", err)
		}
		if err := addIDRows(ids, rows); err != nil {
			return nil, err
		}
	}

	if exists, err := tableExists(database, "Nodes"); err != nil {
		return nil, err
	} else if exists {
		columns, err := tableColumns(database, "Nodes")
		if err != nil {
			return nil, err
		}
		if _, ok := columns["UseInlinePassword"]; ok {
			rows, err := database.Query("SELECT Id FROM Nodes WHERE UseInlinePassword = 1;")
			if err != nil {
				return nil, fmt.Errorf("cannot read inline-password connections: %w", err)
			}
			if err := addIDRows(ids, rows); err != nil {
				return nil, err
			}
		}
	}

	ids[normalizeID(mcpTokenCredentialID)] = struct{}{}
	result := make([]string, 0, len(ids))
	for id := range ids {
		result = append(result, id)
	}
	sort.Strings(result)
	return result, nil
}

func addIDRows(ids map[string]struct{}, rows *sql.Rows) error {
	defer rows.Close()
	for rows.Next() {
		var id sql.NullString
		if err := rows.Scan(&id); err != nil {
			return fmt.Errorf("cannot read a credential ID: %w", err)
		}
		if id.Valid && strings.TrimSpace(id.String) != "" {
			ids[normalizeID(id.String)] = struct{}{}
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("cannot enumerate credential IDs: %w", err)
	}
	return nil
}

func tableExists(database sqlMetadataReader, tableName string) (bool, error) {
	var present int
	err := database.QueryRow("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ? LIMIT 1;", tableName).Scan(&present)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("cannot inspect the database schema: %w", err)
	}
	return present == 1, nil
}

func tableColumns(database sqlMetadataReader, tableName string) (map[string]struct{}, error) {
	rows, err := database.Query("PRAGMA table_info(" + tableName + ");")
	if err != nil {
		return nil, fmt.Errorf("cannot inspect the %s schema: %w", tableName, err)
	}
	defer rows.Close()
	columns := map[string]struct{}{}
	for rows.Next() {
		var cid int64
		var name string
		var columnType sql.NullString
		var notNull, primaryKey int64
		var defaultValue any
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			return nil, fmt.Errorf("cannot read the %s schema: %w", tableName, err)
		}
		columns[name] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("cannot enumerate the %s schema: %w", tableName, err)
	}
	return columns, nil
}

func readWindowsCredentials(executablePath string) ([]credentialReaderEntry, error) {
	ctx, cancel := context.WithTimeout(context.Background(), credentialReaderTimeout)
	defer cancel()
	command := exec.CommandContext(ctx, executablePath)
	command.Env = append(command.Environ(), "WORMHOLE_SUPERVISED_CREDENTIAL_READER=1")
	command.Stderr = io.Discard
	output := &limitedOutput{limit: credentialReaderMaxOutput}
	command.Stdout = output
	start, err := command.StdinPipe()
	if err != nil {
		return nil, errors.New("Credential Manager reader failed")
	}
	err = startOwnedHelper(command)
	if err == nil {
		// Release the reader only after Windows owns it. Older readers ignore
		// stdin and may have already exited successfully.
		_, _ = start.Write([]byte{'\n'})
		_ = start.Close()
		err = command.Wait()
	}
	if output.exceeded {
		return nil, errors.New("Credential Manager reader returned too much data")
	}
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, errors.New("Credential Manager reader timed out")
		}
		return nil, errors.New("Credential Manager reader failed")
	}

	var entries []credentialReaderEntry
	if err := json.Unmarshal(output.Bytes(), &entries); err != nil {
		return nil, errors.New("Credential Manager reader returned invalid data")
	}
	if entries == nil {
		return nil, errors.New("Credential Manager reader returned invalid data")
	}
	for _, entry := range entries {
		if !validCredentialReaderEntry(entry) {
			return nil, errors.New("Credential Manager reader returned an invalid credential entry")
		}
	}
	return entries, nil
}

func validCredentialReaderEntry(entry credentialReaderEntry) bool {
	if entry.Target == "" || len([]rune(entry.Target)) > maxCredentialTargetLength {
		return false
	}
	if entry.Account == "" || len([]rune(entry.Account)) > maxCredentialAccountLength {
		return false
	}
	return len(utf16.Encode([]rune(entry.Password))) <= maxCredentialPasswordUnits
}

func credentialPasswords(entries []credentialReaderEntry) map[string]string {
	passwords := make(map[string]string, len(entries))
	for _, entry := range entries {
		account := normalizeID(entry.Account)
		if entry.Target != credentialTarget(account) {
			continue
		}
		passwords[account] = entry.Password
	}
	return passwords
}

func credentialTarget(id string) string {
	return credentialPrefix + normalizeID(id)
}

func normalizeID(id string) string {
	return strings.ToLower(strings.TrimSpace(id))
}

func loadWorkspace(databasePath string) (workspaceSnapshot, error) {
	database, err := openDatabase(databasePath, true)
	if err != nil {
		return workspaceSnapshot{}, err
	}
	if database == nil {
		return workspaceSnapshot{
			Tree:              []*treeNode{},
			Credentials:       []credentialRecord{},
			CredentialOptions: emptyCredentialOptions(),
			Tunnels:           []tunnelRecord{},
		}, nil
	}
	defer database.Close()

	tree, err := loadTree(database)
	if err != nil {
		return workspaceSnapshot{}, err
	}
	credentials, err := loadCredentials(database, databasePath)
	if err != nil {
		return workspaceSnapshot{}, err
	}
	credentialOptions := emptyCredentialOptions()
	for _, protocol := range []string{"ssh", "rdp", "vnc", "smb"} {
		credentialOptions[protocol], err = loadCredentialsForProtocolFromDatabase(
			database,
			databasePath,
			protocol,
		)
		if err != nil {
			return workspaceSnapshot{}, err
		}
	}
	tunnels, err := loadTunnels(database)
	if err != nil {
		return workspaceSnapshot{}, err
	}
	return workspaceSnapshot{
		Tree:              tree,
		Credentials:       credentials,
		CredentialOptions: credentialOptions,
		Tunnels:           tunnels,
	}, nil
}

func emptyCredentialOptions() map[string][]credentialRecord {
	return map[string][]credentialRecord{
		"ssh": {},
		"rdp": {},
		"vnc": {},
		"smb": {},
	}
}

func loadTree(database *sql.DB) ([]*treeNode, error) {
	exists, err := tableExists(database, "Nodes")
	if err != nil || !exists {
		return []*treeNode{}, err
	}
	columns, err := tableColumns(database, "Nodes")
	if err != nil {
		return nil, err
	}
	portExpression := "NULL"
	if _, ok := columns["Port"]; ok {
		portExpression = "Port"
	}
	sshAutoSudoExpression := "NULL"
	if _, ok := columns["SshAutoSudo"]; ok {
		sshAutoSudoExpression = "SshAutoSudo"
	}
	httpIgnoreCertErrorsExpression := "NULL"
	if _, ok := columns["HttpIgnoreCertErrors"]; ok {
		httpIgnoreCertErrorsExpression = "HttpIgnoreCertErrors"
	}
	httpPathExpression := "NULL"
	if _, ok := columns["HttpPath"]; ok {
		httpPathExpression = "HttpPath"
	}
	tunnelEnabledExpression := "NULL"
	if _, ok := columns["TunnelEnabled"]; ok {
		tunnelEnabledExpression = "TunnelEnabled"
	}
	tunnelConfigIDExpression := "NULL"
	if _, ok := columns["TunnelConfigId"]; ok {
		tunnelConfigIDExpression = "TunnelConfigId"
	}
	credentialModeExpression := "NULL"
	if _, ok := columns["CredentialMode"]; ok {
		credentialModeExpression = "CredentialMode"
	}
	credentialIDExpression := "NULL"
	if _, ok := columns["CredentialId"]; ok {
		credentialIDExpression = "CredentialId"
	}
	usernameExpression := "NULL"
	if _, ok := columns["Username"]; ok {
		usernameExpression = "Username"
	}
	inlinePasswordExpression := "NULL"
	if _, ok := columns["UseInlinePassword"]; ok {
		inlinePasswordExpression = "UseInlinePassword"
	}
	bookmarkOriginExpression := workspaceColumnExpression(columns, "BrowserBookmarkOrigin")
	bookmarksExpression := workspaceColumnExpression(columns, "BrowserBookmarks")
	rows, err := database.Query(`
SELECT Id, ParentId, Name, Kind, SortOrder, Protocol, Host, ` + portExpression + ` AS Port, ` + usernameExpression + ` AS Username, ` + inlinePasswordExpression + ` AS UseInlinePassword, ` + sshAutoSudoExpression + ` AS SshAutoSudo, ` + httpIgnoreCertErrorsExpression + ` AS HttpIgnoreCertErrors, ` + httpPathExpression + ` AS HttpPath, ` + tunnelEnabledExpression + ` AS TunnelEnabled, ` + tunnelConfigIDExpression + ` AS TunnelConfigId, ` + credentialModeExpression + ` AS CredentialMode, ` + credentialIDExpression + ` AS CredentialId
       , ` + bookmarkOriginExpression + `, ` + bookmarksExpression + `
FROM Nodes
ORDER BY SortOrder, Name, Id;`)
	if err != nil {
		return nil, fmt.Errorf("cannot read connections: %w", err)
	}
	defer rows.Close()

	all := make([]*treeNode, 0)
	parents := make([]string, 0)
	byID := map[string]*treeNode{}
	parentByID := map[string]string{}
	protocolByID := map[string]sql.NullInt64{}
	webNodes := map[string]*webNode{}
	for rows.Next() {
		var row nodeRow
		var bookmarkOrigin, bookmarks sql.NullString
		if err := rows.Scan(&row.ID, &row.ParentID, &row.Name, &row.Kind, &row.SortOrder, &row.Protocol, &row.Host, &row.Port, &row.Username, &row.UseInlinePassword, &row.SshAutoSudo, &row.HTTPIgnoreCertErrors, &row.HTTPPath, &row.TunnelEnabled, &row.TunnelConfigID, &row.CredentialMode, &row.CredentialID, &bookmarkOrigin, &bookmarks); err != nil {
			return nil, fmt.Errorf("cannot read a connection: %w", err)
		}
		node := &treeNode{ID: strings.TrimSpace(row.ID), Name: row.Name, Persisted: true}
		if node.BrowserBookmarks, err = decodeBrowserBookmarks(bookmarks); err != nil {
			return nil, err
		}
		if row.SshAutoSudo.Valid {
			value := row.SshAutoSudo.Int64 != 0
			node.SshAutoSudo = &value
		}
		if row.HTTPIgnoreCertErrors.Valid {
			value := row.HTTPIgnoreCertErrors.Int64 != 0
			node.HTTPIgnoreCertErrors = &value
		}
		if row.HTTPPath.Valid {
			if httpPath, err := normalizePersistedWebPath(row.HTTPPath.String); err == nil {
				node.HTTPPath = httpPath
			}
		}
		if row.TunnelEnabled.Valid {
			value := row.TunnelEnabled.Int64 != 0
			node.TunnelEnabled = &value
		}
		node.TunnelConfigID = normalizeTunnelID(nullableString(row.TunnelConfigID))
		if row.CredentialMode.Valid {
			value := int(row.CredentialMode.Int64)
			node.CredentialMode = &value
		}
		node.Username = strings.TrimSpace(nullableString(row.Username))
		node.HasInlineCredential = row.UseInlinePassword.Valid && row.UseInlinePassword.Int64 != 0
		node.CredentialID = normalizeID(nullableString(row.CredentialID))
		if row.Kind == 0 {
			node.Kind = "folder"
		} else {
			node.Kind = "connection"
			node.Protocol = protocolName(row.Protocol)
			if row.Host.Valid {
				node.Host = row.Host.String
			}
			if row.Port.Valid && row.Port.Int64 > 0 && row.Port.Int64 <= 65535 {
				node.Port = int(row.Port.Int64)
			}
		}
		all = append(all, node)
		parents = append(parents, "")
		normalizedID := normalizeID(row.ID)
		byID[normalizedID] = node
		protocolByID[normalizedID] = row.Protocol
		webNodes[normalizedID] = &webNode{
			ID: row.ID, ParentID: row.ParentID, Name: row.Name, Kind: row.Kind, Protocol: row.Protocol,
			Host: row.Host, Port: row.Port, HTTPPath: row.HTTPPath, TunnelEnabled: row.TunnelEnabled,
			TunnelConfigID: row.TunnelConfigID, HTTPIgnoreCertErrors: row.HTTPIgnoreCertErrors, BookmarkOrigin: bookmarkOrigin,
		}
		if row.ParentID.Valid {
			parentID := normalizeID(row.ParentID.String)
			parents[len(parents)-1] = parentID
			parentByID[normalizedID] = parentID
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("cannot enumerate connections: %w", err)
	}
	for _, node := range all {
		if node.Kind != "connection" {
			continue
		}
		currentID := normalizeID(node.ID)
		resolvedProtocol := protocolByID[currentID]
		seen := map[string]struct{}{}
		for !resolvedProtocol.Valid {
			if _, ok := seen[currentID]; ok {
				return nil, errors.New("cannot resolve inherited protocol: node tree contains a cycle")
			}
			seen[currentID] = struct{}{}
			parentID := parentByID[currentID]
			if parentID == "" {
				break
			}
			parentProtocol, ok := protocolByID[parentID]
			if !ok {
				break
			}
			resolvedProtocol = parentProtocol
			currentID = parentID
		}
		node.Protocol = protocolName(resolvedProtocol)
		if node.Protocol == "http" || node.Protocol == "https" {
			target, err := resolveWebTargetFromNodes(webNodes[normalizeID(node.ID)], webNodes)
			node.BrowserBookmark = &browserBookmark{URL: target.URL, TunnelConfigID: target.TunnelConfigID, Unavailable: err != nil}
			// A malformed legacy Host can contain userinfo. Keep it in the database
			// for recovery and expose only a validated destination to the workspace.
			node.Host = target.Host
		}
		if node.Protocol == "rdp" {
			chain, err := loadRdpNodeChain(database, node.ID)
			if err != nil {
				return nil, err
			}
			host, port := workspaceRdpTargetFromChain(chain)
			settings := workspaceRdpSettingsFromChain(chain)
			username, domain, err := resolveNodeRdpIdentity(database, node.ID)
			if err != nil {
				return nil, err
			}
			node.Username = username
			node.Host = host
			node.Port = port
			settings.Domain = domain
			node.RDP = &settings
		}
	}

	serialNodes, err := loadSerialNodes(database)
	if err != nil {
		return nil, err
	}
	for _, node := range all {
		if node.Kind != "connection" || node.Protocol != "serial" {
			continue
		}
		target, err := resolveSerialTargetFromNodes(serialNodes, node.ID)
		if err != nil {
			return nil, err
		}
		node.Host = target.PortName
		node.SerialBaudRate = serialIntPointer(target.BaudRate)
		node.SerialDataBits = serialIntPointer(target.DataBits)
		node.SerialStopBits = serialIntPointer(target.StopBits)
		node.SerialParity = serialIntPointer(target.Parity)
		node.SerialFlowControl = serialIntPointer(target.FlowControl)
	}

	roots := make([]*treeNode, 0, len(all))
	for index, node := range all {
		parentID := parents[index]
		parent := byID[parentID]
		if parent == nil || parent.Kind != "folder" || parent == node {
			roots = append(roots, node)
			continue
		}
		parent.Children = append(parent.Children, node)
	}
	return roots, nil
}

func updateWorkspaceNodeSshSettings(databasePath string, request workspaceNodeSshSettingsRequest) error {
	nodeID := normalizeID(request.NodeID)
	if nodeID == "" || len(nodeID) > 128 {
		return errors.New("workspace node id is invalid")
	}

	database, err := openDatabase(databasePath, false)
	if err != nil {
		return err
	}
	defer database.Close()

	exists, err := tableExists(database, "Nodes")
	if err != nil {
		return err
	}
	if !exists {
		return errors.New("Wormhole database has no connections")
	}
	columns, err := tableColumns(database, "Nodes")
	if err != nil {
		return err
	}
	if _, ok := columns["SshAutoSudo"]; !ok {
		return errors.New("Wormhole database schema is missing the SSH auto-sudo migration")
	}

	var value any
	if request.SshAutoSudo != nil {
		if *request.SshAutoSudo {
			value = int64(1)
		} else {
			value = int64(0)
		}
	}
	result, err := database.Exec(
		"UPDATE Nodes SET SshAutoSudo = ?, UpdatedAt = ? WHERE lower(Id) = ?;",
		value,
		time.Now().UTC().Format(time.RFC3339Nano),
		normalizeID(nodeID),
	)
	if err != nil {
		return fmt.Errorf("could not update SSH auto-sudo setting: %w", err)
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rowsAffected > 0 {
		return nil
	}

	var present int
	err = database.QueryRow(
		"SELECT 1 FROM Nodes WHERE lower(Id) = ? LIMIT 1;",
		normalizeID(nodeID),
	).Scan(&present)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("workspace node was not found")
	}
	return err
}

func updateWorkspaceNodeWebSettings(databasePath string, request workspaceNodeWebSettingsRequest) error {
	nodeID := strings.TrimSpace(request.NodeID)
	if nodeID == "" || len(nodeID) > 128 {
		return errors.New("workspace node id is invalid")
	}
	database, err := openDatabase(databasePath, false)
	if err != nil {
		return err
	}
	defer database.Close()
	exists, err := tableExists(database, "Nodes")
	if err != nil {
		return err
	}
	if !exists {
		return errors.New("Wormhole database has no connections")
	}
	columns, err := tableColumns(database, "Nodes")
	if err != nil {
		return err
	}
	if _, ok := columns["HttpIgnoreCertErrors"]; !ok {
		return errors.New("Wormhole database schema is missing the HTTP certificate migration")
	}
	if request.HTTPIgnoreCertErrors != nil && *request.HTTPIgnoreCertErrors {
		nodes, err := loadWebNodes(database)
		if err != nil {
			return err
		}
		leaf := nodes[normalizeID(nodeID)]
		if leaf == nil || leaf.Kind != 1 {
			return errors.New("workspace connection was not found")
		}
		protocol, err := resolvedProtocolForWebNode(leaf, nodes)
		if err != nil {
			return err
		}
		if !protocol.Valid || protocol.Int64 != 4 {
			return errors.New("certificate errors can only be ignored for an HTTPS connection")
		}
	}

	var value any
	if request.HTTPIgnoreCertErrors != nil {
		if *request.HTTPIgnoreCertErrors {
			value = int64(1)
		} else {
			value = int64(0)
		}
	}
	result, err := database.Exec(
		"UPDATE Nodes SET HttpIgnoreCertErrors = ?, UpdatedAt = ? WHERE lower(Id) = ? AND Kind = 1;",
		value,
		time.Now().UTC().Format(time.RFC3339Nano),
		normalizeID(nodeID),
	)
	if err != nil {
		return fmt.Errorf("could not update HTTP certificate setting: %w", err)
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rowsAffected > 0 {
		return nil
	}
	return errors.New("workspace connection was not found")
}

func updateWorkspaceNodeTunnelSettings(databasePath string, request workspaceNodeTunnelSettingsRequest) error {
	nodeID := strings.TrimSpace(request.NodeID)
	if nodeID == "" || len(nodeID) > 128 {
		return errors.New("workspace node id is invalid")
	}
	configID := normalizeTunnelID(request.TunnelConfigID)
	if request.TunnelConfigID != "" && configID == "" {
		return errors.New("VPN tunnel id is invalid")
	}
	if request.TunnelEnabled == nil || !*request.TunnelEnabled {
		if configID != "" {
			return errors.New("VPN route must inherit or disable tunneling when no tunnel is selected")
		}
	} else if configID == "" {
		return errors.New("VPN route must select a tunnel when tunneling is enabled")
	}
	database, err := openDatabase(databasePath, false)
	if err != nil {
		return err
	}
	defer database.Close()
	if err := ensureMigrationSchema(database); err != nil {
		return err
	}
	columns, err := tableColumns(database, "Nodes")
	if err != nil {
		return err
	}
	if _, ok := columns["TunnelEnabled"]; !ok {
		return errors.New("the Wormhole database schema is missing VPN tunnel support")
	}
	if _, ok := columns["TunnelConfigId"]; !ok {
		return errors.New("the Wormhole database schema is missing VPN tunnel support")
	}
	if configID != "" {
		var found int
		err := database.QueryRow("SELECT 1 FROM TunnelConfigs WHERE lower(Id) = lower(?) LIMIT 1;", configID).Scan(&found)
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("the selected VPN tunnel was not found")
		}
		if err != nil {
			return fmt.Errorf("could not validate VPN tunnel: %w", err)
		}
	}
	var enabled any
	if request.TunnelEnabled != nil {
		if *request.TunnelEnabled {
			enabled = int64(1)
		} else {
			enabled = int64(0)
		}
	}
	var config any
	if configID != "" {
		config = configID
	}
	result, err := database.Exec(
		"UPDATE Nodes SET TunnelEnabled = ?, TunnelConfigId = ?, UpdatedAt = ? WHERE lower(Id) = lower(?);",
		enabled, config, time.Now().UTC().Format(time.RFC3339Nano), nodeID,
	)
	if err != nil {
		return fmt.Errorf("could not update VPN tunnel settings: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return errors.New("workspace node was not found")
	}
	return nil
}

func updateWorkspaceNodeCredentialSettings(
	databasePath string,
	request workspaceNodeCredentialSettingsRequest,
) error {
	nodeID := strings.TrimSpace(request.NodeID)
	if nodeID == "" || len(nodeID) > 128 || request.Mode < 0 || request.Mode > 2 {
		return errors.New("workspace credential setting is invalid")
	}
	credentialID := normalizeID(request.CredentialID)
	if request.Mode == 2 && !validCredentialID(credentialID) {
		return errors.New("selected credential id is invalid")
	}
	if request.Mode != 2 {
		credentialID = ""
	}
	release, err := acquireTunnelReferenceMutationLock(databasePath)
	if err != nil {
		return err
	}
	defer release()
	database, err := openDatabase(databasePath, false)
	if err != nil {
		return err
	}
	defer database.Close()
	columns, err := tableColumns(database, "Nodes")
	if err != nil || len(columns) == 0 {
		if err != nil {
			return err
		}
		return errors.New("Wormhole database has no connections")
	}
	for _, column := range []struct{ name, statement string }{
		{"CredentialMode", "ALTER TABLE Nodes ADD COLUMN CredentialMode INTEGER NULL;"},
		{"CredentialId", "ALTER TABLE Nodes ADD COLUMN CredentialId TEXT NULL;"},
	} {
		if _, ok := columns[column.name]; ok {
			continue
		}
		if _, err := database.Exec(column.statement); err != nil {
			return fmt.Errorf("could not add connection credential support: %w", err)
		}
	}
	var kind int64
	var nodeProtocol sql.NullInt64
	if err := database.QueryRow(
		"SELECT Kind, Protocol FROM Nodes WHERE lower(Id) = ? LIMIT 1;",
		normalizeID(nodeID),
	).Scan(&kind, &nodeProtocol); errors.Is(err, sql.ErrNoRows) {
		return errors.New("workspace node was not found")
	} else if err != nil {
		return fmt.Errorf("could not read workspace node: %w", err)
	}
	var selected credentialBindingMetadata
	if credentialID != "" {
		credential, found, err := credentialMetadataByID(database, credentialID)
		if err != nil {
			return err
		}
		if !found {
			return errors.New("selected credential was not found")
		}
		if kind == workspaceNodeConnection && nodeProtocol.Valid {
			if nodeProtocol.Int64 != credential.protocol {
				return errors.New("selected credential does not match the connection protocol")
			}
			if !workspaceCredentialKindSupportsProtocol(credential.kind, nodeProtocol.Int64) {
				return errors.New("selected credential type is invalid for the connection protocol")
			}
		}
		selected = credential
	}
	secretTableExists, secretTableErr := tableExists(database, "CredentialSecrets")
	if secretTableErr != nil {
		return secretTableErr
	}
	tx, err := database.Begin()
	if err != nil {
		return fmt.Errorf("could not begin connection credential update: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	var secretChange *workspaceInlineSecretChange
	if kind == workspaceNodeConnection && request.Mode == 2 && secretTableExists {
		secretChange, err = prepareWorkspaceInlineSecret(tx, normalizedWorkspaceNode{
			id: nodeID, inlinePasswordAction: "clear",
		}, true)
		if err != nil {
			return err
		}
		defer secretChange.rollback()
	}
	var storedID any
	if credentialID != "" {
		storedID = credentialID
	}
	updatedAt := ""
	if _, ok := columns["UpdatedAt"]; ok {
		updatedAt = ", UpdatedAt = ?"
	}
	args := []any{request.Mode, storedID}
	setClause := "CredentialMode = ?, CredentialId = ?"
	if kind == workspaceNodeConnection && request.Mode == 2 {
		if _, ok := columns["Username"]; ok {
			setClause += ", Username = ?"
			args = append(args, nullableWorkspaceNodeString(selected.username))
		}
		if _, ok := columns["RdpDomain"]; ok {
			setClause += ", RdpDomain = ?"
			args = append(args, nullableWorkspaceNodeString(selected.domain))
		}
		if _, ok := columns["UseInlinePassword"]; ok {
			setClause += ", UseInlinePassword = 0"
		}
	}
	if updatedAt != "" {
		args = append(args, time.Now().UTC().Format(time.RFC3339Nano))
	}
	args = append(args, normalizeID(nodeID))
	result, err := tx.Exec("UPDATE Nodes SET "+setClause+updatedAt+" WHERE lower(Id) = ?;", args...)
	if err != nil {
		return fmt.Errorf("could not update connection credential: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return errors.New("workspace node was not found")
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("could not commit connection credential update: %w", err)
	}
	committed = true
	secretChange.commit()
	return nil
}

func updateWorkspaceNodeInlineCredential(
	databasePath string,
	request workspaceNodeInlineCredentialRequest,
) error {
	nodeID := normalizeID(request.NodeID)
	protocol, ok := workspaceProtocolValue(request.Protocol)
	username := strings.TrimSpace(request.Username)
	domain := strings.TrimSpace(request.Domain)
	if !validCredentialID(nodeID) || !ok || (protocol != 0 && protocol != rdpProtocolValue && protocol != smbProtocolValue) ||
		username == "" || utf8.RuneCountInString(username) > 512 || strings.ContainsAny(username, "\r\n\x00") ||
		utf8.RuneCountInString(domain) > 512 || strings.ContainsAny(domain, "\r\n\x00") ||
		request.Password == "" || utf8.RuneCountInString(request.Password) > 4096 {
		return errors.New("workspace inline credential is invalid")
	}
	release, err := acquireTunnelReferenceMutationLock(databasePath)
	if err != nil {
		return err
	}
	defer release()
	database, err := openDatabase(databasePath, false)
	if err != nil {
		return err
	}
	defer database.Close()
	if err := requireWorkspaceNodeWriteSchema(database); err != nil {
		return err
	}
	var kind int64
	var storedProtocol sql.NullInt64
	if err := database.QueryRow(
		"SELECT Kind, Protocol FROM Nodes WHERE lower(Id) = ? LIMIT 1;", nodeID,
	).Scan(&kind, &storedProtocol); errors.Is(err, sql.ErrNoRows) {
		return errors.New("workspace node was not found")
	} else if err != nil {
		return fmt.Errorf("could not read workspace node: %w", err)
	}
	if kind != workspaceNodeConnection || !storedProtocol.Valid || sshCredentialProtocol(storedProtocol.Int64) != sshCredentialProtocol(protocol) {
		return errors.New("workspace inline credential does not match the connection protocol")
	}
	tx, err := database.Begin()
	if err != nil {
		return fmt.Errorf("could not begin inline credential update: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	secretChange, err := prepareWorkspaceInlineSecret(tx, normalizedWorkspaceNode{
		id: nodeID, inlinePasswordAction: "set", inlinePassword: request.Password,
	}, true)
	if err != nil {
		return err
	}
	defer secretChange.rollback()
	if protocol != rdpProtocolValue {
		domain = ""
	}
	result, err := tx.Exec(`
UPDATE Nodes
SET Username = ?, RdpDomain = ?, UseInlinePassword = 1, CredentialMode = 1,
    CredentialId = NULL, UpdatedAt = ?
WHERE lower(Id) = ?;`, nullableWorkspaceNodeString(username), nullableWorkspaceNodeString(domain),
		time.Now().UTC().Format(time.RFC3339Nano), nodeID)
	if err != nil {
		return fmt.Errorf("could not update inline connection credential: %w", err)
	}
	if affected, rowsErr := result.RowsAffected(); rowsErr != nil {
		return rowsErr
	} else if affected == 0 {
		return errors.New("workspace node was not found")
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("could not commit inline credential update: %w", err)
	}
	committed = true
	secretChange.commit()
	return nil
}

func credentialMetadataByID(queryer credentialMetadataQueryer, credentialID string) (credentialBindingMetadata, bool, error) {
	var credential credentialBindingMetadata
	err := queryer.QueryRow(
		"SELECT COALESCE(Protocol, 0), COALESCE(Kind, 0), COALESCE(Username, ''), COALESCE(Domain, '') FROM CredentialProfiles WHERE lower(Id) = ? LIMIT 1;",
		credentialID,
	).Scan(&credential.protocol, &credential.kind, &credential.username, &credential.domain)
	if err == nil {
		return credential, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) && !strings.Contains(strings.ToLower(err.Error()), "no such table") {
		return credentialBindingMetadata{}, false, fmt.Errorf("could not validate selected credential: %w", err)
	}
	var sshID, rdpID, vncID, username string
	err = queryer.QueryRow(`
SELECT SshCredentialId, RdpCredentialId, VncCredentialId, COALESCE(Username, '')
FROM BitwardenCredentialCache
WHERE lower(SshCredentialId) = ? OR lower(RdpCredentialId) = ? OR lower(VncCredentialId) = ?
LIMIT 1;`, credentialID, credentialID, credentialID).Scan(&sshID, &rdpID, &vncID, &username)
	if errors.Is(err, sql.ErrNoRows) || (err != nil && strings.Contains(strings.ToLower(err.Error()), "no such table")) {
		entries, cacheErr := loadBitwardenCredentialCacheFromQueryer(queryer)
		if cacheErr != nil {
			return credentialBindingMetadata{}, false, cacheErr
		}
		for _, entry := range entries {
			if normalizeID(entry.SmbCredentialID) == credentialID {
				return credentialBindingMetadata{protocol: smbProtocolValue, username: entry.Username}, true, nil
			}
		}
		return credentialBindingMetadata{}, false, nil
	}
	if err != nil {
		return credentialBindingMetadata{}, false, fmt.Errorf("could not validate virtual Bitwarden credential: %w", err)
	}
	switch credentialID {
	case normalizeID(rdpID):
		return credentialBindingMetadata{protocol: 1, username: username}, true, nil
	case normalizeID(vncID):
		return credentialBindingMetadata{protocol: 6, username: username}, true, nil
	default:
		return credentialBindingMetadata{protocol: 0, username: username}, true, nil
	}
}

func loadCredentials(database *sql.DB, databasePath string) ([]credentialRecord, error) {
	credentials, linkedBitwardenItems, err := loadStoredCredentials(database)
	if err != nil {
		return nil, err
	}
	settings, settingsErr := readBitwardenCliSettings(databasePath)
	if settingsErr != nil {
		return nil, settingsErr
	}
	if settings.Enabled {
		entries, cacheErr := loadBitwardenCredentialCache(database)
		if cacheErr != nil {
			return nil, cacheErr
		}
		for _, entry := range entries {
			if _, linked := linkedBitwardenItems[entry.ItemID]; linked {
				continue
			}
			credentials = append(credentials, credentialRecord{
				ID:                 entry.SshCredentialID,
				Name:               entry.Name,
				Protocol:           "ssh",
				Kind:               "password",
				Username:           displayCredentialUsername(entry.Username),
				Provider:           "Bitwarden",
				BitwardenItemID:    entry.ItemID,
				BitwardenItemName:  entry.Name,
				IsVirtualBitwarden: true,
			})
		}
	}
	sort.SliceStable(credentials, func(left, right int) bool {
		if credentials[left].Name != credentials[right].Name {
			return credentials[left].Name < credentials[right].Name
		}
		return credentials[left].ID < credentials[right].ID
	})
	return credentials, nil
}

func loadStoredCredentials(database *sql.DB) ([]credentialRecord, map[string]struct{}, error) {
	exists, err := tableExists(database, "CredentialProfiles")
	if err != nil {
		return nil, nil, err
	}
	credentials := make([]credentialRecord, 0)
	linkedBitwardenItems := make(map[string]struct{})
	if !exists {
		return credentials, linkedBitwardenItems, nil
	}
	columns, err := tableColumns(database, "CredentialProfiles")
	if err != nil {
		return nil, nil, err
	}
	protocolExpression := "0"
	if _, ok := columns["Protocol"]; ok {
		protocolExpression = "COALESCE(Protocol, 0)"
	}
	providerExpression := "0"
	if _, ok := columns["SecretProvider"]; ok {
		providerExpression = "COALESCE(SecretProvider, 0)"
	}
	kindExpression := "0"
	if _, ok := columns["Kind"]; ok {
		kindExpression = "COALESCE(Kind, 0)"
	}
	bitwardenItemIDExpression := "NULL"
	if _, ok := columns["BitwardenItemId"]; ok {
		bitwardenItemIDExpression = "BitwardenItemId"
	}
	bitwardenItemNameExpression := "NULL"
	if _, ok := columns["BitwardenItemName"]; ok {
		bitwardenItemNameExpression = "BitwardenItemName"
	}
	privateKeyFileNameExpression := "NULL"
	if _, ok := columns["PrivateKeyFileName"]; ok {
		privateKeyFileNameExpression = "PrivateKeyFileName"
	}
	certificateExpression, certificateFileNameExpression := "NULL", "NULL"
	if _, ok := columns["SshCertificate"]; ok {
		certificateExpression = "SshCertificate"
	}
	if _, ok := columns["SshCertificateFileName"]; ok {
		certificateFileNameExpression = "SshCertificateFileName"
	}
	rows, err := database.Query(`SELECT Id, Name, Username, Domain, ` + protocolExpression + `, ` + providerExpression + `, ` + kindExpression + `, ` + bitwardenItemIDExpression + `, ` + bitwardenItemNameExpression + `, ` + privateKeyFileNameExpression + `, ` + certificateExpression + `, ` + certificateFileNameExpression + `
FROM CredentialProfiles ORDER BY Name, Id;`)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot read credentials: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var row credentialRow
		var itemID, itemName, privateKeyFileName, certificate, certificateFileName sql.NullString
		if err := rows.Scan(&row.ID, &row.Name, &row.Username, &row.Domain, &row.Protocol, &row.Provider, &row.Kind, &itemID, &itemName, &privateKeyFileName, &certificate, &certificateFileName); err != nil {
			return nil, nil, fmt.Errorf("cannot read a credential: %w", err)
		}
		username := "No username"
		if row.Username.Valid && strings.TrimSpace(row.Username.String) != "" {
			username = row.Username.String
		}
		record := credentialRecord{
			ID:       normalizeID(row.ID),
			Name:     row.Name,
			Protocol: protocolName(sql.NullInt64{Int64: row.Protocol, Valid: true}),
			Kind:     credentialKindName(row.Kind),
			Username: username,
			Domain:   nullableString(row.Domain),
			Provider: providerName(row.Provider),
			CanEdit: (row.Kind == 0 && (row.Provider == 0 || row.Provider == 1) &&
				(row.Protocol == 0 || row.Protocol == 1 || row.Protocol == 6 || row.Protocol == smbProtocolValue)) ||
				(row.Kind == 1 && row.Provider == 0 && row.Protocol == 0),
			CanDelete:          (row.Kind == 0 || row.Kind == 1) && (row.Provider == 0 || row.Provider == 1),
			BitwardenItemID:    strings.TrimSpace(nullableString(itemID)),
			BitwardenItemName:  strings.TrimSpace(nullableString(itemName)),
			PrivateKeyFileName: credentialPrivateKeyDisplayName(nullableString(privateKeyFileName)),
		}
		if row.Kind == 1 && row.Provider == 0 {
			setSSHCertificateMetadata(&record, nullableString(certificate), nullableString(certificateFileName))
		}
		credentials = append(credentials, record)
		if row.Provider == 1 && record.BitwardenItemID != "" {
			linkedBitwardenItems[record.BitwardenItemID] = struct{}{}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("cannot enumerate credentials: %w", err)
	}
	return credentials, linkedBitwardenItems, nil
}

func loadCredentialsForProtocol(databasePath, protocol string) ([]credentialRecord, error) {
	protocol = strings.ToLower(strings.TrimSpace(protocol))
	if protocol != "ssh" && protocol != "rdp" && protocol != "vnc" && protocol != "smb" {
		return nil, errors.New("credential protocol is invalid")
	}
	database, err := openDatabase(databasePath, true)
	if err != nil {
		return nil, err
	}
	if database == nil {
		return []credentialRecord{}, nil
	}
	defer database.Close()
	return loadCredentialsForProtocolFromDatabase(database, databasePath, protocol)
}

func loadCredentialsForProtocolFromDatabase(
	database *sql.DB,
	databasePath string,
	protocol string,
) ([]credentialRecord, error) {
	protocolValue := int64(0)
	switch protocol {
	case "rdp":
		protocolValue = 1
	case "vnc":
		protocolValue = 6
	case "smb":
		protocolValue = smbProtocolValue
	}
	storedCredentials, _, err := loadStoredCredentials(database)
	if err != nil {
		return nil, err
	}
	profiles := make([]credentialRecord, 0)
	linkedItems := make(map[string]struct{})
	for _, credential := range storedCredentials {
		if credential.Protocol != protocol || !credentialKindSupportsProtocol(credential.Kind, protocol) {
			continue
		}
		profiles = append(profiles, credential)
		if credential.Provider == "Bitwarden" && credential.BitwardenItemID != "" {
			linkedItems[credential.BitwardenItemID] = struct{}{}
		}
	}
	settings, err := readBitwardenCliSettings(databasePath)
	if err != nil || !settings.Enabled {
		return profiles, err
	}
	entries, err := loadBitwardenCredentialCache(database)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if _, linked := linkedItems[entry.ItemID]; linked {
			continue
		}
		credentialID := entry.SshCredentialID
		if protocolValue == 1 {
			credentialID = entry.RdpCredentialID
		} else if protocolValue == 6 {
			credentialID = entry.VncCredentialID
		} else if protocolValue == smbProtocolValue {
			credentialID = entry.SmbCredentialID
		}
		profiles = append(profiles, credentialRecord{
			ID:                 credentialID,
			Name:               entry.Name,
			Protocol:           protocol,
			Kind:               "password",
			Username:           displayCredentialUsername(entry.Username),
			Provider:           "Bitwarden",
			BitwardenItemID:    entry.ItemID,
			BitwardenItemName:  entry.Name,
			IsVirtualBitwarden: true,
		})
	}
	sort.SliceStable(profiles, func(left, right int) bool {
		if profiles[left].Name != profiles[right].Name {
			return profiles[left].Name < profiles[right].Name
		}
		return profiles[left].ID < profiles[right].ID
	})
	return profiles, nil
}

func loadTunnelRows(database *sql.DB) ([]tunnelRow, error) {
	exists, err := tableExists(database, "TunnelConfigs")
	if err != nil || !exists {
		return []tunnelRow{}, err
	}
	rows, err := database.Query("SELECT Id, Name, Kind FROM TunnelConfigs ORDER BY Name, Id;")
	if err != nil {
		return nil, fmt.Errorf("cannot read VPN tunnels: %w", err)
	}
	defer rows.Close()
	result := make([]tunnelRow, 0)
	for rows.Next() {
		var row tunnelRow
		if err := rows.Scan(&row.ID, &row.Name, &row.Kind); err != nil {
			return nil, fmt.Errorf("cannot read a VPN tunnel: %w", err)
		}
		// Older .NET-backed databases may store GUIDs with uppercase hex digits. Node
		// routes are normalized when the workspace tree is loaded, so expose tunnel
		// identifiers in the same canonical form or the renderer cannot match a saved
		// route to its combobox option after an edit.
		if normalizedID := normalizeTunnelID(row.ID); normalizedID != "" {
			row.ID = normalizedID
		}
		result = append(result, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("cannot enumerate VPN tunnels: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("cannot close the VPN tunnel reader: %w", err)
	}
	return result, nil
}

func loadTunnels(database *sql.DB) ([]tunnelRecord, error) {
	rows, err := loadTunnelRows(database)
	if err != nil {
		return nil, err
	}
	tunnels := make([]tunnelRecord, 0, len(rows))
	for _, row := range rows {
		tunnels = append(tunnels, tunnelRecord{ID: row.ID, Name: row.Name, Kind: tunnelName(row.Kind)})
	}
	return tunnels, nil
}

func loadTunnelSummaries(databasePath string) ([]tunnelRecord, error) {
	database, err := openDatabase(databasePath, true)
	if err != nil || database == nil {
		return []tunnelRecord{}, err
	}
	defer database.Close()
	rows, err := loadTunnelRows(database)
	if err != nil {
		return nil, err
	}

	tunnels := make([]tunnelRecord, 0, len(rows))
	for _, row := range rows {
		endpoint := ""
		settings, settingsErr := readTunnelSettings(database, databasePath, row.ID)
		if settingsErr == nil {
			endpoint = tunnelEndpointSummaryForDatabase(database, row.Kind, settings)
		}
		clearBytes(settings)
		// Missing or damaged protected settings must not make the tunnel list unusable.
		// The editor will still surface the authoritative read error when this tunnel is opened.
		tunnels = append(tunnels, tunnelRecord{
			ID: row.ID, Name: row.Name, Kind: tunnelName(row.Kind), Endpoint: endpoint,
		})
	}
	return tunnels, nil
}

func nullableString(value sql.NullString) string {
	if !value.Valid {
		return ""
	}
	return value.String
}

func protocolName(value sql.NullInt64) string {
	if !value.Valid {
		return "ssh"
	}
	switch value.Int64 {
	case 1:
		return "rdp"
	case 3:
		return "http"
	case 4:
		return "https"
	case 5:
		return "serial"
	case 6:
		return "vnc"
	case 7:
		return "sftp"
	case smbProtocolValue:
		return "smb"
	default:
		return "ssh"
	}
}

func providerName(value int64) string {
	if value == 1 {
		return "Bitwarden"
	}
	return "Local"
}

func credentialKindName(value int64) string {
	switch value {
	case 0:
		return "password"
	case 1:
		return "sshKey"
	default:
		return "unsupported"
	}
}

func credentialKindSupportsProtocol(kind, protocol string) bool {
	return kind == "password" || (protocol == "ssh" && kind == "sshKey")
}

func tunnelName(value int64) string {
	switch value {
	case 0:
		return "WireGuard"
	case 1:
		return "OpenVPN"
	case 2:
		return "Fortinet"
	case 9:
		return "Fortinet IPsec"
	case 3:
		return "WatchGuard"
	case 4:
		return "Stormshield"
	case 5:
		return "Azure VPN"
	case 6:
		return "Cisco Secure Client"
	case 7:
		return "Forcepoint"
	case 8:
		return "SSH tunnel (jump host)"
	default:
		return "Unknown"
	}
}

func isWindowsRuntime() bool {
	return runtimeGOOS == "windows"
}

// runtimeGOOS is defined in runtime.go so tests can exercise the non-Windows branch without
// mutating the process runtime. The production value is constant for the built executable.
var runtimeGOOS = goos()

var errCredentialReaderOutputTooLarge = errors.New("credential reader output limit exceeded")

type limitedOutput struct {
	bytes.Buffer
	limit    int
	exceeded bool
}

func (output *limitedOutput) Write(chunk []byte) (int, error) {
	remaining := output.limit - output.Len()
	if remaining <= 0 {
		output.exceeded = true
		return 0, errCredentialReaderOutputTooLarge
	}
	if len(chunk) > remaining {
		_, _ = output.Buffer.Write(chunk[:remaining])
		output.exceeded = true
		return remaining, errCredentialReaderOutputTooLarge
	}
	return output.Buffer.Write(chunk)
}
