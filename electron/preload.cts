import { contextBridge, ipcRenderer, webUtils } from 'electron';
import type { SshTerminalTheme } from './terminal-theme-settings.js';
import type { AppTheme } from './theme-settings.js';
import type { MRemoteImportOptions } from './mremote-import-contract.js';
import type { WebBrowserCommand, WebBrowserState } from './web-browser-tabs.js';
import type { FortinetIPsecEditableSecret } from './fortinet-ipsec-secret.js';
import type { TunnelWriteRequest } from './tunnel-test-contract.js';
import type { TreeTooltipRequest } from './tree-tooltip.js';
import type {
  RdpBackendEvent,
  RdpCommandRequest,
  RdpStartRequest,
  RdpSystemClientCapabilityRequest,
  RdpSystemClientOpenRequest,
  RdpSystemClientOpenResult,
} from './rdp-contract.js';

type WormholeUpdateCheckResult = {
  currentVersion: string;
  latestVersion: string;
  isNewerRelease: boolean;
  isUpdateAvailable: boolean;
  checkFailed: boolean;
  releaseTag?: string;
  releaseName?: string;
  releaseUrl?: string;
  releaseNotes?: string;
  installerUrl?: string;
  installerFileName?: string;
  installerSize?: number | null;
  installerSha256?: string;
  lastUpdateCheck?: string;
  updatePolicy?: 'notify' | 'managed';
};

type WorkspaceRdpSettings = {
  domain: string;
  screenSize: string;
  fullScreen: boolean;
  colorDepth: number;
  useAllMonitors: boolean;
  audioMode: number;
  audioCaptureMode: number;
  keyboardHookMode: number;
  redirectClipboard: boolean;
  redirectPrinters: boolean;
  redirectSmartCards: boolean;
  redirectPorts: boolean;
  redirectDevices: boolean;
  redirectDrives: string;
  connectionSpeed: number;
  desktopBackground: boolean;
  fontSmoothing: boolean;
  desktopComposition: boolean;
  windowDrag: boolean;
  menuAnimation: boolean;
  visualStyles: boolean;
  bitmapCaching: boolean;
  autoReconnect: boolean;
  serverAuthentication: number;
  gatewayUsageMethod: number;
  gatewayHostname: string;
  gatewayCredentialId: string;
  gatewayBypassLocal: boolean;
  gatewayUseSameCreds: boolean;
  useExternalClient: boolean;
};

const wormholeBridge = {
  platform: process.platform,
  getPathForFile: (file: File) => webUtils.getPathForFile(file),
  loadStartup: (legacyTheme?: AppTheme) => ipcRenderer.invoke('startup:load', { legacyTheme }),
  unlockStartup: (request: { method: 'pin' | 'password'; secret: string }) =>
    ipcRenderer.invoke('startup:unlock', request),
  markStartupReady: () => ipcRenderer.send('startup:ready'),
  markWorkspaceFailed: () => ipcRenderer.send('workspace:failed'),
  reportRendererFailure: (reason: 'uncaught-error' | 'unhandled-rejection' | 'workspace-mount') =>
    ipcRenderer.send('diagnostics:renderer-failure', reason),
  setTitlebarTheme: (theme: Exclude<AppTheme, 'system'>) =>
    ipcRenderer.send('window:set-titlebar-theme', theme),
  loadWorkspace: () => ipcRenderer.invoke('workspace:load'),
  loadWorkspaceNodeNotes: (request: { nodeId: string }) =>
    ipcRenderer.invoke('workspace:node-notes', request),
  selectMRemoteImport: () => ipcRenderer.invoke('mremote-import:select'),
  analyzeMRemoteImport: (options: MRemoteImportOptions) =>
    ipcRenderer.invoke('mremote-import:analyze', options),
  cancelMRemoteImportAnalysis: () => ipcRenderer.send('mremote-import:cancel-analysis'),
  commitMRemoteImport: (options: MRemoteImportOptions) =>
    ipcRenderer.invoke('mremote-import:commit', options),
  cancelMRemoteImportCommit: () => ipcRenderer.invoke('mremote-import:cancel-commit'),
  clearMRemoteImport: () => ipcRenderer.send('mremote-import:clear'),
  moveWorkspaceNodes: (request: {
    nodeIds: string[];
    targetId: string;
    placement: 'inside' | 'before' | 'after';
  }) => ipcRenderer.invoke('workspace:move-nodes', request),
  duplicateWorkspaceNode: (request: { nodeId: string }) =>
    ipcRenderer.invoke('workspace:duplicate-node', request),
  deleteWorkspaceNode: (request: { nodeId: string }) =>
    ipcRenderer.invoke('workspace:delete-node', request),
  deleteWorkspaceNodes: (request: { nodeIds: string[] }) =>
    ipcRenderer.invoke('workspace:delete-nodes', request),
  showWorkspaceCredentials: (request: { nodeId: string }) =>
    ipcRenderer.invoke('workspace:show-credentials', request),
  exportBackup: (password: string) => ipcRenderer.invoke('backup:export', { password }),
  cancelBackupExport: () => ipcRenderer.invoke('backup:cancel-export'),
  selectBackupForImport: () => ipcRenderer.invoke('backup:select-import'),
  clearBackupImportSelection: () => ipcRenderer.send('backup:clear-import'),
  importBackup: (password: string) => ipcRenderer.invoke('backup:import', { password }),
  cancelBackupImport: () => ipcRenderer.invoke('backup:cancel-import'),
  createWorkspaceNode: (request: {
    parentId: string;
    name: string;
    notes?: string;
    kind: 'folder' | 'connection';
    protocol: '' | 'ssh' | 'sftp' | 'smb' | 'rdp' | 'http' | 'https' | 'vnc' | 'serial';
    host: string;
    port: number;
    username: string;
    inlinePasswordAction: 'preserve' | 'set' | 'clear';
    inlinePassword: string;
    sshAutoSudo: boolean | null;
    httpIgnoreCertErrors: boolean | null;
    tunnelEnabled: boolean | null;
    tunnelConfigId: string;
    credentialMode: 0 | 1 | 2;
    credentialId: string;
    serialBaudRate: number;
    serialDataBits: number;
    serialStopBits: number;
    serialParity: number;
    serialFlowControl: number;
    rdp?: WorkspaceRdpSettings;
  }) => ipcRenderer.invoke('workspace:create-node', request),
  updateWorkspaceNode: (request: {
    id: string;
    parentId: string;
    name: string;
    notes?: string;
    kind: 'folder' | 'connection';
    protocol: '' | 'ssh' | 'sftp' | 'smb' | 'rdp' | 'http' | 'https' | 'vnc' | 'serial';
    host: string;
    port: number;
    username: string;
    inlinePasswordAction: 'preserve' | 'set' | 'clear';
    inlinePassword: string;
    sshAutoSudo: boolean | null;
    httpIgnoreCertErrors: boolean | null;
    tunnelEnabled: boolean | null;
    tunnelConfigId: string;
    credentialMode: 0 | 1 | 2;
    credentialId: string;
    serialBaudRate: number;
    serialDataBits: number;
    serialStopBits: number;
    serialParity: number;
    serialFlowControl: number;
    rdp?: WorkspaceRdpSettings;
  }) => ipcRenderer.invoke('workspace:update-node', request),
  rdpExternalClientRequirement: (request: {
    username: string;
    domain: string;
    credentialId?: string;
    inheritedFromNodeId?: string;
  }) => ipcRenderer.invoke('rdp:external-client-requirement', request),
  createCredential: (request: {
    name: string;
    protocol: 'ssh' | 'rdp' | 'vnc' | 'smb';
    kind: 'password' | 'sshKey';
    username: string;
    domain: string;
    password: string;
    passphrase: string;
    clearPassphrase: boolean;
    privateKeySelectionId?: string;
    certificateSelectionId?: string;
    clearCertificate?: boolean;
    provider: 'Local';
  }) => ipcRenderer.invoke('workspace:create-credential', request),
  updateCredential: (request: {
    id: string;
    name: string;
    protocol: 'ssh' | 'rdp' | 'vnc' | 'smb';
    kind: 'password' | 'sshKey';
    username: string;
    domain: string;
    password: string;
    passphrase: string;
    clearPassphrase: boolean;
    privateKeySelectionId?: string;
    certificateSelectionId?: string;
    clearCertificate?: boolean;
    provider: 'Local' | 'Bitwarden';
    bitwardenItemId?: string;
    bitwardenItemName?: string;
    bitwardenFieldPath?: string;
  }) => ipcRenderer.invoke('workspace:update-credential', request),
  selectSshPrivateKey: () => ipcRenderer.invoke('credential:select-ssh-private-key'),
  selectSshCertificate: () => ipcRenderer.invoke('credential:select-ssh-certificate'),
  discardSshCertificateSelection: (request: { selectionId: string }) =>
    ipcRenderer.invoke('credential:discard-ssh-certificate', request),
  discardSshPrivateKeySelection: (request: { selectionId: string }) =>
    ipcRenderer.invoke('credential:discard-ssh-private-key', request),
  deleteCredential: (request: { id: string }) =>
    ipcRenderer.invoke('workspace:delete-credential', request),
  updateWorkspaceNodeSshSettings: (request: { nodeId: string; sshAutoSudo: boolean | null }) =>
    ipcRenderer.invoke('workspace:update-node-ssh-settings', request),
  listCredentialsForProtocol: (protocol: 'ssh' | 'rdp' | 'vnc' | 'smb') =>
    ipcRenderer.invoke('workspace:credentials-for-protocol', protocol),
  updateWorkspaceNodeCredential: (request: {
    nodeId: string;
    mode: 0 | 1 | 2;
    credentialId: string;
  }) => ipcRenderer.invoke('workspace:update-node-credential', request),
  updateWorkspaceNodeInlineCredential: (request: {
    nodeId: string;
    protocol: 'ssh' | 'rdp' | 'smb';
    username: string;
    domain: string;
    password: string;
  }) => ipcRenderer.invoke('workspace:update-node-inline-credential', request),
  updateWorkspaceNodeWebSettings: (request: {
    nodeId: string;
    httpIgnoreCertErrors: boolean | null;
  }) => ipcRenderer.invoke('workspace:update-node-web-settings', request),
  openWebSession: (request: {
    sessionId: string;
    attempt: number;
    blank?: true;
    nodeId?: string;
    address?: string;
    port?: number;
    protocol?: 'http' | 'https';
    ignoreCertErrors?: boolean;
    tunnelConfigId?: string;
  }) => ipcRenderer.invoke('web:open', request),
  browserBookmarkIcons: (lookups: import('./browser-bookmark-icons.js').BookmarkIconLookup[]) =>
    ipcRenderer.invoke('web:bookmark-icons', lookups),
  onBrowserBookmarkIconsChanged: (callback: () => void) => {
    const listener = () => callback();
    ipcRenderer.on('web:bookmark-icons-changed', listener);
    return () => {
      ipcRenderer.removeListener('web:bookmark-icons-changed', listener);
    };
  },
  browserBookmarkDraft: (request: { sessionId: string; tabId: string }) =>
    ipcRenderer.invoke('web:bookmark-draft', request),
  saveBrowserBookmark: (request: import('./web-browser-tabs.js').BrowserBookmarkWrite) =>
    ipcRenderer.invoke('workspace:save-browser-bookmark', request),
  setWebSessionBounds: (request: {
    sessionId: string;
    x: number;
    y: number;
    width: number;
    height: number;
    visible: boolean;
    capturePreview?: boolean;
    previewId?: string;
  }) => ipcRenderer.invoke('web:set-bounds', request),
  commandWebSession: (request: WebBrowserCommand) => ipcRenderer.invoke('web:command', request),
  onDismissTreeMenu: (listener: () => void) => {
    const handler = () => listener();
    ipcRenderer.on('tree-menu:dismiss', handler);
    return () => ipcRenderer.removeListener('tree-menu:dismiss', handler);
  },
  showTreeTooltip: (request: TreeTooltipRequest) =>
    ipcRenderer.invoke('tree-tooltip:show', request),
  hideTreeTooltip: (placement?: 'session-tab') =>
    ipcRenderer.invoke('tree-tooltip:hide', placement),
  closeWebSession: (sessionId: string) => ipcRenderer.invoke('web:close', sessionId),
  onWebEvent: (
    listener: (event: {
      type: 'connected' | 'failed' | 'vpn-state' | 'navigation' | 'focus-address';
      sessionId: string;
      attempt: number;
      url: string;
      canGoBack: boolean;
      canGoForward: boolean;
      isLoading: boolean;
      browser: WebBrowserState;
      error?: string;
    }) => void,
  ) => {
    const handler = (_event: Electron.IpcRendererEvent, value: unknown) => {
      listener(value as Parameters<typeof listener>[0]);
    };
    ipcRenderer.on('web:event', handler);
    return () => ipcRenderer.removeListener('web:event', handler);
  },
  updateWorkspaceNodeTunnelSettings: (
    request:
      | {
          nodeId: string;
          tunnelEnabled: null;
          tunnelConfigId: '';
        }
      | {
          nodeId: string;
          tunnelEnabled: false;
          tunnelConfigId: '';
        }
      | {
          nodeId: string;
          tunnelEnabled: true;
          tunnelConfigId: string;
        },
  ) => ipcRenderer.invoke('workspace:update-node-tunnel', request),
  enterFortinetIPsecCredential: (draftId: string, field: FortinetIPsecEditableSecret) =>
    ipcRenderer.invoke('tunnel:enter-ipsec-credential', draftId, field),
  discardFortinetIPsecCredentials: (draftId: string) =>
    ipcRenderer.invoke('tunnel:discard-ipsec-credentials', draftId),
  createTunnel: (request: TunnelWriteRequest, draftId?: string) =>
    ipcRenderer.invoke('tunnel:create', request, draftId),
  listTunnels: () => ipcRenderer.invoke('tunnel:list'),
  getTunnelCapabilities: () => ipcRenderer.invoke('tunnel:capabilities'),
  getVaultStatus: () => ipcRenderer.invoke('vault:status'),
  readVaultSftpRecoveryScopes: (after = '') =>
    ipcRenderer.invoke('vault:sftp-recovery-scopes', after),
  vaultSftpRecovery: (request: import('./vault-sftp-recovery.js').VaultRecoveryRequest) =>
    ipcRenderer.invoke('vault:sftp-recovery-records', request),
  getVaultDescriptor: () => ipcRenderer.invoke('vault:describe'),
  loadVaultCatalog: () => ipcRenderer.invoke('vault:catalog'),
  loadVaultWorkspace: () => ipcRenderer.invoke('vault:workspace'),
  readVaultMigrationReport: (request: import('./vault-migration.js').VaultMigrationSelection) =>
    ipcRenderer.invoke('vault:migration-report', request),
  decideVaultMigration: (request: import('./vault-migration.js').VaultMigrationDecision) =>
    ipcRenderer.invoke('vault:migration-decide', request),
  editVaultTunnel: (selection: import('./vault-tunnel.js').VaultTunnelSelection | null) =>
    ipcRenderer.invoke('vault:edit-tunnel', selection),
  deleteVaultTunnel: (selection: import('./vault-tunnel.js').VaultTunnelSelection) =>
    ipcRenderer.invoke('vault:delete-tunnel', selection),
  showVaultCredentials: (request: import('./vault-notes.js').VaultNotesSelection) =>
    ipcRenderer.invoke('vault:show-credentials', request),
  showVaultNotes: (request: import('./vault-notes.js').VaultNotesSelection) =>
    ipcRenderer.invoke('vault:show-notes', request),
  editVaultCredential: (request: import('./vault-credential.js').VaultCredentialRequest) => {
    try {
      return ipcRenderer.invoke('vault:edit-credential', request) as Promise<
        import('./vault-credential.js').VaultCredentialResult
      >;
    } finally {
      if (request?.password instanceof Uint8Array) request.password.fill(0);
      if (request?.passphrase instanceof Uint8Array) request.passphrase.fill(0);
    }
  },
  deleteVaultCredential: (request: import('./vault-credential.js').VaultCredentialSelection) =>
    ipcRenderer.invoke('vault:delete-credential', request),
  saveVaultConnection: (request: import('./vault-connection.js').VaultConnectionInput) => {
    try {
      return ipcRenderer.invoke('vault:save-connection', request) as Promise<
        import('./vault-folder.js').VaultFolderResult
      >;
    } finally {
      if (request?.password instanceof Uint8Array) request.password.fill(0);
      if (request?.notes instanceof Uint8Array) request.notes.fill(0);
    }
  },
  saveVaultFolder: (request: import('./vault-folder.js').VaultFolderRequest) =>
    ipcRenderer.invoke('vault:save-folder', request) as Promise<
      import('./vault-folder.js').VaultFolderResult
    >,
  duplicateVaultConnection: (
    request: import('./vault-node-duplicate.js').VaultNodeDuplicateRequest,
  ) => ipcRenderer.invoke('vault:duplicate-connection', request),
  moveVaultNodes: (request: import('./vault-node-move.js').VaultNodeMoveRequest) =>
    ipcRenderer.invoke('vault:move-nodes', request),
  deleteVaultNodes: (request: import('./vault-node-delete.js').VaultNodeDeleteRequest) =>
    ipcRenderer.invoke('vault:delete-nodes', request),
  loadVaultStartup: () => ipcRenderer.invoke('startup:load'),
  createVault: () => ipcRenderer.invoke('vault:create'),
  createSharedWorkspace: () => ipcRenderer.invoke('vault:create-shared-workspace'),
  recoverSharedWorkspace: () => ipcRenderer.invoke('vault:recover-shared-workspace', null),
  prepareSharedWorkspaceRestore: () =>
    ipcRenderer.invoke('vault:prepare-shared-workspace-restore', null),
  openSharedRecoveryBackup: () => ipcRenderer.invoke('vault:open-shared-recovery-backup', null),
  openSharedAccountReset: () => ipcRenderer.invoke('vault:open-shared-account-reset', null),
  openSharedAdministration: (nodeId?: string) =>
    ipcRenderer.invoke('vault:open-shared-administration', nodeId ?? null),
  protectExistingWorkspace: () => ipcRenderer.invoke('vault:protect-existing'),
  databaseEncryptionAvailable: () => ipcRenderer.invoke('vault:database-encryption-available'),
  encryptVaultDatabase: () => ipcRenderer.invoke('vault:encrypt-database'),
  localVaultBackupAvailable: () => ipcRenderer.invoke('vault:local-backup-available'),
  exportLocalVaultBackup: () => ipcRenderer.invoke('vault:local-backup-export'),
  restoreLocalVaultBackup: () => ipcRenderer.invoke('vault:local-backup-restore'),
  prepareLegacyVault: () => ipcRenderer.invoke('vault:prepare-legacy'),
  prepareLegacyUnprotectedVault: () => ipcRenderer.invoke('vault:prepare-legacy-os'),
  resumeVaultMigration: () => ipcRenderer.invoke('vault:migration-resume'),
  resumeVaultRootRotation: () => ipcRenderer.invoke('vault:rotation-resume'),
  resumeVaultOSMigration: () => ipcRenderer.invoke('vault:os-migration-resume'),
  upgradeVaultProtection: () => ipcRenderer.invoke('vault:upgrade-protection'),
  openUnprotectedVault: () => ipcRenderer.invoke('vault:unprotected-open'),
  createUnprotectedVault: () => ipcRenderer.invoke('vault:unprotected-create'),
  loadVaultProtection: () => ipcRenderer.invoke('vault:protection'),
  getVaultSecurityProfile: () => ipcRenderer.invoke('vault:profile-status'),
  tightenLocalVaultProfile: () => ipcRenderer.invoke('vault:tighten-local-profile'),
  tightenSharedVaultProfile: () => ipcRenderer.invoke('vault:tighten-shared-profile'),
  onVaultSecurityProfileChanged: (callback: () => void) => {
    const listener = () => callback();
    ipcRenderer.on('vault:profile-changed', listener);
    return () => ipcRenderer.removeListener('vault:profile-changed', listener);
  },
  prepareUnprotectedVaultProtection: () => ipcRenderer.invoke('vault:prepare-unprotected'),
  authenticateSharedVault: (
    mode: 'admit' | 'recover-password' | 'recover-enrollment' | 'join-initial',
  ) => ipcRenderer.invoke('vault:shared-authenticate', mode),
  readSharedConnectionContext: (nodeId: string) =>
    ipcRenderer.invoke('vault:shared-connection-context', { nodeId }),
  editSharedNode: (request: import('./vault-shared-node-edit.js').SharedNodeEditRequest) =>
    ipcRenderer.invoke('vault:shared-node-edit', request),
  loadSharedCatalogPage: (request: import('./vault-shared-catalog.js').SharedCatalogRequest) =>
    ipcRenderer.invoke('vault:shared-catalog', request),
  renewSharedServerCertificate: (
    request: import('./vault-shared-setup-contract.js').SharedCertificateRenewalRequest,
  ) => ipcRenderer.invoke('vault:shared-renew-server-certificate', request),
  sharedWorkspaceCA: (
    request: import('./vault-shared-setup-contract.js').SharedWorkspaceCARequest,
  ) => ipcRenderer.invoke('vault:shared-workspace-ca', request),
  exportSharedTLSBundle: () => ipcRenderer.invoke('vault:shared-tls-export', null),
  refreshSharedRecoveryKit: () => ipcRenderer.invoke('vault:shared-recovery-kit-refresh', null),
  loadSharedChanges: (request: import('./vault-shared-catalog.js').SharedChangesRequest) =>
    ipcRenderer.invoke('vault:shared-changes', request),
  onSharedCatalogChanged: (callback: () => void) => {
    const listener = () => callback();
    ipcRenderer.on('vault:shared-catalog-changed', listener);
    return () => ipcRenderer.removeListener('vault:shared-catalog-changed', listener);
  },
  readVaultBitwardenInstallation: () => ipcRenderer.invoke('vault:bitwarden-read'),
  vaultBitwardenCLIAvailable: () => ipcRenderer.invoke('vault:bitwarden-cli-available'),
  unlockVaultBitwardenCLI: () => ipcRenderer.invoke('vault:bitwarden-cli-unlock'),
  cleanupVaultBitwardenInstallations: () => ipcRenderer.invoke('vault:bitwarden-cleanup'),
  installVaultBitwardenZip: () => ipcRenderer.invoke('vault:bitwarden-install-zip'),
  installVaultBitwardenFolder: () => ipcRenderer.invoke('vault:bitwarden-install-folder'),
  onVaultLocked: (callback: () => void) => {
    const listener = () => callback();
    ipcRenderer.on('vault:locked', listener);
    return () => ipcRenderer.removeListener('vault:locked', listener);
  },
  unlockVault: (request: import('./vault-unlock.js').VaultUnlockInput) => {
    try {
      return ipcRenderer.invoke('vault:unlock', request);
    } finally {
      request.factor.fill(0);
    }
  },
  vaultPresenceStatus: () => ipcRenderer.invoke('vault:presence-status'),
  unlockVaultPresence: (request: import('./vault-presence.js').VaultPresenceSelection) =>
    ipcRenderer.invoke('vault:presence-unlock', request),
  configureVaultPresence: (action: import('./vault-presence.js').VaultPresenceAction) =>
    ipcRenderer.invoke('vault:presence-configure', action),
  readTunnel: (id: string) => ipcRenderer.invoke('tunnel:read', { id }),
  updateTunnel: (request: TunnelWriteRequest & { id: string }, draftId?: string) =>
    ipcRenderer.invoke('tunnel:update', request, draftId),
  deleteTunnel: (id: string) => ipcRenderer.invoke('tunnel:delete', { id }),
  testTunnel: (request: {
    id: string;
    attempt: number;
    targetHost?: string;
    targetPort?: number;
  }) => ipcRenderer.invoke('tunnel:test', request),
  cancelTunnelTest: () => ipcRenderer.invoke('tunnel:test-cancel'),
  onTunnelTestProgress: (listener: (event: unknown) => void) => {
    const handler = (_event: Electron.IpcRendererEvent, payload: unknown) => listener(payload);
    ipcRenderer.on('tunnel:test-progress', handler);
    return () => ipcRenderer.removeListener('tunnel:test-progress', handler);
  },
  importWatchguardProfile: () => ipcRenderer.invoke('tunnel:import-watchguard'),
  importAzureVpnProfile: () => ipcRenderer.invoke('tunnel:import-azure-vpn'),
  importOvpnProfile: () => ipcRenderer.invoke('tunnel:import-ovpn'),
  importCiscoProfile: () => ipcRenderer.invoke('tunnel:import-cisco'),
  respondTunnelPrompt: (request: {
    leaseId: string;
    promptId: string;
    value: string;
    cancelled: boolean;
  }) => ipcRenderer.invoke('tunnel:prompt-response', request),
  respondTunnelRoute: (request: {
    leaseId: string;
    promptId: string;
    choice: 'tunnel' | 'direct' | 'cancel';
  }) => ipcRenderer.invoke('tunnel:route-response', request),
  readAppSettings: () =>
    ipcRenderer.invoke('settings:read') as Promise<{
      theme: AppTheme;
      sshTerminalTheme: SshTerminalTheme;
      promptBeforeTunnelConnect: boolean;
      autoCopyOnSelect: boolean;
      confirmOnTabClose: boolean;
      confirmOnWindowClose: boolean;
      sidebarWidth: number;
      sidebarPinned: boolean;
      connectionTreeExpansion: { defaultExpanded: boolean; folderIds: string[] } | null;
      autoCheckForUpdates: boolean;
      lastUpdateCheck: string | null;
      skippedUpdateVersion: string | null;
    }>,
  setTheme: (theme: AppTheme) => ipcRenderer.invoke('settings:set-theme', theme),
  setSshTerminalTheme: (theme: SshTerminalTheme) =>
    ipcRenderer.invoke('settings:set-ssh-terminal-theme', theme),
  setPromptBeforeTunnelConnect: (enabled: boolean) =>
    ipcRenderer.invoke('settings:set-prompt-before-tunnel', enabled),
  setAutoCopyOnSelect: (enabled: boolean) =>
    ipcRenderer.invoke('settings:set-auto-copy-on-select', enabled),
  setConfirmOnTabClose: (enabled: boolean) =>
    ipcRenderer.invoke('settings:set-confirm-on-tab-close', enabled),
  setConfirmOnWindowClose: (enabled: boolean) =>
    ipcRenderer.invoke('settings:set-confirm-on-window-close', enabled),
  setSidebarWidth: (width: number) => ipcRenderer.invoke('settings:set-sidebar-width', width),
  setSidebarPinned: (pinned: boolean) => ipcRenderer.invoke('settings:set-sidebar-pinned', pinned),
  setConnectionTreeExpansion: (state: { defaultExpanded: boolean; folderIds: string[] }) =>
    ipcRenderer.invoke('settings:set-connection-tree-expansion', state),
  reportActiveSessionCount: (count: number) =>
    ipcRenderer.send('lifecycle:active-session-count', count),
  onWindowCloseConfirmationRequested: (
    listener: (request: {
      activeSessionCount: number;
      action: 'window' | 'quit';
    }) => boolean | Promise<boolean>,
  ) => {
    const handler = (_event: Electron.IpcRendererEvent, requestId: unknown, request: unknown) => {
      if (
        typeof requestId !== 'string' ||
        !request ||
        typeof request !== 'object' ||
        !('activeSessionCount' in request) ||
        typeof request.activeSessionCount !== 'number' ||
        !Number.isInteger(request.activeSessionCount) ||
        request.activeSessionCount < 1 ||
        !('action' in request) ||
        (request.action !== 'window' && request.action !== 'quit')
      ) {
        return;
      }
      void Promise.resolve(
        listener({
          activeSessionCount: request.activeSessionCount,
          action: request.action,
        }),
      )
        .then((confirmed) => {
          ipcRenderer.send('lifecycle:close-confirmation-response', requestId, confirmed === true);
        })
        .catch(() => {
          ipcRenderer.send('lifecycle:close-confirmation-response', requestId, false);
        });
    };
    ipcRenderer.on('lifecycle:confirm-close', handler);
    ipcRenderer.send('lifecycle:close-confirmation-ready');
    return () => {
      ipcRenderer.send('lifecycle:close-confirmation-unready');
      ipcRenderer.removeListener('lifecycle:confirm-close', handler);
    };
  },
  onWindowCloseRequested: (listener: () => Promise<void>) => {
    const handler = (_event: Electron.IpcRendererEvent, requestId: unknown) => {
      if (typeof requestId !== 'string') return;
      void Promise.resolve(listener()).finally(() => {
        ipcRenderer.send('lifecycle:teardown-complete', requestId);
      });
    };
    ipcRenderer.on('lifecycle:prepare-close', handler);
    return () => ipcRenderer.removeListener('lifecycle:prepare-close', handler);
  },
  setUpdatePreferences: (preferences: {
    autoCheckForUpdates?: boolean;
    skippedUpdateVersion?: string | null;
  }) => ipcRenderer.invoke('settings:set-update-preferences', preferences),
  updateStatus: () =>
    ipcRenderer.invoke('update:status') as Promise<{
      currentVersion: string;
      result: WormholeUpdateCheckResult | null;
    }>,
  claimVisualChangelog: (hasChangelog: boolean) =>
    ipcRenderer.invoke('visual-changelog:claim', hasChangelog) as Promise<{ claimed: boolean }>,
  checkForUpdates: () => ipcRenderer.invoke('update:check') as Promise<WormholeUpdateCheckResult>,
  downloadUpdate: (request: {
    installerUrl: string;
    installerFileName: string;
    installerSha256?: string;
    installerSize?: number | null;
  }) => ipcRenderer.invoke('update:download', request) as Promise<string>,
  installUpdate: (installerPath: string) =>
    ipcRenderer.invoke('update:install', { path: installerPath }) as Promise<{
      appWillQuit: boolean;
    }>,
  openExternal: (url: string) => ipcRenderer.invoke('update:open-release', url) as Promise<void>,
  openTerminalLink: (url: string) => ipcRenderer.invoke('ssh:open-link', url) as Promise<void>,
  onUpdateResult: (listener: (result: WormholeUpdateCheckResult) => void) => {
    const handler = (_event: Electron.IpcRendererEvent, value: unknown) => {
      listener(value as WormholeUpdateCheckResult);
    };
    ipcRenderer.on('update:result', handler);
    return () => ipcRenderer.removeListener('update:result', handler);
  },
  onUpdateProgress: (listener: (progress: { downloaded: number; total: number }) => void) => {
    const handler = (_event: Electron.IpcRendererEvent, value: unknown) => {
      listener(value as { downloaded: number; total: number });
    };
    ipcRenderer.on('update:progress', handler);
    return () => ipcRenderer.removeListener('update:progress', handler);
  },
  readLogsInfo: () => ipcRenderer.invoke('settings:logs-info'),
  setLogRetentionDays: (days: number) => ipcRenderer.invoke('settings:set-log-retention', days),
  setLogLevel: (level: string) => ipcRenderer.invoke('settings:set-log-level', level),
  openCurrentLogFile: () => ipcRenderer.invoke('logs:open-current-file'),
  openLogsFolder: () => ipcRenderer.invoke('logs:open-folder'),
  readBitwardenExtension: () => ipcRenderer.invoke('extensions:read'),
  setBitwardenExtensionEnabled: (enabled: boolean) =>
    ipcRenderer.invoke('extensions:set-enabled', enabled),
  installBitwardenExtension: () => ipcRenderer.invoke('extensions:install'),
  ensureBitwardenExtension: () => ipcRenderer.invoke('extensions:ensure-installed'),
  importBitwardenExtensionZip: () => ipcRenderer.invoke('extensions:import-zip'),
  importBitwardenExtensionFolder: () => ipcRenderer.invoke('extensions:import-folder'),
  readBitwardenCli: () => ipcRenderer.invoke('bitwarden:read'),
  readBitwardenStartupState: () => ipcRenderer.invoke('bitwarden:startup-state'),
  setBitwardenCliEnabled: (enabled: boolean) =>
    ipcRenderer.invoke('bitwarden:set-enabled', enabled),
  setBitwardenCliConfig: (config: { path: string; serverRegion: number }) =>
    ipcRenderer.invoke('bitwarden:set-config', config),
  installBitwardenCli: () => ipcRenderer.invoke('bitwarden:install'),
  refreshBitwardenCliStatus: () => ipcRenderer.invoke('bitwarden:status'),
  loginBitwardenCli: (request: {
    email: string;
    masterPassword: string;
    authenticatorCode?: string;
    serverRegion: number;
  }) => ipcRenderer.invoke('bitwarden:login', request),
  unlockBitwardenCli: (masterPassword: string) =>
    ipcRenderer.invoke('bitwarden:unlock', { masterPassword }),
  logoutBitwardenCli: () => ipcRenderer.invoke('bitwarden:logout'),
  syncBitwardenCli: () => ipcRenderer.invoke('bitwarden:sync'),
  searchBitwardenItems: (query: string) => ipcRenderer.invoke('bitwarden:search-items', query),
  nodeUsesBitwarden: (request: { nodeId: string; protocol: 'ssh' | 'rdp' | 'vnc' | 'smb' }) =>
    ipcRenderer.invoke('bitwarden:node-uses-vault', request),
  openBitwardenPopup: (request: {
    sessionId: string;
    anchor: { x: number; y: number; width: number; height: number };
  }) => ipcRenderer.invoke('web:bitwarden-popup-open', request),
  closeBitwardenPopup: (sessionId: string) =>
    ipcRenderer.invoke('web:bitwarden-popup-close', sessionId),
  onBitwardenPopupState: (listener: (state: { sessionId: string; open: boolean }) => void) => {
    const handler = (
      _event: Electron.IpcRendererEvent,
      value: { sessionId: string; open: boolean },
    ) => listener(value);
    ipcRenderer.on('web:bitwarden-popup-state', handler);
    return () => ipcRenderer.removeListener('web:bitwarden-popup-state', handler);
  },
  openSshSession: (request: {
    mode?: 'terminal' | 'sftp' | 'smb';
    sessionId: string;
    nodeId?: string;
    quickTarget?: import('./vault-quick-target').VaultQuickTarget;
    host?: string;
    port?: number;
    credentialId?: string;
    autoSudo?: boolean;
    tunnelConfigId?: string;
    columns: number;
    rows: number;
    manualCredentials?: boolean;
    keyPassphrase?: string;
    manualKeyPassphrase?: boolean;
    username?: string;
    password?: string;
  }) => ipcRenderer.invoke('ssh:open', request),
  trustSshHostKey: (request: {
    sessionId: string;
    nodeId: string;
    expected: string;
    received: string;
  }) => ipcRenderer.invoke('ssh:trust-host-key', request),
  sendSshInput: (sessionId: string, data: string, paste = false) =>
    ipcRenderer.invoke('ssh:input', sessionId, data, paste),
  pasteClipboardToSsh: (sessionId: string) => ipcRenderer.invoke('ssh:paste-clipboard', sessionId),
  resizeSshSession: (sessionId: string, columns: number, rows: number) =>
    ipcRenderer.invoke('ssh:resize', sessionId, columns, rows),
  readSftpEditorSettings: () => ipcRenderer.invoke('settings:file-transfer-read'),
  writeSftpEditorSettings: (settings: unknown) =>
    ipcRenderer.invoke('settings:file-transfer-write', settings),
  sftpEdit: (sessionId: string, request: unknown) =>
    ipcRenderer.invoke('ssh:sftp-edit', sessionId, request),
  prepareSftpEditClose: (sessionId: string) => ipcRenderer.invoke('ssh:sftp-edit-close', sessionId),
  shareSftpSession: (sourceId: string, sessionId: string) =>
    ipcRenderer.invoke('ssh:sftp-share', sourceId, sessionId),
  listSftpTree: (sessionId: string, pane: 'local' | 'remote', path: string, requestId: string) =>
    ipcRenderer.invoke('ssh:sftp-tree-list', sessionId, pane, path, requestId),
  openSftpBrowser: (sessionId: string, requestId?: string) =>
    ipcRenderer.invoke('ssh:sftp-open', sessionId, requestId),
  listSftpDirectory: (sessionId: string, path: string, requestId?: string) =>
    ipcRenderer.invoke('ssh:sftp-list', sessionId, path, requestId),
  listLocalSftpDirectory: (sessionId: string, path: string, requestId: string) =>
    ipcRenderer.invoke('ssh:sftp-local-list', sessionId, path, requestId),
  operateSftp: (
    sessionId: string,
    request: {
      requestId: string;
      pane: 'local' | 'remote';
      operation: 'mkdir' | 'file' | 'delete' | 'rename' | 'open';
      path: string;
      destinationPath?: string;
    },
  ) => ipcRenderer.invoke('ssh:sftp-operation', sessionId, request),
  startSftpTransfer: (
    sessionId: string,
    request: {
      transferId: string;
      direction: 'local-to-remote' | 'remote-to-local' | 'local-to-local';
      destinationPath: string;
      items: Array<{
        sourcePath: string;
        name: string;
        isDirectory: boolean;
        size: number;
      }>;
    },
  ) => ipcRenderer.invoke('ssh:sftp-transfer', sessionId, request),
  decideSftpConflict: (
    sessionId: string,
    transferId: string,
    itemId: string,
    decision: 'overwrite' | 'skip',
    applyToAll: boolean,
  ) =>
    ipcRenderer.invoke(
      'ssh:sftp-transfer-decision',
      sessionId,
      transferId,
      itemId,
      decision,
      applyToAll,
    ),
  cancelSftpTransfer: (sessionId: string, transferId: string, itemId?: string) =>
    ipcRenderer.invoke('ssh:sftp-transfer-cancel', sessionId, transferId, itemId),
  closeSftpBrowser: (sessionId: string) => ipcRenderer.invoke('ssh:sftp-close', sessionId),
  closeSshSession: (sessionId: string) => ipcRenderer.invoke('ssh:close', sessionId),
  openSerialSession: (request: {
    sessionId: string;
    nodeId?: string;
    portName?: string;
    settings?: {
      baudRate: number;
      dataBits: number;
      stopBits: number;
      parity: number;
      flowControl: number;
    };
    columns: number;
    rows: number;
  }) => ipcRenderer.invoke('serial:open', request),
  sendSerialInput: (sessionId: string, data: string) =>
    ipcRenderer.invoke('serial:input', sessionId, data),
  resizeSerialSession: (sessionId: string, columns: number, rows: number) =>
    ipcRenderer.invoke('serial:resize', sessionId, columns, rows),
  closeSerialSession: (sessionId: string) => ipcRenderer.invoke('serial:close', sessionId),
  onSerialEvent: (
    listener: (event: {
      type: 'connected' | 'screen' | 'closed' | 'error';
      sessionId: string;
      portName?: string;
      baudRate?: number;
      dataBits?: number;
      stopBits?: number;
      parity?: number;
      flowControl?: number;
      frame?: {
        columns: number;
        rows: number;
        full: boolean;
        cells?: Array<{
          character: string;
          foreground: number;
          background: number;
        }>;
        changes?: Array<{
          index: number;
          character: string;
          foreground: number;
          background: number;
        }>;
        scrollbackReset?: boolean;
        viewportReset?: boolean;
        scrollback?: Array<{
          runs: Array<{
            text: string;
            cells: number;
            foreground: number;
            background: number;
          }>;
        }>;
        cursorX: number;
        cursorY: number;
        cursorVisible: boolean;
        applicationCursor: boolean;
        alternateScreen: boolean;
        title?: string;
        sequence: number;
      };
      error?: string;
    }) => void,
  ) => {
    const handler = (_event: Electron.IpcRendererEvent, value: unknown) => {
      listener(value as Parameters<typeof listener>[0]);
    };
    ipcRenderer.on('serial:event', handler);
    return () => ipcRenderer.removeListener('serial:event', handler);
  },
  acknowledgeSshTerminal: (sessionId: string, sequence: number) => {
    ipcRenderer.send('ssh:terminal-ack', sessionId, sequence);
  },
  onSshEvent: (
    listener: (event: {
      type:
        | 'terminal-output'
        | 'mcp.access'
        | 'connected'
        | 'screen'
        | 'reconnecting'
        | 'reconnect-failed'
        | 'closed'
        | 'error'
        | 'sftp.edit'
        | 'sftp.opening'
        | 'sftp.ready'
        | 'sftp.error'
        | 'sftp.local.ready'
        | 'sftp.local.error'
        | 'sftp.operation'
        | 'sftp.conflict'
        | 'sftp.transfer'
        | 'sftp.closed';
      data?: string;
      sequence?: number;
      reset?: boolean;
      columns?: number;
      rows?: number;
      accessible?: boolean;
      sessionId: string;
      host?: string;
      port?: number;
      username?: string;
      fingerprint?: string;
      hostKeyExpected?: string;
      hostKeyReceived?: string;
      frame?: {
        columns: number;
        rows: number;
        full: boolean;
        cells?: Array<{
          character: string;
          foreground: number;
          background: number;
        }>;
        changes?: Array<{
          index: number;
          character: string;
          foreground: number;
          background: number;
        }>;
        scrollbackReset?: boolean;
        viewportReset?: boolean;
        scrollback?: Array<{
          runs: Array<{
            text: string;
            cells: number;
            foreground: number;
            background: number;
          }>;
        }>;
        cursorX: number;
        cursorY: number;
        cursorVisible: boolean;
        applicationCursor: boolean;
        alternateScreen: boolean;
        title?: string;
        sequence: number;
      };
      path?: string;
      entries?: Array<{
        name: string;
        fullPath: string;
        isDirectory: boolean;
        isSymbolicLink: boolean;
        size: number;
        lastModifiedUtc?: string;
      }>;
      quickPaths?: Array<{
        displayName: string;
        path: string;
        isSeparator: boolean;
      }>;
      truncated?: boolean;
      error?: string;
      requestId?: string;
      pane?: 'local' | 'remote';
      operation?: 'mkdir' | 'file' | 'delete' | 'rename' | 'open';
      transferId?: string;
      itemId?: string;
      transferState?:
        | 'running'
        | 'progress'
        | 'completed'
        | 'failed'
        | 'cancelled'
        | 'batch-failed'
        | 'batch-completed'
        | 'batch-cancelled';
      direction?: 'local-to-remote' | 'remote-to-local' | 'local-to-local';
      displayName?: string;
      expectedBytes?: number;
      bytesTransferred?: number;
      incomingSize?: number;
      existingSize?: number;
      existingIsDirectory?: boolean;
      attempt?: number;
      maxAttempts?: number;
      delaySeconds?: number;
    }) => void,
  ) => {
    const handler = (_event: Electron.IpcRendererEvent, value: unknown) => {
      listener(value as Parameters<typeof listener>[0]);
    };
    ipcRenderer.on('ssh:event', handler);
    return () => ipcRenderer.removeListener('ssh:event', handler);
  },
  getAuthState: () => ipcRenderer.invoke('auth:status'),
  verifyAuth: (request: unknown) => ipcRenderer.invoke('auth:verify', request),
  setAuthSecret: (request: unknown) => ipcRenderer.invoke('auth:set-secret', request),
  updateAuthSettings: (request: unknown) => ipcRenderer.invoke('auth:update-settings', request),
  lockAuthentication: () => ipcRenderer.invoke('auth:lock'),
  checkWindowsHello: () => ipcRenderer.invoke('auth:hello-status'),
  verifyWindowsHello: () => ipcRenderer.invoke('auth:hello-verify'),
  getSystemIdleSeconds: () => ipcRenderer.invoke('auth:system-idle'),
  mcpStatus: () => ipcRenderer.invoke('mcp:status'),
  startMcp: (port: number) => ipcRenderer.invoke('mcp:start', port),
  stopMcp: () => ipcRenderer.invoke('mcp:stop'),
  setMcpPort: (port: number) => ipcRenderer.invoke('mcp:set-port', port),
  setMcpApprovalMode: (mode: 'full-access' | 'always-ask' | 'first-access') =>
    ipcRenderer.invoke('mcp:set-approval-mode', mode),
  getMcpToken: () => ipcRenderer.invoke('mcp:get-token'),
  regenerateMcpToken: () => ipcRenderer.invoke('mcp:regenerate-token'),
  respondMcpApproval: (requestId: string, approved: boolean) =>
    ipcRenderer.invoke('mcp:approval', { requestId, approved }),
  revokeMcpSessionAccess: (sessionId: string) =>
    ipcRenderer.invoke('mcp:revoke-session', sessionId),
  onMcpApproval: (
    listener: (
      event:
        | {
            type: 'mcp.approval';
            requestId: string;
            sessionId: string;
            approvalKind: 'session_control' | 'open_connection' | 'tool';
            approvalMode: 'full-access' | 'always-ask' | 'first-access';
            host: string;
            port: number;
            username: string;
            title: string;
            tool: string;
            executionPreview?: { content: string; truncated: boolean; redacted: boolean };
            connectionId?: string;
            connectionFolder?: string;
            protocol?: 'ssh' | 'rdp' | 'http' | 'https' | 'vnc' | 'serial';
            path?: string;
          }
        | { type: 'mcp.approval-cancelled'; requestId: string },
    ) => void,
  ) => {
    const handler = (_event: Electron.IpcRendererEvent, value: unknown) => {
      listener(value as Parameters<typeof listener>[0]);
    };
    ipcRenderer.on('mcp:approval', handler);
    return () => ipcRenderer.removeListener('mcp:approval', handler);
  },
  sendVncCommand: (command: unknown) => ipcRenderer.invoke('vnc:command', command),
  onBackendEvent: (listener: (event: unknown) => void) => {
    const handler = (_event: Electron.IpcRendererEvent, payload: unknown) => listener(payload);
    ipcRenderer.on('backend:event', handler);
    return () => ipcRenderer.removeListener('backend:event', handler);
  },
  onOperationProgress: (listener: (event: unknown) => void) => {
    const handler = (_event: Electron.IpcRendererEvent, payload: unknown) => listener(payload);
    ipcRenderer.on('operation:progress', handler);
    return () => ipcRenderer.removeListener('operation:progress', handler);
  },
  openVaultRdpSession: (request: import('./vault-rdp-ipc.js').VaultRdpOpenRequest) =>
    ipcRenderer.invoke('vault:rdp-open', request) as Promise<RdpBackendEvent>,
  startRdpSession: (request: RdpStartRequest) => ipcRenderer.invoke('rdp:start', request),
  sendRdpInput: (request: {
    sessionId: string;
    lifecycleId: string;
    input: import('./rdp-framebuffer.js').RdpInput;
  }) => ipcRenderer.invoke('rdp:input', request),
  getRdpSystemClientCapability: (request: RdpSystemClientCapabilityRequest) =>
    ipcRenderer.invoke('rdp:system-client-capability', request),
  openRdpInSystemClient: (request: RdpSystemClientOpenRequest) =>
    ipcRenderer.invoke('rdp:open-system', request) as Promise<RdpSystemClientOpenResult>,
  resizeRdpSession: (request: RdpCommandRequest) => ipcRenderer.invoke('rdp:resize', request),
  commandRdpSession: (
    request: RdpCommandRequest & {
      operation: 'show' | 'hide' | 'focus' | 'disconnect';
    },
  ) => ipcRenderer.invoke('rdp:command', request),
  onRdpEvent: (listener: (event: RdpBackendEvent) => void) => {
    const handler = (_event: Electron.IpcRendererEvent, value: RdpBackendEvent) => listener(value);
    ipcRenderer.on('rdp:event', handler);
    return () => ipcRenderer.removeListener('rdp:event', handler);
  },
};

// Child frames can display remote appliance content in future protocol surfaces, but they must
// never inherit the privileged workspace/secret bridge from the top-level Wormhole renderer.
if (process.isMainFrame) contextBridge.exposeInMainWorld('wormhole', wormholeBridge);
