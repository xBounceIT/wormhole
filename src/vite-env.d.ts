/// <reference types="vite/client" />

type WormholeSftpEditorSettings = {
  editors: {
    id: string;
    name: string;
    executable: string;
    arguments: string[];
    patterns: string;
  }[];
  defaultEditor: string;
  maxFileSize: number;
  swapPanels: boolean;
};
type WormholeSftpEditView = {
  id: string;
  sessionId: string;
  nodeId: string;
  name: string;
  remotePath: string;
  editor: string;
  state: string;
  pending: boolean;
  recovered: boolean;
  error?: string;
  uploadedAt?: string;
};
type WormholeSftpEditRequest = {
  operation:
    | 'list'
    | 'start'
    | 'upload'
    | 'stop'
    | 'reload'
    | 'reveal'
    | 'recover'
    | 'discard'
    | 'prepare-close'
    | 'finish-close';
  pane?: 'local' | 'remote';
  path?: string;
  editId?: string;
  editorId?: string;
  allowBinary?: boolean;
  decision?: 'overwrite' | 'discard' | 'keep';
  destinationPath?: string;
};
type WormholeSftpEditEvent = {
  type: 'sftp.edit';
  sessionId: string;
  requestId?: string;
  edits: WormholeSftpEditView[];
  error?: string;
};
type WormholeProtocol = 'ssh' | 'sftp' | 'smb' | 'rdp' | 'http' | 'https' | 'vnc' | 'serial';
type WormholeWebBrowserState = import('../electron/web-browser-tabs').WebBrowserState;

interface WormholeRdpSurfaceRect {
  x: number;
  y: number;
  width: number;
  height: number;
}

interface WormholeRdpProfile {
  nodeId?: string;
  credentialId?: string;
  credentialIdOverride?: string;
  gatewayCredentialId?: string;
  tunnelConfigId?: string;
  name?: string;
  host: string;
  port?: number;
  username?: string;
  domain?: string;
  password?: string;
  gatewayHostname?: string;
  gatewayUsername?: string;
  gatewayPassword?: string;
  screenSize?: string;
  fullScreen?: boolean;
  colorDepth?: number;
  useAllMonitors?: boolean;
  audioMode?: number;
  audioCaptureMode?: number;
  keyboardHookMode?: number;
  redirectClipboard?: boolean;
  redirectPrinters?: boolean;
  redirectSmartCards?: boolean;
  redirectPorts?: boolean;
  redirectDevices?: boolean;
  redirectDrives?: string;
  connectionSpeed?: number;
  desktopBackground?: boolean;
  fontSmoothing?: boolean;
  desktopComposition?: boolean;
  windowDrag?: boolean;
  menuAnimation?: boolean;
  visualStyles?: boolean;
  bitmapCaching?: boolean;
  autoReconnect?: boolean;
  serverAuthentication?: number;
  gatewayUsageMethod?: number;
  gatewayBypassLocal?: boolean;
  gatewayUseSameCreds?: boolean;
  useExternalClient?: boolean;
  socksEndpoint?: string;
  tunnelEnabled?: boolean;
}

interface WormholeWorkspaceRdpSettings {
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
}

interface WormholeRdpBackendEvent {
  type:
    | 'frame'
    | 'frameEnd'
    | 'certificate'
    | 'started'
    | 'ready'
    | 'connected'
    | 'loginComplete'
    | 'disconnected'
    | 'fatalError'
    | 'logonError'
    | 'autoReconnecting'
    | 'autoReconnected'
    | 'exited'
    | 'ack'
    | 'error';
  requestId?: string;
  sessionId?: string;
  lifecycleId?: string;
  frame?: import('../electron/rdp-framebuffer').RdpFrame;
  paintId?: number;
  backend?: 'activex' | 'freerdp';
  external?: boolean;
  lifecycleGeneration?: number;
  code?: number;
  attempt?: number;
  max?: number;
  message?: string;
  credentialFailure?: boolean;
}

interface WormholeWorkspaceNode {
  id: string;
  rowVersion?: string;
  name: string;
  notes?: string;
  kind: 'folder' | 'connection';
  protocol?: WormholeProtocol;
  host?: string;
  port?: number;
  username?: string;
  hasInlineCredential?: boolean;
  rdp?: WormholeWorkspaceRdpSettings;
  httpIgnoreCertErrors?: boolean;
  httpPath?: string;
  browserBookmark?: { url?: string; tunnelConfigId?: string; unavailable?: boolean };
  browserBookmarks?: { id: string; name: string; url: string }[];
  serialBaudRate?: number;
  serialDataBits?: number;
  serialStopBits?: number;
  serialParity?: number;
  serialFlowControl?: number;
  sshAutoSudo?: boolean;
  tunnelEnabled?: boolean;
  tunnelConfigId?: string;
  credentialMode?: number;
  credentialId?: string;
  persisted?: boolean;
  children?: WormholeWorkspaceNode[];
}

interface WormholeWorkspaceCredential {
  rowVersion?: string;
  id: string;
  name: string;
  protocol: WormholeProtocol;
  kind: 'password' | 'sshKey' | 'unsupported';
  username: string;
  domain?: string;
  provider: 'Local' | 'Bitwarden';
  canEdit: boolean;
  canDelete: boolean;
  bitwardenItemId?: string;
  bitwardenItemName?: string;
  privateKeyFileName?: string;
  hasCertificate?: boolean;
  certificateFileName?: string;
  certificate?: {
    keyId: string;
    principals: string[];
    validAfter?: string;
    validBefore?: string;
    signingCaFingerprint: string;
    occlusions?: { x: number; y: number; width: number; height: number; radius: number }[];
  };
  isVirtualBitwarden?: boolean;
}

interface WormholeWorkspaceTunnel {
  rowVersion?: string;
  id: string;
  name: string;
  kind: string;
  endpoint?: string;
}

interface WormholeTunnelDetails {
  jumpHostKeySha256?: string;
  id: string;
  name: string;
  kind: number;
  endpoint?: string;
  settings: Record<string, unknown>;
}

interface WormholeWorkspaceSnapshot {
  tree: WormholeWorkspaceNode[];
  credentials: WormholeWorkspaceCredential[];
  credentialOptions: Record<'ssh' | 'rdp' | 'vnc' | 'smb', WormholeWorkspaceCredential[]>;
  tunnels: WormholeWorkspaceTunnel[];
}

interface WormholeWorkspaceCredentialReveal {
  found: boolean;
  connectionName: string;
  credentialName?: string;
  username?: string;
  domain?: string;
  secretLabel?: string;
  secret?: string;
}

interface WormholeWebTarget {
  url: string;
  protocol: 'http' | 'https';
  host: string;
  port: number;
  ignoreCertErrors: boolean;
  browser?: WormholeWebBrowserState;
  bitwardenVaultAvailable?: boolean;
  bitwarden?: {
    partition: string;
    popupUrl: string;
  };
}

interface WormholeBitwardenExtensionState {
  enabled: boolean;
  source: 'OfficialGitHub' | 'ManualZip' | 'ManualFolder';
  releasesUrl: string;
  version: string | null;
  path: string | null;
  sha256: string | null;
  assetName: string | null;
  downloadUrl: string | null;
  lastUpdateCheckUtc: string | null;
  lastUpdateStatus: string | null;
  lastUpdateError: string | null;
  availableVersion: string | null;
  installed: {
    name: string;
    version: string;
    path: string;
    defaultPopup?: string;
  } | null;
}

interface WormholeBitwardenCliState {
  enabled: boolean;
  path: string;
  serverRegion: 'UnitedStates' | 'Europe' | 'Current';
  releasesUrl: string;
  version: string | null;
  sha256: string | null;
  assetName: string | null;
  downloadUrl: string | null;
  installStatus: string | null;
  installError: string | null;
  lastSyncUtc: string | null;
  lastSyncStatus: string | null;
  lastSyncError: string | null;
  availableCount: number | null;
  installed: {
    version: string;
    path: string;
    sha256?: string;
    assetName?: string;
    downloadUrl?: string;
  } | null;
}

interface WormholeBitwardenCliStatus {
  status: 'Unauthenticated' | 'Locked' | 'Unlocked' | 'Unknown';
  userEmail: string | null;
  serverUrl: string | null;
  lastSync?: string;
  hasSessionKey?: boolean;
}

interface WormholeBitwardenLoginItem {
  id: string;
  name: string;
  username?: string;
  revisionDate?: string;
}

interface WormholeWebEvent {
  type: 'connected' | 'failed' | 'vpn-state' | 'navigation' | 'focus-address';
  sessionId: string;
  attempt: number;
  url: string;
  canGoBack: boolean;
  canGoForward: boolean;
  isLoading: boolean;
  browser: WormholeWebBrowserState;
  error?: string;
}

interface WormholeSshConnected {
  sessionId: string;
  host: string;
  port: number;
  username: string;
  fingerprint: string;
}

interface WormholeSshTerminalCell {
  character: string;
  foreground: number;
  background: number;
}

interface WormholeSshTerminalCellChange extends WormholeSshTerminalCell {
  index: number;
}

interface WormholeSshTerminalScrollbackRun {
  text: string;
  cells: number;
  foreground: number;
  background: number;
}

interface WormholeSshTerminalScrollbackLine {
  runs: WormholeSshTerminalScrollbackRun[];
}

interface WormholeSshTerminalFrame {
  columns: number;
  rows: number;
  full: boolean;
  cells?: WormholeSshTerminalCell[];
  changes: WormholeSshTerminalCellChange[];
  scrollbackReset: boolean;
  viewportReset: boolean;
  scrollback?: WormholeSshTerminalScrollbackLine[];
  cursorX: number;
  cursorY: number;
  cursorVisible: boolean;
  applicationCursor: boolean;
  alternateScreen: boolean;
  title?: string;
  sequence: number;
}

interface WormholeSftpEntry {
  name: string;
  fullPath: string;
  isDirectory: boolean;
  isSymbolicLink: boolean;
  size: number;
  lastModifiedUtc?: string;
}

interface WormholeSftpQuickPath {
  displayName: string;
  path: string;
  isSeparator: boolean;
}

type WormholeSshEvent =
  | WormholeSftpEditEvent
  | {
      type: 'terminal-output';
      sessionId: string;
      data: string;
      sequence: number;
      reset: boolean;
      columns: number;
      rows: number;
    }
  | { type: 'mcp.access'; sessionId: string; accessible: boolean }
  | ({ type: 'connected' } & WormholeSshConnected)
  | { type: 'screen'; sessionId: string; frame: WormholeSshTerminalFrame }
  | { type: 'closed'; sessionId: string }
  | {
      type: 'reconnecting';
      sessionId: string;
      error: string;
      attempt: number;
      maxAttempts: number;
      delaySeconds: number;
    }
  | {
      type: 'reconnect-failed';
      sessionId: string;
      error: string;
      attempt: number;
      maxAttempts: number;
    }
  | {
      type: 'error';
      sessionId: string;
      error: string;
      hostKeyExpected?: string;
      credentialId?: string;
      hostKeyReceived?: string;
    }
  | {
      type: 'tunnel.progress';
      sessionId: string;
      phase: string;
      detail?: string;
    }
  | {
      type: 'sftp.opening' | 'sftp.closed';
      sessionId: string;
      requestId?: string;
    }
  | {
      type: 'sftp.ready';
      sessionId: string;
      path: string;
      entries: WormholeSftpEntry[];
      truncated: boolean;
      requestId?: string;
    }
  | {
      type: 'sftp.error';
      sessionId: string;
      error: string;
      path?: string;
      requestId?: string;
    }
  | {
      type: 'sftp.local.ready';
      sessionId: string;
      requestId: string;
      pane: 'local';
      path: string;
      entries: WormholeSftpEntry[];
      truncated: boolean;
      quickPaths?: WormholeSftpQuickPath[];
    }
  | {
      type: 'sftp.local.error';
      sessionId: string;
      requestId: string;
      pane: 'local';
      path?: string;
      error: string;
    }
  | {
      type: 'sftp.operation';
      sessionId: string;
      requestId: string;
      pane: 'local' | 'remote';
      operation: 'mkdir' | 'file' | 'delete' | 'rename' | 'open';
      path: string;
      error?: string;
    }
  | {
      type: 'sftp.conflict';
      sessionId: string;
      transferId: string;
      itemId: string;
      direction: 'local-to-remote' | 'remote-to-local' | 'local-to-local';
      displayName: string;
      path: string;
      incomingSize: number;
      existingSize: number;
      existingIsDirectory: boolean;
    }
  | {
      type: 'sftp.transfer';
      sessionId: string;
      transferId: string;
      itemId?: string;
      transferState:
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
      error?: string;
    };

type WormholeSerialEvent =
  | {
      type: 'connected';
      sessionId: string;
      portName: string;
      baudRate: number;
      dataBits: number;
      stopBits: number;
      parity: number;
      flowControl: number;
    }
  | { type: 'screen'; sessionId: string; frame: WormholeSshTerminalFrame }
  | { type: 'closed'; sessionId: string }
  | { type: 'error'; sessionId: string; error: string };
type WormholeAuthMode = 'disabled' | 'pin' | 'password' | 'windowsHello' | 'vault';
type WormholeAuthFallback = 'pin' | 'password';

interface WormholeHelloStatus {
  available: boolean;
  message: string;
}

interface WormholeAuthState {
  mode: WormholeAuthMode;
  fallback: WormholeAuthFallback;
  idleTimeoutMinutes: number | null;
  hasPin: boolean;
  hasPassword: boolean;
  isCorrupted: boolean;
  configured: boolean;
  windowsHello: WormholeHelloStatus;
}

interface WormholeAuthVerification {
  succeeded: boolean;
  message: string;
}

interface WormholeAuthVerificationRequest {
  method: WormholeAuthFallback;
  secret: string;
}

interface WormholeAuthSecretRequest {
  method: WormholeAuthFallback;
  secret: string;
}

interface WormholeAuthSettingsRequest {
  mode: WormholeAuthMode;
  fallback: WormholeAuthFallback;
  idleTimeoutMinutes: number | null;
}

type WormholeVncCommand =
  | {
      action: 'vnc.connect';
      manualPassword?: true;
      sessionId: string;
      nodeId?: string;
      quickTarget?: import('../electron/vault-quick-target').VaultQuickTarget;
      credentialId?: string;
      host?: string;
      port?: number;
      password?: string;
      tunnelConfigId?: string;
      passwordProvided?: boolean;
    }
  | { action: 'vnc.disconnect'; sessionId: string }
  | {
      action: 'vnc.pointer';
      sessionId: string;
      x: number;
      y: number;
      buttons: number;
    }
  | { action: 'vnc.key'; sessionId: string; down: boolean; keysym: number };

interface WormholeBackendResponse {
  id: string;
  ok: boolean;
  error?: string;
}

interface WormholeBackendEvent {
  type:
    | 'vnc.status'
    | 'vnc.frame'
    | 'tunnel.prompt'
    | 'tunnel.prompt-closed'
    | 'tunnel.progress'
    | 'tunnel.route'
    | 'tunnel.route-closed';
  sessionId: string;
  leaseId?: string;
  phase?: string;
  detail?: string;
  connectionName?: string;
  tunnelName?: string;
  status?: 'connecting' | 'connected' | 'failed' | 'disconnected';
  message?: string;
  passwordRequired?: boolean;
  width?: number;
  height?: number;
  image?: string;
  promptId?: string;
  title?: string;
  secret?: boolean;
  confirmation?: boolean;
  acceptLabel?: string;
}

interface WormholeTunnelPrompt {
  type: 'tunnel.prompt';
  sessionId: string;
  promptId: string;
  title: string;
  message: string;
  secret: boolean;
  confirmation: boolean;
  acceptLabel?: string;
}

type WormholeMcpApprovalMode = 'full-access' | 'always-ask' | 'first-access';

interface WormholeMcpStatus {
  enabled: boolean;
  running: boolean;
  port: number;
  endpoint: string;
  approvalMode: WormholeMcpApprovalMode;
}

interface WormholeMcpApproval {
  type: 'mcp.approval';
  requestId: string;
  sessionId: string;
  approvalKind: 'session_control' | 'open_connection' | 'tool';
  approvalMode: WormholeMcpApprovalMode;
  host: string;
  port: number;
  username: string;
  title: string;
  tool: string;
  executionPreview?: { content: string; truncated: boolean; redacted: boolean };
  connectionId?: string;
  connectionFolder?: string;
  protocol?: 'ssh' | 'smb' | 'rdp' | 'http' | 'https' | 'vnc' | 'serial';
  path?: string;
}

interface WormholeMcpApprovalCancelled {
  type: 'mcp.approval-cancelled';
  requestId: string;
}

type WormholeMcpApprovalEvent = WormholeMcpApproval | WormholeMcpApprovalCancelled;

interface WormholeUpdateCheckResult {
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
}

interface WormholeAppSettings {
  sshTerminalTheme: import('../electron/terminal-theme-settings').SshTerminalTheme;
  theme: import('../electron/theme-settings').AppTheme;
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
}

interface WormholeBackupExportResult {
  fileName: string;
  nodeCount: number;
  credentialCount: number;
  tunnelCount: number;
  passwordCount: number;
  privateKeyCount: number;
  tunnelPayloadCount: number;
  encrypted: boolean;
}

interface WormholeBackupImportSelection {
  fileName: string;
  encrypted: boolean;
  schemaVersion: number;
  exportedAt: string;
}

interface WormholeBackupImportResult {
  nodesImported: number;
  nodesSkipped: number;
  credentialsImported: number;
  credentialsSkipped: number;
  tunnelsImported: number;
  tunnelsSkipped: number;
  passwordsImported: number;
  privateKeysImported: number;
  tunnelPayloadsImported: number;
  warnings: string[];
}

interface WormholeMRemoteImportInspection {
  fileName: string;
  fileSize: number;
  confVersion: string;
  passwordRequired: boolean;
  fullFileEncrypted: boolean;
}

interface WormholeMRemoteImportPlan {
  planToken: string;
  folders: number;
  connections: number;
  credentials: number;
  credentialsReused: number;
  sharedCredentials: number;
  sharedCredentialConnections: number;
  skippedUnsupported: number;
  skippedUnsupportedSamples: string[];
  warnings: string[];
  droppedWarnings: number;
  preview: Array<{
    name: string;
    kind: 'folder' | 'connection';
    protocol?: 'ssh' | 'rdp' | 'vnc' | 'smb';
    depth: number;
  }>;
  previewTruncated: boolean;
}

interface WormholeMRemoteImportResult {
  foldersCreated: number;
  connectionsCreated: number;
  credentialsCreated: number;
  credentialsReused: number;
  skippedUnsupported: number;
  warnings: string[];
  droppedWarnings: number;
}

interface WormholeStartupSnapshot {
  auth: WormholeAuthState;
  workspace?: WormholeWorkspaceSnapshot;
  settings: WormholeAppSettings;
  themeMigration: {
    handled: boolean;
    migrated: boolean;
  };
  migration: {
    status: 'completed' | 'already-completed' | 'skipped-non-windows' | 'vault';
    migrated: number;
    missing: number;
  };
  migrationFailed: boolean;
}

interface WormholeStartupUnlock {
  succeeded: boolean;
  message: string;
  workspace?: WormholeWorkspaceSnapshot;
}

interface WormholeBitwardenStartupState {
  serverRegion: WormholeBitwardenCliState['serverRegion'];
  status: WormholeBitwardenCliStatus;
}

interface WormholeLogsInfo {
  currentLogFilePath: string;
  logsDirectoryPath: string;
  logRetentionDays: number;
  logLevel: string;
}

interface WormholeOperationProgress {
  kind: 'backup-export' | 'backup-import' | 'mremote-import';
  phase: string;
  detail: string;
  percent: number;
}

interface WormholeTunnelTestProgress {
  attempt: number;
  phase: string;
  detail: string;
}

interface Window {
  wormhole?: {
    platform: string;
    getPathForFile(file: File): string;
    loadStartup(
      legacyTheme?: import('../electron/theme-settings').AppTheme,
    ): Promise<WormholeStartupSnapshot>;
    unlockStartup(request: WormholeAuthVerificationRequest): Promise<WormholeStartupUnlock>;
    markStartupReady(): void;
    markWorkspaceFailed(): void;
    reportRendererFailure(
      reason: 'uncaught-error' | 'unhandled-rejection' | 'workspace-mount',
    ): void;
    setTitlebarTheme(theme: Exclude<import('../electron/theme-settings').AppTheme, 'system'>): void;
    loadWorkspace(): Promise<WormholeWorkspaceSnapshot>;
    loadWorkspaceNodeNotes(request: { nodeId: string }): Promise<{ notes: string }>;
    selectMRemoteImport(): Promise<WormholeMRemoteImportInspection | null>;
    analyzeMRemoteImport(options: {
      password: string;
      structureOnly: boolean;
      reuseExisting: boolean;
    }): Promise<WormholeMRemoteImportPlan>;
    cancelMRemoteImportAnalysis(): void;
    commitMRemoteImport(options: {
      password: string;
      structureOnly: boolean;
      reuseExisting: boolean;
    }): Promise<WormholeMRemoteImportResult>;
    cancelMRemoteImportCommit(): Promise<boolean>;
    clearMRemoteImport(): void;
    moveWorkspaceNodes(request: {
      nodeIds: string[];
      targetId: string;
      placement: 'inside' | 'before' | 'after';
    }): Promise<{ moved: boolean }>;
    duplicateWorkspaceNode(request: { nodeId: string }): Promise<{ nodeId: string; name: string }>;
    deleteWorkspaceNode(request: { nodeId: string }): Promise<{ deleted: boolean }>;
    deleteWorkspaceNodes(request: { nodeIds: string[] }): Promise<{ deleted: boolean }>;
    showWorkspaceCredentials(request: {
      nodeId: string;
    }): Promise<WormholeWorkspaceCredentialReveal>;
    exportBackup(password: string): Promise<WormholeBackupExportResult | null>;
    cancelBackupExport(): Promise<boolean>;
    selectBackupForImport(): Promise<WormholeBackupImportSelection | null>;
    clearBackupImportSelection(): void;
    importBackup(password: string): Promise<WormholeBackupImportResult>;
    cancelBackupImport(): Promise<boolean>;
    onOperationProgress(listener: (event: WormholeOperationProgress) => void): () => void;
    createWorkspaceNode(request: {
      parentId: string;
      name: string;
      notes?: string;
      kind: 'folder' | 'connection';
      protocol: '' | WormholeProtocol;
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
      rdp?: WormholeWorkspaceRdpSettings;
    }): Promise<{ nodeId: string }>;
    updateWorkspaceNode(request: {
      id: string;
      parentId: string;
      name: string;
      notes?: string;
      kind: 'folder' | 'connection';
      protocol: '' | WormholeProtocol;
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
      rdp?: WormholeWorkspaceRdpSettings;
    }): Promise<{ updated: boolean }>;
    rdpExternalClientRequirement(request: {
      username: string;
      domain: string;
      credentialId?: string;
      inheritedFromNodeId?: string;
    }): Promise<{ required: boolean }>;
    createCredential(request: {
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
    }): Promise<WormholeWorkspaceCredential>;
    updateCredential(request: {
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
    }): Promise<WormholeWorkspaceCredential>;
    selectSshPrivateKey(): Promise<{
      selectionId: string;
      fileName: string;
      suggestedCertificate?: { selectionId: string; fileName: string };
    } | null>;
    selectSshCertificate(): Promise<{ selectionId: string; fileName: string } | null>;
    discardSshCertificateSelection(request: {
      selectionId: string;
    }): Promise<{ discarded: boolean }>;
    discardSshPrivateKeySelection(request: {
      selectionId: string;
    }): Promise<{ discarded: boolean }>;
    deleteCredential(request: { id: string }): Promise<{ deleted: boolean; error?: string }>;
    updateWorkspaceNodeSshSettings(request: {
      nodeId: string;
      sshAutoSudo: boolean | null;
    }): Promise<{ updated: boolean }>;
    listCredentialsForProtocol(
      protocol: 'ssh' | 'rdp' | 'vnc' | 'smb',
    ): Promise<WormholeWorkspaceCredential[]>;
    updateWorkspaceNodeCredential(request: {
      nodeId: string;
      mode: 0 | 1 | 2;
      credentialId: string;
    }): Promise<{ updated: boolean }>;
    updateWorkspaceNodeInlineCredential(request: {
      nodeId: string;
      protocol: 'ssh' | 'rdp' | 'smb';
      username: string;
      domain: string;
      password: string;
    }): Promise<{ updated: boolean }>;
    updateWorkspaceNodeWebSettings(request: {
      nodeId: string;
      httpIgnoreCertErrors: boolean | null;
    }): Promise<{ updated: boolean }>;
    openWebSession(request: {
      sessionId: string;
      attempt: number;
      blank?: true;
      nodeId?: string;
      quickTarget?: import('../electron/vault-quick-target').VaultQuickTarget;
      address?: string;
      port?: number;
      protocol?: 'http' | 'https';
      ignoreCertErrors?: boolean;
      tunnelConfigId?: string;
    }): Promise<WormholeWebTarget>;
    browserBookmarkIcons(
      lookups: import('../electron/browser-bookmark-icons').BookmarkIconLookup[],
    ): Promise<(string | null)[]>;
    onBrowserBookmarkIconsChanged(callback: () => void): () => void;
    browserBookmarkDraft(request: {
      sessionId: string;
      tabId: string;
    }): Promise<import('../electron/web-browser-tabs').BrowserBookmarkDraft>;
    saveBrowserBookmark(
      request: import('../electron/web-browser-tabs').BrowserBookmarkWrite,
    ): Promise<{ id: string }>;
    setWebSessionBounds(request: {
      sessionId: string;
      x: number;
      y: number;
      width: number;
      height: number;
      visible: boolean;
      capturePreview?: boolean;
      previewId?: string;
    }): Promise<string | undefined>;
    commandWebSession(
      request: import('../electron/web-browser-tabs').WebBrowserCommand,
    ): Promise<void>;
    onDismissTreeMenu(listener: () => void): () => void;
    showTreeTooltip(request: import('../electron/tree-tooltip').TreeTooltipRequest): Promise<void>;
    hideTreeTooltip(placement?: 'session-tab'): Promise<void>;
    closeWebSession(sessionId: string): Promise<void>;
    onWebEvent(listener: (event: WormholeWebEvent) => void): () => void;
    updateWorkspaceNodeTunnelSettings(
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
    ): Promise<{ updated: boolean }>;
    enterFortinetIPsecCredential(
      draftId: string,
      field: 'PreSharedKey' | 'Password',
    ): Promise<boolean>;
    discardFortinetIPsecCredentials(draftId: string): Promise<void>;
    createTunnel(
      request: {
        name: string;
        kind: number;
        settings: Record<string, unknown>;
      },
      draftId?: string,
    ): Promise<WormholeTunnelDetails>;
    listTunnels(): Promise<WormholeWorkspaceTunnel[]>;
    getTunnelCapabilities(): Promise<{ openVpn: boolean }>;
    readTunnel(id: string): Promise<WormholeTunnelDetails>;
    updateTunnel(
      request: {
        forgetJumpHostKeySha256?: string;
        id: string;
        name: string;
        kind: number;
        settings: Record<string, unknown>;
      },
      draftId?: string,
    ): Promise<WormholeTunnelDetails>;
    deleteTunnel(id: string): Promise<{ deleted: boolean; error?: string }>;
    testTunnel(request: {
      id: string;
      attempt: number;
      targetHost?: string;
      targetPort?: number;
    }): Promise<{ connected: boolean; error?: string }>;
    cancelTunnelTest(): Promise<{ cancelled: boolean }>;
    onTunnelTestProgress(listener: (event: WormholeTunnelTestProgress) => void): () => void;
    importWatchguardProfile(): Promise<{
      server: string;
      port: number;
      profileOvpn: string;
    } | null>;
    importAzureVpnProfile(): Promise<{
      name?: string;
      settings: Record<string, unknown>;
    } | null>;
    importOvpnProfile(): Promise<{ contents: string } | null>;
    importCiscoProfile(): Promise<{
      host: string;
      port: number;
      group?: string;
      profileName?: string;
    } | null>;
    respondTunnelPrompt(request: {
      leaseId: string;
      promptId: string;
      value: string;
      cancelled: boolean;
    }): Promise<void>;
    respondTunnelRoute(request: {
      leaseId: string;
      promptId: string;
      choice: 'tunnel' | 'direct' | 'cancel';
    }): Promise<void>;
    readAppSettings(): Promise<WormholeAppSettings>;
    setTheme(theme: import('../electron/theme-settings').AppTheme): Promise<{ updated: boolean }>;
    setSshTerminalTheme(
      theme: import('../electron/terminal-theme-settings').SshTerminalTheme,
    ): Promise<{ updated: boolean }>;
    setPromptBeforeTunnelConnect(enabled: boolean): Promise<{ updated: boolean }>;
    setConfirmOnTabClose(enabled: boolean): Promise<{ updated: boolean }>;
    setConfirmOnWindowClose(enabled: boolean): Promise<{ updated: boolean }>;
    setSidebarWidth(width: number): Promise<{ updated: boolean; sidebarWidth: number }>;
    setSidebarPinned(pinned: boolean): Promise<{ updated: boolean }>;
    setConnectionTreeExpansion(state: {
      defaultExpanded: boolean;
      folderIds: string[];
    }): Promise<{ updated: boolean }>;
    reportActiveSessionCount(count: number): void;
    onWindowCloseConfirmationRequested(
      listener: (request: {
        activeSessionCount: number;
        action: 'window' | 'quit';
      }) => boolean | Promise<boolean>,
    ): () => void;
    onWindowCloseRequested(listener: () => Promise<void>): () => void;
    setAutoCopyOnSelect(enabled: boolean): Promise<{ updated: boolean }>;
    setUpdatePreferences(preferences: {
      autoCheckForUpdates?: boolean;
      skippedUpdateVersion?: string | null;
    }): Promise<{ updated: boolean }>;
    updateStatus(): Promise<{
      currentVersion: string;
      result: WormholeUpdateCheckResult | null;
    }>;
    claimVisualChangelog(hasChangelog: boolean): Promise<{ claimed: boolean }>;
    checkForUpdates(): Promise<WormholeUpdateCheckResult>;
    downloadUpdate(request: {
      installerUrl: string;
      installerFileName: string;
      installerSha256?: string;
      installerSize?: number | null;
    }): Promise<string>;
    installUpdate(installerPath: string): Promise<{ appWillQuit: boolean }>;
    openExternal(url: string): Promise<void>;
    openTerminalLink(url: string): Promise<void>;
    onUpdateResult(listener: (result: WormholeUpdateCheckResult) => void): () => void;
    onUpdateProgress(
      listener: (progress: { downloaded: number; total: number }) => void,
    ): () => void;
    readLogsInfo(): Promise<WormholeLogsInfo>;
    setLogRetentionDays(days: number): Promise<{ updated: boolean; logRetentionDays: number }>;
    setLogLevel(level: string): Promise<{ updated: boolean; logLevel: string }>;
    openCurrentLogFile(): Promise<{ opened: boolean }>;
    openLogsFolder(): Promise<{ opened: boolean }>;
    readVaultBitwardenInstallation(): Promise<
      import('../electron/vault-bitwarden-installation').BitwardenInstallationPlan
    >;
    vaultBitwardenCLIAvailable(): Promise<boolean>;
    unlockVaultBitwardenCLI(): Promise<{ unlocked: true }>;
    cleanupVaultBitwardenInstallations(): Promise<
      import('../electron/vault-bitwarden-installation').BitwardenInstallationRevision
    >;
    installVaultBitwardenZip(): Promise<
      import('../electron/vault-bitwarden-installation').BitwardenInstallationPlan | null
    >;
    installVaultBitwardenFolder(): Promise<
      import('../electron/vault-bitwarden-installation').BitwardenInstallationPlan | null
    >;
    readBitwardenExtension(): Promise<WormholeBitwardenExtensionState>;
    setBitwardenExtensionEnabled(enabled: boolean): Promise<WormholeBitwardenExtensionState>;
    installBitwardenExtension(): Promise<WormholeBitwardenExtensionState>;
    ensureBitwardenExtension(): Promise<WormholeBitwardenExtensionState>;
    importBitwardenExtensionZip(): Promise<WormholeBitwardenExtensionState | null>;
    importBitwardenExtensionFolder(): Promise<WormholeBitwardenExtensionState | null>;
    readBitwardenCli(): Promise<WormholeBitwardenCliState>;
    readBitwardenStartupState(): Promise<WormholeBitwardenStartupState | null>;
    setBitwardenCliEnabled(enabled: boolean): Promise<WormholeBitwardenCliState>;
    setBitwardenCliConfig(config: {
      path: string;
      serverRegion: number;
    }): Promise<WormholeBitwardenCliState>;
    installBitwardenCli(): Promise<WormholeBitwardenCliState>;
    refreshBitwardenCliStatus(): Promise<WormholeBitwardenCliStatus>;
    loginBitwardenCli(request: {
      email: string;
      masterPassword: string;
      authenticatorCode?: string;
      serverRegion: number;
    }): Promise<{ loggedIn: boolean }>;
    unlockBitwardenCli(masterPassword: string): Promise<{ unlocked: boolean }>;
    logoutBitwardenCli(): Promise<{ loggedOut: boolean }>;
    syncBitwardenCli(): Promise<{
      lastSyncUtc: string;
      lastSyncStatus: string;
      availableCount: number;
      usedCache: boolean;
      lastSyncError?: string;
    }>;
    searchBitwardenItems(query: string): Promise<{ items: WormholeBitwardenLoginItem[] }>;
    nodeUsesBitwarden(request: {
      nodeId: string;
      protocol: 'ssh' | 'rdp' | 'vnc' | 'smb';
    }): Promise<{ bitwarden: boolean }>;
    openBitwardenPopup(request: {
      sessionId: string;
      anchor: { x: number; y: number; width: number; height: number };
    }): Promise<{ open: boolean }>;
    closeBitwardenPopup(sessionId: string): Promise<{ open: false }>;
    onBitwardenPopupState(
      listener: (state: { sessionId: string; open: boolean }) => void,
    ): () => void;
    openSshSession(request: {
      mode?: 'terminal' | 'sftp' | 'smb';
      sessionId: string;
      nodeId?: string;
      quickTarget?: import('../electron/vault-quick-target').VaultQuickTarget;
      host?: string;
      port?: number;
      username?: string;
      password?: string;
      credentialId?: string;
      autoSudo?: boolean;
      tunnelConfigId?: string;
      columns: number;
      rows: number;
      manualCredentials?: boolean;
      keyPassphrase?: string;
      manualKeyPassphrase?: boolean;
    }): Promise<WormholeSshConnected>;
    trustSshHostKey(request: {
      sessionId: string;
      nodeId: string;
      expected: string;
      received: string;
    }): Promise<WormholeSshConnected>;
    sendSshInput(sessionId: string, data: string, paste?: boolean): Promise<void>;
    pasteClipboardToSsh(sessionId: string): Promise<{ pasted: boolean }>;
    resizeSshSession(sessionId: string, columns: number, rows: number): Promise<void>;
    readSftpEditorSettings(): Promise<WormholeSftpEditorSettings>;
    writeSftpEditorSettings(settings: WormholeSftpEditorSettings): Promise<{ updated: boolean }>;
    sftpEdit(sessionId: string, request: WormholeSftpEditRequest): Promise<WormholeSftpEditEvent>;
    prepareSftpEditClose(sessionId: string): Promise<boolean>;
    shareSftpSession(sourceId: string, sessionId: string): Promise<unknown>;
    listSftpTree(
      sessionId: string,
      pane: 'local' | 'remote',
      path: string,
      requestId: string,
    ): Promise<void>;
    openSftpBrowser(sessionId: string, requestId?: string): Promise<void>;
    listSftpDirectory(sessionId: string, path: string, requestId?: string): Promise<void>;
    listLocalSftpDirectory(sessionId: string, path: string, requestId: string): Promise<void>;
    operateSftp(
      sessionId: string,
      request: {
        requestId: string;
        pane: 'local' | 'remote';
        operation: 'mkdir' | 'file' | 'delete' | 'rename' | 'open';
        path: string;
        destinationPath?: string;
      },
    ): Promise<void>;
    startSftpTransfer(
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
    ): Promise<void>;
    decideSftpConflict(
      sessionId: string,
      transferId: string,
      itemId: string,
      decision: 'overwrite' | 'skip',
      applyToAll: boolean,
    ): Promise<void>;
    cancelSftpTransfer(sessionId: string, transferId: string, itemId?: string): Promise<void>;
    closeSftpBrowser(sessionId: string): Promise<void>;
    closeSshSession(sessionId: string): Promise<void>;
    acknowledgeSshTerminal(sessionId: string, sequence: number): void;
    onSshEvent(listener: (event: WormholeSshEvent) => void): () => void;
    openSerialSession(request: {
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
    }): Promise<{
      sessionId: string;
      portName: string;
      baudRate: number;
      dataBits: number;
      stopBits: number;
      parity: number;
      flowControl: number;
    }>;
    sendSerialInput(sessionId: string, data: string): Promise<void>;
    resizeSerialSession(sessionId: string, columns: number, rows: number): Promise<void>;
    closeSerialSession(sessionId: string): Promise<void>;
    onSerialEvent(listener: (event: WormholeSerialEvent) => void): () => void;
    getAuthState(): Promise<WormholeAuthState>;
    readVaultSftpRecoveryScopes(
      after?: string,
    ): Promise<import('../electron/vault-sftp-recovery.js').VaultRecoveryScopes>;
    vaultSftpRecovery(
      request: import('../electron/vault-sftp-recovery.js').VaultRecoveryRequest,
    ): Promise<import('../electron/vault-sftp-recovery.js').VaultRecoveryRecords>;
    getVaultStatus(): Promise<import('../electron/vault-contract.js').VaultStatus>;
    getVaultDescriptor(): Promise<import('../electron/vault-contract.js').VaultDescriptor | null>;
    loadVaultCatalog(): Promise<import('../electron/vault-contract.js').VaultCatalog>;
    loadVaultWorkspace(): Promise<import('../electron/vault-workspace.js').VaultWorkspace>;
    onVaultLocked(callback: () => void): () => void;
    loadVaultStartup(): Promise<import('../electron/vault-contract.js').VaultStartupMetadata>;
    readVaultMigrationReport(
      request: import('../electron/vault-migration.js').VaultMigrationSelection,
    ): Promise<import('../electron/vault-migration.js').VaultMigrationReport>;
    decideVaultMigration(
      request: import('../electron/vault-migration.js').VaultMigrationDecision,
    ): Promise<import('../electron/vault-folder.js').VaultFolderResult>;
    editVaultTunnel(
      selection: import('../electron/vault-tunnel').VaultTunnelSelection | null,
    ): Promise<import('../electron/vault-tunnel').VaultTunnelResult | null>;
    deleteVaultTunnel(
      selection: import('../electron/vault-tunnel').VaultTunnelSelection,
    ): Promise<import('../electron/vault-tunnel').VaultTunnelDeleteResult>;
    showVaultCredentials(
      request: import('../electron/vault-notes.js').VaultNotesSelection,
    ): Promise<void>;
    showVaultNotes(
      request: import('../electron/vault-notes.js').VaultNotesSelection,
    ): Promise<void>;
    editVaultCredential(
      request: import('../electron/vault-credential').VaultCredentialRequest,
    ): Promise<import('../electron/vault-credential').VaultCredentialResult>;
    deleteVaultCredential(
      request: import('../electron/vault-credential').VaultCredentialSelection,
    ): Promise<import('../electron/vault-credential').VaultCredentialDeleteResult>;
    saveVaultConnection(
      request: import('../electron/vault-connection').VaultConnectionInput,
    ): Promise<import('../electron/vault-folder').VaultFolderResult>;
    saveVaultFolder(
      request: import('../electron/vault-folder').VaultFolderRequest,
    ): Promise<import('../electron/vault-folder').VaultFolderResult>;
    duplicateVaultConnection(
      request: import('../electron/vault-node-duplicate.js').VaultNodeDuplicateRequest,
    ): Promise<import('../electron/vault-node-duplicate.js').VaultNodeDuplicateResult>;
    moveVaultNodes(
      request: import('../electron/vault-node-move.js').VaultNodeMoveRequest,
    ): Promise<import('../electron/vault-node-move.js').VaultNodeMoveResult>;
    deleteVaultNodes(
      request: import('../electron/vault-node-delete.js').VaultNodeDeleteRequest,
    ): Promise<import('../electron/vault-node-delete.js').VaultNodeDeleteResult>;
    createVault(): Promise<boolean>;
    recoverSharedWorkspace(): Promise<
      import('../electron/vault-shared-unlock.ts').SharedVaultSessionAdmission | null
    >;
    openSharedRecoveryBackup(): Promise<void>;
    openSharedAccountReset(): Promise<void>;
    openSharedAdministration(nodeId?: string): Promise<void>;
    prepareSharedWorkspaceRestore(): Promise<void>;
    createSharedWorkspace(): Promise<
      import('../electron/vault-shared-setup-contract.ts').SharedSetupCompletion | undefined
    >;
    protectExistingWorkspace(): Promise<boolean>;
    databaseEncryptionAvailable(): Promise<boolean>;
    encryptVaultDatabase(): Promise<boolean>;
    localVaultBackupAvailable(): Promise<boolean>;
    exportLocalVaultBackup(): Promise<boolean>;
    restoreLocalVaultBackup(): Promise<boolean>;
    prepareLegacyVault(): Promise<boolean>;
    prepareLegacyUnprotectedVault(): Promise<boolean>;
    resumeVaultMigration(): Promise<boolean>;
    resumeVaultRootRotation(): Promise<boolean>;
    resumeVaultOSMigration(): Promise<boolean>;
    upgradeVaultProtection(): Promise<boolean>;
    openUnprotectedVault(): Promise<boolean>;
    createUnprotectedVault(): Promise<boolean>;
    loadVaultProtection(): Promise<{ protected: boolean }>;
    getVaultSecurityProfile(): Promise<import('../electron/vault-security.js').VaultProfileStatus>;
    tightenLocalVaultProfile(): Promise<void>;
    tightenSharedVaultProfile(): Promise<void>;
    onVaultSecurityProfileChanged(callback: () => void): () => void;
    prepareUnprotectedVaultProtection(): Promise<boolean>;
    readSharedConnectionContext(
      nodeId: string,
    ): Promise<import('../electron/vault-shared-connection.js').SharedConnectionContext>;
    loadSharedCatalogPage(
      request: import('../electron/vault-shared-catalog.js').SharedCatalogRequest,
    ): Promise<import('../electron/vault-shared-catalog.js').SharedCatalogPage>;
    editSharedNode(
      request: import('../electron/vault-shared-node-edit.js').SharedNodeEditRequest,
    ): Promise<import('../electron/vault-shared-node-edit.js').SharedNodeEditReply>;
    renewSharedServerCertificate(
      request: import('../electron/vault-shared-setup-contract.js').SharedCertificateRenewalRequest,
    ): Promise<import('../electron/vault-shared-setup-contract.js').SharedCertificateRenewalResult>;
    sharedWorkspaceCA(
      request: import('../electron/vault-shared-setup-contract.js').SharedWorkspaceCARequest,
    ): Promise<import('../electron/vault-shared-setup-contract.js').SharedWorkspaceCAResult>;
    exportSharedTLSBundle(): Promise<boolean | null>;
    refreshSharedRecoveryKit(): Promise<
      import('../electron/vault-shared-unlock.js').SharedRecoveryKitRefresh | null
    >;
    loadSharedChanges(
      request: import('../electron/vault-shared-catalog.js').SharedChangesRequest,
    ): Promise<import('../electron/vault-shared-catalog.js').SharedChanges>;
    onSharedCatalogChanged(callback: () => void): () => void;
    authenticateSharedVault(
      mode: 'admit' | 'recover-password' | 'recover-enrollment' | 'join-initial',
    ): Promise<
      | import('../electron/vault-shared-unlock.js').SharedVaultSessionAdmission
      | import('../electron/vault-shared-unlock.js').SharedVaultRecovery
      | null
    >;
    unlockVault(
      request: import('../electron/vault-unlock.js').VaultUnlockInput,
    ): Promise<import('../electron/vault-contract.js').VaultLocalUnlockResult>;
    vaultPresenceStatus(): Promise<
      import('../electron/vault-presence.js').VaultPresenceStatus | null
    >;
    unlockVaultPresence(
      request: import('../electron/vault-presence.js').VaultPresenceSelection,
    ): Promise<import('../electron/vault-presence.js').VaultPresenceUnlockOutcome>;
    configureVaultPresence(
      action: import('../electron/vault-presence.js').VaultPresenceAction,
    ): Promise<import('../electron/vault-presence.js').VaultPresenceChange>;
    verifyAuth(request: WormholeAuthVerificationRequest): Promise<WormholeAuthVerification>;
    setAuthSecret(request: WormholeAuthSecretRequest): Promise<WormholeAuthState>;
    updateAuthSettings(request: WormholeAuthSettingsRequest): Promise<WormholeAuthState>;
    lockAuthentication(): Promise<void>;
    checkWindowsHello(): Promise<WormholeHelloStatus>;
    verifyWindowsHello(): Promise<WormholeAuthVerification>;
    getSystemIdleSeconds(): Promise<{ seconds: number }>;
    mcpStatus(): Promise<WormholeMcpStatus>;
    startMcp(port: number): Promise<WormholeMcpStatus>;
    stopMcp(): Promise<WormholeMcpStatus>;
    setMcpPort(port: number): Promise<WormholeMcpStatus>;
    setMcpApprovalMode(mode: WormholeMcpApprovalMode): Promise<WormholeMcpStatus>;
    getMcpToken(): Promise<string>;
    regenerateMcpToken(): Promise<string>;
    respondMcpApproval(requestId: string, approved: boolean): Promise<void>;
    revokeMcpSessionAccess(sessionId: string): Promise<void>;
    onMcpApproval(listener: (event: WormholeMcpApprovalEvent) => void): () => void;
    sendVncCommand(command: WormholeVncCommand): Promise<WormholeBackendResponse>;
    onBackendEvent(listener: (event: WormholeBackendEvent) => void): () => void;
    sendRdpInput(request: {
      sessionId: string;
      lifecycleId: string;
      input: import('../electron/rdp-framebuffer').RdpInput;
    }): Promise<void>;
    openVaultRdpSession(
      request: import('../electron/vault-rdp-ipc').VaultRdpOpenRequest,
    ): Promise<WormholeRdpBackendEvent>;
    startRdpSession(request: {
      sessionId: string;
      profile: WormholeRdpProfile;
      bounds?: WormholeRdpSurfaceRect;
      manualCredentials?: boolean;
    }): Promise<WormholeRdpBackendEvent>;
    getRdpSystemClientCapability(request: { nodeId: string }): Promise<{ supported: boolean }>;
    openRdpInSystemClient(request: {
      sessionId: string;
      nodeId: string;
    }): Promise<
      | { ok: true; event: WormholeRdpBackendEvent }
      | { ok: false; lifecycleCommitted: boolean; error: string }
    >;
    resizeRdpSession(request: {
      sessionId: string;
      bounds?: WormholeRdpSurfaceRect;
    }): Promise<WormholeRdpBackendEvent>;
    commandRdpSession(request: {
      sessionId: string;
      operation: 'show' | 'hide' | 'focus' | 'disconnect';
      bounds?: WormholeRdpSurfaceRect;
    }): Promise<WormholeRdpBackendEvent>;
    onRdpEvent(listener: (event: WormholeRdpBackendEvent) => void): () => void;
  };
}
