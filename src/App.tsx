import { clearSecretInput, takeOneShotSecret } from './secret-input';
import { sshConnectRequest, vaultSshQuickTarget, type SshStartRequest } from './ssh-connect';
import { vaultWebQuickTarget, webConnectRequest } from './web-connect';
import { vaultVncQuickTarget } from './vnc-connect';
import { vaultRdpConnectRequest, vaultRdpQuickTarget } from './rdp-connect';
import { fileSessionMode, isFileBrowserProtocol } from './file-protocol';
import { VaultBitwardenInstallation } from './components/VaultBitwardenInstallation';
import {
  tunnelKinds,
  tunnelKindLabel,
  tunnelEditorFields,
  tunnelDefaultSettings,
  type TunnelField,
} from './tunnel-editor-schema';
import type { VaultCredentialRequest } from '../electron/vault-credential';
import { VaultMigrationChoices } from './components/VaultMigrationChoices';
import { VaultProtectionNotice } from './components/VaultProtectionNotice';
import { useTunnelCapabilities } from './tunnel-capabilities';
import { vaultDeleteSelection } from './vault-delete-selection';
import { SftpEditorSettings, SftpRecoveryNotice } from './components/SftpEditors';
import { SftpConnectionIcon } from './components/SftpConnectionIcon';
import { ProtocolIcon } from './components/ProtocolIcon';
import {
  SftpBrowserSurface,
  type SftpPaneKind,
  type SftpOperation,
  type SftpTransferDirection,
} from './components/SftpBrowser';
import { sshTerminal, retainSshTerminals } from './xterm-terminal';
import { SshThemeSettings, useSshTerminalTheme } from './components/SshThemeSettings';
import {
  lazy,
  createContext,
  useContext,
  startTransition,
  Suspense,
  useCallback,
  useDeferredValue,
  useEffect,
  useEffectEvent,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type Dispatch,
  type SetStateAction,
  type ComponentProps,
  type ComponentType,
  type CSSProperties,
  type DragEvent,
  type FormEvent,
  type KeyboardEvent as ReactKeyboardEvent,
  type ReactNode,
  type RefObject,
} from 'react';
import { flushSync } from 'react-dom';
import { Tabs as TabsPrimitive } from 'radix-ui';
import './index.css';
import { authenticationIdleSeconds } from './auth-idle';
import { VaultPresenceSettings } from './VaultPresenceSettings';
import { VaultSecurityProfile } from './VaultSecurityProfile';
import { McpApprovalDialog } from './components/McpApprovalDialog';
import { TerminalLinkDialog } from './components/TerminalLinkDialog';
import { TunnelProviderIcon } from './components/TunnelProviderIcon';
import { UpdateNotification } from './components/UpdateNotification';
import { VisualChangelog } from './components/VisualChangelog';
import { AppTitlebar } from './components/AppTitlebar';
import {
  BrowserActionsContext,
  collectBrowserBookmarks,
  useBrowserBookmarkIcons,
  type BrowserBookmarkEntry,
  type BrowserBookmarksView,
} from './browser-bookmarks';
import { BrowserBookmarks } from './components/BrowserBookmarks';
import type { BrowserBookmarkWrite } from '../electron/web-browser-tabs';
import { SidebarLayout } from './components/SidebarLayout';
import { SessionTabSearch } from './components/SessionTabSearch';
import { SidebarNavigation } from './components/SidebarNavigation';
import { sidebarNavigationItems, type SidebarPage } from './sidebar-navigation';
import {
  applySessionMcpAccess,
  canDisconnectSessionAiAgent,
  sessionTabPresentation,
} from './session-tab-state';
import { backupExportPasswordIsValid, backupExportRequiresEncryption } from './backup-state';
import bitwardenIcon from '../Assets/Bitwarden/bitwarden-icon.png';
import {
  buildConnectionCredentialSelectionOptions,
  sshCertificateExpiry,
  connectionEditorCredentialSelectionIsComplete,
  connectionCredentialSelectionAfterSavedToggle,
  connectionInlinePasswordAction,
  connectionInlinePasswordPlaceholder,
  connectionUsesSavedCredentials,
  buildCredentialListProjection,
  credentialSelectionAfterSelectAll,
  credentialCanUseProtocol,
  effectiveSshAutoSudoMode,
  isCredentialProtocol,
  mergeCredential,
  sshAutoSudoAvailable,
  sshAuthenticationTypeForCredential,
  filterCredentialsByAuthentication,
  type CredentialKind,
  type CredentialSourceFilter,
  type SshAuthenticationType,
} from './credential-state';
import {
  createLogLevelSaveState,
  drainLogLevelChanges,
  isLogLevel,
  type LogLevel,
} from './log-level-settings';
import {
  bitwardenCliAuthMode,
  bitwardenCliIsLoggedIn,
  bitwardenCliServerRegionCode,
  formatBitwardenAuthenticationError,
  formatBitwardenCurrentServerLabel,
  formatBitwardenLoginStatus,
  formatBitwardenSyncResult,
  formatBitwardenVaultStatus,
} from './bitwarden-cli-view';
import { copyTextToClipboard } from './clipboard';
import { isWormholeShortcutSuppressed, markWormholeShortcutSuppressed } from './app-shortcuts';
import { buildMcpConfig, type McpClient } from './mcp-config';
import {
  installCheckedUpdate,
  isUpdateInstallable,
  macUpdateInstructions,
  shouldShowReleaseNotes,
  shouldOfferUpdate,
  updateStatusMessage,
} from './update-state';
import { NativeTerminalSurface } from './components/NativeTerminalSurface';
import {
  applySshTerminalFrame,
  encodeTerminalData,
  type RenderedTerminalFrame,
} from './native-terminal-frame';
import {
  failedSshReconnectState,
  reconnectingSshState,
  settlesSshHostKeyTrustAttempt,
} from './ssh-reconnect-state';
import {
  canSplitSession,
  createSessionLayout,
  focusSessionPane,
  moveSession,
  reconcileSessionLayout,
  restoreSessionFullView,
  selectSession,
  sessionPaneRects,
  sessionPanes,
  sessionSplitDividers,
  setSessionSplitRatio,
  splitSession,
  type SessionLayoutEdge,
  type SessionLayoutState,
  type SessionPane,
  type SessionPaneRect,
  type SessionSplitDivider,
} from './session-layout';
import { newSessionToken } from './session-token';
import {
  filterListSearchIndex,
  listSearchResultsArePending,
  normalizeListSearch,
} from './list-search';
import {
  shouldApplySftpClosed,
  shouldApplySftpError,
  shouldApplySftpFailure,
  shouldApplySftpReady,
  shouldFinishSftpClose,
  shouldRefreshSftpPane,
  nextSftpOperationRefreshRequests,
  applySftpTransferEvent,
  removeSftpTransferRow,
  sftpTransferItemKey,
  type SftpBrowserState,
  type SftpPaneState,
} from './sftp-state';
import {
  AlertCircle,
  ArrowRightLeft,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Check,
  Copy,
  Database,
  Download,
  FileText,
  FlaskConical,
  Folder,
  FolderOpen,
  FolderPlus,
  Info,
  KeyRound,
  ListFilter,
  LoaderCircle,
  Lock,
  Maximize2,
  Monitor,
  MoreHorizontal,
  Network,
  Pencil,
  Plus,
  Power,
  Bot,
  Puzzle,
  RefreshCcw,
  Shield,
  SlidersHorizontal,
  Terminal,
  Trash2,
  Upload,
  TriangleAlert,
  X,
  XCircle,
  Zap,
} from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import { Checkbox } from '@/components/ui/checkbox';
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible';
import {
  ContextMenu,
  ContextMenuContent,
  ContextMenuItem,
  ContextMenuSeparator,
  ContextMenuTrigger,
  useContextMenuOverlayOpen,
} from '@/components/ui/context-menu';
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { useConfirmationDialog } from '@/components/ui/confirmation-dialog';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { Input } from '@/components/ui/input';
import { SearchField } from '@/components/SearchField';
import { PasswordInput } from '@/components/ui/password-input';
import { Kbd } from '@/components/ui/kbd';
import { Label } from '@/components/ui/label';
import { NavigationItem } from '@/components/ui/navigation-item';
import { ScrollArea } from '@/components/ui/scroll-area';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { Textarea } from '@/components/ui/textarea';
import {
  Sidebar,
  SidebarContent,
  SidebarHeader,
  SidebarProvider,
  SidebarInset,
} from '@/components/ui/sidebar';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import {
  TextTooltip,
  Tooltip,
  TooltipContent,
  TooltipFocusSuppressionContext,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import { getTreeRowStyles, treeIndentStep } from './tree-layout';
import { keepHorizontalItemVisible, revealHorizontalItem } from './horizontal-scroll';
import { findParentFolderId } from './tree-parent';
import { WorkspaceRefreshCoordinator } from './workspace-refresh';
import {
  canonicalizeConnectionTreeNodeIds,
  isEditableConnectionTreeShortcutTarget,
  resolveConnectionTreeShortcut,
  resolveVisibleConnectionTreeSelection,
} from './tree-shortcuts';
import {
  connectionProtocolSupportsTunnel,
  connectionTypeForProtocol,
  connectionProtocolForType,
  connectionProtocolForAddress,
  quickConnectStartsImmediately,
  quickConnectTunnelId,
  type QuickConnectProtocol,
  type ConnectionType,
} from './quick-connect-state';
import {
  connectionEditCanRestartSession,
  connectionEditRequiresReconnect,
} from './connection-edit-state';
import { KeyedRetryQueue } from './keyed-retry-queue';
import {
  isBitwardenUnlockError,
  isSshHostKeyMismatchError,
  requiresRdpCredentialPrompt,
  requiresSshKeyPassphrasePrompt,
  requiresSshCertificateReplacement,
  sshCredentialPromptTarget,
} from './runtime-credential-errors';
import { RdpSurface } from './components/RdpSurface';
import {
  BrowserConnectionLoading,
  ConnectionLoading,
  ConnectionTransition,
} from './components/ConnectionTransition';
import { SearchableCombobox, type SearchableComboboxOption } from './components/SearchableCombobox';
import { VirtualCardGrid } from './components/VirtualCardGrid';
import { applyTheme, getSystemTheme, isTheme, type Theme } from './theme';
import {
  applyRdpBackendEvent,
  applyRdpSystemClientOpenFailure,
  type RdpUiStatus,
} from './rdp-state';
import { type SftpTransferItem } from './sftp-dnd';
import { cn } from '@/lib/utils';
import {
  treeContextMenuItems,
  type TreeContextMenuAction,
  type TreeContextMenuKind,
} from '../electron/tree-context-menu';
import { WebSessionAttemptTracker } from '../electron/web-session-attempt';
import {
  canDisconnectRemoteDesktopSession,
  canOpenRdpSystemClient,
  connectedTabCloseMessage,
  disconnectedRemoteDesktopState,
  isSessionActive,
  nextSelectedSessionId,
  reconnectingVncState,
  sessionRuntimeRetryKeys,
  SessionCloseGate,
  SessionResourceReleaseGate,
  shouldConfirmConnectedTabClose,
} from './session-lifecycle';
import { createDebouncedSidebarWriter, normalizeSidebarWidth } from './sidebar-settings';
import {
  connectionTreeFolderIsExpanded,
  createConnectionTreeExpansionWriter,
  filterConnectionTree,
  indexConnectionTree,
  projectVisibleConnectionTree,
  reconcileExpandedFolderIds,
  restoreExpandedFolderIds,
  serializeConnectionTreeExpansion,
  shouldRenderConnectionTreeChildren,
  updateConnectionTreeSearchExpansion,
} from './connection-tree-state';
import {
  browserHomePageForEditor,
  connectionAddressForProtocolChange,
  savedConnectionAddressForEditor,
} from './web-address';
import {
  appendTunnelTestLog,
  isTunnelTestCancellation,
  isTunnelTestNotice,
  missingTunnelFields,
  normalizeTunnelEditorSettings,
  tunnelKindAvailable,
  parseTunnelProbeTarget,
  tunnelTestPhaseLabel,
  tunnelModeFor,
  tunnelValueFor,
  updateTunnelEditorSetting,
  userFacingTunnelError,
  watchguardEditorSettingsFromDetails,
  watchguardUsesSso,
  type TunnelMode,
} from './tunnel-state';
import { SshTunnelFields } from './components/SshTunnelFields';
import { fortinetIPsecEditorSettings, fortinetIPsecFieldVisible } from './fortinet-ipsec-state';
import {
  filterSettingsCategories,
  isSettingsTabId,
  resolveVisibleSettingsTab,
  settingsCategoryById,
  type SettingsTabId,
} from './settings-navigation';

const MRemoteImportDialog = lazy(() =>
  import('./components/MRemoteImportDialog').then((module) => ({
    default: module.MRemoteImportDialog,
  })),
);
const VncSurface = lazy(() =>
  import('./components/VncSurface').then((module) => ({
    default: module.VncSurface,
  })),
);
const WebSurface = lazy(() =>
  import('./components/WebSurface').then((module) => ({
    default: module.WebSurface,
  })),
);

type Protocol = QuickConnectProtocol;
type CredentialProtocol = Extract<Protocol, 'ssh' | 'rdp' | 'vnc' | 'smb'>;
type AutoSudoMode = 'inherit' | 'on' | 'off';
type CredentialSelection = 'inherit' | 'none' | string;
type FolderForm = {
  name: string;
  sshAutoSudo: AutoSudoMode;
  tunnel: TunnelMode;
  credential: CredentialSelection;
};

function blankFolderForm(): FolderForm {
  return {
    name: '',
    sshAutoSudo: 'inherit',
    tunnel: 'inherit',
    credential: 'inherit',
  };
}
type NavItem = SidebarPage;
type AuthPromptKind = 'lock' | 'confirmation';

type SerialSettings = {
  baudRate: number;
  dataBits: number;
  stopBits: number;
  parity: number;
  flowControl: number;
};

const defaultSerialSettings: SerialSettings = {
  baudRate: 9600,
  dataBits: 8,
  stopBits: 1,
  parity: 0,
  flowControl: 0,
};

const defaultRdpSettings: WormholeWorkspaceRdpSettings = {
  domain: '',
  screenSize: 'fitToWindow',
  fullScreen: false,
  colorDepth: 32,
  useAllMonitors: false,
  audioMode: 0,
  audioCaptureMode: 0,
  keyboardHookMode: 2,
  redirectClipboard: true,
  redirectPrinters: false,
  redirectSmartCards: false,
  redirectPorts: false,
  redirectDevices: false,
  redirectDrives: '',
  connectionSpeed: 7,
  desktopBackground: true,
  fontSmoothing: true,
  desktopComposition: true,
  windowDrag: true,
  menuAnimation: true,
  visualStyles: true,
  bitmapCaching: true,
  autoReconnect: true,
  serverAuthentication: 2,
  gatewayUsageMethod: 0,
  gatewayHostname: '',
  gatewayCredentialId: '',
  gatewayBypassLocal: true,
  gatewayUseSameCreds: false,
  useExternalClient: false,
};

const rootFolderSelectionValue = '__wormhole-root__';

function serialSettingsFromNode(
  node: Pick<
    TreeNode,
    'serialBaudRate' | 'serialDataBits' | 'serialStopBits' | 'serialParity' | 'serialFlowControl'
  >,
): SerialSettings {
  return {
    baudRate:
      node.serialBaudRate && node.serialBaudRate > 0
        ? node.serialBaudRate
        : defaultSerialSettings.baudRate,
    dataBits:
      node.serialDataBits && node.serialDataBits >= 5 && node.serialDataBits <= 8
        ? node.serialDataBits
        : defaultSerialSettings.dataBits,
    stopBits:
      node.serialStopBits === 1 || node.serialStopBits === 2 || node.serialStopBits === 3
        ? node.serialStopBits
        : defaultSerialSettings.stopBits,
    parity:
      node.serialParity !== undefined && node.serialParity >= 0 && node.serialParity <= 4
        ? node.serialParity
        : defaultSerialSettings.parity,
    flowControl:
      node.serialFlowControl !== undefined &&
      node.serialFlowControl >= 0 &&
      node.serialFlowControl <= 3
        ? node.serialFlowControl
        : defaultSerialSettings.flowControl,
  };
}

type AuthPromptRequest = {
  kind: AuthPromptKind;
  reason: string;
  autoWindowsHello: boolean;
};

type TreeNode = {
  id: string;
  rowVersion?: string;
  name: string;
  notes?: string;
  kind: 'folder' | 'connection';
  protocol?: Protocol;
  host?: string;
  port?: number;
  username?: string;
  hasInlineCredential?: boolean;
  rdp?: WormholeWorkspaceRdpSettings;
  serialBaudRate?: number;
  serialDataBits?: number;
  serialStopBits?: number;
  serialParity?: number;
  serialFlowControl?: number;
  httpIgnoreCertErrors?: boolean;
  httpPath?: string;
  browserBookmark?: WormholeWorkspaceNode['browserBookmark'];
  browserBookmarks?: WormholeWorkspaceNode['browserBookmarks'];
  sshAutoSudo?: boolean | null;
  tunnelEnabled?: boolean | null;
  tunnelConfigId?: string;
  credentialMode?: number;
  credentialId?: string;
  persisted?: boolean;
  children?: TreeNode[];
};

function autoSudoModeFor(value: boolean | null | undefined): AutoSudoMode {
  return value === true ? 'on' : value === false ? 'off' : 'inherit';
}

function autoSudoValueFor(mode: AutoSudoMode): boolean | null {
  return mode === 'on' ? true : mode === 'off' ? false : null;
}

type DropPlacement = 'inside' | 'before' | 'after';

function findTreeNode(nodes: TreeNode[], nodeId: string): TreeNode | undefined {
  for (const node of nodes) {
    if (node.id === nodeId) return node;
    if (node.children) {
      const match = findTreeNode(node.children, nodeId);
      if (match) return match;
    }
  }

  return undefined;
}

function matchesMcpOpenConnectionApproval(
  node: TreeNode | undefined,
  approval: WormholeMcpApproval,
): node is TreeNode & { kind: 'connection'; protocol: Protocol } {
  return Boolean(
    node &&
    approval.approvalKind === 'open_connection' &&
    approval.connectionId === node.id &&
    node.kind === 'connection' &&
    node.persisted === true &&
    node.protocol === approval.protocol &&
    node.name === approval.title,
  );
}

function containsTreeNode(node: TreeNode, nodeId: string): boolean {
  return Boolean(
    node.children?.some((child) => child.id === nodeId || containsTreeNode(child, nodeId)),
  );
}

function collectTreeNodeIds(node: TreeNode): string[] {
  return [node.id, ...(node.children?.flatMap(collectTreeNodeIds) ?? [])];
}

function extractTreeNodes(
  nodes: TreeNode[],
  nodeIds: ReadonlySet<string>,
): { nodes: TreeNode[]; extracted: TreeNode[] } {
  const extracted: TreeNode[] = [];
  const remaining = nodes.flatMap((node) => {
    if (nodeIds.has(node.id)) {
      extracted.push(node);
      return [];
    }

    if (!node.children) return [node];

    const childResult = extractTreeNodes(node.children, nodeIds);
    extracted.push(...childResult.extracted);
    return [{ ...node, children: childResult.nodes }];
  });

  return { nodes: remaining, extracted };
}

function insertIntoTreeFolder(
  nodes: TreeNode[],
  folderId: string,
  children: TreeNode[],
): TreeNode[] {
  return nodes.map((node) => {
    if (node.id === folderId) {
      return { ...node, children: [...(node.children ?? []), ...children] };
    }

    return node.children
      ? {
          ...node,
          children: insertIntoTreeFolder(node.children, folderId, children),
        }
      : node;
  });
}

function insertRelativeToTreeNode(
  nodes: TreeNode[],
  targetId: string,
  children: TreeNode[],
  placement: Exclude<DropPlacement, 'inside'>,
): TreeNode[] {
  const targetIndex = nodes.findIndex((node) => node.id === targetId);
  if (targetIndex >= 0) {
    const next = [...nodes];
    next.splice(targetIndex + (placement === 'after' ? 1 : 0), 0, ...children);
    return next;
  }

  return nodes.map((node) =>
    node.children
      ? {
          ...node,
          children: insertRelativeToTreeNode(node.children, targetId, children, placement),
        }
      : node,
  );
}

function canDropTreeNodes(
  nodes: TreeNode[],
  draggedIds: readonly string[],
  targetId: string,
  placement: DropPlacement,
): boolean {
  const target = findTreeNode(nodes, targetId);
  const uniqueDraggedIds = [...new Set(draggedIds)];
  if (!target || uniqueDraggedIds.length === 0 || uniqueDraggedIds.includes(targetId)) return false;

  return uniqueDraggedIds.every((draggedId) => {
    const dragged = findTreeNode(nodes, draggedId);
    if (!dragged) return false;
    if (placement === 'inside' && target.kind !== 'folder') return false;
    if (dragged.kind === 'folder' && containsTreeNode(dragged, targetId)) return false;
    return true;
  });
}

function moveTreeNodes(
  nodes: TreeNode[],
  draggedIds: readonly string[],
  targetId: string,
  placement: DropPlacement,
): TreeNode[] {
  if (!canDropTreeNodes(nodes, draggedIds, targetId, placement)) return nodes;

  const uniqueDraggedIds = [...new Set(draggedIds)];
  const { nodes: remaining, extracted } = extractTreeNodes(nodes, new Set(uniqueDraggedIds));
  if (extracted.length !== uniqueDraggedIds.length) return nodes;

  return placement === 'inside'
    ? insertIntoTreeFolder(remaining, targetId, extracted)
    : insertRelativeToTreeNode(remaining, targetId, extracted, placement);
}

function parseDraggedNodeIds(value: string): string[] {
  if (!value) return [];

  try {
    const parsed: unknown = JSON.parse(value);
    if (Array.isArray(parsed) && parsed.every((id) => typeof id === 'string')) {
      return [...new Set(parsed)];
    }
  } catch {
    // Fall back to the single-node payload used by older drag sources.
  }

  return [value];
}

type Session = {
  id: string;
  title: string;
  protocol: Protocol;
  host: string;
  nodeId?: string;
  port?: number;
  canTransfer?: boolean;
  backendSessionId?: string;
  mcpAccessible?: boolean;
  mcpAccessError?: string;
  status: 'connecting' | 'connected' | 'failed' | 'closed' | 'placeholder';
  terminalFrame?: RenderedTerminalFrame;
  tunnelProgress?: { phase: string; detail?: string } | null;
  tunnelConfigId?: string;
  credentialId?: string;
  sshAutoSudo?: boolean;
  sshCredentialOverride?: string;
  sshManualCredentials?: boolean;
  sshManualKeyPassphrase?: boolean;
  serialSettings?: SerialSettings;
  sftp?: SftpBrowserState;
  error?: string;
  fingerprint?: string;
  hostKeyMismatch?: {
    expected: string;
    received: string;
  };
  rdpStatus?: RdpUiStatus;
  rdpManualCredentials?: boolean;
  quickTarget?: import('../electron/vault-quick-target').VaultQuickTarget;
  rdpBackend?: 'activex' | 'freerdp';
  rdpError?: string;
  rdpExternal?: boolean;
  rdpProfile?: WormholeRdpProfile;
  rdpSystemClientSupported?: boolean;
  vncConnectionGeneration?: number;
  vncManualPassword?: boolean;
  webTargetNodeId?: string;
  webIgnoreCertErrors?: boolean;
  webUrl?: string;
  webCanGoBack?: boolean;
  webCanGoForward?: boolean;
  webIsLoading?: boolean;
  webBrowser?: WormholeWebBrowserState;
  bitwardenPopupUrl?: string;
  bitwardenVaultAvailable?: boolean;
};

type RdpCredentials = {
  username: string;
  domain: string;
  password: string;
};

type SshCredentials = {
  username: string;
  password: string;
};

type CredentialRecord = {
  rowVersion?: string;
  id: string;
  name: string;
  protocol: Protocol;
  kind: CredentialKind;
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
  certificate?: WormholeWorkspaceCredential['certificate'];
  isVirtualBitwarden?: boolean;
};

type CredentialOptionGroups = Record<CredentialProtocol, CredentialRecord[]>;

const manualCredentialSelectionValue = '__manual__';
const bitwardenCredentialCreationError =
  'Bitwarden credential profiles cannot be created manually.';
const connectionCredentialSelectionError =
  'Select a saved credential before saving the connection.';
const credentialSourceFilterOptions: ReadonlyArray<{
  value: CredentialSourceFilter;
  label: string;
}> = [
  { value: 'all', label: 'All sources' },
  { value: 'Local', label: 'Local' },
  { value: 'Bitwarden', label: 'Bitwarden' },
];

function workspaceCredentialOptions(workspace: WormholeWorkspaceSnapshot): CredentialOptionGroups {
  return {
    ssh: (workspace.credentialOptions.ssh as CredentialRecord[]).filter((credential) =>
      credentialCanUseProtocol(credential.kind, 'ssh'),
    ),
    rdp: (workspace.credentialOptions.rdp as CredentialRecord[]).filter((credential) =>
      credentialCanUseProtocol(credential.kind, 'rdp'),
    ),
    smb: ((workspace.credentialOptions.smb ?? []) as CredentialRecord[]).filter((credential) =>
      credentialCanUseProtocol(credential.kind, 'smb'),
    ),
    vnc: (workspace.credentialOptions.vnc as CredentialRecord[]).filter((credential) =>
      credentialCanUseProtocol(credential.kind, 'vnc'),
    ),
  };
}

function mergeCredentialOption(
  groups: CredentialOptionGroups,
  credential: CredentialRecord,
): CredentialOptionGroups {
  const next = {
    ssh: groups.ssh.filter((candidate) => candidate.id !== credential.id),
    rdp: groups.rdp.filter((candidate) => candidate.id !== credential.id),
    smb: groups.smb.filter((candidate) => candidate.id !== credential.id),
    vnc: groups.vnc.filter((candidate) => candidate.id !== credential.id),
  };
  if (
    !isCredentialProtocol(credential.protocol) ||
    !credentialCanUseProtocol(credential.kind, credential.protocol)
  ) {
    return next;
  }
  next[credential.protocol] = mergeCredential(
    next[credential.protocol].filter(
      (candidate) =>
        !(
          candidate.isVirtualBitwarden &&
          credential.bitwardenItemId &&
          candidate.bitwardenItemId === credential.bitwardenItemId
        ),
    ),
    credential,
  );
  return next;
}

type CredentialDialogState =
  | { kind: 'credentials'; result: WormholeWorkspaceCredentialReveal }
  | { kind: 'error'; message: string };
type CredentialCopyField = 'username' | 'secret';

function CredentialProviderIcon({
  provider,
  kind,
}: {
  provider: CredentialRecord['provider'];
  kind: CredentialRecord['kind'];
}) {
  const isBitwarden = provider === 'Bitwarden';
  const label = isBitwarden
    ? 'Stored in Bitwarden'
    : kind === 'sshKey'
      ? "Stored in Wormhole's encrypted local key storage"
      : "Stored in Wormhole's local credential database";

  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span
          aria-label={label}
          className="inline-flex size-7 shrink-0 items-center justify-center rounded-md border border-border/70 bg-background shadow-xs outline-none transition-colors hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring/50"
          role="img"
          tabIndex={0}
        >
          {isBitwarden ? (
            <img alt="" className="size-4 rounded-[3px]" draggable={false} src={bitwardenIcon} />
          ) : (
            <Database aria-hidden="true" className="size-4 text-muted-foreground" />
          )}
        </span>
      </TooltipTrigger>
      <TooltipContent side="bottom">{label}</TooltipContent>
    </Tooltip>
  );
}

type CredentialDraft = {
  name: string;
  protocol: 'ssh' | 'rdp' | 'vnc' | 'smb';
  kind: Extract<CredentialKind, 'password' | 'sshKey'>;
  username: string;
  domain: string;
  clearPassphrase: boolean;
  privateKeySelectionId: string;
  privateKeyFileName: string;
  certificateSelectionId: string;
  certificateFileName: string;
  clearCertificate: boolean;
  provider: 'Local' | 'Bitwarden';
  bitwardenItemId: string;
  bitwardenItemName: string;
};

type CredentialWriteRequest = CredentialDraft & {
  password: string;
  passphrase: string;
};

type SshKeyEditorRequest = {
  credential?: CredentialRecord;
  username?: string;
  fromConnection?: boolean;
  authentication?: Exclude<SshAuthenticationType, 'password'>;
};

function emptyCredentialDraft(): CredentialDraft {
  return {
    name: '',
    protocol: 'ssh',
    kind: 'password',
    username: '',
    domain: '',
    clearPassphrase: false,
    privateKeySelectionId: '',
    privateKeyFileName: '',
    certificateSelectionId: '',
    certificateFileName: '',
    clearCertificate: false,
    provider: 'Local',
    bitwardenItemId: '',
    bitwardenItemName: '',
  };
}

function credentialDraftFor(credential: CredentialRecord): CredentialDraft {
  return {
    ...emptyCredentialDraft(),
    name: credential.name,
    protocol: credential.protocol as CredentialProtocol,
    kind: credential.kind === 'sshKey' ? 'sshKey' : 'password',
    username: credential.username === 'No username' ? '' : credential.username,
    domain: credential.domain ?? '',
    privateKeyFileName: credential.privateKeyFileName ?? '',
    certificateFileName: credential.certificateFileName ?? '',
    provider: credential.provider,
    bitwardenItemId: credential.bitwardenItemId ?? '',
    bitwardenItemName: credential.bitwardenItemName ?? '',
  };
}

const SshCertificateEditorContext = createContext<((credentialId: string) => void) | null>(null);

function credentialSelectionFor(node: Pick<TreeNode, 'credentialMode' | 'credentialId'>) {
  if (node.credentialMode === 1) return 'none';
  if ((node.credentialMode === 2 || node.credentialMode == null) && node.credentialId) {
    return node.credentialId;
  }
  return 'inherit';
}

function credentialSettingsFor(selection: CredentialSelection): {
  mode: 0 | 1 | 2;
  credentialId: string;
} {
  if (selection === 'inherit') return { mode: 0, credentialId: '' };
  if (selection === 'none') return { mode: 1, credentialId: '' };
  return { mode: 2, credentialId: selection };
}

function backendErrorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function formatLocalDateTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString();
}

function formatBitwardenExtensionStatus(state: WormholeBitwardenExtensionState): string {
  if (!state.enabled) return 'Disabled';
  if (!state.installed) {
    return 'Not installed. Wormhole will install the official Bitwarden browser extension automatically.';
  }
  const sourceLabel =
    state.source === 'ManualZip'
      ? 'manual ZIP, pinned'
      : state.source === 'ManualFolder'
        ? 'manual folder, pinned'
        : 'official release, auto-update enabled';
  const parts = [
    `Installed ${state.installed.version} (${sourceLabel}). The extension loads when you open a Browser session with an HTTPS address.`,
  ];
  if (state.lastUpdateCheckUtc) {
    parts.push(`Last update check: ${formatLocalDateTime(state.lastUpdateCheckUtc)}.`);
  }
  if (state.lastUpdateStatus) parts.push(state.lastUpdateStatus);
  if (state.availableVersion) parts.push(`Available version: ${state.availableVersion}.`);
  if (state.lastUpdateError) parts.push(`Last update error: ${state.lastUpdateError}.`);
  return parts.join(' ');
}

function measuredRdpSurfaceBounds(sessionId: string): WormholeRdpSurfaceRect | undefined {
  const surface = [...document.querySelectorAll<HTMLElement>('[data-rdp-session-id]')].find(
    (candidate) => candidate.dataset.rdpSessionId === sessionId,
  );
  if (!surface) return undefined;
  const rect = surface.getBoundingClientRect();
  if (rect.width < 1 || rect.height < 1) return undefined;
  return { x: rect.left, y: rect.top, width: rect.width, height: rect.height };
}

async function waitForRdpSurfaceBounds(
  sessionId: string,
): Promise<WormholeRdpSurfaceRect | undefined> {
  const measured = measuredRdpSurfaceBounds(sessionId);
  if (measured) return measured;
  await new Promise<void>((resolve) => window.requestAnimationFrame(() => resolve()));
  return measuredRdpSurfaceBounds(sessionId);
}

const navItems = sidebarNavigationItems;

function protocolLabel(protocol: Protocol) {
  return {
    ssh: 'SSH',
    sftp: 'SFTP',
    smb: 'SMB',
    rdp: 'RDP',
    http: 'Browser',
    https: 'Browser',
    vnc: 'VNC',
    serial: 'Serial',
  }[protocol];
}

function collectFolders(nodes: TreeNode[]): TreeNode[] {
  return nodes.flatMap((node) =>
    node.kind === 'folder' ? [node, ...(node.children ? collectFolders(node.children) : [])] : [],
  );
}

function findFirstConnection(nodes: TreeNode[]): TreeNode | undefined {
  for (const node of nodes) {
    if (node.kind === 'connection') return node;
    if (node.children) {
      const match = findFirstConnection(node.children);
      if (match) return match;
    }
  }
  return undefined;
}

type IconButtonProps = Omit<ComponentProps<typeof Button>, 'children' | 'size'> & {
  label: string;
  children: ReactNode;
  clipNativeRdp?: boolean;
};

function IconButton({ label, children, className, clipNativeRdp, ...props }: IconButtonProps) {
  return (
    <Tooltip disableHoverableContent={clipNativeRdp}>
      <TooltipTrigger asChild>
        <Button aria-label={label} className={className} size="icon-sm" variant="ghost" {...props}>
          {children}
        </Button>
      </TooltipTrigger>
      <TooltipContent side="bottom" clipNativeRdp={clipNativeRdp}>
        {label}
      </TooltipContent>
    </Tooltip>
  );
}

function CredentialValueRow({
  id,
  label,
  value,
  copied,
  onCopy,
}: {
  id: string;
  label: string;
  value: string;
  copied: boolean;
  onCopy: () => void;
}) {
  return (
    <div className="grid gap-1.5">
      <Label className="text-[11px] text-muted-foreground" htmlFor={id}>
        {label}
      </Label>
      <div className="flex items-center gap-2">
        <Input
          aria-label={label}
          className="min-w-0 font-mono text-xs"
          id={id}
          readOnly
          spellCheck={false}
          value={value}
        />
        <Button onClick={onCopy} size="sm" type="button" variant="outline">
          {copied ? <Check data-icon="inline-start" /> : <Copy data-icon="inline-start" />}
          {copied ? 'Copied' : 'Copy'}
        </Button>
      </div>
    </div>
  );
}

function AutoSudoField({
  id,
  mode,
  onChange,
  scope,
}: {
  id: string;
  mode: AutoSudoMode;
  onChange: (mode: AutoSudoMode) => void;
  scope: 'connection' | 'folder' | 'quick';
}) {
  const isFolder = scope === 'folder';
  const isQuick = scope === 'quick';
  const inheritLabel = isFolder ? 'Inherit from parent' : 'Inherit from folder';
  const description =
    mode === 'on'
      ? isFolder
        ? 'SSH descendants run sudo on connect. Password credentials answer only the sudo prompt; SSH keys require passwordless sudo.'
        : 'Runs sudo on connect. Password credentials answer only the sudo prompt; SSH keys require passwordless sudo.'
      : mode === 'off'
        ? 'Never runs sudo automatically on connect.'
        : isFolder
          ? 'SSH descendants that inherit this setting follow the parent folder.'
          : 'Follows the parent folder’s Auto sudo setting.';

  return (
    <div className="grid gap-2">
      <Label htmlFor={id}>{isFolder ? 'Auto sudo default (SSH)' : 'Auto sudo (SSH)'}</Label>
      <Select onValueChange={(value) => onChange(value as AutoSudoMode)} value={mode}>
        <SelectTrigger className="w-full sm:max-w-[280px]" id={id}>
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {isQuick ? null : <SelectItem value="inherit">{inheritLabel}</SelectItem>}
          <SelectItem value="on">On</SelectItem>
          <SelectItem value="off">Off</SelectItem>
        </SelectContent>
      </Select>
      <p className="text-[11px] leading-relaxed text-muted-foreground">{description}</p>
    </div>
  );
}

const treeContextMenuIcons = {
  'new-folder': FolderPlus,
  'new-connection': Plus,
  'show-credentials': KeyRound,
  duplicate: Copy,
  edit: Pencil,
  delete: X,
};

function TreeContextMenu({
  kind,
  children,
  actions,
  disabled,
}: {
  kind: TreeContextMenuKind;
  children: ReactNode;
  actions: Partial<Record<TreeContextMenuAction, () => void>>;
  disabled: boolean;
}) {
  const triggerRef = useRef<HTMLDivElement>(null);
  const [menuOpen, setMenuOpen] = useState(false);
  const [sidebar, setSidebar] = useState<Element | null>(null);
  const restoreFocus = useRef(true);
  const focusBeforeOpen = useRef<HTMLElement | null>(null);

  if (disabled && menuOpen) setMenuOpen(false);

  useEffect(() => {
    if (!menuOpen || disabled) return;
    // An embedded Browser click can take focus without a DOM blur in this window.
    const close = () => {
      restoreFocus.current = false;
      setMenuOpen(false);
    };
    const unsubscribe = window.wormhole?.onDismissTreeMenu(close);
    window.addEventListener('blur', close);
    return () => {
      unsubscribe?.();
      window.removeEventListener('blur', close);
    };
  }, [disabled, menuOpen]);

  function changeMenuOpen(open: boolean) {
    if (open && !menuOpen) {
      restoreFocus.current = true;
      focusBeforeOpen.current =
        document.activeElement instanceof HTMLElement ? document.activeElement : null;
      setSidebar(triggerRef.current?.closest('[data-sidebar-surface]') ?? null);
      void window.wormhole?.hideTreeTooltip();
    }
    setMenuOpen(open);
  }

  return (
    <ContextMenu
      open={menuOpen && !disabled}
      onOpenChange={changeMenuOpen}
      occludesNativeSurface={!sidebar}
    >
      <ContextMenuTrigger asChild disabled={disabled} ref={triggerRef}>
        {children}
      </ContextMenuTrigger>
      <ContextMenuContent
        className="w-52 data-closed:animate-none!"
        collisionBoundary={sidebar}
        side={sidebar ? 'bottom' : 'right'}
        sticky={sidebar ? 'always' : undefined}
        onCloseAutoFocus={(event) => {
          if (disabled || !restoreFocus.current || document.activeElement !== document.body) {
            event.preventDefault();
          }
        }}
        onEscapeKeyDown={(event) => {
          event.preventDefault();
          // Return focus before the next key press can reach the closing menu.
          flushSync(() => setMenuOpen(false));
          focusBeforeOpen.current?.focus({ preventScroll: true });
        }}
        onContextMenu={(event) => event.preventDefault()}
      >
        {treeContextMenuItems(kind).map((item, index, items) => {
          if (!item) return <ContextMenuSeparator key={`before-${items[index + 1]?.action}`} />;
          const Icon = treeContextMenuIcons[item.action];
          return (
            <ContextMenuItem
              key={item.action}
              onSelect={actions[item.action]}
              variant={item.action === 'delete' ? 'destructive' : 'default'}
            >
              <Icon />
              {item.label}
            </ContextMenuItem>
          );
        })}
      </ContextMenuContent>
    </ContextMenu>
  );
}

function SessionTabContextMenu({
  session,
  children,
  restoringFocus,
  onRestoreMenuFocus,
  onReconnect,
  onRestoreFullView,
  onDisconnect,
  onDisconnectAiAgent,
  onDuplicate,
  onOpenSystemRdp,
  onClose,
  onFileTransfer,
}: {
  session: Session;
  children: ReactNode;
  restoringFocus: RefObject<boolean>;
  onRestoreMenuFocus: () => void;
  onReconnect: () => void;
  onRestoreFullView?: () => void;
  onDisconnect: () => void;
  onDisconnectAiAgent: () => void;
  onDuplicate: () => void;
  onOpenSystemRdp: () => void;
  onClose: () => void;
  onFileTransfer: () => void;
}) {
  return (
    <ContextMenu>
      <TooltipFocusSuppressionContext.Provider value={restoringFocus}>
        <ContextMenuTrigger asChild>{children}</ContextMenuTrigger>
      </TooltipFocusSuppressionContext.Provider>
      <ContextMenuContent className="w-64" onCloseAutoFocus={onRestoreMenuFocus}>
        <ContextMenuItem onSelect={onDuplicate}>
          <Copy />
          Duplicate
        </ContextMenuItem>
        <ContextMenuItem onSelect={onReconnect}>
          <RefreshCcw />
          Reconnect
        </ContextMenuItem>
        {onRestoreFullView ? (
          <ContextMenuItem onSelect={onRestoreFullView}>
            <Maximize2 />
            Restore full view
          </ContextMenuItem>
        ) : null}
        {canDisconnectRemoteDesktopSession(session) ? (
          <ContextMenuItem onSelect={onDisconnect}>
            <Power />
            Disconnect
          </ContextMenuItem>
        ) : null}
        {canDisconnectSessionAiAgent(session) ? (
          <ContextMenuItem onSelect={onDisconnectAiAgent}>
            <Bot />
            Disconnect AI Agent
          </ContextMenuItem>
        ) : null}
        {canOpenRdpSystemClient(session) ? (
          <ContextMenuItem onSelect={onOpenSystemRdp}>
            <Monitor />
            Open in System Remote Desktop
          </ContextMenuItem>
        ) : null}
        {session.canTransfer === true && session.status === 'connected' ? (
          <ContextMenuItem onSelect={onFileTransfer}>
            <SftpConnectionIcon />
            Open file transfer in new tab
          </ContextMenuItem>
        ) : null}
        <ContextMenuSeparator />
        <ContextMenuItem onSelect={onClose}>
          <X />
          Close
        </ContextMenuItem>
      </ContextMenuContent>
    </ContextMenu>
  );
}

const nodeTooltipDelayMs = 300;

function NodeTooltip({ node, children }: { node: TreeNode; children: ReactNode }) {
  const host = node.host;
  const anchorRef = useRef<HTMLDivElement>(null);
  const openTimer = useRef<number | undefined>(undefined);
  const clearOpenTimer = useCallback(() => {
    if (openTimer.current !== undefined) window.clearTimeout(openTimer.current);
    openTimer.current = undefined;
  }, []);

  useEffect(
    () => () => {
      clearOpenTimer();
      void window.wormhole?.hideTreeTooltip();
    },
    [clearOpenTimer],
  );
  if (!host) return children;

  const scheduleOpen = () => {
    clearOpenTimer();
    openTimer.current = window.setTimeout(() => {
      openTimer.current = undefined;
      const anchor = anchorRef.current;
      if (!anchor) return;
      const bounds = anchor.getBoundingClientRect();
      const context = document.createElement('canvas').getContext('2d');
      if (context) context.font = getComputedStyle(anchor).font;
      const textWidth = context?.measureText(host).width ?? host.length * 7;
      void window.wormhole?.showTreeTooltip({
        text: host,
        anchor: {
          x: bounds.x,
          y: bounds.y,
          width: bounds.width,
          height: bounds.height,
        },
        width: Math.min(328, Math.max(48, Math.ceil(textWidth) + 29)),
      });
    }, nodeTooltipDelayMs);
  };
  const close = () => {
    clearOpenTimer();
    void window.wormhole?.hideTreeTooltip();
  };

  return (
    <div
      ref={anchorRef}
      onBlurCapture={close}
      onContextMenuCapture={close}
      onFocusCapture={scheduleOpen}
      onPointerEnter={scheduleOpen}
      onPointerLeave={close}
    >
      {children}
    </div>
  );
}

function TreeSelectionCheckbox({
  checked,
  label,
  left,
  onCheckedChange,
}: {
  checked: boolean;
  label: string;
  left: string;
  onCheckedChange: (checked: boolean) => void;
}) {
  return (
    <span
      aria-checked={checked}
      aria-label={label}
      className={[
        'absolute top-1/2 z-30 ml-px grid size-4 -translate-y-1/2 cursor-pointer place-items-center rounded-[4px] border transition-colors outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50',
        checked
          ? 'border-primary bg-primary text-primary-foreground'
          : 'border-input bg-sidebar text-transparent hover:border-ring group-hover/button:bg-sidebar-accent',
      ].join(' ')}
      data-state={checked ? 'checked' : 'unchecked'}
      draggable={false}
      onClick={(event) => {
        event.stopPropagation();
        onCheckedChange(!checked);
      }}
      onDragStart={(event) => {
        event.preventDefault();
        event.stopPropagation();
      }}
      onKeyDown={(event) => {
        if (event.key !== ' ' && event.key !== 'Enter') return;

        event.preventDefault();
        event.stopPropagation();
        onCheckedChange(!checked);
      }}
      onPointerDown={(event) => event.stopPropagation()}
      role="checkbox"
      style={{ left }}
      tabIndex={0}
    >
      {checked ? <Check className="size-3.5" /> : null}
    </span>
  );
}

function AuthPrompt({
  state,
  request,
  onResult,
  onDialogElementChange,
}: {
  state: WormholeAuthState;
  request: AuthPromptRequest;
  onResult: (succeeded: boolean) => void;
  onDialogElementChange?: (dialog: HTMLDialogElement | null) => void;
}) {
  const [hasSecret, setHasSecret] = useState(false);
  const [status, setStatus] = useState('');
  const [helloBusy, setHelloBusy] = useState(
    state.mode === 'windowsHello' && Boolean(window.wormhole),
  );
  const [helloAvailable, setHelloAvailable] = useState(false);
  const [helloStatus, setHelloStatus] = useState<string | null>(null);
  const dialogRef = useRef<HTMLDialogElement>(null);
  const secretInputRef = useRef<HTMLInputElement>(null);
  const bindSecretInput = useCallback((input: HTMLInputElement | null) => {
    clearSecretInput(secretInputRef.current);
    secretInputRef.current = input;
  }, []);
  const helloButtonRef = useRef<HTMLButtonElement>(null);
  const onResultRef = useRef(onResult);
  const method = authFallbackMethod(state);
  const isHelloMode = state.mode === 'windowsHello';
  const fallbackName = method === 'pin' ? 'Wormhole PIN' : 'Wormhole password';
  const helloMessage =
    helloStatus ?? (state.windowsHello.available ? '' : state.windowsHello.message);
  const authRequestKey = `${request.kind}\0${request.reason}\0${request.autoWindowsHello}\0${isHelloMode}\0${method}`;

  const [challenge, setChallenge] = useState({ key: authRequestKey });
  const [pendingVerification, setPendingVerification] = useState<typeof challenge | null>(null);
  const busy = pendingVerification === challenge;
  if (challenge.key !== authRequestKey) {
    setChallenge({ key: authRequestKey });
    setHasSecret(false);
    setStatus('');
    setHelloAvailable(false);
    setHelloBusy(isHelloMode && Boolean(window.wormhole));
    setHelloStatus(null);
  }
  const activeAuthRequest = useRef<typeof challenge | null>(null);
  const helloInFlight = useRef<typeof challenge | null>(null);

  useLayoutEffect(() => {
    // Invalidate the old request before a settled promise can reach the new callback.
    activeAuthRequest.current = challenge;
    return () => {
      if (activeAuthRequest.current === challenge) activeAuthRequest.current = null;
    };
  }, [challenge]);

  useLayoutEffect(() => {
    onResultRef.current = onResult;
  }, [onResult]);

  const tryWindowsHello = useCallback(
    (verify = true) => {
      if (helloInFlight.current === challenge || !window.wormhole) return;

      const api = window.wormhole;
      const isCurrent = () => activeAuthRequest.current === challenge;
      helloInFlight.current = challenge;
      const checkAvailability = async () => {
        const availability = await api.checkWindowsHello();
        if (!isCurrent()) return false;
        setHelloAvailable(availability.available);
        if (!availability.available) {
          setHelloStatus(
            availability.message || `Windows Hello is unavailable. Use your ${fallbackName}.`,
          );
        }
        return availability.available;
      };
      return checkAvailability()
        .then(async (available) => {
          if (!available || !verify || !isCurrent()) return;
          const result = await api.verifyWindowsHello().catch(() => ({
            succeeded: false,
            message: `Windows Hello couldn't verify you. Try again or use your ${fallbackName}.`,
          }));
          if (!isCurrent()) return;
          if (result.succeeded) {
            onResultRef.current(true);
            return;
          }
          setHelloStatus(
            result.message || `Windows Hello didn't recognize you. Use your ${fallbackName}.`,
          );
          await checkAvailability();
        })
        .catch(() => {
          if (isCurrent()) {
            setHelloAvailable(false);
            setHelloStatus(`Windows Hello isn't available right now. Use your ${fallbackName}.`);
          }
        })
        .finally(() => {
          if (helloInFlight.current === challenge) helloInFlight.current = null;
          if (isCurrent()) setHelloBusy(false);
        });
    },
    [fallbackName, challenge],
  );

  useEffect(() => {
    if (isHelloMode) {
      void tryWindowsHello(request.autoWindowsHello);
    }
  }, [request.autoWindowsHello, isHelloMode, tryWindowsHello]);

  useLayoutEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    dialog.showModal();
    onDialogElementChange?.(dialog);
    return () => {
      onDialogElementChange?.(null);
      dialog.close();
    };
  }, [onDialogElementChange]);

  function hasOpenNestedDialog(dialog: HTMLDialogElement) {
    return (
      dialog.querySelector(
        '[role="dialog"][data-state="open"], [role="alertdialog"][data-state="open"]',
      ) !== null
    );
  }
  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.isComposing || event.key !== 'Escape' || !dialog.open) return;
      if (hasOpenNestedDialog(dialog)) return;
      event.stopPropagation();
      event.preventDefault();
      if (request.kind === 'confirmation') onResultRef.current(false);
    };
    window.addEventListener('keydown', handleKeyDown, { capture: true });
    return () => {
      window.removeEventListener('keydown', handleKeyDown, { capture: true });
    };
  }, [request.kind]);

  useEffect(() => {
    if (helloBusy || (isHelloMode && request.autoWindowsHello && !helloMessage)) return;
    const focused = document.activeElement;
    if (
      focused === document.body ||
      focused === dialogRef.current ||
      focused === helloButtonRef.current
    ) {
      secretInputRef.current?.focus();
    }
  }, [helloBusy, helloMessage, isHelloMode, request.autoWindowsHello]);

  async function submitSecret(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || !window.wormhole) return;
    const secret = takeOneShotSecret(secretInputRef.current);
    if (!secret) return;
    setHasSecret(false);

    const isCurrent = () => activeAuthRequest.current === challenge;
    setPendingVerification(challenge);
    setStatus('Checking…');
    try {
      const result = await window.wormhole.verifyAuth({ method, secret });
      if (!isCurrent()) return;
      if (result.succeeded) {
        onResultRef.current(true);
        return;
      }
      setStatus(result.message || (method === 'pin' ? 'Invalid PIN.' : 'Invalid password.'));
    } catch {
      if (!isCurrent()) return;
      setStatus(
        `Wormhole couldn't check your ${method === 'pin' ? 'PIN' : 'password'}. Try again.`,
      );
    } finally {
      setPendingVerification((pending) => (pending === challenge ? null : pending));
    }
  }

  return (
    <dialog
      ref={dialogRef}
      aria-describedby="auth-prompt-description"
      aria-labelledby="auth-prompt-title"
      className="pointer-events-auto fixed inset-0 z-[100] m-0 h-auto max-h-none w-auto max-w-none border-0 bg-background/85 p-5 backdrop-blur-md open:flex open:items-center open:justify-center"
      closedby={request.kind === 'lock' ? 'none' : 'closerequest'}
      onFocus={(event) => {
        // Let controls handle focus before isolating it from the workspace's focus traps.
        if (event.currentTarget.open && !hasOpenNestedDialog(event.currentTarget))
          event.stopPropagation();
      }}
      onCancel={(event) => {
        event.preventDefault();
        if (request.kind === 'confirmation') onResult(false);
      }}
    >
      <Card
        data-dialog-surface=""
        className="w-full max-w-[400px] gap-0 border-border/80 bg-card py-0 shadow-[0_24px_80px_rgba(0,0,0,0.45)]"
      >
        <CardHeader className="gap-3 px-5 py-5">
          <div className="flex items-start gap-3">
            <div className="grid size-9 shrink-0 place-items-center rounded-lg border border-border/70 bg-muted/60 text-foreground">
              <Lock className="size-4" />
            </div>
            <div className="min-w-0 space-y-1">
              <CardTitle className="text-base" id="auth-prompt-title">
                {request.kind === 'lock' ? 'Wormhole is locked' : 'Unlock Wormhole'}
              </CardTitle>
              <CardDescription className="text-xs leading-relaxed">
                {request.reason}
              </CardDescription>
            </div>
          </div>
          <p className="text-xs leading-relaxed text-muted-foreground" id="auth-prompt-description">
            {`Enter your ${fallbackName} to continue.`}
          </p>
        </CardHeader>
        <CardContent className="space-y-4 border-t border-border/60 px-5 py-4">
          {isHelloMode ? (
            <WindowsHelloChallenge
              helloAvailable={helloAvailable}
              helloButtonRef={helloButtonRef}
              helloBusy={helloBusy}
              helloInFlight={helloInFlight}
              challenge={challenge}
              setHelloBusy={setHelloBusy}
              setHelloStatus={setHelloStatus}
              tryWindowsHello={tryWindowsHello}
              helloMessage={helloMessage}
            />
          ) : null}
          <AuthSecretForm
            fallbackName={fallbackName}
            method={method}
            isHelloMode={isHelloMode}
            autoWindowsHello={request.autoWindowsHello}
            helloAvailableAtStartup={state.windowsHello.available}
            authRequestKey={authRequestKey}
            bindSecretInput={bindSecretInput}
            setHasSecret={setHasSecret}
            hasSecret={hasSecret}
            busy={busy}
            status={status}
            confirmation={request.kind === 'confirmation'}
            onCancel={() => onResult(false)}
            submitSecret={submitSecret}
          />
        </CardContent>
      </Card>
    </dialog>
  );
}

function WindowsHelloChallenge({
  helloAvailable,
  helloButtonRef,
  helloBusy,
  helloInFlight,
  challenge,
  setHelloBusy,
  setHelloStatus,
  tryWindowsHello,
  helloMessage,
}: {
  helloAvailable: boolean;
  helloButtonRef: RefObject<HTMLButtonElement | null>;
  helloBusy: boolean;
  helloInFlight: RefObject<{ key: string } | null>;
  challenge: { key: string };
  setHelloBusy: Dispatch<SetStateAction<boolean>>;
  setHelloStatus: Dispatch<SetStateAction<string | null>>;
  tryWindowsHello: (verify?: boolean) => Promise<void> | undefined;
  helloMessage: string;
}) {
  return (
    <div>
      {helloAvailable ? (
        <Button
          ref={helloButtonRef}
          className="w-full"
          disabled={helloBusy}
          onClick={() => {
            if (!window.wormhole || helloInFlight.current === challenge) return;
            setHelloBusy(true);
            setHelloStatus('');
            void tryWindowsHello();
          }}
          size="sm"
          type="button"
          variant="outline"
        >
          {helloBusy ? (
            <LoaderCircle className="animate-spin" data-icon="inline-start" />
          ) : (
            <KeyRound data-icon="inline-start" />
          )}
          Use Windows Hello
        </Button>
      ) : null}
      <p
        className="text-xs leading-relaxed text-muted-foreground [&:not(:empty)]:mt-2"
        role="status"
      >
        {helloBusy ? 'Waiting for Windows Hello…' : helloMessage}
      </p>
    </div>
  );
}

function authFallbackMethod(state: WormholeAuthState): WormholeAuthFallback {
  return state.mode === 'password' ||
    (state.mode === 'windowsHello' && state.fallback === 'password')
    ? 'password'
    : 'pin';
}

function AuthSecretForm({
  fallbackName,
  method,
  isHelloMode,
  autoWindowsHello,
  helloAvailableAtStartup,
  authRequestKey,
  bindSecretInput,
  setHasSecret,
  hasSecret,
  busy,
  status,
  confirmation,
  onCancel,
  submitSecret,
}: {
  fallbackName: string;
  method: WormholeAuthFallback;
  isHelloMode: boolean;
  autoWindowsHello?: boolean;
  helloAvailableAtStartup: boolean;
  authRequestKey: string;
  bindSecretInput: (input: HTMLInputElement | null) => void;
  setHasSecret: (value: boolean) => void;
  hasSecret: boolean;
  busy: boolean;
  status: string;
  confirmation: boolean;
  onCancel: () => void;
  submitSecret: (event: FormEvent<HTMLFormElement>) => void;
}) {
  return (
    <form className="space-y-3" onSubmit={submitSecret}>
      <div className="grid gap-2">
        <Label htmlFor="auth-secret">{fallbackName}</Label>
        {isHelloMode && method === 'pin' ? (
          <p className="text-xs leading-relaxed text-muted-foreground">
            Use the PIN you created in Wormhole, not your Windows PIN.
          </p>
        ) : null}
        <TooltipProvider portalled={false}>
          <PasswordInput
            ref={bindSecretInput}
            autoFocus={!isHelloMode || !autoWindowsHello || !helloAvailableAtStartup}
            autoComplete="current-password"
            id="auth-secret"
            inputMode={method === 'pin' ? 'numeric' : undefined}
            key={authRequestKey}
            onChange={(event) => setHasSecret(Boolean(event.currentTarget.value))}
            placeholder={`Enter your ${method === 'pin' ? 'Wormhole PIN' : 'password'}`}
          />
        </TooltipProvider>
      </div>
      {status ? (
        <p
          className={`text-xs leading-relaxed ${busy ? 'text-muted-foreground' : 'text-destructive'}`}
          role={busy ? 'status' : 'alert'}
        >
          {status}
        </p>
      ) : null}
      <div className="flex justify-end gap-2 pt-1">
        {confirmation ? (
          <Button onClick={onCancel} size="sm" type="button" variant="ghost">
            Cancel
          </Button>
        ) : null}
        <Button disabled={busy || !hasSecret} size="sm" type="submit">
          {confirmation ? 'Confirm' : 'Unlock'}
        </Button>
      </div>
    </form>
  );
}

function useSshTerminalRetention(sessions: Session[]) {
  useEffect(() => {
    retainSshTerminals(
      new Set(
        sessions
          .filter((session) => session.protocol === 'ssh')
          .flatMap((session) => (session.backendSessionId ? [session.backendSessionId] : [])),
      ),
    );
  }, [sessions]);
  useEffect(() => () => retainSshTerminals(new Set()), []);
}

function createConnectionForm() {
  return {
    name: '',
    notes: '',
    host: '',
    port: '',
    username: '',
    inlinePassword: '',
    removeInlinePassword: false,
    protocol: 'ssh' as Protocol,
    folder: '',
    sshAutoSudo: 'inherit' as AutoSudoMode,
    httpIgnoreCertErrors: false,
    tunnel: 'inherit' as TunnelMode,
    useSavedCredentials: true,
    credential: 'inherit' as CredentialSelection,
    serial: { ...defaultSerialSettings },
    rdp: { ...defaultRdpSettings },
  };
}
type ConnectionForm = ReturnType<typeof createConnectionForm>;

type WormholeAppProps = {
  initialAuthState: WormholeAuthState;
  initialWorkspace: WormholeWorkspaceSnapshot;
  initialSettings: WormholeAppSettings;
};

const connectionTreeShortcutPortaledWidgetSelector = [
  '[data-slot="context-menu-content"][data-state="open"]',
  '[data-slot="context-menu-sub-content"][data-state="open"]',
  '[data-slot="dropdown-menu-content"][data-state="open"]',
  '[data-slot="dropdown-menu-sub-content"][data-state="open"]',
  '[data-slot="popover-content"][data-state="open"]',
  '[data-slot="select-content"][data-state="open"]',
].join(', ');

function useLazyRef<T>(initializer: () => T): { current: T } {
  const ref = useRef<T | null>(null);
  // This is React's documented lazy-ref initialization pattern: the same object is retained after
  // the first render and the initializer is not observable outside this component.
  // react-doctor-disable-next-line react-doctor/no-ref-current-in-render
  if (ref.current === null) ref.current = initializer();
  return ref as { current: T };
}

function getTreeDropPlacement(event: DragEvent<HTMLDivElement>, node: TreeNode): DropPlacement {
  const bounds = event.currentTarget.getBoundingClientRect();
  const position = (event.clientY - bounds.top) / Math.max(bounds.height, 1);

  if (node.kind === 'folder' && position > 0.25 && position < 0.75) return 'inside';
  return position < 0.5 ? 'before' : 'after';
}

function savedSerialNodeId(nodeId: string | undefined): string | undefined {
  return nodeId && !nodeId.startsWith('connection-') ? nodeId : undefined;
}

function defaultRdpProfile(session: Session): WormholeRdpProfile {
  if (session.nodeId) {
    // Go reloads the complete saved/inherited profile and its protected credentials from this
    // identity. Renderer values are intentionally limited to safe routing metadata.
    return {
      nodeId: session.nodeId,
      name: session.title,
      host: session.host,
      port: session.port,
    };
  }
  return {
    ...session.rdpProfile,
    nodeId: session.nodeId,
    name: session.title,
    host: session.host,
    port: session.port,
    screenSize: session.rdpProfile?.screenSize ?? 'Full connection content',
    colorDepth: session.rdpProfile?.colorDepth ?? 32,
    redirectClipboard: session.rdpProfile?.redirectClipboard ?? true,
    connectionSpeed: session.rdpProfile?.connectionSpeed ?? 7,
    desktopBackground: session.rdpProfile?.desktopBackground ?? true,
    fontSmoothing: session.rdpProfile?.fontSmoothing ?? true,
    desktopComposition: session.rdpProfile?.desktopComposition ?? true,
    windowDrag: session.rdpProfile?.windowDrag ?? true,
    menuAnimation: session.rdpProfile?.menuAnimation ?? true,
    visualStyles: session.rdpProfile?.visualStyles ?? true,
    bitmapCaching: session.rdpProfile?.bitmapCaching ?? true,
    autoReconnect: session.rdpProfile?.autoReconnect ?? true,
    serverAuthentication: session.rdpProfile?.serverAuthentication ?? 2,
    gatewayBypassLocal: session.rdpProfile?.gatewayBypassLocal ?? true,
    tunnelConfigId: session.tunnelConfigId,
    tunnelEnabled: session.tunnelConfigId ? true : undefined,
  };
}

function authSettingsErrorMessage(error: unknown): string {
  if (error instanceof Error && /^(PIN|Password) (must|can)/.test(error.message)) {
    return error.message;
  }
  return "Wormhole couldn't save this change. Try again.";
}

function ipcErrorMessage(error: Error): string {
  return error.message.replace(/^Error invoking remote method '[^']+': (?:Error: )?/, '');
}

function backupOperationErrorMessage(error: unknown): string {
  if (!(error instanceof Error) || !error.message) {
    return "Wormhole couldn't complete the backup operation.";
  }
  if (/password is incorrect|wrong password/i.test(error.message)) {
    return 'Wrong password, or the backup file is corrupted. Try again.';
  }
  return ipcErrorMessage(error);
}

function sshFormAuthentication(
  newConnectionForm: ConnectionForm,
  connectionAuthenticationOverride: SshAuthenticationType | null,
  selectedConnectionCredential?: CredentialRecord,
) {
  const connectionSupportsSshAuthentication =
    newConnectionForm.protocol === 'ssh' || newConnectionForm.protocol === 'sftp';
  const connectionAuthentication =
    connectionAuthenticationOverride ??
    sshAuthenticationTypeForCredential(
      newConnectionForm.useSavedCredentials ? selectedConnectionCredential : undefined,
    );
  const connectionInheritsAuthentication =
    connectionSupportsSshAuthentication &&
    newConnectionForm.useSavedCredentials &&
    newConnectionForm.credential === 'inherit';
  const connectionRequiresSshKey =
    connectionSupportsSshAuthentication &&
    !connectionInheritsAuthentication &&
    connectionAuthentication !== 'password';
  const connectionAuthenticationSelectionComplete =
    !connectionRequiresSshKey ||
    (newConnectionForm.useSavedCredentials &&
      selectedConnectionCredential?.kind === 'sshKey' &&
      sshAuthenticationTypeForCredential(selectedConnectionCredential) ===
        connectionAuthentication);
  return {
    connectionSupportsSshAuthentication,
    connectionAuthentication,
    connectionInheritsAuthentication,
    connectionRequiresSshKey,
    connectionAuthenticationSelectionComplete,
  };
}

function useConnectionCredentials(
  newConnectionForm: ConnectionForm,
  connectionEditorMode: 'quick' | 'saved',
  connectionAuthenticationOverride: SshAuthenticationType | null,
  credentialOptions: CredentialOptionGroups,
) {
  const connectionCredentialProtocol =
    newConnectionForm.protocol === 'sftp'
      ? 'ssh'
      : isCredentialProtocol(newConnectionForm.protocol)
        ? newConnectionForm.protocol
        : undefined;
  const connectionProtocolSupportsSavedCredentials = connectionCredentialProtocol !== undefined;
  const selectedConnectionCredential = useMemo(() => {
    const selection = newConnectionForm.credential;
    if (selection === 'inherit' || selection === 'none') return undefined;
    return credentialOptions[connectionCredentialProtocol ?? 'ssh'].find(
      (credential) => credential.id === selection,
    );
  }, [credentialOptions, connectionCredentialProtocol, newConnectionForm.credential]);
  const {
    connectionSupportsSshAuthentication,
    connectionAuthentication,
    connectionInheritsAuthentication,
    connectionRequiresSshKey,
    connectionAuthenticationSelectionComplete,
  } = sshFormAuthentication(
    newConnectionForm,
    connectionAuthenticationOverride,
    selectedConnectionCredential,
  );
  const connectionCredentialSelectionOptions = useMemo<SearchableComboboxOption[]>(() => {
    const options = connectionCredentialProtocol
      ? credentialOptions[connectionCredentialProtocol]
      : [];
    return buildConnectionCredentialSelectionOptions(
      connectionSupportsSshAuthentication && !connectionInheritsAuthentication
        ? filterCredentialsByAuthentication(options, connectionAuthentication)
        : options,
      connectionEditorMode === 'saved',
    );
  }, [
    connectionEditorMode,
    connectionCredentialProtocol,
    credentialOptions,
    connectionSupportsSshAuthentication,
    connectionAuthentication,
    connectionInheritsAuthentication,
  ]);
  const manualSshCredentialsRequired =
    connectionEditorMode === 'quick' &&
    connectionSupportsSshAuthentication &&
    connectionAuthentication === 'password' &&
    !newConnectionForm.useSavedCredentials;
  const connectionEditorCredentialSelectionComplete =
    connectionAuthenticationSelectionComplete &&
    (!manualSshCredentialsRequired ||
      Boolean(newConnectionForm.username.trim() && newConnectionForm.inlinePassword)) &&
    connectionEditorCredentialSelectionIsComplete(
      connectionEditorMode,
      connectionProtocolSupportsSavedCredentials,
      newConnectionForm.useSavedCredentials,
      newConnectionForm.credential,
    );
  const connectionAuthenticationSelectionError = connectionRequiresSshKey
    ? `Select or add ${connectionAuthentication === 'certificate' ? 'a certificate' : 'an SSH key'} before continuing.`
    : connectionCredentialSelectionError;
  const canConfigureConnectionSshAutoSudo =
    newConnectionForm.protocol === 'ssh' &&
    sshAutoSudoAvailable(newConnectionForm.useSavedCredentials, selectedConnectionCredential?.kind);
  return {
    connectionSupportsSshAuthentication,
    connectionAuthentication,
    connectionInheritsAuthentication,
    connectionRequiresSshKey,
    manualSshCredentialsRequired,
    connectionCredentialSelectionOptions,
    connectionEditorCredentialSelectionComplete,
    connectionAuthenticationSelectionError,
    canConfigureConnectionSshAutoSudo,
  };
}

function workspaceAuthPrompt(
  authGate: 'locked' | 'unlocked',
  authState: WormholeAuthState | null,
  lockReason: string,
  authPrompt: AuthPromptRequest | null,
): AuthPromptRequest | null {
  if (authGate === 'locked' && authState?.configured)
    return { kind: 'lock', reason: lockReason, autoWindowsHello: true };
  return authPrompt;
}

function sessionBookmarkCollection(
  entries: BrowserBookmarkEntry[] | undefined,
  folders: ReturnType<typeof collectBrowserBookmarks>['folders'],
) {
  const visible = entries ?? [];
  return { entries: visible, folders: visible.length ? [] : folders };
}

// App owns independent, long-lived desktop domains (workspace, auth, sessions, tunnels, and
// updates). Folding those state machines into one reducer would couple unrelated transitions, and
// splitting the coordinator would duplicate the native lifecycle boundary across components.
// react-doctor-disable-next-line react-doctor/no-giant-component, react-doctor/prefer-useReducer
function App({ initialAuthState, initialWorkspace, initialSettings }: WormholeAppProps) {
  const sshTheme = useSshTerminalTheme(initialSettings.sshTerminalTheme);
  const [theme, setTheme] = useState<Theme>(initialSettings.theme);
  const [systemTheme, setSystemTheme] = useState(getSystemTheme);
  const contextMenuOverlayOpen = useContextMenuOverlayOpen();
  const [tree, setTree] = useState<TreeNode[]>(initialWorkspace.tree);
  const connectionTreeIndex = useMemo(() => indexConnectionTree(tree), [tree]);
  const [workspaceRefresh] = useState(() => new WorkspaceRefreshCoordinator());
  const treeRef = useRef(tree);
  useLayoutEffect(() => {
    treeRef.current = tree;
  }, [tree]);
  const [credentials, setCredentials] = useState<CredentialRecord[]>(initialWorkspace.credentials);
  const [credentialOptions, setCredentialOptions] = useState<CredentialOptionGroups>(() =>
    workspaceCredentialOptions(initialWorkspace),
  );
  const [tunnels, setTunnels] = useState(initialWorkspace.tunnels);
  const [authState, setAuthState] = useState<WormholeAuthState | null>(initialAuthState);
  const [authGate, setAuthGate] = useState<'locked' | 'unlocked'>('unlocked');
  const [lockReason, setLockReason] = useState('Unlock Wormhole to continue.');
  const [authPrompt, setAuthPrompt] = useState<AuthPromptRequest | null>(null);
  // Close confirmation must stay inside the native modal's top layer to remain interactive.
  const [authDialog, setAuthDialog] = useState<HTMLDialogElement | null>(null);
  const [mcpApprovals, setMcpApprovals] = useState<WormholeMcpApproval[]>([]);
  const [tunnelPrompts, setTunnelPrompts] = useState<WormholeTunnelPrompt[]>([]);
  const [tunnelPromptValue, setTunnelPromptValue] = useState('');
  const [routePrompts, setRoutePrompts] = useState<
    Array<{
      sessionId: string;
      leaseId: string;
      promptId: string;
      connectionName?: string;
      tunnelName?: string;
    }>
  >([]);
  const activeTunnelPromptId = tunnelPrompts[0]?.promptId;
  useEffect(() => {
    setTunnelPromptValue('');
  }, [activeTunnelPromptId]);
  const authPromptResolver = useRef<((succeeded: boolean) => void) | null>(null);
  const settleAuthConfirmation = useCallback((succeeded: boolean) => {
    authPromptResolver.current?.(succeeded);
    authPromptResolver.current = null;
    setAuthPrompt(null);
  }, []);
  const idleCheckInFlight = useRef(false);
  const lastActivityAt = useLazyRef(Date.now);
  const lastUnlockedAt = useLazyRef(Date.now);
  const quickConnectSubmitInFlight = useRef(false);
  const sshCredentialSubmitInFlight = useRef(false);
  const sshHostKeyTrustInFlight = useRef(new Set<string>());
  const webSessionAttempts = useLazyRef(() => new WebSessionAttemptTracker());
  const webSessionReconnectAttempts = useLazyRef(() => new WebSessionAttemptTracker());
  const webSessionOpenInFlight = useRef(new Map<string, number>());
  const rdpSavedCredentialAttempts = useRef(new Set<string>());
  const [runtimeBitwardenRetries] = useState(() => new KeyedRetryQueue<string>());
  const [activePage, setActivePage] = useState<NavItem>('sessions');
  const [expanded, setExpanded] = useState<Set<string>>(() =>
    restoreExpandedFolderIds(
      connectionTreeIndex.folderIds,
      initialSettings.connectionTreeExpansion,
    ),
  );
  const [connectionTreeExpansionWriter] = useState(() =>
    createConnectionTreeExpansionWriter(
      (state) => {
        if (!window.wormhole) throw new Error('The settings service is unavailable.');
        return window.wormhole.setConnectionTreeExpansion(state).then(() => undefined);
      },
      {
        initialState: serializeConnectionTreeExpansion(connectionTreeIndex.folderIds, expanded),
      },
    ),
  );
  const [selectedNodeId, setSelectedNodeId] = useState(
    () => findFirstConnection(initialWorkspace.tree)?.id ?? initialWorkspace.tree[0]?.id ?? '',
  );
  const [selectedTreeNodeIds, setSelectedTreeNodeIds] = useState<Set<string>>(() => new Set());
  const [searchText, setSearchText] = useState('');
  const [connectionTreeSearchExpansion, setConnectionTreeSearchExpansion] = useState(() => ({
    query: '',
    folderOpenById: new Map<string, boolean>(),
  }));
  const [sessions, setSessions] = useState<Session[]>([]);
  const sessionsRef = useRef(sessions);
  useLayoutEffect(() => {
    sessionsRef.current = sessions;
  }, [sessions]);
  const [selectedSessionId, setSelectedSessionId] = useState('');
  const [rdpCredentialPrompt, setRdpCredentialPrompt] = useState<string | null>(null);
  const [rdpCredentialForm, setRdpCredentialForm] = useState<RdpCredentials>({
    username: '',
    domain: '',
    password: '',
  });
  const [rdpCredentialSelection, setRdpCredentialSelection] = useState(
    manualCredentialSelectionValue,
  );
  const [rdpCredentialSave, setRdpCredentialSave] = useState(false);
  const [sshCredentialPrompt, setSshCredentialPrompt] = useState<{
    kind: 'saved' | 'quick';
    backendSessionId?: string;
    nodeId?: string;
    sessionId?: string;
  } | null>(null);
  const [sshCredentialForm, setSshCredentialForm] = useState<SshCredentials>({
    username: '',
    password: '',
  });
  const [sshCredentialSelection, setSshCredentialSelection] = useState(
    manualCredentialSelectionValue,
  );
  const [sshCredentialSave, setSshCredentialSave] = useState(false);
  const [sshCredentialPromptBusy, setSshCredentialPromptBusy] = useState(false);
  const [rdpCredentialPromptBusy, setRdpCredentialPromptBusy] = useState(false);
  const [sshKeyPassphrasePrompt, setSshKeyPassphrasePrompt] = useState<SshStartRequest | null>(
    null,
  );
  const sshKeyPassphraseInput = useRef<HTMLInputElement>(null);
  const [bitwardenUnlockPrompt, setBitwardenUnlockPrompt] = useState<{
    reason: string;
  } | null>(null);
  const [mremoteImportOpen, setMremoteImportOpen] = useState(false);
  const [newConnectionOpen, setNewConnectionOpen] = useState(false);
  const [connectionEditorMode, setConnectionEditorMode] = useState<'saved' | 'quick'>('saved');
  const [editingConnectionId, setEditingConnectionId] = useState<string | null>(null);
  const [connectionNotesReady, setConnectionNotesReady] = useState(true);
  const nativeConnectionPassword = useRef<HTMLInputElement>(null);
  const nativeConnectionNotes = useRef<HTMLTextAreaElement>(null);
  const editingConnectionVersion = useRef<string | undefined>(undefined);
  const connectionSavePending = useRef(false);
  const connectionEditorGeneration = useRef(0);
  const [removeNativeNotes, setRemoveNativeNotes] = useState(false);
  const [nativeConnectionTab, setNativeConnectionTab] = useState('general');
  const nativeSavedConnection = authState?.mode === 'vault' && connectionEditorMode === 'saved';
  const migrationEditorGeneration = connectionEditorGeneration.current;
  const [folderDetailsOpen, setFolderDetailsOpen] = useState(false);
  const editingFolderId = useRef<string | null>(null);
  const editingFolderVersion = useRef<string | undefined>(undefined);
  const folderSavePending = useRef(false);
  const editingFolderGeneration = useRef(0);
  const [folderDetailsForm, setFolderDetailsForm] = useState<FolderForm>(blankFolderForm);
  const [editorError, setEditorError] = useState('');
  const [editorBusy, setEditorBusy] = useState(false);
  const [credentialDialog, setCredentialDialog] = useState<CredentialDialogState | null>(null);
  const [sshKeyEditor, setSshKeyEditor] = useState<SshKeyEditorRequest | null>(null);
  const sshKeyEditorRef = useRef(sshKeyEditor);
  useLayoutEffect(() => {
    sshKeyEditorRef.current = authGate === 'unlocked' ? sshKeyEditor : null;
  }, [authGate, sshKeyEditor]);
  const [copiedCredentialField, setCopiedCredentialField] = useState<CredentialCopyField | null>(
    null,
  );
  const credentialRevealBusy = useRef(false);
  const credentialRevealRequest = useRef(0);
  const copiedCredentialTimer = useRef<number | undefined>(undefined);
  const [pendingDeleteNodes, setPendingDeleteNodes] = useState<TreeNode[]>([]);
  const [bookmarksView, setBookmarksView] = useState<BrowserBookmarksView | null>(null);
  const bookmarkCollection = useMemo(() => collectBrowserBookmarks(tree, true), [tree]);
  const bookmarkSession = useRef('');
  const browserBookmarks = useBrowserBookmarkIcons(bookmarkCollection, authGate === 'unlocked');
  const bookmarkTrigger = useRef<HTMLButtonElement | null>(null);
  const [deleteNodeBusy, setDeleteNodeBusy] = useState(false);
  const [deleteNodeError, setDeleteNodeError] = useState('');
  const [newConnectionForm, setNewConnectionForm] = useState(createConnectionForm);
  const nativeQuickCredentialConnection =
    authState?.mode === 'vault' &&
    connectionEditorMode === 'quick' &&
    ['rdp', 'ssh', 'sftp'].includes(newConnectionForm.protocol);
  const [connectionAuthenticationOverride, setConnectionAuthenticationOverride] =
    useState<SshAuthenticationType | null>(null);
  const [rdpExternalClientRequired, setRdpExternalClientRequired] = useState(false);
  const initialConnectionEditForm = useRef<typeof newConnectionForm | null>(null);
  const rdpExternalClientRequirementRequest = useRef(0);
  const [newFolderOpen, setNewFolderOpen] = useState(false);
  const [newFolderForm, setNewFolderForm] = useState<FolderForm>(blankFolderForm);
  const newFolderParentId = useRef<string | null>(null);
  const newFolderGeneration = useRef(0);
  const [updateCurrentVersion, setUpdateCurrentVersion] = useState('');
  const [updateResult, setUpdateResult] = useState<WormholeUpdateCheckResult | null>(null);
  const [autoCheckForUpdates, setAutoCheckForUpdates] = useState(
    initialSettings.autoCheckForUpdates,
  );
  const [dismissedUpdateVersion, setDismissedUpdateVersion] = useState<string | null>(null);
  const [lastUpdateCheck, setLastUpdateCheck] = useState<string | null>(
    initialSettings.lastUpdateCheck,
  );
  const [autoCopyOnSelect, setAutoCopyOnSelect] = useState(initialSettings.autoCopyOnSelect);
  const [confirmOnTabClose, setConfirmOnTabClose] = useState(initialSettings.confirmOnTabClose);
  const [confirmOnWindowClose, setConfirmOnWindowClose] = useState(
    initialSettings.confirmOnWindowClose,
  );
  const [confirmOnWindowCloseBusy, setConfirmOnWindowCloseBusy] = useState(false);
  const confirmOnWindowCloseSavePending = useRef(false);
  const [pendingSessionClose, setPendingSessionClose] = useState<{
    id: string;
    preferredNextSessionId?: string;
  } | null>(null);
  const [sessionCloseBusy, setSessionCloseBusy] = useState(false);
  const [pendingWindowClose, setPendingWindowClose] = useState<{
    activeSessionCount: number;
    action: 'window' | 'quit';
    resolve: (confirmed: boolean) => void;
  } | null>(null);
  const [windowCloseBusy, setWindowCloseBusy] = useState(false);
  const sidebarWidth = normalizeSidebarWidth(initialSettings.sidebarWidth);
  const [sidebarOverlayOpen, setSidebarOverlayOpen] = useState(false);
  const [sidebarImportMenuOpen, setSidebarImportMenuOpen] = useState(false);
  const sidebarWriter = useMemo(
    () =>
      createDebouncedSidebarWriter(
        (width) => window.wormhole?.setSidebarWidth(width).then(() => undefined),
        { initialWidth: initialSettings.sidebarWidth },
      ),
    [initialSettings.sidebarWidth],
  );
  const sessionCloseGate = useLazyRef(() => new SessionCloseGate());
  const sessionDisconnectGate = useLazyRef(() => new SessionCloseGate());
  const sessionResourceReleaseGate = useLazyRef(() => new SessionResourceReleaseGate());
  const rdpSessionAttempts = useLazyRef(() => new WebSessionAttemptTracker());
  const rdpEditAttempts = useLazyRef(() => new WebSessionAttemptTracker());
  const rdpCapabilityAttempts = useLazyRef(() => new WebSessionAttemptTracker());
  const [updateBusy, setUpdateBusy] = useState(false);
  const [updateStatus, setUpdateStatus] = useState('');
  const [updateDownloadProgress, setUpdateDownloadProgress] = useState<number | null>(null);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [settingsUpdatesRequest, setSettingsUpdatesRequest] = useState(0);
  const treeMovePending = useRef(false);
  const [treeMoveError, setTreeMoveError] = useState('');
  const [draggedNodeIds, setDraggedNodeIds] = useState<string[]>([]);
  const [dropTarget, setDropTarget] = useState<{
    id: string;
    placement: DropPlacement;
  } | null>(null);
  const sftpRequestSequence = useRef(0);
  const sftpRequestIds = useRef(new Map<string, number>());
  const sftpPaneRequestSequence = useRef(0);
  const sftpCancelRequests = useRef(new Set<string>());
  const sftpRefreshHandlers = useRef<
    | {
        local: (sessionId: string, path: string) => void;
        remote: (sessionId: string, path: string) => void;
      }
    | undefined
  >(undefined);
  const normalizedConnectionTreeSearch = searchText.trim().toLowerCase();
  const connectionTreeSearchActive = normalizedConnectionTreeSearch.length > 0;
  const visibleTree = useMemo(
    () => filterConnectionTree(tree, normalizedConnectionTreeSearch),
    [normalizedConnectionTreeSearch, tree],
  );
  const interactiveVisibleTree = useMemo(() => {
    if (!connectionTreeSearchActive) return visibleTree;
    return projectVisibleConnectionTree(visibleTree, (node) =>
      connectionTreeFolderIsExpanded(
        node.id,
        normalizedConnectionTreeSearch,
        node.name.toLowerCase().includes(normalizedConnectionTreeSearch),
        expanded,
        connectionTreeSearchExpansion,
      ),
    );
  }, [
    connectionTreeSearchActive,
    connectionTreeSearchExpansion,
    expanded,
    normalizedConnectionTreeSearch,
    visibleTree,
  ]);
  const editingConnectionHasInlineCredential = useMemo(
    () =>
      editingConnectionId
        ? findTreeNode(tree, editingConnectionId)?.hasInlineCredential === true
        : false,
    [editingConnectionId, tree],
  );

  useEffect(() => () => sidebarWriter.cancel(), [sidebarWriter]);
  useEffect(() => () => connectionTreeExpansionWriter.cancel(), [connectionTreeExpansionWriter]);
  useEffect(() => {
    connectionTreeExpansionWriter.schedule(connectionTreeIndex.folderIds, expanded);
  }, [connectionTreeExpansionWriter, connectionTreeIndex.folderIds, expanded]);
  useEffect(() => {
    if (authGate === 'unlocked') void connectionTreeExpansionWriter.flush().catch(() => undefined);
  }, [authGate, connectionTreeExpansionWriter]);
  useEffect(() => {
    setNativeConnectionTab('general');
  }, [newConnectionForm.protocol, newConnectionOpen]);
  const editingConnectionNotesId =
    editingConnectionId && findTreeNode(tree, editingConnectionId)?.persisted !== false
      ? editingConnectionId
      : null;
  useEffect(() => {
    const api = window.wormhole;
    if (authState?.mode === 'vault') {
      setConnectionNotesReady(true);
      return;
    }
    if (!newConnectionOpen || !editingConnectionNotesId || !api) return;
    let canceled = false;
    setConnectionNotesReady(false);
    void api
      .loadWorkspaceNodeNotes({ nodeId: editingConnectionNotesId })
      .then(({ notes }) => {
        if (canceled) return;
        setNewConnectionForm((form) => ({ ...form, notes }));
        setConnectionNotesReady(true);
      })
      .catch((error: unknown) => {
        if (canceled) return;
        setEditorError(error instanceof Error ? error.message : 'Could not load connection notes.');
      });
    return () => {
      canceled = true;
    };
  }, [newConnectionOpen, editingConnectionNotesId, authState?.mode]);

  useEffect(() => {
    const requestId = ++rdpExternalClientRequirementRequest.current;
    if (
      authState?.mode === 'vault' ||
      !newConnectionOpen ||
      newConnectionForm.protocol !== 'rdp' ||
      !window.wormhole
    ) {
      setRdpExternalClientRequired(false);
      return;
    }
    const credentialId =
      newConnectionForm.useSavedCredentials &&
      newConnectionForm.credential !== 'inherit' &&
      newConnectionForm.credential !== 'none'
        ? newConnectionForm.credential
        : undefined;
    const inheritedFromNodeId =
      newConnectionForm.useSavedCredentials &&
      newConnectionForm.credential === 'inherit' &&
      newConnectionForm.folder
        ? newConnectionForm.folder
        : undefined;
    const timer = window.setTimeout(() => {
      void window.wormhole
        ?.rdpExternalClientRequirement({
          username: newConnectionForm.username,
          domain: newConnectionForm.rdp.domain,
          credentialId,
          inheritedFromNodeId,
        })
        .then((result) => {
          if (rdpExternalClientRequirementRequest.current === requestId) {
            setRdpExternalClientRequired(result.required);
          }
        })
        .catch(() => {
          if (rdpExternalClientRequirementRequest.current === requestId) {
            setRdpExternalClientRequired(false);
          }
        });
    }, 200);
    return () => window.clearTimeout(timer);
  }, [
    newConnectionForm.credential,
    newConnectionForm.folder,
    newConnectionForm.protocol,
    newConnectionForm.rdp.domain,
    newConnectionForm.useSavedCredentials,
    newConnectionForm.username,
    newConnectionOpen,
    authState?.mode,
  ]);
  const activeSessionCount = useMemo(() => sessions.filter(isSessionActive).length, [sessions]);
  useEffect(() => {
    window.wormhole?.reportActiveSessionCount(activeSessionCount);
  }, [activeSessionCount]);
  const folders = useMemo(() => collectFolders(tree), [tree]);
  const folderSelectionOptions = useMemo<SearchableComboboxOption[]>(
    () => [
      { value: rootFolderSelectionValue, label: 'Root' },
      ...folders.map((folder) => ({ value: folder.id, label: folder.name })),
    ],
    [folders],
  );
  const connectionCredentials = useConnectionCredentials(
    newConnectionForm,
    connectionEditorMode,
    connectionAuthenticationOverride,
    credentialOptions,
  );
  const {
    connectionEditorCredentialSelectionComplete,
    connectionAuthenticationSelectionError,
    canConfigureConnectionSshAutoSudo,
  } = connectionCredentials;
  const folderCredentialOptions = useMemo(() => {
    const byID = new Map<string, CredentialRecord>();
    for (const protocol of ['ssh', 'rdp', 'vnc', 'smb'] as const) {
      for (const credential of credentialOptions[protocol]) byID.set(credential.id, credential);
    }
    return [...byID.values()].sort((left, right) => left.name.localeCompare(right.name));
  }, [credentialOptions]);
  const folderCredentialSelectionOptions = useMemo<SearchableComboboxOption[]>(
    () => [
      { value: 'inherit', label: 'Inherit from parent folder' },
      { value: 'none', label: 'No saved credential' },
      ...folderCredentialOptions.map((credential) => ({
        value: credential.id,
        label: `${credential.name} · ${protocolLabel(credential.protocol)} · ${credential.provider}`,
      })),
    ],
    [folderCredentialOptions],
  );
  const runtimeCredentialSelectionOptions = useMemo<
    Record<'ssh' | 'rdp' | 'smb', SearchableComboboxOption[]>
  >(
    () => ({
      smb: [
        { value: manualCredentialSelectionValue, label: 'Enter manually' },
        ...credentialOptions.smb.map((credential) => ({
          value: credential.id,
          label: credential.name,
        })),
      ],
      ssh: [
        { value: manualCredentialSelectionValue, label: 'Enter manually' },
        ...credentialOptions.ssh.map((credential) => ({
          value: credential.id,
          label: credential.name,
        })),
      ],
      rdp: [
        { value: manualCredentialSelectionValue, label: 'Enter manually' },
        ...credentialOptions.rdp.map((credential) => ({
          value: credential.id,
          label: credential.name,
        })),
      ],
    }),
    [credentialOptions],
  );
  const selectedSession =
    sessions.find((session) => session.id === selectedSessionId) ?? sessions[0];
  const fileCredentialProtocol =
    sessions.find(
      (session) =>
        sshCredentialPrompt?.sessionId === session.id ||
        (sshCredentialPrompt?.backendSessionId !== undefined &&
          sshCredentialPrompt.backendSessionId === session.backendSessionId),
    )?.protocol === 'smb'
      ? 'smb'
      : 'ssh';
  const resolvedTheme = theme === 'system' ? systemTheme : theme;

  useLayoutEffect(() => {
    applyTheme(resolvedTheme);
  }, [resolvedTheme]);

  useEffect(() => {
    if (!window.wormhole) return;
    let active = true;
    let receivedResult = false;
    const unsubscribeResult = window.wormhole.onUpdateResult((result) => {
      receivedResult = true;
      setUpdateStatus('');
      setUpdateResult(result);
      if (result.lastUpdateCheck) setLastUpdateCheck(result.lastUpdateCheck);
    });

    void window.wormhole
      .updateStatus()
      .then(({ currentVersion, result }) => {
        if (!active) return;
        setUpdateCurrentVersion(currentVersion);
        if (!receivedResult) {
          setUpdateResult(result);
          if (result?.lastUpdateCheck) setLastUpdateCheck(result.lastUpdateCheck);
        }
      })
      .catch(() => {
        // The settings page still exposes "Check now" when status cannot be read.
      });
    const unsubscribeProgress = window.wormhole.onUpdateProgress(({ downloaded, total }) => {
      setUpdateDownloadProgress(total > 0 ? Math.min(1, downloaded / total) : null);
    });
    return () => {
      active = false;
      unsubscribeResult();
      unsubscribeProgress();
    };
  }, []);

  async function handleCheckForUpdates() {
    if (!window.wormhole || updateBusy) return;
    setUpdateBusy(true);
    setUpdateStatus('Checking for updates…');
    try {
      const result = await window.wormhole.checkForUpdates();
      setUpdateResult(result);
      setUpdateStatus('');
      if (result.lastUpdateCheck) setLastUpdateCheck(result.lastUpdateCheck);
    } catch {
      setUpdateStatus("Couldn't reach the update server. Try again later.");
    } finally {
      setUpdateBusy(false);
    }
  }

  function handleDismissUpdate() {
    const latest = updateResult?.latestVersion;
    if (!latest) return;
    setDismissedUpdateVersion(latest);
  }

  function handleViewUpdateChanges() {
    handleDismissUpdate();
    setSettingsUpdatesRequest((request) => request + 1);
    setSettingsOpen(true);
  }

  function handleAutoCopyOnSelectChange(enabled: boolean) {
    setAutoCopyOnSelect(enabled);
    void window.wormhole?.setAutoCopyOnSelect(enabled).catch(() => {
      // Keep the responsive local value; the next launch re-syncs the persisted setting.
    });
  }

  function handleThemeChange(nextTheme: Theme) {
    setTheme(nextTheme);
    void window.wormhole?.setTheme(nextTheme).catch(() => {
      // Keep the responsive local value; the next launch re-syncs the persisted setting.
    });
  }

  async function handleInstallUpdate() {
    const latest = updateResult;
    if (
      !window.wormhole ||
      !latest?.isUpdateAvailable ||
      !latest.installerUrl ||
      !latest.installerFileName ||
      updateBusy
    ) {
      return;
    }
    setUpdateBusy(true);
    setUpdateDownloadProgress(0);
    const platform = window.wormhole.platform;
    setUpdateStatus('Downloading…');
    try {
      const installation = await installCheckedUpdate(window.wormhole, latest, () => {
        setUpdateStatus(
          platform === 'darwin'
            ? 'Download verified. Closing Wormhole and opening the disk image…'
            : platform === 'linux'
              ? 'Opening download location…'
              : 'Launching installer…',
        );
      });
      if (installation.appWillQuit) return;
      setUpdateStatus(installation.status);
      setUpdateBusy(false);
      setUpdateDownloadProgress(null);
    } catch (error) {
      setUpdateStatus(`Install failed: ${error instanceof Error ? error.message : String(error)}`);
      setUpdateBusy(false);
      setUpdateDownloadProgress(null);
    }
  }

  function handleSetAutoCheckForUpdates(enabled: boolean) {
    setAutoCheckForUpdates(enabled);
    void window.wormhole?.setUpdatePreferences({ autoCheckForUpdates: enabled }).catch(() => {
      // A failed save leaves the local switch state; the next settings read re-syncs it.
    });
  }

  const requestAuthentication = useCallback(
    (reason: string) => {
      if (authGate !== 'unlocked' || authState?.mode === 'vault') return Promise.resolve(false);
      if (authPromptResolver.current) return Promise.resolve(false);
      if (!authState?.configured || authState.mode === 'disabled') return Promise.resolve(true);

      return new Promise<boolean>((resolve) => {
        authPromptResolver.current = resolve;
        setAuthPrompt({ kind: 'confirmation', reason, autoWindowsHello: true });
      });
    },
    [authGate, authState],
  );

  function handleAuthPromptResult(succeeded: boolean) {
    if (authGate === 'locked') {
      // An action started before locking can still enqueue a confirmation. The
      // lock owns this result; unlocking must not authorize that older action.
      settleAuthConfirmation(false);
      if (succeeded) {
        setAuthGate('unlocked');
        setLockReason('Unlock Wormhole to continue.');
        lastActivityAt.current = Date.now();
        lastUnlockedAt.current = lastActivityAt.current;
      }
      return;
    }

    if (authPrompt) settleAuthConfirmation(succeeded);
  }

  async function resolveMcpApproval(approved: boolean, approval = mcpApprovals[0]) {
    if (!approval || !window.wormhole) return;
    const connection =
      approved && approval.approvalKind === 'open_connection' && approval.connectionId
        ? findTreeNode(tree, approval.connectionId)
        : undefined;
    const approvalMatches =
      approval.approvalKind !== 'open_connection' ||
      matchesMcpOpenConnectionApproval(connection, approval);
    try {
      await window.wormhole.respondMcpApproval(approval.requestId, approved && approvalMatches);
      if (approved && approvalMatches && connection) openConnection(connection);
    } catch {
      // A lock, changed connection, or disconnected SSH session can invalidate the prompt.
    } finally {
      setMcpApprovals((current) => current.filter((item) => item.requestId !== approval.requestId));
    }
  }

  const openAuthorizedMcpConnection = useEffectEvent((approval: WormholeMcpApproval) => {
    void resolveMcpApproval(true, approval);
  });

  async function resolveTunnelPrompt(cancelled: boolean) {
    const prompt = tunnelPrompts[0];
    if (!prompt || !window.wormhole) return;
    try {
      await window.wormhole.respondTunnelPrompt({
        leaseId: prompt.sessionId,
        promptId: prompt.promptId,
        value: cancelled ? '' : prompt.confirmation ? 'accept' : tunnelPromptValue,
        cancelled,
      });
    } catch {
      // The tunnel may have failed or timed out while the user was answering.
    } finally {
      setTunnelPrompts((current) => current.filter((item) => item.promptId !== prompt.promptId));
      setTunnelPromptValue('');
    }
  }

  async function resolveTunnelRoute(choice: 'tunnel' | 'direct' | 'cancel') {
    const prompt = routePrompts[0];
    if (!prompt || !window.wormhole) return;
    try {
      await window.wormhole.respondTunnelRoute({
        leaseId: prompt.leaseId,
        promptId: prompt.promptId,
        choice,
      });
    } catch {
      // The tunnel may have failed or timed out while the user was answering.
    } finally {
      setRoutePrompts((current) => current.filter((item) => item.promptId !== prompt.promptId));
    }
  }

  useEffect(() => {
    const markActivity = () => {
      lastActivityAt.current = Date.now();
    };
    window.addEventListener('keydown', markActivity);
    window.addEventListener('pointerdown', markActivity);
    window.addEventListener('touchstart', markActivity, { passive: true });
    return () => {
      window.removeEventListener('keydown', markActivity);
      window.removeEventListener('pointerdown', markActivity);
      window.removeEventListener('touchstart', markActivity);
    };
  }, [lastActivityAt]);

  useSshTerminalRetention(sessions);

  useEffect(() => {
    const unsubscribe = window.wormhole?.onSshEvent((event) => {
      // The editor owns this event stream; it does not transition the connection.
      if (event.type === 'sftp.edit') return;
      if (event.type === 'terminal-output') {
        sshTerminal(event.sessionId).receive(event);
        return;
      }
      if (event.type === 'mcp.access') {
        setSessions((current) => applySessionMcpAccess(current, event));
        return;
      }
      if (settlesSshHostKeyTrustAttempt(event.type)) {
        sshHostKeyTrustInFlight.current.delete(event.sessionId);
      }
      if (event.type === 'sftp.transfer') {
        const terminalBatch =
          event.transferState === 'batch-failed' ||
          event.transferState === 'batch-completed' ||
          event.transferState === 'batch-cancelled';
        if (terminalBatch) {
          clearSftpCancelRequestsForTransfer(sftpCancelRequests.current, event.transferId);
        } else if (event.itemId) {
          const itemKey = sftpTransferItemKey(event.transferId, event.itemId);
          if (sftpCancelRequests.current.has(itemKey)) {
            if (
              event.transferState === 'completed' ||
              event.transferState === 'failed' ||
              event.transferState === 'cancelled'
            ) {
              sftpCancelRequests.current.delete(itemKey);
            }
            return;
          }
        }
      }
      if (event.type === 'connected') {
        const fileTab = sessionsRef.current.find(
          (candidate) =>
            candidate.backendSessionId === event.sessionId &&
            isFileBrowserProtocol(candidate.protocol),
        );
        if (fileTab) window.setTimeout(() => initializeFileTransfer(fileTab.id), 0);
      }
      setSessions((current) =>
        current.map((session) => {
          if (session.backendSessionId !== event.sessionId) return session;
          if (event.type === 'tunnel.progress') {
            return {
              ...session,
              tunnelProgress: { phase: event.phase, detail: event.detail },
            };
          }
          if (event.type === 'connected') {
            return {
              ...session,
              status: 'connected',
              host: event.host,
              fingerprint: event.fingerprint,
              hostKeyMismatch: undefined,
              tunnelProgress: null,
              error: undefined,
            };
          }
          if (event.type === 'screen') return session;
          if (event.type === 'reconnecting') {
            return { ...session, ...reconnectingSshState(event) };
          }
          if (event.type === 'reconnect-failed') {
            return { ...session, ...failedSshReconnectState(event) };
          }
          if (event.type === 'sftp.opening') {
            const requestMatches =
              event.requestId === undefined
                ? session.sftp?.requestId === undefined
                : session.sftp?.requestId === event.requestId;
            if (!session.sftp || session.sftp.status === 'closing' || !requestMatches) {
              return session;
            }
            return {
              ...session,
              sftp: {
                ...session.sftp,
                status: 'opening',
                path: session.sftp?.path ?? '',
                entries: session.sftp?.entries ?? [],
                truncated: false,
                error: undefined,
                requestId: event.requestId ?? session.sftp.requestId,
              },
            };
          }
          if (event.type === 'sftp.ready') {
            if (!session.sftp || !shouldApplySftpReady(session.sftp, event.path, event.requestId)) {
              return session;
            }
            return {
              ...session,
              sftp: {
                ...session.sftp,
                status: 'ready',
                path: event.path,
                previousPath: undefined,
                entries: event.entries,
                truncated: event.truncated,
                error: undefined,
                requestId: event.requestId ?? session.sftp.requestId,
              },
            };
          }
          if (event.type === 'sftp.error') {
            if (session.sftp?.status === 'closing') {
              return { ...session, sftp: undefined };
            }
            if (!session.sftp || !shouldApplySftpError(session.sftp, event.path, event.requestId)) {
              return session;
            }
            return {
              ...session,
              sftp: {
                ...session.sftp,
                status: 'failed',
                path: session.sftp.previousPath ?? session.sftp.path,
                previousPath: undefined,
                entries: session.sftp?.entries ?? [],
                truncated: session.sftp?.truncated ?? false,
                error: event.error,
              },
            };
          }
          if (event.type === 'sftp.local.ready') {
            if (!session.sftp || session.sftp.status === 'closing') return session;
            if (session.sftp.local?.requestId && session.sftp.local.requestId !== event.requestId) {
              return session;
            }
            return {
              ...session,
              sftp: {
                ...session.sftp,
                local: {
                  status: 'ready',
                  path: event.path,
                  previousPath: undefined,
                  entries: event.entries,
                  truncated: event.truncated,
                  quickPaths: event.quickPaths ?? session.sftp.local?.quickPaths,
                  requestId: event.requestId,
                },
              },
            };
          }
          if (event.type === 'sftp.local.error') {
            if (!session.sftp || session.sftp.status === 'closing') return session;
            if (session.sftp.local?.requestId && session.sftp.local.requestId !== event.requestId) {
              return session;
            }
            const local = session.sftp.local ?? {
              status: 'opening' as const,
              path: event.path ?? '',
              entries: [],
              truncated: false,
            };
            return {
              ...session,
              sftp: {
                ...session.sftp,
                local: {
                  ...local,
                  status: 'failed',
                  path: local.previousPath ?? local.path,
                  previousPath: undefined,
                  error: event.error,
                  requestId: event.requestId,
                },
              },
            };
          }
          if (event.type === 'sftp.operation') {
            if (
              !session.sftp ||
              session.sftp.status === 'closing' ||
              !session.sftp.knownOperationIds?.[event.requestId]
            ) {
              return session;
            }
            const knownOperationIds = {
              ...(session.sftp.knownOperationIds ?? {}),
            };
            delete knownOperationIds[event.requestId];
            const currentPane: SftpPaneState =
              event.pane === 'local'
                ? (session.sftp.local ?? {
                    status: 'ready',
                    path: '',
                    entries: [],
                    truncated: false,
                  })
                : {
                    status: session.sftp.status === 'failed' ? 'failed' : 'ready',
                    path: session.sftp.path,
                    entries: session.sftp.entries,
                    truncated: session.sftp.truncated,
                    error: session.sftp.error,
                  };
            const nextPane = {
              ...currentPane,
              status: event.error ? ('failed' as const) : ('ready' as const),
              error: event.error,
            };
            return {
              ...session,
              sftp: {
                ...session.sftp,
                ...(event.pane === 'local'
                  ? { local: nextPane }
                  : {
                      status: event.error ? ('failed' as const) : ('ready' as const),
                      error: event.error,
                    }),
                knownOperationIds,
                treeRevisions: event.error
                  ? session.sftp.treeRevisions
                  : {
                      ...session.sftp.treeRevisions,
                      [event.pane]: event.requestId,
                    },
                refreshRequests: nextSftpOperationRefreshRequests(session.sftp.refreshRequests, {
                  id: event.requestId,
                  pane: event.pane,
                  path: currentPane.path,
                  error: event.error,
                }),
              },
            };
          }
          if (event.type === 'sftp.conflict' || event.type === 'sftp.transfer') {
            if (!session.sftp) return session;
            const sftp = applySftpTransferEvent(session.sftp, event);
            return sftp === session.sftp ? session : { ...session, sftp };
          }
          if (event.type === 'sftp.closed') {
            return shouldApplySftpClosed(session.sftp) ? { ...session, sftp: undefined } : session;
          }
          if (event.type === 'error') {
            return {
              ...session,
              status: 'failed',
              sftp: undefined,
              tunnelProgress: null,
              hostKeyMismatch:
                event.hostKeyExpected && event.hostKeyReceived
                  ? {
                      expected: event.hostKeyExpected,
                      received: event.hostKeyReceived,
                    }
                  : undefined,
              credentialId: event.credentialId ?? session.credentialId,
              error: event.error,
            };
          }
          return {
            ...session,
            status: 'closed',
            sftp: undefined,
            tunnelProgress: null,
          };
        }),
      );
    });

    return () => {
      unsubscribe?.();
    };
  }, []);

  useEffect(() => {
    const unsubscribe = window.wormhole?.onSerialEvent((event) => {
      setSessions((current) =>
        current.map((session) => {
          if (session.backendSessionId !== event.sessionId) return session;
          if (event.type === 'connected') {
            return {
              ...session,
              status: 'connected',
              host: event.portName,
              serialSettings: {
                baudRate: event.baudRate,
                dataBits: event.dataBits,
                stopBits: event.stopBits,
                parity: event.parity,
                flowControl: event.flowControl,
              },
              error: undefined,
            };
          }
          if (event.type === 'screen') {
            if (session.status !== 'connected') return session;
            return {
              ...session,
              terminalFrame: applySshTerminalFrame(session.terminalFrame, event.frame),
            };
          }
          if (event.type === 'error') {
            return { ...session, status: 'failed', error: event.error };
          }
          return { ...session, status: 'closed' };
        }),
      );
    });

    const unsubscribeMcp = window.wormhole?.onMcpApproval((event) => {
      if (event.type === 'mcp.approval-cancelled') {
        setMcpApprovals((current) =>
          current.filter((approval) => approval.requestId !== event.requestId),
        );
        return;
      }
      if (event.approvalMode === 'full-access' && event.approvalKind === 'open_connection') {
        openAuthorizedMcpConnection(event);
        return;
      }
      settleAuthConfirmation(false);
      setMcpApprovals((current) =>
        current.some((pending) => pending.requestId === event.requestId)
          ? current
          : [...current, event],
      );
    });
    const unsubscribeBackend = window.wormhole?.onBackendEvent((event) => {
      if (event.type === 'tunnel.progress' && event.sessionId && event.phase) {
        const phase = event.phase;
        const detail = event.detail;
        setSessions((current) =>
          current.map((session) =>
            session.backendSessionId === event.sessionId || session.id === event.sessionId
              ? { ...session, tunnelProgress: { phase, detail } }
              : session,
          ),
        );
        return;
      }
      if (event.type === 'tunnel.route' && event.sessionId && event.leaseId && event.promptId) {
        const routePrompt = {
          sessionId: event.sessionId,
          leaseId: event.leaseId,
          promptId: event.promptId,
          connectionName: event.connectionName,
          tunnelName: event.tunnelName,
        };
        setRoutePrompts((current) =>
          current.some((item) => item.promptId === routePrompt.promptId)
            ? current
            : [...current, routePrompt],
        );
        return;
      }
      if (event.type === 'tunnel.route-closed' && event.promptId) {
        setRoutePrompts((current) => current.filter((item) => item.promptId !== event.promptId));
        return;
      }
      if (event.type === 'tunnel.prompt-closed' && event.promptId) {
        setTunnelPrompts((current) => current.filter((item) => item.promptId !== event.promptId));
        return;
      }
      if (
        event.type !== 'tunnel.prompt' ||
        !event.sessionId ||
        !event.promptId ||
        !event.title ||
        typeof event.message !== 'string' ||
        (event.secret !== undefined && typeof event.secret !== 'boolean') ||
        (event.confirmation !== undefined && typeof event.confirmation !== 'boolean') ||
        (event.acceptLabel !== undefined && typeof event.acceptLabel !== 'string')
      ) {
        return;
      }
      const prompt: WormholeTunnelPrompt = {
        type: 'tunnel.prompt',
        sessionId: event.sessionId,
        promptId: event.promptId,
        title: event.title,
        message: event.message,
        secret: event.secret === true,
        confirmation: event.confirmation === true,
        acceptLabel: event.acceptLabel,
      };
      setTunnelPrompts((current) =>
        current.some((item) => item.promptId === prompt.promptId) ? current : [...current, prompt],
      );
    });
    return () => {
      unsubscribe?.();
      unsubscribeMcp?.();
      unsubscribeBackend?.();
    };
  }, [settleAuthConfirmation]);

  useEffect(() => {
    if (authGate !== 'unlocked' || !authState?.configured || authState.idleTimeoutMinutes == null) {
      return;
    }

    let active = true;
    const timeoutSeconds = authState.idleTimeoutMinutes * 60;
    const checkIdle = async () => {
      if (idleCheckInFlight.current || !window.wormhole) return;
      idleCheckInFlight.current = true;
      try {
        const systemIdle = await window.wormhole.getSystemIdleSeconds();
        if (!active) return;
        const idle = authenticationIdleSeconds(
          systemIdle.seconds,
          lastActivityAt.current,
          lastUnlockedAt.current,
          Date.now(),
        );
        if (idle >= timeoutSeconds) {
          try {
            await window.wormhole.lockAuthentication();
            settleAuthConfirmation(false);
            setLockReason('Locked after inactivity.');
            setAuthGate('locked');
          } catch {
            // Do not present a lock screen until the native session confirms that it is locked.
          }
        }
      } catch {
        // A failed idle sample must not lock a user out. The native verifier remains required
        // when the app next starts or when the user manually changes security settings.
      } finally {
        idleCheckInFlight.current = false;
      }
    };

    const timer = window.setInterval(() => void checkIdle(), 15_000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [authGate, authState, lastActivityAt, lastUnlockedAt, settleAuthConfirmation]);

  useEffect(() => {
    if (authGate === 'unlocked') return;
    workspaceRefresh.invalidate();
    credentialRevealRequest.current += 1;
    if (copiedCredentialTimer.current !== undefined) {
      window.clearTimeout(copiedCredentialTimer.current);
      copiedCredentialTimer.current = undefined;
    }
    sftpRequestIds.current.clear();
    sftpCancelRequests.current.clear();
    setMremoteImportOpen(false);
    window.wormhole?.clearMRemoteImport();
    setSshCredentialPrompt(null);
    setNewConnectionForm((form) => ({
      ...form,
      inlinePassword: '',
      removeInlinePassword: false,
    }));
    connectionEditorGeneration.current += 1;
    clearSecretInput(nativeConnectionPassword.current);
    if (nativeConnectionNotes.current) nativeConnectionNotes.current.value = '';
    setRemoveNativeNotes(false);
    setNewConnectionOpen(false);
    setFolderDetailsOpen(false);
    setNewFolderOpen(false);
    setEditingConnectionId(null);
    editingFolderId.current = null;
    editingFolderGeneration.current += 1;
    setSshCredentialPrompt(null);
    setSshCredentialForm({ username: '', password: '' });
    clearSecretInput(sshKeyPassphraseInput.current);
    setSshKeyPassphrasePrompt(null);
    setRdpCredentialPrompt(null);
    setRdpCredentialForm({ username: '', domain: '', password: '' });
    rdpSavedCredentialAttempts.current.clear();
    runtimeBitwardenRetries.clear();
    setBitwardenUnlockPrompt(null);
    newFolderParentId.current = null;
    newFolderGeneration.current += 1;
    setEditorError('');
    setCredentialDialog(null);
    setSshKeyEditor(null);
    setCopiedCredentialField(null);
    setPendingDeleteNodes([]);
    setBookmarksView(null);
    setDeleteNodeError('');
    setSessions((current) => {
      if (!current.some((session) => session.sftp)) return current;
      return current.map((session) => ({ ...session, sftp: undefined }));
    });
    setMcpApprovals([]);
  }, [authGate, runtimeBitwardenRetries, workspaceRefresh]);

  useEffect(
    () => () => {
      if (copiedCredentialTimer.current !== undefined) {
        window.clearTimeout(copiedCredentialTimer.current);
      }
    },
    [],
  );

  useEffect(() => {
    const unsubscribe = window.wormhole?.onRdpEvent((event) => {
      if (!event.sessionId || event.type === 'frame' || event.type === 'frameEnd') return;
      const savedCredentialFailure =
        rdpSavedCredentialAttempts.current.has(event.sessionId) && event.credentialFailure === true;
      if (savedCredentialFailure) {
        rdpSavedCredentialAttempts.current.delete(event.sessionId);
        setRdpCredentialForm({ username: '', domain: '', password: '' });
        setRdpCredentialSelection(manualCredentialSelectionValue);
        setRdpCredentialSave(false);
        setRdpCredentialPrompt(event.sessionId);
      }
      setSessions((current) =>
        current.map((session) => {
          if (session.id !== event.sessionId) return session;
          const next = applyRdpBackendEvent(session, event);
          return next.rdpStatus === 'connected' ||
            next.rdpStatus === 'failed' ||
            next.rdpStatus === 'disconnected'
            ? { ...next, tunnelProgress: null }
            : next;
        }),
      );
    });
    return unsubscribe;
  }, []);

  useEffect(() => {
    const unsubscribe = window.wormhole?.onWebEvent((event) => {
      setSessions((current) =>
        current.map((session) => {
          if (
            session.id !== event.sessionId ||
            !webSessionAttempts.current.isCurrent(event.sessionId, event.attempt)
          ) {
            return session;
          }
          if (event.type === 'failed') {
            return {
              ...session,
              status: 'failed',
              webIsLoading: false,
              error: event.error || 'The browser could not open this connection.',
              tunnelProgress: null,
              webUrl: event.url || session.webUrl,
              webCanGoBack: event.canGoBack,
              webCanGoForward: event.canGoForward,
              webBrowser: event.browser,
            };
          }
          return {
            ...session,
            status: event.type === 'connected' ? 'connected' : session.status,
            webIsLoading: event.isLoading,
            error: undefined,
            tunnelProgress:
              event.type === 'connected' || event.type === 'vpn-state'
                ? null
                : session.tunnelProgress,
            webUrl: event.url || session.webUrl,
            webCanGoBack: event.canGoBack,
            webCanGoForward: event.canGoForward,
            webBrowser: event.browser,
          };
        }),
      );
    });
    return unsubscribe;
  }, [webSessionAttempts]);

  useEffect(() => {
    const mediaQuery = window.matchMedia('(prefers-color-scheme: dark)');
    const handleSystemThemeChange = (event: MediaQueryListEvent) => {
      setSystemTheme(event.matches ? 'dark' : 'light');
    };

    setSystemTheme(mediaQuery.matches ? 'dark' : 'light');
    mediaQuery.addEventListener('change', handleSystemThemeChange);
    return () => mediaQuery.removeEventListener('change', handleSystemThemeChange);
  }, []);

  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if (isWormholeShortcutSuppressed(event)) return;
      const target = event.target instanceof Element ? event.target : null;
      const editableTarget = target?.closest<HTMLElement>(
        'input, textarea, select, [contenteditable]:not([contenteditable="false"])',
      );
      const action = resolveConnectionTreeShortcut(event, {
        unlocked: authGate === 'unlocked',
        dialogOpen: Boolean(document.querySelector('[role="dialog"], [role="alertdialog"]')),
        editableTarget: isEditableConnectionTreeShortcutTarget({
          tagName: editableTarget?.tagName,
          isContentEditable:
            editableTarget?.isContentEditable ||
            (target instanceof HTMLElement && target.isContentEditable),
        }),
        portaledWidgetOpen: Boolean(
          document.querySelector(connectionTreeShortcutPortaledWidgetSelector),
        ),
        withinTree: Boolean(target?.closest('[data-connection-tree-shortcut-scope]')),
        deleteBusy: deleteNodeBusy,
        tree,
        visibleTree: interactiveVisibleTree,
        selectedNodeId,
        selectedNodeIds: [...selectedTreeNodeIds],
      });
      if (!action) return;

      event.preventDefault();
      if (action.kind === 'quick-connect') {
        openQuickConnect();
      } else if (action.kind === 'new-folder') {
        openNewFolder(action.parentFolderId);
      } else if (action.kind === 'new-connection') {
        openNewConnection(action.parentFolderId);
      } else if (action.kind === 'delete') {
        openDeleteNodes(action.nodeIds);
      } else {
        const node = findTreeNode(tree, action.nodeId);
        if (!node) return;
        if (action.kind === 'edit') openEditNode(node);
        else openConnection(node);
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => {
      window.removeEventListener('keydown', handleKeyDown);
    };
  });

  function toggleFolder(id: string, value?: boolean) {
    setExpanded((current) => {
      const next = new Set(current);
      const shouldOpen = value ?? !next.has(id);
      if (shouldOpen) next.add(id);
      else next.delete(id);
      return next;
    });
  }

  function toggleAllFolders(value: boolean) {
    startTransition(() => {
      setExpanded((current) => {
        const alreadyApplied = value
          ? current.size === connectionTreeIndex.folderIds.length &&
            connectionTreeIndex.folderIds.every((id) => current.has(id))
          : current.size === 0;
        return alreadyApplied
          ? current
          : value
            ? new Set(connectionTreeIndex.folderIds)
            : new Set();
      });
    });
  }

  function toggleTreeNodeSelection(id: string, checked: boolean) {
    const next = new Set(selectedTreeNodeIds);
    if (checked) next.add(id);
    else next.delete(id);
    setSelectedTreeNodeIds(next);
    setSelectedNodeId(checked ? id : ([...next].at(-1) ?? ''));
  }

  function updateTreeSearchText(value: string) {
    setSearchText(value);
    setSelectedTreeNodeIds(new Set());
    setSelectedNodeId('');
  }

  function getDraggedNodeIds(node: TreeNode): string[] {
    if (!selectedTreeNodeIds.has(node.id)) return [node.id];

    const selectedNodes: TreeNode[] = [];
    for (const id of selectedTreeNodeIds) {
      const selected = findTreeNode(tree, id);
      if (selected) selectedNodes.push(selected);
    }

    const topLevelIds: string[] = [];
    for (const selected of selectedNodes) {
      const nested = selectedNodes.some(
        (ancestor) => ancestor.id !== selected.id && containsTreeNode(ancestor, selected.id),
      );
      if (!nested) topLevelIds.push(selected.id);
    }
    return topLevelIds;
  }

  function handleTreeDragStart(event: DragEvent<HTMLButtonElement>, node: TreeNode) {
    if (treeMovePending.current || searchText.trim()) {
      event.preventDefault();
      return;
    }

    event.dataTransfer.effectAllowed = 'move';
    const draggedIds = getDraggedNodeIds(node);
    event.dataTransfer.setData('text/plain', JSON.stringify(draggedIds));
    setDraggedNodeIds(draggedIds);
    setDropTarget(null);
  }

  function handleTreeDragOver(event: DragEvent<HTMLDivElement>, node: TreeNode) {
    if (treeMovePending.current || draggedNodeIds.length === 0 || searchText.trim()) return;

    const placement = getTreeDropPlacement(event, node);
    if (!canDropTreeNodes(tree, draggedNodeIds, node.id, placement)) {
      event.dataTransfer.dropEffect = 'none';
      setDropTarget(null);
      return;
    }

    event.preventDefault();
    event.dataTransfer.dropEffect = 'move';
    setDropTarget({ id: node.id, placement });
  }

  function handleTreeDragLeave(event: DragEvent<HTMLDivElement>, node: TreeNode) {
    const relatedTarget = event.relatedTarget;
    if (relatedTarget instanceof Element && event.currentTarget.contains(relatedTarget)) return;

    setDropTarget((current) => (current?.id === node.id ? null : current));
  }

  async function handleTreeDrop(event: DragEvent<HTMLDivElement>, node: TreeNode) {
    event.preventDefault();
    if (treeMovePending.current) return;
    const sourceIds =
      draggedNodeIds.length > 0
        ? draggedNodeIds
        : parseDraggedNodeIds(event.dataTransfer.getData('text/plain'));
    if (sourceIds.length === 0 || searchText.trim()) return;

    const currentTree = treeRef.current;
    const placement = getTreeDropPlacement(event, node);
    if (!canDropTreeNodes(currentTree, sourceIds, node.id, placement)) return;

    treeMovePending.current = true;
    setTreeMoveError('');
    try {
      if (sourceIds.some((id) => findTreeNode(currentTree, id)?.persisted)) {
        if (
          !window.wormhole ||
          !node.persisted ||
          sourceIds.some((id) => !findTreeNode(currentTree, id)?.persisted)
        ) {
          throw new Error('The workspace service cannot save this move.');
        }
        const selection =
          authState?.mode === 'vault'
            ? vaultDeleteSelection(currentTree, [...sourceIds, node.id]).nodes
            : undefined;
        const result = selection
          ? await window.wormhole.moveVaultNodes({
              nodes: selection.slice(0, -1),
              target: selection.at(-1)!,
              placement,
            })
          : await window.wormhole.moveWorkspaceNodes({
              nodeIds: sourceIds,
              targetId: node.id,
              placement,
            });
        if (!result.moved) throw new Error('The workspace did not save the move.');
        try {
          await refreshWorkspace();
        } catch (error: unknown) {
          // Persistence succeeded: keep the committed move visible even if the refresh failed.
          setTree((current) =>
            current === currentTree
              ? moveTreeNodes(current, sourceIds, node.id, placement)
              : current,
          );
          setTreeMoveError(
            `Move saved, but the workspace could not be refreshed: ${
              error instanceof Error ? error.message : 'unknown error'
            }`,
          );
        }
      } else {
        setTree((current) => moveTreeNodes(current, sourceIds, node.id, placement));
      }
    } catch (error: unknown) {
      setTreeMoveError(error instanceof Error ? error.message : 'Could not move the nodes.');
      setDraggedNodeIds([]);
      setDropTarget(null);
      return;
    } finally {
      treeMovePending.current = false;
    }
    setSelectedNodeId(sourceIds[0]);
    if (placement === 'inside') toggleFolder(node.id, true);
    setDraggedNodeIds([]);
    setDropTarget(null);
  }

  function handleTreeDragEnd() {
    setDraggedNodeIds([]);
    setDropTarget(null);
  }

  function startSshSession(request: SshStartRequest) {
    const api = window.wormhole;
    if (!api) {
      setSessions((current) =>
        current.map((session) =>
          session.backendSessionId === request.sessionId
            ? {
                ...session,
                status: 'failed',
                error: 'The SSH service is unavailable.',
              }
            : session,
        ),
      );
      return;
    }

    const target = sessionsRef.current.find(
      (candidate) =>
        candidate.backendSessionId === request.sessionId ||
        candidate.id === request.frontendSessionId,
    );
    const { frontendSessionId } = request;
    setSessions((current) =>
      current.map((session) =>
        session.backendSessionId === request.sessionId
          ? {
              ...session,
              sshManualCredentials:
                authState?.mode === 'vault' && Boolean(request.manualCredentials),
              sshManualKeyPassphrase:
                authState?.mode === 'vault' && Boolean(request.manualKeyPassphrase),
              ...(session.nodeId ? { sshCredentialOverride: request.credentialId } : {}),
              ...(session.quickTarget && (request.credentialId || request.manualCredentials)
                ? {
                    credentialId: request.manualCredentials ? undefined : request.credentialId,
                    quickTarget: {
                      ...session.quickTarget,
                      credentialId: request.manualCredentials ? '' : request.credentialId!,
                    },
                  }
                : {}),
            }
          : session,
      ),
    );
    let opening: Promise<WormholeSshConnected>;
    try {
      opening = api.openSshSession(sshConnectRequest(request, target, authState?.mode === 'vault'));
    } catch (error: unknown) {
      opening = Promise.reject(error);
    }
    void opening.catch((error: unknown) => {
      const message = error instanceof Error ? error.message : String(error);
      // The structured backend event owns host-key mismatch state. Ignoring the parallel IPC
      // rejection prevents an older open promise from overwriting a trust retry using this ID.
      if (isSshHostKeyMismatchError(message)) return;
      if (
        authState?.mode !== 'vault' &&
        requiresSshKeyPassphrasePrompt(message) &&
        !request.manualKeyPassphrase
      ) {
        clearSecretInput(sshKeyPassphraseInput.current);
        setSshKeyPassphrasePrompt(request);
      } else if (isBitwardenUnlockError(message)) {
        requestRuntimeBitwardenUnlock(`ssh:${request.sessionId}`, message, () =>
          startSshSession(request),
        );
      } else if (authState?.mode !== 'vault') {
        const promptTarget = sshCredentialPromptTarget(request, message);
        if (promptTarget === 'saved' && request.nodeId) {
          setSshCredentialForm({
            username: findTreeNode(treeRef.current, request.nodeId)?.username ?? '',
            password: '',
          });
          setSshCredentialSelection(manualCredentialSelectionValue);
          setSshCredentialSave(false);
          setSshCredentialPrompt({
            kind: 'saved',
            backendSessionId: request.sessionId,
            nodeId: request.nodeId,
          });
        } else if (promptTarget === 'quick') {
          const sessionId =
            frontendSessionId ??
            sessionsRef.current.find(
              (candidate) => candidate.backendSessionId === request.sessionId,
            )?.id;
          if (sessionId) {
            setSshCredentialForm({ username: '', password: '' });
            setSshCredentialSelection(manualCredentialSelectionValue);
            setSshCredentialSave(false);
            setSshCredentialPrompt({ kind: 'quick', sessionId });
          }
        }
      }
      setSessions((current) =>
        current.map((session) =>
          session.backendSessionId === request.sessionId
            ? {
                ...session,
                status: 'failed',
                error: message,
              }
            : session,
        ),
      );
    });
  }

  function submitSshKeyPassphrase(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const request = sshKeyPassphrasePrompt;
    const passphrase = takeOneShotSecret(sshKeyPassphraseInput.current);
    if (!request || !passphrase) return;
    setSshKeyPassphrasePrompt(null);
    setSessions((current) =>
      current.map((session) =>
        session.backendSessionId === request.sessionId
          ? { ...session, status: 'connecting', error: undefined }
          : session,
      ),
    );
    startSshSession({
      ...request,
      keyPassphrase: passphrase,
      manualKeyPassphrase: true,
    });
  }

  async function submitSshCredentials(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const prompt = sshCredentialPrompt;
    if (!prompt || sshCredentialPromptBusy) return;
    const selectedCredentialID =
      sshCredentialSelection === manualCredentialSelectionValue ? '' : sshCredentialSelection;
    if (!selectedCredentialID && !sshCredentialForm.username.trim()) return;
    const credentials = {
      username: sshCredentialForm.username.trim(),
      password: sshCredentialForm.password,
    };
    setSshCredentialPromptBusy(true);
    try {
      if (prompt.kind === 'saved' && prompt.nodeId && sshCredentialSave) {
        await saveRuntimeConnectionCredential(
          prompt.nodeId,
          fileCredentialProtocol,
          selectedCredentialID,
          credentials,
        );
      }
      setSshCredentialPrompt(null);
      setSshCredentialForm({ username: '', password: '' });
      if (prompt.kind === 'quick' && prompt.sessionId) {
        sshCredentialSubmitInFlight.current = true;
        startQuickSshSession(prompt.sessionId, credentials, selectedCredentialID || undefined);
        return;
      }
      if (!prompt.backendSessionId || !prompt.nodeId) return;
      setSessions((current) =>
        current.map((session) =>
          session.backendSessionId === prompt.backendSessionId
            ? { ...session, status: 'connecting', error: undefined }
            : session,
        ),
      );
      startSshSession({
        sessionId: prompt.backendSessionId,
        nodeId: prompt.nodeId,
        credentialId: !sshCredentialSave && selectedCredentialID ? selectedCredentialID : undefined,
        manualCredentials: !sshCredentialSave && !selectedCredentialID,
        username: !sshCredentialSave && !selectedCredentialID ? credentials.username : undefined,
        password: !sshCredentialSave && !selectedCredentialID ? credentials.password : undefined,
      });
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Could not save SSH credentials.';
      setSessions((current) =>
        current.map((session) =>
          session.backendSessionId === prompt.backendSessionId
            ? { ...session, status: 'failed', error: message }
            : session,
        ),
      );
    } finally {
      setSshCredentialPromptBusy(false);
    }
  }

  function requestRuntimeBitwardenUnlock(key: string, reason: string, retry: () => void) {
    runtimeBitwardenRetries.upsert(key, retry);
    setBitwardenUnlockPrompt((current) => current ?? { reason });
  }

  function dismissRuntimeBitwardenUnlock() {
    runtimeBitwardenRetries.clear();
    setBitwardenUnlockPrompt(null);
  }

  async function resumeBitwardenActions() {
    const retries = runtimeBitwardenRetries.drain();
    setBitwardenUnlockPrompt(null);
    for (const retry of retries) retry();
    try {
      await refreshWorkspaceCredentials();
    } catch {
      // Authentication succeeded; a catalog refresh failure must not discard pending actions.
    }
  }

  function startSerialSession(
    sessionId: string,
    nodeId: string | undefined,
    portName: string,
    settings: SerialSettings,
  ) {
    const api = window.wormhole;
    if (!api) {
      setSessions((current) =>
        current.map((session) =>
          session.backendSessionId === sessionId
            ? {
                ...session,
                status: 'failed',
                error: 'The serial service is unavailable.',
              }
            : session,
        ),
      );
      return;
    }

    const request = nodeId
      ? { sessionId, nodeId, columns: 80, rows: 24 }
      : { sessionId, portName, settings, columns: 80, rows: 24 };
    void api.openSerialSession(request).catch((error: unknown) => {
      setSessions((current) =>
        current.map((session) =>
          session.backendSessionId === sessionId
            ? {
                ...session,
                status: 'failed',
                error: error instanceof Error ? error.message : String(error),
              }
            : session,
        ),
      );
    });
  }

  function startWebSession(session: Session) {
    if (webSessionOpenInFlight.current.has(session.id)) return;
    webSessionReconnectAttempts.current.cancel(session.id);
    const generation = webSessionAttempts.current.begin(session.id);
    webSessionOpenInFlight.current.set(session.id, generation);
    const api = window.wormhole;
    if (!api) {
      webSessionOpenInFlight.current.delete(session.id);
      setSessions((current) =>
        webSessionAttempts.current.isCurrent(session.id, generation)
          ? current.map((candidate) =>
              candidate.id === session.id
                ? {
                    ...candidate,
                    status: 'failed',
                    error: 'The web session service is unavailable.',
                  }
                : candidate,
            )
          : current,
      );
      return;
    }

    let opening: Promise<WormholeWebTarget>;
    try {
      opening = api.openWebSession(
        webConnectRequest(session, generation, authState?.mode === 'vault'),
      );
    } catch (error) {
      opening = Promise.reject(error);
    }
    void opening
      .then(
        (target) => {
          setSessions((current) =>
            webSessionAttempts.current.isCurrent(session.id, generation)
              ? current.map((candidate) =>
                  candidate.id === session.id
                    ? {
                        ...candidate,
                        webUrl: target.url,
                        webBrowser: candidate.webBrowser ?? target.browser,
                        webIgnoreCertErrors: target.ignoreCertErrors,
                        bitwardenPopupUrl: target.bitwarden?.popupUrl,
                        bitwardenVaultAvailable: target.bitwardenVaultAvailable,
                      }
                    : candidate,
                )
              : current,
          );
        },
        (error: unknown) => {
          setSessions((current) =>
            webSessionAttempts.current.isCurrent(session.id, generation)
              ? current.map((candidate) =>
                  candidate.id === session.id
                    ? {
                        ...candidate,
                        status: 'failed',
                        error: error instanceof Error ? error.message : String(error),
                      }
                    : candidate,
                )
              : current,
          );
        },
      )
      .finally(() => {
        if (webSessionOpenInFlight.current.get(session.id) === generation) {
          webSessionOpenInFlight.current.delete(session.id);
        }
      });
  }

  async function closeWebSession(sessionId: string): Promise<void> {
    webSessionReconnectAttempts.current.cancel(sessionId);
    webSessionOpenInFlight.current.delete(sessionId);
    webSessionAttempts.current.cancel(sessionId);
    await window.wormhole?.closeWebSession(sessionId);
  }

  async function requestRdpCredentials(sessionId: string) {
    const session = sessionsRef.current.find((candidate) => candidate.id === sessionId);
    if (!session || session.protocol !== 'rdp') return;
    setSelectedSessionId(sessionId);
    setActivePage('sessions');
    if (authState?.mode === 'vault' || session.nodeId || session.credentialId) {
      startRdpSession(
        sessionId,
        { username: '', domain: '', password: '' },
        Boolean(
          authState?.mode === 'vault' &&
          (session.rdpManualCredentials ||
            (session.quickTarget && !session.quickTarget.credentialId)),
        ),
      );
      return;
    }
    setRdpCredentialForm({ username: '', domain: '', password: '' });
    setRdpCredentialSelection(manualCredentialSelectionValue);
    setRdpCredentialSave(false);
    setRdpCredentialPrompt(sessionId);
  }

  function startRdpSession(
    sessionId: string,
    credentials: RdpCredentials,
    manualCredentials: boolean,
    credentialIdOverride?: string,
  ) {
    const session = sessionsRef.current.find((candidate) => candidate.id === sessionId);
    if (!session || session.protocol !== 'rdp') return;
    rdpEditAttempts.current.cancel(sessionId);
    const attempt = rdpSessionAttempts.current.begin(sessionId);

    const normalizedCredentials = {
      username: credentials.username.trim(),
      domain: credentials.domain.trim(),
      password: credentials.password,
    };
    if (manualCredentials || authState?.mode === 'vault') {
      rdpSavedCredentialAttempts.current.delete(sessionId);
    } else {
      rdpSavedCredentialAttempts.current.add(sessionId);
    }
    setSessions((current) =>
      current.map((candidate) =>
        candidate.id === sessionId
          ? {
              ...candidate,
              rdpStatus: 'starting',
              rdpManualCredentials: authState?.mode === 'vault' && manualCredentials,
              rdpError: undefined,
              tunnelProgress: null,
              rdpProfile: defaultRdpProfile(candidate),
            }
          : candidate,
      ),
    );

    const wormhole = window.wormhole;
    if (!wormhole) {
      setSessions((current) =>
        current.map((candidate) =>
          candidate.id === sessionId
            ? {
                ...candidate,
                rdpStatus: 'failed',
                rdpError: 'The RDP service is unavailable.',
              }
            : candidate,
        ),
      );
      return;
    }

    void waitForRdpSurfaceBounds(sessionId)
      .then(async (bounds) => {
        await sessionResourceReleaseGate.current.waitForRelease(sessionId);
        // Opening a saved connection creates and starts its tab in one event. Wait one frame for
        // that tab's real layout so the native host never centers prompts or initializes the
        // remote desktop from the backend's 1x1 startup placeholder.
        if (
          !rdpSessionAttempts.current.isCurrent(sessionId, attempt) ||
          sessionCloseGate.current.activeSessionIds().has(sessionId) ||
          !sessionsRef.current.some(
            (candidate) => candidate.id === sessionId && candidate.protocol === 'rdp',
          )
        ) {
          return;
        }
        sessionResourceReleaseGate.current.reset(sessionId);
        if (authState?.mode === 'vault')
          return wormhole.openVaultRdpSession(
            vaultRdpConnectRequest(
              {
                sessionId,
                nodeId: session.nodeId,
                quickTarget: session.quickTarget
                  ? {
                      ...session.quickTarget,
                      credentialId: manualCredentials ? '' : session.quickTarget.credentialId,
                    }
                  : undefined,
                credentialId: credentialIdOverride,
                bounds,
              },
              manualCredentials,
            ),
          );
        return wormhole.startRdpSession({
          sessionId,
          profile: {
            ...defaultRdpProfile(session),
            credentialId: !session.nodeId
              ? (credentialIdOverride ?? session.rdpProfile?.credentialId)
              : undefined,
            credentialIdOverride:
              session.nodeId && credentialIdOverride ? credentialIdOverride : undefined,
            username: manualCredentials ? normalizedCredentials.username || undefined : undefined,
            domain: manualCredentials ? normalizedCredentials.domain || undefined : undefined,
            password: manualCredentials ? normalizedCredentials.password || undefined : undefined,
          },
          bounds,
          manualCredentials,
        });
      })
      .catch((error: unknown) => {
        if (!rdpSessionAttempts.current.isCurrent(sessionId, attempt)) return;
        const message = error instanceof Error ? error.message : 'The RDP service could not start.';
        if (isBitwardenUnlockError(message)) {
          requestRuntimeBitwardenUnlock(`rdp:${sessionId}`, message, () =>
            manualCredentials
              ? requestRdpCredentials(sessionId)
              : startRdpSession(sessionId, normalizedCredentials, false, credentialIdOverride),
          );
        } else if (
          authState?.mode !== 'vault' &&
          !manualCredentials &&
          requiresRdpCredentialPrompt(message)
        ) {
          rdpSavedCredentialAttempts.current.delete(sessionId);
          setRdpCredentialForm({ username: '', domain: '', password: '' });
          setRdpCredentialSelection(manualCredentialSelectionValue);
          setRdpCredentialSave(false);
          setRdpCredentialPrompt(sessionId);
        }
        setSessions((current) =>
          current.map((candidate) =>
            candidate.id === sessionId
              ? { ...candidate, rdpStatus: 'failed', rdpError: message }
              : candidate,
          ),
        );
      });
  }

  function retryRdpSession(sessionId: string, manualCredentials?: boolean) {
    void (async () => {
      const source = sessionsRef.current.find((session) => session.id === sessionId);
      if (!source || source.protocol !== 'rdp') return;
      const manual =
        authState?.mode === 'vault' && (manualCredentials ?? source.rdpManualCredentials ?? false);
      if (canDisconnectRemoteDesktopSession(source) || manual) {
        if (!(await disconnectRemoteDesktopSession(sessionId))) return;
      }
      if (manual) startRdpSession(sessionId, { username: '', domain: '', password: '' }, true);
      else await requestRdpCredentials(sessionId);
    })();
  }

  const refreshRdpSystemClientCapability = useCallback(
    (sessionId: string, nodeId: string | undefined) => {
      if (!nodeId) return;
      const attempt = rdpCapabilityAttempts.current.begin(sessionId);
      setSessions((current) =>
        current.map((session) =>
          session.id === sessionId && session.protocol === 'rdp' && session.nodeId === nodeId
            ? { ...session, rdpSystemClientSupported: false }
            : session,
        ),
      );
      const api = window.wormhole;
      if (!api) return;
      void api
        .getRdpSystemClientCapability({ nodeId })
        .then((capability) => {
          if (!rdpCapabilityAttempts.current.isCurrent(sessionId, attempt)) return;
          setSessions((current) =>
            current.map((session) =>
              session.id === sessionId && session.protocol === 'rdp' && session.nodeId === nodeId
                ? { ...session, rdpSystemClientSupported: capability.supported }
                : session,
            ),
          );
        })
        .catch(() => {
          if (!rdpCapabilityAttempts.current.isCurrent(sessionId, attempt)) return;
          setSessions((current) =>
            current.map((session) =>
              session.id === sessionId && session.protocol === 'rdp'
                ? { ...session, rdpSystemClientSupported: false }
                : session,
            ),
          );
        });
    },
    [rdpCapabilityAttempts],
  );

  useLayoutEffect(() => {
    for (const session of sessionsRef.current) {
      if (session.protocol === 'rdp' && session.nodeId) {
        refreshRdpSystemClientCapability(session.id, session.nodeId);
      }
    }
  }, [refreshRdpSystemClientCapability, tree]);

  async function disconnectSessionAiAgent(sessionId: string): Promise<void> {
    const source = sessionsRef.current.find((session) => session.id === sessionId);
    if (!source?.backendSessionId || !canDisconnectSessionAiAgent(source)) return;
    try {
      const api = window.wormhole;
      if (!api) throw new Error('The MCP service is unavailable.');
      await api.revokeMcpSessionAccess(source.backendSessionId);
      // The backend access event updates every tab; a late response must not overwrite a new grant.
    } catch {
      setSessions((current) =>
        current.map((session) =>
          session.backendSessionId === source.backendSessionId
            ? { ...session, mcpAccessError: 'Could not disconnect the AI agent. Try again.' }
            : session,
        ),
      );
    }
  }

  async function disconnectRemoteDesktopSession(sessionId: string): Promise<boolean> {
    const source = sessionsRef.current.find((session) => session.id === sessionId);
    if (!source || !canDisconnectRemoteDesktopSession(source)) return false;
    if (source.protocol === 'rdp') {
      rdpEditAttempts.current.cancel(sessionId);
      rdpSessionAttempts.current.cancel(sessionId);
    }

    let disconnected = false;
    const ran = await sessionDisconnectGate.current.run(sessionId, async () => {
      try {
        const api = window.wormhole;
        if (!api) throw new Error('The remote desktop service is unavailable.');
        if (source.protocol === 'rdp') {
          await api.commandRdpSession({ sessionId, operation: 'disconnect' });
          rdpSavedCredentialAttempts.current.delete(sessionId);
          if (rdpCredentialPrompt === sessionId) setRdpCredentialPrompt(null);
        } else {
          const response = await api.sendVncCommand({
            action: 'vnc.disconnect',
            sessionId,
          });
          if (!response.ok) {
            throw new Error(response.error || 'The VNC disconnect request could not be completed.');
          }
        }
        for (const key of sessionRuntimeRetryKeys(source)) {
          runtimeBitwardenRetries.remove(key);
        }
        setSessions((current) =>
          current.map((session) =>
            session.id === sessionId
              ? {
                  ...session,
                  ...disconnectedRemoteDesktopState(session),
                  error: undefined,
                  rdpError: undefined,
                  tunnelProgress: null,
                }
              : session,
          ),
        );
        disconnected = true;
      } catch (error) {
        const message =
          error instanceof Error ? error.message : 'The session could not disconnect.';
        setSessions((current) =>
          current.map((session) =>
            session.id === sessionId
              ? session.protocol === 'rdp'
                ? { ...session, rdpStatus: 'failed', rdpError: message }
                : { ...session, error: message }
              : session,
          ),
        );
      }
    });
    return ran && disconnected;
  }

  async function openRdpInSystemClient(sessionId: string) {
    const source = sessionsRef.current.find((session) => session.id === sessionId);
    if (!source?.nodeId || !canOpenRdpSystemClient(source)) return;
    const api = window.wormhole;
    if (!api) return;
    rdpEditAttempts.current.cancel(sessionId);
    const attempt = rdpSessionAttempts.current.begin(sessionId);
    rdpSavedCredentialAttempts.current.delete(sessionId);
    if (rdpCredentialPrompt === sessionId) setRdpCredentialPrompt(null);
    try {
      await sessionResourceReleaseGate.current.waitForRelease(sessionId);
      if (
        !rdpSessionAttempts.current.isCurrent(sessionId, attempt) ||
        sessionCloseGate.current.activeSessionIds().has(sessionId) ||
        !sessionsRef.current.some(
          (session) => session.id === sessionId && session.protocol === 'rdp',
        )
      ) {
        return;
      }
      sessionResourceReleaseGate.current.reset(sessionId);
      const result = await api.openRdpInSystemClient({
        sessionId,
        nodeId: source.nodeId,
      });
      if (!rdpSessionAttempts.current.isCurrent(sessionId, attempt) || result.ok) return;
      setSessions((current) =>
        current.map((session) =>
          session.id === sessionId
            ? applyRdpSystemClientOpenFailure(session, result.error, result.lifecycleCommitted)
            : session,
        ),
      );
      refreshRdpSystemClientCapability(sessionId, source.nodeId);
    } catch (error) {
      if (!rdpSessionAttempts.current.isCurrent(sessionId, attempt)) return;
      const message =
        error instanceof Error ? error.message : 'System Remote Desktop could not start.';
      setSessions((current) =>
        current.map((session) =>
          session.id === sessionId
            ? applyRdpSystemClientOpenFailure(session, message, false)
            : session,
        ),
      );
      refreshRdpSystemClientCapability(sessionId, source.nodeId);
    }
  }

  async function submitRdpCredentials(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!rdpCredentialPrompt || rdpCredentialPromptBusy) return;
    const sessionId = rdpCredentialPrompt;
    const credentials = rdpCredentialForm;
    const source = sessionsRef.current.find((session) => session.id === sessionId);
    const selectedCredentialID =
      rdpCredentialSelection === manualCredentialSelectionValue ? '' : rdpCredentialSelection;
    if (!selectedCredentialID && !credentials.username.trim()) return;
    setRdpCredentialPromptBusy(true);
    try {
      if (source?.nodeId && rdpCredentialSave) {
        await saveRuntimeConnectionCredential(
          source.nodeId,
          'rdp',
          selectedCredentialID,
          credentials,
        );
      }
      setRdpCredentialPrompt(null);
      setRdpCredentialForm({ username: '', domain: '', password: '' });
      if (source && canDisconnectRemoteDesktopSession(source)) {
        if (!(await disconnectRemoteDesktopSession(sessionId))) return;
      }
      startRdpSession(
        sessionId,
        credentials,
        !rdpCredentialSave && !selectedCredentialID,
        !rdpCredentialSave ? selectedCredentialID || undefined : undefined,
      );
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Could not save RDP credentials.';
      setSessions((current) =>
        current.map((session) =>
          session.id === sessionId
            ? { ...session, rdpStatus: 'failed', rdpError: message }
            : session,
        ),
      );
    } finally {
      setRdpCredentialPromptBusy(false);
    }
  }

  function requestSshCredentials(sessionId: string) {
    const session = sessions.find((candidate) => candidate.id === sessionId);
    if (
      !session ||
      (session.protocol !== 'ssh' && !isFileBrowserProtocol(session.protocol)) ||
      session.nodeId
    )
      return;
    if (authState?.mode === 'vault') {
      startQuickSshSession(sessionId, { username: '', password: '' });
      return;
    }
    sshCredentialSubmitInFlight.current = false;
    setSshCredentialForm({ username: '', password: '' });
    setSshCredentialSelection(manualCredentialSelectionValue);
    setSshCredentialSave(false);
    setSshCredentialPrompt({ kind: 'quick', sessionId });
    setSelectedSessionId(sessionId);
    setActivePage('sessions');
  }

  function startQuickSshSession(
    sessionId: string,
    credentials: SshCredentials,
    credentialId?: string,
  ) {
    const session = sessions.find((candidate) => candidate.id === sessionId);
    if (
      !session ||
      (session.protocol !== 'ssh' && !isFileBrowserProtocol(session.protocol)) ||
      session.nodeId
    )
      return;

    const backendSessionId = newSessionToken();
    const username = authState?.mode === 'vault' ? '' : credentials.username.trim();
    setSessions((current) =>
      current.map((candidate) =>
        candidate.id === sessionId
          ? {
              ...candidate,
              backendSessionId,
              mcpAccessible: false,
              status: 'connecting',
              terminalFrame: undefined,
              sftp: undefined,
              error: undefined,
              hostKeyMismatch: undefined,
              tunnelProgress: null,
            }
          : candidate,
      ),
    );
    startSshSession({
      sessionId: backendSessionId,
      frontendSessionId: sessionId,
      quickTarget: session.quickTarget,
      host: session.host,
      port: session.port,
      mode: fileSessionMode(session.protocol),
      credentialId,
      ...(authState?.mode === 'vault'
        ? { manualCredentials: !credentialId }
        : {
            username: credentialId ? undefined : username,
            password: credentialId ? undefined : credentials.password,
          }),
      tunnelConfigId: session.tunnelConfigId,
    });
  }

  function openConnection(node: TreeNode) {
    if (node.kind !== 'connection' || !node.protocol) return;
    if (node.browserBookmark?.unavailable) {
      openEditConnection(node);
      return;
    }

    // A saved connection can change protocol while keeping its tab. Reserve a
    // canonical ID for every vault tab so a later web/desktop edit remains valid.
    const sessionId = authState?.mode === 'vault' ? node.id : `session-${node.id}`;
    // Saved connections reuse their tab/native surface ID. Queue a reopen until
    // the old resources are released so a late disconnect cannot close the new one.
    if (
      sessionCloseGate.current.reopenAfterClose(sessionId, () => {
        const currentNode = findTreeNode(treeRef.current, node.id);
        if (currentNode) openConnection(currentNode);
      })
    ) {
      return;
    }
    if (webSessionOpenInFlight.current.has(sessionId)) {
      setSelectedSessionId(sessionId);
      setActivePage('sessions');
      return;
    }

    const existing = sessionsRef.current.find((session) => session.id === sessionId);
    if (existing) {
      setSelectedSessionId(existing.id);
      setActivePage('sessions');
      if (existing.protocol === 'rdp' && existing.rdpStatus !== 'connected') {
        retryRdpSession(existing.id);
      }
      return;
    }

    const backendSessionId =
      node.protocol === 'ssh' || isFileBrowserProtocol(node.protocol) || node.protocol === 'serial'
        ? newSessionToken()
        : undefined;
    const serialSettings = node.protocol === 'serial' ? serialSettingsFromNode(node) : undefined;
    const session: Session = {
      id: sessionId,
      title: node.name,
      protocol: node.protocol,
      host: savedConnectionAddressForEditor(node.protocol, node.host ?? '', node.httpPath),
      nodeId: node.id,
      port: node.port,
      canTransfer: node.protocol === 'ssh',
      backendSessionId,
      status:
        node.protocol === 'ssh' ||
        isFileBrowserProtocol(node.protocol) ||
        node.protocol === 'vnc' ||
        node.protocol === 'serial' ||
        node.protocol === 'http' ||
        node.protocol === 'https'
          ? 'connecting'
          : 'placeholder',
      serialSettings,
      rdpStatus: node.protocol === 'rdp' ? 'idle' : undefined,
      rdpSystemClientSupported: node.protocol === 'rdp' ? false : undefined,
      vncConnectionGeneration: node.protocol === 'vnc' ? 0 : undefined,
      webTargetNodeId:
        (node.protocol === 'http' || node.protocol === 'https') && node.persisted
          ? node.id
          : undefined,
      webIgnoreCertErrors: node.protocol === 'https' && node.httpIgnoreCertErrors === true,
    };

    sessionResourceReleaseGate.current.reset(session.id);
    // Concurrent MCP opens can finish before React renders the first new tab.
    sessionsRef.current = [...sessionsRef.current, session];
    setSessions((current) => [...current, session]);
    setSelectedSessionId(session.id);
    setActivePage('sessions');
    if (
      backendSessionId &&
      (session.protocol === 'ssh' || isFileBrowserProtocol(session.protocol))
    ) {
      startSshSession({
        sessionId: backendSessionId,
        nodeId: node.id,
        mode: fileSessionMode(node.protocol),
      });
    }
    if (backendSessionId && session.protocol === 'serial') {
      startSerialSession(
        backendSessionId,
        savedSerialNodeId(node.id),
        session.host,
        serialSettings ?? defaultSerialSettings,
      );
    }
    if (session.protocol === 'rdp') {
      refreshRdpSystemClientCapability(session.id, session.nodeId);
      window.setTimeout(() => void requestRdpCredentials(session.id), 0);
    }
    if (session.protocol === 'http' || session.protocol === 'https') startWebSession(session);
  }

  async function releaseSessionResources(closing: Session): Promise<void> {
    rdpEditAttempts.current.cancel(closing.id);
    if (closing.protocol === 'rdp') rdpSessionAttempts.current.cancel(closing.id);
    await sessionResourceReleaseGate.current.release(closing.id, async () => {
      const releases: Promise<unknown>[] = [];
      if (closing.protocol === 'rdp') {
        releases.push(
          window.wormhole
            ?.commandRdpSession({
              sessionId: closing.id,
              operation: 'disconnect',
            })
            .catch(() => undefined) ?? Promise.resolve(),
        );
      } else if (closing.protocol === 'http' || closing.protocol === 'https') {
        releases.push(closeWebSession(closing.id).catch(() => undefined));
      } else if (closing.protocol === 'vnc') {
        releases.push(
          window.wormhole
            ?.sendVncCommand({
              action: 'vnc.disconnect',
              sessionId: closing.id,
            })
            .catch(() => undefined) ?? Promise.resolve(),
        );
      }
      if (closing.backendSessionId) {
        const release =
          closing.protocol === 'serial'
            ? window.wormhole?.closeSerialSession(closing.backendSessionId)
            : window.wormhole?.closeSshSession(closing.backendSessionId);
        if (release) releases.push(release.catch(() => undefined));
      }
      await Promise.allSettled(releases);
    });
  }

  function handleConfirmOnTabCloseChange(enabled: boolean) {
    setConfirmOnTabClose(enabled);
    void window.wormhole?.setConfirmOnTabClose(enabled).catch(() => undefined);
  }

  async function handleConfirmOnWindowCloseChange(enabled: boolean) {
    if (confirmOnWindowCloseSavePending.current || enabled === confirmOnWindowClose) return;
    const api = window.wormhole;
    if (!api) return;
    confirmOnWindowCloseSavePending.current = true;
    setConfirmOnWindowCloseBusy(true);
    try {
      await api.setConfirmOnWindowClose(enabled);
      setConfirmOnWindowClose(enabled);
    } catch {
      // Keep the applied value when persistence fails so the switch never promises a stale policy.
    } finally {
      confirmOnWindowCloseSavePending.current = false;
      setConfirmOnWindowCloseBusy(false);
    }
  }

  async function performSessionClose(id: string, preferredNextSessionId?: string) {
    const currentSessions = sessionsRef.current;
    const closing = currentSessions.find((session) => session.id === id);
    if (!closing) return;
    if (isFileBrowserProtocol(closing.protocol) && closing.backendSessionId) {
      if (!(await window.wormhole?.prepareSftpEditClose(closing.backendSessionId))) return;
    }
    // Retire the tab synchronously. Native disconnects may outlive the tab, and must
    // not hold the workspace (or the confirmation dialog) open until they respond.
    void sessionCloseGate.current
      .run(id, async () => {
        for (const key of sessionRuntimeRetryKeys(closing)) {
          runtimeBitwardenRetries.remove(key);
        }
        if (runtimeBitwardenRetries.isEmpty && bitwardenUnlockPrompt) {
          dismissRuntimeBitwardenUnlock();
        }
        rdpSavedCredentialAttempts.current.delete(id);
        if (rdpCredentialPrompt === id) setRdpCredentialPrompt(null);
        if (sshCredentialPrompt?.backendSessionId === closing.backendSessionId) {
          setSshCredentialPrompt(null);
          setSshCredentialForm({ username: '', password: '' });
        }
        if (sshKeyPassphrasePrompt?.sessionId === closing.backendSessionId) {
          clearSecretInput(sshKeyPassphraseInput.current);
          setSshKeyPassphrasePrompt(null);
        }
        sessionsRef.current = currentSessions.filter((session) => session.id !== id);
        setSessions((current) => current.filter((session) => session.id !== id));
        sftpRequestIds.current.delete(id);
        clearSftpCancelRequestsForBrowser(sftpCancelRequests.current, closing.sftp);

        const closingSessionIds = sessionCloseGate.current.activeSessionIds();
        setSelectedSessionId((current) => {
          if (!closingSessionIds.has(current)) return current;
          if (
            preferredNextSessionId &&
            !closingSessionIds.has(preferredNextSessionId) &&
            currentSessions.some((session) => session.id === preferredNextSessionId)
          ) {
            return preferredNextSessionId;
          }
          return nextSelectedSessionId(currentSessions, current, (sessionId) =>
            closingSessionIds.has(sessionId),
          );
        });
        setSshCredentialPrompt((current) =>
          current?.sessionId === id || current?.backendSessionId === id ? null : current,
        );
        await releaseSessionResources(closing);
      })
      .catch(() => undefined);
  }

  async function closeSession(id: string, preferredNextSessionId?: string) {
    const closing = sessionsRef.current.find((session) => session.id === id);
    if (!closing) return;
    if (shouldConfirmConnectedTabClose(confirmOnTabClose, [closing])) {
      setPendingSessionClose((current) => current ?? { id, preferredNextSessionId });
      return;
    }
    await performSessionClose(id, preferredNextSessionId);
  }

  async function confirmSessionClose() {
    const pending = pendingSessionClose;
    if (!pending || sessionCloseBusy) return;
    setSessionCloseBusy(true);
    try {
      await performSessionClose(pending.id, pending.preferredNextSessionId);
      setPendingSessionClose(null);
    } finally {
      setSessionCloseBusy(false);
    }
  }

  async function closeSessionsForNodeIds(nodeIds: ReadonlySet<string>) {
    sessionCloseGate.current.cancelReopens(
      new Set([...nodeIds].flatMap((id) => [`session-${id}`, id])),
    );
    const closing = sessionsRef.current.filter(
      (session) => session.nodeId && nodeIds.has(session.nodeId),
    );
    if (closing.length === 0) return;
    const closingIds = new Set(closing.map((session) => session.id));
    for (const session of closing) {
      for (const key of sessionRuntimeRetryKeys(session)) {
        runtimeBitwardenRetries.remove(key);
      }
      rdpSavedCredentialAttempts.current.delete(session.id);
    }
    if (runtimeBitwardenRetries.isEmpty && bitwardenUnlockPrompt) {
      dismissRuntimeBitwardenUnlock();
    }
    await Promise.allSettled(closing.map(releaseSessionResources));
    for (const session of closing) {
      sftpRequestIds.current.delete(session.id);
      clearSftpCancelRequestsForBrowser(sftpCancelRequests.current, session.sftp);
    }

    const currentSessions = sessionsRef.current;
    setSessions((current) => current.filter((session) => !closingIds.has(session.id)));
    setSelectedSessionId((current) => {
      if (!closingIds.has(current)) return current;
      return nextSelectedSessionId(currentSessions, current, (sessionId) =>
        closingIds.has(sessionId),
      );
    });
    setRdpCredentialPrompt((current) => (current && closingIds.has(current) ? null : current));
    setSshCredentialPrompt((current) =>
      current &&
      ((current.sessionId && closingIds.has(current.sessionId)) ||
        (current.backendSessionId && closingIds.has(current.backendSessionId)))
        ? null
        : current,
    );
    setRoutePrompts((current) => current.filter((prompt) => !closingIds.has(prompt.sessionId)));
  }

  const releaseSessionResourcesRef = useRef(releaseSessionResources);
  useLayoutEffect(() => {
    const closeGate = sessionCloseGate.current;
    const reconnectAttempts = webSessionReconnectAttempts.current;
    return () => {
      closeGate.cancelReopens();
      reconnectAttempts.cancelAll();
    };
  }, [authGate, sessionCloseGate, webSessionReconnectAttempts]);
  useLayoutEffect(() => {
    releaseSessionResourcesRef.current = releaseSessionResources;
  });
  useEffect(() => {
    return window.wormhole?.onWindowCloseRequested(async () => {
      sessionCloseGate.current.cancelReopens();
      webSessionReconnectAttempts.current.cancelAll();
      await Promise.allSettled([sidebarWriter.flush(), connectionTreeExpansionWriter.flush()]);
      await Promise.allSettled(
        sessionsRef.current.map((session) => releaseSessionResourcesRef.current(session)),
      );
      setSessions([]);
      setSelectedSessionId('');
    });
  }, [connectionTreeExpansionWriter, sidebarWriter, sessionCloseGate, webSessionReconnectAttempts]);

  useEffect(() => {
    return window.wormhole?.onWindowCloseConfirmationRequested(
      (request) =>
        new Promise<boolean>((resolve) => {
          setPendingWindowClose((current) => {
            if (current) {
              resolve(false);
              return current;
            }
            return { ...request, resolve };
          });
        }),
    );
  }, []);

  function cancelWindowClose() {
    if (!pendingWindowClose || windowCloseBusy) return;
    pendingWindowClose.resolve(false);
    setPendingWindowClose(null);
  }

  function confirmWindowClose() {
    if (!pendingWindowClose || windowCloseBusy) return;
    setWindowCloseBusy(true);
    pendingWindowClose.resolve(true);
  }

  const sftpReconnectPending = useRef(new Set<string>());
  async function reconnectSession(id: string, manualMode?: 'account' | 'passphrase') {
    const source = sessionsRef.current.find((session) => session.id === id);
    if (!source || !isFileBrowserProtocol(source.protocol) || !source.backendSessionId) {
      restartSession(id, false, manualMode);
      return;
    }
    if (sftpReconnectPending.current.has(id)) return;
    sftpReconnectPending.current.add(id);
    try {
      if (!(await window.wormhole?.prepareSftpEditClose(source.backendSessionId))) return;
      if (
        sessionsRef.current.find((session) => session.id === id)?.backendSessionId !==
        source.backendSessionId
      )
        return;
      await window.wormhole?.closeSshSession(source.backendSessionId);
      if (
        sessionsRef.current.find((session) => session.id === id)?.backendSessionId ===
        source.backendSessionId
      )
        restartSession(id, true, manualMode);
    } catch (error) {
      setSessions((current) =>
        current.map((session) =>
          session.id === id
            ? { ...session, error: error instanceof Error ? error.message : String(error) }
            : session,
        ),
      );
    } finally {
      sftpReconnectPending.current.delete(id);
    }
  }

  function restartWebSession(source: Session) {
    const restarted: Session = {
      ...source,
      status: 'connecting',
      error: undefined,
      webCanGoBack: false,
      webCanGoForward: false,
      webIsLoading: false,
      webBrowser: undefined,
    };
    setSessions((current) =>
      current.map((session) => (session.id === source.id ? restarted : session)),
    );
    const closing = closeWebSession(source.id);
    const generation = webSessionReconnectAttempts.current.begin(source.id);
    void closing
      .catch(() => undefined)
      .then(() => {
        if (
          webSessionReconnectAttempts.current.isCurrent(source.id, generation) &&
          sessionsRef.current.some((session) => session.id === source.id)
        ) {
          startWebSession(restarted);
        }
      });
  }

  function restartSession(id: string, released = false, manualMode?: 'account' | 'passphrase') {
    const source = sessionsRef.current.find((session) => session.id === id);
    if (!source) return;
    const manualCredentials =
      authState?.mode === 'vault' &&
      (manualMode ? manualMode === 'account' : source.sshManualCredentials);
    const manualKeyPassphrase =
      authState?.mode === 'vault' &&
      (manualMode ? manualMode === 'passphrase' : source.sshManualKeyPassphrase);

    if (source.backendSessionId && !released) {
      if (source.protocol === 'serial') {
        void window.wormhole?.closeSerialSession(source.backendSessionId);
      } else {
        void window.wormhole?.closeSshSession(source.backendSessionId);
      }
    }
    if (source.protocol === 'vnc') {
      setSessions((current) =>
        current.map((session) =>
          session.id === id
            ? {
                ...session,
                ...reconnectingVncState(session),
                error: undefined,
                tunnelProgress: null,
              }
            : session,
        ),
      );
    }
    if (source.protocol === 'http' || source.protocol === 'https') {
      restartWebSession(source);
    }
    clearSftpCancelRequestsForBrowser(sftpCancelRequests.current, source.sftp);
    if (source.nodeId && (source.protocol === 'ssh' || isFileBrowserProtocol(source.protocol))) {
      const backendSessionId = newSessionToken();
      setSessions((current) =>
        current.map((session) =>
          session.id === id
            ? {
                ...session,
                backendSessionId,
                mcpAccessible: false,
                status: 'connecting',
                terminalFrame: undefined,
                sftp: undefined,
                error: undefined,
                hostKeyMismatch: undefined,
              }
            : session,
        ),
      );
      startSshSession({
        sessionId: backendSessionId,
        nodeId: source.nodeId,
        credentialId: source.sshCredentialOverride,
        manualCredentials,
        manualKeyPassphrase,
        mode: fileSessionMode(source.protocol),
      });
    } else if (
      (source.protocol === 'ssh' || isFileBrowserProtocol(source.protocol)) &&
      (source.credentialId || (authState?.mode === 'vault' && source.quickTarget))
    ) {
      const backendSessionId = newSessionToken();
      setSessions((current) =>
        current.map((session) =>
          session.id === id
            ? {
                ...session,
                backendSessionId,
                mcpAccessible: false,
                status: 'connecting',
                terminalFrame: undefined,
                sftp: undefined,
                error: undefined,
                hostKeyMismatch: undefined,
                tunnelProgress: null,
              }
            : session,
        ),
      );
      startSshSession({
        sessionId: backendSessionId,
        quickTarget: source.quickTarget,
        host: source.host,
        port: source.port,
        credentialId: source.credentialId,
        manualCredentials,
        manualKeyPassphrase,
        autoSudo: source.sshAutoSudo,
        tunnelConfigId: source.tunnelConfigId,
        frontendSessionId: source.id,
        mode: fileSessionMode(source.protocol),
      });
    } else if (source.protocol === 'ssh' || isFileBrowserProtocol(source.protocol)) {
      setSessions((current) =>
        current.map((session) =>
          session.id === id
            ? {
                ...session,
                backendSessionId: undefined,
                mcpAccessible: false,
                status: 'placeholder',
                terminalFrame: undefined,
                sftp: undefined,
                error: undefined,
                hostKeyMismatch: undefined,
                tunnelProgress: null,
              }
            : session,
        ),
      );
      requestSshCredentials(id);
    }
    if (source.protocol === 'serial') {
      const backendSessionId = newSessionToken();
      setSessions((current) =>
        current.map((session) =>
          session.id === id
            ? {
                ...session,
                backendSessionId,
                status: 'connecting',
                terminalFrame: undefined,
                error: undefined,
              }
            : session,
        ),
      );
      startSerialSession(
        backendSessionId,
        savedSerialNodeId(source.nodeId),
        source.host,
        source.serialSettings ?? defaultSerialSettings,
      );
    }

    setSelectedSessionId(id);
    setActivePage('sessions');
    if (source.protocol === 'rdp') {
      retryRdpSession(id);
    }
  }

  function duplicateSession(id: string) {
    const source = sessions.find((session) => session.id === id);
    if (!source) return;
    if (source.protocol === 'sftp' && source.status === 'connected') {
      openFileTransfer(id);
      return;
    }

    const duplicate: Session = {
      ...source,
      id:
        authState?.mode === 'vault' ? newSessionToken() : `session-duplicate-${newSessionToken()}`,
      title: `${source.title} (copy)`,
      mcpAccessible: false,
      backendSessionId:
        ((source.protocol === 'ssh' || isFileBrowserProtocol(source.protocol)) &&
          (source.nodeId ||
            source.credentialId ||
            (authState?.mode === 'vault' && source.quickTarget))) ||
        source.protocol === 'serial'
          ? newSessionToken()
          : undefined,
      status:
        (source.protocol === 'ssh' || isFileBrowserProtocol(source.protocol)) &&
        !source.nodeId &&
        !source.credentialId &&
        !(authState?.mode === 'vault' && source.quickTarget)
          ? 'placeholder'
          : source.protocol === 'ssh' ||
              isFileBrowserProtocol(source.protocol) ||
              source.protocol === 'serial'
            ? 'connecting'
            : 'placeholder',
      terminalFrame: undefined,
      sftp: undefined,
      error: undefined,
      hostKeyMismatch: undefined,
      rdpStatus: source.protocol === 'rdp' ? 'idle' : source.rdpStatus,
      rdpExternal: source.protocol === 'rdp' ? false : source.rdpExternal,
      rdpError: undefined,
      vncConnectionGeneration: source.protocol === 'vnc' ? 0 : source.vncConnectionGeneration,
      webBrowser: undefined,
      webUrl: undefined,
      serialSettings: source.serialSettings
        ? { ...source.serialSettings }
        : source.protocol === 'serial'
          ? { ...defaultSerialSettings }
          : undefined,
    };
    setSessions((current) => {
      const index = current.findIndex((session) => session.id === id);
      if (index < 0) return [...current, duplicate];

      const next = [...current];
      next.splice(index + 1, 0, duplicate);
      return next;
    });
    setSelectedSessionId(duplicate.id);
    setActivePage('sessions');
    if (
      duplicate.backendSessionId &&
      duplicate.nodeId &&
      (duplicate.protocol === 'ssh' || isFileBrowserProtocol(duplicate.protocol))
    ) {
      startSshSession({
        sessionId: duplicate.backendSessionId,
        nodeId: duplicate.nodeId,
        credentialId: duplicate.sshCredentialOverride,
        manualCredentials: duplicate.sshManualCredentials,
        manualKeyPassphrase: duplicate.sshManualKeyPassphrase,
        mode: fileSessionMode(duplicate.protocol),
      });
    }
    if (
      duplicate.backendSessionId &&
      !duplicate.nodeId &&
      (duplicate.credentialId || (authState?.mode === 'vault' && duplicate.quickTarget)) &&
      (duplicate.protocol === 'ssh' || isFileBrowserProtocol(duplicate.protocol))
    ) {
      startSshSession({
        sessionId: duplicate.backendSessionId,
        quickTarget: duplicate.quickTarget,
        host: duplicate.host,
        port: duplicate.port,
        credentialId: duplicate.credentialId,
        manualCredentials: duplicate.sshManualCredentials,
        manualKeyPassphrase: duplicate.sshManualKeyPassphrase,
        autoSudo: duplicate.sshAutoSudo,
        tunnelConfigId: duplicate.tunnelConfigId,
        frontendSessionId: duplicate.id,
        mode: fileSessionMode(duplicate.protocol),
      });
    }
    if (
      (duplicate.protocol === 'ssh' || isFileBrowserProtocol(duplicate.protocol)) &&
      !duplicate.nodeId &&
      !duplicate.credentialId &&
      !(authState?.mode === 'vault' && duplicate.quickTarget)
    ) {
      sshCredentialSubmitInFlight.current = false;
      setSshCredentialForm({ username: '', password: '' });
      setSshCredentialPrompt({ kind: 'quick', sessionId: duplicate.id });
    }
    if (duplicate.backendSessionId && duplicate.protocol === 'serial') {
      startSerialSession(
        duplicate.backendSessionId,
        savedSerialNodeId(duplicate.nodeId),
        duplicate.host,
        duplicate.serialSettings ?? defaultSerialSettings,
      );
    }
    if (duplicate.protocol === 'rdp') {
      if (authState?.mode === 'vault') {
        window.setTimeout(() => retryRdpSession(duplicate.id, duplicate.rdpManualCredentials), 0);
      } else {
        setRdpCredentialForm({ username: '', domain: '', password: '' });
        setRdpCredentialPrompt(duplicate.id);
      }
    }
    if (duplicate.protocol === 'http' || duplicate.protocol === 'https') {
      startWebSession(duplicate);
    }
  }

  function openFileTransfer(id: string) {
    const source = sessionsRef.current.find((candidate) => candidate.id === id);
    if (!source?.backendSessionId || source.status !== 'connected') return;
    const tab: Session = {
      ...source,
      id: `session-sftp-${newSessionToken()}`,
      title: isFileBrowserProtocol(source.protocol)
        ? `${source.title} (copy)`
        : `File transfer · ${source.title}`,
      protocol: 'sftp',
      backendSessionId: newSessionToken(),
      status: 'connecting',
      terminalFrame: undefined,
      sftp: undefined,
      canTransfer: false,
      mcpAccessible: false,
    };
    sessionResourceReleaseGate.current.reset(tab.id);
    sessionsRef.current = [...sessionsRef.current, tab];
    setSessions((current) => [...current, tab]);
    setSelectedSessionId(tab.id);
    setActivePage('sessions');
    void window.wormhole
      ?.shareSftpSession(source.backendSessionId, tab.backendSessionId!)

      .catch((error: unknown) => {
        setSessions((current) =>
          current.map((candidate) =>
            candidate.id === tab.id
              ? {
                  ...candidate,
                  status: 'failed',
                  error: error instanceof Error ? error.message : String(error),
                }
              : candidate,
          ),
        );
      });
  }

  function initializeFileTransfer(id: string) {
    const session = sessionsRef.current.find((candidate) => candidate.id === id);
    if (
      !session ||
      (session.protocol !== 'ssh' && !isFileBrowserProtocol(session.protocol)) ||
      !session.backendSessionId
    ) {
      return;
    }
    setSelectedSessionId(id);
    setActivePage('sessions');
    if (session.sftp) return;
    const requestId = nextSftpRequestId(id);
    const localRequestId = nextSftpPaneRequestId();
    const remoteRequestId = `sftp-remote-${requestId}`;

    setSessions((current) =>
      current.map((candidate) =>
        candidate.id === id
          ? {
              ...candidate,
              sftp: {
                status: 'opening',
                path: '',
                entries: [],
                truncated: false,
                requestId: remoteRequestId,
                local: {
                  status: 'opening',
                  path: '',
                  entries: [],
                  truncated: false,
                  requestId: localRequestId,
                },
                transfers: [],
                transferError: undefined,
                transferErrorTransferId: undefined,
                conflict: undefined,
                knownOperationIds: {},
              },
            }
          : candidate,
      ),
    );
    const api = window.wormhole;
    if (!api) {
      setSftpFailure(id, requestId, 'The SFTP service is unavailable.');
      return;
    }
    void api.openSftpBrowser(session.backendSessionId, remoteRequestId).catch((error: unknown) => {
      setSftpFailure(id, requestId, error instanceof Error ? error.message : String(error));
    });
    void api
      .listLocalSftpDirectory(session.backendSessionId, '', localRequestId)
      .catch((error: unknown) => {
        const message = error instanceof Error ? error.message : String(error);
        setSessions((current) =>
          current.map((candidate) => {
            if (candidate.id !== id || !candidate.sftp || candidate.sftp.status === 'closing') {
              return candidate;
            }
            const local = candidate.sftp.local;
            if (local?.requestId !== localRequestId) return candidate;
            return {
              ...candidate,
              sftp: {
                ...candidate.sftp,
                local: { ...local, status: 'failed', error: message },
              },
            };
          }),
        );
      });
  }

  function nextSftpRequestId(sessionId: string): number {
    const requestId = ++sftpRequestSequence.current;
    sftpRequestIds.current.set(sessionId, requestId);
    return requestId;
  }

  function nextSftpPaneRequestId(): string {
    return `sftp-pane-${++sftpPaneRequestSequence.current}`;
  }

  function setSftpFailure(sessionId: string, requestId: number, error: string) {
    setSessions((current) =>
      current.map((session) =>
        session.id === sessionId &&
        shouldApplySftpFailure(session.sftp, requestId, sftpRequestIds.current.get(sessionId))
          ? {
              ...session,
              sftp: {
                ...session.sftp,
                status: 'failed',
                path: session.sftp.previousPath ?? session.sftp.path,
                previousPath: undefined,
                entries: session.sftp?.entries ?? [],
                truncated: session.sftp?.truncated ?? false,
                error,
              },
            }
          : session,
      ),
    );
  }

  function closeSftpBrowser(id: string) {
    if (isFileBrowserProtocol(sessionsRef.current.find((session) => session.id === id)?.protocol)) {
      void closeSession(id);
      return;
    }
    const session = sessions.find((candidate) => candidate.id === id);
    if (!session?.backendSessionId) return;
    clearSftpCancelRequestsForBrowser(sftpCancelRequests.current, session.sftp);
    const requestId = nextSftpRequestId(id);
    setSessions((current) =>
      current.map((candidate) =>
        candidate.id === id && candidate.sftp
          ? {
              ...candidate,
              sftp: { ...candidate.sftp, status: 'closing', error: undefined },
            }
          : candidate,
      ),
    );
    const api = window.wormhole;
    if (!api) {
      setSessions((current) =>
        current.map((candidate) =>
          candidate.id === id &&
          shouldFinishSftpClose(candidate.sftp, requestId, sftpRequestIds.current.get(id))
            ? { ...candidate, sftp: undefined }
            : candidate,
        ),
      );
      return;
    }
    void api.closeSftpBrowser(session.backendSessionId).catch(() => {
      setSessions((current) =>
        current.map((candidate) =>
          candidate.id === id &&
          shouldFinishSftpClose(candidate.sftp, requestId, sftpRequestIds.current.get(id))
            ? { ...candidate, sftp: undefined }
            : candidate,
        ),
      );
    });
  }

  function requestSftpDirectory(sessionId: string, path: string) {
    const session = sessions.find((candidate) => candidate.id === sessionId);
    if (
      !session?.backendSessionId ||
      (session.protocol !== 'ssh' && !isFileBrowserProtocol(session.protocol)) ||
      !session.sftp ||
      session.sftp.status === 'closing'
    ) {
      return;
    }
    const requestId = nextSftpRequestId(sessionId);
    const wireRequestId = `sftp-remote-${requestId}`;
    setSessions((current) =>
      current.map((candidate) =>
        candidate.id === sessionId
          ? {
              ...candidate,
              sftp: {
                ...candidate.sftp!,
                status: 'opening',
                error: undefined,
                previousPath: candidate.sftp!.previousPath ?? candidate.sftp!.path,
                path,
                requestId: wireRequestId,
              },
            }
          : candidate,
      ),
    );
    const api = window.wormhole;
    if (!api) {
      setSftpFailure(sessionId, requestId, 'The SFTP service is unavailable.');
      return;
    }
    void api
      .listSftpDirectory(session.backendSessionId, path, wireRequestId)
      .catch((error: unknown) => {
        setSftpFailure(
          sessionId,
          requestId,
          error instanceof Error ? error.message : String(error),
        );
      });
  }

  function refreshSftpBrowser(id: string) {
    const session = sessions.find((candidate) => candidate.id === id);
    if (!session?.sftp || session.sftp.status === 'closing') return;
    if (!session.sftp.path) {
      const requestId = nextSftpRequestId(id);
      const remoteRequestId = `sftp-remote-${requestId}`;
      setSessions((current) =>
        current.map((candidate) =>
          candidate.id === id
            ? {
                ...candidate,
                sftp: {
                  ...candidate.sftp!,
                  status: 'opening',
                  error: undefined,
                  requestId: remoteRequestId,
                },
              }
            : candidate,
        ),
      );
      const api = window.wormhole;
      if (!api || !session.backendSessionId) {
        setSftpFailure(id, requestId, 'The SFTP service is unavailable.');
        return;
      }
      void api
        .openSftpBrowser(session.backendSessionId, remoteRequestId)
        .catch((error: unknown) => {
          setSftpFailure(id, requestId, error instanceof Error ? error.message : String(error));
        });
      return;
    }
    requestSftpDirectory(id, session.sftp.path);
  }

  function requestLocalSftpDirectory(sessionId: string, path: string) {
    const session = sessions.find((candidate) => candidate.id === sessionId);
    if (
      !session?.backendSessionId ||
      (session.protocol !== 'ssh' && !isFileBrowserProtocol(session.protocol)) ||
      !session.sftp ||
      session.sftp.status === 'closing'
    ) {
      return;
    }
    const requestId = nextSftpPaneRequestId();
    setSessions((current) =>
      current.map((candidate) => {
        if (candidate.id !== sessionId || !candidate.sftp) return candidate;
        const local = candidate.sftp.local ?? {
          status: 'ready' as const,
          path,
          entries: [],
          truncated: false,
        };
        return {
          ...candidate,
          sftp: {
            ...candidate.sftp,
            local: {
              ...local,
              status: 'opening',
              previousPath: local.previousPath ?? local.path,
              path,
              error: undefined,
              requestId,
            },
          },
        };
      }),
    );
    const api = window.wormhole;
    if (!api) {
      setSessions((current) =>
        current.map((candidate) =>
          candidate.id === sessionId && candidate.sftp?.local?.requestId === requestId
            ? {
                ...candidate,
                sftp: {
                  ...candidate.sftp,
                  local: {
                    ...candidate.sftp.local,
                    status: 'failed',
                    path: candidate.sftp.local.previousPath ?? candidate.sftp.local.path,
                    previousPath: undefined,
                    error: 'The SFTP service is unavailable.',
                  },
                },
              }
            : candidate,
        ),
      );
      return;
    }
    void api
      .listLocalSftpDirectory(session.backendSessionId, path, requestId)
      .catch((error: unknown) => {
        const message = error instanceof Error ? error.message : String(error);
        setSessions((current) =>
          current.map((candidate) =>
            candidate.id === sessionId && candidate.sftp?.local?.requestId === requestId
              ? {
                  ...candidate,
                  sftp: {
                    ...candidate.sftp,
                    local: {
                      ...candidate.sftp.local,
                      status: 'failed',
                      path: candidate.sftp.local.previousPath ?? candidate.sftp.local.path,
                      previousPath: undefined,
                      error: message,
                    },
                  },
                }
              : candidate,
          ),
        );
      });
  }

  function operateSftp(
    sessionId: string,
    pane: 'local' | 'remote',
    operation: 'mkdir' | 'file' | 'delete' | 'rename' | 'open',
    path: string,
    destinationPath?: string,
  ) {
    const session = sessions.find((candidate) => candidate.id === sessionId);
    if (!session?.backendSessionId || !session.sftp || session.sftp.status === 'closing') return;
    const requestId = nextSftpPaneRequestId();
    setSessions((current) =>
      current.map((candidate) =>
        candidate.id === sessionId && candidate.sftp
          ? {
              ...candidate,
              sftp: {
                ...candidate.sftp,
                knownOperationIds: {
                  ...(candidate.sftp.knownOperationIds ?? {}),
                  [requestId]: true,
                },
              },
            }
          : candidate,
      ),
    );
    const api = window.wormhole;
    if (!api) {
      setSessions((current) =>
        current.map((candidate) => {
          if (candidate.id !== sessionId || !candidate.sftp) return candidate;
          const knownOperationIds = {
            ...(candidate.sftp.knownOperationIds ?? {}),
          };
          delete knownOperationIds[requestId];
          if (pane === 'local') {
            const local = candidate.sftp.local ?? {
              status: 'ready' as const,
              path: '',
              entries: [],
              truncated: false,
            };
            return {
              ...candidate,
              sftp: {
                ...candidate.sftp,
                knownOperationIds,
                local: {
                  ...local,
                  status: 'failed',
                  error: 'The SFTP service is unavailable.',
                },
              },
            };
          }
          return {
            ...candidate,
            sftp: {
              ...candidate.sftp,
              knownOperationIds,
              status: 'failed',
              error: 'The SFTP service is unavailable.',
            },
          };
        }),
      );
      return;
    }
    void api
      .operateSftp(session.backendSessionId, {
        requestId,
        pane,
        operation,
        path,
        destinationPath,
      })
      .catch((error: unknown) => {
        const message = error instanceof Error ? error.message : String(error);
        setSessions((current) =>
          current.map((candidate) => {
            if (
              candidate.id !== sessionId ||
              !candidate.sftp ||
              !candidate.sftp.knownOperationIds?.[requestId]
            ) {
              return candidate;
            }
            const knownOperationIds = {
              ...(candidate.sftp.knownOperationIds ?? {}),
            };
            delete knownOperationIds[requestId];
            if (pane === 'local') {
              const local = candidate.sftp.local ?? {
                status: 'ready' as const,
                path: '',
                entries: [],
                truncated: false,
              };
              return {
                ...candidate,
                sftp: {
                  ...candidate.sftp,
                  knownOperationIds,
                  local: { ...local, status: 'failed', error: message },
                },
              };
            }
            return {
              ...candidate,
              sftp: {
                ...candidate.sftp,
                knownOperationIds,
                status: 'failed',
                error: message,
              },
            };
          }),
        );
      });
  }

  async function startSftpTransfer(
    sessionId: string,
    direction: 'local-to-remote' | 'remote-to-local' | 'local-to-local',
    destinationPath: string,
    items: Array<{
      sourcePath: string;
      name: string;
      isDirectory: boolean;
      size: number;
    }>,
  ) {
    const session = sessions.find((candidate) => candidate.id === sessionId);
    if (!session?.backendSessionId || !session.sftp || session.sftp.status === 'closing') return;
    const transferId = `sftp-transfer-${++sftpPaneRequestSequence.current}`;
    setSessions((current) =>
      current.map((candidate) =>
        candidate.id === sessionId && candidate.sftp
          ? {
              ...candidate,
              sftp: {
                ...candidate.sftp,
                pendingTransfers: {
                  ...candidate.sftp.pendingTransfers,
                  [transferId]: {
                    pane: direction === 'local-to-remote' ? 'remote' : 'local',
                    path: destinationPath,
                    preparing: true,
                  },
                },
              },
            }
          : candidate,
      ),
    );
    try {
      if (!window.wormhole) throw new Error('The file transfer service is unavailable.');
      await window.wormhole.startSftpTransfer(session.backendSessionId, {
        transferId,
        direction,
        destinationPath,
        items,
      });
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setSessions((current) =>
        current.map((candidate) => {
          if (
            candidate.id !== sessionId ||
            !candidate.sftp ||
            !candidate.sftp.pendingTransfers?.[transferId]
          ) {
            return candidate;
          }
          const { [transferId]: _, ...pendingTransfers } = candidate.sftp.pendingTransfers;
          return {
            ...candidate,
            sftp: {
              ...candidate.sftp,
              pendingTransfers,
              transferErrorTransferId: transferId,
              transferError: message,
            },
          };
        }),
      );
    }
  }

  function decideSftpConflict(
    sessionId: string,
    transferId: string,
    itemId: string,
    decision: 'overwrite' | 'skip',
    applyToAll: boolean,
  ) {
    const session = sessions.find((candidate) => candidate.id === sessionId);
    if (!session?.backendSessionId) return;
    const conflict = session.sftp?.conflict;
    if (!conflict || conflict.transferId !== transferId || conflict.itemId !== itemId) {
      return;
    }
    setSessions((current) =>
      current.map((candidate) =>
        candidate.id === sessionId &&
        candidate.sftp &&
        candidate.sftp.conflict?.transferId === transferId &&
        candidate.sftp.conflict.itemId === itemId
          ? { ...candidate, sftp: { ...candidate.sftp, conflict: undefined } }
          : candidate,
      ),
    );
    const api = window.wormhole;
    if (!api) {
      setSessions((current) =>
        current.map((candidate) =>
          candidate.id === sessionId && candidate.sftp
            ? {
                ...candidate,
                sftp: {
                  ...candidate.sftp,
                  conflict: candidate.sftp.conflict ?? conflict,
                  transferError: 'The SFTP service is unavailable.',
                  transferErrorTransferId: transferId,
                },
              }
            : candidate,
        ),
      );
      return;
    }
    void api
      .decideSftpConflict(session.backendSessionId, transferId, itemId, decision, applyToAll)
      .catch((error: unknown) => {
        const message = error instanceof Error ? error.message : String(error);
        setSessions((current) =>
          current.map((candidate) => {
            if (
              candidate.id !== sessionId ||
              !candidate.sftp ||
              !candidate.sftp.pendingTransfers?.[transferId]
            ) {
              return candidate;
            }
            return {
              ...candidate,
              sftp: {
                ...candidate.sftp,
                conflict: candidate.sftp.conflict ?? conflict,
                transferError: message,
                transferErrorTransferId: transferId,
              },
            };
          }),
        );
      });
  }

  function cancelSftpTransfer(sessionId: string, transferId: string, itemId: string) {
    const session = sessions.find((candidate) => candidate.id === sessionId);
    if (!session?.backendSessionId) return;
    const cancelledTransfer = (session.sftp?.transfers ?? []).find(
      (transfer) => transfer.transferId === transferId && transfer.itemId === itemId,
    );
    if (!cancelledTransfer) return;
    const cancelKey = sftpTransferItemKey(transferId, itemId);
    sftpCancelRequests.current.add(cancelKey);
    setSessions((current) =>
      current.map((candidate) =>
        candidate.id === sessionId && candidate.sftp
          ? {
              ...candidate,
              sftp: {
                ...candidate.sftp,
                transfers: removeSftpTransferRow(
                  candidate.sftp.transfers ?? [],
                  transferId,
                  itemId,
                ),
              },
            }
          : candidate,
      ),
    );
    const api = window.wormhole;
    if (!api) {
      sftpCancelRequests.current.delete(cancelKey);
      setSessions((current) =>
        current.map((candidate) => {
          if (candidate.id !== sessionId || !candidate.sftp) return candidate;
          const transfers = candidate.sftp.transfers ?? [];
          return {
            ...candidate,
            sftp: {
              ...candidate.sftp,
              transfers: transfers.some(
                (transfer) => transfer.transferId === transferId && transfer.itemId === itemId,
              )
                ? transfers
                : [...transfers, cancelledTransfer],
              transferError: 'The SFTP service is unavailable.',
              transferErrorTransferId: transferId,
            },
          };
        }),
      );
      return;
    }
    void api
      .cancelSftpTransfer(session.backendSessionId, transferId, itemId)
      .catch((error: unknown) => {
        const message = error instanceof Error ? error.message : String(error);
        if (!sftpCancelRequests.current.has(cancelKey)) return;
        sftpCancelRequests.current.delete(cancelKey);
        setSessions((current) =>
          current.map((candidate) => {
            if (candidate.id !== sessionId || !candidate.sftp) return candidate;
            const transfers = candidate.sftp.transfers ?? [];
            return {
              ...candidate,
              sftp: {
                ...candidate.sftp,
                transfers: transfers.some(
                  (transfer) => transfer.transferId === transferId && transfer.itemId === itemId,
                )
                  ? transfers
                  : [...transfers, cancelledTransfer],
                transferError: message,
                transferErrorTransferId: transferId,
              },
            };
          }),
        );
      });
  }

  function removeSftpTransfer(sessionId: string, transferId: string, itemId: string) {
    setSessions((current) =>
      current.map((candidate) => {
        if (candidate.id !== sessionId || !candidate.sftp) return candidate;
        return {
          ...candidate,
          sftp: {
            ...candidate.sftp,
            transfers: (candidate.sftp.transfers ?? []).filter(
              (transfer) => transfer.transferId !== transferId || transfer.itemId !== itemId,
            ),
          },
        };
      }),
    );
  }

  function clearSftpTransferError(sessionId: string) {
    setSessions((current) =>
      current.map((candidate) =>
        candidate.id === sessionId && candidate.sftp
          ? {
              ...candidate,
              sftp: {
                ...candidate.sftp,
                transferError: undefined,
                transferErrorTransferId: undefined,
              },
            }
          : candidate,
      ),
    );
  }

  useLayoutEffect(() => {
    sftpRefreshHandlers.current = {
      local: requestLocalSftpDirectory,
      remote: requestSftpDirectory,
    };
  });

  useEffect(() => {
    const pending = sessions.find((session) => {
      const requests = session.sftp?.refreshRequests;
      return requests && (requests.local !== undefined || requests.remote !== undefined);
    });
    const requests = pending?.sftp?.refreshRequests;
    const request = requests?.local ?? requests?.remote;
    if (!pending || !request) return;
    const shouldRefresh = shouldRefreshSftpPane(pending.sftp!, request);

    setSessions((current) =>
      current.map((session) =>
        session.id === pending.id &&
        session.sftp?.refreshRequests?.[request.pane]?.id === request.id
          ? {
              ...session,
              sftp: {
                ...session.sftp,
                refreshRequests: {
                  ...session.sftp.refreshRequests,
                  [request.pane]: undefined,
                },
              },
            }
          : session,
      ),
    );
    if (!shouldRefresh) return;
    const refresh = sftpRefreshHandlers.current;
    if (request.pane === 'local') refresh?.local(pending.id, request.path);
    else refresh?.remote(pending.id, request.path);
  }, [sessions]);

  function sendSshInput(sessionId: string, value: string, paste = false) {
    const session = sessions.find((candidate) => candidate.id === sessionId);
    if (!session?.backendSessionId || session.status !== 'connected') return;
    const backendSessionId = session.backendSessionId;

    void window.wormhole
      ?.sendSshInput(backendSessionId, encodeTerminalData(value), paste)
      .catch((error: unknown) => {
        setSessions((current) =>
          current.map((candidate) =>
            candidate.id === sessionId && candidate.backendSessionId === backendSessionId
              ? {
                  ...candidate,
                  status: 'failed',
                  sftp: undefined,
                  error: error instanceof Error ? error.message : String(error),
                }
              : candidate,
          ),
        );
      });
  }

  function sendSerialInput(sessionId: string, value: string) {
    const session = sessions.find((candidate) => candidate.id === sessionId);
    if (!session?.backendSessionId || session.status !== 'connected') return;

    void window.wormhole
      ?.sendSerialInput(session.backendSessionId, encodeTerminalData(value))
      .catch((error: unknown) => {
        setSessions((current) =>
          current.map((candidate) =>
            candidate.id === sessionId &&
            candidate.backendSessionId === session.backendSessionId &&
            candidate.status === 'connected'
              ? {
                  ...candidate,
                  status: 'failed',
                  error: error instanceof Error ? error.message : String(error),
                }
              : candidate,
          ),
        );
      });
  }

  async function trustSshHostKey(
    sessionId: string,
    mismatch: NonNullable<Session['hostKeyMismatch']>,
  ) {
    const session = sessions.find((candidate) => candidate.id === sessionId);
    if (!session?.nodeId || !session.backendSessionId) return;
    if (sshHostKeyTrustInFlight.current.has(session.backendSessionId)) return;
    sshHostKeyTrustInFlight.current.add(session.backendSessionId);
    setSessions((current) =>
      current.map((candidate) =>
        candidate.id === sessionId && candidate.backendSessionId === session.backendSessionId
          ? {
              ...candidate,
              status: 'connecting',
              error: undefined,
              hostKeyMismatch: undefined,
              tunnelProgress: null,
            }
          : candidate,
      ),
    );
    try {
      if (!window.wormhole) throw new Error('The SSH service is unavailable.');
      await window.wormhole.trustSshHostKey({
        sessionId: session.backendSessionId,
        nodeId: session.nodeId,
        expected: mismatch.expected,
        received: mismatch.received,
      });
    } catch (error: unknown) {
      if (!sshHostKeyTrustInFlight.current.has(session.backendSessionId)) return;
      setSessions((current) =>
        current.map((candidate) =>
          candidate.id === sessionId && candidate.backendSessionId === session.backendSessionId
            ? {
                ...candidate,
                status: 'failed',
                error: error instanceof Error ? error.message : String(error),
                hostKeyMismatch: mismatch,
              }
            : candidate,
        ),
      );
    } finally {
      sshHostKeyTrustInFlight.current.delete(session.backendSessionId);
    }
  }

  function openQuickConnect() {
    setConnectionAuthenticationOverride(null);
    connectionEditorGeneration.current += 1;
    setConnectionNotesReady(true);
    setRemoveNativeNotes(false);
    if (nativeConnectionNotes.current) nativeConnectionNotes.current.value = '';
    clearSecretInput(nativeConnectionPassword.current);
    quickConnectSubmitInFlight.current = false;
    setEditingConnectionId(null);
    setConnectionEditorMode('quick');
    setEditorError('');
    setNewConnectionForm({
      name: '',
      notes: '',
      host: '',
      port: '',
      username: '',
      inlinePassword: '',
      removeInlinePassword: false,
      protocol: 'ssh',
      folder: '',
      sshAutoSudo: 'off',
      tunnel: 'off',
      useSavedCredentials: true,
      credential: 'none',
      httpIgnoreCertErrors: false,
      serial: { ...defaultSerialSettings },
      rdp: { ...defaultRdpSettings },
    });
    setNewConnectionOpen(true);
  }

  function applyWorkspaceSnapshot(workspace: WormholeWorkspaceSnapshot) {
    const nextTree = workspace.tree as TreeNode[];
    setTree(nextTree);
    setCredentials(workspace.credentials as CredentialRecord[]);
    setCredentialOptions(workspaceCredentialOptions(workspace));
    setTunnels(workspace.tunnels);
    setExpanded((current) =>
      reconcileExpandedFolderIds(indexConnectionTree(nextTree).folderIds, current),
    );
    setSelectedTreeNodeIds(
      (current) => new Set([...current].filter((id) => Boolean(findTreeNode(nextTree, id)))),
    );
    setSelectedNodeId(
      (current) =>
        findTreeNode(nextTree, current)?.id ??
        findFirstConnection(nextTree)?.id ??
        nextTree[0]?.id ??
        '',
    );
  }

  function applyDeletedTreeState(nextTree: TreeNode[]) {
    workspaceRefresh.invalidate();
    setTree(nextTree);
    setExpanded((current) =>
      reconcileExpandedFolderIds(indexConnectionTree(nextTree).folderIds, current),
    );
    setSelectedTreeNodeIds(
      (current) => new Set([...current].filter((id) => Boolean(findTreeNode(nextTree, id)))),
    );
    setSelectedNodeId(
      (current) =>
        findTreeNode(nextTree, current)?.id ??
        findFirstConnection(nextTree)?.id ??
        nextTree[0]?.id ??
        '',
    );
  }

  function openNewConnection(folderId?: string | null) {
    setConnectionAuthenticationOverride(null);
    connectionEditorGeneration.current += 1;
    setConnectionNotesReady(true);
    setRemoveNativeNotes(false);
    if (nativeConnectionNotes.current) nativeConnectionNotes.current.value = '';
    clearSecretInput(nativeConnectionPassword.current);
    setEditingConnectionId(null);
    setConnectionEditorMode('saved');
    setEditorError('');
    setNewConnectionForm({
      name: '',
      notes: '',
      host: '',
      port: '',
      username: '',
      inlinePassword: '',
      removeInlinePassword: false,
      protocol: 'ssh',
      folder: folderId ?? '',
      sshAutoSudo: 'inherit',
      httpIgnoreCertErrors: false,
      tunnel: 'inherit',
      useSavedCredentials: true,
      credential: 'inherit',
      serial: { ...defaultSerialSettings },
      rdp: { ...defaultRdpSettings },
    });
    setNewConnectionOpen(true);
  }

  async function showConnectionCredentials(node: TreeNode) {
    const api = window.wormhole;
    if (node.kind !== 'connection' || !api || credentialRevealBusy.current) return;

    const requestId = ++credentialRevealRequest.current;
    credentialRevealBusy.current = true;
    try {
      if (authState?.mode === 'vault') {
        await api.showVaultCredentials({ nodeId: node.id, rowVersion: node.rowVersion ?? '' });
        return;
      }
      const result = await api.showWorkspaceCredentials({ nodeId: node.id });
      if (credentialRevealRequest.current !== requestId) return;
      setCopiedCredentialField(null);
      setCredentialDialog({ kind: 'credentials', result });
    } catch (error: unknown) {
      if (credentialRevealRequest.current !== requestId) return;
      setCredentialDialog({
        kind: 'error',
        message:
          error instanceof Error ? error.message : 'Could not show the connection credentials.',
      });
    } finally {
      credentialRevealBusy.current = false;
    }
  }

  function closeCredentialDialog() {
    credentialRevealRequest.current += 1;
    setCredentialDialog(null);
    setCopiedCredentialField(null);
    if (copiedCredentialTimer.current !== undefined) {
      window.clearTimeout(copiedCredentialTimer.current);
      copiedCredentialTimer.current = undefined;
    }
  }

  async function copyCredentialValue(field: CredentialCopyField, value: string) {
    try {
      await copyTextToClipboard(value);
      setCopiedCredentialField(field);
      if (copiedCredentialTimer.current !== undefined) {
        window.clearTimeout(copiedCredentialTimer.current);
      }
      copiedCredentialTimer.current = window.setTimeout(() => {
        copiedCredentialTimer.current = undefined;
        setCopiedCredentialField(null);
      }, 1600);
    } catch {
      setCredentialDialog({
        kind: 'error',
        message: `Could not copy the ${field === 'username' ? 'username' : 'password'} to the clipboard.`,
      });
    }
  }

  function openDeleteNodes(nodeIds: readonly string[]) {
    if (deleteNodeBusy) return false;
    const canonicalIds = canonicalizeConnectionTreeNodeIds(tree, nodeIds);
    const nodes = canonicalIds
      .map((nodeId) => findTreeNode(tree, nodeId))
      .filter((node): node is TreeNode => Boolean(node));
    if (nodes.length === 0) return false;

    setDeleteNodeError('');
    setPendingDeleteNodes(nodes);
    return true;
  }

  function openDeleteNode(node: TreeNode) {
    const selectedIds = resolveVisibleConnectionTreeSelection(
      interactiveVisibleTree,
      node.id,
      selectedTreeNodeIds.has(node.id) ? [...selectedTreeNodeIds] : [],
    );
    openDeleteNodes(selectedIds);
  }

  async function confirmDeleteNodes() {
    const nodes = pendingDeleteNodes;
    if (nodes.length === 0 || deleteNodeBusy) return;

    setDeleteNodeBusy(true);
    setDeleteNodeError('');
    try {
      const requestedNodeIds = nodes.map((node) => node.id);
      const currentTree = treeRef.current;
      const currentNodes = canonicalizeConnectionTreeNodeIds(currentTree, requestedNodeIds)
        .map((nodeId) => findTreeNode(currentTree, nodeId))
        .filter((node): node is TreeNode => Boolean(node));
      if (currentNodes.length !== requestedNodeIds.length) {
        throw new Error('The selected workspace nodes are no longer available.');
      }
      const deletedNodeIds = new Set(currentNodes.flatMap(collectTreeNodeIds));
      const persistedNodeIds = canonicalizeConnectionTreeNodeIds(
        currentTree,
        [...deletedNodeIds].filter((nodeId) => findTreeNode(currentTree, nodeId)?.persisted),
      );
      const reconcileDeletedNodes = async () => {
        const latestTree = treeRef.current;
        const latestDeletedNodeIds = new Set(deletedNodeIds);
        for (const nodeId of requestedNodeIds) {
          const latestNode = findTreeNode(latestTree, nodeId);
          if (latestNode) {
            for (const descendantID of collectTreeNodeIds(latestNode)) {
              latestDeletedNodeIds.add(descendantID);
            }
          }
        }
        await closeSessionsForNodeIds(latestDeletedNodeIds);
        const treeAfterSessionClose = treeRef.current;
        applyDeletedTreeState(
          extractTreeNodes(treeAfterSessionClose, new Set(requestedNodeIds)).nodes,
        );
      };
      if (persistedNodeIds.length > 0) {
        const api = window.wormhole;
        if (!api) throw new Error('The workspace service is unavailable.');
        const result =
          authState?.mode === 'vault'
            ? await api.deleteVaultNodes(vaultDeleteSelection(nodes, persistedNodeIds))
            : await api.deleteWorkspaceNodes({ nodeIds: persistedNodeIds });
        if (!result.deleted) throw new Error('The workspace nodes were not deleted.');
        workspaceRefresh.invalidate();
        await reconcileDeletedNodes();
        setPendingDeleteNodes([]);
        try {
          await refreshWorkspace();
        } catch {
          // The delete is already committed. The local tree has been updated above, so a
          // transient refresh failure must not leave a deleted node visible or invite a retry.
        }
      } else {
        await reconcileDeletedNodes();
        setPendingDeleteNodes([]);
      }
    } catch (error: unknown) {
      setDeleteNodeError(error instanceof Error ? error.message : 'Could not delete the nodes.');
    } finally {
      setDeleteNodeBusy(false);
    }
  }

  function duplicateConnection(node: TreeNode) {
    if (node.kind !== 'connection') return;
    const api = window.wormhole;
    if (node.persisted) {
      if (!api) {
        setEditorError('The workspace service is unavailable.');
        return;
      }
      const vault = authState?.mode === 'vault';
      const currentTree = treeRef.current;
      const parentId = vault ? findParentFolderId(currentTree, node.id) : undefined;
      const duplication = vault
        ? api.duplicateVaultConnection({ id: node.id, rowVersion: node.rowVersion ?? '' })
        : api.duplicateWorkspaceNode({ nodeId: node.id });
      void duplication
        .then(async (result) => {
          const { nodeId, name } = result;
          try {
            await refreshWorkspace();
          } catch (error: unknown) {
            const duplicate: TreeNode = {
              ...node,
              id: nodeId,
              name,
              rowVersion: 'rowVersion' in result && result.rowVersion === '1' ? '1' : undefined,
              persisted: true,
              children: undefined,
            };
            setTree((current) => {
              if (findTreeNode(current, nodeId)) return current;
              if (!vault) return insertRelativeToTreeNode(current, node.id, [duplicate], 'after');
              if (current !== currentTree || !findTreeNode(current, node.id)) return current;
              return parentId
                ? insertIntoTreeFolder(current, parentId, [duplicate])
                : [...current, duplicate];
            });
            setEditorError(
              `Connection duplicated, but the workspace could not be refreshed: ${
                error instanceof Error ? error.message : 'unknown error'
              }`,
            );
          }
          setSelectedNodeId(nodeId);
          setSelectedTreeNodeIds(new Set());
        })
        .catch((error: unknown) => {
          setEditorError(
            error instanceof Error ? error.message : 'Could not duplicate the connection.',
          );
        });
      return;
    }

    const duplicate: TreeNode = {
      ...node,
      id: `connection-duplicate-${newSessionToken()}`,
      name: `${node.name} (copy)`,
      persisted: false,
      children: undefined,
    };
    setTree((current) => insertRelativeToTreeNode(current, node.id, [duplicate], 'after'));
    setSelectedNodeId(duplicate.id);
    setSelectedTreeNodeIds(new Set());
  }

  function openEditConnection(node: TreeNode) {
    if (node.kind !== 'connection' || !node.protocol) return;
    setConnectionAuthenticationOverride(null);

    setConnectionNotesReady(
      authState?.mode === 'vault' || !window.wormhole || node.persisted === false,
    );
    connectionEditorGeneration.current += 1;
    editingConnectionVersion.current = node.rowVersion;
    setRemoveNativeNotes(false);
    if (nativeConnectionNotes.current) nativeConnectionNotes.current.value = '';
    clearSecretInput(nativeConnectionPassword.current);
    setConnectionEditorMode('saved');
    setSelectedNodeId(node.id);
    setEditingConnectionId(node.id);
    setEditorError('');
    const form: typeof newConnectionForm = {
      name: node.name,
      notes: node.notes ?? '',
      host: browserHomePageForEditor(node.protocol, node.host ?? '', node.httpPath),
      port: node.port === undefined ? '' : String(node.port),
      username: node.username ?? '',
      inlinePassword: '',
      removeInlinePassword: false,
      protocol: node.protocol,
      folder: findParentFolderId(tree, node.id) ?? '',
      sshAutoSudo: autoSudoModeFor(node.sshAutoSudo),
      httpIgnoreCertErrors: node.httpIgnoreCertErrors === true,
      tunnel: tunnelModeFor(node),
      useSavedCredentials: connectionUsesSavedCredentials(
        node.credentialMode,
        node.hasInlineCredential,
      ),
      credential: credentialSelectionFor(node),
      serial: serialSettingsFromNode(node),
      rdp: { ...defaultRdpSettings, ...(node.rdp ?? {}) },
    };
    initialConnectionEditForm.current = form;
    setNewConnectionForm(form);
    setNewConnectionOpen(true);
  }

  function openEditFolder(node: TreeNode) {
    if (node.kind !== 'folder') return;

    setSelectedNodeId(node.id);
    editingFolderGeneration.current += 1;
    editingFolderId.current = node.id;
    editingFolderVersion.current = node.rowVersion;
    setEditorError('');
    setFolderDetailsForm({
      name: node.name,
      sshAutoSudo: autoSudoModeFor(node.sshAutoSudo),
      tunnel: tunnelModeFor(node),
      credential: credentialSelectionFor(node),
    });
    setFolderDetailsOpen(true);
  }

  function openEditNode(node: TreeNode) {
    if (node.kind === 'folder') {
      openEditFolder(node);
    } else {
      openEditConnection(node);
    }
  }

  function browserBookmarksFor(sessionId: string) {
    const ownerId = sessionsRef.current.find(
      (session) => session.id === sessionId,
    )?.webTargetNodeId;
    if (ownerId) return browserBookmarks.entries.filter((entry) => entry.ownerId === ownerId);
  }

  const currentBookmarkCollection = sessionBookmarkCollection(
    browserBookmarksFor(bookmarkSession.current),
    browserBookmarks.folders,
  );
  const currentBookmarkEntries = currentBookmarkCollection.entries;

  function editBrowserBookmark(id: string) {
    const entry = currentBookmarkEntries.find((bookmark) => bookmark.id === id);
    if (!entry) return;
    if (entry.initial) {
      const node = findTreeNode(treeRef.current, entry.id);
      if (node) {
        setBookmarksView(null);
        openEditConnection(node);
      }
      return;
    }
    setBookmarksView({
      kind: 'editor',
      draft: { id, name: entry.name, url: entry.bookmark.url ?? '', ownerId: entry.ownerId },
    });
  }

  function openBrowserBookmark(id: string) {
    const entry = currentBookmarkEntries.find((bookmark) => bookmark.id === id);
    const api = window.wormhole;
    const url = entry?.bookmark.url;
    if (!api || !url || entry.bookmark.unavailable) return;
    const sessionId = bookmarkSession.current;
    const view = bookmarksView;
    void api.commandWebSession({ sessionId, operation: 'navigate', url }).then(
      () => setBookmarksView((current) => (current === view ? null : current)),
      (error: unknown) =>
        setBookmarksView((current) =>
          current === view
            ? { kind: 'error', message: error instanceof Error ? error.message : String(error) }
            : current,
        ),
    );
  }

  function addBrowserBookmark(sessionId: string, tabId: string, trigger: HTMLButtonElement) {
    const api = window.wormhole;
    if (!api) return;
    bookmarkTrigger.current = trigger;
    bookmarkSession.current = sessionId;
    const ownerId = sessionsRef.current.find(
      (session) => session.id === sessionId,
    )?.webTargetNodeId;
    const loading = { kind: 'loading' } as const;
    setBookmarksView(loading);
    void api.browserBookmarkDraft({ sessionId, tabId }).then(
      (draft) =>
        setBookmarksView((view) =>
          view === loading
            ? {
                kind: 'editor',
                draft: ownerId ? { name: draft.name, url: draft.url, ownerId } : draft,
              }
            : view,
        ),
      (error: unknown) =>
        setBookmarksView((view) =>
          view === loading
            ? {
                kind: 'error',
                message:
                  error instanceof Error ? error.message : 'Could not read the current page.',
              }
            : view,
        ),
    );
  }

  async function saveBookmark(draft: BrowserBookmarkWrite) {
    const api = window.wormhole;
    if (!api) throw new Error('The workspace service is unavailable.');
    const editingView = bookmarksView;
    await api.saveBrowserBookmark(draft);
    try {
      await refreshWorkspace();
      setBookmarksView((view) =>
        view === editingView ? (draft.ownerId ? { kind: 'list' } : null) : view,
      );
    } catch {
      setBookmarksView((view) =>
        view === editingView
          ? { kind: 'error', message: 'Bookmark saved. The workspace could not refresh.' }
          : view,
      );
    }
  }

  async function refreshWorkspace(expandAll = false): Promise<void> {
    await workspaceRefresh.refresh(
      () => {
        if (!window.wormhole) throw new Error('The workspace service is unavailable.');
        return window.wormhole.loadWorkspace();
      },
      (workspace) => {
        applyWorkspaceSnapshot(workspace);
        if (expandAll) {
          setExpanded(
            (current) => new Set([...current, ...indexConnectionTree(workspace.tree).folderIds]),
          );
        }
      },
    );
  }

  async function saveRuntimeConnectionCredential(
    nodeId: string,
    protocol: 'ssh' | 'rdp' | 'smb',
    selectedCredentialId: string,
    credentials: { username: string; domain?: string; password: string },
  ): Promise<void> {
    const api = window.wormhole;
    if (!api) throw new Error('The workspace service is unavailable.');
    const result = selectedCredentialId
      ? await api.updateWorkspaceNodeCredential({
          nodeId,
          mode: 2,
          credentialId: selectedCredentialId,
        })
      : await api.updateWorkspaceNodeInlineCredential({
          nodeId,
          protocol,
          username: credentials.username.trim(),
          domain: protocol === 'rdp' ? credentials.domain?.trim() || '' : '',
          password: credentials.password,
        });
    if (!result.updated) throw new Error('The workspace did not save the connection credential.');
    try {
      await refreshWorkspace();
    } catch {
      // The Go transaction is already committed. A catalog refresh must not turn a successful
      // credential save into a duplicate write or prevent this connection attempt.
    }
  }

  function openNewFolder(parentFolderId?: string | null) {
    setNewFolderForm(blankFolderForm());
    newFolderGeneration.current += 1;
    newFolderParentId.current = parentFolderId ?? null;
    setEditorError('');
    setNewFolderOpen(true);
  }

  function submitQuickConnect(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!connectionEditorCredentialSelectionComplete || quickConnectSubmitInFlight.current) return;
    quickConnectSubmitInFlight.current = true;
    const name = newConnectionForm.name.trim() || newConnectionForm.host.trim() || 'New connection';
    const host = newConnectionForm.host.trim() || 'localhost';
    const portText = newConnectionForm.port.trim();
    const port = portText ? Number(portText) : undefined;
    if (
      portText &&
      (typeof port !== 'number' || !Number.isInteger(port) || port < 1 || port > 65535)
    ) {
      setEditorError('Port must be a whole number between 1 and 65535.');
      quickConnectSubmitInFlight.current = false;
      return;
    }
    const credentialId =
      newConnectionForm.useSavedCredentials &&
      newConnectionForm.credential !== 'inherit' &&
      newConnectionForm.credential !== 'none'
        ? newConnectionForm.credential
        : undefined;
    const quickAutoSudo =
      effectiveSshAutoSudoMode(
        newConnectionForm.protocol,
        canConfigureConnectionSshAutoSudo,
        newConnectionForm.sshAutoSudo,
        'off',
      ) === 'on';
    if (
      (newConnectionForm.protocol === 'ssh' || isFileBrowserProtocol(newConnectionForm.protocol)) &&
      !credentialId &&
      !newConnectionForm.useSavedCredentials &&
      authState?.mode !== 'vault' &&
      !newConnectionForm.username.trim()
    ) {
      setEditorError('Enter a username for this SSH connection.');
      quickConnectSubmitInFlight.current = false;
      return;
    }
    const protectedRdp = authState?.mode === 'vault' && newConnectionForm.protocol === 'rdp';
    const protectedVnc = authState?.mode === 'vault' && newConnectionForm.protocol === 'vnc';
    const protectedWeb =
      authState?.mode === 'vault' && ['http', 'https'].includes(newConnectionForm.protocol);
    const protectedSsh =
      authState?.mode === 'vault' && ['ssh', 'sftp'].includes(newConnectionForm.protocol);
    let quickTarget: Session['quickTarget'];
    if (protectedRdp || protectedVnc || protectedWeb || protectedSsh) {
      try {
        if (!protectedWeb && newConnectionForm.useSavedCredentials && !credentialId)
          throw Error('Select saved credentials or enter temporary credentials.');
        quickTarget = protectedWeb
          ? vaultWebQuickTarget({
              protocol: newConnectionForm.protocol,
              host,
              port,
              tunnelId: quickConnectTunnelId(newConnectionForm.protocol, newConnectionForm.tunnel),
              ignoreCertificateErrors:
                newConnectionForm.protocol === 'https' && newConnectionForm.httpIgnoreCertErrors,
            })
          : protectedSsh
            ? vaultSshQuickTarget({
                protocol: newConnectionForm.protocol,
                host,
                port,
                credentialId,
                tunnelId: quickConnectTunnelId(
                  newConnectionForm.protocol,
                  newConnectionForm.tunnel,
                ),
                sshAutoSudo: quickAutoSudo,
              })
            : protectedVnc
              ? vaultVncQuickTarget({
                  host,
                  port,
                  credentialId,
                  tunnelId: quickConnectTunnelId('vnc', newConnectionForm.tunnel),
                })
              : vaultRdpQuickTarget({
                  host,
                  port,
                  credentialId,
                  tunnelId: quickConnectTunnelId('rdp', newConnectionForm.tunnel),
                  rdp: newConnectionForm.rdp,
                });
      } catch (error) {
        setEditorError(error instanceof Error ? error.message : 'Invalid remote desktop target.');
        quickConnectSubmitInFlight.current = false;
        return;
      }
    }
    const id =
      protectedRdp || protectedVnc || protectedWeb || protectedSsh
        ? newSessionToken()
        : `session-quick-${newSessionToken()}`;
    const startsImmediately = quickConnectStartsImmediately(
      newConnectionForm.protocol,
      newConnectionForm.useSavedCredentials,
      credentialId,
    );
    const backendSessionId =
      ((newConnectionForm.protocol === 'ssh' ||
        isFileBrowserProtocol(newConnectionForm.protocol)) &&
        startsImmediately) ||
      newConnectionForm.protocol === 'serial'
        ? newSessionToken()
        : undefined;
    const tunnelConfigId = quickConnectTunnelId(
      newConnectionForm.protocol,
      newConnectionForm.tunnel,
    );
    const session: Session = {
      id,
      title: name,
      quickTarget,
      protocol: newConnectionForm.protocol,
      host,
      port,
      credentialId,
      sshAutoSudo: quickAutoSudo,
      tunnelConfigId,
      canTransfer: newConnectionForm.protocol === 'ssh',
      backendSessionId,
      status: startsImmediately ? 'connecting' : 'placeholder',
      serialSettings:
        newConnectionForm.protocol === 'serial' ? { ...newConnectionForm.serial } : undefined,
      rdpStatus: newConnectionForm.protocol === 'rdp' ? 'idle' : undefined,
      rdpManualCredentials: protectedRdp && !newConnectionForm.useSavedCredentials,
      vncManualPassword: newConnectionForm.protocol === 'vnc' ? false : undefined,
      rdpSystemClientSupported: newConnectionForm.protocol === 'rdp' ? false : undefined,
      vncConnectionGeneration: newConnectionForm.protocol === 'vnc' ? 0 : undefined,
      rdpProfile:
        newConnectionForm.protocol === 'rdp'
          ? {
              ...(quickTarget?.rdp ?? newConnectionForm.rdp),
              credentialId,
              gatewayCredentialId: newConnectionForm.rdp.gatewayCredentialId || undefined,
              name,
              host,
              port,
              tunnelConfigId,
              tunnelEnabled: tunnelConfigId ? true : undefined,
            }
          : undefined,
      webIgnoreCertErrors:
        newConnectionForm.protocol === 'https' && newConnectionForm.httpIgnoreCertErrors,
    };
    setSessions((current) => [...current, session]);
    setSelectedSessionId(id);
    setActivePage('sessions');
    setNewConnectionForm((form) => ({ ...form, inlinePassword: '' }));
    setNewConnectionOpen(false);
    if (newConnectionForm.protocol === 'ssh' || isFileBrowserProtocol(newConnectionForm.protocol)) {
      if (backendSessionId && credentialId) {
        startSshSession({
          sessionId: backendSessionId,
          quickTarget,
          host,
          port,
          credentialId,
          autoSudo: quickAutoSudo,
          tunnelConfigId,
          frontendSessionId: id,
          mode: fileSessionMode(newConnectionForm.protocol),
        });
      } else if (backendSessionId && protectedSsh) {
        startSshSession({
          sessionId: backendSessionId,
          quickTarget,
          manualCredentials: true,
          mode: fileSessionMode(newConnectionForm.protocol),
          frontendSessionId: id,
        });
      } else if (backendSessionId && !newConnectionForm.useSavedCredentials) {
        startSshSession({
          sessionId: backendSessionId,
          host,
          port,
          mode: fileSessionMode(newConnectionForm.protocol),
          frontendSessionId: id,
          username: newConnectionForm.username,
          password: newConnectionForm.inlinePassword,
          autoSudo: quickAutoSudo,
          tunnelConfigId,
        });
      } else {
        sshCredentialSubmitInFlight.current = false;
        setSshCredentialForm({ username: '', password: '' });
        setSshCredentialPrompt({ kind: 'quick', sessionId: id });
      }
    }
    if (backendSessionId && newConnectionForm.protocol === 'serial') {
      startSerialSession(backendSessionId, undefined, host, newConnectionForm.serial);
    }
    if (newConnectionForm.protocol === 'rdp') {
      const manual = !newConnectionForm.useSavedCredentials;
      const credentials = protectedRdp
        ? { username: '', domain: '', password: '' }
        : {
            username: newConnectionForm.username,
            domain: newConnectionForm.rdp.domain,
            password: newConnectionForm.inlinePassword,
          };
      window.setTimeout(() => startRdpSession(id, credentials, manual), 0);
    }
    if (newConnectionForm.protocol === 'http' || newConnectionForm.protocol === 'https') {
      startWebSession(session);
    }
  }
  async function submitNewConnection(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (editorBusy || connectionSavePending.current || !connectionNotesReady) return;
    if (nativeSavedConnection && newConnectionForm.protocol === 'smb') {
      setEditorError('SMB connections are unavailable in this vault.');
      return;
    }
    if (!connectionEditorCredentialSelectionComplete) {
      setEditorError(connectionAuthenticationSelectionError);
      return;
    }
    const name = newConnectionForm.name.trim();
    const host = newConnectionForm.host.trim();
    const portText = newConnectionForm.port.trim();
    const port = portText === '' ? 0 : Number(portText);
    const editingId = editingConnectionId;
    const dialogGeneration = connectionEditorGeneration.current;
    if (
      newConnectionForm.protocol !== 'serial' &&
      portText !== '' &&
      (!Number.isInteger(port) || port < 1 || port > 65535)
    ) {
      setEditorError('Port must be a whole number between 1 and 65535.');
      return;
    }
    connectionSavePending.current = true;
    setEditorBusy(true);
    setEditorError('');

    try {
      const editingNode = editingId ? findTreeNode(tree, editingId) : undefined;
      const connectionAutoSudo = effectiveSshAutoSudoMode(
        newConnectionForm.protocol,
        canConfigureConnectionSshAutoSudo,
        newConnectionForm.sshAutoSudo,
        editingNode ? autoSudoModeFor(editingNode.sshAutoSudo) : 'inherit',
      );
      const connectionTunnel = connectionProtocolSupportsTunnel(newConnectionForm.protocol)
        ? newConnectionForm.tunnel
        : 'off';
      const connectionCredential: CredentialSelection =
        newConnectionForm.protocol === 'ssh' ||
        isFileBrowserProtocol(newConnectionForm.protocol) ||
        newConnectionForm.protocol === 'rdp' ||
        newConnectionForm.protocol === 'vnc'
          ? newConnectionForm.credential
          : 'none';
      if (!window.wormhole) throw new Error('The workspace service is unavailable.');
      const tunnel = tunnelValueFor(connectionTunnel);
      const credential = credentialSettingsFor(connectionCredential);
      const inlinePasswordAction = connectionInlinePasswordAction(
        newConnectionForm.useSavedCredentials,
        newConnectionForm.protocol,
        nativeSavedConnection
          ? nativeConnectionPassword.current?.value
            ? 'present'
            : ''
          : newConnectionForm.inlinePassword,
        editingNode?.hasInlineCredential,
        newConnectionForm.removeInlinePassword,
      );
      const nodeWrite = {
        parentId: newConnectionForm.folder,
        name,
        notes: newConnectionForm.notes,
        kind: 'connection' as const,
        protocol: newConnectionForm.protocol,
        host,
        port: newConnectionForm.protocol === 'serial' ? 0 : port,
        username:
          !newConnectionForm.useSavedCredentials &&
          (newConnectionForm.protocol === 'ssh' ||
            isFileBrowserProtocol(newConnectionForm.protocol) ||
            newConnectionForm.protocol === 'rdp')
            ? newConnectionForm.username
            : '',
        inlinePasswordAction,
        inlinePassword: inlinePasswordAction === 'set' ? newConnectionForm.inlinePassword : '',
        sshAutoSudo: autoSudoValueFor(connectionAutoSudo),
        httpIgnoreCertErrors:
          newConnectionForm.protocol === 'https' ? newConnectionForm.httpIgnoreCertErrors : null,
        tunnelEnabled: tunnel.tunnelEnabled,
        tunnelConfigId: tunnel.tunnelConfigId,
        credentialMode: newConnectionForm.useSavedCredentials ? credential.mode : 1,
        credentialId: newConnectionForm.useSavedCredentials ? credential.credentialId : '',
        serialBaudRate: newConnectionForm.serial.baudRate,
        serialDataBits: newConnectionForm.serial.dataBits,
        serialStopBits: newConnectionForm.serial.stopBits,
        serialParity: newConnectionForm.serial.parity,
        serialFlowControl: newConnectionForm.serial.flowControl,
        rdp: newConnectionForm.protocol === 'rdp' ? newConnectionForm.rdp : undefined,
      };
      const saveNativeConnection = async () => {
        if (nodeWrite.protocol === 'smb')
          throw new Error('SMB connections are unavailable in this vault.');
        const passwordInput = nativeConnectionPassword.current,
          notesInput = nativeConnectionNotes.current;
        const password = new TextEncoder().encode(
          inlinePasswordAction === 'set' ? (passwordInput?.value ?? '') : '',
        );
        const notes = new TextEncoder().encode(removeNativeNotes ? '' : (notesInput?.value ?? ''));
        clearSecretInput(passwordInput);
        if (notesInput) notesInput.value = '';
        try {
          return await window.wormhole!.saveVaultConnection({
            metadata: {
              id: editingId ?? '',
              parentId: nodeWrite.parentId,
              name: nodeWrite.name,
              protocol: nodeWrite.protocol,
              host: nodeWrite.host,
              port: nodeWrite.port,
              username: nodeWrite.username,
              inlinePasswordAction: nodeWrite.inlinePasswordAction,
              sshAutoSudo: nodeWrite.sshAutoSudo,
              httpIgnoreCertErrors: nodeWrite.httpIgnoreCertErrors,
              tunnelEnabled: nodeWrite.tunnelEnabled,
              tunnelConfigId: nodeWrite.tunnelConfigId,
              credentialMode: nodeWrite.credentialMode as 0 | 1 | 2,
              credentialId: nodeWrite.credentialId,
              serialBaudRate: nodeWrite.serialBaudRate,
              serialDataBits: nodeWrite.serialDataBits,
              serialStopBits: nodeWrite.serialStopBits,
              serialParity: nodeWrite.serialParity,
              serialFlowControl: nodeWrite.serialFlowControl,
              rdp: nodeWrite.rdp ?? null,
            },
            rowVersion: editingId ? (editingConnectionVersion.current ?? '') : '0',
            notesAction: removeNativeNotes ? 'clear' : notes.length ? 'set' : 'preserve',
            password,
            notes,
          });
        } finally {
          password.fill(0);
          notes.fill(0);
        }
      };
      const refreshSavedConnection = async () => {
        try {
          await refreshWorkspace();
        } catch (error: unknown) {
          if (!nativeSavedConnection) throw error;
          setTreeMoveError(
            `Connection saved, but the workspace could not be refreshed: ${error instanceof Error ? error.message : 'unknown error'}`,
          );
        }
      };
      const initialForm = initialConnectionEditForm.current;
      const reconnectEditedSession =
        editingId && connectionEditRequiresReconnect(initialForm, newConnectionForm);
      const certificateSettingChanged =
        newConnectionForm.protocol === 'https' &&
        initialForm?.protocol === 'https' &&
        initialForm.httpIgnoreCertErrors !== nodeWrite.httpIgnoreCertErrors;
      const editedSessionId = editingId
        ? (sessionsRef.current.find((session) => session.nodeId === editingId)?.id ??
          `session-${editingId}`)
        : '';
      const editSourceSession = sessionsRef.current.find(
        (session) => session.id === editedSessionId,
      );
      let rdpEditAttempt =
        reconnectEditedSession &&
        editSourceSession?.protocol === 'rdp' &&
        !sessionCloseGate.current.activeSessionIds().has(editedSessionId)
          ? rdpEditAttempts.current.begin(editedSessionId)
          : undefined;
      const isEditedSessionCurrent = () =>
        Boolean(editSourceSession) &&
        (editSourceSession?.protocol !== 'rdp' ||
          (rdpEditAttempt !== undefined &&
            rdpEditAttempts.current.isCurrent(editedSessionId, rdpEditAttempt) &&
            !sessionCloseGate.current.activeSessionIds().has(editedSessionId) &&
            sessionsRef.current.some((session) => session.id === editedSessionId)));
      if (editingId) {
        const result = nativeSavedConnection
          ? await saveNativeConnection()
          : await window.wormhole.updateWorkspaceNode({
              id: editingId,
              ...nodeWrite,
            });
        if (!result.updated) throw new Error('The workspace did not save the connection.');
        if (certificateSettingChanged) {
          for (const session of sessionsRef.current) {
            if (
              session.id !== editedSessionId &&
              session.webTargetNodeId === editingId &&
              !sessionCloseGate.current.activeSessionIds().has(session.id)
            ) {
              restartWebSession(session);
            }
          }
        }
      }
      if (editingId && !reconnectEditedSession) {
        setSessions((current) =>
          current.map((session) =>
            session.nodeId === editingId ? { ...session, title: name } : session,
          ),
        );
        await refreshSavedConnection();
      } else if (editingId) {
        const editedSession = isEditedSessionCurrent()
          ? sessionsRef.current.find((session) => session.id === editedSessionId)
          : undefined;
        const restartEditedSession = connectionEditCanRestartSession(editedSession);
        if (editedSession) {
          for (const key of sessionRuntimeRetryKeys(editedSession)) {
            runtimeBitwardenRetries.remove(key);
          }
          rdpSavedCredentialAttempts.current.delete(editedSession.id);
          if (rdpCredentialPrompt === editedSession.id) setRdpCredentialPrompt(null);
          if (sshCredentialPrompt?.backendSessionId === editedSession.backendSessionId) {
            setSshCredentialPrompt(null);
            setSshCredentialForm({ username: '', password: '' });
          }
          if (sshKeyPassphrasePrompt?.sessionId === editedSession.backendSessionId) {
            clearSecretInput(sshKeyPassphraseInput.current);
            setSshKeyPassphrasePrompt(null);
          }
          if (runtimeBitwardenRetries.isEmpty && bitwardenUnlockPrompt) {
            dismissRuntimeBitwardenUnlock();
          }
          const sessionClosing = sessionCloseGate.current.activeSessionIds().has(editedSessionId);
          const releasing = releaseSessionResources(editedSession);
          // Cleanup invalidates previous edits synchronously. Reserve this edit before waiting,
          // so a later connect, disconnect, or tab close can supersede it.
          if (editedSession.protocol === 'rdp' && !sessionClosing) {
            rdpEditAttempt = rdpEditAttempts.current.begin(editedSessionId);
          }
          await releasing;
          if (isEditedSessionCurrent()) sessionResourceReleaseGate.current.reset(editedSession.id);
        }
        const applyEditedSession = isEditedSessionCurrent();
        if (applyEditedSession) {
          clearSftpCancelRequestsForBrowser(sftpCancelRequests.current, editedSession?.sftp);
        }
        const backendSessionId =
          applyEditedSession &&
          restartEditedSession &&
          (newConnectionForm.protocol === 'ssh' ||
            isFileBrowserProtocol(newConnectionForm.protocol) ||
            newConnectionForm.protocol === 'serial')
            ? newSessionToken()
            : undefined;
        setSessions((current) =>
          current.map((session) =>
            session.id === editedSessionId && applyEditedSession
              ? {
                  ...session,
                  title: name,
                  host,
                  port: port || undefined,
                  protocol: newConnectionForm.protocol,
                  canTransfer: newConnectionForm.protocol === 'ssh',
                  nodeId: editingId,
                  backendSessionId,
                  mcpAccessible: false,
                  status: !restartEditedSession
                    ? 'closed'
                    : newConnectionForm.protocol === 'ssh' ||
                        isFileBrowserProtocol(newConnectionForm.protocol) ||
                        newConnectionForm.protocol === 'vnc' ||
                        newConnectionForm.protocol === 'serial' ||
                        newConnectionForm.protocol === 'http' ||
                        newConnectionForm.protocol === 'https'
                      ? 'connecting'
                      : 'placeholder',
                  terminalFrame: undefined,
                  sftp: undefined,
                  error: undefined,
                  serialSettings:
                    newConnectionForm.protocol === 'serial'
                      ? { ...newConnectionForm.serial }
                      : undefined,
                  rdpStatus:
                    newConnectionForm.protocol === 'rdp'
                      ? restartEditedSession
                        ? 'idle'
                        : session.rdpStatus
                      : undefined,
                  rdpBackend: undefined,
                  rdpError: undefined,
                  rdpExternal: undefined,
                  rdpProfile: undefined,
                  rdpSystemClientSupported:
                    newConnectionForm.protocol === 'rdp' ? false : undefined,
                  vncConnectionGeneration:
                    newConnectionForm.protocol === 'vnc'
                      ? (session.vncConnectionGeneration ?? 0) + 1
                      : undefined,
                  tunnelProgress: null,
                  webTargetNodeId:
                    newConnectionForm.protocol === 'http' || newConnectionForm.protocol === 'https'
                      ? editingId
                      : undefined,
                  webIgnoreCertErrors:
                    newConnectionForm.protocol === 'https'
                      ? newConnectionForm.httpIgnoreCertErrors
                      : undefined,
                  webBrowser: undefined,
                }
              : session,
          ),
        );
        if (
          backendSessionId &&
          (newConnectionForm.protocol === 'ssh' ||
            isFileBrowserProtocol(newConnectionForm.protocol))
        ) {
          startSshSession({
            sessionId: backendSessionId,
            nodeId: editingId,
            mode: fileSessionMode(newConnectionForm.protocol),
          });
        }
        if (backendSessionId && newConnectionForm.protocol === 'serial') {
          startSerialSession(
            backendSessionId,
            savedSerialNodeId(editingId),
            host,
            newConnectionForm.serial,
          );
        }
        if (editedSession && applyEditedSession && newConnectionForm.protocol === 'rdp') {
          refreshRdpSystemClientCapability(editedSessionId, editingId);
          if (restartEditedSession) {
            window.setTimeout(() => {
              if (isEditedSessionCurrent()) void requestRdpCredentials(editedSessionId);
            }, 0);
          }
        }
        if (
          editedSession &&
          applyEditedSession &&
          restartEditedSession &&
          (newConnectionForm.protocol === 'http' || newConnectionForm.protocol === 'https')
        ) {
          startWebSession({
            ...editedSession,
            title: name,
            host,
            port: port || undefined,
            protocol: newConnectionForm.protocol,
            status: 'connecting',
            webTargetNodeId: editingId,
            webIgnoreCertErrors:
              newConnectionForm.protocol === 'https'
                ? newConnectionForm.httpIgnoreCertErrors
                : undefined,
          });
        }
        await refreshSavedConnection();
      } else {
        const result = nativeSavedConnection
          ? await saveNativeConnection()
          : await window.wormhole.createWorkspaceNode(nodeWrite);
        await refreshSavedConnection();
        if (connectionEditorGeneration.current === dialogGeneration)
          setSelectedNodeId(result.nodeId);
      }

      if (newConnectionForm.folder) {
        setExpanded((current) => new Set(current).add(newConnectionForm.folder));
      }
      if (connectionEditorGeneration.current === dialogGeneration) {
        setEditingConnectionId(null);
        setNewConnectionForm((form) => ({ ...form, inlinePassword: '' }));
        setNewConnectionOpen(false);
      }
    } catch (error: unknown) {
      if (connectionEditorGeneration.current === dialogGeneration)
        setEditorError(error instanceof Error ? error.message : 'Could not save the connection.');
    } finally {
      connectionSavePending.current = false;
      setEditorBusy(false);
    }
  }

  async function refreshSavedFolder() {
    try {
      await refreshWorkspace();
    } catch (error: unknown) {
      if (authState?.mode !== 'vault') throw error;
      // Persistence already succeeded. Close the editor and surface the refresh
      // error in the tree so retrying a creation cannot duplicate the folder.
      setTreeMoveError(
        `Folder saved, but the workspace could not be refreshed: ${
          error instanceof Error ? error.message : 'unknown error'
        }`,
      );
    }
  }

  async function submitFolderDetails(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const folderId = editingFolderId.current;
    if (editorBusy || folderSavePending.current || !folderId) return;
    const dialogGeneration = editingFolderGeneration.current;
    const name = folderDetailsForm.name.trim();
    if (!name) return;

    folderSavePending.current = true;
    setEditorBusy(true);
    setEditorError('');
    try {
      const folder = findTreeNode(tree, folderId);
      if (!folder) return;
      if (!window.wormhole) throw new Error('The workspace service is unavailable.');
      const tunnel = tunnelValueFor(folderDetailsForm.tunnel);
      const credential = credentialSettingsFor(folderDetailsForm.credential);
      const nodeWrite = {
        id: folderId,
        parentId: findParentFolderId(tree, folderId) ?? '',
        name,
        kind: 'folder',
        protocol: '',
        host: '',
        port: 0,
        username: '',
        inlinePasswordAction: 'clear',
        inlinePassword: '',
        sshAutoSudo: autoSudoValueFor(folderDetailsForm.sshAutoSudo),
        httpIgnoreCertErrors: null,
        tunnelEnabled: tunnel.tunnelEnabled,
        tunnelConfigId: tunnel.tunnelConfigId,
        credentialMode: credential.mode,
        credentialId: credential.credentialId,
        serialBaudRate: 0,
        serialDataBits: 0,
        serialStopBits: 0,
        serialParity: 0,
        serialFlowControl: 0,
      } as const;
      const result =
        authState?.mode === 'vault'
          ? await window.wormhole.saveVaultFolder({
              id: folderId,
              rowVersion: editingFolderVersion.current ?? '',
              parentId: nodeWrite.parentId,
              name: nodeWrite.name,
              sshAutoSudo: nodeWrite.sshAutoSudo,
              tunnelEnabled: nodeWrite.tunnelEnabled,
              tunnelConfigId: nodeWrite.tunnelConfigId,
              credentialMode: nodeWrite.credentialMode,
              credentialId: nodeWrite.credentialId,
            })
          : await window.wormhole.updateWorkspaceNode(nodeWrite);
      if (!result.updated) throw new Error('The workspace did not save the folder.');
      await refreshSavedFolder();
      if (editingFolderGeneration.current === dialogGeneration) {
        setFolderDetailsOpen(false);
        editingFolderId.current = null;
      }
    } catch (error: unknown) {
      if (editingFolderGeneration.current === dialogGeneration) {
        setEditorError(error instanceof Error ? error.message : 'Could not save the folder.');
      }
    } finally {
      folderSavePending.current = false;
      setEditorBusy(false);
    }
  }

  async function submitNewFolder(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (editorBusy || folderSavePending.current) return;
    const parentFolderId = newFolderParentId.current;
    const dialogGeneration = newFolderGeneration.current;
    const name = newFolderForm.name.trim();
    if (!name) return;
    folderSavePending.current = true;
    setEditorBusy(true);
    setEditorError('');
    try {
      if (!window.wormhole) throw new Error('The workspace service is unavailable.');
      const tunnel = tunnelValueFor(newFolderForm.tunnel);
      const credential = credentialSettingsFor(newFolderForm.credential);
      const nodeWrite = {
        parentId: parentFolderId ?? '',
        name,
        kind: 'folder',
        protocol: '',
        host: '',
        port: 0,
        username: '',
        inlinePasswordAction: 'clear',
        inlinePassword: '',
        sshAutoSudo: autoSudoValueFor(newFolderForm.sshAutoSudo),
        httpIgnoreCertErrors: null,
        tunnelEnabled: tunnel.tunnelEnabled,
        tunnelConfigId: tunnel.tunnelConfigId,
        credentialMode: credential.mode,
        credentialId: credential.credentialId,
        serialBaudRate: 0,
        serialDataBits: 0,
        serialStopBits: 0,
        serialParity: 0,
        serialFlowControl: 0,
      } as const;
      const result =
        authState?.mode === 'vault'
          ? await window.wormhole.saveVaultFolder({
              id: '',
              rowVersion: '0',
              parentId: nodeWrite.parentId,
              name: nodeWrite.name,
              sshAutoSudo: nodeWrite.sshAutoSudo,
              tunnelEnabled: nodeWrite.tunnelEnabled,
              tunnelConfigId: nodeWrite.tunnelConfigId,
              credentialMode: nodeWrite.credentialMode,
              credentialId: nodeWrite.credentialId,
            })
          : await window.wormhole.createWorkspaceNode(nodeWrite);
      await refreshSavedFolder();
      setExpanded(
        (current) =>
          new Set([...current, result.nodeId, ...(parentFolderId ? [parentFolderId] : [])]),
      );
      if (newFolderGeneration.current === dialogGeneration) {
        setSelectedNodeId(result.nodeId);
        newFolderParentId.current = null;
        setNewFolderOpen(false);
      }
    } catch (error: unknown) {
      if (newFolderGeneration.current === dialogGeneration) {
        setEditorError(error instanceof Error ? error.message : 'Could not create the folder.');
      }
    } finally {
      folderSavePending.current = false;
      setEditorBusy(false);
    }
  }

  const draggedNodeIdSet = useMemo(() => new Set(draggedNodeIds), [draggedNodeIds]);

  function renderTree(nodes: TreeNode[], depth = 0): ReactNode {
    return nodes.map((node, index) => {
      const isFolder = node.kind === 'folder';
      const protocol = node.protocol ?? 'ssh';
      const isLastSibling = index === nodes.length - 1;
      const isDirectSearchMatch =
        connectionTreeSearchActive &&
        node.name.toLowerCase().includes(normalizedConnectionTreeSearch);
      const isExpanded = connectionTreeFolderIsExpanded(
        node.id,
        normalizedConnectionTreeSearch,
        isDirectSearchMatch,
        expanded,
        connectionTreeSearchExpansion,
      );
      const hasChildren = Boolean(node.children?.length);
      const isTreeNodeSelected = selectedTreeNodeIds.has(node.id);
      const isSelected = selectedNodeId === node.id;
      const showsMoveCursor = isFolder || isTreeNodeSelected;
      const creationFolderId =
        node.kind === 'folder' ? node.id : connectionTreeIndex.parentFolderIdByNodeId.get(node.id);
      const activeDropPlacement = dropTarget?.id === node.id ? dropTarget.placement : null;
      const isDragging = draggedNodeIdSet.has(node.id);
      const treeDragEnabled = !connectionTreeSearchActive;
      const treeGeometry = getTreeRowStyles(depth);
      const branchGeometry = treeGeometry.branch;
      const dropIndicator =
        activeDropPlacement === 'before' ? (
          <span
            aria-hidden="true"
            className="pointer-events-none absolute inset-x-2 top-0 z-30 h-0.5 rounded-full bg-primary"
          />
        ) : activeDropPlacement === 'after' ? (
          <span
            aria-hidden="true"
            className="pointer-events-none absolute inset-x-2 bottom-0 z-30 h-0.5 rounded-full bg-primary"
          />
        ) : null;
      const rowButton = (
        <Button
          aria-current={isSelected ? 'true' : undefined}
          aria-keyshortcuts={
            isFolder ? 'F2 Delete Shift+F10 ContextMenu' : 'F2 Delete Enter Shift+F10 ContextMenu'
          }
          className={[
            'relative z-10 h-8 w-full justify-start gap-1.5 rounded-none px-2 text-left !text-xs font-medium text-sidebar-foreground/80 transition-[background-color,box-shadow,opacity] duration-150 focus-visible:ring-inset dark:text-sidebar-foreground',
            showsMoveCursor ? 'cursor-grab active:cursor-grabbing' : 'cursor-default',
            'aria-expanded:bg-transparent aria-expanded:text-sidebar-foreground/80 dark:aria-expanded:text-sidebar-foreground',
            isDragging ? 'opacity-40' : '',
            activeDropPlacement === 'inside'
              ? 'bg-sidebar-accent/70 text-sidebar-accent-foreground ring-1 ring-inset ring-sidebar-ring'
              : '',
          ].join(' ')}
          data-connection-tree-row=""
          draggable={treeDragEnabled}
          onClick={() => {
            setSelectedNodeId(node.id);
          }}
          onDragEnd={handleTreeDragEnd}
          onDragStart={(event) => handleTreeDragStart(event, node)}
          onDoubleClick={() => openConnection(node)}
          style={{ paddingLeft: `calc(${treeGeometry.paddingLeft} + ${treeIndentStep}px)` }}
          variant="ghost"
        >
          {isFolder && hasChildren ? (
            <span className="grid size-4 shrink-0 place-items-center text-muted-foreground">
              {isExpanded ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
            </span>
          ) : null}
          <span className="grid size-5 shrink-0 place-items-center text-muted-foreground">
            {isFolder ? (
              isExpanded ? (
                <FolderOpen size={15} />
              ) : (
                <Folder size={15} />
              )
            ) : (
              <ProtocolIcon protocol={protocol} />
            )}
          </span>
          <span className="min-w-0 flex-1 truncate">{node.name}</span>
        </Button>
      );
      const row = (
        <NodeTooltip node={node}>
          <div className="group/button relative" onFocus={() => setSelectedNodeId(node.id)}>
            {isFolder && hasChildren ? (
              <CollapsibleTrigger asChild>{rowButton}</CollapsibleTrigger>
            ) : (
              rowButton
            )}
            <TreeSelectionCheckbox
              checked={isTreeNodeSelected}
              label={`Select ${node.name}`}
              left={treeGeometry.paddingLeft}
              onCheckedChange={(checked) => toggleTreeNodeSelection(node.id, checked)}
            />
          </div>
        </NodeTooltip>
      );
      const treeVerticalGuide =
        branchGeometry && (!isFolder || !isLastSibling) ? (
          <span
            aria-hidden="true"
            className={[
              'pointer-events-none absolute top-0 z-0 w-px bg-foreground/50',
              isLastSibling ? '' : 'bottom-0',
            ].join(' ')}
            style={{
              bottom: isLastSibling ? '50%' : undefined,
              left: branchGeometry.left,
            }}
          />
        ) : null;
      const treeRowVerticalGuide =
        branchGeometry && isFolder && isLastSibling ? (
          <span
            aria-hidden="true"
            className="pointer-events-none absolute top-0 z-0 h-1/2 w-px bg-foreground/50"
            style={{ left: branchGeometry.left }}
          />
        ) : null;
      const treeConnector = branchGeometry ? (
        <span
          aria-hidden="true"
          className="pointer-events-none absolute top-1/2 z-0 h-px bg-foreground/50"
          style={{
            left: branchGeometry.connectorLeft,
            width: branchGeometry.connectorWidth,
          }}
        />
      ) : null;

      if (!isFolder) {
        return (
          <TreeContextMenu
            actions={{
              'new-folder': () => openNewFolder(creationFolderId),
              'new-connection': () => openNewConnection(creationFolderId),
              'show-credentials': () => showConnectionCredentials(node),
              duplicate: () => duplicateConnection(node),
              edit: () => openEditNode(node),
              delete: () => openDeleteNode(node),
            }}
            disabled={authGate !== 'unlocked'}
            key={node.id}
            kind="connection"
          >
            <div
              className="relative py-0.5"
              onDragOver={(event) => handleTreeDragOver(event, node)}
              onDragLeave={(event) => handleTreeDragLeave(event, node)}
              onDrop={(event) => handleTreeDrop(event, node)}
            >
              {dropIndicator}
              {treeVerticalGuide}
              {treeConnector}
              {row}
            </div>
          </TreeContextMenu>
        );
      }

      return (
        <Collapsible
          className="relative py-0.5"
          key={node.id}
          onOpenChange={(value) => {
            if (connectionTreeSearchActive) {
              setConnectionTreeSearchExpansion((current) =>
                updateConnectionTreeSearchExpansion(
                  current,
                  normalizedConnectionTreeSearch,
                  node.id,
                  value,
                ),
              );
            } else {
              toggleFolder(node.id, value);
            }
          }}
          open={isExpanded}
        >
          {treeVerticalGuide}
          <TreeContextMenu
            actions={{
              'new-folder': () => openNewFolder(creationFolderId),
              'new-connection': () => openNewConnection(creationFolderId),
              edit: () => openEditNode(node),
              delete: () => openDeleteNode(node),
            }}
            disabled={authGate !== 'unlocked'}
            kind="folder"
          >
            <div
              className="relative"
              onDragOver={(event) => handleTreeDragOver(event, node)}
              onDragLeave={(event) => handleTreeDragLeave(event, node)}
              onDrop={(event) => handleTreeDrop(event, node)}
            >
              {treeRowVerticalGuide}
              {dropIndicator}
              {treeConnector}
              {row}
            </div>
          </TreeContextMenu>
          {shouldRenderConnectionTreeChildren(hasChildren, isExpanded) ? (
            <CollapsibleContent>{renderTree(node.children!, depth + 1)}</CollapsibleContent>
          ) : null}
        </Collapsible>
      );
    });
  }

  async function saveVaultCredential(request: VaultCredentialRequest): Promise<boolean> {
    if (!window.wormhole || authState?.mode !== 'vault') throw Error('The vault is unavailable.');
    const originatingEditor = sshKeyEditor;
    const saved = await window.wormhole.editVaultCredential(request);
    try {
      await refreshWorkspace();
    } catch {
      setTreeMoveError(
        'The credential was saved. Refresh the workspace to load its current revision.',
      );
      return false;
    }
    if (originatingEditor?.fromConnection && sshKeyEditorRef.current === originatingEditor) {
      setNewConnectionForm((current) =>
        sshKeyEditorRef.current === originatingEditor
          ? {
              ...current,
              useSavedCredentials: true,
              credential: saved.id,
              inlinePassword: '',
              removeInlinePassword: false,
            }
          : current,
      );
    }
    return true;
  }
  async function createCredential(draft: CredentialWriteRequest): Promise<void> {
    if (!window.wormhole) throw new Error('The credential service is unavailable.');
    if (draft.provider !== 'Local') {
      throw new Error(bitwardenCredentialCreationError);
    }
    const credential = (await window.wormhole.createCredential({
      name: draft.name,
      protocol: draft.protocol,
      kind: draft.kind,
      username: draft.username,
      domain: draft.domain,
      password: draft.password,
      passphrase: draft.passphrase,
      clearPassphrase: draft.clearPassphrase,
      privateKeySelectionId: draft.privateKeySelectionId || undefined,
      certificateSelectionId: draft.certificateSelectionId || undefined,
      clearCertificate: draft.clearCertificate,
      provider: 'Local',
    })) as CredentialRecord;
    setCredentials((current) => mergeCredential(current, credential));
    setCredentialOptions((current) => mergeCredentialOption(current, credential));
    if (sshKeyEditor?.fromConnection) {
      if (sshKeyEditorRef.current === sshKeyEditor) setConnectionAuthenticationOverride(null);
      setNewConnectionForm((current) =>
        sshKeyEditorRef.current === sshKeyEditor
          ? {
              ...current,
              useSavedCredentials: true,
              credential: credential.id,
              inlinePassword: '',
              removeInlinePassword: false,
            }
          : current,
      );
    }
    void refreshWorkspaceCredentials().catch(() => {
      // The new option is already visible; a later workspace refresh can reconcile vault aliases.
    });
  }

  async function updateCredential(id: string, draft: CredentialWriteRequest): Promise<void> {
    if (!window.wormhole) throw new Error('The credential service is unavailable.');
    const credential = (await window.wormhole.updateCredential({
      ...draft,
      id,
    })) as CredentialRecord;
    setCredentials((current) => mergeCredential(current, credential));
    setCredentialOptions((current) => mergeCredentialOption(current, credential));
    void refreshWorkspaceCredentials().catch(() => {
      // The edited option is already visible; a later workspace refresh can reconcile vault aliases.
    });
  }

  async function deleteSavedCredential(id: string, rowVersion?: string): Promise<void> {
    if (!window.wormhole) throw new Error('The credential service is unavailable.');
    const result =
      authState?.mode === 'vault'
        ? await window.wormhole.deleteVaultCredential({ id, rowVersion: rowVersion ?? '' })
        : await window.wormhole.deleteCredential({ id });
    if (!result.deleted)
      throw new Error(('error' in result && result.error) || 'The credential was not deleted.');
    setCredentials((current) => current.filter((credential) => credential.id !== id));
    setCredentialOptions((current) => ({
      ssh: current.ssh.filter((credential) => credential.id !== id),
      rdp: current.rdp.filter((credential) => credential.id !== id),
      smb: current.smb.filter((credential) => credential.id !== id),
      vnc: current.vnc.filter((credential) => credential.id !== id),
    }));
    void refreshWorkspaceCredentials().catch(() => {
      // The deletion succeeded; the next workspace refresh will restore any virtual vault option.
    });
  }

  async function refreshWorkspaceCredentials(): Promise<void> {
    if (!window.wormhole) return;
    await refreshWorkspace();
  }

  const editSshCertificate = useCallback(
    (credentialId: string) => {
      const credential = credentials.find((candidate) => candidate.id === credentialId);
      if (credential?.canEdit) setSshKeyEditor({ credential });
    },
    [credentials],
  );
  const currentPage = navItems.find((item) => item.id === activePage)!;
  const visibleAuthPrompt = workspaceAuthPrompt(authGate, authState, lockReason, authPrompt);
  const pendingDeleteNode = pendingDeleteNodes[0];
  const deleteNodeDescendantCount = pendingDeleteNodes.reduce(
    (count, node) => count + collectTreeNodeIds(node).length - 1,
    0,
  );

  return (
    <TooltipProvider delayDuration={300}>
      <WorkspaceAccessPrompts
        updateCurrentVersion={updateCurrentVersion}
        authGate={authGate}
        visibleAuthPrompt={visibleAuthPrompt}
        pendingWindowClose={pendingWindowClose}
        mcpApprovals={mcpApprovals}
        sshKeyEditor={sshKeyEditor}
        credentials={credentials}
        createCredential={createCredential}
        updateCredential={updateCredential}
        deleteSavedCredential={deleteSavedCredential}
        onVaultSave={authState?.mode === 'vault' ? saveVaultCredential : undefined}
        setSshKeyEditor={setSshKeyEditor}
        bitwardenUnlockPrompt={bitwardenUnlockPrompt}
        resumeBitwardenActions={resumeBitwardenActions}
        dismissRuntimeBitwardenUnlock={dismissRuntimeBitwardenUnlock}
        authState={authState}
        setAuthDialog={setAuthDialog}
        handleAuthPromptResult={handleAuthPromptResult}
      />
      <ResolvedCredentialDialog
        closeCredentialDialog={closeCredentialDialog}
        credentialDialog={credentialDialog}
        copiedCredentialField={copiedCredentialField}
        copyCredentialValue={copyCredentialValue}
      />
      <DeleteWorkspaceNodeDialog
        deleteNodeBusy={deleteNodeBusy}
        setPendingDeleteNodes={setPendingDeleteNodes}
        setDeleteNodeError={setDeleteNodeError}
        pendingDeleteNodes={pendingDeleteNodes}
        pendingDeleteNode={pendingDeleteNode}
        deleteNodeDescendantCount={deleteNodeDescendantCount}
        deleteNodeError={deleteNodeError}
        confirmDeleteNodes={confirmDeleteNodes}
      />
      <TunnelInputDialog
        resolveTunnelPrompt={resolveTunnelPrompt}
        tunnelPrompts={tunnelPrompts}
        tunnelPromptValue={tunnelPromptValue}
        setTunnelPromptValue={setTunnelPromptValue}
      />
      <TunnelRouteDialog resolveTunnelRoute={resolveTunnelRoute} routePrompts={routePrompts} />
      <BrowserBookmarks
        collection={currentBookmarkCollection}
        onClose={() => setBookmarksView(null)}
        onCloseAutoFocus={(event) => {
          const trigger = bookmarkTrigger.current;
          bookmarkTrigger.current = null;
          if (authGate === 'unlocked' && trigger?.getClientRects().length) {
            event.preventDefault();
            trigger.focus();
          }
        }}
        onEdit={editBrowserBookmark}
        onOpen={openBrowserBookmark}
        onRemove={(id) => {
          const entry = currentBookmarkEntries.find((bookmark) => bookmark.id === id);
          if (entry && !entry.initial) {
            setBookmarksView({
              kind: 'remove',
              draft: { id, name: entry.name, url: '', ownerId: entry.ownerId },
            });
          }
        }}
        onSave={saveBookmark}
        tunnels={tunnels}
        view={bookmarksView}
      />
      <McpApprovalDialog
        approval={mcpApprovals[0]}
        onDecision={(approved) => void resolveMcpApproval(approved)}
      />
      <div
        aria-hidden={authGate !== 'unlocked'}
        className="flex h-full min-w-0 flex-col bg-background font-sans text-foreground"
        inert={authGate !== 'unlocked'}
      >
        {authState?.mode === 'vault' && authGate === 'unlocked' && <VaultProtectionNotice />}
        <SidebarLayout
          header={
            <WorkspaceTitlebar
              unlocked={authGate === 'unlocked'}
              dismissedVersion={dismissedUpdateVersion}
              updateResult={updateResult}
              updateBusy={updateBusy}
              updateDownloadProgress={updateDownloadProgress}
              handleDismissUpdate={handleDismissUpdate}
              handleInstallUpdate={handleInstallUpdate}
              handleViewUpdateChanges={handleViewUpdateChanges}
              updateStatus={updateStatus}
            />
          }
          navigation={
            <SidebarNavigation
              activePage={activePage}
              onNavigate={setActivePage}
              onOpenSettings={() => setSettingsOpen(true)}
              sessionCount={sessions.length}
              settingsOpen={settingsOpen}
            />
          }
          initialPinned={initialSettings.sidebarPinned !== false}
          initialWidth={sidebarWidth}
          keepOpen={sidebarImportMenuOpen}
          onOverlayOpenChange={setSidebarOverlayOpen}
          onPinnedChange={async (pinned) => {
            if (!window.wormhole) throw new Error('Wormhole is unavailable.');
            await window.wormhole.setSidebarPinned(pinned);
          }}
          onWidthChange={(width) => sidebarWriter.schedule(width)}
          sidebar={
            <WorkspaceTreeSidebar
              openQuickConnect={openQuickConnect}
              updateTreeSearchText={updateTreeSearchText}
              searchText={searchText}
              toggleAllFolders={toggleAllFolders}
              setSidebarImportMenuOpen={setSidebarImportMenuOpen}
              setMremoteImportOpen={setMremoteImportOpen}
              openNewFolder={openNewFolder}
              openNewConnection={openNewConnection}
              visibleTree={visibleTree}
              treeMoveError={treeMoveError}
              authGate={authGate}
              renderTree={renderTree}
            />
          }
        >
          <SidebarInset className="h-full min-h-0 min-w-0 bg-transparent">
            <div className="order-last shrink-0" data-sftp-recovery-notice="">
              <SftpRecoveryNotice vault={authState?.mode === 'vault'} />
            </div>
            {activePage === 'sessions' ? (
              <SshCertificateEditorContext value={editSshCertificate}>
                <BrowserActionsContext
                  value={{
                    bookmarks: browserBookmarksFor,
                    openBookmarks: (sessionId, trigger) => {
                      bookmarkSession.current = sessionId;
                      bookmarkTrigger.current = trigger;
                      setBookmarksView({ kind: 'list' });
                    },
                    addBookmark: addBrowserBookmark,
                  }}
                >
                  <SessionsPage
                    vault={authState?.mode === 'vault'}
                    autoCopyOnSelect={autoCopyOnSelect}
                    bitwardenUnlockPending={bitwardenUnlockPrompt !== null}
                    captureWebPreview={pendingSessionClose === null}
                    onBitwardenUnlockRequired={(sessionId, reason, retry) =>
                      requestRuntimeBitwardenUnlock(`vnc:${sessionId}`, reason, retry)
                    }
                    onCloseSession={closeSession}
                    onConnectRdp={retryRdpSession}
                    onDisconnectSession={disconnectRemoteDesktopSession}
                    onDisconnectAiAgent={disconnectSessionAiAgent}
                    onDuplicateSession={duplicateSession}
                    onCloseSftpBrowser={closeSftpBrowser}
                    onOpenFileTransfer={openFileTransfer}
                    onOpenQuickConnect={openQuickConnect}
                    onOpenSystemRdp={openRdpInSystemClient}
                    onReconnectSession={reconnectSession}
                    onRetryRdp={retryRdpSession}
                    onSelectSession={setSelectedSessionId}
                    onSerialInput={sendSerialInput}
                    onSftpLocalNavigate={requestLocalSftpDirectory}
                    onSftpOperation={operateSftp}
                    onSftpTransfer={startSftpTransfer}
                    onSftpConflict={decideSftpConflict}
                    onSftpTransferCancel={cancelSftpTransfer}
                    onSftpTransferErrorClear={clearSftpTransferError}
                    onSftpTransferRemove={removeSftpTransfer}
                    onSftpNavigate={requestSftpDirectory}
                    onSftpRefresh={refreshSftpBrowser}
                    onSshInput={sendSshInput}
                    onTrustSshHostKey={trustSshHostKey}
                    onVncStatusChange={(sessionId, status, manualPassword) =>
                      setSessions((current) =>
                        current.map((session) =>
                          session.id === sessionId
                            ? {
                                ...session,
                                status,
                                vncManualPassword: manualPassword ?? session.vncManualPassword,
                              }
                            : session,
                        ),
                      )
                    }
                    isAuthorized={authGate === 'unlocked'}
                    isWebSurfaceVisible={
                      mcpApprovals.length === 0 &&
                      !contextMenuOverlayOpen &&
                      ![
                        sidebarOverlayOpen,
                        newConnectionOpen,
                        folderDetailsOpen,
                        newFolderOpen,
                        authPrompt,
                        rdpCredentialPrompt,
                        sshCredentialPrompt,
                        sshKeyPassphrasePrompt,
                        sshKeyEditor,
                        pendingSessionClose,
                        pendingWindowClose,
                      ].some(Boolean)
                    }
                    selectedSession={selectedSession}
                    sessions={sessions}
                  />
                </BrowserActionsContext>
              </SshCertificateEditorContext>
            ) : (
              <WorkspaceUtilityPages
                activePage={activePage}
                credentials={credentials}
                authGate={authGate}
                createCredential={createCredential}
                deleteSavedCredential={deleteSavedCredential}
                updateCredential={updateCredential}
                onVaultSave={authState?.mode === 'vault' ? saveVaultCredential : undefined}
                onVaultEditTunnel={
                  authState?.mode === 'vault'
                    ? async (selection) => {
                        if (!window.wormhole) throw Error('The vault is unavailable.');
                        const saved = await window.wormhole.editVaultTunnel(selection);
                        if (saved) {
                          try {
                            await refreshWorkspace();
                          } catch {
                            throw Error(
                              'The tunnel was saved. Refresh the workspace to load its current revision.',
                            );
                          }
                        }
                      }
                    : undefined
                }
                onVaultDeleteTunnel={
                  authState?.mode === 'vault'
                    ? async (selection) => {
                        if (!window.wormhole) throw Error('The vault is unavailable.');
                        await window.wormhole.deleteVaultTunnel(selection);
                        try {
                          await refreshWorkspace();
                        } catch {
                          throw Error(
                            'The tunnel was deleted. Refresh the workspace to load its current revision.',
                          );
                        }
                      }
                    : undefined
                }
                tree={tree}
                credentialOptions={credentialOptions}
                setTunnels={setTunnels}
                tunnels={tunnels}
                currentPage={currentPage}
                sessions={sessions}
              />
            )}
          </SidebarInset>
        </SidebarLayout>

        {mremoteImportOpen ? (
          <Suspense fallback={null}>
            <MRemoteImportDialog
              onImported={refreshWorkspace}
              onOpenChange={setMremoteImportOpen}
              open
            />
          </Suspense>
        ) : null}

        <Dialog
          onOpenChange={(open) => {
            if (!open && (visibleAuthPrompt !== null || mcpApprovals.length > 0)) return;
            setSettingsOpen(open);
          }}
          open={settingsOpen}
        >
          <DialogContent
            aria-hidden={authGate !== 'unlocked'}
            className={cn(
              'flex h-[min(680px,calc(100dvh-2.5rem))] w-[min(920px,calc(100vw-2.5rem))] max-w-none flex-col gap-0 overflow-hidden border border-border/80 bg-popover p-0 text-popover-foreground shadow-2xl ring-1 ring-foreground/10 transition-none sm:max-w-none',
              authGate !== 'unlocked' && 'invisible',
            )}
            data-locked={authGate !== 'unlocked'}
            data-settings-dialog=""
            inert={authGate !== 'unlocked'}
            onEscapeKeyDown={(event) => {
              if (visibleAuthPrompt !== null || mcpApprovals.length > 0) event.preventDefault();
            }}
            onFocusOutside={(event) => {
              if (visibleAuthPrompt !== null || mcpApprovals.length > 0) event.preventDefault();
            }}
            onInteractOutside={(event) => {
              if (
                visibleAuthPrompt !== null ||
                mcpApprovals.length > 0 ||
                (event.target instanceof Element &&
                  (!event.target.isConnected || event.target.closest('dialog') !== null))
              ) {
                event.preventDefault();
              }
            }}
            onPointerDownOutside={(event) => {
              if (
                visibleAuthPrompt !== null ||
                mcpApprovals.length > 0 ||
                (event.target instanceof Element &&
                  (!event.target.isConnected || event.target.closest('dialog') !== null))
              ) {
                event.preventDefault();
              }
            }}
            overlayClassName={cn(
              'bg-black/55 backdrop-blur-[2px] transition-none',
              authGate !== 'unlocked' && 'invisible',
            )}
            showCloseButton={false}
          >
            <SettingsPage
              sshTheme={sshTheme}
              autoCopyOnSelect={autoCopyOnSelect}
              backupEncryptionRequired={backupExportRequiresEncryption(credentials)}
              confirmOnTabClose={confirmOnTabClose}
              confirmOnWindowClose={confirmOnWindowClose}
              confirmOnWindowCloseBusy={confirmOnWindowCloseBusy}
              authGate={authGate}
              authState={authState}
              onAuthStateChange={setAuthState}
              onAutoCopyOnSelectChange={handleAutoCopyOnSelectChange}
              onConfirmOnTabCloseChange={handleConfirmOnTabCloseChange}
              onConfirmOnWindowCloseChange={handleConfirmOnWindowCloseChange}
              onBackupImported={() => refreshWorkspace(true)}
              onRequestAuthentication={requestAuthentication}
              onThemeChange={handleThemeChange}
              onCheckForUpdates={() => void handleCheckForUpdates()}
              onDismissUpdate={handleDismissUpdate}
              onInstallUpdate={() => void handleInstallUpdate()}
              onSetAutoCheckForUpdates={handleSetAutoCheckForUpdates}
              settingsUpdatesRequest={settingsUpdatesRequest}
              onWorkspaceCredentialsChanged={refreshWorkspaceCredentials}
              theme={theme}
              update={{
                autoCheckForUpdates,
                busy: updateBusy,
                currentVersion: updateCurrentVersion,
                downloadProgress: updateDownloadProgress,
                lastUpdateCheck,
                result: updateResult,
                dismissedUpdateVersion,
                status: updateStatus,
              }}
            />
          </DialogContent>
        </Dialog>

        <CloseWorkspaceDialog
          cancelWindowClose={cancelWindowClose}
          pendingWindowClose={pendingWindowClose}
          authDialog={authDialog}
          windowCloseBusy={windowCloseBusy}
          confirmWindowClose={confirmWindowClose}
        />

        <Dialog
          onOpenChange={(open) => {
            if (!open) {
              clearSecretInput(sshKeyPassphraseInput.current);
              setSshKeyPassphrasePrompt(null);
            }
          }}
          open={sshKeyPassphrasePrompt !== null}
        >
          <DialogContent className="border-border/70 bg-card text-card-foreground sm:max-w-md">
            <DialogHeader>
              <DialogTitle>SSH key passphrase</DialogTitle>
              <DialogDescription>
                This private key is encrypted. Enter its passphrase for this connection attempt.
              </DialogDescription>
            </DialogHeader>
            <form className="grid gap-4" onSubmit={submitSshKeyPassphrase}>
              <div className="grid gap-2">
                <Label htmlFor="ssh-key-passphrase">Passphrase</Label>
                <PasswordInput
                  autoFocus
                  autoComplete="off"
                  id="ssh-key-passphrase"
                  name="ssh-key-passphrase"
                  ref={sshKeyPassphraseInput}
                  required
                />
              </div>
              <DialogFooter>
                <Button
                  onClick={() => {
                    clearSecretInput(sshKeyPassphraseInput.current);
                    setSshKeyPassphrasePrompt(null);
                  }}
                  type="button"
                  variant="ghost"
                >
                  Cancel
                </Button>
                <Button type="submit">Connect</Button>
              </DialogFooter>
            </form>
          </DialogContent>
        </Dialog>

        <CloseConnectionDialog
          sessionCloseBusy={sessionCloseBusy}
          setPendingSessionClose={setPendingSessionClose}
          pendingSessionClose={pendingSessionClose}
          confirmSessionClose={confirmSessionClose}
        />

        <Dialog
          onOpenChange={(open) => {
            setNewConnectionOpen(open);
            if (!open) {
              connectionEditorGeneration.current += 1;
              clearSecretInput(nativeConnectionPassword.current);
              if (nativeConnectionNotes.current) nativeConnectionNotes.current.value = '';
              setRemoveNativeNotes(false);
              setNewConnectionForm((form) => ({ ...form, inlinePassword: '' }));
              setEditingConnectionId(null);
              setConnectionEditorMode('saved');
              setEditorError('');
            }
          }}
          open={newConnectionOpen}
        >
          <DialogContent
            className="flex h-[min(36rem,calc(100vh-2rem))] max-h-[calc(100vh-2rem)] flex-col overflow-hidden border-border/70 bg-card text-card-foreground sm:max-w-2xl"
            onInteractOutside={(event) => event.preventDefault()}
          >
            <ConnectionEditorHeader
              connectionEditorMode={connectionEditorMode}
              editingConnectionId={editingConnectionId}
            />
            <form
              className="flex min-h-0 flex-1 flex-col gap-4"
              onSubmit={connectionEditorMode === 'quick' ? submitQuickConnect : submitNewConnection}
            >
              <Tabs
                className="flex min-h-0 flex-1 flex-col gap-0 overflow-hidden"
                defaultValue="general"
                key={
                  nativeSavedConnection
                    ? 'native'
                    : connectionTypeForProtocol(newConnectionForm.protocol)
                }
                value={nativeSavedConnection ? nativeConnectionTab : undefined}
                onValueChange={nativeSavedConnection ? setNativeConnectionTab : undefined}
              >
                <ConnectionTabNavigation newConnectionForm={newConnectionForm} />

                <GeneralConnectionTab
                  connectionCredentials={connectionCredentials}
                  connectionEditorMode={connectionEditorMode}
                  setNewConnectionForm={setNewConnectionForm}
                  newConnectionForm={newConnectionForm}
                  connectionNotesReady={connectionNotesReady}
                  setConnectionAuthenticationOverride={setConnectionAuthenticationOverride}
                  folderSelectionOptions={folderSelectionOptions}
                  setEditorError={setEditorError}
                  editingConnectionHasInlineCredential={editingConnectionHasInlineCredential}
                  setSshKeyEditor={setSshKeyEditor}
                  tunnels={tunnels}
                  nativeSavedConnection={nativeSavedConnection}
                  nativeQuickCredentialConnection={nativeQuickCredentialConnection}
                  editingConnectionId={editingConnectionId}
                  migrationEditorGeneration={migrationEditorGeneration}
                  editingConnectionVersion={editingConnectionVersion}
                  editorBusy={editorBusy}
                  setEditorBusy={setEditorBusy}
                  connectionSavePending={connectionSavePending}
                  connectionEditorGeneration={connectionEditorGeneration}
                  refreshWorkspace={refreshWorkspace}
                  setTreeMoveError={setTreeMoveError}
                  nativeConnectionNotes={nativeConnectionNotes}
                  removeNativeNotes={removeNativeNotes}
                  setRemoveNativeNotes={setRemoveNativeNotes}
                  nativeConnectionPassword={nativeConnectionPassword}
                />

                <ConnectionProtocolTabs
                  newConnectionForm={newConnectionForm}
                  setNewConnectionForm={setNewConnectionForm}
                  credentialOptions={credentialOptions}
                  rdpExternalClientRequired={rdpExternalClientRequired}
                  nativeQuickCredentialConnection={nativeQuickCredentialConnection}
                />
              </Tabs>
              {editorError ? <p className="text-[11px] text-destructive">{editorError}</p> : null}
              <ConnectionEditorActions
                editorBusy={editorBusy}
                setNewConnectionForm={setNewConnectionForm}
                setNewConnectionOpen={setNewConnectionOpen}
                setEditingConnectionId={setEditingConnectionId}
                setConnectionEditorMode={setConnectionEditorMode}
                connectionNotesReady={connectionNotesReady}
                connectionEditorCredentialSelectionComplete={
                  connectionEditorCredentialSelectionComplete
                }
                connectionEditorMode={connectionEditorMode}
                editingConnectionId={editingConnectionId}
              />
            </form>
          </DialogContent>
        </Dialog>

        <FolderDetailsDialog
          onCancel={() => setFolderDetailsOpen(false)}
          onOpenChange={(open) => {
            setFolderDetailsOpen(open);
            if (!open) {
              editingFolderGeneration.current += 1;
              editingFolderId.current = null;
              setEditorError('');
            }
          }}
          folderDetailsOpen={folderDetailsOpen}
          submitFolderDetails={submitFolderDetails}
          setFolderDetailsForm={setFolderDetailsForm}
          folderDetailsForm={folderDetailsForm}
          folderCredentialSelectionOptions={folderCredentialSelectionOptions}
          tunnels={tunnels}
          editorError={editorError}
          editorBusy={editorBusy}
        />

        <SshSessionCredentialsDialog
          sshCredentialPromptBusy={sshCredentialPromptBusy}
          setSshCredentialPrompt={setSshCredentialPrompt}
          setSshCredentialForm={setSshCredentialForm}
          setSshCredentialSelection={setSshCredentialSelection}
          setSshCredentialSave={setSshCredentialSave}
          sshCredentialPrompt={sshCredentialPrompt}
          fileCredentialProtocol={fileCredentialProtocol}
          submitSshCredentials={submitSshCredentials}
          runtimeCredentialSelectionOptions={runtimeCredentialSelectionOptions}
          sshCredentialSelection={sshCredentialSelection}
          sshCredentialForm={sshCredentialForm}
          sshCredentialSave={sshCredentialSave}
        />

        <RdpSessionCredentialsDialog
          rdpCredentialPromptBusy={rdpCredentialPromptBusy}
          setRdpCredentialPrompt={setRdpCredentialPrompt}
          setRdpCredentialForm={setRdpCredentialForm}
          setRdpCredentialSelection={setRdpCredentialSelection}
          setRdpCredentialSave={setRdpCredentialSave}
          rdpCredentialPrompt={rdpCredentialPrompt}
          submitRdpCredentials={submitRdpCredentials}
          runtimeCredentialSelectionOptions={runtimeCredentialSelectionOptions}
          rdpCredentialSelection={rdpCredentialSelection}
          rdpCredentialForm={rdpCredentialForm}
          rdpCredentialSave={rdpCredentialSave}
          sessions={sessions}
        />

        <NewFolderDialog
          onCancel={() => setNewFolderOpen(false)}
          onOpenChange={(open) => {
            setNewFolderOpen(open);
            if (!open) {
              newFolderGeneration.current += 1;
              newFolderParentId.current = null;
            }
          }}
          newFolderOpen={newFolderOpen}
          submitNewFolder={submitNewFolder}
          setNewFolderForm={setNewFolderForm}
          newFolderForm={newFolderForm}
          folderCredentialSelectionOptions={folderCredentialSelectionOptions}
          tunnels={tunnels}
          editorError={editorError}
          editorBusy={editorBusy}
        />
      </div>
    </TooltipProvider>
  );
}

function WorkspaceTitlebar({
  unlocked,
  dismissedVersion,
  updateResult,
  updateBusy,
  updateDownloadProgress,
  handleDismissUpdate,
  handleInstallUpdate,
  handleViewUpdateChanges,
  updateStatus,
}: {
  unlocked: boolean;
  dismissedVersion: string | null;
  updateResult: WormholeUpdateCheckResult | null;
  updateBusy: boolean;
  updateDownloadProgress: number | null;
  handleDismissUpdate: () => void;
  handleInstallUpdate: () => Promise<void>;
  handleViewUpdateChanges: () => void;
  updateStatus: string;
}) {
  return (
    <>
      <AppTitlebar platform={window.wormhole?.platform} />
      {unlocked && updateResult && shouldOfferUpdate(updateResult, dismissedVersion) ? (
        <UpdateNotification
          busy={updateBusy}
          downloadProgress={updateDownloadProgress}
          onDismiss={handleDismissUpdate}
          onUpdate={() => void handleInstallUpdate()}
          onViewChanges={handleViewUpdateChanges}
          status={updateStatus}
          version={updateResult.latestVersion}
        />
      ) : null}
    </>
  );
}

function CloseConnectionDialog({
  sessionCloseBusy,
  setPendingSessionClose,
  pendingSessionClose,
  confirmSessionClose,
}: {
  sessionCloseBusy: boolean;
  setPendingSessionClose: Dispatch<
    SetStateAction<{ id: string; preferredNextSessionId?: string } | null>
  >;
  pendingSessionClose: { id: string; preferredNextSessionId?: string } | null;
  confirmSessionClose: () => Promise<void>;
}) {
  return (
    <Dialog
      onOpenChange={(open) => {
        if (!open && !sessionCloseBusy) setPendingSessionClose(null);
      }}
      open={pendingSessionClose !== null}
    >
      <DialogContent
        aria-describedby="active-connection-close-description"
        className="border-border/70 bg-card text-card-foreground sm:max-w-md"
        role="alertdialog"
        showCloseButton={false}
      >
        <DialogHeader className="gap-3">
          <div className="flex size-9 items-center justify-center rounded-lg bg-destructive/10 text-destructive">
            <AlertCircle className="size-5" />
          </div>
          <div className="grid gap-2">
            <DialogTitle>Disconnect active connection?</DialogTitle>
            <DialogDescription id="active-connection-close-description">
              {connectedTabCloseMessage(1)}
            </DialogDescription>
          </div>
        </DialogHeader>
        <DialogFooter>
          <Button
            disabled={sessionCloseBusy}
            onClick={() => setPendingSessionClose(null)}
            type="button"
            variant="outline"
          >
            Cancel
          </Button>
          <Button
            disabled={sessionCloseBusy}
            onClick={() => void confirmSessionClose()}
            type="button"
            variant="destructive"
          >
            {sessionCloseBusy ? <LoaderCircle className="animate-spin" /> : null}
            {sessionCloseBusy ? 'Disconnecting…' : 'Close and disconnect'}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function NewFolderDialog({
  onOpenChange,
  onCancel,
  newFolderOpen,
  submitNewFolder,
  setNewFolderForm,
  newFolderForm,
  folderCredentialSelectionOptions,
  tunnels,
  editorError,
  editorBusy,
}: {
  onOpenChange: (open: boolean) => void;
  onCancel: () => void;
  newFolderOpen: boolean;
  submitNewFolder: (event: FormEvent<HTMLFormElement>) => Promise<void>;
  setNewFolderForm: Dispatch<SetStateAction<FolderForm>>;
  newFolderForm: FolderForm;
  folderCredentialSelectionOptions: SearchableComboboxOption[];
  tunnels: WormholeWorkspaceTunnel[];
  editorError: string;
  editorBusy: boolean;
}) {
  return (
    <Dialog onOpenChange={onOpenChange} open={newFolderOpen}>
      <DialogContent className="border-border/70 bg-card text-card-foreground sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>New folder</DialogTitle>
          <DialogDescription>Create a folder for organizing connections.</DialogDescription>
        </DialogHeader>
        <form className="grid gap-4" onSubmit={submitNewFolder}>
          <div className="grid gap-2">
            <Label htmlFor="folder-name">Folder name</Label>
            <Input
              autoFocus
              id="folder-name"
              onChange={(event) =>
                setNewFolderForm((form) => ({
                  ...form,
                  name: event.target.value,
                }))
              }
              placeholder="e.g. Staging"
              required
              value={newFolderForm.name}
            />
          </div>
          <div className="grid max-w-[280px] gap-2">
            <Label htmlFor="new-folder-credential">Credential</Label>
            <SearchableCombobox
              id="new-folder-credential"
              emptyMessage="No credentials found."
              onValueChange={(credential) => setNewFolderForm((form) => ({ ...form, credential }))}
              options={folderCredentialSelectionOptions}
              placeholder="Select a credential"
              searchPlaceholder="Search credentials…"
              value={newFolderForm.credential}
            />
          </div>
          <AutoSudoField
            id="new-folder-auto-sudo"
            mode={newFolderForm.sshAutoSudo}
            onChange={(sshAutoSudo) => setNewFolderForm((form) => ({ ...form, sshAutoSudo }))}
            scope="folder"
          />
          <TunnelRouteField
            id="new-folder-tunnel-route"
            mode={newFolderForm.tunnel}
            onChange={(tunnel) => setNewFolderForm((form) => ({ ...form, tunnel }))}
            scope="folder"
            tunnels={tunnels}
          />
          {editorError ? <p className="text-[11px] text-destructive">{editorError}</p> : null}
          <DialogFooter>
            <Button disabled={editorBusy} onClick={onCancel} type="button" variant="ghost">
              Cancel
            </Button>
            <Button disabled={editorBusy} type="submit">
              <FolderPlus data-icon="inline-start" />
              {editorBusy ? 'Creating…' : 'Create folder'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function FolderDetailsDialog({
  onOpenChange,
  onCancel,
  folderDetailsOpen,
  submitFolderDetails,
  setFolderDetailsForm,
  folderDetailsForm,
  folderCredentialSelectionOptions,
  tunnels,
  editorError,
  editorBusy,
}: {
  onOpenChange: (open: boolean) => void;
  onCancel: () => void;
  folderDetailsOpen: boolean;
  submitFolderDetails: (event: FormEvent<HTMLFormElement>) => Promise<void>;
  setFolderDetailsForm: Dispatch<SetStateAction<FolderForm>>;
  folderDetailsForm: FolderForm;
  folderCredentialSelectionOptions: SearchableComboboxOption[];
  tunnels: WormholeWorkspaceTunnel[];
  editorError: string;
  editorBusy: boolean;
}) {
  return (
    <Dialog onOpenChange={onOpenChange} open={folderDetailsOpen}>
      <DialogContent className="border-border/70 bg-card text-card-foreground sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>Folder details</DialogTitle>
          <DialogDescription>
            Set defaults inherited by connections inside this folder.
          </DialogDescription>
        </DialogHeader>
        <form className="grid gap-4" onSubmit={submitFolderDetails}>
          <div className="grid gap-2">
            <Label htmlFor="folder-details-name">Folder name</Label>
            <Input
              autoFocus
              id="folder-details-name"
              onChange={(event) =>
                setFolderDetailsForm((form) => ({
                  ...form,
                  name: event.target.value,
                }))
              }
              required
              value={folderDetailsForm.name}
            />
          </div>
          <div className="grid max-w-[280px] gap-2">
            <Label htmlFor="folder-credential">Credential</Label>
            <SearchableCombobox
              id="folder-credential"
              emptyMessage="No credentials found."
              onValueChange={(credential) =>
                setFolderDetailsForm((form) => ({ ...form, credential }))
              }
              options={folderCredentialSelectionOptions}
              placeholder="Select a credential"
              searchPlaceholder="Search credentials…"
              value={folderDetailsForm.credential}
            />
          </div>
          <AutoSudoField
            id="folder-auto-sudo"
            mode={folderDetailsForm.sshAutoSudo}
            onChange={(sshAutoSudo) => setFolderDetailsForm((form) => ({ ...form, sshAutoSudo }))}
            scope="folder"
          />
          <TunnelRouteField
            id="folder-tunnel-route"
            mode={folderDetailsForm.tunnel}
            onChange={(tunnel) => setFolderDetailsForm((form) => ({ ...form, tunnel }))}
            scope="folder"
            tunnels={tunnels}
          />
          {editorError ? <p className="text-[11px] text-destructive">{editorError}</p> : null}
          <DialogFooter>
            <Button disabled={editorBusy} onClick={onCancel} type="button" variant="ghost">
              Cancel
            </Button>
            <Button disabled={editorBusy} type="submit">
              <Check data-icon="inline-start" />
              {editorBusy ? 'Saving…' : 'Save changes'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function ConnectionEditorHeader({
  connectionEditorMode,
  editingConnectionId,
}: {
  connectionEditorMode: 'saved' | 'quick';
  editingConnectionId: string | null;
}) {
  return (
    <DialogHeader>
      <DialogTitle>
        {connectionEditorMode === 'quick'
          ? 'Quick Connect'
          : editingConnectionId
            ? 'Edit connection'
            : 'New connection'}
      </DialogTitle>
      <DialogDescription>
        {connectionEditorMode === 'quick'
          ? 'Start a temporary session without adding it to your connection tree.'
          : editingConnectionId
            ? 'Update the connection settings used by this tree item.'
            : 'Save a connection to the tree for reuse later.'}
      </DialogDescription>
    </DialogHeader>
  );
}

function WorkspaceAccessPrompts({
  updateCurrentVersion,
  authGate,
  visibleAuthPrompt,
  pendingWindowClose,
  mcpApprovals,
  sshKeyEditor,
  credentials,
  createCredential,
  updateCredential,
  deleteSavedCredential,
  onVaultSave,
  setSshKeyEditor,
  bitwardenUnlockPrompt,
  resumeBitwardenActions,
  dismissRuntimeBitwardenUnlock,
  authState,
  setAuthDialog,
  handleAuthPromptResult,
}: {
  updateCurrentVersion: string;
  authGate: 'locked' | 'unlocked';
  visibleAuthPrompt: AuthPromptRequest | null;
  pendingWindowClose: {
    activeSessionCount: number;
    action: 'window' | 'quit';
    resolve: (confirmed: boolean) => void;
  } | null;
  mcpApprovals: WormholeMcpApproval[];
  sshKeyEditor: SshKeyEditorRequest | null;
  credentials: CredentialRecord[];
  createCredential: (draft: CredentialWriteRequest) => Promise<void>;
  updateCredential: (id: string, draft: CredentialWriteRequest) => Promise<void>;
  deleteSavedCredential: (id: string) => Promise<void>;
  onVaultSave?: (request: VaultCredentialRequest) => Promise<boolean>;
  setSshKeyEditor: Dispatch<SetStateAction<SshKeyEditorRequest | null>>;
  bitwardenUnlockPrompt: { reason: string } | null;
  resumeBitwardenActions: () => Promise<void>;
  dismissRuntimeBitwardenUnlock: () => void;
  authState: WormholeAuthState | null;
  setAuthDialog: Dispatch<SetStateAction<HTMLDialogElement | null>>;
  handleAuthPromptResult: (succeeded: boolean) => void;
}) {
  return (
    <>
      <VisualChangelog
        currentVersion={updateCurrentVersion}
        enabled={
          authGate === 'unlocked' &&
          !visibleAuthPrompt &&
          !pendingWindowClose &&
          !mcpApprovals.length
        }
      />
      {sshKeyEditor && authGate === 'unlocked' ? (
        <CredentialsPage
          onVaultSave={onVaultSave}
          editorOnly
          initialEditor={sshKeyEditor}
          initialCredentials={credentials}
          isAuthorized={authGate === 'unlocked'}
          onCreate={createCredential}
          onUpdate={updateCredential}
          onDelete={deleteSavedCredential}
          onEditorClose={() =>
            setSshKeyEditor((current) => (current === sshKeyEditor ? null : current))
          }
        />
      ) : null}
      {authGate === 'unlocked' && bitwardenUnlockPrompt ? (
        <BitwardenAccessPrompt
          onAuthenticated={resumeBitwardenActions}
          onClose={dismissRuntimeBitwardenUnlock}
        />
      ) : null}
      {visibleAuthPrompt && authState ? (
        <AuthPrompt
          onDialogElementChange={setAuthDialog}
          onResult={handleAuthPromptResult}
          request={visibleAuthPrompt}
          state={authState}
        />
      ) : null}
    </>
  );
}

function ConnectionTabNavigation({ newConnectionForm }: { newConnectionForm: ConnectionForm }) {
  return (
    <TabsList className="w-full shrink-0 justify-start gap-1 overflow-x-auto overflow-y-hidden rounded-none border-b border-border bg-transparent px-px py-0.5 group-data-horizontal/tabs:h-9">
      <TabsTrigger className="flex-none px-3 text-xs" value="general">
        General
      </TabsTrigger>
      {newConnectionForm.protocol === 'serial' ? (
        <TabsTrigger className="flex-none px-3 text-xs" value="serial">
          Serial
        </TabsTrigger>
      ) : null}
      {newConnectionForm.protocol === 'rdp' ? (
        <>
          <TabsTrigger className="flex-none px-3 text-xs" value="display">
            Display
          </TabsTrigger>
          <TabsTrigger className="flex-none px-3 text-xs" value="resources">
            Local Resources
          </TabsTrigger>
          <TabsTrigger className="flex-none px-3 text-xs" value="experience">
            Experience
          </TabsTrigger>
          <TabsTrigger className="flex-none px-3 text-xs" value="advanced">
            Advanced
          </TabsTrigger>
        </>
      ) : null}
    </TabsList>
  );
}

function ConnectionProtocolTabs({
  newConnectionForm,
  setNewConnectionForm,
  credentialOptions,
  rdpExternalClientRequired,
  nativeQuickCredentialConnection,
}: {
  newConnectionForm: ConnectionForm;
  setNewConnectionForm: Dispatch<SetStateAction<ConnectionForm>>;
  credentialOptions: CredentialOptionGroups;
  rdpExternalClientRequired: boolean;
  nativeQuickCredentialConnection?: boolean;
}) {
  return (
    <>
      {newConnectionForm.protocol === 'serial' ? (
        <TabsContent className="min-h-0 flex-1 overflow-y-auto px-1 py-4" value="serial">
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="grid gap-2">
              <Label htmlFor="serial-baud">Speed (baud)</Label>
              <Input
                id="serial-baud"
                inputMode="numeric"
                onChange={(event) =>
                  setNewConnectionForm((form) => ({
                    ...form,
                    serial: {
                      ...form.serial,
                      baudRate: Number(event.target.value) || 0,
                    },
                  }))
                }
                value={String(newConnectionForm.serial.baudRate)}
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="serial-data-bits">Data bits</Label>
              <Select
                onValueChange={(value) =>
                  setNewConnectionForm((form) => ({
                    ...form,
                    serial: {
                      ...form.serial,
                      dataBits: Number(value),
                    },
                  }))
                }
                value={String(newConnectionForm.serial.dataBits)}
              >
                <SelectTrigger id="serial-data-bits">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="5">5</SelectItem>
                  <SelectItem value="6">6</SelectItem>
                  <SelectItem value="7">7</SelectItem>
                  <SelectItem value="8">8</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="grid gap-2">
              <Label htmlFor="serial-stop-bits">Stop bits</Label>
              <Select
                onValueChange={(value) =>
                  setNewConnectionForm((form) => ({
                    ...form,
                    serial: {
                      ...form.serial,
                      stopBits: Number(value),
                    },
                  }))
                }
                value={String(newConnectionForm.serial.stopBits)}
              >
                <SelectTrigger id="serial-stop-bits">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="1">1</SelectItem>
                  <SelectItem value="2">2</SelectItem>
                  <SelectItem value="3">1.5</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="grid gap-2">
              <Label htmlFor="serial-parity">Parity</Label>
              <Select
                onValueChange={(value) =>
                  setNewConnectionForm((form) => ({
                    ...form,
                    serial: { ...form.serial, parity: Number(value) },
                  }))
                }
                value={String(newConnectionForm.serial.parity)}
              >
                <SelectTrigger id="serial-parity">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="0">None</SelectItem>
                  <SelectItem value="1">Odd</SelectItem>
                  <SelectItem value="2">Even</SelectItem>
                  <SelectItem value="3">Mark</SelectItem>
                  <SelectItem value="4">Space</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="grid gap-2 sm:col-span-2">
              <Label htmlFor="serial-flow">Flow control</Label>
              <Select
                onValueChange={(value) =>
                  setNewConnectionForm((form) => ({
                    ...form,
                    serial: {
                      ...form.serial,
                      flowControl: Number(value),
                    },
                  }))
                }
                value={String(newConnectionForm.serial.flowControl)}
              >
                <SelectTrigger id="serial-flow" className="sm:max-w-[240px]">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="0">None</SelectItem>
                  <SelectItem value="1">Software (XON/XOFF)</SelectItem>
                  <SelectItem value="2">Hardware (RTS/CTS)</SelectItem>
                  <SelectItem value="3">DSR/DTR</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
        </TabsContent>
      ) : null}
      {newConnectionForm.protocol === 'rdp' ? (
        <>
          <RdpDisplayTab
            setNewConnectionForm={setNewConnectionForm}
            newConnectionForm={newConnectionForm}
            nativeQuickCredentialConnection={nativeQuickCredentialConnection}
          />
          <RdpDevicesTab
            setNewConnectionForm={setNewConnectionForm}
            newConnectionForm={newConnectionForm}
          />
          <TabsContent className="min-h-0 flex-1 overflow-y-auto px-1 py-4" value="experience">
            <div className="grid gap-4">
              <div className="grid gap-2 sm:max-w-[320px]">
                <Label htmlFor="rdp-connection-speed">Connection speed</Label>
                <Select
                  onValueChange={(value) =>
                    setNewConnectionForm((form) => ({
                      ...form,
                      rdp: {
                        ...form.rdp,
                        connectionSpeed: Number(value),
                      },
                    }))
                  }
                  value={String(newConnectionForm.rdp.connectionSpeed)}
                >
                  <SelectTrigger id="rdp-connection-speed">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="1">Modem</SelectItem>
                    <SelectItem value="2">Low-speed broadband</SelectItem>
                    <SelectItem value="3">Satellite</SelectItem>
                    <SelectItem value="4">High-speed broadband</SelectItem>
                    <SelectItem value="5">WAN</SelectItem>
                    <SelectItem value="6">LAN</SelectItem>
                    <SelectItem value="7">Auto detect</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="grid gap-2 sm:grid-cols-2">
                {(
                  [
                    ['desktopBackground', 'Desktop background'],
                    ['fontSmoothing', 'Font smoothing'],
                    ['desktopComposition', 'Desktop composition'],
                    ['windowDrag', 'Show window contents while dragging'],
                    ['menuAnimation', 'Menu and window animation'],
                    ['visualStyles', 'Visual styles'],
                    ['bitmapCaching', 'Persistent bitmap caching'],
                  ] as const
                ).map(([key, label]) => (
                  <label className="flex items-center gap-2 text-xs" key={label}>
                    <Checkbox
                      checked={newConnectionForm.rdp[key]}
                      onCheckedChange={(checked) =>
                        setNewConnectionForm((form) => ({
                          ...form,
                          rdp: {
                            ...form.rdp,
                            [key]: checked === true,
                          },
                        }))
                      }
                    />
                    <span>{label}</span>
                  </label>
                ))}
              </div>
            </div>
          </TabsContent>
          <RdpAdvancedTab
            setNewConnectionForm={setNewConnectionForm}
            newConnectionForm={newConnectionForm}
            credentialOptions={credentialOptions}
            rdpExternalClientRequired={rdpExternalClientRequired}
          />
        </>
      ) : null}
    </>
  );
}

function ConnectionEditorActions({
  editorBusy,
  setNewConnectionForm,
  setNewConnectionOpen,
  setEditingConnectionId,
  setConnectionEditorMode,
  connectionNotesReady,
  connectionEditorCredentialSelectionComplete,
  connectionEditorMode,
  editingConnectionId,
}: {
  editorBusy: boolean;
  setNewConnectionForm: Dispatch<SetStateAction<ConnectionForm>>;
  setNewConnectionOpen: Dispatch<SetStateAction<boolean>>;
  setEditingConnectionId: Dispatch<SetStateAction<string | null>>;
  setConnectionEditorMode: Dispatch<SetStateAction<'saved' | 'quick'>>;
  connectionNotesReady: boolean;
  connectionEditorCredentialSelectionComplete: boolean;
  connectionEditorMode: 'saved' | 'quick';
  editingConnectionId: string | null;
}) {
  return (
    <DialogFooter>
      <Button
        disabled={editorBusy}
        onClick={() => {
          setNewConnectionForm((form) => ({
            ...form,
            inlinePassword: '',
          }));
          setNewConnectionOpen(false);
          setEditingConnectionId(null);
          setConnectionEditorMode('saved');
        }}
        type="button"
        variant="ghost"
      >
        Cancel
      </Button>
      <Button
        disabled={
          editorBusy || !connectionNotesReady || !connectionEditorCredentialSelectionComplete
        }
        type="submit"
      >
        {connectionEditorMode !== 'quick' &&
          (editingConnectionId ? (
            <Check data-icon="inline-start" />
          ) : (
            <Plus data-icon="inline-start" />
          ))}
        {connectionEditorMode === 'quick'
          ? 'Connect'
          : editorBusy
            ? 'Saving…'
            : editingConnectionId
              ? 'Save changes'
              : 'Save connection'}
      </Button>
    </DialogFooter>
  );
}

function TunnelRouteDialog({
  resolveTunnelRoute,
  routePrompts,
}: {
  resolveTunnelRoute: (choice: 'tunnel' | 'direct' | 'cancel') => Promise<void>;
  routePrompts: {
    sessionId: string;
    leaseId: string;
    promptId: string;
    connectionName?: string;
    tunnelName?: string;
  }[];
}) {
  return (
    <Dialog
      onOpenChange={(open) => {
        if (!open) void resolveTunnelRoute('cancel');
      }}
      open={routePrompts.length > 0}
    >
      <DialogContent className="border-border/70 bg-card text-card-foreground sm:max-w-md">
        <DialogHeader>
          <DialogTitle>VPN tunnel</DialogTitle>
          <DialogDescription>
            {routePrompts[0]?.tunnelName
              ? `“${routePrompts[0].connectionName || 'the target'}” is set to connect through
                    the VPN tunnel “${routePrompts[0].tunnelName}”. Start the tunnel and connect
                    through it, or connect directly to the target?`
              : `“${routePrompts[0]?.connectionName || 'the target'}” is set to connect through
                    the VPN tunnel. Start the tunnel and connect through it, or connect directly
                    to the target?`}
          </DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button onClick={() => void resolveTunnelRoute('cancel')} type="button" variant="ghost">
            Cancel
          </Button>
          <Button onClick={() => void resolveTunnelRoute('direct')} type="button" variant="outline">
            Connect directly
          </Button>
          <Button onClick={() => void resolveTunnelRoute('tunnel')} type="button">
            Use tunnel
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function TunnelInputDialog({
  resolveTunnelPrompt,
  tunnelPrompts,
  tunnelPromptValue,
  setTunnelPromptValue,
}: {
  resolveTunnelPrompt: (cancelled: boolean) => Promise<void>;
  tunnelPrompts: WormholeTunnelPrompt[];
  tunnelPromptValue: string;
  setTunnelPromptValue: Dispatch<SetStateAction<string>>;
}) {
  const TunnelPromptInput = tunnelPrompts[0]?.secret ? PasswordInput : Input;
  return (
    <Dialog
      onOpenChange={(open) => {
        if (!open) void resolveTunnelPrompt(true);
      }}
      open={tunnelPrompts.length > 0}
    >
      <DialogContent className="max-h-[88vh] overflow-y-auto border-border/70 bg-card text-card-foreground sm:max-w-xl">
        <form
          className="space-y-4"
          onSubmit={(event) => {
            event.preventDefault();
            if (tunnelPrompts[0]?.confirmation || tunnelPromptValue.trim()) {
              void resolveTunnelPrompt(false);
            }
          }}
        >
          <DialogHeader>
            <DialogTitle>{tunnelPrompts[0]?.title || 'VPN authentication'}</DialogTitle>
            <DialogDescription
              className={
                tunnelPrompts[0]?.confirmation ? 'whitespace-pre-wrap break-words' : undefined
              }
            >
              {tunnelPrompts[0]?.message || 'Enter the value requested by the VPN gateway.'}
            </DialogDescription>
          </DialogHeader>
          {!tunnelPrompts[0]?.confirmation ? (
            <TunnelPromptInput
              autoComplete="one-time-code"
              autoFocus
              key={tunnelPrompts[0]?.promptId}
              onChange={(event) => setTunnelPromptValue(event.target.value)}
              value={tunnelPromptValue}
            />
          ) : null}
          <DialogFooter>
            <Button onClick={() => void resolveTunnelPrompt(true)} type="button" variant="ghost">
              Cancel
            </Button>
            <Button
              disabled={!tunnelPrompts[0]?.confirmation && !tunnelPromptValue.trim()}
              type="submit"
            >
              {tunnelPrompts[0]?.acceptLabel || 'Continue'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function WorkspaceUtilityPages({
  activePage,
  credentials,
  authGate,
  createCredential,
  deleteSavedCredential,
  updateCredential,
  onVaultSave,
  onVaultEditTunnel,
  onVaultDeleteTunnel,
  tree,
  credentialOptions,
  setTunnels,
  tunnels,
  currentPage,
  sessions,
}: {
  activePage: 'credentials' | 'tunnels' | 'sessions';
  credentials: CredentialRecord[];
  authGate: 'locked' | 'unlocked';
  createCredential: (draft: CredentialWriteRequest) => Promise<void>;
  deleteSavedCredential: (id: string) => Promise<void>;
  updateCredential: (id: string, draft: CredentialWriteRequest) => Promise<void>;
  onVaultSave?: (request: VaultCredentialRequest) => Promise<boolean>;
  onVaultEditTunnel?: (
    selection: import('../electron/vault-tunnel').VaultTunnelSelection | null,
  ) => Promise<void>;
  onVaultDeleteTunnel?: (
    selection: import('../electron/vault-tunnel').VaultTunnelSelection,
  ) => Promise<void>;
  tree: TreeNode[];
  credentialOptions: CredentialOptionGroups;
  setTunnels: Dispatch<SetStateAction<WormholeWorkspaceTunnel[]>>;
  tunnels: WormholeWorkspaceTunnel[];
  currentPage: (typeof navItems)[number];
  sessions: Session[];
}) {
  return (
    <div className="workspace-canvas-frame workspace-page-canvas min-h-0 flex-1 overflow-hidden">
      {activePage === 'credentials' ? (
        <CredentialsPage
          onVaultSave={onVaultSave}
          initialCredentials={credentials}
          isAuthorized={authGate === 'unlocked'}
          onCreate={createCredential}
          onDelete={deleteSavedCredential}
          onUpdate={updateCredential}
        />
      ) : activePage === 'tunnels' ? (
        <TunnelsPage
          onVaultEdit={onVaultEditTunnel}
          onVaultDelete={onVaultDeleteTunnel}
          tree={tree}
          isAuthorized={authGate === 'unlocked'}
          credentials={credentialOptions.ssh.filter(
            (credential) =>
              credential.provider === 'Local' && credentialCanUseProtocol(credential.kind, 'ssh'),
          )}
          onTunnelsLoaded={setTunnels}
          onTunnelCreated={(tunnel) =>
            setTunnels((current) =>
              [...current.filter((item) => item.id !== tunnel.id), tunnel].sort((left, right) =>
                left.name.localeCompare(right.name),
              ),
            )
          }
          onTunnelDeleted={(id) =>
            setTunnels((current) => current.filter((tunnel) => tunnel.id !== id))
          }
          onTunnelUpdated={(tunnel) =>
            setTunnels((current) =>
              current
                .map((item) => (item.id === tunnel.id ? tunnel : item))
                .sort((left, right) => left.name.localeCompare(right.name)),
            )
          }
          tunnels={tunnels}
        />
      ) : (
        <UtilityPage item={currentPage} sessions={sessions} />
      )}
    </div>
  );
}

function DeleteWorkspaceNodeDialog({
  deleteNodeBusy,
  setPendingDeleteNodes,
  setDeleteNodeError,
  pendingDeleteNodes,
  pendingDeleteNode,
  deleteNodeDescendantCount,
  deleteNodeError,
  confirmDeleteNodes,
}: {
  deleteNodeBusy: boolean;
  setPendingDeleteNodes: Dispatch<SetStateAction<TreeNode[]>>;
  setDeleteNodeError: Dispatch<SetStateAction<string>>;
  pendingDeleteNodes: TreeNode[];
  pendingDeleteNode: TreeNode;
  deleteNodeDescendantCount: number;
  deleteNodeError: string;
  confirmDeleteNodes: () => Promise<void>;
}) {
  const multiple = pendingDeleteNodes.length > 1;
  const nested = deleteNodeDescendantCount === 1 ? 'item' : 'items';
  const subject = multiple
    ? `${pendingDeleteNodes.length} selected items`
    : `“${pendingDeleteNode?.name ?? 'this item'}”`;
  const withDescendants =
    deleteNodeDescendantCount > 0
      ? ` and ${multiple ? 'their' : 'its'} ${deleteNodeDescendantCount} nested ${nested}`
      : '';
  return (
    <Dialog
      onOpenChange={(open) => {
        if (!open && !deleteNodeBusy) {
          setPendingDeleteNodes([]);
          setDeleteNodeError('');
        }
      }}
      open={pendingDeleteNodes.length > 0}
    >
      <DialogContent className="border-border/70 bg-card text-card-foreground sm:max-w-md">
        <DialogHeader>
          <DialogTitle>
            {pendingDeleteNodes.length > 1
              ? `Delete ${pendingDeleteNodes.length} items`
              : `Delete ${pendingDeleteNode?.kind === 'folder' ? 'folder' : 'connection'}`}
          </DialogTitle>
          <DialogDescription>{`Delete ${subject}${withDescendants}? This cannot be undone.`}</DialogDescription>
        </DialogHeader>
        {deleteNodeError ? (
          <p className="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-3 text-xs text-destructive">
            {deleteNodeError}
          </p>
        ) : null}
        <DialogFooter>
          <Button
            disabled={deleteNodeBusy}
            onClick={() => {
              setPendingDeleteNodes([]);
              setDeleteNodeError('');
            }}
            type="button"
            variant="ghost"
          >
            Cancel
          </Button>
          <Button
            disabled={deleteNodeBusy}
            onClick={() => void confirmDeleteNodes()}
            type="button"
            variant="destructive"
          >
            {deleteNodeBusy ? 'Deleting…' : 'Delete'}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function ConnectionCredentialPicker({
  connectionRequiresSshKey,
  newConnectionForm,
  setNewConnectionForm,
  connectionEditorMode,
  connectionAuthentication,
  setConnectionAuthenticationOverride,
  connectionCredentialSelectionOptions,
  connectionEditorCredentialSelectionComplete,
  connectionAuthenticationSelectionError,
}: {
  connectionRequiresSshKey: boolean;
  newConnectionForm: ConnectionForm;
  setNewConnectionForm: Dispatch<SetStateAction<ConnectionForm>>;
  connectionEditorMode: 'saved' | 'quick';
  connectionAuthentication: SshAuthenticationType;
  setConnectionAuthenticationOverride: Dispatch<SetStateAction<SshAuthenticationType | null>>;
  connectionCredentialSelectionOptions: SearchableComboboxOption[];
  connectionEditorCredentialSelectionComplete: boolean;
  connectionAuthenticationSelectionError: string;
}) {
  return (
    <div className="grid gap-4">
      {!connectionRequiresSshKey ? (
        <label className="flex items-center gap-2 text-xs">
          <Checkbox
            checked={newConnectionForm.useSavedCredentials}
            onCheckedChange={(checked) => {
              const useSavedCredentials = checked === true;
              setNewConnectionForm((form) => ({
                ...form,
                useSavedCredentials,
                credential: connectionCredentialSelectionAfterSavedToggle(
                  useSavedCredentials,
                  connectionEditorMode,
                  form.credential,
                ),
              }));
            }}
          />
          <span>Use saved credentials</span>
        </label>
      ) : null}

      {newConnectionForm.useSavedCredentials ? (
        <div className="grid max-w-[280px] gap-2">
          <Label htmlFor="connection-credential">
            {connectionRequiresSshKey
              ? connectionAuthentication === 'certificate'
                ? 'Certificate'
                : 'SSH key'
              : 'Saved credentials'}
          </Label>
          <SearchableCombobox
            id="connection-credential"
            emptyMessage="No credentials found."
            onValueChange={(credential) => {
              setConnectionAuthenticationOverride(null);
              setNewConnectionForm((form) => ({
                ...form,
                credential,
              }));
            }}
            options={connectionCredentialSelectionOptions}
            placeholder="Select a credential"
            searchPlaceholder="Search credentials…"
            value={newConnectionForm.credential}
          />
          {!connectionEditorCredentialSelectionComplete ? (
            <p className="text-[11px] text-destructive" role="alert">
              {connectionAuthenticationSelectionError}
            </p>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

function ConnectionInlineCredentials({
  required,
  setNewConnectionForm,
  newConnectionForm,
  editingConnectionHasInlineCredential,
  nativeSavedConnection,
  editingConnectionId,
  nativeConnectionPassword,
}: {
  required: boolean;
  setNewConnectionForm: Dispatch<SetStateAction<ConnectionForm>>;
  newConnectionForm: ConnectionForm;
  editingConnectionHasInlineCredential: boolean;
  nativeSavedConnection?: boolean;
  editingConnectionId?: string | null;
  nativeConnectionPassword?: RefObject<HTMLInputElement | null>;
}) {
  return (
    <div className="grid gap-4 sm:grid-cols-2">
      <div className="grid gap-2">
        <div className="flex h-6 items-center">
          <Label htmlFor="connection-username">Username{required && ' (required)'}</Label>
        </div>
        <Input
          id="connection-username"
          onChange={(event) =>
            setNewConnectionForm((form) => ({
              ...form,
              username: event.target.value,
            }))
          }
          placeholder={required ? undefined : '(optional)'}
          required={required}
          value={newConnectionForm.username}
        />
      </div>
      <div className="grid gap-2">
        <div className="flex h-6 items-center justify-between gap-2">
          <Label htmlFor="connection-inline-password">Password{required && ' (required)'}</Label>
          {editingConnectionHasInlineCredential ? (
            <Button
              aria-pressed={newConnectionForm.removeInlinePassword}
              onClick={() => {
                if (nativeConnectionPassword) clearSecretInput(nativeConnectionPassword.current);
                setNewConnectionForm((form) => ({
                  ...form,
                  inlinePassword: '',
                  removeInlinePassword: !form.removeInlinePassword,
                }));
              }}
              size="xs"
              type="button"
              variant="destructive"
            >
              Clear password
            </Button>
          ) : null}
        </div>
        {nativeSavedConnection && nativeConnectionPassword ? (
          <PasswordInput
            key={`native-password-${editingConnectionId ?? 'new'}`}
            ref={nativeConnectionPassword}
            autoComplete="new-password"
            id="connection-inline-password"
            maxLength={4096}
            defaultValue=""
            disabled={newConnectionForm.removeInlinePassword}
            placeholder={
              newConnectionForm.removeInlinePassword
                ? 'Stored password will be removed'
                : required
                  ? undefined
                  : connectionInlinePasswordPlaceholder(editingConnectionHasInlineCredential)
            }
            required={required}
          />
        ) : (
          <PasswordInput
            autoComplete="new-password"
            disabled={newConnectionForm.removeInlinePassword}
            id="connection-inline-password"
            onChange={(event) =>
              setNewConnectionForm((form) => ({
                ...form,
                inlinePassword: event.target.value,
              }))
            }
            placeholder={
              newConnectionForm.removeInlinePassword
                ? 'Stored password will be removed'
                : required
                  ? undefined
                  : connectionInlinePasswordPlaceholder(editingConnectionHasInlineCredential)
            }
            required={required}
            value={newConnectionForm.inlinePassword}
          />
        )}
      </div>
    </div>
  );
}

function CloseWorkspaceDialog({
  cancelWindowClose,
  pendingWindowClose,
  authDialog,
  windowCloseBusy,
  confirmWindowClose,
}: {
  cancelWindowClose: () => void;
  pendingWindowClose: {
    activeSessionCount: number;
    action: 'window' | 'quit';
    resolve: (confirmed: boolean) => void;
  } | null;
  authDialog: HTMLDialogElement | null;
  windowCloseBusy: boolean;
  confirmWindowClose: () => void;
}) {
  return (
    <Dialog
      onOpenChange={(open) => {
        if (!open) cancelWindowClose();
      }}
      open={pendingWindowClose !== null}
    >
      <DialogContent
        aria-describedby="wormhole-close-description"
        className="overflow-hidden border-border/70 bg-card p-0 text-card-foreground sm:max-w-md"
        container={authDialog}
        onCloseAutoFocus={(event) => {
          if (pendingWindowClose || !authDialog?.open) return;
          event.preventDefault();
          authDialog.querySelector<HTMLInputElement>('#auth-secret')?.focus();
        }}
        onEscapeKeyDown={(event) => {
          if (windowCloseBusy) event.preventDefault();
        }}
        onInteractOutside={(event) => event.preventDefault()}
        role="alertdialog"
        showCloseButton={false}
      >
        <DialogHeader className="gap-4 p-5 pb-4">
          <div className="flex items-start gap-3">
            <div className="flex size-10 shrink-0 items-center justify-center rounded-xl bg-destructive/10 text-destructive ring-1 ring-destructive/15">
              <TriangleAlert className="size-5" />
            </div>
            <div className="grid min-w-0 flex-1 gap-2 pt-0.5">
              <div className="flex items-center justify-between gap-3">
                <DialogTitle>
                  {pendingWindowClose?.action === 'quit' ? 'Quit Wormhole?' : 'Close Wormhole?'}
                </DialogTitle>
                <Badge className="shrink-0 font-mono" variant="destructive">
                  {pendingWindowClose?.activeSessionCount} active
                </Badge>
              </div>
              <DialogDescription id="wormhole-close-description">
                {pendingWindowClose?.activeSessionCount === 1
                  ? '1 session is still active. Closing Wormhole will terminate it.'
                  : `${pendingWindowClose?.activeSessionCount ?? 0} sessions are still active. Closing Wormhole will terminate them.`}
              </DialogDescription>
            </div>
          </div>
        </DialogHeader>
        <div className="mx-5 rounded-lg border border-border/70 bg-muted/40 px-3 py-2.5 text-xs text-muted-foreground">
          Terminal processes and remote connections in these sessions will be disconnected.
        </div>
        <DialogFooter className="m-0">
          <Button
            disabled={windowCloseBusy}
            onClick={cancelWindowClose}
            type="button"
            variant="outline"
          >
            Cancel
          </Button>
          <Button
            disabled={windowCloseBusy}
            onClick={confirmWindowClose}
            type="button"
            variant="destructive"
          >
            {windowCloseBusy ? <LoaderCircle className="animate-spin" /> : <Power />}
            {windowCloseBusy ? 'Terminating sessions…' : 'Close and terminate sessions'}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function ResolvedCredentialDialog({
  closeCredentialDialog,
  credentialDialog,
  copiedCredentialField,
  copyCredentialValue,
}: {
  closeCredentialDialog: () => void;
  credentialDialog: CredentialDialogState | null;
  copiedCredentialField: CredentialCopyField | null;
  copyCredentialValue: (field: CredentialCopyField, value: string) => Promise<void>;
}) {
  const credentialResult =
    credentialDialog?.kind === 'credentials' ? credentialDialog.result : null;
  return (
    <Dialog
      onOpenChange={(open) => {
        if (!open) closeCredentialDialog();
      }}
      open={credentialDialog !== null}
    >
      <DialogContent className="border-border/70 bg-card text-card-foreground sm:max-w-lg">
        {credentialResult ? (
          <>
            <DialogHeader>
              <DialogTitle>
                Credentials — {credentialResult.connectionName || 'Connection'}
              </DialogTitle>
              <DialogDescription>
                {credentialResult.found
                  ? credentialResult.credentialName
                    ? `Stored credential: ${credentialResult.credentialName}`
                    : 'Stored connection credentials.'
                  : 'This connection has no stored credentials to show.'}
              </DialogDescription>
            </DialogHeader>
            {credentialResult.found ? (
              <RevealedCredentialFields
                credentialResult={credentialResult}
                copiedCredentialField={copiedCredentialField}
                copyCredentialValue={copyCredentialValue}
              />
            ) : (
              <p className="rounded-md border border-border/70 bg-muted/20 px-3 py-3 text-xs text-muted-foreground">
                There is no stored password or key passphrase to show.
              </p>
            )}
            <DialogFooter>
              <Button onClick={closeCredentialDialog} type="button" variant="outline">
                Close
              </Button>
            </DialogFooter>
          </>
        ) : credentialDialog?.kind === 'error' ? (
          <>
            <DialogHeader>
              <DialogTitle>Couldn&apos;t show credentials</DialogTitle>
              <DialogDescription>
                Wormhole could not read the credentials for this connection.
              </DialogDescription>
            </DialogHeader>
            <p className="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-3 text-xs text-destructive">
              {credentialDialog?.kind === 'error' ? credentialDialog.message : null}
            </p>
            <DialogFooter>
              <Button onClick={closeCredentialDialog} type="button" variant="outline">
                Close
              </Button>
            </DialogFooter>
          </>
        ) : null}
      </DialogContent>
    </Dialog>
  );
}

function RevealedCredentialFields({
  credentialResult,
  copiedCredentialField,
  copyCredentialValue,
}: {
  credentialResult: WormholeWorkspaceCredentialReveal;
  copiedCredentialField: CredentialCopyField | null;
  copyCredentialValue: (field: CredentialCopyField, value: string) => Promise<void>;
}) {
  return (
    <div className="space-y-4">
      {credentialResult.username ? (
        <CredentialValueRow
          copied={copiedCredentialField === 'username'}
          id="revealed-credential-username"
          label="Username"
          onCopy={() => void copyCredentialValue('username', credentialResult.username ?? '')}
          value={credentialResult.username}
        />
      ) : null}
      {credentialResult.domain ? (
        <div className="grid gap-1.5">
          <Label className="text-[11px] text-muted-foreground">Domain</Label>
          <p className="rounded-md border border-border/70 bg-muted/20 px-3 py-2 font-mono text-xs">
            {credentialResult.domain}
          </p>
        </div>
      ) : null}
      {credentialResult.secret ? (
        <CredentialValueRow
          copied={copiedCredentialField === 'secret'}
          id="revealed-credential-secret"
          label={credentialResult.secretLabel || 'Password'}
          onCopy={() => void copyCredentialValue('secret', credentialResult.secret ?? '')}
          value={credentialResult.secret}
        />
      ) : (
        <p className="rounded-md border border-border/70 bg-muted/20 px-3 py-2 text-xs text-muted-foreground">
          No stored password or key passphrase is available for this connection.
        </p>
      )}
    </div>
  );
}

function SshSessionCredentialsDialog({
  sshCredentialPromptBusy,
  setSshCredentialPrompt,
  setSshCredentialForm,
  setSshCredentialSelection,
  setSshCredentialSave,
  sshCredentialPrompt,
  fileCredentialProtocol,
  submitSshCredentials,
  runtimeCredentialSelectionOptions,
  sshCredentialSelection,
  sshCredentialForm,
  sshCredentialSave,
}: {
  sshCredentialPromptBusy: boolean;
  setSshCredentialPrompt: Dispatch<
    SetStateAction<{
      kind: 'saved' | 'quick';
      backendSessionId?: string;
      nodeId?: string;
      sessionId?: string;
    } | null>
  >;
  setSshCredentialForm: Dispatch<SetStateAction<SshCredentials>>;
  setSshCredentialSelection: Dispatch<SetStateAction<string>>;
  setSshCredentialSave: Dispatch<SetStateAction<boolean>>;
  sshCredentialPrompt: {
    kind: 'saved' | 'quick';
    backendSessionId?: string;
    nodeId?: string;
    sessionId?: string;
  } | null;
  fileCredentialProtocol: 'ssh' | 'smb';
  submitSshCredentials: (event: FormEvent<HTMLFormElement>) => Promise<void>;
  runtimeCredentialSelectionOptions: Record<'ssh' | 'smb' | 'rdp', SearchableComboboxOption[]>;
  sshCredentialSelection: string;
  sshCredentialForm: SshCredentials;
  sshCredentialSave: boolean;
}) {
  return (
    <Dialog
      onOpenChange={(open) => {
        if (!open && !sshCredentialPromptBusy) {
          setSshCredentialPrompt(null);
          setSshCredentialForm({ username: '', password: '' });
          setSshCredentialSelection(manualCredentialSelectionValue);
          setSshCredentialSave(false);
        }
      }}
      open={sshCredentialPrompt !== null}
    >
      <DialogContent className="border-border/70 bg-card text-card-foreground sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{fileCredentialProtocol === 'smb' ? 'SMB' : 'SSH'} credentials</DialogTitle>
          <DialogDescription>
            Choose another saved credential or enter account credentials for this connection.
          </DialogDescription>
        </DialogHeader>
        <form className="grid gap-4" onSubmit={submitSshCredentials}>
          <div className="grid gap-2">
            <Label htmlFor="ssh-runtime-credential">Credential</Label>
            <SearchableCombobox
              id="ssh-runtime-credential"
              emptyMessage="No credentials found."
              onValueChange={setSshCredentialSelection}
              options={runtimeCredentialSelectionOptions[fileCredentialProtocol]}
              placeholder="Select a credential"
              searchPlaceholder="Search credentials…"
              value={sshCredentialSelection}
            />
          </div>
          {sshCredentialSelection === manualCredentialSelectionValue ? (
            <>
              <div className="grid gap-2">
                <Label htmlFor="ssh-username">Username</Label>
                <Input
                  autoFocus
                  autoComplete="username"
                  id="ssh-username"
                  onChange={(event) =>
                    setSshCredentialForm((form) => ({
                      ...form,
                      username: event.target.value,
                    }))
                  }
                  required
                  value={sshCredentialForm.username}
                />
              </div>
              <div className="grid gap-2">
                <Label htmlFor="ssh-password">Password</Label>
                <RuntimeCredentialPasswordInput
                  autoComplete="current-password"
                  id="ssh-password"
                  key={sshCredentialPrompt?.backendSessionId ?? sshCredentialPrompt?.sessionId}
                  onChange={(event) =>
                    setSshCredentialForm((form) => ({
                      ...form,
                      password: event.target.value,
                    }))
                  }
                  required={sshCredentialSave}
                  value={sshCredentialForm.password}
                />
              </div>
            </>
          ) : null}
          {sshCredentialPrompt?.kind === 'saved' ? (
            <label className="flex items-center gap-2 text-xs">
              <Checkbox
                checked={sshCredentialSave}
                onCheckedChange={(checked) => setSshCredentialSave(checked === true)}
              />
              Save to this connection
            </label>
          ) : null}
          <DialogFooter>
            <Button
              disabled={sshCredentialPromptBusy}
              onClick={() => {
                setSshCredentialPrompt(null);
                setSshCredentialForm({ username: '', password: '' });
              }}
              type="button"
              variant="ghost"
            >
              Cancel
            </Button>
            <Button
              disabled={
                sshCredentialPromptBusy ||
                (sshCredentialSelection === manualCredentialSelectionValue &&
                  (!sshCredentialForm.username.trim() ||
                    (sshCredentialSave && !sshCredentialForm.password)))
              }
              type="submit"
            >
              {sshCredentialPromptBusy ? 'Connecting…' : 'Connect'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function RdpSessionCredentialsDialog({
  rdpCredentialPromptBusy,
  setRdpCredentialPrompt,
  setRdpCredentialForm,
  setRdpCredentialSelection,
  setRdpCredentialSave,
  rdpCredentialPrompt,
  submitRdpCredentials,
  runtimeCredentialSelectionOptions,
  rdpCredentialSelection,
  rdpCredentialForm,
  rdpCredentialSave,
  sessions,
}: {
  rdpCredentialPromptBusy: boolean;
  setRdpCredentialPrompt: Dispatch<SetStateAction<string | null>>;
  setRdpCredentialForm: Dispatch<SetStateAction<RdpCredentials>>;
  setRdpCredentialSelection: Dispatch<SetStateAction<string>>;
  setRdpCredentialSave: Dispatch<SetStateAction<boolean>>;
  rdpCredentialPrompt: string | null;
  submitRdpCredentials: (event: FormEvent<HTMLFormElement>) => Promise<void>;
  runtimeCredentialSelectionOptions: Record<'ssh' | 'smb' | 'rdp', SearchableComboboxOption[]>;
  rdpCredentialSelection: string;
  rdpCredentialForm: RdpCredentials;
  rdpCredentialSave: boolean;
  sessions: Session[];
}) {
  return (
    <Dialog
      onOpenChange={(open) => {
        if (!open && !rdpCredentialPromptBusy) {
          setRdpCredentialPrompt(null);
          setRdpCredentialForm({ username: '', domain: '', password: '' });
          setRdpCredentialSelection(manualCredentialSelectionValue);
          setRdpCredentialSave(false);
        }
      }}
      open={rdpCredentialPrompt !== null}
    >
      <DialogContent className="border-border/70 bg-card text-card-foreground sm:max-w-md">
        <DialogHeader>
          <DialogTitle>RDP credentials</DialogTitle>
          <DialogDescription>
            Choose a saved credential or enter account credentials for this connection.
          </DialogDescription>
        </DialogHeader>
        <form className="grid gap-4" onSubmit={submitRdpCredentials}>
          <div className="grid gap-2">
            <Label htmlFor="rdp-runtime-credential">Credential</Label>
            <SearchableCombobox
              id="rdp-runtime-credential"
              emptyMessage="No RDP credentials found."
              onValueChange={setRdpCredentialSelection}
              options={runtimeCredentialSelectionOptions.rdp}
              placeholder="Select a credential"
              searchPlaceholder="Search RDP credentials…"
              value={rdpCredentialSelection}
            />
          </div>
          {rdpCredentialSelection === manualCredentialSelectionValue ? (
            <>
              <div className="grid gap-2">
                <Label htmlFor="rdp-username">Username</Label>
                <Input
                  autoFocus
                  id="rdp-username"
                  onChange={(event) =>
                    setRdpCredentialForm((form) => ({
                      ...form,
                      username: event.target.value,
                    }))
                  }
                  placeholder="user or DOMAIN\\user"
                  required
                  value={rdpCredentialForm.username}
                />
              </div>
              <div className="grid gap-2">
                <Label htmlFor="rdp-domain">Domain</Label>
                <Input
                  id="rdp-domain"
                  onChange={(event) =>
                    setRdpCredentialForm((form) => ({
                      ...form,
                      domain: event.target.value,
                    }))
                  }
                  placeholder="Optional"
                  value={rdpCredentialForm.domain}
                />
              </div>
              <div className="grid gap-2">
                <Label htmlFor="rdp-password">Password</Label>
                <RuntimeCredentialPasswordInput
                  id="rdp-password"
                  key={rdpCredentialPrompt}
                  onChange={(event) =>
                    setRdpCredentialForm((form) => ({
                      ...form,
                      password: event.target.value,
                    }))
                  }
                  required={rdpCredentialSave}
                  value={rdpCredentialForm.password}
                />
              </div>
            </>
          ) : null}
          {sessions.find((session) => session.id === rdpCredentialPrompt)?.nodeId ? (
            <label className="flex items-center gap-2 text-xs">
              <Checkbox
                checked={rdpCredentialSave}
                onCheckedChange={(checked) => setRdpCredentialSave(checked === true)}
              />
              Save to this connection
            </label>
          ) : null}
          <DialogFooter>
            <Button
              disabled={rdpCredentialPromptBusy}
              onClick={() => {
                setRdpCredentialPrompt(null);
                setRdpCredentialForm({
                  username: '',
                  domain: '',
                  password: '',
                });
              }}
              type="button"
              variant="ghost"
            >
              Cancel
            </Button>
            <Button
              disabled={
                rdpCredentialPromptBusy ||
                (rdpCredentialSelection === manualCredentialSelectionValue &&
                  (!rdpCredentialForm.username.trim() ||
                    (rdpCredentialSave && !rdpCredentialForm.password)))
              }
              type="submit"
            >
              {rdpCredentialPromptBusy ? 'Connecting…' : 'Connect'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function connectionHostField(protocol: Protocol, mode: 'quick' | 'saved') {
  if (protocol === 'serial') return { hostLabel: 'Serial line', hostPlaceholder: 'COM1' };
  if (protocol === 'smb')
    return { hostLabel: 'Share address', hostPlaceholder: 'smb://server/share' };
  if (connectionTypeForProtocol(protocol) === 'browser')
    return {
      hostLabel: mode === 'saved' ? 'Home page' : 'Website URL',
      hostPlaceholder: 'https://example.com',
    };
  return { hostLabel: 'Host or address', hostPlaceholder: 'hostname or IP address' };
}
function ConnectionEndpointFields({
  newConnectionForm,
  setConnectionAuthenticationOverride,
  setNewConnectionForm,
  connectionEditorMode,
}: {
  newConnectionForm: ConnectionForm;
  setConnectionAuthenticationOverride: Dispatch<SetStateAction<SshAuthenticationType | null>>;
  setNewConnectionForm: Dispatch<SetStateAction<ConnectionForm>>;
  connectionEditorMode: 'saved' | 'quick';
}) {
  const { hostLabel, hostPlaceholder } = connectionHostField(
    newConnectionForm.protocol,
    connectionEditorMode,
  );
  return (
    <div
      className={cn(
        'grid gap-3',
        newConnectionForm.protocol === 'serial'
          ? 'sm:grid-cols-[120px_minmax(0,1fr)]'
          : 'sm:grid-cols-[120px_minmax(0,1fr)_110px]',
      )}
    >
      <div className="grid gap-2">
        <Label htmlFor="connection-protocol">Connection type</Label>
        <Select
          onValueChange={(type: ConnectionType) => {
            setConnectionAuthenticationOverride(null);
            setNewConnectionForm((form) => {
              const protocol = connectionProtocolForType(type, form.protocol, form.host);
              return {
                ...form,
                protocol,
                host: connectionAddressForProtocolChange(form.protocol, protocol, form.host),
                port: protocol === form.protocol ? form.port : '',
                credential:
                  protocol === form.protocol
                    ? form.credential
                    : connectionEditorMode === 'quick'
                      ? 'none'
                      : 'inherit',
              };
            });
          }}
          value={connectionTypeForProtocol(newConnectionForm.protocol)}
        >
          <SelectTrigger id="connection-protocol" className="w-full">
            <SelectValue placeholder="Select connection type" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="ssh">SSH</SelectItem>
            <SelectItem value="sftp">SFTP</SelectItem>
            <SelectItem value="smb">SMB</SelectItem>
            <SelectItem value="rdp">RDP</SelectItem>
            <SelectItem value="browser">Browser</SelectItem>
            <SelectItem value="vnc">VNC</SelectItem>
            <SelectItem value="serial">Serial</SelectItem>
          </SelectContent>
        </Select>
      </div>
      <div className="grid gap-2">
        <Label htmlFor="connection-host">{hostLabel}</Label>
        <Input
          id="connection-host"
          onChange={(event) =>
            setNewConnectionForm((form) => ({
              ...form,
              host: event.target.value,
              protocol: connectionProtocolForAddress(form.protocol, event.target.value),
            }))
          }
          placeholder={hostPlaceholder}
          required
          value={newConnectionForm.host}
        />
      </div>
      {newConnectionForm.protocol !== 'serial' ? (
        <div className="grid gap-2">
          <Label htmlFor="connection-port">Port</Label>
          <Input
            id="connection-port"
            inputMode="numeric"
            max={65535}
            min={1}
            onChange={(event) =>
              setNewConnectionForm((form) => ({
                ...form,
                port: event.target.value,
              }))
            }
            placeholder="Default"
            type="number"
            value={newConnectionForm.port}
          />
        </div>
      ) : null}
    </div>
  );
}

function RdpDisplayTab({
  setNewConnectionForm,
  newConnectionForm,
  nativeQuickCredentialConnection,
}: {
  setNewConnectionForm: Dispatch<SetStateAction<ConnectionForm>>;
  newConnectionForm: ConnectionForm;
  nativeQuickCredentialConnection?: boolean;
}) {
  return (
    <TabsContent className="min-h-0 flex-1 overflow-y-auto px-1 py-4" value="display">
      <div className="grid gap-4 sm:grid-cols-2">
        <div className="grid gap-2">
          <Label htmlFor="rdp-display">Display configuration</Label>
          <Select
            onValueChange={(value) =>
              setNewConnectionForm((form) => ({
                ...form,
                rdp: {
                  ...form.rdp,
                  fullScreen: value === 'full',
                  screenSize:
                    value === 'custom'
                      ? /^\d+x\d+$/i.test(form.rdp.screenSize)
                        ? form.rdp.screenSize
                        : '1280x800'
                      : 'fitToWindow',
                },
              }))
            }
            value={
              newConnectionForm.rdp.fullScreen
                ? 'full'
                : /^\d+x\d+$/i.test(newConnectionForm.rdp.screenSize)
                  ? 'custom'
                  : 'fit'
            }
          >
            <SelectTrigger id="rdp-display">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="fit">Fit to window</SelectItem>
              <SelectItem value="full">Full screen</SelectItem>
              <SelectItem value="custom">Custom size</SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div className="grid gap-2">
          <Label htmlFor="rdp-color-depth">Color depth</Label>
          <Select
            onValueChange={(value) =>
              setNewConnectionForm((form) => ({
                ...form,
                rdp: { ...form.rdp, colorDepth: Number(value) },
              }))
            }
            value={String(newConnectionForm.rdp.colorDepth)}
          >
            <SelectTrigger id="rdp-color-depth">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="32">32-bit</SelectItem>
              <SelectItem value="24">24-bit</SelectItem>
              <SelectItem value="16">16-bit</SelectItem>
              <SelectItem value="15">15-bit</SelectItem>
            </SelectContent>
          </Select>
        </div>
        {!newConnectionForm.rdp.fullScreen &&
        /^\d+x\d+$/i.test(newConnectionForm.rdp.screenSize) ? (
          <div className="grid gap-2 sm:col-span-2 sm:max-w-[260px]">
            <Label htmlFor="rdp-custom-size">Custom desktop size</Label>
            <Input
              id="rdp-custom-size"
              onChange={(event) =>
                setNewConnectionForm((form) => ({
                  ...form,
                  rdp: {
                    ...form.rdp,
                    screenSize: event.target.value,
                  },
                }))
              }
              placeholder="1280x800"
              value={newConnectionForm.rdp.screenSize}
            />
          </div>
        ) : null}
        <label className="flex items-center gap-2 text-xs sm:col-span-2">
          <Checkbox
            checked={newConnectionForm.rdp.useAllMonitors}
            onCheckedChange={(checked) =>
              setNewConnectionForm((form) => ({
                ...form,
                rdp: {
                  ...form.rdp,
                  useAllMonitors: checked === true,
                },
              }))
            }
          />
          <span>Use all my monitors</span>
        </label>
        {!nativeQuickCredentialConnection ? (
          <div className="grid gap-2 sm:col-span-2 sm:max-w-[320px]">
            <Label htmlFor="rdp-domain">Domain override</Label>
            <Input
              id="rdp-domain"
              onChange={(event) =>
                setNewConnectionForm((form) => ({
                  ...form,
                  rdp: {
                    ...form.rdp,
                    domain: event.target.value,
                  },
                }))
              }
              value={newConnectionForm.rdp.domain}
            />
          </div>
        ) : null}
      </div>
    </TabsContent>
  );
}

function WorkspaceTreeSidebar({
  openQuickConnect,
  updateTreeSearchText,
  searchText,
  toggleAllFolders,
  setSidebarImportMenuOpen,
  setMremoteImportOpen,
  openNewFolder,
  openNewConnection,
  visibleTree,
  treeMoveError,
  authGate,
  renderTree,
}: {
  openQuickConnect: () => void;
  updateTreeSearchText: (value: string) => void;
  searchText: string;
  toggleAllFolders: (value: boolean) => void;
  setSidebarImportMenuOpen: Dispatch<SetStateAction<boolean>>;
  setMremoteImportOpen: Dispatch<SetStateAction<boolean>>;
  openNewFolder: (parentFolderId?: string | null) => void;
  openNewConnection: (folderId?: string | null) => void;
  visibleTree: TreeNode[];
  treeMoveError: string;
  authGate: 'locked' | 'unlocked';
  renderTree: (nodes: TreeNode[], depth?: number) => ReactNode;
}) {
  return (
    <SidebarProvider
      className="h-full min-h-0"
      style={{ '--sidebar-width': '100%' } as CSSProperties}
    >
      <Sidebar className="relative w-full border-r-0" collapsible="none">
        <SidebarHeader className="gap-2.5 px-3 pt-1 pb-2">
          <div className="flex items-center justify-between gap-1">
            <h1 className="!text-xs font-semibold tracking-tight">Connections</h1>
            <Tooltip>
              <TooltipTrigger asChild>
                <Button
                  aria-keyshortcuts="Control+K Meta+K"
                  aria-label="Quick Connect"
                  className="size-[30px] rounded-[9px] text-muted-foreground hover:bg-sidebar-accent hover:text-sidebar-accent-foreground dark:hover:bg-sidebar-accent"
                  onClick={openQuickConnect}
                  size="icon-sm"
                  variant="ghost"
                >
                  <Zap aria-hidden="true" />
                </Button>
              </TooltipTrigger>
              <TooltipContent align="end" side="bottom">
                Quick Connect
                <Kbd className="h-4 text-[10px]">
                  {window.wormhole?.platform === 'darwin' ? '⌘ K' : 'Ctrl K'}
                </Kbd>
              </TooltipContent>
            </Tooltip>
          </div>
          <SearchField
            aria-label="Search connections"
            onChange={(event) => updateTreeSearchText(event.target.value)}
            onClear={() => updateTreeSearchText('')}
            placeholder="Search connections"
            value={searchText}
          />
          <div className="flex items-center gap-1 pl-[5px] text-muted-foreground">
            <IconButton label="Expand all folders" onClick={() => toggleAllFolders(true)}>
              <ChevronDown />
            </IconButton>
            <IconButton label="Collapse all folders" onClick={() => toggleAllFolders(false)}>
              <ChevronUp />
            </IconButton>
            <DropdownMenu onOpenChange={setSidebarImportMenuOpen}>
              <Tooltip>
                <TooltipTrigger asChild>
                  <DropdownMenuTrigger asChild>
                    <Button aria-label="Import connections" size="icon-sm" variant="ghost">
                      <Upload />
                    </Button>
                  </DropdownMenuTrigger>
                </TooltipTrigger>
                <TooltipContent side="bottom">Import connections</TooltipContent>
              </Tooltip>
              <DropdownMenuContent align="end" className="w-52">
                <DropdownMenuItem onClick={() => setMremoteImportOpen(true)}>
                  <Upload />
                  Import from mRemoteNG
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
            <IconButton
              aria-keyshortcuts="Control+Shift+N Meta+Shift+N"
              label="New folder"
              onClick={() => openNewFolder(null)}
            >
              <FolderPlus />
            </IconButton>
            <IconButton
              aria-keyshortcuts="Control+N Meta+N"
              label="New connection"
              onClick={() => openNewConnection(null)}
            >
              <Plus />
            </IconButton>
          </div>
          {searchText ? (
            <p className="px-1 text-xs text-muted-foreground">
              {visibleTree.length === 0 ? 'No matches' : `Showing matches for “${searchText}”`}
            </p>
          ) : null}
        </SidebarHeader>

        <SidebarContent className="min-h-0 overflow-hidden px-2">
          {treeMoveError ? (
            <p role="alert" className="px-2 py-1 text-xs text-destructive">
              {treeMoveError}
            </p>
          ) : null}
          <TreeContextMenu
            actions={{
              'new-folder': () => openNewFolder(null),
              'new-connection': () => openNewConnection(null),
            }}
            disabled={authGate !== 'unlocked'}
            kind="background"
          >
            <div
              className="flex min-h-0 flex-1 flex-col"
              aria-keyshortcuts={visibleTree.length === 0 ? 'Shift+F10 ContextMenu' : undefined}
              aria-label="Connections"
              data-connection-tree=""
              data-connection-tree-shortcut-scope=""
              role="group"
              tabIndex={visibleTree.length === 0 ? 0 : undefined}
            >
              {/* Keep Radix's intrinsic-width content from stretching rows past the viewport. */}
              <ScrollArea className="min-h-0 flex-1 [&>[data-slot=scroll-area-viewport]>div]:block!">
                <div className="pr-3 pl-1.5">
                  {visibleTree.length > 0 ? (
                    renderTree(visibleTree)
                  ) : (
                    <p className="px-3 py-8 text-center text-xs text-muted-foreground">
                      Nothing here yet.
                    </p>
                  )}
                </div>
              </ScrollArea>
            </div>
          </TreeContextMenu>
        </SidebarContent>
      </Sidebar>
    </SidebarProvider>
  );
}

function RdpDevicesTab({
  setNewConnectionForm,
  newConnectionForm,
}: {
  setNewConnectionForm: Dispatch<SetStateAction<ConnectionForm>>;
  newConnectionForm: ConnectionForm;
}) {
  return (
    <TabsContent className="min-h-0 flex-1 overflow-y-auto px-1 py-4" value="resources">
      <div className="grid gap-4">
        <div className="grid gap-2 sm:max-w-[320px]">
          <Label htmlFor="rdp-audio-playback">Remote audio playback</Label>
          <Select
            onValueChange={(value) =>
              setNewConnectionForm((form) => ({
                ...form,
                rdp: { ...form.rdp, audioMode: Number(value) },
              }))
            }
            value={String(newConnectionForm.rdp.audioMode)}
          >
            <SelectTrigger id="rdp-audio-playback">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="0">Play on this device</SelectItem>
              <SelectItem value="2">Play on remote device</SelectItem>
              <SelectItem value="1">Do not play</SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div className="grid gap-2 sm:max-w-[320px]">
          <Label htmlFor="rdp-audio-capture">Remote audio recording</Label>
          <Select
            onValueChange={(value) =>
              setNewConnectionForm((form) => ({
                ...form,
                rdp: {
                  ...form.rdp,
                  audioCaptureMode: Number(value),
                },
              }))
            }
            value={String(newConnectionForm.rdp.audioCaptureMode)}
          >
            <SelectTrigger id="rdp-audio-capture">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="0">Do not record</SelectItem>
              <SelectItem value="1">Record from this device</SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div className="grid gap-2 sm:max-w-[320px]">
          <Label htmlFor="rdp-keyboard">Apply Windows key combinations</Label>
          <Select
            onValueChange={(value) =>
              setNewConnectionForm((form) => ({
                ...form,
                rdp: {
                  ...form.rdp,
                  keyboardHookMode: Number(value),
                },
              }))
            }
            value={String(newConnectionForm.rdp.keyboardHookMode)}
          >
            <SelectTrigger id="rdp-keyboard">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="0">On this computer</SelectItem>
              <SelectItem value="1">On the remote computer</SelectItem>
              <SelectItem value="2">Remote only in full screen</SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div className="grid gap-2 sm:grid-cols-2">
          {(
            [
              ['redirectClipboard', 'Clipboard'],
              ['redirectPrinters', 'Printers'],
              ['redirectSmartCards', 'Smart cards'],
              ['redirectPorts', 'Serial / parallel ports'],
              ['redirectDevices', 'Supported Plug and Play devices'],
            ] as const
          ).map(([key, label]) => (
            <label className="flex items-center gap-2 text-xs" key={label}>
              <Checkbox
                checked={newConnectionForm.rdp[key]}
                onCheckedChange={(checked) =>
                  setNewConnectionForm((form) => ({
                    ...form,
                    rdp: {
                      ...form.rdp,
                      [key]: checked === true,
                    },
                  }))
                }
              />
              <span>{label}</span>
            </label>
          ))}
        </div>
        <div className="grid gap-2 sm:max-w-[420px]">
          <Label htmlFor="rdp-drives">Drive redirection</Label>
          <Select
            onValueChange={(value) =>
              setNewConnectionForm((form) => ({
                ...form,
                rdp: {
                  ...form.rdp,
                  redirectDrives: value === 'custom' ? 'C' : value === 'all' ? 'all' : '',
                },
              }))
            }
            value={
              newConnectionForm.rdp.redirectDrives === ''
                ? 'none'
                : newConnectionForm.rdp.redirectDrives.toLowerCase() === 'all'
                  ? 'all'
                  : 'custom'
            }
          >
            <SelectTrigger id="rdp-drives">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="none">Do not redirect drives</SelectItem>
              <SelectItem value="all">All drives</SelectItem>
              <SelectItem value="custom">Selected drive letters</SelectItem>
            </SelectContent>
          </Select>
          {newConnectionForm.rdp.redirectDrives &&
          newConnectionForm.rdp.redirectDrives !== 'all' ? (
            <Input
              onChange={(event) =>
                setNewConnectionForm((form) => ({
                  ...form,
                  rdp: {
                    ...form.rdp,
                    redirectDrives: event.target.value,
                  },
                }))
              }
              placeholder="C,D"
              value={newConnectionForm.rdp.redirectDrives}
            />
          ) : null}
        </div>
      </div>
    </TabsContent>
  );
}

function RdpAdvancedTab({
  setNewConnectionForm,
  newConnectionForm,
  credentialOptions,
  rdpExternalClientRequired,
}: {
  setNewConnectionForm: Dispatch<SetStateAction<ConnectionForm>>;
  newConnectionForm: ConnectionForm;
  credentialOptions: CredentialOptionGroups;
  rdpExternalClientRequired: boolean;
}) {
  return (
    <TabsContent className="min-h-0 flex-1 overflow-y-auto px-1 py-4" value="advanced">
      <div className="grid gap-4">
        <div className="grid gap-2 sm:max-w-[320px]">
          <Label htmlFor="rdp-authentication">Server authentication</Label>
          <Select
            onValueChange={(value) =>
              setNewConnectionForm((form) => ({
                ...form,
                rdp: {
                  ...form.rdp,
                  serverAuthentication: Number(value),
                },
              }))
            }
            value={String(newConnectionForm.rdp.serverAuthentication)}
          >
            <SelectTrigger id="rdp-authentication">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="2">Warn if authentication fails</SelectItem>
              <SelectItem value="0">Connect and do not warn</SelectItem>
              <SelectItem value="1">Never connect</SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div className="grid gap-2 sm:max-w-[320px]">
          <Label htmlFor="rdp-gateway-mode">Remote Desktop Gateway</Label>
          <Select
            onValueChange={(value) =>
              setNewConnectionForm((form) => ({
                ...form,
                rdp: {
                  ...form.rdp,
                  gatewayUsageMethod: Number(value),
                },
              }))
            }
            value={String(newConnectionForm.rdp.gatewayUsageMethod)}
          >
            <SelectTrigger id="rdp-gateway-mode">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="0">Do not use a gateway</SelectItem>
              <SelectItem value="1">Always use this gateway</SelectItem>
              <SelectItem value="2">Detect automatically</SelectItem>
              <SelectItem value="3">Use system default</SelectItem>
            </SelectContent>
          </Select>
        </div>
        {newConnectionForm.rdp.gatewayUsageMethod !== 0 ? (
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="grid gap-2">
              <Label htmlFor="rdp-gateway-host">Gateway hostname</Label>
              <Input
                id="rdp-gateway-host"
                onChange={(event) =>
                  setNewConnectionForm((form) => ({
                    ...form,
                    rdp: {
                      ...form.rdp,
                      gatewayHostname: event.target.value,
                    },
                  }))
                }
                value={newConnectionForm.rdp.gatewayHostname}
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="rdp-gateway-credential">Gateway credential</Label>
              <SearchableCombobox
                id="rdp-gateway-credential"
                emptyMessage="No RDP credentials found."
                onValueChange={(credentialId) =>
                  setNewConnectionForm((form) => ({
                    ...form,
                    rdp: {
                      ...form.rdp,
                      gatewayCredentialId: credentialId === 'none' ? '' : credentialId,
                    },
                  }))
                }
                options={[
                  {
                    value: 'none',
                    label: 'No saved gateway credential',
                  },
                  ...credentialOptions.rdp.map((credential) => ({
                    value: credential.id,
                    label: `${credential.name} · ${credential.provider}`,
                  })),
                ]}
                placeholder="No saved gateway credential"
                searchPlaceholder="Search RDP credentials…"
                value={newConnectionForm.rdp.gatewayCredentialId || 'none'}
              />
            </div>
            {(
              [
                ['gatewayBypassLocal', 'Bypass gateway for local addresses'],
                ['gatewayUseSameCreds', 'Use the connection credentials for the gateway'],
              ] as const
            ).map(([key, label]) => (
              <label className="flex items-center gap-2 text-xs" key={key}>
                <Checkbox
                  checked={newConnectionForm.rdp[key]}
                  onCheckedChange={(checked) =>
                    setNewConnectionForm((form) => ({
                      ...form,
                      rdp: {
                        ...form.rdp,
                        [key]: checked === true,
                      },
                    }))
                  }
                />
                <span>{label}</span>
              </label>
            ))}
          </div>
        ) : null}
        {window.wormhole?.platform === 'win32' ? (
          <>
            <label className="flex items-center gap-2 text-xs">
              <Checkbox
                checked={rdpExternalClientRequired || newConnectionForm.rdp.useExternalClient}
                disabled={rdpExternalClientRequired}
                onCheckedChange={(checked) =>
                  setNewConnectionForm((form) => ({
                    ...form,
                    rdp: {
                      ...form.rdp,
                      useExternalClient: checked === true,
                    },
                  }))
                }
              />
              <span>Open with system Remote Desktop (mstsc.exe)</span>
            </label>
            {rdpExternalClientRequired ? (
              <p className="text-[11px] leading-relaxed text-muted-foreground">
                Azure AD credentials require the system Remote Desktop client. Wormhole enforces
                this route to avoid the embedded Windows host failure.
              </p>
            ) : null}
          </>
        ) : null}
        <label className="flex items-center gap-2 text-xs">
          <Checkbox
            checked={newConnectionForm.rdp.autoReconnect}
            onCheckedChange={(checked) =>
              setNewConnectionForm((form) => ({
                ...form,
                rdp: {
                  ...form.rdp,
                  autoReconnect: checked === true,
                },
              }))
            }
          />
          <span>Reconnect if the connection is dropped</span>
        </label>
      </div>
    </TabsContent>
  );
}

function GeneralConnectionTab({
  connectionCredentials,
  connectionEditorMode,
  setNewConnectionForm,
  newConnectionForm,
  connectionNotesReady,
  setConnectionAuthenticationOverride,
  folderSelectionOptions,
  setEditorError,
  editingConnectionHasInlineCredential,
  setSshKeyEditor,
  tunnels,
  nativeSavedConnection,
  nativeQuickCredentialConnection,
  editingConnectionId,
  migrationEditorGeneration,
  editingConnectionVersion,
  editorBusy,
  setEditorBusy,
  connectionSavePending,
  connectionEditorGeneration,
  refreshWorkspace,
  setTreeMoveError,
  nativeConnectionNotes,
  removeNativeNotes,
  setRemoveNativeNotes,
  nativeConnectionPassword,
}: {
  connectionCredentials: ReturnType<typeof useConnectionCredentials>;
  connectionEditorMode: 'saved' | 'quick';
  setNewConnectionForm: Dispatch<SetStateAction<ConnectionForm>>;
  newConnectionForm: ConnectionForm;
  connectionNotesReady: boolean;
  setConnectionAuthenticationOverride: Dispatch<SetStateAction<SshAuthenticationType | null>>;
  folderSelectionOptions: SearchableComboboxOption[];
  setEditorError: Dispatch<SetStateAction<string>>;
  editingConnectionHasInlineCredential: boolean;
  setSshKeyEditor: Dispatch<SetStateAction<SshKeyEditorRequest | null>>;
  tunnels: WormholeWorkspaceTunnel[];
  nativeSavedConnection: boolean;
  nativeQuickCredentialConnection: boolean;
  editingConnectionId: string | null;
  migrationEditorGeneration: number;
  editingConnectionVersion: RefObject<string | undefined>;
  editorBusy: boolean;
  setEditorBusy: Dispatch<SetStateAction<boolean>>;
  connectionSavePending: RefObject<boolean>;
  connectionEditorGeneration: RefObject<number>;
  refreshWorkspace: () => Promise<void>;
  setTreeMoveError: Dispatch<SetStateAction<string>>;
  nativeConnectionNotes: RefObject<HTMLTextAreaElement | null>;
  removeNativeNotes: boolean;
  setRemoveNativeNotes: Dispatch<SetStateAction<boolean>>;
  nativeConnectionPassword: RefObject<HTMLInputElement | null>;
}) {
  return (
    <TabsContent
      className="min-h-0 flex-1 overflow-y-auto px-1 py-4 data-[state=inactive]:hidden"
      forceMount={nativeSavedConnection ? true : undefined}
      value="general"
    >
      <div className="grid gap-4">
        {nativeSavedConnection && editingConnectionId ? (
          <VaultMigrationChoices
            key={`${editingConnectionId}:${migrationEditorGeneration}`}
            nodeId={editingConnectionId}
            rowVersion={editingConnectionVersion.current ?? ''}
            disabled={editorBusy}
            beginChange={() => {
              if (connectionSavePending.current || editorBusy) return false;
              connectionSavePending.current = true;
              setEditorBusy(true);
              return true;
            }}
            endChange={() => {
              connectionSavePending.current = false;
              setEditorBusy(false);
            }}
            refreshAfterFailure={async () => {
              if (connectionEditorGeneration.current !== migrationEditorGeneration) return;
              await refreshWorkspace();
            }}
            onCommitted={(rowVersion) => {
              if (connectionEditorGeneration.current !== migrationEditorGeneration) return;
              editingConnectionVersion.current = rowVersion;
              void refreshWorkspace().catch(() =>
                setTreeMoveError(
                  'Credential choices saved, but the workspace could not be refreshed.',
                ),
              );
            }}
          />
        ) : null}
        <div className="grid gap-2">
          <Label htmlFor="connection-name">
            {connectionEditorMode === 'quick' ? 'Session name (optional)' : 'Connection name'}
          </Label>
          <Input
            autoFocus
            id="connection-name"
            onChange={(event) =>
              setNewConnectionForm((form) => ({
                ...form,
                name: event.target.value,
              }))
            }
            placeholder={
              connectionEditorMode === 'quick' ? 'Defaults to target' : 'e.g. production gateway'
            }
            required={connectionEditorMode === 'saved'}
            value={newConnectionForm.name}
          />
        </div>

        {connectionEditorMode === 'saved' ? (
          <div className="grid gap-2">
            <Label htmlFor="connection-notes">Notes (optional)</Label>
            {nativeSavedConnection ? (
              <>
                <Textarea
                  key={`native-notes-${editingConnectionId ?? 'new'}`}
                  ref={nativeConnectionNotes}
                  id="connection-notes"
                  maxLength={16_384}
                  defaultValue=""
                  disabled={removeNativeNotes}
                  rows={3}
                  placeholder={
                    editingConnectionId
                      ? 'Leave blank to keep stored notes, or enter replacement notes'
                      : 'Notes are encrypted in the vault'
                  }
                />
                {editingConnectionId ? (
                  <Button
                    type="button"
                    size="xs"
                    variant="outline"
                    disabled={editorBusy}
                    onClick={() => {
                      const generation = connectionEditorGeneration.current;
                      void window.wormhole
                        ?.showVaultNotes({
                          nodeId: editingConnectionId,
                          rowVersion: editingConnectionVersion.current ?? '',
                        })
                        .catch(() => {
                          if (connectionEditorGeneration.current === generation)
                            setEditorError(
                              'Stored notes are unavailable. Refresh the connection and try again.',
                            );
                        });
                    }}
                  >
                    View stored notes
                  </Button>
                ) : null}
                {editingConnectionId ? (
                  <Button
                    type="button"
                    size="xs"
                    variant="destructive"
                    aria-pressed={removeNativeNotes}
                    onClick={() => {
                      if (nativeConnectionNotes.current) nativeConnectionNotes.current.value = '';
                      setRemoveNativeNotes((value) => !value);
                    }}
                  >
                    Clear stored notes
                  </Button>
                ) : null}
              </>
            ) : (
              <Textarea
                disabled={!connectionNotesReady}
                id="connection-notes"
                maxLength={16_384}
                onChange={(event) =>
                  setNewConnectionForm((form) => ({
                    ...form,
                    notes: event.target.value,
                  }))
                }
                placeholder="Additional information about this connection"
                rows={3}
                value={newConnectionForm.notes}
              />
            )}
          </div>
        ) : null}

        <ConnectionEndpointFields
          newConnectionForm={newConnectionForm}
          setConnectionAuthenticationOverride={setConnectionAuthenticationOverride}
          setNewConnectionForm={setNewConnectionForm}
          connectionEditorMode={connectionEditorMode}
        />

        {newConnectionForm.protocol !== 'serial' ? (
          <p className="text-[11px] leading-relaxed text-muted-foreground">
            Leave the port blank to use the protocol default.
          </p>
        ) : null}

        {connectionEditorMode === 'saved' ? (
          <div className="grid max-w-[280px] gap-2">
            <Label htmlFor="connection-folder">Folder</Label>
            <SearchableCombobox
              id="connection-folder"
              emptyMessage="No folders found."
              onValueChange={(folder) =>
                setNewConnectionForm((form) => ({
                  ...form,
                  folder: folder === rootFolderSelectionValue ? '' : folder,
                }))
              }
              options={folderSelectionOptions}
              placeholder="Root"
              searchPlaceholder="Search folders…"
              value={newConnectionForm.folder || rootFolderSelectionValue}
            />
          </div>
        ) : null}

        <ConnectionAuthenticationFields
          connectionCredentials={connectionCredentials}
          setConnectionAuthenticationOverride={setConnectionAuthenticationOverride}
          setEditorError={setEditorError}
          setNewConnectionForm={setNewConnectionForm}
          newConnectionForm={newConnectionForm}
          connectionEditorMode={connectionEditorMode}
          editingConnectionHasInlineCredential={editingConnectionHasInlineCredential}
          setSshKeyEditor={setSshKeyEditor}
          nativeSavedConnection={nativeSavedConnection}
          nativeQuickCredentialConnection={nativeQuickCredentialConnection}
          editingConnectionId={editingConnectionId}
          nativeConnectionPassword={nativeConnectionPassword}
        />

        {connectionProtocolSupportsTunnel(newConnectionForm.protocol) ? (
          <TunnelRouteField
            id="connection-tunnel-route"
            mode={newConnectionForm.tunnel}
            onChange={(tunnel) => setNewConnectionForm((form) => ({ ...form, tunnel }))}
            scope={connectionEditorMode === 'quick' ? 'quick' : 'connection'}
            tunnels={tunnels}
          />
        ) : null}

        {newConnectionForm.protocol === 'https' ? (
          <label className="flex items-center gap-2 text-xs">
            <Checkbox
              checked={newConnectionForm.httpIgnoreCertErrors}
              onCheckedChange={(checked) =>
                setNewConnectionForm((form) => ({
                  ...form,
                  httpIgnoreCertErrors: checked === true,
                }))
              }
            />
            <span>Ignore certificate errors</span>
          </label>
        ) : null}
      </div>
    </TabsContent>
  );
}

function ConnectionAuthenticationFields({
  connectionCredentials,
  setConnectionAuthenticationOverride,
  setEditorError,
  setNewConnectionForm,
  newConnectionForm,
  connectionEditorMode,
  editingConnectionHasInlineCredential,
  setSshKeyEditor,
  nativeSavedConnection,
  nativeQuickCredentialConnection,
  editingConnectionId,
  nativeConnectionPassword,
}: {
  connectionCredentials: ReturnType<typeof useConnectionCredentials>;
  setConnectionAuthenticationOverride: Dispatch<SetStateAction<SshAuthenticationType | null>>;
  setEditorError: Dispatch<SetStateAction<string>>;
  setNewConnectionForm: Dispatch<SetStateAction<ConnectionForm>>;
  newConnectionForm: ConnectionForm;
  connectionEditorMode: 'saved' | 'quick';
  editingConnectionHasInlineCredential: boolean;
  setSshKeyEditor: Dispatch<SetStateAction<SshKeyEditorRequest | null>>;
  nativeSavedConnection?: boolean;
  nativeQuickCredentialConnection?: boolean;
  editingConnectionId?: string | null;
  nativeConnectionPassword?: RefObject<HTMLInputElement | null>;
}) {
  const {
    connectionSupportsSshAuthentication,
    connectionAuthentication,
    connectionInheritsAuthentication,
    connectionRequiresSshKey,
    connectionCredentialSelectionOptions,
    connectionEditorCredentialSelectionComplete,
    connectionAuthenticationSelectionError,
    canConfigureConnectionSshAutoSudo,
  } = connectionCredentials;
  return (
    <>
      {connectionSupportsSshAuthentication ? (
        <div className="grid max-w-[280px] gap-2">
          <Label htmlFor="connection-authentication">Authentication</Label>
          <Select
            value={connectionInheritsAuthentication ? '' : connectionAuthentication}
            onValueChange={(value: SshAuthenticationType) => {
              setConnectionAuthenticationOverride(value);
              setEditorError('');
              setNewConnectionForm((form) => ({
                ...form,
                useSavedCredentials: value !== 'password',
                credential: 'none',
                inlinePassword: '',
                removeInlinePassword: false,
              }));
            }}
          >
            <SelectTrigger id="connection-authentication" className="w-full">
              <SelectValue placeholder="Inherit from folder" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="password">Password</SelectItem>
              <SelectItem value="sshKey">SSH Key</SelectItem>
              <SelectItem value="certificate">Certificate</SelectItem>
            </SelectContent>
          </Select>
        </div>
      ) : null}
      {newConnectionForm.protocol === 'ssh' ||
      isFileBrowserProtocol(newConnectionForm.protocol) ||
      newConnectionForm.protocol === 'rdp' ||
      newConnectionForm.protocol === 'vnc' ? (
        <ConnectionCredentialPicker
          connectionRequiresSshKey={connectionRequiresSshKey}
          newConnectionForm={newConnectionForm}
          setNewConnectionForm={setNewConnectionForm}
          connectionEditorMode={connectionEditorMode}
          connectionAuthentication={connectionAuthentication}
          setConnectionAuthenticationOverride={setConnectionAuthenticationOverride}
          connectionCredentialSelectionOptions={connectionCredentialSelectionOptions}
          connectionEditorCredentialSelectionComplete={connectionEditorCredentialSelectionComplete}
          connectionAuthenticationSelectionError={connectionAuthenticationSelectionError}
        />
      ) : null}
      {nativeQuickCredentialConnection && !newConnectionForm.useSavedCredentials ? (
        <p className="text-xs text-muted-foreground">
          Enter the temporary account in the protected window after connecting.
        </p>
      ) : null}
      {!nativeQuickCredentialConnection &&
      !newConnectionForm.useSavedCredentials &&
      (newConnectionForm.protocol === 'ssh' ||
        isFileBrowserProtocol(newConnectionForm.protocol) ||
        newConnectionForm.protocol === 'rdp') ? (
        <ConnectionInlineCredentials
          required={connectionCredentials.manualSshCredentialsRequired}
          setNewConnectionForm={setNewConnectionForm}
          newConnectionForm={newConnectionForm}
          editingConnectionHasInlineCredential={editingConnectionHasInlineCredential}
          nativeSavedConnection={nativeSavedConnection}
          editingConnectionId={editingConnectionId}
          nativeConnectionPassword={nativeConnectionPassword}
        />
      ) : null}
      {connectionRequiresSshKey ? (
        <Button
          className="justify-start px-0 text-xs"
          onClick={() =>
            setSshKeyEditor({
              username: newConnectionForm.username,
              fromConnection: true,
              authentication: connectionAuthentication === 'certificate' ? 'certificate' : 'sshKey',
            })
          }
          type="button"
          variant="link"
        >
          {connectionAuthentication === 'certificate' ? 'Add certificate…' : 'Add SSH key…'}
        </Button>
      ) : null}
      {canConfigureConnectionSshAutoSudo ? (
        <AutoSudoField
          id="connection-auto-sudo"
          mode={newConnectionForm.sshAutoSudo}
          onChange={(sshAutoSudo) =>
            setNewConnectionForm((form) => ({
              ...form,
              sshAutoSudo,
            }))
          }
          scope={connectionEditorMode === 'quick' ? 'quick' : 'connection'}
        />
      ) : null}
    </>
  );
}

function SshTerminalConnectionState({
  session,
  isSerial,
  onReconnect,
  onTrustHostKey,
  onEnterCredentials,
}: {
  session: Session;
  isSerial: boolean;
  onReconnect: (sessionId: string) => void;
  onTrustHostKey?: (sessionId: string, mismatch: NonNullable<Session['hostKeyMismatch']>) => void;
  onEnterCredentials?: (mode: 'account' | 'passphrase') => void;
}) {
  const replaceCertificate = useContext(SshCertificateEditorContext);
  const isConnecting = session.status === 'connecting';
  const isFailed = session.status === 'failed';
  const nativeProtocol = session.protocol === 'smb' ? 'SMB' : 'SSH';
  const hostKeyMismatch = !isSerial && isFailed ? session.hostKeyMismatch : undefined;
  if (isConnecting) {
    return terminalLoading(session, isSerial, nativeProtocol);
  }

  const protocol = isSerial ? 'Serial' : nativeProtocol;
  const title = isFailed ? `${protocol} connection failed` : `${protocol} session closed`;
  const replaceCredential = certificateReplacement(session, isSerial, replaceCertificate);
  const message = terminalDisconnectMessage(session, isSerial, Boolean(hostKeyMismatch));
  return (
    <div className="flex w-full max-w-2xl flex-col items-center text-center">
      <div
        className={`mb-5 grid size-14 place-items-center rounded-full border ${
          isFailed
            ? 'border-red-400/20 bg-red-400/10 text-red-300'
            : 'border-white/10 bg-white/[0.06] text-zinc-300'
        }`}
      >
        {isFailed ? <AlertCircle className="size-6" /> : <Terminal className="size-6" />}
      </div>
      <p className="font-mono text-[9px] uppercase tracking-[0.16em] text-zinc-500">
        {isSerial ? 'Serial terminal' : session.protocol === 'smb' ? 'SMB files' : 'Secure shell'}
      </p>
      <h3 className="mt-2 text-sm font-semibold text-zinc-100">{title}</h3>
      <p className="mt-2 max-w-xl break-words text-sm leading-relaxed text-zinc-400">{message}</p>
      {!isConnecting && !isSerial && onEnterCredentials ? (
        <div className="mt-4 flex flex-wrap justify-center gap-2">
          <Button onClick={() => onEnterCredentials('account')} size="sm" variant="secondary">
            Temporary credentials…
          </Button>
          <Button onClick={() => onEnterCredentials('passphrase')} size="sm" variant="secondary">
            Key passphrase…
          </Button>
        </div>
      ) : null}
      {replaceCredential ? (
        <Button className="mt-4" onClick={replaceCredential} size="sm" variant="secondary">
          Replace certificate…
        </Button>
      ) : null}
      <p className="mt-3 max-w-xl truncate font-mono text-[10px] text-zinc-600">
        {session.host || 'inherited target'}
      </p>
      {hostKeyMismatch ? (
        <div className="mt-5 w-full max-w-xl rounded-lg border border-amber-400/20 bg-amber-400/[0.06] p-4 text-left">
          <p className="text-xs font-semibold text-amber-200">Host key changed</p>
          <p className="mt-1 text-[11px] leading-relaxed text-amber-100/65">
            Only trust this key if you verified the server was rebuilt, rekeyed, or moved to a new
            host.
          </p>
          <div className="mt-3 grid gap-2 font-mono text-[10px]">
            <div className="grid gap-1 sm:grid-cols-[5rem_minmax(0,1fr)] sm:items-start sm:gap-3">
              <span className="text-zinc-500">Saved</span>
              <code className="break-all text-zinc-300">{hostKeyMismatch.expected}</code>
            </div>
            <div className="grid gap-1 sm:grid-cols-[5rem_minmax(0,1fr)] sm:items-start sm:gap-3">
              <span className="text-amber-300/70">Presented</span>
              <code className="break-all text-amber-100">{hostKeyMismatch.received}</code>
            </div>
          </div>
          <div className="mt-4 flex justify-end">
            <Button
              onClick={() => onTrustHostKey?.(session.id, hostKeyMismatch)}
              size="sm"
              variant="secondary"
            >
              <RefreshCcw data-icon="inline-start" />
              Trust new key & reconnect
            </Button>
          </div>
        </div>
      ) : (
        <Button
          className="mt-6"
          onClick={() => onReconnect(session.id)}
          size="sm"
          variant="secondary"
        >
          <RefreshCcw data-icon="inline-start" />
          Reconnect
        </Button>
      )}
    </div>
  );
}

function certificateReplacement(
  session: Session,
  isSerial: boolean,
  replace: ((id: string) => void) | null,
) {
  const { credentialId, error, status } = session;
  if (
    isSerial ||
    status !== 'failed' ||
    !credentialId ||
    !replace ||
    !requiresSshCertificateReplacement(error)
  )
    return undefined;
  return () => replace(credentialId);
}

function terminalDisconnectMessage(session: Session, isSerial: boolean, hostKeyMismatch: boolean) {
  return hostKeyMismatch
    ? 'The server identity changed. Verify the new fingerprint before trusting it.'
    : session.error ||
        (isSerial
          ? 'The serial port closed the session.'
          : 'The remote host closed the connection.');
}

function terminalLoading(session: Session, isSerial: boolean, nativeProtocol: string) {
  const protocol = protocolLabel(session.protocol) ?? (isSerial ? 'Serial' : nativeProtocol);
  const baudRate = isSerial ? session.serialSettings?.baudRate : undefined;
  return (
    <ConnectionLoading
      name={session.title}
      protocol={protocol}
      destination={session.host}
      inheritedTarget={Boolean(session.nodeId) && !isSerial}
      port={isSerial ? undefined : session.port}
      parameters={baudRate ? `${baudRate} baud` : undefined}
      status={session.error ?? (isSerial ? 'Opening serial port…' : 'Connecting…')}
      tunnelProgress={isSerial ? undefined : session.tunnelProgress}
    />
  );
}

function SshXtermSurface({
  session,
  isActive,
  isAuthorized,
  autoCopyOnSelect,
  onInput,
  onReconnect,
  onTrustHostKey,
  onEnterCredentials,
}: {
  session: Session;
  isActive: boolean;
  isAuthorized: boolean;
  autoCopyOnSelect: boolean;
  onInput: (sessionId: string, value: string, paste?: boolean) => void;
  onReconnect: (sessionId: string) => void;
  onTrustHostKey: (sessionId: string, mismatch: NonNullable<Session['hostKeyMismatch']>) => void;
  onEnterCredentials?: (mode: 'account' | 'passphrase') => void;
}) {
  const surfaceRef = useRef<HTMLDivElement>(null);
  const backendId = session.backendSessionId;
  const [linkPrompt, setLinkPrompt] = useState<{ backendId: string; url: string } | null>(null);
  if (
    linkPrompt &&
    (linkPrompt.backendId !== backendId ||
      session.status !== 'connected' ||
      !isActive ||
      !isAuthorized)
  ) {
    setLinkPrompt(null);
  }
  const terminalLink = linkPrompt?.url;
  useLayoutEffect(() => {
    const surface = surfaceRef.current;
    if (!surface || !backendId || session.status !== 'connected') return;
    const runtime = sshTerminal(backendId);
    runtime.attach(surface);
    const fit = () => runtime.fit();
    const observer = new ResizeObserver(fit);
    observer.observe(surface);
    let zoomFrame = 0;
    const fitAfterWindowResize = () => {
      cancelAnimationFrame(zoomFrame);
      // xterm updates its cell measurements after Chromium updates the display scale.
      zoomFrame = requestAnimationFrame(fit);
    };
    window.addEventListener('resize', fitAfterWindowResize);
    return () => {
      window.removeEventListener('resize', fitAfterWindowResize);
      cancelAnimationFrame(zoomFrame);
      observer.disconnect();
      runtime.detach();
    };
  }, [backendId, session.status]);
  useEffect(() => {
    if (!backendId || session.status !== 'connected') return;
    const runtime = sshTerminal(backendId);
    runtime.configure({
      active: isActive && isAuthorized,
      autoCopy: autoCopyOnSelect,
      input: (data, paste) => {
        if (isAuthorized) onInput(session.id, data, paste);
      },
      resize: (columns, rows) => {
        void window.wormhole?.resizeSshSession(backendId, columns, rows).catch(() => undefined);
      },
      copy: (text) => {
        void copyTextToClipboard(text).catch(() => undefined);
      },
      paste: async () => (await window.wormhole?.pasteClipboardToSsh(backendId))?.pasted ?? false,
      openLink: (url) => setLinkPrompt((current) => current ?? { backendId, url }),
    });
    runtime.fit();
  }, [backendId, session.id, session.status, isActive, isAuthorized, autoCopyOnSelect, onInput]);
  useEffect(() => {
    if (backendId && session.status === 'connected' && isActive && isAuthorized)
      sshTerminal(backendId).focus();
  }, [backendId, session.status, isActive, isAuthorized]);
  if (session.status !== 'connected')
    return (
      <div
        aria-label="SSH connection state"
        className="flex h-full min-h-0 min-w-0 flex-1 items-center justify-center overflow-auto bg-[#090909] px-6 py-10 text-zinc-100"
      >
        <SshTerminalConnectionState
          session={session}
          isSerial={false}
          onReconnect={onReconnect}
          onTrustHostKey={onTrustHostKey}
          onEnterCredentials={onEnterCredentials}
        />
      </div>
    );
  return (
    <>
      <div
        aria-label="Live SSH terminal"
        className="ssh-terminal h-full min-h-0 min-w-0 flex-1 overflow-hidden bg-[#090909]"
        ref={surfaceRef}
      />
      {terminalLink && backendId && isActive && isAuthorized ? (
        <TerminalLinkDialog
          key={terminalLink}
          url={terminalLink}
          onClose={() => setLinkPrompt(null)}
          onRestoreFocus={() => {
            if (surfaceRef.current) sshTerminal(backendId).focus();
          }}
        />
      ) : null}
    </>
  );
}

function SerialTerminalSurface({
  session,
  isActive,
  autoCopyOnSelect,
  onInput,
  onReconnect,
}: {
  session: Session;
  isActive: boolean;
  autoCopyOnSelect: boolean;
  onInput: (sessionId: string, value: string) => void;
  onReconnect: (sessionId: string) => void;
}) {
  return (
    <NativeTerminalSurface
      session={session}
      isActive={isActive}
      autoCopyOnSelect={autoCopyOnSelect}
      onInput={onInput}
      isSerial
      fallback={<SshTerminalConnectionState isSerial onReconnect={onReconnect} session={session} />}
    />
  );
}

function clearSftpCancelRequestsForTransfer(requests: Set<string>, transferId: string) {
  const prefix = `${transferId}\u0000`;
  for (const request of requests) {
    // This helper intentionally mutates its Set argument; it is not a React state updater.
    // react-doctor-disable-next-line react-doctor/no-side-effect-in-state-updater-function
    if (request.startsWith(prefix)) requests.delete(request);
  }
}

function clearSftpCancelRequestsForBrowser(
  requests: Set<string>,
  browser: Pick<SftpBrowserState, 'pendingTransfers'> | undefined,
) {
  for (const transferId of Object.keys(browser?.pendingTransfers ?? {})) {
    clearSftpCancelRequestsForTransfer(requests, transferId);
  }
}

// The pane tree and its drag, split, focus, and native-surface routing are one layout state machine.
// react-doctor-disable-next-line react-doctor/no-giant-component
function SessionsPage({
  autoCopyOnSelect,
  bitwardenUnlockPending,
  captureWebPreview,
  isAuthorized,
  vault,
  isWebSurfaceVisible,
  sessions,
  selectedSession,
  onBitwardenUnlockRequired,
  onCloseSession,
  onConnectRdp,
  onOpenSystemRdp,
  onDisconnectSession,
  onDisconnectAiAgent,
  onDuplicateSession,
  onCloseSftpBrowser,
  onOpenFileTransfer,
  onSelectSession,
  onOpenQuickConnect,
  onReconnectSession,
  onSftpLocalNavigate,
  onSftpOperation,
  onSftpTransfer,
  onSftpConflict,
  onSftpTransferCancel,
  onSftpTransferErrorClear,
  onSftpTransferRemove,
  onSftpNavigate,
  onSftpRefresh,
  onSshInput,
  onSerialInput,
  onTrustSshHostKey,
  onRetryRdp,
  onVncStatusChange,
}: {
  autoCopyOnSelect: boolean;
  bitwardenUnlockPending: boolean;
  captureWebPreview: boolean;
  isAuthorized: boolean;
  vault?: boolean;
  isWebSurfaceVisible: boolean;
  sessions: Session[];
  selectedSession?: Session;
  onBitwardenUnlockRequired: (sessionId: string, reason: string, retry: () => void) => void;
  onCloseSession: (id: string, preferredNextSessionId?: string) => void;
  onConnectRdp: (id: string) => void;
  onOpenSystemRdp: (id: string) => void;
  onDisconnectSession: (id: string) => void;
  onDisconnectAiAgent: (id: string) => void;
  onDuplicateSession: (id: string) => void;
  onCloseSftpBrowser: (id: string) => void;
  onOpenFileTransfer: (id: string) => void;
  onSelectSession: (id: string) => void;
  onOpenQuickConnect: () => void;
  onReconnectSession: (id: string, manualMode?: 'account' | 'passphrase') => void;
  onSftpLocalNavigate: (sessionId: string, path: string) => void;
  onSftpOperation: (
    sessionId: string,
    pane: SftpPaneKind,
    operation: SftpOperation,
    path: string,
    destinationPath?: string,
  ) => void;
  onSftpTransfer: (
    sessionId: string,
    direction: SftpTransferDirection,
    destinationPath: string,
    items: SftpTransferItem[],
  ) => void;
  onSftpConflict: (
    sessionId: string,
    transferId: string,
    itemId: string,
    decision: 'overwrite' | 'skip',
    applyToAll: boolean,
  ) => void;
  onSftpTransferCancel: (sessionId: string, transferId: string, itemId: string) => void;
  onSftpTransferErrorClear: (sessionId: string) => void;
  onSftpTransferRemove: (sessionId: string, transferId: string, itemId: string) => void;
  onSftpNavigate: (sessionId: string, path: string) => void;
  onSftpRefresh: (id: string) => void;
  onSshInput: (sessionId: string, value: string, paste?: boolean) => void;
  onSerialInput: (sessionId: string, value: string) => void;
  onTrustSshHostKey: (sessionId: string, mismatch: NonNullable<Session['hostKeyMismatch']>) => void;
  onRetryRdp: (id: string, manualCredentials?: boolean) => void;
  onVncStatusChange: (
    sessionId: string,
    status: Session['status'],
    manualPassword?: boolean,
  ) => void;
}) {
  const workspace = useRef<HTMLElement>(null);
  const restoringTabMenuFocus = useRef(false);
  function restoreMenuFocus() {
    // Radix restores focus synchronously after onCloseAutoFocus returns.
    restoringTabMenuFocus.current = true;
    queueMicrotask(() => {
      restoringTabMenuFocus.current = false;
    });
  }
  const [bitwardenOpenSessionId, setBitwardenOpenSessionId] = useState('');
  useEffect(() => {
    return window.wormhole?.onBitwardenPopupState((state) => {
      setBitwardenOpenSessionId(state.open ? state.sessionId : '');
    });
  }, []);
  const [layout, setLayout] = useState<SessionLayoutState>(() =>
    createSessionLayout(
      sessions.map((session) => session.id),
      selectedSession?.id,
    ),
  );
  const [draggedSessionId, setDraggedSessionId] = useState('');
  const [resizingSplitId, setResizingSplitId] = useState('');
  const [dropPreview, setDropPreview] = useState<{
    paneId: string;
    edge?: SessionLayoutEdge;
    tabIndex?: number;
  } | null>(null);
  const sessionIdsKey = JSON.stringify(sessions.map((session) => session.id));
  const sessionIds = useMemo(() => JSON.parse(sessionIdsKey) as string[], [sessionIdsKey]);
  const currentLayout = useMemo(
    () => reconcileSessionLayout(layout, sessionIds, selectedSession?.id),
    [layout, selectedSession?.id, sessionIds],
  );

  // Forget removed identities even if a later session reuses the same ID.
  if (layout !== currentLayout) setLayout(currentLayout);
  if (draggedSessionId && !sessionIds.includes(draggedSessionId)) {
    setDraggedSessionId('');
    setDropPreview(null);
  }

  function updateLayout(updater: (current: SessionLayoutState) => SessionLayoutState) {
    setLayout((current) =>
      updater(reconcileSessionLayout(current, sessionIds, selectedSession?.id)),
    );
  }

  const panes = sessionPanes(currentLayout.root);
  const rects = sessionPaneRects(currentLayout.root);
  const dividers = sessionSplitDividers(currentLayout.root);
  const rectByPane = new Map(rects.map((rect) => [rect.paneId, rect]));
  const sessionById = new Map(sessions.map((session) => [session.id, session]));
  const paneBySessionId = new Map(
    panes.flatMap((pane) => pane.tabs.map((sessionId) => [sessionId, pane] as const)),
  );
  const selectedTabId = selectedSession?.id;
  const selectedPaneId = currentLayout.activePaneId;
  const [sessionTabSearchOpen, setSessionTabSearchOpen] = useState(false);
  const hasNativeRdp =
    window.wormhole?.platform === 'win32' &&
    panes.some(({ activeSessionId }) => {
      const session = sessionById.get(activeSessionId);
      return (
        session?.protocol === 'rdp' &&
        session.rdpStatus === 'connected' &&
        !session.rdpExternal &&
        session.rdpBackend !== 'freerdp'
      );
    });

  function findSessionTabScrollTarget(id: string) {
    const tab = workspace.current?.querySelector<HTMLElement>(
      `[data-session-tab-id="${CSS.escape(id)}"]`,
    );
    const chip = tab?.closest<HTMLElement>('[data-session-tab-index]');
    const strip = tab?.closest<HTMLElement>('[data-session-tab-bar]');
    return tab && chip && strip ? { tab, chip, strip } : undefined;
  }

  useLayoutEffect(() => {
    const target = selectedTabId ? findSessionTabScrollTarget(selectedTabId) : undefined;
    if (target) return keepHorizontalItemVisible(target.strip, target.chip);
  }, [selectedPaneId, selectedTabId]);

  function focusSessionTab(id: string) {
    const target = findSessionTabScrollTarget(id);
    if (!target) return false;
    target.tab.focus({ preventScroll: true });
    if (document.activeElement !== target.tab) return false;
    revealHorizontalItem(target.strip, target.chip);
    return true;
  }

  function activateSession(paneId: string, sessionId: string) {
    updateLayout((current) => selectSession(current, paneId, sessionId));
    onSelectSession(sessionId);
  }

  function closePaneSession(pane: SessionPane, sessionId: string) {
    const index = pane.tabs.indexOf(sessionId);
    const preferredNextSessionId =
      pane.tabs[index + 1] ??
      pane.tabs[index - 1] ??
      panes.find((candidate) => candidate.id !== pane.id)?.activeSessionId;
    onCloseSession(sessionId, preferredNextSessionId);
  }

  function finishDrop(sessionId: string) {
    if (!sessionIds.includes(sessionId) || !dropPreview) {
      setDraggedSessionId('');
      setDropPreview(null);
      return;
    }
    updateLayout((current) =>
      dropPreview.edge
        ? splitSession(current, dropPreview.paneId, dropPreview.edge, sessionId)
        : moveSession(current, dropPreview.paneId, sessionId, dropPreview.tabIndex),
    );
    onSelectSession(sessionId);
    setDraggedSessionId('');
    setDropPreview(null);
  }

  function restoreFullView(sessionId: string) {
    updateLayout((current) => restoreSessionFullView(current, sessionId));
    onSelectSession(sessionId);
  }

  function updateDropPreview(event: DragEvent<HTMLElement>) {
    const sessionId = draggedSessionId || event.dataTransfer.getData('text/wormhole-session');
    if (!sessionId) return;
    const bounds = event.currentTarget.getBoundingClientRect();
    const x = ((event.clientX - bounds.left) / bounds.width) * 100;
    const y = ((event.clientY - bounds.top) / bounds.height) * 100;
    const rect = rects.find(
      (candidate) =>
        x >= candidate.x &&
        x <= candidate.x + candidate.width &&
        y >= candidate.y &&
        y <= candidate.y + candidate.height,
    );
    if (!rect) return;
    event.preventDefault();
    if ((event.target as HTMLElement).closest('[data-session-tab-bar]')) {
      const tab = (event.target as HTMLElement).closest<HTMLElement>('[data-session-tab-index]');
      setDropPreview({
        paneId: rect.paneId,
        tabIndex: tab ? Number(tab.dataset.sessionTabIndex) : undefined,
      });
      return;
    }
    if (!canSplitSession(currentLayout, rect.paneId, sessionId)) {
      event.dataTransfer.dropEffect = 'none';
      setDropPreview(null);
      return;
    }
    const localX = (x - rect.x) / rect.width;
    const localY = (y - rect.y) / rect.height;
    const distances: Array<[SessionLayoutEdge, number]> = [
      ['left', localX],
      ['right', 1 - localX],
      ['top', localY],
      ['bottom', 1 - localY],
    ];
    distances.sort((left, right) => left[1] - right[1]);
    setDropPreview({ paneId: rect.paneId, edge: distances[0][0] });
  }

  function keyboardMove(
    event: ReactKeyboardEvent<HTMLButtonElement>,
    pane: SessionPane,
    sessionId: string,
  ) {
    const edgeByKey: Partial<Record<string, SessionLayoutEdge>> = {
      ArrowLeft: 'left',
      ArrowRight: 'right',
      ArrowUp: 'top',
      ArrowDown: 'bottom',
    };
    if (event.altKey && event.shiftKey && edgeByKey[event.key]) {
      event.preventDefault();
      const edge = edgeByKey[event.key]!;
      updateLayout((current) => splitSession(current, pane.id, edge, sessionId));
      onSelectSession(sessionId);
      return;
    }
    if (!event.altKey && (event.key === 'ArrowLeft' || event.key === 'ArrowRight')) {
      event.preventDefault();
      const offset = event.key === 'ArrowLeft' ? -1 : 1;
      const index = pane.tabs.indexOf(sessionId);
      const next = pane.tabs[(index + offset + pane.tabs.length) % pane.tabs.length];
      focusSessionTab(next);
    }
  }

  return (
    <section
      aria-label="Session pane workspace"
      className="relative min-h-0 min-w-0 flex-1 overflow-hidden"
      onDragLeave={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget as Node | null)) setDropPreview(null);
      }}
      onDragOver={updateDropPreview}
      onDrop={(event) => {
        event.preventDefault();
        finishDrop(draggedSessionId || event.dataTransfer.getData('text/wormhole-session'));
      }}
      ref={workspace}
    >
      {isAuthorized ? (
        <div
          className="absolute top-0 left-0 z-40 flex h-[var(--workspace-sidebar-heading-height)] items-center pl-[var(--workspace-canvas-gutter)]"
          data-session-tab-bar=""
        >
          <SessionTabSearch
            activeTabId={selectedSession?.id}
            clipNativeRdp={hasNativeRdp}
            onOpenChange={setSessionTabSearchOpen}
            onSelect={focusSessionTab}
            renderIcon={(session) => <ProtocolIcon protocol={session.protocol} />}
            tabs={sessions}
          />
        </div>
      ) : null}
      {panes.length === 0 ? (
        <section
          className="workspace-canvas-frame session-canvas flex flex-col items-center justify-center overflow-auto p-8 text-center"
          data-session-canvas=""
        >
          <h2 className="text-lg font-semibold tracking-tight">No active sessions</h2>
          <p className="mb-5 mt-2 max-w-sm text-xs leading-relaxed text-muted-foreground">
            Pick a connection from the tree or use Quick Connect to start a session.
          </p>
          <Button className="rounded-full" onClick={onOpenQuickConnect}>
            <Zap data-icon="inline-start" />
            Quick Connect
          </Button>
        </section>
      ) : null}
      {panes.map((pane, paneIndex) => {
        const rect = rectByPane.get(pane.id)!;
        const tabIds = pane.tabs.map((id) => `session-tab-${encodeURIComponent(id)}`);
        return (
          <SessionPaneChrome
            dropEdge={dropPreview?.paneId === pane.id ? dropPreview.edge : undefined}
            dropTarget={dropPreview?.paneId === pane.id && !dropPreview.edge}
            key={pane.id}
            onActivate={() => updateLayout((current) => focusSessionPane(current, pane.id))}
            rect={rect}
            reserveSearchSpace={paneIndex === 0}
          >
            {/* Only the tab triggers belong to the tablist. Keep the interleaved actions separate. */}
            <div
              aria-label="Pane tabs"
              aria-owns={tabIds.join(' ')}
              className="pointer-events-none absolute inset-0"
              role="tablist"
            />
            {pane.tabs.map((sessionId, tabIndex) => {
              const session = sessionById.get(sessionId);
              if (!session) return null;
              const active = sessionId === pane.activeSessionId;
              const tabPresentation = sessionTabPresentation(session, active);
              return (
                <SessionTabContextMenu
                  key={session.id}
                  onClose={() => closePaneSession(pane, session.id)}
                  onDisconnect={() => onDisconnectSession(session.id)}
                  onDisconnectAiAgent={() => onDisconnectAiAgent(session.id)}
                  onDuplicate={() => onDuplicateSession(session.id)}
                  onFileTransfer={() => onOpenFileTransfer(session.id)}
                  onOpenSystemRdp={() => onOpenSystemRdp(session.id)}
                  onReconnect={() => onReconnectSession(session.id)}
                  onRestoreFullView={
                    panes.length > 1 ? () => restoreFullView(session.id) : undefined
                  }
                  restoringFocus={restoringTabMenuFocus}
                  onRestoreMenuFocus={restoreMenuFocus}
                  session={session}
                >
                  <div
                    role="group"
                    aria-label={session.title}
                    className={`group/session-tab relative flex h-[var(--session-tab-pill-height)] min-w-24 max-w-[18rem] shrink-0 rounded-full ${tabPresentation.className}`}
                    data-session-tab-index={tabIndex}
                    onMouseDown={(event) => {
                      if (event.button !== 1) return;
                      event.preventDefault();
                    }}
                    onAuxClick={(event) => {
                      if (event.button !== 1) return;
                      event.preventDefault();
                      event.stopPropagation();
                      closePaneSession(pane, session.id);
                    }}
                  >
                    <TextTooltip
                      text={`${session.title}\n${tabPresentation.accessLabel}Drag to another tab bar to move, or to a pane edge to split. Alt+Shift+Arrow also splits.`}
                      clipNativeRdp={hasNativeRdp}
                    >
                      <button
                        aria-label={`${session.title}. ${tabPresentation.accessLabel}Drag to a pane edge to split.`}
                        aria-selected={active}
                        className="flex min-w-0 flex-1 cursor-grab items-center gap-2 rounded-full pl-3 pr-2 text-left !text-xs font-medium outline-none aria-selected:font-semibold focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
                        data-session-tab-id={session.id}
                        draggable
                        id={tabIds[tabIndex]}
                        onClick={() => activateSession(pane.id, session.id)}
                        onDragEnd={() => {
                          setDraggedSessionId('');
                          setDropPreview(null);
                        }}
                        onDragStart={(event) => {
                          event.dataTransfer.effectAllowed = 'move';
                          event.dataTransfer.setData('text/wormhole-session', session.id);
                          setSessionTabDragImage(event);
                          setDraggedSessionId(session.id);
                          activateSession(pane.id, session.id);
                        }}
                        onFocus={() => activateSession(pane.id, session.id)}
                        onKeyDown={(event) => keyboardMove(event, pane, session.id)}
                        onDoubleClick={() => {
                          if (panes.length > 1) restoreFullView(session.id);
                        }}
                        role="tab"
                        tabIndex={active ? 0 : -1}
                        type="button"
                      >
                        <span aria-hidden="true" className="shrink-0">
                          {tabPresentation.aiAccessible ? (
                            <Bot size={15} />
                          ) : (
                            <ProtocolIcon protocol={session.protocol} />
                          )}
                        </span>
                        <span className="truncate">{session.title}</span>
                      </button>
                    </TextTooltip>
                    <div className="flex shrink-0 items-center pr-1">
                      {session.canTransfer && session.status === 'connected' ? (
                        <IconButton
                          className={`size-6 rounded-full text-muted-foreground [&_svg]:size-3 ${active ? '' : '[@media(hover:hover)]:opacity-0 group-hover/session-tab:opacity-100 group-focus-within/session-tab:opacity-100'}`}
                          clipNativeRdp={hasNativeRdp}
                          label={`Open file transfer in new tab for ${session.title}`}
                          onClick={() => onOpenFileTransfer(session.id)}
                        >
                          <ArrowRightLeft />
                        </IconButton>
                      ) : null}
                      <IconButton
                        className="size-6 rounded-full text-muted-foreground hover:text-foreground [&_svg]:size-3"
                        clipNativeRdp={hasNativeRdp}
                        label={`Close ${session.title}`}
                        onClick={() => closePaneSession(pane, session.id)}
                      >
                        <X />
                      </IconButton>
                    </div>
                  </div>
                </SessionTabContextMenu>
              );
            })}
          </SessionPaneChrome>
        );
      })}

      {sessions.map((session) => {
        const pane = paneBySessionId.get(session.id);
        const rect = pane ? rectByPane.get(pane.id) : undefined;
        const active = Boolean(pane && rect && pane.activeSessionId === session.id);
        return (
          <div
            aria-hidden={!active}
            className="session-surface absolute min-h-0 min-w-0 overflow-hidden"
            data-wormhole-shortcuts-disabled=""
            key={session.id}
            onKeyDownCapture={(event) => markWormholeShortcutSuppressed(event.nativeEvent)}
            onPointerDownCapture={() => {
              if (pane) activateSession(pane.id, session.id);
            }}
            style={sessionSurfaceStyle(rect, active, session.protocol)}
          >
            {session.mcpAccessible && session.mcpAccessError ? (
              <p
                className="absolute inset-x-3 top-3 z-10 rounded-md border border-destructive/30 bg-background px-3 py-2 text-xs text-destructive"
                role="alert"
              >
                {session.mcpAccessError}
              </p>
            ) : null}
            <SessionSurface
              vault={vault}
              autoCopyOnSelect={autoCopyOnSelect}
              bitwardenOpen={bitwardenOpenSessionId === session.id}
              bitwardenUnlockPending={bitwardenUnlockPending}
              captureWebPreview={captureWebPreview}
              isActive={active}
              isAuthorized={isAuthorized}
              nativeSurfaceActive={
                active &&
                isWebSurfaceVisible &&
                !draggedSessionId &&
                !resizingSplitId &&
                (!sessionTabSearchOpen || session.protocol === 'rdp')
              }
              onBitwardenUnlockRequired={onBitwardenUnlockRequired}
              onCloseSftpBrowser={onCloseSftpBrowser}
              onConnectRdp={onConnectRdp}
              onOpenSystemRdp={onOpenSystemRdp}
              onReconnectSession={onReconnectSession}
              onRetryRdp={onRetryRdp}
              onSerialInput={onSerialInput}
              onSftpConflict={onSftpConflict}
              onSftpLocalNavigate={onSftpLocalNavigate}
              onSftpNavigate={onSftpNavigate}
              onSftpOperation={onSftpOperation}
              onSftpRefresh={onSftpRefresh}
              onSftpTransfer={onSftpTransfer}
              onSftpTransferCancel={onSftpTransferCancel}
              onSftpTransferErrorClear={onSftpTransferErrorClear}
              onSftpTransferRemove={onSftpTransferRemove}
              onSshInput={onSshInput}
              onTrustSshHostKey={onTrustSshHostKey}
              onVncStatusChange={onVncStatusChange}
              session={session}
            />
          </div>
        );
      })}

      {dividers.map((divider) => (
        <SessionSplitHandle
          divider={divider}
          key={divider.splitId}
          onResizeEnd={() => setResizingSplitId('')}
          onResizeStart={() => setResizingSplitId(divider.splitId)}
          onRatioChange={(ratio) =>
            updateLayout((current) => setSessionSplitRatio(current, divider.splitId, ratio))
          }
        />
      ))}

      <p aria-live="polite" className="sr-only">
        {dropPreview?.edge
          ? `Drop to split ${dropPreview.edge}`
          : dropPreview
            ? 'Drop to move this tab into the pane'
            : ''}
      </p>
    </section>
  );
}

function setSessionTabDragImage(event: DragEvent<HTMLButtonElement>) {
  const pill = event.currentTarget.closest<HTMLElement>('[data-session-tab-index]');
  if (!pill) return;
  const bounds = pill.getBoundingClientRect();
  const image = pill.cloneNode(true) as HTMLElement;
  image.inert = true;
  image.querySelector('[data-session-tab-id]')?.removeAttribute('id');
  const { backgroundColor, color } = getComputedStyle(pill);
  Object.assign(image.style, {
    position: 'fixed',
    inset: '0 auto auto 0',
    width: `${bounds.width}px`,
    backgroundColor,
    color,
  });
  // Chromium snapshots the full pill outside the scrolling tab strip.
  document.body.append(image);
  requestAnimationFrame(() => image.remove());
  event.dataTransfer.setDragImage(
    image,
    Math.round(event.clientX - bounds.left),
    Math.round(event.clientY - bounds.top),
  );
}

function SessionSplitHandle({
  divider,
  onRatioChange,
  onResizeEnd,
  onResizeStart,
}: {
  divider: SessionSplitDivider;
  onRatioChange: (ratio: number) => void;
  onResizeEnd: () => void;
  onResizeStart: () => void;
}) {
  const horizontal = divider.orientation === 'horizontal';
  const style: CSSProperties = horizontal
    ? {
        left: `calc(${divider.x + divider.width * divider.ratio}% - 3px)`,
        top: `${divider.y}%`,
        width: '6px',
        height: `${divider.height}%`,
      }
    : {
        left: `${divider.x}%`,
        top: `calc(${divider.y + divider.height * divider.ratio}% - 3px)`,
        width: `${divider.width}%`,
        height: '6px',
      };

  function updateFromPointer(event: React.PointerEvent<HTMLDivElement>) {
    if (!event.currentTarget.hasPointerCapture(event.pointerId)) return;
    const bounds = event.currentTarget.parentElement?.getBoundingClientRect();
    if (!bounds || bounds.width < 1 || bounds.height < 1) return;
    const position = horizontal
      ? ((event.clientX - bounds.left) / bounds.width) * 100
      : ((event.clientY - bounds.top) / bounds.height) * 100;
    const origin = horizontal ? divider.x : divider.y;
    const size = horizontal ? divider.width : divider.height;
    onRatioChange((position - origin) / size);
  }

  return (
    <div
      aria-label={`Resize ${horizontal ? 'left and right' : 'top and bottom'} session panes`}
      aria-orientation={horizontal ? 'vertical' : 'horizontal'}
      aria-valuemax={85}
      aria-valuemin={15}
      aria-valuenow={Math.round(divider.ratio * 100)}
      className={`absolute z-30 touch-none bg-transparent outline-none after:absolute after:bg-border hover:after:bg-primary focus-visible:after:bg-primary ${horizontal ? 'cursor-col-resize after:inset-y-0 after:left-[2px] after:w-px' : 'cursor-row-resize after:inset-x-0 after:top-[2px] after:h-px'}`}
      onKeyDown={(event) => {
        const decrease = horizontal ? event.key === 'ArrowLeft' : event.key === 'ArrowUp';
        const increase = horizontal ? event.key === 'ArrowRight' : event.key === 'ArrowDown';
        if (!decrease && !increase) return;
        event.preventDefault();
        onRatioChange(divider.ratio + (decrease ? -0.05 : 0.05));
      }}
      onPointerDown={(event) => {
        onResizeStart();
        event.currentTarget.setPointerCapture(event.pointerId);
        updateFromPointer(event);
      }}
      onPointerCancel={onResizeEnd}
      onPointerUp={(event) => {
        if (event.currentTarget.hasPointerCapture(event.pointerId)) {
          event.currentTarget.releasePointerCapture(event.pointerId);
        }
        onResizeEnd();
      }}
      onPointerMove={updateFromPointer}
      role="separator"
      style={style}
      tabIndex={0}
    />
  );
}

function sessionSurfaceStyle(
  rect: SessionPaneRect | undefined,
  active: boolean,
  protocol: Protocol,
): CSSProperties {
  if (!rect) {
    return {
      left: 0,
      top: 0,
      width: 1,
      height: 1,
      visibility: 'hidden',
      pointerEvents: 'none',
    };
  }
  const { left, right, bottom, borderTopLeftRadius } = sessionCanvasEdges(rect);
  const canvasOffset = 'var(--workspace-canvas-offset)';
  // The browser and terminal fill the canvas; other session panels retain their own inset.
  const inset = protocol === 'ssh' || protocol === 'http' || protocol === 'https' ? 0 : 4;
  return {
    left: `calc(${rect.x}% + ${left} + ${inset}px)`,
    top: `calc(${rect.y}% + ${canvasOffset} + ${inset}px)`,
    width: `max(0px, calc(${rect.width}% - ${left} - ${right} - ${inset * 2}px))`,
    height: `max(0px, calc(${rect.height}% - ${canvasOffset} - ${bottom} - ${inset * 2}px))`,
    borderRadius: inset ? 'var(--workspace-canvas-radius)' : borderTopLeftRadius,
    visibility: active ? 'visible' : 'hidden',
    pointerEvents: active ? 'auto' : 'none',
    zIndex: active ? 10 : 0,
  };
}

function sessionCanvasEdges(rect: SessionPaneRect) {
  const gutter = 'var(--workspace-canvas-gutter)';
  // Leave room for internal split handles, but not at the window edges. Percentages
  // are calculated recursively, so allow for rounding when checking the far edges.
  return {
    left: rect.x > 0 ? gutter : '0px',
    right: rect.x + rect.width < 100 - 1e-6 ? gutter : '0px',
    bottom: rect.y + rect.height < 100 - 1e-6 ? gutter : '0px',
    borderTopLeftRadius: rect.x > 0 || rect.y > 0 ? '0px' : undefined,
  };
}

function SessionPaneChrome({
  children,
  dropEdge,
  dropTarget,
  onActivate,
  rect,
  reserveSearchSpace,
}: {
  children: ReactNode;
  dropEdge?: SessionLayoutEdge;
  dropTarget: boolean;
  onActivate: () => void;
  rect: SessionPaneRect;
  reserveSearchSpace?: boolean;
}) {
  const stripRef = useRef<HTMLDivElement>(null);
  const listRef = useRef<HTMLDivElement>(null);

  useLayoutEffect(() => {
    const strip = stripRef.current;
    const list = listRef.current;
    if (!strip || !list) return;
    const syncFade = () => {
      const remaining = strip.scrollWidth - strip.clientWidth - strip.scrollLeft;
      strip.toggleAttribute('data-fade-left', strip.scrollLeft > 1);
      strip.toggleAttribute('data-fade-right', remaining > 1);
    };
    syncFade();
    strip.addEventListener('scroll', syncFade, { passive: true });
    const resize = new ResizeObserver(syncFade);
    resize.observe(strip);
    resize.observe(list);
    return () => {
      strip.removeEventListener('scroll', syncFade);
      resize.disconnect();
    };
  }, []);

  return (
    <div
      aria-label={`Session pane ${rect.paneId}`}
      className="pointer-events-none absolute"
      role="group"
      style={{
        left: `${rect.x}%`,
        top: `${rect.y}%`,
        width: `${rect.width}%`,
        height: `${rect.height}%`,
      }}
    >
      <div
        className="workspace-canvas-frame session-canvas overflow-hidden"
        data-session-canvas=""
        style={sessionCanvasEdges(rect)}
      >
        {dropEdge ? <SessionDropPreview edge={dropEdge} /> : null}
      </div>
      <div
        className={`compact-scroll-strip session-tab-strip pointer-events-auto absolute inset-x-[var(--workspace-canvas-gutter)] top-0 z-30 max-h-full min-w-0 rounded-lg ${reserveSearchSpace ? 'ml-9' : ''} ${dropTarget ? 'bg-primary/20 ring-2 ring-inset ring-primary' : ''}`}
        data-session-tab-bar=""
        onFocusCapture={onActivate}
        onPointerDown={onActivate}
        ref={stripRef}
      >
        <div className="session-tab-list flex shrink-0" ref={listRef}>
          {children}
        </div>
      </div>
    </div>
  );
}

function SessionDropPreview({ edge }: { edge: SessionLayoutEdge }) {
  const previewBounds = {
    left: 'inset-y-0 left-0 w-1/2',
    right: 'inset-y-0 right-0 w-1/2',
    top: 'inset-x-0 top-0 h-1/2',
    bottom: 'inset-x-0 bottom-0 h-1/2',
  };
  return (
    <div
      aria-hidden="true"
      className={`absolute z-40 grid place-items-center border-2 border-primary bg-primary/20 text-xs font-semibold uppercase tracking-wider text-primary ${previewBounds[edge]}`}
      data-session-drop-preview=""
    >
      Split {edge}
    </div>
  );
}

function SessionSurfaceFallback({ session, onShown }: { session: Session; onShown?: () => void }) {
  useLayoutEffect(() => onShown?.(), [onShown]);
  return (
    <div className="grid h-full place-items-center overflow-auto bg-canvas p-5">
      {session.protocol === 'vnc' ? (
        <ConnectionLoading
          destination={session.host}
          inheritedTarget={Boolean(session.nodeId)}
          name={session.title}
          port={session.port ?? (session.nodeId ? undefined : 5900)}
          protocol="VNC"
          status="Connecting to VNC…"
          tunnelProgress={session.tunnelProgress}
        />
      ) : (
        <BrowserConnectionLoading session={session} />
      )}
    </div>
  );
}

function BrowserSessionSurface(props: ComponentProps<typeof WebSurface> & { session: Session }) {
  const [fallbackShown, setFallbackShown] = useState(false);
  const rememberFallback = useCallback(() => setFallbackShown(true), []);

  return (
    <Suspense
      fallback={<SessionSurfaceFallback onShown={rememberFallback} session={props.session} />}
    >
      <WebSurface {...props} loadingFallbackShown={fallbackShown} />
    </Suspense>
  );
}

function SessionSurface(props: Parameters<typeof SessionSurfaceContent>[0]) {
  const { session, onReconnectSession, onTrustSshHostKey } = props;
  const fileBrowser = isFileBrowserProtocol(session.protocol);
  if (!fileBrowser && session.protocol !== 'ssh' && session.protocol !== 'serial') {
    return <SessionSurfaceContent {...props} />;
  }

  const hasFileBrowser = fileBrowser && Boolean(session.sftp);
  const pending =
    session.status === 'connecting' && !hasFileBrowser ? (
      <SshTerminalConnectionState
        isSerial={session.protocol === 'serial'}
        onReconnect={onReconnectSession}
        onTrustHostKey={onTrustSshHostKey}
        session={session}
      />
    ) : null;
  return (
    <ConnectionTransition
      connected={fileBrowser ? hasFileBrowser : session.status === 'connected'}
      pending={pending}
    >
      {pending === null ? <SessionSurfaceContent {...props} /> : null}
    </ConnectionTransition>
  );
}

function SessionSurfaceContent({
  autoCopyOnSelect,
  bitwardenOpen,
  bitwardenUnlockPending,
  captureWebPreview,
  isActive,
  isAuthorized,
  vault,
  nativeSurfaceActive,
  onBitwardenUnlockRequired,
  onCloseSftpBrowser,
  onConnectRdp,
  onOpenSystemRdp,
  onReconnectSession,
  onRetryRdp,
  onSerialInput,
  onSftpConflict,
  onSftpLocalNavigate,
  onSftpNavigate,
  onSftpOperation,
  onSftpRefresh,
  onSftpTransfer,
  onSftpTransferCancel,
  onSftpTransferErrorClear,
  onSftpTransferRemove,
  onSshInput,
  onTrustSshHostKey,
  onVncStatusChange,
  session,
}: {
  autoCopyOnSelect: boolean;
  bitwardenOpen: boolean;
  bitwardenUnlockPending: boolean;
  captureWebPreview: boolean;
  isActive: boolean;
  isAuthorized: boolean;
  vault?: boolean;
  nativeSurfaceActive: boolean;
  session: Session;
  onBitwardenUnlockRequired: (sessionId: string, reason: string, retry: () => void) => void;
  onCloseSftpBrowser: (id: string) => void;
  onConnectRdp: (id: string) => void;
  onOpenSystemRdp: (id: string) => void;
  onReconnectSession: (id: string, manualMode?: 'account' | 'passphrase') => void;
  onRetryRdp: (id: string, manualCredentials?: boolean) => void;
  onSerialInput: (sessionId: string, value: string) => void;
  onSftpConflict: (
    sessionId: string,
    transferId: string,
    itemId: string,
    decision: 'overwrite' | 'skip',
    applyToAll: boolean,
  ) => void;
  onSftpLocalNavigate: (sessionId: string, path: string) => void;
  onSftpNavigate: (sessionId: string, path: string) => void;
  onSftpOperation: (
    sessionId: string,
    pane: SftpPaneKind,
    operation: SftpOperation,
    path: string,
    destinationPath?: string,
  ) => void;
  onSftpRefresh: (id: string) => void;
  onSftpTransfer: (
    sessionId: string,
    direction: SftpTransferDirection,
    destinationPath: string,
    items: SftpTransferItem[],
  ) => void;
  onSftpTransferCancel: (sessionId: string, transferId: string, itemId: string) => void;
  onSftpTransferErrorClear: (sessionId: string) => void;
  onSftpTransferRemove: (sessionId: string, transferId: string, itemId: string) => void;
  onSshInput: (sessionId: string, value: string, paste?: boolean) => void;
  onTrustSshHostKey: (sessionId: string, mismatch: NonNullable<Session['hostKeyMismatch']>) => void;
  onVncStatusChange: (
    sessionId: string,
    status: Session['status'],
    manualPassword?: boolean,
  ) => void;
}) {
  if (isFileBrowserProtocol(session.protocol)) {
    if (!session.sftp)
      return (
        <div
          aria-label={`${protocolLabel(session.protocol)} connection state`}
          className="flex h-full min-h-0 min-w-0 flex-1 items-center justify-center overflow-auto bg-[#090909] px-6 py-10 text-zinc-100"
        >
          <SshTerminalConnectionState
            isSerial={false}
            onReconnect={onReconnectSession}
            onTrustHostKey={onTrustSshHostKey}
            onEnterCredentials={
              vault && session.protocol === 'sftp'
                ? (mode) => onReconnectSession(session.id, mode)
                : undefined
            }
            session={session}
          />
        </div>
      );
    return (
      <SftpBrowserSurface
        allowConfirmation={isActive && isAuthorized}
        onClose={() => onCloseSftpBrowser(session.id)}
        onConflict={(transferId, itemId, decision, applyToAll) =>
          onSftpConflict(session.id, transferId, itemId, decision, applyToAll)
        }
        onLocalNavigate={(path) => onSftpLocalNavigate(session.id, path)}
        onNavigate={(path) => onSftpNavigate(session.id, path)}
        onOperation={(pane, operation, path, destinationPath) =>
          onSftpOperation(session.id, pane, operation, path, destinationPath)
        }
        onRefresh={(pane) =>
          pane === 'local'
            ? onSftpLocalNavigate(session.id, session.sftp?.local?.path ?? '')
            : onSftpRefresh(session.id)
        }
        onTransfer={(direction, destinationPath, items) =>
          onSftpTransfer(session.id, direction, destinationPath, items)
        }
        onTransferCancel={(transferId, itemId) =>
          onSftpTransferCancel(session.id, transferId, itemId)
        }
        onTransferErrorClear={() => onSftpTransferErrorClear(session.id)}
        onTransferRemove={(transferId, itemId) =>
          onSftpTransferRemove(session.id, transferId, itemId)
        }
        session={session}
      />
    );
  }
  if (session.protocol === 'ssh') {
    return (
      <SshXtermSurface
        isAuthorized={isAuthorized}
        autoCopyOnSelect={autoCopyOnSelect}
        isActive={isActive}
        onInput={onSshInput}
        onReconnect={onReconnectSession}
        onTrustHostKey={onTrustSshHostKey}
        onEnterCredentials={vault ? (mode) => onReconnectSession(session.id, mode) : undefined}
        session={session}
      />
    );
  }
  if (session.protocol === 'serial') {
    return (
      <SerialTerminalSurface
        autoCopyOnSelect={autoCopyOnSelect}
        isActive={isActive}
        onInput={onSerialInput}
        onReconnect={onReconnectSession}
        session={session}
      />
    );
  }
  if (session.protocol === 'rdp') {
    return (
      <RdpSurface
        backend={session.rdpBackend}
        canOpenSystemClient={canOpenRdpSystemClient(session)}
        destination={session.host}
        error={session.rdpError}
        external={session.rdpExternal}
        inheritedTarget={Boolean(session.nodeId)}
        isActive={nativeSurfaceActive}
        isAuthorized={isAuthorized}
        onConnect={() => onConnectRdp(session.id)}
        onOpenSystemClient={() => onOpenSystemRdp(session.id)}
        onRetry={() => onRetryRdp(session.id)}
        name={session.title}
        port={session.port}
        onEnterCredentials={
          vault && (session.nodeId || session.quickTarget)
            ? () => onRetryRdp(session.id, true)
            : undefined
        }
        sessionId={session.id}
        status={session.rdpStatus ?? 'idle'}
        tunnelProgress={session.tunnelProgress}
      />
    );
  }
  if (session.protocol === 'vnc') {
    return (
      <Suspense fallback={<SessionSurfaceFallback session={session} />}>
        <VncSurface
          vault={vault}
          bitwardenUnlockPending={bitwardenUnlockPending}
          connectionGeneration={session.vncConnectionGeneration ?? 0}
          disconnected={session.status === 'closed'}
          isAuthorized={isAuthorized}
          onBitwardenUnlockRequired={(reason, retry) =>
            onBitwardenUnlockRequired(session.id, reason, retry)
          }
          onReconnect={() => onReconnectSession(session.id)}
          onStatusChange={(status, manualPassword) =>
            status === 'idle'
              ? undefined
              : onVncStatusChange(
                  session.id,
                  status === 'disconnected' ? 'closed' : status,
                  manualPassword,
                )
          }
          session={{
            id: session.id,
            nodeId: session.nodeId,
            quickTarget: session.quickTarget,
            manualPassword: session.vncManualPassword,
            credentialId: session.credentialId,
            host: session.host,
            port: session.port,
            title: session.title,
            tunnelConfigId: session.tunnelConfigId,
          }}
        />
      </Suspense>
    );
  }
  if (session.protocol === 'http' || session.protocol === 'https') {
    return (
      <BrowserSessionSurface
        bitwardenOpen={bitwardenOpen}
        captureWhenOccluded={captureWebPreview}
        isActive={isActive}
        isAuthorized={isAuthorized}
        isOccluded={!nativeSurfaceActive}
        onReconnect={onReconnectSession}
        session={session}
      />
    );
  }
  return (
    <div aria-label="Connection canvas" className="grid h-full place-items-center p-8 text-center">
      <div>
        <p className="font-mono text-[9px] uppercase tracking-[0.14em] text-muted-foreground">
          {protocolLabel(session.protocol)}
        </p>
        <p className="mt-2 text-sm font-medium">Unsupported protocol surface</p>
        <p className="mt-1 text-xs text-muted-foreground">
          {session.host || 'inherited target'}:{session.port ?? 'default'}
        </p>
      </div>
    </div>
  );
}

function discardPrivateKeySelection(selectionId: string) {
  if (!selectionId) return;
  void window.wormhole?.discardSshPrivateKeySelection({ selectionId }).catch(() => undefined);
}

function discardCertificateSelection(selectionId: string) {
  if (!selectionId) return;
  void window.wormhole?.discardSshCertificateSelection({ selectionId }).catch(() => undefined);
}

// Credential editing and Bitwarden lookup deliberately share one authorization boundary so every
// close, lock, and failed lookup scrubs the same renderer-held secret state.
// react-doctor-disable-next-line react-doctor/no-giant-component, react-doctor/prefer-useReducer
export function CredentialsPage({
  initialCredentials,
  isAuthorized,
  onCreate,
  onVaultSave,
  onUpdate,
  onDelete,
  initialEditor,
  editorOnly = false,
  onEditorClose,
}: {
  initialCredentials: CredentialRecord[];
  isAuthorized: boolean;
  onVaultSave?: (request: VaultCredentialRequest) => Promise<boolean>;
  onCreate: (draft: CredentialWriteRequest) => Promise<void>;
  onUpdate: (id: string, draft: CredentialWriteRequest) => Promise<void>;
  onDelete: (id: string, rowVersion?: string) => Promise<void>;
  initialEditor?: SshKeyEditorRequest;
  editorOnly?: boolean;
  onEditorClose?: () => void;
  // react-doctor-disable-next-line react-doctor/prefer-useReducer
}) {
  const [searchText, setSearchText] = useState('');
  const [credentialSourceFilter, setCredentialSourceFilter] =
    useState<CredentialSourceFilter>('all');
  const [selectedCredentials, setSelectedCredentials] = useState<Set<string>>(() => new Set());
  const [editorOpen, setEditorOpen] = useState(editorOnly);
  const [editingCredential, setEditingCredential] = useState<CredentialRecord | null>(
    () => initialEditor?.credential ?? null,
  );
  const [credentialForm, setCredentialForm] = useState<CredentialDraft>(() =>
    initialEditor?.credential
      ? credentialDraftFor(initialEditor.credential)
      : {
          ...emptyCredentialDraft(),
          ...(editorOnly
            ? { kind: 'sshKey' as const, username: initialEditor?.username ?? '' }
            : {}),
        },
  );
  const requiresSshCertificate = editorOnly && initialEditor?.authentication === 'certificate';
  const [pendingDeletion, setPendingDeletion] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [operationError, setOperationError] = useState('');
  const [bitwardenQuery, setBitwardenQuery] = useState('');
  const [bitwardenItems, setBitwardenItems] = useState<WormholeBitwardenLoginItem[]>([]);
  const [bitwardenAccessRequested, setBitwardenAccessRequested] = useState(false);
  const [bitwardenSearchStatus, setBitwardenSearchStatus] = useState('');
  const [bitwardenSearching, setBitwardenSearching] = useState(false);
  const [privateKeySelecting, setPrivateKeySelecting] = useState(false);
  const [privateKeySelectionRetryRequired, setPrivateKeySelectionRetryRequired] = useState(false);
  const [privateKeyPassphraseRetryRequired, setPrivateKeyPassphraseRetryRequired] = useState(false);
  const credentialPasswordInput = useRef<HTMLInputElement>(null);
  const bindCredentialPassword = useCallback((input: HTMLInputElement | null) => {
    clearSecretInput(credentialPasswordInput.current);
    credentialPasswordInput.current = input;
  }, []);
  const nativeCredentialSavePending = useRef(false);
  const nativeCredentialRetry = useRef({ password: false, certificate: false });
  const deletionVersions = useRef(new Map<string, string | undefined>());
  const credentialKeyPassphraseInput = useRef<HTMLInputElement>(null);
  const bindCredentialKeyPassphrase = useCallback((input: HTMLInputElement | null) => {
    clearSecretInput(credentialKeyPassphraseInput.current);
    credentialKeyPassphraseInput.current = input;
  }, []);
  const credentialEditorGeneration = useRef(0);
  const bitwardenSearchAttempts = useLazyRef(() => new WebSessionAttemptTracker());

  useEffect(
    () => () => {
      credentialEditorGeneration.current++;
      clearSecretInput(credentialPasswordInput.current);
      clearSecretInput(credentialKeyPassphraseInput.current);
    },
    [],
  );

  // Keep in-flight mutations mounted across a lock, but discard the editor draft.
  const [wasAuthorized, setWasAuthorized] = useState(true);
  if (wasAuthorized !== isAuthorized) {
    setWasAuthorized(isAuthorized);
    if (!isAuthorized) {
      setEditorOpen(false);
      setEditingCredential(null);
      setCredentialForm(emptyCredentialDraft());
      setPendingDeletion([]);
      setOperationError('');
      setBitwardenQuery('');
      setBitwardenItems([]);
      setBitwardenAccessRequested(false);
      setBitwardenSearchStatus('');
      setBitwardenSearching(false);
      setPrivateKeySelecting(false);
      setPrivateKeySelectionRetryRequired(false);
      setPrivateKeyPassphraseRetryRequired(false);
    }
  }
  useLayoutEffect(() => {
    if (isAuthorized) return;
    credentialEditorGeneration.current++;
    clearSecretInput(credentialPasswordInput.current);
    clearSecretInput(credentialKeyPassphraseInput.current);
    nativeCredentialRetry.current = { password: false, certificate: false };
    bitwardenSearchAttempts.current.cancel('credential-search');
  }, [bitwardenSearchAttempts, isAuthorized]);

  const credentials = initialCredentials;
  const deferredSearchText = useDeferredValue(searchText);
  const normalizedCredentialSearch = normalizeListSearch(deferredSearchText);
  const credentialSearchResultsPending = listSearchResultsArePending(
    searchText,
    deferredSearchText,
  );
  const credentialListProjection = useMemo(
    () =>
      buildCredentialListProjection(
        credentials,
        credentialSourceFilter,
        normalizedCredentialSearch,
      ),
    [credentialSourceFilter, credentials, normalizedCredentialSearch],
  );
  const filteredCredentials = credentialListProjection.credentials;

  const credentialSourceFilterLabel =
    credentialSourceFilterOptions.find((option) => option.value === credentialSourceFilter)
      ?.label ?? 'All sources';

  const credentialById = useMemo(
    () => new Map(credentials.map((credential) => [credential.id, credential])),
    [credentials],
  );
  const validSelectedCredentials = useMemo(
    () => new Set([...selectedCredentials].filter((id) => credentialById.has(id))),
    [credentialById, selectedCredentials],
  );

  const deletableSelectedCredentials = [...validSelectedCredentials].filter(
    (id) => credentialById.get(id)?.canDelete,
  );

  const deletingCredentials = pendingDeletion
    .map((id) => credentialById.get(id))
    .filter((credential): credential is CredentialRecord => Boolean(credential));

  function toggleCredential(id: string, checked: boolean) {
    setSelectedCredentials((current) => {
      const next = new Set(current);
      if (checked) next.add(id);
      else next.delete(id);
      return next;
    });
  }

  function openNewCredential() {
    credentialEditorGeneration.current++;
    clearSecretInput(credentialKeyPassphraseInput.current);
    clearSecretInput(credentialPasswordInput.current);
    setEditingCredential(null);
    setCredentialForm(emptyCredentialDraft());
    setPrivateKeySelectionRetryRequired(false);
    nativeCredentialRetry.current = { password: false, certificate: false };
    setPrivateKeyPassphraseRetryRequired(false);
    setOperationError('');
    resetBitwardenSearch();
    setEditorOpen(true);
  }

  function openEditCredential(credential: CredentialRecord) {
    if (!credential.canEdit) return;
    credentialEditorGeneration.current++;
    clearSecretInput(credentialKeyPassphraseInput.current);
    clearSecretInput(credentialPasswordInput.current);
    const protocol = credential.protocol as CredentialDraft['protocol'];
    setEditingCredential(credential);
    setCredentialForm({ ...credentialDraftFor(credential), protocol });
    setPrivateKeySelectionRetryRequired(false);
    nativeCredentialRetry.current = { password: false, certificate: false };
    setPrivateKeyPassphraseRetryRequired(false);
    setOperationError('');
    resetBitwardenSearch();
    setEditorOpen(true);
  }

  function closeCredentialEditor() {
    credentialEditorGeneration.current++;
    clearSecretInput(credentialPasswordInput.current);
    clearSecretInput(credentialKeyPassphraseInput.current);
    discardPrivateKeySelection(credentialForm.privateKeySelectionId);
    discardCertificateSelection(credentialForm.certificateSelectionId);
    setEditorOpen(false);
    setPrivateKeySelecting(false);
    setEditingCredential(null);
    setCredentialForm(emptyCredentialDraft());
    setPrivateKeySelectionRetryRequired(false);
    nativeCredentialRetry.current = { password: false, certificate: false };
    setPrivateKeyPassphraseRetryRequired(false);
    setOperationError('');
    resetBitwardenSearch();
    onEditorClose?.();
  }

  async function selectPrivateKey() {
    if (privateKeySelecting || !window.wormhole) return;
    const generation = credentialEditorGeneration.current;
    setPrivateKeySelecting(true);
    setOperationError('');
    try {
      const selected = await window.wormhole.selectSshPrivateKey();
      if (!selected) return;
      if (generation !== credentialEditorGeneration.current) {
        discardPrivateKeySelection(selected.selectionId);
        if (selected.suggestedCertificate)
          discardCertificateSelection(selected.suggestedCertificate.selectionId);
        return;
      }
      clearSecretInput(credentialKeyPassphraseInput.current);
      clearSecretInput(credentialPasswordInput.current);
      discardPrivateKeySelection(credentialForm.privateKeySelectionId);
      if (selected.suggestedCertificate)
        discardCertificateSelection(credentialForm.certificateSelectionId);
      setCredentialForm((form) => ({
        ...form,
        clearPassphrase: false,
        privateKeySelectionId: selected.selectionId,
        privateKeyFileName: selected.fileName,
        ...(selected.suggestedCertificate
          ? {
              certificateSelectionId: selected.suggestedCertificate.selectionId,
              certificateFileName: selected.suggestedCertificate.fileName,
              clearCertificate: false,
            }
          : {}),
      }));
      setPrivateKeySelectionRetryRequired(false);
    } catch (error) {
      if (generation !== credentialEditorGeneration.current) return;
      setOperationError(error instanceof Error ? error.message : 'Could not select the SSH key.');
    } finally {
      if (generation === credentialEditorGeneration.current) setPrivateKeySelecting(false);
    }
  }

  async function selectCertificate() {
    if (privateKeySelecting || !window.wormhole) return;
    const generation = credentialEditorGeneration.current;
    setPrivateKeySelecting(true);
    setOperationError('');
    try {
      const selected = await window.wormhole.selectSshCertificate();
      if (!selected) return;
      if (generation !== credentialEditorGeneration.current) {
        discardCertificateSelection(selected.selectionId);
        return;
      }
      discardCertificateSelection(credentialForm.certificateSelectionId);
      setCredentialForm((form) => ({
        ...form,
        certificateSelectionId: selected.selectionId,
        certificateFileName: selected.fileName,
        clearCertificate: false,
      }));
    } catch (error) {
      if (generation !== credentialEditorGeneration.current) return;
      setOperationError(
        error instanceof Error ? error.message : 'Could not select the SSH certificate.',
      );
    } finally {
      if (generation === credentialEditorGeneration.current) setPrivateKeySelecting(false);
    }
  }

  function resetBitwardenSearch() {
    bitwardenSearchAttempts.current.cancel('credential-search');
    setBitwardenQuery('');
    setBitwardenItems([]);
    setBitwardenAccessRequested(false);
    setBitwardenSearchStatus('');
    setBitwardenSearching(false);
  }

  async function searchBitwarden() {
    if (bitwardenSearching || !window.wormhole) return;
    const generation = bitwardenSearchAttempts.current.begin('credential-search');
    setBitwardenSearching(true);
    setBitwardenSearchStatus('Searching Bitwarden…');
    setOperationError('');
    try {
      const response = await window.wormhole.searchBitwardenItems(bitwardenQuery);
      if (!bitwardenSearchAttempts.current.isCurrent('credential-search', generation)) return;
      setBitwardenItems(response.items);
      setBitwardenSearchStatus(
        response.items.length === 0
          ? 'No Bitwarden login items matched.'
          : `Found ${response.items.length} login item(s).`,
      );
      if (response.items.length === 1) selectBitwardenItem(response.items[0]);
    } catch (error) {
      if (!bitwardenSearchAttempts.current.isCurrent('credential-search', generation)) return;
      const message = backendErrorMessage(error);
      if (isBitwardenUnlockError(message)) {
        setBitwardenSearchStatus('Authenticate with Bitwarden to continue the search.');
        setBitwardenAccessRequested(true);
      } else {
        setBitwardenSearchStatus(message);
      }
    } finally {
      if (bitwardenSearchAttempts.current.isCurrent('credential-search', generation)) {
        setBitwardenSearching(false);
      }
    }
  }

  function selectBitwardenItem(item: WormholeBitwardenLoginItem) {
    setCredentialForm((form) => ({
      ...form,
      name: form.name || item.name,
      username: form.protocol === 'vnc' ? '' : form.username || item.username || '',
      bitwardenItemId: item.id,
      bitwardenItemName: item.name,
    }));
  }

  async function submitVaultCredential() {
    if (!onVaultSave || nativeCredentialSavePending.current) return;
    const form = credentialForm;
    if (form.protocol === 'smb') {
      setOperationError('SMB credentials are unavailable in this vault.');
      return;
    }
    if (
      nativeCredentialRetry.current.password &&
      credentialForm.kind === 'password' &&
      credentialForm.provider === 'Local' &&
      !credentialPasswordInput.current?.value
    ) {
      setOperationError('Enter the replacement password again before retrying.');
      return;
    }
    if (
      nativeCredentialRetry.current.certificate &&
      credentialForm.kind === 'sshKey' &&
      !credentialForm.clearCertificate &&
      !credentialForm.certificateSelectionId
    ) {
      setOperationError('Select the SSH certificate again before retrying.');
      return;
    }
    if (credentialForm.kind === 'sshKey') {
      if (
        (!editingCredential || privateKeySelectionRetryRequired) &&
        !credentialForm.privateKeySelectionId
      ) {
        setOperationError('Select the SSH private key again before retrying.');
        return;
      }
      if (
        privateKeyPassphraseRetryRequired &&
        !credentialForm.clearPassphrase &&
        !credentialKeyPassphraseInput.current?.value
      ) {
        setOperationError('Enter the SSH key passphrase again before retrying.');
        return;
      }
    }
    const password = new TextEncoder().encode(credentialPasswordInput.current?.value ?? '');
    const passphrase = new TextEncoder().encode(credentialKeyPassphraseInput.current?.value ?? '');
    clearSecretInput(credentialPasswordInput.current);
    clearSecretInput(credentialKeyPassphraseInput.current);
    const generation = credentialEditorGeneration.current;
    const key = form.kind === 'sshKey';
    const request: VaultCredentialRequest = {
      rowVersion: editingCredential?.rowVersion ?? (editingCredential ? '' : '0'),
      password,
      passphrase,
      metadata: {
        id: editingCredential?.id ?? '',
        name: form.name,
        protocol: key ? 'ssh' : form.protocol,
        kind: form.kind,
        username: form.protocol === 'vnc' ? '' : form.username,
        domain: form.protocol === 'rdp' ? form.domain : '',
        provider: key ? 'Local' : form.provider,
        bitwardenItemId: form.provider === 'Bitwarden' && !key ? form.bitwardenItemId : '',
        bitwardenItemName: form.provider === 'Bitwarden' && !key ? form.bitwardenItemName : '',
        privateKeySelectionId: key ? form.privateKeySelectionId : '',
        certificateSelectionId: key ? form.certificateSelectionId : '',
        clearPassphrase: key && form.clearPassphrase,
        clearCertificate: key && form.clearCertificate,
      },
    };
    nativeCredentialSavePending.current = true;
    setBusy(true);
    setOperationError('');
    try {
      const pending = onVaultSave(request);
      password.fill(0);
      passphrase.fill(0);
      const refreshed = await pending;
      if (generation !== credentialEditorGeneration.current) return;
      closeCredentialEditor();
      if (!refreshed)
        setOperationError(
          'The credential was saved. Refresh the workspace before editing it again.',
        );
    } catch {
      if (generation !== credentialEditorGeneration.current) return;
      discardPrivateKeySelection(request.metadata.privateKeySelectionId);
      discardCertificateSelection(request.metadata.certificateSelectionId);
      setCredentialForm((current) => ({
        ...current,
        privateKeySelectionId: '',
        certificateSelectionId: '',
        privateKeyFileName: editingCredential?.privateKeyFileName ?? '',
        certificateFileName: editingCredential?.certificateFileName ?? '',
      }));
      setPrivateKeySelectionRetryRequired(Boolean(request.metadata.privateKeySelectionId));
      setPrivateKeyPassphraseRetryRequired(key && passphrase.length > 0);
      nativeCredentialRetry.current = {
        password: password.length > 0,
        certificate: Boolean(request.metadata.certificateSelectionId),
      };
      setOperationError(
        'Could not save the credential. Refresh stale items, reselect any SSH files and enter replacement secrets again.',
      );
    } finally {
      password.fill(0);
      passphrase.fill(0);
      nativeCredentialSavePending.current = false;
      setBusy(false);
    }
  }
  function requestCredentialDeletion(ids: string[]) {
    deletionVersions.current = new Map(ids.map((id) => [id, credentialById.get(id)?.rowVersion]));
    setPendingDeletion(ids);
  }
  async function submitCredential(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || nativeCredentialSavePending.current) return;
    if (onVaultSave) {
      await submitVaultCredential();
      return;
    }
    if (!editingCredential && credentialForm.provider !== 'Local') {
      setOperationError(bitwardenCredentialCreationError);
      return;
    }
    const draft: CredentialDraft = {
      name: credentialForm.name.trim(),
      protocol: credentialForm.kind === 'sshKey' ? 'ssh' : credentialForm.protocol,
      kind: credentialForm.kind,
      username:
        credentialForm.kind === 'password' && credentialForm.protocol === 'vnc'
          ? ''
          : credentialForm.username.trim(),
      domain:
        credentialForm.kind === 'password' &&
        (credentialForm.protocol === 'rdp' || credentialForm.protocol === 'smb')
          ? credentialForm.domain.trim()
          : '',
      clearPassphrase: credentialForm.kind === 'sshKey' ? credentialForm.clearPassphrase : false,
      privateKeySelectionId:
        credentialForm.kind === 'sshKey' ? credentialForm.privateKeySelectionId : '',
      privateKeyFileName: credentialForm.kind === 'sshKey' ? credentialForm.privateKeyFileName : '',
      certificateSelectionId:
        credentialForm.kind === 'sshKey' ? credentialForm.certificateSelectionId : '',
      certificateFileName:
        credentialForm.kind === 'sshKey' ? credentialForm.certificateFileName : '',
      clearCertificate: credentialForm.kind === 'sshKey' && credentialForm.clearCertificate,
      provider: credentialForm.kind === 'sshKey' ? 'Local' : credentialForm.provider,
      bitwardenItemId:
        credentialForm.kind === 'password' && credentialForm.provider === 'Bitwarden'
          ? credentialForm.bitwardenItemId.trim()
          : '',
      bitwardenItemName:
        credentialForm.kind === 'password' && credentialForm.provider === 'Bitwarden'
          ? credentialForm.bitwardenItemName.trim()
          : '',
    };
    const localPasswordRequired =
      draft.kind === 'password' &&
      draft.provider === 'Local' &&
      (!editingCredential || editingCredential.provider !== 'Local');
    const password =
      draft.kind === 'password' && draft.provider === 'Local'
        ? (credentialPasswordInput.current?.value ?? '')
        : '';
    const privateKeySelectionRequired = !editingCredential || privateKeySelectionRetryRequired;
    if (
      !draft.name ||
      (draft.kind === 'sshKey'
        ? privateKeySelectionRequired && !draft.privateKeySelectionId
        : draft.provider === 'Local'
          ? localPasswordRequired && !password
          : !draft.bitwardenItemId)
    ) {
      setOperationError(
        draft.kind === 'sshKey'
          ? 'Enter a name and select an SSH private key.'
          : draft.provider === 'Local'
            ? 'Enter a name and password.'
            : 'Enter a name and select a Bitwarden login item.',
      );
      return;
    }
    if (draft.protocol !== 'vnc' && !draft.username) {
      setOperationError('SSH and RDP credentials need a username.');
      return;
    }
    if (requiresSshCertificate && !draft.certificateSelectionId) {
      setOperationError('Select an SSH certificate before saving.');
      return;
    }
    if (draft.protocol === 'rdp' && !draft.domain) {
      setOperationError('RDP credentials need a domain.');
      return;
    }
    const passphrase =
      draft.kind === 'sshKey' ? takeOneShotSecret(credentialKeyPassphraseInput.current) : '';
    if (
      draft.kind === 'sshKey' &&
      privateKeyPassphraseRetryRequired &&
      !draft.clearPassphrase &&
      !passphrase
    ) {
      setOperationError('Enter the SSH key passphrase again before retrying.');
      return;
    }
    const request: CredentialWriteRequest = {
      ...draft,
      password,
      passphrase,
    };
    setBusy(true);
    setOperationError('');
    const generation = credentialEditorGeneration.current;
    try {
      if (editingCredential) {
        await onUpdate(editingCredential.id, request);
      } else {
        await onCreate(request);
      }
      if (generation === credentialEditorGeneration.current) closeCredentialEditor();
    } catch (error) {
      if (generation !== credentialEditorGeneration.current) return;
      const message =
        error instanceof Error ? ipcErrorMessage(error) : 'Could not save the credential.';
      const failedSelectionId = request.kind === 'sshKey' ? request.privateKeySelectionId : '';
      const selectionMustBeRepeated = failedSelectionId.length > 0;
      const passphraseMustBeRepeated = request.kind === 'sshKey' && request.passphrase.length > 0;
      if (selectionMustBeRepeated) {
        discardPrivateKeySelection(failedSelectionId);
        setCredentialForm((form) => ({
          ...form,
          clearPassphrase: false,
          privateKeySelectionId: '',
          privateKeyFileName: editingCredential?.privateKeyFileName ?? '',
        }));
        setPrivateKeySelectionRetryRequired(true);
      }
      if (passphraseMustBeRepeated) setPrivateKeyPassphraseRetryRequired(true);
      const retryInstruction = selectionMustBeRepeated
        ? passphraseMustBeRepeated
          ? ' Select the SSH private key and enter its passphrase again before retrying.'
          : ' Select the SSH private key again before retrying.'
        : passphraseMustBeRepeated
          ? ' Enter the SSH key passphrase again before retrying.'
          : '';
      setOperationError(`${message}${retryInstruction}`);
    } finally {
      setBusy(false);
    }
  }

  async function deletePendingCredentials() {
    if (busy || pendingDeletion.length === 0) return;
    const ids = pendingDeletion.filter((id) => credentialById.get(id)?.canDelete);
    if (ids.length === 0) {
      setPendingDeletion([]);
      return;
    }
    setBusy(true);
    setOperationError('');
    const failures: string[] = [];
    try {
      // Credential deletion reloads the authoritative Go workspace after each write. Keep those
      // mutations ordered so a slower earlier reload cannot overwrite a later result.
      for (const id of ids) {
        try {
          // react-doctor-disable-next-line react-doctor/async-await-in-loop
          await onDelete(id, deletionVersions.current.get(id));
        } catch (error) {
          const name = credentialById.get(id)?.name ?? 'Credential';
          const message =
            error instanceof Error ? error.message : 'Could not delete the credential.';
          failures.push(`${name}: ${message}`);
        }
      }
      setSelectedCredentials(new Set());
      setPendingDeletion([]);
      if (failures.length > 0) setOperationError(failures.join(' '));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      {isAuthorized && editorOpen && bitwardenAccessRequested ? (
        <BitwardenAccessPrompt
          onAuthenticated={async () => {
            setBitwardenAccessRequested(false);
            await searchBitwarden();
          }}
          onClose={() => setBitwardenAccessRequested(false)}
        />
      ) : null}
      {!editorOnly ? (
        <section className="flex h-full min-h-0 flex-col overflow-hidden px-6 py-5">
          <h2 className="shrink-0 text-xl font-semibold tracking-tight">Credentials</h2>

          <div className="mt-4 flex shrink-0 flex-wrap items-center gap-2">
            <SearchField
              aria-label="Search credentials"
              className="min-w-60 max-w-xl flex-1"
              onChange={(event) => setSearchText(event.target.value)}
              onClear={() => setSearchText('')}
              placeholder="Search credentials"
              value={searchText}
            />
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button
                  aria-label={`Filter credentials by source: ${credentialSourceFilterLabel}`}
                  className="!text-xs data-active:selected-surface"
                  data-active={credentialSourceFilter !== 'all'}
                  size="default"
                  variant="outline"
                >
                  <ListFilter data-icon="inline-start" />
                  {credentialSourceFilterLabel}
                  <ChevronDown data-icon="inline-end" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                <DropdownMenuRadioGroup
                  onValueChange={(value) =>
                    setCredentialSourceFilter(value as CredentialSourceFilter)
                  }
                  value={credentialSourceFilter}
                >
                  {credentialSourceFilterOptions.map((option) => (
                    <DropdownMenuRadioItem key={option.value} value={option.value}>
                      {option.label}
                    </DropdownMenuRadioItem>
                  ))}
                </DropdownMenuRadioGroup>
              </DropdownMenuContent>
            </DropdownMenu>
            <Button
              className="!text-xs"
              disabled={credentialSearchResultsPending}
              onClick={() =>
                setSelectedCredentials((current) =>
                  credentialSelectionAfterSelectAll(filteredCredentials, current),
                )
              }
              size="default"
              variant="outline"
            >
              <Check data-icon="inline-start" />
              Select all
            </Button>
            <Button className="!text-xs" onClick={openNewCredential} size="default">
              <Plus data-icon="inline-start" />
              Add credential
            </Button>
          </div>

          <CredentialSelectionActions
            validSelectedCredentials={validSelectedCredentials}
            setSelectedCredentials={setSelectedCredentials}
            deletableSelectedCredentials={deletableSelectedCredentials}
            setPendingDeletion={requestCredentialDeletion}
          />

          {operationError ? (
            <p className="mt-3 text-xs text-destructive">{operationError}</p>
          ) : null}

          <CredentialResults
            filteredCredentials={filteredCredentials}
            credentialListProjection={credentialListProjection}
            validSelectedCredentials={validSelectedCredentials}
            toggleCredential={toggleCredential}
            openEditCredential={openEditCredential}
            setPendingDeletion={requestCredentialDeletion}
          />
        </section>
      ) : null}

      <Dialog
        onOpenChange={(open) => {
          if (!busy) {
            if (open) setEditorOpen(true);
            else closeCredentialEditor();
          }
        }}
        open={editorOpen}
      >
        <DialogContent className="max-h-[90vh] overflow-y-auto border-border/70 bg-card text-card-foreground sm:max-w-md">
          <CredentialEditorHeader
            editingCredential={editingCredential}
            credentialForm={credentialForm}
            requiresSshCertificate={requiresSshCertificate}
          />
          <form className="grid gap-4" onSubmit={submitCredential}>
            <CredentialIdentityFields
              setCredentialForm={setCredentialForm}
              credentialForm={credentialForm}
              credentialKeyPassphraseInput={credentialKeyPassphraseInput}
              editingCredential={editingCredential}
              initialEditor={initialEditor}
              setPrivateKeyPassphraseRetryRequired={setPrivateKeyPassphraseRetryRequired}
            />
            {credentialForm.kind === 'sshKey' ? (
              <div className="grid gap-4 rounded-lg border border-border/70 bg-muted/20 p-3">
                <PrivateKeyFileField
                  credentialForm={credentialForm}
                  busy={busy}
                  privateKeySelecting={privateKeySelecting}
                  selectPrivateKey={selectPrivateKey}
                  editingCredential={editingCredential}
                  requiresSshCertificate={requiresSshCertificate}
                  privateKeySelectionRetryRequired={privateKeySelectionRetryRequired}
                />
                <SshCertificateFileField
                  requiresSshCertificate={requiresSshCertificate}
                  credentialForm={credentialForm}
                  busy={busy}
                  privateKeySelecting={privateKeySelecting}
                  selectCertificate={selectCertificate}
                  editingCredential={editingCredential}
                  setCredentialForm={setCredentialForm}
                />
                <SshKeyPassphraseField
                  editingCredential={editingCredential}
                  credentialForm={credentialForm}
                  bindCredentialKeyPassphrase={bindCredentialKeyPassphrase}
                  credentialKeyPassphraseInput={credentialKeyPassphraseInput}
                  setPrivateKeyPassphraseRetryRequired={setPrivateKeyPassphraseRetryRequired}
                  setCredentialForm={setCredentialForm}
                  privateKeyPassphraseRetryRequired={privateKeyPassphraseRetryRequired}
                />
              </div>
            ) : credentialForm.provider === 'Local' ? (
              <LocalCredentialPassword
                editingCredential={editingCredential}
                bindCredentialPassword={bindCredentialPassword}
                vaultMode={Boolean(onVaultSave)}
              />
            ) : (
              <BitwardenItemFields
                setBitwardenQuery={setBitwardenQuery}
                bitwardenQuery={bitwardenQuery}
                bitwardenSearching={bitwardenSearching}
                searchBitwarden={searchBitwarden}
                bitwardenItems={bitwardenItems}
                selectBitwardenItem={selectBitwardenItem}
                credentialForm={credentialForm}
                setCredentialForm={setCredentialForm}
                bitwardenSearchStatus={bitwardenSearchStatus}
              />
            )}
            {operationError ? (
              <p className="text-[11px] text-destructive" role="alert">
                {operationError}
              </p>
            ) : null}
            <CredentialSaveActions
              busy={busy}
              closeCredentialEditor={closeCredentialEditor}
              editingCredential={editingCredential}
            />
          </form>
        </DialogContent>
      </Dialog>

      <DeleteCredentialDialog
        busy={busy}
        setPendingDeletion={setPendingDeletion}
        pendingDeletion={pendingDeletion}
        deletingCredentials={deletingCredentials}
        deletePendingCredentials={deletePendingCredentials}
      />
    </>
  );
}

function CredentialSelectionActions({
  validSelectedCredentials,
  setSelectedCredentials,
  deletableSelectedCredentials,
  setPendingDeletion,
}: {
  validSelectedCredentials: Set<string>;
  setSelectedCredentials: Dispatch<SetStateAction<Set<string>>>;
  deletableSelectedCredentials: string[];
  setPendingDeletion: (ids: string[]) => void;
}) {
  return validSelectedCredentials.size > 0 ? (
    <div className="mt-3 flex shrink-0 flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-muted/30 px-3 py-2">
      <div className="flex items-center gap-2 text-xs text-foreground/80 dark:text-foreground">
        <Check className="size-3.5" />
        <span>{validSelectedCredentials.size} credential(s) selected</span>
      </div>
      <div className="flex gap-2">
        <Button
          className="!text-xs"
          onClick={() => setSelectedCredentials(new Set())}
          size="default"
          variant="ghost"
        >
          Clear
        </Button>
        <Button
          className="!text-xs"
          disabled={deletableSelectedCredentials.length === 0}
          onClick={() => setPendingDeletion(deletableSelectedCredentials)}
          size="default"
          variant="destructive"
        >
          <X data-icon="inline-start" />
          Delete selected
        </Button>
      </div>
    </div>
  ) : null;
}

function CredentialSaveActions({
  busy,
  closeCredentialEditor,
  editingCredential,
}: {
  busy: boolean;
  closeCredentialEditor: () => void;
  editingCredential: CredentialRecord | null;
}) {
  return (
    <DialogFooter>
      <Button disabled={busy} onClick={closeCredentialEditor} type="button" variant="ghost">
        Cancel
      </Button>
      <Button disabled={busy} type="submit">
        {busy ? 'Saving…' : editingCredential ? 'Save changes' : 'Add credential'}
      </Button>
    </DialogFooter>
  );
}

function LocalCredentialPassword({
  editingCredential,
  bindCredentialPassword,
  vaultMode,
}: {
  editingCredential: CredentialRecord | null;
  bindCredentialPassword: (input: HTMLInputElement | null) => void;
  vaultMode?: boolean;
}) {
  return (
    <div className="grid gap-2">
      <Label htmlFor="credential-password">
        {editingCredential?.provider === 'Local'
          ? 'Replacement password (leave blank to keep current)'
          : 'Password'}
      </Label>
      <PasswordInput
        autoComplete="new-password"
        id="credential-password"
        key={vaultMode ? 'vault-password' : 'legacy-password'}
        maxLength={4096}
        ref={bindCredentialPassword}
        required={!editingCredential || editingCredential.provider !== 'Local'}
      />
    </div>
  );
}

function CredentialResults({
  filteredCredentials,
  credentialListProjection,
  validSelectedCredentials,
  toggleCredential,
  openEditCredential,
  setPendingDeletion,
}: {
  filteredCredentials: readonly CredentialRecord[];
  credentialListProjection: ReturnType<typeof buildCredentialListProjection<CredentialRecord>>;
  validSelectedCredentials: Set<string>;
  toggleCredential: (id: string, checked: boolean) => void;
  openEditCredential: (credential: CredentialRecord) => void;
  setPendingDeletion: (ids: string[]) => void;
}) {
  return (
    <div className="min-h-0 flex-1">
      {filteredCredentials.length === 0 ? (
        <div className="flex h-full items-center justify-center px-6 text-center">
          <div className="max-w-[420px] space-y-3">
            <KeyRound className="mx-auto size-12 text-muted-foreground/50 dark:text-foreground" />
            <h3 className="text-sm font-semibold">
              {credentialListProjection.emptyState === 'empty'
                ? 'No credentials yet'
                : 'No credentials match your filters'}
            </h3>
            <p className="text-xs leading-relaxed text-muted-foreground">
              {credentialListProjection.emptyState === 'empty'
                ? 'Add a password or SSH key credential to reuse across your connections.'
                : 'Try a different search or credential source.'}
            </p>
          </div>
        </div>
      ) : (
        <VirtualCardGrid
          ariaLabel="Credentials"
          bottomPadding={20}
          className="mt-4 h-full"
          endPadding={8}
          gap={16}
          getKey={(credential) => credential.id}
          items={filteredCredentials}
          minimumColumnWidth={280}
          renderItem={(credential) => (
            <Card className="h-full transition-colors hover:bg-muted/50">
              <CardHeader>
                <CardTitle className="min-w-0 truncate text-sm">{credential.name}</CardTitle>
                <CardAction>
                  <Badge className="shrink-0" variant="secondary">
                    {credential.isVirtualBitwarden ? 'ANY' : protocolLabel(credential.protocol)}
                  </Badge>
                </CardAction>
                <CardDescription className="flex min-w-0 items-center gap-1.5 text-xs">
                  <KeyRound className="size-3 shrink-0" />
                  <span className="truncate">{credential.username}</span>
                </CardDescription>
              </CardHeader>
              <CardContent className="flex-1 space-y-2">
                <div className="flex flex-wrap gap-2">
                  {credential.domain ? (
                    <Badge variant="outline">Domain · {credential.domain}</Badge>
                  ) : null}
                  {credential.kind === 'sshKey' ? (
                    <Badge variant="outline">
                      {credential.hasCertificate ? 'SSH key + certificate' : 'SSH key'}
                    </Badge>
                  ) : null}
                  <CredentialProviderIcon kind={credential.kind} provider={credential.provider} />
                </div>
              </CardContent>
              <CardFooter className="justify-between gap-2">
                <Tooltip>
                  <TooltipTrigger asChild>
                    <Checkbox
                      aria-label={`Select ${credential.name}`}
                      checked={validSelectedCredentials.has(credential.id)}
                      onCheckedChange={(checked) =>
                        toggleCredential(credential.id, checked === true)
                      }
                    />
                  </TooltipTrigger>
                  <TooltipContent side="bottom">Select credential</TooltipContent>
                </Tooltip>
                <div className="flex items-center gap-1">
                  <IconButton
                    disabled={!credential.canEdit}
                    label={`Edit ${credential.name}`}
                    onClick={() => openEditCredential(credential)}
                  >
                    <Pencil />
                  </IconButton>
                  <IconButton
                    disabled={!credential.canDelete}
                    label={`Delete ${credential.name}`}
                    onClick={() => setPendingDeletion([credential.id])}
                  >
                    <Trash2 />
                  </IconButton>
                </div>
              </CardFooter>
            </Card>
          )}
          resetKey={credentialListProjection.resetKey}
          rowHeight={176}
        />
      )}
    </div>
  );
}

function CredentialIdentityFields({
  setCredentialForm,
  credentialForm,
  credentialKeyPassphraseInput,
  editingCredential,
  initialEditor,
  setPrivateKeyPassphraseRetryRequired,
}: {
  setCredentialForm: Dispatch<SetStateAction<CredentialDraft>>;
  credentialForm: CredentialDraft;
  credentialKeyPassphraseInput: RefObject<HTMLInputElement | null>;
  editingCredential: CredentialRecord | null;
  initialEditor: SshKeyEditorRequest | undefined;
  setPrivateKeyPassphraseRetryRequired: Dispatch<SetStateAction<boolean>>;
}) {
  return (
    <>
      <div className="grid gap-2">
        <Label htmlFor="credential-name">Name</Label>
        <Input
          autoFocus
          id="credential-name"
          maxLength={256}
          onChange={(event) =>
            setCredentialForm((form) => ({
              ...form,
              name: event.target.value,
            }))
          }
          placeholder="Production SSH"
          required
          value={credentialForm.name}
        />
      </div>
      <div className="grid gap-2">
        <Label htmlFor="credential-protocol">Protocol</Label>
        <Select
          disabled={credentialForm.kind === 'sshKey'}
          onValueChange={(value) => {
            if (value !== 'ssh') {
              clearSecretInput(credentialKeyPassphraseInput.current);
              discardPrivateKeySelection(credentialForm.privateKeySelectionId);
              discardCertificateSelection(credentialForm.certificateSelectionId);
            }
            setCredentialForm((form) => ({
              ...form,
              protocol: value as CredentialDraft['protocol'],
              kind: value === 'ssh' ? form.kind : 'password',
              clearPassphrase: value === 'ssh' ? form.clearPassphrase : false,
              privateKeySelectionId: value === 'ssh' ? form.privateKeySelectionId : '',
              privateKeyFileName: value === 'ssh' ? form.privateKeyFileName : '',
              certificateSelectionId: value === 'ssh' ? form.certificateSelectionId : '',
              certificateFileName: value === 'ssh' ? form.certificateFileName : '',
              clearCertificate: value === 'ssh' && form.clearCertificate,
            }));
          }}
          value={credentialForm.protocol}
        >
          <SelectTrigger id="credential-protocol">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="ssh">SSH</SelectItem>
            <SelectItem value="rdp">RDP</SelectItem>
            <SelectItem value="smb">SMB</SelectItem>
            <SelectItem value="vnc">VNC</SelectItem>
          </SelectContent>
        </Select>
      </div>
      {credentialForm.protocol === 'ssh' ? (
        <CredentialAuthenticationField
          editingCredential={editingCredential}
          initialEditor={initialEditor}
          credentialKeyPassphraseInput={credentialKeyPassphraseInput}
          setPrivateKeyPassphraseRetryRequired={setPrivateKeyPassphraseRetryRequired}
          credentialForm={credentialForm}
          setCredentialForm={setCredentialForm}
        />
      ) : null}
      {credentialForm.kind === 'password' ? (
        editingCredential ? (
          <div className="grid gap-2">
            <Label htmlFor="credential-provider">Credential vault</Label>
            <Select
              onValueChange={(value) =>
                setCredentialForm((form) => ({
                  ...form,
                  provider: value as CredentialDraft['provider'],
                }))
              }
              value={credentialForm.provider}
            >
              <SelectTrigger id="credential-provider">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="Local">Local password</SelectItem>
                <SelectItem value="Bitwarden">Bitwarden item</SelectItem>
              </SelectContent>
            </Select>
          </div>
        ) : null
      ) : (
        <p className="text-[11px] leading-relaxed text-muted-foreground">
          The private key is copied into Wormhole's encrypted local storage. The source file is not
          used after import.
        </p>
      )}
      {credentialForm.protocol !== 'vnc' ? (
        <div className="grid gap-2">
          <Label htmlFor="credential-username">Username</Label>
          <Input
            autoComplete="username"
            id="credential-username"
            maxLength={512}
            onChange={(event) =>
              setCredentialForm((form) => ({
                ...form,
                username: event.target.value,
              }))
            }
            placeholder="user"
            required
            value={credentialForm.username}
          />
        </div>
      ) : null}
      {credentialForm.protocol === 'rdp' || credentialForm.protocol === 'smb' ? (
        <div className="grid gap-2">
          <Label htmlFor="credential-domain">Domain</Label>
          <Input
            id="credential-domain"
            maxLength={512}
            onChange={(event) =>
              setCredentialForm((form) => ({
                ...form,
                domain: event.target.value,
              }))
            }
            placeholder="CORP"
            required={credentialForm.protocol === 'rdp'}
            value={credentialForm.domain}
          />
        </div>
      ) : null}
    </>
  );
}

function CredentialEditorHeader({
  editingCredential,
  credentialForm,
  requiresSshCertificate,
}: {
  editingCredential: CredentialRecord | null;
  credentialForm: CredentialDraft;
  requiresSshCertificate: boolean;
}) {
  return (
    <DialogHeader>
      <DialogTitle>{editingCredential ? 'Edit credential' : 'Add credential'}</DialogTitle>
      <DialogDescription>
        {credentialForm.kind === 'sshKey'
          ? editingCredential
            ? 'Update this SSH key profile or select a replacement private key. Key material never enters the renderer.'
            : requiresSshCertificate
              ? 'Import an SSH private key and its OpenSSH user certificate into protected local storage.'
              : 'Import an SSH private key into protected local storage.'
          : credentialForm.provider === 'Bitwarden'
            ? 'Link this profile to a Bitwarden login. Wormhole stores only the item reference.'
            : editingCredential
              ? 'Leave the password blank to keep the current one. Saved passwords are never returned to the renderer.'
              : 'Store a reusable local password for SSH, RDP, or VNC.'}
      </DialogDescription>
    </DialogHeader>
  );
}

function DeleteCredentialDialog({
  busy,
  setPendingDeletion,
  pendingDeletion,
  deletingCredentials,
  deletePendingCredentials,
}: {
  busy: boolean;
  setPendingDeletion: (ids: string[]) => void;
  pendingDeletion: string[];
  deletingCredentials: CredentialRecord[];
  deletePendingCredentials: () => Promise<void>;
}) {
  return (
    <Dialog
      onOpenChange={(open) => {
        if (!busy && !open) setPendingDeletion([]);
      }}
      open={pendingDeletion.length > 0}
    >
      <DialogContent className="border-border/70 bg-card text-card-foreground sm:max-w-sm">
        <DialogHeader>
          <DialogTitle>Delete credential{deletingCredentials.length === 1 ? '' : 's'}</DialogTitle>
          <DialogDescription>
            {deletingCredentials.length === 1
              ? `Delete “${deletingCredentials[0].name}”? This cannot be undone.`
              : `Delete ${deletingCredentials.length} credentials? This cannot be undone.`}
          </DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button
            disabled={busy}
            onClick={() => setPendingDeletion([])}
            type="button"
            variant="ghost"
          >
            Cancel
          </Button>
          <Button
            disabled={busy || deletingCredentials.length === 0}
            onClick={deletePendingCredentials}
            variant="destructive"
          >
            {busy ? 'Deleting…' : 'Delete'}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function PrivateKeyFileField({
  credentialForm,
  busy,
  privateKeySelecting,
  selectPrivateKey,
  editingCredential,
  requiresSshCertificate,
  privateKeySelectionRetryRequired,
}: {
  credentialForm: CredentialDraft;
  busy: boolean;
  privateKeySelecting: boolean;
  selectPrivateKey: () => Promise<void>;
  editingCredential: CredentialRecord | null;
  requiresSshCertificate: boolean;
  privateKeySelectionRetryRequired: boolean;
}) {
  return (
    <div className="grid gap-2">
      <Label>Private key file</Label>
      <div className="flex min-w-0 items-center justify-between gap-3 rounded-md border border-input bg-background px-3 py-2">
        <span className="min-w-0 truncate text-xs text-foreground/80 dark:text-foreground">
          {credentialForm.privateKeyFileName || 'No private key selected'}
        </span>
        <Button
          disabled={busy || privateKeySelecting}
          onClick={() => void selectPrivateKey()}
          size="sm"
          type="button"
          variant="outline"
        >
          <Upload data-icon="inline-start" />
          {privateKeySelecting ? 'Selecting…' : editingCredential ? 'Replace…' : 'Select…'}
        </Button>
      </div>
      <p className="text-[11px] leading-relaxed text-muted-foreground">
        OpenSSH, PEM and PKCS#8 (including encrypted) private keys up to 1 MB.
        {requiresSshCertificate
          ? 'Attach an OpenSSH user certificate (*-cert.pub).'
          : 'Optionally attach an OpenSSH user certificate (*-cert.pub).'}
      </p>
      {privateKeySelectionRetryRequired ? (
        <p className="text-[11px] leading-relaxed text-destructive">
          Select the private key again before retrying.
        </p>
      ) : null}
    </div>
  );
}

function SshKeyPassphraseField({
  editingCredential,
  credentialForm,
  bindCredentialKeyPassphrase,
  credentialKeyPassphraseInput,
  setPrivateKeyPassphraseRetryRequired,
  setCredentialForm,
  privateKeyPassphraseRetryRequired,
}: {
  editingCredential: CredentialRecord | null;
  credentialForm: CredentialDraft;
  bindCredentialKeyPassphrase: (input: HTMLInputElement | null) => void;
  credentialKeyPassphraseInput: RefObject<HTMLInputElement | null>;
  setPrivateKeyPassphraseRetryRequired: Dispatch<SetStateAction<boolean>>;
  setCredentialForm: Dispatch<SetStateAction<CredentialDraft>>;
  privateKeyPassphraseRetryRequired: boolean;
}) {
  return (
    <div className="grid gap-2">
      <Label htmlFor="credential-key-passphrase">
        {editingCredential && !credentialForm.privateKeySelectionId
          ? 'Replacement passphrase (leave blank to keep current)'
          : 'Key passphrase (optional)'}
      </Label>
      <PasswordInput
        autoComplete="off"
        disabled={credentialForm.clearPassphrase}
        id="credential-key-passphrase"
        maxLength={8192}
        name="credential-key-passphrase"
        ref={bindCredentialKeyPassphrase}
      />
      {editingCredential && !credentialForm.privateKeySelectionId ? (
        <label className="flex items-center gap-2 text-xs text-muted-foreground">
          <Checkbox
            checked={credentialForm.clearPassphrase}
            onCheckedChange={(checked) => {
              if (checked === true) {
                clearSecretInput(credentialKeyPassphraseInput.current);
                setPrivateKeyPassphraseRetryRequired(false);
              }
              setCredentialForm((form) => ({
                ...form,
                clearPassphrase: checked === true,
              }));
            }}
          />
          Forget the saved passphrase and ask when connecting
        </label>
      ) : null}
      <p className="text-[11px] leading-relaxed text-muted-foreground">
        If an encrypted key is saved without a passphrase, Wormhole asks for it when connecting.
      </p>
      {privateKeyPassphraseRetryRequired ? (
        <p className="text-[11px] leading-relaxed text-destructive">
          Enter the key passphrase again before retrying.
        </p>
      ) : null}
    </div>
  );
}

function CredentialAuthenticationField({
  editingCredential,
  initialEditor,
  credentialKeyPassphraseInput,
  setPrivateKeyPassphraseRetryRequired,
  credentialForm,
  setCredentialForm,
}: {
  editingCredential: CredentialRecord | null;
  initialEditor: SshKeyEditorRequest | undefined;
  credentialKeyPassphraseInput: RefObject<HTMLInputElement | null>;
  setPrivateKeyPassphraseRetryRequired: Dispatch<SetStateAction<boolean>>;
  credentialForm: CredentialDraft;
  setCredentialForm: Dispatch<SetStateAction<CredentialDraft>>;
}) {
  return (
    <div className="grid gap-2">
      <Label htmlFor="credential-kind">Authentication</Label>
      <Select
        disabled={Boolean(editingCredential) || Boolean(initialEditor?.authentication)}
        onValueChange={(value) => {
          const kind = value as CredentialDraft['kind'];
          if (kind === 'password') {
            clearSecretInput(credentialKeyPassphraseInput.current);
            setPrivateKeyPassphraseRetryRequired(false);
            discardPrivateKeySelection(credentialForm.privateKeySelectionId);
            discardCertificateSelection(credentialForm.certificateSelectionId);
          }
          setCredentialForm((form) => ({
            ...form,
            kind,
            provider: kind === 'sshKey' ? 'Local' : form.provider,
            clearPassphrase: kind === 'password' ? false : form.clearPassphrase,
            privateKeySelectionId: kind === 'password' ? '' : form.privateKeySelectionId,
            privateKeyFileName: kind === 'password' ? '' : form.privateKeyFileName,
            certificateSelectionId: kind === 'password' ? '' : form.certificateSelectionId,
            certificateFileName: kind === 'password' ? '' : form.certificateFileName,
            clearCertificate: kind === 'sshKey' && form.clearCertificate,
            bitwardenItemId: kind === 'sshKey' ? '' : form.bitwardenItemId,
            bitwardenItemName: kind === 'sshKey' ? '' : form.bitwardenItemName,
          }));
        }}
        value={credentialForm.kind}
      >
        <SelectTrigger id="credential-kind">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value="password">Password</SelectItem>
          <SelectItem value="sshKey">SSH private key</SelectItem>
        </SelectContent>
      </Select>
    </div>
  );
}

function SshCertificateFileField({
  requiresSshCertificate,
  credentialForm,
  busy,
  privateKeySelecting,
  selectCertificate,
  editingCredential,
  setCredentialForm,
}: {
  requiresSshCertificate: boolean;
  credentialForm: CredentialDraft;
  busy: boolean;
  privateKeySelecting: boolean;
  selectCertificate: () => Promise<void>;
  editingCredential: CredentialRecord | null;
  setCredentialForm: Dispatch<SetStateAction<CredentialDraft>>;
}) {
  return (
    <div className="grid gap-2" role="group" aria-label="SSH certificate">
      <Label>{requiresSshCertificate ? 'Certificate' : 'Certificate (optional)'}</Label>
      <div className="flex min-w-0 items-center justify-between gap-2 rounded-md border border-input bg-background px-3 py-2">
        <span className="min-w-0 truncate text-xs">
          {credentialForm.certificateFileName || 'No certificate attached'}
        </span>
        <Button
          aria-label={
            credentialForm.certificateFileName
              ? 'Replace SSH certificate'
              : 'Select SSH certificate'
          }
          disabled={busy || privateKeySelecting}
          onClick={() => void selectCertificate()}
          size="sm"
          type="button"
          variant="outline"
        >
          {credentialForm.certificateFileName ? 'Replace…' : 'Select…'}
        </Button>
        {credentialForm.certificateFileName ||
        (!credentialForm.clearCertificate && editingCredential?.hasCertificate) ? (
          <Button
            aria-label="Remove SSH certificate"
            disabled={busy || privateKeySelecting}
            onClick={() => {
              discardCertificateSelection(credentialForm.certificateSelectionId);
              setCredentialForm((form) => ({
                ...form,
                certificateSelectionId: '',
                certificateFileName: '',
                clearCertificate: Boolean(editingCredential?.hasCertificate),
              }));
            }}
            size="sm"
            type="button"
            variant="ghost"
          >
            Remove
          </Button>
        ) : null}
      </div>
      {!credentialForm.clearCertificate &&
      !credentialForm.certificateSelectionId &&
      editingCredential?.certificate ? (
        <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
          <Badge
            variant={
              sshCertificateExpiry(editingCredential.certificate.validBefore).expired
                ? 'destructive'
                : 'outline'
            }
          >
            {sshCertificateExpiry(editingCredential.certificate.validBefore).label}
          </Badge>
          <span className="break-all">{editingCredential.certificate.keyId}</span>
          <span className="break-all">{editingCredential.certificate.principals.join(', ')}</span>
        </div>
      ) : credentialForm.certificateSelectionId ? (
        <p className="text-[11px] text-muted-foreground">
          Certificate will be validated when saving.
        </p>
      ) : null}
    </div>
  );
}

function BitwardenItemFields({
  setBitwardenQuery,
  bitwardenQuery,
  bitwardenSearching,
  searchBitwarden,
  bitwardenItems,
  selectBitwardenItem,
  credentialForm,
  setCredentialForm,
  bitwardenSearchStatus,
}: {
  setBitwardenQuery: Dispatch<SetStateAction<string>>;
  bitwardenQuery: string;
  bitwardenSearching: boolean;
  searchBitwarden: () => Promise<void>;
  bitwardenItems: WormholeBitwardenLoginItem[];
  selectBitwardenItem: (item: WormholeBitwardenLoginItem) => void;
  credentialForm: CredentialDraft;
  setCredentialForm: Dispatch<SetStateAction<CredentialDraft>>;
  bitwardenSearchStatus: string;
}) {
  return (
    <div className="grid gap-3 rounded-lg border border-border/70 bg-muted/20 p-3">
      <div className="grid gap-2 sm:grid-cols-[1fr_auto] sm:items-end">
        <div className="grid gap-2">
          <Label htmlFor="credential-bitwarden-search">Search Bitwarden</Label>
          <SearchField
            id="credential-bitwarden-search"
            maxLength={2048}
            onChange={(event) => setBitwardenQuery(event.target.value)}
            onClear={() => setBitwardenQuery('')}
            placeholder="Item name, URI, or username"
            value={bitwardenQuery}
          />
        </div>
        <Button
          disabled={bitwardenSearching}
          onClick={() => void searchBitwarden()}
          type="button"
          variant="outline"
        >
          {bitwardenSearching ? 'Searching…' : 'Search'}
        </Button>
      </div>
      {bitwardenItems.length > 0 ? (
        <div className="grid gap-2">
          <Label htmlFor="credential-bitwarden-item">Login item</Label>
          <Select
            onValueChange={(value) => {
              const item = bitwardenItems.find((candidate) => candidate.id === value);
              if (item) selectBitwardenItem(item);
            }}
            value={credentialForm.bitwardenItemId || undefined}
          >
            <SelectTrigger id="credential-bitwarden-item">
              <SelectValue placeholder="Select a login item" />
            </SelectTrigger>
            <SelectContent>
              {bitwardenItems.map((item) => (
                <SelectItem key={item.id} value={item.id}>
                  {item.username ? `${item.name} — ${item.username}` : item.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      ) : null}
      <div className="grid gap-2">
        <Label htmlFor="credential-bitwarden-item-id">Item ID</Label>
        <Input
          id="credential-bitwarden-item-id"
          maxLength={512}
          onChange={(event) =>
            setCredentialForm((form) => ({
              ...form,
              bitwardenItemId: event.target.value,
            }))
          }
          placeholder="Bitwarden item id"
          required
          value={credentialForm.bitwardenItemId}
        />
      </div>
      <div className="grid gap-2">
        <Label htmlFor="credential-bitwarden-item-name">Item name</Label>
        <Input
          id="credential-bitwarden-item-name"
          maxLength={1024}
          onChange={(event) =>
            setCredentialForm((form) => ({
              ...form,
              bitwardenItemName: event.target.value,
            }))
          }
          placeholder="Display name"
          value={credentialForm.bitwardenItemName}
        />
      </div>
      {bitwardenSearchStatus ? (
        <p className="text-[11px] text-muted-foreground">{bitwardenSearchStatus}</p>
      ) : null}
    </div>
  );
}

type TunnelEditorValue = {
  jumpHostKeySha256?: string;
  forgetJumpHostKeySha256?: string;
  id?: string;
  name: string;
  kind: number;
  settings: Record<string, unknown>;
};

function TunnelRouteField({
  id,
  mode,
  onChange,
  scope,
  tunnels,
}: {
  id: string;
  mode: TunnelMode;
  onChange: (mode: TunnelMode) => void;
  scope: 'connection' | 'folder' | 'quick';
  tunnels: WormholeWorkspaceTunnel[];
}) {
  const isFolder = scope === 'folder';
  const isQuick = scope === 'quick';
  const options = useMemo<SearchableComboboxOption[]>(
    () => [
      ...(isQuick
        ? []
        : [
            {
              value: 'inherit',
              label: isFolder ? 'Inherit from parent' : 'Inherit from folder',
            },
          ]),
      { value: 'off', label: 'No VPN tunnel' },
      ...tunnels.map((tunnel) => ({
        value: tunnel.id,
        label: `${tunnel.name} · ${tunnel.kind}`,
      })),
    ],
    [isFolder, isQuick, tunnels],
  );
  const description = isQuick
    ? 'The selected VPN tunnel starts before this temporary connection.'
    : mode === 'off'
      ? 'Always connect directly for this item and its descendants that inherit the route.'
      : mode === 'inherit'
        ? isFolder
          ? 'Follows the VPN route configured by the parent folder.'
          : 'Follows the VPN route configured by the containing folder.'
        : 'Wormhole establishes this VPN route before connecting.';
  return (
    <div className="grid gap-2">
      <Label htmlFor={id}>{isFolder ? 'VPN route default' : 'VPN route'}</Label>
      <SearchableCombobox
        className="sm:max-w-[280px]"
        emptyMessage="No VPN routes found."
        id={id}
        onValueChange={(value) => onChange(value as TunnelMode)}
        options={options}
        placeholder="Select a VPN route"
        searchPlaceholder="Search VPN routes…"
        value={mode}
      />
      <p className="text-[11px] leading-relaxed text-muted-foreground">{description}</p>
    </div>
  );
}

function blankTunnelEditor(): TunnelEditorValue {
  return { name: '', kind: 0, settings: tunnelDefaultSettings(0) };
}

function tunnelEditorFromDetails(details: WormholeTunnelDetails): TunnelEditorValue {
  const settings =
    details.kind === 9
      ? fortinetIPsecEditorSettings(details.settings)
      : details.kind === 3
        ? watchguardEditorSettingsFromDetails(tunnelDefaultSettings(details.kind), details.settings)
        : { ...tunnelDefaultSettings(details.kind), ...details.settings };
  return {
    jumpHostKeySha256: details.jumpHostKeySha256,
    id: details.id,
    name: details.name,
    kind: details.kind,
    settings,
  };
}

function tunnelSettingText(settings: Record<string, unknown>, key: string): string {
  const value = settings[key];
  return Array.isArray(value)
    ? value.join(', ')
    : typeof value === 'string' || typeof value === 'number'
      ? String(value)
      : '';
}

function TunnelFieldRow({
  field,
  value,
  disabled,
  labelAction,
  onChange,
}: {
  field: TunnelField;
  value: Record<string, unknown>;
  disabled?: boolean;
  labelAction?: ReactNode;
  onChange: (key: string, next: unknown) => void;
}) {
  return (
    <div
      className={cn(
        'grid gap-2',
        (field.type === 'textarea' || field.fullWidth) && 'col-span-full',
      )}
    >
      {field.type === 'switch' ? (
        <div className="flex min-h-8 items-center justify-between gap-4">
          <Label htmlFor={`tunnel-${field.key}`}>{field.label}</Label>
          <Switch
            aria-label={field.label}
            checked={value[field.key] === true}
            disabled={disabled}
            id={`tunnel-${field.key}`}
            onCheckedChange={(checked) => onChange(field.key, checked)}
          />
        </div>
      ) : labelAction ? (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <Label htmlFor={`tunnel-${field.key}`}>{field.label}</Label>
          {labelAction}
        </div>
      ) : (
        <Label htmlFor={`tunnel-${field.key}`}>{field.label}</Label>
      )}
      <TunnelFieldInput field={field} value={value} disabled={disabled} onChange={onChange} />
      {field.hint ? <p className="text-[11px] text-muted-foreground">{field.hint}</p> : null}
    </div>
  );
}

function TunnelFieldInput({
  field,
  value,
  disabled,
  onChange,
}: Omit<Parameters<typeof TunnelFieldRow>[0], 'labelAction'>) {
  const FieldInput = field.type === 'password' ? PasswordInput : Input;
  switch (field.type) {
    case 'switch':
      return null;
    case 'checkbox':
      return (
        <Checkbox
          checked={value[field.key] === true}
          disabled={disabled}
          id={`tunnel-${field.key}`}
          onCheckedChange={(checked) => onChange(field.key, checked === true)}
        />
      );
    case 'select':
      return (
        <Select
          disabled={disabled}
          onValueChange={(next) => onChange(field.key, Number(next))}
          value={String(value[field.key] ?? field.options?.[0]?.value ?? '')}
        >
          <SelectTrigger id={`tunnel-${field.key}`}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {field.options?.map((option) => (
              <SelectItem key={option.value} value={String(option.value)}>
                {option.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      );
    case 'textarea':
      return (
        <Textarea
          className="min-h-28 font-mono text-xs"
          disabled={disabled}
          id={`tunnel-${field.key}`}
          onChange={(event) => onChange(field.key, event.target.value)}
          placeholder={field.placeholder}
          value={tunnelSettingText(value, field.key)}
        />
      );
    default:
      return (
        <FieldInput
          disabled={disabled}
          id={`tunnel-${field.key}`}
          onChange={(event) => onChange(field.key, event.target.value)}
          placeholder={field.placeholder}
          type={field.type === 'number' ? 'number' : undefined}
          value={tunnelSettingText(value, field.key)}
        />
      );
  }
}

function TunnelSection({
  title,
  children,
  className,
  contentClassName,
}: {
  title?: string;
  children: ReactNode;
  className?: string;
  contentClassName?: string;
}) {
  return (
    <section className={cn('grid gap-3', className)}>
      {title ? (
        <h4 className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">
          {title}
        </h4>
      ) : null}
      <div className={cn('grid gap-4', contentClassName ?? 'md:grid-cols-2')}>{children}</div>
    </section>
  );
}

function TunnelAdvanced({
  label,
  open,
  onOpenChange,
  children,
  contentClassName,
}: {
  label: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  children: ReactNode;
  contentClassName?: string;
}) {
  return (
    <Collapsible
      className="rounded-lg border border-border/70 bg-muted/20 px-3 py-2"
      onOpenChange={onOpenChange}
      open={open}
    >
      <CollapsibleTrigger className="flex w-full items-center justify-between text-xs font-medium">
        <span>{label}</span>
        <ChevronDown className={cn('size-3.5 transition-transform', open ? 'rotate-180' : '')} />
      </CollapsibleTrigger>
      <CollapsibleContent>
        <div className={cn('mt-3 grid gap-4 md:grid-cols-2', contentClassName)}>{children}</div>
      </CollapsibleContent>
    </Collapsible>
  );
}

const fortinetIPsecEditableFields = [
  ['PreSharedKey', 'Gateway pre-shared key (PSK)'],
  ['Password', 'VPN user password'],
] as const;

type FortinetIPsecEditorField = (typeof fortinetIPsecEditableFields)[number][0];
type FortinetIPsecCredentialDraft = {
  id: string;
  entered: Partial<Record<FortinetIPsecEditorField, boolean>>;
};

function FortinetIPsecCredentialFields({
  settings,
  draft,
  disabled,
  onEnter,
}: {
  settings: Record<string, unknown>;
  draft: FortinetIPsecCredentialDraft | null;
  disabled: boolean;
  onEnter: (field: FortinetIPsecEditorField) => void;
}) {
  return fortinetIPsecEditableFields.map(([secret, label]) => {
    if (!fortinetIPsecFieldVisible(secret, settings)) return null;
    const stored = settings[`Has${secret}`] === true;
    const entered = draft?.entered[secret] === true;
    return (
      <div className="grid gap-2" key={secret}>
        <Label htmlFor={`tunnel-ipsec-${secret}`}>{label}</Label>
        <Button
          disabled={disabled}
          id={`tunnel-ipsec-${secret}`}
          onClick={() => onEnter(secret)}
          type="button"
          variant="outline"
        >
          {entered ? 'Change entered value' : stored ? 'Replace stored value' : 'Enter securely'}
        </Button>
      </div>
    );
  });
}

// Provider-specific tunnel fields are schema-driven branches of one editor transaction; separate
// components would duplicate validation and secret-clearing behavior.
// react-doctor-disable-next-line react-doctor/no-giant-component
function TunnelEditorDialog({
  tree,
  isAuthorized,
  credentials,
  tunnels,
  initial,
  open,
  onCloseAutoFocus,
  onOpenChange,
  onSaved,
}: {
  tree: TreeNode[];
  isAuthorized: boolean;
  credentials: CredentialRecord[];
  tunnels: WormholeWorkspaceTunnel[];
  initial: TunnelEditorValue;
  open: boolean;
  onCloseAutoFocus?: (event: Event) => void;
  onOpenChange: (open: boolean) => void;
  onSaved: (tunnel: WormholeWorkspaceTunnel) => void;
}) {
  const [value, setValue] = useState<TunnelEditorValue>(initial);
  const { confirm, confirmationDialog } = useConfirmationDialog(isAuthorized && open);
  const capabilities = useTunnelCapabilities(open);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [credentialDraft, setCredentialDraft] = useState<FortinetIPsecCredentialDraft | null>(null);
  const mounted = useRef(true);
  const [advancedOpen, setAdvancedOpen] = useState(
    () =>
      initial.kind === 3 &&
      ['Domain', 'CaPem', 'ClientCertPem', 'ClientKeyPem'].some(
        (key) =>
          typeof initial.settings[key] === 'string' && (initial.settings[key] as string).trim(),
      ),
  );

  const draftId = credentialDraft?.id;
  if (credentialDraft && (value.kind !== 9 || !isAuthorized || !open)) {
    setCredentialDraft(null);
  }
  useEffect(() => {
    if (!draftId) return;
    return () => {
      void window.wormhole?.discardFortinetIPsecCredentials(draftId).catch(() => undefined);
    };
  }, [draftId]);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const missing = useMemo(() => {
    const fields = missingTunnelFields(value);
    if (value.kind !== 9) return fields;
    return fields.concat(
      fortinetIPsecEditableFields
        .filter(
          ([field]) =>
            fortinetIPsecFieldVisible(field, value.settings) &&
            value.settings[`Has${field}`] !== true &&
            credentialDraft?.entered[field] !== true,
        )
        .map(([, label]) => label),
    );
  }, [value, credentialDraft]);
  const canSave = missing.length === 0 && tunnelKindAvailable(value.kind, capabilities);
  const fields = tunnelEditorFields(value.kind);
  const rows = (
    section: string,
    options?: {
      disabled?: (field: TunnelField) => boolean;
      hidden?: (field: TunnelField) => boolean;
      labelAction?: (field: TunnelField) => ReactNode;
    },
  ) =>
    fields.flatMap((field) =>
      field.section === section && !options?.hidden?.(field)
        ? [
            <TunnelFieldRow
              disabled={options?.disabled?.(field)}
              field={field}
              key={field.key}
              labelAction={options?.labelAction?.(field)}
              onChange={setSetting}
              value={value.settings}
            />,
          ]
        : [],
    );
  const useFortinetSso = value.settings.UseSingleSignOn === true;
  const useWatchguardSso = value.kind === 3 && watchguardUsesSso(value.settings);

  function setSetting(key: string, next: unknown) {
    setValue((current) => ({
      ...current,
      ...(current.kind === 8 && (key === 'Mode' || key === 'JumpConnectionId')
        ? { forgetJumpHostKeySha256: undefined, jumpHostKeySha256: undefined }
        : {}),
      settings: updateTunnelEditorSetting(current.kind, current.settings, key, next),
    }));
  }

  async function runTunnelImport<T>(
    action: () => Promise<T | null>,
    fallback: string,
  ): Promise<T | null> {
    const api = window.wormhole;
    if (!api) {
      setError('The VPN service is unavailable.');
      return null;
    }
    setBusy(true);
    setError('');
    try {
      return await action();
    } catch (importError) {
      setError(importError instanceof Error ? userFacingTunnelError(importError) : fallback);
      return null;
    } finally {
      setBusy(false);
    }
  }

  async function importWatchguardProfile() {
    const imported = await runTunnelImport(
      () => window.wormhole?.importWatchguardProfile() ?? Promise.resolve(null),
      'Could not import the WatchGuard profile.',
    );
    if (!imported) return;
    setValue((current) => ({
      ...current,
      settings: {
        ...current.settings,
        Server: imported.server,
        Port: imported.port,
        ProfileOvpn: imported.profileOvpn,
      },
    }));
  }

  async function importAzureVpnProfile() {
    const imported = await runTunnelImport(
      () => window.wormhole?.importAzureVpnProfile() ?? Promise.resolve(null),
      'Could not import the Azure VPN profile.',
    );
    if (!imported) return;
    setValue((current) => ({
      ...current,
      name: current.name || imported.name || '',
      settings: { ...current.settings, ...imported.settings },
    }));
  }

  async function importOvpnProfile() {
    const imported = await runTunnelImport(
      () => window.wormhole?.importOvpnProfile() ?? Promise.resolve(null),
      'Could not import the OpenVPN profile.',
    );
    if (!imported) return;
    setValue((current) => ({
      ...current,
      settings: { ...current.settings, ProfileOvpn: imported.contents },
    }));
  }

  async function importCiscoProfile() {
    const imported = await runTunnelImport(
      () => window.wormhole?.importCiscoProfile() ?? Promise.resolve(null),
      'Could not import the AnyConnect profile.',
    );
    if (!imported) return;
    setValue((current) => ({
      ...current,
      name: current.name || imported.profileName || '',
      settings: {
        ...current.settings,
        Host: imported.host,
        Port: imported.port,
        Group: imported.group ?? '',
      },
    }));
  }

  async function enterFortinetIPsecCredential(field: FortinetIPsecEditorField) {
    const api = window.wormhole;
    if (!api || busy || !isAuthorized) return;
    const draft = credentialDraft ?? { id: newSessionToken(), entered: {} };
    setCredentialDraft(draft);
    setBusy(true);
    setError('');
    try {
      if (await api.enterFortinetIPsecCredential(draft.id, field)) {
        setCredentialDraft((current) =>
          current?.id === draft.id
            ? { ...current, entered: { ...current.entered, [field]: true } }
            : current,
        );
      }
    } catch (entryError) {
      setError(userFacingTunnelError(entryError));
    } finally {
      setBusy(false);
    }
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || !canSave) return;
    if (
      value.id &&
      value.kind !== initial.kind &&
      !(await confirm({
        title: `Change VPN type from ${tunnelKindLabel(initial.kind)} to ${tunnelKindLabel(value.kind)}?`,
        description: 'The previous provider credentials will be discarded.',
        confirmLabel: 'Change VPN type',
        destructive: true,
      }))
    ) {
      return;
    }
    const api = window.wormhole;
    if (!api) {
      setError('The VPN service is unavailable.');
      return;
    }
    setBusy(true);
    setError('');
    try {
      const request = {
        name: value.name,
        kind: value.kind,
        settings: normalizeTunnelEditorSettings(value.kind, value.settings),
      };
      const saveDraftId =
        credentialDraft && Object.values(credentialDraft.entered).some(Boolean)
          ? credentialDraft.id
          : undefined;
      const saved = value.id
        ? await api.updateTunnel(
            {
              forgetJumpHostKeySha256: value.forgetJumpHostKeySha256,
              id: value.id,
              ...request,
            },
            saveDraftId,
          )
        : await api.createTunnel(request, saveDraftId);
      onSaved({
        id: saved.id,
        name: saved.name,
        kind: tunnelKindLabel(saved.kind),
        endpoint: saved.endpoint,
      });
      if (mounted.current) onOpenChange(false);
    } catch (saveError) {
      setError(
        saveError instanceof Error
          ? userFacingTunnelError(saveError)
          : 'Could not save VPN tunnel.',
      );
    } finally {
      setBusy(false);
    }
  }

  if (!isAuthorized && value.kind === 9) return null;

  return (
    <Dialog onOpenChange={(next) => !busy && onOpenChange(next)} open={open}>
      <DialogContent
        className="flex max-h-[calc(100dvh-2rem)] w-full max-w-[min(48rem,calc(100vw-2rem))] flex-col overflow-hidden border-border/70 bg-card sm:max-w-[min(48rem,calc(100vw-2rem))]"
        onCloseAutoFocus={onCloseAutoFocus}
        onInteractOutside={(event) => event.preventDefault()}
        showCloseButton={!busy}
      >
        <DialogHeader>
          <DialogTitle>{value.id ? 'Edit VPN tunnel' : 'Add VPN tunnel'}</DialogTitle>
          <DialogDescription>
            Tunnel credentials stay in encrypted storage and never enter the connection tree.
          </DialogDescription>
        </DialogHeader>
        <form
          className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto pr-3"
          id="tunnel-editor-form"
          onSubmit={submit}
        >
          <div className="grid gap-3 md:grid-cols-2">
            <div className="grid gap-2">
              <Label htmlFor="tunnel-name">Name</Label>
              <Input
                id="tunnel-name"
                onChange={(event) =>
                  setValue((current) => ({
                    ...current,
                    name: event.target.value,
                  }))
                }
                placeholder="e.g. corporate VPN"
                required
                value={value.name}
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="tunnel-kind">VPN type</Label>
              <Select
                onValueChange={(next) =>
                  setValue((current) => ({
                    ...current,
                    kind: Number(next),
                    jumpHostKeySha256: undefined,
                    forgetJumpHostKeySha256: undefined,
                    settings: tunnelDefaultSettings(Number(next)),
                  }))
                }
                value={String(value.kind)}
              >
                <SelectTrigger id="tunnel-kind">
                  <SelectValue>{tunnelKindLabel(value.kind)}</SelectValue>
                </SelectTrigger>
                <SelectContent>
                  {tunnelKinds
                    .filter((kind) => tunnelKindAvailable(kind.value, capabilities))
                    .map((kind) => (
                      <SelectItem key={kind.value} value={String(kind.value)}>
                        {kind.label}
                      </SelectItem>
                    ))}
                </SelectContent>
              </Select>
            </div>
          </div>
          {!tunnelKindAvailable(value.kind, capabilities) && (
            <p role="status" className="text-sm text-muted-foreground">
              {capabilities === null
                ? 'Checking VPN availability…'
                : 'This VPN provider requires an OpenVPN engine that is unavailable in this installation.'}
            </p>
          )}
          {value.kind === 3 ? (
            <div className="flex items-center justify-between gap-3 rounded-lg border border-border/70 bg-muted/20 px-3 py-2">
              <p className="text-[11px] text-muted-foreground">
                Import a Firebox <span className="font-mono">.wgssl</span> bundle; key material is
                parsed by Go and kept in the encrypted tunnel payload.
              </p>
              <Button
                disabled={busy}
                onClick={() => void importWatchguardProfile()}
                size="sm"
                type="button"
                variant="outline"
              >
                <Upload data-icon="inline-start" />
                Import .wgssl
              </Button>
            </div>
          ) : null}
          {value.kind === 5 ? (
            <div className="flex items-center justify-between gap-3 rounded-lg border border-border/70 bg-muted/20 px-3 py-2">
              <p className="text-[11px] text-muted-foreground">
                Import an Azure VPN XML profile. Its server key is stored securely and retained when
                you edit this VPN; import another profile to replace it.
              </p>
              <Button
                disabled={busy}
                onClick={() => void importAzureVpnProfile()}
                size="sm"
                type="button"
                variant="outline"
              >
                <Upload data-icon="inline-start" />
                Import XML
              </Button>
            </div>
          ) : null}
          {value.kind === 6 ? (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border/70 bg-muted/20 px-3 py-2">
              <p className="text-[11px] text-muted-foreground">
                Import a Cisco Secure Client / AnyConnect profile XML; gateway and group fields are
                filled from the imported configuration.
              </p>
              <Button
                disabled={busy}
                onClick={() => void importCiscoProfile()}
                size="sm"
                type="button"
                variant="outline"
              >
                <Upload data-icon="inline-start" />
                Import AnyConnect profile XML…
              </Button>
            </div>
          ) : null}
          {missing.length > 0 ? (
            <p className="rounded-md border border-border/70 bg-muted/20 px-3 py-2 text-[11px] text-muted-foreground">
              To save this tunnel, fill in: {missing.join(', ')}.
            </p>
          ) : null}
          <TunnelProviderSections
            value={value}
            tree={tree}
            credentials={credentials}
            tunnels={tunnels}
            setSetting={setSetting}
            setValue={setValue}
            rows={rows}
            busy={busy}
            importOvpnProfile={importOvpnProfile}
            useFortinetSso={useFortinetSso}
            setAdvancedOpen={setAdvancedOpen}
            advancedOpen={advancedOpen}
            useWatchguardSso={useWatchguardSso}
            credentialDraft={credentialDraft}
            enterFortinetIPsecCredential={enterFortinetIPsecCredential}
          />
        </form>
        {error ? (
          <p
            className="max-h-20 shrink-0 overflow-y-auto text-[11px] text-destructive"
            role="alert"
          >
            {error}
          </p>
        ) : null}
        <TunnelEditorActions
          busy={busy}
          onOpenChange={onOpenChange}
          canSave={canSave}
          value={value}
        />
      </DialogContent>
      {confirmationDialog}
    </Dialog>
  );
}

function TunnelEditorActions({
  busy,
  onOpenChange,
  canSave,
  value,
}: {
  busy: boolean;
  onOpenChange: (open: boolean) => void;
  canSave: boolean;
  value: TunnelEditorValue;
}) {
  return (
    <DialogFooter>
      <Button disabled={busy} onClick={() => onOpenChange(false)} type="button" variant="ghost">
        Cancel
      </Button>
      <Button disabled={busy || !canSave} form="tunnel-editor-form" type="submit">
        {value.id ? <Check data-icon="inline-start" /> : <Plus data-icon="inline-start" />}
        {busy
          ? 'Saving…'
          : value.id
            ? 'Save changes'
            : canSave
              ? 'Add VPN tunnel'
              : 'Fill in required fields'}
      </Button>
    </DialogFooter>
  );
}

function SshJumpTunnelSection({
  value,
  tree,
  credentials,
  tunnels,
  setSetting,
  setValue,
}: {
  value: TunnelEditorValue;
  tree: TreeNode[];
  credentials: CredentialRecord[];
  tunnels: WormholeWorkspaceTunnel[];
  setSetting: (key: string, next: unknown) => void;
  setValue: Dispatch<SetStateAction<TunnelEditorValue>>;
}) {
  return value.kind === 8 ? (
    <SshTunnelFields
      tree={tree}
      credentials={credentials}
      tunnels={tunnels}
      tunnelId={value.id}
      settings={value.settings}
      onChange={setSetting}
      pin={
        value.settings.Mode === 'connection'
          ? (value.jumpHostKeySha256 ?? '')
          : String(value.settings.HostKeySha256 ?? '')
      }
      onForgetPin={() => {
        if (value.settings.Mode === 'connection')
          setValue((current) => ({
            ...current,
            forgetJumpHostKeySha256: current.jumpHostKeySha256,
            jumpHostKeySha256: undefined,
          }));
        else
          setValue((current) => ({
            ...current,
            forgetJumpHostKeySha256: String(current.settings.HostKeySha256),
            settings: { ...current.settings, HostKeySha256: '' },
          }));
      }}
    />
  ) : null;
}

function FortinetSslSections({
  value,
  rows,
  useFortinetSso,
  setAdvancedOpen,
  advancedOpen,
}: {
  value: TunnelEditorValue;
  rows: (
    section: string,
    options?: {
      disabled?: (field: TunnelField) => boolean;
      hidden?: (field: TunnelField) => boolean;
      labelAction?: (field: TunnelField) => ReactNode;
    },
  ) => React.JSX.Element[];
  useFortinetSso: boolean;
  setAdvancedOpen: Dispatch<SetStateAction<boolean>>;
  advancedOpen: boolean;
}) {
  return value.kind === 2 ? (
    <>
      <TunnelSection title="Gateway">{rows('Gateway')}</TunnelSection>
      <div className="grid gap-2 rounded-lg border border-border/70 bg-muted/20 px-3 py-2">
        {rows('Single sign-on')}
        <p className="text-[11px] leading-relaxed text-muted-foreground">
          {useFortinetSso
            ? String(value.settings.Realm ?? '').trim()
              ? 'SAML opens in a fresh browser session. This profile uses realm sign-in.'
              : 'SAML opens in a fresh browser session and uses the FortiGate callback.'
            : 'Off: sign in with a username and password.'}
        </p>
      </div>
      {!useFortinetSso ? (
        <TunnelSection title="Credentials">{rows('Credentials')}</TunnelSection>
      ) : null}
      <TunnelAdvanced label="Advanced" onOpenChange={setAdvancedOpen} open={advancedOpen}>
        {rows('Advanced', {
          hidden: (field) => useFortinetSso && field.key === 'TotpSecret',
        })}
      </TunnelAdvanced>
    </>
  ) : null;
}

function FortinetIpsecSections({
  value,
  rows,
  busy,
  credentialDraft,
  enterFortinetIPsecCredential,
  setSetting,
  tunnels,
  setAdvancedOpen,
  advancedOpen,
}: {
  value: TunnelEditorValue;
  rows: (
    section: string,
    options?: {
      disabled?: (field: TunnelField) => boolean;
      hidden?: (field: TunnelField) => boolean;
      labelAction?: (field: TunnelField) => ReactNode;
    },
  ) => React.JSX.Element[];
  busy: boolean;
  credentialDraft: FortinetIPsecCredentialDraft | null;
  enterFortinetIPsecCredential: (field: FortinetIPsecEditorField) => Promise<void>;
  setSetting: (key: string, next: unknown) => void;
  tunnels: WormholeWorkspaceTunnel[];
  setAdvancedOpen: Dispatch<SetStateAction<boolean>>;
  advancedOpen: boolean;
}) {
  return value.kind === 9 ? (
    <>
      <TunnelSection title="Gateway">{rows('Gateway')}</TunnelSection>
      <TunnelSection title="Authentication">
        {rows('Authentication', {
          hidden: (field) => !fortinetIPsecFieldVisible(field.key, value.settings),
        })}
        <FortinetIPsecCredentialFields
          disabled={busy}
          draft={credentialDraft}
          onEnter={(field) => void enterFortinetIPsecCredential(field)}
          settings={value.settings}
        />
        {value.settings.AuthMethod === 1 ? (
          <>
            <p className="text-[11px] text-muted-foreground md:col-span-2">
              Certificate material is entered in a secure window when you save.
            </p>
            {[
              ['ClientCert', 'Replace stored client certificate'],
              ['ClientKey', 'Replace stored private key'],
              ['CaCert', 'Configure CA certificate'],
            ].map(([secret, label]) =>
              value.settings[`Has${secret}`] === true || secret === 'CaCert' ? (
                <Label key={secret} className="flex items-center gap-2 md:col-span-2">
                  <Checkbox
                    checked={value.settings[`Replace${secret}`] === true}
                    onCheckedChange={(checked) => setSetting(`Replace${secret}`, checked === true)}
                  />
                  {label} when saving
                </Label>
              ) : null,
            )}
          </>
        ) : null}
      </TunnelSection>
      <TunnelSection title="VPN settings" contentClassName="items-start md:grid-cols-2">
        {rows('VPN settings', {
          hidden: (field) => !fortinetIPsecFieldVisible(field.key, value.settings),
        })}
        <div className="grid gap-1.5 md:col-span-2">
          <Label htmlFor="ipsec-ssl-fallback">Fallback SSL VPN</Label>
          <Select
            value={String(value.settings.FallbackTunnelId || 'none')}
            onValueChange={(id) => setSetting('FallbackTunnelId', id === 'none' ? '' : id)}
          >
            <SelectTrigger id="ipsec-ssl-fallback" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="none">None</SelectItem>
              {tunnels
                .filter((tunnel) => tunnel.kind === 'Fortinet')
                .map((tunnel) => (
                  <SelectItem key={tunnel.id} value={tunnel.id}>
                    {tunnel.name}
                  </SelectItem>
                ))}
            </SelectContent>
          </Select>
          <p className="text-[11px] text-muted-foreground">
            If IPsec cannot connect, use this Fortinet SSL profile and its authentication settings.
          </p>
        </div>
      </TunnelSection>
      <TunnelAdvanced label="Advanced" onOpenChange={setAdvancedOpen} open={advancedOpen}>
        <TunnelSection className="col-span-full" title="Phase 1">
          {rows('Phase 1', {
            hidden: (field) => !fortinetIPsecFieldVisible(field.key, value.settings),
          })}
        </TunnelSection>
        <TunnelSection className="col-span-full" title="Phase 2">
          {rows('Phase 2', {
            hidden: (field) => !fortinetIPsecFieldVisible(field.key, value.settings),
          })}
        </TunnelSection>
      </TunnelAdvanced>
    </>
  ) : null;
}

function TunnelProviderSections({
  value,
  tree,
  credentials,
  tunnels,
  setSetting,
  setValue,
  rows,
  busy,
  importOvpnProfile,
  useFortinetSso,
  setAdvancedOpen,
  advancedOpen,
  useWatchguardSso,
  credentialDraft,
  enterFortinetIPsecCredential,
}: {
  value: TunnelEditorValue;
  tree: TreeNode[];
  credentials: CredentialRecord[];
  tunnels: WormholeWorkspaceTunnel[];
  setSetting: (key: string, next: unknown) => void;
  setValue: Dispatch<SetStateAction<TunnelEditorValue>>;
  rows: (
    section: string,
    options?: {
      disabled?: (field: TunnelField) => boolean;
      hidden?: (field: TunnelField) => boolean;
      labelAction?: (field: TunnelField) => ReactNode;
    },
  ) => React.JSX.Element[];
  busy: boolean;
  importOvpnProfile: () => Promise<void>;
  useFortinetSso: boolean;
  setAdvancedOpen: Dispatch<SetStateAction<boolean>>;
  advancedOpen: boolean;
  useWatchguardSso: boolean;
  credentialDraft: FortinetIPsecCredentialDraft | null;
  enterFortinetIPsecCredential: (field: FortinetIPsecEditorField) => Promise<void>;
}) {
  return (
    <div className="grid gap-5 py-1">
      <SshJumpTunnelSection
        value={value}
        tree={tree}
        credentials={credentials}
        tunnels={tunnels}
        setSetting={setSetting}
        setValue={setValue}
      />
      {value.kind === 0 ? (
        <>
          <TunnelSection title="Interface">{rows('Interface')}</TunnelSection>
          <TunnelSection title="Peer">{rows('Peer')}</TunnelSection>
        </>
      ) : null}
      {value.kind === 1 ? (
        <>
          <div className="grid gap-3">
            {rows('Profile', {
              labelAction: () => (
                <Button
                  disabled={busy}
                  onClick={() => void importOvpnProfile()}
                  size="sm"
                  type="button"
                  variant="outline"
                >
                  <Upload data-icon="inline-start" />
                  Import from file…
                </Button>
              ),
            })}
          </div>
          <TunnelSection title="Authentication (optional)">{rows('Authentication')}</TunnelSection>
        </>
      ) : null}
      <FortinetSslSections
        value={value}
        rows={rows}
        useFortinetSso={useFortinetSso}
        setAdvancedOpen={setAdvancedOpen}
        advancedOpen={advancedOpen}
      />
      {value.kind === 3 ? (
        <>
          <TunnelSection
            contentClassName="grid-cols-[minmax(0,1fr)_7rem] sm:grid-cols-[minmax(0,1fr)_8rem]"
            title="Gateway"
          >
            {rows('Gateway')}
          </TunnelSection>
          <TunnelSection title="Authentication">
            {rows('Authentication', {
              hidden: (field) =>
                useWatchguardSso && (field.key === 'Username' || field.key === 'Password'),
            })}
          </TunnelSection>
          <TunnelAdvanced
            label="Manual profile fallback & advanced"
            onOpenChange={setAdvancedOpen}
            open={advancedOpen}
          >
            {rows('Advanced')}
          </TunnelAdvanced>
        </>
      ) : null}
      {value.kind === 4 ? (
        <>
          <TunnelSection>{rows('Connection mode')}</TunnelSection>
          <TunnelSection title="Gateway">{rows('Gateway')}</TunnelSection>
          <TunnelSection title="Authentication">{rows('Authentication')}</TunnelSection>
          {value.settings.Mode === 1 ? (
            <div className="grid gap-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <Label htmlFor="tunnel-ProfileOvpn">Profile</Label>
                <Button
                  disabled={busy}
                  onClick={() => void importOvpnProfile()}
                  size="sm"
                  type="button"
                  variant="outline"
                >
                  <Upload data-icon="inline-start" />
                  Import from file…
                </Button>
              </div>
              {rows('Profile')}
            </div>
          ) : null}
          <TunnelAdvanced
            label="Certificates & advanced"
            onOpenChange={setAdvancedOpen}
            open={advancedOpen}
          >
            {rows('Advanced')}
          </TunnelAdvanced>
        </>
      ) : null}
      {value.kind === 5 ? (
        <>
          <TunnelSection title="Gateway">{rows('Gateway')}</TunnelSection>
          <TunnelSection title="Microsoft Entra ID">{rows('Microsoft Entra ID')}</TunnelSection>
          <TunnelAdvanced label="Advanced" onOpenChange={setAdvancedOpen} open={advancedOpen}>
            {rows('Advanced')}
          </TunnelAdvanced>
        </>
      ) : null}
      {value.kind === 6 ? (
        <>
          <TunnelSection title="Gateway">{rows('Gateway')}</TunnelSection>
          <TunnelSection title="Credentials">{rows('Credentials')}</TunnelSection>
          <TunnelAdvanced
            label="Two-factor & advanced"
            onOpenChange={setAdvancedOpen}
            open={advancedOpen}
          >
            <p className="text-[11px] leading-relaxed text-muted-foreground md:col-span-2">
              If the gateway prompts for a second factor, provide a TOTP secret (a code is generated
              automatically) or a static secondary password. SAML single sign-on and
              client-certificate authentication are not supported.
            </p>
            {rows('Two-factor & advanced')}
          </TunnelAdvanced>
        </>
      ) : null}
      <FortinetIpsecSections
        value={value}
        rows={rows}
        busy={busy}
        credentialDraft={credentialDraft}
        enterFortinetIPsecCredential={enterFortinetIPsecCredential}
        setSetting={setSetting}
        tunnels={tunnels}
        setAdvancedOpen={setAdvancedOpen}
        advancedOpen={advancedOpen}
      />
      {value.kind === 7 ? (
        <>
          <TunnelSection contentClassName="items-start md:grid-cols-2" title="Gateway">
            {rows('Gateway')}
          </TunnelSection>
          <TunnelSection title="Credentials">{rows('Credentials')}</TunnelSection>
          <TunnelAdvanced
            contentClassName="items-start"
            label="Certificates & advanced"
            onOpenChange={setAdvancedOpen}
            open={advancedOpen}
          >
            {rows('Certificates & advanced')}
          </TunnelAdvanced>
        </>
      ) : null}
    </div>
  );
}

type TunnelTestState = {
  tunnel: WormholeWorkspaceTunnel;
  status: 'idle' | 'connecting' | 'cancelling' | 'connected' | 'notice' | 'cancelled' | 'failed';
  targetProbed?: boolean;
  error?: string;
  progress?: string;
  log: string[];
};

// Tunnel CRUD, test progress, and editor lifecycle form one backend-owned workflow. Their local
// states transition independently, so combining them in a reducer would obscure those boundaries.
// react-doctor-disable-next-line react-doctor/no-giant-component, react-doctor/prefer-useReducer
export function TunnelsPage({
  onVaultEdit,
  onVaultDelete,
  tree,
  isAuthorized,
  credentials,
  tunnels,
  onTunnelsLoaded,
  onTunnelCreated,
  onTunnelUpdated,
  onTunnelDeleted,
}: {
  onVaultEdit?: (
    selection: import('../electron/vault-tunnel').VaultTunnelSelection | null,
  ) => Promise<void>;
  onVaultDelete?: (
    selection: import('../electron/vault-tunnel').VaultTunnelSelection,
  ) => Promise<void>;
  tree: TreeNode[];
  isAuthorized: boolean;
  credentials: CredentialRecord[];
  tunnels: WormholeWorkspaceTunnel[];
  onTunnelsLoaded: (tunnels: WormholeWorkspaceTunnel[]) => void;
  onTunnelCreated: (tunnel: WormholeWorkspaceTunnel) => void;
  onTunnelUpdated: (tunnel: WormholeWorkspaceTunnel) => void;
  onTunnelDeleted: (id: string) => void;
  // react-doctor-disable-next-line react-doctor/prefer-useReducer
}) {
  const [searchText, setSearchText] = useState('');
  const { confirm, confirmationDialog } = useConfirmationDialog(isAuthorized);
  const [providerFilter, setProviderFilter] = useState<string | null>(null);
  const [editorOpen, setEditorOpen] = useState(false);
  const [editorValue, setEditorValue] = useState<TunnelEditorValue>(blankTunnelEditor);
  const [actionError, setActionError] = useState(
    window.wormhole ? '' : 'The VPN service is unavailable.',
  );
  const [testState, setTestState] = useState<TunnelTestState | null>(null);
  const [testTargetHost, setTestTargetHost] = useState('');
  const [testTargetPort, setTestTargetPort] = useState('');
  const [testInputError, setTestInputError] = useState('');
  const searchInputRef = useRef<HTMLInputElement>(null);
  const dialogTriggerRef = useRef<HTMLButtonElement>(null);
  const pendingTunnelEditRef = useRef<{ id: string } | null>(null);
  const testAttemptRef = useRef(0);
  const summaryLoadAttemptRef = useRef(0);
  const deferredSearchText = useDeferredValue(searchText);
  const searchResultsPending = listSearchResultsArePending(searchText, deferredSearchText);
  const normalizedTunnelSearch = normalizeListSearch(deferredSearchText);
  const tunnelSearchActive = normalizedTunnelSearch.length > 0;
  const providerCounts = useMemo(() => {
    const counts = new Map<string, number>();
    if (providerFilter !== null) counts.set(providerFilter, 0);
    for (const tunnel of tunnels) counts.set(tunnel.kind, (counts.get(tunnel.kind) ?? 0) + 1);
    return [...counts].sort(([left], [right]) => left.localeCompare(right));
  }, [providerFilter, tunnels]);
  const providerTunnels = useMemo(
    () =>
      providerFilter === null
        ? tunnels
        : tunnels.filter((tunnel) => tunnel.kind === providerFilter),
    [providerFilter, tunnels],
  );
  const tunnelSearchIndex = useMemo(
    () =>
      tunnelSearchActive
        ? providerTunnels.map((tunnel) => ({
            item: tunnel,
            text: `${tunnel.name}\u0000${tunnel.kind}\u0000${tunnel.endpoint ?? ''}`.toLowerCase(),
          }))
        : [],
    [providerTunnels, tunnelSearchActive],
  );
  const filteredTunnels = useMemo(
    () => filterListSearchIndex(providerTunnels, tunnelSearchIndex, normalizedTunnelSearch),
    [normalizedTunnelSearch, providerTunnels, tunnelSearchIndex],
  );

  useEffect(() => {
    if (onVaultEdit) return;
    let active = true;
    const attempt = ++summaryLoadAttemptRef.current;
    const api = window.wormhole;
    if (!api) return;
    api
      .listTunnels()
      .then((loaded) => {
        if (active && attempt === summaryLoadAttemptRef.current) onTunnelsLoaded(loaded);
      })
      .catch((loadError: unknown) => {
        if (active && attempt === summaryLoadAttemptRef.current) {
          setActionError(
            loadError instanceof Error ? loadError.message : 'Could not load VPN tunnels.',
          );
        }
      });
    return () => {
      active = false;
    };
  }, [onTunnelsLoaded, onVaultEdit]);

  useEffect(() => {
    return window.wormhole?.onTunnelTestProgress((event) => {
      if (event.attempt !== testAttemptRef.current) return;
      setTestState((current) =>
        current
          ? {
              ...current,
              progress: tunnelTestPhaseLabel(event.phase, event.detail),
              log: appendTunnelTestLog(current.log, event.detail),
            }
          : current,
      );
    });
  }, []);

  function restoreTunnelFocus(event: Event) {
    // A later interaction may have taken focus while the menu or dialog was closing.
    const active = document.activeElement;
    if (active && active !== document.body) {
      event.preventDefault();
      return;
    }
    const trigger = dialogTriggerRef.current;
    if (!trigger) return;
    event.preventDefault();
    const target = trigger.isConnected && !trigger.disabled ? trigger : searchInputRef.current;
    target?.focus({ preventScroll: true });
  }

  function addTunnel(trigger: HTMLButtonElement) {
    pendingTunnelEditRef.current = null;
    dialogTriggerRef.current = trigger;
    setActionError('');
    if (onVaultEdit) {
      void onVaultEdit(null).catch((error: unknown) =>
        setActionError(
          error instanceof Error ? error.message : 'Could not open VPN tunnel editor.',
        ),
      );
      return;
    }
    setEditorValue(blankTunnelEditor());
    setEditorOpen(true);
  }

  function setTunnelEditorOpen(open: boolean) {
    setEditorOpen(open);
    if (!open) setEditorValue(blankTunnelEditor());
  }

  async function editTunnel(tunnel: WormholeWorkspaceTunnel, trigger: HTMLButtonElement) {
    const api = window.wormhole;
    if (!api) {
      setActionError('The VPN service is unavailable.');
      return;
    }
    const request = { id: tunnel.id };
    pendingTunnelEditRef.current = request;
    setActionError('');
    try {
      if (onVaultEdit) {
        if (!tunnel.rowVersion) throw Error('Refresh the workspace before editing this tunnel.');
        await onVaultEdit({ id: tunnel.id, rowVersion: tunnel.rowVersion });
        return;
      }
      const details = await api.readTunnel(tunnel.id);
      if (pendingTunnelEditRef.current !== request) return;
      dialogTriggerRef.current = trigger;
      setEditorValue(tunnelEditorFromDetails(details));
      setEditorOpen(true);
    } catch (error) {
      if (pendingTunnelEditRef.current === request) {
        setActionError(error instanceof Error ? error.message : 'Could not read VPN tunnel.');
      }
    } finally {
      if (pendingTunnelEditRef.current === request) pendingTunnelEditRef.current = null;
    }
  }

  async function deleteTunnel(tunnel: WormholeWorkspaceTunnel) {
    const api = window.wormhole;
    if (
      !api ||
      !(await confirm({
        title: `Delete VPN tunnel “${tunnel.name}”?`,
        description: 'This cannot be undone.',
        confirmLabel: 'Delete VPN tunnel',
        destructive: true,
      }))
    )
      return;
    if (pendingTunnelEditRef.current?.id === tunnel.id) pendingTunnelEditRef.current = null;
    setActionError('');
    try {
      if (onVaultDelete) {
        if (!tunnel.rowVersion) throw Error('Refresh the workspace before deleting this tunnel.');
        await onVaultDelete({ id: tunnel.id, rowVersion: tunnel.rowVersion });
        return;
      }
      const result = await api.deleteTunnel(tunnel.id);
      if (!result.deleted) {
        setActionError(result.error ?? 'Could not delete VPN tunnel.');
        return;
      }
      ++summaryLoadAttemptRef.current;
      onTunnelDeleted(tunnel.id);
    } catch (error) {
      setActionError(error instanceof Error ? error.message : 'Could not delete VPN tunnel.');
    }
  }

  function openTunnelTest(tunnel: WormholeWorkspaceTunnel, trigger: HTMLButtonElement) {
    if (testState) return;
    pendingTunnelEditRef.current = null;
    dialogTriggerRef.current = trigger;
    setActionError('');
    setTestTargetHost('');
    setTestTargetPort('');
    setTestInputError('');
    setTestState({ tunnel, status: 'idle', log: [] });
  }

  async function runTunnelTest() {
    const api = window.wormhole;
    if (
      !api ||
      !testState ||
      testState.status === 'connecting' ||
      testState.status === 'cancelling'
    ) {
      if (!api) setActionError('The VPN service is unavailable.');
      return;
    }
    const parsedTarget = parseTunnelProbeTarget(testTargetHost, testTargetPort);
    if (parsedTarget.error) {
      setTestInputError(parsedTarget.error);
      return;
    }
    setActionError('');
    setTestInputError('');
    const attempt = ++testAttemptRef.current;
    const tunnel = testState.tunnel;
    setTestState({
      tunnel,
      status: 'connecting',
      targetProbed: Boolean(parsedTarget.target),
      log: [],
    });
    try {
      const result = await api.testTunnel({
        id: tunnel.id,
        attempt,
        ...(parsedTarget.target
          ? {
              targetHost: parsedTarget.target.host,
              targetPort: parsedTarget.target.port,
            }
          : {}),
      });
      if (attempt !== testAttemptRef.current) return;
      if (!result.connected) {
        const message = result.error || 'The VPN tunnel test failed.';
        setTestState((current) =>
          current
            ? {
                ...current,
                status: isTunnelTestCancellation(message)
                  ? 'cancelled'
                  : isTunnelTestNotice(message)
                    ? 'notice'
                    : 'failed',
                error: message,
              }
            : current,
        );
        return;
      }
      setTestState((current) => (current ? { ...current, status: 'connected' } : current));
    } catch (error) {
      if (attempt !== testAttemptRef.current) return;
      const message = userFacingTunnelError(error) || 'The VPN tunnel test failed.';
      setTestState((current) =>
        current
          ? {
              ...current,
              status: isTunnelTestCancellation(message)
                ? 'cancelled'
                : isTunnelTestNotice(message)
                  ? 'notice'
                  : 'failed',
              error: message,
            }
          : current,
      );
    }
  }

  async function cancelTunnelTestRun() {
    if (testState?.status !== 'connecting') return;
    const attempt = testAttemptRef.current;
    setTestState((current) =>
      current ? { ...current, status: 'cancelling', error: undefined } : current,
    );
    try {
      await window.wormhole?.cancelTunnelTest();
      if (attempt !== testAttemptRef.current) return;
      setTestState((current) =>
        current ? { ...current, status: 'cancelled', error: undefined } : current,
      );
    } catch (error) {
      if (attempt !== testAttemptRef.current) return;
      setTestState((current) =>
        current
          ? {
              ...current,
              status: 'failed',
              error: userFacingTunnelError(error) || 'Could not cancel the VPN tunnel test.',
            }
          : current,
      );
    }
  }

  function closeTunnelTest() {
    if (testState?.status === 'connecting') {
      void cancelTunnelTestRun();
      return;
    }
    if (testState?.status === 'cancelling') return;
    ++testAttemptRef.current;
    setTestState(null);
    setTestInputError('');
  }

  function tunnelSaved(tunnel: WormholeWorkspaceTunnel) {
    ++summaryLoadAttemptRef.current;
    if (editorValue.id) onTunnelUpdated(tunnel);
    else onTunnelCreated(tunnel);
  }

  const providerFilterLabel = providerFilter ?? 'All providers';

  return (
    <section
      className="flex h-full min-h-0 flex-col overflow-hidden px-6 pt-5"
      data-tunnels-page=""
    >
      <h2 className="shrink-0 text-xl font-semibold tracking-tight">VPN tunnels</h2>

      <div className="mt-4 flex shrink-0 flex-wrap items-center gap-2">
        <SearchField
          aria-label="Search tunnels"
          className="min-w-[min(100%,15rem)] max-w-xl flex-1"
          onChange={(event) => setSearchText(event.target.value)}
          onClear={() => setSearchText('')}
          placeholder="Search tunnels"
          ref={searchInputRef}
          type="search"
          value={searchText}
        />
        <div className="flex max-w-full flex-wrap items-center gap-2">
          <DropdownMenu
            onOpenChange={(open) => {
              if (open) dialogTriggerRef.current = null;
            }}
          >
            <DropdownMenuTrigger asChild>
              <Button
                aria-label={`Filter tunnels by provider: ${providerFilterLabel}`}
                className="max-w-40 !text-xs data-active:selected-surface"
                data-active={providerFilter !== null}
                size="default"
                variant="outline"
              >
                <ListFilter data-icon="inline-start" />
                <span className="truncate">{providerFilterLabel}</span>
                <ChevronDown data-icon="inline-end" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent
              align="end"
              className="w-60 min-w-0 max-w-(--radix-dropdown-menu-content-available-width)"
              onCloseAutoFocus={restoreTunnelFocus}
            >
              <DropdownMenuRadioGroup
                onValueChange={(value) => setProviderFilter(value || null)}
                value={providerFilter ?? ''}
              >
                <DropdownMenuRadioItem className="min-h-7 text-xs" value="">
                  <span className="min-w-0 flex-1">All providers</span>
                  <span className="text-muted-foreground tabular-nums">{tunnels.length}</span>
                </DropdownMenuRadioItem>
                {providerCounts.map(([kind, count]) => (
                  <DropdownMenuRadioItem className="min-h-7 text-xs" key={kind} value={kind}>
                    <TunnelProviderIcon kind={kind} />
                    <span className="min-w-0 flex-1 truncate">{kind}</span>
                    <span className="text-muted-foreground tabular-nums">{count}</span>
                  </DropdownMenuRadioItem>
                ))}
              </DropdownMenuRadioGroup>
            </DropdownMenuContent>
          </DropdownMenu>
          <Button className="!text-xs" onClick={(event) => addTunnel(event.currentTarget)}>
            <Plus aria-hidden="true" data-icon="inline-start" />
            Add VPN tunnel
          </Button>
        </div>
      </div>
      {actionError ? (
        <p className="mt-2 text-xs text-muted-foreground" role="alert">
          {actionError}
        </p>
      ) : null}

      <div aria-busy={searchResultsPending} className="mt-4 min-h-0 flex-1">
        {filteredTunnels.length === 0 ? (
          <div className="flex h-full items-center justify-center px-6 text-center">
            <div className="max-w-[420px] space-y-2">
              <Network className="mx-auto size-8 text-muted-foreground/50 dark:text-foreground" />
              <h3 className="text-sm font-semibold">
                {tunnels.length === 0 ? 'No VPN tunnels yet' : 'No matching tunnels'}
              </h3>
              <p className="text-xs leading-relaxed text-muted-foreground">
                {tunnels.length === 0
                  ? 'Add a VPN tunnel to route a connection through a secure path.'
                  : 'Try a different search or select another provider.'}
              </p>
            </div>
          </div>
        ) : (
          <VirtualCardGrid
            ariaLabel="VPN tunnels"
            bottomPadding={16}
            className="h-full"
            endPadding={8}
            gap={12}
            getKey={(tunnel) => tunnel.id}
            items={filteredTunnels}
            maximumColumnCount={3}
            minimumColumnWidth={256}
            renderItem={(tunnel) => (
              <Card className="h-full gap-0 p-3">
                <CardHeader className="gap-1.5 px-0">
                  <div className="flex min-w-0 items-center gap-2">
                    <TunnelProviderIcon kind={tunnel.kind} size="card" />
                    <TextTooltip text={tunnel.name}>
                      <CardTitle className="min-w-0 flex-1 truncate text-sm font-semibold">
                        {tunnel.name}
                      </CardTitle>
                    </TextTooltip>
                    <Badge className="max-w-[45%] bg-background" variant="outline">
                      <span className="truncate">{tunnel.kind}</span>
                    </Badge>
                  </div>
                  <TextTooltip text={tunnel.endpoint}>
                    <CardDescription className="truncate text-xs">
                      {tunnel.endpoint || 'Endpoint unavailable'}
                    </CardDescription>
                  </TextTooltip>
                </CardHeader>
                <div className="mt-auto flex items-center gap-1 border-t border-border pt-2">
                  <Button
                    aria-label={`Test ${tunnel.name}`}
                    className="mr-auto !text-xs"
                    disabled={searchResultsPending}
                    onClick={(event) => openTunnelTest(tunnel, event.currentTarget)}
                    size="sm"
                    variant="ghost"
                  >
                    <FlaskConical aria-hidden="true" />
                    Test
                  </Button>
                  <IconButton
                    disabled={searchResultsPending}
                    label={`Edit ${tunnel.name}`}
                    onClick={(event) => void editTunnel(tunnel, event.currentTarget)}
                  >
                    <Pencil />
                  </IconButton>
                  <IconButton
                    disabled={searchResultsPending}
                    label={`Delete ${tunnel.name}`}
                    onClick={() => void deleteTunnel(tunnel)}
                  >
                    <Trash2 />
                  </IconButton>
                </div>
              </Card>
            )}
            resetKey={JSON.stringify([providerFilter, normalizedTunnelSearch])}
            rowHeight={124}
          />
        )}
      </div>
      {editorOpen ? (
        <TunnelEditorDialog
          tree={tree}
          isAuthorized={isAuthorized}
          credentials={credentials}
          tunnels={tunnels}
          initial={editorValue}
          key={editorValue.id ?? `new:${editorValue.kind}`}
          onCloseAutoFocus={restoreTunnelFocus}
          onOpenChange={setTunnelEditorOpen}
          onSaved={tunnelSaved}
          open
        />
      ) : null}
      <TunnelTestDialog
        closeTunnelTest={closeTunnelTest}
        testState={testState}
        restoreTunnelFocus={restoreTunnelFocus}
        setTestTargetHost={setTestTargetHost}
        setTestInputError={setTestInputError}
        testTargetHost={testTargetHost}
        setTestTargetPort={setTestTargetPort}
        testTargetPort={testTargetPort}
        testInputError={testInputError}
        cancelTunnelTestRun={cancelTunnelTestRun}
        runTunnelTest={runTunnelTest}
      />
      {confirmationDialog}
    </section>
  );
}

function TunnelTestDialog({
  closeTunnelTest,
  testState,
  restoreTunnelFocus,
  setTestTargetHost,
  setTestInputError,
  testTargetHost,
  setTestTargetPort,
  testTargetPort,
  testInputError,
  cancelTunnelTestRun,
  runTunnelTest,
}: {
  closeTunnelTest: () => void;
  testState: TunnelTestState | null;
  restoreTunnelFocus: (event: Event) => void;
  setTestTargetHost: Dispatch<SetStateAction<string>>;
  setTestInputError: Dispatch<SetStateAction<string>>;
  testTargetHost: string;
  setTestTargetPort: Dispatch<SetStateAction<string>>;
  testTargetPort: string;
  testInputError: string;
  cancelTunnelTestRun: () => Promise<void>;
  runTunnelTest: () => Promise<void>;
}) {
  return (
    <Dialog
      onOpenChange={(open) => {
        if (!open) closeTunnelTest();
      }}
      open={testState !== null}
    >
      <DialogContent className="sm:max-w-lg" onCloseAutoFocus={restoreTunnelFocus}>
        <DialogHeader>
          <DialogTitle>Test VPN tunnel</DialogTitle>
          <DialogDescription>{testState?.tunnel.name}</DialogDescription>
        </DialogHeader>
        <div className="grid gap-3 sm:grid-cols-[1fr_8rem]">
          <div className="grid gap-2">
            <Label htmlFor="tunnel-test-target-host">Target host (optional)</Label>
            <Input
              disabled={testState?.status === 'connecting' || testState?.status === 'cancelling'}
              id="tunnel-test-target-host"
              onChange={(event) => {
                setTestTargetHost(event.target.value);
                setTestInputError('');
              }}
              placeholder="server.internal"
              value={testTargetHost}
            />
          </div>
          <div className="grid gap-2">
            <Label htmlFor="tunnel-test-target-port">Port</Label>
            <Input
              disabled={testState?.status === 'connecting' || testState?.status === 'cancelling'}
              id="tunnel-test-target-port"
              inputMode="numeric"
              onChange={(event) => {
                setTestTargetPort(event.target.value);
                setTestInputError('');
              }}
              placeholder="22"
              value={testTargetPort}
            />
          </div>
        </div>
        {testInputError ? <p className="text-xs text-destructive">{testInputError}</p> : null}
        <TunnelTestResult testState={testState} />
        {testState && testState.log.length > 0 ? (
          <div className="grid gap-2">
            <Label>Diagnostic log</Label>
            <ScrollArea className="h-32 rounded-md border border-border/70 bg-background/50">
              <ol
                aria-live="polite"
                className="grid gap-1 p-3 font-mono text-[10px] text-muted-foreground"
              >
                {testState.log.map((entry, index) => (
                  <li key={`${index}:${entry}`}>{entry}</li>
                ))}
              </ol>
            </ScrollArea>
          </div>
        ) : null}
        <DialogFooter>
          {testState?.status === 'connecting' ? (
            <Button onClick={() => void cancelTunnelTestRun()} type="button" variant="destructive">
              Cancel test
            </Button>
          ) : testState?.status === 'cancelling' ? (
            <Button disabled type="button" variant="outline">
              <LoaderCircle className="animate-spin" />
              Cancelling…
            </Button>
          ) : (
            <>
              <Button onClick={closeTunnelTest} type="button" variant="ghost">
                Close
              </Button>
              <Button onClick={() => void runTunnelTest()} type="button">
                Start test
              </Button>
            </>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function TunnelTestResult({ testState }: { testState: TunnelTestState | null }) {
  return (
    <div className="flex min-h-24 items-center gap-3 rounded-lg border border-border/70 bg-muted/20 px-4 py-3">
      <TunnelTestMessage testState={testState} />
    </div>
  );
}

function TunnelTestMessage({ testState }: { testState: TunnelTestState | null }) {
  switch (testState?.status) {
    case 'idle':
      return (
        <>
          <Info className="size-5 shrink-0 text-muted-foreground" />
          <p className="text-sm">Ready to start a temporary VPN tunnel.</p>
        </>
      );
    case 'connecting':
      return (
        <>
          <LoaderCircle className="size-5 shrink-0 animate-spin text-muted-foreground" />
          <p className="text-sm">{testState.progress ?? 'Connecting to the VPN gateway…'}</p>
        </>
      );
    case 'cancelling':
      return (
        <>
          <LoaderCircle className="size-5 shrink-0 animate-spin text-muted-foreground" />
          <p className="text-sm">Stopping the VPN tunnel test…</p>
        </>
      );
    case 'connected':
      return (
        <>
          <CheckCircle2 className="size-5 shrink-0 text-emerald-500" />
          <p className="text-sm">
            {testState.targetProbed
              ? 'VPN tunnel connected and the target is reachable.'
              : 'VPN tunnel connected successfully.'}
          </p>
        </>
      );
    case 'cancelled':
      return (
        <>
          <Info className="size-5 shrink-0 text-muted-foreground" />
          <div className="min-w-0 space-y-1">
            <p className="text-sm font-medium">Test cancelled.</p>
            <p className="text-xs leading-relaxed text-muted-foreground">
              The temporary tunnel was stopped and released.
            </p>
          </div>
        </>
      );
    case 'notice':
      return (
        <>
          <Info className="size-5 shrink-0 text-emerald-500" />
          <div className="min-w-0 space-y-1">
            <p className="text-sm font-medium">VPN preparation completed.</p>
            <p className="text-xs leading-relaxed text-muted-foreground">{testState.error}</p>
          </div>
        </>
      );
    default:
      return (
        <>
          <XCircle className="size-5 shrink-0 text-destructive" />
          <div className="min-w-0 space-y-1">
            <p className="text-sm font-medium">The test didn't go through.</p>
            <p className="text-xs leading-relaxed text-muted-foreground">{testState?.error}</p>
            <p className="text-xs leading-relaxed text-muted-foreground">
              Check the gateway settings and credentials, then try again.
            </p>
          </div>
        </>
      );
  }
}

function SettingsSection({
  title,
  description,
  children,
}: {
  title: string;
  description?: string;
  children: ReactNode;
}) {
  return (
    <section className="space-y-3">
      <div className="space-y-1 border-b border-border/60 pb-2">
        <h3 className="text-xs font-semibold tracking-tight text-foreground">{title}</h3>
        {description ? (
          <p className="text-[11px] leading-relaxed text-muted-foreground">{description}</p>
        ) : null}
      </div>
      <div className="space-y-3">{children}</div>
    </section>
  );
}

function SettingsSwitch({
  label,
  description,
  checked,
  disabled,
  onCheckedChange,
}: {
  label: string;
  description?: string;
  checked: boolean;
  disabled?: boolean;
  onCheckedChange: (checked: boolean) => void;
}) {
  return (
    <div className="flex items-center justify-between gap-6 border-b border-border/50 py-2.5 last:border-b-0">
      <div className="min-w-0 space-y-1">
        <p className="text-xs leading-4 font-medium text-foreground">{label}</p>
        {description ? (
          <p className="text-[11px] leading-[18px] text-muted-foreground">{description}</p>
        ) : null}
      </div>
      <Switch
        aria-label={label}
        checked={checked}
        disabled={disabled}
        onCheckedChange={onCheckedChange}
      />
    </div>
  );
}

function SettingsTabPanel({
  value,
  children,
  forceMount,
}: {
  value: SettingsTabId;
  children: ReactNode;
  forceMount?: true;
}) {
  const category = settingsCategoryById[value];
  return (
    <TabsContent
      className="min-h-0 flex-1 overflow-hidden data-[state=inactive]:hidden"
      forceMount={forceMount}
      value={value}
    >
      <ScrollArea className="h-full [&>[data-slot=scroll-area-viewport]>div]:block!">
        <div className="mx-auto w-full max-w-[600px] space-y-7 px-6 pt-8 pb-12 sm:px-8 sm:pt-9">
          <header className="space-y-1 pr-8">
            <h2 className="text-xl font-semibold tracking-tight text-foreground">
              {category.label}
            </h2>
            <p className="text-xs leading-relaxed text-muted-foreground">{category.description}</p>
          </header>
          {children}
        </div>
      </ScrollArea>
    </TabsContent>
  );
}

const settingsCategoryIcons: Record<SettingsTabId, ComponentType<{ className?: string }>> = {
  general: SlidersHorizontal,
  'file-transfer': ArrowRightLeft,
  security: Shield,
  extensions: Puzzle,
  mcp: Bot,
  backup: Database,
  logs: FileText,
  updates: Download,
};

function logsErrorMessage(error: unknown): string {
  if (error instanceof Error && error.message) return error.message;
  return "Wormhole couldn't complete this action. Try again.";
}

function LogLevelSetting({
  initialValue,
  loaded,
  onSaved,
}: {
  initialValue: LogLevel;
  loaded: boolean;
  onSaved: (level: LogLevel) => void;
}) {
  const [pendingLevel, setPendingLevel] = useState<LogLevel | null>(null);
  const [error, setError] = useState('');
  const saveState = useRef<ReturnType<typeof createLogLevelSaveState> | null>(null);
  const busy = pendingLevel !== null;
  const logLevel = pendingLevel ?? initialValue;

  async function commitLogLevel(next: string) {
    const api = window.wormhole;
    if (!api || !loaded || !isLogLevel(next)) return;
    const pending = saveState.current;
    if (next === (pending?.desired ?? initialValue)) return;
    setError('');
    setPendingLevel(next);
    if (pending) {
      pending.desired = next;
      return;
    }
    saveState.current = createLogLevelSaveState(initialValue);
    saveState.current.desired = next;
    try {
      await drainLogLevelChanges(
        saveState.current,
        async (target) => (await api.setLogLevel(target)).logLevel,
        onSaved,
      );
    } catch (error) {
      setError(logsErrorMessage(error));
    } finally {
      saveState.current = null;
      setPendingLevel(null);
    }
  }

  return (
    <SettingsSection title="Log level">
      <div className="grid max-w-52 gap-2">
        <Label htmlFor="settings-log-level">Detail level</Label>
        <Select disabled={!loaded} onValueChange={commitLogLevel} value={logLevel}>
          <SelectTrigger aria-busy={busy} id="settings-log-level" size="sm">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="info">Info</SelectItem>
            <SelectItem value="debug">Debug</SelectItem>
          </SelectContent>
        </Select>
      </div>
      <p className="text-[11px] leading-relaxed text-muted-foreground">
        {logLevel === 'debug'
          ? 'Debug adds verbose per-operation detail for diagnosing failures.'
          : 'Info logs high-level events (boot, connections, tunnels, errors).'}{' '}
        Running services pick up changes within one second.
      </p>
      {error ? <p className="text-[11px] text-destructive">{error}</p> : null}
    </SettingsSection>
  );
}

function RuntimeCredentialPasswordInput({
  id,
  ...props
}: Omit<ComponentProps<typeof Input>, 'type'> & { id: string }) {
  return <PasswordInput {...props} id={id} />;
}

function RuntimeBitwardenUnlockDialog({
  busy,
  error,
  onClose,
  onUnlock,
  open,
}: {
  busy: boolean;
  error: string;
  onClose: () => void;
  onUnlock: (masterPassword: string) => void;
  open: boolean;
}) {
  const passwordInput = useRef<HTMLInputElement>(null);
  const [hasPassword, setHasPassword] = useState(false);
  const [passwordVisible, setPasswordVisible] = useState(false);
  const passwordInputId = 'runtime-bitwarden-password';
  const bindPasswordInput = useCallback((input: HTMLInputElement | null) => {
    clearSecretInput(passwordInput.current);
    passwordInput.current = input;
  }, []);

  if (!open && (hasPassword || passwordVisible)) {
    setHasPassword(false);
    setPasswordVisible(false);
  }
  useLayoutEffect(() => {
    if (!open) clearSecretInput(passwordInput.current);
  }, [open]);

  function close() {
    clearSecretInput(passwordInput.current);
    setHasPassword(false);
    setPasswordVisible(false);
    onClose();
  }

  return (
    <Dialog onOpenChange={(nextOpen) => !nextOpen && !busy && close()} open={open}>
      <DialogContent className="border-border/70 bg-card text-card-foreground sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Unlock Bitwarden</DialogTitle>
          <DialogDescription>
            This action needs a Bitwarden login item. Unlock the vault to continue.
          </DialogDescription>
        </DialogHeader>
        <form
          className="grid gap-4"
          onSubmit={(event) => {
            event.preventDefault();
            if (busy) return;
            const masterPassword = takeOneShotSecret(passwordInput.current);
            setHasPassword(false);
            setPasswordVisible(false);
            if (!masterPassword) return;
            onUnlock(masterPassword);
          }}
        >
          <div className="grid gap-2">
            <Label htmlFor={passwordInputId}>Master password</Label>
            <PasswordInput
              autoFocus
              autoComplete="current-password"
              id={passwordInputId}
              onChange={(event) => setHasPassword(event.target.value.length > 0)}
              ref={bindPasswordInput}
              spellCheck={false}
              visible={passwordVisible}
              onVisibilityChange={setPasswordVisible}
              toggleDisabled={busy}
            />
          </div>
          {error ? (
            <p className="text-[11px] text-destructive" role="alert">
              {error}
            </p>
          ) : null}
          <DialogFooter>
            <Button disabled={busy} onClick={close} type="button" variant="ghost">
              Cancel
            </Button>
            <Button disabled={busy || !hasPassword} type="submit">
              <KeyRound data-icon="inline-start" />
              {busy ? 'Unlocking…' : 'Unlock and continue'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function BitwardenCliDialog({
  currentServerRegion,
  defaultServerRegion,
  error,
  loginBusy,
  mode,
  onClose,
  onLogin,
  onUnlock,
}: {
  currentServerRegion: 'US' | 'EU' | null;
  defaultServerRegion: 'UnitedStates' | 'Europe' | 'Current';
  error: string;
  loginBusy: boolean;
  mode: 'login' | 'unlock' | null;
  onClose: () => void;
  onLogin: (
    email: string,
    masterPassword: string,
    authenticatorCode: string | undefined,
    serverRegion: 'UnitedStates' | 'Europe' | 'Current',
  ) => void;
  onUnlock: (masterPassword: string) => void;
}) {
  const [email, setEmail] = useState('');
  const masterPasswordInput = useRef<HTMLInputElement>(null);
  const authenticatorCodeInput = useRef<HTMLInputElement>(null);
  const [hasMasterPassword, setHasMasterPassword] = useState(false);
  const [masterPasswordVisible, setMasterPasswordVisible] = useState(false);
  const [serverRegion, setServerRegion] = useState(defaultServerRegion);

  const bindMasterPasswordInput = useCallback((input: HTMLInputElement | null) => {
    clearSecretInput(masterPasswordInput.current);
    masterPasswordInput.current = input;
  }, []);
  const bindAuthenticatorCodeInput = useCallback((input: HTMLInputElement | null) => {
    clearSecretInput(authenticatorCodeInput.current);
    authenticatorCodeInput.current = input;
  }, []);

  function reset() {
    setEmail('');
    clearSecretInput(masterPasswordInput.current);
    clearSecretInput(authenticatorCodeInput.current);
    setHasMasterPassword(false);
    setMasterPasswordVisible(false);
    setServerRegion(defaultServerRegion);
  }

  const isLogin = mode === 'login';
  const passwordInputId = isLogin ? 'bw-login-password' : 'bw-unlock-password';
  const passwordField = (
    <div className="grid gap-2">
      <Label htmlFor={passwordInputId}>Master password</Label>
      <PasswordInput
        autoComplete="current-password"
        autoFocus={!isLogin}
        id={passwordInputId}
        onChange={(event) => setHasMasterPassword(event.target.value.length > 0)}
        ref={bindMasterPasswordInput}
        required
        spellCheck={false}
        visible={masterPasswordVisible}
        onVisibilityChange={setMasterPasswordVisible}
        toggleDisabled={loginBusy}
      />
    </div>
  );
  return (
    <Dialog
      onOpenChange={(open) => {
        if (!open && !loginBusy) {
          reset();
          onClose();
        }
      }}
      open={mode !== null}
    >
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto border-border/70 bg-card text-card-foreground sm:max-w-md">
        <form
          className="min-w-0 space-y-4"
          onSubmit={(event) => {
            event.preventDefault();
            if (loginBusy) return;
            const masterPassword = takeOneShotSecret(masterPasswordInput.current);
            const authenticatorCode = takeOneShotSecret(authenticatorCodeInput.current);
            setHasMasterPassword(false);
            setMasterPasswordVisible(false);
            if (isLogin) {
              onLogin(email, masterPassword, authenticatorCode || undefined, serverRegion);
            } else {
              onUnlock(masterPassword);
            }
          }}
        >
          <DialogHeader>
            <DialogTitle>{isLogin ? 'Log in to Bitwarden' : 'Unlock Bitwarden vault'}</DialogTitle>
            <DialogDescription>
              {isLogin
                ? 'Enter your Bitwarden account credentials to connect this vault.'
                : 'Enter your master password to unlock the vault.'}
            </DialogDescription>
          </DialogHeader>
          {isLogin ? (
            <div className="space-y-3">
              <div className="grid gap-2">
                <Label>Server region</Label>
                <Select
                  disabled={loginBusy}
                  onValueChange={(value) =>
                    setServerRegion(value as 'UnitedStates' | 'Europe' | 'Current')
                  }
                  value={serverRegion}
                >
                  <SelectTrigger className="w-full">
                    <SelectValue>
                      {serverRegion === 'Current'
                        ? formatBitwardenCurrentServerLabel(currentServerRegion)
                        : undefined}
                    </SelectValue>
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="Current">
                      {formatBitwardenCurrentServerLabel(currentServerRegion)}
                    </SelectItem>
                    <SelectItem value="UnitedStates">
                      United States (vault.bitwarden.com)
                    </SelectItem>
                    <SelectItem value="Europe">Europe (vault.bitwarden.eu)</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="grid gap-2">
                <Label htmlFor="bw-login-email">Email</Label>
                <Input
                  autoComplete="username"
                  autoFocus
                  id="bw-login-email"
                  onChange={(event) => setEmail(event.target.value)}
                  placeholder="you@example.com"
                  required
                  spellCheck={false}
                  type="email"
                  value={email}
                />
              </div>
              {passwordField}
              <div className="grid gap-2">
                <Label htmlFor="bw-login-2fa">
                  Two-step login code <span className="text-muted-foreground">(optional)</span>
                </Label>
                <Input
                  autoComplete="one-time-code"
                  id="bw-login-2fa"
                  placeholder="000000"
                  ref={bindAuthenticatorCodeInput}
                  spellCheck={false}
                  type="text"
                />
              </div>
            </div>
          ) : (
            passwordField
          )}
          {error ? (
            <p className="text-sm break-words text-destructive" role="alert">
              {error}
            </p>
          ) : null}
          <DialogFooter>
            <Button
              disabled={loginBusy}
              onClick={() => {
                reset();
                onClose();
              }}
              type="button"
              variant="ghost"
            >
              Cancel
            </Button>
            <Button
              disabled={loginBusy || !hasMasterPassword || (isLogin && !email.trim())}
              type="submit"
            >
              {loginBusy ? 'Working…' : isLogin ? 'Log in' : 'Unlock'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

type BitwardenAccessPromptState = {
  mode: 'login' | 'unlock';
  serverRegion: WormholeBitwardenCliState['serverRegion'];
  currentServerRegion: 'US' | 'EU' | null;
};

function bitwardenAccessPromptState(
  state: WormholeBitwardenStartupState | null | undefined,
): BitwardenAccessPromptState | null {
  if (!state) return null;
  const mode = bitwardenCliAuthMode(state.status);
  return mode
    ? {
        mode,
        serverRegion: state.serverRegion,
        currentServerRegion: bitwardenCliServerRegionCode(state.status.serverUrl),
      }
    : null;
}

function BitwardenAccessPrompt({
  initialState,
  onAuthenticated,
  onClose,
}: {
  initialState?: WormholeBitwardenStartupState | null;
  onAuthenticated: () => Promise<void>;
  onClose: () => void;
}) {
  const onAuthenticatedRef = useRef(onAuthenticated);
  useLayoutEffect(() => {
    onAuthenticatedRef.current = onAuthenticated;
  }, [onAuthenticated]);
  const [prompt, setPrompt] = useState<BitwardenAccessPromptState | null>(() =>
    bitwardenAccessPromptState(initialState),
  );
  const [busy, setBusy] = useState(false);
  const [checking, setChecking] = useState(initialState === undefined);
  const [error, setError] = useState('');
  const active = useRef(false);
  const submitting = useRef(false);
  const startupRequest = useRef<Promise<WormholeBitwardenStartupState | null> | null>(
    initialState === undefined ? null : Promise.resolve(initialState),
  );
  const open = checking || prompt !== null || error !== '';

  useEffect(() => {
    active.current = true;
    let current = true;
    const api = window.wormhole;
    if (api) {
      // Share the read across StrictMode's effect replay, but discard callbacks from a
      // previous mount. App unmounts this prompt as soon as Wormhole locks.
      startupRequest.current ??= api.readBitwardenStartupState();
      void startupRequest.current
        .then((state) => {
          if (!current || !active.current) return;
          setChecking(false);
          if (!state) {
            setError('Bitwarden is unavailable. Enable the vault in Settings and try again.');
            return;
          }
          const nextPrompt = bitwardenAccessPromptState(state);
          setPrompt(nextPrompt);
          if (!nextPrompt) {
            if (state.status.hasSessionKey)
              void onAuthenticatedRef.current().catch(() => undefined);
            else setError('Could not determine the Bitwarden vault status. Try again.');
          }
        })
        .catch(() => {
          if (!current || !active.current) return;
          setChecking(false);
          setError('Could not check Bitwarden. Check the vault settings and try again.');
        });
    }
    return () => {
      current = false;
      active.current = false;
    };
  }, []);

  async function authenticate(
    operation: (api: NonNullable<Window['wormhole']>) => Promise<unknown>,
    mode: 'login' | 'unlock',
  ) {
    const api = window.wormhole;
    if (!api || submitting.current) return;
    submitting.current = true;
    setBusy(true);
    setError('');
    try {
      await operation(api);
      if (!active.current) return;
      setPrompt(null);
      // Close the secret prompt as soon as authentication succeeds, before refreshing
      // the catalog. Unlock already synchronizes the vault in the Go service.
      if (mode === 'login') {
        await api.syncBitwardenCli().catch(() => undefined);
      }
      if (active.current) await onAuthenticatedRef.current().catch(() => undefined);
    } catch (error) {
      if (active.current) {
        setError(formatBitwardenAuthenticationError(error, mode));
      }
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }

  function close() {
    active.current = false;
    setPrompt(null);
    setChecking(false);
    setError('');
    onClose();
  }

  if (!prompt) {
    return (
      <Dialog onOpenChange={(nextOpen) => !nextOpen && close()} open={open}>
        <DialogContent className="border-border/70 bg-card text-card-foreground sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Bitwarden</DialogTitle>
            <DialogDescription>
              {checking ? 'Checking the vault for this action…' : error}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button onClick={close} type="button" variant="ghost">
              Cancel
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    );
  }
  if (prompt.mode === 'unlock') {
    return (
      <RuntimeBitwardenUnlockDialog
        busy={busy}
        error={error}
        onClose={close}
        onUnlock={(masterPassword) =>
          void authenticate((api) => api.unlockBitwardenCli(masterPassword), 'unlock')
        }
        open
      />
    );
  }
  return (
    <BitwardenCliDialog
      currentServerRegion={prompt.currentServerRegion}
      defaultServerRegion={prompt.serverRegion}
      error={error}
      loginBusy={busy}
      mode={prompt.mode}
      onClose={close}
      onLogin={(email, masterPassword, authenticatorCode, serverRegion) =>
        void authenticate(
          (api) =>
            api.loginBitwardenCli({
              email,
              masterPassword,
              authenticatorCode: authenticatorCode?.trim() || undefined,
              serverRegion: serverRegion === 'UnitedStates' ? 0 : serverRegion === 'Europe' ? 1 : 2,
            }),
          'login',
        )
      }
      onUnlock={(masterPassword) =>
        void authenticate((api) => api.unlockBitwardenCli(masterPassword), 'unlock')
      }
    />
  );
}

type BitwardenOperationDialogState = {
  status: 'working' | 'success' | 'warning' | 'error';
  message: string;
};

function BitwardenOperationDialog({
  description,
  state,
  title,
  onClose,
}: {
  description: string;
  state: BitwardenOperationDialogState | null;
  title: string;
  onClose: () => void;
}) {
  const working = state?.status === 'working';
  return (
    <Dialog
      onOpenChange={(open) => {
        if (!open && !working) onClose();
      }}
      open={state !== null}
    >
      <DialogContent
        className="max-h-[calc(100dvh-2rem)] grid-cols-1 grid-rows-[auto_minmax(0,1fr)_auto] border-border/70 bg-card text-card-foreground sm:max-w-sm"
        onEscapeKeyDown={(event) => {
          if (working) event.preventDefault();
        }}
        onPointerDownOutside={(event) => {
          if (working) event.preventDefault();
        }}
        showCloseButton={!working}
      >
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        <div className="flex min-h-0 min-w-0 items-start gap-3 overflow-y-auto rounded-lg border border-border/70 bg-background/40 p-3">
          {state?.status === 'working' ? (
            <LoaderCircle className="mt-0.5 size-4 shrink-0 animate-spin text-muted-foreground" />
          ) : state?.status === 'success' ? (
            <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-emerald-500" />
          ) : state?.status === 'warning' ? (
            <AlertCircle className="mt-0.5 size-4 shrink-0 text-amber-500" />
          ) : (
            <AlertCircle className="mt-0.5 size-4 shrink-0 text-destructive" />
          )}
          <p className="min-w-0 text-xs leading-relaxed wrap-anywhere">
            {state?.message ?? 'Preparing Bitwarden operation…'}
          </p>
        </div>
        <DialogFooter>
          <Button disabled={working} onClick={onClose} type="button">
            Close
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

const mcpTokenPlaceholder = '<bearer-token — click Reveal or Copy config>';

function mcpClientCopyDetails(client: McpClient): {
  label: string;
  caption: string;
} {
  switch (client) {
    case 'claude-desktop':
      return {
        label: 'Claude Desktop config (claude_desktop_config.json)',
        caption: 'Use this configuration to connect Claude Desktop to Wormhole.',
      };
    case 'codex':
      return {
        label: 'Codex config (~/.codex/config.toml)',
        caption:
          'Codex speaks Streamable HTTP directly. Add this to ~/.codex/config.toml — it is TOML, not JSON.',
      };
    default:
      return {
        label: 'Claude Code config (.mcp.json)',
        caption:
          'Claude Code speaks Streamable HTTP directly. Add this to .mcp.json (project) or ~/.claude.json.',
      };
  }
}

function authSecretLabel(method: WormholeAuthFallback): string {
  return method === 'pin' ? 'PIN' : 'password';
}

function authModeLabel(mode: WormholeAuthMode): string {
  switch (mode) {
    case 'vault':
      return 'encrypted vault';
    case 'pin':
      return 'PIN';
    case 'password':
      return 'password';
    case 'windowsHello':
      return 'Windows Hello';
    default:
      return 'disabled';
  }
}

function authStateHasSecret(
  state: WormholeAuthState | null,
  method: WormholeAuthFallback,
): boolean {
  return method === 'pin' ? Boolean(state?.hasPin) : Boolean(state?.hasPassword);
}

function AuthSecretDialog({
  error,
  method,
  onOpenChange,
  onSubmit,
  open,
  busy,
}: {
  error: string;
  method: WormholeAuthFallback;
  onOpenChange: (open: boolean) => void;
  onSubmit: (secret: string) => Promise<void>;
  open: boolean;
  busy: boolean;
}) {
  const [secret, setSecret] = useState('');
  const [confirmation, setConfirmation] = useState('');
  const [validationError, setValidationError] = useState('');

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    if (!secret) {
      setValidationError(`Enter a ${authSecretLabel(method)}.`);
      return;
    }
    if (secret !== confirmation) {
      setValidationError('The entries do not match.');
      return;
    }
    setValidationError('');
    await onSubmit(secret);
  }

  const secretLabel = authSecretLabel(method);

  return (
    <Dialog onOpenChange={(nextOpen) => !busy && onOpenChange(nextOpen)} open={open}>
      <DialogContent className="border-border/70 bg-card text-card-foreground sm:max-w-sm">
        <DialogHeader>
          <DialogTitle>Set your Wormhole {secretLabel}</DialogTitle>
          <DialogDescription>
            {method === 'pin'
              ? 'Choose a PIN just for Wormhole. Do not use your Windows PIN.'
              : 'Choose a password just for Wormhole.'}
          </DialogDescription>
        </DialogHeader>
        <form className="grid gap-4" onSubmit={submit}>
          <div className="grid gap-2">
            <Label htmlFor="auth-new-secret">{secretLabel}</Label>
            <PasswordInput
              autoFocus
              autoComplete="new-password"
              id="auth-new-secret"
              inputMode={method === 'pin' ? 'numeric' : undefined}
              onChange={(event) => setSecret(event.target.value)}
              placeholder={method === 'pin' ? '4–12 digits' : 'At least 8 characters'}
              value={secret}
            />
          </div>
          <div className="grid gap-2">
            <Label htmlFor="auth-confirm-secret">Confirm {secretLabel}</Label>
            <PasswordInput
              autoComplete="new-password"
              id="auth-confirm-secret"
              inputMode={method === 'pin' ? 'numeric' : undefined}
              onChange={(event) => setConfirmation(event.target.value)}
              value={confirmation}
            />
          </div>
          {validationError || error ? (
            <p className="text-[11px] text-destructive">{validationError || error}</p>
          ) : null}
          <DialogFooter>
            <Button
              disabled={busy}
              onClick={() => onOpenChange(false)}
              type="button"
              variant="outline"
            >
              Cancel
            </Button>
            <Button disabled={busy || !secret || !confirmation} type="submit">
              {busy ? 'Saving…' : 'Save'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function formatLastUpdateCheck(stamp: string | null): string {
  if (!stamp) return 'Last checked: never';
  const date = new Date(stamp);
  if (Number.isNaN(date.getTime())) return 'Last checked: never';
  return `Last checked: ${date.toLocaleString()}`;
}

const markdownInlinePattern = /(\*\*[^*]+\*\*|\*[^*]+\*|`[^`]+`|\[[^\]]+\]\(https?:\/\/[^)\s]+\))/;

function renderMarkdownInline(text: string, keyPrefix: string): ReactNode[] {
  const nodes: ReactNode[] = [];
  let searchFrom = 0;
  for (const part of text.split(markdownInlinePattern)) {
    if (!part) continue;
    const sourceOffset = text.indexOf(part, searchFrom);
    searchFrom = sourceOffset + part.length;
    const key = `${keyPrefix}:${sourceOffset}`;
    if (part.startsWith('`') && part.endsWith('`') && part.length >= 2) {
      nodes.push(<code key={key}>{part.slice(1, -1)}</code>);
      continue;
    }
    if (part.startsWith('**') && part.endsWith('**') && part.length >= 4) {
      nodes.push(<strong key={key}>{part.slice(2, -2)}</strong>);
      continue;
    }
    if (part.startsWith('*') && part.endsWith('*') && part.length >= 2) {
      nodes.push(<em key={key}>{part.slice(1, -1)}</em>);
      continue;
    }
    const link = part.match(/^\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)$/);
    if (link) {
      const url = link[2];
      nodes.push(
        <button
          className="text-foreground underline decoration-border underline-offset-2 hover:text-foreground/80"
          key={key}
          onClick={() => {
            void window.wormhole?.openExternal(url).catch(() => {
              // Opening the release page is a convenience; a failure is not actionable here.
            });
          }}
          type="button"
        >
          {link[1]}
        </button>,
      );
      continue;
    }
    nodes.push(<span key={key}>{part}</span>);
  }
  return nodes;
}

// ReleaseNotesMarkdown is a deliberately small markdown renderer for GitHub release bodies:
// headings, bullet/numbered lists, fenced code blocks, paragraphs, and inline
// bold/italic/code/links. It never injects raw HTML.
function ReleaseNotesMarkdown({ markdown }: { markdown: string }) {
  return useMemo(() => {
    const lines = markdown.replace(/\r\n?/g, '\n').split('\n');
    const blocks: ReactNode[] = [];
    let sourceOffset = 0;
    let listType: 'ul' | 'ol' | null = null;
    let listStartOffset = 0;
    let listItems: Array<{ sourceOffset: number; text: string }> = [];
    let paragraph: string[] = [];
    let paragraphStartOffset = 0;
    let codeLines: string[] | null = null;
    let codeStartOffset = 0;

    const flushParagraph = () => {
      if (paragraph.length === 0) return;
      const text = paragraph.join(' ').trim();
      paragraph = [];
      if (!text) return;
      const key = `paragraph:${paragraphStartOffset}`;
      blocks.push(<p key={key}>{renderMarkdownInline(text, key)}</p>);
    };
    const flushList = () => {
      if (!listType) return;
      const items = listItems;
      const type = listType;
      listType = null;
      listItems = [];
      blocks.push(
        type === 'ol' ? (
          <ol className="list-decimal space-y-0.5 pl-4" key={`list:${listStartOffset}`}>
            {items.map((item) => (
              <li key={`item:${item.sourceOffset}`}>
                {renderMarkdownInline(item.text, `item:${item.sourceOffset}`)}
              </li>
            ))}
          </ol>
        ) : (
          <ul className="list-disc space-y-0.5 pl-4" key={`list:${listStartOffset}`}>
            {items.map((item) => (
              <li key={`item:${item.sourceOffset}`}>
                {renderMarkdownInline(item.text, `item:${item.sourceOffset}`)}
              </li>
            ))}
          </ul>
        ),
      );
    };

    for (const line of lines) {
      const lineOffset = sourceOffset;
      sourceOffset += line.length + 1;
      if (codeLines) {
        if (line.trim().startsWith('```')) {
          blocks.push(
            <pre
              className="overflow-x-auto rounded-md bg-muted/70 p-3 font-mono text-[10px] leading-relaxed"
              key={`code:${codeStartOffset}`}
            >
              {codeLines.join('\n')}
            </pre>,
          );
          codeLines = null;
        } else {
          codeLines.push(line);
        }
        continue;
      }
      if (line.trim().startsWith('```')) {
        flushParagraph();
        flushList();
        codeLines = [];
        codeStartOffset = lineOffset;
        continue;
      }
      const heading = line.match(/^(#{1,6})\s+(.+)$/);
      if (heading) {
        flushParagraph();
        flushList();
        const key = `heading:${lineOffset}`;
        blocks.push(
          <p className="text-xs font-semibold text-foreground" key={key}>
            {renderMarkdownInline(heading[2], key)}
          </p>,
        );
        continue;
      }
      const unordered = line.match(/^[-*]\s+(.+)$/);
      const ordered = line.match(/^\d+\.\s+(.+)$/);
      if (unordered || ordered) {
        flushParagraph();
        const type: 'ul' | 'ol' = ordered ? 'ol' : 'ul';
        if (listType !== type) {
          flushList();
          listStartOffset = lineOffset;
        }
        listType = type;
        listItems.push({
          sourceOffset: lineOffset,
          text: (unordered ?? ordered)![1],
        });
        continue;
      }
      if (line.trim() === '') {
        flushParagraph();
        flushList();
        continue;
      }
      flushList();
      if (paragraph.length === 0) paragraphStartOffset = lineOffset;
      paragraph.push(line);
    }
    flushParagraph();
    flushList();
    if (codeLines) {
      blocks.push(
        <pre
          className="overflow-x-auto rounded-md bg-muted/70 p-3 font-mono text-[10px] leading-relaxed"
          key={`code:${codeStartOffset}`}
        >
          {codeLines.join('\n')}
        </pre>,
      );
    }
    return blocks.length > 0 ? blocks : <p>No release notes were provided.</p>;
  }, [markdown]);
}

function mcpSettingsView(
  mcpState: WormholeMcpStatus | null,
  mcpPort: string,
  mcpTokenRevealed: boolean,
  mcpToken: string,
  mcpClient: McpClient,
) {
  const mcpEnabled = mcpState?.enabled ?? false;
  const mcpRunning = mcpState?.running ?? false;
  const mcpEndpoint = mcpState?.endpoint ?? `http://127.0.0.1:${mcpPort || 8765}/mcp`;
  const mcpConfig = buildMcpConfig(
    mcpClient,
    mcpEndpoint,
    mcpTokenRevealed && mcpToken ? mcpToken : mcpTokenPlaceholder,
    window.wormhole?.platform ?? '',
  );
  const mcpConfigDetails = mcpClientCopyDetails(mcpClient);
  return { mcpEnabled, mcpRunning, mcpEndpoint, mcpConfig, mcpConfigDetails };
}

type WorkspaceUpdateState = {
  currentVersion: string;
  result: WormholeUpdateCheckResult | null;
  autoCheckForUpdates: boolean;
  lastUpdateCheck: string | null;
  dismissedUpdateVersion: string | null;
  busy: boolean;
  status: string;
  downloadProgress: number | null;
};

function updateSettingsView(update: WorkspaceUpdateState) {
  const updateAvailable = Boolean(update.result && isUpdateInstallable(update.result));
  const updateDismissible = Boolean(
    update.result && shouldOfferUpdate(update.result, update.dismissedUpdateVersion),
  );
  const showReleaseNotes = Boolean(update.result && shouldShowReleaseNotes(update.result));
  const updateMessage = updateStatusMessage(update.status, update.result);
  return { updateAvailable, updateDismissible, showReleaseNotes, updateMessage };
}

function selectedAuthSecret(
  authMethod: WormholeAuthMode,
  helloFallback: WormholeAuthFallback,
  authState: WormholeAuthState | null,
) {
  const selectedSecretMethod: WormholeAuthFallback | null =
    authMethod === 'disabled' || authMethod === 'vault'
      ? null
      : authMethod === 'windowsHello'
        ? helloFallback
        : authMethod;
  const selectedSecretExists = selectedSecretMethod
    ? authStateHasSecret(authState, selectedSecretMethod)
    : false;
  return { selectedSecretMethod, selectedSecretExists };
}

function readUnlockedSettings(api: NonNullable<Window['wormhole']>) {
  return Promise.allSettled([
    api.readAppSettings(),
    api.readBitwardenExtension(),
    api.readBitwardenCli(),
  ]);
}

// Settings hosts independent native services whose state must not share reducer transitions; the
// long component is an explicit composition root for those isolated settings sections.
// react-doctor-disable-next-line react-doctor/no-giant-component, react-doctor/prefer-useReducer
function SettingsPage({
  sshTheme,
  autoCopyOnSelect,
  backupEncryptionRequired,
  confirmOnTabClose,
  confirmOnWindowClose,
  confirmOnWindowCloseBusy,
  theme,
  onThemeChange,
  authGate,
  authState,
  onAuthStateChange,
  onAutoCopyOnSelectChange,
  onConfirmOnTabCloseChange,
  onConfirmOnWindowCloseChange,
  onBackupImported,
  onRequestAuthentication,
  onCheckForUpdates,
  onDismissUpdate,
  onInstallUpdate,
  onSetAutoCheckForUpdates,
  settingsUpdatesRequest,
  update,
  onWorkspaceCredentialsChanged,
}: {
  autoCopyOnSelect: boolean;
  backupEncryptionRequired: boolean;
  sshTheme: ReturnType<typeof useSshTerminalTheme>;
  confirmOnTabClose: boolean;
  confirmOnWindowClose: boolean;
  confirmOnWindowCloseBusy: boolean;
  theme: Theme;
  onThemeChange: (theme: Theme) => void;
  authGate: 'loading' | 'locked' | 'unlocked' | 'error';
  authState: WormholeAuthState | null;
  onAuthStateChange: (state: WormholeAuthState) => void;
  onAutoCopyOnSelectChange: (enabled: boolean) => void;
  onConfirmOnTabCloseChange: (enabled: boolean) => void;
  onConfirmOnWindowCloseChange: (enabled: boolean) => void;
  onBackupImported: () => Promise<void>;
  onRequestAuthentication: (reason: string) => Promise<boolean>;
  onCheckForUpdates: () => void;
  onDismissUpdate: () => void;
  onInstallUpdate: () => void;
  onSetAutoCheckForUpdates: (enabled: boolean) => void;
  settingsUpdatesRequest: number;
  update: WorkspaceUpdateState;
  onWorkspaceCredentialsChanged: () => Promise<void>;
  // react-doctor-disable-next-line react-doctor/prefer-useReducer
}) {
  const [activeTabSelection, setActiveTabSelection] = useState<{
    request: number;
    value: SettingsTabId;
  }>({
    request: settingsUpdatesRequest,
    value: settingsUpdatesRequest > 0 ? 'updates' : 'general',
  });
  const activeTab: SettingsTabId =
    activeTabSelection.request === settingsUpdatesRequest ? activeTabSelection.value : 'updates';
  const [promptBeforeTunnelConnect, setPromptBeforeTunnelConnect] = useState(true);
  const [searchState, setSearchState] = useState({
    request: settingsUpdatesRequest,
    query: '',
  });
  const searchQuery = searchState.request === settingsUpdatesRequest ? searchState.query : '';
  const filteredGroups = useMemo(() => filterSettingsCategories(searchQuery), [searchQuery]);
  const displayedTab = resolveVisibleSettingsTab(activeTab, searchQuery);
  const authMethod = authState?.mode ?? 'disabled';
  const helloFallback = authState?.fallback ?? 'pin';
  const idleTimeout = authState?.idleTimeoutMinutes ?? 15;
  const [securityBusy, setSecurityBusy] = useState(false);
  const [securityError, setSecurityError] = useState('');
  const [databaseEncryptionAvailable, setDatabaseEncryptionAvailable] = useState(false);
  const [localVaultBackupAvailable, setLocalVaultBackupAvailable] = useState(false);
  const [localVaultBackupSaved, setLocalVaultBackupSaved] = useState(false);
  const checkingDatabaseEncryption =
    activeTab === 'security' && authGate === 'unlocked' && authMethod === 'vault';
  useEffect(() => {
    const api = window.wormhole;
    if (!checkingDatabaseEncryption || !api?.databaseEncryptionAvailable) return;
    let current = true;
    void api.databaseEncryptionAvailable().then(
      (available) => {
        if (current) setDatabaseEncryptionAvailable(available);
      },
      () => {
        if (current) setDatabaseEncryptionAvailable(false);
      },
    );
    void api.localVaultBackupAvailable?.().then(
      (available) => {
        if (current) setLocalVaultBackupAvailable(available);
      },
      () => {
        if (current) setLocalVaultBackupAvailable(false);
      },
    );
    return () => {
      current = false;
    };
  }, [checkingDatabaseEncryption]);
  const [sharedWorkspaceRestartPending, setSharedWorkspaceRestartPending] = useState(false);
  const [securityMessage, setSecurityMessage] = useState('');
  const [secretDialog, setSecretDialog] = useState<WormholeAuthFallback | null>(null);
  const pendingSecretAction = useRef<(() => Promise<void>) | null>(null);
  const helloStatusMode = useRef<WormholeAuthMode | null>(null);
  const [bitwardenEnabled, setBitwardenEnabled] = useState(false);
  const [bitwardenPath, setBitwardenPath] = useState('bw');
  const [bitwardenServerRegion, setBitwardenServerRegion] = useState<
    'UnitedStates' | 'Europe' | 'Current'
  >('UnitedStates');
  const bitwardenSavedConfig = useRef<{
    path: string;
    serverRegion: 'UnitedStates' | 'Europe' | 'Current';
  }>({ path: 'bw', serverRegion: 'UnitedStates' });
  const bitwardenConfigSaveTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const [bitwardenCliStatus, setBitwardenCliStatus] = useState<WormholeBitwardenCliStatus | null>(
    null,
  );
  const [bitwardenInstalledVersion, setBitwardenInstalledVersion] = useState('');
  const [bitwardenInstallError, setBitwardenInstallError] = useState('');
  const [bitwardenLastSyncStatus, setBitwardenLastSyncStatus] = useState('');
  const [bitwardenAvailableCount, setBitwardenAvailableCount] = useState<number | null>(null);
  const [bitwardenBusy, setBitwardenBusy] = useState(false);
  const [bitwardenInstallBusy, setBitwardenInstallBusy] = useState(false);
  const [bitwardenError, setBitwardenError] = useState('');
  const [bitwardenCliDialog, setBitwardenCliDialog] = useState<'login' | 'unlock' | null>(null);
  const [bitwardenSyncDialog, setBitwardenSyncDialog] =
    useState<BitwardenOperationDialogState | null>(null);
  const [bitwardenCliUpdateDialog, setBitwardenCliUpdateDialog] =
    useState<BitwardenOperationDialogState | null>(null);
  const [browserExtensionEnabled, setBrowserExtensionEnabled] = useState(false);
  const [browserExtensionStatus, setBrowserExtensionStatus] = useState('Disabled');
  const [browserExtensionBusy, setBrowserExtensionBusy] = useState(false);
  const [browserExtensionUpdateBusy, setBrowserExtensionUpdateBusy] = useState(false);
  const [browserExtensionError, setBrowserExtensionError] = useState('');
  const [bitwardenExtensionUpdateDialog, setBitwardenExtensionUpdateDialog] =
    useState<BitwardenOperationDialogState | null>(null);
  const [retentionDays, setRetentionDays] = useState('14');
  const [mcpState, setMcpState] = useState<WormholeMcpStatus | null>(null);
  const [mcpPort, setMcpPort] = useState('8765');
  const [mcpToken, setMcpToken] = useState('');
  const [mcpTokenRevealed, setMcpTokenRevealed] = useState(false);
  const [mcpClient, setMcpClient] = useState<McpClient>('codex');
  const [mcpBusy, setMcpBusy] = useState(false);
  const [mcpError, setMcpError] = useState('');
  const [mcpMessage, setMcpMessage] = useState('');
  const [logsInfo, setLogsInfo] = useState<WormholeLogsInfo | null>(null);
  const [logsOpenBusy, setLogsOpenBusy] = useState(false);
  const [retentionBusy, setRetentionBusy] = useState(false);
  const [savedLogLevel, setSavedLogLevel] = useState<LogLevel>('info');
  const [logsActionError, setLogsActionError] = useState('');
  const [retentionError, setRetentionError] = useState('');
  const [backupExportOpen, setBackupExportOpen] = useState(false);
  const [backupExportPassword, setBackupExportPassword] = useState('');
  const [backupExportConfirmation, setBackupExportConfirmation] = useState('');
  const [backupExportBusy, setBackupExportBusy] = useState(false);
  const [backupExportCancelling, setBackupExportCancelling] = useState(false);
  const [backupExportProgress, setBackupExportProgress] =
    useState<WormholeOperationProgress | null>(null);
  const [backupExportError, setBackupExportError] = useState('');
  const [backupExportResult, setBackupExportResult] = useState<WormholeBackupExportResult | null>(
    null,
  );
  const [backupImportOpen, setBackupImportOpen] = useState(false);
  const [backupImportPickerBusy, setBackupImportPickerBusy] = useState(false);
  const [backupImportSelection, setBackupImportSelection] =
    useState<WormholeBackupImportSelection | null>(null);
  const [backupImportPassword, setBackupImportPassword] = useState('');
  const [backupImportBusy, setBackupImportBusy] = useState(false);
  const [backupImportCancelling, setBackupImportCancelling] = useState(false);
  const [backupImportProgress, setBackupImportProgress] =
    useState<WormholeOperationProgress | null>(null);
  const [backupImportError, setBackupImportError] = useState('');
  const [backupImportResult, setBackupImportResult] = useState<WormholeBackupImportResult | null>(
    null,
  );
  const [backupSectionError, setBackupSectionError] = useState('');
  const [authorization, setAuthorization] = useState({ gate: authGate });
  const activeAuthorization = useRef<typeof authorization | null>(null);
  const { confirm, confirmationDialog } = useConfirmationDialog(authGate === 'unlocked');
  useLayoutEffect(() => {
    activeAuthorization.current = authorization;
    return () => {
      activeAuthorization.current = null;
    };
  }, [authorization]);

  const isCurrentUnlock = useCallback(
    () => authorization.gate === 'unlocked' && activeAuthorization.current === authorization,
    [authorization],
  );

  useEffect(() => {
    return window.wormhole?.onOperationProgress((event) => {
      if (event.kind === 'backup-export') setBackupExportProgress(event);
      if (event.kind === 'backup-import') setBackupImportProgress(event);
    });
  }, []);

  useEffect(
    () => () => {
      window.wormhole?.clearBackupImportSelection();
    },
    [],
  );

  useEffect(
    () => () => {
      if (bitwardenConfigSaveTimer.current !== null) {
        clearTimeout(bitwardenConfigSaveTimer.current);
      }
    },
    [],
  );

  // Retain native backup operations and discard the unlocked view's secrets before commit.
  if (authorization.gate !== authGate) {
    setAuthorization({ gate: authGate });
    if (authGate !== 'unlocked') {
      setSecretDialog(null);
      setBitwardenCliDialog(null);
      setBitwardenSyncDialog(null);
      setBitwardenCliUpdateDialog(null);
      setBitwardenExtensionUpdateDialog(null);
      setBackupExportOpen(false);
      setBackupExportPassword('');
      setBackupExportConfirmation('');
      setBackupImportOpen(false);
      setBackupImportPassword('');
      setBackupImportSelection(null);
      setBackupSectionError('');
      setMcpState(null);
      setMcpToken('');
      setMcpTokenRevealed(false);
      setLogsInfo(null);
    }
  }
  useLayoutEffect(() => {
    if (authGate !== 'unlocked') {
      pendingSecretAction.current = null;
      window.wormhole?.clearBackupImportSelection();
    }
  }, [authGate]);

  useEffect(() => {
    if (authGate !== 'unlocked' || !window.wormhole) return;
    let active = true;
    void window.wormhole
      .mcpStatus()
      .then((status) => {
        if (!active || !isCurrentUnlock()) return;
        setMcpState(status);
        setMcpPort(String(status.port));
        setMcpError('');
      })
      .catch((error) => {
        if (!active || !isCurrentUnlock()) return;
        setMcpError(authSettingsErrorMessage(error));
      });
    return () => {
      active = false;
    };
  }, [authGate, isCurrentUnlock]);

  const applyUnlockedSettings = useEffectEvent(
    async (
      api: NonNullable<Window['wormhole']>,
      isActive: () => boolean,
      [settingsResult, extensionResult, cliResult]: Awaited<
        ReturnType<typeof readUnlockedSettings>
      >,
    ) => {
      if (!isActive()) return;

      if (settingsResult.status === 'fulfilled') {
        setPromptBeforeTunnelConnect(settingsResult.value.promptBeforeTunnelConnect);
      }
      if (extensionResult.status === 'fulfilled') {
        applyBitwardenExtensionState(extensionResult.value);
      } else {
        const message = backendErrorMessage(extensionResult.reason);
        setBrowserExtensionError(message);
        setBrowserExtensionStatus(message);
      }
      if (cliResult.status === 'rejected') {
        setBitwardenError(backendErrorMessage(cliResult.reason));
        return;
      }

      const cliState = cliResult.value;
      applyBitwardenCliState(cliState);
      if (!cliState.enabled || !cliState.installed) {
        setBitwardenCliStatus(null);
        return;
      }
      try {
        const status = await api.refreshBitwardenCliStatus();
        if (isActive()) setBitwardenCliStatus(status);
      } catch (error) {
        if (isActive()) setBitwardenError(backendErrorMessage(error));
      }
    },
  );
  useEffect(() => {
    if (authGate !== 'unlocked' || !window.wormhole) return;
    const controller = new AbortController();
    const api = window.wormhole;
    const isActive = () => !controller.signal.aborted && isCurrentUnlock();
    if (authState?.mode === 'vault') {
      void api
        .readAppSettings()
        .then((settings) => {
          if (isActive()) setPromptBeforeTunnelConnect(settings.promptBeforeTunnelConnect);
        })
        .catch(() => {
          /* Settings retain their current value until the next refresh. */
        });
      return () => controller.abort();
    }
    void readUnlockedSettings(api).then((results) => applyUnlockedSettings(api, isActive, results));
    return () => controller.abort();
  }, [authGate, authState?.mode, isCurrentUnlock]);

  useEffect(() => {
    if (authGate !== 'unlocked' || !window.wormhole) return;
    let active = true;
    void window.wormhole
      .readLogsInfo()
      .then((info) => {
        if (!active || !isCurrentUnlock()) return;
        if (isLogLevel(info.logLevel)) setSavedLogLevel(info.logLevel);
        setLogsInfo(info);
        setRetentionDays(String(info.logRetentionDays));
        setLogsActionError('');
      })
      .catch((error) => {
        if (active) setLogsActionError(logsErrorMessage(error));
      });
    return () => {
      active = false;
    };
  }, [authGate, isCurrentUnlock]);

  function applyBitwardenExtensionState(state: WormholeBitwardenExtensionState) {
    setBrowserExtensionEnabled(state.enabled);
    setBrowserExtensionStatus(formatBitwardenExtensionStatus(state));
    setBrowserExtensionError(state.lastUpdateError || '');
  }

  function applyBitwardenCliState(state: WormholeBitwardenCliState) {
    const path = state.path || 'bw';
    setBitwardenEnabled(state.enabled);
    setBitwardenPath(path);
    setBitwardenServerRegion(state.serverRegion);
    bitwardenSavedConfig.current = { path, serverRegion: state.serverRegion };
    setBitwardenInstalledVersion(state.installed?.version || '');
    setBitwardenInstallError(state.installError || '');
    setBitwardenLastSyncStatus(state.lastSyncStatus || '');
    setBitwardenAvailableCount(state.availableCount);
  }

  async function reloadBitwardenCliStatus(state?: WormholeBitwardenCliState) {
    if (!window.wormhole) return;
    const freshState = state ?? (await window.wormhole.readBitwardenCli());
    applyBitwardenCliState(freshState);
    setBitwardenCliStatus(null);
    setBitwardenCliStatus(
      freshState.enabled && freshState.installed
        ? await window.wormhole.refreshBitwardenCliStatus()
        : null,
    );
  }

  async function refreshBitwardenCliStatus() {
    if (bitwardenBusy || !window.wormhole) return;
    setBitwardenBusy(true);
    setBitwardenError('');
    try {
      await reloadBitwardenCliStatus();
    } catch (error) {
      setBitwardenError(backendErrorMessage(error));
    } finally {
      setBitwardenBusy(false);
    }
  }

  async function runBitwardenCliInstall() {
    if (bitwardenBusy || !window.wormhole) return;
    setBitwardenBusy(true);
    setBitwardenInstallBusy(true);
    setBitwardenError('');
    setBitwardenCliUpdateDialog({
      status: 'working',
      message: 'Updating Bitwarden CLI…',
    });
    try {
      const state = await window.wormhole.installBitwardenCli();
      await reloadBitwardenCliStatus(state);
      setBitwardenCliUpdateDialog({
        status: 'success',
        message: state.installed?.version
          ? `Bitwarden CLI is up to date (version ${state.installed.version}).`
          : 'Bitwarden CLI updated successfully.',
      });
    } catch (error) {
      const message = backendErrorMessage(error);
      setBitwardenError(message);
      setBitwardenInstallError(message);
      setBitwardenCliUpdateDialog({ status: 'error', message });
    } finally {
      setBitwardenInstallBusy(false);
      setBitwardenBusy(false);
    }
  }

  async function handleBitwardenCliConfigSave(
    path: string,
    serverRegion: 'UnitedStates' | 'Europe' | 'Current',
  ) {
    if (bitwardenBusy || !window.wormhole) return;
    setBitwardenBusy(true);
    setBitwardenError('');
    try {
      const state = await window.wormhole.setBitwardenCliConfig({
        path,
        serverRegion: serverRegion === 'UnitedStates' ? 0 : serverRegion === 'Europe' ? 1 : 2,
      });
      await reloadBitwardenCliStatus(state);
    } catch (error) {
      setBitwardenPath(bitwardenSavedConfig.current.path);
      setBitwardenServerRegion(bitwardenSavedConfig.current.serverRegion);
      setBitwardenError(backendErrorMessage(error));
    } finally {
      setBitwardenBusy(false);
    }
  }

  function cancelScheduledBitwardenCliConfigSave() {
    if (bitwardenConfigSaveTimer.current !== null) {
      clearTimeout(bitwardenConfigSaveTimer.current);
      bitwardenConfigSaveTimer.current = null;
    }
  }

  function scheduleBitwardenCliConfigSave(
    path: string,
    serverRegion: 'UnitedStates' | 'Europe' | 'Current',
  ) {
    cancelScheduledBitwardenCliConfigSave();
    bitwardenConfigSaveTimer.current = setTimeout(() => {
      bitwardenConfigSaveTimer.current = null;
      void handleBitwardenCliConfigSave(path, serverRegion);
    }, 400);
  }

  async function handleBitwardenCliEnabledChange(enabled: boolean) {
    if (bitwardenBusy || !window.wormhole) return;
    setBitwardenBusy(true);
    setBitwardenEnabled(enabled);
    setBitwardenError('');
    let settingSaved = false;
    try {
      const state = await window.wormhole.setBitwardenCliEnabled(enabled);
      settingSaved = true;
      await reloadBitwardenCliStatus(state);
      await onWorkspaceCredentialsChanged();
    } catch (error) {
      if (!settingSaved) setBitwardenEnabled(!enabled);
      setBitwardenError(backendErrorMessage(error));
    } finally {
      setBitwardenBusy(false);
    }
  }

  async function handleBitwardenCliLogin(
    email: string,
    masterPassword: string,
    authenticatorCode?: string,
    serverRegion: 'UnitedStates' | 'Europe' | 'Current' = bitwardenServerRegion,
  ) {
    if (bitwardenBusy || !window.wormhole) return false;
    setBitwardenBusy(true);
    setBitwardenError('');
    try {
      try {
        await window.wormhole.loginBitwardenCli({
          email,
          masterPassword,
          authenticatorCode: authenticatorCode?.trim() || undefined,
          serverRegion: serverRegion === 'UnitedStates' ? 0 : serverRegion === 'Europe' ? 1 : 2,
        });
      } catch (error) {
        setBitwardenError(formatBitwardenAuthenticationError(error, 'login'));
        return false;
      }

      // Authentication is complete at this point. Close the secret prompt before the potentially
      // slower initial vault sync so successful credentials never leave the dialog stuck on Working.
      setBitwardenCliDialog(null);
      let syncSucceeded = false;
      try {
        const result = await window.wormhole.syncBitwardenCli();
        setBitwardenLastSyncStatus(result.lastSyncStatus);
        setBitwardenAvailableCount(result.availableCount);
        syncSucceeded = true;
      } catch (error) {
        setBitwardenError(backendErrorMessage(error));
      }
      try {
        await reloadBitwardenCliStatus();
      } catch (error) {
        if (syncSucceeded) setBitwardenError(backendErrorMessage(error));
      }
      if (syncSucceeded) {
        try {
          await onWorkspaceCredentialsChanged();
        } catch (error) {
          setBitwardenError(backendErrorMessage(error));
        }
      }
      return true;
    } finally {
      setBitwardenBusy(false);
    }
  }

  async function handleBitwardenCliUnlock(masterPassword: string) {
    if (bitwardenBusy || !window.wormhole) return false;
    setBitwardenBusy(true);
    setBitwardenError('');
    let unlocked = false;
    try {
      await window.wormhole.unlockBitwardenCli(masterPassword);
      unlocked = true;
      setBitwardenCliDialog(null);
      await reloadBitwardenCliStatus();
      await onWorkspaceCredentialsChanged();
      return true;
    } catch (error) {
      setBitwardenError(
        unlocked ? backendErrorMessage(error) : formatBitwardenAuthenticationError(error, 'unlock'),
      );
      return false;
    } finally {
      setBitwardenBusy(false);
    }
  }

  async function handleBitwardenCliSync() {
    if (bitwardenBusy || !window.wormhole) return;
    setBitwardenBusy(true);
    setBitwardenError('');
    setBitwardenSyncDialog({
      status: 'working',
      message: 'Syncing Bitwarden vault…',
    });
    try {
      const result = await window.wormhole.syncBitwardenCli();
      setBitwardenLastSyncStatus(result.lastSyncStatus);
      setBitwardenAvailableCount(result.availableCount);
      await reloadBitwardenCliStatus();
      await onWorkspaceCredentialsChanged();
      setBitwardenSyncDialog(formatBitwardenSyncResult(result));
    } catch (error) {
      const message = backendErrorMessage(error);
      setBitwardenError(message);
      setBitwardenSyncDialog({ status: 'error', message });
    } finally {
      setBitwardenBusy(false);
    }
  }

  async function handleBitwardenCliLogout() {
    if (bitwardenBusy || !window.wormhole) return;
    setBitwardenBusy(true);
    setBitwardenError('');
    try {
      await window.wormhole.logoutBitwardenCli();
      await reloadBitwardenCliStatus();
    } catch (error) {
      setBitwardenError(backendErrorMessage(error));
    } finally {
      setBitwardenBusy(false);
    }
  }

  async function handleBrowserExtensionEnabledChange(enabled: boolean) {
    if (browserExtensionBusy || !window.wormhole) return;
    setBrowserExtensionBusy(true);
    setBrowserExtensionError('');
    setBrowserExtensionEnabled(enabled);
    let settingSaved = false;
    try {
      let state = await window.wormhole.setBitwardenExtensionEnabled(enabled);
      settingSaved = true;
      applyBitwardenExtensionState(state);
      if (enabled && !state.installed) {
        setBrowserExtensionStatus('Installing Bitwarden browser extension...');
        state = await window.wormhole.ensureBitwardenExtension();
        applyBitwardenExtensionState(state);
      }
    } catch (error) {
      const message = backendErrorMessage(error);
      if (!settingSaved) setBrowserExtensionEnabled(!enabled);
      setBrowserExtensionError(message);
      setBrowserExtensionStatus(message);
    } finally {
      setBrowserExtensionBusy(false);
    }
  }

  async function runBitwardenExtensionUpdate() {
    if (browserExtensionBusy || !window.wormhole) return;
    setBrowserExtensionBusy(true);
    setBrowserExtensionUpdateBusy(true);
    setBrowserExtensionError('');
    setBrowserExtensionStatus('Updating Bitwarden browser extension...');
    setBitwardenExtensionUpdateDialog({
      status: 'working',
      message: 'Updating Bitwarden browser extension…',
    });
    try {
      const state = await window.wormhole.installBitwardenExtension();
      applyBitwardenExtensionState(state);
      setBitwardenExtensionUpdateDialog({
        status: 'success',
        message: state.installed?.version
          ? `Bitwarden browser extension is up to date (version ${state.installed.version}).`
          : 'Bitwarden browser extension updated successfully.',
      });
    } catch (error) {
      const message = backendErrorMessage(error);
      setBrowserExtensionError(message);
      setBrowserExtensionStatus(message);
      setBitwardenExtensionUpdateDialog({ status: 'error', message });
    } finally {
      setBrowserExtensionUpdateBusy(false);
      setBrowserExtensionBusy(false);
    }
  }

  async function importBitwardenExtensionZip() {
    if (browserExtensionBusy || !window.wormhole) return;
    setBrowserExtensionBusy(true);
    setBrowserExtensionError('');
    setBrowserExtensionStatus('Importing Bitwarden browser extension ZIP...');
    try {
      const state = await window.wormhole.importBitwardenExtensionZip();
      if (state) {
        applyBitwardenExtensionState(state);
      } else {
        const fresh = await window.wormhole.readBitwardenExtension();
        applyBitwardenExtensionState(fresh);
      }
    } catch (error) {
      const message = backendErrorMessage(error);
      setBrowserExtensionError(message);
      setBrowserExtensionStatus(message);
    } finally {
      setBrowserExtensionBusy(false);
    }
  }

  async function importBitwardenExtensionFolder() {
    if (browserExtensionBusy || !window.wormhole) return;
    setBrowserExtensionBusy(true);
    setBrowserExtensionError('');
    setBrowserExtensionStatus('Importing Bitwarden browser extension folder...');
    try {
      const state = await window.wormhole.importBitwardenExtensionFolder();
      if (state) {
        applyBitwardenExtensionState(state);
      } else {
        const fresh = await window.wormhole.readBitwardenExtension();
        applyBitwardenExtensionState(fresh);
      }
    } catch (error) {
      const message = backendErrorMessage(error);
      setBrowserExtensionError(message);
      setBrowserExtensionStatus(message);
    } finally {
      setBrowserExtensionBusy(false);
    }
  }

  function handlePromptBeforeTunnelConnectChange(enabled: boolean) {
    setPromptBeforeTunnelConnect(enabled);
    if (!window.wormhole) return;
    void window.wormhole.setPromptBeforeTunnelConnect(enabled).catch(() => {
      // A failed save leaves the local switch state; the next settings open re-syncs it.
    });
  }

  useEffect(() => {
    if (!authState || authState.mode !== 'windowsHello' || !window.wormhole) {
      helloStatusMode.current = null;
      return;
    }
    if (helloStatusMode.current === authState.mode) return;
    helloStatusMode.current = authState.mode;
    let active = true;
    void window.wormhole
      .checkWindowsHello()
      .then((windowsHello) => {
        if (active) onAuthStateChange({ ...authState, windowsHello });
      })
      .catch(() => {
        // The manual refresh action exposes failures without interrupting settings changes.
      });
    return () => {
      active = false;
    };
  }, [authState, onAuthStateChange]);

  function clearSecurityStatus() {
    setSecurityError('');
    setSecurityMessage('');
  }

  async function persistAuthSettings(
    mode: WormholeAuthMode,
    fallback: WormholeAuthFallback,
    timeout: number | null,
  ): Promise<WormholeAuthState> {
    if (!window.wormhole) throw new Error("Wormhole isn't ready. Try again.");
    const nextState = await window.wormhole.updateAuthSettings({
      mode,
      fallback,
      idleTimeoutMinutes: timeout,
    });
    onAuthStateChange(nextState);
    return nextState;
  }

  function openSecretDialog(method: WormholeAuthFallback, afterSecret?: () => Promise<void>) {
    pendingSecretAction.current = afterSecret ?? null;
    setSecurityError('');
    setSecretDialog(method);
  }

  function closeSecretDialog(open: boolean) {
    if (open || securityBusy) return;
    pendingSecretAction.current = null;
    setSecretDialog(null);
  }

  async function saveAuthSecret(secret: string) {
    if (!secretDialog || !window.wormhole) return;

    setSecurityBusy(true);
    setSecurityError('');
    setSecurityMessage('');
    try {
      const nextState = await window.wormhole.setAuthSecret({
        method: secretDialog,
        secret,
      });
      onAuthStateChange(nextState);
      setSecretDialog(null);
      const afterSecret = pendingSecretAction.current;
      pendingSecretAction.current = null;
      if (afterSecret) {
        await afterSecret();
      } else {
        setSecurityMessage(`${authSecretLabel(secretDialog)} saved.`);
      }
    } catch (error) {
      setSecurityError(authSettingsErrorMessage(error));
    } finally {
      setSecurityBusy(false);
    }
  }

  async function requireCurrentAuthentication(reason: string): Promise<boolean> {
    if (!authState?.configured) return true;
    const authenticated = await onRequestAuthentication(reason);
    if (!authenticated) {
      setSecurityError('Unlock canceled.');
    }
    return authenticated;
  }

  async function handleAuthMethodChange(value: string) {
    if (securityBusy || !authState) return;
    if (
      value !== 'disabled' &&
      value !== 'pin' &&
      value !== 'password' &&
      value !== 'windowsHello'
    ) {
      return;
    }

    const nextMode = value as WormholeAuthMode;
    clearSecurityStatus();
    setSecurityBusy(true);
    try {
      if (!(await requireCurrentAuthentication('Unlock Wormhole to change how it locks.'))) {
        return;
      }

      let configuredFallback: WormholeAuthFallback = helloFallback;
      const requiredMethod: WormholeAuthFallback =
        nextMode === 'password' ? 'password' : nextMode === 'windowsHello' ? helloFallback : 'pin';
      if (nextMode === 'windowsHello' && !authStateHasSecret(authState, requiredMethod)) {
        const alternate: WormholeAuthFallback = requiredMethod === 'pin' ? 'password' : 'pin';
        if (authStateHasSecret(authState, alternate)) configuredFallback = alternate;
      }
      const secretMethodForMode = nextMode === 'windowsHello' ? configuredFallback : requiredMethod;
      if (nextMode !== 'disabled' && !authStateHasSecret(authState, secretMethodForMode)) {
        setSecurityBusy(false);
        openSecretDialog(secretMethodForMode, async () => {
          await persistAuthSettings(nextMode, configuredFallback, idleTimeout ?? 15);
          setSecurityMessage(`Unlock method set to ${authModeLabel(nextMode)}.`);
        });
        return;
      }

      await persistAuthSettings(
        nextMode,
        configuredFallback,
        nextMode === 'disabled' ? idleTimeout : (idleTimeout ?? 15),
      );
      setSecurityMessage(
        nextMode === 'disabled'
          ? 'App lock turned off.'
          : `Unlock method set to ${authModeLabel(nextMode)}.`,
      );
    } catch (error) {
      setSecurityError(authSettingsErrorMessage(error));
    } finally {
      setSecurityBusy(false);
    }
  }

  async function handleFallbackChange(value: string) {
    if (securityBusy || !authState || (value !== 'pin' && value !== 'password')) return;
    const nextFallback = value as WormholeAuthFallback;
    if (nextFallback === helloFallback) return;

    clearSecurityStatus();
    setSecurityBusy(true);
    try {
      if (!(await requireCurrentAuthentication('Unlock Wormhole to change the backup method.')))
        return;
      if (!authStateHasSecret(authState, nextFallback)) {
        setSecurityBusy(false);
        openSecretDialog(nextFallback, async () => {
          await persistAuthSettings(authMethod, nextFallback, idleTimeout);
          setSecurityMessage(`Backup method set to ${authSecretLabel(nextFallback)}.`);
        });
        return;
      }

      await persistAuthSettings(authMethod, nextFallback, idleTimeout);
      setSecurityMessage(`Backup method set to ${authSecretLabel(nextFallback)}.`);
    } catch (error) {
      setSecurityError(authSettingsErrorMessage(error));
    } finally {
      setSecurityBusy(false);
    }
  }

  async function handleIdleTimeoutChange(value: string) {
    if (securityBusy || !authState) return;
    const nextTimeout = value === 'none' ? null : Number(value);
    if (nextTimeout !== null && ![1, 5, 15, 30, 60].includes(nextTimeout)) return;

    clearSecurityStatus();
    setSecurityBusy(true);
    try {
      if (!(await requireCurrentAuthentication('Unlock Wormhole to change auto-lock.'))) return;
      await persistAuthSettings(authMethod, helloFallback, nextTimeout);
      setSecurityMessage(
        nextTimeout === null ? 'Auto-lock turned off.' : `Auto-lock set to ${nextTimeout} minutes.`,
      );
    } catch (error) {
      setSecurityError(authSettingsErrorMessage(error));
    } finally {
      setSecurityBusy(false);
    }
  }

  async function handleSetSecret() {
    if (securityBusy || !authState || authMethod === 'disabled' || authMethod === 'vault') return;
    clearSecurityStatus();
    const method = authMethod === 'windowsHello' ? helloFallback : authMethod;
    if (
      !(await requireCurrentAuthentication(
        `Unlock Wormhole to change your ${authSecretLabel(method)}.`,
      ))
    )
      return;
    openSecretDialog(method);
  }

  async function handleTestUnlock() {
    if (securityBusy || !authState) return;
    clearSecurityStatus();
    if (!authState.configured) {
      setSecurityMessage('App lock is off.');
      return;
    }
    if (authState.mode === 'windowsHello' && window.wormhole) {
      setSecurityBusy(true);
      try {
        const result = await window.wormhole.verifyWindowsHello();
        if (result.succeeded) setSecurityMessage('Windows Hello works.');
        else setSecurityError(result.message || 'Windows Hello was canceled.');
      } catch (error) {
        setSecurityError(authSettingsErrorMessage(error));
      } finally {
        setSecurityBusy(false);
      }
      return;
    }
    if (await onRequestAuthentication('Unlock Wormhole to test app lock.'))
      setSecurityMessage('App lock works.');
    else setSecurityError('Test canceled.');
  }

  async function handleRefreshWindowsHello() {
    if (securityBusy || !authState || !window.wormhole) return;
    clearSecurityStatus();
    setSecurityBusy(true);
    try {
      const windowsHello = await window.wormhole.checkWindowsHello();
      onAuthStateChange({ ...authState, windowsHello });
      setSecurityMessage(windowsHello.message);
    } catch (error) {
      setSecurityError(authSettingsErrorMessage(error));
    } finally {
      setSecurityBusy(false);
    }
  }

  async function handleMcpToggle(enabled: boolean) {
    if (mcpBusy || !window.wormhole) return;
    const port = Number(mcpPort);
    if (enabled && (!Number.isInteger(port) || port < 1 || port > 65535)) {
      setMcpError('MCP port must be an integer between 1 and 65535.');
      return;
    }
    setMcpBusy(true);
    setMcpError('');
    setMcpMessage('');
    try {
      const nextState = enabled
        ? await window.wormhole.startMcp(port)
        : await window.wormhole.stopMcp();
      setMcpState(nextState);
      setMcpPort(String(nextState.port));
      setMcpMessage(enabled ? 'MCP server started.' : 'MCP server stopped.');
    } catch (error) {
      setMcpError(authSettingsErrorMessage(error));
    } finally {
      setMcpBusy(false);
    }
  }

  async function commitMcpPort() {
    if (mcpBusy || mcpState?.running || !window.wormhole) return;
    const port = Number(mcpPort);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      setMcpPort(String(mcpState?.port ?? 8765));
      setMcpError('MCP port must be an integer between 1 and 65535.');
      return;
    }
    if (port === mcpState?.port) return;
    setMcpBusy(true);
    setMcpError('');
    setMcpMessage('');
    try {
      const nextState = await window.wormhole.setMcpPort(port);
      setMcpState(nextState);
      setMcpPort(String(nextState.port));
      setMcpMessage('MCP port saved.');
    } catch (error) {
      setMcpPort(String(mcpState?.port ?? 8765));
      setMcpError(authSettingsErrorMessage(error));
    } finally {
      setMcpBusy(false);
    }
  }

  async function handleMcpApprovalMode(mode: WormholeMcpApprovalMode) {
    if (mcpBusy || !window.wormhole || mode === mcpState?.approvalMode) return;
    setMcpBusy(true);
    setMcpError('');
    setMcpMessage('');
    try {
      setMcpState(await window.wormhole.setMcpApprovalMode(mode));
      setMcpMessage('MCP approval mode saved.');
    } catch (error) {
      setMcpError(authSettingsErrorMessage(error));
    } finally {
      setMcpBusy(false);
    }
  }

  async function revealMcpToken() {
    if (mcpBusy || !window.wormhole) return;
    if (mcpTokenRevealed) {
      setMcpToken('');
      setMcpTokenRevealed(false);
      return;
    }
    setMcpBusy(true);
    setMcpError('');
    try {
      const token = await window.wormhole.getMcpToken();
      if (!isCurrentUnlock()) return;
      setMcpToken(token);
      setMcpTokenRevealed(true);
    } catch (error) {
      setMcpError(authSettingsErrorMessage(error));
    } finally {
      setMcpBusy(false);
    }
  }

  async function copyMcpToken() {
    if (mcpBusy || !window.wormhole) return;
    setMcpBusy(true);
    setMcpError('');
    try {
      const token = mcpToken || (await window.wormhole.getMcpToken());
      if (!isCurrentUnlock()) return;
      await copyTextToClipboard(token);
      setMcpMessage('Bearer token copied.');
    } catch (error) {
      setMcpError(authSettingsErrorMessage(error));
    } finally {
      setMcpBusy(false);
    }
  }

  async function regenerateMcpToken() {
    const api = window.wormhole;
    if (mcpBusy || !api) return;
    if (
      !(await confirm({
        title: 'Regenerate the MCP token?',
        description: 'Clients using the current token will stop working until you update them.',
        confirmLabel: 'Regenerate token',
      }))
    ) {
      return;
    }
    if (!isCurrentUnlock()) return;
    setMcpBusy(true);
    setMcpError('');
    setMcpMessage('');
    try {
      const token = await api.regenerateMcpToken();
      if (!isCurrentUnlock()) {
        setMcpMessage('MCP token regenerated. Reveal it again after unlocking.');
        return;
      }
      setMcpToken(token);
      setMcpTokenRevealed(true);
      setMcpMessage('MCP token regenerated. Update connected clients.');
    } catch (error) {
      setMcpError(authSettingsErrorMessage(error));
    } finally {
      setMcpBusy(false);
    }
  }

  async function copyMcpEndpoint() {
    if (mcpBusy) return;
    setMcpError('');
    try {
      await copyTextToClipboard(mcpState?.endpoint ?? `http://127.0.0.1:${mcpPort}/mcp`);
      setMcpMessage('MCP endpoint copied.');
    } catch (error) {
      setMcpError(authSettingsErrorMessage(error));
    }
  }

  async function copyMcpConfig() {
    if (mcpBusy || !window.wormhole) return;
    setMcpBusy(true);
    setMcpError('');
    try {
      const token = await window.wormhole.getMcpToken();
      if (!isCurrentUnlock()) return;
      await copyTextToClipboard(
        buildMcpConfig(mcpClient, mcpEndpoint, token, window.wormhole.platform),
      );
      setMcpMessage('MCP client configuration copied with the current bearer token.');
    } catch (error) {
      setMcpError(authSettingsErrorMessage(error));
    } finally {
      setMcpBusy(false);
    }
  }

  async function openCurrentLogFile() {
    if (logsOpenBusy || retentionBusy || !window.wormhole) return;
    setLogsOpenBusy(true);
    setLogsActionError('');
    try {
      await window.wormhole.openCurrentLogFile();
    } catch (error) {
      setLogsActionError(logsErrorMessage(error));
    } finally {
      setLogsOpenBusy(false);
    }
  }

  async function openLogsFolder() {
    if (logsOpenBusy || retentionBusy || !window.wormhole) return;
    setLogsOpenBusy(true);
    setLogsActionError('');
    try {
      await window.wormhole.openLogsFolder();
    } catch (error) {
      setLogsActionError(logsErrorMessage(error));
    } finally {
      setLogsOpenBusy(false);
    }
  }

  async function commitLogRetention() {
    if (retentionBusy || !window.wormhole) return;
    const saved = logsInfo?.logRetentionDays ?? 14;
    const days = Number(retentionDays);
    if (!Number.isInteger(days) || days < 1 || days > 365) {
      setRetentionDays(String(saved));
      setRetentionError('Log retention must be a whole number between 1 and 365 days.');
      return;
    }
    if (days === saved) {
      setRetentionError('');
      return;
    }
    setRetentionBusy(true);
    setRetentionError('');
    try {
      const result = await window.wormhole.setLogRetentionDays(days);
      setRetentionDays(String(result.logRetentionDays));
      setLogsInfo((current) =>
        current ? { ...current, logRetentionDays: result.logRetentionDays } : current,
      );
    } catch (error) {
      setRetentionDays(String(saved));
      setRetentionError(logsErrorMessage(error));
    } finally {
      setRetentionBusy(false);
    }
  }

  function closeBackupExport(open: boolean) {
    if (open) {
      setBackupExportOpen(true);
      return;
    }
    if (backupExportBusy) {
      void cancelBackupExport();
      return;
    }
    setBackupExportOpen(false);
    setBackupExportPassword('');
    setBackupExportConfirmation('');
    setBackupExportError('');
    setBackupExportResult(null);
    setBackupExportProgress(null);
  }

  async function cancelBackupExport() {
    if (!backupExportBusy || backupExportCancelling || !window.wormhole) return;
    setBackupExportCancelling(true);
    try {
      await window.wormhole.cancelBackupExport();
    } catch (error) {
      setBackupExportError(backupOperationErrorMessage(error));
    } finally {
      setBackupExportCancelling(false);
    }
  }

  async function exportWormholeBackup() {
    if (backupExportBusy || !window.wormhole) return;
    if (backupEncryptionRequired && backupExportPassword.length === 0) {
      setBackupExportError('Enter an encryption password to export SSH private keys.');
      return;
    }
    if (
      !backupExportPasswordIsValid(
        backupExportPassword,
        backupExportConfirmation,
        backupEncryptionRequired,
      )
    ) {
      setBackupExportError('The password confirmation does not match.');
      return;
    }
    setBackupExportBusy(true);
    setBackupExportError('');
    setBackupExportResult(null);
    setBackupExportProgress(null);
    try {
      const result = await window.wormhole.exportBackup(backupExportPassword);
      if (!result) return;
      setBackupExportResult(result);
      setBackupExportPassword('');
      setBackupExportConfirmation('');
    } catch (error) {
      setBackupExportError(backupOperationErrorMessage(error));
    } finally {
      setBackupExportBusy(false);
    }
  }

  async function chooseBackupForImport() {
    if (backupImportPickerBusy || !window.wormhole) return;
    setBackupImportPickerBusy(true);
    setBackupSectionError('');
    try {
      const selection = await window.wormhole.selectBackupForImport();
      if (!selection || !isCurrentUnlock()) return;
      setBackupImportSelection(selection);
      setBackupImportPassword('');
      setBackupImportError('');
      setBackupImportResult(null);
      setBackupImportOpen(true);
    } catch (error) {
      if (isCurrentUnlock()) {
        setBackupSectionError(backupOperationErrorMessage(error));
      }
    } finally {
      setBackupImportPickerBusy(false);
    }
  }

  function closeBackupImport(open: boolean) {
    if (open) {
      setBackupImportOpen(true);
      return;
    }
    if (backupImportBusy) {
      void cancelBackupImport();
      return;
    }
    setBackupImportOpen(false);
    setBackupImportPassword('');
    setBackupImportError('');
    setBackupImportResult(null);
    setBackupImportSelection(null);
    setBackupImportProgress(null);
    window.wormhole?.clearBackupImportSelection();
  }

  async function cancelBackupImport() {
    if (!backupImportBusy || backupImportCancelling || !window.wormhole) return;
    setBackupImportCancelling(true);
    try {
      await window.wormhole.cancelBackupImport();
    } catch (error) {
      setBackupImportError(backupOperationErrorMessage(error));
    } finally {
      setBackupImportCancelling(false);
    }
  }

  async function importWormholeBackup() {
    if (backupImportBusy || !window.wormhole || !backupImportSelection) return;
    setBackupImportBusy(true);
    setBackupImportError('');
    setBackupImportProgress(null);
    try {
      const result = await window.wormhole.importBackup(backupImportPassword);
      setBackupImportResult(result);
      setBackupImportPassword('');
      try {
        await onBackupImported();
      } catch {
        setBackupImportError(
          'Import completed, but the workspace could not refresh. Restart Wormhole to show the imported items.',
        );
      }
    } catch (error) {
      const message = backupOperationErrorMessage(error);
      setBackupImportError(
        /cancel/i.test(message)
          ? 'Import cancelled. Items committed before cancellation were kept; running the import again safely skips them.'
          : message,
      );
      if (/cancel/i.test(message)) {
        try {
          await onBackupImported();
        } catch {
          // The cancellation result remains accurate even if the refreshed tree cannot be loaded.
        }
      }
    } finally {
      setBackupImportBusy(false);
    }
  }

  const { selectedSecretMethod, selectedSecretExists } = selectedAuthSecret(
    authMethod,
    helloFallback,
    authState,
  );
  const { mcpEnabled, mcpRunning, mcpEndpoint, mcpConfig, mcpConfigDetails } = mcpSettingsView(
    mcpState,
    mcpPort,
    mcpTokenRevealed,
    mcpToken,
    mcpClient,
  );
  const { updateAvailable, updateDismissible, showReleaseNotes, updateMessage } =
    updateSettingsView(update);
  const backupExportPasswordValid = backupExportPasswordIsValid(
    backupExportPassword,
    backupExportConfirmation,
    backupEncryptionRequired,
  );
  const bitwardenLoggedIn = bitwardenCliIsLoggedIn(bitwardenCliStatus?.status);
  const currentBitwardenServerRegion = bitwardenCliServerRegionCode(bitwardenCliStatus?.serverUrl);

  return (
    <section className="relative flex min-h-0 flex-1 flex-col overflow-hidden sm:flex-row">
      {confirmationDialog}
      <Tabs
        className="flex min-h-0 flex-1 flex-col gap-0 sm:flex-row"
        onValueChange={(value) => {
          if (isSettingsTabId(value)) {
            setActiveTabSelection({ request: settingsUpdatesRequest, value });
          }
        }}
        orientation="vertical"
        value={displayedTab ?? ''}
      >
        <aside
          aria-label="Settings navigation"
          className="flex w-full shrink-0 flex-col border-b border-border/70 bg-sidebar sm:w-[236px] sm:border-r sm:border-b-0"
        >
          <div className="flex items-center justify-between gap-2 px-4 pt-4 pb-2.5">
            <DialogTitle className="text-[15px] font-semibold tracking-tight text-foreground">
              Settings
            </DialogTitle>
            <DialogDescription className="sr-only">
              Configure Wormhole application preferences.
            </DialogDescription>
          </div>
          <div className="px-3 pb-3">
            <SearchField
              aria-label="Search settings"
              clearLabel="Clear settings search"
              onChange={(event) =>
                setSearchState({ request: settingsUpdatesRequest, query: event.target.value })
              }
              onClear={() => setSearchState({ request: settingsUpdatesRequest, query: '' })}
              placeholder="Search"
              value={searchQuery}
            />
          </div>
          <ScrollArea className="max-h-40 min-h-0 flex-1 sm:max-h-none [&>[data-slot=scroll-area-viewport]>div]:block!">
            <TabsList
              aria-label="Settings categories"
              className="flex h-auto w-full flex-col items-stretch justify-start gap-0.5 rounded-none bg-transparent px-2.5 pt-0 pb-4 text-left"
              variant="default"
            >
              {filteredGroups.length > 0 ? (
                filteredGroups.map((group, index) => (
                  <div className={index > 0 ? 'mt-4 space-y-0.5' : 'space-y-0.5'} key={group.label}>
                    <p className="px-2.5 py-1 text-[11px] font-medium text-muted-foreground/80 dark:text-foreground">
                      {group.label}
                    </p>
                    {group.items.map((item) => {
                      const Icon = settingsCategoryIcons[item.id];
                      return (
                        <TabsPrimitive.Trigger asChild key={item.id} value={item.id}>
                          <NavigationItem icon={Icon} label={item.label}>
                            {item.id === 'updates' && updateAvailable ? (
                              <span
                                aria-hidden="true"
                                className="ml-auto size-1.5 shrink-0 rounded-full bg-primary"
                              />
                            ) : null}
                          </NavigationItem>
                        </TabsPrimitive.Trigger>
                      );
                    })}
                  </div>
                ))
              ) : (
                <p className="px-2.5 py-6 text-center text-xs text-muted-foreground">
                  No matching settings.
                </p>
              )}
            </TabsList>
          </ScrollArea>
        </aside>

        <div className="relative flex min-h-0 min-w-0 flex-1 flex-col bg-canvas">
          <DialogClose asChild>
            <Button
              aria-label="Close settings"
              className="absolute top-3.5 right-3.5 z-10 size-8 rounded-lg text-muted-foreground hover:bg-foreground/[0.07] hover:text-foreground"
              size="icon-sm"
              type="button"
              variant="ghost"
            >
              <X aria-hidden="true" className="size-4" />
            </Button>
          </DialogClose>
          {displayedTab === null ? (
            <div className="flex flex-1 flex-col items-center justify-center gap-3 p-8 text-center">
              <p className="text-sm font-medium text-foreground">No matching settings</p>
              <p className="max-w-xs text-xs text-muted-foreground">
                No settings category matched “{searchQuery.trim()}”.
              </p>
              <Button
                onClick={() => setSearchState({ request: settingsUpdatesRequest, query: '' })}
                size="sm"
                type="button"
                variant="outline"
              >
                Clear search
              </Button>
            </div>
          ) : null}

          <SettingsTabPanel value="file-transfer">
            <SftpEditorSettings
              vault={authState?.mode === 'vault'}
              allowConfirmation={authGate === 'unlocked'}
            />
          </SettingsTabPanel>
          <SettingsTabPanel value="general">
            <SettingsSection title="Appearance">
              <div className="flex flex-col gap-3 border-b border-border/50 py-2.5 sm:flex-row sm:items-center sm:justify-between">
                <div className="min-w-0 space-y-1">
                  <Label className="text-xs font-medium" htmlFor="settings-theme">
                    Theme
                  </Label>
                  <p className="text-[11px] leading-relaxed text-muted-foreground">
                    Choose Light, Dark, OLED, or match your system appearance.
                  </p>
                </div>
                <Select
                  onValueChange={(value) => {
                    if (isTheme(value)) onThemeChange(value);
                  }}
                  value={theme}
                >
                  <SelectTrigger id="settings-theme" className="w-full sm:w-44">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="system">System default</SelectItem>
                    <SelectItem value="light">Light</SelectItem>
                    <SelectItem value="dark">Dark</SelectItem>
                    <SelectItem value="oled">OLED</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </SettingsSection>

            <SettingsSection title="Tabs">
              <SettingsSwitch
                checked={confirmOnTabClose}
                description="Ask before closing a connected session tab."
                label="Confirm before closing a connected tab"
                onCheckedChange={onConfirmOnTabCloseChange}
              />
            </SettingsSection>

            <SettingsSection title="Application">
              <SettingsSwitch
                checked={confirmOnWindowClose}
                description="Ask before closing Wormhole while one or more sessions are active."
                disabled={confirmOnWindowCloseBusy}
                label="Confirm before closing Wormhole"
                onCheckedChange={onConfirmOnWindowCloseChange}
              />
            </SettingsSection>

            <SettingsSection title="Terminal">
              <SshThemeSettings
                theme={sshTheme.theme}
                busy={sshTheme.busy}
                error={sshTheme.error}
                onChange={(value) => void sshTheme.changeTheme(value)}
              />
              <SettingsSwitch
                checked={autoCopyOnSelect}
                description="Copy selected terminal text to the clipboard automatically."
                label="Auto-copy selection to clipboard"
                onCheckedChange={onAutoCopyOnSelectChange}
              />
            </SettingsSection>

            <SettingsSection title="VPN">
              <SettingsSwitch
                checked={promptBeforeTunnelConnect}
                description="Ask whether to start a configured tunnel before connecting to a target."
                label="Ask whether to use the tunnel when connecting"
                onCheckedChange={handlePromptBeforeTunnelConnectChange}
              />
            </SettingsSection>
          </SettingsTabPanel>

          {authState?.mode === 'vault' ? (
            <SettingsTabPanel value="security">
                <SettingsSection title="Workspace storage">
                  <Button
                    type="button"
                    variant="outline"
                    disabled={securityBusy}
                    onClick={() => {
                      setSecurityBusy(true);
                      setSecurityError('');
                      void window.wormhole
                        ?.createSharedWorkspace()
                        .then((completion) => {
                          if (completion && 'switchOnRestart' in completion)
                            setSharedWorkspaceRestartPending(true);
                        })
                        .catch(() => setSecurityError('Shared workspace setup is unavailable.'))
                        .finally(() => setSecurityBusy(false));
                    }}
                  >
                    Create a shared workspace
                  </Button>
                  {sharedWorkspaceRestartPending ? (
                    <p role="status">Restart Wormhole to use the shared workspace.</p>
                  ) : null}
                </SettingsSection>
                <SettingsSection
                  title="Encrypted vault"
                  description="Your vault manages authentication and automatic locking."
                >
                  {checkingDatabaseEncryption && window.wormhole ? (
                    <VaultSecurityProfile
                      api={window.wormhole}
                      tighten={window.wormhole.tightenLocalVaultProfile}
                      disabled={securityBusy}
                    />
                  ) : null}
                  <Button
                    onClick={() => void window.wormhole?.lockAuthentication().catch(() => undefined)}
                    type="button"
                    variant="outline"
                  >
                    Lock vault
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    disabled={securityBusy}
                    onClick={() => {
                      setSecurityBusy(true);
                      setSecurityError('');
                      void window.wormhole
                        ?.protectExistingWorkspace()
                        .catch(() => setSecurityError('Vault protection could not be prepared.'))
                        .finally(() => setSecurityBusy(false));
                    }}
                  >
                    Change vault password and recovery key
                  </Button>
                  {checkingDatabaseEncryption ? (
                    <VaultPresenceSettings disabled={securityBusy} />
                  ) : null}
                  {checkingDatabaseEncryption && databaseEncryptionAvailable ? (
                    <Button
                      type="button"
                      variant="outline"
                      disabled={securityBusy}
                      onClick={() => {
                        setSecurityBusy(true);
                        setSecurityError('');
                        void window.wormhole
                          ?.encryptVaultDatabase()
                          .catch(() => setSecurityError('Database encryption could not be prepared.'))
                          .finally(() => setSecurityBusy(false));
                      }}
                    >
                      Encrypt the vault database
                    </Button>
                  ) : null}
                  {checkingDatabaseEncryption && localVaultBackupAvailable ? (
                    <Button
                      type="button"
                      variant="outline"
                      disabled={securityBusy}
                      onClick={() => {
                        setSecurityBusy(true);
                        setSecurityError('');
                        setLocalVaultBackupSaved(false);
                        void window.wormhole
                          ?.exportLocalVaultBackup()
                          .then(setLocalVaultBackupSaved)
                          .catch(() => setSecurityError('Could not save the encrypted vault backup.'))
                          .finally(() => setSecurityBusy(false));
                      }}
                    >
                      Export encrypted vault backup…
                    </Button>
                  ) : null}
                  {localVaultBackupSaved ? (
                    <p role="status">Backup saved. Keep your recovery key to restore it.</p>
                  ) : null}
                  {securityError ? (
                    <p role="alert" className="text-[11px] text-destructive">
                      {securityError}
                    </p>
                  ) : null}
                </SettingsSection>
            </SettingsTabPanel>
          ) : (
            <SecuritySettingsTab
              authState={authState}
              securityBusy={securityBusy}
              setSecurityBusy={setSecurityBusy}
              setSecurityError={setSecurityError}
              handleAuthMethodChange={handleAuthMethodChange}
              authMethod={authMethod}
              handleFallbackChange={handleFallbackChange}
              helloFallback={helloFallback}
              handleRefreshWindowsHello={handleRefreshWindowsHello}
              handleIdleTimeoutChange={handleIdleTimeoutChange}
              idleTimeout={idleTimeout}
              handleSetSecret={handleSetSecret}
              selectedSecretExists={selectedSecretExists}
              selectedSecretMethod={selectedSecretMethod}
              handleTestUnlock={handleTestUnlock}
              securityError={securityError}
              securityMessage={securityMessage}
            />
          )}

          <SettingsTabPanel value="extensions">
            {authState?.mode === 'vault' ? (
              <SettingsSection
                title="Bitwarden extension"
                description="Manage the extension package for this encrypted workspace."
              >
                {authGate === 'unlocked' ? <VaultBitwardenInstallation /> : null}
              </SettingsSection>
            ) : (
              <>
                <BitwardenVaultSettings
                bitwardenEnabled={bitwardenEnabled}
                bitwardenBusy={bitwardenBusy}
                handleBitwardenCliEnabledChange={handleBitwardenCliEnabledChange}
                cancelScheduledBitwardenCliConfigSave={cancelScheduledBitwardenCliConfigSave}
                handleBitwardenCliConfigSave={handleBitwardenCliConfigSave}
                bitwardenServerRegion={bitwardenServerRegion}
                setBitwardenPath={setBitwardenPath}
                scheduleBitwardenCliConfigSave={scheduleBitwardenCliConfigSave}
                bitwardenPath={bitwardenPath}
                setBitwardenServerRegion={setBitwardenServerRegion}
                currentBitwardenServerRegion={currentBitwardenServerRegion}
                bitwardenCliStatus={bitwardenCliStatus}
                bitwardenInstalledVersion={bitwardenInstalledVersion}
                bitwardenLastSyncStatus={bitwardenLastSyncStatus}
                bitwardenAvailableCount={bitwardenAvailableCount}
                bitwardenInstallError={bitwardenInstallError}
                bitwardenError={bitwardenError}
                bitwardenCliDialog={bitwardenCliDialog}
                refreshBitwardenCliStatus={refreshBitwardenCliStatus}
                runBitwardenCliInstall={runBitwardenCliInstall}
                bitwardenInstallBusy={bitwardenInstallBusy}
                setBitwardenError={setBitwardenError}
                setBitwardenCliDialog={setBitwardenCliDialog}
                bitwardenLoggedIn={bitwardenLoggedIn}
                handleBitwardenCliSync={handleBitwardenCliSync}
                handleBitwardenCliLogout={handleBitwardenCliLogout}
                />

              <BrowserExtensionSettings
                browserExtensionEnabled={browserExtensionEnabled}
                browserExtensionBusy={browserExtensionBusy}
                handleBrowserExtensionEnabledChange={handleBrowserExtensionEnabledChange}
                browserExtensionError={browserExtensionError}
                browserExtensionStatus={browserExtensionStatus}
                runBitwardenExtensionUpdate={runBitwardenExtensionUpdate}
                browserExtensionUpdateBusy={browserExtensionUpdateBusy}
                importBitwardenExtensionZip={importBitwardenExtensionZip}
                importBitwardenExtensionFolder={importBitwardenExtensionFolder}
              />
              </>
            )}
          </SettingsTabPanel>

          <UpdatesSettingsTab
            update={update}
            onSetAutoCheckForUpdates={onSetAutoCheckForUpdates}
            updateMessage={updateMessage}
            updateAvailable={updateAvailable}
            onCheckForUpdates={onCheckForUpdates}
            onInstallUpdate={onInstallUpdate}
            updateDismissible={updateDismissible}
            onDismissUpdate={onDismissUpdate}
            showReleaseNotes={showReleaseNotes}
          />

          <LogsSettingsTab
            logsInfo={logsInfo}
            logsOpenBusy={logsOpenBusy}
            retentionBusy={retentionBusy}
            openCurrentLogFile={openCurrentLogFile}
            openLogsFolder={openLogsFolder}
            logsActionError={logsActionError}
            savedLogLevel={savedLogLevel}
            setSavedLogLevel={setSavedLogLevel}
            commitLogRetention={commitLogRetention}
            setRetentionDays={setRetentionDays}
            retentionDays={retentionDays}
            retentionError={retentionError}
          />

          <BackupSettingsTab
            backupImportPickerBusy={backupImportPickerBusy}
            setBackupSectionError={setBackupSectionError}
            setBackupExportError={setBackupExportError}
            setBackupExportResult={setBackupExportResult}
            setBackupExportOpen={setBackupExportOpen}
            chooseBackupForImport={chooseBackupForImport}
            backupEncryptionRequired={backupEncryptionRequired}
            backupSectionError={backupSectionError}
          />

          <McpSettingsTab
            mcpEnabled={mcpEnabled}
            handleMcpToggle={handleMcpToggle}
            mcpBusy={mcpBusy}
            mcpState={mcpState}
            handleMcpApprovalMode={handleMcpApprovalMode}
            mcpRunning={mcpRunning}
            commitMcpPort={commitMcpPort}
            setMcpPort={setMcpPort}
            mcpPort={mcpPort}
            mcpEndpoint={mcpEndpoint}
            copyMcpEndpoint={copyMcpEndpoint}
            mcpTokenRevealed={mcpTokenRevealed}
            mcpToken={mcpToken}
            revealMcpToken={revealMcpToken}
            copyMcpToken={copyMcpToken}
            regenerateMcpToken={regenerateMcpToken}
            setMcpClient={setMcpClient}
            mcpClient={mcpClient}
            mcpConfigDetails={mcpConfigDetails}
            mcpConfig={mcpConfig}
            copyMcpConfig={copyMcpConfig}
            mcpError={mcpError}
            mcpMessage={mcpMessage}
          />
        </div>
      </Tabs>
      {bitwardenCliDialog ? (
        <BitwardenCliDialog
          currentServerRegion={currentBitwardenServerRegion}
          defaultServerRegion={bitwardenServerRegion}
          error={bitwardenError}
          key={bitwardenCliDialog}
          loginBusy={bitwardenBusy}
          mode={bitwardenCliDialog}
          onClose={() => setBitwardenCliDialog(null)}
          onLogin={(email, masterPassword, authenticatorCode, serverRegion) =>
            void handleBitwardenCliLogin(email, masterPassword, authenticatorCode, serverRegion)
          }
          onUnlock={(masterPassword) => void handleBitwardenCliUnlock(masterPassword)}
        />
      ) : null}

      <BitwardenOperationDialog
        description="Refresh the Bitwarden credentials available to Wormhole."
        onClose={() => setBitwardenSyncDialog(null)}
        state={bitwardenSyncDialog}
        title="Sync Bitwarden vault"
      />

      <BitwardenOperationDialog
        description="Download and install the latest Bitwarden command-line client."
        onClose={() => setBitwardenCliUpdateDialog(null)}
        state={bitwardenCliUpdateDialog}
        title="Update Bitwarden CLI"
      />

      <BitwardenOperationDialog
        description="Download and install the latest official Bitwarden browser extension."
        onClose={() => setBitwardenExtensionUpdateDialog(null)}
        state={bitwardenExtensionUpdateDialog}
        title="Update Bitwarden extension"
      />
      <BackupExportDialog
        closeBackupExport={closeBackupExport}
        backupExportOpen={backupExportOpen}
        backupExportResult={backupExportResult}
        exportWormholeBackup={exportWormholeBackup}
        backupEncryptionRequired={backupEncryptionRequired}
        backupExportBusy={backupExportBusy}
        setBackupExportPassword={setBackupExportPassword}
        setBackupExportConfirmation={setBackupExportConfirmation}
        backupExportPassword={backupExportPassword}
        backupExportConfirmation={backupExportConfirmation}
        backupExportPasswordValid={backupExportPasswordValid}
        backupExportCancelling={backupExportCancelling}
        backupExportProgress={backupExportProgress}
        backupExportError={backupExportError}
      />
      <BackupImportDialog
        closeBackupImport={closeBackupImport}
        backupImportOpen={backupImportOpen}
        backupImportSelection={backupImportSelection}
        backupImportResult={backupImportResult}
        importWormholeBackup={importWormholeBackup}
        backupImportBusy={backupImportBusy}
        setBackupImportPassword={setBackupImportPassword}
        backupImportPassword={backupImportPassword}
        backupImportCancelling={backupImportCancelling}
        backupImportProgress={backupImportProgress}
        backupImportError={backupImportError}
      />
      {secretDialog ? (
        <AuthSecretDialog
          busy={securityBusy}
          error={securityError}
          key={secretDialog}
          method={secretDialog}
          onOpenChange={closeSecretDialog}
          onSubmit={saveAuthSecret}
          open
        />
      ) : null}
    </section>
  );
}

function BackupExportActions({
  backupExportCancelling,
  closeBackupExport,
  backupExportBusy,
  backupExportPasswordValid,
}: {
  backupExportCancelling: boolean;
  closeBackupExport: (open: boolean) => void;
  backupExportBusy: boolean;
  backupExportPasswordValid: boolean;
}) {
  return (
    <DialogFooter>
      <Button
        disabled={backupExportCancelling}
        onClick={() => closeBackupExport(false)}
        size="sm"
        type="button"
        variant="ghost"
      >
        {backupExportBusy ? (backupExportCancelling ? 'Cancelling…' : 'Cancel export') : 'Cancel'}
      </Button>
      <Button disabled={backupExportBusy || !backupExportPasswordValid} size="sm" type="submit">
        {backupExportBusy ? (
          <LoaderCircle className="animate-spin" data-icon="inline-start" />
        ) : (
          <Download data-icon="inline-start" />
        )}
        {backupExportBusy ? 'Exporting…' : 'Choose destination…'}
      </Button>
    </DialogFooter>
  );
}

function BackupImportActions({
  backupImportCancelling,
  closeBackupImport,
  backupImportBusy,
  backupImportSelection,
  backupImportPassword,
}: {
  backupImportCancelling: boolean;
  closeBackupImport: (open: boolean) => void;
  backupImportBusy: boolean;
  backupImportSelection: WormholeBackupImportSelection;
  backupImportPassword: string;
}) {
  return (
    <DialogFooter>
      <Button
        disabled={backupImportCancelling}
        onClick={() => closeBackupImport(false)}
        size="sm"
        type="button"
        variant="ghost"
      >
        {backupImportBusy ? (backupImportCancelling ? 'Cancelling…' : 'Cancel import') : 'Cancel'}
      </Button>
      <Button
        disabled={
          backupImportBusy || (backupImportSelection.encrypted && backupImportPassword.length === 0)
        }
        size="sm"
        type="submit"
      >
        {backupImportBusy ? (
          <LoaderCircle className="animate-spin" data-icon="inline-start" />
        ) : (
          <Upload data-icon="inline-start" />
        )}
        {backupImportBusy ? 'Importing…' : 'Import backup'}
      </Button>
    </DialogFooter>
  );
}

function BackupExportReceipt({
  backupExportResult,
  closeBackupExport,
}: {
  backupExportResult: WormholeBackupExportResult;
  closeBackupExport: (open: boolean) => void;
}) {
  return (
    <div className="grid gap-4">
      <div className="flex gap-3 rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-3">
        <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-emerald-400" />
        <div className="grid gap-1">
          <p className="text-xs font-medium">Backup exported</p>
          <p className="text-[11px] leading-relaxed text-muted-foreground">
            {backupExportResult.fileName} contains {backupExportResult.nodeCount} nodes,{' '}
            {backupExportResult.credentialCount} credentials, {backupExportResult.tunnelCount}{' '}
            tunnels, {backupExportResult.passwordCount} password
            {backupExportResult.passwordCount === 1 ? '' : 's'},{' '}
            {backupExportResult.privateKeyCount} private key
            {backupExportResult.privateKeyCount === 1 ? '' : 's'}, and{' '}
            {backupExportResult.tunnelPayloadCount} tunnel payload
            {backupExportResult.tunnelPayloadCount === 1 ? '' : 's'}. The file is{' '}
            {backupExportResult.encrypted ? 'encrypted' : 'plaintext'}.
          </p>
        </div>
      </div>
      <DialogFooter>
        <Button onClick={() => closeBackupExport(false)} size="sm" type="button">
          Close
        </Button>
      </DialogFooter>
    </div>
  );
}

function WindowsHelloSettings({
  authState,
  securityBusy,
  handleFallbackChange,
  helloFallback,
  handleRefreshWindowsHello,
}: {
  authState: WormholeAuthState;
  securityBusy: boolean;
  handleFallbackChange: (value: string) => Promise<void>;
  helloFallback: WormholeAuthFallback;
  handleRefreshWindowsHello: () => Promise<void>;
}) {
  return (
    <div className="space-y-3 rounded-lg border border-border/70 bg-card/40 p-3">
      <div className="flex items-center justify-between gap-3">
        <p className="text-xs font-medium">Windows Hello</p>
        <Badge variant={authState.windowsHello.available ? 'default' : 'secondary'}>
          {authState.windowsHello.available ? 'Available' : 'Unavailable'}
        </Badge>
      </div>
      <p className="text-[11px] leading-relaxed text-muted-foreground">
        {authState.windowsHello.message}
      </p>
      <div className="grid max-w-64 gap-2">
        <Label htmlFor="settings-hello-fallback">If Windows Hello doesn't work</Label>
        <Select
          disabled={securityBusy}
          onValueChange={(value) => void handleFallbackChange(value)}
          value={helloFallback}
        >
          <SelectTrigger id="settings-hello-fallback" className="w-full">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="pin">PIN</SelectItem>
            <SelectItem value="password">Password</SelectItem>
          </SelectContent>
        </Select>
      </div>
      <Button
        disabled={securityBusy}
        onClick={() => void handleRefreshWindowsHello()}
        size="sm"
        type="button"
        variant="outline"
      >
        <RefreshCcw data-icon="inline-start" />
        Check again
      </Button>
    </div>
  );
}

function BrowserExtensionSettings({
  browserExtensionEnabled,
  browserExtensionBusy,
  handleBrowserExtensionEnabledChange,
  browserExtensionError,
  browserExtensionStatus,
  runBitwardenExtensionUpdate,
  browserExtensionUpdateBusy,
  importBitwardenExtensionZip,
  importBitwardenExtensionFolder,
}: {
  browserExtensionEnabled: boolean;
  browserExtensionBusy: boolean;
  handleBrowserExtensionEnabledChange: (enabled: boolean) => Promise<void>;
  browserExtensionError: string;
  browserExtensionStatus: string;
  runBitwardenExtensionUpdate: () => Promise<void>;
  browserExtensionUpdateBusy: boolean;
  importBitwardenExtensionZip: () => Promise<void>;
  importBitwardenExtensionFolder: () => Promise<void>;
}) {
  return (
    <SettingsSection title="Bitwarden — Browser extension">
      <SettingsSwitch
        checked={browserExtensionEnabled}
        description="Use the official Bitwarden extension in Browser sessions opened with an HTTPS address."
        disabled={browserExtensionBusy}
        label="Enable Bitwarden in Browser windows"
        onCheckedChange={(enabled) => void handleBrowserExtensionEnabledChange(enabled)}
      />
      <p
        className={
          browserExtensionError
            ? 'text-[11px] leading-relaxed text-destructive'
            : 'text-[11px] leading-relaxed text-muted-foreground'
        }
      >
        {browserExtensionStatus}
      </p>
      <p className="text-[11px] leading-relaxed text-muted-foreground">
        Turning this on installs the official extension automatically.
      </p>
      <div className="flex flex-wrap gap-2">
        <Button
          disabled={browserExtensionBusy}
          onClick={() => void runBitwardenExtensionUpdate()}
          size="sm"
          type="button"
          variant="outline"
        >
          {browserExtensionUpdateBusy ? 'Working…' : 'Update Extension'}
        </Button>
        <Button
          disabled={browserExtensionBusy}
          onClick={() => void importBitwardenExtensionZip()}
          size="sm"
          type="button"
          variant="outline"
        >
          Import ZIP
        </Button>
        <Button
          disabled={browserExtensionBusy}
          onClick={() => void importBitwardenExtensionFolder()}
          size="sm"
          type="button"
          variant="outline"
        >
          Use folder
        </Button>
      </div>
    </SettingsSection>
  );
}

function BackupSettingsTab({
  backupImportPickerBusy,
  setBackupSectionError,
  setBackupExportError,
  setBackupExportResult,
  setBackupExportOpen,
  chooseBackupForImport,
  backupEncryptionRequired,
  backupSectionError,
}: {
  backupImportPickerBusy: boolean;
  setBackupSectionError: Dispatch<SetStateAction<string>>;
  setBackupExportError: Dispatch<SetStateAction<string>>;
  setBackupExportResult: Dispatch<SetStateAction<WormholeBackupExportResult | null>>;
  setBackupExportOpen: Dispatch<SetStateAction<boolean>>;
  chooseBackupForImport: () => Promise<void>;
  backupEncryptionRequired: boolean;
  backupSectionError: string;
}) {
  return (
    <SettingsTabPanel value="backup">
      <SettingsSection title="Workspace backup">
        <p className="max-w-2xl text-xs leading-relaxed text-muted-foreground">
          Export your connections, credentials, SSH keys, and VPN tunnels to a JSON file, or restore
          a backup from another installation. Existing metadata and readable secrets are kept;
          missing or unreadable secrets can be repaired from the backup.
        </p>
        <div className="flex flex-wrap gap-2">
          <Button
            disabled={backupImportPickerBusy}
            onClick={() => {
              setBackupSectionError('');
              setBackupExportError('');
              setBackupExportResult(null);
              setBackupExportOpen(true);
            }}
            size="sm"
            type="button"
          >
            <Download data-icon="inline-start" />
            Export backup…
          </Button>
          <Button
            disabled={backupImportPickerBusy}
            onClick={() => void chooseBackupForImport()}
            size="sm"
            type="button"
            variant="outline"
          >
            {backupImportPickerBusy ? (
              <LoaderCircle className="animate-spin" data-icon="inline-start" />
            ) : (
              <Upload data-icon="inline-start" />
            )}
            Import backup…
          </Button>
        </div>
        <p className="max-w-2xl text-[11px] leading-relaxed text-muted-foreground">
          {backupEncryptionRequired
            ? 'This workspace contains SSH private keys, so exports require a password.'
            : 'Add a password to encrypt every connection name and secret; plaintext exports contain readable credentials.'}
        </p>
        {backupSectionError ? (
          <p className="text-[11px] text-destructive">{backupSectionError}</p>
        ) : null}
      </SettingsSection>
    </SettingsTabPanel>
  );
}

function BitwardenVaultActions({
  bitwardenBusy,
  refreshBitwardenCliStatus,
  runBitwardenCliInstall,
  bitwardenInstallBusy,
  bitwardenCliStatus,
  bitwardenEnabled,
  setBitwardenError,
  setBitwardenCliDialog,
  bitwardenLoggedIn,
  handleBitwardenCliSync,
  handleBitwardenCliLogout,
}: {
  bitwardenBusy: boolean;
  refreshBitwardenCliStatus: () => Promise<void>;
  runBitwardenCliInstall: () => Promise<void>;
  bitwardenInstallBusy: boolean;
  bitwardenCliStatus: WormholeBitwardenCliStatus | null;
  bitwardenEnabled: boolean;
  setBitwardenError: Dispatch<SetStateAction<string>>;
  setBitwardenCliDialog: Dispatch<SetStateAction<'login' | 'unlock' | null>>;
  bitwardenLoggedIn: boolean;
  handleBitwardenCliSync: () => Promise<void>;
  handleBitwardenCliLogout: () => Promise<void>;
}) {
  return (
    <div className="flex flex-wrap gap-2">
      <Button
        disabled={bitwardenBusy}
        onClick={() => void refreshBitwardenCliStatus()}
        size="sm"
        type="button"
        variant="outline"
      >
        Refresh status
      </Button>
      <Button
        disabled={bitwardenBusy}
        onClick={() => void runBitwardenCliInstall()}
        size="sm"
        type="button"
        variant="outline"
      >
        {bitwardenInstallBusy ? 'Working…' : 'Update CLI'}
      </Button>
      {bitwardenCliStatus?.status === 'Unauthenticated' ? (
        <Button
          disabled={bitwardenBusy || !bitwardenEnabled}
          onClick={() => {
            setBitwardenError('');
            setBitwardenCliDialog('login');
          }}
          size="sm"
          type="button"
          variant="outline"
        >
          Log in
        </Button>
      ) : null}
      {bitwardenCliStatus?.status === 'Locked' ? (
        <Button
          disabled={bitwardenBusy || !bitwardenEnabled}
          onClick={() => {
            setBitwardenError('');
            setBitwardenCliDialog('unlock');
          }}
          size="sm"
          type="button"
          variant="outline"
        >
          Unlock
        </Button>
      ) : null}
      {bitwardenLoggedIn ? (
        <>
          <Button
            disabled={bitwardenBusy || !bitwardenEnabled}
            onClick={() => void handleBitwardenCliSync()}
            size="sm"
            type="button"
            variant="outline"
          >
            Sync
          </Button>
          <Button
            disabled={bitwardenBusy || !bitwardenEnabled}
            onClick={() => void handleBitwardenCliLogout()}
            size="sm"
            type="button"
            variant="outline"
          >
            Log out
          </Button>
        </>
      ) : null}
    </div>
  );
}

function BackupImportDetails({
  backupImportResult,
}: {
  backupImportResult: WormholeBackupImportResult;
}) {
  return (
    <div className="grid gap-3">
      <div className="flex gap-3 rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-3">
        <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-emerald-400" />
        <div className="grid gap-1">
          <p className="text-xs font-medium">Import complete</p>
          <p className="text-[11px] leading-relaxed text-muted-foreground">
            {backupImportResult.nodesImported} nodes imported ({backupImportResult.nodesSkipped}{' '}
            skipped), {backupImportResult.credentialsImported} credentials imported (
            {backupImportResult.credentialsSkipped} skipped), and{' '}
            {backupImportResult.tunnelsImported} tunnels imported (
            {backupImportResult.tunnelsSkipped} skipped). Restored{' '}
            {backupImportResult.passwordsImported} password
            {backupImportResult.passwordsImported === 1 ? '' : 's'},{' '}
            {backupImportResult.privateKeysImported} private key
            {backupImportResult.privateKeysImported === 1 ? '' : 's'}, and{' '}
            {backupImportResult.tunnelPayloadsImported} tunnel payload
            {backupImportResult.tunnelPayloadsImported === 1 ? '' : 's'}.
          </p>
        </div>
      </div>
      {backupImportResult.warnings.length > 0 ? (
        <div className="grid gap-2 rounded-lg border border-amber-500/30 bg-amber-500/5 p-3">
          <p className="text-[11px] font-medium text-amber-300">
            {backupImportResult.warnings.length} import warning
            {backupImportResult.warnings.length === 1 ? '' : 's'}
          </p>
          <ul className="grid list-disc gap-1 pl-4 text-[10px] leading-relaxed text-muted-foreground">
            {backupImportResult.warnings.slice(0, 5).map((warning, index) => (
              <li key={`${index}:${warning}`}>{warning}</li>
            ))}
          </ul>
          {backupImportResult.warnings.length > 5 ? (
            <p className="text-[10px] text-muted-foreground">
              +{backupImportResult.warnings.length - 5} more. See the Wormhole log for the full
              list.
            </p>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

function LogsSettingsTab({
  logsInfo,
  logsOpenBusy,
  retentionBusy,
  openCurrentLogFile,
  openLogsFolder,
  logsActionError,
  savedLogLevel,
  setSavedLogLevel,
  commitLogRetention,
  setRetentionDays,
  retentionDays,
  retentionError,
}: {
  logsInfo: WormholeLogsInfo | null;
  logsOpenBusy: boolean;
  retentionBusy: boolean;
  openCurrentLogFile: () => Promise<void>;
  openLogsFolder: () => Promise<void>;
  logsActionError: string;
  savedLogLevel: LogLevel;
  setSavedLogLevel: Dispatch<SetStateAction<LogLevel>>;
  commitLogRetention: () => Promise<void>;
  setRetentionDays: Dispatch<SetStateAction<string>>;
  retentionDays: string;
  retentionError: string;
}) {
  return (
    <SettingsTabPanel forceMount value="logs">
      <SettingsSection title="Current log">
        <div className="grid gap-2">
          <Label htmlFor="settings-log-file">Today&apos;s log file</Label>
          <Input
            id="settings-log-file"
            readOnly
            spellCheck={false}
            value={logsInfo?.currentLogFilePath ?? 'Loading the current log path…'}
          />
        </div>
        <div className="flex flex-wrap gap-2">
          <Button
            disabled={logsOpenBusy || retentionBusy}
            onClick={() => void openCurrentLogFile()}
            size="sm"
            type="button"
          >
            Open today&apos;s log
          </Button>
          <Button
            disabled={logsOpenBusy || retentionBusy}
            onClick={() => void openLogsFolder()}
            size="sm"
            type="button"
            variant="outline"
          >
            Open log folder
          </Button>
        </div>
        {logsActionError ? <p className="text-[11px] text-destructive">{logsActionError}</p> : null}
      </SettingsSection>

      <LogLevelSetting
        initialValue={savedLogLevel}
        loaded={logsInfo !== null}
        onSaved={setSavedLogLevel}
      />

      <SettingsSection title="Rotation">
        <div className="grid max-w-52 gap-2">
          <Label htmlFor="settings-retention">Retain daily log files</Label>
          <Input
            disabled={retentionBusy}
            id="settings-retention"
            max="365"
            min="1"
            onBlur={() => void commitLogRetention()}
            onChange={(event) => setRetentionDays(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === 'Enter') {
                event.preventDefault();
                void commitLogRetention();
              }
            }}
            type="number"
            value={retentionDays}
          />
        </div>
        <p className="text-[11px] leading-relaxed text-muted-foreground">
          Logs rotate daily. Retention changes are saved now and apply after restarting Wormhole.
        </p>
        {retentionError ? <p className="text-[11px] text-destructive">{retentionError}</p> : null}
      </SettingsSection>
    </SettingsTabPanel>
  );
}

function UpdatesSettingsTab({
  update,
  onSetAutoCheckForUpdates,
  updateMessage,
  updateAvailable,
  onCheckForUpdates,
  onInstallUpdate,
  updateDismissible,
  onDismissUpdate,
  showReleaseNotes,
}: {
  update: WorkspaceUpdateState;
  onSetAutoCheckForUpdates: (enabled: boolean) => void;
  updateMessage: string;
  updateAvailable: boolean;
  onCheckForUpdates: () => void;
  onInstallUpdate: () => void;
  updateDismissible: boolean;
  onDismissUpdate: () => void;
  showReleaseNotes: boolean;
}) {
  return (
    <SettingsTabPanel value="updates">
      <SettingsSection title="Wormhole updates">
        <p className="text-xs font-medium">Wormhole {update.currentVersion || '…'}</p>
        <p className="text-[11px] text-muted-foreground">
          {formatLastUpdateCheck(update.lastUpdateCheck)}
        </p>
        <SettingsSwitch
          checked={update.autoCheckForUpdates}
          description="Check for a newer Wormhole build when the app starts."
          label="Automatically check for updates on startup"
          onCheckedChange={onSetAutoCheckForUpdates}
        />
        {updateMessage ? (
          <p className="text-[11px] text-muted-foreground">{updateMessage}</p>
        ) : null}
        {updateAvailable && window.wormhole?.platform === 'darwin' ? (
          <p className="text-[11px] text-muted-foreground">{macUpdateInstructions}</p>
        ) : null}
        {update.downloadProgress !== null ? (
          <div className="max-w-sm">
            <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-muted">
              <div
                className="h-full rounded-full bg-primary transition-[width]"
                style={{
                  width: `${Math.round(update.downloadProgress * 100)}%`,
                }}
              />
            </div>
          </div>
        ) : null}
        <div className="flex flex-wrap gap-2">
          <Button disabled={update.busy} onClick={onCheckForUpdates} size="sm">
            Check now
          </Button>
          <Button disabled={update.busy || !updateAvailable} onClick={onInstallUpdate} size="sm">
            {window.wormhole?.platform === 'linux' ? 'Download AppImage' : 'Install update'}
          </Button>
          {updateDismissible ? (
            <Button disabled={update.busy} onClick={onDismissUpdate} size="sm" variant="ghost">
              Not now
            </Button>
          ) : null}
        </div>
      </SettingsSection>

      <UpdateReleaseNotes showReleaseNotes={showReleaseNotes} update={update} />
    </SettingsTabPanel>
  );
}

function UpdateReleaseNotes({
  showReleaseNotes,
  update,
}: {
  showReleaseNotes: boolean;
  update: WorkspaceUpdateState;
}) {
  return (
    <SettingsSection title="Release notes">
      {showReleaseNotes ? (
        <p className="text-xs font-medium">Update available: {update.result?.latestVersion}</p>
      ) : null}
      <Card className="border-border/70 bg-card/40 p-4 shadow-none">
        {showReleaseNotes ? (
          <div className="text-[11px] leading-relaxed text-muted-foreground">
            <ReleaseNotesMarkdown markdown={update.result?.releaseNotes ?? ''} />
          </div>
        ) : (
          <p className="text-[11px] leading-relaxed text-muted-foreground">
            {update.result?.checkFailed
              ? "Couldn't reach the update server. Try again later."
              : update.result?.latestVersion
                ? "You're on the latest version."
                : 'Update information will appear here when a new release is available.'}
          </p>
        )}
      </Card>
    </SettingsSection>
  );
}

function SecuritySettingsTab({
  authState,
  securityBusy,
  setSecurityBusy,
  setSecurityError,
  handleAuthMethodChange,
  authMethod,
  handleFallbackChange,
  helloFallback,
  handleRefreshWindowsHello,
  handleIdleTimeoutChange,
  idleTimeout,
  handleSetSecret,
  selectedSecretExists,
  selectedSecretMethod,
  handleTestUnlock,
  securityError,
  securityMessage,
}: {
  authState: WormholeAuthState | null;
  securityBusy: boolean;
  setSecurityBusy: Dispatch<SetStateAction<boolean>>;
  setSecurityError: Dispatch<SetStateAction<string>>;
  handleAuthMethodChange: (value: string) => Promise<void>;
  authMethod: WormholeAuthMode;
  handleFallbackChange: (value: string) => Promise<void>;
  helloFallback: WormholeAuthFallback;
  handleRefreshWindowsHello: () => Promise<void>;
  handleIdleTimeoutChange: (value: string) => Promise<void>;
  idleTimeout: number | null;
  handleSetSecret: () => Promise<void>;
  selectedSecretExists: boolean;
  selectedSecretMethod: WormholeAuthFallback | null;
  handleTestUnlock: () => Promise<void>;
  securityError: string;
  securityMessage: string;
}) {
  return (
    <SettingsTabPanel value="security">
      <SettingsSection
        description="Ask for a PIN, password, or Windows Hello when Wormhole opens or is left idle."
        title="App lock"
      >
        <div className="space-y-2 rounded-lg border border-border/70 bg-card/40 p-3">
          <div className="flex items-center justify-between gap-3">
            <p className="text-xs font-medium">Workspace protection</p>
            <Badge variant="secondary">Off</Badge>
          </div>
          <p className="text-[11px] leading-relaxed text-muted-foreground">
            Stored secrets currently rely on your operating system account. Add a Wormhole password
            and recovery key to protect this workspace. Connections will close, and Wormhole will
            restart after setup. Canceling setup also restarts Wormhole.
          </p>
          <Button
            type="button"
            variant="outline"
            disabled={securityBusy}
            onClick={() => {
              setSecurityBusy(true);
              setSecurityError('');
              void window.wormhole
                ?.protectExistingWorkspace()
                .catch(() => setSecurityError('Workspace protection could not be prepared.'))
                .finally(() => setSecurityBusy(false));
            }}
          >
            Protect workspace and restart
          </Button>
        </div>

        <WorkspaceLockStatus authState={authState} />
        <div className="grid max-w-64 gap-2">
          <Label htmlFor="settings-auth-method">How to unlock</Label>
          <Select
            disabled={!authState || securityBusy}
            onValueChange={(value) => void handleAuthMethodChange(value)}
            value={authMethod}
          >
            <SelectTrigger id="settings-auth-method" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="disabled">Disabled</SelectItem>
              <SelectItem value="pin">PIN</SelectItem>
              <SelectItem value="password">Password</SelectItem>
              {window.wormhole?.platform === 'win32' ? (
                <SelectItem value="windowsHello">Windows Hello</SelectItem>
              ) : authMethod === 'windowsHello' ? (
                <SelectItem disabled value="windowsHello">
                  Windows Hello (Windows only)
                </SelectItem>
              ) : null}
            </SelectContent>
          </Select>
        </div>

        {authMethod === 'windowsHello' && authState ? (
          <WindowsHelloSettings
            authState={authState}
            securityBusy={securityBusy}
            handleFallbackChange={handleFallbackChange}
            helloFallback={helloFallback}
            handleRefreshWindowsHello={handleRefreshWindowsHello}
          />
        ) : null}

        <div className="grid max-w-64 gap-2">
          <Label htmlFor="settings-idle-timeout">Auto-lock after</Label>
          <Select
            disabled={!authState || securityBusy}
            onValueChange={(value) => void handleIdleTimeoutChange(value)}
            value={idleTimeout === null ? 'none' : String(idleTimeout)}
          >
            <SelectTrigger id="settings-idle-timeout" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="none">None</SelectItem>
              <SelectItem value="1">1 minute</SelectItem>
              <SelectItem value="5">5 minutes</SelectItem>
              <SelectItem value="15">15 minutes</SelectItem>
              <SelectItem value="30">30 minutes</SelectItem>
              <SelectItem value="60">60 minutes</SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button
            disabled={!authState || authMethod === 'disabled' || securityBusy}
            onClick={() => void handleSetSecret()}
            size="sm"
            type="button"
          >
            {selectedSecretExists
              ? `Change ${authSecretLabel(selectedSecretMethod!)}`
              : `Set ${authSecretLabel(selectedSecretMethod ?? 'pin')}`}
          </Button>
          <Button
            disabled={!authState || securityBusy}
            onClick={() => void handleTestUnlock()}
            size="sm"
            type="button"
            variant="outline"
          >
            Test app lock
          </Button>
        </div>
        {securityError ? <p className="text-[11px] text-destructive">{securityError}</p> : null}
        {securityMessage ? <p className="text-[11px] text-emerald-400">{securityMessage}</p> : null}
      </SettingsSection>
    </SettingsTabPanel>
  );
}

function WorkspaceLockStatus({ authState }: { authState: WormholeAuthState | null }) {
  return (
    <div className="space-y-2 rounded-lg border border-border/70 bg-card/40 p-3">
      <div className="flex items-center justify-between gap-3">
        <p className="text-xs font-medium">App lock</p>
        <Badge variant={authState?.configured ? 'default' : 'secondary'}>
          {authState?.configured ? 'Enabled' : 'Disabled'}
        </Badge>
      </div>
      <p className="text-[11px] leading-relaxed text-muted-foreground">
        {authState?.isCorrupted
          ? "Wormhole can't read the saved lock. Set a new PIN or password."
          : authState?.configured
            ? `Unlock with ${authModeLabel(authState.mode)}.`
            : 'Wormhole opens without asking you to unlock it.'}
      </p>
    </div>
  );
}

function BackupProgress({
  operation,
  cancelling,
  progress,
}: {
  operation: 'import' | 'export';
  cancelling: boolean;
  progress: WormholeOperationProgress | null;
}) {
  const percent = progress?.percent ?? 0;
  const detail = cancelling
    ? `Cancelling backup ${operation}…`
    : (progress?.detail ?? `Preparing backup ${operation}…`);
  return (
    <div aria-live="polite" className="grid gap-1.5">
      <div className="flex justify-between text-[11px] text-muted-foreground">
        <span>{detail}</span>
        <span>{percent}%</span>
      </div>
      <progress
        aria-label={`Backup ${operation} progress`}
        className="h-2 w-full"
        max={100}
        value={percent}
      />
    </div>
  );
}

function BackupExportDialog({
  closeBackupExport,
  backupExportOpen,
  backupExportResult,
  exportWormholeBackup,
  backupEncryptionRequired,
  backupExportBusy,
  setBackupExportPassword,
  setBackupExportConfirmation,
  backupExportPassword,
  backupExportConfirmation,
  backupExportPasswordValid,
  backupExportCancelling,
  backupExportProgress,
  backupExportError,
}: {
  closeBackupExport: (open: boolean) => void;
  backupExportOpen: boolean;
  backupExportResult: WormholeBackupExportResult | null;
  exportWormholeBackup: () => Promise<void>;
  backupEncryptionRequired: boolean;
  backupExportBusy: boolean;
  setBackupExportPassword: Dispatch<SetStateAction<string>>;
  setBackupExportConfirmation: Dispatch<SetStateAction<string>>;
  backupExportPassword: string;
  backupExportConfirmation: string;
  backupExportPasswordValid: boolean;
  backupExportCancelling: boolean;
  backupExportProgress: WormholeOperationProgress | null;
  backupExportError: string;
}) {
  return (
    <Dialog onOpenChange={closeBackupExport} open={backupExportOpen}>
      <DialogContent className="border-border/70 bg-card text-card-foreground sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Export backup</DialogTitle>
          <DialogDescription>
            Save all connection metadata and locally stored secrets in the Wormhole backup format.
          </DialogDescription>
        </DialogHeader>
        {backupExportResult ? (
          <BackupExportReceipt
            backupExportResult={backupExportResult}
            closeBackupExport={closeBackupExport}
          />
        ) : (
          <form
            className="grid gap-4"
            onSubmit={(event) => {
              event.preventDefault();
              void exportWormholeBackup();
            }}
          >
            <div className="grid gap-2">
              <Label htmlFor="backup-export-password">
                {backupEncryptionRequired
                  ? 'Encryption password'
                  : 'Encryption password (optional)'}
              </Label>
              <PasswordInput
                autoComplete="new-password"
                autoFocus
                disabled={backupExportBusy}
                id="backup-export-password"
                onChange={(event) => {
                  const password = event.target.value;
                  setBackupExportPassword(password);
                  if (password.length === 0) setBackupExportConfirmation('');
                }}
                placeholder={
                  backupEncryptionRequired
                    ? 'Required to export SSH private keys'
                    : 'Leave blank for a plaintext backup'
                }
                required={backupEncryptionRequired}
                value={backupExportPassword}
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="backup-export-confirmation">Confirm password</Label>
              <PasswordInput
                autoComplete="new-password"
                disabled={backupExportBusy || backupExportPassword.length === 0}
                id="backup-export-confirmation"
                onChange={(event) => setBackupExportConfirmation(event.target.value)}
                value={backupExportConfirmation}
              />
            </div>
            <BackupPasswordNotice
              backupExportPassword={backupExportPassword}
              backupEncryptionRequired={backupEncryptionRequired}
              backupExportPasswordValid={backupExportPasswordValid}
            />
            {backupExportBusy ? (
              <BackupProgress
                operation="export"
                cancelling={backupExportCancelling}
                progress={backupExportProgress}
              />
            ) : null}
            {backupExportError ? (
              <p className="text-[11px] text-destructive">{backupExportError}</p>
            ) : null}
            <BackupExportActions
              backupExportCancelling={backupExportCancelling}
              closeBackupExport={closeBackupExport}
              backupExportBusy={backupExportBusy}
              backupExportPasswordValid={backupExportPasswordValid}
            />
          </form>
        )}
      </DialogContent>
    </Dialog>
  );
}

function BackupPasswordNotice({
  backupExportPassword,
  backupEncryptionRequired,
  backupExportPasswordValid,
}: {
  backupExportPassword: string;
  backupEncryptionRequired: boolean;
  backupExportPasswordValid: boolean;
}) {
  return backupExportPassword.length === 0 ? (
    backupEncryptionRequired ? (
      <div className="flex gap-3 rounded-lg border border-destructive/30 bg-destructive/5 p-3">
        <AlertCircle className="mt-0.5 size-4 shrink-0 text-destructive" />
        <p className="text-[11px] leading-relaxed text-destructive">
          A password is required because this workspace contains SSH private keys.
        </p>
      </div>
    ) : (
      <div className="flex gap-3 rounded-lg border border-amber-500/30 bg-amber-500/5 p-3">
        <AlertCircle className="mt-0.5 size-4 shrink-0 text-amber-400" />
        <p className="text-[11px] leading-relaxed text-muted-foreground">
          Without a password, connection names, passwords, and VPN payloads are readable in the JSON
          file.
        </p>
      </div>
    )
  ) : !backupExportPasswordValid ? (
    <p className="text-[11px] text-destructive">The passwords do not match.</p>
  ) : null;
}

function McpSettingsTab({
  mcpEnabled,
  handleMcpToggle,
  mcpBusy,
  mcpState,
  handleMcpApprovalMode,
  mcpRunning,
  commitMcpPort,
  setMcpPort,
  mcpPort,
  mcpEndpoint,
  copyMcpEndpoint,
  mcpTokenRevealed,
  mcpToken,
  revealMcpToken,
  copyMcpToken,
  regenerateMcpToken,
  setMcpClient,
  mcpClient,
  mcpConfigDetails,
  mcpConfig,
  copyMcpConfig,
  mcpError,
  mcpMessage,
}: {
  mcpEnabled: boolean;
  handleMcpToggle: (enabled: boolean) => Promise<void>;
  mcpBusy: boolean;
  mcpState: WormholeMcpStatus | null;
  handleMcpApprovalMode: (mode: WormholeMcpApprovalMode) => Promise<void>;
  mcpRunning: boolean;
  commitMcpPort: () => Promise<void>;
  setMcpPort: Dispatch<SetStateAction<string>>;
  mcpPort: string;
  mcpEndpoint: string;
  copyMcpEndpoint: () => Promise<void>;
  mcpTokenRevealed: boolean;
  mcpToken: string;
  revealMcpToken: () => Promise<void>;
  copyMcpToken: () => Promise<void>;
  regenerateMcpToken: () => Promise<void>;
  setMcpClient: Dispatch<SetStateAction<McpClient>>;
  mcpClient: McpClient;
  mcpConfigDetails: { label: string; caption: string };
  mcpConfig: string;
  copyMcpConfig: () => Promise<void>;
  mcpError: string;
  mcpMessage: string;
}) {
  return (
    <SettingsTabPanel value="mcp">
      <SettingsSection title="Local MCP server">
        <p className="text-xs leading-relaxed text-muted-foreground">
          The local MCP server listens on localhost only and requires a bearer token. Choose when
          Wormhole asks you to approve AI agent actions.
        </p>
        <SettingsSwitch
          checked={mcpEnabled}
          description="Start the localhost MCP server for this app session."
          label="Enable MCP server"
          onCheckedChange={(checked) => void handleMcpToggle(checked)}
        />
        <div className="grid max-w-md gap-2">
          <Label htmlFor="settings-mcp-approval-mode">Approval mode</Label>
          <Select
            disabled={mcpBusy || !mcpState}
            onValueChange={(value) => void handleMcpApprovalMode(value as WormholeMcpApprovalMode)}
            value={mcpState?.approvalMode ?? 'first-access'}
          >
            <SelectTrigger
              aria-describedby="settings-mcp-approval-description"
              className="w-full"
              id="settings-mcp-approval-mode"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="full-access">Full access</SelectItem>
              <SelectItem value="always-ask">Always ask</SelectItem>
              <SelectItem value="first-access">Ask on first access</SelectItem>
            </SelectContent>
          </Select>
          <p
            className="text-[11px] leading-relaxed text-muted-foreground"
            id="settings-mcp-approval-description"
          >
            {mcpState?.approvalMode === 'full-access'
              ? 'AI agents can use all MCP tools without approval popups.'
              : mcpState?.approvalMode === 'always-ask'
                ? 'Every MCP action requires approval in a popup, including listing connections and reading terminal output.'
                : 'Approve access once per SSH session. Opening a saved connection also requires approval.'}
          </p>
        </div>
        <div className="grid max-w-52 gap-2">
          <Label htmlFor="settings-mcp-port">Port</Label>
          <Input
            disabled={mcpBusy || mcpRunning}
            id="settings-mcp-port"
            onBlur={() => void commitMcpPort()}
            onChange={(event) => setMcpPort(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === 'Enter') {
                event.preventDefault();
                void commitMcpPort();
              }
            }}
            max="65535"
            min="1"
            type="number"
            value={mcpPort}
          />
        </div>
        <p className="text-[11px] text-muted-foreground">
          {mcpRunning
            ? `Running — connect an MCP client to ${mcpEndpoint}`
            : mcpEnabled
              ? 'MCP server is enabled and will start when Wormhole is ready.'
              : 'Stopped'}
        </p>
        <div className="grid gap-2">
          <Label htmlFor="settings-mcp-endpoint">Endpoint</Label>
          <div className="flex gap-2">
            <Input className="min-w-0" id="settings-mcp-endpoint" readOnly value={mcpEndpoint} />
            <Button
              className="shrink-0"
              disabled={mcpBusy}
              onClick={() => void copyMcpEndpoint()}
              size="sm"
              type="button"
              variant="outline"
            >
              Copy
            </Button>
          </div>
        </div>
        <div className="grid gap-2">
          <Label htmlFor="settings-mcp-token">Bearer token</Label>
          <div className="flex flex-wrap gap-2">
            <Input
              className="min-w-64 flex-1"
              id="settings-mcp-token"
              placeholder="•••••••• (hidden — click Reveal)"
              readOnly
              type={mcpTokenRevealed ? 'text' : 'password'}
              value={mcpTokenRevealed ? mcpToken : ''}
            />
            <Button
              disabled={mcpBusy}
              onClick={() => void revealMcpToken()}
              size="sm"
              type="button"
              variant="outline"
            >
              {mcpTokenRevealed ? 'Hide' : 'Reveal'}
            </Button>
            <Button
              disabled={mcpBusy}
              onClick={() => void copyMcpToken()}
              size="sm"
              type="button"
              variant="outline"
            >
              Copy
            </Button>
            <Button
              disabled={mcpBusy}
              onClick={() => void regenerateMcpToken()}
              size="sm"
              type="button"
              variant="outline"
            >
              Regenerate
            </Button>
          </div>
        </div>
        <div className="grid max-w-60 gap-2">
          <Label htmlFor="settings-mcp-client">Client</Label>
          <Select onValueChange={(value) => setMcpClient(value as McpClient)} value={mcpClient}>
            <SelectTrigger id="settings-mcp-client" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="claude-code">Claude Code CLI</SelectItem>
              <SelectItem value="claude-desktop">Claude Desktop</SelectItem>
              <SelectItem value="codex">Codex</SelectItem>
            </SelectContent>
          </Select>
        </div>
        <p className="text-[11px] leading-relaxed text-muted-foreground">
          {mcpConfigDetails.caption}
        </p>
        <p className="text-[11px] leading-relaxed text-muted-foreground">
          Reveal the token first to view it here, or use Copy config to copy a ready-to-paste
          configuration with the current token.
        </p>
        <div className="grid gap-2">
          <Label htmlFor="settings-mcp-config">{mcpConfigDetails.label}</Label>
          <Textarea
            className="min-h-48 resize-none font-mono text-[11px]"
            id="settings-mcp-config"
            readOnly
            value={mcpConfig}
          />
          <Button
            className="w-fit"
            disabled={mcpBusy}
            onClick={() => void copyMcpConfig()}
            size="sm"
            type="button"
            variant="outline"
          >
            Copy config
          </Button>
        </div>
        {mcpError ? <p className="text-[11px] text-destructive">{mcpError}</p> : null}
        {mcpMessage ? <p className="text-[11px] text-emerald-400">{mcpMessage}</p> : null}
      </SettingsSection>
    </SettingsTabPanel>
  );
}

function BitwardenVaultSettings({
  bitwardenEnabled,
  bitwardenBusy,
  handleBitwardenCliEnabledChange,
  cancelScheduledBitwardenCliConfigSave,
  handleBitwardenCliConfigSave,
  bitwardenServerRegion,
  setBitwardenPath,
  scheduleBitwardenCliConfigSave,
  bitwardenPath,
  setBitwardenServerRegion,
  currentBitwardenServerRegion,
  bitwardenCliStatus,
  bitwardenInstalledVersion,
  bitwardenLastSyncStatus,
  bitwardenAvailableCount,
  bitwardenInstallError,
  bitwardenError,
  bitwardenCliDialog,
  refreshBitwardenCliStatus,
  runBitwardenCliInstall,
  bitwardenInstallBusy,
  setBitwardenError,
  setBitwardenCliDialog,
  bitwardenLoggedIn,
  handleBitwardenCliSync,
  handleBitwardenCliLogout,
}: {
  bitwardenEnabled: boolean;
  bitwardenBusy: boolean;
  handleBitwardenCliEnabledChange: (enabled: boolean) => Promise<void>;
  cancelScheduledBitwardenCliConfigSave: () => void;
  handleBitwardenCliConfigSave: (
    path: string,
    serverRegion: 'UnitedStates' | 'Europe' | 'Current',
  ) => Promise<void>;
  bitwardenServerRegion: 'UnitedStates' | 'Europe' | 'Current';
  setBitwardenPath: Dispatch<SetStateAction<string>>;
  scheduleBitwardenCliConfigSave: (
    path: string,
    serverRegion: 'UnitedStates' | 'Europe' | 'Current',
  ) => void;
  bitwardenPath: string;
  setBitwardenServerRegion: Dispatch<SetStateAction<'UnitedStates' | 'Europe' | 'Current'>>;
  currentBitwardenServerRegion: 'US' | 'EU' | null;
  bitwardenCliStatus: WormholeBitwardenCliStatus | null;
  bitwardenInstalledVersion: string;
  bitwardenLastSyncStatus: string;
  bitwardenAvailableCount: number | null;
  bitwardenInstallError: string;
  bitwardenError: string;
  bitwardenCliDialog: 'login' | 'unlock' | null;
  refreshBitwardenCliStatus: () => Promise<void>;
  runBitwardenCliInstall: () => Promise<void>;
  bitwardenInstallBusy: boolean;
  setBitwardenError: Dispatch<SetStateAction<string>>;
  setBitwardenCliDialog: Dispatch<SetStateAction<'login' | 'unlock' | null>>;
  bitwardenLoggedIn: boolean;
  handleBitwardenCliSync: () => Promise<void>;
  handleBitwardenCliLogout: () => Promise<void>;
}) {
  return (
    <SettingsSection title="Bitwarden — Credential vault">
      <SettingsSwitch
        checked={bitwardenEnabled}
        description="Manage the Bitwarden vault used by SSH, RDP, VNC, and SMB credentials."
        disabled={bitwardenBusy}
        label="Enable Bitwarden Password Manager"
        onCheckedChange={(enabled) => void handleBitwardenCliEnabledChange(enabled)}
      />
      <p className="text-[11px] leading-relaxed text-muted-foreground">
        Turning this on installs the official Bitwarden CLI automatically.
      </p>
      <div className="grid gap-2">
        <Label htmlFor="settings-bitwarden-path">Bitwarden CLI path</Label>
        <Input
          disabled={bitwardenBusy}
          id="settings-bitwarden-path"
          onBlur={(event) => {
            if (
              event.relatedTarget instanceof Element &&
              event.relatedTarget.closest('[data-slot="select-trigger"]')
            ) {
              return;
            }
            cancelScheduledBitwardenCliConfigSave();
            void handleBitwardenCliConfigSave(event.currentTarget.value, bitwardenServerRegion);
          }}
          onChange={(event) => {
            const path = event.target.value;
            setBitwardenPath(path);
            scheduleBitwardenCliConfigSave(path, bitwardenServerRegion);
          }}
          onKeyDown={(event) => {
            if (event.key === 'Enter') event.currentTarget.blur();
          }}
          placeholder="bw"
          spellCheck={false}
          value={bitwardenPath}
        />
      </div>
      <div className="grid gap-2">
        <Label>Server region</Label>
        <Select
          disabled={bitwardenBusy}
          onValueChange={(value) => {
            const serverRegion = value as 'UnitedStates' | 'Europe' | 'Current';
            cancelScheduledBitwardenCliConfigSave();
            setBitwardenServerRegion(serverRegion);
            void handleBitwardenCliConfigSave(bitwardenPath, serverRegion);
          }}
          value={bitwardenServerRegion}
        >
          <SelectTrigger className="w-full sm:max-w-[280px]">
            <SelectValue>
              {bitwardenServerRegion === 'Current'
                ? formatBitwardenCurrentServerLabel(currentBitwardenServerRegion)
                : undefined}
            </SelectValue>
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="UnitedStates">bitwarden.com (US)</SelectItem>
            <SelectItem value="Europe">bitwarden.eu (EU)</SelectItem>
            <SelectItem value="Current">
              {formatBitwardenCurrentServerLabel(currentBitwardenServerRegion)}
            </SelectItem>
          </SelectContent>
        </Select>
      </div>
      {bitwardenCliStatus ? (
        <div className="grid gap-1 text-[11px] leading-relaxed text-muted-foreground">
          <p>
            Status:{' '}
            <span className="text-foreground">
              {formatBitwardenLoginStatus(bitwardenCliStatus.status)}
            </span>
          </p>
          <p>
            Vault:{' '}
            <span className="text-foreground">
              {formatBitwardenVaultStatus(bitwardenCliStatus.status)}
            </span>
          </p>
          {bitwardenCliStatus.userEmail ? (
            <p>
              Account: <span className="text-foreground">{bitwardenCliStatus.userEmail}</span>
            </p>
          ) : null}
          {bitwardenCliStatus.serverUrl ? (
            <p>
              Server: <span className="text-foreground">{bitwardenCliStatus.serverUrl}</span>
            </p>
          ) : null}
        </div>
      ) : (
        <p className="text-[11px] text-muted-foreground">
          No status available. Connect to Bitwarden to see your vault.
        </p>
      )}
      {bitwardenInstalledVersion ? (
        <p className="text-[11px] text-muted-foreground">
          Installed bw CLI {bitwardenInstalledVersion}
        </p>
      ) : null}
      {bitwardenLastSyncStatus ? (
        <p className="text-[11px] text-muted-foreground">
          {bitwardenLastSyncStatus}
          {bitwardenAvailableCount !== null ? ` · ${bitwardenAvailableCount} logins` : ''}
        </p>
      ) : null}
      {bitwardenInstallError ? (
        <p className="text-[11px] text-destructive">{bitwardenInstallError}</p>
      ) : null}
      {bitwardenError && !bitwardenCliDialog ? (
        <p className="text-[11px] text-destructive">{bitwardenError}</p>
      ) : null}
      <BitwardenVaultActions
        bitwardenBusy={bitwardenBusy}
        refreshBitwardenCliStatus={refreshBitwardenCliStatus}
        runBitwardenCliInstall={runBitwardenCliInstall}
        bitwardenInstallBusy={bitwardenInstallBusy}
        bitwardenCliStatus={bitwardenCliStatus}
        bitwardenEnabled={bitwardenEnabled}
        setBitwardenError={setBitwardenError}
        setBitwardenCliDialog={setBitwardenCliDialog}
        bitwardenLoggedIn={bitwardenLoggedIn}
        handleBitwardenCliSync={handleBitwardenCliSync}
        handleBitwardenCliLogout={handleBitwardenCliLogout}
      />
    </SettingsSection>
  );
}

function BackupImportDialog({
  closeBackupImport,
  backupImportOpen,
  backupImportSelection,
  backupImportResult,
  importWormholeBackup,
  backupImportBusy,
  setBackupImportPassword,
  backupImportPassword,
  backupImportCancelling,
  backupImportProgress,
  backupImportError,
}: {
  closeBackupImport: (open: boolean) => void;
  backupImportOpen: boolean;
  backupImportSelection: WormholeBackupImportSelection | null;
  backupImportResult: WormholeBackupImportResult | null;
  importWormholeBackup: () => Promise<void>;
  backupImportBusy: boolean;
  setBackupImportPassword: Dispatch<SetStateAction<string>>;
  backupImportPassword: string;
  backupImportCancelling: boolean;
  backupImportProgress: WormholeOperationProgress | null;
  backupImportError: string;
}) {
  return (
    <Dialog onOpenChange={closeBackupImport} open={backupImportOpen}>
      <DialogContent className="border-border/70 bg-card text-card-foreground sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>Import backup</DialogTitle>
          <DialogDescription>
            Merge a Wormhole backup into this workspace. Existing metadata and readable secrets are
            preserved; missing or unreadable secrets can be repaired.
          </DialogDescription>
        </DialogHeader>
        {backupImportSelection ? (
          <div className="grid gap-4">
            <BackupImportSummary backupImportSelection={backupImportSelection} />
            {backupImportResult ? (
              <BackupImportDetails backupImportResult={backupImportResult} />
            ) : (
              <form
                className="grid gap-4"
                onSubmit={(event) => {
                  event.preventDefault();
                  void importWormholeBackup();
                }}
              >
                {backupImportSelection.encrypted ? (
                  <div className="grid gap-2">
                    <Label htmlFor="backup-import-password">Backup password</Label>
                    <PasswordInput
                      autoComplete="current-password"
                      autoFocus
                      disabled={backupImportBusy}
                      id="backup-import-password"
                      onChange={(event) => setBackupImportPassword(event.target.value)}
                      value={backupImportPassword}
                    />
                    <p className="text-[10px] leading-relaxed text-muted-foreground">
                      Enter the password used when this backup was exported.
                    </p>
                  </div>
                ) : (
                  <div className="flex gap-3 rounded-lg border border-amber-500/30 bg-amber-500/5 p-3">
                    <AlertCircle className="mt-0.5 size-4 shrink-0 text-amber-400" />
                    <p className="text-[11px] leading-relaxed text-muted-foreground">
                      This backup is plaintext. Its contents will still be restored into the
                      platform-protected Wormhole stores.
                    </p>
                  </div>
                )}
                {backupImportBusy ? (
                  <BackupProgress
                    operation="import"
                    cancelling={backupImportCancelling}
                    progress={backupImportProgress}
                  />
                ) : null}
                <BackupImportActions
                  backupImportCancelling={backupImportCancelling}
                  closeBackupImport={closeBackupImport}
                  backupImportBusy={backupImportBusy}
                  backupImportSelection={backupImportSelection}
                  backupImportPassword={backupImportPassword}
                />
              </form>
            )}
            {backupImportError ? (
              <p className="text-[11px] text-destructive">{backupImportError}</p>
            ) : null}
            {backupImportResult ? (
              <DialogFooter>
                <Button onClick={() => closeBackupImport(false)} size="sm" type="button">
                  Close
                </Button>
              </DialogFooter>
            ) : null}
          </div>
        ) : null}
      </DialogContent>
    </Dialog>
  );
}

function BackupImportSummary({
  backupImportSelection,
}: {
  backupImportSelection: WormholeBackupImportSelection;
}) {
  return (
    <div className="rounded-lg border border-border/70 bg-muted/30 p-3">
      <p className="truncate text-xs font-medium">{backupImportSelection.fileName}</p>
      <p className="mt-1 text-[11px] text-muted-foreground">
        Schema v{backupImportSelection.schemaVersion}
        {backupImportSelection.exportedAt
          ? ` · Exported ${new Date(backupImportSelection.exportedAt).toLocaleString()}`
          : ''}
        {' · '}
        {backupImportSelection.encrypted ? 'Encrypted' : 'Plaintext'}
      </p>
    </div>
  );
}

function UtilityPage({
  item,
  sessions,
}: {
  item: { id: NavItem; label: string; hint: string };
  sessions: Session[];
}) {
  const details = {
    credentials: {
      kicker: 'Access',
      title: 'Credentials',
      description: 'Keep reusable login profiles close to the connections that need them.',
      cards: ['Local vault', 'Bitwarden cache', 'Inherited profiles'],
    },
    tunnels: {
      kicker: 'Routing',
      title: 'Tunnels',
      description:
        'Secure routes are shared across sessions and released when the last tab closes.',
      cards: ['WireGuard', 'OpenVPN', 'Cisco Secure Client'],
    },
    sessions: {
      kicker: 'Open sessions',
      title: 'Sessions',
      description: `${sessions.length} session${sessions.length === 1 ? '' : 's'} open in this window.`,
      cards: ['Active sessions', 'Layouts', 'Recent connections'],
    },
  }[item.id];

  return (
    <section className="h-full overflow-auto p-8 lg:px-[6vw]">
      <div className="flex max-w-2xl items-start">
        <div>
          <p className="mb-1 font-mono text-[9px] uppercase tracking-[0.14em] text-muted-foreground">
            {details.kicker}
          </p>
          <h2 className="text-xl font-semibold tracking-tight">{details.title}</h2>
          <p className="mt-2 text-xs leading-relaxed text-muted-foreground">
            {details.description}
          </p>
        </div>
      </div>
      <div className="mt-8 grid max-w-4xl gap-2 md:grid-cols-3">
        {details.cards.map((card, index) => (
          <Card
            className="relative min-h-32 justify-end border-border/70 bg-card/60 p-4 shadow-none transition-colors hover:bg-card"
            key={card}
          >
            <span className="absolute right-4 top-4 font-mono text-[9px] text-muted-foreground">
              0{index + 1}
            </span>
            <strong className="text-xs">{card}</strong>
            <span className="text-[10px] text-muted-foreground">Available in Wormhole</span>
            <MoreHorizontal className="absolute bottom-4 right-4 size-4 text-muted-foreground" />
          </Card>
        ))}
      </div>
    </section>
  );
}

export default App;
