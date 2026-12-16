import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createRequire } from 'node:module';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import tailwindcss from '@tailwindcss/vite';
import { build, transformWithOxc } from 'vite';
import { tooltipDarkColor, tooltipLightColor } from '../electron/tree-tooltip.ts';

const require = createRequire(import.meta.url);

// Node coverage excludes TSX and process entrypoints. Measure login/close handlers
// in Chromium, including native modal hit testing and focus.
test('authentication prompts and window-close controls work in Chromium', async (context) => {
  const source = readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8');
  const start = source.indexOf('function AuthPrompt');
  const end = source.indexOf('type WormholeAppProps', start);
  assert.ok(start >= 0 && end > start);
  const slice = (from: string, to: string) => {
    const first = source.indexOf(from);
    const last = source.indexOf(to, first);
    assert.ok(first >= 0 && last > first, `Missing app section: ${from}`);
    return source.slice(first, last);
  };
  // Mount each editor's production content props with the real Radix dialog.
  // Keep draft fields local so an accidental dismissal would lose the input.
  const editorDismissalHarnesses = (
    [
      ['ConnectionDismissalHarness', source.indexOf('open={newConnectionOpen}')],
      ['TunnelDismissalHarness', source.indexOf('function TunnelEditorDialog(')],
    ] as const
  )
    .map(([name, anchor]) => {
      const contentStart = source.indexOf('<DialogContent', anchor);
      const header =
        name === 'ConnectionDismissalHarness' ? '<ConnectionEditorHeader' : '<DialogHeader>';
      const contentEnd = source.indexOf(header, contentStart);
      assert.ok(anchor >= 0 && contentStart > anchor && contentEnd > contentStart);
      return `
        function ${name}({ onCloseAutoFocus }) {
          const [open, setOpen] = React.useState(true);
          const busy = false;
          return <Dialog open={open} onOpenChange={setOpen}>
            ${source.slice(contentStart, contentEnd)}
              <DialogTitle>Editor draft</DialogTitle>
              <DialogDescription>Draft persistence regression</DialogDescription>
              <input aria-label="Draft name" defaultValue="" />
            </DialogContent>
          </Dialog>;
        }
      `;
    })
    .join('\n');
  const notesLabel = source.indexOf('<Label htmlFor="connection-notes">');
  const notesStart = source.lastIndexOf("{connectionEditorMode === 'saved' ? (", notesLabel);
  const notesEnd =
    source.indexOf(
      '                    ) : null}',
      source.indexOf('value={newConnectionForm.notes}', notesLabel),
    ) + '                    ) : null}'.length;
  assert.ok(notesStart >= 0 && notesEnd > notesLabel);
  const notesEffectStart = source.indexOf(
    '  useEffect(() => {',
    source.indexOf('const editingConnectionNotesId'),
  );
  const notesEffectEnd = source.lastIndexOf(
    '  useEffect(() => {',
    source.indexOf('const requestId = ++rdpExternalClientRequirementRequest.current;'),
  );
  assert.ok(notesEffectStart >= 0 && notesEffectEnd > notesEffectStart);
  const notesHarness = `
    function ConnectionNotesHarness({ mode = 'saved', initialNotes = '', nodeId = null, open = true }) {
      const connectionEditorMode = mode;
      const authState = { mode: 'pin' };
      const nativeSavedConnection = false;
      const [newConnectionForm, setNewConnectionForm] = useState({ notes: initialNotes });
      const [connectionNotesReady, setConnectionNotesReady] = useState(!nodeId);
      const [editorError, setEditorError] = useState('');
      const editingConnectionNotesId = nodeId;
      const newConnectionOpen = open;
      ${source.slice(notesEffectStart, notesEffectEnd)}
      return <>
        ${source.slice(notesStart, notesEnd)}
        <output id="connection-notes-state">{newConnectionForm.notes}</output>
        <output id="connection-notes-error">{editorError}</output>
        <button id="notes-save" disabled={!connectionNotesReady}>Save</button>
      </>;
    }
  `;
  const closeOpen = source.indexOf('open={pendingWindowClose !== null}');
  const closeStart = source.lastIndexOf('<Dialog', closeOpen);
  const closeEnd = source.indexOf('</Dialog>', closeOpen) + '</Dialog>'.length;
  assert.ok(closeStart >= 0 && closeEnd > closeOpen);
  const authMountStart = source.indexOf('{visibleAuthPrompt && authState ? (');
  const authMountEnd = source.indexOf(') : null}', authMountStart) + ') : null}'.length;
  assert.ok(authMountStart >= 0 && authMountEnd > authMountStart);
  const workspaceStart = source.lastIndexOf(
    '<div',
    source.indexOf("aria-hidden={authGate !== 'unlocked'}"),
  );
  const workspaceEnd = source.indexOf('>', workspaceStart) + 1;
  const subscriptionStart = source.lastIndexOf(
    '  useEffect(() => {',
    source.indexOf('return window.wormhole?.onWindowCloseConfirmationRequested'),
  );
  const nativeVisibility = slice('isWebSurfaceVisible={', 'selectedSession=');
  const closeHarness = `
    function AppCloseHarness({ locked, onResult, sidebarOpen = false }) {
      const authGate = locked ? 'locked' : 'unlocked';
      const authState = { configured: true, mode: 'pin', windowsHello: { available: false, message: '' } };
      const authPrompt = null;
      const lockReason = 'Locked after inactivity.';
      const handleAuthPromptResult = onResult;
      const [authDialog, setAuthDialog] = useState(null);
      ${slice('  const [pendingWindowClose,', '  const sidebarWidth =')}
      ${source.slice(subscriptionStart, source.indexOf('  const sftpReconnectPending =', subscriptionStart))}
      ${slice('  const visibleAuthPrompt =', '  const pendingDeleteNode =')}
      const mcpApprovals = [];
      const contextMenuOverlayOpen = false;
      const sidebarOverlayOpen = sidebarOpen;
      const newConnectionOpen = false, folderDetailsOpen = false, newFolderOpen = false;
      const rdpCredentialPrompt = null, sshCredentialPrompt = null;
      const sshKeyPassphrasePrompt = null, sshKeyEditor = null, pendingSessionClose = null;
      return <>
        ${source.slice(authMountStart, authMountEnd)}
        ${source.slice(workspaceStart, workspaceEnd)}
          <button id="workspace-action">Workspace action</button>
          <NativeSurfaceProbe id="close-native-surface-probe" ${nativeVisibility} />
          ${source.slice(closeStart, closeEnd)}
        </div>
      </>;
    }
  `;
  const idleSource = readFileSync(new URL('../src/auth-idle.ts', import.meta.url), 'utf8').replace(
    /^export /gm,
    '',
  );
  const idleStart = source.lastIndexOf(
    '  useEffect(() => {',
    source.indexOf('    const timeoutSeconds = authState.idleTimeoutMinutes * 60;'),
  );
  const idleEnd = source.indexOf('\n  useEffect(', idleStart + 20);
  const idleHarness = `
    ${idleSource}
    function IdleLockHarness({ confirmation = false, onConfirmation, onRequestReady } = {}) {
      const [authGate, setAuthGate] = useState('unlocked');
      const [lockReason, setLockReason] = useState('');
      const [authDialog, setAuthDialog] = useState(null);
      const authState = React.useMemo(() => ({ configured: true, mode: 'windowsHello',
        fallback: 'pin', idleTimeoutMinutes: 1, windowsHello: { available: true, message: '' } }), []);
      const [authPrompt, setAuthPrompt] = useState(confirmation ? {
        kind: 'confirmation', reason: 'Confirm sensitive action.', autoWindowsHello: true,
      } : null);
      const authPromptResolver = useRef(onConfirmation);
      ${slice('  const settleAuthConfirmation =', '  const idleCheckInFlight =')}
      const lastActivityAt = useRef(Date.now()), lastUnlockedAt = useRef(Date.now());
      const idleCheckInFlight = useRef(false);
      ${slice('  const requestAuthentication =', '  async function resolveMcpApproval(')}
      useLayoutEffect(() => { onRequestReady?.(requestAuthentication); }, [onRequestReady, requestAuthentication]);
      ${source.slice(idleStart, idleEnd)}
      ${slice('  const visibleAuthPrompt =', '  const pendingDeleteNode =')}
      return <>
        ${source.slice(authMountStart, authMountEnd)}
        ${source.slice(workspaceStart, workspaceEnd)}
          <button id="idle-workspace-action">Workspace action</button>
        </div>
      </>;
    }
  `;
  const bitwardenControls = [
    ['input', 'function Input('],
    ['button', 'const buttonVariants ='],
    ['tooltip', 'const TooltipProviderContext ='],
  ]
    .map(([name, start]) => {
      const ui = readFileSync(new URL(`../src/components/ui/${name}.tsx`, import.meta.url), 'utf8');
      const first = ui.indexOf(start);
      const last = ui.indexOf('export {', first);
      assert.ok(first >= 0 && last > first, `Missing UI component: ${name}`);
      return ui.slice(first, last);
    })
    .join('\n');
  const bitwardenHarness = `
    const { BitwardenCliDialog, BitwardenAccessPrompt, TextTooltip, TooltipProvider, RuntimeCredentialPasswordInput } = (() => {
      ${bitwardenControls}
      ${slice('function IconButton(', 'function CredentialValueRow(')}
      ${slice('function RuntimeCredentialPasswordInput', 'type BitwardenOperationDialogState')}
      return { BitwardenCliDialog, BitwardenAccessPrompt, TextTooltip, TooltipProvider, RuntimeCredentialPasswordInput };
    })();
    ${slice('function backendErrorMessage', 'function formatLocalDateTime')}
    function BitwardenSettingsHarness({ status, initialError, reload, credentialsChanged, bitwardenServerRegion = 'Current' }) {
      const bitwardenCliStatus = { status };
      const bitwardenEnabled = true;
      const currentBitwardenServerRegion = 'US';
      const [bitwardenBusy, setBitwardenBusy] = useState(false);
      const [bitwardenError, setBitwardenError] = useState(initialError);
      const [bitwardenCliDialog, setBitwardenCliDialog] = useState(null);
      const [, setBitwardenLastSyncStatus] = useState('');
      const [, setBitwardenAvailableCount] = useState(null);
      const reloadBitwardenCliStatus = reload;
      const onWorkspaceCredentialsChanged = credentialsChanged;
      ${slice('  async function handleBitwardenCliLogin(', '  async function handleBitwardenCliSync()')}
      return <>
        <div data-bitwarden-settings>
          ${slice('{bitwardenError && !bitwardenCliDialog', '<BitwardenVaultActions')}
          ${slice("{bitwardenCliStatus?.status === 'Unauthenticated'", '{bitwardenLoggedIn ? (')}
        </div>
        ${slice('{bitwardenCliDialog ? (', '<BitwardenOperationDialog')}
      </>;
    }
  `;
  const runtimeDialogs = ['ssh', 'rdp'].map((protocol) => {
    const anchor = source.indexOf(`open={${protocol}CredentialPrompt !== null}`);
    const first = source.lastIndexOf('<Dialog', anchor);
    const last = source.indexOf('</Dialog>', anchor) + '</Dialog>'.length;
    assert.ok(first >= 0 && last > anchor);
    return source.slice(first, last);
  });
  const runtimeCredentialHarness = `
    function SearchableCombobox({ id, value, onValueChange, options }) {
      return <select id={id} value={value} onChange={event => onValueChange(event.target.value)}>
        <option value="manual">Enter manually</option>
        {options.map(option => <option key={option.value} value={option.value}>{option.label}</option>)}
      </select>;
    }
    function Checkbox({ checked, onCheckedChange }) {
      return <input type="checkbox" checked={checked} onChange={event => onCheckedChange(event.target.checked)} />;
    }
    ${slice('function findTreeNode(', 'function matchesMcpOpenConnectionApproval(')}
    function RuntimeCredentialsHarness({ protocol, kind, busy = false, onSubmit, configuredUsername, missingNode = false }) {
      const manualCredentialSelectionValue = 'manual';
      const runtimeCredentialSelectionOptions = Object.fromEntries(['ssh', 'rdp', 'smb'].map(protocol =>
        [protocol, [{ value: 'saved', label: protocol.toUpperCase() + ' account' }]]));
      const sessions = [
        { id: 'ssh-session', backendSessionId: 'ssh-backend-session', protocol },
        { id: 'rdp-session', nodeId: kind === 'saved' ? 'node' : null, protocol: 'rdp' },
      ];
      const treeRef = useRef([{ id: 'folder', username: 'folder-account', children: [
        { id: 'other-node', username: 'other-account' },
        ...(missingNode ? [] : [{ id: 'node', username: configuredUsername }]),
      ] }]);
      const sshPrompt = kind === 'saved'
        ? { kind, backendSessionId: 'ssh-backend-session', nodeId: 'node' }
        : { kind, sessionId: 'ssh-session' };
      const [sshCredentialPrompt, setSshCredentialPrompt] = useState(protocol !== 'rdp' ? sshPrompt : null);
      const [rdpCredentialPrompt, setRdpCredentialPrompt] = useState(protocol === 'rdp' ? 'rdp-session' : null);
      ${slice('  const fileCredentialProtocol =', '  const resolvedTheme =')}
      const [sshCredentialForm, setSshCredentialForm] = useState({ username: '', password: '' });
      const [rdpCredentialForm, setRdpCredentialForm] = useState({ username: '', domain: '', password: '' });
      const [sshCredentialSelection, setSshCredentialSelection] = useState('manual');
      const [rdpCredentialSelection, setRdpCredentialSelection] = useState('manual');
      const [sshCredentialSave, setSshCredentialSave] = useState(false);
      const [rdpCredentialSave, setRdpCredentialSave] = useState(false);
      const sshCredentialPromptBusy = busy, rdpCredentialPromptBusy = busy;
      const submitSshCredentials = event => { event.preventDefault(); onSubmit(sshCredentialForm, sshCredentialSave); };
      const submitRdpCredentials = event => { event.preventDefault(); onSubmit(rdpCredentialForm, rdpCredentialSave); };
      function requestSavedSshCredentials() {
        const promptTarget = 'saved';
        const request = { nodeId: 'node', sessionId: 'ssh-backend-session' };
        ${slice("if (promptTarget === 'saved' && request.nodeId) {", "} else if (promptTarget === 'quick') {")}
        }
      }
      return <TooltipProvider>
        ${runtimeDialogs.join('\n')}
        <button id="runtime-saved-ssh" onClick={requestSavedSshCredentials}>Retry saved SSH</button>
        <button id="runtime-reopen" onClick={() => {
          if (protocol !== 'rdp') setSshCredentialPrompt(sshPrompt);
          else setRdpCredentialPrompt('rdp-session');
        }}>Open credentials</button>
      </TooltipProvider>;
    }
  `;
  const bitwardenHelpers = readFileSync(
    new URL('../src/bitwarden-cli-view.ts', import.meta.url),
    'utf8',
  ).replace(/^export /gm, '');
  const select = readFileSync(new URL('../src/components/ui/select.tsx', import.meta.url), 'utf8');
  const selectSource = select.slice(select.indexOf('function Select('), select.indexOf('export {'));
  const dialog = readFileSync(new URL('../src/components/ui/dialog.tsx', import.meta.url), 'utf8');
  const dialogSource = dialog.slice(
    dialog.indexOf('const DialogOpenContext'),
    dialog.indexOf('export {'),
  );
  const dialogLifecycle = readFileSync(
    new URL('../src/dialog-lifecycle.ts', import.meta.url),
    'utf8',
  ).replace(/^export /gm, '');
  const overlay = readFileSync(
    new URL('../src/components/ui/context-menu.tsx', import.meta.url),
    'utf8',
  );
  const startupSource = readFileSync(new URL('../src/main.tsx', import.meta.url), 'utf8');
  const cardStart = startupSource.indexOf('function renderCard');
  const cardEnd = startupSource.indexOf('async function mountWorkspace', cardStart);
  const unlockStart = startupSource.indexOf('function showUnlock');
  const unlockEnd = startupSource.indexOf('async function bootstrap', unlockStart);
  assert.ok(cardStart >= 0 && cardEnd > cardStart);
  assert.ok(unlockStart >= 0 && unlockEnd > unlockStart);
  const fixture =
    readFileSync(new URL('./fixtures/auth-prompt.tsx', import.meta.url), 'utf8') +
    readFileSync(new URL('./fixtures/bitwarden-demand.tsx', import.meta.url), 'utf8');
  const bitwardenMount = slice(
    "      {authGate === 'unlocked' && bitwardenUnlockPrompt ? (",
    '      {visibleAuthPrompt',
  ).replace('<BitwardenAccessPrompt', '<BitwardenAccessPrompt initialState={initialState}');
  const bitwardenStartupHarness = `
    function BitwardenStartupHarness(props) {
      return <ContextMenuOverlayProvider><BitwardenStartupContent {...props} /></ContextMenuOverlayProvider>;
    }
    function BitwardenStartupContent({ authorized, initialState, onAuthenticated, requested = true }) {
      const authGate = authorized ? 'unlocked' : 'locked';
      const [dismissed, setDismissed] = useState(false);
      const bitwardenUnlockPrompt = requested && !dismissed ? { reason: 'Vault action' } : null;
      const dismissRuntimeBitwardenUnlock = () => setDismissed(true);
      const resumeBitwardenActions = async () => { await onAuthenticated(); setDismissed(true); };
      const mcpApprovals = [];
      const contextMenuOverlayOpen = useContextMenuOverlayOpen(), newConnectionOpen = false, folderDetailsOpen = false;
      const sidebarOverlayOpen = false;
      const newFolderOpen = false, authPrompt = null, rdpCredentialPrompt = null;
      const sshCredentialPrompt = null, sshKeyPassphrasePrompt = null, sshKeyEditor = null, pendingSessionClose = null;
      const pendingWindowClose = null;
      return <TooltipProvider>${bitwardenMount}<NativeSurfaceProbe ${nativeVisibility} /></TooltipProvider>;
    }
    function NativeSurfaceProbe({ id = 'native-surface-probe', isWebSurfaceVisible }) {
      return <output id={id} data-visible={isWebSurfaceVisible} />;
    }
  `;
  const transformed = await transformWithOxc(
    readFileSync(
      new URL('../src/native-surface-overlay-state.ts', import.meta.url),
      'utf8',
    ).replace(/^export /gm, '') +
      overlay.slice(
        overlay.indexOf('type ContextMenuOverlayContextValue'),
        overlay.indexOf('function ContextMenu({'),
      ) +
      dialogLifecycle +
      dialogSource +
      ['input', 'button', 'password-input']
        .map((name) => {
          const ui = readFileSync(
            new URL(`../src/components/ui/${name}.tsx`, import.meta.url),
            'utf8',
          );
          const first = ui.indexOf(
            name === 'button'
              ? 'const buttonVariants ='
              : name === 'input'
                ? 'function Input('
                : 'function PasswordInput(',
          );
          return ui.slice(first, ui.indexOf('export {', first));
        })
        .join('\n') +
      slice('function tunnelSettingText(', 'function TunnelSection(') +
      source.slice(start, end) +
      slice('function workspaceAuthPrompt(', 'function sessionBookmarkCollection(') +
      closeHarness +
      bitwardenHelpers +
      selectSource +
      readFileSync(new URL('../src/secret-input.ts', import.meta.url), 'utf8').replace(
        /^export /gm,
        '',
      ) +
      bitwardenHarness +
      runtimeCredentialHarness +
      notesHarness +
      editorDismissalHarnesses +
      bitwardenStartupHarness +
      readFileSync(new URL('../electron/web-session-attempt.ts', import.meta.url), 'utf8').replace(
        /^export /gm,
        '',
      ) +
      readFileSync(new URL('../src/runtime-credential-errors.ts', import.meta.url), 'utf8').replace(
        /^export /gm,
        '',
      ) +
      `
      function CredentialsSearchHarness({ isAuthorized = true }) {
        const [editorOpen, setEditorOpen] = useState(true);
        const [bitwardenQuery, setBitwardenQuery] = useState('router');
        const [bitwardenItems, setBitwardenItems] = useState([]);
        const [bitwardenAccessRequested, setBitwardenAccessRequested] = useState(false);
        const [bitwardenSearchStatus, setBitwardenSearchStatus] = useState('');
        const [bitwardenSearching, setBitwardenSearching] = useState(false);
        const [, setOperationError] = useState('');
        const [selectedItem, selectBitwardenItem] = useState(null);
        const bitwardenSearchAttempts = useRef(new WebSessionAttemptTracker());
        ${slice('  function resetBitwardenSearch()', '  function selectBitwardenItem(')}
        useEffect(() => { if (!isAuthorized) resetBitwardenSearch(); }, [isAuthorized]);
        return <TooltipProvider>
          ${slice('      {isAuthorized && editorOpen && bitwardenAccessRequested ? (', '      {!editorOnly ? (')}
          <button id="vault-search" onClick={() => void searchBitwarden()}>Search</button>
          <input id="vault-query" value={bitwardenQuery} onChange={event => setBitwardenQuery(event.target.value)} />
          <button id="vault-editor-close" onClick={() => { setEditorOpen(false); resetBitwardenSearch(); }}>Close</button>
          <output id="vault-search-status">{bitwardenSearchStatus}</output>
          <output id="vault-item-count">{bitwardenItems.length}</output>
          <output id="vault-selected">{selectedItem?.id}</output>
        </TooltipProvider>;
      }
      ` +
      idleHarness +
      startupSource.slice(cardStart, cardEnd) +
      startupSource.slice(unlockStart, unlockEnd),
    'auth-prompt.tsx',
    {
      jsx: { runtime: 'classic' },
    },
  );
  const transformedFixture = await transformWithOxc(fixture, 'auth-prompt-fixture.tsx', {
    jsx: { runtime: 'classic' },
  });
  const output = await build({
    configFile: false,
    logLevel: 'silent',
    plugins: [tailwindcss()],
    build: {
      write: false,
      rolldownOptions: { input: fileURLToPath(new URL('../src/index.css', import.meta.url)) },
    },
  });
  const css = (Array.isArray(output) ? output : [output])
    .flatMap((result) => result.output)
    .filter((asset) => asset.type === 'asset' && asset.fileName.endsWith('.css'))
    .map((asset) => (asset.type === 'asset' ? String(asset.source) : ''))
    .join('\n');
  assert.ok(css.length > 0);
  const renderer = `
    const assert = require('node:assert/strict');
    const tooltipDarkColor = ${JSON.stringify(tooltipDarkColor)};
    const tooltipLightColor = ${JSON.stringify(tooltipLightColor)};
    const React = require(${JSON.stringify(require.resolve('react'))});
    const { createRoot } = require(${JSON.stringify(require.resolve('react-dom/client'))});
    const { useRef, useCallback, useEffect, useLayoutEffect } = React;
    const retainedStateValues = [];
    const useState = initial => {
      const state = React.useState(initial);
      if (typeof state[0] === 'string') retainedStateValues.push(state[0]);
      return state;
    };
    const { Dialog: DialogPrimitive, Select: SelectPrimitive, Tooltip: TooltipPrimitive, Slot } = require(${JSON.stringify(require.resolve('radix-ui'))});
    const { cva } = require(${JSON.stringify(require.resolve('class-variance-authority'))});
    const { clsx } = require(${JSON.stringify(require.resolve('clsx'))});
    const { twMerge } = require(${JSON.stringify(require.resolve('tailwind-merge'))});
    const cn = (...inputs) => twMerge(clsx(inputs));
    const Card = 'div', CardHeader = 'div', CardTitle = 'h2', CardDescription = 'p';
    const CardContent = 'div', Label = 'label', Textarea = 'textarea';
    const KeyRound = 'span', LoaderCircle = 'span', XIcon = 'span', TriangleAlert = 'span', Power = 'span', Badge = 'span';
    const ChevronDownIcon = 'span', ChevronUpIcon = 'span', CheckIcon = 'span';
    const { Eye, EyeOff, Check, ExternalLink, Lock, Monitor, RefreshCcw, ShieldAlert, Wifi } = require(${JSON.stringify(require.resolve('lucide-react'))});
    const root = document.getElementById('root');
    const startupCss = ${JSON.stringify(readFileSync(new URL('../src/startup.css', import.meta.url), 'utf8'))};
    globalThis.IS_REACT_ACT_ENVIRONMENT = true;
    const style = document.createElement('style');
    style.textContent = ${JSON.stringify(css)};
    document.head.append(style);
    ${transformed.code}
    ${transformedFixture.code}
    //# sourceURL=wormhole-auth-prompt.js
  `;
  const directory = mkdtempSync(join(tmpdir(), 'wormhole-auth-prompt-'));
  const harnessPath = join(directory, 'auth-prompt.cjs');
  const { ELECTRON_RUN_AS_NODE: _electronRunAsNode, ...environment } = process.env;
  try {
    writeFileSync(
      harnessPath,
      `
      const { app, BrowserWindow, ipcMain } = require('electron');
      app.setPath('userData', ${JSON.stringify(directory)});
      app.setPath('sessionData', ${JSON.stringify(directory)});
      app.whenReady().then(async () => {
        const window = new BrowserWindow({ show: false, width: 1200, height: 800, webPreferences: {
          nodeIntegration: true, contextIsolation: false, backgroundThrottling: false,
        } });
        ipcMain.handle('test:escape', () => {
          window.webContents.sendInputEvent({ type: 'keyDown', keyCode: 'Escape' });
          window.webContents.sendInputEvent({ type: 'keyUp', keyCode: 'Escape' });
        });
        ipcMain.handle('test:enter', () => {
          window.webContents.sendInputEvent({ type: 'keyDown', keyCode: 'Enter' });
          window.webContents.sendInputEvent({ type: 'char', keyCode: '\\r' });
          window.webContents.sendInputEvent({ type: 'keyUp', keyCode: 'Enter' });
        });
        ipcMain.handle('test:viewport', (_event, width, height) => {
          window.setContentSize(width, height);
        });
        ipcMain.handle('test:mouse', (_event, type, x, y) => {
          window.webContents.sendInputEvent({
            type,
            x,
            y,
            button: 'left',
            clickCount: 1,
          });
        });
        try {
          await window.loadURL('data:text/html,<div id="root"></div>');
          window.webContents.focus();
          window.webContents.debugger.attach('1.3');
          await window.webContents.debugger.sendCommand('Profiler.enable');
          await window.webContents.debugger.sendCommand('Profiler.startPreciseCoverage', {
            callCount: true, detailed: true,
          });
          await window.webContents.executeJavaScript(${JSON.stringify(renderer)});
          const coverage = await window.webContents.debugger.sendCommand('Profiler.takePreciseCoverage');
          const script = coverage.result.find(item => item.url === 'wormhole-auth-prompt.js');
          if (!script) throw new Error('Missing authentication renderer coverage.');
          for (const name of ['AuthPrompt', 'IdleLockHarness', 'renderCard', 'showUnlock', 'setPasswordVisible', 'AppCloseHarness', 'DialogContent', 'useDialogOpen', 'PasswordInput', 'BitwardenCliDialog', 'BitwardenSettingsHarness', 'BitwardenAccessPrompt', 'BitwardenStartupHarness', 'CredentialsSearchHarness', 'ConnectionNotesHarness', 'ConnectionDismissalHarness', 'TunnelDismissalHarness', 'RuntimeCredentialPasswordInput', 'RuntimeCredentialsHarness', 'requestSavedSshCredentials']) {
            const parent = script.functions.find(item => item.functionName === name);
            if (!parent) throw new Error('Missing coverage for ' + name);
            const range = parent.ranges[0];
            const ranges = script.functions
              .filter(item => item.ranges[0].startOffset >= range.startOffset &&
                item.ranges[0].endOffset <= range.endOffset)
              .flatMap(item => item.ranges);
            const covered = ranges.filter(item => item.count > 0).length;
            const percent = 100 * covered / ranges.length;
            console.log(name + ': V8 block coverage ' + covered + '/' + ranges.length +
              ' (' + percent.toFixed(2) + '%)');
          }
        } finally { window.destroy(); }
        // This process is a test host, and all assertions and window teardown
        // have completed. Do not wait for Chromium's asynchronous quit hooks.
        app.exit(0);
      }).catch((error) => { console.error(error); app.exit(1); });
    `,
    );
    const electron = require('electron') as string;
    const needsDisplay = process.platform === 'linux' && !environment.DISPLAY;
    const { stdout, stderr } = await promisify(execFile)(
      needsDisplay ? 'xvfb-run' : electron,
      needsDisplay ? ['--auto-servernum', electron, '--no-sandbox', harnessPath] : [harnessPath],
      { env: { ...environment, NODE_ENV: 'test' }, timeout: 60_000, windowsHide: true },
    );
    for (const line of stdout.trim().split(/\r?\n/)) context.diagnostic(line);
    if (stderr.trim()) process.stderr.write(stderr);
  } finally {
    assert.equal(resolve(directory, '..'), resolve(tmpdir()));
    rmSync(directory, { force: true, recursive: true });
  }
});
