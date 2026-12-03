import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { readFileSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import path from 'node:path';
import test from 'node:test';

import { selectDialogVisuals } from '../src/dialog-lifecycle.ts';
import {
  readDarwinHardwareModel,
  shouldDisableHardwareAcceleration,
} from '../electron/gpu-compatibility.ts';
import {
  bringMcpApprovalWindowToFront,
  McpApprovalWindowCoordinator,
  selectMcpApprovalWindow,
  type McpApprovalBlockingWindow,
  type McpApprovalWindow,
} from '../electron/mcp-approval-window.ts';
import {
  restoreNativeAuthenticationWindow,
  runWithNativeAuthenticationWindow,
  type NativeAuthenticationWindow,
} from '../electron/native-auth-window.ts';
import { stopChildProcess } from '../electron/rdp.ts';
import { KeyedSingleFlight } from '../electron/keyed-single-flight.ts';
import { drainSshBackendSessionIds } from '../electron/ssh-backend-lifecycle.ts';
import { TunnelLeaseRegistry } from '../electron/tunnel-lease-registry.ts';
import {
  isSafeUpdateInstallerPath,
  launchDownloadedUpdate,
  updateInstallAction,
  updateInstallerExtension,
} from '../electron/update-installer.ts';
import {
  normalizeWindowCloseConfirmation,
  parseWindowCloseSettingUpdate,
  runWindowTeardown,
  WindowCloseCoordinator,
  WindowCloseReasonTracker,
} from '../electron/window-lifecycle.ts';
import { createLogLevelSaveState, drainLogLevelChanges } from '../src/log-level-settings.ts';
import { buildMcpConfig } from '../src/mcp-config.ts';
import {
  canDisconnectRemoteDesktopSession,
  canOpenRdpSystemClient,
  disconnectedRemoteDesktopState,
  isSessionActive,
  nextSelectedSessionId,
  reconnectingVncState,
  sessionRuntimeRetryKeys,
  SessionCloseGate,
  SessionResourceReleaseGate,
  shouldConfirmConnectedTabClose,
} from '../src/session-lifecycle.ts';
import {
  createDebouncedSidebarWriter,
  defaultSidebarWidth,
  maxSidebarWidth,
  minSidebarWidth,
  normalizeSidebarWidth,
} from '../src/sidebar-settings.ts';
import {
  failedSshReconnectState,
  reconnectingSshState,
  settlesSshHostKeyTrustAttempt,
} from '../src/ssh-reconnect-state.ts';
import {
  hasNewerReleaseWithoutInstaller,
  isUpdateInstallable,
  shouldShowReleaseNotes,
  shouldOfferUpdate,
  unavailableInstallerMessage,
  updateStatusMessage,
} from '../src/update-state.ts';

test('unsupported macOS on legacy Intel MacBook Air selects software rendering before ready', () => {
  for (const [hardwareModel, systemVersion] of [
    ['MacBookAir7,1', '13.0'],
    [' MacBookAir7,2\n', '17.0.1'],
    ['MacBookAir7,2', '26'],
    ['MacBookAir7,2', 'unknown'],
  ]) {
    assert.equal(
      shouldDisableHardwareAcceleration({
        platform: 'darwin',
        architecture: 'x64',
        hardwareModel,
        systemVersion,
      }),
      true,
    );
  }

  for (const context of [
    {
      platform: 'darwin',
      architecture: 'x64',
      hardwareModel: 'MacBookAir7,2',
      systemVersion: '12.7.6',
    },
    {
      platform: 'darwin',
      architecture: 'x64',
      hardwareModel: 'MacBookAir8,1',
      systemVersion: '17.0',
    },
    {
      platform: 'darwin',
      architecture: 'arm64',
      hardwareModel: 'MacBookAir7,2',
      systemVersion: '17.0',
    },
    {
      platform: 'win32',
      architecture: 'x64',
      hardwareModel: 'MacBookAir7,2',
      systemVersion: '17.0',
    },
  ] as const) {
    assert.equal(shouldDisableHardwareAcceleration(context), false);
  }

  assert.equal(
    readDarwinHardwareModel('win32', () => 'MacBookAir7,2'),
    undefined,
  );
  assert.equal(
    readDarwinHardwareModel('darwin', () => ' MacBookAir7,2\n'),
    'MacBookAir7,2',
  );
  assert.equal(
    readDarwinHardwareModel('darwin', () => {
      throw new Error('sysctl unavailable');
    }),
    undefined,
  );

  const mainSource = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8');
  const crashDiagnostics = mainSource.indexOf('initializeLocalCrashDiagnostics({');
  const overrideDecision = mainSource.indexOf('const useSoftwareRendering =');
  const modelDetection = mainSource.indexOf('hardwareModel: readDarwinHardwareModel()');
  const disableHardwareAcceleration = mainSource.indexOf('app.disableHardwareAcceleration()');
  const readiness = mainSource.indexOf('app.whenReady().then');
  for (const position of [
    crashDiagnostics,
    overrideDecision,
    modelDetection,
    disableHardwareAcceleration,
    readiness,
  ]) {
    assert.notEqual(position, -1);
  }
  assert.match(
    mainSource.slice(overrideDecision, modelDetection),
    /forceSoftwareRendering\s*\|\|\s*shouldDisableHardwareAcceleration/,
  );
  assert.ok(crashDiagnostics < overrideDecision);
  assert.ok(overrideDecision < modelDetection);
  assert.ok(modelDetection < disableHardwareAcceleration);
  assert.ok(disableHardwareAcceleration < readiness);
});

test('native authentication restores only an owner that it disabled', async () => {
  const actions: string[] = [];
  let enabled = true;
  let electronEnabled = true;
  const window: NativeAuthenticationWindow = {
    isDestroyed: () => false,
    isEnabled: () => enabled,
    setEnabled: (value) => {
      if (value === electronEnabled) return;
      electronEnabled = value;
      enabled = value;
      actions.push(`enabled:${value}`);
    },
    focus: () => actions.push('focus'),
  };

  await assert.rejects(
    runWithNativeAuthenticationWindow(window, async () => {
      enabled = false;
      throw new Error('Windows Hello was canceled.');
    }),
    /canceled/,
  );
  assert.equal(enabled, true);
  assert.deepEqual(actions, ['enabled:false', 'enabled:true', 'focus']);

  actions.length = 0;
  assert.equal(await runWithNativeAuthenticationWindow(window, async () => 'verified'), 'verified');
  assert.deepEqual(actions, ['focus']);

  actions.length = 0;
  assert.equal(
    await runWithNativeAuthenticationWindow(window, async () => {
      enabled = false;
      return 'verified';
    }),
    'verified',
  );
  assert.equal(enabled, true);
  assert.deepEqual(actions, ['enabled:false', 'enabled:true', 'focus']);

  actions.length = 0;
  enabled = false;
  assert.equal(await runWithNativeAuthenticationWindow(window, async () => 'canceled'), 'canceled');
  assert.equal(enabled, false);
  assert.deepEqual(actions, [], 'a different native dialog must keep its owner disabled');
});

test('preempted native authentication restores its owner before approvals continue', async () => {
  let enabled = true;
  const window: NativeAuthenticationWindow = {
    isDestroyed: () => false,
    isEnabled: () => enabled,
    setEnabled: (value) => {
      enabled = value;
    },
    focus: () => {},
  };
  const coordinator = new McpApprovalWindowCoordinator<McpApprovalBlockingWindow>();
  const operation = coordinator.runPreemptibleOperation((signal) =>
    runWithNativeAuthenticationWindow(
      window,
      () =>
        new Promise<never>((_resolve, reject) => {
          enabled = false;
          signal.addEventListener('abort', () => reject(new Error('canceled')), { once: true });
        }),
    ),
  );

  const presentationReady = coordinator.beginApproval('approval');
  await presentationReady;
  assert.equal(enabled, true, 'approval presentation must wait for owner window recovery');
  await assert.rejects(operation, /canceled/);
});

test('native authentication window recovery is safe during teardown', () => {
  const actions: string[] = [];
  restoreNativeAuthenticationWindow(
    {
      isDestroyed: () => true,
      isEnabled: () => {
        actions.push('enabled');
        return false;
      },
      setEnabled: () => actions.push('set-enabled'),
      focus: () => actions.push('focus'),
    },
    true,
  );
  assert.deepEqual(actions, []);

  assert.doesNotThrow(() =>
    restoreNativeAuthenticationWindow(
      {
        isDestroyed: () => false,
        isEnabled: () => false,
        setEnabled: () => {
          throw new Error('window closed');
        },
        focus: () => actions.push('focus-after-error'),
      },
      true,
    ),
  );
  assert.deepEqual(actions, ['focus-after-error']);
});

test('startup keeps optional native and renderer work off the first-frame path', () => {
  const mainSource = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8');
  const appSource = readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8');
  const imports = mainSource.slice(0, mainSource.indexOf('const __dirname'));
  const appReady = mainSource.slice(
    mainSource.indexOf('app.whenReady().then'),
    mainSource.indexOf('let quitCleanupStarted'),
  );
  const extensionLoader = mainSource.slice(
    mainSource.indexOf('private async ensureChromeExtensionApis'),
    mainSource.indexOf('private resolveBitwardenSurface'),
  );
  const mcpStatus = mainSource.slice(
    mainSource.indexOf('async mcpStatus()'),
    mainSource.indexOf('async startMcp'),
  );
  const startupReadyHandler = mainSource.slice(
    mainSource.indexOf("ipcMain.on('startup:ready'"),
    mainSource.indexOf("ipcMain.handle('startup:load'"),
  );
  const mcpUnlockSync = mainSource.slice(
    mainSource.indexOf('async syncMcpAfterUnlock'),
    mainSource.indexOf('async dispose()', mainSource.indexOf('async syncMcpAfterUnlock')),
  );
  const backgroundScheduler = mainSource.slice(
    mainSource.indexOf('function scheduleUnlockedBackgroundWork'),
    mainSource.indexOf('\nauthSession.onUnlocked('),
  );

  assert.match(imports, /import type \{ ElectronChromeExtensions \}/);
  assert.doesNotMatch(imports, /import \{ ElectronChromeExtensions \}/);
  assert.match(extensionLoader, /await import\('electron-chrome-extensions'\)/);
  assert.match(appReady, /registerIpcHandlers\(sshBackend,[\s\S]*?\);\s*createWindow\(\);/);
  assert.doesNotMatch(appReady, /\bawait\b|ensureWebSharedSessionReady|runFirstLaunchMigrations/);
  assert.match(startupReadyHandler, /scheduleUnlockedBackgroundWork\(\)/);
  assert.match(mcpStatus, /return runBackend<McpStatusResponse>\('mcp-status'\)/);
  assert.match(mcpUnlockSync, /syncMcpAfterUnlock\(authorizationEpoch: number\)/);
  const statusIndex = mcpUnlockSync.indexOf('const status = await this.mcpStatus()');
  const firstGuardIndex = mcpUnlockSync.indexOf(
    'if (!isAuthorizationEpochCurrent(authorizationEpoch))',
    statusIndex,
  );
  const startMcpIndex = mcpUnlockSync.indexOf('this.startMcp', firstGuardIndex);
  const secondGuardIndex = mcpUnlockSync.indexOf(
    'if (!isAuthorizationEpochCurrent(authorizationEpoch))',
    firstGuardIndex + 1,
  );
  const unlockMcpIndex = mcpUnlockSync.indexOf('await this.setMcpLocked(false)', secondGuardIndex);
  assert.ok(statusIndex >= 0 && statusIndex < firstGuardIndex);
  assert.ok(firstGuardIndex < startMcpIndex && startMcpIndex < secondGuardIndex);
  assert.ok(secondGuardIndex < unlockMcpIndex);
  for (const staleBranch of [
    mcpUnlockSync.slice(firstGuardIndex, startMcpIndex),
    mcpUnlockSync.slice(secondGuardIndex, unlockMcpIndex),
  ]) {
    assert.match(staleBranch, /await this\.setMcpLocked\(true\)[\s\S]*return;/);
  }
  assert.match(
    backgroundScheduler,
    /const authorizationEpoch = authSession\.authorizationEpoch;[\s\S]*syncMcpAfterUnlock\(authorizationEpoch\)/,
  );
  assert.match(appSource, /lazy\(\(\) =>[\s\S]*import\('\.\/components\/VncSurface'\)/);
  assert.match(appSource, /mremoteImportOpen \? \([\s\S]*<Suspense fallback=\{null\}>/);
});

test('cross-platform backend features are not gated by Windows-only IPC handlers', () => {
  const mainSource = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8');
  const preloadSource = readFileSync(new URL('../electron/preload.cts', import.meta.url), 'utf8');
  const handlers = mainSource.slice(
    mainSource.indexOf("ipcMain.handle('mcp:status'"),
    mainSource.indexOf("ipcMain.handle('tree-tooltip:show'"),
  );

  assert.doesNotMatch(handlers, /process\.platform|available on Windows builds/);
  for (const call of [
    'sshBackend.mcpStatus()',
    'sshBackend.startMcp(parsedPort)',
    'sshBackend.stopMcp()',
    'sshBackend.setMcpPort(parsedPort)',
    'sshBackend.getMcpToken()',
    'sshBackend.regenerateMcpToken()',
  ]) {
    assert.ok(handlers.includes(call), `missing cross-platform handler call: ${call}`);
  }
  assert.match(
    handlers,
    /runBackend<\{ updated: boolean \}>\(\s*'workspace-update-node-web-settings',\s*request,?\s*\)/,
  );
  assert.match(preloadSource, /platform: process\.platform/);
});

test('MCP approval restores and foregrounds the Wormhole window before notifying the renderer', () => {
  function createWindow(state: { destroyed?: boolean; minimized?: boolean; visible?: boolean }) {
    const calls: string[] = [];
    const window: McpApprovalWindow = {
      isDestroyed: () => state.destroyed ?? false,
      isMinimized: () => state.minimized ?? false,
      isVisible: () => state.visible ?? true,
      restore: () => calls.push('restore'),
      show: () => calls.push('show'),
      moveTop: () => calls.push('moveTop'),
      focus: () => calls.push('focus'),
    };
    return { calls, window };
  }

  const minimized = createWindow({ minimized: true, visible: false });
  bringMcpApprovalWindowToFront(minimized.window);
  assert.deepEqual(minimized.calls, ['restore', 'show', 'moveTop', 'focus']);

  const visible = createWindow({ visible: true });
  bringMcpApprovalWindowToFront(visible.window);
  assert.deepEqual(visible.calls, ['moveTop', 'focus']);

  const destroyed = createWindow({ destroyed: true, minimized: true, visible: false });
  bringMcpApprovalWindowToFront(destroyed.window);
  assert.deepEqual(destroyed.calls, []);

  const unstable = createWindow({ visible: true });
  unstable.window.moveTop = () => {
    unstable.calls.push('moveTop');
    throw new Error('unsupported z-order operation');
  };
  assert.doesNotThrow(() => bringMcpApprovalWindowToFront(unstable.window));
  assert.deepEqual(unstable.calls, ['moveTop', 'focus']);

  const invalid = createWindow({});
  invalid.window.isDestroyed = () => {
    throw new Error('window state unavailable');
  };
  assert.doesNotThrow(() => bringMcpApprovalWindowToFront(invalid.window));
  assert.deepEqual(invalid.calls, []);

  const auxiliary = createWindow({ visible: true });
  const firstMain = createWindow({ visible: true });
  const focusedMain = createWindow({ visible: true });
  const mainWindows = new Set([firstMain.window, focusedMain.window]);
  assert.equal(
    selectMcpApprovalWindow(
      [auxiliary.window, firstMain.window, focusedMain.window],
      auxiliary.window,
      (window) => mainWindows.has(window),
    ),
    firstMain.window,
  );
  assert.equal(
    selectMcpApprovalWindow(
      [auxiliary.window, firstMain.window, focusedMain.window],
      null,
      (window) => mainWindows.has(window),
    ),
    firstMain.window,
  );
  assert.equal(
    selectMcpApprovalWindow(
      [auxiliary.window, firstMain.window, focusedMain.window],
      focusedMain.window,
      (window) => mainWindows.has(window),
    ),
    focusedMain.window,
  );
  let recoveredMain: McpApprovalWindow | undefined;
  assert.doesNotThrow(() => {
    recoveredMain = selectMcpApprovalWindow(
      [invalid.window, firstMain.window],
      invalid.window,
      (window) => window === invalid.window || window === firstMain.window,
    );
  });
  assert.equal(recoveredMain, firstMain.window);

  const destroyedMain = createWindow({ destroyed: true });
  assert.equal(
    selectMcpApprovalWindow(
      [auxiliary.window, destroyedMain.window],
      destroyedMain.window,
      (window) => window === destroyedMain.window,
    ),
    undefined,
  );

  const mainSource = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8');
  const approvalHandler = mainSource.slice(
    mainSource.indexOf("if (mcpMessage?.type === 'mcp.approval')"),
    mainSource.indexOf('const event = parseSshBackendEvent'),
  );
  const approvalCancellationHandler = mainSource.slice(
    mainSource.indexOf("if (mcpMessage?.type === 'mcp.approval-cancelled')"),
    mainSource.indexOf("if (mcpMessage?.type === 'mcp.approval')"),
  );
  const foreground = approvalHandler.indexOf('bringMcpApprovalWindowToFront(approvalWindow)');
  const closeBitwardenWindows = approvalHandler.indexOf(
    'webSurfaces.closeBitwardenFloatingWindows()',
  );
  const notification = approvalHandler.indexOf("window.webContents.send('mcp:approval'");
  assert.match(approvalHandler, /selectMcpApprovalWindow\(/);
  assert.match(approvalHandler, /mcpApprovalWindowCoordinator\.beginApproval\(/);
  assert.match(approvalHandler, /presentationReady\.then\(\(\) => \{/);
  assert.match(approvalHandler, /presentApprovalWhenNativeDialogsClose\(/);
  assert.match(approvalHandler, /windowCloseCoordinators\.has\(window\)/);
  assert.ok(closeBitwardenWindows >= 0 && closeBitwardenWindows < foreground);
  assert.ok(foreground >= 0 && foreground < notification);
  assert.match(approvalCancellationHandler, /finishApproval\(mcpMessage\.requestId\)/);
  assert.match(
    approvalCancellationHandler,
    /broadcastMcpApprovalCancellation\(mcpMessage\.requestId\)/,
  );

  const approvalCancellationBroadcast = mainSource.slice(
    mainSource.indexOf('private broadcastMcpApprovalCancellation'),
    mainSource.indexOf('private failOpenWaiters'),
  );
  assert.match(approvalCancellationBroadcast, /windowCloseCoordinators\.has\(window\)/);
  assert.match(approvalCancellationBroadcast, /window\.webContents\.send\('mcp:approval', event\)/);

  const windowsHelloHandler = mainSource.slice(
    mainSource.indexOf("ipcMain.handle('auth:hello-verify'"),
    mainSource.indexOf("ipcMain.handle('auth:system-idle'"),
  );
  assert.match(
    windowsHelloHandler,
    /runPreemptibleOperation\(\(approvalSignal\) =>[\s\S]*runWithNativeAuthenticationWindow\(ownerWindow/,
  );
  assert.match(windowsHelloHandler, /'auth-hello-verify',[\s\S]*backendTimeoutMs,[\s\S]*signal/);
  assert.match(windowsHelloHandler, /if \(signal\.aborted\)/);

  const backendRunner = mainSource.slice(
    mainSource.indexOf('async function runBackend'),
    mainSource.indexOf('// ---- update checks / downloads ----'),
  );
  const abortHandler = backendRunner.slice(
    backendRunner.indexOf('const abort = () =>'),
    backendRunner.indexOf("signal?.addEventListener('abort'"),
  );
  const closeHandler = backendRunner.slice(
    backendRunner.indexOf("child.on('close'"),
    backendRunner.indexOf('if (requestPayload === undefined)'),
  );
  assert.match(abortHandler, /abortRequested = true;[\s\S]*child\.kill\(\)/);
  assert.doesNotMatch(abortHandler, /finishReject/);
  assert.match(closeHandler, /if \(abortRequested\) \{[\s\S]*finishReject\(cancellationError\)/);

  const nativeDialogHelpersStart = mainSource.indexOf('function runCoordinatedFileDialog');
  const nativeDialogHelpersEnd = mainSource.indexOf('function enqueueTunnelBrowserAuth');
  const nativeDialogHelpers = mainSource.slice(nativeDialogHelpersStart, nativeDialogHelpersEnd);
  const mainWithoutNativeDialogHelpers =
    mainSource.slice(0, nativeDialogHelpersStart) + mainSource.slice(nativeDialogHelpersEnd);
  assert.equal(nativeDialogHelpers.match(/runNativeDialog\(/g)?.length, 2);
  assert.equal(
    nativeDialogHelpers.match(/mcpApprovalWindowCoordinator\.hasPendingApprovals/g)?.length,
    1,
  );
  const webSurfaceManager = mainSource.slice(
    mainSource.indexOf('class WebSurfaceManager'),
    mainSource.indexOf('const webSurfaces = new WebSurfaceManager()'),
  );
  const unloadStart = webSurfaceManager.indexOf("contents.on('will-prevent-unload'");
  const unloadEnd = webSurfaceManager.indexOf("contents.on('did-navigate'", unloadStart);
  const browserUnloadHandler = webSurfaceManager.slice(unloadStart, unloadEnd);

  // Chromium's blocking page-unload decision is separate from an MCP approval.
  // Keep exactly that guarded synchronous call as the exception to dialog coordination.
  const nativeDialog = /dialog\.show(?:OpenDialog|SaveDialog|MessageBox)\w*/;
  assert.deepEqual(browserUnloadHandler.match(new RegExp(nativeDialog.source, 'g')), [
    'dialog.showMessageBoxSync',
  ]);
  assert.match(
    browserUnloadHandler,
    /if \(isCurrent\(\) && !mcpApprovalWindowCoordinator\.hasPendingApprovals\) \{[\s\S]*dialog\.showMessageBoxSync/,
  );
  assert.doesNotMatch(
    mainWithoutNativeDialogHelpers.replace(browserUnloadHandler, ''),
    nativeDialog,
  );
  assert.doesNotMatch(approvalHandler, /showCoordinated(?:OpenDialog|SaveDialog|MessageBox)/);

  const closeBitwardenWindowsFlow = webSurfaceManager.slice(
    webSurfaceManager.indexOf('closeBitwardenFloatingWindows(): void'),
    webSurfaceManager.indexOf('closeForWindow(owner: BrowserWindow)'),
  );
  const openExtensionWindowFlow = webSurfaceManager.slice(
    webSurfaceManager.indexOf('private async openExtensionWindow'),
    webSurfaceManager.indexOf('private async loadBitwardenExtension'),
  );
  const openBitwardenPopupFlow = webSurfaceManager.slice(
    webSurfaceManager.indexOf('private async openBitwardenPopupCore'),
    webSurfaceManager.indexOf('async closeBitwardenPopup'),
  );
  const closeBitwardenPopupFlow = webSurfaceManager.slice(
    webSurfaceManager.indexOf('async closeBitwardenPopup'),
    webSurfaceManager.indexOf('private serializeBitwardenStorage'),
  );
  const bitwardenStorageCoreFlow = webSurfaceManager.slice(
    webSurfaceManager.indexOf('private async synchronizeBitwardenStorageCore'),
    webSurfaceManager.indexOf('private async synchronizeBitwardenStorageInBridge'),
  );
  const bitwardenStorageBridgeFlow = webSurfaceManager.slice(
    webSurfaceManager.indexOf('private async synchronizeBitwardenStorageInBridge'),
    webSurfaceManager.indexOf('private synchronizeBitwardenStorageInContents'),
  );
  assert.match(closeBitwardenWindowsFlow, /closeBitwardenPopup\(sessionId\)/);
  assert.match(closeBitwardenWindowsFlow, /bitwardenAuxiliaryWindows\.values\(\)/);
  assert.match(closeBitwardenWindowsFlow, /auxiliary\.window\.destroy\(\)/);
  assert.equal(
    openExtensionWindowFlow.match(/mcpApprovalWindowCoordinator\.hasPendingApprovals/g)?.length,
    2,
  );
  const auxiliaryLoad = openExtensionWindowFlow.indexOf('await withBitwardenBrowserTimeout');
  const approvalGuardAfterLoad = openExtensionWindowFlow.lastIndexOf(
    'mcpApprovalWindowCoordinator.hasPendingApprovals',
  );
  const auxiliaryShow = openExtensionWindowFlow.indexOf('extensionWindow.show');
  assert.ok(auxiliaryLoad < approvalGuardAfterLoad && approvalGuardAfterLoad < auxiliaryShow);
  const popupLoad = openBitwardenPopupFlow.indexOf('await withBitwardenBrowserTimeout');
  const popupApprovalGuard = openBitwardenPopupFlow.indexOf(
    'mcpApprovalWindowCoordinator.hasPendingApprovals',
    popupLoad,
  );
  const popupShow = openBitwardenPopupFlow.indexOf('popup.setVisible(true)');
  assert.ok(popupLoad < popupApprovalGuard && popupApprovalGuard < popupShow);
  const popupRestore = openBitwardenPopupFlow.indexOf(
    'await this.synchronizeBitwardenStorageInBridge',
  );
  assert.ok(popupRestore >= 0 && popupRestore < popupLoad);
  assert.match(openBitwardenPopupFlow, /popup\.webContents\.once\('destroyed'/);
  assert.match(
    openBitwardenPopupFlow,
    /if \(this\.bitwardenPopups\.get\(sessionId\) !== popup\) return;/,
  );
  assert.match(openBitwardenPopupFlow, /this\.closeBitwardenPopup\(sessionId\)/);
  assert.match(closeBitwardenPopupFlow, /await flushAndCloseBitwardenPopupContents/);
  assert.match(closeBitwardenPopupFlow, /synchronizeBitwardenStorageInContents/);
  assert.ok(
    closeBitwardenPopupFlow.indexOf('await flushAndCloseBitwardenPopupContents') <
      closeBitwardenPopupFlow.indexOf('await this.synchronizeBitwardenStorageInBridge'),
  );
  assert.match(bitwardenStorageCoreFlow, /if \(contents\.isDestroyed\(\)\) return false;/);
  assert.match(bitwardenStorageCoreFlow, /return true;/);
  assert.match(
    bitwardenStorageBridgeFlow,
    /if \(await this\.synchronizeBitwardenStorageCore\(partition, backgroundContents\)\) return;/,
  );
  assert.match(
    bitwardenStorageBridgeFlow,
    /await waitForBitwardenBackgroundStorage\(backgroundContents\)/,
  );
  const bridgeTry = bitwardenStorageBridgeFlow.indexOf(
    'try {',
    bitwardenStorageBridgeFlow.indexOf('const bridge = new WebContentsView'),
  );
  const bridgeAttach = bitwardenStorageBridgeFlow.indexOf('owner.contentView.addChildView(bridge)');
  const bridgeFinally = bitwardenStorageBridgeFlow.indexOf('} finally {', bridgeAttach);
  const bridgeClose = bitwardenStorageBridgeFlow.indexOf(
    'closeBitwardenPopupContents(bridge)',
    bridgeFinally,
  );
  assert.ok(
    bridgeTry >= 0 &&
      bridgeTry < bridgeAttach &&
      bridgeAttach < bridgeFinally &&
      bridgeFinally < bridgeClose,
  );

  const tunnelAuth = mainSource.slice(
    mainSource.indexOf('async function runTunnelBrowserAuth'),
    mainSource.indexOf('class NativeBackendProcess'),
  );
  const approvalResponse = mainSource.slice(
    mainSource.indexOf("ipcMain.handle('mcp:approval'"),
    mainSource.indexOf("ipcMain.handle('workspace:update-node-web-settings'"),
  );
  const lockPreparation = mainSource.slice(
    mainSource.indexOf('prepareForLock(): void'),
    mainSource.indexOf('async close(sessionId:', mainSource.indexOf('prepareForLock(): void')),
  );
  const backendDisposal = mainSource.slice(
    mainSource.indexOf('async dispose(): Promise<void>'),
    mainSource.indexOf(
      'private ensureStarted()',
      mainSource.indexOf('async dispose(): Promise<void>'),
    ),
  );
  const backendExit = mainSource.slice(
    mainSource.indexOf("child.on('exit'"),
    mainSource.indexOf('private write(command:', mainSource.indexOf("child.on('exit'")),
  );
  assert.doesNotMatch(tunnelAuth, /\bmodal\s*:/);
  assert.match(tunnelAuth, /presentTunnelAuthWindow\(authWindow\)/);
  assert.match(tunnelAuth, /forgetTunnelAuthWindow\(authWindow\)/);
  assert.match(approvalResponse, /finishApproval\(approval\.requestId\)/);
  assert.match(lockPreparation, /mcpApprovalWindowCoordinator\.reset\(\)/);
  assert.match(backendDisposal, /mcpApprovalWindowCoordinator\.reset\(\)/);
  assert.match(backendExit, /for \(const requestId of mcpApprovalWindowCoordinator\.reset\(\)\)/);
  assert.match(backendExit, /this\.broadcastMcpApprovalCancellation\(requestId\)/);

  const bitwardenPopupOpen = mainSource.slice(
    mainSource.indexOf("ipcMain.handle('web:bitwarden-popup-open'"),
    mainSource.indexOf("ipcMain.handle('web:bitwarden-popup-close'"),
  );
  assert.match(
    bitwardenPopupOpen,
    /runAuthorizedOperation\(async \(\) => \{\s*if \(mcpApprovalWindowCoordinator\.hasPendingApprovals\)/,
  );
});

test('MCP connection opens use a validated one-time approval before the normal renderer flow', () => {
  const mainSource = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8');
  const parser = mainSource.slice(
    mainSource.indexOf('function parseMcpBackendMessage'),
    mainSource.indexOf('type TunnelBrowserEvent'),
  );
  assert.match(parser, /value\.approval_kind === 'open_connection'/);
  assert.match(parser, /value\.connection_id === value\.session_id/);
  assert.match(parser, /isMcpConnectionProtocol\(value\.protocol\)/);
  assert.match(parser, /value\.tool === 'open_connection'/);

  const appSource = readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8');
  const matcher = appSource.slice(
    appSource.indexOf('function matchesMcpOpenConnectionApproval'),
    appSource.indexOf('function containsTreeNode'),
  );
  for (const field of [
    'node.persisted === true',
    'node.protocol === approval.protocol',
    'node.name === approval.title',
  ]) {
    assert.ok(matcher.includes(field), `MCP connection approval does not validate ${field}`);
  }
  assert.doesNotMatch(
    matcher,
    /node\.(?:host|port|httpPath)/,
    'the renderer must not compare raw fields with the effective target resolved by Go',
  );

  const resolver = appSource.slice(
    appSource.indexOf('async function resolveMcpApproval'),
    appSource.indexOf('async function resolveTunnelPrompt'),
  );
  const response = resolver.indexOf('await window.wormhole.respondMcpApproval');
  const open = resolver.indexOf('openConnection(connection)');
  assert.match(resolver, /approved && approvalMatches/);
  assert.ok(
    response >= 0 && response < open,
    'the approved MCP request must be recorded before opening',
  );
  const nativeResponder = mainSource.slice(
    mainSource.indexOf('async respondMcpApproval'),
    mainSource.indexOf('async setMcpLocked'),
  );
  assert.ok(
    nativeResponder.indexOf('await this.sendMcpControl') <
      nativeResponder.indexOf('this.broadcastMcpApprovalCancellation(approvalId)'),
    'other windows must dismiss the approval only after the backend accepts the decision',
  );
  assert.doesNotMatch(nativeResponder, /finally/);
  const approvalDialog = readFileSync(
    new URL('../src/components/McpApprovalDialog.tsx', import.meta.url),
    'utf8',
  );
  assert.match(approvalDialog, /This approval applies only to this open request\./);
});

test('MCP approval temporarily preempts tunnel browser authentication windows', () => {
  function createWindow() {
    const calls: string[] = [];
    let destroyed = false;
    const window: McpApprovalBlockingWindow = {
      isDestroyed: () => destroyed,
      isMinimized: () => false,
      isVisible: () => true,
      restore: () => calls.push('restore'),
      show: () => calls.push('show'),
      hide: () => calls.push('hide'),
      moveTop: () => calls.push('moveTop'),
      focus: () => calls.push('focus'),
      destroy: () => {
        calls.push('destroy');
        destroyed = true;
      },
    };
    return { calls, window };
  }

  const coordinator = new McpApprovalWindowCoordinator<McpApprovalBlockingWindow>();
  const activeAuth = createWindow();
  const queuedAuth = createWindow();

  coordinator.presentTunnelAuthWindow(activeAuth.window);
  assert.deepEqual(activeAuth.calls, ['show']);

  coordinator.beginApproval('approval-1');
  coordinator.beginApproval('approval-2');
  assert.equal(coordinator.hasPendingApprovals, true);
  assert.deepEqual(activeAuth.calls, ['show', 'hide', 'hide']);

  coordinator.presentTunnelAuthWindow(queuedAuth.window);
  assert.deepEqual(queuedAuth.calls, []);

  coordinator.finishApproval('approval-1');
  assert.deepEqual(activeAuth.calls, ['show', 'hide', 'hide']);
  assert.deepEqual(queuedAuth.calls, []);

  coordinator.finishApproval('approval-2');
  assert.equal(coordinator.hasPendingApprovals, false);
  assert.deepEqual(activeAuth.calls, ['show', 'hide', 'hide', 'show', 'focus']);
  assert.deepEqual(queuedAuth.calls, ['show', 'focus']);

  coordinator.forgetTunnelAuthWindow(queuedAuth.window);
  coordinator.beginApproval('approval-3');
  assert.deepEqual(queuedAuth.calls, ['show', 'focus']);

  assert.deepEqual(coordinator.reset(), ['approval-3']);
  assert.equal(coordinator.hasPendingApprovals, false);
  assert.deepEqual(activeAuth.calls, ['show', 'hide', 'hide', 'show', 'focus', 'hide', 'destroy']);

  const futureAuth = createWindow();
  coordinator.presentTunnelAuthWindow(futureAuth.window);
  assert.deepEqual(futureAuth.calls, ['show']);
});

test('MCP approval waits for native dialogs and drops cancelled deferred presentations', async () => {
  const coordinator = new McpApprovalWindowCoordinator<McpApprovalBlockingWindow>();
  let closeFirstDialog!: () => void;
  const firstDialog = coordinator.runNativeDialog(
    () =>
      new Promise<void>((resolve) => {
        closeFirstDialog = resolve;
      }),
  );
  let cancelledPresentationCount = 0;
  coordinator.beginApproval('cancelled');
  coordinator.presentApprovalWhenNativeDialogsClose('cancelled', () => {
    cancelledPresentationCount++;
  });
  coordinator.finishApproval('cancelled');
  closeFirstDialog();
  await firstDialog;
  assert.equal(cancelledPresentationCount, 0);

  let closeSecondDialog!: () => void;
  const secondDialog = coordinator.runNativeDialog(
    () =>
      new Promise<void>((resolve) => {
        closeSecondDialog = resolve;
      }),
  );
  let presentationCount = 0;
  coordinator.beginApproval('pending');
  coordinator.presentApprovalWhenNativeDialogsClose('pending', () => {
    presentationCount++;
  });
  assert.equal(presentationCount, 0);
  closeSecondDialog();
  await secondDialog;
  assert.equal(presentationCount, 1);
  coordinator.finishApproval('pending');

  coordinator.beginApproval('immediate');
  coordinator.presentApprovalWhenNativeDialogsClose('immediate', () => {
    presentationCount++;
  });
  coordinator.presentApprovalWhenNativeDialogsClose('unknown', () => {
    presentationCount++;
  });
  assert.equal(presentationCount, 2);
  coordinator.finishApproval('immediate');
});

test('MCP approval cancels preemptible native authentication before presentation', async () => {
  const coordinator = new McpApprovalWindowCoordinator<McpApprovalBlockingWindow>();
  let verificationSignal!: AbortSignal;
  let finishVerification!: (value: string) => void;
  const verification = coordinator.runPreemptibleOperation(
    (signal) =>
      new Promise<string>((resolve) => {
        verificationSignal = signal;
        finishVerification = resolve;
      }),
  );

  let presentationReady = false;
  const ready = coordinator.beginApproval('windows-hello').then(() => {
    presentationReady = true;
  });
  assert.equal(verificationSignal.aborted, true);
  await Promise.resolve();
  assert.equal(presentationReady, false);

  finishVerification('cancelled');
  assert.equal(await verification, 'cancelled');
  await ready;
  assert.equal(presentationReady, true);

  let lateOperationWasAborted = false;
  await coordinator.runPreemptibleOperation(async (signal) => {
    lateOperationWasAborted = signal.aborted;
  });
  assert.equal(lateOperationWasAborted, true);
  coordinator.finishApproval('windows-hello');
});

test('MCP approval stays above renderer dialogs and hides native session surfaces', () => {
  const appSource = readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8');
  const dialogSource = readFileSync(
    new URL('../src/components/ui/dialog.tsx', import.meta.url),
    'utf8',
  );
  const approvalDialog = readFileSync(
    new URL('../src/components/McpApprovalDialog.tsx', import.meta.url),
    'utf8',
  );
  const nativeSurfaceVisibility = appSource.slice(
    appSource.indexOf('isWebSurfaceVisible={'),
    appSource.indexOf('selectedSession={selectedSession}'),
  );

  assert.match(dialogSource, /overlayClassName\?: string/);
  assert.match(dialogSource, /<DialogOverlay className=\{overlayClassName\} \/>/);
  assert.match(approvalDialog, /className="z-\[60\]/);
  assert.match(approvalDialog, /overlayClassName="z-\[60\]"/);
  assert.match(appSource, /<McpApprovalDialog\s+approval=\{mcpApprovals\[0\]\}/);
  assert.match(nativeSurfaceVisibility, /mcpApprovals\.length === 0/);
});

test('MCP client configuration uses the host platform command contract', () => {
  const windows = JSON.parse(
    buildMcpConfig('claude-desktop', 'http://127.0.0.1:8765/mcp', 'token', 'win32'),
  );
  const linux = JSON.parse(
    buildMcpConfig('claude-desktop', 'http://127.0.0.1:8765/mcp', 'token', 'linux'),
  );

  assert.equal(windows.mcpServers.wormhole.command, 'cmd');
  assert.deepEqual(windows.mcpServers.wormhole.args.slice(0, 3), [
    '/c',
    'npx',
    'mcp-remote@latest',
  ]);
  assert.equal(linux.mcpServers.wormhole.command, 'npx');
  assert.equal(linux.mcpServers.wormhole.args[0], 'mcp-remote@latest');
  assert.equal(linux.mcpServers.wormhole.env.WORMHOLE_MCP_TOKEN, 'Bearer token');
});

test('update installers use verified platform-specific cache and launch contracts', () => {
  const cacheRoot = path.join(process.cwd(), 'cache', 'updates');
  for (const [platform, fileName, action] of [
    ['win32', 'Wormhole-2.0.1-win-x64-setup.exe', 'execute'],
    ['darwin', 'Wormhole-2.0.1-mac-universal-setup.dmg', 'open'],
    ['linux', 'Wormhole-2.0.1-linux-x86_64.AppImage', 'reveal'],
  ] as const) {
    assert.equal(
      isSafeUpdateInstallerPath(path.join(cacheRoot, fileName), cacheRoot, platform),
      true,
    );
    assert.equal(updateInstallAction(platform), action);
  }
  assert.equal(updateInstallerExtension('freebsd'), undefined);
  assert.equal(updateInstallAction('freebsd'), undefined);
  assert.equal(
    isSafeUpdateInstallerPath(
      path.join(cacheRoot, 'nested', 'Wormhole-2.0.1-win-x64-setup.exe'),
      cacheRoot,
      'win32',
    ),
    false,
  );
  assert.equal(
    isSafeUpdateInstallerPath(
      path.join(cacheRoot, 'Wormhole-2.0.1-win-x64-setup.dmg'),
      cacheRoot,
      'win32',
    ),
    false,
  );

  const mainSource = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8');
  const downloadHandler = mainSource.slice(
    mainSource.indexOf("ipcMain.handle('update:download'"),
    mainSource.indexOf("ipcMain.handle('update:install'"),
  );
  assert.match(downloadHandler, /expected\?\.isUpdateAvailable/);
  assert.match(downloadHandler, /installerSha256\.toLowerCase\(\)/);
  assert.match(downloadHandler, /installerUrl !== expected\.installerUrl/);

  const installerHandler = mainSource.slice(
    mainSource.indexOf('async function handleDownloadedUpdate'),
    mainSource.indexOf('function scheduleStartupUpdateCheck'),
  );
  assert.match(installerHandler, /await new Promise<void>/);
  assert.match(installerHandler, /child\.once\('error', reject\)/);
  assert.match(installerHandler, /child\.once\('spawn'/);
  assert.match(installerHandler, /launchDownloadedUpdate\(installerPath, process\.platform/);
  assert.match(installerHandler, /openPath: \(installerPath\) => shell\.openPath\(installerPath\)/);
  assert.match(installerHandler, /await requestUpdateQuit\(launch\)/);
  assert.match(installerHandler, /skipQuitConfirmation = true;\s*try\s*\{\s*app\.quit\(\)/);
});

test('Windows and macOS installer handoffs await native launch completion', async () => {
  for (const platform of ['win32', 'darwin']) {
    const launch = Promise.withResolvers<string>();
    const events: string[] = [];
    const installing = launchDownloadedUpdate('verified-installer', platform, {
      execute: async (installerPath) => {
        events.push(`execute:${installerPath}`);
        await launch.promise;
      },
      openPath: (installerPath) => {
        events.push(`open:${installerPath}`);
        return launch.promise;
      },
      showItemInFolder: () => assert.fail('An installer should open, not be revealed.'),
    });
    const opening = `${platform === 'win32' ? 'execute' : 'open'}:verified-installer`;
    assert.deepEqual(events, [opening]);
    launch.resolve('');
    assert.equal(await installing, undefined);
    assert.deepEqual(events, [opening]);
  }
});

test('failed installer launches reject and allow another attempt', async () => {
  for (const platform of ['win32', 'darwin']) {
    let failure = true;
    const runtime = {
      execute: async () => {
        if (failure) throw new Error('launch failed');
      },
      openPath: async () => (failure ? 'launch failed' : ''),
      showItemInFolder: () => assert.fail('Unexpected reveal'),
    };
    await assert.rejects(launchDownloadedUpdate('installer', platform, runtime), /launch failed/);
    failure = false;
    assert.equal(await launchDownloadedUpdate('installer', platform, runtime), undefined);
  }
  await assert.rejects(
    launchDownloadedUpdate('installer', 'darwin', {
      execute: async () => assert.fail('Unexpected execute'),
      openPath: async () => {
        throw new Error('open rejected');
      },
      showItemInFolder: () => assert.fail('Unexpected reveal'),
    }),
    /open rejected/,
  );
});

test('AppImage handoff reveals the download and rejects unsupported platforms', async () => {
  const revealed: string[] = [];
  const runtime = {
    execute: async () => assert.fail('Unexpected execute'),
    openPath: async () => {
      assert.fail('Unexpected open');
      return '';
    },
    showItemInFolder: (installerPath: string) => {
      revealed.push(installerPath);
    },
  };
  assert.equal(await launchDownloadedUpdate('verified.AppImage', 'linux', runtime), undefined);
  assert.deepEqual(revealed, ['verified.AppImage']);
  await assert.rejects(
    launchDownloadedUpdate('installer', 'freebsd', runtime),
    /Updates are not supported on this platform/,
  );
  assert.deepEqual(revealed, ['verified.AppImage']);
});

// Exercise the actual main-process handoff and before-quit listener together. The Electron
// entrypoint is excluded from loaded-module coverage; these stubs preserve its event ordering.
function updateQuitHarness(platform = 'darwin') {
  const source = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8');
  const section = (start: string, end: string) => {
    const from = source.indexOf(start);
    const to = source.indexOf(end, from);
    assert.ok(from >= 0 && to > from, `Missing main-process section: ${start}`);
    return source.slice(from, to);
  };
  const events: string[] = [];
  const controls = {
    prepareResult: true,
    prepareFailure: false,
    finishFailure: false,
    shutdownFailure: false,
    spawnFailure: false,
    openError: '',
    notificationFailure: false,
    activeCount: 0,
    confirmResult: true,
    quitFailure: false,
    prepare: async () => {},
    finish: async () => {},
    open: async () => {},
    flush: async () => {},
  };
  const app = new EventEmitter() as EventEmitter & { quit(): void; exit(code: number): void };
  app.exit = (code) => {
    assert.equal(code, 0);
    events.push('prepared-exit', 'exited');
  };
  app.quit = () => {
    if (controls.quitFailure) throw new Error('quit failed');
    let prevented = false;
    events.push('quit-request');
    app.emit('before-quit', {
      preventDefault: () => {
        prevented = true;
      },
    });
    if (!prevented) events.push('exited');
  };
  const harness = new Function(
    stripTypeScriptTypes(`function makeHarness(dependencies) {
    const { app, events, controls, launchDownloadedUpdate, updateInstallAction, KeyedSingleFlight, process } = dependencies;
    let isQuitting = false;
    let skipQuitConfirmation = false;
    let pendingUpdateQuit;
    const updateInstallTasks = new KeyedSingleFlight();
    let startupUpdateTimer, startupBackgroundTimer, updateDownloadChild, bitwardenBackgroundTimer;
    const owner = { hide: () => events.push('hide') };
    const Notification = class {
      static isSupported() { return true; }
      show() {
        if (controls.notificationFailure) throw new Error('Notifications unavailable');
        events.push('notified');
      }
    };
    const BrowserWindow = {
      getAllWindows: () => controls.activeCount ? [owner] : [],
      getFocusedWindow: () => owner,
    };
    const treeTooltips = { closeForWindow() {} };
    const workspaceTreeMenus = new WeakMap();
    const reportWarning = () => events.push('warning');
    const confirmOnWindowClose = true;
    const windowCloseCoordinators = new WeakMap([[owner, {
      get connectedSessionCount() { return controls.activeCount; },
    }]]);
    const requestRendererCloseConfirmation = async () => {
      events.push('confirm');
      return controls.confirmResult;
    };
    const sshBackend = {
      prepareEditClose: async () => {
        events.push('prepare');
        await controls.prepare();
        if (controls.prepareFailure) throw new Error('prepare failed');
        return controls.prepareResult;
      },
      finishEditClose: async () => {
        events.push('finish');
        await controls.finish();
        if (controls.finishFailure) throw new Error('finish failed');
      },
    };
    const shell = {
      openPath: async () => { events.push('open'); await controls.open(); return controls.openError; },
      showItemInFolder: () => { events.push('reveal'); },
    };
    const spawn = () => {
      events.push('spawn');
      const child = new dependencies.EventEmitter();
      child.unref = () => {};
      queueMicrotask(() => controls.spawnFailure
        ? child.emit('error', new Error('Installer unavailable'))
        : child.emit('spawn'));
      return child;
    };
    const webSurfaces = { flushAndCloseAll: async () => { events.push('flush'); await controls.flush(); } };
    const withBitwardenBrowserTimeout = promise => promise;
    const requestRendererTeardown = async () => {};
    const shutdownNativeResources = async () => {
      events.push('shutdown');
      if (controls.shutdownFailure) throw new Error('shutdown failed');
    };
    const console = { warn() { events.push('warning'); } };
    ${section('async function handleDownloadedUpdate', 'function scheduleStartupUpdateCheck')}
    ${section('let quitCleanupStarted = false;', "app.on('window-all-closed'")}
    return { install: handleDownloadedUpdate, state: () => ({ isQuitting, skipQuitConfirmation, quitCleanupStarted }) };
  }`) + ';return makeHarness;',
  )()({
    app,
    events,
    controls,
    launchDownloadedUpdate,
    updateInstallAction,
    KeyedSingleFlight,
    process: { platform },
    EventEmitter,
  });
  return { ...harness, controls, events, app };
}

test('cancelled update quit rejects the handoff, restores confirmation, and permits retry', async () => {
  const harness = updateQuitHarness();
  harness.controls.prepareResult = false;
  await assert.rejects(harness.install('installer.dmg'), /cancel/i);
  assert.equal(harness.events.includes('exited'), false);
  assert.deepEqual(harness.state(), {
    isQuitting: false,
    skipQuitConfirmation: false,
    quitCleanupStarted: false,
  });
  harness.controls.prepareResult = true;
  harness.controls.activeCount = 1;
  harness.controls.confirmResult = false;
  harness.app.quit();
  await new Promise(setImmediate);
  assert.equal(harness.events.filter((event) => event === 'confirm').length, 1);
  assert.equal(harness.events.includes('exited'), false, 'ordinary quit must honor confirmation');
  assert.deepEqual(await harness.install('installer.dmg'), { appWillQuit: true });
  assert.equal(
    harness.events.filter((event) => event === 'confirm').length,
    1,
    'update quit skips only the session confirmation',
  );
  assert.equal(harness.events.filter((event) => event === 'exited').length, 1);
});

test('update quit preparation failures preserve a usable app and permit retry', async () => {
  for (const failure of ['prepareFailure', 'finishFailure', 'quitFailure'] as const) {
    const harness = updateQuitHarness();
    harness.controls[failure] = true;
    await assert.rejects(harness.install('installer.dmg'), /close|quit/i);
    assert.equal(harness.events.includes('exited'), false);
    assert.deepEqual(harness.state(), {
      isQuitting: false,
      skipQuitConfirmation: false,
      quitCleanupStarted: false,
    });
    harness.controls[failure] = false;
    assert.deepEqual(await harness.install('installer.dmg'), { appWillQuit: true });
    assert.equal(harness.events.filter((event) => event === 'exited').length, 1);
  }
});

test('cancelled or failed edit preparation never hands off an installer', async () => {
  for (const platform of ['darwin', 'win32']) {
    for (const failure of ['cancel', 'prepareFailure', 'finishFailure'] as const) {
      const harness = updateQuitHarness(platform);
      if (failure === 'cancel') harness.controls.prepareResult = false;
      else harness.controls[failure] = true;
      await assert.rejects(harness.install('installer'), /cancel|close/i);
      assert.equal(harness.events.includes('open'), false);
      assert.equal(harness.events.includes('spawn'), false);
      assert.equal(harness.events.includes('exited'), false);
    }
  }
});

test('installer handoff waits for both edit-close preparation and finalization', async () => {
  for (const platform of ['darwin', 'win32']) {
    const harness = updateQuitHarness(platform);
    const prepared = Promise.withResolvers<void>();
    const finalized = Promise.withResolvers<void>();
    harness.controls.prepare = () => prepared.promise;
    harness.controls.finish = () => finalized.promise;
    const installing = harness.install('installer');
    await new Promise(setImmediate);
    assert.deepEqual(harness.events, ['quit-request', 'prepare']);
    prepared.resolve();
    await new Promise(setImmediate);
    assert.deepEqual(harness.events, ['quit-request', 'prepare', 'finish']);
    finalized.resolve();
    assert.deepEqual(await installing, { appWillQuit: true });
    assert.deepEqual(harness.events.slice(0, 4), [
      'quit-request',
      'prepare',
      'finish',
      platform === 'darwin' ? 'open' : 'spawn',
    ]);
  }
});

test('native cleanup failures complete update quit after preserving file edits', async () => {
  for (const platform of ['darwin', 'win32']) {
    const harness = updateQuitHarness(platform);
    harness.controls.shutdownFailure = true;
    assert.deepEqual(await harness.install('installer'), { appWillQuit: true });
    assert.deepEqual(harness.events, [
      'quit-request',
      'prepare',
      'finish',
      platform === 'darwin' ? 'open' : 'spawn',
      'flush',
      'shutdown',
      'warning',
      ...(platform === 'darwin' ? ['notified'] : []),
      platform === 'darwin' ? 'prepared-exit' : 'quit-request',
      'exited',
    ]);
    assert.equal(harness.state().isQuitting, true);
  }
});

test('ordinary quit also completes after native cleanup fails', async () => {
  const harness = updateQuitHarness();
  harness.controls.shutdownFailure = true;
  harness.controls.activeCount = 1;
  harness.app.quit();
  await new Promise(setImmediate);
  assert.deepEqual(harness.events, [
    'quit-request',
    'prepare',
    'confirm',
    'finish',
    'flush',
    'shutdown',
    'warning',
    'quit-request',
    'exited',
  ]);
});

test('concurrent update requests cannot launch twice and completion waits for cleanup', async () => {
  for (const platform of ['darwin', 'win32']) {
    const harness = updateQuitHarness(platform);
    const cleanup = Promise.withResolvers<void>();
    harness.controls.flush = () => cleanup.promise;
    let completed = false;
    const installing = harness.install('installer').then((result: unknown) => {
      completed = true;
      return result;
    });
    await assert.rejects(harness.install('installer'), /already|progress/i);
    await new Promise(setImmediate);
    assert.equal(
      harness.events.filter((event) => event === (platform === 'darwin' ? 'open' : 'spawn')).length,
      1,
    );
    assert.equal(completed, false, 'the IPC result must wait for quit cleanup');
    cleanup.resolve();
    assert.deepEqual(await installing, { appWillQuit: true });
    assert.deepEqual(harness.events.slice(platform === 'darwin' ? -4 : -3), [
      'shutdown',
      ...(platform === 'darwin' ? ['notified'] : []),
      platform === 'darwin' ? 'prepared-exit' : 'quit-request',
      'exited',
    ]);
    await assert.rejects(harness.install('installer'), /closing|stopping/i);
  }
});

test('failed installer handoffs preserve native services and permit retry', async () => {
  for (const platform of ['darwin', 'win32']) {
    const harness = updateQuitHarness(platform);
    if (platform === 'darwin') harness.controls.openError = 'Installer unavailable';
    else harness.controls.spawnFailure = true;
    await assert.rejects(harness.install('installer'), /Installer unavailable/);
    assert.deepEqual(harness.events, [
      'quit-request',
      'prepare',
      'finish',
      platform === 'darwin' ? 'open' : 'spawn',
    ]);
    assert.deepEqual(harness.state(), {
      isQuitting: false,
      skipQuitConfirmation: false,
      quitCleanupStarted: false,
    });
    harness.controls.openError = '';
    harness.controls.spawnFailure = false;
    assert.deepEqual(await harness.install('installer'), { appWillQuit: true });
    assert.equal(harness.events.filter((event) => event === 'exited').length, 1);
  }
});

test('an ordinary quit during DMG opening joins the prepared update shutdown', async () => {
  const harness = updateQuitHarness();
  harness.controls.activeCount = 1;
  const opening = Promise.withResolvers<void>();
  const cleanup = Promise.withResolvers<void>();
  harness.controls.open = () => opening.promise;
  harness.controls.flush = () => cleanup.promise;
  const installing = harness.install('installer.dmg');
  await new Promise(setImmediate);
  harness.app.quit();
  await new Promise(setImmediate);
  opening.resolve();
  await new Promise(setImmediate);
  assert.equal(harness.events.filter((event) => event === 'prepare').length, 1);
  assert.equal(harness.events.filter((event) => event === 'open').length, 1);
  assert.ok(harness.events.indexOf('hide') > harness.events.indexOf('open'));
  assert.ok(harness.events.indexOf('hide') < harness.events.indexOf('flush'));
  assert.ok(!harness.events.includes('notified'), 'The old app is still finishing its writes');
  cleanup.resolve();
  assert.deepEqual(await installing, { appWillQuit: true });
  assert.deepEqual(harness.events.slice(-4), ['shutdown', 'notified', 'prepared-exit', 'exited']);
});

test('a failed Finder notification still completes the prepared macOS update quit', async () => {
  const harness = updateQuitHarness();
  harness.controls.notificationFailure = true;
  assert.deepEqual(await harness.install('installer.dmg'), { appWillQuit: true });
  assert.ok(harness.events.includes('warning'));
  assert.equal(harness.events.at(-1), 'exited');
});

test('ordinary quit wins a race before the update operation starts', async () => {
  const harness = updateQuitHarness();
  const installing = harness.install('installer.dmg');
  harness.app.quit();
  await assert.rejects(installing, /already closing/);
  await new Promise(setImmediate);
  assert.equal(harness.events.includes('open'), false);
  assert.equal(harness.events.filter((event) => event === 'exited').length, 1);
});

test('Linux reveal and unsupported platforms never request main-process quit', async () => {
  const linux = updateQuitHarness('linux');
  for (let attempt = 0; attempt < 2; attempt++) {
    assert.deepEqual(await linux.install('installer.AppImage'), { appWillQuit: false });
  }
  assert.deepEqual(linux.events, ['reveal', 'reveal']);
  const unsupported = updateQuitHarness('freebsd');
  await assert.rejects(unsupported.install('installer'), /not supported/);
  assert.deepEqual(unsupported.events, []);
});

test('only a confirmed newer macOS launch displays the running version', async () => {
  const source = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8');
  const handler = source.slice(
    source.indexOf("ipcMain.handle('visual-changelog:claim'"),
    source.indexOf("ipcMain.handle('update:check'"),
  );
  const register = new Function(
    'runtime',
    stripTypeScriptTypes(`
    const {ipcMain, runBackend, process, app, BrowserWindow, showCoordinatedMessageBox, reportWarning} = runtime;
    const requireWorkspaceAuth = async () => {};
    const serializeAuthOperation = (action) => action();
    ${handler}
  `),
  );
  for (const [platform, upgraded, expectNotice, dialogClosed] of [
    ['darwin', true, true, false],
    ['darwin', true, true, true],
    ['darwin', false, false, false],
    ['win32', true, false, false],
  ] as const) {
    let claim!: (event: unknown, hasSlides: boolean) => Promise<unknown>;
    const messages: string[] = [];
    const warnings: string[] = [];
    register({
      ipcMain: {
        handle: (_channel: string, callback: typeof claim) => {
          claim = callback;
        },
      },
      process: { platform },
      app: { getVersion: () => '2.5.1' },
      runBackend: async () => ({ claimed: true, upgraded }),
      reportWarning: (message: string) => warnings.push(message),
      BrowserWindow: { fromWebContents: () => ({}) },
      showCoordinatedMessageBox: async (_owner: unknown, options: { message: string }) => {
        messages.push(options.message);
        if (dialogClosed) throw new Error('Window closed');
      },
    });
    assert.deepEqual(await claim({ sender: { isDestroyed: () => false } }, true), {
      claimed: true,
    });
    assert.equal(warnings.length, dialogClosed ? 1 : 0);
    assert.deepEqual(messages, expectNotice ? ['Wormhole v2.5.1 is now running.'] : []);
  }
});

test('update availability uses the backend version decision from the same result', () => {
  assert.equal(
    hasNewerReleaseWithoutInstaller({
      latestVersion: '2.1.0',
      isNewerRelease: true,
      isUpdateAvailable: false,
    }),
    true,
  );
  assert.equal(
    hasNewerReleaseWithoutInstaller({
      latestVersion: '2.0.0',
      isNewerRelease: false,
      isUpdateAvailable: false,
    }),
    false,
  );
  assert.equal(
    hasNewerReleaseWithoutInstaller({
      latestVersion: '2.1.0',
      isNewerRelease: true,
      isUpdateAvailable: true,
    }),
    false,
  );
  const installable = {
    latestVersion: '2.1.0',
    isUpdateAvailable: true,
  };
  const releaseWithoutInstaller = {
    latestVersion: '2.1.0',
    isNewerRelease: true,
    isUpdateAvailable: false,
  };
  assert.equal(isUpdateInstallable(installable), true);
  assert.equal(shouldShowReleaseNotes({ ...installable, isNewerRelease: true }), true);
  assert.equal(shouldShowReleaseNotes(releaseWithoutInstaller), true);
  assert.equal(
    shouldShowReleaseNotes({
      latestVersion: '2.0.0',
      isNewerRelease: false,
      isUpdateAvailable: false,
    }),
    false,
  );
  assert.equal(
    unavailableInstallerMessage(releaseWithoutInstaller),
    'Wormhole 2.1.0 is available, but no verified installer is published for this platform.',
  );
  assert.equal(unavailableInstallerMessage({ ...installable, isNewerRelease: true }), null);
  assert.equal(
    updateStatusMessage('', releaseWithoutInstaller),
    'Wormhole 2.1.0 is available, but no verified installer is published for this platform.',
  );
  assert.equal(
    updateStatusMessage(
      "Couldn't reach the update server. Try again later.",
      releaseWithoutInstaller,
    ),
    "Couldn't reach the update server. Try again later.",
  );
  assert.equal(updateStatusMessage('', null), '');
  assert.equal(shouldOfferUpdate(installable, null), true);
  assert.equal(shouldOfferUpdate(installable, '2.1.0'), false);
});

test('SSH automatic reconnect keeps the tab alive and reports terminal exhaustion', () => {
  assert.deepEqual(reconnectingSshState({ attempt: 1, maxAttempts: 3, delaySeconds: 10 }), {
    status: 'connecting',
    sftp: undefined,
    tunnelProgress: null,
    error: 'Connection lost. Reconnecting in 10 seconds (attempt 1 of 3).',
  });
  assert.deepEqual(
    failedSshReconnectState({ attempt: 3, maxAttempts: 3, error: 'network unavailable' }),
    {
      status: 'failed',
      sftp: undefined,
      tunnelProgress: null,
      error: 'Automatic reconnect failed after 3 attempts. network unavailable',
    },
  );
});

test('SSH backend results take precedence over a concurrent host-key trust rejection', () => {
  assert.equal(settlesSshHostKeyTrustAttempt('connected'), true);
  assert.equal(settlesSshHostKeyTrustAttempt('error'), true);
  assert.equal(settlesSshHostKeyTrustAttempt('closed'), true);
  assert.equal(settlesSshHostKeyTrustAttempt('reconnect-failed'), true);
  assert.equal(settlesSshHostKeyTrustAttempt('reconnecting'), false);
  assert.equal(settlesSshHostKeyTrustAttempt('screen'), false);
});

test('SSH reconnect lifecycle is validated before renderer delivery and retains its VPN lease', () => {
  const mainSource = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8');
  const appSource = readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8');
  const parser = mainSource.slice(
    mainSource.indexOf('function parseSshBackendEvent'),
    mainSource.indexOf('function parseMcpBackendMessage'),
  );
  assert.match(parser, /value\.type === 'reconnecting' \|\| value\.type === 'reconnect-failed'/);
  assert.match(parser, /value\.max_attempts > 10/);
  const handler = mainSource.slice(
    mainSource.indexOf('private handleLine'),
    mainSource.indexOf('private broadcast', mainSource.indexOf('private handleLine')),
  );
  assert.match(handler, /event\.type === 'closed' \|\| event\.type === 'reconnect-failed'/);
  assert.doesNotMatch(handler, /event\.type === 'reconnecting'/);
  assert.match(mainSource, /prepareForLock\(\): void[\s\S]*type: 'app-lock-all'/);
  assert.match(
    mainSource.slice(mainSource.indexOf("ipcMain.handle('auth:lock'")),
    /sshBackend\.prepareForLock\(\)/,
  );
  assert.match(appSource, /event\.type === 'reconnecting'[\s\S]*reconnectingSshState\(event\)/);
  assert.match(
    appSource,
    /event\.type === 'reconnect-failed'[\s\S]*failedSshReconnectState\(event\)/,
  );
});

test('SSH backend exit closes active and retained mismatch sessions exactly once', () => {
  const active = new Set(['connected-session', 'shared-session']);
  const retained = new Set(['mismatch-session', 'shared-session']);

  assert.deepEqual(drainSshBackendSessionIds(active, retained), [
    'connected-session',
    'shared-session',
    'mismatch-session',
  ]);
  assert.equal(active.size, 0);
  assert.equal(retained.size, 0);
});

test('closing dialogs retain their last open visuals without accepting pointer input', () => {
  const source = readFileSync(new URL('../src/components/ui/dialog.tsx', import.meta.url), 'utf8');
  const dialog = source.slice(
    source.indexOf('function Dialog('),
    source.indexOf('function DialogTrigger'),
  );
  assert.match(dialog, /const open = controlled \? controlledOpen : uncontrolledOpen/);
  assert.match(dialog, /<DialogOpenContext\.Provider value=\{open\}>[\s\S]*<DialogPrimitive\.Root/);
  const content = source.slice(
    source.indexOf('function DialogContent'),
    source.indexOf('function DialogHeader'),
  );
  assert.match(content, /const open = React\.useContext\(DialogOpenContext\)/);
  assert.match(content, /selectDialogVisuals\(open,/);
  assert.match(content, /data-closed:pointer-events-none/);
  const retained = { icon: 'success', message: 'Extension updated.' };

  assert.deepEqual(
    selectDialogVisuals(true, { icon: 'success', message: 'Extension updated.' }, retained),
    { icon: 'success', message: 'Extension updated.' },
  );
  assert.deepEqual(
    selectDialogVisuals(false, { icon: 'error', message: 'Missing state.' }, retained),
    { icon: 'success', message: 'Extension updated.' },
  );
  assert.deepEqual(
    selectDialogVisuals(true, { icon: 'working', message: 'Trying again…' }, retained),
    { icon: 'working', message: 'Trying again…' },
  );
});

test('active-session app close uses the renderer shadcn confirmation contract', () => {
  const mainSource = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8');
  const preloadSource = readFileSync(new URL('../electron/preload.cts', import.meta.url), 'utf8');
  const appSource = readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8');

  assert.match(mainSource, /requestRendererCloseConfirmation\(window, activeCount, 'window'\)/);
  assert.match(mainSource, /requestRendererCloseConfirmation\(owner, activeCount, 'quit'\)/);
  assert.match(preloadSource, /onWindowCloseConfirmationRequested/);
  assert.match(appSource, /role="alertdialog"/);
  assert.match(appSource, /Close and terminate sessions/);
});

test('log level selector stays mounted and interactive during persistence', () => {
  const appSource = readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8');
  const settingStart = appSource.indexOf('function LogLevelSetting(');
  const nextFunction = appSource.indexOf('\nfunction ', settingStart + 1);
  assert.ok(settingStart >= 0 && nextFunction > settingStart);
  const settingSource = appSource.slice(settingStart, nextFunction);
  const settingsPageSource = appSource.slice(
    appSource.indexOf('function SettingsPage'),
    appSource.indexOf('function UtilityPage'),
  );

  assert.match(settingSource, /disabled=\{!loaded\}/);
  assert.match(settingSource, /aria-busy=\{busy\}/);
  assert.match(
    settingSource,
    /await drainLogLevelChanges\(\s*saveState\.current,\s*async \(target\) => \(await api\.setLogLevel\(target\)\)\.logLevel,\s*onSaved,/,
  );
  assert.doesNotMatch(settingSource, /disabled=\{busy\}/);
  assert.match(settingsPageSource, /<SettingsTabPanel forceMount value="logs">/);
  assert.match(settingsPageSource, /loaded=\{logsInfo !== null\}/);
});

test('log level persistence drains the latest selection without dropping rapid changes', async () => {
  const state = createLogLevelSaveState('info');
  state.desired = 'debug';
  let releaseFirst!: (level: string) => void;
  const firstWrite = new Promise<string>((resolve) => {
    releaseFirst = resolve;
  });
  const writes: string[] = [];
  const persisted: string[] = [];
  const draining = drainLogLevelChanges(
    state,
    async (level) => {
      writes.push(level);
      return writes.length === 1 ? firstWrite : level;
    },
    (level) => persisted.push(level),
  );

  state.desired = 'info';
  releaseFirst('debug');
  await draining;

  assert.deepEqual(writes, ['debug', 'info']);
  assert.deepEqual(persisted, ['debug', 'info']);
  assert.deepEqual(state, { desired: 'info', persisted: 'info' });
});

test('log level persistence rejects a mismatched backend response atomically', async () => {
  const state = createLogLevelSaveState('info');
  state.desired = 'debug';

  await assert.rejects(
    drainLogLevelChanges(
      state,
      async () => 'info',
      () => assert.fail('must not commit'),
    ),
    /log level response is invalid/i,
  );
  assert.deepEqual(state, { desired: 'debug', persisted: 'info' });
});

test('session activity excludes failed, closed, disconnected, and idle tabs', () => {
  assert.equal(isSessionActive({ protocol: 'ssh', status: 'connected' }), true);
  assert.equal(isSessionActive({ protocol: 'serial', status: 'connecting' }), true);
  assert.equal(isSessionActive({ protocol: 'ssh', status: 'closed' }), false);
  assert.equal(
    isSessionActive({ protocol: 'rdp', status: 'placeholder', rdpStatus: 'connected' }),
    true,
  );
  assert.equal(
    isSessionActive({ protocol: 'rdp', status: 'placeholder', rdpStatus: 'disconnected' }),
    false,
  );
  assert.equal(
    shouldConfirmConnectedTabClose(false, [{ protocol: 'ssh', status: 'connected' }]),
    false,
  );
});

test('remote desktop actions expose only valid disconnect and system-client states', () => {
  assert.equal(canDisconnectRemoteDesktopSession({ protocol: 'vnc', status: 'connecting' }), true);
  assert.equal(canDisconnectRemoteDesktopSession({ protocol: 'vnc', status: 'closed' }), false);
  assert.equal(
    canDisconnectRemoteDesktopSession({
      protocol: 'rdp',
      status: 'placeholder',
      rdpStatus: 'connected',
    }),
    true,
  );
  assert.equal(
    canDisconnectRemoteDesktopSession({
      protocol: 'rdp',
      status: 'placeholder',
      rdpStatus: 'disconnected',
    }),
    false,
  );
  assert.equal(
    canDisconnectRemoteDesktopSession({
      protocol: 'rdp',
      status: 'placeholder',
      rdpStatus: 'failed',
    }),
    true,
  );
  assert.equal(
    canOpenRdpSystemClient({
      protocol: 'rdp',
      status: 'placeholder',
      rdpStatus: 'failed',
      rdpSystemClientSupported: true,
    }),
    true,
  );
  assert.equal(
    canOpenRdpSystemClient({
      protocol: 'rdp',
      status: 'placeholder',
      rdpStatus: 'starting',
      rdpSystemClientSupported: true,
    }),
    false,
  );
  assert.equal(
    canOpenRdpSystemClient({
      protocol: 'rdp',
      status: 'placeholder',
      rdpStatus: 'connected',
      rdpExternal: true,
      rdpSystemClientSupported: true,
    }),
    false,
  );
});

test('disconnect preserves remote desktop tabs and VNC reconnect advances its attempt', () => {
  assert.deepEqual(
    disconnectedRemoteDesktopState({
      protocol: 'rdp',
      status: 'placeholder',
      rdpStatus: 'connected',
      rdpExternal: true,
    }),
    {
      status: 'closed',
      rdpStatus: 'disconnected',
      rdpExternal: false,
    },
  );
  const disconnectedVnc = {
    protocol: 'vnc',
    status: 'closed',
    vncConnectionGeneration: 4,
  };
  assert.deepEqual(reconnectingVncState(disconnectedVnc), {
    status: 'connecting',
    vncConnectionGeneration: 5,
  });
});

test('window close cancellation is fail-closed and duplicate requests do not prompt twice', async () => {
  const coordinator = new WindowCloseCoordinator();
  coordinator.updateActiveCount(2);
  let prompts = 0;
  let teardowns = 0;
  let closes = 0;
  const request = {
    reason: 'window' as const,
    confirmationEnabled: true,
    confirm: async () => {
      prompts++;
      return false;
    },
    teardown: async () => {
      teardowns++;
    },
    close: () => {
      closes++;
    },
  };
  await Promise.all([coordinator.request(request), coordinator.request(request)]);
  assert.deepEqual({ prompts, teardowns, closes }, { prompts: 1, teardowns: 0, closes: 0 });
});

test('renderer failure closes once even when edit preparation or close confirmation is pending', async () => {
  for (const stage of ['prepare', 'confirm'] as const) {
    const coordinator = new WindowCloseCoordinator();
    coordinator.updateActiveCount(1);
    const entered = Promise.withResolvers<void>();
    const result = Promise.withResolvers<boolean>();
    const calls: string[] = [];
    const prompt = () => {
      entered.resolve();
      return result.promise;
    };
    const request = {
      reason: 'window' as const,
      confirmationEnabled: true,
      prepare: stage === 'prepare' ? prompt : async () => true,
      confirm:
        stage === 'confirm'
          ? prompt
          : async () => {
              calls.push('unexpected prompt');
              return true;
            },
      teardown: async () => {
        calls.push('teardown');
      },
      close: () => {
        calls.push('closed');
      },
    };
    const pending = coordinator.request(request);
    await entered.promise;
    assert.equal(await coordinator.request({ ...request, reason: 'renderer-failure' }), true);
    result.resolve(stage === 'prepare');
    assert.equal(await pending, false);
    assert.equal(coordinator.isComplete, true);
    assert.deepEqual(calls, ['teardown', 'closed']);
  }
});

test('a crashed renderer releases its pending quit confirmation while the window still exists', async () => {
  let crashed = false;
  const webContents = Object.assign(new EventEmitter(), {
    id: 1,
    isDestroyed: () => false,
    isCrashed: () => crashed,
    send: () => {},
  });
  const window = { isDestroyed: () => false, webContents };
  const waiters = new Map();
  const main = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8');
  const start = main.indexOf('function requestRendererCloseConfirmation(');
  const source = main.slice(start, main.indexOf('type StartupResponse', start));
  const confirm = new Function(
    'closeConfirmationReadyWindows',
    'closeConfirmationWaiters',
    'randomUUID',
    stripTypeScriptTypes(source) + '\nreturn requestRendererCloseConfirmation;',
  )(new WeakSet([window]), waiters, () => 'request');
  const pending = confirm(window, 1, 'quit');
  assert.equal(waiters.size, 1);
  crashed = true;
  webContents.emit('render-process-gone');
  assert.equal(waiters.size, 0);
  assert.equal(await pending, false);
  assert.equal(webContents.listenerCount('destroyed'), 0);
  const retry = confirm(window, 1, 'quit');
  assert.equal(waiters.size, 0);
  assert.equal(await retry, false);
});

test('confirmed and non-interactive closes teardown once before closing', async () => {
  for (const reason of [
    'window',
    'quit',
    'update',
    'system-shutdown',
    'renderer-failure',
  ] as const) {
    const coordinator = new WindowCloseCoordinator();
    coordinator.updateActiveCount(1);
    const order: string[] = [];
    await coordinator.request({
      reason,
      confirmationEnabled: true,
      confirm: async () => {
        order.push('confirm');
        return true;
      },
      teardown: async () => {
        order.push('teardown');
      },
      close: () => order.push('close'),
    });
    assert.deepEqual(
      order,
      reason === 'window' ? ['confirm', 'teardown', 'close'] : ['teardown', 'close'],
    );
  }
});

test('disabled active-session confirmation closes the window without prompting', async () => {
  const coordinator = new WindowCloseCoordinator();
  coordinator.updateActiveCount(1);
  const order: string[] = [];
  await coordinator.request({
    reason: 'window',
    confirmationEnabled: false,
    confirm: async () => {
      order.push('confirm');
      return false;
    },
    teardown: async () => {
      order.push('teardown');
    },
    close: () => order.push('close'),
  });
  assert.deepEqual(order, ['teardown', 'close']);

  const mainSource = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8');
  const quitHandler = mainSource.slice(mainSource.indexOf("app.on('before-quit'"));
  assert.match(quitHandler, /if \(!skipQuitConfirmation && confirmOnWindowClose\)/);
});

test('window close confirmation defaults fail closed and accepts only a confirmed settings write', () => {
  assert.equal(normalizeWindowCloseConfirmation(false), false);
  for (const value of [true, undefined, null, 0, 'false', {}]) {
    assert.equal(normalizeWindowCloseConfirmation(value), true);
  }

  assert.deepEqual(parseWindowCloseSettingUpdate({ updated: true }), { updated: true });
  for (const value of [undefined, null, false, {}, { updated: false }, { updated: 'true' }]) {
    assert.throws(
      () => parseWindowCloseSettingUpdate(value),
      /invalid window close setting response/,
    );
  }
});

test('window close confirmation preference is wired through settings and the preload bridge', () => {
  const appSource = readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8');
  const mainSource = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8');
  const preloadSource = readFileSync(new URL('../electron/preload.cts', import.meta.url), 'utf8');

  assert.match(appSource, /initialSettings\.confirmOnWindowClose/);
  assert.match(appSource, /label="Confirm before closing Wormhole"/);
  assert.match(
    appSource,
    /await api\.setConfirmOnWindowClose\(enabled\);[\s\S]*setConfirmOnWindowClose\(enabled\)/,
  );
  assert.match(appSource, /disabled=\{confirmOnWindowCloseBusy\}/);
  assert.match(preloadSource, /settings:set-confirm-on-window-close/);
  assert.match(mainSource, /normalizeWindowCloseConfirmation/);
  assert.match(mainSource, /parseWindowCloseSettingUpdate/);
  assert.match(mainSource, /'settings-set-confirm-on-window-close'/);
});

test('window teardown flushes browser state before sessions and still releases sessions on failure', async () => {
  const order: string[] = [];
  await runWindowTeardown(
    async () => {
      order.push('bitwarden-flush');
    },
    async () => {
      order.push('session-release');
    },
  );
  assert.deepEqual(order, ['bitwarden-flush', 'session-release']);

  order.length = 0;
  await assert.rejects(
    runWindowTeardown(
      async () => {
        order.push('bitwarden-flush');
        throw new Error('backend unavailable');
      },
      async () => {
        order.push('session-release');
      },
    ),
  );
  assert.deepEqual(order, ['bitwarden-flush', 'session-release']);
});

test('sidebar values clamp and resize writes debounce', async () => {
  assert.equal(normalizeSidebarWidth(undefined), defaultSidebarWidth);
  assert.equal(normalizeSidebarWidth(-1), minSidebarWidth);
  assert.equal(normalizeSidebarWidth(180), minSidebarWidth);
  assert.equal(normalizeSidebarWidth(9999), maxSidebarWidth);
  const callbacks: Array<() => void> = [];
  const writes: number[] = [];
  const writer = createDebouncedSidebarWriter((width) => writes.push(width), {
    delayMs: 250,
    scheduler: {
      set(callback) {
        callbacks.push(callback);
        return callbacks.length - 1;
      },
      clear(handle) {
        callbacks[handle as number] = () => undefined;
      },
    },
  });
  writer.schedule(300);
  writer.schedule(340.4);
  for (const callback of callbacks) callback();
  await writer.flush();
  assert.deepEqual(writes, [340]);
  writer.schedule(340);
  callbacks.at(-1)?.();
  await writer.flush();
  assert.deepEqual(writes, [340]);
  writer.schedule(360);
  await writer.flush();
  assert.deepEqual(writes, [340, 360]);
});

test('failed sidebar persistence is retried and flush waits for the write', async () => {
  let attempts = 0;
  const writer = createDebouncedSidebarWriter(async () => {
    attempts++;
    if (attempts === 1) throw new Error('backend unavailable');
  });
  writer.schedule(400);
  await assert.rejects(writer.flush());
  writer.schedule(400);
  await writer.flush();
  assert.equal(attempts, 2);
});

test('connected tab close gate rejects duplicates until the first close settles', async () => {
  const gate = new SessionCloseGate();
  let release!: () => void;
  const pending = new Promise<void>((resolve) => {
    release = resolve;
  });
  const first = gate.run('session-1', () => pending);
  assert.deepEqual([...gate.activeSessionIds()], ['session-1']);
  assert.equal(await gate.run('session-1', async () => undefined), false);
  release();
  assert.equal(await first, true);
  assert.equal(gate.activeSessionIds().size, 0);
  assert.equal(await gate.run('session-1', async () => undefined), true);
});

test('failed tab teardown clears the close gate', async () => {
  const gate = new SessionCloseGate();
  const failure = gate.run('session', async () => {
    throw new Error('disconnect failed');
  });
  await assert.rejects(failure, /disconnect failed/);
  assert.equal(gate.activeSessionIds().size, 0);
});

test('deferred opens coalesce and run only after their close gate is released', async () => {
  const gate = new SessionCloseGate();
  const opens: number[] = [];
  assert.equal(
    gate.reopenAfterClose('missing', () => opens.push(-1)),
    false,
  );
  let finish!: () => void;
  const closing = gate.run(
    'session',
    () =>
      new Promise<void>((resolve) => {
        finish = resolve;
      }),
  );
  for (let index = 0; index < 100; index++) {
    assert.equal(
      gate.reopenAfterClose('session', () => {
        assert.equal(gate.activeSessionIds().has('session'), false);
        opens.push(index);
      }),
      true,
    );
  }
  assert.deepEqual(opens, []);
  finish();
  await closing;
  assert.deepEqual(opens, [99]);
});

test('deleting a connection cancels only its deferred open and lifecycle cancellation clears all', async () => {
  const gate = new SessionCloseGate();
  const opens: string[] = [];
  const releases: Array<() => void> = [];
  const start = (id: string) => {
    const closing = gate.run(id, () => new Promise<void>((resolve) => releases.push(resolve)));
    gate.reopenAfterClose(id, () => opens.push(id));
    return closing;
  };
  const first = start('first'),
    second = start('second');
  gate.cancelReopens(new Set(['first']));
  releases.splice(0).forEach((release) => release());
  await Promise.all([first, second]);
  assert.deepEqual(opens, ['second']);
  const third = start('third'),
    fourth = start('fourth');
  gate.cancelReopens();
  releases.splice(0).forEach((release) => release());
  await Promise.all([third, fourth]);
  assert.deepEqual(opens, ['second']);
});

test('session resources release exactly once across overlapping close paths', async () => {
  const gate = new SessionResourceReleaseGate();
  let releases = 0;
  let finish!: () => void;
  const pending = new Promise<void>((resolve) => {
    finish = resolve;
  });
  const first = gate.release('session-1', async () => {
    releases++;
    await pending;
  });
  const overlapping = gate.release('session-1', async () => {
    releases++;
  });
  finish();
  await Promise.all([first, overlapping]);
  await gate.release('session-1', async () => {
    releases++;
  });
  assert.equal(releases, 1);

  gate.reset('session-1');
  await gate.release('session-1', async () => {
    releases++;
  });
  assert.equal(releases, 2);
});

test('waiting for resource release handles unused, pending and failed cleanup', async () => {
  const gate = new SessionResourceReleaseGate();
  await gate.waitForRelease('unused');
  const pending = Promise.withResolvers<void>();
  const releasing = gate.release('session-1', () => pending.promise);
  assert.equal(gate.waitForRelease('session-1'), releasing);
  const failed = assert.rejects(gate.waitForRelease('session-1'), /cleanup failed/);
  pending.reject(new Error('cleanup failed'));
  await failed;
  await gate.waitForRelease('session-1');
  gate.reset('session-1');
  let released = false;
  await gate.release('session-1', async () => {
    released = true;
  });
  assert.equal(released, true);
});

test('concurrent tab removal never selects or restores another closing tab', () => {
  const sessions = [{ id: 'a' }, { id: 'b' }, { id: 'c' }];
  const closing = new Set(['a', 'b']);
  assert.equal(
    nextSelectedSessionId(sessions, 'a', (id) => closing.has(id)),
    'c',
  );
  assert.equal(
    nextSelectedSessionId(sessions, 'c', (id) => closing.has(id)),
    'c',
  );
  assert.equal(
    nextSelectedSessionId(sessions, 'c', (id) => id === 'a' || id === 'c'),
    'b',
  );
});

test('bulk session cleanup removes every protocol retry identity', () => {
  assert.deepEqual(
    sessionRuntimeRetryKeys({ id: 'visible-session', backendSessionId: 'native-ssh-session' }),
    ['rdp:visible-session', 'vnc:visible-session', 'ssh:native-ssh-session'],
  );
  assert.deepEqual(sessionRuntimeRetryKeys({ id: 'visible-session' }), [
    'rdp:visible-session',
    'vnc:visible-session',
  ]);
});

test('cancelled OS shutdown restores ordinary close confirmation policy', () => {
  let reset = () => undefined;
  const tracker = new WindowCloseReasonTracker({
    set(callback) {
      reset = callback;
      return 1;
    },
    clear() {
      reset = () => undefined;
    },
  });
  tracker.beginSystemShutdown();
  assert.equal(tracker.reason, 'system-shutdown');
  reset();
  assert.equal(tracker.reason, 'window');
});

test('window close always follows renderer teardown with native cleanup', () => {
  const mainSource = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8');
  const start = mainSource.indexOf("closeReason.reason !== 'renderer-failure'");
  assert.ok(start >= 0, 'Missing renderer teardown guard');
  const failureBranch = mainSource.slice(start, start + 1_000);
  assert.match(failureBranch, /!failedWorkspaceWindows.has\(window\)/);
  assert.match(failureBranch, /await requestRendererTeardown\(window\)/);
  assert.doesNotMatch(
    failureBranch.slice(
      failureBranch.indexOf('await requestRendererTeardown(window)'),
      failureBranch.indexOf('await shutdownNativeResources()'),
    ),
    /\breturn\b/,
  );
  assert.match(failureBranch, /await shutdownNativeResources\(\)/);
});

test('application shutdown permanently stops the broker before dropping its reference', () => {
  const mainSource = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8');
  const shutdown = mainSource.slice(
    mainSource.indexOf('function shutdownNativeResources()'),
    mainSource.indexOf('function scheduleUnlockedBackgroundWork'),
  );
  assert.ok(
    shutdown.indexOf('nativeBackend = undefined') < shutdown.indexOf('await backend?.stop(true)'),
  );
  assert.match(mainSource, /gracefulTimeoutMs: nativeBackendShutdownTimeoutMs/);
  for (const channel of ['tunnel:test', 'web:open', 'ssh:open', 'rdp:start']) {
    const handler = mainSource.slice(mainSource.indexOf(`ipcMain.handle('${channel}'`));
    assert.match(handler.slice(0, 300), /requireNativeResourcesRunning\(\)/);
  }
});

test('child process shutdown waits for graceful exit and force-kills only after timeout', async () => {
  const gracefulEvents = new EventEmitter();
  const graceful: any = {
    exitCode: null,
    signalCode: null,
    stdin: {
      end() {
        graceful.exitCode = 0;
        queueMicrotask(() => gracefulEvents.emit('close'));
      },
    },
    once: gracefulEvents.once.bind(gracefulEvents),
    removeListener: gracefulEvents.removeListener.bind(gracefulEvents),
    killCalls: 0,
    kill() {
      graceful.killCalls++;
      return true;
    },
  };
  assert.equal(
    await stopChildProcess(graceful, { gracefulTimeoutMs: 10, forceKillTimeoutMs: 10 }),
    true,
  );
  assert.equal(graceful.killCalls, 0);

  const forcedEvents = new EventEmitter();
  const forced: any = {
    exitCode: null,
    signalCode: null,
    stdin: { end() {} },
    once: forcedEvents.once.bind(forcedEvents),
    removeListener: forcedEvents.removeListener.bind(forcedEvents),
    killCalls: 0,
    kill() {
      forced.killCalls++;
      forced.signalCode = 'SIGTERM';
      queueMicrotask(() => forcedEvents.emit('close'));
      return true;
    },
  };
  assert.equal(
    await stopChildProcess(forced, { gracefulTimeoutMs: 1, forceKillTimeoutMs: 10 }),
    true,
  );
  assert.equal(forced.killCalls, 1);
});

test('tunnel lease release is idempotent, cancels ownership immediately, and retries failures', async () => {
  const leases = new TunnelLeaseRegistry();
  leases.claim('rdp-session', 'lease-one');
  let finish!: () => void;
  let releases = 0;
  const pending = () =>
    new Promise<void>((resolve) => {
      releases++;
      finish = resolve;
    });
  const first = leases.release('rdp-session', pending);
  const duplicate = leases.release('rdp-session', pending);
  assert.equal(leases.isActive('rdp-session', 'lease-one'), false);
  assert.equal(releases, 1);
  finish();
  await Promise.all([first, duplicate]);
  assert.equal(leases.has('rdp-session'), false);

  leases.claim('web-session', 'lease-two');
  await assert.rejects(
    leases.release('web-session', async () => Promise.reject(new Error('pipe'))),
  );
  assert.equal(leases.has('web-session'), true);
  await leases.release('web-session', async () => undefined);
  assert.equal(leases.has('web-session'), false);

  leases.claim('rdp-old-lifecycle', 'lease-old');
  leases.claim('rdp-new-lifecycle', 'lease-new');
  await leases.release('rdp-old-lifecycle', async () => undefined);
  assert.equal(leases.has('rdp-old-lifecycle'), false);
  assert.equal(leases.isActive('rdp-new-lifecycle', 'lease-new'), true);
});

test('VNC disconnect remains available as cleanup across an authentication lock', () => {
  const mainSource = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8');
  const handler = mainSource.slice(
    mainSource.indexOf("ipcMain.handle('vnc:command'"),
    mainSource.indexOf("ipcMain.handle('rdp:start'"),
  );
  const disconnect = handler.indexOf("command.action === 'vnc.disconnect'");
  const authGate = handler.indexOf('return serializeAuthOperation');
  assert.ok(disconnect >= 0 && disconnect < authGate);
  assert.match(
    handler.slice(disconnect, authGate),
    /getNativeBackend\(\)\.send\(command, cliOperationTimeoutMs\)/,
  );
  assert.match(handler, /vncSessionAttempts\.cancel\(command\.sessionId!\)/);
  assert.match(handler, /vncSessionAttempts\.begin\(command\.sessionId!\)/);
  assert.match(handler, /vncSessionAttempts\.isCurrent\(command\.sessionId!, attempt\)/);
});
