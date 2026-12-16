import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import { runInNewContext } from 'node:vm';
import { EventEmitter } from 'node:events';
import { Session } from 'node:inspector/promises';
import { AuthSession } from '../electron/auth-session.ts';
import { encodeTerminalClipboardText, isEncodedSshInput } from '../electron/terminal-clipboard.ts';
import { VaultBackendHost } from '../electron/vault-host.ts';
import { authenticationIdleSeconds } from '../src/auth-idle.ts';

// main.ts is a process entrypoint, so measure its isolated production handlers
// with V8 directly, as the renderer harness does for the authentication modal.
async function measureHandlerCoverage(
  context: { diagnostic(message: string): void; after(callback: () => void): void },
  filename: string,
  scope?: { start: number; end: number },
) {
  // A second precise profiler resets Node's global module coverage counters.
  // Normal auth tests enforce handler coverage; the coverage run owns its profiler.
  if (process.execArgv.includes('--experimental-test-coverage') || process.env.NODE_V8_COVERAGE) {
    context.diagnostic(
      'Precise handler coverage is enforced by the normal authentication test run.',
    );
    return async () => {};
  }
  const session = new Session();
  session.connect();
  context.after(() => session.disconnect());
  await session.post('Profiler.enable');
  await session.post('Profiler.startPreciseCoverage', { callCount: true, detailed: true });
  return async () => {
    const coverage = await session.post('Profiler.takePreciseCoverage');
    const blocks = new Map<string, number>();
    for (const script of coverage.result.filter((script) => script.url === filename)) {
      for (const fn of script.functions) {
        for (const range of fn.ranges) {
          if (scope && (range.startOffset < scope.start || range.endOffset > scope.end)) continue;
          const key = `${range.startOffset}:${range.endOffset}`;
          blocks.set(key, (blocks.get(key) ?? 0) + range.count);
        }
      }
    }
    assert.ok(blocks.size > 0, `Missing V8 coverage for ${filename}`);
    const percent = (100 * [...blocks.values()].filter((count) => count > 0).length) / blocks.size;
    context.diagnostic(`${filename}: V8 block coverage ${percent.toFixed(2)}%`);
    await session.post('Profiler.stopPreciseCoverage');
  };
}

test(
  'SSH clipboard commits preserve input order and reject stale authorization',
  { timeout: 5000 },
  async (context) => {
    const source = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8').replace(
      /\r\n/g,
      '\n',
    );
    const serialization = source.slice(
      source.indexOf('function serializeAuthOperation'),
      source.indexOf('function serializeAuthStateMutation'),
    );
    const authorization = source.slice(
      source.indexOf('function isAuthorizationEpochCurrent'),
      source.indexOf('async function clearBitwardenSessionAfterAuthorizationLoss'),
    );
    const handlerSource = source.slice(
      source.indexOf("ipcMain.handle(\n    'ssh:input'"),
      source.indexOf("ipcMain.handle('ssh:open-link'"),
    );
    const code = stripTypeScriptTypes(
      `let authOperationQueue = Promise.resolve();\n${serialization}\n${authorization}\n${handlerSource}\nserializeAuthOperation;`,
    );
    const filename = 'wormhole-clipboard-authorization.js';
    const verifyCoverage = await measureHandlerCoverage(context, filename, {
      start: code.indexOf('ipcMain.handle('),
      end: code.lastIndexOf('\nserializeAuthOperation;'),
    });
    const session = new AuthSession();
    session.remember({ configured: true }, true);
    let paste!: (_event: unknown, id: unknown) => Promise<{ pasted: boolean }>;
    let input!: (_event: unknown, id: unknown, data: unknown, paste?: unknown) => Promise<void>;
    let read: () => Promise<string> = async () => 'mock clipboard';
    const inputs: unknown[][] = [];
    const enqueue = runInNewContext(
      code,
      {
        ipcMain: {
          handle: (name: string, handler: typeof paste & typeof input) => {
            if (name === 'ssh:paste-clipboard') paste = handler;
            else input = handler;
          },
        },
        isSshSessionId: (id: unknown) => id === 'session',
        isSshInput: isEncodedSshInput,
        authSession: session,
        requireWorkspaceAuth: async () => session.requireUnlocked(),
        clipboard: { readText: () => read() },
        encodeTerminalClipboardText,
        sshBackend: {
          captureOwner: () => () => {},
          sendInput: (...args: unknown[]) => inputs.push(args),
        },
      },
      { filename },
    ) as (operation: () => Promise<unknown>) => Promise<unknown>;

    await assert.rejects(paste(null, 'invalid'), /invalid/);
    await assert.rejects(input(null, 'invalid', 'DQ=='), /invalid/);
    await assert.rejects(input(null, 'session', 'DQ==', 'true'), /invalid/);
    await assert.rejects(input(null, 'session', 'bad'), /invalid/);
    assert.equal((await paste(null, 'session')).pasted, true);
    read = async () => '';
    assert.equal((await paste(null, 'session')).pasted, false);
    read = async () => {
      throw new Error('clipboard unavailable');
    };
    await assert.rejects(paste(null, 'session'), /clipboard unavailable/);
    read = async () => 'x'.repeat(2 * 1024 * 1024 + 1);
    await assert.rejects(paste(null, 'session'), /too large/);

    const beginRead = async () => {
      let started!: () => void;
      let resolve!: (text: string) => void;
      const ready = new Promise<void>((done) => {
        started = done;
      });
      const clipboard = new Promise<string>((done) => {
        resolve = done;
      });
      read = () => {
        started();
        return clipboard;
      };
      const pending = paste(null, 'session');
      await ready;
      return { pending, resolve };
    };
    for (const unlockAgain of [false, true]) {
      const { pending, resolve } = await beginRead();
      session.lock();
      if (unlockAgain) session.markUnlocked();
      resolve('stale clipboard');
      await assert.rejects(pending, /Authentication is required/);
      assert.equal(inputs.length, 1, 'A pre-lock clipboard read must never send input');
      if (!session.isAccessAllowed) session.markUnlocked();
    }
    const { pending, resolve } = await beginRead();
    const enter = input(null, 'session', 'DQ==');
    read = async () => 'second clipboard';
    const secondPaste = paste(null, 'session');
    let progressed = false;
    const queued = enqueue(async () => {
      progressed = true;
    });
    await new Promise(setImmediate);
    assert.equal(inputs.length, 1, 'Typing and a second paste must wait for the first paste');
    assert.equal(progressed, false);
    resolve('current clipboard');
    assert.equal((await pending).pasted, true);
    await enter;
    assert.equal((await secondPaste).pasted, true);
    await queued;
    assert.equal(progressed, true);
    assert.deepEqual(inputs.slice(1), [
      ['session', Buffer.from('current clipboard').toString('base64'), true],
      ['session', 'DQ==', false],
      ['session', Buffer.from('second clipboard').toString('base64'), true],
    ]);
    session.lock();
    await assert.rejects(paste(null, 'session'), /Authentication is required/);
    await assert.rejects(input(null, 'session', 'DQ=='), /Authentication is required/);
    await verifyCoverage();
  },
);

test('backend keeps idle-lock Hello alive until native completion or owner cancellation', async (context) => {
  const filename = 'wormhole-auth-backend-runner.js';
  const source = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8');
  const runner = source.slice(
    source.indexOf('async function runBackend'),
    source.indexOf('// ---- update checks / downloads ----'),
  );
  const script = stripTypeScriptTypes(`${runner}\nrunBackend`);
  // Existing argument and stream plumbing is outside this change. Measure the
  // modified timeout block, including its process kill and rejection callback.
  const finishCoverage = await measureHandlerCoverage(context, filename, {
    start: script.indexOf('    const timeout ='),
    end: script.indexOf('    const abort ='),
  });
  for (const outcome of [
    'success',
    'failure',
    'cancel',
    'cancel-before-timeout',
    'timeout',
    'availability',
    'backup',
    'aborted',
    'invalid',
    'oversized',
    'spawn-error',
    'stdin-error',
    'stdout-limit',
    'native-vault',
  ]) {
    const child = new EventEmitter() as EventEmitter & {
      stdout: EventEmitter & { setEncoding: () => void };
      stderr: EventEmitter & { setEncoding: () => void };
      stdin: EventEmitter & { end: () => void };
      kill: () => void;
    };
    child.stdout = Object.assign(new EventEmitter(), { setEncoding: () => {} });
    child.stderr = Object.assign(new EventEmitter(), { setEncoding: () => {} });
    child.stdin = Object.assign(new EventEmitter(), { end: () => {} });
    let kills = 0;
    child.kill = () => {
      kills++;
    };
    let timer: (() => void) | undefined;
    let duration: number | undefined;
    let spawns = 0;
    const diagnostics: string[] = [];
    const controller = new AbortController();
    const run = runInNewContext(
      script,
      {
        AbortSignal,
        Buffer,
        backendTimeoutMs: 30_000,
        backupTimeoutMs: 120_000,
        backendMaxRequestBytes: 1024,
        backendMaxBuffer: 1024,
        vaultBackend: { isVaultWorkspace: outcome === 'native-vault' },
        backendPath: () => 'backend',
        observeBackendProcess: () => {},
        backendErrorText: (stderr: string) => stderr.trim(),
        recordDiagnostic: (_level: string, message: string) => diagnostics.push(message),
        wormholeDatabasePath: () => 'database',
        electronUserDataPath: () => 'profile',
        process: {},
        spawn: () => {
          spawns++;
          return child;
        },
        setTimeout: (callback: () => void, milliseconds: number) => {
          timer = callback;
          duration = milliseconds;
          return 1;
        },
        clearTimeout: () => {
          timer = undefined;
        },
      },
      { filename },
    );
    if (outcome === 'aborted') controller.abort();
    const operation =
      outcome === 'availability'
        ? 'auth-hello-status'
        : outcome === 'backup'
          ? 'backup-export'
          : outcome === 'timeout' || outcome === 'cancel-before-timeout'
            ? 'auth-verify'
            : 'auth-hello-verify';
    const pending = run(
      operation,
      outcome === 'oversized' ? 'x'.repeat(1024) : {},
      30_000,
      controller.signal,
    );
    if (outcome === 'native-vault') {
      await assert.rejects(pending, /not yet available for encrypted vaults/);
      assert.equal(spawns, 0);
      continue;
    }
    if (['aborted', 'oversized'].includes(outcome)) {
      await assert.rejects(pending, outcome === 'aborted' ? /cancelled/ : /too large/);
      assert.equal(spawns, 0);
      continue;
    }
    if (['timeout', 'availability', 'backup'].includes(outcome)) {
      assert.equal(duration, outcome === 'backup' ? 120_000 : 30_000);
      timer!();
      await assert.rejects(pending, /did not respond in time/);
      assert.equal(kills, 1);
      continue;
    }
    if (outcome === 'cancel-before-timeout') {
      controller.abort();
      child.stdout.emit('data', 'x'.repeat(1025));
      timer!();
      await assert.rejects(pending, /cancelled/);
      assert.equal(kills, 1);
      assert.deepEqual(diagnostics, []);
      continue;
    }
    assert.equal(
      timer,
      undefined,
      'interactive Hello must survive both 30- and 45-second deadlines',
    );
    if (outcome === 'cancel') {
      controller.abort();
      assert.equal(kills, 1);
      child.emit('close', 0);
      await assert.rejects(pending, /cancelled/);
    } else if (outcome === 'failure') {
      child.stderr.emit('data', 'native failure');
      child.emit('close', 1);
      await assert.rejects(pending, /native failure/);
    } else if (outcome === 'spawn-error' || outcome === 'stdin-error') {
      (outcome === 'spawn-error' ? child : child.stdin).emit('error', new Error('process failed'));
      await assert.rejects(pending, /process failed/);
    } else if (outcome === 'stdout-limit') {
      child.stdout.emit('data', 'x'.repeat(1025));
      await assert.rejects(pending, /too much data/);
      assert.equal(kills, 1);
    } else {
      child.stdout.emit('data', outcome === 'invalid' ? '{' : '{"succeeded":true}');
      child.emit('close', 0);
      if (outcome === 'invalid') await assert.rejects(pending, /invalid data/);
      else assert.equal((await pending).succeeded, true);
      assert.equal(kills, 0);
    }
  }
  await finishCoverage();
});

test('IPC verification handlers reject results invalidated by a concurrent idle lock', async (context) => {
  const source = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8');
  const serializeSource = source.slice(
    source.indexOf('function serializeAuthOperation'),
    source.indexOf('function serializeAuthStateMutation'),
  );
  const helloStart = source.indexOf("ipcMain.handle('auth:hello-verify'");
  const helloScript = stripTypeScriptTypes(
    `let authOperationQueue = initialQueue;\n${serializeSource}\n${source.slice(helloStart, source.indexOf('ipcMain.handle(', helloStart + 1))}`,
  );
  const filename = 'wormhole-auth-hello-handler.js';
  const finishCoverage = await measureHandlerCoverage(context, filename, {
    start: helloScript.indexOf('      const ownerLifetime ='),
    end: helloScript.length,
  });
  for (const channel of ['startup:unlock', 'auth:verify', 'auth:hello-verify']) {
    for (const outcome of [
      'current',
      'failed',
      'lock',
      'relock',
      'queued-lock',
      'queued-relock',
      ...(channel === 'auth:hello-verify'
        ? ['abort', 'reload', 'destroy', 'error', 'abort-error']
        : []),
    ]) {
      const session = new AuthSession();
      session.remember({ configured: true }, outcome === 'lock' || outcome === 'queued-lock');
      const queued = outcome.startsWith('queued-');
      let releaseQueue!: () => void;
      const initialQueue = queued
        ? new Promise<void>((resolve) => {
            releaseQueue = resolve;
          })
        : Promise.resolve();
      let backendCalls = 0;
      const controller = new AbortController();
      const sender = new EventEmitter();
      let finish!: (value: { succeeded: boolean; workspace?: object }) => void;
      let started!: () => void;
      const ready = new Promise<void>((resolve) => {
        started = resolve;
      });
      let handler!: (event: object, request: object) => Promise<{ succeeded: boolean }>;
      const first = source.indexOf(`ipcMain.handle('${channel}'`);
      const last = source.indexOf('ipcMain.handle(', first + 1);
      assert.ok(first >= 0 && last > first);
      runInNewContext(
        stripTypeScriptTypes(
          `let authOperationQueue = initialQueue;\n${serializeSource}\n${source.slice(first, last)}`,
        ),
        {
          ipcMain: {
            handle: (_channel: string, callback: typeof handler) => {
              handler = callback;
            },
          },
          process: { platform: 'win32' },
          AbortController,
          AbortSignal,
          authLockRequested: false,
          activeHelloVerification: undefined,
          initialQueue,
          ensureAuthSession: async () => {},
          authSession: session,
          currentAuthState: { configured: true, mode: 'windowsHello' },
          BrowserWindow: {
            fromWebContents: () => ({
              isDestroyed: () => false,
              isVisible: () => true,
              focus: () => {},
            }),
          },
          nativeWindowHandle: () => '123',
          backendTimeoutMs: 30_000,
          mcpApprovalWindowCoordinator: {
            runPreemptibleOperation: (operation: (signal: AbortSignal) => unknown) =>
              operation(controller.signal),
          },
          runWithNativeAuthenticationWindow: (_owner: unknown, operation: () => unknown) =>
            operation(),
          runBackend: (
            _operation: unknown,
            _request: unknown,
            _timeout: unknown,
            signal?: AbortSignal,
          ) => {
            backendCalls++;
            if (queued) return Promise.resolve({ succeeded: true, workspace: {} });
            return new Promise((resolve, reject) => {
              finish = resolve;
              started();
              if (outcome === 'error') reject(new Error('native failure'));
              signal?.addEventListener(
                'abort',
                () => {
                  if (outcome === 'abort-error') reject(new Error('cancelled'));
                  else resolve({ succeeded: true });
                },
                { once: true },
              );
            });
          },
        },
        { filename: channel === 'auth:hello-verify' ? filename : channel },
      );
      const pending = handler({ sender }, {});
      if (queued) {
        session.lock();
        releaseQueue();
        await assert.rejects(pending, /locked during verification/, `${channel}: ${outcome}`);
        assert.equal(backendCalls, 0, 'a stale queued request must not start native verification');
        assert.equal(session.isAccessAllowed, false);
        continue;
      }
      await ready;
      if (outcome === 'lock' || outcome === 'relock') session.lock();
      if (outcome === 'abort' || outcome === 'abort-error') controller.abort();
      if (outcome === 'reload') sender.emit('did-start-loading');
      if (outcome === 'destroy') sender.emit('destroyed');
      if (outcome !== 'error') {
        finish({
          succeeded: outcome !== 'failed',
          ...(channel === 'startup:unlock' && outcome !== 'failed' ? { workspace: {} } : {}),
        });
      }
      if (outcome === 'error') {
        await assert.rejects(pending, /native failure/);
      } else if (outcome === 'lock' || outcome === 'relock') {
        await assert.rejects(pending, /locked during verification/, `${channel}: ${outcome}`);
      } else {
        const result = await pending;
        assert.equal(result.succeeded, outcome === 'current', `${channel}: ${outcome}`);
      }
      assert.equal(session.isAccessAllowed, outcome === 'current', `${channel}: ${outcome}`);
      assert.equal(sender.listenerCount('destroyed'), 0);
      assert.equal(sender.listenerCount('did-start-loading'), 0);
    }
  }
  await finishCoverage();
});

test('biometric unlock starts a fresh idle period without requiring keyboard or mouse input', () => {
  const unlocked = 600_000;
  assert.equal(authenticationIdleSeconds(600, unlocked, unlocked, unlocked), 0);
  assert.equal(authenticationIdleSeconds(615, unlocked, unlocked, unlocked + 15_000), 15);
  assert.equal(authenticationIdleSeconds(660, unlocked, unlocked, unlocked + 60_000), 60);
  // Preserve app inactivity locking even while the user works in another application.
  assert.equal(authenticationIdleSeconds(0, unlocked, unlocked, unlocked + 60_000), 60);
  assert.equal(authenticationIdleSeconds(2, unlocked + 58_000, unlocked, unlocked + 60_000), 2);
  assert.equal(authenticationIdleSeconds(600, unlocked, unlocked, unlocked - 1_000), 0);
});

test('idle lock cancels an earlier Hello before draining security mutations and permits a fresh unlock', async () => {
  type IpcHandler = (event: object, request?: object) => Promise<{ succeeded: boolean }>;
  const source = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8');
  const serialization = source.slice(
    source.indexOf('function serializeAuthOperation'),
    source.indexOf('async function runAuthorizedOperation'),
  );
  const lockSource = source.slice(
    source.indexOf('function holdApplicationLock('),
    source.indexOf('function registerIpcHandlers('),
  );
  const handlersSource = source.slice(
    source.indexOf("ipcMain.handle('auth:update-settings'"),
    source.indexOf("ipcMain.handle('auth:system-idle'"),
  );
  const clearIPsecDrafts = source.slice(
    source.indexOf('function clearFortinetIPsecDrafts('),
    source.indexOf('function queueFortinetIPsecSecret('),
  );
  for (const scenario of ['confirmation', 'queued-settings', 'starting-verification']) {
    const session = new AuthSession();
    session.remember({ configured: true }, true);
    const sender = new EventEmitter();
    const owner = {
      isDestroyed: () => false,
      isVisible: () => true,
      focus: () => {},
    };
    const handlers = new Map<string, IpcHandler>();
    let helloCalls = 0;
    let firstSignal: AbortSignal | undefined;
    const nativeActions: string[] = [];
    const webSurfaceActions: string[] = [];
    let pauseNextEnsure: (() => Promise<void>) | undefined;
    let start!: () => void;
    const started = new Promise<void>((resolve) => {
      start = resolve;
    });
    let releaseHelloStart!: () => void;
    let delayedHelloStart = false;
    const blockedStart = new Promise<void>((resolve) => {
      releaseHelloStart = resolve;
    });
    const privateKeySelections = new WeakMap([[sender, { id: 'selected-key' }]]);
    const certificateSelections = new WeakMap([[sender, { id: 'selected-certificate' }]]);
    const context = runInNewContext(
      stripTypeScriptTypes(`
      let authOperationQueue = Promise.resolve();
      let authStateMutationQueue = Promise.resolve();
      let authLockRequested = false;
      let authLocksInProgress = 0;
      let activeHelloVerification;
      ${serialization}
      ${clearIPsecDrafts}
      ${lockSource}
      ${handlersSource}
      ({ get lockRequested() { return authLockRequested; }, get activeHello() { return activeHelloVerification; } })
    `),
      {
        ipcMain: {
          handle: (channel: string, handler: IpcHandler) => handlers.set(channel, handler),
        },
        process: { platform: 'win32' },
        AbortController,
        AbortSignal,
        authSession: session,
        currentAuthState: { configured: true, mode: 'windowsHello' },
        ensureAuthSession: async () => {
          if (pauseNextEnsure) {
            const pause = pauseNextEnsure;
            pauseNextEnsure = undefined;
            await pause();
          }
          if (scenario === 'starting-verification' && !delayedHelloStart) {
            delayedHelloStart = true;
            start();
            await blockedStart;
          }
        },
        BrowserWindow: {
          fromWebContents: () => owner,
          getAllWindows: () => [owner],
        },
        nativeWindowHandle: () => '123',
        backendTimeoutMs: 30_000,
        mcpApprovalWindowCoordinator: {
          runPreemptibleOperation: (operation: (signal: AbortSignal) => unknown) =>
            operation(new AbortController().signal),
        },
        runWithNativeAuthenticationWindow: (_owner: unknown, operation: () => unknown) =>
          operation(),
        runBackend: (
          _operation: unknown,
          _request: unknown,
          _timeout: unknown,
          signal: AbortSignal,
        ) => {
          helloCalls++;
          if (helloCalls > 1 || scenario === 'starting-verification')
            return Promise.resolve({ succeeded: true });
          firstSignal = signal;
          start();
          return new Promise((_resolve, reject) =>
            signal.addEventListener('abort', () => reject(new Error('cancelled')), { once: true }),
          );
        },
        stopVaultRdpSessions: async () => {},
        stopVaultVncSessions: async () => {},
        stopVaultBitwardenCLIUnlock: async () => {},
        cancelAllUserOperations: () => {},
        backupImportSelections: new WeakMap(),
        sshPrivateKeySelections: privateKeySelections,
        sshCertificateSelections: certificateSelections,
        mremoteImportAnalysis: new WeakMap(),
        mremoteImportSelections: new WeakMap(),
        vaultSshIpc: { closeAll: async () => {} },
        sealedSerial: { closeAll: async () => {} },
        sshBackend: {
          prepareForLock: () => {},
          closeAllSftp: () => {},
          cancelPendingConnections: () => {},
          setMcpLocked: async () => {},
        },
        webSurfaces: {
          cancelTunnelReconnects: () => webSurfaceActions.push('cancelTunnelReconnects'),
          hideAll: () => webSurfaceActions.push('hideAll'),
        },
        fortinetIPsecDrafts: new Map([[sender, { id: 'draft' }]]),
        nativeBackend: {
          send: async ({ action }: { action: string }) => nativeActions.push(action),
        },
        vaultWebIpc: { closeAll: async () => {} },
        vaultBackend: { stop: async () => {} },
        vaultLockMonitor: { deactivate: () => {} },
        vaultNotesDialog: { cancel: () => {} },
        vaultCredentialsDialog: { cancel: () => {} },
        vaultLinuxClipboard: { reset: async () => {} },
        vaultTunnelDialog: { cancel: async () => {} },
        vaultReauthenticationDialog: { cancel: async () => {} },
        vaultSharedDialog: { cancel: async () => {} },
        vaultCreateDialog: { active: false, cancel: async () => {} },
        vaultMigrationSetupDialog: { active: false, cancel: async () => {} },
        vaultOSMigrationDialog: { active: false, cancel: async () => {} },
        vaultSharedSetupDialog: { active: false, cancel: async () => {} },
        rdpClient: undefined,
        cancelPreparingRdpStarts: () => {},
      },
    );
    const hello = handlers.get('auth:hello-verify')!;
    const oldConfirmation = hello({ sender });
    await started;
    const queuedSettings =
      scenario === 'queued-settings'
        ? handlers.get('auth:update-settings')!({ sender }, {}).then(
            () => {
              throw new Error('settings changed during lock');
            },
            (error) => assert.match(error.message, /Authentication is required/),
          )
        : Promise.resolve();
    const locked = handlers.get('auth:lock')!({ sender });
    assert.equal(context.lockRequested, true);
    assert.deepEqual(nativeActions, ['tunnel.ipsec-clear', 'bitwarden.clear-session']);
    if (scenario === 'starting-verification') releaseHelloStart();
    else
      assert.equal(
        firstSignal?.aborted,
        true,
        'locking must cancel Hello before waiting for queued settings',
      );
    if (scenario === 'starting-verification')
      await assert.rejects(oldConfirmation, /locked during verification/);
    else assert.equal((await oldConfirmation).succeeded, false);
    await queuedSettings;
    await locked;
    assert.deepEqual(webSurfaceActions, ['cancelTunnelReconnects', 'hideAll']);
    assert.equal(privateKeySelections.has(sender), false);
    assert.equal(certificateSelections.has(sender), false);
    assert.equal(session.isAccessAllowed, false);
    assert.equal(context.activeHello, undefined);
    assert.equal(sender.listenerCount('destroyed'), 0);
    assert.equal(sender.listenerCount('did-start-loading'), 0);
    assert.equal(
      (await hello({ sender })).succeeded,
      true,
      'the new lock must allow a fresh verification',
    );
    assert.equal(session.isAccessAllowed, true);
    assert.equal(helloCalls, scenario === 'starting-verification' ? 1 : 2);
    if (scenario === 'confirmation') {
      let releaseLock!: () => void;
      let lockReady!: () => void;
      const lockStarted = new Promise<void>((resolve) => {
        lockReady = resolve;
      });
      const lockPause = new Promise<void>((resolve) => {
        releaseLock = resolve;
      });
      pauseNextEnsure = () => {
        lockReady();
        return lockPause;
      };
      const firstLock = handlers.get('auth:lock')!({ sender });
      await lockStarted;
      await handlers.get('auth:lock')!({ sender });
      assert.equal(context.lockRequested, true);
      await assert.rejects(hello({ sender }), /locked during verification/);
      releaseLock();
      await firstLock;
      assert.equal(session.isAccessAllowed, false);
    }
  }
});

test('app lock clears sessions while awaiting vault exit and never acknowledges an unconfirmed stop', async (t) => {
  const filename = 'wormhole-vault-lock-handler.js';
  const verifyCoverage = await measureHandlerCoverage(t, filename);
  const source = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8');
  const lockSource = source.slice(
    source.indexOf('function holdApplicationLock('),
    source.indexOf('function registerIpcHandlers('),
  );
  const handlerSource = source.slice(
    source.indexOf("ipcMain.handle('auth:lock'"),
    source.indexOf("ipcMain.handle('auth:hello-status'"),
  );
  for (const {
    confirmed,
    services,
    automatic = false,
    creating = false,
    sharedSetupActive = false,
    refreshError = false,
    sshConfirmed = true,
    serialConfirmed = true,
    vncConfirmed = true,
    rdpConfirmed = true,
    webConfirmed = true,
    bitwardenConfirmed = true,
    clipboardConfirmed = true,
  } of [
    { confirmed: true, services: 'running' },
    { confirmed: false, services: 'failing' },
    { confirmed: true, services: 'absent' },
    { confirmed: false, services: 'destroyed-window' },
    { confirmed: true, services: 'running', automatic: true },
    { confirmed: true, services: 'running', creating: true },
    { confirmed: true, services: 'running', sharedSetupActive: true },
    { confirmed: true, services: 'notification-failure', automatic: true },
    { confirmed: true, services: 'running', refreshError: true },
    { confirmed: true, services: 'running', sshConfirmed: false },
    { confirmed: true, services: 'running', serialConfirmed: false },
    { confirmed: true, services: 'running', vncConfirmed: false },
    { confirmed: true, services: 'running', rdpConfirmed: false },
    { confirmed: true, services: 'running', webConfirmed: false },
    { confirmed: true, services: 'running', bitwardenConfirmed: false },
    { confirmed: true, services: 'running', clipboardConfirmed: false },
  ]) {
    const session = new AuthSession();
    session.remember({ configured: !automatic }, true);
    let handler!: (event: { sender: object }) => Promise<void>;
    let completeStop!: () => void;
    const stop = new Promise<void>((resolve, reject) => {
      completeStop = () => (confirmed ? resolve() : reject(Error('private native diagnostic')));
    });
    let completeBitwarden!: () => void;
    const bitwardenStop = new Promise<void>((resolve, reject) => {
      completeBitwarden = () =>
        bitwardenConfirmed ? resolve() : reject(Error('private Bitwarden diagnostic'));
    });
    let hidden!: () => void;
    const surfacesHidden = new Promise<void>((resolve) => {
      hidden = resolve;
    });
    const cleared = new Set<string>();
    const sender = {
      isDestroyed: () => false,
      send: (channel: string) => {
        assert.equal(channel, 'vault:locked');
        if (services === 'notification-failure') throw Error('renderer disappeared');
      },
    };
    const mainWindow = { isDestroyed: () => services === 'destroyed-window', webContents: sender };
    const destroyedWindow = { isDestroyed: () => true };
    const auxiliaryWindow = { isDestroyed: () => false };
    const script = stripTypeScriptTypes(
      `let authLockRequested = false; let authLocksInProgress = 0; ${lockSource} ${handlerSource}; lockApplication`,
    );
    const automaticLock = runInNewContext(
      script,
      {
        ipcMain: {
          handle: (_channel: string, callback: typeof handler) => {
            handler = callback;
          },
        },
        activeHelloVerification:
          services === 'absent' ? undefined : { abort: () => cleared.add('hello') },
        authStateMutationQueue: automatic
          ? Promise.resolve().then(() => {
              session.remember({ configured: false }, true);
            })
          : Promise.reject(Error('previous mutation failed')),
        ensureAuthSession: async () => {
          assert.equal(automatic, false, 'vault lock must not open legacy SQL');
          assert.equal(
            creating || sharedSetupActive,
            false,
            'pending setup must not initialize legacy SQL',
          );
          if (refreshError) throw Error('legacy unavailable');
        },
        authSession: session,
        vaultBackend: { stop: () => stop, isVaultWorkspace: automatic },
        retireVaultUpdates: () => cleared.add('updates'),
        vaultLockMonitor: { deactivate: () => {} },
        vaultNotesDialog: { cancel: () => {} },
        vaultCredentialsDialog: { cancel: () => {} },
        vaultLinuxClipboard: {
          reset: async () => {
            cleared.add('clipboard');
            if (!clipboardConfirmed) throw Error('private clipboard diagnostic');
          },
        },
        vaultTunnelDialog: { cancel: async () => {} },
        vaultReauthenticationDialog: { cancel: async () => {} },
        vaultSharedDialog: { cancel: async () => {} },
        vaultCreateDialog: { active: creating, cancel: async () => {} },
        vaultMigrationSetupDialog: { active: false, cancel: async () => {} },
        vaultOSMigrationDialog: { active: false, cancel: async () => {} },
        vaultSharedSetupDialog: {
          active: sharedSetupActive,
          cancel: async () => {
            cleared.add('shared-setup');
          },
        },
        stopVaultRdpSessions: async () => {
          cleared.add('vault-rdp');
          if (!rdpConfirmed) throw Error('private RDP diagnostic');
        },
        stopVaultVncSessions: async () => {
          cleared.add('vnc');
          if (!vncConfirmed) throw Error('private VNC diagnostic');
        },
        stopVaultBitwardenCLIUnlock: () => {
          cleared.add('vault-bitwarden');
          return bitwardenStop;
        },
        cancelAllUserOperations: () => cleared.add('operations'),
        backupImportSelections: new WeakMap(),
        sshPrivateKeySelections: new WeakMap(),
        sshCertificateSelections: new WeakMap(),
        mremoteImportAnalysis: new WeakMap(
          services === 'absent' ? [] : [[sender, { abort: () => cleared.add('import') }]],
        ),
        mremoteImportSelections: new WeakMap(),
        vaultSshIpc: {
          closeAll: async () => {
            if (!sshConfirmed) throw Error('private SSH diagnostic');
          },
        },
        sealedSerial: {
          closeAll: async () => {
            cleared.add('serial');
            if (!serialConfirmed) throw Error('private serial diagnostic');
          },
        },
        sshBackend: {
          prepareForLock: () => cleared.add('ssh'),
          closeAllSftp: () => cleared.add('sftp'),
          cancelPendingConnections: () => cleared.add('connections'),
          setMcpLocked: async () => {
            cleared.add('mcp');
            if (services === 'failing') throw Error('MCP already stopped');
          },
        },
        clearFortinetIPsecDrafts: () => {},
        webSurfaces: { cancelTunnelReconnects: () => {}, hideAll: hidden },
        vaultWebIpc: {
          closeAll: async () => {
            cleared.add('web');
            if (!webConfirmed) throw Error('private web diagnostic');
          },
        },
        BrowserWindow: {
          fromWebContents: () => (services === 'absent' ? null : mainWindow),
          getAllWindows: () => [mainWindow, destroyedWindow, auxiliaryWindow],
        },
        windowCloseCoordinators: new WeakMap([
          [mainWindow, true],
          [destroyedWindow, true],
        ]),
        nativeWindowHandle: () => '123',
        nativeBackend:
          services === 'absent'
            ? undefined
            : {
                send: async () => {
                  cleared.add('bitwarden');
                  if (services === 'failing') throw Error('Backend already stopped');
                },
              },
        rdpClient:
          services === 'absent'
            ? undefined
            : {
                cancelPendingStarts: () => cleared.add('rdp-starts'),
                hideAll: async () => {
                  cleared.add('rdp');
                  if (services === 'failing') throw Error('RDP already stopped');
                },
              },
        cancelPreparingRdpStarts: () => cleared.add('rdp-preparing'),
      },
      { filename },
    );
    let settled = false;
    const result = (automatic ? automaticLock() : handler({ sender })).then(
      () => {
        settled = true;
        return undefined;
      },
      (error: Error) => {
        settled = true;
        return error.message;
      },
    );
    await Promise.race([
      surfacesHidden,
      result.then((error) => {
        throw Error(error ?? 'Lock finished before hiding the sessions.');
      }),
    ]);
    assert.equal(session.isAccessAllowed, false);
    assert.equal(settled, false);
    assert.deepEqual(
      [...cleared].sort(),
      [
        'clipboard',
        ...(automatic ? ['updates'] : []),
        'vnc',
        'vault-rdp',
        'serial',
        'web',
        'hello',
        'operations',
        'import',
        'ssh',
        'sftp',
        'shared-setup',
        'connections',
        'mcp',
        'bitwarden',
        'vault-bitwarden',
        'rdp-starts',
        'rdp',
        'rdp-preparing',
      ]
        .filter((name) => {
          if (services === 'absent')
            return !['hello', 'import', 'bitwarden', 'rdp-starts', 'rdp'].includes(name);
          if (services === 'destroyed-window') return !['rdp-starts', 'rdp'].includes(name);
          return true;
        })
        .sort(),
    );
    completeStop();
    await new Promise(setImmediate);
    assert.equal(settled, false, 'lock must wait for the Bitwarden worker');
    completeBitwarden();
    assert.equal(
      await result,
      !confirmed
        ? 'Vault shutdown could not be confirmed.'
        : !sshConfirmed
          ? 'SSH shutdown could not be confirmed.'
          : !serialConfirmed
            ? 'Serial shutdown could not be confirmed.'
            : !vncConfirmed
              ? 'VNC shutdown could not be confirmed.'
              : !rdpConfirmed
                ? 'RDP shutdown could not be confirmed.'
                : !webConfirmed
                  ? 'Web shutdown could not be confirmed.'
                  : !bitwardenConfirmed
                    ? 'Bitwarden CLI shutdown could not be confirmed.'
                    : !clipboardConfirmed
                      ? 'Protected content cleanup could not be confirmed.'
                      : refreshError
                        ? 'Authentication lock could not be confirmed.'
                        : undefined,
    );
    assert.equal(
      session.isAccessAllowed,
      false,
      'queued legacy settings cannot remove a vault lock',
    );
  }
  await verifyCoverage();
});

test('main vault lifecycle stops monitoring on every exit and avoids recursive cleanup', async (t) => {
  const filename = 'wormhole-vault-main-lifecycle.js';
  const verifyCoverage = await measureHandlerCoverage(t, filename);
  const source = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8');
  const initializer = source.slice(
    source.indexOf('const vaultLockMonitor ='),
    source.indexOf('const vaultCreateDialog ='),
  );
  for (const mode of ['normal', 'locking', 'quitting', 'failure']) {
    const security = {
      sequence: '1',
      workspace: 'default',
      user: 'default',
      os: 'default',
      effective: 'default',
      source: 'workspace',
    };
    let notify!: () => void;
    let catalogChanged!: () => void;
    let options: any;
    let deactivated = 0,
      activated = 0,
      locks = 0,
      cleanups = 0;
    const warnings: string[] = [];
    const delivered: string[][] = [];
    const changes: string[] = [];
    const desktopWindow = {
      isDestroyed: () => false,
      webContents: { isDestroyed: () => false, send: (...args: string[]) => delivered.push(args) },
    };
    const globals = {
      process: { platform: 'win32' },
      authLockRequested: false,
      isQuitting: false,
      nativeResourceShutdownPromise: undefined,
      vaultMigrationBoot: {},
      BrowserWindow: { getAllWindows: () => [desktopWindow] },
      windowCloseCoordinators: new Set([desktopWindow]),
      vaultWebConnections: { verifyViews: async () => changes.push('web') },
      sealedSerial: { verifySharedUse: async () => changes.push('serial') },
      vaultCrashCapture: { apply: (profile: string) => changes.push('crash-' + profile) },
      vaultWindowPolicy: {
        apply: (profile: string) => changes.push('window-' + profile),
        requiresContentProtection: false,
      },
      retireVaultUpdates: () => changes.push('retire-updates'),
      VaultBackendHost,
      vaultCreateDialog: { active: false },
      vaultMigrationSetupDialog: { active: false },
      vaultOSMigrationDialog: { active: false },
      vaultSharedSetupDialog: { active: false },
      VaultLockMonitor: class {
        constructor(value: unknown) {
          options = value;
        }
        activate(value: unknown) {
          assert.deepEqual(value, security);
          activated++;
        }
        deactivate() {
          deactivated++;
        }
      },
      VaultBackendClient: class {
        constructor(value: { onUnavailable(): void; onSharedCatalogChanged(): void }) {
          notify = value.onUnavailable;
          catalogChanged = value.onSharedCatalogChanged;
        }
        status() {
          return Promise.resolve({});
        }
        security() {
          return Promise.resolve(security);
        }
        unlock() {
          return Promise.resolve({ unlocked: true, lockedMemory: true });
        }
        retired = false;
        lock() {
          if (!this.retired) {
            this.retired = true;
            notify();
          }
          return Promise.resolve();
        }
      },
      rememberAuthState: () => {},
      vaultAuthState: () => ({ configured: true }),
      authSession: {
        lock: () => {
          locks++;
        },
      },
      powerMonitor: {
        getSystemIdleTime: () => 123,
        getSystemIdleState: (threshold: number) => {
          assert.equal(threshold, 900);
          return 'active';
        },
      },
      backendPath: () => 'backend',
      wormholeDatabasePath: () => 'workspace',
      electronUserDataPath: () => 'user-data',
      lockApplication: async () => {
        cleanups++;
        if (mode === 'failure') throw Error('private cleanup diagnostic');
      },
      console: { warn: (message: string) => warnings.push(message) },
    };
    const main = runInNewContext(
      stripTypeScriptTypes(`${initializer}; ({ vaultBackend, requestAutomaticVaultLock })`),
      globals,
      { filename },
    );
    main.requestAutomaticVaultLock();
    assert.equal(cleanups, 0, 'power notifications must not create an owner');
    await main.vaultBackend.status();
    notify();
    await new Promise(setImmediate);
    assert.equal(locks, 0, 'metadata-only exits cannot lock legacy workspaces');
    assert.equal(options.idleSeconds(), 123);
    assert.equal(options.idleState(900), 'active');
    assert.deepEqual(await options.security(), security);
    await main.vaultBackend.unlock({
      vaultId: '11111111-1111-4111-8111-111111111111',
      slotId: '22222222-2222-4222-8222-222222222222',
      kind: 'password',
      factor: new Uint8Array([1]),
    });
    assert.equal(activated, 1);
    options.applyProfile('standard', 'refresh');
    options.profileChanged();
    catalogChanged();
    assert.deepEqual(delivered, [['vault:profile-changed'], ['vault:shared-catalog-changed']]);
    assert.deepEqual(changes, [
      'crash-standard',
      'retire-updates',
      'window-standard',
      'web',
      'serial',
    ]);
    globals.authLockRequested = mode === 'locking';
    globals.isQuitting = mode === 'quitting';
    await main.vaultBackend.stop();
    assert.equal(deactivated, 1);
    assert.equal(locks, 2);
    assert.equal(cleanups, mode === 'locking' || mode === 'quitting' ? 0 : 1);
    await options.lock();
    assert.ok(
      warnings.every(
        (message) => message === '[Wormhole] Vault lock cleanup could not be confirmed.',
      ),
    );
    assert.equal(warnings.length, mode === 'failure' ? 2 : 0);
  }
  await verifyCoverage();
});

test('lock holds deny access across settings changes and release independently', () => {
  const session = new AuthSession();
  session.remember({ configured: false }, true);
  const epoch = session.authorizationEpoch;
  let unlocks = 0;
  session.onUnlocked(() => {
    unlocks++;
  });
  const first = session.holdLock();
  const second = session.holdLock();
  session.remember({ configured: false }, true);
  assert.equal(session.isAccessAllowed, false);
  assert.throws(() => session.requireUnlocked(), /Authentication is required/);
  assert.throws(() => session.markUnlocked(), /locked during verification/);
  first();
  first();
  assert.equal(session.isAccessAllowed, false);
  session.remember({ configured: true }, true);
  session.lock();
  second();
  second();
  assert.equal(session.isAccessAllowed, false);
  assert.equal(unlocks, 0);
  assert.throws(() => session.markUnlocked(epoch), /locked during verification/);
  session.markUnlocked();
  assert.equal(session.isAccessAllowed, true);
  assert.equal(unlocks, 1);
});

test('configured authentication starts locked until a native verification succeeds', () => {
  const session = new AuthSession();

  assert.throws(() => session.requireUnlocked(), /state is not initialized/);
  assert.equal(session.isAccessAllowed, false);
  session.remember({ configured: true }, false);
  assert.throws(() => session.requireUnlocked(), /Authentication is required/);
  assert.equal(session.isAccessAllowed, false);

  session.markUnlocked();
  assert.doesNotThrow(() => session.requireUnlocked());
  assert.equal(session.isAccessAllowed, true);
});

test('locking a configured session blocks workspace access again', () => {
  const session = new AuthSession();

  session.remember({ configured: true }, true);
  const epoch = session.authorizationEpoch;
  session.lock();
  assert.equal(session.authorizationEpoch, epoch + 1);
  session.remember({ configured: true }, false);
  assert.throws(() => session.requireUnlocked(), /Authentication is required/);
  assert.equal(session.isAccessAllowed, false);
  assert.equal(session.authorizationEpoch, epoch + 1);
});

test('verification started before a new lock cannot reopen the session', () => {
  for (const initiallyUnlocked of [true, false]) {
    const session = new AuthSession();
    session.remember({ configured: true }, initiallyUnlocked);
    const verificationEpoch = session.authorizationEpoch;
    session.lock();
    assert.throws(() => session.markUnlocked(verificationEpoch), /locked during verification/);
    assert.equal(session.isAccessAllowed, false);
    session.markUnlocked(session.authorizationEpoch);
    assert.equal(session.isAccessAllowed, true);
  }
});

test('an authorized-to-locked settings transition invalidates in-flight work', () => {
  const session = new AuthSession();

  session.remember({ configured: false }, false);
  const epoch = session.authorizationEpoch;
  session.remember({ configured: true }, false);

  assert.equal(session.authorizationEpoch, epoch + 1);
  assert.equal(session.isAccessAllowed, false);
});

test('authorized settings transitions preserve the current unlocked session', () => {
  const session = new AuthSession();

  session.remember({ configured: false }, false);
  session.remember({ configured: true }, true);
  assert.doesNotThrow(() => session.requireUnlocked());

  session.remember({ configured: true }, false);
  assert.doesNotThrow(() => session.requireUnlocked());
});

test('a newly enabled configuration starts locked after a disabled transition', () => {
  const session = new AuthSession();

  session.remember({ configured: true }, true);
  session.remember({ configured: false }, false);
  session.remember({ configured: true }, false);
  assert.throws(() => session.requireUnlocked(), /Authentication is required/);
});

test('unlock listeners fire once when access crosses the locked boundary', () => {
  const session = new AuthSession();
  let notifications = 0;
  const unsubscribe = session.onUnlocked(() => notifications++);

  session.remember({ configured: true }, false);
  assert.equal(notifications, 0);

  session.markUnlocked();
  session.markUnlocked();
  assert.equal(notifications, 1);

  session.lock();
  session.markUnlocked();
  assert.equal(notifications, 2);

  unsubscribe();
  session.lock();
  session.markUnlocked();
  assert.equal(notifications, 2);
});
