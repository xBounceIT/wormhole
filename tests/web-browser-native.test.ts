import { tunnelClosedMessage } from '../electron/tunnel-failure.ts';
import { coverageThreshold } from '../scripts/test-coverage.ts';
import { parseVaultWebRequest } from '../electron/vault-web-open.ts';
import assert from 'node:assert/strict';
import {
  BrowserBookmarkIcons,
  bookmarkIconKey,
  bookmarkIconPng,
  bookmarkIconSrc,
} from '../electron/browser-bookmark-icons.ts';
import { EventEmitter } from 'node:events';
import { readFileSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import test, { before, after } from 'node:test';
import { Session as InspectorSession } from 'node:inspector/promises';
import vm from 'node:vm';
import { createHash, createHmac, randomUUID } from 'node:crypto';
import { rootCertificates } from 'node:tls';
import {
  WebBrowserTabs,
  webBrowserTabLimit,
  resolveWebBrowserAddress,
  bookmarkableBrowserURL,
  isAbortedWebNavigation,
  isWebBrowserRouteRequestAllowed,
  fetchWebBrowserFavicon,
  fetchDocumentFavicon,
  browserHttpFailure,
  browserNetworkFailure,
  webBrowserFaviconUrlLimit,
} from '../electron/web-browser-tabs.ts';
import {
  browserCertificateFailure,
  browserCertificateURL,
} from '../electron/web-browser-certificate.ts';
import { WebSessionAttemptTracker } from '../electron/web-session-attempt.ts';
import { adjustWebZoom } from '../electron/web-zoom.ts';
import { TunnelLeaseRegistry } from '../electron/tunnel-lease-registry.ts';
import { assertTunnelRouteUnchanged } from '../electron/tunnel-route-snapshot.ts';
import {
  applyWebTunnelProxy,
  blockedWebTunnelProxy,
  parseWebTunnelSocksPort,
  WebTunnelProxy,
  type WebTunnelEndpoint,
} from '../electron/web-tunnel-endpoint.ts';
import { KeyedSingleFlight } from '../electron/keyed-single-flight.ts';
import { KeyedTaskTracker } from '../electron/keyed-task-tracker.ts';
import { ExtensionMutationGuard } from '../electron/extension-mutation-guard.ts';
import {
  BitwardenStorageCheckpointError,
  checkpointBitwardenStorageBeforeClose,
} from '../electron/bitwarden-storage-sync.ts';
import { describeBitwardenBrowserFailure } from '../electron/bitwarden-popup-lifecycle.ts';
import {
  buildBitwardenBrowserContext,
  buildBitwardenPersistentRouteKey,
  getBitwardenBrowserPartition,
} from '../electron/bitwarden-browser-profile.ts';
import { getInSessionNavigationUrl } from '../electron/web-new-window-navigation.ts';
import {
  createBitwardenActiveTabContext,
  selectBitwardenTabRegistrationPartition,
} from '../electron/bitwarden-active-tab-bridge.ts';

let profiler: InspectorSession | undefined;
before(async () => {
  if (process.execArgv.includes('--experimental-test-coverage') || process.env.NODE_V8_COVERAGE)
    return;
  profiler = new InspectorSession();
  profiler.connect();
  await profiler.post('Profiler.enable');
  await profiler.post('Profiler.startPreciseCoverage', { callCount: true, detailed: true });
});
after(async () => {
  if (!profiler) return;
  try {
    const coverage = await profiler.post('Profiler.takePreciseCoverage');
    const methods = new Set([
      'open',
      'watchVaultOwner',
      'forgetVaultOwner',
      'stopVaultSessions',
      'releaseTunnel',
      'closeForOwner',
      'closeForWindow',
      'acquireTunnelRoute',
      'setBounds',
      'capturePreview',
      'command',
      'bookmarkDraft',
      'browserNavigationUrl',
      'addBrowserTab',
      'showBrowserTab',
      'destroyBrowserTab',
      'closeVaultContents',
      'closeVaultView',
      'closeForContents',
      'backendStopped',
      'configureWebContents',
      'observeBrowserRequests',
      'failBrowserTab',
      'sendEvent',
      'openExtensionTabInSession',
      'ensureChromeExtensionApis',
      'retireBitwardenProfile',
      'retireTemporarySession',
      'isBitwardenProfileUnused',
      'describeWebNavigationError',
      'describeWebLoadFailure',
    ]);
    const blocks = new Map<string, number>();
    const previewBlocks = new Map<string, number>();
    const errorBlocks = new Map<string, number>();
    const vaultBlocks = new Map<string, number>();
    for (const script of coverage.result.filter((item) =>
      ['wormhole-web-browser-native.js', 'wormhole-web-browser-errors.js'].includes(item.url),
    )) {
      const scopes = script.functions
        .filter((fn) => methods.has(fn.functionName))
        .map((fn) => fn.ranges[0]);
      const previewScopes = script.functions
        .filter((fn) => ['setBounds', 'capturePreview'].includes(fn.functionName))
        .map((fn) => fn.ranges[0]);
      const vaultScopes = script.functions
        .filter((fn) =>
          [
            'open',
            'stopVaultSessions',
            'releaseTunnel',
            'closeForOwner',
            'closeForContents',
            'closeVaultView',
            'destroyBrowserTab',
          ].includes(fn.functionName),
        )
        .map((fn) => fn.ranges[0]);
      for (const fn of script.functions) {
        if (
          !scopes.some(
            (scope) =>
              fn.ranges[0].startOffset >= scope.startOffset &&
              fn.ranges[0].endOffset <= scope.endOffset,
          )
        )
          continue;
        for (const range of fn.ranges) {
          const key = `${script.url}:${range.startOffset}:${range.endOffset}`;
          blocks.set(key, (blocks.get(key) ?? 0) + range.count);
          if (
            vaultScopes.some(
              (scope) =>
                range.startOffset >= scope.startOffset && range.endOffset <= scope.endOffset,
            )
          )
            vaultBlocks.set(key, (vaultBlocks.get(key) ?? 0) + range.count);
          if (script.url === 'wormhole-web-browser-errors.js')
            errorBlocks.set(key, (errorBlocks.get(key) ?? 0) + range.count);
          if (
            previewScopes.some(
              (scope) =>
                range.startOffset >= scope.startOffset && range.endOffset <= scope.endOffset,
            )
          ) {
            previewBlocks.set(key, (previewBlocks.get(key) ?? 0) + range.count);
          }
        }
      }
    }
    assert.ok(blocks.size > 0);
    const vaultPercent =
      (100 * [...vaultBlocks.values()].filter((n) => n > 0).length) / vaultBlocks.size;
    console.log(`Modified vault browser methods: V8 block coverage ${vaultPercent.toFixed(2)}%`);
    assert.ok(vaultPercent >= coverageThreshold);
    const percent = (100 * [...blocks.values()].filter((value) => value > 0).length) / blocks.size;
    console.log(`Native browser handlers: V8 block coverage ${percent.toFixed(2)}%`);
    const previewPercent =
      (100 * [...previewBlocks.values()].filter((value) => value > 0).length) / previewBlocks.size;
    console.log(`Native overlay preview: V8 block coverage ${previewPercent.toFixed(2)}%`);
    const errorPercent =
      (100 * [...errorBlocks.values()].filter((value) => value > 0).length) / errorBlocks.size;
    console.log(`Native navigation errors: V8 block coverage ${errorPercent.toFixed(2)}%`);
    await profiler.post('Profiler.stopPreciseCoverage');
  } finally {
    profiler.disconnect();
  }
});

// Run the production native controller, replacing only Electron and the Go transport.
// Real React/Chromium interaction is covered separately in web-browser.test.ts.
function browserHarness({
  socks = '127.0.0.1:1080',
  active = true,
  vault = undefined as any,
  proxySet = Promise.resolve(),
  reloadProxy = async () => {},
} = {}) {
  const source = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8');
  const start = source.indexOf('class WebSurfaceManager');
  const end = source.indexOf('function clampWindowDimension', start);
  const code = stripTypeScriptTypes(
    `${source.slice(start, end).replace("const { ElectronChromeExtensions } = await import('electron-chrome-extensions');", 'const { ElectronChromeExtensions } = globalThis;')}; globalThis.Manager = WebSurfaceManager;`,
    { mode: 'transform' },
  );
  const sessions = new Map<string, Record<string, unknown>>();
  const releases: string[] = [],
    acquisitions: unknown[] = [],
    events: any[] = [],
    menus: any[] = [],
    copiedLinks: string[] = [];
  const diagnostics: unknown[][] = [];
  const authSession = { authorizationEpoch: 1, isAccessAllowed: true };
  const fromPartition = (partition: string) => {
    if (!sessions.has(partition))
      sessions.set(partition, {
        setProxy: async (proxy: unknown) => {
          await proxySet;
          sessions.get(partition)!.proxy = proxy;
        },
        forceReloadProxyConfig: reloadProxy,
        closeAllConnections: async () => {
          sessions.get(partition)!.connectionsClosed = true;
        },
        isPersistent: () => partition.startsWith('persist:'),
        clearStorageData: async () => {
          sessions.get(partition)!.storageCleared = true;
        },
        clearCache: async () => {
          sessions.get(partition)!.cacheCleared = true;
        },
        setPermissionRequestHandler(handler: unknown) {
          sessions.get(partition)!.permissionRequest = handler;
        },
        setPermissionCheckHandler(handler: unknown) {
          sessions.get(partition)!.permissionCheck = handler;
        },
        fetch: async () => new Response(null, { status: 404 }),
        webRequest: {
          onBeforeSendHeaders(handler: unknown) {
            sessions.get(partition)!.requestHeaders = handler;
          },
          onBeforeRequest(handler: unknown) {
            sessions.get(partition)!.requestFilter = handler;
          },
          onCompleted(handler: unknown) {
            sessions.get(partition)!.responseObserver = handler;
          },
          onErrorOccurred(handler: unknown) {
            sessions.get(partition)!.networkObserver = handler;
          },
        },
      });
    return sessions.get(partition)!;
  };
  let nextContentsId = 0;
  class Contents extends EventEmitter {
    readonly id = ++nextContentsId;
    url = '';
    title = '';
    destroyed = false;
    loading = false;
    back = false;
    forward = false;
    reloads = 0;
    zoomFactor = 1;
    policy = '';
    editing: string[] = [];
    opens: (details: { url: string }) => any;
    session: Record<string, unknown>;
    navigationHistory = {
      canGoBack: () => this.back,
      canGoForward: () => this.forward,
      goBack: () => {
        this.back = false;
      },
      goForward: () => {
        this.forward = false;
      },
    };
    constructor(partition = '') {
      super();
      this.session = fromPartition(partition);
    }
    setWindowOpenHandler(handler: Contents['opens']) {
      this.opens = handler;
    }
    setWebRTCIPHandlingPolicy(policy: string) {
      this.policy = policy;
    }
    isDestroyed() {
      return this.destroyed;
    }
    isLoading() {
      return this.loading;
    }
    isLoadingMainFrame() {
      return this.loading;
    }
    getURL() {
      return this.url;
    }
    getTitle() {
      return this.title;
    }
    focus() {}
    undo() {
      this.editing.push('undo');
    }
    redo() {
      this.editing.push('redo');
    }
    cut() {
      this.editing.push('cut');
    }
    copy() {
      this.editing.push('copy');
    }
    paste() {
      this.editing.push('paste');
    }
    selectAll() {
      this.editing.push('select-all');
    }
    getZoomFactor() {
      return this.zoomFactor;
    }
    setZoomFactor(factor: number) {
      this.zoomFactor = factor;
    }
    async loadURL(url: string) {
      this.emit('did-start-navigation', { isMainFrame: true, isSameDocument: false });
      this.loading = true;
      this.emit('did-start-loading');
      this.url = url;
      this.title = url === 'about:blank' ? '' : new URL(url).hostname;
      this.loading = false;
      this.emit('did-navigate', {}, url, 200);
      this.emit('did-finish-load');
      this.emit('did-stop-loading');
    }
    reload() {
      this.reloads++;
      this.emit('did-start-loading');
    }
    stop() {
      this.loading = false;
    }
    close() {
      this.destroyed = true;
      this.emit('destroyed');
    }
    send(_channel: string, event: unknown) {
      events.push(event);
    }
  }
  class View {
    webContents: Contents;
    visible = false;
    visibilityChanges: boolean[] = [];
    boundsChanges: unknown[] = [];
    bounds: unknown;
    borderRadius = 0;
    constructor(options: any) {
      this.webContents = options.webContents ?? new Contents(options.webPreferences.partition);
    }
    setBounds(bounds: unknown) {
      this.bounds = bounds;
      this.boundsChanges.push(bounds);
    }
    getBounds() {
      return this.bounds ?? { x: 0, y: 0, width: 1, height: 1 };
    }
    setBorderRadius(radius: number) {
      this.borderRadius = radius;
    }
    setVisible(value: boolean) {
      this.visible = value;
      this.visibilityChanges.push(value);
    }
    getVisible() {
      return this.visible;
    }
  }
  const children = new Set<View>();
  const owner = Object.assign(new EventEmitter(), {
    id: 1,
    isDestroyed: () => false,
    webContents: new Contents(),
    contentView: {
      addChildView: (view: View) => children.add(view),
      removeChildView: (view: View) => children.delete(view),
    },
  });
  const backend = {
    acquireTunnelRoute: async (request: any) => {
      acquisitions.push(request);
      return {
        active,
        socksEndpoint: socks,
        configuredTunnelId: request.nodeId ? 'vpn-saved' : (request.tunnelConfigId ?? ''),
        tunnel: { name: 'Office', kind: 'WireGuard' },
      };
    },
    bindTunnelForwarder: async () => ({ host: '127.0.0.1', port: 53001 }),
  };
  const sandbox = {
    BrowserBookmarkIcons,
    bookmarkIconKey,
    bookmarkIconPng,
    bookmarkIconSrc,
    WebBrowserTabs,
    browserCertificateFailure,
    browserCertificateURL,
    webBrowserTabLimit,
    WebSessionAttemptTracker,
    TunnelLeaseRegistry,
    assertTunnelRouteUnchanged,
    applyWebTunnelProxy,
    blockedWebTunnelProxy,
    parseWebTunnelSocksPort,
    WebTunnelProxy,
    getBrowserRelayBackend: () => ({
      openWebTunnelEndpoint: async (_onExit: () => void) => ({
        port: 53001,
        onExit: _onExit,
        upstream: undefined as number | undefined,
        closed: false,
        async connect(port: number) {
          this.upstream = port;
        },
        async disconnect() {
          this.upstream = undefined;
        },
        async close() {
          await this.disconnect();
          this.closed = true;
        },
      }),
    }),
    KeyedSingleFlight,
    KeyedTaskTracker,
    ExtensionMutationGuard,
    BitwardenStorageCheckpointError,
    checkpointBitwardenStorageBeforeClose,
    describeBitwardenBrowserFailure,
    waitForBitwardenBackgroundStorage: async () => {},
    readBitwardenStorageRevision: async () => 0,
    getInSessionNavigationUrl,
    createBitwardenActiveTabContext,
    selectBitwardenTabRegistrationPartition,
    resolveWebBrowserAddress,
    bookmarkableBrowserURL,
    isAbortedWebNavigation,
    isWebBrowserRouteRequestAllowed,
    fetchWebBrowserFavicon,
    fetchDocumentFavicon,
    browserHttpFailure,
    browserNetworkFailure,
    webBrowserFaviconUrlLimit,
    AbortController,
    AbortSignal,
    clipboard: { writeText: (text: string) => copiedLinks.push(text) },
    Menu: class {
      items: any[];
      static buildFromTemplate(items: any[]) {
        const menu = new this();
        menu.items = items;
        return menu;
      }
      append(item: any) {
        this.items.push(item);
      }
      popup() {
        menus.push(this);
      }
    },
    adjustWebZoom,
    buildBitwardenBrowserContext,
    buildBitwardenPersistentRouteKey,
    getBitwardenBrowserPartition,
    createHash,
    createHmac,
    randomUUID,
    URL,
    console,
    tunnelClosedMessage,
    recordDiagnostic: (...args: unknown[]) => diagnostics.push(args),
    reportWarning: (message: string) => diagnostics.push(['WRN', message]),
    setImmediate,
    setTimeout,
    clearTimeout,
    clearInterval,
    WebContentsView: View,
    authSession,
    isAuthorizationEpochCurrent: (epoch: number) =>
      authSession.isAccessAllowed && authSession.authorizationEpoch === epoch,
    electronSession: { fromPartition },
    electronNet: {
      request: (options: any) => {
        const request: any = new EventEmitter();
        const controller = new AbortController();
        request.abort = () => {
          if (!controller.signal.aborted) {
            controller.abort();
            request.emit('abort');
            request.emit('close');
          }
        };
        request.end = async () => {
          try {
            const response = await options.session.fetch(options.url, {
              signal: controller.signal,
              credentials:
                options.credentials === 'same-origin'
                  ? new URL(options.url).origin === options.origin
                    ? 'include'
                    : 'omit'
                  : options.credentials,
              redirect: options.redirect,
            });
            if (controller.signal.aborted) return;
            const incoming: any = Object.assign(new EventEmitter(), {
              statusCode: response.status,
              headers: Object.fromEntries([...response.headers]),
            });
            request.emit('response', incoming);
            if (controller.signal.aborted) return;
            const data = new Uint8Array(await response.arrayBuffer());
            if (controller.signal.aborted) return;
            incoming.emit('data', data);
            incoming.emit('end');
            request.emit('close');
          } catch (error) {
            request.emit('error', error);
          }
        };
        return request;
      },
    },
    vaultID: (value: unknown) => typeof value === 'string' && /^[0-9a-f-]{36}$/.test(value),
    parseVaultWebRequest,
    validateWebTarget: (value: unknown) => value,
    nativeImage: {
      createFromBuffer: (bytes: Buffer) => ({
        isEmpty: () => false,
        getSize: () => ({ width: 1, height: 1 }),
        toPNG: () => bytes,
      }),
    },
    runBackend: async (action: string, request: any) =>
      action === 'browser-bookmark-icons-read'
        ? null
        : action === 'extension-read'
          ? { enabled: false }
          : {
              url: request.nodeId ? 'https://saved.internal/' : request.address,
              host: new URL(request.nodeId ? 'https://saved.internal/' : request.address).hostname,
              port: 443,
              protocol: 'https',
              ignoreCertErrors: request.ignoreCertErrors ?? false,
              tunnelConfigId: request.nodeId ? 'vpn-saved' : request.tunnelConfigId,
            },
    getNativeBackend: () => backend,
    releaseNativeTunnelLease: async (lease: string, beforeRelease?: Promise<void>) => {
      if (beforeRelease) await beforeRelease;
      releases.push(lease);
    },
    afterBitwardenPopupInputEvent: async (operation: () => Promise<void>) => operation(),
    describeWebNavigationError: () => 'Navigation failed',
    describeWebLoadFailure: () => 'Target unavailable',
    webMaxUrlLength: 4096,
    bitwardenExtensionHostMaxListeners: 100,
    isQuitting: false,
    authLockRequested: false,
    ElectronChromeExtensions: class {
      options: any;
      constructor(options: any) {
        this.options = options;
      }
      addTab() {}
      removeTab(contents: unknown) {
        this.options.removeTab(contents);
      }
      selectTab() {}
    },
  };
  const context = vm.createContext(sandbox);
  vm.runInContext(code, context, { filename: 'wormhole-web-browser-native.js' });
  const manager = new (context as any).Manager(vault);
  const open = (
    sessionId = 'browser-1',
    tunnelConfigId: string | undefined = 'vpn-1',
    extra: { nodeId?: string; [key: string]: unknown } = {},
  ) =>
    manager.open(owner, {
      sessionId,
      attempt: 1,
      protocol: 'https',
      address: 'https://router.internal/',
      tunnelConfigId: extra.nodeId ? undefined : tunnelConfigId,
      ...extra,
    });
  const command = (operation: string, extra = {}, sessionId = 'browser-1') =>
    manager.command(owner, { sessionId, operation, ...extra });
  return {
    manager,
    open,
    command,
    owner,
    sessions,
    acquisitions,
    releases,
    events,
    children,
    authSession,
    backend,
    sandbox,
    menus,
    copiedLinks,
    diagnostics,
  };
}

test('blank browser launch has no saved target, route, or certificate exception', async () => {
  const h = browserHarness();
  h.sandbox.runBackend = async () => {
    throw new Error('Blank launch must not call Go.');
  };
  const result = await h.manager.open(h.owner, { sessionId: 'browser-1', attempt: 1, blank: true });
  const tabId = result.browser.activeTabId;
  assert.equal(result.url, 'about:blank');
  assert.equal(result.browser.route, 'direct');
  assert.equal(h.acquisitions.length, 0);
  assert.equal([...h.children][0].webContents.listenerCount('certificate-error'), 1);
  assert.throws(() => h.manager.bookmarkDraft(h.owner, 'browser-1', tabId));
  await h.command('navigate', { url: 'http://site.test:8080/a?code=fixture#fragment' });
  const draft = h.manager.bookmarkDraft(h.owner, 'browser-1', tabId);
  assert.equal(draft.url, 'http://site.test:8080/a');
  assert.equal(draft.tunnelConfigId, undefined);
  await h.command('new-tab');
  assert.throws(() => h.manager.bookmarkDraft(h.owner, 'browser-1', tabId), /tab changed/);
});

test('saved web connections request their VPN route before resolving a slow target', async () => {
  const h = browserHarness();
  const runBackend = h.sandbox.runBackend;
  let finishRoute!: (value: any) => void;
  let resolveTarget!: () => void;
  let targetStarted = false;
  h.backend.acquireTunnelRoute = async (request: unknown) => {
    h.acquisitions.push(request);
    return new Promise((resolve) => {
      finishRoute = resolve;
    });
  };
  h.sandbox.runBackend = async (action: string, request: any) => {
    if (action === 'web-target') {
      targetStarted = true;
      await new Promise<void>((resolve) => {
        resolveTarget = resolve;
      });
    }
    return runBackend(action, request);
  };
  const pending = h.open('browser-1', undefined, { nodeId: 'saved' });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(h.acquisitions.length, 1);
  assert.equal(targetStarted, false);
  finishRoute({ active: true, socksEndpoint: '127.0.0.1:1080', configuredTunnelId: 'vpn-saved' });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(targetStarted, true);
  assert.equal(h.children.size, 0);
  resolveTarget();
  await pending;
  h.manager.close('browser-1');

  const failed = browserHarness();
  failed.sandbox.runBackend = async () => {
    throw new Error('target unavailable');
  };
  await assert.rejects(
    failed.open('browser-1', undefined, { nodeId: 'saved' }),
    /target unavailable/,
  );
  assert.equal(failed.releases.length, 1);
  assert.equal(failed.children.size, 0);

  const locked = browserHarness();
  let targetCalls = 0;
  locked.backend.acquireTunnelRoute = async () => {
    locked.authSession.authorizationEpoch++;
    return { active: true, socksEndpoint: '127.0.0.1:1080' };
  };
  locked.sandbox.runBackend = async () => {
    targetCalls++;
  };
  await assert.rejects(locked.open('browser-1', undefined, { nodeId: 'saved' }), /superseded/);
  assert.equal(targetCalls, 0);
  assert.equal(locked.releases.length, 1);
});

test('native tunnel acquisition bounds display metadata and preserves backend failures', async () => {
  const source = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8');
  const start = source.indexOf('  async acquireTunnelRoute(');
  const end = source.indexOf('  async bindTunnelForwarder(', start);
  const context = vm.createContext({ tunnelTestTimeoutMs: 1000 });
  vm.runInContext(
    stripTypeScriptTypes(
      `class Backend { ${source.slice(start, end)} }; globalThis.Backend = Backend;`,
      { mode: 'transform' },
    ),
    context,
    { filename: 'wormhole-web-browser-native.js' },
  );
  const backend = new (context as any).Backend();
  const watched: string[] = [];
  backend.tunnelFailures = { watch: (id: string) => watched.push(id) };
  for (const response of [
    {
      ok: true,
      tunnelActive: true,
      socksEndpoint: '127.0.0.1:1080',
      tunnelName: 'Office',
      tunnelKind: 'OpenVPN',
      configuredTunnelId: 'vpn-native',
    },
    { ok: true, tunnelName: 'N'.repeat(500), tunnelKind: 'K'.repeat(500) },
    { ok: true, tunnelName: 42, tunnelKind: null },
  ]) {
    backend.send = async () => response;
    const result = await backend.acquireTunnelRoute({ leaseId: 'lease' });
    assert.equal(
      result.tunnel.name,
      typeof response.tunnelName === 'string' ? response.tunnelName.slice(0, 256) : '',
    );
    assert.equal(
      result.tunnel.kind,
      typeof response.tunnelKind === 'string' ? response.tunnelKind.slice(0, 128) : '',
    );
    assert.equal(result.active, response.tunnelActive === true);
    assert.equal(result.configuredTunnelId, response.configuredTunnelId);
  }
  for (const error of ['Gateway unavailable', undefined]) {
    backend.send = async () => ({ ok: false, error });
    await assert.rejects(backend.acquireTunnelRoute({ leaseId: 'lease' }), {
      message: error || 'Could not establish the VPN tunnel.',
    });
  }
  assert.equal(watched.length, 5);
});

test('invalid Quick Connect web targets never authenticate or start a VPN', async () => {
  const h = browserHarness();
  h.sandbox.runBackend = async () => {
    throw new Error('web address is invalid');
  };
  await assert.rejects(h.open(), /web address is invalid/);
  assert.equal(h.acquisitions.length, 0);
  assert.equal(h.children.size, 0);
});

test('saved web targets cannot change their required VPN while the route prompt is pending', async () => {
  for (const prior of [
    { configuredTunnelId: '', active: false, socksEndpoint: '' },
    { configuredTunnelId: 'vpn-old', active: false, socksEndpoint: '' },
    { configuredTunnelId: 'vpn-old', active: true, socksEndpoint: '127.0.0.1:1080' },
    { configuredTunnelId: 'vpn-old', active: true, socksEndpoint: '' },
  ]) {
    const h = browserHarness();
    let finishRoute!: (route: typeof prior) => void;
    h.backend.acquireTunnelRoute = async () =>
      new Promise((resolve) => {
        finishRoute = resolve;
      });
    const pending = h.open('browser-1', undefined, { nodeId: 'saved' });
    const rejected = assert.rejects(pending, /VPN route.*(changed|matches)/);
    await new Promise((resolve) => setImmediate(resolve));
    const runBackend = h.sandbox.runBackend;
    h.sandbox.runBackend = async (action: string, request: any) => {
      const result = await runBackend(action, request);
      return action === 'web-target'
        ? {
            ...result,
            url: 'https://changed.internal/',
            host: 'changed.internal',
            tunnelConfigId: 'vpn-new',
          }
        : result;
    };
    finishRoute(prior);
    await rejected;
    assert.equal(h.children.size, 0);
    assert.equal(h.releases.length, 1);
  }
});

test('disabled saved web routes remain direct even with an unused VPN configured', async () => {
  const h = browserHarness();
  h.backend.acquireTunnelRoute = async () => ({
    active: false,
    socksEndpoint: '',
    configuredTunnelId: '',
  });
  const runBackend = h.sandbox.runBackend;
  h.sandbox.runBackend = async (action: string, request: any) => {
    const result = await runBackend(action, request);
    return action === 'web-target' ? { ...result, tunnelConfigId: undefined } : result;
  };
  const target = await h.open('browser-1', undefined, { nodeId: 'saved' });
  assert.equal(target.proxyUrl, undefined);
  assert.equal(h.releases.length, 1);
  h.manager.close('browser-1');
});

test('browser route metadata survives tab commands for saved and temporary connections', async () => {
  for (const socks of ['127.0.0.1:1080', '']) {
    for (const extra of [{}, { nodeId: 'saved-web' }]) {
      const h = browserHarness({ socks });
      const target = await h.open('browser-1', 'vpn-1', extra);
      assert.equal(target.browser.tunnel.name, 'Office');
      assert.equal(target.browser.tunnel.kind, 'WireGuard');
      await h.command('new-tab');
      assert.equal(h.events.at(-1).browser.tunnel.name, 'Office');
      assert.equal(h.events.at(-1).browser.tunnel.kind, 'WireGuard');
      h.manager.close('browser-1');
    }
  }
  const direct = browserHarness();
  const target = await direct.open('direct', undefined, { tunnelConfigId: undefined });
  assert.equal(target.browser.route, 'direct');
  assert.equal(target.browser.tunnel, undefined);
  direct.manager.close('direct');
});

test('browser favicons use the owning session, reject route escapes and cancel stale work', async () => {
  const h = browserHarness({ socks: '' });
  await h.open();
  const record = h.manager.surfaces.get('browser-1');
  const contents = record.view.webContents;
  const requests: any[] = [];
  contents.session.fetch = async (url: string, options: RequestInit) => {
    requests.push({ url, ...options });
    return new Response(new Uint8Array([1, 2, 3]), { headers: { 'content-type': 'image/png' } });
  };
  const icon = (urls: string[]) => contents.emit('page-favicon-updated', {}, urls);
  const settle = () => new Promise((resolve) => setImmediate(resolve));
  icon(['https://outside.internal/icon.png', 'https://router.internal/icon.png']);
  await settle();
  assert.equal(requests[0].url, 'https://127.0.0.1:53001/icon.png');
  assert.equal(requests[0].credentials, 'include');
  assert.equal(record.tabs.snapshot('vpn').tabs[0].favicon, 'data:image/png;base64,AQID');
  icon(['https://router.internal/icon.png']);
  await settle();
  assert.equal(requests.length, 1, 'duplicate favicon events share the loaded icon');
  contents.session.fetch = () => {
    throw new Error('Session unavailable');
  };
  assert.doesNotThrow(() => icon(['https://router.internal/unavailable.png']));
  await settle();
  assert.equal(record.disposed, false, 'optional icon failures must not close the browser');
  let finish!: (response: Response) => void;
  contents.session.fetch = (url: string, options: RequestInit) => {
    requests.push({ url, ...options });
    return new Promise<Response>((resolve) => {
      finish = resolve;
    });
  };
  icon(['https://router.internal/old.png']);
  const oldRequest = requests.at(-1);
  const finishFailed = finish;
  contents.emit('did-fail-load', {}, -105, 'name resolution failed', contents.getURL(), true);
  assert.equal(oldRequest.signal.aborted, true);
  finishFailed(new Response('old', { headers: { 'content-type': 'image/png' } }));
  await settle();
  icon(['https://router.internal/old.png']);
  const retried = requests.at(-1);
  const finishOld = finish;
  await h.command('navigate', { url: 'https://router.internal/new-page' });
  assert.equal(retried.signal.aborted, true);
  finishOld(new Response('old', { headers: { 'content-type': 'image/png' } }));
  await settle();
  assert.equal(record.tabs.snapshot('vpn').tabs[0].favicon, undefined);
  icon(['https://router.internal/before-lock.png']);
  h.authSession.authorizationEpoch += 2; // A lock and unlock do not grant old requests new access.
  finish(new Response('old', { headers: { 'content-type': 'image/png' } }));
  await settle();
  assert.equal(record.tabs.snapshot('vpn').tabs[0].favicon, undefined);
  icon(['data:image/png;base64,AQID']);
  assert.equal(requests.at(-1).url, 'data:image/png;base64,AQID');
  const finishing = finish;
  h.manager.close('browser-1');
  assert.equal(requests.at(-1).signal.aborted, true);
  finishing(new Response(null));
  await settle();
});

test('bookmark cache follows successful explicit visits and leaves automatic navigation uncached', async () => {
  const h = browserHarness();
  await h.open('browser-1', undefined, { blank: true, tunnelConfigId: undefined });
  const contents = h.manager.surfaces.get('browser-1').view.webContents;
  const bytes = Buffer.from(
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a6p0AAAAASUVORK5CYII=',
    'base64',
  );
  contents.session.fetch = async () =>
    new Response(bytes, { headers: { 'content-type': 'image/png' } });
  const explicit = 'http://router.internal/visited';
  const automatic = 'http://router.internal/background';
  const clicked = 'http://router.internal/clicked';
  const lookups = [explicit, automatic, clicked].map((url) => ({ id: 'bookmark', url }));
  await h.command('navigate', { url: explicit });
  await new Promise((resolve) => setImmediate(resolve));
  await contents.loadURL(automatic);
  await new Promise((resolve) => setImmediate(resolve));
  contents.emit('did-start-navigation', {
    isMainFrame: true,
    isSameDocument: false,
    initiator: {},
  });
  contents.session.requestHeaders(
    {
      resourceType: 'mainFrame',
      webContentsId: contents.id,
      requestHeaders: { 'Sec-Fetch-User': '?1' },
    },
    () => {},
  );
  contents.url = clicked;
  contents.emit('did-navigate', {}, clicked, 200);
  contents.emit('did-finish-load');
  await new Promise((resolve) => setImmediate(resolve));
  const icon = bookmarkIconSrc(bytes.toString('base64'));
  assert.deepEqual([...(await h.manager.readBookmarkIcons(h.owner, lookups))], [icon, null, icon]);
});

test('favicon credentials stay on their page origin rather than following arbitrary icon hosts', async () => {
  const h = browserHarness();
  await h.open('direct', undefined, { tunnelConfigId: undefined });
  const contents = h.manager.surfaces.get('direct').view.webContents;
  const requests: any[] = [];
  contents.session.fetch = async (url: string, options: RequestInit) => {
    requests.push({ url, ...options });
    return new Response(new Uint8Array([1]), { headers: { 'content-type': 'image/png' } });
  };
  for (const [url, credentials] of [
    ['https://other.internal/favicon.png', 'omit'],
    ['https://router.internal/favicon.png', 'include'],
    ['http://router.internal/favicon.png', 'omit'],
  ] as const) {
    contents.emit('page-favicon-updated', {}, [url]);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(requests.at(-1).credentials, credentials);
  }
  h.manager.close('direct');
});

test('right-click provides browser editing, navigation, routed links and optional Bitwarden items', async () => {
  const h = browserHarness({ socks: '' });
  await h.open();
  const record = h.manager.surfaces.get('browser-1');
  const contents = record.view.webContents;
  const flags = {
    canUndo: true,
    canRedo: true,
    canCut: true,
    canCopy: true,
    canPaste: true,
    canSelectAll: true,
  };
  const context = (details = {}) =>
    contents.emit(
      'context-menu',
      {},
      {
        isEditable: false,
        selectionText: '',
        linkURL: '',
        editFlags: flags,
        ...details,
      },
    );
  const click = async (label: string) => {
    const item = h.menus.at(-1).items.find((entry: any) => entry.label === label);
    assert.ok(item, label);
    item.click();
    await new Promise((resolve) => setImmediate(resolve));
  };
  context();
  assert.ok(h.menus.at(-1).items.some((item: any) => item.label === 'Reload'));
  assert.equal(h.menus.at(-1).items.find((item: any) => item.label === 'Back').enabled, false);
  context({ isEditable: true });
  for (const label of ['Undo', 'Redo', 'Cut', 'Copy', 'Paste', 'Select all']) await click(label);
  assert.deepEqual(contents.editing, ['undo', 'redo', 'cut', 'copy', 'paste', 'select-all']);
  context({ selectionText: 'Selected' });
  await click('Copy');
  await click('Reload');
  assert.equal(contents.reloads, 1);
  context({ linkURL: 'https://127.0.0.1:53001/help' });
  await click('Copy link address');
  assert.equal(h.copiedLinks[0], 'https://router.internal/help');
  const open = h.menus.at(-1).items.find((item: any) => item.label === 'Open link in new tab');
  open.click();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(record.tabs.size, 2);
  await click('Reload');
  assert.equal(contents.reloads, 1, 'a menu opened in another tab cannot execute commands');
  record.tabs.select(record.tabs.snapshot('vpn').tabs[0].id);
  context({ linkURL: 'https://outside.internal/' });
  assert.equal(
    h.menus.at(-1).items.find((item: any) => item.label === 'Open link in new tab').enabled,
    false,
  );
  record.bitwarden = { partition: record.partition };
  const extensionItem = { label: 'Bitwarden' };
  h.manager.chromeExtensionApis.set(record.partition, {
    getContextMenuItems: () => [extensionItem],
    removeTab() {},
  });
  context();
  assert.equal(h.menus.at(-1).items.at(-1), extensionItem);
  h.manager.chromeExtensionApis.set(record.partition, {
    getContextMenuItems() {
      throw new Error('Closed');
    },
    removeTab() {},
  });
  context();
  assert.ok(h.menus.at(-1).items.some((item: any) => item.label === 'Reload'));
  const count = h.menus.length;
  h.authSession.isAccessAllowed = false;
  context();
  assert.equal(h.menus.length, count);
  await click('Reload');
  assert.equal(contents.reloads, 1);
  h.authSession.isAccessAllowed = true;
  h.manager.synchronizeBitwardenStorageInBridge = async () => {};
  h.manager.close('browser-1');
});

test('bounds validation accepts only explicit, hidden preview requests with bounded geometry', () => {
  const source = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8');
  const start = source.indexOf('function isWebBoundsRequest(');
  const end = source.indexOf('function isWebCommandRequest(', start);
  const validate = vm.runInNewContext(stripTypeScriptTypes(`(${source.slice(start, end)})`), {
    isRecord: (value: unknown) => value !== null && typeof value === 'object',
    isSshSessionId: (value: unknown) => typeof value === 'string' && value.length > 0,
    isUuid: vm.runInNewContext(
      stripTypeScriptTypes(
        `(${source.slice(source.indexOf('function isUuid('), source.indexOf('const webMaxUrlLength'))})`,
      ),
    ),
    webMaxSurfaceCoordinate: 100_000,
  });
  const request = { sessionId: 'browser', x: 0, y: 40, width: 900, height: 600, visible: false };
  for (const capturePreview of [undefined, false])
    assert.equal(validate({ ...request, capturePreview }), true);
  const previewId = randomUUID();
  assert.equal(validate({ ...request, capturePreview: true, previewId }), true);
  assert.equal(validate({ ...request, previewId }), true);
  assert.equal(validate({ ...request, visible: true }), true);
  for (const value of [
    null,
    { ...request, visible: 'false' },
    { ...request, capturePreview: 1 },
    { ...request, capturePreview: 'true' },
    { ...request, capturePreview: true },
    { ...request, previewId: true },
    { ...request, previewId: '' },
    { ...request, previewId: 'unbounded'.repeat(1000) },
    { ...request, previewId, visible: true },
    { ...request, capturePreview: true, visible: true },
    { ...request, width: 100_001 },
    { ...request, height: 0 },
    { ...request, x: NaN },
    { ...request, y: -1 },
  ])
    assert.equal(validate(value), false);
});

test('overlay previews retain the page and its VPN lease, coalesce captures and resume the same tab', async () => {
  const h = browserHarness();
  await h.open();
  const record = h.manager.surfaces.get('browser-1');
  const view = record.view;
  const bounds = { sessionId: 'browser-1', x: 20, y: 80, width: 900, height: 600, visible: true };
  await h.manager.setBounds(h.owner, bounds);
  let captures = 0;
  view.webContents.capturePage = async (rect: unknown, options: unknown) => {
    captures++;
    assert.deepEqual(JSON.parse(JSON.stringify(rect)), { x: 0, y: 0, width: 900, height: 600 });
    assert.equal((options as any).stayHidden, true);
    return {
      isEmpty: () => false,
      getSize: () => ({ width: 900, height: 600 }),
      toJPEG: () => Buffer.from('page'),
    };
  };
  const request = { ...bounds, visible: false, capturePreview: true, previewId: randomUUID() };
  assert.equal(await h.manager.setBounds({}, request), undefined);
  const results = await Promise.all([
    h.manager.setBounds(h.owner, request),
    h.manager.setBounds(h.owner, { ...request, width: 850 }),
  ]);
  assert.deepEqual(results, ['data:image/jpeg;base64,cGFnZQ==', 'data:image/jpeg;base64,cGFnZQ==']);
  assert.equal(captures, 1);
  assert.equal(
    view.visible,
    true,
    'The page must remain visible while the renderer decodes and paints',
  );
  await h.manager.setBounds(h.owner, { ...request, capturePreview: false });
  assert.equal(view.visible, false);
  assert.equal(h.releases.length, 0);
  await h.manager.setBounds(h.owner, bounds);
  assert.equal(record.preview, undefined);
  assert.equal(record.view, view);
  assert.equal(view.visible, true);
  assert.equal(view.webContents.getURL(), 'https://router.internal/');
  assert.equal(h.acquisitions.length, 1);
  h.manager.close('browser-1');
});

test('an overlay trailing a close confirmation does not capture the hidden browser', async () => {
  const h = browserHarness();
  await h.open();
  const view = h.manager.surfaces.get('browser-1').view;
  const bounds = { sessionId: 'browser-1', x: 20, y: 80, width: 900, height: 600, visible: true };
  let captures = 0;
  view.webContents.capturePage = async () => {
    captures++;
    return {
      isEmpty: () => false,
      getSize: () => ({ width: 10, height: 10 }),
      toJPEG: () => Buffer.from('stale frame'),
    };
  };
  await h.manager.setBounds(h.owner, bounds);
  await h.manager.setBounds(h.owner, { ...bounds, visible: false });
  assert.equal(
    await h.manager.setBounds(h.owner, {
      ...bounds,
      visible: false,
      capturePreview: true,
      previewId: randomUUID(),
    }),
    undefined,
  );
  assert.equal(captures, 0);
  await h.manager.setBounds(h.owner, bounds);
  assert.equal(view.visible, true);
  h.manager.close('browser-1');
});

test('stable bounds and live resizes never hide and re-show the selected native view', async () => {
  const h = browserHarness();
  await h.open();
  const view = h.manager.surfaces.get('browser-1').view;
  const bounds = { sessionId: 'browser-1', x: 20, y: 80, width: 900, height: 600, visible: true };
  await h.manager.setBounds(h.owner, bounds);
  const toggles = view.visibilityChanges.length;
  const layouts = view.boundsChanges.length;
  for (let i = 0; i < 4; i++) await h.manager.setBounds(h.owner, { ...bounds, x: 20.1 });
  assert.equal(view.boundsChanges.length, layouts);
  assert.equal(view.visibilityChanges.length, toggles);
  await h.manager.setBounds(h.owner, { ...bounds, width: 800 });
  assert.equal(view.boundsChanges.length, layouts + 1);
  await h.manager.setBounds(h.owner, { ...bounds, x: 20.4, width: 800.4 });
  assert.deepEqual({ ...view.getBounds() }, { x: 20, y: 80, width: 801, height: 600 });
  assert.equal(
    view.visibilityChanges.length,
    toggles,
    'Resizing must retain the live compositor surface',
  );
  h.manager.close('browser-1');
});

test('preview acknowledgements cannot hide a resumed page or a different overlay, tab or authorization', async () => {
  const h = browserHarness();
  await h.open();
  const record = h.manager.surfaces.get('browser-1');
  const view = record.view;
  const bounds = { sessionId: 'browser-1', x: 0, y: 0, width: 900, height: 600, visible: true };
  await h.manager.setBounds(h.owner, bounds);
  view.webContents.capturePage = async () => ({
    isEmpty: () => false,
    getSize: () => ({ width: 10, height: 10 }),
    toJPEG: () => Buffer.from('page'),
  });
  const firstId = randomUUID(),
    secondId = randomUUID();
  const request = { ...bounds, visible: false, capturePreview: true, previewId: firstId };
  await h.manager.setBounds(h.owner, request);
  await h.manager.setBounds(h.owner, { ...request, previewId: secondId });
  await h.manager.setBounds(h.owner, { ...request, capturePreview: false });
  assert.equal(
    view.visible,
    true,
    'An old menu acknowledgement must not hide the page for its replacement',
  );
  await h.manager.setBounds(h.owner, { ...request, capturePreview: false, previewId: secondId });
  assert.equal(view.visible, false);
  await h.manager.setBounds(h.owner, bounds);
  await h.manager.setBounds(h.owner, { ...request, capturePreview: false, previewId: secondId });
  assert.equal(view.visible, true, 'Closing the menu invalidates queued acknowledgements');
  await h.manager.setBounds(h.owner, request);
  record.preview.tabId = 'different-tab';
  await h.manager.setBounds(h.owner, { ...request, capturePreview: false });
  assert.equal(view.visible, true);
  record.preview.tabId = record.tabs.activeId;
  h.authSession.authorizationEpoch++;
  await h.manager.setBounds(h.owner, { ...request, capturePreview: false });
  assert.equal(view.visible, true);
  h.manager.close('browser-1');
});

test('late overlay captures cannot reveal a locked, resumed, closed or replaced browser', async () => {
  for (const action of ['lock', 'reauthorize', 'resume', 'close', 'owner-closed', 'new-tab']) {
    const h = browserHarness();
    await h.open();
    const record = h.manager.surfaces.get('browser-1');
    const view = record.view;
    const bounds = { sessionId: 'browser-1', x: 0, y: 0, width: 900, height: 600, visible: true };
    await h.manager.setBounds(h.owner, bounds);
    let finish!: (image: any) => void;
    view.webContents.capturePage = () =>
      new Promise((resolve) => {
        finish = resolve;
      });
    const pending = h.manager.setBounds(h.owner, {
      ...bounds,
      visible: false,
      capturePreview: true,
      previewId: randomUUID(),
    });
    if (action === 'lock') {
      h.authSession.isAccessAllowed = false;
      h.authSession.authorizationEpoch++;
      h.manager.hideAll();
    } else if (action === 'reauthorize') {
      h.authSession.authorizationEpoch++;
    } else if (action === 'resume') {
      await h.manager.setBounds(h.owner, bounds);
    } else if (action === 'close') {
      h.manager.close('browser-1');
    } else if (action === 'owner-closed') {
      h.owner.isDestroyed = () => true;
    } else {
      await h.command('new-tab');
    }
    finish({
      isEmpty: () => false,
      getSize: () => ({ width: 10, height: 10 }),
      toJPEG: () => Buffer.from('page'),
    });
    assert.equal(await pending, undefined, action);
    if (action === 'resume') assert.equal(view.visible, true);
    if (action === 'lock') {
      assert.equal(view.visible, false);
      assert.equal(
        await h.manager.setBounds(h.owner, {
          ...bounds,
          visible: false,
          capturePreview: true,
          previewId: randomUUID(),
        }),
        undefined,
      );
    }
    h.owner.isDestroyed = () => false;
    h.manager.close('browser-1');
  }
});

test(
  'stalled overlay captures hide the page and late results cannot hide a resumed session',
  { timeout: 5000 },
  async () => {
    const h = browserHarness();
    await h.open();
    const record = h.manager.surfaces.get('browser-1');
    const view = record.view;
    const bounds = { sessionId: 'browser-1', x: 0, y: 0, width: 900, height: 600, visible: true };
    for (const outcome of ['success', 'failure']) {
      await h.manager.setBounds(h.owner, bounds);
      let resolveCapture: (value: unknown) => void;
      let rejectCapture: (error: Error) => void;
      view.webContents.capturePage = () =>
        new Promise((resolve, reject) => {
          resolveCapture = resolve;
          rejectCapture = reject;
        });
      const preview = h.manager.setBounds(h.owner, {
        ...bounds,
        visible: false,
        capturePreview: true,
        previewId: randomUUID(),
      });
      assert.equal(await preview, undefined);
      assert.equal(view.visible, false, 'a stalled compositor must release the dialog');
      await h.manager.setBounds(h.owner, bounds);
      if (outcome === 'failure') rejectCapture!(new Error('Late capture failure'));
      else resolveCapture!({ isEmpty: () => false });
      await new Promise((resolve) => setImmediate(resolve));
      assert.equal(view.visible, true, 'late captures must not hide the resumed session');
      assert.equal(record.preview, undefined);
    }
  },
);

test('overlay captures bound image dimensions and IPC payloads and tolerate empty or failed captures', async () => {
  const h = browserHarness();
  await h.open();
  const record = h.manager.surfaces.get('browser-1');
  const view = record.view;
  await h.manager.setBounds(h.owner, {
    sessionId: 'browser-1',
    x: 0,
    y: 0,
    width: 9000,
    height: 6000,
    visible: true,
  });
  let resized: any;
  view.webContents.capturePage = async (rect: any) => {
    assert.equal(rect.width, 4096);
    assert.equal(rect.height, 4096);
    return {
      isEmpty: () => false,
      getSize: () => ({ width: 6000, height: 4000 }),
      resize: (options: any) => {
        resized = options;
        return { toJPEG: () => Buffer.from('bounded') };
      },
    };
  };
  assert.match(await h.manager.capturePreview(view), /^data:image\/jpeg;base64,/);
  assert.equal(resized.width, 2048);
  view.webContents.capturePage = async () => ({ isEmpty: () => true });
  assert.equal(await h.manager.capturePreview(view), undefined);
  view.webContents.capturePage = async () => ({
    isEmpty: () => false,
    getSize: () => ({ width: 10, height: 10 }),
    toJPEG: () => Buffer.alloc(4 * 1024 * 1024 + 1),
  });
  assert.equal(await h.manager.capturePreview(view), undefined);
  view.webContents.capturePage = async () => {
    throw new Error('Tab closed');
  };
  const result = await h.manager.setBounds(h.owner, {
    sessionId: 'browser-1',
    x: 0,
    y: 0,
    width: 900,
    height: 600,
    visible: false,
    capturePreview: true,
    previewId: randomUUID(),
  });
  assert.equal(result, undefined);
  assert.equal(view.visible, false, 'Capture failure must still leave the menu accessible');
  h.manager.close('browser-1');
});

test('a VPN browser waits for Chromium proxy activation and releases its lease on failure', async () => {
  const configured = Promise.withResolvers<void>();
  const activation = Promise.withResolvers<void>();
  let reloads = 0;
  const h = browserHarness({
    proxySet: configured.promise,
    reloadProxy: async () => {
      if (++reloads === 1) await activation.promise;
    },
  });
  const opening = h.open();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(reloads, 0);
  assert.equal(h.children.size, 0);
  configured.resolve();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(reloads, 1);
  const browser = [...h.sessions.values()].find((session) => session.proxy);
  assert.ok(browser);
  assert.equal(h.children.size, 0);
  assert.equal(h.manager.surfaces.size, 0);
  let storageCleared = false;
  browser.clearStorageData = async () => {
    storageCleared = true;
  };
  activation.reject(new Error('Proxy activation failed'));
  await assert.rejects(opening, /Proxy activation failed/);
  assert.equal(h.children.size, 0);
  assert.equal(h.releases.length, 1);
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(reloads, 2);
  assert.equal(storageCleared, true);
  assert.deepEqual(browser.proxy, blockedWebTunnelProxy);
});

test('each browser owns its profile and one VPN lease shared by all its tabs', async () => {
  const h = browserHarness();
  await h.open();
  const record = h.manager.surfaces.get('browser-1');
  const firstTabId = record.tabs.activeId;
  const first = record.view;
  h.manager.setBounds(h.owner, {
    sessionId: 'browser-1',
    x: 10,
    y: 80,
    width: 900,
    height: 600,
    visible: true,
  });
  assert.equal(first.visible, true);
  assert.equal(first.borderRadius, 0, 'the browser page content keeps square corners');
  await h.command('new-tab');
  const secondTabId = record.tabs.activeId;
  const second = record.view;
  assert.equal(first.visible, false);
  assert.equal(second.visible, true);
  assert.equal(second.borderRadius, 0, 'the browser page content keeps square corners');
  assert.equal(second.webContents.getURL(), 'about:blank');
  assert.equal(record.tabs.snapshot('vpn').tabs[1].url, 'about:blank');
  assert.equal(first.webContents.session, second.webContents.session);
  assert.equal(second.webContents.policy, 'disable_non_proxied_udp');
  assert.equal(h.acquisitions.length, 1);
  assert.equal(
    (h.sessions.get(record.partition)!.proxy as any).proxyRules,
    'socks5://127.0.0.1:53001',
  );
  assert.equal((h.sessions.get(record.partition)!.proxy as any).proxyBypassRules, '<-loopback>');
  await h.command('navigate', { url: 'https://another.internal/admin' });
  assert.equal(second.webContents.getURL(), 'https://another.internal/admin');
  await h.command('select-tab', { tabId: firstTabId });
  assert.equal(record.view, first);
  await h.command('close-tab', { tabId: secondTabId });
  assert.equal(second.webContents.destroyed, true);
  assert.equal(first.webContents.destroyed, false);
  assert.equal(h.releases.length, 0);
  await h.command('close-tab', { tabId: firstTabId });
  assert.equal(record.tabs.size, 1);
  await h.open('browser-2');
  assert.notEqual(h.manager.surfaces.get('browser-2').partition, record.partition);
  h.manager.close('browser-1');
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(first.webContents.destroyed, true);
  assert.equal(h.releases.length, 1);
  h.manager.close('browser-2');
});

test('only retiring the temporary browser releases its session hooks, storage and cache', async () => {
  const h = browserHarness();
  await h.open();
  const record = h.manager.surfaces.get('browser-1');
  const session = record.view.webContents.session;
  const cleared: string[] = [];
  session.clearStorageData = async () => {
    cleared.push('storage');
    throw new Error('fixture failure');
  };
  session.clearCache = async () => cleared.push('cache');
  await h.command('new-tab');
  await h.command('close-tab', { tabId: record.tabs.activeId });
  h.manager.backendStopped();
  assert.equal(await h.command('reconnect-vpn'), true);
  assert.deepEqual(cleared, []);
  assert.equal(typeof session.responseObserver, 'function');

  h.manager.close('browser-1');
  h.manager.close('browser-1');
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(cleared.sort(), ['cache', 'storage']);
  assert.equal(session.requestHeaders, null);
  assert.equal(session.responseObserver, null);
  assert.equal(session.networkObserver, null);
  let cancelled = false;
  session.requestFilter({}, (reply: { cancel: boolean }) => (cancelled = reply.cancel));
  assert.equal(cancelled, true);
  let granted = true;
  session.permissionRequest(null, 'clipboard-read', (allowed: boolean) => (granted = allowed));
  assert.equal(granted, false);
  assert.equal(session.permissionCheck(null, 'clipboard-read'), false);
  assert.equal(h.manager.diagnosticGuests.size, 0);
  assert.equal(h.manager.tunnelLeases.keys().length, 0);
  assert.ok(
    h.diagnostics.some(
      ([level, message]) =>
        level === 'WRN' && message === 'Could not clear a temporary browser session.',
    ),
  );
});

test('zoom commands target the selected tab and ignore a tab switch during popup dismissal', async () => {
  const h = browserHarness();
  await h.open();
  const record = h.manager.surfaces.get('browser-1');
  const firstId = record.tabs.activeId;
  const first = record.view.webContents;
  await h.command('new-tab');
  const secondId = record.tabs.activeId;
  await h.command('navigate', { url: 'https://switch.internal/' });
  const second = record.view.webContents;
  await h.command('zoom-in');
  assert.equal(second.zoomFactor, 1.1);
  assert.equal(first.zoomFactor, 1);
  assert.equal(h.owner.webContents.zoomFactor, 1);
  await h.command('select-tab', { tabId: firstId });
  await h.command('zoom-out');
  assert.equal(first.zoomFactor, 0.9);
  assert.equal(second.zoomFactor, 1.1);

  let dismiss!: () => void;
  h.manager.bitwardenPopups.set('browser-1', {});
  h.manager.closeBitwardenPopup = () =>
    new Promise<void>((resolve) => {
      dismiss = resolve;
    });
  const pending = h.command('zoom-in');
  record.tabs.select(secondId);
  dismiss();
  await pending;
  assert.equal(first.zoomFactor, 0.9);
  assert.equal(second.zoomFactor, 1.1, 'a delayed zoom cannot target a newly selected tab');
  h.manager.bitwardenPopups.clear();
  h.manager.close('browser-1');
});

test('Bitwarden-enabled browser opens keep appliance cookie seed identities isolated', async () => {
  const h = browserHarness();
  const runBackend = h.sandbox.runBackend;
  h.sandbox.runBackend = async (action: string, request: any) =>
    action === 'extension-read'
      ? {
          enabled: true,
          installed: { path: '/extension', version: '1', defaultPopup: 'popup.html' },
        }
      : runBackend(action, request);
  const seeds: any[] = [];
  h.manager.loadBitwardenExtension = async (
    _partition: string,
    _path: string,
    _key: string,
    _popup: string,
    seed: unknown,
  ) => {
    seeds.push(seed);
    return { id: 'test', defaultPopup: 'popup.html' };
  };
  h.manager.synchronizeBitwardenStorageInBridge = async () => {};
  await h.open('browser-one');
  await h.open('browser-two');
  assert.equal(seeds.length, 2);
  assert.notEqual(seeds[0].routeKey, seeds[1].routeKey);
  assert.notEqual(
    h.manager.surfaces.get('browser-one').partition,
    h.manager.surfaces.get('browser-two').partition,
  );
  h.manager.loadBitwardenExtension = async () => undefined;
  await h.open('browser-fallback');
  assert.equal(h.manager.surfaces.get('browser-fallback').bitwarden, undefined);
  let cleared = false;
  for (const session of h.sessions.values()) {
    session.clearStorageData = session.clearCache = async () => {
      cleared = true;
    };
  }
  h.manager.closeForWindow(h.owner);
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(cleared, false, 'Persistent extension profiles retain their storage and cache');
  assert.equal(h.manager.bitwardenExtensionMutation.canAutoMutate, true);
});

test('native popup links create sibling tabs and preserve opener support', async () => {
  const h = browserHarness();
  await h.open();
  const record = h.manager.surfaces.get('browser-1');
  const original = record.view;
  const result = original.webContents.opens({ url: 'https://docs.internal/' });
  assert.equal(result.action, 'allow');
  assert.equal(result.outlivesOpener, true);
  const popup = result.createWindow({ webPreferences: { nodeIntegration: true, sandbox: false } });
  assert.equal(record.tabs.size, 2);
  assert.equal(popup, record.view.webContents);
  assert.equal(original.webContents.getURL(), 'https://router.internal/');
  assert.equal(original.webContents.opens({ url: 'file:///private' }).action, 'deny');
  const blank = popup.opens({ url: 'about:blank' });
  assert.equal(blank.action, 'allow');
  blank.createWindow({});
  const guest = new original.webContents.constructor(record.partition);
  const guestWindow = original.webContents.opens({ url: 'https://auth.internal/' });
  assert.equal(
    guestWindow.createWindow({ webContents: guest }),
    guest,
    'adopt the guest supplied by Chromium so window.open can return',
  );
  assert.equal(guest.getURL(), '', 'Chromium owns initial navigation of its supplied guest');
  h.authSession.isAccessAllowed = false;
  assert.equal(popup.opens({ url: 'https://docs.internal/' }).action, 'deny');
  h.manager.close('browser-1');
});

test('browser request observers log only active managed guests in a shared partition', async () => {
  const h = browserHarness();
  await h.open();
  const record = h.manager.surfaces.get('browser-1');
  const first = record.view.webContents;
  const session = h.sessions.get(record.partition)!;
  const observeResponse = session.responseObserver;
  const observeNetworkError = session.networkObserver;
  assert.equal(typeof observeResponse, 'function');
  assert.equal(typeof observeNetworkError, 'function');
  if (typeof observeResponse !== 'function' || typeof observeNetworkError !== 'function') return;
  await h.command('new-tab');
  const secondId = record.view.webContents.id;
  assert.notEqual(secondId, first.id);
  assert.equal(session.networkObserver, observeNetworkError, 'Observe each partition only once');

  const request = {
    error: 'net::ERR_SOCKS_CONNECTION_FAILED',
    url: 'https://cdn.example.test/private-path?token=fixture-secret',
    method: 'GET',
    resourceType: 'image',
    webContentsId: secondId,
  };
  observeNetworkError({ ...request, webContentsId: undefined });
  observeResponse({ ...request, webContentsId: 999, statusCode: 404 });
  observeNetworkError({ ...request, error: 'net::ERR_ABORTED' });
  assert.equal(h.diagnostics.length, 0);
  observeNetworkError(request);
  observeResponse({
    ...request,
    webContentsId: first.id,
    resourceType: 'mainFrame',
    statusCode: 503,
  });
  assert.deepEqual(JSON.parse(JSON.stringify(h.diagnostics)), [
    [
      'INF',
      'Browser network request failed',
      {
        code: 'ERR_SOCKS_CONNECTION_FAILED',
        method: 'GET',
        resource: 'subresource',
        route: 'vpn',
        lease: createHash('sha256').update(record.tunnelLeaseId).digest('hex').slice(0, 16),
        originTag: createHmac('sha256', record.tunnelLeaseId)
          .update('https://cdn.example.test')
          .digest('hex')
          .slice(0, 16),
        vpnState: 'active',
      },
      true,
    ],
    [
      'INF',
      'Browser HTTP request failed',
      { status: 503, method: 'GET', origin: 'https://cdn.example.test', resource: 'document' },
      true,
    ],
  ]);

  h.authSession.isAccessAllowed = false;
  observeNetworkError(request);
  h.manager.close('browser-1');
  h.authSession.isAccessAllowed = true;
  observeNetworkError(request);
  assert.equal(h.diagnostics.length, 2, 'Locked and closed guests are never logged');
});

test('a failed resource belongs only to its VPN tab until a successful retry or new document', async () => {
  const h = browserHarness();
  await h.open();
  const record = h.manager.surfaces.get('browser-1');
  const first = record.view.webContents;
  const { networkObserver: failed, responseObserver: completed } = first.session;
  const request = {
    error: 'net::ERR_CONNECTION_TIMED_OUT',
    url: 'https://router.internal/api?token=fixture-secret',
    method: 'GET',
    resourceType: 'xhr',
    webContentsId: first.id,
  };
  const state = () => h.manager.browserState(record);
  const unavailable = () => state().tabs[0].resourceUnavailable;
  await h.command('new-tab');
  await h.command('navigate', { url: 'https://router.internal/other' });
  failed({ ...request, error: 'net::ERR_ABORTED' });
  failed({ ...request, error: 'net::ERR_BLOCKED_BY_CLIENT' });
  failed({ ...request, url: 'https://cdn.example.test/ad' });
  failed({ ...request, resourceType: 'mainFrame' });
  failed({ ...request, frame: null });
  failed({ ...request, resourceType: 'image', url: 'https://router.internal/favicon.ico' });
  assert.equal(unavailable(), undefined);
  const before = h.events.length;
  failed(request);
  failed({ ...request, error: 'net::ERR_CONNECTION_RESET' });
  assert.equal(unavailable(), true);
  assert.equal(h.events.length, before + 1, 'coalesce repeated failures');
  assert.equal(state().tabs[1].resourceUnavailable, undefined);
  assert.equal(state().tabs[0].error, undefined);
  assert.equal(state().vpnStatus, 'active');
  assert.equal(JSON.stringify(h.events).includes('fixture-secret'), false);
  const success = { ...request, statusCode: 200 };
  completed({ ...success, webContentsId: record.view.webContents.id });
  completed({ ...success, url: 'https://router.internal/favicon.ico' });
  completed({ ...success, fromCache: true });
  completed({ ...success, statusCode: 503 });
  assert.equal(unavailable(), true);
  completed({ ...success, url: 'https://router.internal/api?retry=1' });
  assert.equal(unavailable(), undefined);
  failed({ ...request, error: 'net::ERR_SOCKS_CONNECTION_FAILED' });
  failed({ ...request, resourceType: 'script', url: 'https://router.internal/app.js' });
  completed(success);
  first.emit('did-finish-load');
  assert.equal(unavailable(), true);
  await first.loadURL('https://router.internal/other');
  assert.equal(unavailable(), undefined);
  assert.equal(h.releases.length, 0);
});

test('page failures, aborted loads and tab crashes keep the browser route alive', async () => {
  const h = browserHarness();
  await h.open();
  const record = h.manager.surfaces.get('browser-1');
  const first = record.view;
  first.webContents.emit('did-fail-load', {}, -3, 'aborted', '', true);
  first.webContents.emit('did-fail-load', {}, -105, 'subframe', '', false);
  assert.equal(record.tabs.snapshot('vpn').tabs[0].error, undefined);
  first.webContents.emit('did-fail-load', {}, -105, 'unreachable', '', true);
  first.webContents.emit('did-finish-load');
  assert.equal(record.tabs.snapshot('vpn').tabs[0].error, 'Target unavailable');
  await h.command('reload');
  assert.equal(first.webContents.reloads, 1);
  assert.equal(record.tabs.snapshot('vpn').tabs[0].error, undefined);
  first.webContents.emit('render-process-gone', {}, { reason: 'crashed', exitCode: 1 });
  assert.match(record.tabs.snapshot('vpn').tabs[0].error, /stopped unexpectedly/);
  assert.equal(
    JSON.stringify(h.diagnostics),
    JSON.stringify([
      ['ERR', 'Browser navigation failed', { errorCode: -105 }],
      ['ERR', 'Browser renderer exited', { reason: 'crashed', exitCode: 1 }],
    ]),
  );
  assert.equal(h.releases.length, 0);
  await h.command('new-tab');
  const firstContents = first.webContents;
  first.webContents = undefined;
  firstContents.close();
  assert.equal(h.children.has(first), true, 'Chromium is still destroying the tab contents');
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(record.tabs.size, 1);
  assert.equal(h.children.has(first), false);
  assert.equal(h.manager.surfaces.has('browser-1'), true);
  h.manager.backendStopped();
  assert.equal(h.manager.surfaces.get('browser-1'), record);
  assert.equal(h.children.size, 1);
  assert.equal(h.events.at(-1).browser.vpnStatus, 'disconnected');
  assert.equal(record.vpn.endpoint.upstream, undefined);
  assert.equal(await h.command('reconnect-vpn'), true);
  assert.equal(h.events.at(-1).browser.vpnStatus, 'active');
});

test('native tab destruction retires the selected page before deferred view cleanup', async () => {
  const h = browserHarness();
  await h.open();
  const record = h.manager.surfaces.get('browser-1');
  const first = record.view;
  await h.command('new-tab');
  const second = record.view;
  const secondContents = second.webContents;
  second.webContents = undefined;
  secondContents.close();
  assert.equal(h.children.has(second), true);
  assert.equal(await h.command('reload'), true);
  assert.equal(first.webContents.reloads, 1);
  assert.equal(h.releases.length, 0);

  const firstContents = first.webContents;
  first.webContents = undefined;
  firstContents.close();
  assert.equal(await h.command('new-tab'), false);
  assert.equal(await h.command('reload'), false);
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(h.children.size, 0);
  assert.equal(h.manager.surfaces.has('browser-1'), false);
  assert.equal(h.releases.length, 1);
  assert.equal(h.events.filter((event) => event.type === 'failed').length, 1);
});

test('forwarder popups adopt their native guest and rewrite only authorized main-frame requests', async () => {
  const h = browserHarness({ socks: '' });
  await h.open();
  const record = h.manager.surfaces.get('browser-1');
  const contents = record.view.webContents;
  const popup = contents.opens({ url: 'https://router.internal/auth?flow=login#reply' });
  assert.equal(popup.action, 'allow');
  assert.equal(popup.outlivesOpener, true);
  const guest = new contents.constructor(record.partition);
  assert.equal(popup.createWindow({ webContents: guest }), guest);
  assert.equal(guest.getURL(), '', 'Chromium owns initial guest navigation and its POST data');
  assert.equal(record.tabs.size, 2);
  const filter = h.sessions.get(record.partition)!.requestFilter as any;
  for (const [url, resourceType, expected] of [
    [
      'https://router.internal/auth?flow=login',
      'mainFrame',
      { redirectURL: 'https://127.0.0.1:53001/auth?flow=login' },
    ],
    ['https://127.0.0.1:53001/auth', 'mainFrame', { cancel: false }],
    ['https://outside.internal/auth', 'mainFrame', { cancel: true }],
    ['https://user:secret@router.internal/auth', 'mainFrame', { cancel: true }],
    ['https://router.internal/script.js', 'script', { cancel: true }],
    ['https://router.internal/frame', 'subFrame', { cancel: true }],
    ['https://router.internal/', undefined, { cancel: true }],
    ['wss://router.internal/live', 'webSocket', { cancel: true }],
    ['wss://127.0.0.1:53001/live', 'webSocket', { cancel: false }],
    ['not a URL', 'mainFrame', { cancel: true }],
  ] as const) {
    filter({ url, resourceType }, (response: object) =>
      assert.deepEqual({ ...response }, expected),
    );
  }
  h.manager.close('browser-1');
});

test('forwarder tabs rewrite their host and deny cross-host navigation and subresources', async () => {
  const h = browserHarness({ socks: '' });
  await h.open();
  const record = h.manager.surfaces.get('browser-1');
  await h.command('new-tab');
  await h.command('navigate', { url: 'https://router.internal/settings?code=fixture#fragment' });
  assert.equal(
    record.view.webContents.getURL(),
    'https://127.0.0.1:53001/settings?code=fixture#fragment',
  );
  const draft = h.manager.bookmarkDraft(h.owner, 'browser-1', record.tabs.activeId);
  assert.equal(draft.url, 'https://router.internal/settings');
  assert.equal(draft.tunnelConfigId, 'vpn-1');
  await assert.rejects(h.command('navigate', { url: 'https://other.internal/' }), /VPN route/);
  const filter = h.sessions.get(record.partition)!.requestFilter as any;
  filter({ url: 'https://other.internal/script.js' }, ({ cancel }: any) =>
    assert.equal(cancel, true),
  );
  filter({ url: 'https://127.0.0.1:53001/script.js' }, ({ cancel }: any) =>
    assert.equal(cancel, false),
  );
  filter({ url: 'wss://127.0.0.1:53001/live' }, ({ cancel }: any) => assert.equal(cancel, false));
  filter({ url: 'wss://outside.internal/live' }, ({ cancel }: any) => assert.equal(cancel, true));
  h.manager.close('browser-1');
});

test('pending commands cannot navigate a replacement browser or a newly selected tab', async () => {
  for (const change of ['replace', 'select']) {
    const h = browserHarness();
    await h.open();
    const source = h.manager.surfaces.get('browser-1');
    let finish!: () => void;
    const closed = new Promise<void>((resolve) => {
      finish = resolve;
    });
    h.manager.bitwardenPopups.set('browser-1', {});
    h.manager.closeBitwardenPopup = async () => {
      await closed;
      h.manager.bitwardenPopups.delete('browser-1');
    };
    const pending = h.command('navigate', { url: 'https://unintended.internal/' });
    if (change === 'replace') await h.open();
    else h.manager.addBrowserTab('browser-1', source, 'about:blank');
    const current = h.manager.surfaces.get('browser-1');
    const expected = current.view.webContents.getURL();
    finish();
    await pending;
    assert.equal(current.view.webContents.getURL(), expected, change);
    h.manager.close('browser-1');
  }
});

test('native tab changes invalidate and dismiss the previous Bitwarden popup', async () => {
  const h = browserHarness();
  await h.open();
  const record = h.manager.surfaces.get('browser-1');
  const popup = { setVisible() {} };
  h.manager.bitwardenPopups.set('browser-1', popup);
  h.manager.bitwardenPopupRequest = { sessionId: 'browser-1' };
  let closes = 0;
  h.manager.closeBitwardenPopup = async () => {
    closes++;
    h.manager.bitwardenPopups.delete('browser-1');
  };
  h.manager.addBrowserTab('browser-1', record, 'about:blank');
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(closes, 1);
  assert.equal(h.manager.bitwardenPopupRequest, undefined);
  assert.equal(h.manager.bitwardenPopups.size, 0);
  h.manager.close('browser-1');
});

test('tab setup failures roll back their native view and preserve the active browser', async () => {
  for (const phase of ['attach', 'extension']) {
    const h = browserHarness();
    await h.open();
    const record = h.manager.surfaces.get('browser-1');
    const original = record.view;
    let allocated: any;
    const attach = h.owner.contentView.addChildView;
    h.owner.contentView.addChildView = (view) => {
      allocated = view;
      if (phase === 'attach') throw new Error('Owner is closing');
      return attach(view);
    };
    if (phase === 'extension') {
      record.bitwarden = {
        partition: record.partition,
        popupUrl: 'chrome-extension://test/popup.html',
      };
      h.manager.chromeExtensionApis.set(record.partition, {
        addTab() {
          throw new Error('Extension bridge unavailable');
        },
        removeTab() {},
      });
      h.manager.synchronizeBitwardenStorageInBridge = async () => {};
    }
    await assert.rejects(h.command('new-tab'), /Owner is closing|Extension bridge unavailable/);
    assert.equal(record.tabs.size, 1, phase);
    assert.equal(record.view, original);
    assert.equal(allocated.webContents.destroyed, true);
    assert.equal(h.children.size, 1);
    assert.equal(h.releases.length, 0);
    h.manager.close('browser-1');
  }
});

test('native shortcuts, hidden surfaces, owner isolation, and direct browsers stay independent', async () => {
  const h = browserHarness();
  await h.open('browser-1', undefined);
  // Explicit direct route, without the helper's default tunnel argument.
  await h.manager.open(h.owner, {
    sessionId: 'direct',
    attempt: 1,
    address: 'https://direct.internal/',
    protocol: 'https',
  });
  const record = h.manager.surfaces.get('direct');
  assert.equal(record.route, 'direct');
  assert.equal(h.sessions.get(record.partition)!.proxy, undefined);
  const initialTabId = record.tabs.activeId;
  record.view.webContents.back = true;
  record.view.webContents.forward = true;
  await h.command('back', {}, 'direct');
  await h.command('forward', {}, 'direct');
  await h.command('stop', {}, 'direct');
  assert.equal(record.view.webContents.back, false);
  assert.equal(record.view.webContents.forward, false);
  await h.manager.command({}, { sessionId: 'direct', operation: 'new-tab' });
  assert.equal(record.tabs.size, 1);
  const key = async (value: string, shift = false) => {
    let prevented = false;
    record.view.webContents.emit(
      'before-input-event',
      {
        preventDefault: () => {
          prevented = true;
        },
      },
      { type: 'keyDown', control: true, key: value, shift },
    );
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(prevented, true);
  };
  await key('t');
  assert.equal(record.tabs.size, 2);
  await key('l');
  assert.ok(h.events.some((event) => event.type === 'focus-address'));
  await key('Tab');
  assert.equal(record.tabs.activeId, initialTabId);
  await key('Tab', true);
  await key('w');
  assert.equal(record.tabs.size, 1);
  h.manager.setBounds(h.owner, {
    sessionId: 'direct',
    x: 0,
    y: 0,
    width: 100,
    height: 100,
    visible: true,
  });
  const notifications: string[] = [];
  h.owner.webContents.send = (channel) => notifications.push(channel);
  const mouse = (type: 'mouseMove' | 'mouseDown') =>
    record.view.webContents.emit(
      'before-mouse-event',
      { preventDefault: () => assert.fail() },
      { type },
    );
  mouse('mouseMove');
  mouse('mouseDown');
  assert.deepEqual(notifications, ['tree-menu:dismiss']);

  h.manager.hideAll();
  assert.equal(record.view.visible, false);
  mouse('mouseDown');
  assert.deepEqual(notifications, ['tree-menu:dismiss']);
  h.manager.backendStopped();
  assert.equal(h.manager.surfaces.has('direct'), true);
  h.manager.closeForWindow(h.owner);
  assert.equal(h.manager.surfaces.size, 0);
});

test('Bitwarden creates, selects and closes real browser tabs without replacing the appliance', async () => {
  const h = browserHarness();
  await h.open();
  const record = h.manager.surfaces.get('browser-1');
  const api = await h.manager.ensureChromeExtensionApis(record.partition);
  record.bitwarden = {
    partition: record.partition,
    popupUrl: 'chrome-extension://test/popup.html',
  };
  record.bitwardenTabRegistered = true;
  h.manager.activeBitwardenSessions.set(record.partition, 'browser-1');
  h.manager.synchronizeBitwardenStorageInBridge = async () => {};
  const original = record.view;
  const [created, owner] = await h.manager.openExtensionTabInSession(record.partition, {
    url: 'https://vault.internal/',
  });
  assert.equal(owner, h.owner);
  assert.notEqual(created, original.webContents);
  assert.equal(original.webContents.getURL(), 'https://router.internal/');
  api.options.selectTab(original.webContents);
  assert.equal(record.view, original);
  const details: any = {};
  api.options.assignTabDetails(details, created);
  assert.equal(details.url, 'https://vault.internal/');
  api.options.removeTab(created);
  assert.equal(record.tabs.size, 1);
  api.options.removeTab(original.webContents);
  assert.equal(record.tabs.size, 1);
  assert.equal(record.view.webContents.getURL(), 'about:blank');
  await assert.rejects(
    h.manager.openExtensionTabInSession(record.partition, { url: 'file:///private' }),
    /cannot be opened/,
  );
  h.authSession.isAccessAllowed = false;
  await assert.rejects(
    h.manager.openExtensionTabInSession(record.partition, { url: 'https://vault.internal/' }),
    /Authentication/,
  );
  h.manager.close('browser-1');
});

test('closed dedicated Bitwarden profiles unload only after storage is saved and stay safe during reopen', async () => {
  for (const scenario of [
    'closed',
    'reopening',
    'reopened-during-save',
    'loading',
    'active',
    'save-failed',
    'background-closed',
    'background-gone',
  ]) {
    const h = browserHarness();
    await h.open();
    const record = h.manager.surfaces.get('browser-1');
    record.bitwarden = {
      partition: record.partition,
      popupUrl: 'chrome-extension://test/popup.html',
    };
    h.manager.extensionIds.set(record.partition, 'test');
    h.manager.extensionLoadKeys.set(record.partition, 'version');
    h.manager.extensionPopupPaths.set(record.partition, 'popup.html');
    const removals: string[] = [];
    h.sessions.get(record.partition)!.extensions = {
      removeExtension: (id: string) => removals.push(id),
    };
    let finishFlush!: () => void;
    const flush = new Promise<void>((resolve) => {
      finishFlush = resolve;
    });
    h.manager.synchronizeBitwardenStorageInBridge = () =>
      h.manager.bitwardenStorageTasks.run(record.partition, () => flush);
    const background = { isDestroyed: () => false };
    h.manager.bitwardenBackgroundContents = () =>
      scenario === 'background-gone' ? undefined : background;
    h.manager.synchronizeBitwardenStorageCore = async () => {
      if (scenario === 'save-failed') throw new Error('Protected storage unavailable');
      if (scenario === 'reopened-during-save')
        h.manager.pendingOpens.set('browser-1', { owner: h.owner });
      if (scenario === 'background-closed') return false;
      return true;
    };
    h.manager.close('browser-1');
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(removals.length, 0);
    await h.manager.retireBitwardenProfile(record.partition);
    if (scenario === 'reopening') h.manager.pendingOpens.set('browser-1', { owner: h.owner });
    if (scenario === 'loading') h.manager.extensionLoads.set(record.partition, Promise.resolve());
    if (scenario === 'active')
      h.manager.surfaces.set('replacement', { ...record, disposed: false });
    finishFlush();
    await new Promise((resolve) => setImmediate(resolve));
    const retired = scenario === 'closed' || scenario === 'background-gone';
    assert.equal(removals.length, retired ? 1 : 0);
    assert.equal(h.manager.extensionIds.has(record.partition), !retired);
    assert.equal(h.manager.extensionLoadKeys.has(record.partition), !retired);
    assert.equal(h.manager.extensionPopupPaths.has(record.partition), !retired);
    h.manager.pendingOpens.clear();
    h.manager.extensionLoads.clear();
    h.manager.surfaces.clear();
    h.manager.synchronizeBitwardenStorageCore = async () => true;
    await h.manager.retireBitwardenProfile(record.partition);
    assert.equal(removals.length, 1, 'Unused profiles must be retryable without double unload');
  }
});

test('failed and cancelled acquisitions stay closed without disposing a replacement browser', async () => {
  const h = browserHarness();
  let resume!: (value: unknown) => void;
  const runBackend = h.sandbox.runBackend;
  let pending = true;
  h.sandbox.runBackend = async (action: string, request: any) => {
    const result = await runBackend(action, request);
    if (action === 'web-target' && pending) {
      pending = false;
      return new Promise((resolve) => {
        resume = () => resolve(result);
      });
    }
    return result;
  };
  const opening = h.open();
  const rejected = assert.rejects(opening, /superseded/);
  await new Promise((resolve) => setImmediate(resolve));
  await h.open();
  const replacement = h.manager.surfaces.get('browser-1');
  resume(undefined);
  await rejected;
  assert.equal(h.manager.surfaces.get('browser-1'), replacement);
  assert.equal(replacement.view.webContents.destroyed, false);
  h.manager.close('browser-1');
  const failed = browserHarness();
  failed.backend.acquireTunnelRoute = async () => {
    throw new Error('VPN unavailable');
  };
  await assert.rejects(failed.open(), /VPN unavailable/);
  assert.equal(failed.children.size, 0);
  assert.equal(failed.releases.length, 1);
});

test('a VPN browser cannot finish opening after its acquired lease disappears during setup', async () => {
  const h = browserHarness();
  const runBackend = h.sandbox.runBackend;
  let resume!: () => void;
  h.sandbox.runBackend = async (action: string, request: any) => {
    if (action === 'extension-read')
      return new Promise((resolve) => {
        resume = () => resolve({ enabled: false });
      });
    return runBackend(action, request);
  };
  const opening = h.open();
  const outcome = opening.then(
    () => 'connected',
    () => 'rejected',
  );
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(h.acquisitions.length, 1);
  h.manager.backendStopped();
  resume();
  assert.equal(await outcome, 'rejected');
  assert.equal(h.children.size, 0);
  assert.equal(h.manager.surfaces.size, 0);
  assert.equal(
    h.events.some((event) => event.type === 'connected'),
    false,
  );
});

test('a VPN drop releases the shared lease and reconnects all tabs in place', async () => {
  const h = browserHarness();
  await h.open();
  await h.command('new-tab');
  await h.command('navigate', { url: 'https://second.internal/' });
  const record = h.manager.surfaces.get('browser-1');
  const contents = record.tabs.all().map((view: any) => view.webContents);
  const before = h.events.at(-1).browser;
  assert.equal(contents.length, 2);
  const request = h.acquisitions[0] as { onExit: () => void };
  request.onExit();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(h.manager.surfaces.get('browser-1'), record);
  assert.equal(h.children.size, 2);
  assert.ok(contents.every((tab) => !tab.destroyed));
  assert.equal(h.releases.length, 1);
  assert.equal(record.vpn.endpoint.upstream, undefined);
  assert.equal(h.events.at(-1).type, 'vpn-state');
  assert.equal(h.events.at(-1).browser.vpnStatus, 'disconnected');
  assert.deepEqual(h.events.at(-1).browser.tabs, before.tabs);
  await assert.rejects(
    h.command('navigate', { url: 'https://other.internal/' }),
    /Reconnect the VPN/,
  );
  await assert.rejects(h.command('reload'), /Reconnect the VPN/);
  assert.equal(contents[1].opens({ url: 'https://other.internal/' }).action, 'deny');
  assert.equal(contents[1].getURL(), 'https://second.internal/');

  const acquire = h.backend.acquireTunnelRoute;
  h.backend.acquireTunnelRoute = async () => {
    throw new Error('VPN authentication was cancelled');
  };
  await assert.rejects(h.command('reconnect-vpn'), /authentication was cancelled/);
  assert.equal(h.releases.length, 2);
  assert.equal(record.vpn.endpoint.upstream, undefined);
  assert.equal(h.events.at(-1).browser.vpnStatus, 'disconnected');

  h.backend.acquireTunnelRoute = async (request) => ({
    ...(await acquire(request)),
    socksEndpoint: '127.0.0.1:2090',
  });
  const reconnecting = h.command('reconnect-vpn');
  assert.equal(h.events.at(-1).browser.vpnStatus, 'reconnecting');
  assert.equal(await h.command('reconnect-vpn'), false);
  assert.equal(await reconnecting, true);
  assert.equal((h.acquisitions.at(-1) as any).tunnelConfigId, 'vpn-1');
  assert.equal(h.events.at(-1).browser.vpnStatus, 'active');
  assert.equal(h.events.at(-1).browser.activeTabId, before.activeTabId);
  assert.deepEqual(h.events.at(-1).browser.tabs, before.tabs);
  assert.deepEqual(
    record.tabs.all().map((view: any) => view.webContents),
    contents,
  );
  assert.ok(contents.every((tab) => tab.reloads === 0));
  assert.equal(record.vpn.endpoint.upstream, 2090);
  request.onExit();
  assert.equal(h.events.at(-1).browser.vpnStatus, 'active');
});

test('a VPN reconnect rejects a direct route and a late acquisition after closing', async () => {
  const h = browserHarness();
  await h.open();
  const record = h.manager.surfaces.get('browser-1');
  (h.acquisitions[0] as { onExit: () => void }).onExit();
  const acquire = h.backend.acquireTunnelRoute;
  h.backend.acquireTunnelRoute = async (request) => ({
    ...(await acquire(request)),
    active: false,
    socksEndpoint: '',
  });
  await assert.rejects(h.command('reconnect-vpn'), /different route/);
  assert.equal(h.events.at(-1).browser.vpnStatus, 'disconnected');
  assert.equal(record.vpn.endpoint.upstream, undefined);

  let finish!: () => void;
  let started!: () => void;
  const acquisitionStarted = new Promise<void>((resolve) => {
    started = resolve;
  });
  h.backend.acquireTunnelRoute = async (request) => {
    await new Promise<void>((resolve) => {
      finish = resolve;
      started();
    });
    return acquire(request);
  };
  const reconnecting = h.command('reconnect-vpn');
  await acquisitionStarted;
  const cleanup = Promise.withResolvers<void>();
  record.vpn.session.closeAllConnections = () => cleanup.promise;
  h.manager.close('browser-1');
  assert.equal(record.vpn.endpoint.upstream, undefined);
  finish();
  assert.equal(await reconnecting, false);
  assert.equal(record.vpn.endpoint.upstream, undefined);
  assert.equal(h.manager.surfaces.size, 0);
  assert.equal(h.releases.length, 3);
  // Port retirement waits for Chromium cleanup independently of the cancelled reconnect.
  assert.equal(record.vpn.endpoint.closed, false);
  cleanup.resolve();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(record.vpn.endpoint.closed, true);
});

test('an old VPN exit cannot disconnect a replacement browser', async () => {
  const h = browserHarness();
  await h.open();
  const oldRequest = h.acquisitions[0] as { onExit: () => void };
  await h.open();
  const replacement = h.manager.surfaces.get('browser-1');
  oldRequest.onExit();
  assert.equal(h.manager.surfaces.get('browser-1'), replacement);
  assert.equal(replacement.view.webContents.destroyed, false);
  h.manager.close('browser-1');
});

test('a VPN reconnect cannot publish active after the relay acknowledgement loses its lease', async () => {
  const h = browserHarness();
  await h.open();
  (h.acquisitions[0] as { onExit: () => void }).onExit();
  const record = h.manager.surfaces.get('browser-1');
  let applying!: () => void;
  const applyingRoute = new Promise<void>((resolve) => {
    applying = resolve;
  });
  let acknowledge!: () => void;
  record.vpn.endpoint.connect = async (port: number) => {
    record.vpn.endpoint.upstream = port;
    applying();
    await new Promise<void>((resolve) => {
      acknowledge = resolve;
    });
  };
  const reconnecting = h.command('reconnect-vpn');
  await applyingRoute;
  (h.acquisitions[1] as { onExit: () => void }).onExit();
  assert.equal(h.events.at(-1).browser.vpnStatus, 'disconnected');
  acknowledge();
  assert.equal(await reconnecting, false);
  assert.equal(record.vpn.endpoint.upstream, undefined);
  assert.equal(h.events.at(-1).browser.vpnStatus, 'disconnected');
  assert.equal(h.manager.surfaces.get('browser-1'), record);
});

test('Quick Connect requires its requested VPN while a saved Direct choice remains available', async () => {
  const h = browserHarness({ active: false, socks: '' });
  const initialSessionCount = h.sessions.size;
  await assert.rejects(h.open(), /requested VPN tunnel is unavailable/);
  assert.equal(h.children.size, 0);
  assert.equal(h.sessions.size, initialSessionCount);
  assert.equal(h.releases.length, 1);
  const acquire = h.backend.acquireTunnelRoute;
  h.backend.acquireTunnelRoute = async (request) => ({
    ...(await acquire(request)),
    active: true,
    configuredTunnelId: 'other-vpn',
  });
  await assert.rejects(h.open(), /VPN route no longer matches/);
  assert.equal(h.children.size, 0);
  assert.equal(h.releases.length, 2);
  h.backend.acquireTunnelRoute = acquire;
  const target = await h.open('browser-1', undefined, {
    nodeId: 'saved',
    address: undefined,
    tunnelConfigId: undefined,
  });
  const record = h.manager.surfaces.get('browser-1');
  assert.equal(target.browser.route, 'direct');
  assert.equal(record.tunnelLeaseId, undefined);
  assert.equal(h.manager.tunnelLeases.has('browser-1'), false);
  assert.equal(h.releases.length, 3);
  assert.equal(h.sessions.get(record.partition)!.proxy, undefined);
  h.manager.close('browser-1');
});

test('locking during VPN authentication promptly releases the reconnect lease', async () => {
  const h = browserHarness();
  await h.open();
  const record = h.manager.surfaces.get('browser-1');
  (h.acquisitions[0] as { onExit: () => void }).onExit();
  const acquire = h.backend.acquireTunnelRoute;

  let startAuthentication!: (leaseId: string) => void;
  const authentication = new Promise<string>((resolve) => {
    startAuthentication = resolve;
  });
  let finishAuthentication!: () => void;
  h.backend.acquireTunnelRoute = async (request) => {
    startAuthentication(request.leaseId);
    await new Promise<void>((resolve) => {
      finishAuthentication = resolve;
    });
    throw new Error('VPN authentication was cancelled');
  };
  const attempt = h.command('reconnect-vpn');
  const rejected = assert.rejects(attempt, /authentication was cancelled/);
  const lease = await authentication;
  h.authSession.authorizationEpoch++;
  h.authSession.isAccessAllowed = false;
  h.manager.cancelTunnelReconnects();
  assert.equal(h.releases.at(-1), lease);
  assert.equal(h.manager.tunnelLeases.isActive('browser-1', lease), false);
  assert.equal(h.events.at(-1).browser.vpnStatus, 'disconnected');

  h.authSession.isAccessAllowed = true;
  h.backend.acquireTunnelRoute = acquire;
  assert.equal(await h.command('reconnect-vpn'), true);
  finishAuthentication();
  await rejected;
  assert.equal(h.events.at(-1).browser.vpnStatus, 'active');
  assert.equal(h.manager.surfaces.get('browser-1'), record);
});

test('locking cancels a browser reconnect waiting for the previous VPN lease to be released', async () => {
  const h = browserHarness();
  await h.open();
  const record = h.manager.surfaces.get('browser-1');
  const disconnect = record.vpn.endpoint.disconnect.bind(record.vpn.endpoint);
  let finishRelease!: () => void;
  const release = new Promise<void>((resolve) => {
    finishRelease = resolve;
  });
  record.vpn.endpoint.disconnect = async () => {
    await release;
    return disconnect();
  };
  (h.acquisitions[0] as { onExit: () => void }).onExit();
  const cancelled = h.command('reconnect-vpn');
  assert.equal(h.events.at(-1).browser.vpnStatus, 'reconnecting');
  assert.equal(h.acquisitions.length, 1);

  h.authSession.authorizationEpoch++;
  h.authSession.isAccessAllowed = false;
  h.manager.cancelTunnelReconnects();
  assert.equal(h.events.at(-1).browser.vpnStatus, 'disconnected');

  h.authSession.isAccessAllowed = true;
  const retry = h.command('reconnect-vpn');
  finishRelease();
  assert.equal(await cancelled, false);
  assert.equal(await retry, true);
  assert.equal(h.acquisitions.length, 2);
  assert.equal(h.releases.length, 1);
  assert.equal(h.events.at(-1).browser.vpnStatus, 'active');
});

test('a vault proxy stays on its Browser relay and both partitions release the old port on reopen', async () => {
  const proxy = new WebTunnelProxy();
  const events: string[] = [];
  const vaultFlushed = Promise.withResolvers<void>();
  const session = (name: string, flush?: Promise<void>) =>
    ({
      setProxy: async ({ proxyRules }: Electron.ProxyConfig) => {
        events.push(`${name} ${proxyRules}`);
      },
      forceReloadProxyConfig: async () => {},
      closeAllConnections: async () => {
        await flush;
      },
    }) as unknown as Electron.Session;
  const vault = session('vault', vaultFlushed.promise);
  const originalWeb = session('original Web');
  const replacementWeb = session('replacement Web');
  const makeEndpoint = (name: string) =>
    ({
      disconnect: async () => {
        events.push(`disconnect ${name}`);
      },
      close: async () => {
        events.push(`close ${name}`);
      },
    }) as unknown as WebTunnelEndpoint;
  const original = makeEndpoint('original');
  const replacement = makeEndpoint('replacement');
  const originalConfig = { ...blockedWebTunnelProxy, proxyRules: 'socks5://127.0.0.1:53001' };
  const replacementConfig = { ...blockedWebTunnelProxy, proxyRules: 'socks5://127.0.0.1:53002' };
  await proxy.attach(vault, original, originalConfig, [originalWeb]);
  const detached = proxy.detach(vault, original);
  const reopened = proxy.attach(vault, replacement, replacementConfig, [replacementWeb]);
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(events, [
    `vault ${originalConfig.proxyRules}`,
    `original Web ${originalConfig.proxyRules}`,
    'disconnect original',
    `vault ${blockedWebTunnelProxy.proxyRules}`,
    `original Web ${blockedWebTunnelProxy.proxyRules}`,
  ]);
  vaultFlushed.resolve();
  await detached;
  await reopened;
  assert.equal(events.filter((event) => event === 'close original').length, 1);
  assert.equal(events.includes(`original Web ${replacementConfig.proxyRules}`), false);
  assert.ok(
    events.indexOf('close original') < events.indexOf(`vault ${replacementConfig.proxyRules}`),
  );
  assert.equal(events.at(-1), `replacement Web ${replacementConfig.proxyRules}`);
});

test('a retired browser proxy keeps its port reserved through Chromium cleanup and failed retries', async () => {
  const calls: string[] = [];
  let flushConnections!: () => void;
  let failFlush = true;
  const session = {
    setProxy: async ({ proxyRules }: Electron.ProxyConfig) => {
      calls.push(proxyRules!);
    },
    forceReloadProxyConfig: async () => {},
    closeAllConnections: async () => {
      if (failFlush) throw new Error('Chromium close failed');
      await new Promise<void>((resolve) => {
        flushConnections = resolve;
      });
    },
  } as unknown as Electron.Session;
  const makeEndpoint = (name: string) =>
    ({
      disconnect: () => calls.push(`disconnect ${name}`),
      close: () => calls.push(`close ${name}`),
    }) as unknown as WebTunnelEndpoint;
  const oldEndpoint = makeEndpoint('old');
  const newEndpoint = makeEndpoint('new');
  const proxy = new WebTunnelProxy();
  const oldConfig = { ...blockedWebTunnelProxy, proxyRules: 'socks5://127.0.0.1:53001' };
  const newConfig = { ...blockedWebTunnelProxy, proxyRules: 'socks5://127.0.0.1:53002' };
  await proxy.attach(session, oldEndpoint, oldConfig);
  await assert.rejects(proxy.detach(session, oldEndpoint), /Chromium close failed/);
  assert.deepEqual(calls, [
    oldConfig.proxyRules,
    'disconnect old',
    blockedWebTunnelProxy.proxyRules,
  ]);

  failFlush = false;
  const attached = proxy.attach(session, newEndpoint, newConfig);
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(calls.at(-1), newConfig.proxyRules);
  await proxy.detach(session, oldEndpoint);
  assert.equal(calls.at(-1), newConfig.proxyRules);
  flushConnections();
  await attached;
  assert.equal(calls.at(-1), 'close old');
});

test('cancelled native shortcuts cannot focus a replacement tab after a delayed popup flush', async () => {
  const h = browserHarness();
  await h.open();
  const record = h.manager.surfaces.get('browser-1');
  let focusCalls = 0;
  h.owner.webContents.focus = () => {
    focusCalls++;
  };
  let resume!: () => void;
  const flush = new Promise<void>((resolve) => {
    resume = resolve;
  });
  h.manager.bitwardenPopups.set('browser-1', { setVisible() {} });
  h.manager.closeBitwardenPopup = async () => {
    await flush;
    h.manager.bitwardenPopups.delete('browser-1');
  };
  record.view.webContents.emit(
    'before-input-event',
    { preventDefault() {} },
    { type: 'keyDown', control: true, key: 't' },
  );
  await new Promise((resolve) => setImmediate(resolve));
  h.manager.addBrowserTab('browser-1', record, 'https://replacement.internal/');
  resume();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(record.tabs.size, 2);
  assert.equal(focusCalls, 0);
  assert.equal(
    h.events.some((event) => event.type === 'focus-address'),
    false,
  );
  h.manager.close('browser-1');
});

test('production navigation errors retain diagnostic codes without copying sensitive URL text', () => {
  const source = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8');
  const code = source.slice(
    source.indexOf('function describeWebNavigationError('),
    source.indexOf('const vaultWebConnections = new VaultWebConnections('),
  );
  const formatters = vm.runInNewContext(
    stripTypeScriptTypes(`${code}; ({ describeWebNavigationError, describeWebLoadFailure });`),
    { Error },
    { filename: 'wormhole-web-browser-errors.js' },
  );
  const format = formatters.describeWebNavigationError;
  const secret = 'synthetic-sensitive-value';
  assert.doesNotMatch(
    format(new Error(`ERR_FAILED (-2) loading https://example.test/?token=${secret}#${secret}`)),
    /synthetic-sensitive-value/,
  );
  for (const value of [
    undefined,
    null,
    'untrusted error text',
    {},
    { errno: NaN },
    { code: `ERR_FAILED\n${secret}` },
    { code: 'x'.repeat(1000) },
  ]) {
    assert.equal(format(value), 'The browser could not start the page.');
  }
  assert.match(format({ code: 'ERR_FAILED' }), /ERR_FAILED/);
  for (const [errno, expected] of [
    [-105, /resolved/],
    [-102, /unreachable/],
    [-7, /timed out/],
    [-118, /timed out/],
    [-101, /reset/],
    [-100, /closed/],
    [-324, /no response/],
    ...[-200, -201, -202, -203, -204].map((value) => [value, /certificate/]),
    [-2, /ERR_FAILED/],
  ] as const) {
    assert.match(format({ errno, code: 'ERR_FAILED', message: secret }), expected);
  }
  assert.equal(formatters.describeWebLoadFailure(-2, secret), 'Navigation failed.');
  assert.equal(formatters.describeWebLoadFailure(-2, ''), 'Navigation failed.');
});

test('legacy saved flags and certificate errors alone cannot grant Browser trust', async () => {
  const h = browserHarness();
  const url = 'https://router.internal/admin';
  await h.open('browser-1', 'vpn-1', { ignoreCertErrors: true });
  const record = h.manager.surfaces.get('browser-1');
  const contents = record.view.webContents;
  let handled = false;
  contents.emit(
    'certificate-error',
    { preventDefault: () => (handled = true) },
    url,
    'net::ERR_CERT_AUTHORITY_INVALID',
    { data: '' },
    () => (handled = true),
  );
  assert.equal(handled, false);
  assert.equal(record.tabs.snapshot('vpn').tabs[0].certificateWarning, undefined);
});

test('Browser request diagnostics retain document cache misses and real subresource failures', () => {
  const url = 'https://router.internal:8443/path?fixture=secret';
  assert.equal(
    browserNetworkFailure('net::ERR_CACHE_MISS', 'GET', url, 'subresource', 'direct'),
    undefined,
  );
  assert.deepEqual(browserNetworkFailure('net::ERR_CACHE_MISS', 'GET', url, 'document', 'direct'), {
    code: 'ERR_CACHE_MISS',
    method: 'GET',
    origin: 'https://router.internal:8443',
    resource: 'document',
    route: 'direct',
  });
  assert.equal(
    browserNetworkFailure('net::ERR_CERT_DATE_INVALID', 'GET', url, 'subresource', 'vpn')?.code,
    'ERR_CERT_DATE_INVALID',
  );
});

test('revoking a saved certificate exception closes its live tabs and rejects stale opens', async () => {
  const h = browserHarness();
  const saved = { nodeId: 'saved', ignoreCertErrors: true };
  await h.open('original', undefined, saved);
  await h.command('new-tab', {}, 'original');
  const original = h.manager.surfaces.get('original');
  const oldGuests = original.tabs
    .all()
    .map((view: { webContents: { isDestroyed(): boolean } }) => view.webContents);
  await h.open('copy', undefined, saved);
  const strict = { ...saved, ignoreCertErrors: false };
  await h.open('strict-copy', undefined, strict);
  await h.open('approved-copy', undefined, strict);
  const approved = h.manager.surfaces.get('approved-copy');
  const approvedTabId = approved.tabs.activeId;
  const approvedStrictView = approved.view;
  const approvedView = new h.sandbox.WebContentsView({
    webPreferences: { partition: 'temporary-approval' },
  });
  let retired = false;
  h.manager.certificateTabs.set(approvedView, {
    isolated: {
      strictView: approvedStrictView,
      origin: 'https://loopback.test',
      enabled: true,
      retire: () => {
        retired = true;
      },
    },
  });
  approved.tabs.replaceSurface(approvedTabId, approvedView);
  await h.open('warning-copy', undefined, strict);
  const blocked = h.manager.surfaces.get('warning-copy');
  h.manager.certificateTabs.get(blocked.view).pending = {
    id: 'warning',
    origin: 'https://loopback.test',
    code: 'ERR_CERT_AUTHORITY_INVALID',
  };
  await h.open('unrelated', undefined, { ...saved, nodeId: 'unrelated' });
  await h.open('quick-connect', '', { ignoreCertErrors: true });

  const runBackend = h.sandbox.runBackend;
  const extensionStarted = Promise.withResolvers<void>();
  const finishExtension = Promise.withResolvers<void>();
  h.sandbox.runBackend = async (action: string, request: unknown) => {
    if (action === 'extension-read') {
      extensionStarted.resolve();
      await finishExtension.promise;
    }
    return runBackend(action, request);
  };
  const staleOpen = h.open('pending', undefined, strict);
  await extensionStarted.promise;

  h.manager.revokeSavedCertificateExceptions('saved');
  assert.equal(h.manager.surfaces.has('original'), false);
  assert.equal(h.manager.surfaces.has('copy'), false);
  assert.equal(h.manager.surfaces.has('approved-copy'), false);
  assert.equal(h.manager.surfaces.has('warning-copy'), false);
  assert.equal(retired, true);
  assert.equal(approvedStrictView.webContents.isDestroyed(), true);
  assert.equal(approvedView.webContents.isDestroyed(), true);
  assert.ok(oldGuests.every((contents: { isDestroyed(): boolean }) => contents.isDestroyed()));
  for (const id of ['strict-copy', 'unrelated', 'quick-connect']) {
    assert.equal(h.manager.surfaces.has(id), true);
  }
  finishExtension.resolve();
  await assert.rejects(staleOpen, /certificate settings changed/);
  assert.equal(h.manager.surfaces.has('pending'), false);

  await h.open('original', undefined, { ...saved, ignoreCertErrors: false });
  assert.equal(h.manager.surfaces.get('original').target.ignoreCertErrors, false);
  assert.notEqual(h.manager.surfaces.get('original').partition, original.partition);
  for (const id of ['original', 'strict-copy', 'unrelated', 'quick-connect']) h.manager.close(id);
});

test('a replaced certificate guest cannot mark the restored strict tab as failed', async () => {
  const h = browserHarness();
  await h.manager.open(h.owner, { sessionId: 'browser-1', attempt: 1, blank: true });
  const record = h.manager.surfaces.get('browser-1');
  const tabId = record.tabs.activeId;
  const strictView = record.tabs.get(tabId);
  const approvedView = new h.sandbox.WebContentsView({
    webPreferences: { partition: 'temporary-approval' },
  });
  const navigation = Promise.withResolvers<void>();
  approvedView.webContents.loadURL = () => navigation.promise;
  const retire = () => {};
  h.manager.certificateTabs.set(approvedView, {
    isolated: { strictView, origin: 'https://loopback.test', enabled: true, retire },
  });
  record.tabs.replaceSurface(tabId, approvedView);
  record.tabs.update(tabId, { certificateException: true });

  const destination = 'http://127.0.0.1:8080/return';
  await h.command('navigate', { url: destination });
  h.manager.restoreStrictBrowserTab(record, tabId, approvedView, destination);
  navigation.reject({ code: 'ERR_FAILED' });
  await new Promise((resolve) => setImmediate(resolve));

  const tab = record.tabs.snapshot('direct').tabs[0];
  assert.equal(record.tabs.get(tabId), strictView);
  assert.equal(tab.url, destination);
  assert.equal(tab.isLoading, false);
  assert.equal(tab.certificateException, undefined);
  assert.equal(tab.error, undefined);
  h.manager.close('browser-1');
});

test('a blank reset remains the Back destination and cannot erase a later certificate warning', async () => {
  const h = browserHarness();
  await h.manager.open(h.owner, { sessionId: 'browser-1', attempt: 1, blank: true });
  const record = h.manager.surfaces.get('browser-1');
  const tabId = record.tabs.activeId;
  const contents = record.view.webContents;
  await h.command('new-tab');
  const siblingId = record.tabs.activeId;
  const state = (id: string) =>
    record.tabs.snapshot('direct').tabs.find((tab: { id: string }) => tab.id === id);
  const sibling = state(siblingId);
  await h.command('select-tab', { tabId });

  const reset = Promise.withResolvers<void>();
  const code = 'ERR_CERT_AUTHORITY_INVALID';
  const observeCertificate = (url: string) =>
    contents.emit(
      'certificate-error',
      { preventDefault: assert.fail },
      url,
      'net::' + code,
      { data: rootCertificates[0] },
      assert.fail,
    );
  const failCertificate = (url: string) =>
    contents.emit('did-fail-load', {}, -202, code, url, true);
  contents.loadURL = async (url: string) => {
    if (url === 'about:blank') return reset.promise;
    contents.session.requestFilter(
      { url, method: 'GET', resourceType: 'mainFrame', webContentsId: contents.id },
      ({ cancel }: { cancel?: boolean }) => assert.ok(!cancel),
    );
  };

  const origin = 'https://127.0.0.1:8443';
  const original = origin + '/first';
  contents.emit('did-navigate', {}, 'http://127.0.0.1:8080/previous', 200);
  contents.emit('did-navigate', {}, 'about:blank', -1);
  await h.command('navigate', { url: original });
  observeCertificate(original);
  failCertificate(original);
  const originalWarning = state(tabId).certificateWarning;
  assert.ok(originalWarning);

  await h.command('certificate-back', { tabId, warningId: originalWarning.id });
  assert.equal(state(tabId).url, 'about:blank');
  const early = origin + '/early';
  await h.command('navigate', { url: early });
  observeCertificate(early);
  contents.emit('did-navigate', {}, 'about:blank', -1);
  reset.resolve();
  failCertificate(early);

  const warning = state(tabId).certificateWarning;
  assert.equal(warning?.origin, origin);
  assert.equal(warning.code, code);
  assert.notEqual(warning.id, originalWarning.id);
  assert.equal(state(tabId).error, undefined);
  assert.equal(state(tabId).certificateException, undefined);

  const unreachable = 'http://127.0.0.1:8080/unreachable';
  await h.command('navigate', { url: unreachable });
  contents.emit('did-fail-load', {}, -102, 'ERR_CONNECTION_REFUSED', unreachable, true);
  assert.equal(state(tabId).certificateWarning, undefined);
  assert.equal(state(tabId).error, 'Target unavailable');
  assert.deepEqual(state(siblingId), sibling);
  h.manager.close('browser-1');
});

test('navigation restrictions, cancellations and tab limits fail closed', async () => {
  const h = browserHarness({ socks: '' });
  await h.open();
  const record = h.manager.surfaces.get('browser-1');
  const contents = record.view.webContents;
  const prevent = (url: string) => {
    let prevented = false;
    contents.emit(
      'will-navigate',
      {
        preventDefault: () => {
          prevented = true;
        },
      },
      url,
    );
    return prevented;
  };
  assert.equal(prevent('https://outside.internal/'), true);
  const currentUrl = contents.getURL();
  assert.equal(prevent('https://router.internal/admin'), false);
  assert.equal(contents.getURL(), currentUrl, 'Do not replay a page navigation with loadURL');
  assert.equal(prevent('https://127.0.0.1:53001/'), false);
  contents.emit('page-title-updated');
  contents.emit('did-navigate-in-page');
  contents.loadURL = async () => {
    throw { code: 'ERR_ABORTED' };
  };
  await h.command('navigate', { url: 'https://router.internal/redirect' });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(record.tabs.snapshot('vpn').tabs[0].error, undefined);
  contents.loadURL = async () => {
    throw new Error('Connection refused');
  };
  await h.command('navigate', { url: 'https://router.internal/failure' });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(record.tabs.snapshot('vpn').tabs[0].error, 'Navigation failed');
  h.authSession.isAccessAllowed = false;
  assert.equal(prevent('https://127.0.0.1:53001/'), true);
  await h.command('new-tab');
  assert.equal(record.tabs.size, 1);
  h.authSession.isAccessAllowed = true;
  await h.command('select-tab', { tabId: 'missing' });
  await h.command('close-tab', { tabId: 'missing' });
  for (let index = 1; index < webBrowserTabLimit; index++) await h.command('new-tab');
  await assert.rejects(h.command('new-tab'), /cannot open another tab/);
  assert.equal(record.view.webContents.opens({ url: 'https://router.internal/' }).action, 'deny');
  h.manager.setBounds(
    {},
    { sessionId: 'browser-1', x: 0, y: 0, width: 100, height: 100, visible: true },
  );
  h.manager.close('browser-1');
  const count = h.events.length;
  h.manager.failBrowserTab('browser-1', record, record.tabs.activeId, 'Late failure');
  await h.command('reload');
  assert.equal(h.events.length, count);
});

function vaultBrowserHarness({ routed = true } = {}) {
  const preparations: any[] = [],
    closes: string[] = [],
    retirements: string[] = [];
  let closeFailure = false,
    hold: Promise<void> | undefined;
  const connections = {
    async open(q: any, epoch: number, owner: () => boolean, onClosed: () => void) {
      const entry = { q, epoch, owner, onClosed, active: true };
      preparations.push(entry);
      await hold;
      return {
        target: {
          url: 'https://native.example:8443/path',
          host: 'native.example',
          port: 8443,
          protocol: 'https',
          ignoreCertErrors: false,
          ...(routed
            ? { tunnelConfigId: 'b'.repeat(36), proxyUrl: 'socks5://127.0.0.1:1081' }
            : {}),
        },
        route: routed ? 'socks5' : 'direct',
        active: () => entry.active && owner(),
      };
    },
    async close(id: string) {
      closes.push(id);
      if (closeFailure) throw Error('private close diagnostic');
    },
    async retireRoute(id: string) {
      retirements.push(id);
      if (closeFailure) throw Error('private close diagnostic');
    },
    async retireAllRoutes() {
      if (closeFailure) throw Error('private close diagnostic');
    },
    async closeAll() {
      if (closeFailure) throw Error('private close diagnostic');
    },
  };
  const h = browserHarness({ vault: { active: () => true, connections } });
  h.sandbox.runBackend = async () => {
    throw Error('legacy backend must not be called');
  };
  const id = '10000000-0000-4000-8000-000000000001';
  const nodeId = '20000000-0000-4000-8000-000000000001';
  const open = (owner = h.owner, sid = id, trusted = () => true) =>
    h.manager.open(owner, { sessionId: sid, nodeId, attempt: 1 }, trusted);
  return {
    ...h,
    id,
    nodeId,
    preparations,
    closes,
    retirements,
    nativeOpen: open,
    failClose: (value: boolean) => {
      closeFailure = value;
    },
    hold: (value: Promise<void> | undefined) => {
      hold = value;
    },
  };
}

test('Quick browser tabs share one target and profile failures retain authority until a confirmed retry', async () => {
  const h = vaultBrowserHarness();
  const quickTarget = {
    protocol: 'https',
    host: 'native.example',
    port: 8443,
    credentialId: '',
    tunnelId: '',
    sshAutoSudo: false,
    httpPath: '/path',
    ignoreCertificateErrors: false,
    rdp: null,
  };
  await h.manager.open(h.owner, { sessionId: h.id, attempt: 1, quickTarget });
  const record = h.manager.surfaces.get(h.id),
    first = record.view.webContents;
  assert.equal(h.preparations.length, 1);
  assert.deepEqual(JSON.parse(JSON.stringify(h.preparations[0].q)), {
    sessionId: h.id,
    quickTarget,
  });
  await h.manager.command(h.owner, { sessionId: h.id, operation: 'new-tab' });
  const second = record.view.webContents;
  await h.manager.command(h.owner, {
    sessionId: h.id,
    operation: 'close-tab',
    tabId: record.tabs.activeId,
  });
  assert.equal(second.isDestroyed(), true);
  assert.equal(first.isDestroyed(), false);
  assert.equal(h.closes.length, 0);
  const browserSession = h.sessions.get(record.partition)!;
  const clear = browserSession.clearCache.bind(browserSession);
  browserSession.clearCache = async () => {
    throw Error('private profile diagnostic');
  };
  await assert.rejects(h.manager.closeForContents(h.owner.webContents, h.id), /Web shutdown/);
  assert.equal(first.isDestroyed(), true);
  assert.equal(h.closes.length, 0, 'failed profile cleanup cannot retire the native target');
  assert.ok(h.retirements.length > 0, 'route shutdown does not wait for profile success');
  assert.equal(h.manager.vaultSessionOwners.size, 1);
  browserSession.clearCache = clear;
  await h.manager.closeForContents(h.owner.webContents, h.id);
  assert.equal(h.closes.length, 1);
  assert.equal(h.manager.vaultSessionOwners.size, 0);
  await h.manager.closeForContents(h.owner.webContents, h.id);
  assert.equal(h.closes.length, 1);
});

test('failed forced view close is retryable after actual late destruction', async () => {
  const h = vaultBrowserHarness();
  await h.nativeOpen();
  const record = h.manager.surfaces.get(h.id),
    contents = record.view.webContents;
  const close = contents.close.bind(contents);
  contents.close = () => {
    throw Error('private diagnostic');
  };
  await assert.rejects(h.manager.stopVaultSessions());
  assert.equal(h.closes.length, 0);
  close();
  await h.manager.stopVaultSessions();
  assert.equal(h.manager.vaultSessionOwners.size, 0);
  assert.equal(h.closes.length, 1);
});

test('vault close uses the captured document when the BrowserWindow has already been destroyed', async () => {
  const h = vaultBrowserHarness();
  await h.nativeOpen();
  const contents = h.owner.webContents;
  h.owner.isDestroyed = () => true;
  Object.defineProperty(h.owner, 'webContents', {
    get() {
      throw Error('Object has been destroyed');
    },
  });
  await h.manager.closeForContents(contents, h.id);
  assert.equal(h.manager.vaultSessionOwners.size, 0);
  assert.equal(h.closes.length, 1);
});

test('vault browser applies its native proxy before navigation and keeps it out of app responses', async () => {
  for (const routed of [false, true]) {
    const h = vaultBrowserHarness({ routed });
    const result = await h.nativeOpen();
    assert.equal(result.proxyUrl, undefined);
    assert.equal(result.url, 'https://native.example:8443/path');
    assert.equal(result.browser.route, routed ? 'vpn' : 'direct');
    const record = h.manager.surfaces.get(h.id);
    assert.equal(h.preparations[0].epoch, h.authSession.authorizationEpoch + 1);
    assert.equal(
      h.preparations[0].owner(),
      true,
      'ownership survives pending-to-active transition',
    );
    assert.equal(h.sessions.get(record.partition)!.proxy.mode, routed ? 'fixed_servers' : 'direct');
    assert.equal(h.acquisitions.length, 0);
    await h.manager.command(h.owner, { sessionId: h.id, operation: 'new-tab' });
    assert.equal(h.preparations.length, 1, 'tabs share one native preparation');
    await h.manager.stopVaultSessions();
    assert.equal(record.disposed, true);
    assert.equal(h.sessions.get(record.partition)!.storageCleared, true);
    assert.equal(h.sessions.get(record.partition)!.cacheCleared, true);
    assert.equal(h.sessions.get(record.partition)!.connectionsClosed, true);
    assert.equal(h.preparations[0].owner(), false);
    assert.equal(h.manager.vaultSessionOwners.size, 0);
    assert.equal(h.owner.listenerCount('closed'), 0);
  }
});

test('vault browser rejects target overrides, foreign windows and stale trusted documents', async () => {
  const h = vaultBrowserHarness();
  for (const extra of [
    { password: 'secret' },
    { address: 'https://attacker' },
    { credentialId: h.nodeId },
    { sessionId: 'not-id' },
  ]) {
    await assert.rejects(
      h.manager.open(h.owner, { sessionId: h.id, nodeId: h.nodeId, attempt: 1, ...extra }),
    );
  }
  await assert.rejects(h.nativeOpen(h.owner, h.id, () => false));
  await h.nativeOpen();
  const record = h.manager.surfaces.get(h.id);
  const foreign = Object.assign(new EventEmitter(), {
    ...h.owner,
    webContents: h.owner.webContents,
  });
  await assert.rejects(h.nativeOpen(foreign));
  assert.equal(record.disposed, false);
  h.manager.closeForOwner(foreign, h.id);
  assert.equal(record.disposed, false);
  h.manager.closeForOwner(h.owner, h.id);
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(record.disposed, true);
});

test('vault root document lifecycle closes active views and retains one hook per owner', async () => {
  for (const event of ['did-start-loading', 'render-process-gone', 'destroyed', 'closed']) {
    const h = vaultBrowserHarness();
    await h.nativeOpen();
    await h.nativeOpen(h.owner, '10000000-0000-4000-8000-000000000002');
    assert.equal(h.owner.webContents.listenerCount('did-start-loading'), 1);
    const records = [...h.manager.surfaces.values()];
    (event === 'closed' ? h.owner : h.owner.webContents).emit(event);
    assert.ok(records.every((r: any) => r.disposed));
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(h.manager.vaultSessionOwners.size, 0);
    assert.equal(h.owner.webContents.listenerCount('did-start-loading'), 0);
  }
});

test('vault pending preparation cannot create a view after reload, lock or lost route', async () => {
  for (const loss of ['reload', 'epoch', 'trust', 'route']) {
    const h = vaultBrowserHarness();
    let resume!: () => void,
      trusted = true;
    h.hold(
      new Promise<void>((resolve) => {
        resume = resolve;
      }),
    );
    const pending = h.nativeOpen(h.owner, h.id, () => trusted);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(h.preparations.length, 1);
    if (loss === 'reload') h.owner.webContents.emit('did-start-loading');
    if (loss === 'epoch') h.authSession.authorizationEpoch++;
    if (loss === 'trust') trusted = false;
    if (loss === 'route') h.preparations[0].active = false;
    resume();
    await assert.rejects(pending, /Vault web connection could not be opened/);
    assert.equal(h.children.size, 0);
    await h.manager.stopVaultSessions();
    assert.equal(h.manager.vaultSessionOwners.size, 0);
  }
});

test('vault old preparation and route callbacks cannot close a replacement browser', async () => {
  const h = vaultBrowserHarness();
  let resume!: () => void;
  h.hold(
    new Promise<void>((resolve) => {
      resume = resolve;
    }),
  );
  const old = h.nativeOpen();
  await new Promise((resolve) => setImmediate(resolve));
  h.hold(undefined);
  await h.nativeOpen();
  const replacement = h.manager.surfaces.get(h.id);
  const closes = h.closes.length;
  h.preparations[0].onClosed('route');
  resume();
  await assert.rejects(old);
  assert.equal(replacement.disposed, false);
  assert.equal(h.closes.length, closes);
  h.preparations[1].onClosed('route');
  assert.equal(replacement.disposed, true);
  assert.ok(h.events.some((event) => event.type === 'failed'));
  await h.manager.stopVaultSessions();
});

test('shared View revocation destroys and clears only the browser owned by the affected generation', async () => {
  const h = vaultBrowserHarness();
  const other = '66666666-6666-4666-8666-666666666666';
  await h.nativeOpen();
  await h.nativeOpen(h.owner, other);
  const affected = h.manager.surfaces.get(h.id);
  const independent = h.manager.surfaces.get(other);
  h.preparations[0].onClosed('view-revoked');
  await h.manager.releaseTunnel(h.id);
  assert.equal(affected.disposed, true);
  assert.equal(affected.view.webContents.isDestroyed(), true);
  assert.equal(h.manager.vaultSessionOwners.has(h.id), false);
  const profile = h.sessions.get(affected.partition)!;
  assert.equal(profile.connectionsClosed, true);
  assert.equal(profile.storageCleared, true);
  assert.equal(profile.cacheCleared, true);
  assert.equal(independent.disposed, false);
  assert.equal(independent.view.webContents.isDestroyed(), false);
  assert.equal(h.sessions.get(independent.partition)!.storageCleared, undefined);
  assert.ok(
    h.events.some(
      (event) =>
        event.type === 'failed' && event.error === 'Access to the shared browser was revoked.',
    ),
  );
  await h.manager.stopVaultSessions();
});

test('vault unconfirmed close retains ownership and fails global/window cleanup', async () => {
  const h = vaultBrowserHarness();
  await h.nativeOpen();
  const record = h.manager.surfaces.get(h.id);
  h.failClose(true);
  await assert.rejects(
    h.manager.flushAndCloseForWindow(h.owner),
    /Web shutdown could not be confirmed/,
  );
  assert.equal(record.disposed, true, 'views close before waiting for native exit');
  assert.equal(h.manager.vaultSessionOwners.size, 1);
  await assert.rejects(h.manager.stopVaultSessions());
  assert.equal(h.manager.vaultSessionOwners.size, 1);
  h.failClose(false);
  await h.manager.flushAndCloseAll();
  assert.equal(h.manager.vaultSessionOwners.size, 0);
});

test('vault lock never acknowledges a failed Chromium profile cleanup', async () => {
  for (const method of ['clearStorageData', 'clearCache', 'closeAllConnections']) {
    const h = vaultBrowserHarness();
    await h.nativeOpen();
    const record = h.manager.surfaces.get(h.id);
    h.sessions.get(record.partition)![method] = async () => {
      throw Error('private profile diagnostic');
    };
    await assert.rejects(h.manager.stopVaultSessions(), /Web shutdown could not be confirmed/);
    assert.equal(record.disposed, true);
    assert.equal(
      h.manager.vaultSessionOwners.size,
      1,
      'unconfirmed cleanup reserves browser identity',
    );
    assert.equal(h.preparations[0].owner(), false);
  }
});

test('vault cleanup waits for actual surface destruction and reports a failed forced close', async () => {
  for (const fail of [false, true]) {
    const h = vaultBrowserHarness();
    await h.nativeOpen();
    const record = h.manager.surfaces.get(h.id),
      contents = record.view.webContents;
    const close = contents.close.bind(contents);
    contents.close = (options: any) => {
      assert.equal(options.waitForBeforeUnload, false);
      if (fail) throw Error('private close diagnostic');
    };
    let settled = false;
    const pending = h.manager.stopVaultSessions();
    const observed = pending.then(
      () => {
        settled = true;
      },
      (error: Error) => {
        settled = true;
        return error;
      },
    );
    await new Promise((resolve) => setImmediate(resolve));
    if (!fail) {
      assert.equal(settled, false);
      assert.equal(
        h.sessions.get(record.partition)!.storageCleared,
        undefined,
        'No running document may write after cleanup',
      );
      close();
    }
    assert.equal(Boolean(await observed), fail);
    assert.equal(h.owner.webContents.listenerCount('did-start-loading'), fail ? 1 : 0);
  }
});

test('vault surface retirement rejects a timeout and accepts a late observed destruction', async () => {
  for (const destroyed of [false, true]) {
    const h = vaultBrowserHarness();
    // Keep production retirement logic; shorten only the timer in the Electron fake.
    h.sandbox.setTimeout = (fn: () => void) => setTimeout(fn, 1);
    const contents = Object.assign(new EventEmitter(), {
      isDestroyed: () => destroyed,
      close() {},
    });
    if (destroyed) {
      await h.manager.closeVaultContents(contents);
    } else {
      const live = setTimeout(() => {}, 1000);
      try {
        await assert.rejects(
          h.manager.closeVaultContents(contents),
          /Web surface shutdown could not be confirmed/,
        );
      } finally {
        clearTimeout(live);
      }
      assert.equal(contents.listenerCount('destroyed'), 0);
    }
  }
});

test('vault browser admission bounds pending opens and unconfirmed profile reservations together', async () => {
  const h = vaultBrowserHarness();
  let warnings = 0;
  h.sandbox.reportWarning = () => {
    warnings++;
  };
  const ids = Array.from(
    { length: 33 },
    (_, i) => '10000000-0000-4000-8000-' + String(i).padStart(12, '0'),
  );
  const pending = ids.map((id) => h.nativeOpen(h.owner, id));
  const results = await Promise.allSettled(pending);
  assert.equal(results.filter((r) => r.status === 'fulfilled').length, 32);
  assert.equal(h.preparations.length, 32);
  for (const record of h.manager.surfaces.values()) {
    h.sessions.get(record.partition)!.clearCache = async () => {
      throw Error('private cleanup diagnostic');
    };
  }
  await assert.rejects(h.manager.stopVaultSessions(), /Web shutdown could not be confirmed/);
  assert.equal(h.manager.vaultSessionOwners.size, 32);
  assert.equal(h.manager.pendingOpens.size, 0);
  assert.ok(warnings > 0, 'failed cleanup remains observable');
  await assert.rejects(h.nativeOpen(h.owner, ids[32]));
  assert.equal(h.preparations.length, 32, 'unconfirmed profiles still consume browser capacity');
});
