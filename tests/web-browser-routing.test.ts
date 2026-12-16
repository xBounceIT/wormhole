import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { once } from 'node:events';
import { createRequire, stripTypeScriptTypes } from 'node:module';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { Script } from 'node:vm';
import { build } from 'vite';

const require = createRequire(import.meta.url);

for (const [provider, directory, scenario] of [
  ['OpenVPN', 'wormhole-ovpnproxy', 'TestBrowserSOCKSServesInternalPageAndExternalResource'],
  ['shared VPN', 'internal/sockstun', 'TestBrowserProviderEndpoints'],
]) {
  test(`Chromium loads the internal page and CDN image over the ${provider} split SOCKS endpoint`, async () => {
    const { ELECTRON_RUN_AS_NODE: _runAsNode, ...env } = process.env;
    const args = ['test', '-json', '-count=1', '-run', `^${scenario}$`, '.'];
    const needsDisplay = process.platform === 'linux' && !env.DISPLAY;
    const { stdout } = await promisify(execFile)(
      needsDisplay ? 'xvfb-run' : 'go',
      needsDisplay ? ['--auto-servernum', 'go', ...args] : args,
      {
        cwd: fileURLToPath(new URL(`../tools/${directory}/`, import.meta.url)),
        env: { ...env, WORMHOLE_TEST_SPLIT_ELECTRON: require('electron') as string },
        timeout: 180_000,
        windowsHide: true,
      },
    );
    const events = stdout
      .trim()
      .split('\n')
      .map((line) => JSON.parse(line));
    assert.ok(
      events.some((event) => event.Test === scenario && event.Action === 'pass'),
      scenario,
    );
  });
}

test('real Chromium sibling tabs retain their proxy and never fall back to a direct connection', async () => {
  const source = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8');
  const helpers = [
    'web-browser-tabs',
    'web-browser-certificate',
    'web-tunnel-endpoint',
    'web-zoom',
    'web-session-attempt',
    'tunnel-lease-registry',
    'tunnel-route-snapshot',
    'keyed-single-flight',
    'keyed-task-tracker',
    'extension-mutation-guard',
    'web-new-window-navigation',
    'bitwarden-active-tab-bridge',
  ]
    .map((name) =>
      readFileSync(new URL(`../electron/${name}.ts`, import.meta.url), 'utf8').replace(
        /^export /gm,
        '',
      ),
    )
    .join('\n');
  const managerStart = source.indexOf('class WebSurfaceManager');
  const managerEnd = source.indexOf('function clampWindowDimension', managerStart);
  const controller = stripTypeScriptTypes(
    helpers.replace("import { X509Certificate } from 'node:crypto';", '') +
      source.slice(managerStart, managerEnd),
    {
      mode: 'transform',
    },
  );
  const directory = mkdtempSync(join(tmpdir(), 'wormhole-web-browser-routing-'));
  const fixture = fileURLToPath(new URL('./fixtures/browser-https.go', import.meta.url));
  const httpsServer = spawn('go', ['run', fixture], {
    stdio: ['pipe', 'pipe', 'inherit'],
    timeout: 180_000,
    windowsHide: true,
  });
  const exited = once(httpsServer, 'close');
  try {
    const lines = createInterface({ input: httpsServer.stdout });
    const [address] = await Promise.race([
      once(lines, 'line'),
      exited.then(() => {
        throw new Error('HTTPS fixture exited before listening');
      }),
    ]);
    const tlsPort = Number(new URL(address).port);
    assert.ok(tlsPort > 0 && tlsPort <= 65535);
    const harnessPath = join(directory, 'routing.cjs');
    const vaultModule = join(directory, 'vault-web.cjs');
    const vaultEntry = join(directory, 'vault-entry.ts');
    writeFileSync(
      vaultEntry,
      [
        'export { VaultWebConnections, parseVaultWebRequest } from ' +
          JSON.stringify(resolve('electron/vault-web-connections.ts')) +
          ';',
        'export { VaultWebIpc } from ' + JSON.stringify(resolve('electron/vault-web-ipc.ts')) + ';',
        'export { vaultID } from ' + JSON.stringify(resolve('electron/vault-contract.ts')) + ';',
        'export { webPlan, webRequest } from ' +
          JSON.stringify(resolve('tests/fixtures/vault-web.ts')) +
          ';',
      ].join('\n'),
    );
    const output = await build({
      configFile: false,
      logLevel: 'silent',
      build: {
        ssr: true,
        write: false,
        minify: false,
        rolldownOptions: {
          input: vaultEntry,
          output: { format: 'cjs' },
          external: ['node:crypto'],
        },
      },
    });
    const chunks = (Array.isArray(output) ? output : [output])
      .flatMap((o) => o.output)
      .filter((o) => o.type === 'chunk');
    assert.equal(chunks.length, 1);
    writeFileSync(vaultModule, chunks[0].code);
    writeFileSync(
      harnessPath,
      `
      const assert = require('node:assert/strict');
      const { createHash, createHmac, randomUUID, X509Certificate } = require('node:crypto');
      const { VaultWebConnections, parseVaultWebRequest, VaultWebIpc, vaultID, webPlan, webRequest } = require(${JSON.stringify(vaultModule)});
      const net = require('node:net');
      const http = require('node:http');
      const dgram = require('node:dgram');
      const { app, BrowserWindow, WebContentsView: NativeWebContentsView, Menu, nativeImage, net: electronNet, session: electronSession } = require('electron');
      // Native children of a hidden Windows window have no display surface to capture.
      // Offscreen Chromium supplies real page pixels without opening a visible test window.
      function WebContentsView(options) {
        return new NativeWebContentsView({ ...options, webPreferences: { ...options.webPreferences, offscreen: true } });
      }
      app.commandLine.appendSwitch('disable-background-networking');
      app.setPath('userData', ${JSON.stringify(directory)});
      app.setPath('sessionData', ${JSON.stringify(directory)});
      const authSession = { authorizationEpoch: 1, isAccessAllowed: true };
      const isAuthorizationEpochCurrent = epoch => authSession.isAccessAllowed && epoch === authSession.authorizationEpoch;
      const webMaxUrlLength = 4096;
      const isQuitting = false;
      const mcpApprovalWindowCoordinator = { hasPendingApprovals: false };
      // Keep real Chromium beforeunload/navigation, but select the native box response deterministically.
      const unloadChoices = [], unloadPrompts = [];
      const dialog = { showMessageBoxSync: (owner, options) => {
        unloadPrompts.push({ owner, options });
        return unloadChoices.shift() ?? 0;
      } };

      const authLockRequested = false;
      const tunnelClosedMessage = 'The VPN connection stopped.';
      const validateWebTarget = value => value;
      const describeWebNavigationError = () => 'Navigation failed';
      const describeWebLoadFailure = () => 'Page unavailable';
      const { BrowserBookmarkIcons, bookmarkIconKey, bookmarkIconPng, bookmarkIconSrc } = require(${JSON.stringify(fileURLToPath(new URL('../electron/browser-bookmark-icons.ts', import.meta.url)))});
      const fixtureFs = require('node:fs');
      const fixturePath = require('node:path');
      const { isSameCertificateHostname } = require(${JSON.stringify(fileURLToPath(new URL('../electron/tunnel-auth.ts', import.meta.url)))});
      const { createRuntimeDiagnostics } = require(${JSON.stringify(fileURLToPath(new URL('../electron/runtime-diagnostics.ts', import.meta.url)))});
      const fixtureRoot = ${JSON.stringify(directory)};
      const recordDiagnostic = createRuntimeDiagnostics({
        databasePath: () => fixturePath.join(fixtureRoot, 'wormhole.db'),
        fallbackPath: () => fixturePath.join(fixtureRoot, 'fallback.log'),
        now: () => new Date(2026, 0, 1, 12),
      });
      const requestFailures = (failureMarker) => {
        const file = fixturePath.join(fixtureRoot, 'logs', 'wormhole-20260101.log');
        if (!fixtureFs.existsSync(file)) return [];
        return fixtureFs.readFileSync(file, 'utf8').split('\\n').filter(line => line.includes(failureMarker)).map(line => {
          assert.ok(line.includes('[INF]'));
          assert.ok(!line.includes('fixture-secret'), 'Do not persist request paths, queries, credentials or headers');
          return JSON.parse(line.slice(line.indexOf(failureMarker) + failureMarker.length));
        });
      };
      const httpFailures = () => requestFailures('Browser HTTP request failed ');
      const networkFailures = () => requestFailures('Browser network request failed ');
      const reportWarning = () => {};
      const afterBitwardenPopupInputEvent = operation => operation();
      const releaseNativeTunnelLease = async () => {};
      // Simulate the native relay service here. Its wire protocol and sockets are tested in Go.
      const getBrowserRelayBackend = () => ({
        openWebTunnelEndpoint: async () => {
          let port;
          const streams = new Set();
          const relay = net.createServer(client => {
            if (!port) return client.destroy();
            const upstream = net.connect(port, '127.0.0.1');
            const close = () => { client.destroy(); upstream.destroy(); streams.delete(close); };
            client.on('error', close); upstream.on('error', close);
            client.on('close', close); upstream.on('close', close);
            streams.add(close);
            client.pipe(upstream).pipe(client);
          });
          await new Promise(resolve => relay.listen(0, '127.0.0.1', resolve));
          const disconnect = async () => {
            port = undefined;
            for (const close of streams) close();
          };
          return {
            port: relay.address().port,
            connect: async upstream => { port = upstream; },
            disconnect,
            close: async () => { await disconnect(); relay.close(); },
          };
        },
      });
      ${controller}
      const waitFor = async (predicate, label = 'Browser state') => {
        const deadline = Date.now() + 10000;
        while (!(await predicate())) {
          if (Date.now() > deadline) throw new Error(label + ' timed out');
          await new Promise(resolve => setTimeout(resolve, 10));
        }
      };
      app.whenReady().then(async () => {
        const requests = [], submissions = [], proxied = [], sockets = new Set(), datagrams = [], cookieRequests = new Map();
        const server = http.createServer((request, response) => {
          requests.push(request.url);
          cookieRequests.set(request.url, request.headers.cookie || '');
          let body = '';
          request.on('data', chunk => { body += chunk; });
          request.on('end', () => {
            submissions.push({ url: request.url, method: request.method, body });
            if (request.url.startsWith('/http-status/')) {
              const status = Number(request.url.split('/')[2]);
              response.writeHead(status, { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store', 'Access-Control-Allow-Origin': '*' });
              response.end('fixture-secret response body');
              return;
            }
            if (request.url === '/cacheable') {
              response.writeHead(200, { 'Cache-Control': 'public, max-age=3600' });
              response.end(Buffer.alloc(64 * 1024, 65));
              return;
            }
            if (request.url === '/multi-icon') {
              response.setHeader('Content-Type', 'text/html');
              response.end('<title>Two icons</title><link rel="icon" type="image/svg+xml" href="/icon.svg?probe=alternate"><link rel="icon" type="image/svg+xml" href="/aa-missing-icon.svg">');
              return;
            }
            if (request.url === '/portal/nested' || request.url === '/large-icon') {
              response.setHeader('Set-Cookie', 'portalIcon=demo; Path=/; HttpOnly; SameSite=Strict');
              response.setHeader('Content-Type', 'text/html');
              response.end(request.url === '/portal/nested' ? '<title>No icon declaration</title>' : '<title>Declared PNG</title><link rel="icon" href="/portal/logo.png">');
              return;
            }
            if (request.url === '/portal/logo.png' || (request.url === '/favicon.ico' && request.headers.host.startsWith('implicit.internal:'))) {
              if (!request.headers.cookie?.includes('portalIcon=demo')) {
                response.writeHead(403); response.end(); return;
              }
              response.setHeader('Content-Type', 'application/octet-stream');
              const file = request.url === '/favicon.ico' ? 'Wormhole.ico' : 'LinuxIcons/512x512.png';
              response.end(fixtureFs.readFileSync(fixturePath.join(${JSON.stringify(fileURLToPath(new URL('../Assets/', import.meta.url)))}, file)));
              return;
            }
            if (request.url === '/aa-missing-icon.svg') {
              response.writeHead(404); response.end(); return;
            }
            if (request.url === '/icon-redirect-error') {
              response.writeHead(302, { Location: 'http://gateway.internal:' + server.address().port + '/http-status/502/fixture-secret?token=fixture-secret' });
              response.end(); return;
            }
            if (request.url === '/icon-redirect') {
              response.writeHead(302, { Location: 'http://gateway.internal:' + server.address().port + '/icon.svg?probe=redirect' });
              response.end(); return;
            }
            if (request.url === '/icon.svg' || request.url.startsWith('/icon.svg?')) {
              response.setHeader('Content-Type', 'image/svg+xml');
              response.end('<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"><rect width="16" height="16" fill="green"/><image href="http://127.0.0.1:' + server.address().port + '/favicon-escape"/></svg>');
              return;
            }
            if (request.url.startsWith('/external-button.svg')) {
              response.setHeader('Content-Type', 'image/svg+xml');
              response.setHeader('Access-Control-Allow-Origin', '*');
              // Match CDN icons with a viewBox, white paths and no intrinsic width/height.
              response.end('<svg xmlns="http://www.w3.org/2000/svg" xml:space="preserve" viewBox="0 0 512 512"><path d="M0 0h512v512H0z" style="fill-rule:evenodd;clip-rule:evenodd;fill:#fff"/></svg>');
              return;
            }
            response.setHeader('Content-Type', 'text/html');

            if (request.url === '/-/admin/auths/new') {
              response.end(\`<title>New authentication source</title>
                <form><input id="draft" name="draft"></form><a id="leave" href="/help">Help</a>
                <script>window.addEventListener('beforeunload', event => {
                  if (document.querySelector('#draft').value) event.preventDefault();
                });</script>\`);
              return;
            }
            response.setHeader('Set-Cookie', 'iconAuth=browser-one; SameSite=Lax');
            response.end('<title>' + (request.url === '/help' ? 'Help' : 'Gateway') + '</title><link rel="icon" href="/icon.svg"><h1>Internal console</h1>');
          });
        });
        await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
        const targetPort = server.address().port;
        const tlsPort = ${tlsPort};
        const createSocksProxy = () => net.createServer(client => {
          sockets.add(client);
          client.on('error', () => {});
          client.on('close', () => sockets.delete(client));
          let buffer = Buffer.alloc(0), greeting = true;
          const receive = chunk => {
            buffer = Buffer.concat([buffer, chunk]);
            if (greeting) {
              if (buffer.length < 2 || buffer.length < 2 + buffer[1]) return;
              assert.equal(buffer[0], 5);
              buffer = buffer.subarray(2 + buffer[1]);
              greeting = false;
              client.write(Buffer.from([5, 0]));
            }
            if (buffer.length < 5) return;
            const type = buffer[3];
            const hostStart = type === 3 ? 5 : 4;
            const hostLength = type === 3 ? buffer[4] : type === 1 ? 4 : 16;
            const packetLength = hostStart + hostLength + 2;
            if (buffer.length < packetLength) return;
            const host = type === 3 ? buffer.subarray(hostStart, hostStart + hostLength).toString() : [...buffer.subarray(hostStart, hostStart + hostLength)].join('.');
            const port = buffer.readUInt16BE(packetLength - 2);
            // Serve the same certificate on a second port of the test appliance.
            const otherTlsOrigin = host === 'appliance.test' && port === 443;
            if (port !== targetPort && port !== tlsPort && !otherTlsOrigin) {
              // Chromium may make unrelated background requests. Never route those to a fixture.
              client.off('data', receive);
              client.end(Buffer.from([5, 2, 0, 1, 0, 0, 0, 0, 0, 0]));
              return;
            }
            proxied.push(host);
            if (host === 'offline-assets.example.com') {
              client.off('data', receive);
              client.end(Buffer.from([5, 4, 0, 1, 0, 0, 0, 0, 0, 0]));
              return;
            }
            const leftover = buffer.subarray(packetLength);
            client.pause();
            client.off('data', receive);
            const upstream = net.connect(otherTlsOrigin ? tlsPort : port, '127.0.0.1', () => {
              client.write(Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, 0, 0]));
              if (leftover.length) upstream.write(leftover);
              client.pipe(upstream); upstream.pipe(client); client.resume();
            });
            upstream.on('error', () => client.destroy());
            client.on('close', () => upstream.destroy());
          };
          client.on('data', receive);
        });
        let proxy = createSocksProxy();
        let exitSocks, exitForwarder, replacementForwarder;
        await new Promise(resolve => proxy.listen(0, '127.0.0.1', resolve));
        globalThis.getNativeBackend = () => ({
          acquireTunnelRoute: async ({ onExit, tunnelConfigId, browserRoute }) => {
            assert.equal(browserRoute, true);
            exitSocks = onExit;
            return { active: true, socksEndpoint: '127.0.0.1:' + proxy.address().port, configuredTunnelId: tunnelConfigId };
          },
        });
        globalThis.runBackend = async (action, request) => {
          if (action === 'extension-read') return { enabled: false };
          const url = new URL(request.address);
          return { url: url.href, host: url.hostname, protocol: request.protocol, port: Number(url.port), ignoreCertErrors: request.ignoreCertErrors === true, tunnelConfigId: request.tunnelConfigId };
        };
        const owner = new BrowserWindow({ show: false, width: 900, height: 700 });
        const manager = new WebSurfaceManager();
        try {
          await owner.loadURL('data:text/html,<title>Browser owner</title>');
          const tlsAddress = 'https://appliance.test:' + tlsPort + '/';
          const certificateErrors = new Set();
          app.on('certificate-error', (_event, contents, url, error) => {
            if (url === tlsAddress && error.includes('ERR_CERT_')) certificateErrors.add(contents.id);
          });
          for (const [sessionId, ignoreCertErrors] of [['tls-legacy', true], ['tls-strict', false]]) {
            await manager.open(owner, { sessionId, attempt: 1, address: tlsAddress, protocol: 'https', tunnelConfigId: 'vpn-route', ignoreCertErrors });
            const tlsBrowser = manager.surfaces.get(sessionId);
            const strict = tlsBrowser.view;
            const state = () => tlsBrowser.tabs.snapshot('vpn').tabs.find(tab => tab.id === tlsBrowser.tabs.activeId);
            await waitFor(() => state().certificateWarning, 'Strict document interstitial');
            assert.ok(certificateErrors.has(strict.webContents.id));
            await manager.setBounds(owner, { sessionId, x: 0, y: 0, width: 900, height: 650, visible: true });
            assert.equal(strict.getVisible(), false, 'The native guest stays hidden over the warning');
            const { id: tabId, certificateWarning } = state();
            assert.equal(certificateWarning.origin, new URL(tlsAddress).origin);
            assert.equal(await manager.command(owner, { sessionId, operation: 'certificate-continue', tabId, warningId: randomUUID() }), false);
            if (ignoreCertErrors) {
              assert.equal(await manager.command(owner, { sessionId, operation: 'certificate-continue', tabId, warningId: certificateWarning.id }), true);
              const contents = tlsBrowser.view.webContents;
              assert.notEqual(contents.session, strict.webContents.session);
              await waitFor(() => contents.getTitle() === 'HTTPS appliance', 'Explicitly approved TLS navigation');
              await waitFor(() => contents.executeJavaScript("document.getElementById('brand')?.complete"), 'HTTPS image completion');
              assert.equal(await contents.executeJavaScript("document.getElementById('brand')?.naturalWidth"), 16);
              await waitFor(() => Boolean(state().favicon), 'Same-origin HTTPS favicon');
              await contents.loadURL(new URL('/console', tlsAddress).href);
              await waitFor(() => contents.getTitle() === 'Console connected', 'Same-origin console upgrade');
              await manager.command(owner, { sessionId, operation: 'new-tab' });
              assert.equal(tlsBrowser.view.webContents.session, strict.webContents.session);
              await manager.command(owner, { sessionId, operation: 'navigate', url: tlsAddress });
              await waitFor(() => state().certificateWarning, 'Sibling tab stays strict');
              exitSocks();
              await waitFor(() => tlsBrowser.vpn.status === 'disconnected');
              await waitFor(() => contents.isDestroyed(), 'VPN disconnect retires the approved guest');
              assert.ok(tlsBrowser.tabs.snapshot('vpn').tabs.every(tab => !tab.certificateException && !tab.certificateWarning));
              assert.equal(await manager.command(owner, { sessionId, operation: 'reconnect-vpn' }), true);
              await manager.command(owner, { sessionId, operation: 'navigate', url: tlsAddress });
              await waitFor(() => state().certificateWarning, 'Reconnect stays strict');
              const freshWarning = state().certificateWarning;
              assert.equal(await manager.command(owner, { sessionId, operation: 'certificate-continue', tabId: state().id, warningId: freshWarning.id }), true);
              await waitFor(() => tlsBrowser.view.webContents.getTitle() === 'HTTPS appliance');
              const reconnectGuest = tlsBrowser.view.webContents;
              await manager.setBounds(owner, { sessionId, x: 0, y: 0, width: 900, height: 650, visible: true });
              await manager.command(owner, { sessionId, operation: 'navigate', url: 'http://gateway.internal:' + targetPort + '/help' });
              await waitFor(() => tlsBrowser.view.getVisible() && tlsBrowser.view.webContents.getTitle() === 'Help', 'Restored strict guest is visible on the new origin');
              assert.equal(state().certificateException, undefined);
              assert.equal(tlsBrowser.view.webContents.session, strict.webContents.session);
              await waitFor(() => reconnectGuest.isDestroyed());
            } else {
              assert.equal(await manager.command(owner, { sessionId, operation: 'certificate-back', tabId, warningId: certificateWarning.id }), true);
              await waitFor(() => state().url === 'about:blank', 'Cancel returns to blank');
              assert.equal(state().certificateException, undefined);
            }
            manager.close(sessionId);
          }
          assert.ok(proxied.includes('appliance.test'));
          for (const route of ['direct', 'vpn']) {
            const sessionId = 'unsaved-' + route;
            const address = 'http://' + (route === 'vpn' ? 'gateway.internal' : '127.0.0.1') + ':' + targetPort;
            await manager.open(owner, { sessionId, attempt: 1, address: address + '/-/admin/auths/new', protocol: 'http',
              ...(route === 'vpn' ? { tunnelConfigId: 'vpn-route' } : {}) });
            await manager.setBounds(owner, { sessionId, x: 0, y: 0, width: 900, height: 650, visible: true });
            const browser = manager.surfaces.get(sessionId);
            const guest = browser.view.webContents;
            const originalLease = browser.tunnelLeaseId;
            const initialPrompts = unloadPrompts.length;
            const addressBar = url => manager.command(owner, { sessionId, operation: 'navigate', url });
            const changeDraft = () => guest.executeJavaScript("document.querySelector('#draft').value = 'unsaved'; true", true);
            const snapshot = () => browser.tabs.snapshot(route).tabs[0];
            await waitFor(() => !guest.isLoading() && guest.getTitle() === 'New authentication source');
            await addressBar(address + '/help');
            await waitFor(() => !guest.isLoading() && guest.getTitle() === 'Help');
            assert.equal(unloadPrompts.length, initialPrompts, 'A clean form must not open a warning');
            await manager.command(owner, { sessionId, operation: 'back' });
            await waitFor(() => !guest.isLoading() && guest.getTitle() === 'New authentication source');
            await changeDraft();
            let unloadBlocked = false;
            guest.once('will-prevent-unload', () => { unloadBlocked = true; });
            mcpApprovalWindowCoordinator.hasPendingApprovals = true;
            await addressBar(address + '/help');
            await waitFor(() => unloadBlocked && !snapshot().isLoading, 'Keep draft while MCP approval is pending');
            assert.equal(unloadPrompts.length, initialPrompts, 'A page must not cover an MCP approval with a native dialog');
            assert.equal(await guest.executeJavaScript("document.querySelector('#draft').value"), 'unsaved');
            mcpApprovalWindowCoordinator.hasPendingApprovals = false;
            unloadChoices.push(0);
            await addressBar(address + '/help');
            await waitFor(() => unloadPrompts.length === initialPrompts + 1, 'Leave/Stay prompt');
            await waitFor(() => !snapshot().isLoading, 'Address bar restored after Stay');
            assert.equal(snapshot().url, address + '/-/admin/auths/new');
            assert.equal(snapshot().error, undefined);
            assert.equal(await guest.executeJavaScript("document.querySelector('#draft').value"), 'unsaved');
            const prompt = unloadPrompts.at(-1);
            assert.equal(prompt.owner, owner);
            assert.deepEqual(prompt.options.buttons, ['Stay', 'Leave']);
            assert.equal(prompt.options.defaultId, 0);
            assert.equal(prompt.options.cancelId, 0);
            unloadChoices.push(1);
            await addressBar(address + '/help');
            await waitFor(() => guest.getTitle() === 'Help');
            assert.equal(unloadPrompts.length, initialPrompts + 2);
            await manager.command(owner, { sessionId, operation: 'back' });
            await waitFor(() => !guest.isLoading() && guest.getTitle() === 'New authentication source');
            await changeDraft();
            unloadChoices.push(1);
            await guest.executeJavaScript("document.querySelector('#leave').click(); true", true);
            await waitFor(() => guest.getTitle() === 'Help');
            assert.equal(unloadPrompts.length, initialPrompts + 3);
            assert.equal(browser.tunnelLeaseId, originalLease);
            const temporary = guest.session;
            // Only loopback HTTP is a secure context for the Cache API. A hidden observer
            // lets us check its storage after the managed WebContents has been destroyed.
            let observer;
            try {
              if (route === 'direct') {
                observer = new BrowserWindow({ show: false, webPreferences: { session: temporary } });
                await observer.loadURL(address + '/help');
                await guest.executeJavaScript("caches.open('assets').then(cache => cache.add('/cacheable'))");
                assert.equal(await observer.webContents.executeJavaScript("caches.has('assets')"), true);
              } else {
                await guest.executeJavaScript("fetch('/cacheable').then(r => r.arrayBuffer()).then(b => b.byteLength)");
              }
              await waitFor(async () => (await temporary.getCacheSize()) >= 64 * 1024, 'Populated HTTP cache');
              assert.ok((await temporary.cookies.get({ name: 'iconAuth' })).length);
              manager.close(sessionId);
              await waitFor(async () => (await temporary.getCacheSize()) === 0 &&
                !(await temporary.cookies.get({ name: 'iconAuth' })).length, 'Retired browser data');
              if (observer) {
                await waitFor(async () => !(await observer.webContents.executeJavaScript("caches.has('assets')")), 'Retired page CacheStorage');
              }
            } finally {
              observer?.destroy();
            }
          }
          await manager.open(owner, { sessionId: 'multi-icon', attempt: 1, address: 'http://gateway.internal:' + targetPort + '/multi-icon', protocol: 'http', tunnelConfigId: 'vpn-route' });
          const multi = manager.surfaces.get('multi-icon');
          const declarations = [];
          multi.view.webContents.on('page-favicon-updated', (_, favicons) => declarations.push(favicons));
          await waitFor(() => declarations.length, 'Multiple icon event');
          const missing = declarations[0].find(url => url.endsWith('/aa-missing-icon.svg'));
          const alternate = declarations[0].find(url => url.endsWith('/icon.svg?probe=alternate'));
          assert.ok(missing && alternate);
          // Browser-side ordering need not be stable across platforms. Keep real HTTP
          // responses while making the preferred-but-unavailable case deterministic.
          if (declarations[0][0] !== missing) {
            await waitFor(() => multi.tabs.snapshot('vpn').tabs[0].favicon, 'Initial usable icon');
            multi.tabs.update(multi.tabs.activeId, { favicon: undefined });
            multi.view.webContents.emit('page-favicon-updated', {}, [missing, alternate]);
          }
          await waitFor(() => multi.tabs.snapshot('vpn').tabs[0].favicon, 'Usable favicon after a missing candidate');
          const failures = httpFailures().filter(({ resource }) => resource === 'favicon');
          assert.equal(failures.length, 1, 'The missing icon produces only one native diagnostic');
          assert.deepEqual(failures[0], { status: 404, method: 'GET', origin: 'http://gateway.internal:' + targetPort, resource: 'favicon' });
          manager.close('multi-icon');
          for (const [site, path, mime] of [['implicit.internal', '/portal/nested', 'image/x-icon'], ['declared.internal', '/large-icon', 'image/png']]) {
            await manager.open(owner, { sessionId: 'site-icon', attempt: 1, address: 'http://' + site + ':' + targetPort + path, protocol: 'http', tunnelConfigId: 'vpn-route' });
            const portal = manager.surfaces.get('site-icon');
            const currentIcon = () => portal.tabs.snapshot('vpn').tabs[0].favicon;
            await waitFor(() => currentIcon()?.startsWith('data:' + mime + ';base64,'), site + ' tab favicon via SOCKS');
            assert.ok(proxied.includes(site));
            const icon = currentIcon();
            assert.ok(Buffer.from(icon.split(',')[1], 'base64').length <= 65536);
            assert.equal(await owner.webContents.executeJavaScript('new Promise(resolve => { const i = new Image(); i.onload = () => resolve(i.naturalWidth); i.onerror = () => resolve(0); i.src = ' + JSON.stringify(icon) + '; })'), 32);
            manager.close('site-icon');
          }
          await manager.open(owner, { sessionId: 'routed', attempt: 1, address: 'http://gateway.internal:' + targetPort + '/', protocol: 'http', tunnelConfigId: 'vpn-route' });
          const record = manager.surfaces.get('routed');
          manager.setBounds(owner, { sessionId: 'routed', x: 0, y: 0, width: 900, height: 650, visible: true });
          const first = record.view.webContents;
          first.setBackgroundThrottling(false);
          await waitFor(() => first.getTitle() === 'Gateway' && !first.isLoading());
          await waitFor(() => Boolean(record.tabs.snapshot('vpn').tabs[0].favicon), 'Initial favicon');
          const favicon = record.tabs.snapshot('vpn').tabs[0].favicon;
          assert.ok(favicon.startsWith('data:image/svg+xml;base64,'));
          assert.ok(proxied.includes('gateway.internal'));
          assert.equal(await owner.webContents.executeJavaScript('new Promise(resolve => { const icon = new Image(); icon.onload = () => resolve(icon.naturalWidth); icon.onerror = () => resolve(0); icon.src = ' + JSON.stringify(favicon) + '; })'), 16);
          assert.equal(requests.includes('/favicon-escape'), false, 'Workspace favicons must not make their own network requests');
          // Button images are decoded by the guest renderer, unlike native favicon fetches.
          // Use another origin that only the VPN route can resolve and inspect actual SVG pixels.
          const externalSvg = 'http://assets.example.com:' + targetPort + '/external-button.svg';
          const svgPixels = await first.executeJavaScript('new Promise(resolve => { const image = new Image(); image.crossOrigin = "anonymous"; image.onload = () => { image.decode().then(() => { const canvas = document.createElement("canvas"); canvas.width = 80; canvas.height = 80; const ctx = canvas.getContext("2d"); ctx.drawImage(image, 0, 0, 80, 80); resolve({ decoded: image.naturalWidth > 0 && image.naturalHeight > 0, pixel: Array.from(ctx.getImageData(40, 40, 1, 1).data) }); }).catch(() => resolve(null)); }; image.onerror = () => resolve(null); image.src = ' + JSON.stringify(externalSvg) + '; })');
          assert.deepEqual(svgPixels, { decoded: true, pixel: [255, 255, 255, 255] }, 'A third-party SVG must load and render through the browser VPN route');
          assert.ok(proxied.includes('assets.example.com'), 'External button images must use the same VPN route as the page');
          const outgoingFailures = httpFailures().length;
          const badResponse = 'http://assets.example.com:' + targetPort + '/http-status/500/fixture-secret?token=fixture-secret';
          // Read the full response: Chromium can cancel a non-image body before
          // an img element reaches onCompleted, which is not an HTTP observer failure.
          assert.equal(await first.executeJavaScript('fetch(' + JSON.stringify(badResponse) + ').then(async response => { await response.text(); return response.status; })'), 500);
          await waitFor(() => httpFailures().length > outgoingFailures, 'Failed VPN HTTP diagnostic');
          assert.deepEqual(httpFailures().slice(outgoingFailures), [
            { status: 500, method: 'GET', origin: 'http://assets.example.com:' + targetPort, resource: 'subresource' },
          ]);
          // A live tunnel can refuse an external destination before any HTTP response.
          const offlineOrigin = 'http://offline-assets.example.com:' + targetPort;
          const offlineIcon = offlineOrigin + '/fixture-secret.svg?token=fixture-secret';
          const offlineTag = createHmac('sha256', record.tunnelLeaseId).update(offlineOrigin).digest('hex').slice(0,16);
          const offlineFailures = () => networkFailures().filter(item => item.originTag === offlineTag);
          const httpCountBeforeOffline = httpFailures().length;
          assert.equal(await first.executeJavaScript('new Promise(resolve => { const image = new Image(); image.onload = () => resolve(true); image.onerror = () => resolve(false); image.src = ' + JSON.stringify(offlineIcon) + '; })'), false);
          await waitFor(() => offlineFailures().some(item => item.resource === 'subresource'), 'VPN image network failure');
          first.emit('page-favicon-updated', {}, [offlineIcon]);
          await waitFor(() => offlineFailures().some(item => item.resource === 'favicon'), 'VPN favicon network failure');
          assert.ok(proxied.includes('offline-assets.example.com'), 'The failed origin was requested over SOCKS');
          assert.equal(requests.includes('/fixture-secret.svg?token=fixture-secret'), false);
          assert.equal(httpFailures().length, httpCountBeforeOffline, 'No HTTP response existed for the failed resource');
          for (const item of offlineFailures()) {
            assert.equal(item.route, 'vpn');
            assert.equal(item.lease, createHash('sha256').update(record.tunnelLeaseId).digest('hex').slice(0,16));
            assert.equal(item.origin, undefined);
            assert.equal(item.vpnState, 'active');
            assert.equal(item.method, 'GET');
            assert.match(item.code, /^ERR_SOCKS_CONNECTION_(FAILED|HOST_UNREACHABLE)$/);
          }
          // Renderer menus must retain real page pixels while their native sibling is hidden.
          await first.executeJavaScript("document.body.style.background = 'rgb(40, 160, 80)'; window.overlayState = 42; true");
          const originalLease = record.tunnelLeaseId;
          assert.equal(first.isOffscreen(), true);
          await new Promise(resolve => {
            first.once('paint', resolve);
            first.startPainting();
            first.invalidate();
          });
          const greenPagePixel = color => Math.abs(color[0] - 40) < 5 && Math.abs(color[1] - 160) < 5 && Math.abs(color[2] - 80) < 5;
          const previewPixel = (data, mount = false) => owner.webContents.executeJavaScript('new Promise(resolve => { const image = new Image(); image.onload = () => { if (' + mount + ') document.body.append(image); const canvas = document.createElement("canvas"); canvas.width = image.naturalWidth; canvas.height = image.naturalHeight; const ctx = canvas.getContext("2d"); ctx.drawImage(image, 0, 0); resolve(Array.from(ctx.getImageData(400, 400, 1, 1).data)); }; image.onerror = () => resolve([]); image.src = ' + JSON.stringify(data) + '; })');
          // A paint notification can expose a previous compositor frame. Wait for
          // the actual green page before asking the manager for its own JPEG.
          await waitFor(async () => {
            try {
              const frame = await first.capturePage();
              return !frame.isEmpty() && greenPagePixel(await previewPixel(frame.toDataURL()));
            } catch { return false; }
          }, 'Updated page pixels');
          const pageBounds = { sessionId: 'routed', x: 0, y: 0, width: 900, height: 650, visible: true };
          const previewId = randomUUID();
          const preview = await manager.setBounds(owner, { ...pageBounds, visible: false, capturePreview: true, previewId });
          assert.ok(preview && preview.startsWith('data:image/jpeg;base64,'));
          assert.equal(record.view.getVisible(), true, 'Keep the live page until the renderer has painted');
          assert.ok(greenPagePixel(await previewPixel(preview, true)), 'The overlay must show page pixels, not an empty capture');
          await manager.setBounds(owner, { ...pageBounds, visible: false, previewId });
          assert.equal(record.view.getVisible(), false);
          await owner.webContents.executeJavaScript('document.querySelector("img").remove()');
          await manager.setBounds(owner, pageBounds);
          assert.equal(record.view.getVisible(), true);
          assert.equal(record.view.webContents, first);
          assert.equal(await first.executeJavaScript('window.overlayState'), 42);
          assert.equal(record.tunnelLeaseId, originalLease);
          const menus = [];
          const buildMenu = Menu.buildFromTemplate.bind(Menu);
          Menu.buildFromTemplate = template => {
            const menu = buildMenu(template);
            menu.popup = () => menus.push(menu);
            return menu;
          };
          // Hidden Windows windows cannot receive a focused native right-click. Dispatch the
          // native WebContents event and verify the real Electron menu it constructs.
          first.emit('context-menu', {}, { linkURL: '', selectionText: '', isEditable: false,
            editFlags: { canSelectAll: true } });
          assert.equal(menus.length, 1);
          assert.ok(menus[0].items.some(item => item.label === 'Reload'));
          assert.ok(menus[0].items.some(item => item.label === 'Select all'));
          Menu.buildFromTemplate = buildMenu;
          await first.executeJavaScript("document.cookie = 'profile=one'; true");
          await first.executeJavaScript("window.open('http://switch.internal:" + targetPort + "/help', '_blank', 'nodeIntegration=yes,contextIsolation=no,sandbox=no,nodeIntegrationInSubFrames=yes,nodeIntegrationInWorker=yes,webviewTag=yes'); true", true);
          await waitFor(() => record.tabs.size === 2 && record.view.webContents.getTitle() === 'Help');
          const second = record.view.webContents;
          assert.equal(second.session, first.session);
          assert.equal(second.getLastWebPreferences().sandbox, true);
          assert.equal(second.getLastWebPreferences().contextIsolation, true);
          assert.equal(second.getLastWebPreferences().nodeIntegration, false);
          assert.equal(await second.executeJavaScript('typeof require'), 'undefined');
          const workerGlobals = await second.executeJavaScript('new Promise(resolve => { const url = URL.createObjectURL(new Blob(["postMessage([typeof process, typeof require])"], {type: "text/javascript"})); const worker = new Worker(url); worker.onmessage = event => { worker.terminate(); URL.revokeObjectURL(url); resolve(event.data); }; })');
          assert.deepEqual(workerGlobals, ['undefined', 'undefined']);
          // Favicon requests are native, but must retain the source page's cookie authority.
          await first.session.cookies.set({ url: 'http://gateway.internal:' + targetPort, name: 'strictGateway', value: 'synthetic', sameSite: 'strict' });
          await first.session.cookies.set({ url: 'http://switch.internal:' + targetPort, name: 'strictSwitch', value: 'synthetic', sameSite: 'strict' });
          const iconRequest = async (url, expectedPath) => {
            second.emit('page-favicon-updated', {}, [url]);
            await waitFor(() => cookieRequests.has(expectedPath), 'Favicon ' + expectedPath);
            return cookieRequests.get(expectedPath);
          };
          assert.equal(await iconRequest('http://gateway.internal:' + targetPort + '/icon.svg?probe=cross', '/icon.svg?probe=cross'), '', 'Cross-origin favicon must not send cookies owned by another site');
          assert.match(await iconRequest('http://switch.internal:' + targetPort + '/icon.svg?probe=same', '/icon.svg?probe=same'), /strictSwitch=synthetic/);
          assert.equal(await iconRequest('http://switch.internal:' + targetPort + '/icon-redirect', '/icon.svg?probe=redirect'), '', 'Redirects must not widen favicon credential authority');
          assert.match(cookieRequests.get('/icon-redirect'), /strictSwitch=synthetic/);
          const beforeRedirectError = httpFailures().length;
          const redirectErrorPath = '/http-status/502/fixture-secret?token=fixture-secret';
          assert.equal(await iconRequest('http://switch.internal:' + targetPort + '/icon-redirect-error', redirectErrorPath), '');
          await waitFor(() => httpFailures().length > beforeRedirectError, 'Final favicon HTTP failure');
          assert.deepEqual(httpFailures().slice(beforeRedirectError), [
            { status: 502, method: 'GET', origin: 'http://gateway.internal:' + targetPort, resource: 'favicon' },
          ]);
          second.openDevTools({ mode: 'right', activate: false });
          await new Promise(resolve => setImmediate(resolve));
          assert.equal(second.isDevToolsOpened(), false);
          assert.equal(await second.executeJavaScript('Boolean(window.opener)'), true);
          assert.ok(proxied.includes('gateway.internal'));
          assert.ok(proxied.includes('switch.internal'));
          assert.equal(first.getTitle(), 'Gateway');
          await first.executeJavaScript("const form = document.createElement('form'); form.action = 'http://forms.internal:" + targetPort + "/form'; form.method = 'POST'; form.target = '_blank'; form.innerHTML = '<input name=section value=network>'; document.body.append(form); form.submit(); true", true);
          await waitFor(() => record.tabs.size === 3 && record.view.webContents.getTitle() === 'Gateway');
          assert.deepEqual(submissions.find(item => item.url === '/form'), { url: '/form', method: 'POST', body: 'section=network' });
          await first.executeJavaScript("const link = document.createElement('a'); link.href = 'http://docs.internal:" + targetPort + "/help'; link.target = '_blank'; document.body.append(link); link.click(); true", true);
          await waitFor(() => record.tabs.size === 4 && record.view.webContents.getTitle() === 'Help');
          await manager.command(owner, { sessionId: 'routed', operation: 'new-tab' });
          await manager.command(owner, { sessionId: 'routed', operation: 'navigate', url: 'http://gateway.internal:' + targetPort + '/settings' });
          await waitFor(() => record.view.webContents.getTitle() === 'Gateway');
          assert.match(await record.view.webContents.executeJavaScript('document.cookie'), /profile=one/);
          // Loopback itself must also use SOCKS; Chromium normally bypasses it unless configured.
          await manager.command(owner, { sessionId: 'routed', operation: 'navigate', url: 'http://127.0.0.1:' + targetPort + '/via-proxy' });
          await waitFor(() => requests.includes('/via-proxy'));
          assert.ok(proxied.includes('127.0.0.1'));
          // Run the actual vault preparation actor and browser controller against real Chromium.
          // Only native Go planning/route transport are faked here (covered by native-client tests).
          const seed = webPlan(webRequest(), true), routedNode = randomUUID(), directNode = randomUUID();
          const workspaceId = seed.binding.workspaceId;
          let routeClosed, leases = 0, quickAdmissions = 0, quickRetirements = 0;
          const quickRefs = new Map();
          const closed = new Promise(resolve => { routeClosed = resolve; });
          const nativePlan = q => {
            const routed = q.nodeId === routedNode || Boolean(quickRefs.get(q.nodeId)?.tunnelId), p = webPlan(q, routed);
            Object.assign(p.binding, { protocol: 'http', host: routed ? 'gateway.internal' : '127.0.0.1', port: targetPort,
              tunnelConfigId: routed ? seed.binding.tunnelConfigId : '' });
            p.route = routed ? { ...seed.route, ...p.binding } : null;
            p.target = { url: 'http://' + p.binding.host + ':' + targetPort + (routed ? '/vault-routed' : '/vault-direct'),
              protocol: 'http', host: p.binding.host, port: targetPort, ignoreCertErrors: false,
              ...(routed ? { tunnelConfigId: p.binding.tunnelConfigId } : {}) };
            if (quickRefs.has(q.nodeId)) p.temporary = true;
            return p;
          };
          const nativeConnections = new VaultWebConnections({ workspaceId: () => workspaceId,
            authorized: epoch => epoch === 2, plan: async q => nativePlan(q),
            quickTarget: async (target, sessionId, epoch, accepted) => {
              assert.equal(accepted(), true); quickAdmissions++;
              const id = randomUUID(); quickRefs.set(id, target);
              return { reference: { workspaceId, id, sessionId, epoch }, release: async () => {
                if (!quickRefs.has(id)) return;
                const token = nativeManager.vaultSessionOwners.get(sessionId);
                if (token?.partition) {
                  assert.equal(token.views?.size ?? 0, 0, 'No running view may outlive target retirement');
                  assert.equal((await electronSession.fromPartition(token.partition).cookies.get({})).length, 0,
                    'Profile cookies retire before native target authority');
                }
                quickRefs.delete(id); quickRetirements++;
              } };
            },
            routes: {
              acquire: async (q, epoch, ownerActive) => {
                assert.equal(ownerActive(), true); leases++;
                const binding = nativePlan({ ...q, epoch, workspaceId, credentialOverride: '', requestId: randomUUID() }).route;
                const endpoint = '127.0.0.1:' + proxy.address().port;
                return { binding, endpoint, active: true, closed, release: async () => routeClosed() };
              }, close: async () => routeClosed(), closeAll: async () => routeClosed(),
            },
          });
          const nativeManager = new WebSurfaceManager({ active: () => true, connections: nativeConnections });
          // Both production lifetimes are singletons. Give this second test
          // instance its own partition sequence instead of reusing legacy profiles.
          nativeManager.isolatedPartitionSequence = 100;
          const nativeOwners = new Set([owner.webContents]);
          const nativeIpc = new VaultWebIpc({ workspace: () => true,
            trusted: event => nativeOwners.has(event.sender), authorize: async run => run(),
            open: (contents, request, current) => nativeManager.open(BrowserWindow.fromWebContents(contents), request, current),
            close: (contents, id) => nativeManager.closeForContents(contents, id),
            closeAll: () => nativeManager.stopVaultSessions(),
          });
          const nativeId = randomUUID();
          const nativeResponse = await nativeIpc.open({ sender: owner.webContents }, { sessionId: nativeId, nodeId: routedNode, attempt: 1 });
          assert.equal(nativeResponse.proxyUrl, undefined);
          assert.equal(nativeResponse.browser.route, 'vpn');
          const nativeRecord = nativeManager.surfaces.get(nativeId), nativeFirst = nativeRecord.view.webContents;
          await waitFor(() => nativeFirst.getTitle() === 'Gateway' && !nativeFirst.isLoading());
          await nativeFirst.executeJavaScript("document.cookie = 'nativeVault=private-session'; window.onbeforeunload = () => false; true");
          await nativeManager.command(owner, { sessionId: nativeId, operation: 'new-tab' });
          await nativeManager.command(owner, { sessionId: nativeId, operation: 'navigate', url: 'http://gateway.internal:' + targetPort + '/help' });
          await waitFor(() => nativeRecord.view.webContents.getTitle() === 'Help');
          const nativeSecond = nativeRecord.view.webContents, nativeSession = nativeFirst.session;
          assert.equal(nativeSecond.session, nativeSession);
          assert.equal(leases, 1);
          const quickId = randomUUID();
          await nativeIpc.open({ sender: owner.webContents }, { sessionId: quickId, attempt: 1, quickTarget: {
            protocol: 'http', host: 'gateway.internal', port: targetPort, credentialId: '',
            tunnelId: seed.binding.tunnelConfigId, sshAutoSudo: false, httpPath: '/vault-routed', ignoreCertificateErrors: false, rdp: null } });
          const quickRecord = nativeManager.surfaces.get(quickId), quickFirst = quickRecord.view.webContents;
          await waitFor(() => quickFirst.getTitle() === 'Gateway' && !quickFirst.isLoading());
          await quickFirst.executeJavaScript("document.cookie = 'nativeQuick=private-session'; true");
          const quickFirstId = quickRecord.tabs.activeId;
          await nativeManager.command(owner, { sessionId: quickId, operation: 'new-tab' });
          await nativeManager.command(owner, { sessionId: quickId, operation: 'navigate', url: 'http://gateway.internal:' + targetPort + '/help' });
          await waitFor(() => quickRecord.view.webContents.getTitle() === 'Help');
          const quickSecond = quickRecord.view.webContents;
          assert.match(await quickSecond.executeJavaScript('document.cookie'), /nativeQuick=private-session/);
          await nativeManager.command(owner, { sessionId: quickId, operation: 'close-tab', tabId: quickFirstId });
          await waitFor(() => quickFirst.isDestroyed());
          assert.equal(quickSecond.isDestroyed(), false);
          assert.equal(leases, 2, 'Each browser owns one shared route, regardless of tab count');
          assert.equal(quickAdmissions, 1); assert.equal(quickRetirements, 0);
          assert.match(await nativeSecond.executeJavaScript('document.cookie'), /nativeVault=private-session/);
          assert.match(await nativeSession.resolveProxy('http://127.0.0.1:' + targetPort), /^SOCKS5 /);
          const loopbackTab = record.view.webContents;
          await waitFor(() => loopbackTab.getURL().endsWith('/via-proxy') && !loopbackTab.isLoading());
          await first.executeJavaScript("document.querySelector('h1').textContent = 'Unsaved browser state'");
          const oldProxy = proxy;
          const oldProxyPort = proxy.address().port;
          exitSocks();
          oldProxy.removeAllListeners('connection');
          oldProxy.on('connection', (socket) => socket.destroy());
          for (const socket of sockets) socket.destroy();
          assert.equal(record.vpn.status, 'disconnected');
          assert.equal(first.isDestroyed(), false);
          // A page may hide broken images in onerror: a missing broken-image badge is not proof
          // of successful decoding. Check that scenario without allowing direct resource access.
          const failedSvg = await first.executeJavaScript('new Promise(resolve => { const image = new Image(); image.onload = () => resolve({ loaded: true }); image.onerror = () => { image.style.display = "none"; resolve({ loaded: false, hidden: image.style.display === "none", width: image.naturalWidth }); }; image.src = ' + JSON.stringify(externalSvg + '?disconnected') + '; })');
          assert.deepEqual(failedSvg, { loaded: false, hidden: true, width: 0 });
          assert.equal(requests.includes('/external-button.svg?disconnected'), false, 'External SVG requests must fail closed when the VPN stops');
          await nativeManager.command(owner, { sessionId: nativeId, operation: 'navigate', url: 'http://127.0.0.1:' + targetPort + '/vault-no-direct-fallback' });
          await waitFor(() => nativeRecord.tabs.snapshot('vpn').tabs.some(tab => tab.error));
          assert.equal(requests.includes('/vault-no-direct-fallback'), false);
          routeClosed();
          await waitFor(() => nativeFirst.isDestroyed() && nativeSecond.isDestroyed(), 'Native route loss closes every tab');
          await nativeIpc.closeAll();
          assert.equal((await nativeSession.cookies.get({})).length, 0, 'Lock removes native authentication cookies');
          assert.equal(quickRetirements, 1); assert.equal(quickRefs.size, 0);
          const directId = randomUUID();
          await nativeIpc.open({ sender: owner.webContents }, { sessionId: directId, nodeId: directNode, attempt: 1 });
          const nativeDirect = nativeManager.surfaces.get(directId).view.webContents, directSession = nativeDirect.session;
          await waitFor(() => nativeDirect.getTitle() === 'Gateway' && !nativeDirect.isLoading());
          const quickDirectId = randomUUID();
          await nativeIpc.open({ sender: owner.webContents }, { sessionId: quickDirectId, attempt: 1, quickTarget: { protocol: 'http', host: '127.0.0.1', port: targetPort, credentialId: '', tunnelId: '', sshAutoSudo: false, httpPath: '/vault-direct', ignoreCertificateErrors: false, rdp: null } });
          const quickDirect = nativeManager.surfaces.get(quickDirectId).view.webContents;
          await waitFor(() => quickDirect.getTitle() === 'Gateway' && !quickDirect.isLoading());
          assert.equal(await directSession.resolveProxy('http://127.0.0.1:' + targetPort), 'DIRECT');
          await directSession.cookies.set({ url: 'http://127.0.0.1:' + targetPort, name: 'nativeDirect', value: 'private-session' });
          owner.webContents.reload();
          await waitFor(() => nativeDirect.isDestroyed(), 'Root reload closes native direct tab');
          await nativeIpc.closeAll();
          assert.equal((await directSession.cookies.get({})).length, 0);
          assert.equal(quickAdmissions, 2); assert.equal(quickRetirements, 2); assert.equal(quickRefs.size, 0);
          await waitFor(() => !owner.webContents.isLoading());
          await assert.rejects(manager.command(owner, { sessionId: 'routed', operation: 'navigate', url: 'http://127.0.0.1:' + targetPort + '/no-direct-fallback' }), /Reconnect the VPN/);
          await loopbackTab.executeJavaScript("location.href = '/no-direct-fallback'; true");
          assert.equal(await loopbackTab.executeJavaScript("fetch('/no-direct-fallback').then(() => 'loaded', () => 'blocked')"), 'blocked');
          assert.ok(loopbackTab.getURL().endsWith('/via-proxy'));
          assert.equal(requests.includes('/no-direct-fallback'), false);
          proxy = createSocksProxy();
          await new Promise(resolve => proxy.listen(0, '127.0.0.1', resolve));
          assert.notEqual(proxy.address().port, oldProxyPort);
          oldProxy.close();
          const firstProxy = await first.session.resolveProxy(first.getURL());
          assert.equal(await manager.command(owner, { sessionId: 'routed', operation: 'reconnect-vpn' }), true);
          assert.equal(record.vpn.status, 'active');
          assert.equal(await first.session.resolveProxy(first.getURL()), firstProxy);
          assert.equal(await first.executeJavaScript("document.querySelector('h1').textContent"), 'Unsaved browser state');
          assert.equal(await first.executeJavaScript("fetch('/resume-socks').then(response => response.ok)"), true);
          assert.ok(requests.includes('/resume-socks'));
          const tabCount = record.tabs.size;
          second.close();
          await waitFor(() => second.isDestroyed() && record.tabs.size === tabCount - 1, 'Closed SOCKS tab');
          assert.equal(manager.surfaces.get('routed'), record);
          assert.match(await first.session.resolveProxy('http://gateway.internal:' + targetPort), /^SOCKS5 /);
          await manager.open(owner, { sessionId: 'direct', attempt: 1, address: 'http://127.0.0.1:' + targetPort + '/direct', protocol: 'http' });
          const directContents = manager.surfaces.get('direct').view.webContents;
          await waitFor(() => directContents.getTitle() === 'Gateway');
          await waitFor(() => !directContents.isLoading());
          const directOrigin = 'http://127.0.0.1:' + targetPort;
          for (const level of ['info', 'debug']) {
            fixtureFs.writeFileSync(fixturePath.join(fixtureRoot, 'settings.json'), JSON.stringify({ LogLevel: level }));
            const before = httpFailures().length;
            const statuses = [399, 400, 400, 499, 500, 599, 600];
            for (const status of statuses) {
              const label = '/http-status/' + status + '/fixture-secret?token=fixture-secret';
              assert.equal(await directContents.executeJavaScript('fetch(' + JSON.stringify(label) + ', { method:"POST", body:"fixture-secret", headers:{Authorization:"Bearer fixture-secret"} }).then(async response => {await response.text(); return response.status;})'), status);
            }
            await waitFor(() => httpFailures().length >= before + 5, 'Direct HTTP ' + level + ' diagnostics');
            assert.deepEqual(httpFailures().slice(before), [400, 400, 499, 500, 599].map(status => ({
              status, method: 'POST', origin: directOrigin, resource: 'subresource',
            })));
          }
          const beforeMainFailure = httpFailures().length;
          await directContents.loadURL(directOrigin + '/http-status/401/fixture-secret?token=fixture-secret').catch(() => undefined);
          await waitFor(() => httpFailures().length > beforeMainFailure, 'Failed main frame diagnostic');
          assert.deepEqual(httpFailures().slice(beforeMainFailure), [
            { status: 401, method: 'GET', origin: directOrigin, resource: 'document' },
          ]);
          const beforeNonBrowser = httpFailures().length;
          await owner.loadURL(directOrigin + '/http-status/504/fixture-secret').catch(() => undefined);
          assert.equal(httpFailures().length, beforeNonBrowser, 'unrelated workspace traffic is not recorded');
          await owner.loadURL('data:text/html,<title>Browser owner</title>');
          await directContents.loadURL(directOrigin + '/direct');

          const direct = manager.surfaces.get('direct');
          await waitFor(() => direct.view.webContents.getTitle() === 'Gateway');
          assert.notEqual(direct.view.webContents.session, first.session);
          assert.equal((await direct.view.webContents.session.cookies.get({ name: 'profile' })).length, 0);
          // WebTransport bypasses webRequest; a real UDP listener exposes that leak.
          for (const name of ['control', 'blocked']) {
            const socket = dgram.createSocket('udp4');
            const probe = { socket, name, packets: 0 };
            socket.on('message', () => { probe.packets++; });
            await new Promise(resolve => socket.bind(0, '127.0.0.1', resolve));
            datagrams.push(probe);
          }
          const transport = port => "window.udpTransport = new WebTransport('https://127.0.0.1:" + port + "/'); window.udpTransport.ready.catch(() => {}); window.udpTransport.closed.catch(() => {}); true";
          await direct.view.webContents.executeJavaScript(transport(datagrams[0].socket.address().port));
          await waitFor(() => datagrams[0].packets > 0);
          await direct.view.webContents.executeJavaScript('window.udpTransport.close(); true');
          globalThis.getNativeBackend = () => ({
            acquireTunnelRoute: async ({ onExit, tunnelConfigId }) => {
              exitForwarder = onExit;
              return { active: true, socksEndpoint: '', configuredTunnelId: tunnelConfigId };
            },
            bindTunnelForwarder: async (_lease, _host, port) => ({ host: '127.0.0.1', port: port === tlsPort ? tlsPort : replacementForwarder?.address().port ?? targetPort }),
          });
          const tlsForwardedOrigin = 'https://forwarded.internal:' + tlsPort;
          await manager.open(owner, { sessionId: 'forwarded-tls', attempt: 1, address: tlsForwardedOrigin, protocol: 'https', tunnelConfigId: 'vpn-route' });
          const tlsForwarded = manager.surfaces.get('forwarded-tls');
          const tlsForwardedState = () => tlsForwarded.tabs.snapshot('vpn').tabs[0];
          await waitFor(() => tlsForwardedState().certificateWarning, 'Forwarded certificate warning');
          const { id: forwardedTabId, certificateWarning: forwardedWarning } = tlsForwardedState();
          assert.equal(forwardedWarning.origin, tlsForwardedOrigin);
          const relayOrigin = new URL(tlsForwarded.navigation.navigateUrl).origin;
          assert.equal(await manager.command(owner, { sessionId: 'forwarded-tls', operation: 'certificate-continue', tabId: forwardedTabId, warningId: forwardedWarning.id }), true);
          const approvedForwarder = tlsForwarded.view.webContents;
          await waitFor(() => approvedForwarder.getTitle() === 'HTTPS appliance', 'Approved forwarder request');
          assert.equal(await approvedForwarder.session.resolveProxy(relayOrigin), 'DIRECT');
          assert.equal(await approvedForwarder.session.resolveProxy('https://127.0.0.1:' + tlsPort), 'SOCKS5 127.0.0.1:0');
          exitForwarder();
          await waitFor(() => approvedForwarder.isDestroyed(), 'Approved forwarder revocation');
          manager.close('forwarded-tls');
          await manager.open(owner, { sessionId: 'forwarder', attempt: 1, address: 'http://forwarded.internal:' + targetPort + '/', protocol: 'http', tunnelConfigId: 'vpn-route' });
          const forwarded = manager.surfaces.get('forwarder');
          await waitFor(() => forwarded.view.webContents.getTitle() === 'Gateway');
          const forwarderOpener = forwarded.view.webContents;
          await waitFor(() => forwarderOpener.getTitle() === 'Gateway');
          const forwardedDiagnostics = httpFailures().length;
          assert.equal(await forwarderOpener.executeJavaScript("fetch('/http-status/502/fixture-secret').then(async r => {await r.text();return r.status;})"), 502);
          await waitFor(() => httpFailures().length > forwardedDiagnostics, 'Forwarded HTTP failure diagnostic');
          assert.deepEqual(httpFailures().slice(forwardedDiagnostics), [
            { status: 502, method: 'GET', origin: new URL(forwarderOpener.getURL()).origin, resource: 'subresource' },
          ]);
          assert.equal(await forwarderOpener.executeJavaScript("window.forwarderPopup = window.open('http://forwarded.internal:" + targetPort + "/forwarder-popup?flow=login#reply', 'forwarded-auth'); Boolean(window.forwarderPopup)", true), true, 'A rewritten popup must return its Chromium WindowProxy');
          await waitFor(() => forwarded.tabs.size === 2 && forwarded.view.webContents.getURL().endsWith('/forwarder-popup?flow=login#reply') && !forwarded.view.webContents.isLoading(), 'Forwarder popup');
          const forwarderPopup = forwarded.view.webContents;
          assert.equal(forwarderPopup.session, forwarderOpener.session);
          assert.equal(await forwarderPopup.executeJavaScript('Boolean(window.opener)'), true);
          await forwarderPopup.executeJavaScript("window.opener.forwarderReply = 'received'; true");
          assert.equal(await forwarderOpener.executeJavaScript('window.forwarderReply'), 'received');
          assert.equal(await forwarderOpener.executeJavaScript('window.forwarderPopup.closed'), false);
          await forwarderOpener.executeJavaScript("(() => { const form = document.createElement('form'); form.action = 'http://forwarded.internal:" + targetPort + "/forwarder-form'; form.method = 'POST'; form.target = '_blank'; form.innerHTML = '<input name=section value=routes>'; document.body.append(form); form.submit(); return true; })()", true);
          await waitFor(() => forwarded.tabs.size === 3 && forwarded.view.webContents.getURL().endsWith('/forwarder-form') && !forwarded.view.webContents.isLoading(), 'Forwarder POST popup');
          assert.deepEqual(submissions.find(item => item.url === '/forwarder-form'), { url: '/forwarder-form', method: 'POST', body: 'section=routes' });
          await forwarderOpener.executeJavaScript("(() => { const form = document.createElement('form'); form.action = 'http://forwarded.internal:" + targetPort + "/forwarder-retarget'; form.method = 'POST'; form.target = 'forwarded-auth'; form.innerHTML = '<input name=section value=auth>'; document.body.append(form); form.submit(); return true; })()", true);
          await waitFor(() => forwarderPopup.getURL().endsWith('/forwarder-retarget') && !forwarderPopup.isLoading(), 'Retargeted forwarder POST');
          assert.deepEqual(submissions.find(item => item.url === '/forwarder-retarget'), { url: '/forwarder-retarget', method: 'POST', body: 'section=auth' });
          assert.equal(forwarded.tabs.size, 3, 'A named popup must reuse its original native guest');
          assert.equal(await forwarderPopup.executeJavaScript('Boolean(window.opener)'), true);
          assert.equal(await forwarderOpener.executeJavaScript("Boolean(window.open('http://outside.internal:" + targetPort + "/forwarder-escape'))", true), false);
          assert.equal(forwarded.tabs.size, 3);
          assert.equal(requests.includes('/forwarder-escape'), false);
          assert.equal(await forwarderOpener.executeJavaScript("fetch('http://forwarded.internal:" + targetPort + "/forwarder-subresource').then(() => 'loaded', () => 'blocked')"), 'blocked');
          assert.equal(requests.includes('/forwarder-subresource'), false, 'Only authorized main-frame requests may be rewritten');
          await forwarded.view.webContents.executeJavaScript(transport(datagrams[1].socket.address().port));
          const outcome = await forwarded.view.webContents.executeJavaScript("Promise.race([window.udpTransport.ready.then(() => 'connected', () => 'rejected'), new Promise(resolve => setTimeout(() => resolve('pending'), 1000))])");
          assert.equal(outcome, 'rejected', 'The forwarder must reject unproxied WebTransport');
          assert.equal(datagrams[1].packets, 0, 'The forwarder emitted direct UDP');
          await manager.command(owner, { sessionId: 'forwarder', operation: 'new-tab' });
          await manager.command(owner, { sessionId: 'forwarder', operation: 'navigate', url: 'http://forwarded.internal:' + targetPort + '/help' });
          await waitFor(() => forwarded.view.webContents.getTitle() === 'Help');
          const origin = new URL(forwarderOpener.getURL()).origin;
          assert.equal(await forwarded.view.webContents.session.resolveProxy(origin + '/help'), 'DIRECT');
          assert.equal(await forwarded.view.webContents.session.resolveProxy(origin.replace(/^http/, 'ws') + '/socket'), 'DIRECT');
          const forwarderSession = forwarded.view.webContents.session;
          assert.equal(await forwarderSession.resolveProxy('https://outside.invalid/'), 'SOCKS5 127.0.0.1:0');
          await forwarderOpener.executeJavaScript("localStorage.setItem('draft', 'in progress')");
          exitForwarder();
          assert.equal(forwarded.vpn.status, 'disconnected');
          assert.equal(await forwarderOpener.executeJavaScript("fetch('/offline').then(() => 'loaded', () => 'blocked')"), 'blocked');
          assert.equal(requests.includes('/offline'), false);
          replacementForwarder = http.createServer((request, response) => response.end('reconnected'));
          await new Promise(resolve => replacementForwarder.listen(0, '127.0.0.1', resolve));
          assert.equal(await manager.command(owner, { sessionId: 'forwarder', operation: 'reconnect-vpn' }), true);
          assert.equal(new URL(forwarderOpener.getURL()).origin, origin);
          assert.equal(await forwarderOpener.executeJavaScript("localStorage.getItem('draft')"), 'in progress');
          assert.equal(await forwarderOpener.executeJavaScript("fetch('/resume-forwarder').then(response => response.text())"), 'reconnected');
          manager.backendStopped();
          assert.equal(manager.surfaces.get('routed'), record);
          assert.equal(manager.surfaces.get('forwarder'), forwarded);
          assert.equal(forwarded.vpn.status, 'disconnected');
          assert.equal(manager.surfaces.has('direct'), true);
          manager.close('forwarder');
          await waitFor(async () => (await forwarderSession.resolveProxy(origin + '/help')) === 'SOCKS5 127.0.0.1:0', 'Retired forwarder proxy');
          const closingOwner = new BrowserWindow({ show: false });
          await closingOwner.loadURL('data:text/html,<title>Closing browser owner</title>');
          const closingContents = closingOwner.webContents; nativeOwners.add(closingContents);
          const closingId = randomUUID();
          await nativeIpc.open({ sender: closingContents }, { sessionId: closingId, attempt: 1,
            quickTarget: { protocol: 'http', host: '127.0.0.1', port: targetPort, credentialId: '', tunnelId: '', sshAutoSudo: false, httpPath: '/vault-direct', ignoreCertificateErrors: false, rdp: null } });
          const closingView = nativeManager.surfaces.get(closingId).view.webContents;
          await waitFor(() => closingView.getTitle() === 'Gateway' && !closingView.isLoading());
          closingOwner.destroy();
          await waitFor(() => closingView.isDestroyed());
          await nativeIpc.closeAll();
          assert.equal(quickAdmissions, 3); assert.equal(quickRetirements, 3);
          assert.equal(nativeManager.vaultSessionOwners.size, 0);
          assert.equal(quickRefs.size, 0);

        } finally {
          manager.closeForWindow(owner);
          owner.destroy();
          for (const socket of sockets) socket.destroy();
          for (const probe of datagrams) probe.socket.close();
          proxy.close();
          replacementForwarder?.close();
          server.closeAllConnections(); server.close();
        }
        app.quit();
      }).catch(error => { console.error(error); app.exit(1); });
    `,
    );
    new Script(readFileSync(harnessPath, 'utf8'), { filename: harnessPath });
    const { ELECTRON_RUN_AS_NODE: _electronRunAsNode, ...environment } = process.env;
    const electron = require('electron') as string;
    const needsDisplay = process.platform === 'linux' && !environment.DISPLAY;
    await promisify(execFile)(
      needsDisplay ? 'xvfb-run' : electron,
      needsDisplay ? ['--auto-servernum', electron, '--no-sandbox', harnessPath] : [harnessPath],
      { env: { ...environment, NODE_ENV: 'test' }, timeout: 60_000, windowsHide: true },
    );
  } finally {
    httpsServer.stdin.end();
    assert.equal(resolve(directory, '..'), resolve(tmpdir()));
    rmSync(directory, { force: true, recursive: true });
    await exited;
  }
});
