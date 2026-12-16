import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire, stripTypeScriptTypes } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { runInNewContext } from 'node:vm';
import tailwindcss from '@tailwindcss/vite';
import { build } from 'vite';

const require = createRequire(import.meta.url);

test('sidebar pin IPC validates input and requires workspace authentication', async () => {
  const main = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8');
  const start = main.indexOf("  ipcMain.handle('settings:set-sidebar-pinned'");
  const end = main.indexOf("  ipcMain.handle('settings:set-sidebar-width'", start);
  assert.ok(start >= 0 && end > start);
  let handler: (event: unknown, value: unknown) => Promise<unknown> = async () => assert.fail();
  let authenticated = true;
  const calls: unknown[] = [];
  runInNewContext(stripTypeScriptTypes(main.slice(start, end)), {
    ipcMain: {
      handle: (channel: string, callback: typeof handler) => {
        assert.equal(channel, 'settings:set-sidebar-pinned');
        handler = callback;
      },
    },
    serializeAuthOperation: (action: () => Promise<unknown>) => action(),
    requireWorkspaceAuth: async () => {
      if (!authenticated) throw new Error('Workspace is locked');
    },
    runBackend: async (operation: string, request: { pinned: boolean }) => {
      calls.push([operation, request.pinned]);
      return { updated: true };
    },
  });
  for (const value of [undefined, null, 'false', 0, {}, []]) {
    await assert.rejects(handler(null, value), /Sidebar pin setting is invalid/);
  }
  assert.deepEqual(calls, []);
  for (const pinned of [false, true]) {
    assert.deepEqual(await handler(null, pinned), { updated: true });
  }
  assert.deepEqual(calls, [
    ['settings-set-sidebar-pinned', false],
    ['settings-set-sidebar-pinned', true],
  ]);
  authenticated = false;
  await assert.rejects(handler(null, false), /Workspace is locked/);
  assert.equal(calls.length, 2);

  const preload = readFileSync(new URL('../electron/preload.cts', import.meta.url), 'utf8');
  assert.match(
    preload,
    /setSidebarPinned: \(pinned: boolean\) => ipcRenderer.invoke\('settings:set-sidebar-pinned', pinned\)/,
  );
  const app = readFileSync(new URL('../src/App.tsx', import.meta.url), 'utf8');
  const layout = app.slice(app.indexOf('<SidebarLayout'), app.indexOf('</SidebarLayout>'));
  assert.match(layout, /initialPinned=\{initialSettings.sidebarPinned !== false\}/);
  assert.match(layout, /await window.wormhole.setSidebarPinned\(pinned\)/);
  assert.match(layout, /<WorkspaceTitlebar/);
  const titlebar = app.slice(
    app.indexOf('function WorkspaceTitlebar('),
    app.indexOf('function CloseConnectionDialog('),
  );
  assert.match(titlebar, /<AppTitlebar platform=\{window\.wormhole\?\.platform\} \/>/);
  assert.match(layout, /onOverlayOpenChange=\{setSidebarOverlayOpen\}/);
  assert.match(
    layout,
    /isWebSurfaceVisible=\{[\s\S]*?!\[\s*sidebarOverlayOpen,[\s\S]*?\]\.some\(Boolean\)/,
  );
});

test('pinned and auto-hide sidebars preserve layout, focus, menus and saved preferences', async (context) => {
  const result = await build({
    configFile: false,
    logLevel: 'silent',
    plugins: [tailwindcss()],
    resolve: { alias: { '@': fileURLToPath(new URL('../src', import.meta.url)) } },
    define: { 'process.env.NODE_ENV': JSON.stringify('development') },
    build: {
      write: false,
      minify: false,
      lib: {
        entry: fileURLToPath(new URL('./fixtures/sidebar-layout.tsx', import.meta.url)),
        formats: ['iife'],
        name: 'SidebarLayoutTests',
      },
    },
  });
  const outputs = (Array.isArray(result) ? result : [result]).flatMap((item) => item.output);
  const script = outputs.find((item) => item.type === 'chunk');
  const css = outputs.find((item) => item.type === 'asset' && item.fileName.endsWith('.css'));
  assert.ok(script?.type === 'chunk');
  assert.ok(css?.type === 'asset');
  const renderer = `
    globalThis.IS_REACT_ACT_ENVIRONMENT = true;
    window.sidebarAssert = require('node:assert/strict');
    window.sidebarInput = event => require('electron').ipcRenderer.invoke('test:input', event);
    window.sidebarViewport = width => require('electron').ipcRenderer.invoke('test:viewport', width);
    window.sidebarReducedMotion = reduce => require('electron').ipcRenderer.invoke('test:reduced-motion', reduce);
    window.sidebarObserve = stage => require('electron').ipcRenderer.invoke('test:observe', stage);
    ${script.code}
    //# sourceURL=wormhole-sidebar-layout.js
  `;
  const directory = mkdtempSync(join(tmpdir(), 'wormhole-sidebar-layout-'));
  const harnessPath = join(directory, 'sidebar-layout.cjs');
  const { ELECTRON_RUN_AS_NODE: _electronRunAsNode, ...environment } = process.env;
  try {
    writeFileSync(
      harnessPath,
      `
      const { app, BrowserWindow, ipcMain } = require('electron');
      const nativeScale = Number(app.commandLine.getSwitchValue('wormhole-test-scale'));
      if (![1, 1.25, 1.5, 2].includes(nativeScale)) throw new Error('Invalid native test scale: ' + nativeScale);
      app.commandLine.appendSwitch('force-device-scale-factor', String(nativeScale));
      app.setPath('userData', ${JSON.stringify(directory)});
      app.setPath('sessionData', ${JSON.stringify(directory)});
      app.whenReady().then(async () => {
        const window = new BrowserWindow({ show: false, width: nativeScale === 1.25 ? 900 : 1200, height: 800, titleBarStyle: 'hidden',
          ...(process.platform !== 'darwin' ? { titleBarOverlay: { color: '#0a0a0a', symbolColor: '#ffffff', height: 48 } } : {}),
          webPreferences: {
          nodeIntegration: true, contextIsolation: false, backgroundThrottling: false,
        } });
        // Changing hidden-window device metrics can briefly invalidate Chromium's
        // root surface. Wait for a committed frame on that specific transient
        // error; retain every existing physical-pixel assertion and final error.
        const captureCurrentSurface = async () => {
          for (let attempt = 0; ; attempt++) {
            try { return await window.webContents.capturePage(); }
            catch (error) {
              if (!String(error).includes('UnknownVizError') || attempt >= 5) throw error;
              await window.webContents.executeJavaScript('new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))');
            }
          }
        };
        ipcMain.handle('test:input', async (_event, input) => {
          // Commit the hidden window's current hit-test regions before native hover input.
          const inputs = Array.isArray(input) ? input : [input];
          for (const event of inputs) {
            if (event.type === 'mouseMove') await captureCurrentSurface();
            window.webContents.sendInputEvent(event);
          }
        });
        ipcMain.handle('test:viewport', async (_event, width) => {
          const debuggerApi = window.webContents.debugger;
          if (width === undefined) await debuggerApi.sendCommand('Emulation.clearDeviceMetricsOverride');
          else await debuggerApi.sendCommand('Emulation.setDeviceMetricsOverride', { width, height: 800, mobile: false, deviceScaleFactor: 1 });
          await window.webContents.executeJavaScript('new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))');
        });
        ipcMain.handle('test:observe', async (_event, stage) => {
          console.log('Sidebar App: ' + stage);
          const folder = process.env.WORMHOLE_TEST_SCREENSHOTS;
          if (!folder) return;
          const capture = await window.webContents.capturePage();
          const suffix = nativeScale === 1 ? '' : '-native-' + nativeScale;
          require('node:fs').writeFileSync(require('node:path').join(folder, 'sidebar-' + stage + suffix + '.png'), capture.toPNG());
        });
        ipcMain.handle('test:reduced-motion', (_event, reduce) => window.webContents.debugger.sendCommand('Emulation.setEmulatedMedia', {
          features: [{ name: 'prefers-reduced-motion', value: reduce ? 'reduce' : 'no-preference' }],
        }));
        try {
          await window.loadURL('data:text/html,<style>html,body,%23root{height:100%;margin:0}</style><div id="root"></div>');
          await window.webContents.insertCSS(${JSON.stringify(String(css.source))});
          window.webContents.focus();
          window.webContents.debugger.attach('1.3');
          await window.webContents.debugger.sendCommand('Emulation.setEmulatedMedia', {
            features: [{ name: 'prefers-reduced-motion', value: 'no-preference' }],
          });
          const ratio = await window.webContents.executeJavaScript('window.devicePixelRatio');
          if (Math.abs(ratio - nativeScale) > 0.01) throw new Error('Expected renderer scale ' + nativeScale + ', got ' + ratio);
          const profile = nativeScale === 1 && process.env.WORMHOLE_TEST_RENDERER_COVERAGE === '1';
          if (profile) {
            await window.webContents.debugger.sendCommand('Profiler.enable');
            await window.webContents.debugger.sendCommand('Profiler.startPreciseCoverage', { callCount: true, detailed: true });
          }
          await window.webContents.executeJavaScript(${JSON.stringify(renderer)} + ';window.runSidebarTests(' + (nativeScale !== 1) + ');');
          if (profile) {
            const coverage = await window.webContents.debugger.sendCommand('Profiler.takePreciseCoverage');
            const script = coverage.result.find(item => item.url === 'wormhole-sidebar-layout.js');
            if (!script) throw new Error('Missing sidebar renderer coverage');
            for (const name of ['AppTitlebar', 'SidebarLayout', 'SidebarPinButton', 'SidebarNavigation', 'ContextMenuOverlayProvider', 'SessionTabSearch']) {
              const parent = script.functions.find(item => item.functionName === name);
              if (!parent) throw new Error('Missing coverage for ' + name);
              const range = parent.ranges[0];
              const ranges = script.functions.filter(item => item.ranges[0].startOffset >= range.startOffset && item.ranges[0].endOffset <= range.endOffset).flatMap(item => item.ranges);
              const covered = ranges.filter(item => item.count > 0).length;
              const percent = 100 * covered / ranges.length;
              console.log(name + ': V8 block coverage ' + covered + '/' + ranges.length + ' (' + percent.toFixed(2) + '%)');
            }
          }
        } finally { window.destroy(); }
        app.quit();
      }).catch(error => { console.error(error); app.exit(1); });
    `,
    );
    const electron = require('electron') as string;
    const needsDisplay = process.platform === 'linux' && !environment.DISPLAY;
    for (const scale of [1, 1.25, 1.5, 2]) {
      const args = [harnessPath, `--wormhole-test-scale=${scale}`];
      const { stdout, stderr } = await promisify(execFile)(
        needsDisplay ? 'xvfb-run' : electron,
        needsDisplay ? ['--auto-servernum', electron, '--no-sandbox', ...args] : args,
        { env: { ...environment, NODE_ENV: 'test' }, timeout: 120_000, windowsHide: true },
      );
      context.diagnostic('Native pixel scale: ' + scale);
      for (const line of stdout.trim().split(/\r?\n/)) context.diagnostic(line);
      if (stderr.trim()) process.stderr.write(stderr);
    }
  } finally {
    assert.equal(resolve(directory, '..'), resolve(tmpdir()));
    rmSync(directory, { recursive: true, force: true });
  }
});
