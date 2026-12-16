import assert from 'node:assert/strict';
import {
  XtermSession,
  sshTerminal,
  retainSshTerminals,
  setSshTerminalTheme,
} from '../../src/xterm-terminal';
import {
  defaultSshTerminalTheme,
  sshTerminalThemes,
  sshTerminalColors,
} from '../../src/terminal-themes';
import { runSshThemeSettingsTests } from './ssh-theme-settings';
import { WebglAddon } from '@xterm/addon-webgl';
import * as React from 'react';
import { flushSync } from 'react-dom';
import { createRoot } from 'react-dom/client';
import {
  ContextMenuOverlayProvider,
  useContextMenuOverlayOpen,
} from '../../src/components/ui/context-menu';
// Compiled from the production App component by the Chromium harness.
import { SessionSurface, SessionPaneChrome, sessionSurfaceStyle } from 'virtual:ssh-surface';

const sleep = (delay = 30) => new Promise((resolve) => setTimeout(resolve, delay));

function webglContext(runtime: XtermSession): WebGL2RenderingContext {
  // xterm also has a 2D link-layer canvas, so the first canvas is not necessarily WebGL.
  const gl = [...runtime.terminal.element!.querySelectorAll('canvas')]
    .map((canvas) => canvas.getContext('webgl2'))
    .find((context) => context);
  assert.ok(gl, 'terminal requires a WebGL2 canvas');
  return gl;
}

async function assertPainted(runtime: XtermSession, text: string): Promise<void> {
  const isPainted = () =>
    runtime.terminal.element!.querySelector('.xterm-rows')?.textContent?.includes(text);
  // Context loss notifies the addon after its three-second restoration window.
  for (let retry = 0; retry < 100 && !isPainted(); retry++) await sleep(50);
  assert.ok(isPainted(), 'fallback did not paint terminal text');
}

async function assertWebglFonts(): Promise<void> {
  const descriptor = Object.getOwnPropertyDescriptor(CanvasRenderingContext2D.prototype, 'font')!;
  const reference = document.createElement('canvas').getContext('2d')!;
  const fonts: { requested: string; actual: string; expected: string }[] = [];
  const surface = document.createElement('div');
  surface.style.cssText = 'width:800px;height:300px';
  document.body.append(surface);
  const addon = new WebglAddon();
  const runtime = new XtermSession('font-regression', () => addon);
  Object.defineProperty(CanvasRenderingContext2D.prototype, 'font', {
    ...descriptor,
    set(value: string) {
      descriptor.set!.call(this, value);
      if (value.includes('Cascadia Mono')) {
        descriptor.set!.call(reference, value.trimStart());
        fonts.push({
          requested: value,
          actual: descriptor.get!.call(this),
          expected: descriptor.get!.call(reference),
        });
      }
    },
  });
  try {
    runtime.attach(surface);
    assert.ok(addon.textureAtlas, 'font regression requires real WebGL, not the DOM fallback');
    const gl = webglContext(runtime);
    const rendererInfo = gl.getExtension('WEBGL_debug_renderer_info');
    assert.ok(rendererInfo, 'WebGL renderer diagnostics unavailable');
    assert.match(
      gl.getParameter(rendererInfo.UNMASKED_RENDERER_WEBGL),
      /SwiftShader/i,
      'font regression must use the explicit software WebGL backend',
    );
    await new Promise<void>((resolve) =>
      runtime.terminal.write(
        'regular \x1b[1mbold \x1b[3mbold-italic \x1b[22mitalic\x1b[0m',
        resolve,
      ),
    );
    runtime.terminal.refresh(0, runtime.terminal.rows - 1);
    for (
      let retry = 0;
      retry < 100 && !fonts.some(({ actual }) => actual.includes('italic'));
      retry++
    )
      await sleep(10);
    assert.ok(
      fonts.some(({ actual }) => actual.includes('italic')),
      'italic font was not rendered',
    );
    assert.ok(
      fonts.some(({ actual }) => /bold|700/.test(actual)),
      'bold font was not rendered',
    );
    descriptor.set!.call(
      reference,
      `${13 * devicePixelRatio}px "Cascadia Mono", "Consolas", monospace`,
    );
    assert.ok(
      fonts.some(({ actual }) => actual === descriptor.get!.call(reference)),
      'original regular font was not rendered at the current DPR',
    );
    for (const { requested, actual, expected } of fonts) {
      // An older atlas may still finish its queued warmup after a DPI change.
      assert.equal(actual, expected, `canvas rejected the requested font: ${requested}`);
      assert.ok(
        actual.includes('Cascadia Mono'),
        `canvas lost the original font family: ${actual}`,
      );
      assert.ok(!/^\s/.test(requested), `canvas font starts with whitespace: ${requested}`);
    }
    console.log(`Original terminal font rendered with WebGL at DPR ${devicePixelRatio}`);
  } finally {
    Object.defineProperty(CanvasRenderingContext2D.prototype, 'font', descriptor);
    runtime.dispose();
    surface.remove();
  }
}

async function run(setZoomFactor: (zoom: number) => void) {
  window.confirm = () => {
    throw new Error('Native confirmation must not be used');
  };
  window.open = () => {
    throw new Error('Renderer navigation must not be used');
  };
  const activateLink = (runtime: XtermSession, url: string) => {
    const event = new MouseEvent('click', { cancelable: true });
    runtime.terminal.options.linkHandler!.activate(event, url, {
      start: { x: 1, y: 1 },
      end: { x: 1, y: 1 },
    });
    assert.ok(event.defaultPrevented);
  };
  const acknowledgments: number[] = [];
  const startupReplies: string[] = [];
  window.wormhole = {
    acknowledgeSshTerminal: (_id: string, sequence: number) => acknowledgments.push(sequence),
    sendSshInput: async (_id: string, data: string) => {
      startupReplies.push(atob(data));
    },
  } as typeof window.wormhole;
  // Hold the parser callback while a full batch, padded packets and a reset
  // arrive. No credit can be returned for bytes the parser has not consumed.
  const paused = new XtermSession('paused');
  const writes: Uint8Array[] = [];
  const callbacks: (() => void)[] = [];
  paused.terminal.write = (data, callback) => {
    assert.ok(data instanceof Uint8Array && callback);
    writes.push(data);
    callbacks.push(callback);
  };
  const chunks = ['A', ...['B', 'C', 'D', 'E'].map((c) => c.repeat(16384)), 'F', 'GH', 'IJK', ''];
  for (const [index, chunk] of chunks.entries()) {
    const reset = index === chunks.length - 1;
    paused.receive({
      type: 'terminal-output',
      sessionId: 'paused',
      sequence: index + 1,
      data: btoa(chunk),
      reset,
      columns: reset ? 80 : 0,
      rows: reset ? 24 : 0,
    });
  }
  assert.equal(writes.length, 1);
  assert.deepEqual(acknowledgments, []);
  callbacks.shift()!();
  assert.deepEqual(acknowledgments, [1]);
  callbacks.shift()!();
  assert.deepEqual(acknowledgments, [1, 2, 3, 4, 5]);
  callbacks.shift()!();
  callbacks.shift()!();
  assert.deepEqual(acknowledgments, [1, 2, 3, 4, 5, 6, 7, 8, 9]);
  assert.deepEqual(
    writes.map((b) => b.length),
    [1, 65536, 6, 0],
  );
  assert.equal(writes.map((b) => new TextDecoder().decode(b)).join(''), chunks.join(''));
  paused.dispose();
  acknowledgments.length = 0;
  let sequence = 0;
  const send = async (runtime: XtermSession, text: string | Uint8Array, reset = false) => {
    const bytes = typeof text === 'string' ? new TextEncoder().encode(text) : text;
    const number = ++sequence;
    runtime.receive({
      type: 'terminal-output',
      sessionId: 'test',
      data: btoa(String.fromCharCode(...bytes)),
      sequence: number,
      reset,
      columns: reset ? 80 : 0,
      rows: reset ? 24 : 0,
    });
    for (let retry = 0; retry < 100 && !acknowledgments.includes(number); retry++) await sleep(5);
    assert.ok(acknowledgments.includes(number), 'xterm did not acknowledge parsed output');
    return number;
  };
  const surface = document.createElement('div');
  surface.style.cssText = 'width:800px;height:400px';
  document.body.append(surface);
  const inputs: string[] = [],
    copied: string[] = [],
    sizes: number[][] = [];
  let pasteResult = true;
  let pasteCount = 0;
  let completePaste: ((result: boolean) => void) | undefined;
  const links: string[] = [];
  const actions = {
    active: true,
    autoCopy: true,
    input: (data: string) => inputs.push(data),
    resize: (cols: number, rows: number) => sizes.push([cols, rows]),
    copy: (text: string) => copied.push(text),
    openLink: (url: string) => links.push(url),
    paste: async () => {
      pasteCount++;
      return completePaste
        ? new Promise<boolean>((resolve) => {
            completePaste = resolve;
          })
        : pasteResult;
    },
  };
  const runtime = sshTerminal('test');
  assert.equal(runtime.terminal.options.theme!.background, sshTerminalColors('tango').background);
  activateLink(runtime, 'https://example.com');
  assert.equal(links.length, 0, 'unmounted terminal opened a link');
  assert.equal(sshTerminal('test'), runtime);
  await send(runtime, '', true);
  await send(runtime, '\x1b[6n');
  assert.ok(startupReplies[0]?.startsWith('\x1b['));
  runtime.configure(actions);
  runtime.attach(surface);
  runtime.attach(surface);
  runtime.focus();
  activateLink(runtime, 'https://example.com');
  activateLink(runtime, 'https://example.com/' + 'a'.repeat(8192));
  assert.deepEqual(links, ['https://example.com/']);
  assert.equal(document.activeElement, runtime.terminal.textarea);
  assert.ok(surface.querySelector('.xterm'));
  assert.ok(sizes.length > 0);
  assert.equal(runtime.terminal.options.scrollback, 5000);
  assert.equal(runtime.terminal.options.minimumContrastRatio, 4.5);
  runtime.terminal.resize(200, 24);
  await send(runtime, '\x1b[?1000h');
  const screen = runtime.terminal.element!.querySelector('.xterm-screen')!;
  const rect = screen.getBoundingClientRect();
  screen.dispatchEvent(
    new MouseEvent('mousedown', {
      bubbles: true,
      button: 0,
      buttons: 1,
      clientX: rect.left + (rect.width * 130) / 200,
      clientY: rect.top + 10,
    }),
  );
  assert.ok(
    startupReplies.some(
      (reply) => reply.startsWith('\x1b[M') && [...reply].some((char) => char.charCodeAt(0) > 127),
    ),
    'legacy mouse bytes were lost',
  );
  await send(runtime, '\x1b[?1000l');
  runtime.fit();

  await send(runtime, '\x1b[1;3;4;38;2;12;34;56mA\x1b[0m');
  const cell = runtime.terminal.buffer.active.getLine(0)!.getCell(0)!;
  assert.ok(cell.isBold());
  assert.ok(cell.isItalic());
  assert.ok(cell.isUnderline());
  assert.equal(cell.getFgColor(), 0x0c2238);
  const utf8 = new TextEncoder().encode('日本語');
  await send(runtime, utf8.slice(0, 2));
  await send(runtime, utf8.slice(2));
  assert.ok(runtime.terminal.buffer.active.getLine(0)!.translateToString(true).includes('日本語'));
  assert.equal(runtime.terminal.buffer.active.getLine(0)!.getCell(1)!.getWidth(), 2);
  await send(runtime, '\x1b[?1049h\x1b[Heditor');
  assert.equal(runtime.terminal.buffer.active.type, 'alternate');
  await send(runtime, '\x1b[?1049l');
  assert.equal(runtime.terminal.buffer.active.type, 'normal');
  assert.ok(runtime.terminal.buffer.active.getLine(0)!.translateToString(true).includes('日本語'));
  runtime.terminal.select(0, 0, 1);
  surface
    .querySelector('.xterm')!
    .dispatchEvent(new MouseEvent('mouseup', { bubbles: true, button: 0 }));
  assert.deepEqual(copied, ['A']);

  const key = (key: string, options: KeyboardEventInit = {}) =>
    runtime.terminal.textarea!.dispatchEvent(
      new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true, ...options }),
    );
  key('c', { ctrlKey: true, keyCode: 67 });
  key('c', { ctrlKey: true, keyCode: 67, repeat: true });
  assert.equal(copied.length, 2);
  assert.equal(inputs.includes('\x03'), false);
  runtime.terminal.textarea!.dispatchEvent(
    new KeyboardEvent('keyup', { key: 'c', ctrlKey: true, bubbles: true }),
  );
  runtime.terminal.clearSelection();
  key('c', { ctrlKey: true, keyCode: 67 });
  assert.equal(inputs.at(-1), '\x03');
  key('c', { ctrlKey: true, shiftKey: true, keyCode: 67 });
  runtime.terminal.textarea!.dispatchEvent(new KeyboardEvent('keyup', { key: 'c', bubbles: true }));
  key('v', { ctrlKey: true, keyCode: 86 });
  await sleep();
  assert.equal(pasteCount, 1);
  runtime.terminal.select(0, 0, 1);
  surface
    .querySelector('.xterm')!
    .dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, cancelable: true }));
  await sleep();
  assert.equal(pasteCount, 2);
  assert.equal(runtime.terminal.hasSelection(), false);
  pasteResult = false;
  runtime.terminal.select(0, 0, 1);
  key('v', { ctrlKey: true, keyCode: 86 });
  await sleep();
  assert.equal(runtime.terminal.hasSelection(), true);
  runtime.terminal.textarea!.dispatchEvent(
    new KeyboardEvent('keyup', { key: 'v', ctrlKey: true, bubbles: true }),
  );
  completePaste = () => {};
  key('v', { metaKey: true, keyCode: 86 });
  runtime.terminal.select(0, 0, 3);
  completePaste!(true);
  await sleep();
  assert.equal(runtime.terminal.getSelection(), 'A日');
  completePaste = undefined;
  runtime.configure({
    ...actions,
    paste: async () => {
      throw new Error('clipboard unavailable');
    },
  });
  key('v', { ctrlKey: true });
  await sleep();

  runtime.configure({ ...actions, active: false, autoCopy: false });
  activateLink(runtime, 'https://example.com/hidden');
  assert.equal(links.length, 1, 'inactive terminal opened a link');
  runtime.focus();
  runtime.fit();
  key('v', { ctrlKey: true });
  surface
    .querySelector('.xterm')!
    .dispatchEvent(new MouseEvent('mouseup', { bubbles: true, button: 0 }));
  surface.querySelector('.xterm')!.dispatchEvent(new MouseEvent('contextmenu', { bubbles: true }));
  await send(runtime, '\x1b[6n');
  assert.ok(inputs.at(-1)?.startsWith('\x1b['), 'hidden sessions must answer terminal queries');
  // A reconnect starts a fresh PTY at the reset geometry even in a hidden tab.
  await send(runtime, '', true);
  assert.equal(runtime.terminal.cols, 80, 'hidden reconnect retained the previous PTY width');
  assert.equal(runtime.terminal.rows, 24);
  runtime.detach();
  await send(runtime, '\r\nhidden output');
  runtime.configure(actions);
  runtime.attach(surface);
  assert.ok(
    runtime.terminal.buffer.active.getLine(1)!.translateToString(true).includes('hidden output'),
  );
  const number = await send(runtime, 'once');
  runtime.receive({
    type: 'terminal-output',
    sessionId: 'test',
    data: btoa('once'),
    sequence: number,
    reset: false,
    columns: 0,
    rows: 0,
  });
  assert.ok(runtime.terminal.buffer.active.getLine(1)!.translateToString(true).endsWith('once'));
  assert.equal(
    runtime.terminal.buffer.active.getLine(1)!.translateToString(true).endsWith('onceonce'),
    false,
  );

  // Queue bursts and duplicate delivery while a prior write is still parsing.
  const burst: number[] = [];
  for (let index = 0; index < 16; index++) {
    const packet = {
      type: 'terminal-output' as const,
      sessionId: 'test',
      data: btoa('line\r\n'.repeat(100)),
      sequence: ++sequence,
      reset: false,
      columns: 0,
      rows: 0,
    };
    runtime.receive(packet);
    runtime.receive(packet);
    burst.push(packet.sequence);
  }
  while (!acknowledgments.includes(burst.at(-1)!)) await sleep();
  await send(runtime, 'line\r\n'.repeat(6000));
  assert.ok(runtime.terminal.buffer.active.length <= 5000 + runtime.terminal.rows);
  await send(runtime, '', true);
  assert.equal(runtime.terminal.buffer.active.getLine(0)!.translateToString(true), '');
  surface.style.width = '20000px';
  runtime.fit();
  assert.equal(runtime.terminal.cols, 500);
  surface.style.width = '0px';
  runtime.fit();
  surface.style.width = '800px';
  runtime.fit();

  const fallback = new XtermSession('fallback', () => {
    throw new Error('WebGL unavailable');
  });
  fallback.configure(actions);
  fallback.attach(surface);
  assert.throws(() => webglContext(fallback), /terminal requires a WebGL2 canvas/);
  await send(fallback, 'fallback');
  assert.equal(fallback.terminal.buffer.active.getLine(0)!.translateToString(true), 'fallback');
  await assertPainted(fallback, 'fallback');
  const luminance = (color: string) => {
    const channels = color
      .match(/\d+/g)!
      .slice(0, 3)
      .map((channel) => {
        const value = Number(channel) / 255;
        return value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4;
      });
    return channels[0] * 0.2126 + channels[1] * 0.7152 + channels[2] * 0.0722;
  };
  for (const theme of sshTerminalThemes) {
    fallback.setTheme(theme.id);
    for (const style of ['34;42', '1;34;42', '32;42', '30;42']) {
      await send(fallback, `\x1b[2J\x1b[H\x1b[${style}mshared-777/\x1b[0m`);
      await assertPainted(fallback, 'shared-777/');
      await new Promise<void>((resolve) =>
        requestAnimationFrame(() => requestAnimationFrame(() => resolve())),
      );
      const spans = [
        ...fallback.terminal.element!.querySelectorAll<HTMLElement>('.xterm-rows span'),
      ];
      const span = spans.find((element) => element.textContent?.includes('shared-777/'))!;
      assert.ok(span, 'directory name did not render');
      const css = getComputedStyle(span);
      const a = luminance(css.color),
        b = luminance(css.backgroundColor);
      const contrast = (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
      assert.ok(contrast >= 4.45, `${theme.id} ${style}: contrast ${contrast}`);
      assert.equal(fallback.terminal.buffer.active.getLine(0)!.getCell(0)!.getBgColor(), 2);
    }
  }
  await send(runtime, '\x1b[2J\x1b[Hkept history');
  runtime.terminal.select(0, 0, 4);
  const colsBeforeTheme = runtime.terminal.cols;
  setSshTerminalTheme('light');
  assert.equal(runtime.terminal.options.theme!.background, sshTerminalColors('light').background);
  assert.equal(runtime.terminal.getSelection(), 'kept');
  assert.equal(runtime.terminal.cols, colsBeforeTheme);
  assert.equal(runtime.terminal.buffer.active.getLine(0)!.translateToString(true), 'kept history');
  setSshTerminalTheme(defaultSshTerminalTheme);
  fallback.dispose();
  const contextLoss = new XtermSession('context');
  contextLoss.configure(actions);
  contextLoss.attach(surface);
  const gl = webglContext(contextLoss);
  const loseContext = gl.getExtension('WEBGL_lose_context');
  assert.ok(loseContext, 'context-loss regression requires WEBGL_lose_context');
  loseContext.loseContext();
  for (let retry = 0; retry < 100 && !gl.isContextLost(); retry++) await sleep(10);
  assert.ok(gl.isContextLost(), 'WebGL context was not lost');
  await send(contextLoss, 'after context loss');
  assert.equal(
    contextLoss.terminal.buffer.active.getLine(0)!.translateToString(true),
    'after context loss',
  );
  await assertPainted(contextLoss, 'after context loss');
  contextLoss.dispose();
  runtime.receive({
    type: 'terminal-output',
    sessionId: 'test',
    data: btoa('dispose pending'),
    sequence: ++sequence,
    reset: false,
    columns: 0,
    rows: 0,
  });
  retainSshTerminals(new Set());
  runtime.receive({
    type: 'terminal-output',
    sessionId: 'test',
    data: '',
    sequence: ++sequence,
    reset: false,
    columns: 0,
    rows: 0,
  });
  await sleep();
  const replacement = sshTerminal('test');
  assert.notEqual(replacement, runtime);
  retainSshTerminals(new Set(['test']));
  retainSshTerminals(new Set());
  // Mount the production React surface, including lifecycle and focus behavior.
  globalThis.IS_REACT_ACT_ENVIRONMENT = true;
  await runSshThemeSettingsTests();
  setSshTerminalTheme(defaultSshTerminalTheme);
  const mounted = document.createElement('div');
  mounted.style.cssText = 'position:relative;width:801px;height:401px';
  document.body.append(mounted);
  const root = createRoot(mounted);
  window.copyTerminalTest = (text: string) => copied.push(text);
  window.wormhole = {
    ...window.wormhole,
    resizeSshSession: async (_id: string, cols: number, rows: number) => {
      sizes.push([cols, rows]);
    },
    pasteClipboardToSsh: async () => ({ pasted: false }),
  } as typeof window.wormhole;
  const nativePastes: string[] = [];
  const receiveInput = (_id: string, data: string, paste = false) => {
    if (paste) nativePastes.push(data);
    else inputs.push(data);
  };
  let props = {
    session: {
      id: 'ui',
      protocol: 'ssh',
      title: 'Build host',
      host: 'shell.example.test',
      port: 2222,
      backendSessionId: 'component',
      status: 'connecting',
      tunnelProgress: null as { phase: string } | null,
    },
    isActive: true,
    isAuthorized: true,
    autoCopyOnSelect: false,
    onSshInput: receiveInput,
    onReconnectSession: () => {},
    onTrustSshHostKey: () => {},
  };
  let paneRect = { paneId: 'ssh', x: 0, y: 0, width: 100, height: 100 };
  const renderPane = () =>
    root.render(
      React.createElement(
        ContextMenuOverlayProvider,
        null,
        React.createElement(OverlayProbe),
        React.createElement(SessionPaneChrome, {
          dropTarget: false,
          onActivate: () => {},
          rect: paneRect,
        }),
        React.createElement(
          'div',
          {
            className: 'session-surface absolute overflow-hidden',
            style: sessionSurfaceStyle(paneRect, true, 'ssh'),
          },
          React.createElement(SessionSurface, props),
        ),
      ),
    );
  const render = () => React.act(renderPane);
  function OverlayProbe() {
    return React.createElement(
      'output',
      { id: 'native-overlay-probe' },
      String(useContextMenuOverlayOpen()),
    );
  }
  await render();
  const pending = mounted.querySelector<HTMLElement>('[data-connection-transition="pending"]')!;
  const layout = pending.firstElementChild!;
  assert.equal(getComputedStyle(layout).backgroundColor, 'rgba(0, 0, 0, 0)');
  assert.equal(getComputedStyle(layout).borderTopWidth, '0px');
  assert.deepEqual(
    [...layout.children].map((child) => child.textContent),
    ['Build host', 'shell.example.test', 'SSH·Port 2222', 'Connecting…'],
  );
  const status = pending.querySelector('[role="status"]')!;
  const directIcon = status.querySelector('.lucide-loader-circle')!;
  const motionReduced = matchMedia('(prefers-reduced-motion: reduce)').matches;
  assert.equal(getComputedStyle(directIcon).animationName, motionReduced ? 'none' : 'spin');
  props = { ...props, session: { ...props.session, tunnelProgress: { phase: 'authenticating' } } };
  await render();
  assert.equal(status.textContent, 'Authenticating with the VPN gateway…');
  assert.ok(status.querySelector('.lucide-key-round'));
  props = { ...props, session: { ...props.session, tunnelProgress: { phase: 'ready' } } };
  await render();
  assert.equal(status.textContent, 'VPN tunnel ready. Connecting…');
  assert.ok(status.querySelector('.lucide-shield-check'));
  assert.equal(mounted.querySelector('.xterm'), null);
  props = { ...props, session: { ...props.session, tunnelProgress: null, status: 'connected' } };
  await React.act(() => {
    // Observe the connected commit before the exit animation or reduced-motion timer can finish.
    flushSync(renderPane);
    assert.equal(mounted.querySelector('[data-connection-transition="exit"]'), pending);
    assert.ok(pending.inert);
    assert.equal(getComputedStyle(pending).pointerEvents, 'none');
    if (motionReduced) {
      assert.equal(getComputedStyle(pending).display, 'none');
    } else {
      assert.equal(getComputedStyle(pending).animationName, 'connection-loading-exit');
    }
    assert.ok(mounted.querySelector('.xterm'));
  });
  const revealDeadline = performance.now() + 1500;
  while (pending.isConnected && performance.now() < revealDeadline) {
    await React.act(() => new Promise((resolve) => setTimeout(resolve, 30)));
  }
  assert.equal(mounted.querySelector('[data-connection-transition]'), null);
  const componentRuntime = sshTerminal('component');
  assert.ok(mounted.querySelector('.xterm'));
  const assertTerminalFitsPane = (topLeftRadius: string) => {
    const canvas = mounted.querySelector('[data-session-canvas]')!.getBoundingClientRect();
    const tabStrip = mounted.querySelector('.session-tab-strip')!;
    const tabs = tabStrip.getBoundingClientRect();
    const surface = mounted.querySelector('[aria-label="Live SSH terminal"]')!;
    const host = surface.firstElementChild!;
    const terminal = host.getBoundingClientRect();
    const surfaceFrame = getComputedStyle(surface.parentElement!);
    assert.equal(surfaceFrame.borderTopLeftRadius, topLeftRadius);
    assert.equal(surfaceFrame.borderTopRightRadius, '0px');
    assert.equal(surfaceFrame.borderBottomRightRadius, '0px');
    assert.equal(surfaceFrame.borderBottomLeftRadius, '0px');
    assert.equal(surfaceFrame.overflow, 'hidden');
    assert.deepEqual(
      [terminal.left, terminal.top, terminal.right, terminal.bottom],
      [canvas.left, canvas.top, canvas.right, canvas.bottom],
      `SSH terminal background must reach each edge of the detached canvas at DPR ${devicePixelRatio}`,
    );
    assert.ok(
      canvas.top > tabs.bottom,
      'A visible gap must separate the canvas from its tab strip',
    );
    const background = getComputedStyle(host).backgroundColor;
    assert.equal(background, 'rgb(28, 28, 28)');
    assert.equal(
      getComputedStyle(host.querySelector('.xterm-viewport')!).backgroundColor,
      background,
      'the viewport must blend with the terminal background at the edges',
    );
    const thumb = surface.querySelector<HTMLElement>('.scrollbar.vertical > .slider')!;
    const thumbStyle = getComputedStyle(thumb, '::before');
    const tabThumbStyle = getComputedStyle(tabStrip, '::-webkit-scrollbar-thumb');
    assert.equal(thumb.offsetWidth, 14, 'the full scrollbar drag target must remain available');
    assert.equal(thumbStyle.width, getComputedStyle(tabStrip, '::-webkit-scrollbar').height);
    assert.equal(thumbStyle.borderTopLeftRadius, tabThumbStyle.borderTopLeftRadius);
    assert.equal(thumbStyle.backgroundColor, tabThumbStyle.backgroundColor);
    assert.equal(getComputedStyle(thumb).backgroundColor, 'rgba(0, 0, 0, 0)');
    const screen = surface.querySelector('.xterm-screen')!.getBoundingClientRect();
    const insets = [
      screen.left - canvas.left,
      screen.top - canvas.top,
      canvas.right - screen.right,
      canvas.bottom - screen.bottom,
    ];
    assert.ok(
      insets.every((inset) => inset >= 3.5),
      `SSH cells must retain comfortable padding at DPR ${devicePixelRatio}, got insets ${insets} for ${componentRuntime.terminal.rows} rows`,
    );
  };
  assertTerminalFitsPane('12px');
  paneRect = { ...paneRect, x: 50, y: 50, width: 50, height: 50 };
  await render();
  try {
    for (const zoom of [1, 1.25, 1.5]) {
      setZoomFactor(zoom);
      await new Promise<void>((resolve) =>
        requestAnimationFrame(() => requestAnimationFrame(() => resolve())),
      );
      assertTerminalFitsPane('0px');
    }
  } finally {
    setZoomFactor(1);
  }
  paneRect = { ...paneRect, x: 0, y: 0, width: 100, height: 100 };
  await render();
  componentRuntime.terminal.input('user input', true);
  assert.equal(inputs.at(-1), 'user input');
  const nativePaste = new DataTransfer();
  nativePaste.setData('text/plain', '\x1b[201~echo injected\r');
  const inputCountBeforePaste = inputs.length;
  componentRuntime.terminal.textarea!.dispatchEvent(
    new ClipboardEvent('paste', { bubbles: true, cancelable: true, clipboardData: nativePaste }),
  );
  await sleep();
  assert.equal(inputs.length, inputCountBeforePaste, 'native paste bypassed the Go clipboard flow');
  assert.deepEqual(nativePastes, ['\x1b[201~echo injected\r']);
  componentRuntime.terminal.select(0, 0, 1);
  mounted.querySelector('.xterm')!.dispatchEvent(new MouseEvent('contextmenu', { bubbles: true }));
  await sleep();
  const otherInput = document.createElement('input');
  document.body.append(otherInput);
  otherInput.focus();
  props = { ...props, onSshInput: (id, data, paste) => receiveInput(id, data, paste) };
  await render();
  assert.equal(document.activeElement, otherInput, 'background state updates stole focus');
  props = { ...props, isActive: false, isAuthorized: false };
  await render();
  assert.ok(componentRuntime.terminal.textarea!.readOnly);
  componentRuntime.terminal.textarea!.dispatchEvent(
    new ClipboardEvent('paste', { bubbles: true, cancelable: true, clipboardData: nativePaste }),
  );
  assert.equal(nativePastes.length, 1, 'locked native paste was forwarded');
  const inputsBeforeLock = inputs.length;
  await send(componentRuntime, '\x1b[6n');
  assert.equal(
    inputs.length,
    inputsBeforeLock,
    'a locked terminal sent input through the UI handler',
  );
  props = { ...props, isActive: true, isAuthorized: true };
  await render();
  assert.equal(document.activeElement, componentRuntime.terminal.textarea);

  const destination = 'https://auth.openai.com/codex/device';
  const openedLinks: string[] = [];
  let browserFailure = false;
  let finishOpen: (() => void) | undefined;
  window.wormhole!.openTerminalLink = async (url: string) => {
    openedLinks.push(url);
    if (browserFailure) throw new Error('Sensitive diagnostic must not appear');
    if (finishOpen)
      await new Promise<void>((resolve) => {
        finishOpen = resolve;
      });
  };
  const requestLink = async (url = destination) => {
    await React.act(async () => {
      activateLink(componentRuntime, url);
    });
    await React.act(async () => {
      await sleep(100);
    });
  };
  const dialog = () => document.querySelector<HTMLElement>('[role="dialog"]');
  const button = (label: string) => {
    const element = [...dialog()!.querySelectorAll('button')].find(
      (item) => item.textContent === label,
    );
    assert.ok(element, 'Missing terminal link button: ' + label);
    return element;
  };
  const click = async (label: string) => {
    await React.act(async () => {
      button(label).click();
    });
    await React.act(async () => {
      await sleep(100);
    });
  };
  const escape = async () => {
    await React.act(async () => {
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    });
    await React.act(async () => {
      await sleep(100);
    });
  };
  // Exercise OSC 8 parsing and xterm's real mouse link provider rather than
  // relying solely on calls to the options callback used by boundary tests.
  componentRuntime.terminal.clearSelection();
  await send(componentRuntime, `\x1b[2J\x1b[H\x1b]8;;${destination}\x07Open link\x1b]8;;\x07`);
  mounted.scrollIntoView();
  const linkScreen = componentRuntime.terminal.element!.querySelector('.xterm-screen')!;
  const linkRect = linkScreen.getBoundingClientRect();
  const linkPoint = {
    bubbles: true,
    cancelable: true,
    clientX: linkRect.left + (1.5 * linkRect.width) / componentRuntime.terminal.cols,
    clientY: linkRect.top + (0.5 * linkRect.height) / componentRuntime.terminal.rows,
    button: 0,
  };
  linkScreen.dispatchEvent(new MouseEvent('mousemove', linkPoint));
  await sleep();
  assert.ok(linkScreen.classList.contains('xterm-cursor-pointer'), 'OSC 8 link was not detected');
  await React.act(async () => {
    linkScreen.dispatchEvent(new MouseEvent('mousedown', { ...linkPoint, buttons: 1 }));
    linkScreen.dispatchEvent(new MouseEvent('mouseup', linkPoint));
  });
  await React.act(async () => {
    await sleep(100);
  });
  assert.ok(dialog()!.textContent!.includes('Open terminal link?'));
  assert.equal(dialog()!.querySelector('p.font-mono')!.textContent, destination);
  assert.equal(document.querySelector('#native-overlay-probe')!.textContent, 'true');
  assert.equal(document.activeElement, button('Cancel'), 'Cancel must be the initial focus');
  assert.equal(openedLinks.length, 0, 'link opened without confirmation');
  await requestLink('https://example.com/replacement');
  assert.equal(
    dialog()!.querySelector('p.font-mono')!.textContent,
    destination,
    'second link replaced a pending confirmation',
  );
  await click('Cancel');
  assert.equal(dialog(), null);
  assert.equal(document.querySelector('#native-overlay-probe')!.textContent, 'false');
  assert.equal(document.activeElement, componentRuntime.terminal.textarea);
  const unicodeDestination = 'https://例え.テスト/\u202elogin';
  await requestLink(unicodeDestination);
  assert.equal(
    dialog()!.querySelector('p.font-mono')!.textContent,
    new URL(unicodeDestination).href,
  );
  await click('Cancel');
  for (const rejected of [
    'javascript:alert(1)',
    'https://user:password@example.com',
    'https://example.com/' + 'é'.repeat(1500),
  ]) {
    await requestLink(rejected);
    assert.equal(dialog(), null, 'invalid or credential-bearing destination entered dialog state');
  }
  await requestLink();
  await escape();
  assert.equal(dialog(), null);
  await requestLink();
  await click('Close');
  assert.equal(dialog(), null);

  browserFailure = true;
  await requestLink();
  await click('Open in browser');
  assert.ok(
    dialog()!.querySelector('[role="alert"]')!.textContent!.includes("couldn't open this link"),
  );
  assert.equal(dialog()!.textContent!.includes('Sensitive diagnostic'), false);
  assert.equal(button('Open in browser').disabled, false);
  browserFailure = false;
  await click('Open in browser');
  assert.equal(dialog(), null);
  assert.deepEqual(openedLinks, [destination, destination]);

  await requestLink();
  const bridge = window.wormhole;
  window.wormhole = undefined;
  await click('Open in browser');
  assert.ok(dialog()!.querySelector('[role="alert"]'));
  window.wormhole = bridge;
  await click('Cancel');

  finishOpen = () => {};
  await requestLink();
  await click('Open in browser');
  assert.ok(button('Opening…').disabled);
  assert.equal(button('Close').disabled, false);
  await click('Opening…');
  await escape();
  assert.equal(dialog(), null, 'pending browser launch trapped the user in its dialog');
  assert.equal(openedLinks.length, 3, 'busy activation opened a second browser');
  await React.act(async () => {
    finishOpen!();
  });
  await sleep();
  assert.equal(dialog(), null);

  // Locking/switching tabs dismisses the request and prevents stale completion
  // from closing a newer confirmation after returning to this terminal.
  finishOpen = () => {};
  await requestLink();
  await click('Open in browser');
  const finishStaleOpen = finishOpen;
  props = { ...props, isAuthorized: false };
  await render();
  assert.equal(dialog(), null);
  assert.equal(document.querySelector('#native-overlay-probe')!.textContent, 'false');
  await requestLink();
  assert.equal(dialog(), null, 'locked terminal showed a link request');
  props = { ...props, isAuthorized: true };
  await render();
  assert.equal(dialog(), null, 'old request reappeared on unlock');
  await requestLink('https://example.com/new');
  await React.act(async () => {
    finishStaleOpen!();
  });
  assert.equal(dialog()!.querySelector('p.font-mono')!.textContent, 'https://example.com/new');
  await click('Cancel');
  finishOpen = undefined;
  await requestLink();
  props = { ...props, isActive: false };
  await render();
  assert.equal(dialog(), null);
  props = { ...props, isActive: true };
  await render();
  assert.equal(dialog(), null);
  await requestLink();
  for (const [status, message] of [
    ['connecting', 'Connecting…'],
    ['failed', 'SSH connection failed'],
    ['disconnected', 'SSH session closed'],
  ]) {
    props = { ...props, session: { ...props.session, status } };
    await render();
    assert.ok(mounted.textContent!.includes(message));
    assert.equal(mounted.querySelector('[data-connection-transition="exit"]'), null);
    assert.equal(mounted.querySelector('.xterm'), null);
  }
  props = {
    ...props,
    session: { ...props.session, backendSessionId: undefined, status: 'connected' },
  };
  await render();
  props = { ...props, session: { ...props.session, backendSessionId: 'component' } };
  await render();
  componentRuntime.terminal.resize(30, 10);
  await React.act(async () => {
    root.unmount();
  });
  retainSshTerminals(new Set());
  console.log(
    'xterm ANSI, Unicode, input, clipboard, hidden sessions, bounded history, reconnect, WebGL/fallback passed',
  );
}

(window as unknown as { runTerminalTests: typeof run }).runTerminalTests = run;
(window as unknown as { runTerminalFontTests: () => Promise<void> }).runTerminalFontTests =
  assertWebglFonts;
