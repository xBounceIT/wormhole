import { act, StrictMode, useState } from 'react';
import { createRoot } from 'react-dom/client';
import '../../src/index.css';
import { WebSurface } from '../../src/components/WebSurface';
import {
  ContextMenu,
  ContextMenuContent,
  ContextMenuItem,
  ContextMenuOverlayProvider,
  ContextMenuTrigger,
  useContextMenuOverlayOpen,
} from '../../src/components/ui/context-menu';
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogTitle,
  DialogTrigger,
} from '../../src/components/ui/dialog';

declare const assert: typeof import('node:assert/strict');
declare const runWebCommand: NonNullable<Window['wormhole']>['commandWebSession'];
declare function readWebZoom(): Promise<{
  pageFactor: number;
  workspaceFactor: number;
  navigationCount: number;
}>;
declare const setNativeBounds: NonNullable<Window['wormhole']>['setWebSessionBounds'];
declare function readNativeVisibility(): Promise<boolean>;
declare function setNativeCaptureMode(mode: 'success' | 'failed' | 'delayed'): Promise<void>;
declare function finishNativeCaptures(): Promise<void>;

export async function runWebSurfaceTests() {
  globalThis.IS_REACT_ACT_ENVIRONMENT = true;
  const root = createRoot(document.getElementById('root'));
  const commands: { sessionId: string; operation: string }[] = [];
  const pending: Promise<void>[] = [];
  const popupCommands: string[] = [];
  let rejectCommand = false;
  const api = {
    commandWebSession: (request) => {
      commands.push(request);
      const operation = rejectCommand
        ? Promise.reject(new Error('Browser command unavailable'))
        : runWebCommand(request);
      pending.push(operation.catch(() => undefined));
      return operation;
    },
    setWebSessionBounds: async () => {},
    onWebEvent: () => () => {},
    closeBitwardenPopup: async () => {
      popupCommands.push('close');
    },
    openBitwardenPopup: async () => {
      popupCommands.push('open');
      return { open: true };
    },
  } as Pick<
    NonNullable<Window['wormhole']>,
    | 'commandWebSession'
    | 'setWebSessionBounds'
    | 'onWebEvent'
    | 'closeBitwardenPopup'
    | 'openBitwardenPopup'
  >;
  Object.defineProperty(window, 'wormhole', { configurable: true, value: api });
  const session = {
    id: 'session',
    protocol: 'https' as const,
    host: 'appliance.local',
    webBrowser: {
      activeTabId: 'native-tab',
      route: 'direct' as const,
      tabs: [
        {
          id: 'native-tab',
          title: 'Demo',
          url: 'https://appliance.local',
          isLoading: false,
          canGoBack: false,
          canGoForward: false,
        },
      ],
    },
    status: 'connected' as const,
  };
  const render = async (props = {}) => {
    await act(async () => {
      root.render(
        <WebSurface
          session={session}
          isActive
          isAuthorized
          bitwardenOpen={false}
          onReconnect={() => {}}
          {...props}
        />,
      );
    });
  };
  const button = (label: string) =>
    document.querySelector<HTMLButtonElement>(`button[aria-label="${label}"]`);
  const click = async (label: string) => {
    const target = button(label);
    assert.ok(target, `Missing toolbar button: ${label}`);
    await act(async () => target.click());
    await Promise.all(pending.splice(0));
  };

  const italian = /^it(?:-|$)/i.test(navigator.language);
  const zoom = italian ? 'Zoom pagina' : 'Page zoom';
  const increase = italian ? 'Aumenta zoom' : 'Zoom in';
  const decrease = italian ? 'Riduci zoom' : 'Zoom out';
  const close = italian ? 'Chiudi' : 'Close';
  const downloads = italian ? 'Download' : 'Downloads';
  await render();
  assert.equal(button(zoom).disabled, false);
  assert.equal(button(downloads).disabled, false);
  assert.equal(button('Decrease text size'), null);
  await click(zoom);
  const slider = document.querySelector<HTMLInputElement>('input[type="range"]')!;
  assert.equal(document.activeElement, slider);
  assert.equal(slider.step, '10');
  assert.equal(slider.min, '50');
  assert.equal(slider.max, '300');
  const pageCanvas = document.querySelector<HTMLElement>('[aria-label="Web browser canvas"]');
  assert.ok(pageCanvas);
  assert.equal(
    getComputedStyle(pageCanvas).borderTopLeftRadius,
    '0px',
    'the browser page content keeps square corners',
  );
  assert.equal(getComputedStyle(pageCanvas).borderBottomRightRadius, '0px');
  await click(decrease);
  assert.equal((await readWebZoom()).pageFactor, 0.9);
  await click(increase);
  assert.equal((await readWebZoom()).pageFactor, 1);
  await click(increase);
  assert.deepEqual(await readWebZoom(), {
    pageFactor: 1.1,
    workspaceFactor: 1,
    navigationCount: 0,
  });
  assert.deepEqual(
    commands,
    [90, 100, 110].map((zoomPercent) => ({
      sessionId: 'session',
      operation: 'set-zoom',
      tabId: 'native-tab',
      zoomPercent,
    })),
  );
  await act(async () => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(slider, '170');
    slider.dispatchEvent(new Event('input', { bubbles: true }));
  });
  await Promise.all(pending.splice(0));
  assert.equal((await readWebZoom()).pageFactor, 1.7);
  const reset = [...document.querySelectorAll<HTMLButtonElement>('button')].find(
    (button) => button.textContent === (italian ? 'Ripristina' : 'Reset'),
  )!;
  await act(async () => reset.click());
  await Promise.all(pending.splice(0));
  assert.equal((await readWebZoom()).pageFactor, 1);
  await click(increase);
  await click(close);
  // A long history must scroll inside the browser pane, even with unbroken names.
  const host = document.getElementById('root')!;
  const original = host.style.cssText;
  host.style.cssText = 'width: 280px; height: 260px';
  const entries = Array.from({ length: 20 }, (_, index) => ({
    id: String(index),
    name: 'x'.repeat(150) + index + '.txt',
    status: 'completed',
  }));
  await render({
    session: {
      ...session,
      webBrowser: {
        ...session.webBrowser,
        tabs: [{ ...session.webBrowser.tabs[0], downloads: entries }],
      },
    },
  });
  await click(downloads);
  await act(async () => {
    await new Promise<void>((resolve) =>
      requestAnimationFrame(() => requestAnimationFrame(() => resolve())),
    );
  });
  const popup = document.querySelector<HTMLElement>('[role="dialog"]')!;
  const pane = host.querySelector('.connection-browser')!.getBoundingClientRect();
  const bounds = popup.getBoundingClientRect();
  assert.ok(bounds.width > 0 && bounds.height > 0);
  assert.ok(bounds.left >= pane.left && bounds.right <= pane.right);
  assert.ok(bounds.top >= pane.top && bounds.bottom <= pane.bottom);
  const list = popup.querySelector('ul')!;
  assert.equal(list.children.length, 20);
  assert.ok(list.scrollHeight > list.clientHeight && list.clientHeight > 0);
  assert.equal(list.scrollWidth, list.clientWidth);
  assert.ok(popup.contains(document.activeElement));
  await click(close);
  assert.equal(document.activeElement, button(downloads));
  host.style.cssText = original;
  const commandCount = commands.length;

  for (const props of [
    { isActive: false },
    { isAuthorized: false },
    ...(['connecting', 'placeholder'] as const).map((status) => ({
      session: { ...session, status },
    })),
  ]) {
    await render(props);
    assert.equal(button(zoom).disabled, true);
    assert.equal(button(downloads).disabled, true);
    await click(zoom);
    await click(downloads);
  }
  assert.equal(commands.length, commandCount, 'disabled controls must not send zoom commands');

  // A failed or closed session has no live page, so the toolbar must stay out of the way.
  for (const status of ['failed', 'closed'] as const) {
    await render({ session: { ...session, status, error: 'VPN tunnel failed' } });
    assert.equal(button('Reload'), null, `${status}: no navigation toolbar`);
    assert.equal(button(zoom), null, `${status}: no zoom controls`);
    assert.equal(document.querySelector('.browser-tab-rail'), null, `${status}: no tab rail`);
    assert.equal(document.querySelector('header'), null, `${status}: no address header`);
    const canvas = document.querySelector('[aria-label="Web browser canvas"]');
    assert.ok(canvas, `${status}: the status surface stays mounted`);
    assert.match(canvas.textContent, status === 'failed' ? /Connection failed/ : /Disconnected/);
    assert.equal(
      canvas.getAttribute('aria-labelledby'),
      null,
      `${status}: no dangling tab label without the toolbar`,
    );
  }

  await render({ session: { ...session, protocol: 'http' } });
  await act(async () => {
    document
      .querySelector('[data-connection-transition="exit"]')
      ?.dispatchEvent(new Event('animationend', { bubbles: true }));
  });
  assert.equal(button(zoom), null);
  assert.equal(button(downloads), null);
  assert.ok(button('Reload'), 'existing HTTP navigation remains available');

  await render({
    session: { ...session, bitwardenPopupUrl: 'chrome-extension://test/popup.html' },
  });
  await click('Open Bitwarden');
  assert.equal(popupCommands.at(-1), 'open');
  await render({
    session: { ...session, bitwardenPopupUrl: 'chrome-extension://test/popup.html' },
    bitwardenOpen: true,
  });
  await click('Close Bitwarden');
  assert.equal(popupCommands.at(-1), 'close');
  assert.equal((await readWebZoom()).pageFactor, 1.1, 'rerendering preserves page zoom');
  await render();
  rejectCommand = true;
  await click(zoom);
  await click(increase);
  await click(close);
  assert.match(document.querySelector('[role="alert"]').textContent, /Browser command unavailable/);
  assert.equal((await readWebZoom()).pageFactor, 1.1, 'failed commands preserve native zoom');

  const container = document.getElementById('root');
  const originalStyle = container.style.cssText;
  container.style.cssText = 'width: 720px; height: 420px';
  const loadingSession = {
    ...session,
    status: 'connecting' as const,
    title: 'Produzione Europa occidentale: gestione remota delle infrastrutture',
    host: 'management-gateway.primary.western-europe.production.example.test',
    port: 8443,
  };
  const progress = {
    phase: 'authenticating',
    detail: 'Authenticating with the corporate VPN gateway before opening the remote browser…',
  };
  const lines = (element: Element) => {
    const range = document.createRange();
    range.selectNodeContents(element);
    return new Set(Array.from(range.getClientRects(), ({ top }) => top)).size;
  };
  try {
    await render({ session: { ...loadingSession, tunnelProgress: progress } });
    await document.fonts.ready;
    const overlay = container.querySelector<HTMLElement>('[data-connection-transition="pending"]');
    const heading = overlay.querySelector('h3');
    const destination = heading.nextElementSibling;
    const status = overlay.querySelector('[role="status"]');
    const activity = () => status.firstElementChild;
    const vpnActivity = activity();
    const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)').matches;
    assert.equal(getComputedStyle(vpnActivity).animationName, reducedMotion ? 'none' : 'enter');
    if (!reducedMotion) assert.equal(getComputedStyle(vpnActivity).animationDuration, '0.15s');
    const headingTop = heading.getBoundingClientRect().top;
    for (const [label, element] of [
      ['title', heading],
      ['destination', destination],
      ['VPN status', activity().lastElementChild],
    ] as const) {
      assert.equal(lines(element), 1, `a wide pane should not wrap the ${label}`);
    }

    const updated = { ...progress, detail: 'Checking the VPN credentials…' };
    await render({ session: { ...loadingSession, tunnelProgress: updated } });
    assert.equal(activity(), vpnActivity, 'details within a VPN phase must not restart the motion');
    assert.equal(status.textContent, updated.detail);

    await render({ session: { ...loadingSession, tunnelProgress: { phase: 'ready' } } });
    const readyActivity = activity();
    assert.notEqual(
      readyActivity,
      vpnActivity,
      'a new VPN phase transitions to the updated status',
    );
    assert.equal(status.textContent, 'VPN tunnel ready. Opening browser…');

    await render({ session: loadingSession });
    assert.notEqual(activity(), readyActivity, 'entering the target phase transitions once');
    assert.equal(getComputedStyle(activity()).animationName, reducedMotion ? 'none' : 'enter');
    assert.equal(overlay.querySelector('[role="status"]'), status, 'the live region stays mounted');
    assert.equal(status.childElementCount, 1);
    assert.equal(status.textContent, 'Opening browser…');
    assert.equal(
      heading.getBoundingClientRect().top,
      headingTop,
      'a phase change cannot shift the heading',
    );

    container.style.width = '220px';
    await render({
      session: {
        ...loadingSession,
        host: `${'unbroken'.repeat(20)}.example.test`,
        tunnelProgress: progress,
      },
    });
    assert.ok(lines(heading) > 1);
    assert.ok(lines(destination) > 1);
    assert.ok(lines(activity().lastElementChild) > 1);
    assert.equal(
      overlay.scrollWidth,
      overlay.clientWidth,
      'a narrow pane cannot overflow sideways',
    );
  } finally {
    container.style.cssText = originalStyle;
    await act(async () => root.unmount());
  }
}

function DialogOverlayHarness({ mounted = true, revision = 0 }) {
  const occluded = useContextMenuOverlayOpen();
  const [open, setOpen] = useState(false);
  const [closePending, setClosePending] = useState(false);
  return (
    <>
      <ContextMenuOverlayProvider>
        <button id="direct-delete" onClick={() => setOpen(true)}>
          Delete directly
        </button>
        <button id="close-browser" onClick={() => setClosePending(true)}>
          Close browser
        </button>
        <ContextMenu>
          <ContextMenuTrigger id="connection-menu">Connection</ContextMenuTrigger>
          <ContextMenuContent>
            <ContextMenuItem onSelect={() => setOpen(true)}>Delete connection</ContextMenuItem>
            <ContextMenuItem onSelect={() => setClosePending(true)}>
              Close browser from menu
            </ContextMenuItem>
          </ContextMenuContent>
        </ContextMenu>
        {mounted && (
          <Dialog open={open} onOpenChange={setOpen}>
            <DialogContent>
              <DialogTitle>Delete connection</DialogTitle>
              <DialogDescription>Delete this saved connection?</DialogDescription>
              <DialogClose>Cancel</DialogClose>
              <Dialog>
                <DialogTrigger>Another confirmation</DialogTrigger>
                <DialogContent>
                  <DialogTitle>Nested confirmation</DialogTitle>
                  <DialogDescription>Keep the session hidden.</DialogDescription>
                  <DialogClose>Close nested confirmation</DialogClose>
                </DialogContent>
              </Dialog>
            </DialogContent>
          </Dialog>
        )}
        <Dialog open={closePending} onOpenChange={setClosePending}>
          <DialogContent role="alertdialog" showCloseButton={false}>
            <DialogTitle>Disconnect active connection?</DialogTitle>
            <DialogDescription>Close this browser session?</DialogDescription>
            <DialogClose>Keep browser open</DialogClose>
          </DialogContent>
        </Dialog>
      </ContextMenuOverlayProvider>
      <div style={{ height: 400, width: 700 + revision }}>
        <WebSurface
          session={{
            id: 'session',
            protocol: 'https',
            host: 'appliance.local',
            status: 'connected',
          }}
          isActive
          isAuthorized
          isOccluded={occluded || closePending}
          captureWhenOccluded={!closePending}
          bitwardenOpen={false}
          onReconnect={() => {}}
        />
      </div>
    </>
  );
}

export async function runDialogOverlayTests() {
  const root = createRoot(document.getElementById('root'));
  const boundsRequests: Parameters<typeof setNativeBounds>[0][] = [];
  window.wormhole.setWebSessionBounds = (request) => {
    boundsRequests.push(request);
    return setNativeBounds(request);
  };
  const render = async (props = {}) => {
    await act(async () => {
      root.render(
        <StrictMode>
          <ContextMenuOverlayProvider>
            <DialogOverlayHarness {...props} />
          </ContextMenuOverlayProvider>
        </StrictMode>,
      );
    });
  };
  const settle = async () => {
    await act(async () => new Promise((resolve) => setTimeout(resolve, 150)));
  };
  const expectVisibility = async (expected: boolean, message: string) => {
    const deadline = Date.now() + 3000;
    while ((await readNativeVisibility()) !== expected && Date.now() < deadline) {
      await act(async () => new Promise((resolve) => setTimeout(resolve, 20)));
    }
    assert.equal(await readNativeVisibility(), expected, message);
  };
  const click = async (text: string) => {
    const target = [...document.querySelectorAll<HTMLElement>('button, [role="menuitem"]')].find(
      (item) => item.textContent === text,
    );
    assert.ok(target, `Missing control: ${text}`);
    await act(async () => target.click());
    await settle();
  };
  const openConnectionMenu = async () => {
    await act(async () => {
      document
        .getElementById('connection-menu')
        .dispatchEvent(
          new MouseEvent('contextmenu', { bubbles: true, button: 2, clientX: 20, clientY: 20 }),
        );
    });
    await settle();
    await expectVisibility(false, 'the context menu hides the native session');
  };
  const preview = () => document.querySelector('[aria-label="Web browser canvas"] img');
  const requestDelete = async (expectPreview = true) => {
    await openConnectionMenu();
    if (expectPreview) {
      assert.ok(preview(), 'the production preview must replace the native page');
    }
    boundsRequests.length = 0;
    await click('Delete connection');
    assert.ok(document.querySelector('[role="dialog"]'));
    assert.equal(
      await readNativeVisibility(),
      false,
      'closing the context menu must not put the native page over the delete confirmation',
    );
    assert.ok(
      !boundsRequests.some((request) => request.visible),
      'the native page must stay hidden throughout the menu-to-dialog handoff',
    );
  };

  await render();
  await settle();
  assert.equal(await readNativeVisibility(), true);
  await requestDelete();
  for (let revision = 1; revision <= 3; revision++) {
    await render({ revision });
    const canvas = document.querySelector('[aria-label="Web browser canvas"]');
    assert.equal(canvas.getBoundingClientRect().width, 700 + revision);
    // Hidden test windows can defer ResizeObserver notifications. Also exercise the resize event
    // so the coalesced bounds callback runs before the next change.
    await act(async () => {
      window.dispatchEvent(new Event('resize'));
      await new Promise<void>((resolve) => requestAnimationFrame(() => resolve()));
    });
    assert.equal(await readNativeVisibility(), false, 'resizing must preserve modal occlusion');
  }
  assert.ok(
    !boundsRequests.some((request) => request.capturePreview),
    'Resizing an occluded canvas must not request the captured image again',
  );
  await click('Another confirmation');
  assert.equal(await readNativeVisibility(), false);
  await click('Close nested confirmation');
  assert.equal(await readNativeVisibility(), false, 'the outer confirmation is still open');
  await click('Cancel');
  assert.equal(await readNativeVisibility(), true, 'Cancel restores the session');
  assert.equal(boundsRequests.at(-1)?.width, 703, 'Restored bounds match the resized canvas');

  await requestDelete();
  await render({ mounted: false });
  await settle();
  assert.equal(await readNativeVisibility(), true, 'unmounting a dialog releases occlusion');
  await render();
  await click('Cancel');
  await setNativeCaptureMode('failed');
  await requestDelete(false);
  await click('Cancel');
  assert.equal(await readNativeVisibility(), true, 'a failed preview does not strand the session');

  await setNativeCaptureMode('delayed');
  await click('Delete directly');
  assert.ok(document.querySelector('[role="dialog"]'));
  await expectVisibility(false, 'a stalled capture must not keep the native page over the dialog');
  await click('Cancel');
  assert.equal(await readNativeVisibility(), true);
  await act(async () => finishNativeCaptures());
  await settle();
  assert.equal(await readNativeVisibility(), true, 'a late capture cannot hide the restored page');

  // Closing the browser must reveal the dialog without waiting for a capture.
  boundsRequests.length = 0;
  await act(async () => document.getElementById('close-browser').click());
  assert.ok(document.querySelector('[role="alertdialog"]'));
  assert.equal(await readNativeVisibility(), false);
  assert.ok(!boundsRequests.some((request) => request.capturePreview));
  assert.equal(preview(), null);
  await click('Keep browser open');
  assert.equal(await readNativeVisibility(), true);

  await setNativeCaptureMode('success');
  await openConnectionMenu();
  assert.ok(preview(), 'the menu fixture supplies an opaque white preview');
  boundsRequests.length = 0;
  await click('Close browser from menu');
  assert.ok(document.querySelector('[role="alertdialog"]'));
  assert.equal(await readNativeVisibility(), false);
  assert.ok(!boundsRequests.some((request) => request.visible || request.capturePreview));
  assert.equal(preview(), null, 'the close dialog must discard the menu snapshot');
  await click('Keep browser open');
  assert.equal(await readNativeVisibility(), true);
  await act(async () => root.unmount());
}
