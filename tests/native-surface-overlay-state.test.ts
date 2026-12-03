import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import test from 'node:test';
import vm from 'node:vm';
import { isTreeContextMenuRequest, treeContextMenuItems } from '../electron/tree-context-menu.ts';
import { hasOpenOverlay, updateOpenOverlayIds } from '../src/native-surface-overlay-state.ts';

test('native surfaces stay hidden until every renderer overlay closes', () => {
  const none = new Set<string>();
  const firstOpen = updateOpenOverlayIds(none, 'connection-menu', true);
  const bothOpen = updateOpenOverlayIds(firstOpen, 'session-menu', true);
  const secondOnly = updateOpenOverlayIds(bothOpen, 'connection-menu', false);
  const closed = updateOpenOverlayIds(secondOnly, 'session-menu', false);

  assert.equal(hasOpenOverlay(none), false);
  assert.equal(hasOpenOverlay(firstOpen), true);
  assert.equal(hasOpenOverlay(bothOpen), true);
  assert.equal(hasOpenOverlay(secondOnly), true);
  assert.equal(hasOpenOverlay(closed), false);
  assert.deepEqual([...bothOpen], ['connection-menu', 'session-menu']);
});

test('duplicate overlay notifications are idempotent and do not mutate prior state', () => {
  const initial = new Set(['connection-menu']);
  const reopened = updateOpenOverlayIds(initial, 'connection-menu', true);
  const missingClosed = updateOpenOverlayIds(reopened, 'missing-menu', false);

  assert.deepEqual([...initial], ['connection-menu']);
  assert.deepEqual([...reopened], ['connection-menu']);
  assert.deepEqual([...missingClosed], ['connection-menu']);
  assert.notEqual(reopened, initial);
});

test('native tree menus accept bounded anchor coordinates and only their own actions', () => {
  assert.equal(isTreeContextMenuRequest({ kind: 'connection', x: 10.5, y: 0 }), true);
  for (const input of [
    null,
    { kind: 'other', x: 0, y: 0 },
    { kind: 'folder', x: -1, y: 0 },
    { kind: 'background', x: 0, y: Infinity },
    { kind: 'connection', x: NaN, y: 0 },
    { kind: 'connection', x: 0, y: 65536 },
  ]) {
    assert.equal(isTreeContextMenuRequest(input), false);
  }
  assert.deepEqual(
    treeContextMenuItems('connection').flatMap((item) => item?.action ?? []),
    ['new-folder', 'new-connection', 'show-credentials', 'duplicate', 'edit', 'delete'],
  );
  assert.deepEqual(
    treeContextMenuItems('folder').flatMap((item) => item?.action ?? []),
    ['new-folder', 'new-connection', 'edit', 'delete'],
  );
  assert.deepEqual(
    treeContextMenuItems('background').flatMap((item) => item?.action ?? []),
    ['new-folder', 'new-connection'],
  );
});

const mainSource = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8');
const menuHandler = mainSource.slice(
  mainSource.indexOf("  ipcMain.handle('tree-menu:show'"),
  mainSource.indexOf("  ipcMain.handle('tree-tooltip:show'"),
);

function treePopupFixture() {
  const request = { kind: 'connection', x: 100, y: 30 };
  const sender = { mainFrame: {}, getZoomFactor: () => 2 };
  const owner = {
    isDestroyed: () => false,
    webContents: sender,
    getContentBounds: () => ({ width: 150, height: 100 }),
  };
  const event = { sender, senderFrame: sender.mainFrame };
  const authSession = { authorizationEpoch: 1 };
  const workspaceTreeMenus = new WeakMap<object, () => void>();
  let present!: (event: unknown, request: unknown) => Promise<string | undefined>;
  let chooseEdit!: () => void;
  let dismiss!: () => void;
  let anchor: number[] | undefined;
  let fail = false;
  let closed = 0;
  let opened = 0;
  vm.runInNewContext(stripTypeScriptTypes(menuHandler), {
    ipcMain: {
      handle: (_channel: string, handler: typeof present) => {
        present = handler;
      },
    },
    BrowserWindow: { fromWebContents: () => owner },
    Menu: {
      buildFromTemplate: (items: { label?: string; click?: () => void }[]) => {
        chooseEdit = items.find((item) => item.label === 'Edit')!.click!;
        return {
          popup: ({
            window,
            x,
            y,
            callback,
          }: {
            window: typeof owner;
            x: number;
            y: number;
            callback: () => void;
          }) => {
            assert.equal(window, owner);
            if (fail) throw new Error('test popup failure');
            opened += 1;
            anchor = [x, y];
            dismiss = callback;
          },
          closePopup: (window: typeof owner) => {
            assert.equal(window, owner);
            closed += 1;
            dismiss();
          },
        };
      },
    },
    windowCloseCoordinators: new WeakSet([owner]),
    workspaceTreeMenus,
    treeTooltips: { hide: () => undefined },
    authSession,
    authLockRequested: false,
    quitCleanupStarted: false,
    isQuitting: false,
    isAuthorizationEpochCurrent: (epoch: number) => epoch === authSession.authorizationEpoch,
    isTreeContextMenuRequest,
    treeContextMenuItems,
    setImmediate,
  });
  return {
    show: () => present(event, request),
    showFromSubframe: () => present({ ...event, senderFrame: {} }, request),
    chooseEdit: () => chooseEdit(),
    dismiss: () => dismiss(),
    cancel: () => workspaceTreeMenus.get(owner)?.(),
    relock: () => {
      authSession.authorizationEpoch += 1;
    },
    failNext: () => {
      fail = true;
    },
    recover: () => {
      fail = false;
    },
    count: () => ({ opened, closed }),
    anchor: () => anchor,
  };
}

test('the workspace owns one native tree menu and dispatches its action after dismissal', async () => {
  const fixture = treePopupFixture();
  let selected = false;
  const selection = fixture.show().then((action) => {
    selected = true;
    return action;
  });
  assert.equal(await fixture.show(), undefined);
  assert.deepEqual(fixture.anchor(), [149, 60]);
  fixture.chooseEdit();
  await Promise.resolve();
  assert.equal(selected, false);
  fixture.dismiss();
  assert.equal(await selection, 'edit');

  const reopened = fixture.show();
  fixture.dismiss();
  assert.equal(await reopened, undefined);
  assert.deepEqual(fixture.count(), { opened: 2, closed: 0 });
});

test('native menu cancellation, revoked authorization, and popup failure release ownership', async () => {
  const fixture = treePopupFixture();
  assert.equal(await fixture.showFromSubframe(), undefined);
  assert.equal(fixture.count().opened, 0);

  const canceled = fixture.show();
  fixture.chooseEdit();
  fixture.cancel();
  assert.equal(await canceled, undefined);
  assert.equal(fixture.count().closed, 1);

  const revoked = fixture.show();
  fixture.chooseEdit();
  fixture.dismiss();
  fixture.relock();
  assert.equal(await revoked, undefined);

  fixture.failNext();
  await assert.rejects(fixture.show(), /test popup failure/);
  fixture.recover();
  const recovered = fixture.show();
  fixture.chooseEdit();
  fixture.dismiss();
  assert.equal(await recovered, 'edit');
});
