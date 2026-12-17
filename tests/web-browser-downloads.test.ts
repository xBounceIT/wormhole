import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import path from 'node:path';
import {
  mkdtempSync,
  writeFileSync,
  readFileSync,
  rmSync,
  unlinkSync,
  renameSync,
  symlinkSync,
  linkSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import test from 'node:test';
import { setImmediate } from 'node:timers/promises';
import type { SaveDialogOptions, WebContents } from 'electron';
import {
  WebBrowserDownloads,
  browserDownloadName,
  type BrowserDownload,
} from '../electron/web-browser-downloads.ts';
import { isWebBrowserCommand } from '../electron/web-browser-tabs.ts';

test('untrusted file names stay a single, visible, bounded component on Windows and POSIX', () => {
  for (const [raw, name] of [
    ['..', 'download'],
    ['... ', 'download'],
    ['../folder/.hidden.', 'hidden'],
    ['C:\\folder\\file.txt', 'file.txt'],
    ['x:y:foo?.csv', 'y_foo_.csv'],
    ['report\u202egpj.exe', 'report_gpj.exe'],
    ['a\n\0b', 'a__b'],
    ['Nul.txt', 'download'],
    ['COM¹ .txt', 'download'],
    ['..lpt1.dat ', 'download'],
    ['a'.repeat(201) + '.zip', 'download.zip'],
    ['a.' + 'z'.repeat(202), 'download'],
    ['configurazione di rete.json', 'configurazione di rete.json'],
  ])
    assert.equal(browserDownloadName(raw), name);
});

const origin = 'https://device.test';
const file = origin + '/export';
function setup() {
  const downloads = new WebBrowserDownloads();
  const updates: BrowserDownload[] = [];
  const session = new EventEmitter();
  let active = true;
  const dialogs: Promise<void>[] = [];
  const guest: Parameters<WebBrowserDownloads['register']>[1] = {
    canStart: () => active,
    restrictedOrigin: origin,
    dialog: () => ({ directory: path.resolve('test'), locale: 'it-IT' }),
    trackDialog: (dialog) => dialogs.push(dialog),
    update: ([download]) => {
      if (download) updates.push(download);
    },
  };
  function register() {
    const source = Object.assign(new EventEmitter(), {
      session,
      getURL: () => origin + '/',
    }) as unknown as WebContents;
    downloads.register(source, guest);
    return source;
  }
  const source = register();
  function start(props = {}, contents = source) {
    let blocked = false,
      paused = false,
      target = '';
    let options: SaveDialogOptions | undefined;
    const item = Object.assign(new EventEmitter(), {
      hasUserGesture: () => true,
      getInitiatorOrigin: () => origin,
      getFilename: () => '../folder/test.jpg',
      getURL: () => file,
      getURLChain: () => [file],
      getState: () => 'progressing',
      getSavePath: () => target,
      setSaveDialogOptions: (value: SaveDialogOptions) => {
        options = value;
      },
      pause: () => {
        paused = true;
      },
      isPaused: () => paused,
      resume: () => {
        paused = false;
      },
      cancel: () => item.emit('done', {}, 'cancelled'),
      ...props,
    });
    session.emit(
      'will-download',
      {
        preventDefault: () => {
          blocked = true;
        },
      },
      item,
      contents,
    );
    return {
      item,
      blocked,
      options,
      select: (destination = '/chosen/secret') => {
        target = destination;
        item.emit('updated', {}, 'progressing');
      },
    };
  }
  return {
    downloads,
    session,
    source,
    guest,
    updates,
    dialogs,
    start,
    register,
    lock: () => {
      active = false;
    },
  };
}

test('rejects unsolicited or unowned downloads and disallowed hops before presenting a picker', () => {
  const { start, source, updates, lock, dialogs, guest } = setup();
  for (const props of [
    { hasUserGesture: () => false },
    { getSavePath: () => '/silent' },
    { getInitiatorOrigin: () => null },
    { getInitiatorOrigin: () => 'https://other.test' },
    { getURLChain: () => [] },
    { getURL: () => file + '?other' },
    { getURLChain: () => ['https://user@device.test/', file] },
    ...[
      'http://device.test/',
      'file:///local',
      'https://other.test/',
      'blob:https://other.test/id',
      'bad',
      'data:text/plain,x',
    ].map((hop) => ({ getURLChain: () => [hop, file] })),
  ])
    assert.ok(start(props).blocked);
  assert.ok(start({}, {} as WebContents).blocked);
  source.getURL = () => 'http://device.test';
  assert.ok(start().blocked);
  source.getURL = () => origin;
  guest.restrictedOrigin = 'https://other.test';
  assert.ok(start().blocked);
  guest.restrictedOrigin = undefined;
  lock();
  assert.ok(start().blocked);
  assert.deepEqual(updates, []);
  assert.deepEqual(dialogs, []);
});

test('one picker per manager, independent tabs, no stale cancellation or notification after disposal', async () => {
  const { start, register, downloads, source, updates, dialogs, session } = setup();
  const other = register();
  assert.equal(session.listenerCount('will-download'), 1);
  const first = start();
  assert.equal(first.options?.defaultPath, path.resolve('test', 'test.jpg'));
  assert.ok(first.options?.properties?.includes('showOverwriteConfirmation'));
  assert.ok(start({}, other).blocked);
  first.select();
  await dialogs[0];
  assert.ok(start().blocked);
  const second = start({}, other);
  assert.equal(second.blocked, false);
  const [a, b] = updates;
  downloads.cancel(source, b.id);
  assert.equal(updates.length, 2);
  const shell = { showItemInFolder: () => assert.fail(), trashItem: async () => assert.fail() };
  assert.equal(await downloads.act(source, b.id, 'cancel-download', shell), false);
  assert.ok(await downloads.act(source, a.id, 'cancel-download', shell));
  assert.equal(await downloads.act(source, a.id, 'cancel-download', shell), false);
  assert.deepEqual(updates.at(-1), { id: a.id, name: 'test.jpg', status: 'cancelled' });
  other.emit('destroyed');
  await dialogs[1];
  assert.ok(start({}, other).blocked);
  assert.equal(updates.length, 3);
  const retry = start();
  retry.item.emit('updated', {}, 'interrupted');
  await setImmediate();
  assert.equal(updates.at(-1)?.status, 'failed');
  assert.equal(JSON.stringify(updates).includes('secret'), false);
});

test('confirmation defaults to cancel, keeps paths native, and resumes only a live, accepted download', async () => {
  const { start, guest, updates, lock } = setup();
  guest.confirmSave = (options) => {
    assert.equal(options.detail, '/chosen/secret');
    assert.equal(options.cancelId, 0);
    assert.equal(options.defaultId, 0);
    assert.match(options.message, /sostituirlo/);
    return 0;
  };
  start().select();
  assert.equal(updates.at(-1)?.status, 'cancelled');
  guest.confirmSave = () => 1;
  const allowed = start();
  assert.ok(allowed.item.isPaused());
  allowed.select();
  await setImmediate();
  assert.equal(allowed.item.isPaused(), false);
  allowed.item.emit('done', {}, 'completed');
  assert.equal(updates.at(-1)?.status, 'unavailable');
  guest.confirmSave = () => {
    throw new Error('dialog failed');
  };
  start().select();
  assert.equal(updates.at(-1)?.status, 'failed');
  guest.confirmSave = () => {
    lock();
    return 1;
  };
  start().select();
  assert.equal(updates.at(-1)?.status, 'cancelled');
  assert.ok(!JSON.stringify(updates).includes('/chosen/'));
});

test('a revoked transfer cannot resume between native confirmation and the next event loop turn', async () => {
  const { start, guest, lock, updates } = setup();
  guest.confirmSave = () => 1;
  const transfer = start();
  transfer.select();
  lock();
  await setImmediate();
  assert.equal(transfer.item.isPaused(), true);
  assert.equal(updates.at(-1)?.status, 'cancelled');
});

test('detaching a guest prevents resume even if Chromium has not sent the final cancellation event', async () => {
  const { start, guest, source, downloads } = setup();
  guest.confirmSave = () => 1;
  let cancelled = false;
  const transfer = start({
    cancel: () => {
      cancelled = true;
    },
  });
  transfer.select();
  downloads.remove(source);
  await setImmediate();
  assert.ok(cancelled);
  assert.equal(transfer.item.isPaused(), true);
  transfer.item.emit('done', {}, 'cancelled');
});

test('locking while the picker is open cancels before any confirmation', async () => {
  const { start, guest, dialogs, updates, lock } = setup();
  let asked = false;
  guest.confirmSave = () => {
    asked = true;
    return 1;
  };
  const transfer = start();
  lock();
  transfer.select();
  await dialogs[0];
  assert.equal(asked, false);
  assert.equal(updates.at(-1)?.status, 'cancelled');
});

test('a failed picker leaves no stale lease and the user may retry', async () => {
  const { start, guest, dialogs, updates } = setup();
  const track = guest.trackDialog;
  guest.trackDialog = (pending) => {
    track(pending);
    throw new Error('dialog unavailable');
  };
  assert.ok(start().blocked);
  await dialogs[0];
  assert.equal(updates.at(-1)?.status, 'failed');
  guest.trackDialog = track;
  assert.equal(start().blocked, false);
});

test('a download action must identify the tab and the current operation', () => {
  const cmd = {
    sessionId: 'session',
    operation: 'cancel-download',
    tabId: 'tab',
    downloadId: crypto.randomUUID(),
  };
  assert.ok(isWebBrowserCommand(cmd));
  for (const operation of ['cancel-download', 'reveal-download', 'trash-download']) {
    assert.ok(isWebBrowserCommand({ ...cmd, operation }));
    assert.equal(isWebBrowserCommand({ ...cmd, operation, path: 'arbitrary' }), false);
  }
  for (const patch of [
    { tabId: '' },
    { downloadId: undefined },
    { downloadId: '/destination' },
    { downloadId: '-'.repeat(36) },
  ])
    assert.equal(isWebBrowserCommand({ ...cmd, ...patch }), false);
});

test('file actions use the exact finished file, reject cross-tab or expired IDs and never unlink on trash failure', async (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), 'wormhole-download-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const dest = path.join(dir, '.user choice.txt');
  const { downloads, source, start, register, guest } = setup();
  let list: BrowserDownload[] = [];
  guest.update = (items) => {
    list = items;
  };
  const calls: string[] = [];
  const shell = {
    showItemInFolder: (file: string) => {
      calls.push(file);
    },
    trashItem: async (file: string) => {
      calls.push(file);
      throw new Error('no trash');
    },
  };
  const transfer = start();
  const id = list[0].id;
  assert.equal(await downloads.act(source, id, 'trash-download', shell), false);
  transfer.select(dest);
  writeFileSync(dest, 'demo');
  transfer.item.emit('done', {}, 'completed');
  assert.deepEqual(list, [{ id, name: '.user choice.txt', status: 'completed' }]);
  assert.ok(!JSON.stringify(list).includes(dir));
  assert.equal(await downloads.act(register(), id, 'reveal-download', shell), false);
  assert.equal(await downloads.act(source, crypto.randomUUID(), 'trash-download', shell), false);
  assert.deepEqual(calls, []);
  assert.equal(
    await downloads.act(source, id, 'reveal-download', {
      ...shell,
      showItemInFolder: () => {
        throw new Error('no file manager');
      },
    }),
    false,
  );
  assert.equal(list[0].actionError, 'reveal');
  assert.ok(await downloads.act(source, id, 'reveal-download', shell));
  assert.equal(list[0].actionError, undefined);
  assert.equal(await downloads.act(source, id, 'trash-download', shell), false);
  assert.equal(list[0].actionError, 'trash');
  assert.equal(readFileSync(dest, 'utf8'), 'demo');
  assert.deepEqual(calls, [dest, dest]);
  const success = {
    ...shell,
    trashItem: async (file: string) => {
      calls.push(file);
    },
  };
  const trash = downloads.act(source, id, 'trash-download', success);
  assert.equal(list[0].status, 'trashing');
  assert.equal(await downloads.act(source, id, 'trash-download', success), false);
  assert.ok(await trash);
  assert.equal(await downloads.act(source, id, 'reveal-download', success), false);
  assert.deepEqual(list, []);
  assert.equal(calls.length, 3);
});

test('missing, replaced, modified and linked files never reach shell actions', async (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), 'wormhole-protected-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const untouched = path.join(dir, 'other.txt');
  writeFileSync(untouched, 'user');
  const { downloads, source, start, updates } = setup();
  let calls = 0;
  const shell = {
    showItemInFolder: () => {
      calls++;
    },
    trashItem: async () => {
      calls++;
    },
  };
  for (const change of [
    'missing',
    'replaced',
    'edited',
    'hardlink',
    ...(process.platform === 'win32' ? [] : ['symlink']),
  ]) {
    for (const operation of ['reveal-download', 'trash-download'] as const) {
      const dest = path.join(dir, change + operation + '.txt');
      const transfer = start();
      transfer.select(dest);
      writeFileSync(dest, 'demo');
      transfer.item.emit('done', {}, 'completed');
      const { id, status } = updates.at(-1)!;
      assert.equal(status, 'completed');
      if (change === 'edited') writeFileSync(dest, 'changed');
      else if (change === 'hardlink') linkSync(dest, dest + '.link');
      else if (change === 'replaced') {
        renameSync(dest, dest + '.saved');
        writeFileSync(dest, 'user');
      } else {
        unlinkSync(dest);
        if (change === 'symlink') symlinkSync(untouched, dest);
      }
      assert.equal(await downloads.act(source, id, operation, shell), false);
      assert.equal(updates.at(-1)?.status, 'unavailable');
      if (change === 'replaced') assert.equal(readFileSync(dest, 'utf8'), 'user');
    }
  }
  assert.equal(calls, 0);
  assert.equal(readFileSync(untouched, 'utf8'), 'user');
});

test('the history is bounded and is retired together with its native guest', async (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), 'wormhole-bounded-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const dest = path.join(dir, 'sample');
  writeFileSync(dest, 'demo');
  const { downloads, start, source, guest } = setup();
  let list: BrowserDownload[] = [];
  guest.update = (items) => {
    list = items;
  };
  const first = start();
  first.select(dest);
  first.item.emit('done', {}, 'completed');
  const initial = list[0].id;
  for (let i = 0; i < 20; i++) start().item.cancel();
  assert.equal(list.length, 20);
  const shell = { showItemInFolder: () => assert.fail(), trashItem: async () => assert.fail() };
  assert.equal(await downloads.act(source, initial, 'trash-download', shell), false);
  const last = start();
  last.select(dest);
  last.item.emit('done', {}, 'completed');
  const beforeLock = list[0].id;
  const pending = start();
  let cancelled = false;
  pending.item.once('done', () => {
    cancelled = true;
  });
  downloads.clear(source);
  assert.equal(cancelled, true);
  assert.deepEqual(list, []);
  assert.equal(await downloads.act(source, beforeLock, 'trash-download', shell), false);
  const next = start();
  next.select(dest);
  next.item.emit('done', {}, 'completed');
  assert.equal(list[0].status, 'completed');
  downloads.remove(source);
  assert.equal(await downloads.act(source, list[0].id, 'trash-download', shell), false);
});
