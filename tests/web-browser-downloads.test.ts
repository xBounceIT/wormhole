import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import path from 'node:path';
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
    update: (download) => updates.push(download),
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
      select: () => {
        target = '/chosen/secret';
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
  downloads.cancel(source, a.id);
  assert.deepEqual(updates.at(-1), { id: a.id, status: 'cancelled' });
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
  assert.equal(updates.at(-1)?.status, 'completed');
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
  assert.ok(!JSON.stringify(updates).includes('secret'));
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
    operation: 'close-download',
    tabId: 'tab',
    downloadId: crypto.randomUUID(),
  };
  assert.ok(isWebBrowserCommand(cmd));
  for (const patch of [{ tabId: '' }, { downloadId: undefined }, { downloadId: '/destination' }])
    assert.equal(isWebBrowserCommand({ ...cmd, ...patch }), false);
});
