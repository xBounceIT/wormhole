import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, readdirSync, writeFileSync, unlinkSync } from 'node:fs';
import { basename, join } from 'node:path';
import type { WebContents } from 'electron';

// Runs in the Electron routing fixture with the production WebSurfaceManager and
// real Chromium guests. Only the native file chooser's answer is scripted.
export async function exerciseDownloads({
  manager,
  owner,
  waitFor,
  fixtureRoot,
  downloadPort,
  disconnect,
}: {
  manager: any;
  owner: Electron.BrowserWindow;
  waitFor: (predicate: () => unknown, label: string) => Promise<void>;
  fixtureRoot: string;
  downloadPort: number;
  disconnect: () => void;
}) {
  const directory = join(fixtureRoot, 'saves');
  mkdirSync(directory);
  const prompts: string[] = [];
  let destination: string | undefined;
  async function open(sessionId: string) {
    const address = 'https://127.0.0.1:' + downloadPort + '/downloads/' + sessionId;
    await manager.open(owner, {
      sessionId,
      attempt: 1,
      address,
      protocol: 'https',
      tunnelConfigId: 'vpn-route',
    });
    const record = manager.surfaces.get(sessionId);
    const command = (operation: string, extra = {}) =>
      manager.command(owner, { sessionId, operation, ...extra });
    const state = () =>
      record.tabs
        .snapshot('vpn')
        .tabs.find((tab: { id: string }) => tab.id === record.tabs.activeId);
    await manager.setBounds(owner, {
      sessionId,
      x: 0,
      y: 0,
      width: 900,
      height: 650,
      visible: true,
    });
    const page = async () => {
      await waitFor(() => state().certificateWarning, 'Downloads certificate warning');
      await command('certificate-continue', {
        tabId: state().id,
        warningId: state().certificateWarning.id,
      });
      const contents: WebContents = record.view.webContents;
      await waitFor(
        () => contents.getTitle() === 'Downloads' && !contents.isLoading(),
        'Authenticated HTTPS page',
      );
      await manager.setBounds(owner, {
        sessionId,
        x: 0,
        y: 0,
        width: 900,
        height: 650,
        visible: true,
      });
      // Emulate the OS answer *after* Wormhole has configured the picker.
      // Production code must never set a destination on the user's behalf.
      let inProgress: Electron.DownloadItem | undefined;
      contents.session.on('will-download', (event, item) => {
        if (event.defaultPrevented) return;
        const options = item.getSaveDialogOptions();
        assert.equal(item.getSavePath(), '');
        assert.ok(options.title);
        assert.ok(!options.title?.includes('https:'));
        prompts.push(basename(options.defaultPath!));
        if (!destination) return item.cancel();
        item.setSavePath(destination);
        inProgress = item;
        item.once('done', () => {
          inProgress = undefined;
        });
      });
      const click = async (id: string, gesture = true) => {
        await contents.executeJavaScript(
          'document.getElementById(' + JSON.stringify(id) + ').click()',
          gesture,
        );
      };
      const save = async (id: string, file?: string, status = 'completed') => {
        destination = file ? join(directory, file) : undefined;
        const previous = state().downloads?.[0]?.id;
        await click(id);
        await waitFor(
          () =>
            state().downloads?.[0]?.id !== previous && state().downloads?.[0]?.status === status,
          id + ' ' + status,
        ).catch((error) => {
          throw new Error(
            id +
              ' final state ' +
              state().downloads?.[0]?.status +
              ' after ' +
              prompts.length +
              ' prompts',
            { cause: error },
          );
        });
        if (status === 'saving') {
          // Disconnect, cancel or close only after Chromium has actually received
          // bytes over the tunnel, not just after the picker became visible.
          await waitFor(
            () =>
              inProgress?.getSavePath() === destination &&
              !inProgress.isPaused() &&
              inProgress.getReceivedBytes() > 0,
            'Active transfer for ' + file,
          );
        }
        assert.equal(contents.getURL(), address, 'Downloads leave the page in place');
      };
      return { contents, click, save };
    };
    return { ...(await page()), state, page, command, address, record };
  }
  const one = await open('one');
  const automatic = new Promise<void>((resolve) =>
    one.contents.session.once('will-download', (event) => {
      assert.equal(event.defaultPrevented, true);
      resolve();
    }),
  );
  await one.click('attachment', false);
  await automatic;
  assert.equal(prompts.length, 0, 'No prompt without a user gesture');
  await one.save('attachment', undefined, 'cancelled');
  assert.deepEqual(readdirSync(directory), []);
  if (process.platform === 'linux') {
    const existing = join(directory, 'preserve.bin');
    writeFileSync(existing, 'original');
    await one.save('attachment', 'preserve.bin', 'cancelled');
    assert.equal(readFileSync(existing, 'utf8'), 'original');
    unlinkSync(existing);
  }
  await one.save('attachment', 'renamed.bin');
  assert.equal(prompts.at(-1), 'backup.bin');
  const bytes = (profile: string) => Buffer.concat([Buffer.from(profile), Buffer.from([0, 255])]);
  assert.deepEqual(readFileSync(join(directory, 'renamed.bin')), bytes('one'));
  await one.save('link', 'bytes.bin');
  assert.equal(prompts.at(-1), 'bytes.bin');
  assert.deepEqual(readFileSync(join(directory, 'bytes.bin')), bytes('one'));
  await one.save('blob', 'generated.txt');
  assert.equal(prompts.at(-1), 'generated.txt');
  assert.equal(readFileSync(join(directory, 'generated.txt'), 'utf8'), 'generated');
  await one.save('data', 'inline.txt');
  assert.equal(readFileSync(join(directory, 'inline.txt'), 'utf8'), 'inline');
  await one.save('stream', 'stream.bin');
  const expected = Buffer.alloc(1048576);
  for (let index = 0; index < 16; index++) expected[index * 65536] = index;
  assert.deepEqual(readFileSync(join(directory, 'stream.bin')), expected);
  await one.save('error', 'broken.bin', 'failed');
  await one.save('attachment', 'retry.bin');
  assert.deepEqual(readFileSync(join(directory, 'retry.bin')), bytes('one'));
  const notice = { tabId: one.state().id, downloadId: one.state().downloads[0].id };
  assert.equal(
    await one.command('cancel-download', { ...notice, downloadId: crypto.randomUUID() }),
    false,
  );
  assert.equal(await one.command('cancel-download', notice), false);
  assert.equal(one.state().downloads[0].name, 'retry.bin');
  assert.ok(
    one.state().downloads.some((entry: { name: string }) => entry.name === 'generated.txt'),
  );
  assert.ok(!JSON.stringify(one.state().downloads).includes(directory));
  const complete = readdirSync(directory).sort();
  assert.deepEqual(complete, [
    'bytes.bin',
    'generated.txt',
    'inline.txt',
    'renamed.bin',
    'retry.bin',
    'stream.bin',
  ]);
  await one.save('slow', 'cancel.bin', 'saving');
  assert.equal(
    await one.command('cancel-download', {
      tabId: one.state().id,
      downloadId: one.state().downloads[0].id,
    }),
    true,
  );
  await waitFor(() => one.state().downloads[0].status === 'cancelled', 'Cancel active download');
  const firstTabId = one.state().id;
  await one.command('new-tab');
  await one.command('navigate', { url: one.address });
  const sibling = await one.page();
  assert.equal(await one.command('trash-download', notice), false, 'Inactive tab');
  assert.equal(
    await one.command('reveal-download', { ...notice, tabId: one.state().id }),
    false,
    'Other tab',
  );
  await sibling.save('slow', 'close.bin', 'saving');
  await one.command('close-tab', { tabId: one.state().id });
  await waitFor(() => sibling.contents.isDestroyed(), 'Sibling closed');
  assert.equal(one.state().id, firstTabId);
  assert.equal(one.state().downloads[0].status, 'cancelled');

  const two = await open('two');
  assert.notEqual(one.contents.session, two.contents.session);
  await two.save('attachment', 'second.bin');
  assert.equal(await two.command('trash-download', { ...notice, tabId: two.state().id }), false);
  assert.equal(await two.command('reveal-download', { ...notice, tabId: two.state().id }), false);
  // A real completed record becomes unusable after its file is changed on disk.
  const previous = join(directory, 'retry.bin');
  writeFileSync(previous, 'replacement');
  assert.equal(await one.command('trash-download', notice), false);
  assert.equal(
    one.state().downloads.find((entry: { id: string }) => entry.id === notice.downloadId)?.status,
    'unavailable',
  );
  assert.equal(readFileSync(previous, 'utf8'), 'replacement');
  await one.save('attachment', 'first.bin');
  assert.deepEqual(readFileSync(join(directory, 'second.bin')), bytes('two'));
  assert.deepEqual(readFileSync(join(directory, 'first.bin')), bytes('one'));
  await two.save('slow', 'disconnect.bin', 'saving');
  disconnect();
  await waitFor(
    () => two.record.vpn.status === 'disconnected' && two.contents.isDestroyed(),
    'Tunnel loss',
  );
  await assert.rejects(
    two.command('navigate', { url: two.address + '/attachment' }),
    /Reconnect the VPN/,
  );
  manager.close('one');
  manager.close('two');
  await waitFor(
    () => readdirSync(directory).length === complete.length + 2,
    'Partial file cleanup',
  );
  assert.deepEqual(readdirSync(directory).sort(), [...complete, 'first.bin', 'second.bin'].sort());
  assert.equal(owner.isDestroyed(), false);
}
