import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { lstatSync, realpathSync } from 'node:fs';
import type { DownloadItem, MessageBoxSyncOptions, Session, WebContents } from 'electron';

export type BrowserDownload = {
  id: string;
  name: string;
  status: 'saving' | 'completed' | 'cancelled' | 'failed' | 'unavailable' | 'trashing';
  actionError?: 'reveal' | 'trash';
};

type Guest = {
  canStart: () => boolean;
  restrictedOrigin?: string;
  dialog: () => { directory: string; locale: string };
  confirmSave?: (options: MessageBoxSyncOptions) => number;
  trackDialog: (pending: Promise<void>) => void;
  update: (downloads: BrowserDownload[]) => void;
};

type FileIdentity = { path: string; canonical: string; signature: string };
type Entry = { info: BrowserDownload; file?: FileIdentity };
type GuestState = {
  owner: Guest;
  entries: Entry[];
  active?: { item: DownloadItem; id: string };
};
type FileActions = Pick<typeof Electron.shell, 'showItemInFolder' | 'trashItem'>;

// The renderer only gets info. Bind each command to the actual, single-link
// regular file Chromium saved, including its resolved location and timestamps.
function fileIdentity(target: string): FileIdentity | undefined {
  try {
    if (!path.isAbsolute(target)) return;
    const stat = lstatSync(target, { bigint: true });
    if (!stat.isFile() || stat.nlink !== 1n || !stat.ino) return;
    return {
      path: target,
      canonical: realpathSync.native(target),
      signature: [stat.dev, stat.ino, stat.birthtimeNs, stat.ctimeNs, stat.mtimeNs, stat.size].join(
        '/',
      ),
    };
  } catch {
    return;
  }
}

const reserved = /^(?:con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³]|conin\$|conout\$) *(?:\.|$)/i;

export function browserDownloadName(value: string): string {
  const name = path.win32
    .basename(value)
    .normalize('NFC')
    .replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}<>:"/\\|?*]/gu, '_')
    .replace(/^[.\s]+|[.\s]+$/gu, '');
  if (!name || reserved.test(name)) return 'download';
  if (Buffer.byteLength(name) <= 200) return name;
  const extension = path.extname(name);
  return Buffer.byteLength(extension) <= 32 ? 'download' + extension : 'download';
}

function allowed(item: DownloadItem, contents: WebContents, guest: Guest): boolean {
  if (!guest.canStart() || !item.hasUserGesture() || item.getSavePath()) return false;
  const page = URL.parse(contents.getURL());
  if (!page || page.protocol !== 'https:' || item.getInitiatorOrigin() !== page.origin)
    return false;
  if (guest.restrictedOrigin && page.origin !== guest.restrictedOrigin) return false;
  const chain = item.getURLChain();
  if (!chain.length || chain.at(-1) !== item.getURL()) return false;
  // Only Chromium can resolve a document's Blob. Never decode data URLs or forward them via IPC.
  if (chain.length === 1 && chain[0].startsWith('data:')) return true;
  return chain.every((address) => {
    const url = URL.parse(address);
    if (!url || url.username || url.password) return false;
    if (url.protocol === 'blob:') return chain.length === 1 && url.origin === page.origin;
    return (
      url.protocol === 'https:' &&
      (!guest.restrictedOrigin || url.origin === guest.restrictedOrigin)
    );
  });
}

function configurePicker(item: DownloadItem, owner: Guest, name: string) {
  // Customize Chromium's own picker. A separate dialog here can run a nested
  // GTK event loop and race the default picker. Never supply a save path.
  const { directory, locale } = owner.dialog();
  const italian = /^it(?:-|$)/i.test(locale);
  const title = italian ? 'Salva file con nome' : 'Save file as';
  item.setSaveDialogOptions({
    title,
    defaultPath: path.join(directory, name),
    properties: ['showOverwriteConfirmation', 'dontAddToRecent', 'createDirectory'],
  });
  // The GTK fallback may ignore showOverwriteConfirmation. Chromium can buffer
  // a whole file while paused, so confirmation must precede its final rename.
  const confirm = owner.confirmSave;
  if (!confirm) return;
  item.pause();
  return (target: string) =>
    confirm({
      type: 'question',
      title,
      message: italian
        ? 'Salvare il file e sostituirlo se esiste già?'
        : 'Save the file and replace it if it already exists?',
      detail: target,
      buttons: italian ? ['Annulla', 'Salva'] : ['Cancel', 'Save'],
      defaultId: 0,
      cancelId: 0,
      noLink: true,
    }) === 1;
}

/** One fail-closed handler per partition, even if an extension or a late request outlives its tab. */
export class WebBrowserDownloads {
  private readonly sessions = new WeakSet<Session>();
  private readonly guests = new WeakMap<WebContents, GuestState>();
  private choosing?: string;

  private publish(contents: WebContents): void {
    const guest = this.guests.get(contents);
    if (guest) guest.owner.update(guest.entries.map((entry) => entry.info));
  }

  async act(
    contents: WebContents,
    id: string,
    operation: 'cancel-download' | 'reveal-download' | 'trash-download',
    shell: FileActions,
  ): Promise<boolean> {
    const guest = this.guests.get(contents);
    if (!guest) return false;
    const { entries, active } = guest;
    const entry = entries.find((item) => item.info.id === id);
    if (!entry) return false;
    if (operation === 'cancel-download') {
      if (entry.info.status !== 'saving' || active?.id !== id) return false;
      this.cancel(contents, id);
      return true;
    }
    const { file, info } = entry;
    if (info.status !== 'completed' || !file) return false;
    const current = fileIdentity(file.path);
    if (!current || file.canonical !== current.canonical || file.signature !== current.signature) {
      entry.file = undefined;
      entry.info = { id, name: info.name, status: 'unavailable' };
      this.publish(contents);
      return false;
    }
    try {
      // Hand the verified path directly to the OS, before yielding to any IPC.
      if (operation === 'reveal-download') {
        shell.showItemInFolder(file.path);
        entry.info = { ...info, actionError: undefined };
      } else if (operation === 'trash-download') {
        const trashed = shell.trashItem(file.path);
        entry.info = { ...info, status: 'trashing', actionError: undefined };
        this.publish(contents);
        await trashed;
        const index = entries.indexOf(entry);
        if (index !== -1) entries.splice(index, 1);
      } else return false;
    } catch {
      // Never fall back to unlink. An unavailable recycle bin must leave the file alone.
      entry.info = { ...info, actionError: operation === 'trash-download' ? 'trash' : 'reveal' };
      this.publish(contents);
      return false;
    }
    this.publish(contents);
    return true;
  }

  register(contents: WebContents, guest: Guest): void {
    this.guests.set(contents, { owner: guest, entries: [] });
    contents.once('destroyed', () => this.remove(contents));
    const { session } = contents;
    if (this.sessions.has(session)) return;
    this.sessions.add(session);
    session.on('will-download', (event, item, source) => {
      const guestState = this.guests.get(source);
      if (event.defaultPrevented || !guestState || this.choosing || guestState.active) {
        event.preventDefault();
        return;
      }
      const id = randomUUID();
      const { entries, owner } = guestState;
      const entry: Entry = { info: { id, name: 'download', status: 'saving' } };
      let resolveDialog: (() => void) | undefined;
      const closeDialog = () => {
        if (this.choosing !== id) return;
        this.choosing = undefined;
        resolveDialog?.();
      };
      try {
        if (source.session !== session || !allowed(item, source, owner)) {
          event.preventDefault();
          return;
        }
        entry.info.name = browserDownloadName(item.getFilename());
        const confirm = configurePicker(item, owner, entry.info.name);
        this.choosing = id;
        owner.trackDialog(
          new Promise<void>((resolve) => {
            resolveDialog = resolve;
          }),
        );
        // A resumable interruption otherwise never reaches 'done'. Do not retry
        // or resume against a connection whose route or authorization may change.
        let interrupted = false;
        let selected = false;
        item.on('updated', (_event, state) => {
          if (state === 'interrupted') {
            interrupted = true;
            setImmediate(() => this.cancel(source, id));
            return;
          }
          if (selected || interrupted) return;
          const target = item.getSavePath();
          if (!target) return;
          selected = true;
          try {
            // Only native UI sees the destination. A synchronous confirmation
            // can process lock or tunnel events before it returns.
            if (!owner.canStart()) return this.cancel(source, id);
            if (!confirm) return;
            if (!confirm(target) || !owner.canStart()) return this.cancel(source, id);
            setImmediate(() => {
              if (this.guests.get(source)?.active?.id !== id || interrupted) return;
              if (!owner.canStart()) return this.cancel(source, id);
              if (item.isPaused() && item.getState() === 'progressing') item.resume();
            });
          } catch {
            interrupted = true;
            this.cancel(source, id);
          } finally {
            closeDialog();
          }
        });
        item.once('done', (_event, state) => {
          closeDialog();
          guestState.active = undefined;
          if (this.guests.get(source) !== guestState) return;
          const status = interrupted || state === 'interrupted' ? 'failed' : state;
          if (status === 'completed') {
            const target = item.getSavePath();
            entry.file = fileIdentity(target);
            entry.info = {
              id,
              // Preserve the actual name the user chose (including leading dots).
              name:
                path
                  .basename(target)
                  .replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '_')
                  .slice(0, 255) || entry.info.name,
              status: entry.file ? status : 'unavailable',
            };
          } else entry.info = { ...entry.info, status };
          this.publish(source);
        });
        guestState.active = { item, id };
      } catch {
        guestState.active = undefined;
        closeDialog();
        event.preventDefault();
        entry.info = { ...entry.info, status: 'failed' };
      }
      entries.unshift(entry);
      entries.splice(20);
      this.publish(source);
    });
  }

  cancel(contents: WebContents, id?: string): void {
    const transfer = this.guests.get(contents)?.active;
    if (transfer && (!id || id === transfer.id)) transfer.item.cancel();
  }

  // A locked workspace or a switch to an isolated certificate guest retires
  // every file capability, even if Chromium keeps the original guest alive.
  clear(contents: WebContents): void {
    const entries = this.guests.get(contents)?.entries;
    if (entries?.length) {
      entries.length = 0;
      this.publish(contents);
    }
    this.cancel(contents);
  }

  remove(contents: WebContents): void {
    const active = this.guests.get(contents)?.active;
    this.guests.delete(contents);
    active?.item.cancel();
  }
}
