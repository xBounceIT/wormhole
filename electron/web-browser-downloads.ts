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

/** One fail-closed handler per partition, even if an extension or a late request outlives its tab. */
export class WebBrowserDownloads {
  private readonly sessions = new WeakSet<Session>();
  private readonly guests = new WeakMap<WebContents, Guest>();
  private readonly active = new WeakMap<WebContents, { item: DownloadItem; id: string }>();
  private choosing?: string;
  private readonly history = new WeakMap<WebContents, Entry[]>();

  private publish(contents: WebContents): void {
    const entries = this.history.get(contents);
    if (entries) this.guests.get(contents)?.update(entries.map((entry) => entry.info));
  }

  async act(
    contents: WebContents,
    id: string,
    operation: 'cancel-download' | 'reveal-download' | 'trash-download',
    shell: FileActions,
  ): Promise<boolean> {
    const entries = this.history.get(contents);
    const entry = entries?.find((item) => item.info.id === id);
    if (!entries || !entry) return false;
    if (operation === 'cancel-download') {
      if (entry.info.status !== 'saving' || this.active.get(contents)?.id !== id) return false;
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
    this.guests.set(contents, guest);
    this.history.set(contents, []);
    contents.once('destroyed', () => this.remove(contents));
    const { session } = contents;
    if (this.sessions.has(session)) return;
    this.sessions.add(session);
    session.on('will-download', (event, item, source) => {
      const owner = this.guests.get(source);
      if (event.defaultPrevented || !owner || this.choosing || this.active.has(source)) {
        event.preventDefault();
        return;
      }
      const id = randomUUID();
      const entries = this.history.get(source)!;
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
        // Customize Chromium's own modal picker. A separate blocking dialog can
        // run a nested GTK event loop and race the default picker. Never set a path.
        const { directory, locale } = owner.dialog();
        const italian = /^it(?:-|$)/i.test(locale);
        const title = italian ? 'Salva file con nome' : 'Save file as';
        entry.info.name = browserDownloadName(item.getFilename());
        item.setSaveDialogOptions({
          title,
          defaultPath: path.join(directory, entry.info.name),
          properties: ['showOverwriteConfirmation', 'dontAddToRecent', 'createDirectory'],
        });
        // On Linux the GTK fallback can ignore showOverwriteConfirmation.
        // Pause the stream while choosing. Chromium may already have buffered
        // the whole file, so a final replacement must be confirmed synchronously.
        if (owner.confirmSave) item.pause();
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
          if (selected || interrupted || !item.getSavePath()) return;
          selected = true;
          if (!owner.canStart()) {
            this.cancel(source, id);
            return;
          }
          // The first update with a target precedes Chromium's final rename.
          // Keep the path in main. Only the native dialog may display it.
          try {
            const confirm = owner.confirmSave;
            const accepted =
              !confirm ||
              confirm({
                type: 'question',
                title,
                message: italian
                  ? 'Salvare il file e sostituirlo se esiste già?'
                  : 'Save the file and replace it if it already exists?',
                detail: item.getSavePath(),
                buttons: italian ? ['Annulla', 'Salva'] : ['Cancel', 'Save'],
                defaultId: 0,
                cancelId: 0,
                noLink: true,
              }) === 1;
            if (!accepted || !owner.canStart()) this.cancel(source, id);
            else if (confirm) {
              setImmediate(() => {
                if (
                  this.active.get(source)?.id === id &&
                  !interrupted &&
                  item.isPaused() &&
                  item.getState() === 'progressing'
                )
                  item.resume();
              });
            }
          } catch {
            interrupted = true;
            this.cancel(source, id);
          } finally {
            closeDialog();
          }
        });
        item.once('done', (_event, state) => {
          closeDialog();
          this.active.delete(source);
          if (this.guests.get(source) !== owner) return;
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
        this.active.set(source, { item, id });
        entries.unshift(entry);
        entries.splice(20);
        this.publish(source);
      } catch {
        this.active.delete(source);
        closeDialog();
        event.preventDefault();
        entry.info = { ...entry.info, status: 'failed' };
        if (!entries.includes(entry)) entries.unshift(entry);
        entries.splice(20);
        this.publish(source);
      }
    });
  }

  cancel(contents: WebContents, id?: string): void {
    const transfer = this.active.get(contents);
    if (transfer && (!id || id === transfer.id)) transfer.item.cancel();
  }

  // A locked workspace or a switch to an isolated certificate guest retires
  // every file capability, even if Chromium keeps the original guest alive.
  clear(contents: WebContents): void {
    const entries = this.history.get(contents);
    if (entries?.length) {
      entries.length = 0;
      this.publish(contents);
    }
    this.cancel(contents);
  }

  remove(contents: WebContents): void {
    this.guests.delete(contents);
    this.history.delete(contents);
    this.cancel(contents);
  }
}
