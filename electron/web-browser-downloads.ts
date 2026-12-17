import { randomUUID } from 'node:crypto';
import path from 'node:path';
import type { DownloadItem, MessageBoxSyncOptions, Session, WebContents } from 'electron';

export type BrowserDownload = {
  id: string;
  status: 'saving' | 'completed' | 'cancelled' | 'failed';
};

type Guest = {
  canStart: () => boolean;
  restrictedOrigin?: string;
  dialog: () => { directory: string; locale: string };
  confirmSave?: (options: MessageBoxSyncOptions) => number;
  trackDialog: (pending: Promise<void>) => void;
  update: (download: BrowserDownload) => void;
};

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

  register(contents: WebContents, guest: Guest): void {
    this.guests.set(contents, guest);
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
        item.setSaveDialogOptions({
          title,
          defaultPath: path.join(directory, browserDownloadName(item.getFilename())),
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
          if (this.guests.get(source) === owner)
            owner.update({ id, status: interrupted || state === 'interrupted' ? 'failed' : state });
        });
        this.active.set(source, { item, id });
        owner.update({ id, status: 'saving' });
      } catch {
        this.active.delete(source);
        closeDialog();
        event.preventDefault();
        owner.update({ id, status: 'failed' });
      }
    });
  }

  cancel(contents: WebContents, id?: string): void {
    const transfer = this.active.get(contents);
    if (transfer && (!id || id === transfer.id)) transfer.item.cancel();
  }

  remove(contents: WebContents): void {
    this.guests.delete(contents);
    this.cancel(contents);
  }
}
