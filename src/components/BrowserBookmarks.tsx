import { useLayoutEffect, useRef, useState, type FormEvent } from 'react';
import type {
  BrowserBookmarkEntry,
  BrowserBookmarksView,
  collectBrowserBookmarks,
} from '../browser-bookmarks';
import { Bookmark, BookMarked, CircleAlert, Pencil, Search, Shield, Trash2, X } from 'lucide-react';
import type { BrowserBookmarkWrite } from '../../electron/web-browser-tabs';
import { Button } from './ui/button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from './ui/dialog';
import { Input } from './ui/input';
import { Label } from './ui/label';

const bookmarkWidth = 132;
const minimumBookmarkWidth = 96;

export function BrowserBookmarkBar({
  entries,
  disabled,
  onOpen,
  onManage,
}: {
  entries: BrowserBookmarkEntry[];
  disabled: boolean;
  onOpen: (id: string) => void;
  onManage: (trigger: HTMLButtonElement) => void;
}) {
  const listRef = useRef<HTMLDivElement>(null);
  const managerRef = useRef<HTMLButtonElement>(null);
  const [visibleCount, setVisibleCount] = useState(0);

  useLayoutEffect(() => {
    const list = listRef.current;
    if (!list) return;
    const fitBookmarks = (width: number) => {
      const count = Math.floor((width + bookmarkWidth - minimumBookmarkWidth) / bookmarkWidth);
      const focused = document.activeElement;
      if (
        focused &&
        focused.parentElement === list &&
        [...list.children].indexOf(focused) >= count
      ) {
        managerRef.current?.focus();
      }
      setVisibleCount(count);
    };
    fitBookmarks(list.clientWidth);
    const observer = new ResizeObserver(([entry]) => fitBookmarks(entry.contentRect.width));
    observer.observe(list);
    return () => observer.disconnect();
  }, []);

  return (
    <nav
      aria-label="Bookmark bar"
      className="flex h-8 shrink-0 items-center gap-1 border-b border-border/70 bg-[var(--browser-toolbar)] px-2.5 @max-[340px]:px-2"
    >
      <div className="flex min-w-0 flex-1 items-center" ref={listRef}>
        {entries.slice(0, visibleCount).map(({ id, name, bookmark, icon }) => (
          <Button
            aria-label={name}
            className="min-w-0 shrink justify-start gap-1.5 px-2 font-normal"
            disabled={disabled || bookmark.unavailable}
            key={id}
            onClick={() => onOpen(id)}
            size="xs"
            style={{ flexBasis: bookmarkWidth }}
            title={bookmark.unavailable ? `${name} (address or VPN settings need attention)` : name}
            type="button"
            variant="ghost"
          >
            <BookmarkIcon bookmark={bookmark} icon={icon} bar />
            <span className="truncate text-xs">{name}</span>
          </Button>
        ))}
      </div>
      <Button
        aria-haspopup="dialog"
        aria-label="All bookmarks"
        className="gap-1.5 px-2 text-muted-foreground"
        disabled={disabled}
        onClick={(event) => onManage(event.currentTarget)}
        ref={managerRef}
        size="xs"
        title="All bookmarks"
        type="button"
        variant="ghost"
      >
        <BookMarked aria-hidden="true" />
        <span className="text-xs @max-[200px]:hidden">All bookmarks</span>
      </Button>
    </nav>
  );
}

export function BrowserBookmarks({
  view,
  collection,
  tunnels,
  onClose,
  onCloseAutoFocus,
  onOpen,
  onEdit,
  onRemove,
  onSave,
}: {
  view: BrowserBookmarksView | null;
  collection: ReturnType<typeof collectBrowserBookmarks>;
  tunnels: WormholeWorkspaceTunnel[];
  onClose: () => void;
  onCloseAutoFocus: (event: Event) => void;
  onOpen: (id: string) => void;
  onEdit: (id: string) => void;
  onRemove: (id: string) => void;
  onSave: (draft: BrowserBookmarkWrite) => Promise<void>;
}) {
  return (
    <Dialog
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      open={view !== null}
    >
      <DialogContent
        className="@container flex max-h-[calc(100vh-3rem)] flex-col gap-3 overflow-y-auto sm:max-w-2xl sm:has-[form]:max-w-xl"
        onCloseAutoFocus={onCloseAutoFocus}
      >
        <BookmarkDialogHeader view={view} />
        <BookmarkDialogBody
          view={view}
          collection={collection}
          tunnels={tunnels}
          onClose={onClose}
          onSave={onSave}
          onEdit={onEdit}
          onOpen={onOpen}
          onRemove={onRemove}
        />
      </DialogContent>
    </Dialog>
  );
}

function BookmarkDialogBody({
  view,
  collection,
  tunnels,
  onClose,
  onSave,
  onEdit,
  onOpen,
  onRemove,
}: Omit<Parameters<typeof BrowserBookmarks>[0], 'onCloseAutoFocus'>) {
  if (!view) return null;
  switch (view.kind) {
    case 'remove':
      return <RemoveBookmark draft={view.draft} onCancel={onClose} onSave={onSave} />;
    case 'editor': {
      const editor = view.draft;
      const tunnelId = editor.id
        ? collection.entries.find(({ id }) => id === editor.id)?.bookmark.tunnelConfigId
        : editor.tunnelConfigId;
      return (
        <BookmarkEditor
          draft={editor}
          folders={collection.folders}
          key={editor.id ?? editor.url}
          onCancel={onClose}
          onSave={onSave}
          tunnelName={
            tunnelId
              ? (tunnels.find((tunnel) => tunnel.id === tunnelId)?.name ?? 'Profile unavailable')
              : undefined
          }
        />
      );
    }
    case 'loading':
      return <p role="status">Reading the current page…</p>;
    case 'error':
      return (
        <p className="text-destructive" role="alert">
          {view.message}
        </p>
      );
    case 'list':
      return (
        <BookmarkList
          entries={collection.entries}
          onEdit={onEdit}
          onOpen={onOpen}
          onRemove={onRemove}
          tunnels={tunnels}
        />
      );
  }
}

function BookmarkDialogHeader({ view }: { view: BrowserBookmarksView | null }) {
  const editor = view?.kind === 'editor' ? view.draft : undefined;
  const removal = view?.kind === 'remove' ? view.draft : undefined;
  return (
    <DialogHeader className={view?.kind === 'list' ? 'pt-1 pr-8' : undefined}>
      <DialogTitle>
        {removal
          ? 'Remove bookmark'
          : editor
            ? editor.id
              ? 'Edit bookmark'
              : 'Bookmark this page'
            : 'Browser bookmarks'}
      </DialogTitle>
      <DialogDescription className={editor || removal ? undefined : 'sr-only'}>
        {removal
          ? `Remove “${removal.name}” from this Browser connection?`
          : editor
            ? 'Bookmarks save the website and path. Query strings and fragments are omitted.'
            : 'Search by name, address, or folder.'}
      </DialogDescription>
    </DialogHeader>
  );
}

function BookmarkList({
  entries,
  tunnels,
  onOpen,
  onEdit,
  onRemove,
}: {
  entries: BrowserBookmarkEntry[];
  tunnels: WormholeWorkspaceTunnel[];
  onOpen: (id: string) => void;
  onEdit: (id: string) => void;
  onRemove: (id: string) => void;
}) {
  const [search, setSearch] = useState('');
  const searchRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLUListElement>(null);
  const query = search.trim().toLowerCase();
  const results = query
    ? entries.filter(({ name, bookmark, folder }) =>
        [name, bookmark.url, folder].some((value) => value?.toLowerCase().includes(query)),
      )
    : entries;

  return (
    <>
      <div className="relative shrink-0">
        <Search
          aria-hidden="true"
          className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground"
        />
        <Input
          aria-label="Search bookmarks"
          autoFocus
          className="h-8 pr-9 pl-8 text-sm [&::-webkit-search-cancel-button]:hidden"
          onChange={(event) => {
            setSearch(event.target.value);
            if (listRef.current) listRef.current.scrollTop = 0;
          }}
          placeholder="Search bookmarks"
          ref={searchRef}
          spellCheck={false}
          type="search"
          value={search}
        />
        {search ? (
          <Button
            aria-label="Clear search"
            className="absolute top-1 right-1 text-muted-foreground"
            onClick={() => {
              setSearch('');
              searchRef.current?.focus();
            }}
            size="icon-xs"
            type="button"
            variant="ghost"
          >
            <X aria-hidden="true" />
          </Button>
        ) : null}
      </div>
      {results.length ? (
        <ul
          aria-label="Saved websites"
          className="min-h-0 divide-y divide-border/60 overflow-y-auto overscroll-contain px-1"
          ref={listRef}
        >
          {results.map(({ id, name, bookmark, folder, icon, initial }) => {
            const tunnel = tunnels.find((candidate) => candidate.id === bookmark.tunnelConfigId);
            const route = bookmark.tunnelConfigId
              ? tunnel
                ? `VPN · ${tunnel.name}`
                : 'VPN profile unavailable'
              : undefined;
            const metadata = [route, folder].filter(Boolean).join(' · ');
            const address = bookmark.unavailable
              ? 'Address or VPN settings need attention'
              : bookmark.url;
            return (
              <li className="flex h-8 items-center gap-1" key={id}>
                <Button
                  className="grid min-w-0 flex-1 grid-cols-[auto_minmax(0,1fr)_minmax(0,1.3fr)] justify-items-start gap-2 px-1.5 text-left @min-[500px]:grid-cols-[auto_minmax(0,1fr)_minmax(0,1.25fr)_minmax(0,0.9fr)]"
                  disabled={bookmark.unavailable}
                  onClick={() => onOpen(id)}
                  size="sm"
                  type="button"
                  variant="ghost"
                >
                  <BookmarkIcon bookmark={bookmark} icon={icon} />
                  <span className="w-full truncate text-xs" title={name}>
                    {name}
                  </span>
                  <span className="flex w-full min-w-0 items-center gap-1.5 text-xs font-normal text-muted-foreground">
                    {!tunnel && route ? (
                      <CircleAlert aria-label={route} className="size-3" role="img">
                        <title>{route}</title>
                      </CircleAlert>
                    ) : null}
                    <span
                      className="truncate"
                      title={[address, metadata].filter(Boolean).join(' · ')}
                    >
                      {address}
                    </span>
                  </span>
                  <span
                    className="hidden w-full truncate text-xs font-normal text-muted-foreground @min-[500px]:block"
                    title={metadata}
                  >
                    {metadata}
                  </span>
                </Button>
                <Button
                  aria-label={`Edit ${name}`}
                  onClick={() => onEdit(id)}
                  size="icon-xs"
                  type="button"
                  variant="ghost"
                >
                  <Pencil aria-hidden="true" />
                </Button>
                {initial ? null : (
                  <Button
                    aria-label={`Remove ${name}`}
                    onClick={() => onRemove(id)}
                    size="icon-xs"
                    type="button"
                    variant="ghost"
                  >
                    <Trash2 aria-hidden="true" />
                  </Button>
                )}
              </li>
            );
          })}
        </ul>
      ) : (
        <p className="px-1 py-2 text-sm text-muted-foreground" role="status">
          {query ? 'No matching bookmarks.' : 'No bookmarks yet.'}
        </p>
      )}
    </>
  );
}

function BookmarkIcon({
  bookmark,
  icon,
  bar,
}: {
  bookmark: BrowserBookmarkEntry['bookmark'];
  icon?: string;
  bar?: boolean;
}) {
  const [failed, setFailed] = useState<string>();
  const className = bar ? 'size-3 shrink-0' : 'size-3';
  const Fallback =
    bar && bookmark.unavailable ? CircleAlert : bar && bookmark.tunnelConfigId ? Shield : Bookmark;
  return !bookmark.unavailable && icon && icon !== failed ? (
    <img
      alt=""
      className={className + ' object-contain'}
      src={icon}
      onError={() => setFailed(icon)}
    />
  ) : (
    <Fallback aria-hidden="true" className={className + ' text-muted-foreground'} />
  );
}

function BookmarkEditor({
  draft,
  folders,
  tunnelName,
  onCancel,
  onSave,
}: {
  draft: BrowserBookmarkWrite;
  folders: { id: string; label: string }[];
  tunnelName?: string;
  onCancel: () => void;
  onSave: (draft: BrowserBookmarkWrite) => Promise<void>;
}) {
  const [values, setValues] = useState(draft);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError('');
    try {
      await onSave({
        ...values,
        url: draft.id && draft.url === values.url ? '' : values.url,
      });
    } catch (error) {
      setError(error instanceof Error ? error.message : 'Could not save this bookmark.');
    } finally {
      setBusy(false);
    }
  }
  return (
    <form className="grid gap-4" onSubmit={(event) => void submit(event)}>
      <div className="grid gap-2">
        <Label htmlFor="browser-bookmark-name">Name</Label>
        <Input
          autoFocus
          id="browser-bookmark-name"
          maxLength={256}
          onChange={(event) => setValues({ ...values, name: event.target.value })}
          required
          value={values.name}
        />
      </div>
      <div className="grid gap-2">
        <Label htmlFor="browser-bookmark-url">Website URL</Label>
        <Input
          id="browser-bookmark-url"
          maxLength={8192}
          onChange={(event) => setValues({ ...values, url: event.target.value })}
          placeholder="https://"
          required={!draft.id || !!draft.url}
          spellCheck={false}
          type="url"
          value={values.url}
        />
      </div>
      {!draft.id && folders.length ? (
        <div className="grid gap-2">
          <Label htmlFor="browser-bookmark-folder">Folder</Label>
          <select
            className="h-9 rounded-md border border-input bg-background px-2"
            id="browser-bookmark-folder"
            onChange={(event) =>
              setValues({ ...values, parentId: event.target.value || undefined })
            }
            value={values.parentId ?? ''}
          >
            <option value="">Workspace root</option>
            {folders.map((folder) => (
              <option key={folder.id} value={folder.id}>
                {folder.label}
              </option>
            ))}
          </select>
        </div>
      ) : null}
      {tunnelName ? (
        <p className="text-xs text-muted-foreground">VPN route · {tunnelName}</p>
      ) : null}
      {error ? (
        <p className="text-sm text-destructive" role="alert">
          {error}
        </p>
      ) : null}
      <DialogFooter>
        <Button disabled={busy} onClick={onCancel} type="button" variant="outline">
          Cancel
        </Button>
        <Button disabled={busy} type="submit">
          {busy ? 'Saving…' : 'Save bookmark'}
        </Button>
      </DialogFooter>
    </form>
  );
}

function RemoveBookmark({
  draft,
  onCancel,
  onSave,
}: {
  draft: BrowserBookmarkWrite;
  onCancel: () => void;
  onSave: (draft: BrowserBookmarkWrite) => Promise<void>;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  async function remove() {
    setBusy(true);
    setError('');
    try {
      await onSave({ ...draft, url: '', remove: true });
    } catch (error) {
      setError(error instanceof Error ? error.message : 'Could not remove this bookmark.');
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      {error && (
        <p role="alert" className="text-destructive">
          {error}
        </p>
      )}
      <DialogFooter>
        <Button disabled={busy} onClick={onCancel} type="button" variant="outline">
          Cancel
        </Button>
        <Button disabled={busy} onClick={() => void remove()} type="button" variant="destructive">
          Remove bookmark
        </Button>
      </DialogFooter>
    </>
  );
}
