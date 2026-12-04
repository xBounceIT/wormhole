import { createContext, useMemo, useState, type FormEvent } from 'react';
import { Bookmark, Pencil, Trash2 } from 'lucide-react';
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

export const BrowserActionsContext = createContext<{
  openBookmarks: () => void;
  addBookmark: (sessionId: string, tabId: string) => void;
} | null>(null);

export type BrowserBookmarksView =
  | { kind: 'list' }
  | { kind: 'loading' }
  | { kind: 'error'; message: string }
  | { kind: 'editor'; draft: BrowserBookmarkWrite };

type BookmarkEntry = Pick<WormholeWorkspaceNode, 'id' | 'name' | 'kind' | 'browserBookmark'> & {
  children?: BookmarkEntry[];
};

function collectEntries(tree: BookmarkEntry[], parent = '') {
  const entries: { node: BookmarkEntry; folder: string }[] = [];
  const folders: { id: string; label: string }[] = [];
  function walk(nodes: BookmarkEntry[], path: string) {
    for (const node of nodes) {
      if (node.kind === 'folder') {
        const label = path ? `${path} / ${node.name}` : node.name;
        folders.push({ id: node.id, label });
        walk(node.children ?? [], label);
      } else if (node.browserBookmark) {
        entries.push({ node, folder: path });
      }
    }
  }
  walk(tree, parent);
  return { entries, folders };
}

export function BrowserBookmarks({
  view,
  tree,
  tunnels,
  onClose,
  onCloseAutoFocus,
  onOpen,
  onEdit,
  onRemove,
  onSave,
}: {
  view: BrowserBookmarksView | null;
  tree: BookmarkEntry[];
  tunnels: WormholeWorkspaceTunnel[];
  onClose: () => void;
  onCloseAutoFocus: (event: Event) => void;
  onOpen: (id: string) => void;
  onEdit: (id: string) => void;
  onRemove: (id: string) => void;
  onSave: (draft: BrowserBookmarkWrite) => Promise<void>;
}) {
  const { entries, folders } = useMemo(() => collectEntries(tree), [tree]);
  const editor = view?.kind === 'editor' ? view.draft : undefined;
  const editorTunnelId = editor?.id
    ? entries.find(({ node }) => node.id === editor.id)?.node.browserBookmark?.tunnelConfigId
    : editor?.tunnelConfigId;
  return (
    <Dialog
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      open={view !== null}
    >
      <DialogContent
        className="max-h-[calc(100vh-3rem)] overflow-y-auto sm:max-w-xl"
        onCloseAutoFocus={onCloseAutoFocus}
      >
        <DialogHeader>
          <DialogTitle>
            {editor ? (editor.id ? 'Edit bookmark' : 'Bookmark this page') : 'Browser bookmarks'}
          </DialogTitle>
          <DialogDescription>
            {editor
              ? 'Bookmarks save the website and path. Query strings and fragments are omitted.'
              : 'Browse saved websites in workspace order.'}
          </DialogDescription>
        </DialogHeader>
        {editor ? (
          <BookmarkEditor
            draft={editor}
            folders={folders}
            key={editor.id ?? editor.url}
            onCancel={onClose}
            onSave={onSave}
            tunnelName={
              editorTunnelId
                ? (tunnels.find((tunnel) => tunnel.id === editorTunnelId)?.name ??
                  'Profile unavailable')
                : undefined
            }
          />
        ) : view?.kind === 'loading' ? (
          <p role="status">Reading the current page…</p>
        ) : view?.kind === 'error' ? (
          <p className="text-destructive" role="alert">
            {view.message}
          </p>
        ) : view?.kind === 'list' && entries.length ? (
          <ul className="divide-y divide-border" aria-label="Saved websites">
            {entries.map(({ node, folder }) => {
              const bookmark = node.browserBookmark!;
              const tunnel = tunnels.find((candidate) => candidate.id === bookmark.tunnelConfigId);
              return (
                <li className="flex items-center gap-1 py-1.5" key={node.id}>
                  <Button
                    className="h-auto min-w-0 flex-1 justify-start gap-3 px-2 py-2 text-left"
                    disabled={bookmark.unavailable}
                    onClick={() => onOpen(node.id)}
                    type="button"
                    variant="ghost"
                  >
                    <Bookmark aria-hidden="true" className="shrink-0 text-muted-foreground" />
                    <span className="grid min-w-0 gap-0.5">
                      <span className="truncate font-medium">{node.name}</span>
                      <span className="truncate text-xs text-muted-foreground">
                        {bookmark.unavailable
                          ? 'Address or VPN settings need attention'
                          : bookmark.url}
                      </span>
                      {folder || bookmark.tunnelConfigId ? (
                        <span className="truncate text-xs text-muted-foreground">
                          {[
                            folder,
                            bookmark.tunnelConfigId &&
                              (tunnel ? `VPN · ${tunnel.name}` : 'VPN profile unavailable'),
                          ]
                            .filter(Boolean)
                            .join(' · ')}
                        </span>
                      ) : null}
                    </span>
                  </Button>
                  <Button
                    aria-label={`Edit ${node.name}`}
                    onClick={() => onEdit(node.id)}
                    size="icon-sm"
                    type="button"
                    variant="ghost"
                  >
                    <Pencil />
                  </Button>
                  <Button
                    aria-label={`Remove ${node.name}`}
                    onClick={() => onRemove(node.id)}
                    size="icon-sm"
                    type="button"
                    variant="ghost"
                  >
                    <Trash2 />
                  </Button>
                </li>
              );
            })}
          </ul>
        ) : (
          <p className="py-6 text-center text-sm text-muted-foreground">
            No bookmarks yet. Open a website and select Bookmark this page.
          </p>
        )}
      </DialogContent>
    </Dialog>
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
