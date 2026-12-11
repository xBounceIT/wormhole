import { createContext, useEffect, useMemo, useState } from 'react';
import type { BookmarkIconLookup } from '../electron/browser-bookmark-icons';
import type { BrowserBookmarkWrite } from '../electron/web-browser-tabs';

export const BrowserActionsContext = createContext<{
  bookmarks: (sessionId: string) => BrowserBookmarkEntry[] | undefined;
  openBookmarks: (sessionId: string, trigger: HTMLButtonElement) => void;
  addBookmark: (sessionId: string, tabId: string, trigger: HTMLButtonElement) => void;
} | null>(null);

export type BrowserBookmarksView =
  | { kind: 'list' }
  | { kind: 'loading' }
  | { kind: 'error'; message: string }
  | { kind: 'editor'; draft: BrowserBookmarkWrite }
  | { kind: 'remove'; draft: BrowserBookmarkWrite };

type BookmarkNode = Pick<
  WormholeWorkspaceNode,
  'id' | 'name' | 'kind' | 'browserBookmark' | 'browserBookmarks'
> & {
  children?: BookmarkNode[];
};

export type BrowserBookmarkEntry = {
  id: string;
  name: string;
  folder: string;
  icon?: string;
  ownerId?: string;
  initial?: boolean;
  bookmark: NonNullable<BookmarkNode['browserBookmark']>;
};

export function collectBrowserBookmarks(tree: BookmarkNode[], scopeToConnections = false) {
  const entries: BrowserBookmarkEntry[] = [];
  const folders: { id: string; label: string }[] = [];
  function walk(nodes: BookmarkNode[], path: string) {
    for (const node of nodes) {
      if (node.kind === 'folder') {
        const label = path ? `${path} / ${node.name}` : node.name;
        folders.push({ id: node.id, label });
        walk(node.children ?? [], label);
      } else if (node.browserBookmark) {
        entries.push({
          id: node.id,
          name: node.name,
          folder: path,
          bookmark: node.browserBookmark,
          ownerId: node.id,
          initial: scopeToConnections,
        });
        for (const bookmark of node.browserBookmarks ?? []) {
          entries.push({
            id: bookmark.id,
            name: bookmark.name,
            folder: path,
            ownerId: node.id,
            bookmark: { url: bookmark.url, tunnelConfigId: node.browserBookmark.tunnelConfigId },
          });
        }
      }
    }
  }
  walk(tree, '');
  return { entries, folders };
}

function bookmarkIconLookupKey(id: string, ownerId?: string) {
  return JSON.stringify([ownerId, id]);
}

// Keep at most two IPC requests in flight. A refresh or logout cancels any queued batches.
async function readBookmarkIcons(
  lookups: BookmarkIconLookup[],
  read: (batch: BookmarkIconLookup[]) => Promise<(string | null)[]>,
  isCurrent: () => boolean,
) {
  const icons = new Map<string, string>();
  let offset = 0;
  async function readNextBatch(): Promise<void> {
    if (!isCurrent() || offset >= lookups.length) return;
    const batch = lookups.slice(offset, offset + 64);
    offset += batch.length;
    const result = await read(batch);
    if (!isCurrent()) return;
    result.forEach((icon, index) => {
      if (icon) icons.set(bookmarkIconLookupKey(batch[index].id, batch[index].connectionId), icon);
    });
    return readNextBatch();
  }
  await Promise.all([readNextBatch(), readNextBatch()]);
  return icons;
}

export function useBrowserBookmarkIcons(
  collection: ReturnType<typeof collectBrowserBookmarks>,
  authorized: boolean,
) {
  const lookups = useMemo(
    () =>
      collection.entries.flatMap(({ id, bookmark, ownerId }) =>
        bookmark.url && !bookmark.unavailable
          ? [
              {
                id,
                url: bookmark.url,
                tunnelConfigId: bookmark.tunnelConfigId,
                connectionId: ownerId,
              },
            ]
          : [],
      ),
    [collection],
  );
  const [images, setImages] = useState<{
    lookups: BookmarkIconLookup[];
    icons: Map<string, string>;
  }>();

  useEffect(() => {
    const api = window.wormhole;
    if (!authorized || !api?.browserBookmarkIcons || lookups.length === 0) return;
    let revision = 0;
    const readIcons = () => {
      const current = ++revision;
      const isCurrent = () => current === revision;
      void readBookmarkIcons(lookups, (batch) => api.browserBookmarkIcons(batch), isCurrent)
        .then((icons) => {
          if (isCurrent()) setImages({ lookups, icons });
        })
        .catch(() => {
          if (isCurrent()) {
            revision++;
            setImages(undefined);
          }
        });
    };
    const unsubscribe = api.onBrowserBookmarkIconsChanged(() => void readIcons());
    void readIcons();
    return () => {
      revision++;
      unsubscribe();
    };
  }, [authorized, lookups]);

  return useMemo(() => {
    if (!authorized || images?.lookups !== lookups) return collection;
    return {
      folders: collection.folders,
      entries: collection.entries.map((entry) => ({
        ...entry,
        icon: images.icons.get(bookmarkIconLookupKey(entry.id, entry.ownerId)),
      })),
    };
  }, [authorized, collection, images, lookups]);
}
