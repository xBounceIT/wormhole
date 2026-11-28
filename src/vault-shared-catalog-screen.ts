import type {
  SharedCatalogNode,
  SharedCatalogCursor,
  SharedCatalogRequest,
  SharedChangesRequest,
} from '../electron/vault-shared-catalog.ts';
import { sharedConnectionMode, type SharedConnectionMode } from './shared-connection-mode.ts';
import { openSharedNodeEditor } from './vault-shared-node-editor.ts';
import { sharedEditFields } from '../electron/vault-shared-node-edit.ts';

export type SharedWorkspacePort = {
  connect(node: SharedCatalogNode, mode?: SharedConnectionMode): void;
  observeNodes(nodes: readonly SharedCatalogNode[]): void;
  setEditorOpen?(open: boolean): void;
  dispose(): void;
};

type ProtocolNames = typeof sharedEditFields.protocol.options;
type CatalogProtocol = ProtocolNames[keyof ProtocolNames];
export type SharedCatalogIcon =
  | CatalogProtocol
  | 'connection'
  | 'folder'
  | 'connect'
  | 'files'
  | 'web'
  | 'credential'
  | 'edit'
  | 'notes'
  | 'refresh';

function catalogIcon(name: SharedCatalogIcon) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('class', 'shared-catalog-glyph');
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('viewBox', '0 0 24 24');
  const use = document.createElementNS(ns, 'use');
  use.setAttribute('href', '#shared-catalog-' + name);
  svg.append(use);
  return svg;
}

function catalogButton(icon: SharedCatalogIcon, text: string, label = text) {
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'startup-button startup-button-secondary shared-catalog-button';
  button.setAttribute('aria-label', label);
  button.title = label;
  const caption = document.createElement('span');
  caption.textContent = text;
  button.append(catalogIcon(icon), caption);
  return button;
}

// All authorization, signature checks and persistence stay in the native owner.
// Keep only the current page in the DOM; page cursors carry no secret capability.
export function mountSharedCatalogScreen(
  container: HTMLElement,
  api: Pick<
    NonNullable<Window['wormhole']>,
    'loadSharedCatalogPage' | 'loadSharedChanges' | 'onSharedCatalogChanged'
  > &
    Partial<Pick<NonNullable<Window['wormhole']>, 'showVaultNotes' | 'editSharedNode'>>,
  failed: () => void,
  sessions?: SharedWorkspacePort,
  openCredential?: (nodeId: string) => Promise<void>,
) {
  const catalogProtocols: Readonly<Record<number, CatalogProtocol | undefined>> =
    sharedEditFields.protocol.options;
  const status = document.createElement('p');
  status.setAttribute('role', 'status');
  const setStatus = (text: string, announceOnly = false) => {
    status.classList.toggle('sr-only', announceOnly);
    status.textContent = text;
  };
  const list = document.createElement('ul');
  list.className = 'shared-catalog-list';
  list.setAttribute('aria-label', 'Shared connections and folders');
  const refresh = catalogButton('refresh', 'Refresh catalog');
  const header = document.createElement('header');
  header.className = 'shared-catalog-heading';
  const title = document.createElement('h2');
  title.textContent = 'Connections';
  header.append(title, refresh);
  const next = document.createElement('button');
  next.type = 'button';
  next.className = 'startup-button startup-button-secondary';
  next.textContent = 'Next page';
  next.hidden = true;
  let disposed = false,
    busy = false,
    cursor: SharedCatalogCursor | null = null;
  let snapshot: SharedChangesRequest | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let unsubscribe: (() => void) | undefined;
  let hintPending = false;
  let closeEditor: (() => void) | undefined;
  const schedule = () => {
    clearTimeout(timer);
    if (!disposed)
      timer = setTimeout(
        () => {
          void poll();
        },
        hintPending ? 0 : 30_000,
      );
  };
  const load = async (after: SharedCatalogCursor | null) => {
    if (disposed || busy) return;
    clearTimeout(timer);
    busy = true;
    refresh.disabled = next.disabled = true;
    list.replaceChildren();
    setStatus('Loading shared catalog…');
    const request: SharedCatalogRequest = {
      ...(after ?? { after: '', epoch: '0', changeSeq: '0' }),
      limit: 32,
    };
    try {
      const page = await api.loadSharedCatalogPage(request);
      if (disposed) return;
      sessions?.observeNodes(page.nodes);
      for (const node of page.nodes) {
        const item = document.createElement('li');
        const name = document.createElement('strong');
        name.textContent = node.name;
        name.title = node.name;
        const detail = document.createElement('span');
        // Do not render markup or turn server-controlled addresses into links.
        const protocol =
          node.protocol === null || node.kind !== 1 ? undefined : catalogProtocols[node.protocol];
        detail.textContent =
          node.kind === 0
            ? 'Folder'
            : [protocol, node.host, node.port, node.username]
                .filter((value) => value != null && value !== '')
                .join(' · ');
        detail.title = detail.textContent;
        const row = document.createElement('div');
        row.className = 'shared-catalog-label';
        row.append(
          catalogIcon(node.kind === 0 ? 'folder' : (protocol ?? 'connection')),
          name,
          detail,
        );
        item.append(row);
        const actions = document.createElement('div');
        actions.className = 'shared-catalog-actions';
        if (sessions && node.kind === 1) {
          const mode = sharedConnectionMode(node);
          const options: SharedConnectionMode[] =
            node.canUse && (node.protocol === null || mode === 'terminal')
              ? ['terminal', 'sftp']
              : mode
                ? [mode]
                : [];
          if (options.length) {
            for (const mode of options) {
              const icon = mode === 'web' ? 'web' : mode === 'sftp' ? 'files' : 'connect';
              const text = { web: 'Open browser', files: 'Files', connect: 'Connect' }[icon];
              const connect = catalogButton(icon, text, `${text} · ${node.name}`);
              connect.onclick = () => {
                if (!disposed && item.isConnected)
                  sessions.connect(
                    node,
                    node.protocol === null && mode === 'terminal' ? undefined : mode,
                  );
              };
              actions.append(connect);
            }
          } else {
            const access = document.createElement('span');
            access.className = 'shared-catalog-access';
            access.textContent = node.canUse ? 'This protocol is not available yet.' : 'View only';
            actions.append(access);
          }
        }
        if (
          openCredential &&
          node.kind === 1 &&
          node.canUse &&
          (node.protocol === null || [0, 1, 6, 7].includes(node.protocol))
        ) {
          const button = catalogButton(
            'credential',
            'My credential…',
            'My credential for ' + node.name,
          );
          button.onclick = async () => {
            if (disposed || button.disabled || !item.isConnected) return;
            button.disabled = true;
            try {
              await openCredential(node.id);
            } catch {
              if (!disposed && item.isConnected)
                setStatus('Could not open the credential settings for this connection.');
            } finally {
              if (!disposed) button.disabled = false;
            }
          };
          actions.append(button);
        }
        const edit = api.editSharedNode;
        if (edit && node.editRevision) {
          const button = catalogButton('edit', 'Edit', 'Edit ' + node.name);
          button.onclick = () => {
            if (disposed || closeEditor || !item.isConnected) return;
            closeEditor = openSharedNodeEditor(
              container,
              node,
              edit,
              (saved) => {
                closeEditor = undefined;
                sessions?.setEditorOpen?.(false);
                if (saved && !disposed) {
                  hintPending = true;
                  if (!busy) void load(null);
                }
              },
              api.loadSharedCatalogPage,
            );
            sessions?.setEditorOpen?.(true);
          };
          actions.append(button);
        }
        const showNotes = api.showVaultNotes;
        if (showNotes && node.notesRevision) {
          const selection = { nodeId: node.id, rowVersion: node.notesRevision };
          const notes = catalogButton('notes', 'Notes', `View stored notes · ${node.name}`);
          notes.onclick = () => {
            if (disposed || !item.isConnected || notes.disabled) return;
            notes.disabled = true;
            void showNotes(selection)
              .catch(() => {
                if (!disposed && item.isConnected) setStatus('Stored notes are unavailable.');
              })
              .finally(() => {
                notes.disabled = false;
              });
          };
          actions.append(notes);
        }
        if (actions.childElementCount > 0) item.append(actions);
        list.append(item);
      }
      cursor = page.next;
      snapshot = { epoch: page.epoch, changeSeq: page.changeSeq };
      next.hidden = cursor === null;
      setStatus(
        page.nodes.length ? `${page.nodes.length} items on this page.` : 'No visible items.',
        !!sessions && cursor === null && page.nodes.length > 0,
      );
    } catch {
      if (!disposed) {
        dispose();
        failed();
      }
    } finally {
      busy = false;
      refresh.disabled = next.disabled = disposed;
      schedule();
    }
  };
  const poll = async () => {
    if (disposed || busy) return;
    hintPending = false;
    busy = true;
    refresh.disabled = next.disabled = true;
    try {
      const changes = await api.loadSharedChanges(snapshot ?? { epoch: '0', changeSeq: '0' });
      if (disposed) return;
      if (
        !snapshot ||
        changes.reset ||
        changes.nodes.length !== 0 ||
        changes.epoch !== snapshot.epoch ||
        changes.changeSeq !== snapshot.changeSeq
      ) {
        busy = false;
        await load(null);
      }
    } catch {
      if (!disposed) {
        dispose();
        failed();
      }
    } finally {
      busy = false;
      refresh.disabled = next.disabled = disposed;
      schedule();
    }
  };
  refresh.onclick = () => {
    void load(null);
  };
  next.onclick = () => {
    if (cursor) void load(cursor);
  };
  container.replaceChildren(header, status, list, next);
  function dispose() {
    disposed = true;
    closeEditor?.();
    cursor = null;
    snapshot = null;
    clearTimeout(timer);
    unsubscribe?.();
    unsubscribe = undefined;
    hintPending = false;
    list.replaceChildren();
    status.textContent = '';
    refresh.disabled = next.disabled = true;
    container.replaceChildren();
  }
  unsubscribe = api.onSharedCatalogChanged(() => {
    if (disposed) return;
    hintPending = true;
    if (!busy) schedule();
  });
  void poll();
  return dispose;
}
