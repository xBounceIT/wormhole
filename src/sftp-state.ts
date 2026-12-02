export type SftpPaneState = {
  status: 'opening' | 'ready' | 'failed';
  path: string;
  previousPath?: string;
  entries: WormholeSftpEntry[];
  truncated: boolean;
  quickPaths?: WormholeSftpQuickPath[];
  error?: string;
  requestId?: string;
};

export type SftpSortColumn = 'name' | 'size' | 'modified';

export const sftpVirtualRowHeight = 28;
const sftpVirtualWindowRows = 8;

export function sftpVirtualScrollAnchor(scrollTop: number): number {
  const safeScrollTop = Number.isFinite(scrollTop) ? Math.max(0, scrollTop) : 0;
  const windowHeight = sftpVirtualRowHeight * sftpVirtualWindowRows;
  return Math.floor(safeScrollTop / windowHeight) * windowHeight;
}

export function sftpVisibleEntryRange(
  entryCount: number,
  scrollTop: number,
  viewportHeight: number,
): { start: number; end: number } {
  const count = Math.max(0, entryCount);
  const firstVisible = Math.floor(sftpVirtualScrollAnchor(scrollTop) / sftpVirtualRowHeight);
  const visibleCount = Math.max(1, Math.ceil(viewportHeight / sftpVirtualRowHeight));
  return {
    start: Math.max(0, firstVisible - sftpVirtualWindowRows),
    end: Math.min(count, firstVisible + visibleCount + sftpVirtualWindowRows),
  };
}

function compareSftpValues(left: number, right: number): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

function compareSftpNames(left: string, right: string): number {
  const insensitiveLeft = left.toLowerCase();
  const insensitiveRight = right.toLowerCase();
  if (insensitiveLeft < insensitiveRight) return -1;
  if (insensitiveLeft > insensitiveRight) return 1;
  if (left < right) return -1;
  if (left > right) return 1;
  return 0;
}

function sftpModifiedTime(value?: string): number {
  if (!value) return 0;
  const time = new Date(value).getTime();
  return Number.isNaN(time) ? 0 : time;
}

type SftpSortableEntry = {
  name: string;
  isDirectory: boolean;
  size?: number;
  lastModifiedUtc?: string;
};

export function compareSftpEntries(
  left: SftpSortableEntry,
  right: SftpSortableEntry,
  sortColumn: SftpSortColumn,
  sortAscending: boolean,
): number {
  if (left.isDirectory !== right.isDirectory) return left.isDirectory ? -1 : 1;

  const primary =
    sortColumn === 'size'
      ? compareSftpValues(left.size ?? 0, right.size ?? 0)
      : sortColumn === 'modified'
        ? compareSftpValues(
            sftpModifiedTime(left.lastModifiedUtc),
            sftpModifiedTime(right.lastModifiedUtc),
          )
        : compareSftpNames(left.name, right.name);
  if (primary !== 0) return sortAscending ? primary : -primary;

  // WinUI keeps the name tie-breaker ascending even when the primary column is descending.
  return compareSftpNames(left.name, right.name);
}

export type SftpRefreshRequest = {
  id: string;
  pane: 'local' | 'remote';
  path: string;
};

export type SftpRefreshRequests = Partial<Record<'local' | 'remote', SftpRefreshRequest>>;

function matchesSftpRequest(
  state: Pick<SftpBrowserState, 'requestId'>,
  requestId?: string,
): boolean {
  return requestId === undefined ? state.requestId === undefined : state.requestId === requestId;
}

export function pruneSftpSelection(
  selected: Set<string>,
  visiblePaths: ReadonlySet<string>,
): Set<string> {
  const next = new Set([...selected].filter((path) => visiblePaths.has(path)));
  if (next.size === selected.size && [...selected].every((path) => next.has(path))) {
    return selected;
  }
  return next;
}

export function nextSftpSelection(
  selected: ReadonlySet<string>,
  visiblePaths: readonly string[],
  targetPath: string,
  anchorPath: string | undefined,
  modifiers: { extend: boolean; toggle: boolean },
): { selected: Set<string>; anchorPath: string | undefined } {
  const visible = new Set(visiblePaths);
  const next = new Set([...selected].filter((path) => visible.has(path)));
  const targetIndex = visiblePaths.indexOf(targetPath);
  if (targetIndex < 0) return { selected: next, anchorPath: undefined };

  const validAnchor = anchorPath && visible.has(anchorPath) ? anchorPath : undefined;
  const rangeAnchor = validAnchor ?? next.values().next().value;
  if (modifiers.extend && next.size > 0 && rangeAnchor) {
    const anchorIndex = visiblePaths.indexOf(rangeAnchor);
    if (anchorIndex >= 0) {
      const [from, to] =
        anchorIndex < targetIndex ? [anchorIndex, targetIndex] : [targetIndex, anchorIndex];
      for (const path of visiblePaths.slice(from, to + 1)) next.add(path);
      return { selected: next, anchorPath: rangeAnchor };
    }
  }

  if (modifiers.toggle) {
    if (next.has(targetPath)) next.delete(targetPath);
    else next.add(targetPath);
  } else {
    next.clear();
    next.add(targetPath);
  }
  return { selected: next, anchorPath: targetPath };
}

export function nextSftpOperationRefreshRequests(
  current: SftpRefreshRequests | undefined,
  operation: SftpRefreshRequest & { error?: string },
): SftpRefreshRequests | undefined {
  // A failed operation does not own the refresh slot. Another operation in the same pane may
  // have succeeded first, and clearing its request would leave the UI showing stale entries.
  if (operation.error) return current;
  return { ...current, [operation.pane]: operation };
}

export function nextSftpTransferRefreshRequests(
  current: SftpRefreshRequests | undefined,
  transferId: string,
  destination: SftpTransferDestination | undefined,
  activePath: string | undefined,
): SftpRefreshRequests | undefined {
  if (!destination || activePath !== destination.path) return current;
  return {
    ...current,
    [destination.pane]: {
      id: transferId,
      pane: destination.pane,
      path: activePath,
    },
  };
}

export function shouldRefreshSftpPane(
  state: Pick<SftpBrowserState, 'path' | 'local'>,
  request: SftpRefreshRequest,
): boolean {
  const activePath = request.pane === 'local' ? state.local?.path : state.path;
  return activePath === request.path;
}

export type SftpTransferRow = {
  transferId: string;
  itemId: string;
  direction: 'local-to-remote' | 'remote-to-local' | 'local-to-local';
  displayName: string;
  expectedBytes: number;
  bytesTransferred: number;
  state: 'running' | 'progress' | 'completed' | 'failed' | 'cancelled';
  error?: string;
};

export type SftpConflict = {
  transferId: string;
  itemId: string;
  direction: 'local-to-remote' | 'remote-to-local' | 'local-to-local';
  displayName: string;
  path: string;
  incomingSize: number;
  existingSize: number;
  existingIsDirectory: boolean;
};

export type SftpTransferDestination = {
  pane: 'local' | 'remote';
  path: string;
};

export type SftpBrowserState = {
  status: 'opening' | 'ready' | 'failed' | 'closing';
  path: string;
  previousPath?: string;
  entries: WormholeSftpEntry[];
  truncated: boolean;
  error?: string;
  requestId?: string;
  local?: SftpPaneState;
  transfers?: SftpTransferRow[];
  conflict?: SftpConflict;
  transferError?: string;
  transferErrorTransferId?: string;
  pendingTransfers?: Record<string, SftpTransferDestination & { preparing: boolean }>;
  knownOperationIds?: Record<string, true>;
  treeRevisions?: Partial<Record<'local' | 'remote', string>>;
  refreshRequests?: SftpRefreshRequests;
};

export function applySftpTransferEvent(
  browser: SftpBrowserState,
  event: Extract<WormholeSshEvent, { type: 'sftp.conflict' | 'sftp.transfer' }>,
): SftpBrowserState {
  const { transferId } = event;
  const pending = browser.pendingTransfers;
  const destination = pending?.[transferId];
  if (!pending || !destination || browser.status === 'closing') return browser;

  const active = destination.preparing
    ? { ...pending, [transferId]: { ...destination, preparing: false } }
    : pending;
  if (event.type === 'sftp.conflict') {
    return { ...browser, pendingTransfers: active, conflict: event };
  }
  if (
    event.transferState === 'batch-completed' ||
    event.transferState === 'batch-cancelled' ||
    event.transferState === 'batch-failed'
  ) {
    const { [transferId]: _, ...remaining } = pending;
    const failed = event.transferState === 'batch-failed';
    const currentPath = destination.pane === 'local' ? browser.local?.path : browser.path;
    return {
      ...browser,
      pendingTransfers: remaining,
      treeRevisions: { ...browser.treeRevisions, [destination.pane]: transferId },
      refreshRequests: nextSftpTransferRefreshRequests(
        browser.refreshRequests,
        transferId,
        destination,
        currentPath,
      ),
      conflict: browser.conflict?.transferId === transferId ? undefined : browser.conflict,
      transfers:
        event.transferState === 'batch-completed'
          ? browser.transfers
          : settleSftpTransferRows(
              browser.transfers ?? [],
              transferId,
              failed ? 'failed' : 'cancelled',
              failed ? event.error : undefined,
            ),
      ...updateSftpTransferError(browser, transferId, failed ? event.error : undefined),
    };
  }

  const { itemId, direction, displayName } = event;
  if (!itemId || !direction || !displayName) return browser;
  const transfers = [...(browser.transfers ?? [])];
  const index = transfers.findIndex(
    (row) => row.transferId === transferId && row.itemId === itemId,
  );
  const previous = transfers[index];
  const row: SftpTransferRow = {
    transferId,
    itemId,
    direction,
    displayName,
    expectedBytes: event.expectedBytes ?? previous?.expectedBytes ?? 0,
    bytesTransferred: event.bytesTransferred ?? previous?.bytesTransferred ?? 0,
    state: event.transferState,
    error: event.error,
  };
  if (index >= 0) transfers[index] = row;
  else transfers.push(row);
  return {
    ...browser,
    transfers,
    pendingTransfers: active,
    ...updateSftpTransferError(browser, transferId),
    conflict:
      browser.conflict?.transferId === transferId &&
      browser.conflict.itemId === itemId &&
      row.state !== 'failed'
        ? undefined
        : browser.conflict,
  };
}

export function updateSftpTransferError(
  state: Pick<SftpBrowserState, 'transferError' | 'transferErrorTransferId'>,
  transferId: string,
  error?: string,
): Pick<SftpBrowserState, 'transferError' | 'transferErrorTransferId'> {
  if (error !== undefined) {
    return { transferError: error, transferErrorTransferId: transferId };
  }
  if (state.transferErrorTransferId !== transferId) {
    return {
      transferError: state.transferError,
      transferErrorTransferId: state.transferErrorTransferId,
    };
  }
  return { transferError: undefined, transferErrorTransferId: undefined };
}

export function settleSftpTransferRows(
  transfers: SftpTransferRow[],
  transferId: string,
  state: 'failed' | 'cancelled',
  error?: string,
): SftpTransferRow[] {
  return transfers.map((transfer) =>
    transfer.transferId === transferId && !isSftpTransferTerminal(transfer.state)
      ? { ...transfer, state, error: error ?? transfer.error }
      : transfer,
  );
}

export function removeSftpTransferRow(
  transfers: SftpTransferRow[],
  transferId: string,
  itemId: string,
): SftpTransferRow[] {
  return transfers.filter(
    (transfer) => transfer.transferId !== transferId || transfer.itemId !== itemId,
  );
}

export function sftpTransferItemKey(transferId: string, itemId: string): string {
  return `${transferId}\u0000${itemId}`;
}

export function shouldApplySftpReady(
  state: SftpBrowserState,
  path: string,
  requestId?: string,
): boolean {
  return (
    state.status !== 'closing' &&
    matchesSftpRequest(state, requestId) &&
    (requestId !== undefined || !state.path || state.path === path)
  );
}

export function shouldApplySftpError(
  state: SftpBrowserState,
  path?: string,
  requestId?: string,
): boolean {
  return (
    state.status !== 'closing' &&
    matchesSftpRequest(state, requestId) &&
    (requestId !== undefined ||
      (path === undefined ? state.path === '' : !state.path || state.path === path))
  );
}

export function shouldApplySftpFailure(
  state: SftpBrowserState | undefined,
  requestId: number,
  activeRequestId: number | undefined,
): state is SftpBrowserState {
  return state !== undefined && state.status !== 'closing' && activeRequestId === requestId;
}

export function shouldFinishSftpClose(
  state: SftpBrowserState | undefined,
  requestId: number,
  activeRequestId: number | undefined,
): boolean {
  return state?.status === 'closing' && activeRequestId === requestId;
}

export function shouldApplySftpClosed(state: SftpBrowserState | undefined): boolean {
  return state?.status === 'closing';
}

export function parentSftpPath(path: string): string {
  if (!path || path === '/') return '/';
  const withoutTrailingSlash = path.endsWith('/') ? path.slice(0, -1) : path;
  const separator = withoutTrailingSlash.lastIndexOf('/');
  return separator <= 0 ? '/' : withoutTrailingSlash.slice(0, separator);
}

export function parentLocalSftpPath(path: string): string {
  if (!path) return '';
  if (path.startsWith('/')) return parentSftpPath(path);
  const normalized = path.replaceAll('/', '\\').replace(/[\\]+$/, '');
  if (/^[A-Za-z]:$/.test(normalized)) return `${normalized}\\`;
  if (/^[A-Za-z]:\\$/.test(path)) return path;
  if (/^\\\\[^\\]+\\[^\\]+$/.test(normalized)) return normalized;
  const separator = normalized.lastIndexOf('\\');
  if (separator < 0) return normalized;
  if (separator === 0) return '\\';
  if (separator === 2 && /^[A-Za-z]:/.test(normalized)) return `${normalized.slice(0, 3)}`;
  return normalized.slice(0, separator) || '\\';
}

export function isLocalSftpPathRoot(path: string): boolean {
  if (!path) return true;
  if (path.startsWith('/')) return /^\/+$/u.test(path);
  const normalized = path.replaceAll('/', '\\').replace(/[\\]+$/, '');
  return (
    /^[A-Za-z]:$/.test(normalized) ||
    /^\\\\[^\\]+\\[^\\]+$/.test(normalized) ||
    parentLocalSftpPath(path) === path
  );
}

type LocalSftpPathStyle = 'posix' | 'windows';

function localSftpPathStyle(path: string): LocalSftpPathStyle | undefined {
  if (path.startsWith('/')) return 'posix';
  return /^(?:[A-Za-z]:[\\/]|\\\\)/.test(path) ? 'windows' : undefined;
}

export function isValidSftpNameInput(
  name: string,
  pane: 'local' | 'remote',
  currentPath: string,
): boolean {
  if (
    name.length === 0 ||
    name === '.' ||
    name === '..' ||
    name.includes('/') ||
    name.includes(String.fromCharCode(0))
  ) {
    return false;
  }
  if (pane === 'local' && localSftpPathStyle(currentPath) === 'posix') return true;
  if (name.includes('\\')) return false;
  return pane === 'remote' || !name.includes(':');
}

export function joinLocalSftpPath(parent: string, name: string): string {
  const style = localSftpPathStyle(parent);
  const separator =
    style === 'posix' || (style === 'windows' && !parent.includes('\\')) ? '/' : '\\';
  return parent.endsWith('\\') || parent.endsWith('/')
    ? `${parent}${name}`
    : `${parent}${separator}${name}`;
}

function normalizeLocalContainmentPath(path: string, style: LocalSftpPathStyle): string {
  if (style === 'posix') return path === '/' ? path : path.replace(/\/+$/, '');
  const normalized = path.replaceAll('/', '\\');
  const withoutTrailingSeparators = /^[A-Za-z]:\\$/.test(normalized)
    ? normalized
    : normalized.replace(/[\\]+$/, '');
  return withoutTrailingSeparators.toLowerCase();
}

function localSftpPathContains(
  parent: string,
  candidate: string,
  style: LocalSftpPathStyle,
): boolean {
  const normalizedParent = normalizeLocalContainmentPath(parent, style);
  const normalizedCandidate = normalizeLocalContainmentPath(candidate, style);
  if (normalizedParent === normalizedCandidate) return true;
  const separator = style === 'posix' ? '/' : '\\';
  const prefix = normalizedParent.endsWith(separator)
    ? normalizedParent
    : `${normalizedParent}${separator}`;
  return normalizedCandidate.startsWith(prefix);
}

export function isSftpPathWithin(
  pane: 'local' | 'remote',
  root: string,
  candidate: string,
): boolean {
  const style = pane === 'remote' ? 'posix' : localSftpPathStyle(root);
  if (!root || !candidate || !style || localSftpPathStyle(candidate) !== style) return false;
  return localSftpPathContains(root, candidate, style);
}

export function isInvalidLocalSftpDropDestination(
  destination: string,
  items: readonly { sourcePath: string; name: string; isDirectory: boolean }[],
): boolean {
  const style = localSftpPathStyle(destination);
  if (!style) return false;
  for (const item of items) {
    if (localSftpPathStyle(item.sourcePath) !== style) continue;
    const target = joinLocalSftpPath(destination, item.name);
    if (localSftpPathContains(item.sourcePath, target, style)) return true;
    if (item.isDirectory && localSftpPathContains(item.sourcePath, destination, style)) return true;
  }
  return false;
}

export function isSftpTransferTerminal(state: SftpTransferRow['state']): boolean {
  return state === 'completed' || state === 'failed' || state === 'cancelled';
}
