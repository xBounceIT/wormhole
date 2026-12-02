import assert from 'node:assert/strict';
import test from 'node:test';

import {
  applySftpTransferEvent,
  type SftpBrowserState,
  compareSftpEntries,
  isSftpTransferTerminal,
  isLocalSftpPathRoot,
  isInvalidLocalSftpDropDestination,
  isValidSftpNameInput,
  joinLocalSftpPath,
  nextSftpOperationRefreshRequests,
  nextSftpSelection,
  nextSftpTransferRefreshRequests,
  parentLocalSftpPath,
  parentSftpPath,
  pruneSftpSelection,
  removeSftpTransferRow,
  settleSftpTransferRows,
  sftpVirtualScrollAnchor,
  sftpVisibleEntryRange,
  sftpTransferItemKey,
  shouldApplySftpClosed,
  shouldApplySftpError,
  shouldApplySftpFailure,
  shouldApplySftpReady,
  shouldFinishSftpClose,
  shouldRefreshSftpPane,
  updateSftpTransferError,
} from '../src/sftp-state.ts';
import {
  externalSftpTransferItems,
  hasSftpDragPayload,
  sftpDragDataType,
} from '../src/sftp-dnd.ts';

test('only registered batches update the queue, settle their own rows and refresh their destination', () => {
  const browser: SftpBrowserState = {
    status: 'ready',
    path: '/other',
    entries: [],
    truncated: false,
    pendingTransfers: {
      first: { pane: 'remote', path: '/target', preparing: true },
      next: { pane: 'local', path: '/downloads', preparing: true },
    },
  };
  const base = {
    sessionId: 'native',
    transferId: 'first',
    itemId: 'file',
    direction: 'local-to-remote',
    displayName: 'report',
  } as const;
  const conflict = applySftpTransferEvent(browser, {
    ...base,
    type: 'sftp.conflict',
    path: '/target/report',
    incomingSize: 8,
    existingSize: 4,
    existingIsDirectory: false,
  });
  assert.equal(conflict.pendingTransfers?.first.preparing, false);
  assert.equal(conflict.conflict?.itemId, 'file');
  const progress = {
    ...base,
    type: 'sftp.transfer',
    transferState: 'progress',
    bytesTransferred: 4,
    expectedBytes: 8,
  } as const;
  const active = applySftpTransferEvent(conflict, progress);
  assert.equal(active.conflict, undefined);
  assert.equal(active.transfers?.[0].bytesTransferred, 4);
  for (const [transferState, rowState] of [
    ['batch-failed', 'failed'],
    ['batch-cancelled', 'cancelled'],
  ] as const) {
    const finished = applySftpTransferEvent(active, {
      ...base,
      type: 'sftp.transfer',
      transferState,
      error: transferState === 'batch-failed' ? 'Sharing violation' : undefined,
    });
    assert.deepEqual(Object.keys(finished.pendingTransfers!), ['next']);
    assert.equal(finished.pendingTransfers?.next.preparing, true);
    assert.equal(finished.transfers?.[0].state, rowState);
    assert.deepEqual(finished.treeRevisions, { remote: 'first' });
    assert.equal(finished.refreshRequests, undefined, 'The user has navigated away');
    assert.equal(applySftpTransferEvent(finished, progress), finished, 'Late events are ignored');
  }
});

function entry(
  name: string,
  options: { directory?: boolean; size?: number; modified?: string } = {},
) {
  return {
    name,
    fullPath: `/home/operator/${name}`,
    isDirectory: options.directory ?? false,
    isSymbolicLink: false,
    size: options.size ?? 0,
    lastModifiedUtc: options.modified,
  };
}

const readyState = {
  status: 'ready' as const,
  path: '/home/operator',
  entries: [],
  truncated: false,
};

test('SFTP ignores a ready event for an older requested path', () => {
  assert.equal(
    shouldApplySftpReady({ ...readyState, status: 'opening', path: '/tmp' }, '/home'),
    false,
  );
  assert.equal(
    shouldApplySftpReady({ ...readyState, status: 'opening', path: '/tmp' }, '/tmp'),
    true,
  );
  assert.equal(shouldApplySftpReady({ ...readyState, status: 'opening', path: '' }, '/home'), true);
});

test('SFTP drag-over accepts protected custom and Explorer file payload types', () => {
  assert.equal(hasSftpDragPayload([sftpDragDataType]), true);
  assert.equal(hasSftpDragPayload(['Files']), true);
  assert.equal(hasSftpDragPayload(['text/plain']), false);
});

test('SFTP resolves absolute paths for files dragged from the operating system', () => {
  const file = { name: 'report.txt', size: 12 } as File;
  const directory = { name: 'archive', size: 0 } as File;
  const items = [
    { kind: 'string' },
    { kind: 'file', webkitGetAsEntry: () => ({ isDirectory: false }) },
    { kind: 'file', webkitGetAsEntry: () => ({ isDirectory: true }) },
  ] as DataTransferItem[];

  assert.deepEqual(
    externalSftpTransferItems([file, directory], items, (candidate) =>
      candidate === file ? 'C:\\Users\\operator\\report.txt' : 'C:\\Users\\operator\\archive',
    ),
    [
      {
        sourcePath: 'C:\\Users\\operator\\report.txt',
        name: 'report.txt',
        isDirectory: false,
        size: 12,
      },
      {
        sourcePath: 'C:\\Users\\operator\\archive',
        name: 'archive',
        isDirectory: true,
        size: 0,
      },
    ],
  );
});

test('SFTP skips external files whose native path cannot be resolved', () => {
  const missing = { name: 'missing.txt', size: 1 } as File;
  const rejected = { name: 'rejected.txt', size: 2 } as File;
  assert.deepEqual(
    externalSftpTransferItems([missing], [], () => ''),
    [],
  );
  assert.deepEqual(
    externalSftpTransferItems([rejected], [], () => {
      throw new Error('not a native file');
    }),
    [],
  );
});

test('SFTP ignores a ready event for an older request at the same path', () => {
  const state = { ...readyState, status: 'opening' as const, requestId: 'remote-2' };
  assert.equal(shouldApplySftpReady(state, '/home/operator', 'remote-1'), false);
  assert.equal(shouldApplySftpReady(state, '/home/operator', 'remote-2'), true);
});

test('scoped SFTP responses may return a canonical path', () => {
  const state = {
    ...readyState,
    status: 'opening' as const,
    path: '/home/../tmp',
    requestId: 'remote-3',
  };
  assert.equal(shouldApplySftpReady(state, '/tmp', 'remote-3'), true);
  assert.equal(shouldApplySftpError(state, '/tmp', 'remote-3'), true);
});

test('SFTP ignores events after the browser starts closing', () => {
  const closing = { ...readyState, status: 'closing' as const };
  assert.equal(shouldApplySftpReady(closing, '/home/operator'), false);
  assert.equal(shouldApplySftpError(closing, '/home/operator'), false);
});

test('SFTP error events are scoped to the active requested path', () => {
  assert.equal(shouldApplySftpError({ ...readyState, status: 'opening' }, '/other'), false);
  assert.equal(shouldApplySftpError({ ...readyState, status: 'opening' }, '/home/operator'), true);
  assert.equal(shouldApplySftpError({ ...readyState, status: 'opening' }), false);
  assert.equal(
    shouldApplySftpError({ ...readyState, status: 'opening', path: '' }, '/other'),
    true,
  );
});

test('SFTP errors are ignored when their request is older than the active request', () => {
  const state = { ...readyState, status: 'opening' as const, requestId: 'remote-2' };
  assert.equal(shouldApplySftpError(state, '/home/operator', 'remote-1'), false);
  assert.equal(shouldApplySftpError(state, '/home/operator', 'remote-2'), true);
  assert.equal(shouldApplySftpError(state, '/home/operator'), false);
});

test('unscoped SFTP ready events cannot overwrite a request-scoped browser', () => {
  const state = { ...readyState, status: 'opening' as const, requestId: 'remote-2' };
  assert.equal(shouldApplySftpReady(state, '/home/operator'), false);
  assert.equal(shouldApplySftpReady(state, '/home/operator', 'remote-2'), true);
});

test('late SFTP promise failures cannot mutate a newer browser request', () => {
  assert.equal(shouldApplySftpFailure(readyState, 2, 1), false);
  assert.equal(shouldApplySftpFailure(undefined, 2, 2), false);
  assert.equal(shouldApplySftpFailure({ ...readyState, status: 'closing' }, 2, 2), false);
  assert.equal(shouldApplySftpFailure(readyState, 2, 2), true);
});

test('an active close can finish on a backend error, but not an old close', () => {
  const closing = { ...readyState, status: 'closing' as const };
  assert.equal(shouldFinishSftpClose(closing, 2, 2), true);
  assert.equal(shouldFinishSftpClose(closing, 2, 1), false);
  assert.equal(shouldFinishSftpClose(readyState, 2, 2), false);
});

test('a closed event only completes the browser that is actually closing', () => {
  assert.equal(shouldApplySftpClosed(readyState), false);
  assert.equal(shouldApplySftpClosed({ ...readyState, status: 'opening' }), false);
  assert.equal(shouldApplySftpClosed({ ...readyState, status: 'closing' }), true);
});

test('SFTP parent navigation stays within absolute POSIX paths', () => {
  assert.equal(parentSftpPath(''), '/');
  assert.equal(parentSftpPath('/'), '/');
  assert.equal(parentSftpPath('/home'), '/');
  assert.equal(parentSftpPath('/home/operator/'), '/home');
});

test('local SFTP parent navigation preserves Windows roots', () => {
  assert.equal(parentLocalSftpPath(''), '');
  assert.equal(parentLocalSftpPath('C:\\'), 'C:\\');
  assert.equal(parentLocalSftpPath('C:\\Users\\operator'), 'C:\\Users');
  assert.equal(parentLocalSftpPath('C:\\Users\\operator\\'), 'C:\\Users');
  assert.equal(parentLocalSftpPath('\\\\server\\share'), '\\\\server\\share');
  assert.equal(parentLocalSftpPath('\\\\server\\share\\'), '\\\\server\\share');
  assert.equal(parentLocalSftpPath('\\\\server\\share\\folder'), '\\\\server\\share');
});

test('local SFTP navigation preserves POSIX separators and roots', () => {
  assert.equal(parentLocalSftpPath('/'), '/');
  assert.equal(parentLocalSftpPath('/home'), '/');
  assert.equal(parentLocalSftpPath('/home/operator'), '/home');
  assert.equal(parentLocalSftpPath('/home/operator/'), '/home');
  assert.equal(isLocalSftpPathRoot('/'), true);
  assert.equal(isLocalSftpPathRoot('///'), true);
  assert.equal(isLocalSftpPathRoot('/home'), false);
  assert.equal(isLocalSftpPathRoot('C:\\'), true);
  assert.equal(isLocalSftpPathRoot('\\\\server\\share'), true);
});

test('local SFTP path joins preserve the native path style', () => {
  assert.equal(joinLocalSftpPath('/home/operator', 'file.txt'), '/home/operator/file.txt');
  assert.equal(joinLocalSftpPath('/', 'file.txt'), '/file.txt');
  assert.equal(
    joinLocalSftpPath('C:\\Users\\operator', 'file.txt'),
    'C:\\Users\\operator\\file.txt',
  );
  assert.equal(joinLocalSftpPath('C:/Users/operator', 'file.txt'), 'C:/Users/operator/file.txt');
});

test('SFTP name input follows the pane path style', () => {
  assert.equal(isValidSftpNameInput('report:2026.txt', 'local', '/home/operator'), true);
  assert.equal(isValidSftpNameInput('report\\2026.txt', 'local', '/home/operator'), true);
  assert.equal(isValidSftpNameInput('report:2026.txt', 'local', 'C:\\Users\\operator'), false);
  assert.equal(isValidSftpNameInput('report\\2026.txt', 'local', 'C:\\Users\\operator'), false);
  assert.equal(isValidSftpNameInput('report:2026.txt', 'remote', '/home/operator'), true);
  assert.equal(isValidSftpNameInput('report\\2026.txt', 'remote', '/home/operator'), false);
  assert.equal(isValidSftpNameInput('nested/report.txt', 'local', '/home/operator'), false);
  assert.equal(isValidSftpNameInput('bad\u0000name', 'local', '/home/operator'), false);
});

test('local SFTP drops reject self-copy on POSIX and Windows paths', () => {
  const posixDirectory = {
    sourcePath: '/home/operator/project',
    name: 'project',
    isDirectory: true,
  };
  assert.equal(isInvalidLocalSftpDropDestination('/home/operator', [posixDirectory]), true);
  assert.equal(
    isInvalidLocalSftpDropDestination('/home/operator/project/child', [posixDirectory]),
    true,
  );
  assert.equal(isInvalidLocalSftpDropDestination('/home/operator/target', [posixDirectory]), false);
  assert.equal(
    isInvalidLocalSftpDropDestination('/home/operator/project', [
      { ...posixDirectory, sourcePath: '/home/operator/Project' },
    ]),
    false,
  );

  const windowsDirectory = {
    sourcePath: 'C:\\Users\\operator\\Project',
    name: 'Project',
    isDirectory: true,
  };
  assert.equal(isInvalidLocalSftpDropDestination('c:\\users\\operator', [windowsDirectory]), true);
  assert.equal(
    isInvalidLocalSftpDropDestination('C:\\Users\\operator\\Project\\child', [windowsDirectory]),
    true,
  );
  assert.equal(
    isInvalidLocalSftpDropDestination('C:\\Users\\operator\\target', [windowsDirectory]),
    false,
  );
});

test('SFTP transfer terminal states are stable for queue cleanup', () => {
  assert.equal(isSftpTransferTerminal('running'), false);
  assert.equal(isSftpTransferTerminal('progress'), false);
  assert.equal(isSftpTransferTerminal('completed'), true);
  assert.equal(isSftpTransferTerminal('failed'), true);
  assert.equal(isSftpTransferTerminal('cancelled'), true);
});

test('SFTP transfer errors stay attached to their originating batch', () => {
  const failed = updateSftpTransferError({}, 'transfer-a', 'permission denied');
  assert.deepEqual(failed, {
    transferError: 'permission denied',
    transferErrorTransferId: 'transfer-a',
  });
  assert.deepEqual(updateSftpTransferError(failed, 'transfer-b'), failed);
  assert.deepEqual(updateSftpTransferError(failed, 'transfer-a'), {
    transferError: undefined,
    transferErrorTransferId: undefined,
  });
});

test('batch failures terminalize every unfinished row for that transfer', () => {
  assert.deepEqual(
    settleSftpTransferRows(
      [
        {
          transferId: 'transfer-a',
          itemId: 'item-1',
          direction: 'local-to-remote',
          displayName: 'first.txt',
          expectedBytes: 10,
          bytesTransferred: 4,
          state: 'progress',
        },
        {
          transferId: 'transfer-a',
          itemId: 'item-2',
          direction: 'local-to-remote',
          displayName: 'second.txt',
          expectedBytes: 10,
          bytesTransferred: 0,
          state: 'running',
        },
        {
          transferId: 'transfer-a',
          itemId: 'item-3',
          direction: 'local-to-remote',
          displayName: 'done.txt',
          expectedBytes: 10,
          bytesTransferred: 10,
          state: 'completed',
        },
      ],
      'transfer-a',
      'failed',
      'destination unavailable',
    ),
    [
      {
        transferId: 'transfer-a',
        itemId: 'item-1',
        direction: 'local-to-remote',
        displayName: 'first.txt',
        expectedBytes: 10,
        bytesTransferred: 4,
        state: 'failed',
        error: 'destination unavailable',
      },
      {
        transferId: 'transfer-a',
        itemId: 'item-2',
        direction: 'local-to-remote',
        displayName: 'second.txt',
        expectedBytes: 10,
        bytesTransferred: 0,
        state: 'failed',
        error: 'destination unavailable',
      },
      {
        transferId: 'transfer-a',
        itemId: 'item-3',
        direction: 'local-to-remote',
        displayName: 'done.txt',
        expectedBytes: 10,
        bytesTransferred: 10,
        state: 'completed',
      },
    ],
  );
});

test('failed SFTP operations preserve pane refresh requests', () => {
  const pending = { local: { id: 'operation-1', pane: 'local' as const, path: 'C:\\Users' } };
  assert.deepEqual(
    nextSftpOperationRefreshRequests(pending, {
      id: 'operation-2',
      pane: 'local',
      path: 'C:\\Users',
      error: 'access denied',
    }),
    pending,
  );
  assert.deepEqual(
    nextSftpOperationRefreshRequests(pending, {
      id: 'operation-3',
      pane: 'local',
      path: 'C:\\Users',
    }),
    { local: { id: 'operation-3', pane: 'local', path: 'C:\\Users' } },
  );
});

test('successful SFTP operations retain refresh requests for both panes', () => {
  assert.deepEqual(
    nextSftpOperationRefreshRequests(
      { local: { id: 'operation-1', pane: 'local', path: 'C:\\Users' } },
      { id: 'operation-2', pane: 'remote', path: '/home/operator' },
    ),
    {
      local: { id: 'operation-1', pane: 'local', path: 'C:\\Users' },
      remote: { id: 'operation-2', pane: 'remote', path: '/home/operator' },
    },
  );
});

test('completed remote downloads refresh only their visible local destination', () => {
  const pending = {
    remote: { id: 'operation-1', pane: 'remote' as const, path: '/home/operator' },
  };
  assert.deepEqual(
    nextSftpTransferRefreshRequests(
      pending,
      'transfer-1',
      { pane: 'local', path: 'C:\\Users\\operator\\Downloads' },
      'C:\\Users\\operator\\Downloads',
    ),
    {
      remote: { id: 'operation-1', pane: 'remote', path: '/home/operator' },
      local: {
        id: 'transfer-1',
        pane: 'local',
        path: 'C:\\Users\\operator\\Downloads',
      },
    },
  );
});

test('completed transfers do not navigate a pane away from its current folder', () => {
  const pending = { local: { id: 'operation-1', pane: 'local' as const, path: 'C:\\Users' } };
  assert.strictEqual(
    nextSftpTransferRefreshRequests(
      pending,
      'transfer-1',
      { pane: 'local', path: 'C:\\Users\\operator\\Downloads' },
      'C:\\Users',
    ),
    pending,
  );
});

test('stale SFTP refresh requests do not navigate a pane back to an old folder', () => {
  assert.equal(
    shouldRefreshSftpPane(
      { ...readyState, local: { ...readyState, path: 'C:\\Users\\operator' } },
      { id: 'transfer-1', pane: 'local', path: 'C:\\Users\\operator\\Downloads' },
    ),
    false,
  );
  assert.equal(
    shouldRefreshSftpPane(
      { ...readyState, local: { ...readyState, path: 'C:\\Users\\operator\\Downloads' } },
      { id: 'transfer-1', pane: 'local', path: 'C:\\Users\\operator\\Downloads' },
    ),
    true,
  );
});

test('visible SFTP selection is pruned when a search hides the row', () => {
  const selected = new Set(['C:\\Users\\operator\\report.txt', 'C:\\Users\\operator\\notes.txt']);
  const next = pruneSftpSelection(selected, new Set(['C:\\Users\\operator\\report.txt']));

  assert.deepEqual([...next], ['C:\\Users\\operator\\report.txt']);
  assert.notStrictEqual(next, selected);
});

test('unchanged SFTP selection preserves its identity', () => {
  const selected = new Set(['C:\\Users\\operator\\report.txt']);
  assert.strictEqual(
    pruneSftpSelection(selected, new Set(['C:\\Users\\operator\\report.txt'])),
    selected,
  );
});

test('SFTP range selection replaces a stale anchor after directory navigation', () => {
  const visible = ['/new/alpha.txt', '/new/bravo.txt', '/new/charlie.txt'];
  const first = nextSftpSelection(new Set(), visible, visible[0], '/old/stale.txt', {
    extend: true,
    toggle: false,
  });
  assert.deepEqual([...first.selected], [visible[0]]);
  assert.equal(first.anchorPath, visible[0]);

  const range = nextSftpSelection(first.selected, visible, visible[2], first.anchorPath, {
    extend: true,
    toggle: false,
  });
  assert.deepEqual([...range.selected], visible);
  assert.equal(range.anchorPath, visible[0]);
});

test('SFTP toggle selection prunes hidden paths before changing the target', () => {
  const visible = ['/home/report.txt', '/home/notes.txt'];
  const next = nextSftpSelection(
    new Set(['/old/hidden.txt', visible[0]]),
    visible,
    visible[0],
    visible[0],
    { extend: false, toggle: true },
  );
  assert.deepEqual([...next.selected], []);
  assert.equal(next.anchorPath, visible[0]);
});

test('SFTP virtual list renders only the viewport and a bounded overscan', () => {
  assert.deepEqual(sftpVisibleEntryRange(4096, 0, 280), { start: 0, end: 18 });
  assert.deepEqual(sftpVisibleEntryRange(4096, 2_000, 280), { start: 56, end: 82 });
  assert.deepEqual(sftpVisibleEntryRange(4, 0, 280), { start: 0, end: 4 });
});

test('SFTP virtual scrolling keeps one stable render window across several rows', () => {
  assert.equal(sftpVirtualScrollAnchor(0), 0);
  assert.equal(sftpVirtualScrollAnchor(223), 0);
  assert.equal(sftpVirtualScrollAnchor(224), 224);
  assert.deepEqual(sftpVisibleEntryRange(4096, 224, 280), sftpVisibleEntryRange(4096, 447, 280));
});

test('SFTP sorting keeps directories first and name ties ascending', () => {
  const entries = [
    entry('zeta.txt', { size: 5 }),
    entry('alpha.txt', { size: 5 }),
    entry('beta.txt', { size: 10 }),
    entry('folder', { directory: true, size: 1 }),
  ];
  entries.sort((left, right) => compareSftpEntries(left, right, 'size', false));

  assert.deepEqual(
    entries.map((candidate) => candidate.name),
    ['folder', 'beta.txt', 'alpha.txt', 'zeta.txt'],
  );
});

test('cancelling one SFTP row preserves the rest of its batch', () => {
  const transfers = [
    {
      transferId: 'transfer-a',
      itemId: 'item-1',
      direction: 'local-to-remote' as const,
      displayName: 'first.txt',
      expectedBytes: 10,
      bytesTransferred: 0,
      state: 'running' as const,
    },
    {
      transferId: 'transfer-a',
      itemId: 'item-2',
      direction: 'local-to-remote' as const,
      displayName: 'second.txt',
      expectedBytes: 10,
      bytesTransferred: 0,
      state: 'running' as const,
    },
  ];
  assert.deepEqual(
    removeSftpTransferRow(transfers, 'transfer-a', 'item-1').map((item) => item.itemId),
    ['item-2'],
  );
  assert.equal(sftpTransferItemKey('transfer-a', 'item-1'), 'transfer-a\u0000item-1');
});
