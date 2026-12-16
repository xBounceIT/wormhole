import assert from 'node:assert/strict';
import test from 'node:test';
import { treeContextMenuItems } from '../electron/tree-context-menu.ts';
import { hasOpenOverlay, updateOpenOverlayIds } from '../src/native-surface-overlay-state.ts';

test('native surfaces stay hidden until every renderer overlay closes', () => {
  const none = new Set<string>();
  const firstOpen = updateOpenOverlayIds(none, 'connection-menu', true);
  const bothOpen = updateOpenOverlayIds(firstOpen, 'session-menu', true);
  const secondOnly = updateOpenOverlayIds(bothOpen, 'connection-menu', false);
  const closed = updateOpenOverlayIds(secondOnly, 'session-menu', false);

  assert.equal(hasOpenOverlay(none), false);
  assert.equal(hasOpenOverlay(firstOpen), true);
  assert.equal(hasOpenOverlay(bothOpen), true);
  assert.equal(hasOpenOverlay(secondOnly), true);
  assert.equal(hasOpenOverlay(closed), false);
  assert.deepEqual([...bothOpen], ['connection-menu', 'session-menu']);
});

test('duplicate overlay notifications are idempotent and do not mutate prior state', () => {
  const initial = new Set(['connection-menu']);
  const reopened = updateOpenOverlayIds(initial, 'connection-menu', true);
  const missingClosed = updateOpenOverlayIds(reopened, 'missing-menu', false);

  assert.deepEqual([...initial], ['connection-menu']);
  assert.deepEqual([...reopened], ['connection-menu']);
  assert.deepEqual([...missingClosed], ['connection-menu']);
  assert.notEqual(reopened, initial);
});

test('workspace tree menu actions are specific to each surface', () => {
  assert.deepEqual(
    treeContextMenuItems('connection').flatMap((item) => item?.action ?? []),
    ['new-folder', 'new-connection', 'show-credentials', 'duplicate', 'edit', 'delete'],
  );
  assert.deepEqual(
    treeContextMenuItems('folder').flatMap((item) => item?.action ?? []),
    ['new-folder', 'new-connection', 'edit', 'delete'],
  );
  assert.deepEqual(
    treeContextMenuItems('background').flatMap((item) => item?.action ?? []),
    ['new-folder', 'new-connection'],
  );
  assert.deepEqual(
    treeContextMenuItems('bookmark').flatMap((item) => (item ? [item.label] : [])),
    ['New folder', 'New connection', 'Edit bookmark', 'Remove bookmark'],
  );
});
