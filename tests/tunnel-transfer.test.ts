import assert from 'node:assert/strict';
import test from 'node:test';
import {
  parseTunnelTransferRequest,
  parseTunnelTransferResult,
  parseTunnelPreview,
} from '../electron/tunnel-transfer.ts';

const id = 'aaaaaaaa-2222-4333-8444-555555555555';
const password = 'synthetic-passphrase';
const receipt = { count: 1, skipped: 1, relink: 0, credentials: 0 };

test('tunnel transfer IPC bounds the selection and only forwards the password and selected IDs', () => {
  const value = { ids: [id], password, path: '/untrusted', plan: 'untrusted', settings: {} };
  assert.deepEqual(parseTunnelTransferRequest(value, true), { ids: [id], password });
  assert.deepEqual(parseTunnelTransferRequest(value, false), { password });
  for (const ids of [[], [id, id.toUpperCase()], ['bad'], Array(257).fill(id), [null], null]) {
    assert.throws(() => parseTunnelTransferRequest({ ids, password }, true));
  }
  for (const password of ['', ' '.repeat(12), 'short', 'a'.repeat(129), {}, false]) {
    assert.throws(() => parseTunnelTransferRequest({ password }, false));
  }
});

test('preview and receipt project only bounded, non-secret UI fields', () => {
  const item = { kind: 'OpenVPN', name: 'Lab', skip: false, relink: false };
  const plan = 'a'.repeat(64);
  const preview = [item, { ...item, name: 'Other', skip: true }];
  const input = {
    ...receipt,
    plan,
    preview: preview.map((i) => ({ ...i, settings: { password } })),
    password,
  };
  assert.deepEqual(parseTunnelPreview(input), { ...receipt, plan, preview });
  assert.deepEqual(parseTunnelTransferResult(input), receipt);
  for (const error of ['invalid', 'password']) {
    assert.deepEqual(parseTunnelPreview({ error, password }), { error });
  }
  for (const change of [
    { plan: '' },
    { preview: [item] },
    { preview: [item, null] },
    { preview: [item, { ...item, name: 'x'.repeat(257) }] },
    { count: 257 },
    { credentials: 2 },
    { skipped: -1 },
    { relink: 2 },
  ]) {
    assert.throws(() => parseTunnelPreview({ ...input, ...change }));
  }
  assert.throws(() => parseTunnelTransferResult(null));
  assert.throws(() => parseTunnelTransferRequest(null, true));
});
