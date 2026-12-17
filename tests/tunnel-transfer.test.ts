import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import { runInNewContext } from 'node:vm';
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
  for (const ids of [
    [],
    Array(1),
    [id, id.toUpperCase()],
    ['bad'],
    Array(257).fill(id),
    [null],
    null,
  ]) {
    assert.throws(() => parseTunnelTransferRequest({ ids, password }, true));
  }
  const decomposed = 'e\u0301'.repeat(128);
  assert.deepEqual(parseTunnelTransferRequest({ password: decomposed }, false), {
    password: decomposed,
  });
  for (const password of [
    '',
    ' '.repeat(12),
    'short',
    '123456e\u0301',
    '1234567\ud800',
    'a'.repeat(129),
    {},
    false,
  ]) {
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
    { preview: Array(2) },
    { preview: [item, item] },
    { preview: [item, { ...item, skip: true, relink: true }], relink: 1 },
    { relink: 1 },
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

test('only the latest preview can authorize one import in the same window', async () => {
  const source = readFileSync(new URL('../electron/main.ts', import.meta.url), 'utf8');
  const handlers = new Map<
    string,
    (event: { sender: object }, value: unknown) => Promise<unknown>
  >();
  const event = { sender: {} };
  const tunnelImportSelections = new WeakMap([[event.sender, { file: '/fixture' }]]);
  const pending: ((value: unknown) => void)[] = [];
  const imports: string[] = [];
  runInNewContext(
    stripTypeScriptTypes(
      source.slice(
        source.indexOf("ipcMain.handle('tunnel:preview'"),
        source.indexOf("ipcMain.handle('tunnel:create'"),
      ),
    ),
    {
      ipcMain: { handle: handlers.set.bind(handlers) },
      runAuthorizedOperation: (op: () => Promise<unknown>) => op(),
      tunnelImportSelections,
      parseTunnelTransferRequest,
      parseTunnelPreview,
      parseTunnelTransferResult,
      backupTimeoutMs: 1000,
      runBackend: (action: string, request: { plan: string }) => {
        if (action === 'tunnel-preview') return new Promise((resolve) => pending.push(resolve));
        assert.equal(action, 'tunnel-import');
        imports.push(request.plan);
        return receipt;
      },
    },
  );
  const preview = handlers.get('tunnel:preview')!;
  const confirm = handlers.get('tunnel:import')!;
  const older = preview(event, { password });
  const newer = preview(event, { password });
  await assert.rejects(confirm(event, { password }), /Review/);
  const item = { kind: 'OpenVPN', name: 'Lab', skip: false, relink: false };
  const result = { ...receipt, skipped: 0, preview: [item] };
  pending[1]({ ...result, plan: 'b'.repeat(64) });
  await newer;
  pending[0]({ ...result, plan: 'a'.repeat(64) });
  await assert.rejects(older, /selection changed/);
  await assert.rejects(confirm({ sender: {} }, { password }), /Review/);
  const success = confirm(event, { password });
  await assert.rejects(confirm(event, { password }), /Review/);
  await success;
  assert.deepEqual(imports, ['b'.repeat(64)]);
  assert.equal(tunnelImportSelections.has(event.sender), false);
});
