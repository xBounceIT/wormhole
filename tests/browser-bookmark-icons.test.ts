import assert from 'node:assert/strict';
import test from 'node:test';
import {
  BrowserBookmarkIcons,
  bookmarkIconKey,
  bookmarkIconPng,
} from '../electron/browser-bookmark-icons.ts';

const png =
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a6p0AAAAASUVORK5CYII=';
const encoded = 'data:image/png;base64,' + png;

test('bookmark cache keys follow the saved website and path without query, fragment, or credentials', () => {
  const page = 'https://demo.test/console';
  assert.equal(bookmarkIconKey(page), bookmarkIconKey(page + '?query=fixture#fragment'));
  assert.notEqual(bookmarkIconKey(page), bookmarkIconKey('https://demo.test/other'));
  assert.notEqual(bookmarkIconKey(page), bookmarkIconKey('http://demo.test/console'));
  assert.notEqual(bookmarkIconKey(page), bookmarkIconKey('https://demo.test:8443/console'));
  assert.equal(bookmarkIconKey('https://user:fixture@demo.test/console'), undefined);
});

test('only bounded PNGs and PNG-backed ICO frames reach the bitmap decoder', () => {
  const decode = (bytes: Buffer) =>
    ({
      isEmpty: () => false,
      getSize: () => ({ width: 1, height: 1 }),
      toPNG: () => bytes,
    }) as unknown as ReturnType<Parameters<typeof bookmarkIconPng>[1]>;
  const reject = () => assert.fail('Unexpected decode');
  assert.equal(bookmarkIconPng(encoded, decode), png);
  const bytes = Buffer.from(png, 'base64');
  const header = Buffer.alloc(22);
  header.writeUInt16LE(1, 2);
  header.writeUInt16LE(1, 4);
  header.writeUInt32LE(bytes.length, 14);
  header.writeUInt32LE(22, 18);
  assert.equal(
    bookmarkIconPng(
      'data:image/x-icon;base64,' + Buffer.concat([header, bytes]).toString('base64'),
      decode,
    ),
    png,
  );
  for (const invalid of [
    'https://demo.test/favicon.png',
    'data:image/svg+xml;base64,PHN2Zy8+',
    'data:image/png;base64,AQID',
  ]) {
    assert.equal(bookmarkIconPng(invalid, reject), undefined);
  }
  bytes.writeUInt32BE(513, 16);
  assert.equal(
    bookmarkIconPng('data:image/png;base64,' + bytes.toString('base64'), reject),
    undefined,
  );
});

test('a live VPN lease can neither read nor write another lease or the direct cache', async () => {
  const key = bookmarkIconKey('https://demo.test/')!;
  const writes: unknown[] = [];
  let reads = 0;
  const cache = new BrowserBookmarkIcons(
    async () => {
      reads++;
      return [{ key, png }];
    },
    async (entry) => {
      writes.push(entry);
    },
  );
  await Promise.all([cache.load(), cache.load()]);
  assert.equal(reads, 1);
  assert.equal(cache.get(key), png);
  assert.equal(cache.get(key, 'lease-one'), undefined);
  assert.equal(cache.put(key, png, 'lease-one'), true);
  assert.equal(cache.put(key, png, 'lease-one'), false);
  assert.equal(cache.get(key, 'lease-one'), png);
  assert.equal(cache.get(key, 'lease-two'), undefined);
  assert.deepEqual(writes, []);
  assert.equal(cache.get(key), png);
});
