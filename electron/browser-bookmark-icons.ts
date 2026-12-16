import { createHash } from 'node:crypto';
import type { NativeImage } from 'electron';
import { bookmarkableBrowserURL, isWebBrowserFavicon } from './web-browser-tabs.ts';

export const bookmarkIconBatchSize = 64;
const bookmarkIconLimit = 128;
const bookmarkIconSize = 32;
const bookmarkIconByteLimit = 4608;
const pngSignature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);

export type BookmarkIconLookup = {
  id: string;
  url: string;
  tunnelConfigId?: string;
  connectionId?: string;
};
type BookmarkIcon = { key: string; png: string };

export function bookmarkIconKey(url: string) {
  const page = bookmarkableBrowserURL(url);
  if (page) return createHash('sha256').update(page.href).digest('hex');
}

function boundedPng(bytes: Buffer, maxSize: number) {
  if (
    bytes.length < 24 ||
    !bytes.subarray(0, 8).equals(pngSignature) ||
    bytes.readUInt32BE(8) !== 13 ||
    bytes.readUInt32BE(12) !== 0x49484452
  )
    return false;
  const width = bytes.readUInt32BE(16);
  const height = bytes.readUInt32BE(20);
  return width > 0 && height > 0 && width <= maxSize && height <= maxSize;
}

export function bookmarkIconPng(favicon: string, decode: (bytes: Buffer) => NativeImage) {
  if (!isWebBrowserFavicon(favicon)) return;
  const split = favicon.indexOf(',');
  const mime = favicon.slice(0, split);
  let bytes = Buffer.from(favicon.slice(split + 1), 'base64');
  if (mime === 'data:image/x-icon;base64') {
    // The existing loader repacks ICO to one frame. Use its embedded PNG if present.
    if (bytes.length < 22 || bytes.readUInt16LE(4) !== 1 || bytes.readUInt32LE(18) !== 22) return;
    bytes = bytes.subarray(22);
  } else if (mime !== 'data:image/png;base64') return;
  if (!boundedPng(bytes, 512)) return;
  const image = decode(bytes);
  if (image.isEmpty()) return;
  const { width, height } = image.getSize();
  const png = (
    Math.max(width, height) <= bookmarkIconSize
      ? image
      : image.resize(width >= height ? { width: bookmarkIconSize } : { height: bookmarkIconSize })
  ).toPNG();
  if (png.length <= bookmarkIconByteLimit && boundedPng(png, bookmarkIconSize))
    return png.toString('base64');
}

export function bookmarkIconSrc(png: string) {
  return 'data:image/png;base64,' + png;
}

export class BrowserBookmarkIcons {
  private readonly direct = new Map<string, string>();
  private readonly routed = new Map<string, string>();
  private loaded?: Promise<void>;
  private readonly pending = new Map<string, string>();
  private saving = false;

  private readonly read: () => Promise<BookmarkIcon[] | null>;
  private readonly save: (entry: BookmarkIcon) => Promise<unknown>;

  constructor(
    read: () => Promise<BookmarkIcon[] | null>,
    save: (entry: BookmarkIcon) => Promise<unknown>,
  ) {
    this.read = read;
    this.save = save;
  }

  load() {
    this.loaded ??= this.read()
      .then((entries) => {
        for (const { key, png } of (entries ?? []).slice(0, bookmarkIconLimit).reverse()) {
          if (
            /^[a-f0-9]{64}$/.test(key) &&
            png.length <= (bookmarkIconByteLimit * 4) / 3 &&
            /^[A-Za-z0-9+/]+={0,2}$/.test(png) &&
            boundedPng(Buffer.from(png, 'base64'), bookmarkIconSize)
          )
            this.direct.set(key, png);
        }
      })
      .catch(() => undefined);
    return this.loaded;
  }

  get(key: string, lease?: string) {
    return lease ? this.routed.get(lease + key) : this.direct.get(key);
  }

  put(key: string, png: string, lease?: string) {
    const icons = lease ? this.routed : this.direct;
    const cacheKey = lease ? lease + key : key;
    if (icons.get(cacheKey) === png) return false;
    icons.delete(cacheKey);
    icons.set(cacheKey, png);
    if (icons.size > bookmarkIconLimit) {
      const oldest = icons.keys().next().value!;
      icons.delete(oldest);
      if (!lease) this.pending.delete(oldest);
    }
    if (!lease) {
      this.pending.delete(key);
      this.pending.set(key, png);
      if (!this.saving) void this.flush();
    }
    return true;
  }

  private async flush() {
    this.saving = true;
    for (const [key, png] of this.pending) {
      this.pending.delete(key);
      try {
        await this.save({ key, png });
      } catch {
        // A cache write failure leaves the live icon usable.
      }
    }
    this.saving = false;
  }
}
