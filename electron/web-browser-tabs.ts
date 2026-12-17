import type { BrowserDownload } from './web-browser-downloads.js';
import type { ClientRequest, WebContents } from 'electron';
import type { BrowserCertificateWarning } from './web-browser-certificate.js';

type BrowserRequestResource = 'document' | 'subresource' | 'favicon';

function browserRequestMetadata(method: string, address: string, resource: BrowserRequestResource) {
  const url = URL.parse(address);
  if (!url || !['http:', 'https:', 'ws:', 'wss:'].includes(url.protocol)) return;
  // Paths, queries, fragments and credentials can contain secrets. Keep only the origin.
  return {
    method: /^(?:GET|HEAD|POST|PUT|DELETE|PATCH|OPTIONS|CONNECT|TRACE)$/.test(method)
      ? method
      : 'OTHER',
    origin: url.origin.slice(0, 256),
    resource,
  };
}

export function browserHttpFailure(
  status: number,
  method: string,
  address: string,
  resource: BrowserRequestResource,
) {
  if (!Number.isInteger(status) || status < 400 || status > 599) return;
  const metadata = browserRequestMetadata(method, address, resource);
  if (metadata) return { status, ...metadata };
}

export function browserNetworkFailure(
  error: string,
  method: string,
  address: string,
  resource: BrowserRequestResource,
  route: 'direct' | 'vpn',
) {
  // Native errors can contain arbitrary messages. Only accept Chromium's symbolic code.
  const code = /^net::(ERR_[A-Z0-9_]{1,60})$/.exec(error)?.[1];
  // Redirects, tab closure and superseded favicon fetches use ERR_ABORTED normally.
  if (!code || code === 'ERR_ABORTED' || (code === 'ERR_CACHE_MISS' && resource === 'subresource'))
    return;
  const metadata = browserRequestMetadata(method, address, resource);
  if (metadata) return { code, ...metadata, route };
}

export const webBrowserTabLimit = 32;
export const webBrowserUrlLimit = 8192;

export type BrowserBookmarkDraft = {
  url: string;
  name: string;
  tunnelConfigId?: string;
};

export type BrowserBookmarkWrite = BrowserBookmarkDraft & {
  id?: string;
  parentId?: string;
  ownerId?: string;
  remove?: boolean;
};

export function bookmarkableBrowserURL(value: string): URL | undefined {
  if (value.length > webBrowserUrlLimit) return;
  const url = URL.parse(value);
  if (!url || !['http:', 'https:'].includes(url.protocol) || url.username || url.password) return;
  url.hash = '';
  url.search = '';
  return url;
}

export const webBrowserFaviconByteLimit = 65_536;
export const webBrowserFaviconUrlLimit = Math.ceil(webBrowserFaviconByteLimit / 3) * 4 + 64;
const faviconDownloadLimit = 1024 * 1024;
const pngSignature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);

const webBrowserFaviconTypes = new Set([
  'image/png',
  'image/jpeg',
  'image/gif',
  'image/webp',
  'image/x-icon',
  'image/vnd.microsoft.icon',
  'image/svg+xml',
  'image/avif',
  'image/bmp',
]);

export function isWebBrowserFavicon(value: unknown): value is string {
  if (typeof value !== 'string' || value.length > webBrowserFaviconUrlLimit) return false;
  const match = /^data:([^;,]+);base64,([a-z\d+/]+={0,2})$/i.exec(value);
  return !!match && webBrowserFaviconTypes.has(match[1]);
}

type ResizeFaviconPng = (bytes: Buffer) => Buffer;

function faviconResponseType(contentType?: string) {
  const mime = contentType?.split(';')[0].trim().toLowerCase();
  if (!mime || mime === 'application/octet-stream') return 'binary';
  if (['image/ico', 'image/icon', 'image/vnd.microsoft.icon'].includes(mime)) return 'image/x-icon';
  return webBrowserFaviconTypes.has(mime) ? mime : undefined;
}

function faviconReadLimit(mime: string, resizePng?: ResizeFaviconPng) {
  return mime === 'binary' || mime === 'image/x-icon' || (mime === 'image/png' && resizePng)
    ? faviconDownloadLimit
    : webBrowserFaviconByteLimit;
}

/** Repack one directory entry, preserving both PNG and bitmap ICO frames. */
function smallIcoFrame(bytes: Buffer) {
  if (bytes.length < 6 || bytes.readUInt32LE(0) !== 0x00010000) return;
  const count = bytes.readUInt16LE(4);
  const directoryEnd = 6 + count * 16;
  if (directoryEnd > bytes.length) return;
  let best: { entry: number; offset: number; length: number; distance: number } | undefined;
  for (let entry = 6; entry < directoryEnd; entry += 16) {
    const length = bytes.readUInt32LE(entry + 8);
    const offset = bytes.readUInt32LE(entry + 12);
    if (
      !length ||
      offset < directoryEnd ||
      offset + length > bytes.length ||
      length + 22 > webBrowserFaviconByteLimit
    )
      continue;
    const distance =
      Math.abs((bytes[entry] || 256) - 32) + Math.abs((bytes[entry + 1] || 256) - 32);
    if (!best || distance < best.distance) best = { entry, offset, length, distance };
  }
  if (!best) return;
  const icon = Buffer.concat([
    bytes.subarray(0, 6),
    bytes.subarray(best.entry, best.entry + 16),
    bytes.subarray(best.offset, best.offset + best.length),
  ]);
  icon.writeUInt16LE(1, 4);
  icon.writeUInt32LE(22, 18);
  return icon;
}

function encodeFavicon(mime: string, bytes: Buffer, resizePng?: ResizeFaviconPng) {
  if (!bytes.length) return;
  if (mime === 'binary') {
    if (bytes.subarray(0, 8).equals(pngSignature)) mime = 'image/png';
    else if (bytes.length >= 6 && bytes.readUInt32LE(0) === 0x00010000) mime = 'image/x-icon';
    else return;
  }
  if (mime === 'image/x-icon') {
    const frame = smallIcoFrame(bytes);
    if (!frame) return;
    bytes = frame;
  } else if (bytes.length > webBrowserFaviconByteLimit) {
    // Bound the decoded surface before passing a large PNG to the native image decoder.
    if (
      mime !== 'image/png' ||
      !resizePng ||
      !bytes.subarray(0, 8).equals(pngSignature) ||
      bytes.readUInt32BE(8) !== 13 ||
      bytes.readUInt32BE(12) !== 0x49484452 ||
      bytes.readUInt32BE(16) > 2048 ||
      bytes.readUInt32BE(20) > 2048
    )
      return;
    bytes = resizePng(bytes);
  }
  if (bytes.length && bytes.length <= webBrowserFaviconByteLimit)
    return `data:${mime};base64,${bytes.toString('base64')}`;
}

// Also serialized into the guest's isolated world. Use only Web APIs here.
async function readFaviconBytes(response: Response, limit: number) {
  if (!response.ok || !response.body || Number(response.headers.get('content-length')) > limit) {
    await response.body?.cancel();
    return;
  }
  const reader = response.body.getReader();
  try {
    const chunks: Uint8Array[] = [];
    let length = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      length += value.length;
      if (length > limit) return;
      chunks.push(value);
    }
    const bytes = new Uint8Array(length);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.length;
    }
    return { type: response.headers.get('content-type'), bytes };
  } finally {
    await reader.cancel().catch(() => undefined);
  }
}

let documentFaviconSequence = 0;

/** Only the guest owns a per-origin TLS exception. Native requests have no WebContents. */
export async function fetchDocumentFavicon(
  contents: WebContents,
  url: string,
  resizePng: ResizeFaviconPng,
  deadline: number,
  signal: AbortSignal,
) {
  if (signal.aborted || Date.now() >= deadline) return;
  const id = ++documentFaviconSequence;
  const run = (code: string) => contents.executeJavaScriptInIsolatedWorld(1001, [{ code }]);
  const abort = () => {
    if (!contents.isDestroyed())
      void run(
        `if (globalThis.wormholeFavicon?.id === ${id}) globalThis.wormholeFavicon.controller.abort();`,
      ).catch(() => undefined);
  };
  signal.addEventListener('abort', abort, { once: true });
  try {
    const result = await run(`(async () => {
      if (Date.now() >= ${deadline}) return;
      const controller = new AbortController();
      globalThis.wormholeFavicon?.controller.abort();
      globalThis.wormholeFavicon = { id: ${id}, controller };
      try {
        const response = await fetch(${JSON.stringify(url)}, {
          mode: 'same-origin', credentials: 'same-origin', referrerPolicy: 'no-referrer',
          signal: AbortSignal.any([controller.signal, AbortSignal.timeout(Math.max(0, ${deadline} - Date.now()))]),
        });
        return await (${readFaviconBytes.toString()})(response, ${faviconDownloadLimit});
      } finally {
        if (globalThis.wormholeFavicon?.id === ${id}) delete globalThis.wormholeFavicon;
      }
    })()`);
    if (
      signal.aborted ||
      !(result?.bytes instanceof Uint8Array) ||
      result.bytes.length > faviconDownloadLimit
    )
      return;
    const mime = faviconResponseType(result.type);
    if (mime) return encodeFavicon(mime, Buffer.from(result.bytes), resizePng);
  } finally {
    signal.removeEventListener('abort', abort);
  }
}

/** Only bounded image bytes cross into the workspace; remote URLs stay in their browser session. */
export async function readWebBrowserFavicon(
  response: Response,
  resizePng?: ResizeFaviconPng,
): Promise<string | undefined> {
  const mime = faviconResponseType(response.headers.get('content-type') ?? undefined);
  if (!mime) {
    await response.body?.cancel();
    return undefined;
  }
  const result = await readFaviconBytes(response, faviconReadLimit(mime, resizePng));
  if (result) return encodeFavicon(mime, Buffer.from(result.bytes.buffer), resizePng);
}

type WebBrowserFaviconClient = {
  resizePng?: ResizeFaviconPng;
  fetchData: (url: string, signal: AbortSignal) => Promise<Response>;
  request: (url: string, pageOrigin: string) => ClientRequest;
};

/** A native request has no page initiator: never lend another origin its authenticated cookies. */
export async function fetchWebBrowserFavicon(
  client: WebBrowserFaviconClient,
  pageUrl: string,
  sourceUrl: string,
  routeUrl: (url: string) => string | undefined,
  signal: AbortSignal,
): Promise<string | undefined> {
  if (signal.aborted || sourceUrl.length > webBrowserFaviconUrlLimit) return;
  if (sourceUrl.startsWith('data:image/')) {
    return readWebBrowserFavicon(await client.fetchData(sourceUrl, signal), client.resizePng);
  }
  const pageOrigin = new URL(pageUrl).origin;
  const url = routeUrl(sourceUrl);
  if (!url || !['http:', 'https:'].includes(new URL(url).protocol)) return;
  return new Promise<string | undefined>((resolve) => {
    const request = client.request(url, pageOrigin);
    let settled = false;
    const abort = () => finish();
    const finish = (value?: string) => {
      if (settled) return;
      settled = true;
      signal.removeEventListener('abort', abort);
      resolve(value);
      request.abort();
    };
    request.once('response', (response) => {
      if (settled) return;
      const header = (name: string) => {
        const value = response.headers[name];
        return Array.isArray(value) ? value[0] : value;
      };
      const mime = faviconResponseType(header('content-type'));
      if (
        response.statusCode < 200 ||
        response.statusCode >= 300 ||
        !mime ||
        Number(header('content-length')) > faviconReadLimit(mime, client.resizePng)
      ) {
        finish();
        return;
      }
      const chunks: Uint8Array[] = [];
      let size = 0;
      response.on('data', (chunk) => {
        if (settled) return;
        size += chunk.byteLength;
        if (size > faviconReadLimit(mime, client.resizePng)) finish();
        else chunks.push(chunk);
      });
      response.once('end', () => {
        if (settled) return;
        try {
          finish(encodeFavicon(mime, Buffer.concat(chunks), client.resizePng));
        } catch {
          finish();
        }
      });
      response.on('error', () => finish());
      response.once('aborted', () => finish());
    });
    request.on('error', () => finish());
    request.once('abort', () => finish());
    // Electron's writable stream may close after end(), before the response arrives.
    // Response completion/errors or the caller's deadline own request cleanup.
    signal.addEventListener('abort', abort, { once: true });
    if (signal.aborted) finish();
    else request.end();
  });
}

export function isAbortedWebNavigation(error: unknown): boolean {
  if (!error || typeof error !== 'object') return false;
  const failure = error as { code?: unknown; errno?: unknown };
  return failure.code === 'ERR_ABORTED' || failure.errno === -3;
}

export type WebBrowserTabState = {
  id: string;
  title: string;
  url: string;
  isLoading: boolean;
  canGoBack: boolean;
  canGoForward: boolean;
  error?: string;
  resourceUnavailable?: boolean;
  downloads?: BrowserDownload[];
  certificateWarning?: BrowserCertificateWarning;
  certificateException?: boolean;
  favicon?: string;
};

export type WebBrowserState = {
  activeTabId: string;
  zoomPercent?: number;
  tabs: WebBrowserTabState[];
  route: 'direct' | 'vpn';
  tunnel?: { name: string; kind: string };
  vpnStatus?: 'active' | 'disconnected' | 'reconnecting';
  restrictedOrigin?: string;
};

export type WebBrowserCommand = {
  sessionId: string;
  operation:
    | 'back'
    | 'forward'
    | 'reload'
    | 'stop'
    | 'zoom-in'
    | 'zoom-out'
    | 'new-tab'
    | 'close-tab'
    | 'set-zoom'
    | 'cancel-download'
    | 'reveal-download'
    | 'trash-download'
    | 'select-tab'
    | 'reconnect-vpn'
    | 'certificate-back'
    | 'certificate-continue'
    | 'navigate';
  tabId?: string;
  warningId?: string;
  downloadId?: string;
  zoomPercent?: number;
  url?: string;
};

/** The native browser owns tab identity, selection and bounded public metadata. */
export class WebBrowserTabs<T> {
  private readonly entries = new Map<string, { surface: T; state: WebBrowserTabState }>();
  private selectedId = '';

  get activeId(): string {
    return this.selectedId;
  }

  get size(): number {
    return this.entries.size;
  }

  get(id = this.selectedId): T | undefined {
    return this.entries.get(id)?.surface;
  }

  all(): T[] {
    return [...this.entries.values()].map((entry) => entry.surface);
  }

  add(id: string, surface: T, url: string): void {
    if (!id || this.entries.has(id) || this.size >= webBrowserTabLimit) {
      throw new Error(`A browser can open up to ${webBrowserTabLimit} tabs.`);
    }
    this.entries.set(id, {
      surface,
      state: {
        id,
        title: url === 'about:blank' ? 'New tab' : 'Loading…',
        url: url.slice(0, webBrowserUrlLimit),
        isLoading: url !== 'about:blank',
        canGoBack: false,
        canGoForward: false,
      },
    });
    this.selectedId = id;
  }

  select(id: string): boolean {
    if (!this.entries.has(id)) return false;
    this.selectedId = id;
    return true;
  }

  adjacent(offset: number): string {
    const ids = [...this.entries.keys()];
    if (ids.length === 0) return '';
    return ids[(ids.indexOf(this.selectedId) + offset + ids.length) % ids.length];
  }

  update(id: string, values: Partial<Omit<WebBrowserTabState, 'id'>>): void {
    const entry = this.entries.get(id);
    if (!entry) return;
    entry.state = { ...entry.state, ...values };
    entry.state.url = entry.state.url.slice(0, webBrowserUrlLimit);
    entry.state.title = entry.state.title.slice(0, 256);
    entry.state.error = entry.state.error?.slice(0, 2048);
    if (!isWebBrowserFavicon(entry.state.favicon)) entry.state.favicon = undefined;
  }

  replaceSurface(id: string, surface: T): void {
    const entry = this.entries.get(id);
    if (entry) {
      entry.surface = surface;
      entry.state.downloads = undefined;
    }
  }

  remove(id: string): T | undefined {
    if (this.size <= 1) return undefined;
    const entry = this.entries.get(id);
    if (!entry) return undefined;
    const ids = [...this.entries.keys()];
    const index = ids.indexOf(id);
    this.entries.delete(id);
    if (this.selectedId === id) this.selectedId = ids[index + 1] ?? ids[index - 1];
    return entry.surface;
  }

  snapshot(
    route: WebBrowserState['route'],
    restrictedOrigin?: string,
    tunnel?: WebBrowserState['tunnel'],
  ): WebBrowserState {
    return {
      activeTabId: this.selectedId,
      tabs: [...this.entries.values()].map(({ state }) => ({ ...state })),
      route,
      restrictedOrigin,
      tunnel: route === 'vpn' ? tunnel : undefined,
    };
  }
}

export function isWebBrowserCommand(value: unknown): value is WebBrowserCommand {
  if (!value || typeof value !== 'object') return false;
  const request = value as Record<string, unknown>;
  if (typeof request.sessionId !== 'string' || !/^[a-zA-Z0-9_-]{1,128}$/.test(request.sessionId)) {
    return false;
  }
  if (request.operation === 'set-zoom') {
    return (
      typeof request.tabId === 'string' &&
      /^[a-zA-Z0-9_-]{1,128}$/.test(request.tabId) &&
      typeof request.zoomPercent === 'number' &&
      request.zoomPercent >= 50 &&
      request.zoomPercent <= 300 &&
      request.zoomPercent % 10 === 0
    );
  }
  if (
    request.operation === 'cancel-download' ||
    request.operation === 'reveal-download' ||
    request.operation === 'trash-download'
  ) {
    return (
      typeof request.tabId === 'string' &&
      /^[a-zA-Z0-9_-]{1,128}$/.test(request.tabId) &&
      Object.keys(request).every((key) =>
        ['sessionId', 'operation', 'tabId', 'downloadId'].includes(key),
      ) &&
      typeof request.downloadId === 'string' &&
      /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(
        request.downloadId,
      )
    );
  }
  if (request.operation === 'select-tab' || request.operation === 'close-tab') {
    return typeof request.tabId === 'string' && /^[a-zA-Z0-9_-]{1,128}$/.test(request.tabId);
  }
  if (request.operation === 'certificate-back' || request.operation === 'certificate-continue') {
    return (
      typeof request.tabId === 'string' &&
      /^[a-zA-Z0-9_-]{1,128}$/.test(request.tabId) &&
      typeof request.warningId === 'string' &&
      /^[a-f0-9-]{36}$/.test(request.warningId)
    );
  }
  if (request.operation === 'navigate') {
    return (
      typeof request.url === 'string' &&
      request.url.length > 0 &&
      request.url.length <= webBrowserUrlLimit
    );
  }
  return (
    typeof request.operation === 'string' &&
    [
      'back',
      'forward',
      'reload',
      'stop',
      'zoom-in',
      'zoom-out',
      'new-tab',
      'reconnect-vpn',
    ].includes(request.operation)
  );
}

/** WebSocket handshakes use the same transport and endpoint as their HTTP(S) origin. */
export function isWebBrowserRouteRequestAllowed(value: string, routedOrigin: string): boolean {
  try {
    const target = new URL(value);
    if (target.protocol === 'ws:') target.protocol = 'http:';
    if (target.protocol === 'wss:') target.protocol = 'https:';
    return !['http:', 'https:'].includes(target.protocol) || target.origin === routedOrigin;
  } catch {
    return false;
  }
}

/** Address entry accepts web URLs only; credentials stay outside renderer/browser commands. */
export function resolveWebBrowserAddress(value: string): string | undefined {
  const address = value.trim();
  if (!address || address.length > webBrowserUrlLimit || /[\s\p{Cc}]/u.test(address))
    return undefined;
  try {
    const candidate =
      /^[a-z][a-z\d+.-]*:\/\//i.test(address) ||
      /^(?:about|file|javascript|data|chrome):/i.test(address)
        ? address
        : `https://${address}`;
    const url = new URL(candidate);
    if (
      !['http:', 'https:'].includes(url.protocol) ||
      !url.hostname ||
      url.username ||
      url.password
    )
      return undefined;
    return url.toString();
  } catch {
    return undefined;
  }
}
