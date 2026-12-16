import { X509Certificate } from 'node:crypto';

export type BrowserCertificateWarning = {
  id: string;
  origin: string;
  code: string;
};

export function browserCertificateURL(value: string): URL | undefined {
  const url = URL.parse(value);
  if (url?.protocol !== 'https:' || url.username || url.password) return;
  url.hash = '';
  return url;
}

export function browserCertificateFailure(url: string, error: string, certificate: string) {
  const request = browserCertificateURL(url);
  const code = /^net::(ERR_CERT_[A-Z0-9_]{1,60})$/.exec(error)?.[1];
  const leaf = browserCertificateLeaf(certificate);
  if (request && request.href.length <= 8192 && code && leaf)
    return { url: request.href, code, leaf };
}

export function browserCertificateLeaf(certificate: string): string | undefined {
  if (!certificate || certificate.length > 65_536) return;
  try {
    return new X509Certificate(certificate).fingerprint256;
  } catch {
    return;
  }
}

/** Chromium's verifier has no port. The separate guest can only request this exact origin. */
export function isBrowserCertificateRequest(value: string, origin: string): boolean {
  const url = URL.parse(value);
  if (url?.protocol === 'wss:') url.protocol = 'https:';
  return !!url && !url.username && !url.password && url.origin === origin;
}
