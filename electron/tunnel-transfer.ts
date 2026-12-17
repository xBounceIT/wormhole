import { isTunnelIdentifier } from './tunnel-test-contract.ts';

const limit = 256;

export function parseTunnelTransferRequest(value: unknown, exporting: boolean) {
  if (!value || typeof value !== 'object') throw new Error('Invalid tunnel transfer.');
  const { password, ids } = value as { password?: unknown; ids?: unknown };
  if (typeof password !== 'string' || password.length > 1024 || !password.trim())
    throw new Error('Invalid master password.');
  const length = [...password.normalize('NFC')].length;
  if (length < 8 || length > 128 || /[\uD800-\uDFFF]/u.test(password))
    throw new Error('Invalid master password.');
  if (!exporting) return { password };
  if (
    !Array.isArray(ids) ||
    !ids.length ||
    ids.length > limit ||
    ![...ids].every(isTunnelIdentifier) ||
    new Set(ids.map((id) => id.toLowerCase())).size !== ids.length
  )
    throw new Error('Invalid tunnel selection.');
  return { password, ids };
}

export function parseTunnelTransferResult(value: unknown) {
  if (!value || typeof value !== 'object') throw new Error('Invalid tunnel transfer response.');
  if ('error' in value && (value.error === 'password' || value.error === 'invalid'))
    return { error: value.error };
  const { count, skipped, relink, credentials } = value as Record<string, unknown>;
  const valid = (n: unknown): n is number =>
    typeof n === 'number' && Number.isSafeInteger(n) && n >= 0;
  if (
    !valid(count) ||
    !valid(skipped) ||
    !valid(relink) ||
    !valid(credentials) ||
    count + skipped < 1 ||
    count + skipped > limit ||
    relink > count ||
    credentials > count
  )
    throw new Error('Invalid tunnel transfer response.');
  return { count, skipped, relink, credentials };
}

export function parseTunnelPreview(value: unknown) {
  const result = parseTunnelTransferResult(value);
  if (result.error !== undefined) return result;
  const { plan, preview } = value as Record<string, unknown>;
  if (
    typeof plan !== 'string' ||
    !/^[0-9a-f]{64}$/.test(plan) ||
    !Array.isArray(preview) ||
    preview.length !== result.count + result.skipped
  )
    throw new Error('Invalid tunnel preview.');
  const items = Array.from(preview, (entry: unknown) => {
    if (!entry || typeof entry !== 'object') throw new Error('Invalid tunnel preview item.');
    const { name, kind, skip, relink } = entry as Record<string, unknown>;
    if (
      typeof name !== 'string' ||
      !name ||
      name.length > 256 ||
      typeof kind !== 'string' ||
      !kind ||
      kind.length > 64 ||
      typeof skip !== 'boolean' ||
      typeof relink !== 'boolean' ||
      (skip && relink)
    )
      throw new Error('Invalid tunnel preview item.');
    return { name, kind, skip, relink };
  });
  if (
    items.filter((item) => item.skip).length !== result.skipped ||
    items.filter((item) => item.relink).length !== result.relink
  )
    throw new Error('Invalid tunnel preview totals.');
  return { ...result, plan, preview: items };
}
