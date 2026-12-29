import { HIDDEN_PREFIX } from '../reads/mask';

// Reading a literal as an address (M30 L2; moved here from the change check by M35 O2: one rule
// for what is a host and a port).

/** One literal that is read as an address. */
export const MAX_ADDRESS_CHARS = 2_048;

export const HOST = /^[A-Za-z0-9_](?:[A-Za-z0-9._-]{0,252})$/;
export const IPV4 = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;
export const PORT = /^\d{1,5}$/;
export const SCHEME = /^[A-Za-z][A-Za-z0-9+.:-]{0,39}$/;
/** A name with dots is taken for a host only when it ends in one of these. */
export const HOST_ENDINGS = new Set([
  'com',
  'org',
  'net',
  'edu',
  'gov',
  'mil',
  'int',
  'io',
  'co',
  'info',
  'biz',
  'dev',
  'app',
  'cloud',
  'health',
  'care',
  'clinic',
  'hospital',
  'med',
  'lab',
  'systems',
  'tech',
  'site',
  'online',
  'local',
  'lan',
  'internal',
  'intranet',
  'corp',
  'home',
  'priv',
  'private',
  'domain',
  'lcl',
  'loc',
  'example',
  'test',
  'invalid',
  'localhost',
  'us',
  'uk',
  'ca',
  'de',
  'fr',
  'es',
  'it',
  'nl',
  'be',
  'ch',
  'at',
  'se',
  'no',
  'dk',
  'fi',
  'ie',
  'au',
  'nz',
  'jp',
  'in',
  'br',
  'mx',
  'pl',
  'pt',
  'cz',
  'za',
  'sg',
  'kr',
  'cn',
  'eu',
]);

export type Address = { host: string; port?: string } | 'dynamic';

export function hostPort(text: string): Address | undefined {
  let host = text;
  let port: string | undefined;
  if (host.startsWith('[')) {
    const end = host.indexOf(']');
    if (end < 0) return undefined;
    const rest = host.slice(end + 1);
    if (rest.startsWith(':') && PORT.test(rest.slice(1))) port = rest.slice(1);
    host = host.slice(1, end);
    return /^[0-9A-Fa-f:.]{2,45}$/.test(host)
      ? port === undefined
        ? { host }
        : { host, port }
      : undefined;
  }
  const colon = host.lastIndexOf(':');
  if (colon >= 0) {
    const tail = host.slice(colon + 1);
    if (!PORT.test(tail)) return tail.includes('$') || tail.includes('{') ? 'dynamic' : undefined;
    port = tail;
    host = host.slice(0, colon);
  }
  if (host === '') return 'dynamic';
  if (host.includes('$') || host.includes('{')) return 'dynamic';
  if (!HOST.test(host)) return undefined;
  return port === undefined ? { host } : { host, port };
}

/**
 * A literal read as an address: host and port only. A path, a query and a user name are cut
 * here and never leave. 'dynamic': the shape of an address whose host is filled in when the
 * code runs. Undefined: not an address.
 */
export function addressOf(literal: string): Address | undefined {
  const text = literal.trim();
  if (text === '' || text.length > MAX_ADDRESS_CHARS) return undefined;
  if (text.includes(HIDDEN_PREFIX)) return undefined;
  for (let k = 0; k < text.length; k += 1) {
    const c = text.charCodeAt(k);
    if (c <= 32 && k < 64) return undefined;
  }
  // jdbc:oracle:thin:@host:1521:sid, also with `//`.
  const at = text.indexOf('@');
  if (text.startsWith('jdbc:') && at > 0 && !text.includes('://')) {
    let rest = text.slice(at + 1);
    if (rest.startsWith('//')) rest = rest.slice(2);
    const parts = rest.split(/[:/]/, 3);
    const host = parts[0] ?? '';
    if (!HOST.test(host)) return 'dynamic';
    return PORT.test(parts[1] ?? '') ? { host, port: parts[1] as string } : { host };
  }
  const scheme = text.indexOf('://');
  if (scheme > 0 && scheme <= 40 && SCHEME.test(text.slice(0, scheme))) {
    let authority = text.slice(scheme + 3);
    for (let k = 0; k < authority.length; k += 1) {
      const ch = authority[k];
      if (ch === '/' || ch === '?' || ch === '#' || ch === ';' || ch === '\\') {
        authority = authority.slice(0, k);
        break;
      }
    }
    const user = authority.lastIndexOf('@');
    if (user >= 0) authority = authority.slice(user + 1);
    return hostPort(authority) ?? 'dynamic';
  }
  // \\host\share and //host/share.
  if (text.startsWith('\\\\') || text.startsWith('//')) {
    const rest = text.slice(2);
    let end = rest.length;
    for (let k = 0; k < rest.length; k += 1) {
      if (rest[k] === '\\' || rest[k] === '/') {
        end = k;
        break;
      }
    }
    const host = rest.slice(0, end);
    return HOST.test(host) && host.length > 1 ? { host } : undefined;
  }
  // somebody@host: the host only.
  if (at > 0 && at === text.lastIndexOf('@') && text.length <= 320) {
    const host = text.slice(at + 1);
    if (HOST.test(host) && host.includes('.') && !text.slice(0, at).includes(' ')) return { host };
    return undefined;
  }
  if (text.length > 260) return undefined;
  const colon = text.lastIndexOf(':');
  const host = colon >= 0 ? text.slice(0, colon) : text;
  if (colon >= 0 && !PORT.test(text.slice(colon + 1))) return undefined;
  if (IPV4.test(host)) return hostPort(text);
  if (!HOST.test(host)) return undefined;
  // A time (12:30) is not an address; a name with a port is.
  if (colon >= 0) return /^[0-9.]+$/.test(host) ? undefined : hostPort(text);
  // A bare name: only with dots, in lower case, ending as a host does.
  if (host !== host.toLowerCase() || !host.includes('.')) return undefined;
  const ending = host.slice(host.lastIndexOf('.') + 1);
  return HOST_ENDINGS.has(ending) ? { host } : undefined;
}
