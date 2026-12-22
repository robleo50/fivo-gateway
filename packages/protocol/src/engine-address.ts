/**
 * M23: the one compare of two engine addresses (`https://host:port`).
 *
 * A login sealed for an address is sent to no other one. Everyone who has to decide "is this
 * the same address" asks here: the gateway before a discovery and before it signs in with a
 * stored login, and Fivo Connect before it seals. Runs in browsers and in Node (WHATWG URL).
 *
 * Two addresses are the same when, after reading both:
 *  - the scheme is the same (`https` or `http`, in any case);
 *  - the host is the same without regard to case, and with one trailing dot of a name taken
 *    off (`engine.example.` is the name `engine.example` written in full);
 *  - the port is the same number (`:0443` is 443, and no port is the scheme's own);
 *  - an IPv6 host is the same address in whatever form it was written.
 *
 * Anything that cannot be read as only `scheme://host[:port]` is different from everything,
 * itself included: a user name or password, a path, a query, a fragment, a backslash, a
 * space or control character, another scheme, an empty host. A host in other letters that
 * only looks the same is another host (it reads as another `xn--` name).
 */

interface ReadAddress {
  scheme: string;
  host: string;
  port: number;
}

/** Only `scheme://host[:port]` and at most one closing slash; no space, `\`, `@`, `?`, `#`. */
// eslint-disable-next-line no-control-regex
const SHAPE = /^https?:\/\/[^\s\\/?#@\u0000-\u001f\u007f]+\/?$/i;

const DEFAULT_PORTS: Readonly<Record<string, number>> = { 'https:': 443, 'http:': 80 };

function readAddress(text: unknown): ReadAddress | undefined {
  if (typeof text !== 'string' || text.length > 2048 || !SHAPE.test(text)) return undefined;
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    return undefined;
  }
  const defaultPort = DEFAULT_PORTS[url.protocol];
  if (defaultPort === undefined) return undefined;
  if (url.username !== '' || url.password !== '') return undefined;
  if ((url.pathname !== '/' && url.pathname !== '') || url.search !== '' || url.hash !== '') {
    return undefined;
  }
  // The URL reader already made the host lower case, an IPv6 address its one short form and
  // an IPv4 address four decimal numbers.
  let host = url.hostname.toLowerCase();
  if (!host.startsWith('[') && host.endsWith('.')) host = host.slice(0, -1);
  if (host === '' || host.endsWith('.')) return undefined;
  const port = url.port === '' ? defaultPort : Number(url.port);
  if (!Number.isInteger(port) || port < 0 || port > 65535) return undefined;
  return { scheme: url.protocol, host, port };
}

/** True only when both texts are readable engine addresses and name the same one. */
export function sameEngineAddress(a: string, b: string): boolean {
  const first = readAddress(a);
  const second = readAddress(b);
  if (first === undefined || second === undefined) return false;
  return first.scheme === second.scheme && first.host === second.host && first.port === second.port;
}
