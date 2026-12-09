/**
 * Outbound proxy support for the link to Fivo. Customer networks often allow the internet
 * only through an HTTP proxy: the gateway then asks the proxy for a CONNECT tunnel to the
 * Fivo address and runs TLS, with its client certificate, inside that tunnel. The proxy
 * sees the host name and port and nothing else.
 *
 * Only the link to Fivo uses the proxy (WebSocket, long-poll, enroll, renew). Engines are on
 * the local network and are always reached directly.
 */
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';

export interface ProxyChoice {
  /** `http://host:port` of the proxy. May carry credentials: never log or print this. */
  url: URL;
  /** The variable it came from. */
  source: string;
}

type Env = Record<string, string | undefined>;

/** True when NO_PROXY lists the host: `*`, an exact name, a suffix (`.example.com` or `example.com`), with an optional port. */
export function noProxyMatches(noProxy: string | undefined, host: string, port: number): boolean {
  const name = host.toLowerCase().replace(/^\[|\]$/g, '');
  for (const raw of (noProxy ?? '').split(/[,\s]+/)) {
    let entry = raw.trim().toLowerCase();
    if (entry === '') continue;
    if (entry === '*') return true;
    const withPort = /^(.+):(\d+)$/.exec(entry);
    if (withPort !== null && net.isIP(entry) === 0) {
      if (Number(withPort[2]) !== port) continue;
      entry = withPort[1] ?? '';
    }
    entry = entry.replace(/^\*?\./, '');
    if (name === entry || name.endsWith(`.${entry}`)) return true;
  }
  return false;
}

/**
 * The proxy for an https address, from HTTPS_PROXY (or https_proxy), unless NO_PROXY (or
 * no_proxy) excludes the host. Throws when the variable is set but unusable, so a typo is
 * not silently a direct connection.
 */
export function proxyFor(target: string, env: Env = process.env): ProxyChoice | undefined {
  const source = ['HTTPS_PROXY', 'https_proxy'].find((name) => env[name]?.trim());
  if (source === undefined) return undefined;
  const address = new URL(target);
  const port = Number(address.port || 443);
  if (noProxyMatches(env.NO_PROXY ?? env.no_proxy, address.hostname, port)) return undefined;
  let url: URL;
  try {
    const text = (env[source] ?? '').trim();
    url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? text : `http://${text}`);
  } catch {
    throw new Error(`${source} is not a proxy address`);
  }
  if (url.protocol !== 'http:') {
    throw new Error(`${source} must be an http:// proxy address (it tunnels https with CONNECT)`);
  }
  return { url, source };
}

/** `host:port (from HTTPS_PROXY)`: safe to print, the credentials are left out. */
export function describeProxy(choice: ProxyChoice): string {
  return `${choice.url.hostname}:${choice.url.port || '80'} (from ${choice.source})`;
}

/** Asks the proxy for a tunnel to host:port. Resolves with the raw socket once it answers 200. */
export function openTunnel(
  proxy: URL,
  host: string,
  port: number,
  timeoutMs = 15_000,
): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    const authority = `${host.includes(':') ? `[${host}]` : host}:${port}`;
    const headers: Record<string, string> = { Host: authority };
    if (proxy.username !== '') {
      const user = decodeURIComponent(proxy.username);
      const password = decodeURIComponent(proxy.password);
      headers['Proxy-Authorization'] =
        `Basic ${Buffer.from(`${user}:${password}`).toString('base64')}`;
    }
    const request = http.request({
      host: proxy.hostname,
      port: Number(proxy.port || 80),
      method: 'CONNECT',
      path: authority,
      headers,
      agent: false,
      timeout: timeoutMs,
    });
    request.once('connect', (response, socket) => {
      if (response.statusCode !== 200) {
        socket.destroy();
        reject(new Error(`the proxy answered ${response.statusCode ?? 0} to CONNECT`));
        return;
      }
      resolve(socket);
    });
    request.once('timeout', () => request.destroy(new Error('the proxy did not answer in time')));
    request.once('error', (error: NodeJS.ErrnoException) =>
      reject(new Error(`the proxy cannot be reached (${error.code ?? 'error'})`)),
    );
    request.end();
  });
}

type ConnectionOptions = tls.ConnectionOptions & { host?: string; port?: number | string };

/**
 * An https agent whose connections go through the proxy. TLS to Fivo (server check, client
 * certificate) runs end to end inside the tunnel, exactly as on a direct connection.
 */
class TunnelAgent extends https.Agent {
  readonly #proxy: URL;

  constructor(proxy: URL) {
    super({ keepAlive: false });
    this.#proxy = proxy;
  }

  override createConnection(
    options: ConnectionOptions,
    callback?: (error: Error | null, socket: net.Socket) => void,
  ): net.Socket {
    const host = String(options.host ?? '');
    const done = callback ?? ((): void => undefined);
    openTunnel(this.#proxy, host, Number(options.port ?? 443)).then(
      (socket) => {
        const secure = tls.connect({
          ...options,
          socket,
          // A server name is only for DNS names: Node refuses an IP address here.
          ...(options.servername === undefined && net.isIP(host) === 0 ? { servername: host } : {}),
        });
        done(null, secure);
      },
      (error: Error) => done(error, undefined as unknown as net.Socket),
    );
    // The socket is handed over through the callback once the tunnel is open.
    return undefined as unknown as net.Socket;
  }
}

/** The agent for an https address: a tunnel through the proxy, or undefined for a direct one. */
export function agentFor(target: string, env: Env = process.env): https.Agent | undefined {
  const choice = proxyFor(target, env);
  return choice === undefined ? undefined : new TunnelAgent(choice.url);
}
