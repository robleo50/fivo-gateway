import { isUtf8 } from 'node:buffer';
import http from 'node:http';
import type { IncomingHttpHeaders } from 'node:http';
import type { TLSSocket } from 'node:tls';
import type { AllowedCall, RequestSpec } from './allowlist';
import { connectPinned, normalizeFingerprint } from './pin';

export interface MirthResponse {
  /** The allow-list entry the request matched. */
  call: AllowedCall;
  status: number;
  headers: IncomingHttpHeaders;
  body: string;
  /**
   * M20: true when an XML answer was not UTF-8. `body` is then empty: bytes that cannot be
   * read are never turned into text with replacement characters.
   */
  malformedText?: true;
  /** TLS handshake and pin check. */
  connectMs: number;
  /** From sending the request to the end of the response. */
  responseMs: number;
}

/** The gate every request passes before a connection is opened: an allow-list. */
export interface RequestGate {
  /** Returns the matching entry, or throws. Never touches the network. */
  check(request: RequestSpec, grant?: object): AllowedCall;
}

export interface MirthClientOptions {
  /** `https://host[:port]`, nothing else: no path, no query, no credentials. */
  target: string;
  /** SHA-256 fingerprint of the server certificate, colon-separated hex. */
  fingerprint: string;
  allowList: RequestGate;
  timeoutMs?: number;
}

const MAX_BODY_BYTES = 64 * 1024 * 1024;

export function parseTarget(target: string): { host: string; port: number } {
  let url: URL;
  try {
    url = new URL(target);
  } catch {
    throw new Error('target must be an https URL such as https://host:8443');
  }
  if (url.protocol !== 'https:') throw new Error('target must use https');
  if (url.username !== '' || url.password !== '') {
    throw new Error('target must not carry credentials');
  }
  if ((url.pathname !== '/' && url.pathname !== '') || url.search !== '' || url.hash !== '') {
    throw new Error('target must be only https://host[:port]');
  }
  const host = url.hostname.replace(/^\[|\]$/g, '');
  return { host, port: url.port === '' ? 443 : Number(url.port) };
}

/**
 * Mirth Connect 4.5.2 REST client, used by the probe and by the gateway session pool.
 *
 * Every request passes the allow-list first, then travels over a connection whose
 * certificate matched the pin. Errors carry the call id and a status or error code only:
 * never a request body, a header or a response body.
 */
export class MirthClient {
  readonly #host: string;
  readonly #port: number;
  readonly #fingerprint: string;
  readonly #allowList: RequestGate;
  readonly #timeoutMs: number;
  #cookie: string | undefined;

  constructor(options: MirthClientOptions) {
    const { host, port } = parseTarget(options.target);
    this.#host = host;
    this.#port = port;
    this.#fingerprint = normalizeFingerprint(options.fingerprint);
    this.#allowList = options.allowList;
    this.#timeoutMs = options.timeoutMs ?? 30_000;
  }

  get hasSession(): boolean {
    return this.#cookie !== undefined;
  }

  /** Forgets the session cookie without a call, after the engine answered 401. */
  dropSession(): void {
    this.#cookie = undefined;
  }

  /** Asks the gate only: the matching entry, or throws. Opens no connection. */
  check(spec: RequestSpec, grant?: object): AllowedCall {
    return this.#allowList.check(spec, grant);
  }

  /** POST /api/users/_login. Keeps the session cookie in memory only. */
  async login(user: string, password: string): Promise<MirthResponse> {
    const form = new URLSearchParams({ username: user, password }).toString();
    const response = await this.request({
      method: 'POST',
      path: '/api/users/_login',
      body: { kind: 'login-form', text: form },
    });
    const cookies = response.headers['set-cookie'] ?? [];
    const session = cookies
      .map((cookie) => cookie.split(';')[0]?.trim() ?? '')
      .filter((pair) => pair.includes('='));
    if (response.status === 200 && session.length > 0) this.#cookie = session.join('; ');
    return response;
  }

  /** POST /api/users/_logout. The local session is dropped whatever the server answers. */
  async logout(): Promise<MirthResponse> {
    try {
      return await this.request({ method: 'POST', path: '/api/users/_logout' });
    } finally {
      this.#cookie = undefined;
    }
  }

  /**
   * `grant` is handed to the gate as it is: the runtime allow-list lets the two certificate
   * store PUTs pass only with its own grant (runtime-allowlist.ts).
   */
  async request(spec: RequestSpec, grant?: object): Promise<MirthResponse> {
    // 1. Allow-list, before anything touches the network.
    const call = this.#allowList.check(spec, grant);

    // 2. Pinned connection: refused before a single byte of the request is written.
    const connectStart = performance.now();
    const socket = await connectPinned({
      host: this.#host,
      port: this.#port,
      fingerprint: this.#fingerprint,
      timeoutMs: this.#timeoutMs,
    });
    const connectMs = performance.now() - connectStart;

    // 3. The request itself.
    const headers: Record<string, string> = {
      Host: this.#port === 443 ? this.#host : `${this.#host}:${this.#port}`,
      'X-Requested-With': 'OpenAPI',
      Accept: call.accept,
    };
    if (this.#cookie !== undefined) headers.Cookie = this.#cookie;
    let payload: Buffer | undefined;
    if (spec.body !== undefined) {
      payload = Buffer.from(spec.body.text, 'utf8');
      headers['Content-Type'] = CONTENT_TYPES[spec.body.kind];
      headers['Content-Length'] = String(payload.length);
    }
    const params = new URLSearchParams(spec.query ?? {});
    for (const [key, values] of Object.entries(spec.queryList ?? {})) {
      for (const value of values) params.append(key, value);
    }
    const query = params.toString();
    const path = query === '' ? spec.path : `${spec.path}?${query}`;

    const sendStart = performance.now();
    return await new Promise<MirthResponse>((resolve, reject) => {
      const fail = (reason: string): void => {
        socket.destroy();
        reject(new Error(`${call.id}: request failed (${reason})`));
      };
      const request = http.request(
        { agent: new PinnedAgent(socket), method: spec.method, path, headers },
        (response) => {
          const chunks: Buffer[] = [];
          let size = 0;
          response.on('data', (chunk: Buffer) => {
            size += chunk.length;
            if (size > MAX_BODY_BYTES) {
              request.destroy();
              fail('response too large');
              return;
            }
            chunks.push(chunk);
          });
          response.on('error', () => fail('response error'));
          response.on('end', () => {
            socket.destroy();
            const bytes = Buffer.concat(chunks);
            const malformed = call.accept === 'application/xml' && !isUtf8(bytes);
            resolve({
              call,
              status: response.statusCode ?? 0,
              headers: response.headers,
              body: malformed ? '' : bytes.toString('utf8'),
              ...(malformed ? { malformedText: true as const } : {}),
              connectMs,
              responseMs: performance.now() - sendStart,
            });
          });
        },
      );
      request.setTimeout(this.#timeoutMs, () => {
        request.destroy();
        fail('timeout');
      });
      request.on('error', (error: NodeJS.ErrnoException) => fail(error.code ?? 'error'));
      request.end(payload);
    });
  }
}

/** An agent that can only ever use the one socket whose certificate matched the pin. */
class PinnedAgent extends http.Agent {
  readonly #socket: TLSSocket;

  constructor(socket: TLSSocket) {
    super({ keepAlive: false, maxSockets: 1 });
    this.#socket = socket;
  }

  override createConnection(): TLSSocket {
    return this.#socket;
  }
}

const CONTENT_TYPES = {
  'login-form': 'application/x-www-form-urlencoded',
  'channel-xml': 'application/xml',
  'code-template-xml': 'application/xml',
  'global-scripts-xml': 'application/xml',
  'configuration-map-xml': 'application/xml',
  'server-settings-xml': 'application/xml',
  'engine-alert-xml': 'application/xml',
  'message-text': 'text/plain',
  'message-text-utf8': 'text/plain; charset=UTF-8',
  'message-xml': 'application/xml',
  'connector-map-xml': 'application/xml',
  'tls-store-json': 'application/json',
  'plugin-rules-json': 'text/plain',
} as const;
