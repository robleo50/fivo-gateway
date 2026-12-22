import https from 'node:https';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { makeSelfSignedCertificate } from './self-signed';
import type { TestCertificate } from './self-signed';

/** A small in-memory stand-in for the Mirth 4.5.2 REST API. All data in it is made up. */
export interface SeenRequest {
  method: string;
  path: string;
  query: string;
  headers: IncomingMessage['headers'];
  body: string;
}

interface FakeChannel {
  name: string;
  /** undefined while the channel is not deployed. */
  state: string | undefined;
  messages: { destinations: number }[];
}

export interface FakeMirthOptions {
  user?: string;
  password?: string;
  serverId?: string;
  /** Channels that exist before the probe starts: id -> name. */
  channels?: Record<string, string>;
  /** Return this status (with a JSON error body) for a matching request. */
  failOn?: (request: SeenRequest) => number | undefined;
  /** Put this text into every JSON answer as a value, and into error bodies. */
  echo?: string;
  /** Put this text into every JSON answer as a field name. */
  echoAsKey?: string;
  /**
   * M22 O1: the `url` of each connector `GET /api/extensions/connectors` lists. Left out: the
   * call answers 404. The server name (`GET /api/server/about`) is set by `serverName`.
   */
  connectorUrls?: string[];
  serverName?: string;
  /** The version text `GET /api/server/version` answers. Default 4.5.2. */
  version?: string;
}

export class FakeMirth {
  readonly requests: SeenRequest[] = [];
  /** Bytes of application data received, across all connections. */
  bytesReceived = 0;
  tlsConnections = 0;
  /** M23: every TCP connection that arrived, whether or not TLS followed. */
  connections = 0;
  readonly channels = new Map<string, FakeChannel>();
  readonly certificate: TestCertificate;
  readonly serverId: string;
  readonly user: string;
  readonly password: string;
  readonly #server: https.Server;
  readonly #options: FakeMirthOptions;
  readonly #session = 'JSESSIONID=fake-session-0001';
  #loggedIn = false;

  private constructor(options: FakeMirthOptions) {
    this.#options = options;
    this.user = options.user ?? 'made-up-user';
    this.password = options.password ?? 'made-up-pass phrase&=1';
    this.serverId = options.serverId ?? 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
    for (const [id, name] of Object.entries(options.channels ?? {})) {
      this.channels.set(id, { name, state: 'STARTED', messages: [] });
    }
    this.certificate = makeSelfSignedCertificate();
    this.#server = https.createServer(
      { key: this.certificate.key, cert: this.certificate.cert },
      (request, response) => {
        const chunks: Buffer[] = [];
        request.on('data', (chunk: Buffer) => chunks.push(chunk));
        request.on('end', () => this.#handle(request, Buffer.concat(chunks).toString(), response));
      },
    );
    this.#server.on('connection', () => void this.connections++);
    this.#server.on('secureConnection', (socket) => {
      this.tlsConnections++;
      socket.on('data', (chunk: Buffer) => (this.bytesReceived += chunk.length));
    });
  }

  static async start(options: FakeMirthOptions = {}): Promise<FakeMirth> {
    const fake = new FakeMirth(options);
    await new Promise<void>((resolve) => fake.#server.listen(0, '127.0.0.1', resolve));
    return fake;
  }

  get url(): string {
    return `https://127.0.0.1:${(this.#server.address() as AddressInfo).port}`;
  }

  get fingerprint(): string {
    return this.certificate.fingerprint;
  }

  async close(): Promise<void> {
    this.#server.closeAllConnections();
    await new Promise<void>((resolve) => this.#server.close(() => resolve()));
  }

  /** Requests other than login, logout and the server id read. */
  get workRequests(): SeenRequest[] {
    return this.requests.filter(
      (r) => !['/api/users/_login', '/api/users/_logout', '/api/server/id'].includes(r.path),
    );
  }

  #json(response: ServerResponse, status: number, value: unknown): void {
    let body = value;
    if (typeof body === 'object' && body !== null) {
      const extra: Record<string, unknown> = {};
      if (this.#options.echo !== undefined) extra.echoed = this.#options.echo;
      if (this.#options.echoAsKey !== undefined) extra[this.#options.echoAsKey] = 1;
      body = { ...body, ...extra };
    }
    response.writeHead(status, { 'Content-Type': 'application/json' });
    response.end(JSON.stringify(body));
  }

  #handle(request: IncomingMessage, body: string, response: ServerResponse): void {
    const url = new URL(request.url ?? '/', 'https://fake');
    const seen: SeenRequest = {
      method: request.method ?? '',
      path: url.pathname,
      query: url.search.replace(/^\?/, ''),
      headers: request.headers,
      body,
    };
    this.requests.push(seen);
    const { method, path } = seen;

    if (request.headers['x-requested-with'] === undefined) {
      response.writeHead(400, { 'Content-Type': 'text/html' });
      response.end('<html>All requests must have X-Requested-With header</html>');
      return;
    }
    const forced = this.#options.failOn?.(seen);
    if (forced !== undefined) {
      this.#json(response, forced, { message: `forced failure ${this.#options.echo ?? ''}` });
      return;
    }
    if (method === 'POST' && path === '/api/users/_login') {
      const form = new URLSearchParams(body);
      const ok = form.get('username') === this.user && form.get('password') === this.password;
      this.#loggedIn = ok;
      const status = { status: ok ? 'SUCCESS' : 'FAIL', message: ok ? null : 'made-up refusal' };
      response.setHeader('Set-Cookie', ok ? [`${this.#session}; Path=/api; Secure`] : []);
      this.#json(response, ok ? 200 : 401, { 'com.mirth.connect.model.LoginStatus': status });
      return;
    }
    if (!this.#loggedIn || !(request.headers.cookie ?? '').includes(this.#session)) {
      this.#json(response, 401, { message: 'Unauthorized', status: '401' });
      return;
    }
    if (method === 'POST' && path === '/api/users/_logout') {
      this.#loggedIn = false;
      response.writeHead(204).end();
      return;
    }
    const text = (value: string): void => {
      response.writeHead(200, { 'Content-Type': 'text/plain' });
      response.end(value);
    };
    if (method === 'GET') {
      if (path === '/api/server/id') return text(this.serverId);
      if (path === '/api/server/version') return text(this.#options.version ?? '4.5.2');
      if (path === '/api/server/about') {
        const name = this.#options.serverName ?? 'Made-up Server Name';
        const entry = [{ string: ['name', name] }, { string: 'count', int: 2 }];
        return this.#json(response, 200, { map: { entry } });
      }
      if (path === '/api/extensions/connectors' && this.#options.connectorUrls !== undefined) {
        const entry = this.#options.connectorUrls.map((url, index) => ({
          string: `Made-up Connector ${index}`,
          connectorMetaData: { name: `Made-up Connector ${index}`, author: 'Made-up', url },
        }));
        return this.#json(response, 200, { map: collapse('entry', entry) });
      }
      if (path === '/api/system/info') {
        const info = { jvmVersion: '17.0.0', osName: 'MadeUpOS', dbName: 'Made-up DB' };
        return this.#json(response, 200, { 'com.mirth.connect.model.SystemInfo': info });
      }
      if (path === '/api/system/stats') {
        const stats = { cpuUsagePct: 0.25, freeMemoryBytes: 123456, timestamp: { time: 99 } };
        return this.#json(response, 200, { 'com.mirth.connect.model.SystemStats': stats });
      }
      if (path === '/api/channels/statuses') {
        const list = [...this.channels].map(([id, c]) => this.#status(id, c));
        return this.#json(response, 200, { list: collapse('dashboardStatus', list) });
      }
      if (path === '/api/channels/statistics') {
        const list = [...this.channels].map(([id, c]) => ({
          serverId: this.serverId,
          channelId: id,
          received: c.messages.length,
          sent: 0,
        }));
        return this.#json(response, 200, { list: collapse('channelStatistics', list) });
      }
      if (path === '/api/channels/idsAndNames') {
        const entries = [...this.channels].map(([id, c]) => ({ string: [id, c.name] }));
        return this.#json(response, 200, { map: collapse('entry', entries) });
      }
    }
    if (method === 'POST' && path === '/api/channels') {
      const id = /<id>([^<]+)<\/id>/.exec(body)?.[1] ?? '';
      const name = /<name>([^<]+)<\/name>/.exec(body)?.[1] ?? '';
      const clash =
        this.channels.has(id) || [...this.channels.values()].some((c) => c.name === name);
      if (!clash) this.channels.set(id, { name, state: undefined, messages: [] });
      return this.#json(response, 200, { boolean: !clash });
    }
    const match = /^\/api\/channels\/([^/]+)(\/.*)?$/.exec(path);
    const channel = match?.[1] === undefined ? undefined : this.channels.get(match[1]);
    if (match?.[1] === undefined || channel === undefined) {
      this.#json(response, 404, { message: 'Not Found', url: path, status: '404' });
      return;
    }
    const id = match[1];
    const rest = match[2] ?? '';
    const done = (): void => void response.writeHead(204).end();
    if (method === 'DELETE' && rest === '') {
      this.channels.delete(id);
      return done();
    }
    if (method === 'POST') {
      const next: Record<string, string | undefined> = {
        '/_deploy': 'STARTED',
        '/_start': 'STARTED',
        '/_resume': 'STARTED',
        '/_pause': 'PAUSED',
        '/_stop': 'STOPPED',
        '/_undeploy': undefined,
      };
      if (rest in next) {
        channel.state = next[rest];
        return done();
      }
      if (rest === '/messages') {
        channel.messages.push({
          destinations: url.searchParams.has('destinationMetaDataId') ? 1 : 0,
        });
        return this.#json(response, 201, { long: channel.messages.length });
      }
    }
    if (method === 'GET' && rest === '/status') {
      if (channel.state === undefined) {
        this.#json(response, 404, { message: 'Not Found', url: path, status: '404' });
        return;
      }
      return this.#json(response, 200, { dashboardStatus: this.#status(id, channel) });
    }
    if (method === 'GET' && rest === '/messages') {
      const messages = channel.messages
        .map((message, index) => {
          const connector = (metaDataId: number, status: string) => ({
            int: metaDataId,
            connectorMessage: {
              messageId: index + 1,
              metaDataId,
              channelId: id,
              channelName: channel.name,
              connectorName: 'Made-up Connector',
              status,
              metaDataMap: null,
            },
          });
          const entries = [connector(0, 'TRANSFORMED')];
          if (message.destinations > 0) entries.push(connector(1, 'SENT'));
          return {
            messageId: index + 1,
            channelId: id,
            processed: true,
            connectorMessages: { '@class': 'linked-hash-map', entry: collapseList(entries) },
          };
        })
        .reverse();
      return this.#json(response, 200, { list: collapse('message', messages) });
    }
    this.#json(response, 404, { message: 'Not Found', url: path, status: '404' });
  }

  #status(id: string, channel: FakeChannel): Record<string, unknown> {
    return {
      channelId: id,
      name: channel.name,
      state: channel.state ?? 'STOPPED',
      deployedDate: { time: 1234567890123, timezone: 'Made/Up' },
      queued: 0,
    };
  }
}

/** Mirth's JSON: one item is written bare, several as an array. */
function collapseList<T>(items: T[]): T | T[] {
  return items.length === 1 ? (items[0] as T) : items;
}

/** Mirth's JSON: an empty list is null, otherwise an object holding the items under `key`. */
function collapse<T>(key: string, items: T[]): Record<string, T | T[]> | null {
  return items.length === 0 ? null : { [key]: collapseList(items) };
}
