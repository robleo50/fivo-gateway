import https from 'node:https';
import type { IncomingHttpHeaders, IncomingMessage, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { makeSelfSignedCertificate } from './self-signed';
import { definitionXmlToJson } from '../../src/reads/definition-xml';
import { definitionXmlOf } from './definition-xml';
import { channelPut, storedTimeOf, withTime } from './engine-time-rule';

/**
 * M20: the body of a definition write as the engine reads it: XML (what the gateway sends) or
 * JSON, by its Content-Type. Throws when it is neither.
 */
function sentDefinition(body: string, contentType: string): unknown {
  return JSON.parse(
    contentType.startsWith('application/xml')
      ? definitionXmlToJson(body, Number.MAX_SAFE_INTEGER)
      : body,
  ) as unknown;
}

/**
 * A fake Mirth 4.5.2 for the session pool and the gateway: answers the runtime allow-list
 * only, in the shapes the probe recorded (bare one-item lists, null empty lists, 404 for an
 * undeployed channel's status, 204 for controls). All data in it is made up.
 */
export interface FakeChannel {
  name: string;
  /** undefined while the channel is not deployed. */
  state: string | undefined;
  received: number;
}

const NEXT: Record<string, string | undefined> = {
  _deploy: 'STARTED',
  _start: 'STARTED',
  _resume: 'STARTED',
  _pause: 'PAUSED',
  _stop: 'STOPPED',
  _halt: 'STOPPED',
  _undeploy: undefined,
};

function collapse<T>(key: string, items: T[]): Record<string, T | T[]> | null {
  if (items.length === 0) return null;
  return { [key]: items.length === 1 ? (items[0] as T) : items };
}

export class FakeEngine {
  readonly channels = new Map<string, FakeChannel>();
  readonly certificate = makeSelfSignedCertificate('fake-engine');
  readonly requests: { method: string; path: string }[] = [];
  /** Answers a path this fake does not know; undefined leaves the request to the fake. */
  extra:
    | ((
        method: string,
        url: URL,
        body: string,
        headers: IncomingHttpHeaders,
      ) => { status: number; body: string } | Promise<{ status: number; body: string }> | undefined)
    | undefined;
  /** M20: the Accept header of every `GET /api/channels/{id}`. */
  readonly definitionAccepts: string[] = [];
  /** M20: bytes to send for `GET /api/channels/{id}` as they are, whatever they hold. */
  readonly definitionBytes = new Map<string, Buffer>();
  /**
   * M10 AC6a: channel definitions for `GET` and `PUT /api/channels/{id}` (made up). Without an
   * entry the channel has no definition (404), as before. `time`: the last modified time the
   * engine holds, null for a channel without one; left out, the body's own, or one long ago.
   */
  readonly definitions = new Map<
    string,
    { revision: number; body: Record<string, unknown>; time?: number | null }
  >();
  /** M10 AC6b2a: code templates for `GET` and `PUT /api/codeTemplates/{id}` (made up). */
  readonly templates = new Map<string, { revision: number; body: Record<string, unknown> }>();
  /**
   * M20 U8a: an engine's global scripts and configuration map for `GET` and `PUT` of
   * `/api/server/globalScripts` and `/api/server/configurationMap` (made up), as JSON.
   */
  readonly settings = new Map<string, unknown>();
  /** Every PUT of a definition: its raw query string and body. */
  readonly puts: { path: string; query: string; contentType: string; body: string }[] = [];
  #timeOf(held: { body: Record<string, unknown>; time?: number | null } | undefined) {
    if (held === undefined) return null;
    return held.time === undefined ? (storedTimeOf(held.body) ?? 1_700_000_000_000) : held.time;
  }
  /** Someone edits the channel right after each read of its definition (revision + 1). */
  editAfterRead = false;
  /**
   * M10 AC6b1: every change call an agent's tier 3 and 4 tools make (enable, initial state,
   * clear statistics, reprocess): its path, raw query string, content type and body.
   */
  readonly changes: { path: string; query: string; contentType: string; body: string }[] = [];
  /** What the change calls set: channel id -> enabled, initial state. */
  readonly enabled = new Map<string, boolean>();
  readonly initialStates = new Map<string, string>();
  /** M10 AC6b2b: every `POST /api/channels` (an import): its raw query string and body. */
  readonly posts: { path: string; query: string; contentType: string; body: string }[] = [];
  /** Answer every import with this status instead of Mirth's boolean. */
  postStatus: number | undefined;
  /** M20 U5c: the answer of an import is lost: stored, and the connection is cut. */
  dropPostAnswer = false;
  /** What `GET /api/channels/{id}` answers for an id it does not have: a real 4.5.2 says 204. */
  noChannelStatus: 404 | 204 = 404;
  /** Answer every read of a definition with this status (an engine in trouble). */
  getStatus: number | undefined;
  /** Answer every PUT with this status instead of Mirth's boolean. */
  putStatus: number | undefined;
  /**
   * M20 U8b: what the engine stores of a PUT's text (a JVM on windows-1252, say). It answers
   * success all the same; only a read back shows it.
   */
  storeAs: ((text: string) => string) | undefined;
  /** M20 U8b: the answer of a PUT is lost: stored, and the connection is cut. */
  dropPutAnswer = false;
  /** M20 U8c: the engine's alerts as XML, by id. A write stores the alert of the body's id. */
  alerts: Map<string, string> | undefined;
  /** M20 U8c: the settings document as XML, as the engine holds it; a PUT merges into it. */
  serverSettingsXml: string | undefined;
  /**
   * M15: answers of an extension the fake has no model of (the certificate plugin's two
   * stores): GET path -> the JSON body. Made-up data only.
   */
  readonly extensionGets = new Map<string, unknown>();
  serverId = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
  user = 'made-up-user';
  password = 'made-up-pass phrase&=1';
  logins = 0;
  loginAttempts = 0;
  /** M23: every TCP connection that arrived, and every one that finished its TLS handshake. */
  connections = 0;
  tlsConnections = 0;
  /** Status reads that still show the old state after a control. */
  settleReads = 0;
  /** Hold each login this long, to prove logins are not sent in parallel. */
  loginDelayMs = 0;
  #session = 0;
  #raw: Buffer = Buffer.alloc(0);
  /**
   * M20 U7b: every message write and count call: method, path, raw query string, content type
   * and the body as text and as the bytes that arrived (hex). Made-up data only.
   */
  readonly messageWrites: {
    method: string;
    path: string;
    query: string;
    contentType: string;
    body: string;
    bodyHex: string;
  }[] = [];
  /** What `GET .../messages/count` answers. */
  messageCount = 0;
  /** A deployed channel's destinations, as its status names them. */
  destinations: { metaDataId: number; name: string }[] = [];
  /** Answer every message write with this status instead of Mirth's. */
  messageWriteStatus: number | undefined;
  /** Never answer a message write (a lost answer). */
  messageWriteHangs = false;
  /** M20 U7c: answer this many message writes, then never answer the next one. */
  messageWriteHangsAfter: number | undefined;
  #pending = new Map<string, { reads: number; state: string | undefined }>();
  readonly #server: https.Server;

  private constructor() {
    this.#server = https.createServer(
      { key: this.certificate.key, cert: this.certificate.cert },
      (request, response) => {
        const chunks: Buffer[] = [];
        request.on('data', (chunk: Buffer) => chunks.push(chunk));
        request.on('end', () => {
          this.#raw = Buffer.concat(chunks);
          this.#handle(request, this.#raw.toString(), response);
        });
      },
    );
    this.#server.on('connection', () => void this.connections++);
    this.#server.on('secureConnection', () => void this.tlsConnections++);
  }

  static async start(channels: Record<string, string> = {}): Promise<FakeEngine> {
    const fake = new FakeEngine();
    for (const [id, name] of Object.entries(channels)) {
      fake.channels.set(id, { name, state: 'STARTED', received: 0 });
    }
    await new Promise<void>((resolve) => fake.#server.listen(0, '127.0.0.1', resolve));
    return fake;
  }

  get url(): string {
    return `https://127.0.0.1:${(this.#server.address() as AddressInfo).port}`;
  }

  get fingerprint(): string {
    return this.certificate.fingerprint;
  }

  /** The engine forgets its sessions: the next call with the old cookie answers 401. */
  expireSessions(): void {
    this.#session++;
  }

  count(path: string): number {
    return this.requests.filter((request) => request.path.endsWith(path)).length;
  }

  async close(): Promise<void> {
    this.#server.closeAllConnections();
    await new Promise<void>((resolve) => this.#server.close(() => resolve()));
  }

  #status(id: string, channel: FakeChannel): Record<string, unknown> {
    const stats = {
      entry: [
        { 'com.mirth.connect.donkey.model.message.Status': 'RECEIVED', long: channel.received },
      ],
    };
    const base = {
      channelId: id,
      state: channel.state ?? 'STOPPED',
      statistics: stats,
      lifetimeStatistics: stats,
      queueEnabled: false,
      queued: 0,
      waitForPrevious: false,
    };
    return {
      ...base,
      name: channel.name,
      statusType: 'CHANNEL',
      deployedRevisionDelta: 0,
      deployedDate: { time: 1234567890123, timezone: 'Made/Up' },
      childStatuses: {
        // As Mirth's JSON does: one child is an object, several are a list.
        dashboardStatus:
          this.destinations.length === 0
            ? { ...base, name: 'Source', statusType: 'SOURCE_CONNECTOR', metaDataId: 0 }
            : [
                { ...base, name: 'Source', statusType: 'SOURCE_CONNECTOR', metaDataId: 0 },
                ...this.destinations.map((one) => ({
                  ...base,
                  name: one.name,
                  statusType: 'DESTINATION_CONNECTOR',
                  metaDataId: one.metaDataId,
                })),
              ],
      },
    };
  }

  #handle(request: IncomingMessage, body: string, response: ServerResponse): void {
    const url = new URL(request.url ?? '/', 'https://fake');
    const method = request.method ?? '';
    const path = url.pathname;
    this.requests.push({ method, path });
    const json = (status: number, value: unknown): void => {
      response.writeHead(status, { 'Content-Type': 'application/json' });
      response.end(JSON.stringify(value));
    };
    const text = (value: string): void => {
      response.writeHead(200, { 'Content-Type': 'text/plain' });
      response.end(value);
    };
    if (request.headers['x-requested-with'] === undefined) return json(400, { message: 'header' });
    const cookie = `JSESSIONID=fake-${this.#session}`;
    if (method === 'POST' && path === '/api/users/_login') {
      this.loginAttempts++;
      const form = new URLSearchParams(body);
      const ok = form.get('username') === this.user && form.get('password') === this.password;
      setTimeout(() => {
        if (ok) {
          this.logins++;
          response.setHeader('Set-Cookie', [`${cookie}; Path=/api; Secure`]);
        }
        json(ok ? 200 : 401, {
          'com.mirth.connect.model.LoginStatus': { status: ok ? 'SUCCESS' : 'FAIL' },
        });
      }, this.loginDelayMs);
      return;
    }
    if (!(request.headers.cookie ?? '').includes(cookie)) return json(401, { status: '401' });
    // M32 R1: paths a test adds (an engine plugin's own API), behind the same session.
    const added = this.extra?.(method, url, body, request.headers);
    if (added !== undefined) {
      void Promise.resolve(added).then((answer) => {
        response.writeHead(answer.status, { 'Content-Type': 'application/json' });
        response.end(answer.body);
      });
      return;
    }
    if (method === 'POST' && path === '/api/users/_logout') {
      this.#session++;
      response.writeHead(204).end();
      return;
    }
    if (method === 'GET' && this.extensionGets.has(path)) {
      return json(200, this.extensionGets.get(path));
    }
    if (method === 'GET' && path === '/api/server/id') return text(this.serverId);
    if (method === 'GET' && path === '/api/server/version') return text('4.5.2');
    if (method === 'GET' && path === '/api/system/stats') {
      const stats = {
        timestamp: { time: 1, timezone: 'Made/Up' },
        cpuUsagePct: 0.25,
        allocatedMemoryBytes: 2,
        freeMemoryBytes: 1,
        maxMemoryBytes: 4,
        diskFreeBytes: 8,
        diskTotalBytes: 16,
      };
      return json(200, { 'com.mirth.connect.model.SystemStats': stats });
    }
    if (method === 'GET' && path === '/api/channels/statuses') {
      // As Mirth does: the dashboard lists deployed channels only.
      const list = [...this.channels]
        .filter(([, channel]) => channel.state !== undefined)
        .map(([id, channel]) => this.#status(id, channel));
      return json(200, { list: collapse('dashboardStatus', list) });
    }
    if (method === 'GET' && path === '/api/channels/statistics') {
      const list = [...this.channels].map(([id, channel]) => ({
        serverId: this.serverId,
        channelId: id,
        received: channel.received,
        sent: 0,
        error: 0,
        filtered: 0,
        queued: 0,
      }));
      return json(200, { list: collapse('channelStatistics', list) });
    }
    // M20 U7b: the message writes and the count (MessageServletInterface, Mirth 4.5.2).
    const messages =
      /^\/api\/channels\/([0-9a-f-]{36})\/messages(?:\/(\d+|count|_reprocess|_removeAll|_import))?(\/_reprocess)?$/.exec(
        path,
      );
    if (messages !== null && (method !== 'GET' || messages[2] === 'count')) {
      this.messageWrites.push({
        method,
        path,
        query: url.search,
        contentType: String(request.headers['content-type'] ?? ''),
        body,
        bodyHex: this.#raw.toString('hex'),
      });
      if (method === 'GET') return json(200, { long: this.messageCount });
      if (this.messageWriteHangs) return;
      if (this.messageWriteHangsAfter !== undefined) {
        if (this.messageWriteHangsAfter === 0) return;
        this.messageWriteHangsAfter -= 1;
      }
      if (this.messageWriteStatus !== undefined) {
        return json(this.messageWriteStatus, { status: String(this.messageWriteStatus) });
      }
      // The send answers the new message's id with 201 (recorded: b17-send-message-1.json).
      if (method === 'POST' && messages[2] === undefined) return json(201, { long: 77 });
      if (messages[2] === '_removeAll') this.messageCount = 0;
      // Reprocess of one message: the change handler below answers it (and records it too).
      if (messages[3] === undefined) {
        response.writeHead(204);
        response.end();
        return;
      }
    }
    // M10 AC6b1: the four change calls. 204 like every void call of Mirth 4.5.2.
    const change =
      method === 'POST'
        ? (/^\/api\/channels\/([0-9a-f-]{36})\/(enabled|initialState)\/([A-Za-z]+)$/.exec(path) ??
          /^\/api\/channels\/([0-9a-f-]{36})\/(messages)\/(\d+)\/_reprocess$/.exec(path) ??
          /^\/api\/channels\/(_clearStatistics)$/.exec(path))
        : null;
    if (change !== null) {
      this.changes.push({
        path,
        query: url.search,
        contentType: String(request.headers['content-type'] ?? ''),
        body,
      });
      if (change[1] === '_clearStatistics') {
        // Only the channels the body names, and only what the query asks for.
        for (const [, id] of body.matchAll(/<string>([0-9a-f-]{36})<\/string>/g)) {
          const named = this.channels.get(id ?? '');
          if (named !== undefined && url.searchParams.get('received') === 'true') {
            named.received = 0;
          }
        }
        response.writeHead(204).end();
        return;
      }
      const target = change[1] ?? '';
      if (!this.channels.has(target)) return json(404, { status: '404' });
      if (change[2] === 'enabled') this.enabled.set(target, change[3] === 'true');
      if (change[2] === 'initialState') this.initialStates.set(target, change[3] ?? '');
      response.writeHead(204).end();
      return;
    }
    // M20 U5c: the ids and names of every channel, deployed or not.
    if (method === 'GET' && path === '/api/channels/idsAndNames') {
      const names = new Map([...this.channels].map(([id, channel]) => [id, channel.name]));
      for (const [id, held] of this.definitions) names.set(id, String(held.body.name ?? ''));
      const entries = [...names].map((pair) => ({ string: pair }));
      return json(200, { map: entries.length === 0 ? null : collapse('entry', entries) });
    }
    // M10 AC6b2b: the create of a channel. As Mirth 4.5.2: a boolean; false when it has the id.
    if (method === 'POST' && path === '/api/channels') {
      this.posts.push({
        path,
        query: url.search,
        contentType: String(request.headers['content-type'] ?? ''),
        body,
      });
      if (this.postStatus !== undefined) return json(this.postStatus, { status: 'made-up' });
      let sent: { channel?: Record<string, unknown> } & Record<string, unknown>;
      try {
        sent = sentDefinition(
          this.storeAs?.(body) ?? body,
          String(request.headers['content-type'] ?? ''),
        ) as typeof sent;
      } catch {
        return json(400, { status: '400' });
      }
      const made: Record<string, unknown> = { ...(sent.channel ?? sent) };
      const madeId = String(made.id ?? '').toLowerCase();
      if (this.definitions.has(madeId)) return json(200, { boolean: false });
      delete made.id;
      delete made.revision;
      this.definitions.set(madeId, { revision: 1, body: made });
      if (this.dropPostAnswer) return void request.socket.destroy();
      return json(200, { boolean: true });
    }
    // M20 U8c: engine alerts as XML (design.md A1 to A9). Every write is kept in `puts`.
    const alert = /^\/api\/alerts(?:\/([0-9a-f-]{36})(\/_enable|\/_disable)?)?$/i.exec(path);
    if (
      alert !== null &&
      this.alerts !== undefined &&
      (method !== 'GET' || request.headers.accept === 'application/xml')
    ) {
      const id = alert[1]?.toLowerCase();
      const xml = (status: number, answer: string): void => {
        response.writeHead(status, { 'Content-Type': 'application/xml' });
        response.end(answer);
      };
      if (method === 'GET') {
        if (id === undefined) return xml(200, `<list>${[...this.alerts.values()].join('')}</list>`);
        const held = this.alerts.get(id);
        return held === undefined ? json(404, null) : xml(200, held);
      }
      this.puts.push({
        path: `${method} ${path}`,
        query: url.search,
        contentType: String(request.headers['content-type'] ?? ''),
        body,
      });
      if (this.putStatus !== undefined) return json(this.putStatus, { status: 'made-up' });
      if (alert[2] !== undefined) {
        const held = id === undefined ? undefined : this.alerts.get(id);
        if (id === undefined || held === undefined) return json(404, null);
        const on = String(alert[2] === '/_enable');
        this.alerts.set(id, held.replace(/<enabled>\w+<\/enabled>/, `<enabled>${on}</enabled>`));
      } else {
        const stored = this.storeAs?.(body) ?? body;
        const bodyId = /<id>([^<]+)<\/id>/.exec(stored)?.[1]?.toLowerCase();
        if (bodyId === undefined || (method !== 'PUT' && method !== 'POST')) return json(500, null);
        this.alerts.set(bodyId, stored);
      }
      if (this.dropPutAnswer) return void request.socket.destroy();
      return json(204, null);
    }
    if (path === '/api/server/settings' && this.serverSettingsXml !== undefined) {
      if (method === 'GET' && request.headers.accept === 'application/xml') {
        response.writeHead(200, { 'Content-Type': 'application/xml' });
        response.end(this.serverSettingsXml);
        return;
      }
      if (method === 'PUT') {
        this.puts.push({
          path,
          query: url.search,
          contentType: String(request.headers['content-type'] ?? ''),
          body,
        });
        if (this.putStatus !== undefined) return json(this.putStatus, { status: 'made-up' });
        // As the engine: only the elements that are sent are written (design.md, row S1).
        let held = this.serverSettingsXml;
        for (const found of (this.storeAs?.(body) ?? body).matchAll(
          /<([A-Za-z]+)>([^<]*)<\/\1>/g,
        )) {
          const element = `<${found[1]}>${found[2]}</${found[1]}>`;
          const was = new RegExp(`<${found[1]}>[^<]*</${found[1]}>`);
          held = was.test(held)
            ? held.replace(was, () => element)
            : held.replace('</serverSettings>', () => `${element}</serverSettings>`);
        }
        this.serverSettingsXml = held;
        if (this.dropPutAnswer) return void request.socket.destroy();
        return json(204, null);
      }
    }
    if (path === '/api/server/globalScripts' || path === '/api/server/configurationMap') {
      if (method === 'GET' && this.settings.has(path)) {
        // M20: as the engine, by the Accept header. Settings are asked for as XML.
        if (request.headers.accept === 'application/xml') {
          response.writeHead(200, { 'Content-Type': 'application/xml' });
          response.end(definitionXmlOf(this.settings.get(path)));
          return;
        }
        return json(200, this.settings.get(path));
      }
      if (method === 'PUT') {
        this.puts.push({
          path,
          query: url.search,
          contentType: String(request.headers['content-type'] ?? ''),
          body,
        });
        if (this.putStatus !== undefined) return json(this.putStatus, { status: 'made-up' });
        this.settings.set(
          path,
          sentDefinition(
            this.storeAs?.(body) ?? body,
            String(request.headers['content-type'] ?? ''),
          ),
        );
        if (this.dropPutAnswer) return void request.socket.destroy();
        return json(204, null);
      }
    }
    const definitionOf = /^\/api\/(channels|codeTemplates)\/([0-9a-f-]{36})$/.exec(path);
    if (definitionOf !== null && (method === 'GET' || method === 'PUT')) {
      const channelId = definitionOf[2] ?? '';
      const kind = definitionOf[1] === 'channels' ? 'channel' : 'codeTemplate';
      const store = kind === 'channel' ? this.definitions : this.templates;
      const held = store.get(channelId);
      if (method === 'GET' && this.getStatus !== undefined) {
        return json(this.getStatus, { status: 'made-up' });
      }
      if (method === 'GET' && kind === 'channel') {
        this.definitionAccepts.push(String(request.headers.accept ?? ''));
        const bytes = this.definitionBytes.get(channelId);
        if (bytes !== undefined) {
          response.writeHead(200, { 'Content-Type': 'application/xml' });
          response.end(bytes);
          return;
        }
      }
      if (held === undefined) {
        if (method === 'GET' && kind === 'channel' && this.noChannelStatus === 204) {
          response.writeHead(204).end();
          return;
        }
        return json(404, { status: '404' });
      }
      if (method === 'GET') {
        const shown =
          kind === 'channel'
            ? withTime(held.body, this.#timeOf(this.definitions.get(channelId)))
            : held.body;
        const answer = { [kind]: { ...shown, id: channelId, revision: held.revision } };
        if (this.editAfterRead) {
          held.revision++;
          const edited = this.definitions.get(channelId);
          if (kind === 'channel' && edited !== undefined) edited.time = Date.now();
        }
        // M20: as the engine, by the Accept header. A channel is asked for as XML.
        if (request.headers.accept === 'application/xml') {
          response.writeHead(200, { 'Content-Type': 'application/xml' });
          response.end(definitionXmlOf(answer));
          return;
        }
        return json(200, answer);
      }
      this.puts.push({
        path,
        query: url.search,
        contentType: String(request.headers['content-type'] ?? ''),
        body,
      });
      if (this.putStatus !== undefined) return json(this.putStatus, { status: 'made-up' });
      let sent: Record<string, ({ revision?: unknown } & Record<string, unknown>) | undefined>;
      try {
        sent = sentDefinition(
          this.storeAs?.(body) ?? body,
          String(request.headers['content-type'] ?? ''),
        ) as typeof sent;
      } catch {
        return json(400, { status: '400' });
      }
      const rest: Record<string, unknown> = { ...(sent[kind] ?? {}) };
      if (kind === 'channel') {
        // As both engines: by the time of the last change, never by the revision.
        const holds = withTime(held.body, this.#timeOf(this.definitions.get(channelId)));
        const end = channelPut(holds, rest, url.searchParams);
        if (end === 'refused') return json(200, { boolean: false });
        delete rest.id;
        delete rest.revision;
        this.definitions.set(channelId, {
          revision: held.revision + (end === 'taken' ? 1 : 0),
          body: rest,
          time: storedTimeOf(rest),
        });
      } else {
        // A template: a stale revision is not written without `override`; the answer is false.
        const override = url.searchParams.get('override') === 'true';
        if (!override && rest.revision !== held.revision) return json(200, { boolean: false });
        delete rest.id;
        delete rest.revision;
        store.set(channelId, { revision: held.revision + 1, body: rest });
      }
      if (this.dropPutAnswer) return void request.socket.destroy();
      return json(200, { boolean: true });
    }
    const match =
      /^\/api\/channels\/([^/]+)\/(status|_[a-z]+|connector\/\d+\/_(?:start|stop))$/.exec(path);
    const id = match?.[1] ?? '';
    const channel = this.channels.get(id);
    if (match === null || channel === undefined) return json(404, { status: '404' });
    if (method === 'GET' && match[2] === 'status') {
      const pending = this.#pending.get(id);
      if (pending !== undefined && --pending.reads < 0) {
        channel.state = pending.state;
        this.#pending.delete(id);
      }
      if (channel.state === undefined) return json(404, { status: '404' });
      return json(200, { dashboardStatus: this.#status(id, channel) });
    }
    const action = match[2] ?? '';
    // A connector control (M10 AC6a): 204 on a deployed channel; the channel's state stays.
    if (method === 'POST' && action.startsWith('connector/')) {
      if (channel.state === undefined) return json(404, { status: '404' });
      response.writeHead(204).end();
      return;
    }
    if (method === 'POST' && action in NEXT) {
      if (this.settleReads > 0)
        this.#pending.set(id, { reads: this.settleReads, state: NEXT[action] });
      else channel.state = NEXT[action];
      response.writeHead(204).end();
      return;
    }
    json(404, { status: '404' });
  }
}
