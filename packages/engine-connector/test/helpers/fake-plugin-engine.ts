/**
 * A fake Mirth 4.5.2 with the certificate plugin (NovaMap TLS Manager), for M15 (task 4.7).
 * An HTTPS server, so the real session, the real certificate pin and the real allow-list are
 * on the path of every call.
 *
 * It behaves as the plugin was recorded on 17 Dec 2026 (test/fixtures/novamap-1.0.0/
 * stores.json; store-replay.test.ts replays that recording against this fake, so the two
 * cannot drift apart), and it is no kinder than the plugin:
 *  - a PUT replaces the whole store; 204 with an empty body is success;
 *  - GET: an empty store is `{"list":null}`, one entry is an object, several are an array;
 *    every PEM text comes back with two line ends, the key as PKCS#8;
 *  - aliases are kept in lower case;
 *  - an unknown field, an entry without a key, a text that is no certificate: 500, and the
 *    store stays exactly as it was. Some 500 answers carry a stack trace (`STACK_MARKER`):
 *    nothing of it may reach a frame or a log line;
 *  - an entry with two certificates: 500 when the base64 of the first ends with padding,
 *    otherwise 204 and only the first is kept, silently;
 *  - an EC key as PKCS#8 fails the whole PUT below plugin 1.0.7; as SEC1 it is taken (unless
 *    `sec1Accepted` is off, as on Java 21) and comes back as PKCS#8;
 *  - `channelsInUse` names every channel whose saved definition names the alias, in exactly
 *    that case, deployed or not, in either store.
 *
 * Channels have a state, an initial state and connectors, and take the channel controls.
 * `fault` can cut any call: before the engine does it, after it did, or with no answer while
 * the engine does it a little later (`drop_late`, after `lateMs`). `reorder` lets a store
 * come back in another order, as a Java keystore may. All data is made up.
 */
import { X509Certificate, createPrivateKey } from 'node:crypto';
import https from 'node:https';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { definitionXmlToJson } from '../../src/index';
import { channelPut } from './engine-time-rule';
import { xmlOfText } from './save-engine';
import { makeSelfSignedCertificate } from './self-signed';

/** A channel definition in the engine's JSON form. */
// eslint-disable-next-line @typescript-eslint/no-explicit-any -- tests read nested fields freely
export type DefinitionJson = { channel: Record<string, any> & { revision: number } };

export const STACK_MARKER = 'FAKE-plugin-stack-trace';

export type ChannelState = 'STARTED' | 'PAUSED' | 'STOPPED';

export interface PluginConnector {
  metaDataId: number;
  name: string;
  state: ChannelState;
  /** What came in. A real sender counts a message here before it is sent or queued. */
  received: number;
  sent: number;
  error: number;
  queued: number;
  queueEnabled: boolean;
}

export interface PluginChannel {
  id: string;
  name: string;
  /** The aliases its saved definition names, as written there (case kept). */
  aliases: string[];
  deployed: boolean;
  /** The time of its last deploy, as the engine's clock had it. */
  deployedAt: number;
  state: ChannelState;
  initialState: ChannelState;
  /** Saves since the deploy. */
  delta: number;
  templatesChanged: boolean;
  connectors: PluginConnector[];
}

export interface StoredEntry {
  alias: string;
  certificate: string;
  key: string | undefined;
}

/** What `fault` may answer: a status, or no answer at all before or after the engine acted. */
export type Fault = number | 'drop_before' | 'drop_after' | 'drop_late' | undefined;

export const pluginChannelId = (n: number): string =>
  `${n.toString(16).padStart(8, '0')}-7777-4333-8444-555555555555`;

const PEM_BLOCK = /-----BEGIN ([A-Z ]+)-----\r?\n([A-Za-z0-9+/=\r\n]+?)-----END \1-----/g;

function blocks(text: string): { label: string; base64: string; pem: string }[] {
  return [...text.matchAll(PEM_BLOCK)].map((found) => ({
    label: found[1] as string,
    base64: (found[2] as string).replace(/\s/g, ''),
    pem: found[0],
  }));
}

const KNOWN_FIELDS = new Set(['alias', 'certificate', 'key', 'channelsInUse']);
const ELEMENT = { local: 'localCertificate', trusted: 'trustedCertificate' } as const;
type Store = keyof typeof ELEMENT;

function versionBelow(version: string, minimum: [number, number, number]): boolean {
  const parts = version.split('.').map(Number);
  for (let index = 0; index < 3; index += 1) {
    const have = parts[index] ?? 0;
    if (have !== minimum[index]) return have < (minimum[index] as number);
  }
  return false;
}

export class FakePluginEngine {
  readonly certificate = makeSelfSignedCertificate('fake-plugin-engine');
  readonly stores: Record<Store, StoredEntry[]> = { local: [], trusted: [] };
  readonly channels: PluginChannel[] = [];
  /** Every request after the login, in order. A body is never kept. */
  readonly requests: { method: string; path: string }[] = [];
  /** Every PUT body as it arrived, for tests that check what was sent. */
  readonly puts: { store: Store; body: string; status: number }[] = [];
  pluginVersion: string | undefined = '1.0.0';
  /** False: as the plugin on Java 21, where an EC key as SEC1 fails too. */
  sec1Accepted = true;
  /** Runs before each answer (after the request is counted). */
  fault: ((method: string, path: string, n: number) => Fault) | undefined;
  /** True: a store answer has no `channelsInUse` field at all (M29 C4: use not known). */
  useHidden = false;
  /** How long after a `drop_late` the engine does what was asked. */
  lateMs = 20;
  /** The order a store is answered in by GET; what is kept is not changed. */
  reorder: ((entries: StoredEntry[], store: 'local' | 'trusted') => StoredEntry[]) | undefined;
  /** Runs after a channel was deployed. */
  onDeploy: ((channel: PluginChannel) => void) | undefined;
  /**
   * M29 C3b: the definitions of channels, in the engine's JSON form (`{ channel: ... }`), by
   * channel id. GET answers one as XML; a PUT with the held revision is taken, its revision
   * goes up by one and the channel's saved-but-not-deployed count with it.
   */
  readonly definitions = new Map<string, DefinitionJson>();
  /** Runs before the nth GET of a definition is answered (n from 1). */
  onDefinitionGet: ((channelId: string, n: number) => void) | undefined;
  /** Runs after the nth PUT of a definition was taken (n from 1). */
  onDefinitionPut: ((channelId: string, n: number) => void) | undefined;
  #definitionGets = 0;
  #definitionPuts = 0;
  /**
   * Controls (by `action:channelId`) that answer 500 and do nothing; a deploy that fails
   * leaves the channel UNDEPLOYED, as Mirth 4.5.2 does.
   */
  readonly failingControls = new Set<string>();
  /** The next n deploys of a channel fail as on Mirth 4.5.2: 204, and it is UNDEPLOYED. */
  readonly failingDeploys = new Map<string, number>();
  /** The saved revision of a channel that has no definition here. */
  readonly revisions = new Map<string, number>();
  /** The code of the one code template, linked to every channel; undefined: answers 500. */
  templateCode: string | undefined = 'made-up template';
  serverId = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
  user = 'made-up-user';
  password = 'made-up-pass phrase&=1';
  #session = 0;
  #clock = 1_765_800_000_000;
  readonly #server: https.Server;

  private constructor() {
    this.#server = https.createServer(
      { key: this.certificate.key, cert: this.certificate.cert },
      (request, response) => {
        const chunks: Buffer[] = [];
        request.on('data', (chunk: Buffer) => chunks.push(chunk));
        request.on('end', () => this.#handle(request, Buffer.concat(chunks).toString(), response));
      },
    );
  }

  static async start(): Promise<FakePluginEngine> {
    const fake = new FakePluginEngine();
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

  #tick(): number {
    this.#clock += 1000;
    return this.#clock;
  }

  /** The engine drops every session, as after a restart. */
  dropSessions(): void {
    this.#session++;
  }

  addChannel(
    n: number,
    name: string,
    aliases: string[],
    options: Partial<Omit<PluginChannel, 'id' | 'name' | 'aliases'>> = {},
  ): PluginChannel {
    const state = options.state ?? 'STARTED';
    const channel: PluginChannel = {
      id: pluginChannelId(n),
      name,
      aliases,
      deployed: true,
      deployedAt: this.#tick(),
      state,
      initialState: 'STARTED',
      delta: 0,
      templatesChanged: false,
      connectors: [
        connector(0, 'Source', state === 'STARTED' ? 'STARTED' : 'STOPPED'),
        connector(1, 'Destination 1', state),
      ],
      ...options,
    };
    this.channels.push(channel);
    return channel;
  }

  /** Puts entries into a store directly, as if they had always been there. */
  seed(store: Store, entries: StoredEntry[]): void {
    this.stores[store] = entries.map((one) => ({ ...one, alias: one.alias.toLowerCase() }));
  }

  count(method: string, match: (path: string) => boolean): number {
    return this.requests.filter((one) => one.method === method && match(one.path)).length;
  }

  // --- the plugin's stores ---------------------------------------------------------------

  #inUse(alias: string): null | { string: string | string[] } {
    const names = this.channels.filter((one) => one.aliases.includes(alias)).map((one) => one.name);
    if (names.length === 0) return null;
    return { string: names.length === 1 ? (names[0] as string) : names };
  }

  #read(store: Store): unknown {
    const kept = this.stores[store];
    const entries = (this.reorder?.([...kept], store) ?? kept).map((one) => ({
      alias: one.alias,
      certificate: `${one.certificate}\n\n`,
      ...(this.useHidden ? {} : { channelsInUse: this.#inUse(one.alias) }),
      ...(one.key === undefined ? {} : { key: `${one.key}\n\n` }),
    }));
    if (entries.length === 0) return { list: null };
    return { list: { [ELEMENT[store]]: entries.length === 1 ? entries[0] : entries } };
  }

  /** The new store, or the 500 the plugin answers; nothing is changed here. */
  #parsePut(store: Store, text: string): StoredEntry[] | { trace: boolean } {
    const quiet = { trace: false };
    const loud = { trace: true };
    let body: unknown;
    try {
      body = JSON.parse(text);
    } catch {
      return quiet;
    }
    const list = (body as { list?: unknown } | null)?.list;
    if (typeof list !== 'object' || list === null) return quiet;
    if (Object.keys(list).join() !== ELEMENT[store]) return quiet;
    const value = (list as Record<string, unknown>)[ELEMENT[store]];
    const sent = Array.isArray(value) ? value : [value];
    const next: StoredEntry[] = [];
    for (const one of sent as unknown[]) {
      if (typeof one !== 'object' || one === null) return quiet;
      const entry = one as Record<string, unknown>;
      for (const key of Object.keys(entry)) if (!KNOWN_FIELDS.has(key)) return quiet;
      if (typeof entry.alias !== 'string' || entry.alias === '') return quiet;
      if (typeof entry.certificate !== 'string') return loud;
      const certificates = blocks(entry.certificate).filter((b) => b.label === 'CERTIFICATE');
      const first = certificates[0];
      if (first === undefined) return loud;
      // Two certificates: an error or a silent loss, by the padding of the first.
      if (certificates.length > 1 && first.base64.endsWith('=')) return loud;
      let certificate: string;
      try {
        certificate = new X509Certificate(first.pem).toString().trimEnd();
      } catch {
        return loud;
      }
      if (store === 'trusted') {
        if (entry.key !== undefined) return quiet;
        next.push({ alias: entry.alias.toLowerCase(), certificate, key: undefined });
        continue;
      }
      if (typeof entry.key !== 'string' || entry.key === '') return loud;
      let key: string;
      try {
        const parsed = createPrivateKey(entry.key);
        if (parsed.asymmetricKeyType === 'ec') {
          const sec1 = blocks(entry.key)[0]?.label === 'EC PRIVATE KEY';
          const old = versionBelow(this.pluginVersion ?? '0.0.0', [1, 0, 7]);
          if (old && (!sec1 || !this.sec1Accepted)) return quiet;
        }
        key = parsed.export({ type: 'pkcs8', format: 'pem' }).toString().trimEnd();
      } catch {
        return loud;
      }
      next.push({ alias: entry.alias.toLowerCase(), certificate, key });
    }
    return next;
  }

  // --- channels --------------------------------------------------------------------------

  #status(channel: PluginChannel): Record<string, unknown> {
    const counts = (received: number, sent: number, error: number) => ({
      entry: [
        { 'com.mirth.connect.donkey.model.message.Status': 'RECEIVED', long: received },
        { 'com.mirth.connect.donkey.model.message.Status': 'SENT', long: sent },
        { 'com.mirth.connect.donkey.model.message.Status': 'ERROR', long: error },
      ],
    });
    const total = (pick: (one: PluginConnector) => number): number =>
      channel.connectors.reduce((sum, one) => sum + pick(one), 0);
    const base = { channelId: channel.id, waitForPrevious: false };
    return {
      ...base,
      name: channel.name,
      state: channel.deployed ? channel.state : 'UNDEPLOYED',
      statistics: counts(
        total((one) => one.received),
        total((one) => one.sent),
        total((one) => one.error),
      ),
      lifetimeStatistics: counts(0, 0, 0),
      queueEnabled: false,
      queued: total((one) => one.queued),
      statusType: 'CHANNEL',
      deployedRevisionDelta: channel.deployed ? channel.delta : 0,
      ...(channel.deployed
        ? { deployedDate: { time: channel.deployedAt, timezone: 'America/New_York' } }
        : {}),
      codeTemplatesChanged: channel.deployed && channel.templatesChanged,
      childStatuses: !channel.deployed
        ? null
        : {
            dashboardStatus: channel.connectors.map((one) => ({
              ...base,
              name: one.name,
              state: one.state,
              statistics: counts(one.received, one.sent, one.error),
              lifetimeStatistics: counts(0, 0, 0),
              queueEnabled: one.queueEnabled,
              queued: one.queued,
              statusType: one.metaDataId === 0 ? 'SOURCE_CONNECTOR' : 'DESTINATION_CONNECTOR',
              metaDataId: one.metaDataId,
            })),
          },
    };
  }

  #setState(channel: PluginChannel, state: ChannelState): void {
    channel.state = state;
    for (const one of channel.connectors) {
      // A paused channel: its source is stopped, its destinations keep sending.
      one.state = state === 'PAUSED' ? (one.metaDataId === 0 ? 'STOPPED' : 'STARTED') : state;
    }
  }

  /** What the engine does for one control. False: the channel cannot take it. */
  control(action: string, channel: PluginChannel): boolean {
    if (action === 'deploy') {
      channel.deployed = true;
      channel.deployedAt = this.#tick();
      channel.delta = 0;
      channel.templatesChanged = false;
      this.#setState(channel, channel.initialState);
      this.onDeploy?.(channel);
      return true;
    }
    if (!channel.deployed) return false;
    if (action === 'undeploy') channel.deployed = false;
    else if (action === 'start' || action === 'resume') this.#setState(channel, 'STARTED');
    else if (action === 'stop' || action === 'halt') this.#setState(channel, 'STOPPED');
    else if (action === 'pause') this.#setState(channel, 'PAUSED');
    else return false;
    return true;
  }

  /** A deploy that failed: the channel was undeployed first and did not come up. */
  #failDeploy(path: string): void {
    const id = /^\/api\/channels\/([0-9a-f-]{36})\/_deploy$/.exec(path)?.[1];
    const channel = this.channels.find((one) => one.id === id);
    if (channel !== undefined) channel.deployed = false;
  }

  // --- http ------------------------------------------------------------------------------

  #handle(request: IncomingMessage, body: string, response: ServerResponse): void {
    const url = new URL(request.url ?? '/', 'https://fake');
    const method = request.method ?? '';
    const path = url.pathname;
    const send = (status: number, value?: unknown, type = 'application/json'): void => {
      if (value === undefined) {
        response.writeHead(status).end();
        return;
      }
      response.writeHead(status, { 'Content-Type': type });
      response.end(typeof value === 'string' ? value : JSON.stringify(value));
    };
    if (request.headers['x-requested-with'] === undefined) return send(400, { message: 'header' });
    const cookie = `JSESSIONID=fake-${this.#session}`;
    if (method === 'POST' && path === '/api/users/_login') {
      const form = new URLSearchParams(body);
      const ok = form.get('username') === this.user && form.get('password') === this.password;
      if (ok) response.setHeader('Set-Cookie', [`${cookie}; Path=/api; Secure`]);
      return send(ok ? 200 : 401, {
        'com.mirth.connect.model.LoginStatus': { status: ok ? 'SUCCESS' : 'FAIL' },
      });
    }
    if (!(request.headers.cookie ?? '').includes(cookie)) return send(401, { status: '401' });
    if (method === 'POST' && path === '/api/users/_logout') {
      this.#session++;
      return send(204);
    }
    if (method === 'GET' && path === '/api/server/id')
      return send(200, this.serverId, 'text/plain');
    this.requests.push({ method, path });
    const fault = this.fault?.(method, path, this.requests.length);
    if (fault === 'drop_before') return void request.socket.destroy();
    if (fault === 'drop_late') {
      setTimeout(() => this.act(method, path, body, url.search), this.lateMs);
      return void request.socket.destroy();
    }
    if (typeof fault === 'number') {
      this.#failDeploy(path);
      return send(fault, { status: 'made-up' });
    }
    const answer = this.act(method, path, body, url.search);
    if (fault === 'drop_after') return void request.socket.destroy();
    send(answer.status, answer.body, answer.type);
  }

  /** What the engine does and answers for one call. Tests may call it without the network. */
  act(
    method: string,
    path: string,
    body = '',
    search = '',
  ): { status: number; body?: unknown; type?: string } {
    const store = /^\/api\/tlsmanager\/(local|trusted)Certificates$/.exec(path)?.[1] as
      Store | undefined;
    if (store !== undefined) {
      if (this.pluginVersion === undefined) return { status: 404, body: { status: '404' } };
      if (method === 'GET') return { status: 200, body: this.#read(store) };
      if (method !== 'PUT') return { status: 405 };
      const next = this.#parsePut(store, body);
      if (!Array.isArray(next)) {
        this.puts.push({ store, body, status: 500 });
        return next.trace
          ? {
              status: 500,
              body: `<exception><stackTrace>${STACK_MARKER} at made.up.Class(MadeUp.java:1)</stackTrace></exception>`,
              type: 'application/xml',
            }
          : { status: 500 };
      }
      this.stores[store] = next;
      this.puts.push({ store, body, status: 204 });
      return { status: 204 };
    }
    const held = /^\/api\/channels\/([0-9a-f-]{36})$/.exec(path)?.[1];
    if (held !== undefined && (method === 'GET' || method === 'PUT')) {
      if (method === 'GET') this.onDefinitionGet?.(held, ++this.#definitionGets);
      const current =
        this.definitions.get(held) ??
        (method === 'GET' && this.channels.some((one) => one.id === held)
          ? { channel: { id: held, revision: this.revisions.get(held) ?? 1 } }
          : undefined);
      if (current === undefined) return { status: 404, body: { status: '404' } };
      if (method === 'GET') {
        return { status: 200, body: xmlOfText(JSON.stringify(current)), type: 'application/xml' };
      }
      const sent = JSON.parse(definitionXmlToJson(body, 64 * 1024 * 1024)) as DefinitionJson;
      // As the engine: by the time of the last change, never by the revision.
      const end = channelPut(current.channel, sent.channel, new URLSearchParams(search));
      if (end === 'refused') return { status: 200, body: { boolean: false } };
      sent.channel.revision = current.channel.revision + (end === 'taken' ? 1 : 0);
      this.definitions.set(held, sent);
      const channel = this.channels.find((one) => one.id === held);
      if (channel !== undefined) channel.delta += 1;
      this.onDefinitionPut?.(held, ++this.#definitionPuts);
      return { status: 200, body: { boolean: true } };
    }
    if (method === 'GET') {
      if (path === '/api/server/version') return { status: 200, body: '4.5.2', type: 'text/plain' };
      if (path === '/api/codeTemplateLibraries' || path === '/api/codeTemplates') {
        if (this.templateCode === undefined) return { status: 500 };
        const id = '99999999-7777-4333-8444-555555555555';
        return {
          status: 200,
          type: 'application/xml',
          body:
            path === '/api/codeTemplates'
              ? `<list><codeTemplate version="4.5.2"><id>${id}</id><name>made-up</name><revision>1</revision><properties class="com.mirth.connect.model.codetemplates.BasicCodeTemplateProperties"><type>FUNCTION</type><code>${this.templateCode}</code></properties></codeTemplate></list>`
              : `<list><codeTemplateLibrary version="4.5.2"><id>${id}</id><name>made-up</name><revision>1</revision><includeNewChannels>true</includeNewChannels><enabledChannelIds/><disabledChannelIds/><codeTemplates><codeTemplate version="4.5.2"><id>${id}</id></codeTemplate></codeTemplates></codeTemplateLibrary></list>`,
        };
      }
      if (path === '/api/extensions/plugins') {
        const entry =
          this.pluginVersion === undefined
            ? []
            : [
                {
                  string: 'TLS Manager',
                  pluginMetaData: {
                    name: 'TLS Manager',
                    pluginVersion: this.pluginVersion,
                    mirthVersion: '4.5.2',
                    enabled: true,
                  },
                },
              ];
        return { status: 200, body: { map: { entry } } };
      }
      if (path === '/api/channels/statuses') {
        const list = this.channels.map((one) => this.#status(one));
        return {
          status: 200,
          body: {
            list:
              list.length === 0 ? null : { dashboardStatus: list.length === 1 ? list[0] : list },
          },
        };
      }
      if (path === '/api/channels/statistics') return { status: 200, body: { list: null } };
      if (path === '/api/channels/idsAndNames') {
        return {
          status: 200,
          body: { map: { entry: this.channels.map((one) => ({ string: [one.id, one.name] })) } },
        };
      }
      const status = /^\/api\/channels\/([0-9a-f-]{36})\/status$/.exec(path);
      const channel = this.channels.find((one) => one.id === status?.[1]);
      if (channel?.deployed === true) {
        return { status: 200, body: { dashboardStatus: this.#status(channel) } };
      }
      return { status: 404, body: { status: '404' } };
    }
    const control = /^\/api\/channels\/([0-9a-f-]{36})\/_([a-z]+)$/.exec(path);
    const channel = this.channels.find((one) => one.id === control?.[1]);
    if (method === 'POST' && control !== null && channel !== undefined) {
      const action = control[2] as string;
      if (this.failingControls.has(`${action}:${channel.id}`)) {
        this.#failDeploy(path);
        return { status: 500 };
      }
      const failing = this.failingDeploys.get(channel.id) ?? 0;
      if (action === 'deploy' && failing > 0) {
        this.failingDeploys.set(channel.id, failing - 1);
        this.#failDeploy(path);
        return { status: 204 };
      }
      return this.control(action, channel) ? { status: 204 } : { status: 500 };
    }
    return { status: 404, body: { status: '404' } };
  }
}

function connector(metaDataId: number, name: string, state: ChannelState): PluginConnector {
  return {
    metaDataId,
    name,
    state,
    received: 0,
    sent: 0,
    error: 0,
    queued: 0,
    queueEnabled: false,
  };
}
