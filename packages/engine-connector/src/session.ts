/**
 * One kept session per engine (Architecture section 9): log in on first use, reuse the cookie,
 * one login at a time, on 401 log in once and retry, back off after refused logins so a wrong
 * password cannot lock the account, log out on shutdown. Every call passes the runtime
 * allow-list and the certificate pin; the server id is checked after each login.
 */
import type { RequestSpec } from './allowlist';
import { MirthClient } from './client';
import type { MirthResponse } from './client';
import {
  channelStatisticsResponseSchema,
  channelStatusResponseSchema,
  channelStatusesResponseSchema,
  systemStatsResponseSchema,
} from './contract';
import type { ChannelStatistics, DashboardStatus, SystemStats } from './contract';
import { READ_CALLS } from './read-calls';
import { fetchChannelDefinition } from './reads/definition-read';
import { channelModifiedTimesOf, channelRevisionOf } from './reads/deployment';
import { ReadError } from './reads/errors';
import {
  INITIAL_STATE_VALUES,
  RuntimeAllowList,
  RuntimeAllowListError,
  connectorMapXml,
  isMessageId,
  isMetaDataId,
} from './runtime-allowlist';
import type { ConnectorAction, ControlAction, InitialStateValue } from './runtime-allowlist';

export interface EngineCredentials {
  username: string;
  password: string;
}

export interface EngineTarget {
  /** `https://host[:port]` */
  baseUrl: string;
  fingerprint: string;
  /** The server id the engine must answer with. */
  serverId: string;
}

export interface EngineSessionOptions extends EngineTarget {
  /** Called at each login; the answer is used once and not kept. */
  credentials: () => Promise<EngineCredentials>;
  timeoutMs?: number;
  /** First wait after a refused login; doubles up to `backoffMaxMs`. */
  backoffBaseMs?: number;
  backoffMaxMs?: number;
  now?: () => number;
  /** M10 AC2a: the sensitive reads this engine's config turns on; none when absent. */
  sensitiveReads?: () => readonly string[];
  /**
   * M15 (task 4.1): called once, while the session is made, with the one object that can
   * send the two certificate store PUTs through this session. Whoever makes the session
   * hands it to the install and rollback runner and to nobody else. Without this option
   * nothing can send them: `call` refuses both before any network activity.
   */
  storeWriter?: (writer: CertificateStoreWriter) => void;
}

/** One entry of a store to write. `key` only in the local store. PEM text: never logged. */
export interface StoreWriteEntry {
  alias: string;
  certificate: string;
  key?: string | undefined;
}

/**
 * How a store PUT ended. `written`: the engine answered 204. `not_sent`: refused before any
 * network activity, or the engine answered 401 (it did not run the call). `rejected`: the
 * engine answered with any other status but 502, 503 and 504; in every recording such a PUT
 * left the store as it was, but the caller still reads the store before it decides.
 * `uncertain`: no answer, a timeout, or a 502, 503 or 504 (a proxy in front of the engine
 * can answer so while the engine still runs the PUT): the store may have been written, and
 * may still be written a moment later.
 * Nothing of the engine's answer is kept: a 500 of the plugin can carry a Java stack trace.
 */
export type StoreWriteOutcome = 'written' | 'not_sent' | 'rejected' | 'uncertain';

/**
 * M15: the only sender of `PUT /api/tlsmanager/localCertificates` and
 * `/trustedCertificates`. A PUT replaces the whole store, so `entries` is every entry the
 * store is to hold. Sent once: never again after an answer or a lost one. `channelsInUse` is
 * never sent.
 */
export class CertificateStoreWriter {
  readonly #send: (spec: RequestSpec) => Promise<StoreWriteOutcome>;

  /** Made by an EngineSession only: `send` holds the session's grant. */
  constructor(send: (spec: RequestSpec) => Promise<StoreWriteOutcome>) {
    this.#send = send;
  }

  put(store: 'local' | 'trusted', entries: readonly StoreWriteEntry[]): Promise<StoreWriteOutcome> {
    const list =
      store === 'local'
        ? {
            localCertificate: entries.map((one) => ({
              alias: one.alias,
              certificate: one.certificate,
              key: one.key,
            })),
          }
        : {
            trustedCertificate: entries.map((one) => ({
              alias: one.alias,
              certificate: one.certificate,
            })),
          };
    return this.#send({
      method: 'PUT',
      path: `/api/tlsmanager/${store === 'local' ? 'localCertificates' : 'trustedCertificates'}`,
      body: { kind: 'tls-store-json', text: JSON.stringify({ list }) },
    });
  }
}

/** A call that did not give the expected answer. Carries a fixed code, never engine text. */
export class EngineCallError extends Error {
  constructor(
    readonly code:
      'login_refused' | 'server_id_mismatch' | 'unauthorized' | 'unexpected_status' | 'bad_answer',
    readonly call: string,
    readonly status?: number,
  ) {
    super(`${call}: ${code}${status === undefined ? '' : ` (status ${status})`}`);
    this.name = 'EngineCallError';
  }
}

/** Thrown without touching the network while the session waits after refused logins. */
export class EngineBackoffError extends Error {
  constructor(readonly retryAt: number) {
    super('login is backing off after refused logins');
    this.name = 'EngineBackoffError';
  }
}

export class EngineSession {
  readonly #client: MirthClient;
  readonly #options: EngineSessionOptions;
  readonly #now: () => number;
  #login: Promise<void> | undefined;
  #failures = 0;
  #retryAt = 0;
  /** Logins sent, for tests and the status page. */
  logins = 0;

  constructor(options: EngineSessionOptions) {
    this.#options = options;
    this.#now = options.now ?? Date.now;
    const allowList = new RuntimeAllowList(
      options.sensitiveReads === undefined ? {} : { sensitiveReads: options.sensitiveReads },
    );
    this.#client = new MirthClient({
      target: options.baseUrl,
      fingerprint: options.fingerprint,
      allowList,
      ...(options.timeoutMs === undefined ? {} : { timeoutMs: options.timeoutMs }),
    });
    // M15: the grant is taken here, once, and lives only in the writer's closure. It is
    // taken also when no writer is asked for, so that nobody can take it later.
    const grant = allowList.takeStoreWriteGrant();
    options.storeWriter?.(new CertificateStoreWriter((spec) => this.#writeStore(spec, grant)));
  }

  /**
   * One store PUT, sent once. A 401 means the engine did not run it: the session logs in
   * again and sends it one more time, as `call` does. Never throws.
   */
  async #writeStore(spec: RequestSpec, grant: object): Promise<StoreWriteOutcome> {
    try {
      // Refused here, before a login, when the request is not exactly a store PUT.
      this.#client.check(spec, grant);
      await this.#ensureLogin();
    } catch {
      return 'not_sent';
    }
    for (let attempt = 1; ; attempt++) {
      let status: number;
      try {
        status = (await this.#client.request(spec, grant)).status;
      } catch {
        return 'uncertain';
      }
      if (status === 204) return 'written';
      // A proxy in front of the engine can answer 502, 503 or 504 while the engine still
      // runs the PUT: the caller watches the store, as after no answer.
      if (status === 502 || status === 503 || status === 504) return 'uncertain';
      if (status !== 401) return 'rejected';
      this.#client.dropSession();
      if (attempt === 2) return 'not_sent';
      try {
        await this.#ensureLogin();
      } catch {
        return 'not_sent';
      }
    }
  }

  get loggedIn(): boolean {
    return this.#client.hasSession;
  }

  /** Epoch ms until which logins are held back, or 0. */
  get backoffUntil(): number {
    return this.#retryAt > this.#now() ? this.#retryAt : 0;
  }

  /** One login at a time: callers that arrive during a login wait for that one. */
  #ensureLogin(): Promise<void> {
    if (this.#client.hasSession) return Promise.resolve();
    this.#login ??= this.#doLogin().finally(() => (this.#login = undefined));
    return this.#login;
  }

  async #doLogin(): Promise<void> {
    if (this.#retryAt > this.#now()) throw new EngineBackoffError(this.#retryAt);
    const credentials = await this.#options.credentials();
    this.logins++;
    const response = await this.#client.login(credentials.username, credentials.password);
    if (response.status !== 200 || !this.#client.hasSession) {
      this.#refused();
      throw new EngineCallError('login_refused', 'login', response.status);
    }
    const id = await this.#client.request({ method: 'GET', path: '/api/server/id' });
    if (id.status !== 200 || id.body.trim() !== this.#options.serverId) {
      // The pinned certificate answered with another identity: leave at once, and wait.
      await this.#client.logout().catch(() => undefined);
      this.#refused();
      throw new EngineCallError('server_id_mismatch', 'server-id');
    }
    this.#failures = 0;
    this.#retryAt = 0;
  }

  #refused(): void {
    this.#failures++;
    const base = this.#options.backoffBaseMs ?? 5_000;
    const max = this.#options.backoffMaxMs ?? 15 * 60_000;
    this.#retryAt = this.#now() + Math.min(max, base * 2 ** (this.#failures - 1));
  }

  /**
   * Sends one allow-listed call inside the session. A 401 means the engine did not run the
   * call, so the session logs in once more and sends it once more; a second 401 is an error.
   */
  async call(spec: RequestSpec): Promise<MirthResponse> {
    // The gate first: a request that is not on the list opens nothing, not even a login.
    // The two certificate store PUTs are never on it for this method (M15: only the
    // session's store writer holds their grant).
    this.#client.check(spec);
    await this.#ensureLogin();
    const first = await this.#client.request(spec);
    if (first.status !== 401) return first;
    this.#client.dropSession();
    await this.#ensureLogin();
    const second = await this.#client.request(spec);
    if (second.status === 401) {
      this.#client.dropSession();
      throw new EngineCallError('unauthorized', second.call.id, 401);
    }
    return second;
  }

  async #get<T>(path: string, parse: (body: string) => T, query?: Record<string, string>) {
    const response = await this.call({ method: 'GET', path, ...(query ? { query } : {}) });
    if (response.status !== 200) {
      throw new EngineCallError('unexpected_status', response.call.id, response.status);
    }
    try {
      return parse(response.body);
    } catch {
      throw new EngineCallError('bad_answer', response.call.id, response.status);
    }
  }

  version(): Promise<string> {
    return this.#get('/api/server/version', (body) => body.trim());
  }

  systemStats(): Promise<SystemStats> {
    return this.#get('/api/system/stats', (body) =>
      systemStatsResponseSchema.parse(JSON.parse(body)),
    );
  }

  /** Bulk call 1 of the poller: every channel, deployed or not. */
  channelStatuses(): Promise<DashboardStatus[]> {
    return this.#get(
      '/api/channels/statuses',
      (body) => channelStatusesResponseSchema.parse(JSON.parse(body)),
      { includeUndeployed: 'true' },
    );
  }

  /** Bulk call 2 of the poller. */
  channelStatistics(): Promise<ChannelStatistics[]> {
    return this.#get(
      '/api/channels/statistics',
      (body) => channelStatisticsResponseSchema.parse(JSON.parse(body)),
      { includeUndeployed: 'true' },
    );
  }

  /** One channel's status, or undefined when it is not deployed (Mirth answers 404). */
  async channelStatus(channelId: string): Promise<DashboardStatus | undefined> {
    const response = await this.call({ method: 'GET', path: `/api/channels/${channelId}/status` });
    if (response.status === 404) return undefined;
    if (response.status !== 200) {
      throw new EngineCallError('unexpected_status', response.call.id, response.status);
    }
    try {
      return channelStatusResponseSchema.parse(JSON.parse(response.body));
    } catch {
      throw new EngineCallError('bad_answer', response.call.id, response.status);
    }
  }

  /**
   * M17 F1: every channel's last-modified time, in one light call
   * (`GET /server/channelMetadata`). Channel id -> epoch ms, or null when the engine gave none.
   */
  channelModifiedTimes(): Promise<Map<string, number | null>> {
    return this.#get('/api/server/channelMetadata', (body) =>
      channelModifiedTimesOf(body.trim() === '' ? null : JSON.parse(body)),
    );
  }

  /**
   * M17 F1: the saved revision of one channel, read from its definition
   * (`GET /channels/{id}`), or undefined when the engine has no such channel (404). The
   * definition is parsed for that one number and dropped here. An answer above `maxBytes`,
   * or one without a revision, is a `bad_answer`.
   */
  async channelRevision(channelId: string, maxBytes: number): Promise<number | undefined> {
    // M20: read as XML and converted (definition-read.ts); never the engine's JSON form.
    const call = READ_CALLS.channel.id;
    let status: number | undefined;
    let read;
    try {
      read = await fetchChannelDefinition(
        {
          call: async (spec) => {
            const response = await this.call(spec);
            status = response.status;
            return response;
          },
        },
        channelId,
        maxBytes,
      );
    } catch (error) {
      if (!(error instanceof ReadError)) throw error;
      throw new EngineCallError(
        error.code === 'engine_error' ? 'unexpected_status' : 'bad_answer',
        call,
        status,
      );
    }
    if (read.kind === 'not_found') return undefined;
    const revision = read.kind === 'ok' ? channelRevisionOf(read.value) : undefined;
    if (revision === undefined) throw new EngineCallError('bad_answer', call, status);
    return revision;
  }

  /** Sends one control. Success is the 204 itself; the caller re-reads the status. */
  async control(action: ControlAction, channelId: string): Promise<void> {
    const response = await this.call({
      method: 'POST',
      path: `/api/channels/${channelId}/_${action}`,
      query: { returnErrors: 'true' },
    });
    if (response.status !== 204) {
      throw new EngineCallError('unexpected_status', response.call.id, response.status);
    }
  }

  /**
   * Starts or stops one connector of a channel (M10 AC6a). `metaDataId` must be a
   * non-negative integer (0 is the source): anything else is refused before any call.
   * Success is the 204 itself.
   */
  async connectorControl(
    action: ConnectorAction,
    channelId: string,
    metaDataId: number,
  ): Promise<void> {
    if (!isMetaDataId(metaDataId)) throw new RuntimeAllowListError('POST');
    const response = await this.call({
      method: 'POST',
      path: `/api/channels/${channelId}/connector/${metaDataId}/_${action}`,
      query: { returnErrors: 'true' },
    });
    if (response.status !== 204) {
      throw new EngineCallError('unexpected_status', response.call.id, response.status);
    }
  }

  /**
   * M10 AC6b1: the four change calls of an agent's tier 3 and 4 tools. Each is sent once;
   * success is the 204 itself. Every argument is checked before any call.
   */
  async #change(spec: RequestSpec): Promise<void> {
    const response = await this.call(spec);
    if (response.status !== 204) {
      throw new EngineCallError('unexpected_status', response.call.id, response.status);
    }
  }

  /** `POST /channels/{id}/enabled/{true|false}`. */
  async setChannelEnabled(channelId: string, enabled: boolean): Promise<void> {
    if (typeof enabled !== 'boolean') throw new RuntimeAllowListError('POST');
    await this.#change({
      method: 'POST',
      path: `/api/channels/${channelId}/enabled/${enabled ? 'true' : 'false'}`,
    });
  }

  /** `POST /channels/{id}/initialState/{STARTED|PAUSED|STOPPED}`. */
  async setInitialState(channelId: string, state: InitialStateValue): Promise<void> {
    if (!(INITIAL_STATE_VALUES as readonly unknown[]).includes(state)) {
      throw new RuntimeAllowListError('POST');
    }
    await this.#change({
      method: 'POST',
      path: `/api/channels/${channelId}/initialState/${state}`,
    });
  }

  /**
   * `POST /channels/_clearStatistics` for exactly one channel: received, filtered, sent and
   * error. The body names that one channel id and nothing else (connectorMapXml).
   */
  async clearStatistics(channelId: string): Promise<void> {
    await this.#change({
      method: 'POST',
      path: '/api/channels/_clearStatistics',
      query: { received: 'true', filtered: 'true', sent: 'true', error: 'true' },
      body: { kind: 'connector-map-xml', text: connectorMapXml(channelId) },
    });
  }

  /**
   * `POST /channels/{id}/messages/{messageId}/_reprocess` with no query: `replace` is never
   * sent, so the engine's default (false) holds and the original message stays as it is.
   */
  async reprocessMessage(channelId: string, messageId: number): Promise<void> {
    if (!isMessageId(messageId)) throw new RuntimeAllowListError('POST');
    await this.#change({
      method: 'POST',
      path: `/api/channels/${channelId}/messages/${messageId}/_reprocess`,
    });
  }

  /** Logs out if a session is open. Never throws. */
  async logout(): Promise<void> {
    await this.#login?.catch(() => undefined);
    if (this.#client.hasSession) await this.#client.logout().catch(() => undefined);
  }
}

/** The sessions of a gateway, one per engine id. */
export class SessionPool {
  readonly #sessions = new Map<string, { key: string; session: EngineSession }>();

  /** Makes the pool match `engines`; changed and removed engines are logged out. */
  async configure(engines: ReadonlyMap<string, EngineSessionOptions>): Promise<void> {
    for (const [id, held] of [...this.#sessions]) {
      const next = engines.get(id);
      if (next === undefined || keyOf(next) !== held.key) {
        this.#sessions.delete(id);
        await held.session.logout();
      }
    }
    for (const [id, options] of engines) {
      if (!this.#sessions.has(id)) {
        this.#sessions.set(id, { key: keyOf(options), session: new EngineSession(options) });
      }
    }
  }

  get(engineId: string): EngineSession | undefined {
    return this.#sessions.get(engineId)?.session;
  }

  /** Logs every session out, for shutdown. */
  async close(): Promise<void> {
    const sessions = [...this.#sessions.values()];
    this.#sessions.clear();
    await Promise.all(sessions.map((held) => held.session.logout()));
  }
}

function keyOf(target: EngineTarget): string {
  return `${target.baseUrl}|${target.fingerprint.toUpperCase()}|${target.serverId}`;
}
