export type Phase = 'a' | 'b';
export type Method = 'GET' | 'POST' | 'PUT' | 'DELETE' | 'PATCH';
export type BodyKind =
  | 'none'
  | 'login-form'
  // M20: a channel definition is written as XML (writes/definition-write.ts).
  | 'channel-xml'
  // M10 AC6b2a: the body of an agent's code template update. XML since M20.
  | 'code-template-xml'
  // M20 U8a: the bodies of an engine's global scripts and configuration map writes. XML.
  | 'global-scripts-xml'
  | 'configuration-map-xml'
  // M20 U8c: the named server settings, the changed fields only (server-settings.ts). XML.
  | 'server-settings-xml'
  // M20 U8c: one engine alert, whole: the engine's own XML with the named fields put in.
  | 'engine-alert-xml'
  | 'message-text'
  // M20 U7b: a person's sent message, as UTF-8 with the charset named (message-writes.ts).
  | 'message-text-utf8'
  // M20 U7c: one exported message a person imports, relayed as it is (message-writes.ts).
  | 'message-xml'
  // M10 AC6b1: the body of clear statistics, exactly one channel id (runtime-allowlist.ts).
  | 'connector-map-xml'
  // M15: a whole certificate store of the plugin, for the install and rollback runner only
  // (runtime-allowlist.ts, STORE_WRITE_CALLS).
  | 'tls-store-json'
  // M32 R1: one signed rule set for the engine's Fivo plugin (plugin-calls.ts).
  | 'plugin-rules-json';

/** One permitted call. `path` may hold the placeholder `{channelId}` (phase B only). */
export interface AllowedCall {
  id: string;
  method: Method;
  path: string;
  query: Readonly<Record<string, string>>;
  /**
   * One accept type per call. `application/xml`: the reads of a definition (M20) and the two
   * map viewer reads (M22 O1), both in read-calls.ts.
   */
  accept: 'application/json' | 'text/plain' | 'application/xml';
  body: BodyKind;
}

export interface RequestSpec {
  method: Method;
  path: string;
  query?: Readonly<Record<string, string>>;
  /**
   * M20 U7b: one query key sent once per value (a destination list). Only the message write
   * calls have a rule for it (message-writes.ts); every other gate refuses a request with one.
   */
  queryList?: Readonly<Record<string, readonly string[]>>;
  body?: { kind: Exclude<BodyKind, 'none'>; text: string };
  /**
   * M20 U8c: asks for the XML reader of a path that also has a JSON reader (the server
   * settings). Only a read call marked `whenAsked` matches it, and only it.
   */
  accept?: 'application/xml';
}

/** Thrown before any network activity when a request is not on the phase allow-list. */
export class AllowListError extends Error {
  constructor(phase: Phase, method: string, path: string) {
    super(`refused: ${method} ${path} is not on the phase ${phase} allow-list`);
    this.name = 'AllowListError';
  }
}

/** Thrown before any network activity when a request names an id other than the probe channel. */
export class ForeignChannelError extends Error {
  constructor() {
    super('refused: the request names an id that is not the probe channel');
    this.name = 'ForeignChannelError';
  }
}

const CHANNEL = '/api/channels/{channelId}';
const NO_QUERY = {} as const;
const RETURN_ERRORS = { returnErrors: 'true' } as const;

function call(
  id: string,
  method: Method,
  path: string,
  query: Readonly<Record<string, string>> = NO_QUERY,
  accept: AllowedCall['accept'] = 'application/json',
  body: BodyKind = 'none',
): AllowedCall {
  return { id, method, path, query, accept, body };
}

const SESSION: readonly AllowedCall[] = [
  call('login', 'POST', '/api/users/_login', NO_QUERY, 'application/json', 'login-form'),
  call('logout', 'POST', '/api/users/_logout'),
  call('server-id', 'GET', '/api/server/id', NO_QUERY, 'text/plain'),
];

/** Phase A: GET only, whole engine. Login and logout are the only other calls. */
const PHASE_A: readonly AllowedCall[] = [
  ...SESSION,
  call('server-version', 'GET', '/api/server/version', NO_QUERY, 'text/plain'),
  call('server-about', 'GET', '/api/server/about'),
  call('system-info', 'GET', '/api/system/info'),
  call('system-stats', 'GET', '/api/system/stats'),
  call('channel-statuses', 'GET', '/api/channels/statuses', { includeUndeployed: 'true' }),
  call('channel-statistics', 'GET', '/api/channels/statistics', { includeUndeployed: 'true' }),
];

/** Phase B: the probe channel only. Every channel path carries the probe channel id. */
const PHASE_B: readonly AllowedCall[] = [
  ...SESSION,
  call('channel-ids-and-names', 'GET', '/api/channels/idsAndNames'),
  call('create-channel', 'POST', '/api/channels', NO_QUERY, 'application/json', 'channel-xml'),
  call('deploy-channel', 'POST', `${CHANNEL}/_deploy`, RETURN_ERRORS),
  call('pause-channel', 'POST', `${CHANNEL}/_pause`, RETURN_ERRORS),
  call('resume-channel', 'POST', `${CHANNEL}/_resume`, RETURN_ERRORS),
  call('stop-channel', 'POST', `${CHANNEL}/_stop`, RETURN_ERRORS),
  call('start-channel', 'POST', `${CHANNEL}/_start`, RETURN_ERRORS),
  call('undeploy-channel', 'POST', `${CHANNEL}/_undeploy`, RETURN_ERRORS),
  call('channel-status', 'GET', `${CHANNEL}/status`),
  call('send-message', 'POST', `${CHANNEL}/messages`, NO_QUERY, 'application/json', 'message-text'),
  call(
    'send-message-to-destination',
    'POST',
    `${CHANNEL}/messages`,
    { destinationMetaDataId: '1' },
    'application/json',
    'message-text',
  ),
  call('message-search', 'GET', `${CHANNEL}/messages`, {
    includeContent: 'false',
    offset: '0',
    limit: '20',
  }),
  call('delete-channel', 'DELETE', CHANNEL),
];

/** The allow-list of a phase, for reports and tests. */
export function allowedCalls(phase: Phase): readonly AllowedCall[] {
  return phase === 'a' ? PHASE_A : PHASE_B;
}

const UUID = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;
const UUID_EXACT = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function sameQuery(
  a: Readonly<Record<string, string>>,
  b: Readonly<Record<string, string>>,
): boolean {
  const keys = Object.keys(a);
  return keys.length === Object.keys(b).length && keys.every((key) => a[key] === b[key]);
}

/**
 * The per-phase gate every request passes before a connection is opened.
 *
 * Mirth 4.5.2 cannot restrict an account, so this list is what keeps the probe read-only in
 * phase A and confined to its own channel in phase B.
 */
export class AllowList {
  #probeChannelId: string | undefined;

  constructor(readonly phase: Phase) {}

  /** Phase B: names the one channel id requests may carry. Can be set once. */
  bindProbeChannel(channelId: string): void {
    if (this.phase !== 'b') throw new Error('only phase B has a probe channel');
    if (this.#probeChannelId !== undefined) throw new Error('the probe channel is already set');
    if (!UUID_EXACT.test(channelId)) throw new Error('the probe channel id must be a UUID');
    this.#probeChannelId = channelId.toLowerCase();
  }

  get probeChannelId(): string | undefined {
    return this.#probeChannelId;
  }

  /** Returns the matching entry, or throws. Never touches the network. */
  check(request: RequestSpec): AllowedCall {
    // M20 U7b: a repeated query key belongs to the gateway's message writes only.
    if (request.queryList !== undefined) {
      throw new AllowListError(this.phase, request.method, request.path);
    }
    const query = request.query ?? NO_QUERY;
    this.#refuseForeignIds(request, query);
    const bodyKind: BodyKind = request.body?.kind ?? 'none';
    const match = allowedCalls(this.phase).find(
      (entry) =>
        entry.method === request.method &&
        this.#expand(entry.path) === request.path &&
        sameQuery(entry.query, query) &&
        entry.body === bodyKind,
    );
    if (match === undefined) throw new AllowListError(this.phase, request.method, request.path);
    return match;
  }

  #expand(template: string): string | undefined {
    if (!template.includes('{channelId}')) return template;
    if (this.#probeChannelId === undefined) return undefined;
    return template.replace('{channelId}', this.#probeChannelId);
  }

  /** Any UUID in the path, the query or a non-login body must be the probe channel id. */
  #refuseForeignIds(request: RequestSpec, query: Readonly<Record<string, string>>): void {
    const texts = [request.path, ...Object.keys(query), ...Object.values(query)];
    if (request.body !== undefined && request.body.kind !== 'login-form') {
      texts.push(request.body.text);
    }
    for (const text of texts) {
      for (const found of text.match(UUID) ?? []) {
        if (found.toLowerCase() !== this.#probeChannelId) throw new ForeignChannelError();
      }
    }
  }
}
