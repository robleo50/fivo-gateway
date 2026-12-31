import type { AllowedCall, RequestSpec } from './allowlist';
import { matchMessageWriteCall } from './message-write-calls';
import { matchReadCall } from './read-calls';
import { isStartEdit } from './writes/channel-guard';
import { PLUGIN_RULES_BODY_KIND, PLUGIN_RULES_ENTRY, pluginRulesBodyFits } from './plugin-calls';
import {
  ALERTS_PATH,
  CREATE_ENGINE_ALERT_CALL,
  DISABLE_ENGINE_ALERT_CALL,
  ENABLE_ENGINE_ALERT_CALL,
  ENGINE_ALERT_BODY_KIND,
  engineAlertBodyFits,
  UPDATE_ENGINE_ALERT_CALL,
} from './engine-alerts';
import {
  SERVER_SETTINGS_BODY_KIND,
  SERVER_SETTINGS_PATH,
  serverSettingsBodyFits,
  UPDATE_SERVER_SETTINGS_CALL,
} from './server-settings';

/**
 * The channel controls the gateway may send. `redeploy` is `deploy` on a deployed channel.
 * `halt` (M10 AC6a) stops a channel at once and drops the messages in flight.
 */
export const CONTROL_ACTIONS = [
  'start',
  'stop',
  'pause',
  'resume',
  'deploy',
  'undeploy',
  'halt',
] as const;
export type ControlAction = (typeof CONTROL_ACTIONS)[number];

/** The controls of one connector of a channel (M10 AC6a). */
export const CONNECTOR_ACTIONS = ['start', 'stop'] as const;
export type ConnectorAction = (typeof CONNECTOR_ACTIONS)[number];

/** Mirth's metaDataId is an int32; 0 is the source connector. */
export const META_DATA_ID_MAX = 2_147_483_647;
/** True for a connector's metaDataId: a non-negative integer that fits Mirth's int32. */
export const isMetaDataId = (value: unknown): value is number =>
  typeof value === 'number' && Number.isInteger(value) && value >= 0 && value <= META_DATA_ID_MAX;

/** Thrown before any network activity when a request is not on the runtime allow-list. */
export class RuntimeAllowListError extends Error {
  constructor(method: string) {
    // The path is left out on purpose: it may carry anything the caller passed in.
    super(`refused: this ${method} request is not on the gateway allow-list`);
    this.name = 'RuntimeAllowListError';
  }
}

const CHANNEL = '/api/channels/{channelId}';
const BULK = { includeUndeployed: 'true' } as const;
const RETURN_ERRORS = { returnErrors: 'true' } as const;
const json = 'application/json' as const;

function entry(
  id: string,
  method: AllowedCall['method'],
  path: string,
  query: Readonly<Record<string, string>> = {},
  accept: AllowedCall['accept'] = json,
  body: AllowedCall['body'] = 'none',
): AllowedCall {
  return { id, method, path, query, accept, body };
}

/**
 * M10 AC6b1: a channel's initial state, as the engine's OpenAPI document names the three
 * values of the `initialState` path parameter (Mirth 4.5.2).
 */
export const INITIAL_STATE_VALUES = ['STARTED', 'PAUSED', 'STOPPED'] as const;
export type InitialStateValue = (typeof INITIAL_STATE_VALUES)[number];

/** Mirth's messageId is an int64 path parameter; a positive integer JSON holds exactly. */
export const isMessageId = (value: unknown): value is number =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= 1;

const UUID_TEXT = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';

/**
 * The body of clear statistics for exactly one channel: the channel id mapped to a null list
 * of metaDataIds ("If the metaDataId list is null, then all statistics for the channel will
 * be cleared", the OpenAPI document's description of the request body), as XML. Throws for
 * anything that is not one channel id; there is no form of this body with two.
 */
export function connectorMapXml(channelId: string): string {
  if (!new RegExp(`^${UUID_TEXT}$`, 'i').test(channelId)) throw new RuntimeAllowListError('POST');
  return `<map><entry><string>${channelId.toLowerCase()}</string><null/></entry></map>`;
}
/** What the gate accepts as a `connector-map-xml` body: one entry, one channel id, null list. */
const ONE_CHANNEL_MAP = new RegExp(
  `^<map><entry><string>${UUID_TEXT}</string><null/></entry></map>$`,
);

/** The id of the one call that changes a definition: the rollback's PUT. */
export const UPDATE_CHANNEL_CALL = 'update-channel';
/** M10 AC6b2b: the one call that creates a channel: an agent's import. */
export const CREATE_CHANNEL_CALL = 'create-channel';
/** M10 AC6b2a: the one call that changes a code template: an agent's update. */
export const UPDATE_CODE_TEMPLATE_CALL = 'update-code-template';
/** M20 U8a: the one call that writes an engine's global scripts. */
export const UPDATE_GLOBAL_SCRIPTS_CALL = 'update-global-scripts';
/** M20 U8a: the one call that writes an engine's configuration map. */
export const UPDATE_CONFIGURATION_MAP_CALL = 'update-configuration-map';

/** Stands in the channel update's entry for a time in the one allowed form (`isStartEdit`). */
const START_EDIT = '{startEdit}';

const RUNTIME: readonly AllowedCall[] = [
  entry('login', 'POST', '/api/users/_login', {}, json, 'login-form'),
  entry('logout', 'POST', '/api/users/_logout'),
  entry('server-id', 'GET', '/api/server/id', {}, 'text/plain'),
  entry('server-version', 'GET', '/api/server/version', {}, 'text/plain'),
  entry('system-stats', 'GET', '/api/system/stats'),
  entry('channel-statuses', 'GET', '/api/channels/statuses', BULK),
  entry('channel-statistics', 'GET', '/api/channels/statistics', BULK),
  entry('channel-status', 'GET', `${CHANNEL}/status`),
  ...CONTROL_ACTIONS.map((action) =>
    entry(`${action}-channel`, 'POST', `${CHANNEL}/_${action}`, RETURN_ERRORS),
  ),
  ...CONNECTOR_ACTIONS.map((action) =>
    entry(
      `${action}-connector`,
      'POST',
      `${CHANNEL}/connector/{metaDataId}/_${action}`,
      RETURN_ERRORS,
    ),
  ),
  // M10 AC6a: every update of one channel. M35: with exactly one query, `startEdit`, in the one
  // form the engine parses (START_EDIT below; writes/channel-guard.ts), and never without it: the
  // engine compares no revision, so a PUT without it would overwrite a change made after the
  // read. Mirth's `override` can never be set. The body is XML
  // since M20 (writes/definition-write.ts): the engine's JSON body reader stores every
  // character outside ASCII as `?` on a JVM whose default charset is windows-1252. The answer
  // (a boolean) is still asked for as JSON. The same holds for the four entries below.
  entry(UPDATE_CHANNEL_CALL, 'PUT', CHANNEL, { startEdit: START_EDIT }, json, 'channel-xml'),
  // M10 AC6b2a: an agent's `code_template.update`, read from the engine's OpenAPI document
  // (Mirth 4.5.2): PUT /codeTemplates/{codeTemplateId}, whose only query is `override`. No
  // query at all here, so the engine refuses a stale revision. XML body. The channel PUT
  // above also carries an agent's `channel.update`.
  entry(
    UPDATE_CODE_TEMPLATE_CALL,
    'PUT',
    '/api/codeTemplates/{codeTemplateId}',
    {},
    json,
    'code-template-xml',
  ),
  // M20 U8a: an agent's `global_scripts.update` and `configuration_map.update`, and a
  // person's rollback of either. PUT /server/globalScripts and PUT /server/configurationMap
  // take no query at all (Mirth 4.5.2 OpenAPI document). XML body. Sent once, only after the
  // gateway read the same path and both digests matched (engine-settings.ts).
  entry(
    UPDATE_GLOBAL_SCRIPTS_CALL,
    'PUT',
    '/api/server/globalScripts',
    {},
    json,
    'global-scripts-xml',
  ),
  entry(
    UPDATE_CONFIGURATION_MAP_CALL,
    'PUT',
    '/api/server/configurationMap',
    {},
    json,
    'configuration-map-xml',
  ),
  // M20 U8c: a person's `server_settings.update` and `server_settings.rollback`. PUT
  // /server/settings takes no query (ConfigurationServletInterface.java:179-186). XML body
  // with the changed fields only; the gate below refuses any element outside the six names,
  // so no mail element can reach the engine (design.md S8).
  entry(
    UPDATE_SERVER_SETTINGS_CALL,
    'PUT',
    SERVER_SETTINGS_PATH,
    {},
    json,
    SERVER_SETTINGS_BODY_KIND,
  ),
  // M20 U8c: a person's change, rollback, create and switch of one engine alert
  // (AlertServletInterface.java:52-56, :164-169, :178-191). None takes a query. The two
  // bodies are XML and checked at the gate: one alertModel, no DOCTYPE or entity declaration,
  // and for the PUT the id of the path (the engine writes the alert of the body's id, A4).
  // There is no DELETE entry on any alert path.
  entry(
    UPDATE_ENGINE_ALERT_CALL,
    'PUT',
    `${ALERTS_PATH}/{alertId}`,
    {},
    json,
    ENGINE_ALERT_BODY_KIND,
  ),
  entry(CREATE_ENGINE_ALERT_CALL, 'POST', ALERTS_PATH, {}, json, ENGINE_ALERT_BODY_KIND),
  entry(ENABLE_ENGINE_ALERT_CALL, 'POST', `${ALERTS_PATH}/{alertId}/_enable`),
  entry(DISABLE_ENGINE_ALERT_CALL, 'POST', `${ALERTS_PATH}/{alertId}/_disable`),
  // M10 AC6b2b: an agent's `channel.import`, read from the engine's OpenAPI document (Mirth
  // 4.5.2): POST /channels (`createChannel`), which takes no parameter at all: no query, so
  // nothing that overwrites. XML body (the Channel). Sent only after the engine answered 404
  // for the channel's id (import.ts): a new channel, never one that exists.
  entry(CREATE_CHANNEL_CALL, 'POST', '/api/channels', {}, json, 'channel-xml'),
  // M10 AC6b1, agents only (tier 3 and 4), each read from the engine's OpenAPI document
  // (Mirth 4.5.2). None of the four offers `returnErrors`.
  //   POST /channels/{channelId}/enabled/{enabled}            enabled: boolean, no query
  //   POST /channels/{channelId}/initialState/{initialState}  STARTED | PAUSED | STOPPED, no query
  entry('set-channel-enabled', 'POST', `${CHANNEL}/enabled/{enabled}`),
  entry('set-channel-initial-state', 'POST', `${CHANNEL}/initialState/{initialState}`),
  //   POST /channels/{channelId}/messages/{messageId}/_reprocess  no query at all, so `replace`
  //   (default false), `filterDestinations` and `metaDataId` can never be set: the original
  //   message is never overwritten.
  entry('reprocess-message', 'POST', `${CHANNEL}/messages/{messageId}/_reprocess`),
  //   POST /channels/_clearStatistics  the four boolean queries all true; the body maps
  //   channel ids to metaDataId lists, and the gate takes exactly one channel id with a null
  //   list. `_clearAllStatistics` is not on the list.
  entry(
    'clear-channel-statistics',
    'POST',
    '/api/channels/_clearStatistics',
    { received: 'true', filtered: 'true', sent: 'true', error: 'true' },
    json,
    'connector-map-xml',
  ),
  // M32 R1: one signed rule set to the engine's Fivo plugin. No query; the body is exactly
  // `text` and `sig`, checked at the gate. Watch only: nothing in a rule set refuses a save.
  PLUGIN_RULES_ENTRY,
];

/**
 * M15 (task 4.1): the two calls that replace a whole certificate store of the plugin (NovaMap
 * TLS Manager; recorded on 17 Dec 2026, test/fixtures/novamap-1.0.0/stores.json). No query.
 * They are kept apart from RUNTIME on purpose: `check` lets one pass only together with the
 * grant of this very allow-list, which an EngineSession takes once and hands to nobody but
 * its certificate store writer. Every other caller is refused before any network activity.
 */
export const STORE_WRITE_CALLS = {
  local: 'write-tls-local-certificates',
  trusted: 'write-tls-trusted-certificates',
} as const;
const STORE_WRITES: readonly { store: 'local' | 'trusted'; call: AllowedCall }[] = [
  {
    store: 'local',
    call: entry(
      STORE_WRITE_CALLS.local,
      'PUT',
      '/api/tlsmanager/localCertificates',
      {},
      json,
      'tls-store-json',
    ),
  },
  {
    store: 'trusted',
    call: entry(
      STORE_WRITE_CALLS.trusted,
      'PUT',
      '/api/tlsmanager/trustedCertificates',
      {},
      json,
      'tls-store-json',
    ),
  },
];
const STORE_ELEMENT = { local: 'localCertificate', trusted: 'trustedCertificate' } as const;
const STORE_ENTRY_KEYS = {
  local: ['alias', 'certificate', 'key'],
  trusted: ['alias', 'certificate'],
} as const;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/**
 * What the gate accepts as a `tls-store-json` body: `{"list":{"<element>":[entry, ...]}}`,
 * always an array and never an empty one (nothing here empties a store), each entry with
 * exactly `alias`, `certificate` and, in the local store, `key`, every one a text that is not
 * empty. No `channelsInUse` and no other field: the plugin answers an unknown field with 500.
 */
export function storeBodyFits(store: 'local' | 'trusted', text: string): boolean {
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    return false;
  }
  if (!isRecord(body) || Object.keys(body).join() !== 'list' || !isRecord(body.list)) return false;
  if (Object.keys(body.list).join() !== STORE_ELEMENT[store]) return false;
  const entries = body.list[STORE_ELEMENT[store]];
  if (!Array.isArray(entries) || entries.length === 0) return false;
  const keys: readonly string[] = STORE_ENTRY_KEYS[store];
  return entries.every(
    (one) =>
      isRecord(one) &&
      Object.keys(one).length === keys.length &&
      keys.every((key) => typeof one[key] === 'string' && one[key] !== ''),
  );
}

/** The calls the gateway may make to an engine, for reports and tests. */
export function runtimeCalls(): readonly AllowedCall[] {
  return [...RUNTIME, ...STORE_WRITES.map((write) => write.call)];
}

const UUID = UUID_TEXT;
// Decimal digits only, no sign, no leading zero, no fraction or exponent; the int32 bound is
// checked on the number itself (metaDataIdOf).
const META_DATA_ID = '(0|[1-9][0-9]{0,9})';
const PATTERNS = RUNTIME.map(
  (call) =>
    new RegExp(
      `^${call.path
        .replace('{channelId}', UUID)
        .replace('{codeTemplateId}', UUID)
        .replace('{alertId}', UUID)
        .replace('{metaDataId}', META_DATA_ID)
        // Non-capturing: group 1 stays the metaDataId.
        .replace('{enabled}', '(?:true|false)')
        .replace('{initialState}', `(?:${INITIAL_STATE_VALUES.join('|')})`)
        .replace('{messageId}', '(?:[1-9][0-9]{0,15})')
        .replace(/\//g, '\\/')}$`,
      'i',
    ),
);
/** False when the path names a connector whose metaDataId is above Mirth's int32. */
const metaDataIdFits = (match: RegExpExecArray, call: AllowedCall): boolean =>
  !call.path.includes('{metaDataId}') || isMetaDataId(Number(match[1]));

/**
 * The patterns ignore case (a channel id may come in either); the two values Mirth reads from
 * the path must be exactly as its OpenAPI document spells them, and a messageId must be a
 * number JSON holds exactly.
 */
const EXACT_VALUE: Readonly<Record<string, RegExp>> = {
  '{enabled}': /\/(?:true|false)$/,
  '{initialState}': new RegExp(`/(?:${INITIAL_STATE_VALUES.join('|')})$`),
};
const valueFits = (path: string, call: AllowedCall): boolean => {
  for (const [placeholder, exact] of Object.entries(EXACT_VALUE)) {
    if (call.path.includes(placeholder) && !exact.test(path)) return false;
  }
  if (call.path.includes('{messageId}')) {
    const id = /\/messages\/([0-9]+)\//.exec(path)?.[1];
    if (id === undefined || !isMessageId(Number(id))) return false;
  }
  return true;
};

/**
 * The gate every gateway request passes before a connection is opened. Mirth 4.5.2 cannot
 * restrict an account, so this list is what keeps the gateway to the calls M1 proved: no
 * message content, no channel delete, and these changes: the PUT of a person's
 * rollback, save or update, with `startEdit` and nothing else (never `override`), an agent's
 * import of a new channel (one POST
 * with no query, M10 AC6b2b), and an agent's enable, initial state, reprocess
 * (no query: never `replace`) and clear statistics for one channel (M10 AC6b1). A channel id must be a UUID and a
 * connector's metaDataId a non-negative int32 in plain digits; method, path, query and body
 * kind must match exactly.
 */
export class RuntimeAllowList {
  /** The sensitive reads the engine's config turns on, asked at every check (AC2a). */
  readonly #sensitiveReads: () => readonly string[];

  /** M15: what lets a certificate store PUT pass. Made once, when it is taken. */
  #storeWriteGrant: object | undefined;

  constructor(options: { sensitiveReads?: () => readonly string[] } = {}) {
    this.#sensitiveReads = options.sensitiveReads ?? (() => []);
  }

  /**
   * M15: the grant for the two certificate store PUTs of this allow-list. It is given out
   * once; a second call throws. The session takes it when it is made, so nothing that gets
   * hold of the allow-list or the session later can have it.
   */
  takeStoreWriteGrant(): object {
    if (this.#storeWriteGrant !== undefined) throw new RuntimeAllowListError('PUT');
    this.#storeWriteGrant = Object.freeze({});
    return this.#storeWriteGrant;
  }

  check(request: RequestSpec, grant?: object): AllowedCall {
    const query = request.query ?? {};
    const keys = Object.keys(query);
    const body = request.body?.kind ?? 'none';
    // M15: a certificate store PUT. Exact path, no query, its own body kind, a body in the
    // one known form, and this allow-list's own grant: all of them, or nothing is sent.
    const write = STORE_WRITES.find(
      ({ call }) => call.method === request.method && call.path === request.path,
    );
    if (write !== undefined || body === 'tls-store-json') {
      if (
        write === undefined ||
        grant === undefined ||
        grant !== this.#storeWriteGrant ||
        keys.length !== 0 ||
        body !== 'tls-store-json' ||
        !storeBodyFits(write.store, request.body?.text ?? '')
      ) {
        throw new RuntimeAllowListError(request.method);
      }
      return write.call;
    }
    // M20 U7b: a message write (a person's, content switch on). Its own strict rules; a
    // request with a repeated query key can pass nowhere else.
    const messageWrite = matchMessageWriteCall(request, this.#sensitiveReads());
    if (messageWrite !== undefined) return messageWrite;
    if (request.queryList !== undefined) throw new RuntimeAllowListError(request.method);
    // M20 U8c: a request that names its accept type is a read; it matches no entry here.
    const index = RUNTIME.findIndex((call, at) => {
      const matched = PATTERNS[at]?.exec(request.path) ?? null;
      return (
        request.accept === undefined &&
        call.method === request.method &&
        matched !== null &&
        metaDataIdFits(matched, call) &&
        valueFits(request.path, call) &&
        keys.length === Object.keys(call.query).length &&
        keys.every((key) =>
          call.query[key] === START_EDIT
            ? isStartEdit(query[key] ?? '')
            : call.query[key] === query[key],
        ) &&
        call.body === body &&
        // One channel id, never a list of them: the body itself is checked at the gate.
        (body !== 'connector-map-xml' || ONE_CHANNEL_MAP.test(request.body?.text ?? '')) &&
        // M20 U8c: the six named fields and no other element: checked at the gate.
        (body !== SERVER_SETTINGS_BODY_KIND || serverSettingsBodyFits(request.body?.text ?? '')) &&
        // M20 U8c: one alert, the id of the path in the body, no DOCTYPE: checked at the gate.
        (body !== PLUGIN_RULES_BODY_KIND || pluginRulesBodyFits(request.body?.text ?? '')) &&
        (body !== ENGINE_ALERT_BODY_KIND ||
          engineAlertBodyFits(request.body?.text ?? '', request.path))
      );
    });
    // M10 AC2a: the GETs of the read tools, generated from the read catalogue (read-calls.ts).
    const match = RUNTIME[index] ?? matchReadCall(request, this.#sensitiveReads());
    if (match === undefined) throw new RuntimeAllowListError(request.method);
    return match;
  }
}
