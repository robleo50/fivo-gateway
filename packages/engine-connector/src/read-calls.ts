/**
 * M10 AC2a: the Mirth calls of the 21 live read tools (docs/design/m10-agent-control.md,
 * section 5), and the part of the gateway allow-list generated from them. M20 U6 adds the
 * 22nd, `read.message_list`.
 *
 * `READ_CATALOGUE` names, for each read command, the calls it may make. `readCalls()` is the
 * union of those calls and nothing else: a call that no read command names has no path. Every
 * call is a GET with no body. Path placeholders must be a UUID (`{channelId}`,
 * `{codeTemplateId}`) or a number (`{messageId}`); query keys must be ones the call names, with
 * a fixed value or a value matching the call's pattern; required keys must be present.
 *
 * Checked against the Mirth 4.5.2 OpenAPI document read from the test engine on 10 Dec 2026.
 * Differences from the note's catalogue: `/codeTemplates/_getSummary` is a POST, so the
 * template list reads `GET /codeTemplateLibraries?includeCodeTemplates=false` and
 * `GET /codeTemplates` instead; the TLS manager paths are a plugin's and are not in the core
 * document (the plugin is absent on the test engine).
 */
import type { AllowedCall } from './allowlist';

export type QueryRule = { fixed: string } | { pattern: RegExp; required: boolean };

export interface ReadCall {
  id: string;
  method: 'GET';
  path: string;
  query: Readonly<Record<string, QueryRule>>;
  accept: 'application/json' | 'text/plain';
  body: 'none';
  /** Off unless the engine's config turns this read on (server log, message content). */
  sensitive?: SensitiveReadName;
}

export type SensitiveReadName = 'server_log' | 'message_content';

const INT = /^[0-9]{1,9}$/;
const LONG = /^[0-9]{1,18}$/;
const PAGE = /^(?:[1-9][0-9]?|100)$/;
/** M13 CC4: an event page is a window of at most 500 event ids. */
const EVENT_PAGE = /^(?:[1-9][0-9]?|[1-4][0-9]{2}|500)$/;
/** a time as Mirth's own client writes it, in UTC */
const MIRTH_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}\+0000$/;
const STATUS = /^(?:RECEIVED|FILTERED|TRANSFORMED|SENT|QUEUED|ERROR|PENDING)$/;

const opt = (pattern: RegExp): QueryRule => ({ pattern, required: false });
const req = (pattern: RegExp): QueryRule => ({ pattern, required: true });
const fixed = (value: string): QueryRule => ({ fixed: value });

function get(
  id: string,
  path: string,
  query: Record<string, QueryRule> = {},
  accept: ReadCall['accept'] = 'application/json',
): ReadCall {
  return { id, method: 'GET', path: `/api${path}`, query, accept, body: 'none' };
}

const CH = '/channels/{channelId}';

/** Every read call, by id. */
const CALLS = {
  // Already on the runtime list (M4); named here so the catalogue is complete.
  serverId: get('server-id', '/server/id', {}, 'text/plain'),
  serverVersion: get('server-version', '/server/version', {}, 'text/plain'),
  systemStats: get('system-stats', '/system/stats'),
  channelStatus: get('channel-status', `${CH}/status`),
  // New in AC2a.
  serverAbout: get('read-server-about', '/server/about'),
  serverStatus: get('read-server-status', '/server/status'),
  serverTime: get('read-server-time', '/server/time'),
  serverTimezone: get('read-server-timezone', '/server/timezone', {}, 'text/plain'),
  serverJvm: get('read-server-jvm', '/server/jvm', {}, 'text/plain'),
  serverSettings: get('read-server-settings', '/server/settings'),
  systemInfo: get('read-system-info', '/system/info'),
  serverEncryption: get('read-server-encryption', '/server/encryption'),
  idsAndNames: get('read-channel-ids-and-names', '/channels/idsAndNames'),
  channelMetadata: get('read-channel-metadata', '/server/channelMetadata'),
  channelGroups: get('read-channel-groups', '/channelgroups'),
  channelTags: get('read-channel-tags', '/server/channelTags'),
  channelDependencies: get('read-channel-dependencies', '/server/channelDependencies'),
  portsInUse: get('read-ports-in-use', '/channels/portsInUse'),
  channel: get('read-channel', CH),
  channelStatistics: get('read-channel-statistics', `${CH}/statistics`),
  connectorNames: get('read-connector-names', `${CH}/connectorNames`),
  metaDataColumns: get('read-metadata-columns', `${CH}/metaDataColumns`),
  codeTemplateLibraries: get('read-code-template-libraries', '/codeTemplateLibraries', {
    includeCodeTemplates: fixed('false'),
  }),
  codeTemplates: get('read-code-templates', '/codeTemplates'),
  codeTemplate: get('read-code-template', '/codeTemplates/{codeTemplateId}'),
  globalScripts: get('read-global-scripts', '/server/globalScripts'),
  configurationMap: get('read-configuration-map', '/server/configurationMap'),
  events: get('read-events', '/events', {
    maxEventId: opt(INT),
    // M13 CC4: the access pass reads upwards from its cursor, a window of ids at a time.
    minEventId: opt(INT),
    offset: fixed('0'),
    limit: req(EVENT_PAGE),
  }),
  // M13 CC4: the engine's users; the gateway keeps six named fields of each.
  users: get('read-users', '/users'),
  // M13 CC4: one setting of the data pruner per call, by its key (Mirth 4.5.2:
  // ExtensionServletInterface.java:124, extension name "Data Pruner").
  prunerSettings: get('read-pruner-settings', '/extensions/Data%20Pruner/properties', {
    propertyKeys: req(/^(?:enabled|pruneEvents|maxEventAge|archiveEnabled)$/),
  }),
  eventCount: get('read-event-count', '/events/count', {}),
  connectionLogs: get('read-connection-logs', '/extensions/dashboardstatus/connectionLogs', {
    fetchSize: req(PAGE),
    lastLogId: opt(LONG),
  }),
  channelConnectionLogs: get(
    'read-channel-connection-logs',
    '/extensions/dashboardstatus/connectionLogs/{channelId}',
    { fetchSize: req(PAGE), lastLogId: opt(LONG) },
  ),
  connectorStates: get('read-connector-states', '/extensions/dashboardstatus/connectorStates'),
  serverLog: {
    ...get('read-server-log', '/extensions/serverlog', {
      fetchSize: req(PAGE),
      lastLogId: opt(LONG),
    }),
    sensitive: 'server_log',
  },
  alerts: get('read-alerts', '/alerts'),
  alertStatuses: get('read-alert-statuses', '/alerts/statuses'),
  plugins: get('read-plugins', '/extensions/plugins'),
  connectors: get('read-connectors', '/extensions/connectors'),
  prunerStatus: get('read-pruner-status', '/extensions/datapruner/status'),
  tlsLocal: get('read-tls-local-certificates', '/tlsmanager/localCertificates'),
  tlsTrusted: get('read-tls-trusted-certificates', '/tlsmanager/trustedCertificates'),
  messageCount: get('read-message-count', `${CH}/messages/count`, {
    status: opt(STATUS),
    startDate: opt(MIRTH_TIME),
    endDate: opt(MIRTH_TIME),
  }),
  errorMessages: get('read-error-messages', `${CH}/messages`, {
    status: fixed('ERROR'),
    includeContent: fixed('false'),
    offset: req(/^[0-9]{1,5}$/),
    limit: req(PAGE),
  }),
  // M20 U6: one page of a channel's messages, content excluded by a fixed value. Only
  // system-field filters: no text, content, map, error or metadata search key has a rule, so
  // none can be sent. Same parameter names in Mirth 4.0.1 and 4.5.2
  // (MessageServletInterface.java at both tags, read 20 Dec 2026). The limit goes up to 101:
  // the read asks for one more than its page to know whether another page follows.
  messageList: get('read-message-list', `${CH}/messages`, {
    status: opt(STATUS),
    includedMetaDataId: opt(/^[0-9]{1,3}$/),
    startDate: opt(MIRTH_TIME),
    endDate: opt(MIRTH_TIME),
    minMessageId: opt(LONG),
    maxMessageId: opt(LONG),
    includeContent: fixed('false'),
    offset: req(/^[0-9]{1,5}$/),
    limit: req(/^(?:[1-9][0-9]?|100|101)$/),
  }),
  globalMap: get('read-global-map', '/extensions/globalmapviewer/maps/global', {}, 'text/plain'),
  channelMap: get(
    'read-channel-map',
    '/extensions/globalmapviewer/maps/{channelId}',
    {},
    'text/plain',
  ),
  messageContent: {
    ...get('read-message-content', `${CH}/messages/{messageId}`, {
      metaDataId: req(/^[0-9]{1,3}$/),
    }),
    sensitive: 'message_content',
  },
} as const satisfies Record<string, ReadCall>;

export type ReadCallKey = keyof typeof CALLS;
export const READ_CALLS: Readonly<Record<ReadCallKey, ReadCall>> = CALLS;

/** The read commands of the gateway, and the calls each may make. */
export const READ_CATALOGUE = {
  'read.server_details': [
    'serverId',
    'serverVersion',
    'serverAbout',
    'serverStatus',
    'serverTime',
    'serverTimezone',
    'serverJvm',
    'serverSettings',
    'systemInfo',
    'systemStats',
    'serverEncryption',
  ],
  'read.engine_inventory': [
    'idsAndNames',
    'channelMetadata',
    'channelGroups',
    'channelTags',
    'channelDependencies',
    'portsInUse',
  ],
  'read.channel_details': [
    'channel',
    'channelStatistics',
    'channelStatus',
    'connectorNames',
    'metaDataColumns',
  ],
  'read.channel_code': ['channel'],
  'read.code_templates': ['codeTemplateLibraries', 'codeTemplates'],
  'read.code_template': ['codeTemplate'],
  'read.global_scripts': ['globalScripts'],
  'read.configuration_map': ['configurationMap'],
  'read.engine_events': ['events', 'eventCount'],
  'read.connection_logs': ['connectionLogs', 'channelConnectionLogs', 'connectorStates'],
  'read.server_log': ['serverLog'],
  'read.engine_alerts': ['alerts', 'alertStatuses'],
  'read.extensions': ['plugins', 'connectors'],
  'read.pruner_status': ['prunerStatus'],
  'read.certificates': ['tlsLocal', 'tlsTrusted', 'idsAndNames'],
  'read.message_counts': ['messageCount'],
  'read.error_messages': ['errorMessages'],
  'read.global_map': ['globalMap'],
  'read.channel_map': ['channelMap'],
  'read.analyze_channel': ['channel', 'channelStatus', 'channelMetadata', 'messageCount'],
  'read.message_content': ['messageContent'],
  // M20 U3a: the backup's own GET of the channel, and the engine version. No new path.
  'read.channel_definition': ['channel', 'serverVersion'],
  'read.message_list': ['messageList'],
} as const satisfies Record<string, readonly ReadCallKey[]>;

export type ReadName = keyof typeof READ_CATALOGUE;
export const READ_NAMES = Object.keys(READ_CATALOGUE) as ReadName[];

/**
 * M10 AC5: the backup commands and the calls each may make. Same GETs as the channel and
 * template reads, so the allow-list gains no new path; the difference is what the gateway
 * does with the answer (sent whole to the hub, never masked into a read result).
 */
export const BACKUP_CATALOGUE = {
  'backup.channel': ['channel'],
  'backup.code_template': ['codeTemplate'],
  // M20 U8a: the same GETs as the two reads; the answer is kept whole, values included.
  'backup.global_scripts': ['globalScripts'],
  'backup.configuration_map': ['configurationMap'],
} as const satisfies Record<string, readonly ReadCallKey[]>;

export type BackupName = keyof typeof BACKUP_CATALOGUE;

/**
 * M13 CC4: the calls of the gateway's `access` pass. Not a read command: no tool sends
 * these, the gateway's own pass does, every five minutes.
 */
export const ACCESS_CATALOGUE = {
  'access.pass': ['users', 'events', 'prunerSettings'],
} as const satisfies Record<string, readonly ReadCallKey[]>;

/** The calls named by the catalogues, each once. This is what the allow-list adds. */
export function readCalls(): readonly ReadCall[] {
  const keys = new Set<ReadCallKey>([
    ...Object.values(READ_CATALOGUE).flat(),
    ...Object.values(BACKUP_CATALOGUE).flat(),
    ...Object.values(ACCESS_CATALOGUE).flat(),
  ]);
  return [...keys].map((key) => CALLS[key]);
}

const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
const PLACEHOLDERS: Record<string, string> = {
  '{channelId}': UUID,
  '{codeTemplateId}': UUID,
  '{messageId}': '[1-9][0-9]{0,17}',
};

function pathPattern(path: string): RegExp {
  const bare = Object.keys(PLACEHOLDERS).reduce((text, key) => text.split(key).join(''), path);
  if (/[{}]/.test(bare)) throw new Error(`unknown placeholder in ${path}`);
  let source = path.replace(/[.*+?^$()|[\]\\]/g, '\\$&');
  for (const [placeholder, pattern] of Object.entries(PLACEHOLDERS)) {
    source = source.split(placeholder).join(pattern);
  }
  return new RegExp(`^${source}$`, 'i');
}

const COMPILED = readCalls().map((call) => ({ call, pattern: pathPattern(call.path) }));

function queryMatches(
  rules: Readonly<Record<string, QueryRule>>,
  query: Readonly<Record<string, string>>,
): boolean {
  for (const key of Object.keys(query)) {
    const rule = rules[key];
    const value = query[key];
    if (rule === undefined || typeof value !== 'string') return false;
    if ('fixed' in rule ? value !== rule.fixed : !rule.pattern.test(value)) return false;
  }
  return Object.entries(rules).every(
    ([key, rule]) => key in query || ('required' in rule && !rule.required),
  );
}

/**
 * The matching read call as an allow-list entry, or undefined. Never touches the network. A
 * sensitive call matches only when `enabled` lists it.
 */
export function matchReadCall(
  request: {
    method: string;
    path: string;
    query?: Readonly<Record<string, string>>;
    body?: unknown;
  },
  enabled: readonly string[] = [],
): AllowedCall | undefined {
  if (request.method !== 'GET' || request.body !== undefined) return undefined;
  const query = request.query ?? {};
  const found = COMPILED.find(
    ({ call, pattern }) => pattern.test(request.path) && queryMatches(call.query, query),
  );
  if (found === undefined) return undefined;
  if (found.call.sensitive !== undefined && !enabled.includes(found.call.sensitive)) {
    return undefined;
  }
  const { call } = found;
  return {
    id: call.id,
    method: 'GET',
    path: call.path,
    query: {},
    accept: call.accept,
    body: 'none',
  };
}
