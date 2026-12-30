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
  accept: AllowedCall['accept'];
  body: 'none';
  /**
   * M20 U8c: a second reader of a path another call already reads. It matches only a request
   * that asks for its accept type by name (`RequestSpec.accept`), and such a request matches
   * nothing else.
   */
  whenAsked?: true;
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

/**
 * M20 U7a: a search text: 1 to 500 characters, no control character. The same pattern as
 * `CONTENT_SEARCH_TEXT_PATTERN` in packages/protocol/src/engine-reads.ts, where the api
 * refuses such a text as invalid input before any read is sent.
 */
const SEARCH_TEXT = /^[^\p{Cc}]{1,500}$/u;
/** M20 U7a: one custom metadata criterion, `COLUMN <operator> value`, as Mirth parses it. */
const METADATA_SEARCH =
  /^[A-Za-z_][A-Za-z0-9_]{0,63} (?:=|!=|<|<=|>|>=|CONTAINS|DOES NOT CONTAIN|STARTS WITH|DOES NOT START WITH|ENDS WITH|DOES NOT END WITH) [^\p{Cc}]{0,500}$/u;

/**
 * M20 U7a: Mirth's query key of each content search type (MessageServletInterface), in the
 * order of CONTENT_SEARCH_TYPES (@fivo/protocol).
 */
export const CONTENT_SEARCH_KEYS = [
  'rawContentSearch',
  'processedRawContentSearch',
  'transformedContentSearch',
  'encodedContentSearch',
  'sentContentSearch',
  'responseContentSearch',
  'responseTransformedContentSearch',
  'processedResponseContentSearch',
  'sourceMapContentSearch',
  'connectorMapContentSearch',
  'channelMapContentSearch',
  'responseMapContentSearch',
  'processingErrorContentSearch',
  'postprocessorErrorContentSearch',
  'responseErrorContentSearch',
] as const;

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
/** M32 R1: a channel id as a query value of the plugin's lineage calls. */
const PLUGIN_CHANNEL = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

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
  // M20 U8c: the same GET as XML, for the named server settings: the engine's JSON form loses
  // characters outside ASCII on a windows-1252 JVM (design.md S7).
  serverSettingsXml: {
    ...get('read-server-settings-xml', '/server/settings', {}, 'application/xml'),
    whenAsked: true,
  },
  systemInfo: get('read-system-info', '/system/info'),
  serverEncryption: get('read-server-encryption', '/server/encryption'),
  idsAndNames: get('read-channel-ids-and-names', '/channels/idsAndNames'),
  channelMetadata: get('read-channel-metadata', '/server/channelMetadata'),
  channelGroups: get('read-channel-groups', '/channelgroups'),
  channelTags: get('read-channel-tags', '/server/channelTags'),
  channelDependencies: get('read-channel-dependencies', '/server/channelDependencies'),
  portsInUse: get('read-ports-in-use', '/channels/portsInUse'),
  // M20: a definition is read as XML, the engine's native form, and converted on the gateway
  // (reads/definition-read.ts). The JSON form fails on a JVM whose default charset is
  // windows-1252 for some characters. Same path, verb and query as before.
  channel: get('read-channel', CH, {}, 'application/xml'),
  channelStatistics: get('read-channel-statistics', `${CH}/statistics`),
  connectorNames: get('read-connector-names', `${CH}/connectorNames`),
  metaDataColumns: get('read-metadata-columns', `${CH}/metaDataColumns`),
  // M20: code templates, their libraries, the global scripts and the configuration map are
  // read as XML too, through the same helper: the engine's JSON form of each comes from the
  // same serializer and fails the same way. Same paths, verbs and queries as before.
  codeTemplateLibraries: get(
    'read-code-template-libraries',
    '/codeTemplateLibraries',
    { includeCodeTemplates: fixed('false') },
    'application/xml',
  ),
  codeTemplates: get('read-code-templates', '/codeTemplates', {}, 'application/xml'),
  codeTemplate: get('read-code-template', '/codeTemplates/{codeTemplateId}', {}, 'application/xml'),
  globalScripts: get('read-global-scripts', '/server/globalScripts', {}, 'application/xml'),
  configurationMap: get(
    'read-configuration-map',
    '/server/configurationMap',
    {},
    'application/xml',
  ),
  events: get('read-events', '/events', {
    maxEventId: opt(INT),
    // M13 CC4: the access pass reads upwards from its cursor, a window of ids at a time.
    minEventId: opt(INT),
    offset: fixed('0'),
    limit: req(EVENT_PAGE),
  }),
  // M20 engine lifecycle: the engine's own stop and start events, read back once by name.
  // `name` takes only the two fixed values (the engine matches a part of the name:
  // EventServletInterface.java:99 in Mirth 4.5.2 and OIE 4.7.0, :100 in 4.0.1; the SQL is
  // NAME ILIKE '%' || name || '%'), so no other event can be searched for. Newest first.
  lifecycleEvents: get('read-lifecycle-events', '/events', {
    name: req(/^(?:Server startup|Server shutdown)$/),
    startDate: req(MIRTH_TIME),
    maxEventId: opt(INT),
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
  // M20 U8c: one alert as XML (engine-alerts.ts), and the list as XML for the name check of a
  // write: the JSON form loses characters outside ASCII on a windows-1252 JVM (design.md A10).
  alertXml: get('read-alert-xml', '/alerts/{alertId}', {}, 'application/xml'),
  alertsXml: { ...get('read-alerts-xml', '/alerts', {}, 'application/xml'), whenAsked: true },
  plugins: get('read-plugins', '/extensions/plugins'),
  connectors: get('read-connectors', '/extensions/connectors'),
  prunerStatus: get('read-pruner-status', '/extensions/datapruner/status'),
  tlsLocal: get('read-tls-local-certificates', '/tlsmanager/localCertificates'),
  tlsTrusted: get('read-tls-trusted-certificates', '/tlsmanager/trustedCertificates'),
  // M20 U7b: and the list's other system-field keys, for the count a bulk write confirms.
  messageCount: get('read-message-count', `${CH}/messages/count`, {
    status: opt(STATUS),
    includedMetaDataId: opt(/^[0-9]{1,10}$/),
    startDate: opt(MIRTH_TIME),
    endDate: opt(MIRTH_TIME),
    minMessageId: opt(LONG),
    maxMessageId: opt(LONG),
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
  // M22 O1: the map viewer answers XML only. Asked as text/plain, both reads failed on Mirth
  // 4.5.2 and OIE 4.7.0 (direct call, 21 Dec 2026); the engine's OpenAPI document gives
  // application/xml for both.
  globalMap: get(
    'read-global-map',
    '/extensions/globalmapviewer/maps/global',
    {},
    'application/xml',
  ),
  channelMap: get(
    'read-channel-map',
    '/extensions/globalmapviewer/maps/{channelId}',
    {},
    'application/xml',
  ),
  // M20 U7a: one message with its content (Mirth 4.0.1 and 4.5.2 getMessageContent: GET
  // /channels/{channelId}/messages/{messageId}, an optional metaDataId; without it every
  // connector message). Content is on by default here: the call has no includeContent key.
  messageContent: {
    ...get('read-message-content', `${CH}/messages/{messageId}`, {
      metaDataId: opt(/^[0-9]{1,3}$/),
    }),
    sensitive: 'message_content',
  },
  // M20 U7a: the attachment list, ids and types only (includeContent=false by a fixed value).
  messageAttachments: {
    ...get('read-message-attachments', `${CH}/messages/{messageId}/attachments`, {
      includeContent: fixed('false'),
    }),
    sensitive: 'message_content',
  },
  // M20 U7a: one attachment with its bytes (getAttachment).
  messageAttachment: {
    ...get('read-message-attachment', `${CH}/messages/{messageId}/attachments/{attachmentId}`),
    sensitive: 'message_content',
  },
  // M20 U7a: the message list with OIE's content search: the keys of the plain list and
  // Mirth's search keys (MessageServletInterface getMessages, 4.0.1 and 4.5.2), one value
  // each. Sensitive: only an engine whose config turns content on lets these keys through. A
  // request without a search key matches messageList above first.
  messageSearch: {
    ...get('read-message-search', `${CH}/messages`, {
      status: opt(STATUS),
      includedMetaDataId: opt(/^[0-9]{1,3}$/),
      startDate: opt(MIRTH_TIME),
      endDate: opt(MIRTH_TIME),
      minMessageId: opt(LONG),
      maxMessageId: opt(LONG),
      includeContent: fixed('false'),
      offset: req(/^[0-9]{1,5}$/),
      limit: req(/^(?:[1-9][0-9]?|100|101)$/),
      textSearch: opt(SEARCH_TEXT),
      textSearchRegex: opt(/^(?:true|false)$/),
      ...Object.fromEntries(CONTENT_SEARCH_KEYS.map((key) => [key, opt(SEARCH_TEXT)])),
      metaDataSearch: opt(METADATA_SEARCH),
    }),
    sensitive: 'message_content',
  },
  // M32 R1 (engine-plugin-watch, design.md "The contract"): the four GETs of the engine's
  // Fivo plugin offer `text/plain` only (JSON sent as text); an engine answers 406 to any other.
  // Fivo plugin, exact. The fifth call, POST /rules, is in plugin-calls.ts.
  pluginStatus: get('plugin-status', '/extensions/fivo/status', {}, 'text/plain'),
  pluginRecords: get(
    'plugin-records',
    '/extensions/fivo/records',
    {
      after: req(/^(?:0|[1-9][0-9]{0,15})$/),
      limit: req(EVENT_PAGE),
    },
    'text/plain',
  ),
  pluginLineageNext: get(
    'plugin-lineage-next',
    '/extensions/fivo/lineage/next',
    {
      channel_id: req(PLUGIN_CHANNEL),
      message_id: req(/^[1-9][0-9]{0,15}$/),
      limit: req(/^(?:[1-9][0-9]?|1[0-9]{2}|200)$/),
    },
    'text/plain',
  ),
  pluginLineagePrevious: get(
    'plugin-lineage-previous',
    '/extensions/fivo/lineage/previous',
    {
      channel_id: req(PLUGIN_CHANNEL),
      message_id: req(/^[1-9][0-9]{0,15}$/),
      limit: req(/^(?:[1-9][0-9]?|1[0-9]{2}|200)$/),
    },
    'text/plain',
  ),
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
  // M38 C0b: the same GET as the code read. No new path.
  'read.connector_settings': ['channel'],
  'read.document_template': ['channel'],
  'read.code_templates': ['codeTemplateLibraries', 'codeTemplates'],
  'read.code_template': ['codeTemplate'],
  'read.global_scripts': ['globalScripts'],
  'read.configuration_map': ['configurationMap'],
  'read.engine_events': ['events', 'eventCount'],
  'read.connection_logs': ['connectionLogs', 'channelConnectionLogs', 'connectorStates'],
  'read.server_log': ['serverLog'],
  'read.engine_alerts': ['alerts', 'alertStatuses'],
  // M20 U8c: a person's read of the six named server settings (server-settings.ts).
  'read.server_settings': ['serverSettingsXml'],
  // M20 U8c: a person's read of one alert; the list and the version are read by its writes.
  'read.engine_alert': ['alertXml', 'alertsXml', 'serverVersion'],
  'read.extensions': ['plugins', 'connectors'],
  'read.pruner_status': ['prunerStatus'],
  // M30 L3: reads the engine's own database, never its web service: no call at all.
  'read.engine_database': [],
  // M30 L6: a database beside the engine, never the engine's web service: no call at all.
  'read.database_test': [],
  'read.database_structure': [],
  'read.database_screen': [],
  'read.database_count': [],
  'read.certificates': ['tlsLocal', 'tlsTrusted', 'idsAndNames'],
  'read.message_counts': ['messageCount'],
  'read.error_messages': ['errorMessages'],
  'read.global_map': ['globalMap'],
  'read.channel_map': ['channelMap'],
  'read.analyze_channel': ['channel', 'channelStatus', 'channelMetadata', 'messageCount'],
  'read.message_content': ['messageContent', 'messageAttachments'],
  // M20 U7a: one attachment's bytes.
  'read.message_attachment': ['messageAttachment'],
  // M20 U3a: the backup's own GET of the channel, and the engine version. No new path.
  'read.channel_definition': ['channel', 'serverVersion'],
  'read.message_list': ['messageList', 'messageSearch'],
  // M32 R1: what a message became, or where it came from; ids and numbers only.
  'read.message_lineage': ['pluginLineageNext', 'pluginLineagePrevious'],
  // M30 L4a: the content of one message, read to build its Safe view on the gateway.
  'read.message_view': ['messageContent'],
  // M30 L4a: the search for the real value of a stand-in, resolved on the gateway.
  'read.message_trace': ['messageList', 'messageSearch'],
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
  // M20 U8c: the six named server settings, never the mail block.
  'backup.server_settings': ['serverSettingsXml'],
  // M20 U8c: one engine alert, its whole XML.
  'backup.engine_alert': ['alertXml'],
} as const satisfies Record<string, readonly ReadCallKey[]>;

export type BackupName = keyof typeof BACKUP_CATALOGUE;

/**
 * M13 CC4: the calls of the gateway's `access` pass. Not a read command: no tool sends
 * these, the gateway's own pass does, every five minutes.
 */
export const ACCESS_CATALOGUE = {
  'access.pass': ['users', 'events', 'prunerSettings', 'lifecycleEvents'],
} as const satisfies Record<string, readonly ReadCallKey[]>;

/**
 * M32 R1: the calls of the gateway's plugin pass. Not a read command: the gateway's own pass
 * makes them, the plugin list once an hour and the other two only when the plugin is there.
 */
export const PLUGIN_CATALOGUE = {
  'plugin.pass': ['plugins', 'pluginStatus', 'pluginRecords'],
} as const satisfies Record<string, readonly ReadCallKey[]>;

/** The calls named by the catalogues, each once. This is what the allow-list adds. */
export function readCalls(): readonly ReadCall[] {
  const keys = new Set<ReadCallKey>([
    ...Object.values(READ_CATALOGUE).flat(),
    ...Object.values(BACKUP_CATALOGUE).flat(),
    ...Object.values(ACCESS_CATALOGUE).flat(),
    ...Object.values(PLUGIN_CATALOGUE).flat(),
  ]);
  return [...keys].map((key) => CALLS[key]);
}

const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
const PLACEHOLDERS: Record<string, string> = {
  '{channelId}': UUID,
  '{codeTemplateId}': UUID,
  '{alertId}': UUID,
  '{messageId}': '[1-9][0-9]{0,17}',
  // M20 U7a: an attachment id (Mirth's are UUIDs; letters, digits and dashes).
  '{attachmentId}': '[A-Za-z0-9][A-Za-z0-9-]{0,63}',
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
    accept?: string;
  },
  enabled: readonly string[] = [],
): AllowedCall | undefined {
  if (request.method !== 'GET' || request.body !== undefined) return undefined;
  const query = request.query ?? {};
  const found = COMPILED.find(
    ({ call, pattern }) =>
      pattern.test(request.path) &&
      queryMatches(call.query, query) &&
      (request.accept === undefined
        ? call.whenAsked !== true
        : call.whenAsked === true && call.accept === request.accept),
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
