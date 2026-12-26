/**
 * The inventory read of the inventory sync (M11 IS1, docs/design/m11-inventory-sync.md):
 * what a gateway learns about one engine on each sync, parsed into engine-neutral rows.
 *
 * Two reads, both GETs that are already on the runtime allow-list (read-calls.ts):
 * - the list read: channel ids and names, channel metadata, groups, tags, code template
 *   libraries and templates (metadata), alerts, and the server's about, info, settings,
 *   version, time, time zone, encryption settings and stats;
 * - the detail read of one channel (`GET /channels/{id}`), parsed into its facts here and
 *   then dropped: the definition never leaves this module.
 *
 * Only named fields are read. Every text passes `safeText`; connector properties pass
 * `filterProperties` (inventory-filter.ts). Scripts, templates, queries, passwords, user
 * names and the configuration map are never read. A field a Mirth version does not send
 * reads as null.
 */
import type { ReadCallKey } from '../read-calls';
import { ReadError } from './errors';
import { channelOf, connectorsOf, elementsOf, endpoint } from './channel';
import { filterProperties, safeText, safeUrl } from './inventory-filter';
import type { FilteredProperty } from './inventory-filter';
import {
  bool,
  classWord,
  int,
  isObj,
  items,
  list,
  mapEntries,
  num,
  obj,
  time,
  unwrap,
} from './mirth-json';
import type { Obj } from './mirth-json';
import { assignedServerCertificate, connectorSecurity } from '../tls-settings';

/** The calls of the list read. */
export const INVENTORY_LIST_CALLS = [
  'idsAndNames',
  'channelMetadata',
  'channelGroups',
  'channelTags',
  'codeTemplateLibraries',
  'codeTemplates',
  'alerts',
  'serverAbout',
  'systemInfo',
  'serverSettings',
  'serverVersion',
  'serverTime',
  'serverTimezone',
  'serverEncryption',
  'systemStats',
] as const satisfies readonly ReadCallKey[];
/** The one call of a channel detail read. */
export const INVENTORY_DETAIL_CALLS = ['channel'] as const satisfies readonly ReadCallKey[];

export interface FactsReader {
  text(key: ReadCallKey, params?: Record<string, string>): Promise<string>;
  json(key: ReadCallKey, params?: Record<string, string>): Promise<unknown>;
}

type Row = Record<string, unknown>;
/** A channel id of the engine: a UUID. */
const CHANNEL_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const TEXT = 65_536;
const text = (value: unknown, max = 255): string | null => safeText(value, max);
const ids = (value: unknown, key: string, max: number): string[] => [
  ...new Set(
    list(obj(value)[key] ?? value)
      .map((entry) => (isObj(entry) ? entry.id : entry))
      .filter((id): id is string => typeof id === 'string' && id !== '' && id.length <= max),
  ),
];

export interface InventoryList {
  engine: Row | null;
  sample: Row | null;
  channels: Row[];
  groups: Row[];
  tags: Row[];
  libraries: Row[] | null;
  code_templates: Row[] | null;
  alerts: Row[] | null;
  /** Channel id -> what changes when its definition is saved (name and last modified). */
  changeKeys: Map<string, string>;
}

async function attempt<T>(read: () => Promise<T>): Promise<T | null> {
  try {
    return await read();
  } catch {
    return null;
  }
}

async function engineFacts(r: FactsReader): Promise<Row> {
  const about = new Map(mapEntries(await r.json('serverAbout')).map((e) => [e.key, e.value]));
  const info = unwrap(await r.json('systemInfo'));
  const settings = unwrap(await r.json('serverSettings'));
  const version = await r.text('serverVersion');
  const serverTime = await r.json('serverTime');
  const zone = await r.text('serverTimezone');
  const encryption = unwrap(await r.json('serverEncryption'));
  return {
    about_name: text(about.get('name')),
    about_version: text(about.get('version'), 64),
    about_build_date: text(about.get('date'), 64),
    about_database: text(about.get('database')),
    about_channel_count: int(about.get('channelCount')),
    jvm_version: text(info.jvmVersion),
    os_name: text(info.osName),
    os_version: text(info.osVersion),
    os_architecture: text(info.osArchitecture),
    db_name: text(info.dbName),
    db_version: text(info.dbVersion),
    environment_name: text(settings.environmentName),
    server_name: text(settings.serverName),
    clear_global_map: bool(settings.clearGlobalMap),
    queue_buffer_size: int(settings.queueBufferSize),
    // The SMTP host, port and options. Never the SMTP user or password.
    smtp_host: text(settings.smtpHost),
    smtp_port: text(settings.smtpPort, 16),
    smtp_timeout: text(settings.smtpTimeout, 16),
    smtp_from: text(settings.smtpFrom),
    smtp_secure: text(settings.smtpSecure, 16),
    smtp_auth: bool(settings.smtpAuth),
    login_notification_enabled: bool(settings.loginNotificationEnabled),
    administrator_auto_logout_enabled: bool(settings.administratorAutoLogoutIntervalEnabled),
    administrator_auto_logout_minutes: int(settings.administratorAutoLogoutIntervalField),
    version: text(version.trim(), 64),
    server_time: time(isObj(serverTime) ? unwrap(serverTime) : serverTime),
    time_zone: text(zone.trim(), 64),
    // Algorithm names and, for the compliance checks (M13 CC1), the key length and the two
    // encrypt switches: never a key, a salt size or an iteration count.
    encryption_algorithm: text(encryption.encryptionAlgorithm, 64),
    encryption_fallback_algorithm: text(encryption.encryptionFallbackAlgorithm, 64),
    encryption_base_algorithm: text(encryption.encryptionBaseAlgorithm, 64),
    digest_algorithm: text(encryption.digestAlgorithm, 64),
    digest_fallback_algorithm: text(encryption.digestFallbackAlgorithm, 64),
    encryption_key_length: int(encryption.encryptionKeyLength),
    encrypt_export: bool(encryption.encryptExport),
    encrypt_properties: bool(encryption.encryptProperties),
  };
}

async function engineSample(r: FactsReader): Promise<Row> {
  const stats = unwrap(await r.json('systemStats'));
  return {
    sampled_at: time(stats.timestamp),
    cpu_usage_pct: num(stats.cpuUsagePct),
    allocated_memory_bytes: int(stats.allocatedMemoryBytes),
    free_memory_bytes: int(stats.freeMemoryBytes),
    max_memory_bytes: int(stats.maxMemoryBytes),
    disk_free_bytes: int(stats.diskFreeBytes),
    disk_total_bytes: int(stats.diskTotalBytes),
  };
}

const byte = (value: unknown): string | null => {
  const n = int(value);
  return n === null || n < 0 || n > 255 ? null : n.toString(16).padStart(2, '0');
};

function colour(value: unknown): string | null {
  const c = obj(value);
  const parts = [byte(c.red), byte(c.green), byte(c.blue), byte(c.alpha ?? 255)];
  return parts.every((part) => part !== null) ? `#${parts.join('')}` : null;
}

async function libraryFacts(r: FactsReader): Promise<{ libraries: Row[]; templates: Row[] }> {
  const libraries = items(await r.json('codeTemplateLibraries'), 'codeTemplateLibrary').map(obj);
  const templates = items(await r.json('codeTemplates'), 'codeTemplate').map(obj);
  const libraryOf = new Map<string, string>();
  const libraryRows = libraries.map((library) => {
    const id = text(library.id);
    for (const template of ids(library.codeTemplates, 'codeTemplate', 255)) {
      if (id !== null) libraryOf.set(template, id);
    }
    return {
      library_id: id,
      name: text(library.name),
      description: text(library.description, TEXT),
      revision: int(library.revision),
      last_modified: time(library.lastModified),
      include_new_channels: bool(library.includeNewChannels),
      enabled_channel_ids: ids(library.enabledChannelIds, 'string', 36),
      disabled_channel_ids: ids(library.disabledChannelIds, 'string', 36),
    };
  });
  // Metadata only: `properties.code` and the function definition are never read.
  const templateRows = templates.map((template) => {
    const id = text(template.id);
    const contexts = obj(obj(template.contextSet).delegate).contextType ?? template.contextSet;
    return {
      template_id: id,
      library_id: id === null ? null : (libraryOf.get(id) ?? null),
      name: text(template.name),
      revision: int(template.revision),
      last_modified: time(template.lastModified),
      type: text(obj(template.properties).type ?? template.type, 64),
      context_set: list(contexts)
        .filter((context): context is string => typeof context === 'string')
        .map((context) => context.slice(0, 64))
        .slice(0, 64),
    };
  });
  return { libraries: libraryRows, templates: templateRows };
}

async function alertFacts(r: FactsReader): Promise<Row[]> {
  return items(await r.json('alerts'), 'alertModel')
    .map(obj)
    .map((alert) => {
      const trigger = obj(alert.trigger);
      const channels = obj(trigger.alertChannels);
      // The trigger's type and switches. Never its regex, and no action group at all
      // (recipients, subject, template).
      return {
        alert_id: text(alert.id, 36),
        name: text(alert.name),
        enabled: bool(alert.enabled),
        trigger_type: isObj(alert.trigger) ? classWord(trigger['@class']) : null,
        error_event_types: list(
          obj(trigger.errorEventTypes).errorEventType ?? trigger.errorEventTypes,
        )
          .filter((type): type is string => typeof type === 'string')
          .map((type) => type.slice(0, 64))
          .slice(0, 64),
        new_channel_source: bool(channels.newChannelSource),
        new_channel_destination: bool(channels.newChannelDestination),
      };
    });
}

/**
 * The list read. The channel list, the groups and the tags must all answer, or the read
 * throws and the pass sends nothing: a list that is sent is complete. The engine facts, the
 * sample, the code templates and the alerts are each null when their calls fail.
 */
export async function readInventoryList(r: FactsReader): Promise<InventoryList> {
  const names = mapEntries(await r.json('idsAndNames'));
  const metadata = new Map(
    mapEntries(await r.json('channelMetadata')).map((entry) => [entry.key, obj(entry.value)]),
  );
  const groups = items(await r.json('channelGroups'), 'channelGroup').map(obj);
  const tags = items(await r.json('channelTags'), 'channelTag').map(obj);

  const groupOf = new Map<string, string>();
  const groupRows = groups.map((group) => {
    const id = text(group.id);
    const members = ids(group.channels, 'channel', 36);
    for (const member of members) if (id !== null) groupOf.set(member, id);
    return {
      group_id: id,
      name: text(group.name),
      description: text(group.description, TEXT),
      revision: int(group.revision),
      last_modified: time(group.lastModified),
      channel_ids: members,
    };
  });
  const tagRows = tags.map((tag) => ({
    tag_id: text(tag.id),
    name: text(tag.name),
    background_color: colour(tag.backgroundColor),
    channel_ids: ids(tag.channelIds, 'string', 36),
  }));

  const changeKeys = new Map<string, string>();
  const channels: Row[] = [];
  for (const { key, value } of names) {
    if (!CHANNEL_ID.test(key) || typeof value !== 'string' || changeKeys.has(key)) continue;
    const meta = metadata.get(key) ?? {};
    const pruning = obj(meta.pruningSettings);
    const name = text(value);
    const modified = time(meta.lastModified);
    changeKeys.set(key, JSON.stringify([name, modified]));
    channels.push({
      channel_id: key,
      name,
      enabled: bool(meta.enabled),
      last_modified: modified,
      // The engine's numeric user id, never a user name.
      modified_by: int(meta.userId),
      prune_metadata_days: int(pruning.pruneMetaDataDays),
      prune_content_days: int(pruning.pruneContentDays),
      archive_enabled: bool(pruning.archiveEnabled),
      prune_errored_messages: bool(pruning.pruneErroredMessages),
      group_id: groupOf.get(key) ?? null,
    });
  }

  const engine = await attempt(() => engineFacts(r));
  // An answer in a shape this reader does not know reads as an empty list, and a list that
  // is sent is taken as complete: every stored channel would be marked removed. So an empty
  // list is only believed when the engine itself says it has no channel.
  if (channels.length === 0 && (metadata.size > 0 || engine?.about_channel_count !== 0)) {
    throw new ReadError('bad_answer');
  }

  const code = await attempt(() => libraryFacts(r));
  return {
    engine,
    sample: await attempt(() => engineSample(r)),
    channels,
    groups: groupRows.filter((group) => group.group_id !== null),
    tags: tagRows.filter((tag) => tag.tag_id !== null),
    libraries: code === null ? null : code.libraries.filter((row) => row.library_id !== null),
    code_templates: code === null ? null : code.templates.filter((row) => row.template_id !== null),
    alerts: await attempt(async () => (await alertFacts(r)).filter((row) => row.alert_id !== null)),
    changeKeys,
  };
}

function steps(part: unknown, extra: (element: Obj) => Row): Row[] {
  const seen = new Set<number>();
  const rows: Row[] = [];
  elementsOf(part).forEach((element, index) => {
    const sequence = int(element.sequenceNumber) ?? index;
    if (sequence < 0 || seen.has(sequence)) return;
    seen.add(sequence);
    // Name, type and switch only: never `script`, `mapping`, `field`, `values` or any other
    // part of the rule or step.
    rows.push({
      sequence_number: sequence,
      name: text(element.name),
      type: classWord(element['@type'] ?? element['@class'] ?? element.type),
      enabled: bool(element.enabled),
      ...extra(element),
    });
  });
  return rows;
}

const URL_FIELDS = ['host', 'url', 'wsdlUrl', 'locationURI', 'remoteAddress'];

function connectorFacts(connector: Obj): Row & { properties: FilteredProperty[] } {
  const props = obj(connector.properties);
  const source = obj(props.sourceConnectorProperties);
  const destination = obj(props.destinationConnectorProperties);
  const where = endpoint(props);
  const serverAlias = assignedServerCertificate(connector);
  const security = connectorSecurity(connector);
  const transformer = obj(connector.transformer);
  const response = obj(connector.responseTransformer);
  const url =
    URL_FIELDS.map((field) => safeUrl(props[field])).find((found) => found !== null) ?? null;
  const scheme =
    url === null
      ? typeof props.scheme === 'string'
        ? props.scheme.toLowerCase()
        : null
      : url.slice(0, url.indexOf('://')).toLowerCase();
  return {
    meta_data_id: Math.max(0, int(connector.metaDataId) ?? 0),
    name: text(connector.name),
    mode: text(connector.mode, 16),
    transport_name: text(connector.transportName),
    enabled: bool(connector.enabled),
    wait_for_previous: bool(connector.waitForPrevious),
    response_variable: text(source.responseVariable),
    respond_after_processing: bool(source.respondAfterProcessing),
    process_batch: bool(source.processBatch),
    first_response: bool(source.firstResponse),
    processing_threads: int(source.processingThreads),
    queue_buffer_size: int(source.queueBufferSize) ?? int(destination.queueBufferSize),
    queue_enabled: bool(destination.queueEnabled),
    send_first: bool(destination.sendFirst),
    retry_interval_ms: int(destination.retryIntervalMillis),
    regenerate_template: bool(destination.regenerateTemplate),
    retry_count: int(destination.retryCount),
    rotate_queue: bool(destination.rotate),
    include_filter_transformer: bool(destination.includeFilterTransformer),
    thread_count: int(destination.threadCount),
    thread_assignment_variable: text(destination.threadAssignmentVariable),
    validate_response: bool(destination.validateResponse),
    reattach_attachments: bool(destination.reattachAttachments),
    inbound_data_type: text(transformer.inboundDataType, 64),
    outbound_data_type: text(transformer.outboundDataType, 64),
    response_inbound_data_type: text(response.inboundDataType, 64),
    response_outbound_data_type: text(response.outboundDataType, 64),
    host: text(where.host),
    port: where.port,
    path: text(where.path),
    scheme: scheme === null ? null : scheme.slice(0, 32),
    tls: where.tls,
    // No connector property of the core engine names TLS protocol versions; the column
    // stays null until the certificate work reads them.
    tls_protocols: null,
    url,
    // M29 C3c: the alias of a listener's assigned certificate; left out when not known.
    // The gateway sends it only for an engine whose config asks for it.
    ...(serverAlias === undefined ? {} : { server_certificate_alias: serverAlias }),
    // M34 T2: what the settings say about encryption, the certificate presented, the ones
    // trusted and whether a listener asks for one. Aliases, modes and switches only. The
    // gateway sends it only for an engine whose config asks for it.
    security: {
      encryption: security.encryption,
      own_certificate_alias: security.ownCertificate,
      trusted_aliases: security.trustedCertificates,
      trusted_cut: security.trustedCut,
      trust_system: security.trustSystemCertificates,
      client_certificate: security.clientCertificate,
    },
    properties: filterProperties(props).kept,
    filter_steps: steps(connector.filter, (rule) => ({ operator: text(rule.operator, 8) })),
    transformer_steps: [
      ...steps(connector.transformer, () => ({ response: false })),
      ...steps(connector.responseTransformer, () => ({ response: true })),
    ],
  };
}

/**
 * The facts of one channel from its definition (`GET /channels/{id}`), or undefined when
 * the answer is not a channel. The four channel scripts are never read.
 */
export function channelFacts(body: unknown): Row | undefined {
  const channel = channelOf(body);
  const id = channel.id;
  if (typeof id !== 'string' || id === '' || id.length > 36) return undefined;
  const properties = obj(channel.properties);
  const { source, destinations } = connectorsOf(channel);
  const seen = new Set<number>();
  const connectors = [
    ...(Object.keys(source).length === 0 ? [] : [connectorFacts({ ...source, metaDataId: 0 })]),
    ...destinations.map(connectorFacts),
  ].filter((connector) => {
    const metaDataId = connector.meta_data_id as number;
    if (seen.has(metaDataId)) return false;
    seen.add(metaDataId);
    return true;
  });
  const names = new Set<string>();
  const columns = list(obj(properties.metaDataColumns).metaDataColumn ?? properties.metaDataColumns)
    .map(obj)
    .map((column) => ({
      name: text(column.name),
      type: text(column.type, 16),
      mapping_name: text(column.mappingName),
    }))
    .filter((column) => {
      if (column.name === null || column.name === '' || names.has(column.name)) return false;
      names.add(column.name);
      return true;
    });
  return {
    channel_id: id,
    // Mirth's own flag as the definition carries it (`exportData.metadata.enabled`): the
    // same flag as the list's channel metadata, never the deploy state. Not a field of the
    // detail row: the pass uses it for a channel whose list metadata gave no flag.
    enabled: bool(obj(obj(channel.exportData).metadata).enabled),
    revision: int(channel.revision),
    description: text(channel.description, TEXT),
    next_meta_data_id: int(channel.nextMetaDataId),
    clear_global_channel_map: bool(properties.clearGlobalChannelMap),
    message_storage_mode: text(properties.messageStorageMode, 32),
    encrypt_attachments: bool(properties.encryptAttachments),
    encrypt_custom_metadata: bool(properties.encryptCustomMetaData),
    encrypt_message_content: bool(properties.encryptMessageContent),
    remove_content_on_completion: bool(properties.removeContentOnCompletion),
    remove_only_filtered_on_completion: bool(properties.removeOnlyFilteredOnCompletion),
    remove_attachments_on_completion: bool(properties.removeAttachmentsOnCompletion),
    store_attachments: bool(properties.storeAttachments),
    initial_state: text(properties.initialState, 32),
    attachment_type: text(obj(properties.attachmentProperties).type, 64),
    connectors,
    metadata_columns: columns,
  };
}

/** One channel detail read: the definition is parsed into facts and dropped. */
export async function readChannelFacts(
  r: FactsReader,
  channelId: string,
): Promise<Row | undefined> {
  return channelFacts(await r.json('channel', { channelId }));
}
