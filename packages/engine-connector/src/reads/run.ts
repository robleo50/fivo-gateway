/**
 * The 21 read tools on the gateway (M10 AC2a). Each one makes only the calls the read
 * catalogue names for it (read-calls.ts), through the session and therefore the allow-list,
 * and builds its answer from named fields only. The gateway checks the answer against the
 * strict result schema of @fivo/protocol before it is sent.
 *
 * Errors carry a fixed code, never engine text.
 */
import type { RequestSpec } from '../allowlist';
import { channelStatusResponseSchema } from '../contract';
import { READ_CALLS, READ_CATALOGUE } from '../read-calls';
import type { CONTENT_SEARCH_KEYS } from '../read-calls';
import { runServerSettingsRead } from '../server-settings';
import { runEngineAlertRead } from '../engine-alerts';
import type { ReadCallKey, ReadName } from '../read-calls';
import { connectorSettings, documentTemplate } from './connector-settings';
import { channelCode, channelDetails, channelOf, connectorsOf, templateCodeSlot } from './channel';
import type { ConnectorCounters } from './channel';
import {
  configurationMapViewSha256,
  globalScriptsViewSha256,
  parseConfigurationMap,
  parseGlobalScripts,
} from '../engine-settings';
import { MASK, codeField, maskText, textField } from './mask';
import {
  bool,
  classWord,
  count,
  int,
  isObj,
  items,
  list,
  mapEntries,
  num,
  obj,
  str,
  time,
  unwrap,
} from './mirth-json';
import { novamapStore } from './certificates';
import { ReadError } from './errors';
import { runChannelDefinitionRead } from './definition';
import { fetchDefinition, isDefinitionReadKey } from './definition-read';
import type { ReadErrorCode } from './errors';
import { INVENTORY_DETAIL_CALLS, INVENTORY_LIST_CALLS } from './inventory';
import type { FactsReader } from './inventory';
import { ACCESS_CALLS } from './access';
import { PLUGIN_PASS_CALLS, messageLineage } from './plugin';
import type { PluginReader } from './plugin';
import { parseXStreamMap } from './xstream-map';
import type { AccessReader } from './access';

export interface ReadLimits {
  maxPage: number;
  maxItems: number;
  maxCodeChars: number;
  maxTextChars: number;
  maxContentChars: number;
  maxAnswerBytes: number;
  maxDefinitionBytes: number;
  /** M20 U3a: the largest definition `read.channel_definition` returns (the backup limit). */
  maxDefinitionReadBytes?: number;
  /**
   * M20 U7a: the largest engine answer of a content call (message, attachments, one
   * attachment); over it the read fails `content_too_large`. Without it, maxAnswerBytes.
   */
  maxContentAnswerBytes?: number;
}

/** M20 U7a: the calls whose answer holds message content. */
const CONTENT_CALLS: readonly ReadCallKey[] = [
  'messageContent',
  'messageAttachments',
  'messageAttachment',
];

export interface ReadTransport {
  /** `malformedText`: an XML answer that was not UTF-8 (client.ts); its `body` is empty. */
  call(spec: RequestSpec): Promise<{
    status: number;
    body: string;
    malformedText?: boolean;
    /** Only `Date` is read here: the engine's own clock (writes/definition-write.ts). */
    headers?: { date?: string | undefined };
  }>;
}

export { ReadError };
export type { ReadErrorCode };

type Args = Record<string, unknown>;
const STATUSES = ['RECEIVED', 'FILTERED', 'TRANSFORMED', 'SENT', 'QUEUED', 'ERROR', 'PENDING'];

class Reader {
  constructor(
    readonly transport: ReadTransport,
    readonly limits: ReadLimits,
    /** The calls the read catalogue names for this read: no other call is sent. */
    readonly allowed: readonly ReadCallKey[],
  ) {}

  /** Sends one catalogue call. `{x}` placeholders are filled from `params`. */
  async raw(
    key: ReadCallKey,
    params: Record<string, string> = {},
    query?: Record<string, string>,
  ): Promise<{ status: number; body: string }> {
    // M20: a definition has one reader, `json` below; its XML is never handed out raw.
    if (!this.allowed.includes(key) || isDefinitionReadKey(key))
      throw new ReadError('engine_error');
    const call = READ_CALLS[key];
    const path = call.path.replace(/\{(\w+)\}/g, (_all, name: string) => {
      const value = params[name];
      if (value === undefined) throw new ReadError('engine_error');
      return value;
    });
    // Fixed query values come from the catalogue, never from the caller.
    const full: Record<string, string> = { ...query };
    for (const [name, rule] of Object.entries(call.query)) {
      if ('fixed' in rule) full[name] = rule.fixed;
    }
    const response = await this.transport.call({
      method: 'GET',
      path,
      ...(Object.keys(full).length === 0 ? {} : { query: full }),
    });
    if (CONTENT_CALLS.includes(key)) {
      const max = this.limits.maxContentAnswerBytes ?? this.limits.maxAnswerBytes;
      if (Buffer.byteLength(response.body, 'utf8') > max) throw new ReadError('content_too_large');
      return response;
    }
    if (Buffer.byteLength(response.body, 'utf8') > this.limits.maxAnswerBytes) {
      throw new ReadError('answer_too_large');
    }
    return response;
  }

  async text(key: ReadCallKey, params?: Record<string, string>, query?: Record<string, string>) {
    const response = await this.raw(key, params, query);
    if (response.status === 404) throw new ReadError('not_found');
    if (response.status !== 200) throw new ReadError('engine_error');
    return response.body;
  }

  async json(key: ReadCallKey, params?: Record<string, string>, query?: Record<string, string>) {
    if (isDefinitionReadKey(key)) {
      // M20: read as XML and converted to the engine's JSON form (definition-read.ts).
      if (!this.allowed.includes(key)) throw new ReadError('engine_error');
      const read = await fetchDefinition(
        this.transport,
        key,
        params ?? {},
        key === 'channel' ? this.limits.maxDefinitionBytes : this.limits.maxAnswerBytes,
      ).catch((error: unknown) => {
        // M38 C0a: which answer could not be read.
        throw error instanceof ReadError ? new ReadError(error.code, key) : error;
      });
      if (read.kind === 'not_found') throw new ReadError('not_found');
      return read.kind === 'empty' ? null : read.value;
    }
    const body = await this.text(key, params, query);
    if (body.trim() === '') return null;
    try {
      return JSON.parse(body) as unknown;
    } catch {
      throw new ReadError('bad_answer', key);
    }
  }

  /** Like json, but undefined on 404 (an optional read). */
  async optional(key: ReadCallKey, params?: Record<string, string>) {
    try {
      return await this.json(key, params);
    } catch (error) {
      if (error instanceof ReadError && error.code === 'not_found') return undefined;
      throw error;
    }
  }
}

const limitItems = <T>(values: T[], max: number): { values: T[]; truncated: boolean } => ({
  values: values.slice(0, max),
  truncated: values.length > max,
});

/** A Mirth integer answer: `5`, `{ "long": 5 }`, `{ "int": 5 }`, or text. */
function integerOf(body: unknown): number | null {
  if (isObj(body)) return int(body.long ?? body.int ?? body.integer);
  return int(body);
}

async function serverDetails(r: Reader) {
  const [id, version, about, status, serverTime, zone, jvm, settings, info, stats, encryption] = [
    await r.text('serverId'),
    await r.text('serverVersion'),
    await r.json('serverAbout'),
    await r.json('serverStatus'),
    await r.json('serverTime'),
    await r.text('serverTimezone'),
    await r.text('serverJvm'),
    await r.json('serverSettings'),
    await r.json('systemInfo'),
    await r.json('systemStats'),
    await r.json('serverEncryption'),
  ];
  const aboutMap = new Map(mapEntries(about).map((entry) => [entry.key, entry.value]));
  const s = unwrap(settings);
  const i = unwrap(info);
  const st = unwrap(stats);
  const e = unwrap(encryption);
  const statusCode = integerOf(status);
  return {
    server_id: id.trim().slice(0, 64),
    version: version.trim().slice(0, 64),
    build_date: str(aboutMap.get('date'), 64),
    server_name: str(s.serverName),
    environment: str(s.environmentName),
    status:
      statusCode === null
        ? null
        : (['running', 'starting', 'stopping', 'stopped'][statusCode] ?? `code_${statusCode}`),
    server_time: time(isObj(serverTime) ? unwrap(serverTime) : serverTime),
    time_zone: zone.trim().slice(0, 64) || null,
    jvm: jvm.trim().slice(0, 64) || null,
    os: {
      name: str(i.osName, 64),
      version: str(i.osVersion, 64),
      arch: str(i.osArchitecture, 64),
    },
    database: { type: str(i.dbName, 64), version: str(i.dbVersion, 64) },
    stats: isObj(stats)
      ? {
          at: time(st.timestamp),
          cpu_pct: num(st.cpuUsagePct),
          memory_allocated_bytes: num(st.allocatedMemoryBytes),
          memory_free_bytes: num(st.freeMemoryBytes),
          memory_max_bytes: num(st.maxMemoryBytes),
          disk_free_bytes: num(st.diskFreeBytes),
          disk_total_bytes: num(st.diskTotalBytes),
        }
      : null,
    settings: {
      queue_buffer_size: int(s.queueBufferSize),
      clear_global_map: bool(s.clearGlobalMap),
      auto_logoff: bool(s.administratorAutoLogoutIntervalEnabled),
      // Whether SMTP is set up; never its host, user or password.
      smtp_configured: typeof s.smtpHost === 'string' && s.smtpHost.trim() !== '',
    },
    encryption: {
      algorithm: str(e.encryptionAlgorithm, 64),
      key_length: int(e.encryptionKeyLength),
      digest_algorithm: str(e.digestAlgorithm, 64),
      encrypt_export: bool(e.encryptExport),
      encrypt_properties: bool(e.encryptProperties),
    },
  };
}

function pruning(metadata: Record<string, unknown>) {
  const p = obj(metadata.pruningSettings);
  if (Object.keys(p).length === 0) return null;
  return {
    metadata_days: int(p.pruneMetaDataDays),
    content_days: int(p.pruneContentDays),
    archive: bool(p.archiveEnabled),
  };
}

async function engineInventory(r: Reader) {
  const names = mapEntries(await r.json('idsAndNames'));
  const metadata = new Map(
    mapEntries(await r.json('channelMetadata')).map((entry) => [entry.key, obj(entry.value)]),
  );
  const groups = items(await r.json('channelGroups'), 'channelGroup').map(obj);
  const tags = items(await r.json('channelTags'), 'channelTag').map(obj);
  const dependencies = items(await r.json('channelDependencies'), 'channelDependency').map(obj);
  const ports = items(await r.json('portsInUse'), 'ports').map(obj);
  const groupOf = new Map<string, string>();
  const groupList = groups.map((group) => {
    const ids = list(obj(group.channels).channel ?? group.channels)
      .map((channel) => str(obj(channel).id, 64) ?? str(channel, 64))
      .filter((id): id is string => id !== null);
    for (const id of ids) groupOf.set(id, str(group.name) ?? '');
    return { id: str(group.id, 64) ?? '', name: str(group.name) ?? '', channel_count: ids.length };
  });
  const tagsOf = new Map<string, string[]>();
  for (const tag of tags) {
    const ids = list(obj(tag.channelIds).string ?? tag.channelIds);
    for (const id of ids) {
      if (typeof id !== 'string') continue;
      tagsOf.set(id, [...(tagsOf.get(id) ?? []), str(tag.name) ?? '']);
    }
  }
  const dependsOn = new Map<string, string[]>();
  for (const dependency of dependencies) {
    const from = str(dependency.dependentId, 64);
    const to = str(dependency.dependencyId, 64);
    if (from !== null && to !== null) dependsOn.set(from, [...(dependsOn.get(from) ?? []), to]);
  }
  const channels = names.map(({ key, value }) => {
    const meta = metadata.get(key) ?? {};
    return {
      channel_id: key.slice(0, 64),
      name: str(value) ?? '',
      group: groupOf.get(key) ?? null,
      tags: (tagsOf.get(key) ?? []).slice(0, 64),
      enabled: bool(meta.enabled),
      last_modified: time(meta.lastModified),
      pruning: pruning(meta),
      depends_on: (dependsOn.get(key) ?? []).slice(0, 256),
    };
  });
  const limited = limitItems(channels, r.limits.maxItems);
  const portList = ports
    .map((port) => ({ channel_id: str(port.id, 64) ?? '', port: int(port.port) ?? -1 }))
    .filter((port) => port.port >= 0);
  return {
    channels: limited.values,
    groups: groupList.slice(0, r.limits.maxItems),
    ports_in_use: portList.slice(0, r.limits.maxItems),
    truncated: limited.truncated || groupList.length > r.limits.maxItems,
  };
}

function countersFromStatus(body: unknown): {
  state: string | null;
  connectors: Map<number, ConnectorCounters>;
} {
  const parsed = channelStatusResponseSchema.safeParse(body);
  const connectors = new Map<number, ConnectorCounters>();
  if (!parsed.success) return { state: null, connectors };
  for (const connector of parsed.data.connectors) {
    const stat = (status: string) =>
      connector.statistics.find((entry) => entry.status === status)?.count ?? 0;
    connectors.set(connector.metaDataId, {
      state: connector.state.slice(0, 64),
      received: Math.max(0, stat('RECEIVED')),
      filtered: Math.max(0, stat('FILTERED')),
      sent: Math.max(0, stat('SENT')),
      errored: Math.max(0, stat('ERROR')),
      queued: Math.max(0, connector.queued),
    });
  }
  return { state: parsed.data.state.slice(0, 64), connectors };
}

async function channelDetailsRead(r: Reader, args: Args) {
  const params = { channelId: String(args.channel_id) };
  const definition = await r.json('channel', params);
  if (definition === null) throw new ReadError('not_found');
  const statistics = await r.optional('channelStatistics', params);
  // 404: not deployed.
  const status = await r.optional('channelStatus', params);
  const names = await r.optional('connectorNames', params);
  const columns = await r.optional('metaDataColumns', params);
  const counters =
    status === undefined
      ? { state: 'UNDEPLOYED', connectors: new Map() }
      : countersFromStatus(status);
  const stats = statistics === undefined ? undefined : unwrap(statistics);
  return channelDetails(
    definition,
    {
      state: counters.state,
      connectorCounters: counters.connectors,
      channelCounters:
        stats === undefined
          ? null
          : {
              received: count(stats.received),
              filtered: count(stats.filtered),
              sent: count(stats.sent),
              errored: count(stats.error),
              queued: count(stats.queued),
            },
      metadataColumns: items(columns, 'metaDataColumn')
        .map(obj)
        .map((column) => ({ name: str(column.name) ?? '', type: str(column.type, 64) ?? '' })),
      connectorNames: new Map(
        mapEntries(names).map((entry) => [int(entry.key) ?? -1, str(entry.value) ?? '']),
      ),
    },
    r.limits,
  );
}

async function channelCodeRead(r: Reader, args: Args) {
  const definition = await r.json('channel', { channelId: String(args.channel_id) });
  const built = channelCode(
    definition,
    {
      script: String(args.script),
      meta_data_id: args.meta_data_id as number | undefined,
      step: args.step as number | undefined,
    },
    r.limits,
  );
  if (built === undefined) throw new ReadError('not_found');
  return built;
}

/** M38 C0b: one connector's settings, or a Document Writer's template (connector-settings.ts). */
async function connectorRead(r: Reader, args: Args, build: typeof connectorSettings) {
  const definition = await r.json('channel', { channelId: String(args.channel_id) });
  const built = build(definition, Number(args.meta_data_id), r.limits);
  if (built === undefined) throw new ReadError('not_found');
  return built;
}

async function codeTemplates(r: Reader) {
  const libraries = items(await r.json('codeTemplateLibraries'), 'codeTemplateLibrary').map(obj);
  const templates = items(await r.json('codeTemplates'), 'codeTemplate').map(obj);
  const libraryOf = new Map<string, string>();
  const libraryList = libraries.map((library) => {
    const templateIds = list(obj(library.codeTemplates).codeTemplate ?? library.codeTemplates)
      .map((template) => str(obj(template).id, 64))
      .filter((id): id is string => id !== null);
    for (const id of templateIds) libraryOf.set(id, str(library.id, 64) ?? '');
    return {
      id: str(library.id, 64) ?? '',
      name: str(library.name) ?? '',
      revision: int(library.revision),
      include_new_channels: bool(library.includeNewChannels),
      enabled_channel_ids: list(obj(library.enabledChannelIds).string ?? library.enabledChannelIds)
        .map((id) => str(id, 64))
        .filter((id): id is string => id !== null)
        .slice(0, r.limits.maxItems),
      template_ids: templateIds.slice(0, r.limits.maxItems),
    };
  });
  const templateList = templates.map((template) => ({
    id: str(template.id, 64) ?? '',
    name: str(template.name) ?? '',
    revision: int(template.revision),
    type: str(obj(template.properties).type ?? template.type, 64),
    last_modified: time(template.lastModified),
  }));
  const libs = limitItems(libraryList, r.limits.maxItems);
  const temps = limitItems(templateList, r.limits.maxItems);
  return {
    libraries: libs.values,
    templates: temps.values,
    truncated: libs.truncated || temps.truncated,
  };
}

async function codeTemplate(r: Reader, args: Args) {
  const body = await r.json('codeTemplate', { codeTemplateId: String(args.code_template_id) });
  if (body === null) throw new ReadError('not_found');
  const template = unwrap(body);
  const properties = obj(template.properties);
  return {
    id: str(template.id, 64) ?? '',
    name: str(template.name) ?? '',
    revision: int(template.revision),
    type: str(properties.type ?? template.type, 64),
    ...codeField(templateCodeSlot(template).read(), r.limits.maxCodeChars),
  };
}

const GLOBAL_SCRIPTS: Record<string, 'deploy' | 'undeploy' | 'preprocessor' | 'postprocessor'> = {
  Deploy: 'deploy',
  Undeploy: 'undeploy',
  Preprocessor: 'preprocessor',
  Postprocessor: 'postprocessor',
};

async function globalScripts(r: Reader) {
  const body = await r.json('globalScripts');
  const entries = mapEntries(body);
  const scripts = entries
    .filter((entry) => GLOBAL_SCRIPTS[entry.key] !== undefined)
    .map((entry) => ({
      name: GLOBAL_SCRIPTS[entry.key] as 'deploy' | 'undeploy' | 'preprocessor' | 'postprocessor',
      ...codeField(entry.value, r.limits.maxCodeChars),
    }));
  // M20 U8a: the digest of what is shown (masked), for a write; none when a script is cut.
  const cut = scripts.some((script) => script.truncated);
  return { scripts, digest: cut ? null : globalScriptsViewSha256(parseGlobalScripts(body)) };
}

async function configurationMap(r: Reader) {
  const body = await r.json('configurationMap');
  const entries = mapEntries(body);
  let cutComment = false;
  let masked = 0;
  const built = entries.map((entry) => {
    const property = obj(entry.value);
    // The value is never read into the answer: only whether one is set.
    const value = property.value;
    const comment =
      typeof property.comment === 'string' && property.comment !== ''
        ? textField(property.comment, r.limits.maxTextChars)
        : undefined;
    masked += comment?.masked ?? 0;
    if (
      typeof property.comment === 'string' &&
      maskText(property.comment).text.length > r.limits.maxTextChars
    ) {
      cutComment = true;
    }
    return {
      key: entry.key.slice(0, 255),
      comment: comment?.text ?? null,
      value_set: typeof value === 'string' && value !== '',
    };
  });
  const limited = limitItems(built, r.limits.maxItems);
  // M20 U8a: the digest of what is shown (keys, masked comments, whether a value is set),
  // for a write; none when the list or a comment or a key is cut. Never over a value.
  const cut = limited.truncated || cutComment || entries.some((entry) => entry.key.length > 255);
  return {
    entries: limited.values,
    masked,
    truncated: limited.truncated,
    digest: cut ? null : configurationMapViewSha256(parseConfigurationMap(body)),
  };
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** A channel id from the engine, only when it is a UUID: never other engine text. */
const uuidOrNull = (value: unknown): string | null =>
  typeof value === 'string' && UUID.test(value) ? value.toLowerCase() : null;

async function engineEvents(r: Reader, args: Args) {
  const limit = Math.min(int(args.limit) ?? 50, r.limits.maxPage);
  const before = int(args.before_event_id);
  const query: Record<string, string> = { offset: '0', limit: String(limit) };
  if (before !== null) query.maxEventId = String(before - 1);
  const events = items(await r.json('events', {}, query), 'event').map(obj);
  // The count is a nicety: the page is still answered when it fails.
  const total = await r.json('eventCount').then(integerOf, () => null);
  const built = events.slice(0, limit).map((event) => {
    // Attributes, patient id, message id and channel name are never read. A channel id is
    // returned only when it is a UUID.
    const channel = str(event.channelId, 64);
    return {
      id: count(event.id),
      name: str(event.name) ?? '',
      level: str(event.level, 64),
      outcome: str(event.outcome, 64),
      user_id: int(event.userId),
      ip_address: str(event.ipAddress, 64),
      at: time(event.eventTime ?? event.dateTime),
      channel_id: channel !== null && UUID.test(channel) ? channel.toLowerCase() : null,
    };
  });
  const lowest = built.reduce<number | null>(
    (low, event) => (low === null || event.id < low ? event.id : low),
    null,
  );
  return {
    events: built,
    total: total === null ? null : Math.max(0, total),
    next_before_event_id: built.length === limit && lowest !== null && lowest > 1 ? lowest : null,
  };
}

async function connectionLogs(r: Reader, args: Args) {
  const limit = Math.min(int(args.limit) ?? 50, r.limits.maxPage);
  const query: Record<string, string> = { fetchSize: String(limit) };
  if (args.after_log_id !== undefined) query.lastLogId = String(args.after_log_id);
  const channel = args.channel_id === undefined ? undefined : String(args.channel_id);
  const body =
    channel === undefined
      ? await r.json('connectionLogs', {}, query)
      : await r.json('channelConnectionLogs', { channelId: channel }, query);
  // `information` and the channel name are never read: free text from connectors.
  const logs = items(body)
    .map(obj)
    .slice(0, limit)
    .map((item) => ({
      id: count(item.logId),
      channel_id: uuidOrNull(item.channelId),
      meta_data_id: int(item.metadataId),
      connector_type: str(item.connectorType, 64),
      event: str(item.eventState, 64),
      at: str(item.dateAdded, 64),
    }));
  const states: { channel_id: string; meta_data_id: number; state: string }[] = [];
  for (const entry of mapEntries(await r.json('connectorStates'))) {
    const found = /^([0-9a-f-]{36})_(\d{1,3})$/i.exec(entry.key);
    if (found === null) continue;
    const words = JSON.stringify(entry.value ?? null).match(/"([A-Za-z][A-Za-z ]{0,40})"/g) ?? [];
    const state = words
      .map((word) => word.slice(1, -1))
      .find((word) => !/^(?:java|object|string|int|color|red|green|blue|alpha)$/i.test(word));
    states.push({
      channel_id: (found[1] as string).toLowerCase(),
      meta_data_id: Number(found[2]),
      state: (state ?? 'unknown').slice(0, 64),
    });
  }
  const highest = logs.reduce<number | null>(
    (high, log) => (high === null || log.id > high ? log.id : high),
    null,
  );
  return {
    logs,
    states: states.slice(0, r.limits.maxItems),
    next_after_log_id: highest,
  };
}

async function serverLog(r: Reader, args: Args) {
  const limit = Math.min(int(args.limit) ?? 50, r.limits.maxPage);
  const query: Record<string, string> = { fetchSize: String(limit) };
  if (args.after_log_id !== undefined) query.lastLogId = String(args.after_log_id);
  let masked = 0;
  // The thread name and the throwable are never read. The message is masked and cut.
  const lines = items(await r.json('serverLog', {}, query))
    .map(obj)
    .slice(0, limit)
    .map((item) => {
      const message = textField(item.message, r.limits.maxTextChars);
      masked += message.masked;
      return {
        id: count(item.id),
        level: str(item.level, 64),
        logger: str(item.category),
        at: str(item.date, 64),
        message: message.text,
      };
    });
  const highest = lines.reduce<number | null>(
    (high, line) => (high === null || line.id > high ? line.id : high),
    null,
  );
  return { lines, masked, next_after_log_id: highest };
}

async function engineAlerts(r: Reader) {
  const alerts = items(await r.json('alerts'), 'alertModel').map(obj);
  const statuses = new Map(
    items(await r.json('alertStatuses'), 'alertStatus')
      .map(obj)
      .map((status) => [str(status.id, 64), int(status.alertedCount)]),
  );
  const built = alerts.map((alert) => {
    const trigger = obj(alert.trigger);
    const channels = obj(trigger.alertChannels);
    const enabledChannels = list(obj(channels.enabledChannels).string ?? channels.enabledChannels);
    const errorTypes = list(obj(trigger.errorEventTypes).errorEventType ?? trigger.errorEventTypes)
      .map((type) => str(type, 64))
      .filter((type): type is string => type !== null);
    // Recipients, subjects and templates are never read: protocols only.
    const protocols = new Set<string>();
    for (const group of list(obj(alert.actionGroups).alertActionGroup ?? alert.actionGroups)) {
      for (const action of list(obj(obj(group).actions).alertAction ?? obj(group).actions)) {
        const protocol = str(obj(action).protocol, 64);
        if (protocol !== null) protocols.add(protocol);
      }
    }
    const id = str(alert.id, 64) ?? '';
    return {
      id,
      name: str(alert.name) ?? '',
      enabled: bool(alert.enabled),
      trigger: isObj(alert.trigger) ? classWord(trigger['@class']) : null,
      channel_count: enabledChannels.length,
      error_types: errorTypes.slice(0, 32),
      action_types: [...protocols].slice(0, 32),
      alerted_count: statuses.get(id) ?? null,
    };
  });
  return { alerts: built.slice(0, r.limits.maxItems) };
}

function extensionList(body: unknown, max: number) {
  return mapEntries(body)
    .slice(0, max)
    .map((entry) => {
      const meta = obj(entry.value);
      return {
        name: (str(meta.name) ?? entry.key).slice(0, 255),
        version: str(meta.pluginVersion, 64),
        mirth_version: str(meta.mirthVersion, 64),
        enabled: bool(meta.enabled),
      };
    });
}

async function extensions(r: Reader) {
  return {
    plugins: extensionList(await r.json('plugins'), r.limits.maxItems),
    connectors: extensionList(await r.json('connectors'), r.limits.maxItems),
  };
}

async function prunerStatus(r: Reader) {
  const values = new Map(mapEntries(await r.json('prunerStatus')).map((e) => [e.key, e.value]));
  return {
    running: bool(values.get('isRunning')),
    current_state: str(values.get('currentState'), 64),
    last_run: str(values.get('lastProcess'), 64),
    next_run: str(values.get('nextProcess'), 64),
  };
}

/** Channel name -> channel id, from the engine's own list of ids and names. */
function channelIdsByName(body: unknown): Map<string, string> {
  const byName = new Map<string, string>();
  for (const { key, value } of mapEntries(body)) {
    if (UUID.test(key) && typeof value === 'string' && !byName.has(value)) byName.set(value, key);
  }
  return byName;
}

/**
 * The certificates of the engine's certificate plugin (NovaMap TLS Manager), as metadata:
 * each PEM is parsed here and dropped, a private key is never read (reads/certificates.ts).
 * Without `byName`, the channel names are mapped with the engine's own list.
 */
async function certificates(r: Reader, byName?: ReadonlyMap<string, string>) {
  const local = await r.optional('tlsLocal');
  const trusted = await r.optional('tlsTrusted');
  if (local === undefined && trusted === undefined) {
    return { installed: false, unparsed: 0, unmatched_channels: 0, certificates: [] };
  }
  const names = byName ?? channelIdsByName(await r.json('idsAndNames'));
  const max = r.limits.maxItems;
  const a = novamapStore('local', local, names, max);
  const b = novamapStore('trusted', trusted, names, max);
  return {
    installed: true,
    unparsed: a.unparsed + b.unparsed,
    unmatched_channels: a.unmatched_channels + b.unmatched_channels,
    certificates: [...a.certificates, ...b.certificates].slice(0, max),
  };
}

/**
 * The same read for the certificate pass of the inventory sync (M13 CC3): the two plugin
 * calls only; the channel names come from the pass's own inventory list.
 */
export function readPluginCertificates(
  transport: ReadTransport,
  limits: ReadLimits,
  channelIdByName: ReadonlyMap<string, string>,
) {
  return certificates(new Reader(transport, limits, ['tlsLocal', 'tlsTrusted']), channelIdByName);
}

/**
 * M15: the two plugin stores as the engine answered them, parsed as JSON and nothing more.
 * They hold PEM bodies and private keys: the only caller is the keyed reader
 * (reads/certificate-keys.ts), for the renewal runner on the gateway. Both stores must
 * answer: a missing plugin is `not_found`, never an empty store.
 */
export async function rawPluginStores(
  transport: ReadTransport,
  limits: ReadLimits,
): Promise<{ local: unknown; trusted: unknown }> {
  const reader = new Reader(transport, limits, ['tlsLocal', 'tlsTrusted']);
  return { local: await reader.json('tlsLocal'), trusted: await reader.json('tlsTrusted') };
}

/** A time as Mirth's own client writes it, in UTC: Mirth answers 404 to the Z form. */
const iso = (ms: number): string => new Date(ms).toISOString().replace('Z', '+0000');

async function messageCounts(r: Reader, args: Args) {
  const params = { channelId: String(args.channel_id) };
  const window: Record<string, string> = {};
  const from = int(args.from);
  const to = int(args.to);
  if (from !== null) window.startDate = iso(from);
  if (to !== null) window.endDate = iso(to);
  const total = integerOf(await r.json('messageCount', params, window)) ?? 0;
  const byStatus: Record<string, number> = {};
  for (const status of STATUSES) {
    byStatus[status] = Math.max(
      0,
      integerOf(await r.json('messageCount', params, { ...window, status })) ?? 0,
    );
  }
  return {
    channel_id: params.channelId,
    from,
    to,
    total: Math.max(0, total),
    by_status: byStatus,
  };
}

const ERROR_BITS: [number, 'processing' | 'postprocessor' | 'response'][] = [
  [1, 'processing'],
  [2, 'postprocessor'],
  [4, 'response'],
];

/** The kinds of error an error code names: its bits, never an error text (D-155). */
const errorClasses = (code: number) =>
  ERROR_BITS.filter(([bit]) => (code & bit) !== 0).map(([, name]) => name);

async function errorMessages(r: Reader, args: Args) {
  const limit = Math.min(int(args.limit) ?? 20, r.limits.maxPage);
  const offset = Math.max(0, int(args.offset) ?? 0);
  const channelId = String(args.channel_id);
  const messages = items(
    await r.json(
      'errorMessages',
      { channelId },
      { status: 'ERROR', includeContent: 'false', offset: String(offset), limit: String(limit) },
    ),
    'message',
  ).map(obj);
  const built: Record<string, unknown>[] = [];
  for (const message of messages.slice(0, limit)) {
    // Content, error text and metadata values are never read: ids, times, statuses and the
    // bits of the error code only.
    for (const raw of list(obj(message.connectorMessages).entry)) {
      const connector = obj(obj(raw).connectorMessage);
      if (str(connector.status) !== 'ERROR') continue;
      const code = int(connector.errorCode) ?? 0;
      built.push({
        message_id: count(message.messageId),
        received_at: time(connector.receivedDate ?? message.receivedDate),
        meta_data_id: count(connector.metaDataId),
        connector: str(connector.connectorName),
        status: 'ERROR',
        error_classes: errorClasses(code),
      });
    }
  }
  return {
    channel_id: channelId,
    messages: built.slice(0, r.limits.maxPage),
    next_offset: messages.length === limit ? offset + limit : null,
  };
}

/** A run of five or more digits in a map key: a record number, an account, a date. */
const DIGIT_RUN = /\d{5,}/g;

/**
 * A map key as it may leave the gateway (M10 AC2b). A channel may key its map by an
 * identifier (`MRN_1234567`, `order:20261210-00042`): credential-shaped pieces are masked
 * with maskText, then every run of five or more digits becomes the mask word.
 */
export function maskMapKey(key: string): string {
  return maskText(key).text.replace(DIGIT_RUN, MASK).slice(0, 255);
}

/**
 * M22 O1: the map viewer is asked for XML (application/xml) and answers an XStream map; the
 * reader is strict (xstream-map.ts) and an answer it cannot read is `bad_answer`, never an
 * empty map. Keys (masked), value types and lengths only: no value leaves the gateway.
 */
function mapKeys(body: string, channelId: string | null, max: number) {
  const keys = parseXStreamMap(body).map(({ key, valueType, length }) => ({
    key: maskMapKey(key),
    value_type: valueType,
    length,
  }));
  const limited = limitItems(keys, max);
  return { channel_id: channelId, keys: limited.values, truncated: limited.truncated };
}

async function globalMap(r: Reader) {
  return mapKeys(await r.text('globalMap'), null, r.limits.maxItems);
}

async function channelMap(r: Reader, args: Args) {
  const channelId = String(args.channel_id);
  return mapKeys(await r.text('channelMap', { channelId }), channelId, r.limits.maxItems);
}

/** Findings from the reads above; nothing new is called. */
async function analyzeChannel(r: Reader, args: Args, now: () => number) {
  const channelId = String(args.channel_id);
  const params = { channelId };
  const definition = await r.json('channel', params);
  if (definition === null) throw new ReadError('not_found');
  const status = await r.optional('channelStatus', params);
  const metadata = new Map(
    mapEntries(await r.json('channelMetadata')).map((entry) => [entry.key, obj(entry.value)]),
  );
  const dayAgo = now() - 24 * 60 * 60 * 1000;
  const recent = integerOf(await r.json('messageCount', params, { startDate: iso(dayAgo) })) ?? 0;
  const findings: {
    code: string;
    severity: 'info' | 'warning' | 'critical';
    meta_data_id: number | null;
    value: number | null;
  }[] = [];
  const add = (
    code: string,
    severity: 'info' | 'warning' | 'critical',
    metaDataId: number | null = null,
    value: number | null = null,
  ) => findings.push({ code, severity, meta_data_id: metaDataId, value });
  const meta = metadata.get(channelId) ?? {};
  if (bool(meta.enabled) === false) add('channel_disabled', 'warning');
  const counters = status === undefined ? undefined : countersFromStatus(status);
  if (counters === undefined || counters.state === null) {
    add('channel_not_started', 'warning');
  } else if (counters.state !== 'STARTED') {
    add('channel_not_started', 'warning');
  }
  let errors = 0;
  for (const [id, connector] of counters?.connectors ?? []) {
    errors += connector.errored;
    if (connector.queued > 0)
      add('queue_depth', connector.queued > 1000 ? 'critical' : 'warning', id, connector.queued);
    if (id > 0 && connector.state !== null && connector.state !== 'STARTED') {
      add('destination_not_started', 'warning', id);
    }
  }
  if (errors > 0) add('errors_present', 'warning', null, errors);
  const channel = channelOf(definition);
  const { source, destinations } = connectorsOf(channel);
  for (const connector of [{ ...source, metaDataId: source.metaDataId ?? 0 }, ...destinations]) {
    const id = Math.max(0, int(connector.metaDataId) ?? 0);
    if (id > 0 && bool(connector.enabled) === false) add('destination_disabled', 'info', id);
  }
  const details = channelDetails(
    definition,
    {
      state: null,
      connectorCounters: new Map(),
      channelCounters: null,
      metadataColumns: [],
      connectorNames: new Map(),
    },
    r.limits,
  ) as {
    source: { tls: boolean | null; host: string | null; meta_data_id: number };
    destinations: { tls: boolean | null; host: string | null; meta_data_id: number }[];
  };
  for (const connector of [details.source, ...details.destinations]) {
    const external =
      connector.host !== null && !/^(?:localhost|127\.|0\.0\.0\.0|::1|\$\{)/.test(connector.host);
    if (external && connector.tls === false) {
      add('external_without_tls', 'warning', connector.meta_data_id);
    }
  }
  const prune = pruning(meta);
  if (prune !== null && prune.metadata_days === null && prune.content_days === null) {
    add('pruning_off', 'info');
  }
  if (recent === 0) add('no_recent_traffic', 'info', null, 24);
  return { channel_id: channelId, findings: findings.slice(0, 500) };
}

/** M20 U7a: each stored stage, by its engine-neutral name and Mirth's field. */
const STAGES = [
  ['raw', 'raw'],
  ['processed_raw', 'processedRaw'],
  ['transformed', 'transformed'],
  ['encoded', 'encoded'],
  ['sent', 'sent'],
  ['response', 'response'],
  ['response_transformed', 'responseTransformed'],
  ['processed_response', 'processedResponse'],
] as const;

const MAPS = [
  ['source', 'sourceMapContent'],
  ['connector', 'connectorMapContent'],
  ['channel', 'channelMapContent'],
  ['response', 'responseMapContent'],
] as const;

const ERRORS = [
  ['processing', 'processingErrorContent'],
  ['postprocessor', 'postProcessorErrorContent'],
  ['response', 'responseErrorContent'],
] as const;

/** A map value as text: a string as it is, a scalar as its text, anything else as JSON. */
function mapValue(value: unknown): string {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  if (value === null || value === undefined) return '';
  return JSON.stringify(value);
}

/**
 * The entries of one of Mirth's map content holders (`{ encrypted, content }`), whose content
 * is a Java map in any of XStream's JSON forms (`{ m: { entry } }` for an unmodifiable map,
 * `{ entry }`, `{ map: { entry } }`, a plain object). Class markers (`@class`) are dropped.
 */
function mapContent(holder: unknown): { key: string; value: string }[] {
  const inner = isObj(holder) && 'content' in holder ? holder.content : holder;
  if (!isObj(inner)) return [];
  const m = isObj(inner.m) ? inner.m : inner;
  const entries = 'entry' in m ? mapEntries({ map: m }) : mapEntries(m);
  return entries
    .filter((entry) => !entry.key.startsWith('@'))
    .map((entry) => ({ key: entry.key.slice(0, 1024), value: mapValue(entry.value) }));
}

/** One of Mirth's error content holders (`{ content, encrypted }`), or a bare string. */
function errorContent(holder: unknown): string | null {
  if (typeof holder === 'string') return holder;
  const content = obj(holder).content;
  return typeof content === 'string' ? content : null;
}

/**
 * M20 U7a: one message with every connector message the engine answered (or the one that
 * `meta_data_id` names), each with every stored stage, its maps and its error texts, and the
 * message's attachment list without bytes. Relayed to the named person who asked, never
 * stored and never logged (D-170). Nothing is cut: an answer over the content limit fails
 * as a whole (`content_too_large`).
 */
async function messageContent(r: Reader, args: Args) {
  const channelId = String(args.channel_id);
  const messageId = String(args.message_id);
  const wanted = int(args.meta_data_id);
  const body = await r.json(
    'messageContent',
    { channelId, messageId },
    wanted === null ? undefined : { metaDataId: String(wanted) },
  );
  if (body === null) throw new ReadError('not_found');
  const message = unwrap(body);
  const connectors = list(obj(message.connectorMessages).entry)
    .map((entry) => obj(obj(entry).connectorMessage))
    .filter((connector) => wanted === null || int(connector.metaDataId) === wanted)
    .map((connector) => {
      const state = str(connector.status, 16);
      return {
        meta_data_id: count(connector.metaDataId),
        connector: str(connector.connectorName),
        status: state !== null && STATUSES.includes(state) ? state : null,
        received_at: time(connector.receivedDate),
        sent_at: time(connector.sendDate),
        response_at: time(connector.responseDate),
        send_attempts: int(connector.sendAttempts) === null ? null : count(connector.sendAttempts),
        error_code: int(connector.errorCode),
        stages: STAGES.flatMap(([stage, field]) => {
          const part = obj(connector[field]);
          if (typeof part.content !== 'string') return [];
          return [
            {
              stage,
              data_type: str(part.dataType, 64),
              content: part.content,
              encrypted: bool(part.encrypted) ?? false,
            },
          ];
        }),
        maps: Object.fromEntries(MAPS.map(([name, field]) => [name, mapContent(connector[field])])),
        errors: Object.fromEntries(
          ERRORS.map(([name, field]) => [name, errorContent(connector[field])]),
        ),
      };
    })
    .sort((a, b) => a.meta_data_id - b.meta_data_id);
  if (connectors.length === 0) throw new ReadError('not_found');
  let attachments: unknown[] = [];
  try {
    attachments = items(await r.json('messageAttachments', { channelId, messageId }), 'attachment');
  } catch (error) {
    // A message with no attachment table entry answers 404 on some engines: none.
    if (!(error instanceof ReadError) || error.code !== 'not_found') throw error;
  }
  return {
    channel_id: channelId,
    message_id: count(message.messageId),
    server_id: str(message.serverId, 64),
    received_at: time(message.receivedDate),
    processed: bool(message.processed),
    original_id: int(message.originalId) === null ? null : count(message.originalId),
    import_id: int(message.importId) === null ? null : count(message.importId),
    connectors,
    attachments: attachments
      .map(obj)
      .filter((attachment) => typeof attachment.id === 'string')
      .map((attachment) => ({
        id: String(attachment.id).slice(0, 64),
        type: str(attachment.type),
        size_bytes: null,
      })),
  };
}

const BASE64 = /^[A-Za-z0-9+/]*={0,2}$/;

/** M20 U7a: one attachment's bytes, base64, as the engine holds it. Never stored or logged. */
async function messageAttachment(r: Reader, args: Args) {
  const channelId = String(args.channel_id);
  const messageId = String(args.message_id);
  const attachmentId = String(args.attachment_id);
  const body = await r.json('messageAttachment', { channelId, messageId, attachmentId });
  if (body === null) throw new ReadError('not_found');
  const attachment = unwrap(body);
  if (typeof attachment.id !== 'string' || attachment.id !== attachmentId) {
    throw new ReadError('not_found');
  }
  const raw = attachment.content;
  const content =
    raw === null || raw === undefined
      ? ''
      : typeof raw === 'string'
        ? raw.replace(/\s+/g, '')
        : null;
  if (content === null || !BASE64.test(content) || content.length % 4 !== 0) {
    throw new ReadError('bad_answer');
  }
  const padding = content.endsWith('==') ? 2 : content.endsWith('=') ? 1 : 0;
  return {
    channel_id: channelId,
    message_id: count(args.message_id),
    attachment_id: attachmentId,
    type: str(attachment.type),
    size_bytes: (content.length / 4) * 3 - padding,
    content_base64: content,
  };
}

/** M20 U7a: Mirth's query key of each content search type (read-calls.ts). */
const CONTENT_SEARCH_KEY: Record<string, (typeof CONTENT_SEARCH_KEYS)[number]> = {
  raw: 'rawContentSearch',
  processed_raw: 'processedRawContentSearch',
  transformed: 'transformedContentSearch',
  encoded: 'encodedContentSearch',
  sent: 'sentContentSearch',
  response: 'responseContentSearch',
  response_transformed: 'responseTransformedContentSearch',
  processed_response: 'processedResponseContentSearch',
  source_map: 'sourceMapContentSearch',
  connector_map: 'connectorMapContentSearch',
  channel_map: 'channelMapContentSearch',
  response_map: 'responseMapContentSearch',
  processing_error: 'processingErrorContentSearch',
  postprocessor_error: 'postprocessorErrorContentSearch',
  response_error: 'responseErrorContentSearch',
};

/** M20 U7a: the content search keys of a list read, or undefined when it has none. */
function searchQuery(args: Args): Record<string, string> | undefined {
  const query: Record<string, string> = {};
  if (typeof args.text_search === 'string') {
    query.textSearch = args.text_search;
    if (args.text_search_regex === true) query.textSearchRegex = 'true';
  }
  const content = obj(args.content_search);
  if (typeof content.text === 'string' && Array.isArray(content.types)) {
    for (const type of content.types) {
      const key = CONTENT_SEARCH_KEY[String(type)];
      if (key !== undefined) query[key] = content.text;
    }
  }
  const meta = obj(args.metadata_search);
  if (typeof meta.column === 'string' && typeof meta.operator === 'string') {
    query.metaDataSearch = `${meta.column} ${meta.operator} ${typeof meta.value === 'string' ? meta.value : ''}`;
  }
  return Object.keys(query).length === 0 ? undefined : query;
}

/**
 * M20 U6: one page of a channel's messages, metadata only. The answer is built from the
 * named fields below and nothing else: content (excluded in the request as well), the map
 * and error content holders, error texts, attachments and custom metadata values
 * (`metaDataMap`) are never read. The error flag comes from the error code bits and the
 * status, never from an error text.
 */
async function messageList(r: Reader, args: Args) {
  const channelId = String(args.channel_id);
  const limit = Math.min(Math.max(1, int(args.limit) ?? 50), r.limits.maxPage);
  const offset = Math.max(0, int(args.offset) ?? 0);
  const query: Record<string, string> = {
    offset: String(offset),
    // One more than the page, to know whether another page follows.
    limit: String(limit + 1),
  };
  const status = str(args.status, 16);
  if (status !== null && STATUSES.includes(status)) query.status = status;
  const metaDataId = int(args.meta_data_id);
  if (metaDataId !== null) query.includedMetaDataId = String(metaDataId);
  const from = typeof args.received_from === 'string' ? Date.parse(args.received_from) : NaN;
  const to = typeof args.received_to === 'string' ? Date.parse(args.received_to) : NaN;
  if (Number.isFinite(from)) query.startDate = iso(from);
  if (Number.isFinite(to)) query.endDate = iso(to);
  const minId = int(args.min_message_id);
  const maxId = int(args.max_message_id);
  if (minId !== null) query.minMessageId = String(minId);
  if (maxId !== null) query.maxMessageId = String(maxId);
  // M20 U7a: with a content search, the search call (sensitive: only where content is on).
  // The answer is built from the same named fields: metadata only.
  const search = searchQuery(args);
  const found = items(
    await r.json(
      search === undefined ? 'messageList' : 'messageSearch',
      { channelId },
      { ...query, ...search },
    ),
    'message',
  ).map(obj);
  const messages = found.slice(0, limit).map((message) => {
    const connectors = list(obj(message.connectorMessages).entry)
      .map((entry) => obj(obj(entry).connectorMessage))
      .map((connector) => {
        const state = str(connector.status, 16);
        const known = state !== null && STATUSES.includes(state) ? state : null;
        const code = int(connector.errorCode) ?? 0;
        return {
          meta_data_id: count(connector.metaDataId),
          connector: str(connector.connectorName),
          status: known,
          error: code > 0 || known === 'ERROR',
          error_classes: errorClasses(code),
          send_attempts:
            int(connector.sendAttempts) === null ? null : count(connector.sendAttempts),
          // The connector's own received date (a system date, not content; D-155 untouched).
          received_at: time(connector.receivedDate),
          sent_at: time(connector.sendDate),
        };
      })
      .sort((a, b) => a.meta_data_id - b.meta_data_id)
      .slice(0, 200);
    return {
      message_id: count(message.messageId),
      server_id: str(message.serverId, 64),
      received_at: time(message.receivedDate),
      processed: bool(message.processed),
      connectors,
    };
  });
  return { messages, limit, offset, hasMore: found.length > limit };
}

/**
 * A reader for the inventory sync (M11 IS1): the calls of the list read, or the one call of
 * a channel detail read. No other call has a path through it.
 */
export function inventoryReader(
  transport: ReadTransport,
  limits: ReadLimits,
  detail = false,
): FactsReader {
  return new Reader(transport, limits, detail ? INVENTORY_DETAIL_CALLS : INVENTORY_LIST_CALLS);
}

/** M13 CC4: the reader of the access pass: users, events and the pruner's settings only. */
export function accessReader(transport: ReadTransport, limits: ReadLimits): AccessReader {
  return new Reader(transport, limits, ACCESS_CALLS);
}

/** M32 R1: the reader of the plugin pass: the plugin list, the plugin's status and records. */
export function pluginReader(transport: ReadTransport, limits: ReadLimits): PluginReader {
  return new Reader(transport, limits, PLUGIN_PASS_CALLS);
}

/**
 * M20 U3a: the whole definition, masked (definition.ts), with the engine's version. The
 * definition limit is the backup's (`limits.maxDefinitionReadBytes`).
 */
async function channelDefinitionRead(
  transport: ReadTransport,
  r: Reader,
  args: Args,
  limits: ReadLimits,
): Promise<Record<string, unknown>> {
  const engineVersion = (await r.text('serverVersion')).trim().slice(0, 64);
  if (engineVersion === '') throw new ReadError('bad_answer');
  const answer = await runChannelDefinitionRead(transport, String(args.channel_id), engineVersion, {
    maxDefinitionBytes: limits.maxDefinitionReadBytes ?? limits.maxDefinitionBytes,
  });
  return { ...answer };
}

/**
 * Runs one read. `args` must already be checked against the read's strict argument schema.
 * The answer holds named fields only; the caller checks it against the result schema.
 */
export async function runRead(
  transport: ReadTransport,
  name: ReadName,
  args: Args,
  limits: ReadLimits,
  now: () => number = Date.now,
): Promise<Record<string, unknown>> {
  const r = new Reader(transport, limits, READ_CATALOGUE[name]);
  switch (name) {
    case 'read.server_details':
      return serverDetails(r);
    case 'read.engine_inventory':
      return engineInventory(r);
    case 'read.channel_details':
      return channelDetailsRead(r, args);
    case 'read.channel_code':
      return channelCodeRead(r, args);
    case 'read.connector_settings':
      return connectorRead(r, args, connectorSettings);
    case 'read.document_template':
      return connectorRead(r, args, documentTemplate);
    case 'read.code_templates':
      return codeTemplates(r);
    case 'read.code_template':
      return codeTemplate(r, args);
    case 'read.global_scripts':
      return globalScripts(r);
    case 'read.configuration_map':
      return configurationMap(r);
    case 'read.server_settings':
      // M20 U8c: its own XML reader (server-settings.ts); the catalogue names its one call.
      return runServerSettingsRead(transport, limits);
    case 'read.engine_alert':
      // M20 U8c: its own XML reader (engine-alerts.ts).
      return runEngineAlertRead(transport, String(args.engine_alert_id).toLowerCase(), limits);
    case 'read.engine_events':
      return engineEvents(r, args);
    case 'read.connection_logs':
      return connectionLogs(r, args);
    case 'read.server_log':
      return serverLog(r, args);
    case 'read.engine_alerts':
      return engineAlerts(r);
    case 'read.extensions':
      return extensions(r);
    case 'read.pruner_status':
      return prunerStatus(r);
    case 'read.engine_database':
    case 'read.database_test':
    case 'read.database_structure':
    case 'read.database_screen':
    case 'read.database_count':
      // Never run here: the gateway answers it from the database (apps/gateway reads.ts).
      throw new ReadError('bad_answer');
    case 'read.certificates':
      return certificates(r);
    case 'read.message_counts':
      return messageCounts(r, args);
    case 'read.error_messages':
      return errorMessages(r, args);
    case 'read.global_map':
      return globalMap(r);
    case 'read.channel_map':
      return channelMap(r, args);
    case 'read.analyze_channel':
      return analyzeChannel(r, args, now);
    case 'read.message_content':
      return messageContent(r, args);
    case 'read.message_attachment':
      return messageAttachment(r, args);
    case 'read.channel_definition':
      return channelDefinitionRead(transport, r, args, limits);
    case 'read.message_list':
      return messageList(r, args);
    case 'read.message_lineage':
      return messageLineage(r, args, 200);
    // M30 L4a: built on the gateway from the content read and the list read
    // (apps/gateway/src/safe-view-reads.ts). The connector itself has no answer for them.
    case 'read.message_view':
    case 'read.message_trace':
      throw new ReadError('bad_answer');
  }
}
