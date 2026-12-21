/**
 * M10 slice AC2a: the 21 live read tools of the agent control note, and the reads M20 adds
 * (`read.channel_definition`, U3a; `read.message_list`, U6)
 * (docs/design/m10-agent-control.md, section 5), as read commands on the gateway link.
 *
 * Each MCP tool `fivo_<x>` is one signed command `read.<x>` to the gateway. The gateway reads
 * the engine through its allow-list, builds the answer from the fixed field list of the
 * strict schema below (anything not named is dropped), masks secrets, and sends it as
 * `result.data`. The api never sees an unmasked value. The shapes are engine-neutral: no
 * Mirth class names, no Mirth JSON forms.
 *
 * Two reads are off unless the engine's signed config turns them on (`sensitive_reads`):
 * the server log and message content (note questions 8 and 9; test engine only for now,
 * D-51; D-11: content is never stored).
 */
import { z } from 'zod';
import { BACKUP_LIMITS } from './engine-backups';
import type { GatewayFeature } from './gateway-labels';

/** Limits the gateway enforces on every read. */
export const READ_LIMITS = {
  /** Items in one page of events, logs or error messages. */
  maxPage: 100,
  defaultPage: 50,
  /** Offset into the error message list. */
  maxOffset: 10_000,
  /** Channels, templates, alerts, extensions, map keys, configuration entries. */
  maxItems: 2_000,
  /** One script, step or template, after masking. */
  maxCodeChars: 64 * 1024,
  /** Free text the engine holds that is returned (descriptions, comments, log lines). */
  maxTextChars: 500,
  /** One message part, for `read.message_content`. */
  maxContentChars: 32 * 1024,
  /** The JSON of one result. A bigger answer fails with `result_too_large`. */
  maxResultBytes: 512 * 1024,
  /** An engine answer bigger than this fails with `answer_too_large`. */
  maxAnswerBytes: 4 * 1024 * 1024,
  /** A channel definition may be bigger than other answers. */
  maxDefinitionBytes: 16 * 1024 * 1024,
} as const;

/** Reads that are off unless the engine's config lists them. */
export const SENSITIVE_READS = ['server_log', 'message_content'] as const;
export type SensitiveRead = (typeof SENSITIVE_READS)[number];

/** Why the gateway refused a read before calling the engine. Fixed codes. */
export const READ_REFUSAL_REASONS = ['agent_control_off', 'read_not_enabled'] as const;
export type ReadRefusalReason = (typeof READ_REFUSAL_REASONS)[number];

/** Why a read failed after it was accepted. Fixed codes, never engine text. */
export const READ_FAILURE_CODES = [
  'engine_not_ready',
  'engine_error',
  'not_found',
  'answer_too_large',
  'bad_answer',
  'result_too_large',
  'not_installed',
  /** M20 U3a: `read.channel_definition` only: the definition is over BACKUP_LIMITS. */
  'definition_too_large',
] as const;
export type ReadFailureCode = (typeof READ_FAILURE_CODES)[number];

const uuid = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i)
  .transform((value) => value.toLowerCase());
const page = z.number().int().min(1).max(READ_LIMITS.maxPage);
const logId = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);
const eventId = z.number().int().min(1).max(2_147_483_647);
const metaDataId = z.number().int().min(0).max(999);
/** Up to the end of year 9999, so the ISO date sent to the engine keeps its 4-digit year. */
const epochMs = z.number().int().min(0).max(253_402_300_799_999);
/** An ISO 8601 UTC time (`2026-12-20T13:00:00Z`, fractions allowed), from 1970 on. */
const isoTime = z.iso
  .datetime()
  .refine((value) => Date.parse(value) >= 0, { message: 'must be 1970 or later' });
const messageId = z.number().int().min(1).max(Number.MAX_SAFE_INTEGER);

/** Mirth's message statuses, engine-neutral spelling. */
export const MESSAGE_STATUSES = [
  'RECEIVED',
  'FILTERED',
  'TRANSFORMED',
  'SENT',
  'QUEUED',
  'ERROR',
  'PENDING',
] as const;

/** The scripts of a channel that `read.channel_code` can return. */
export const CHANNEL_SCRIPTS = [
  'deploy',
  'undeploy',
  'preprocessor',
  'postprocessor',
  'filter_rule',
  'transformer_step',
  'response_transformer_step',
  'connector_script',
] as const;

/** The arguments of each read command. Strict: anything else is `bad_args`. */
export const readArgsSchemas = {
  'read.server_details': z.strictObject({}),
  'read.engine_inventory': z.strictObject({}),
  'read.channel_details': z.strictObject({ channel_id: uuid }),
  'read.channel_code': z
    .strictObject({
      channel_id: uuid,
      script: z.enum(CHANNEL_SCRIPTS),
      /** 0 is the source; required for filter, transformer and connector scripts. */
      meta_data_id: metaDataId.optional(),
      /** The rule's or step's position, from 0, as `read.channel_details` lists them. */
      step: z.number().int().min(0).max(999).optional(),
    })
    .refine(
      (args) =>
        ['deploy', 'undeploy', 'preprocessor', 'postprocessor'].includes(args.script) ||
        args.meta_data_id !== undefined,
      { message: 'meta_data_id is required for this script', path: ['meta_data_id'] },
    )
    .refine(
      (args) =>
        !['filter_rule', 'transformer_step', 'response_transformer_step'].includes(args.script) ||
        args.step !== undefined,
      { message: 'step is required for this script', path: ['step'] },
    ),
  'read.code_templates': z.strictObject({}),
  'read.code_template': z.strictObject({ code_template_id: uuid }),
  'read.global_scripts': z.strictObject({}),
  'read.configuration_map': z.strictObject({}),
  'read.engine_events': z.strictObject({
    /** Newest first; pass `next_before_event_id` of the page before to walk back. */
    before_event_id: eventId.optional(),
    limit: page.default(READ_LIMITS.defaultPage),
  }),
  'read.connection_logs': z.strictObject({
    channel_id: uuid.optional(),
    after_log_id: logId.optional(),
    limit: page.default(READ_LIMITS.defaultPage),
  }),
  'read.server_log': z.strictObject({
    after_log_id: logId.optional(),
    limit: page.default(READ_LIMITS.defaultPage),
  }),
  'read.engine_alerts': z.strictObject({}),
  'read.extensions': z.strictObject({}),
  'read.pruner_status': z.strictObject({}),
  'read.certificates': z.strictObject({}),
  'read.message_counts': z
    .strictObject({
      channel_id: uuid,
      from: epochMs.optional(),
      to: epochMs.optional(),
    })
    .refine((args) => args.from === undefined || args.to === undefined || args.from < args.to, {
      message: 'from must be before to',
      path: ['from'],
    }),
  'read.error_messages': z.strictObject({
    channel_id: uuid,
    offset: z.number().int().min(0).max(READ_LIMITS.maxOffset).default(0),
    limit: page.default(20),
  }),
  'read.global_map': z.strictObject({}),
  'read.channel_map': z.strictObject({ channel_id: uuid }),
  'read.analyze_channel': z.strictObject({ channel_id: uuid }),
  'read.message_content': z.strictObject({
    channel_id: uuid,
    message_id: z.number().int().min(1).max(Number.MAX_SAFE_INTEGER),
    meta_data_id: metaDataId.default(0),
  }),
  'read.channel_definition': z.strictObject({ channel_id: uuid }),
  /**
   * M20 U6: one page of a channel's messages, metadata only. Filters are system fields only:
   * there is no free-text, content or custom metadata search argument of any kind.
   */
  'read.message_list': z
    .strictObject({
      channel_id: uuid,
      status: z.enum(MESSAGE_STATUSES).optional(),
      meta_data_id: metaDataId.optional(),
      received_from: isoTime.optional(),
      received_to: isoTime.optional(),
      min_message_id: messageId.optional(),
      max_message_id: messageId.optional(),
      limit: page.default(READ_LIMITS.defaultPage),
      offset: z.number().int().min(0).max(READ_LIMITS.maxOffset).default(0),
    })
    .refine(
      (args) =>
        args.received_from === undefined ||
        args.received_to === undefined ||
        Date.parse(args.received_from) < Date.parse(args.received_to),
      { message: 'received_from must be before received_to', path: ['received_from'] },
    )
    .refine(
      (args) =>
        args.min_message_id === undefined ||
        args.max_message_id === undefined ||
        args.min_message_id <= args.max_message_id,
      { message: 'min_message_id must not be above max_message_id', path: ['min_message_id'] },
    ),
} as const;

export type ReadCommand = keyof typeof readArgsSchemas;
export type ReadArgs<T extends ReadCommand> = z.output<(typeof readArgsSchemas)[T]>;

/** The catalogue: MCP tool name, read command, tier, and whether the engine must enable it. */
export interface EngineReadEntry {
  tool: string;
  command: ReadCommand;
  tier: 0 | 2;
  sensitive?: SensitiveRead;
  /**
   * A read added after M10: the gateway feature (GATEWAY_FEATURE_MINIMUMS) whose release
   * first knows it. The hub refuses the read as `gateway_too_old`, and sends nothing, to a
   * gateway that reports an older version (or no three-number version).
   */
  minGatewayFeature?: GatewayFeature;
}

export const ENGINE_READS: readonly EngineReadEntry[] = [
  { tool: 'fivo_get_server_details', command: 'read.server_details', tier: 0 },
  { tool: 'fivo_get_engine_inventory', command: 'read.engine_inventory', tier: 0 },
  { tool: 'fivo_get_channel_details', command: 'read.channel_details', tier: 2 },
  { tool: 'fivo_get_channel_code', command: 'read.channel_code', tier: 2 },
  { tool: 'fivo_list_code_templates', command: 'read.code_templates', tier: 0 },
  { tool: 'fivo_get_code_template', command: 'read.code_template', tier: 2 },
  { tool: 'fivo_get_global_scripts', command: 'read.global_scripts', tier: 2 },
  { tool: 'fivo_get_configuration_map', command: 'read.configuration_map', tier: 2 },
  { tool: 'fivo_list_engine_events', command: 'read.engine_events', tier: 0 },
  { tool: 'fivo_get_connection_logs', command: 'read.connection_logs', tier: 0 },
  {
    tool: 'fivo_get_server_log',
    command: 'read.server_log',
    tier: 2,
    sensitive: 'server_log',
  },
  { tool: 'fivo_list_engine_alerts', command: 'read.engine_alerts', tier: 0 },
  { tool: 'fivo_list_extensions', command: 'read.extensions', tier: 0 },
  { tool: 'fivo_get_pruner_status', command: 'read.pruner_status', tier: 0 },
  { tool: 'fivo_list_certificates', command: 'read.certificates', tier: 2 },
  { tool: 'fivo_count_messages', command: 'read.message_counts', tier: 0 },
  { tool: 'fivo_list_error_messages', command: 'read.error_messages', tier: 0 },
  { tool: 'fivo_get_global_map', command: 'read.global_map', tier: 2 },
  { tool: 'fivo_get_channel_map', command: 'read.channel_map', tier: 2 },
  { tool: 'fivo_analyze_channel', command: 'read.analyze_channel', tier: 0 },
  {
    tool: 'fivo_get_message_content',
    command: 'read.message_content',
    tier: 2,
    sensitive: 'message_content',
  },
  /** M20 U3a: the whole definition, secrets masked on the gateway. Tier 2 like channel code. */
  {
    tool: 'fivo_get_channel_definition',
    command: 'read.channel_definition',
    tier: 2,
    minGatewayFeature: 'channel_definition',
  },
  // M20 U6: metadata only (system fields), so tier 0 like the message counts.
  {
    tool: 'fivo_list_messages',
    command: 'read.message_list',
    tier: 0,
    minGatewayFeature: 'message_list',
  },
];

export const READ_COMMANDS = ENGINE_READS.map((entry) => entry.command);
export const isReadCommand = (tool: string): tool is ReadCommand =>
  Object.prototype.hasOwnProperty.call(readArgsSchemas, tool);
export const readEntry = (command: ReadCommand): EngineReadEntry =>
  ENGINE_READS.find((entry) => entry.command === command) as EngineReadEntry;

// ---------------------------------------------------------------------------------------
// Results. Every object is strict: a field not named here cannot reach the hub.
// ---------------------------------------------------------------------------------------

const text = (max: number = READ_LIMITS.maxTextChars) => z.string().max(max);
const name = text(255);
const word = text(64);
const count = z.number().int().nonnegative();
const time = epochMs.nullable();
const list = <T extends z.ZodType>(item: T, max: number = READ_LIMITS.maxItems) =>
  z.array(item).max(max);
const channelId = z.string().max(64);

/** Code after masking: how many literals were masked, and whether it was cut. */
const maskedCode = {
  code: text(READ_LIMITS.maxCodeChars),
  masked: count,
  truncated: z.boolean(),
};

const serverDetails = z.strictObject({
  server_id: word,
  version: word,
  build_date: word.nullable(),
  server_name: name.nullable(),
  environment: name.nullable(),
  status: word.nullable(),
  server_time: time,
  time_zone: word.nullable(),
  jvm: word.nullable(),
  os: z.strictObject({ name: word.nullable(), version: word.nullable(), arch: word.nullable() }),
  database: z.strictObject({ type: word.nullable(), version: word.nullable() }),
  stats: z
    .strictObject({
      at: time,
      cpu_pct: z.number().nullable(),
      memory_allocated_bytes: z.number().nullable(),
      memory_free_bytes: z.number().nullable(),
      memory_max_bytes: z.number().nullable(),
      disk_free_bytes: z.number().nullable(),
      disk_total_bytes: z.number().nullable(),
    })
    .nullable(),
  settings: z.strictObject({
    queue_buffer_size: z.number().int().nullable(),
    clear_global_map: z.boolean().nullable(),
    auto_logoff: z.boolean().nullable(),
    smtp_configured: z.boolean(),
  }),
  encryption: z.strictObject({
    algorithm: word.nullable(),
    key_length: z.number().int().nullable(),
    digest_algorithm: word.nullable(),
    encrypt_export: z.boolean().nullable(),
    encrypt_properties: z.boolean().nullable(),
  }),
});

const inventory = z.strictObject({
  channels: list(
    z.strictObject({
      channel_id: channelId,
      name,
      group: name.nullable(),
      tags: list(name, 64),
      enabled: z.boolean().nullable(),
      last_modified: time,
      pruning: z
        .strictObject({
          metadata_days: z.number().int().nullable(),
          content_days: z.number().int().nullable(),
          archive: z.boolean().nullable(),
        })
        .nullable(),
      depends_on: list(channelId, 256),
    }),
  ),
  groups: list(z.strictObject({ id: channelId, name, channel_count: count })),
  ports_in_use: list(z.strictObject({ channel_id: channelId, port: z.number().int() })),
  truncated: z.boolean(),
});

const step = z.strictObject({
  index: count,
  name,
  type: word,
  enabled: z.boolean().nullable(),
});

const connector = z.strictObject({
  meta_data_id: count,
  name,
  /** The connector type, for example `tcp_listener`, `http_sender`, `file_writer`. */
  type: word,
  enabled: z.boolean(),
  /** Host or address, with any user part and query removed. */
  host: text(255).nullable(),
  port: z.number().int().nullable(),
  path: text(255).nullable(),
  tls: z.boolean().nullable(),
  queue: z
    .strictObject({
      enabled: z.boolean().nullable(),
      retry_count: z.number().int().nullable(),
      retry_interval_ms: z.number().int().nullable(),
      threads: z.number().int().nullable(),
      rotate: z.boolean().nullable(),
    })
    .nullable(),
  filter: list(step, 500),
  transformer: list(step, 500),
  response_transformer: list(step, 500),
  inbound_data_type: word.nullable(),
  outbound_data_type: word.nullable(),
  has_script: z.boolean(),
  counters: z
    .strictObject({
      state: word.nullable(),
      received: count,
      filtered: count,
      sent: count,
      errored: count,
      queued: count,
    })
    .nullable(),
});

const channelDetails = z.strictObject({
  channel_id: channelId,
  name,
  description: text(),
  revision: z.number().int().nullable(),
  enabled: z.boolean().nullable(),
  initial_state: word.nullable(),
  state: word.nullable(),
  scripts_set: z.strictObject({
    deploy: z.boolean(),
    undeploy: z.boolean(),
    preprocessor: z.boolean(),
    postprocessor: z.boolean(),
  }),
  source: connector,
  destinations: list(connector, 200),
  metadata_columns: list(z.strictObject({ name, type: word }), 200),
  counters: z
    .strictObject({
      received: count,
      filtered: count,
      sent: count,
      errored: count,
      queued: count,
    })
    .nullable(),
  masked: count,
});

const channelCode = z.strictObject({
  channel_id: channelId,
  script: z.enum(CHANNEL_SCRIPTS),
  meta_data_id: count.nullable(),
  step: count.nullable(),
  name: name.nullable(),
  ...maskedCode,
});

const codeTemplates = z.strictObject({
  libraries: list(
    z.strictObject({
      id: channelId,
      name,
      revision: z.number().int().nullable(),
      include_new_channels: z.boolean().nullable(),
      enabled_channel_ids: list(channelId),
      template_ids: list(channelId),
    }),
  ),
  templates: list(
    z.strictObject({
      id: channelId,
      name,
      revision: z.number().int().nullable(),
      type: word.nullable(),
      last_modified: time,
    }),
  ),
  truncated: z.boolean(),
});

const codeTemplate = z.strictObject({
  id: channelId,
  name,
  revision: z.number().int().nullable(),
  type: word.nullable(),
  ...maskedCode,
});

/**
 * M20 U8a: the SHA-256 of what the read shows (masked, never a secret), for the write tools'
 * `expectedDigest`. Null when the read is cut: a write from a cut read is never offered.
 */
const viewDigest = z
  .string()
  .regex(/^[0-9a-f]{64}$/)
  .nullable();

const globalScripts = z.strictObject({
  scripts: list(
    z.strictObject({
      name: z.enum(['deploy', 'undeploy', 'preprocessor', 'postprocessor']),
      ...maskedCode,
    }),
    4,
  ),
  digest: viewDigest,
});

const configurationMap = z.strictObject({
  entries: list(
    z.strictObject({
      key: name,
      comment: text().nullable(),
      value_set: z.boolean(),
    }),
  ),
  masked: count,
  truncated: z.boolean(),
  digest: viewDigest,
});

const engineEvents = z.strictObject({
  events: list(
    z.strictObject({
      id: count,
      name,
      level: word.nullable(),
      outcome: word.nullable(),
      user_id: z.number().int().nullable(),
      ip_address: word.nullable(),
      at: time,
      channel_id: channelId.nullable(),
    }),
    READ_LIMITS.maxPage,
  ),
  total: count.nullable(),
  next_before_event_id: count.nullable(),
});

const connectionLogs = z.strictObject({
  logs: list(
    z.strictObject({
      id: count,
      channel_id: channelId.nullable(),
      meta_data_id: z.number().int().nullable(),
      connector_type: word.nullable(),
      event: word.nullable(),
      at: word.nullable(),
    }),
    READ_LIMITS.maxPage,
  ),
  states: list(
    z.strictObject({ channel_id: channelId, meta_data_id: z.number().int(), state: word }),
  ),
  next_after_log_id: count.nullable(),
});

const serverLog = z.strictObject({
  lines: list(
    z.strictObject({
      id: count,
      level: word.nullable(),
      logger: text(255).nullable(),
      at: word.nullable(),
      message: text(),
    }),
    READ_LIMITS.maxPage,
  ),
  masked: count,
  next_after_log_id: count.nullable(),
});

const engineAlerts = z.strictObject({
  alerts: list(
    z.strictObject({
      id: channelId,
      name,
      enabled: z.boolean().nullable(),
      trigger: word.nullable(),
      channel_count: count,
      error_types: list(word, 32),
      action_types: list(word, 32),
      alerted_count: count.nullable(),
    }),
  ),
});

const extensions = z.strictObject({
  plugins: list(
    z.strictObject({
      name,
      version: word.nullable(),
      mirth_version: word.nullable(),
      enabled: z.boolean().nullable(),
    }),
  ),
  connectors: list(
    z.strictObject({
      name,
      version: word.nullable(),
      mirth_version: word.nullable(),
      enabled: z.boolean().nullable(),
    }),
  ),
});

const prunerStatus = z.strictObject({
  running: z.boolean().nullable(),
  current_state: word.nullable(),
  last_run: word.nullable(),
  next_run: word.nullable(),
});

/** M13 CC3: what is kept of one certificate. Never a PEM body, never a key. */
export const certificateFieldsShape = {
  /** SHA-256 of the certificate, 64 lower-case hex characters. */
  fingerprint_sha256: z.string().regex(/^[0-9a-f]{64}$/),
  subject: text(1024).nullable(),
  issuer: text(1024).nullable(),
  san_dns: list(text(255), 50),
  not_before: time,
  not_after: time,
  key_algorithm: word.nullable(),
  key_size: z.number().int().nonnegative().max(65_536).nullable(),
  signature_algorithm: word.nullable(),
  self_signed: z.boolean(),
  is_ca: z.boolean(),
} as const;

const certificates = z.strictObject({
  installed: z.boolean(),
  /** Items of the plugin whose certificate could not be parsed (not listed). */
  unparsed: z.number().int().nonnegative(),
  /** Channel names the plugin gave that match no channel of the engine (dropped). */
  unmatched_channels: z.number().int().nonnegative(),
  certificates: list(
    z.strictObject({
      store: z.enum(['local', 'trusted']),
      alias: name,
      ...certificateFieldsShape,
      /** Only that the plugin holds a key for it. The key is never read. */
      has_private_key: z.boolean(),
      channel_ids: list(channelId, 500),
    }),
  ),
});

const messageCounts = z.strictObject({
  channel_id: channelId,
  from: time,
  to: time,
  total: count,
  by_status: z.strictObject(
    Object.fromEntries(MESSAGE_STATUSES.map((status) => [status, count])) as Record<
      (typeof MESSAGE_STATUSES)[number],
      typeof count
    >,
  ),
});

const errorMessages = z.strictObject({
  channel_id: channelId,
  messages: list(
    z.strictObject({
      message_id: count,
      received_at: time,
      meta_data_id: count,
      connector: name.nullable(),
      status: word,
      /** From the engine's error code only: `processing`, `postprocessor`, `response`. */
      error_classes: list(z.enum(['processing', 'postprocessor', 'response']), 3),
    }),
    READ_LIMITS.maxPage,
  ),
  next_offset: count.nullable(),
});

const mapKeys = z.strictObject({
  channel_id: channelId.nullable(),
  keys: list(
    z.strictObject({
      key: name,
      value_type: z.enum(['empty', 'number', 'boolean', 'json', 'xml', 'text']),
      length: count,
    }),
  ),
  truncated: z.boolean(),
});

const FINDINGS = [
  'errors_present',
  'queue_depth',
  'channel_not_started',
  'channel_disabled',
  'destination_disabled',
  'destination_not_started',
  'external_without_tls',
  'pruning_off',
  'no_recent_traffic',
] as const;

const analysis = z.strictObject({
  channel_id: channelId,
  findings: list(
    z.strictObject({
      code: z.enum(FINDINGS),
      severity: z.enum(['info', 'warning', 'critical']),
      meta_data_id: count.nullable(),
      value: z.number().nullable(),
    }),
    500,
  ),
});

const messageContent = z.strictObject({
  channel_id: channelId,
  message_id: count,
  meta_data_id: count,
  connector: name.nullable(),
  status: word.nullable(),
  received_at: time,
  parts: list(
    z.strictObject({
      kind: z.enum(['raw', 'transformed', 'encoded', 'sent', 'response']),
      data_type: word.nullable(),
      content: text(READ_LIMITS.maxContentChars),
      truncated: z.boolean(),
    }),
    5,
  ),
});

/**
 * M20 U3a: the placeholder the gateway writes in place of every secret value of a channel
 * definition. Two underscores each side and upper case: no Mirth field takes this as a real
 * value, so a later save can tell "unchanged" (the placeholder) from "cleared" (empty).
 */
export const DEFINITION_MASK = '__FIVO_MASKED__';

/**
 * The largest `definition` of `read.channel_definition`: the backup limit, so a definition
 * that can be backed up can be read (engine-backups.ts BACKUP_LIMITS.maxDefinitionBytes).
 */
export const DEFINITION_READ_LIMITS = {
  maxDefinitionBytes: BACKUP_LIMITS.maxDefinitionBytes,
  /** The serialized result, escaping included. */
  maxResultBytes: BACKUP_LIMITS.maxResultBytes,
} as const;

/**
 * `read.channel_definition`: the channel as the engine answers `GET /api/channels/{id}` (the
 * same call and form a backup keeps, Mirth's JSON form of its stored channel XML), with every
 * secret replaced by DEFINITION_MASK on the gateway. `maskedFields` counts the values
 * replaced; `sizeBytes` is the UTF-8 size of `definition`. The field names are the ones the
 * M20 plan gave for this answer.
 */
const channelDefinition = z.strictObject({
  definition: z.string().min(2).max(DEFINITION_READ_LIMITS.maxDefinitionBytes),
  revision: z.number().int().nonnegative(),
  engineVersion: word,
  maskedFields: count,
  sizeBytes: count,
});

/** The size cap of one read's serialized result. */
export function readResultLimit(command: ReadCommand): number {
  return command === 'read.channel_definition'
    ? DEFINITION_READ_LIMITS.maxResultBytes
    : READ_LIMITS.maxResultBytes;
}

/**
 * M20 U6: the fields kept of one message, and of each of its connectors. System fields only:
 * never content, never the map or error content, never an error text (the flag only), never
 * a custom metadata column value (those come only with the content rules of D-155).
 */
export const MESSAGE_LIST_FIELDS = {
  message: ['message_id', 'server_id', 'received_at', 'processed', 'connectors'],
  connector: ['meta_data_id', 'connector', 'status', 'error', 'send_attempts', 'sent_at'],
} as const;

const messageList = z.strictObject({
  messages: list(
    z.strictObject({
      message_id: count,
      server_id: word.nullable(),
      received_at: time,
      processed: z.boolean().nullable(),
      connectors: list(
        z.strictObject({
          meta_data_id: count,
          connector: name.nullable(),
          status: z.enum(MESSAGE_STATUSES).nullable(),
          /** True when the engine marks an error on this connector. Never the error text. */
          error: z.boolean(),
          send_attempts: count.nullable(),
          sent_at: time,
        }),
        200,
      ),
    }),
    READ_LIMITS.maxPage,
  ),
  limit: z.number().int().min(1).max(READ_LIMITS.maxPage),
  offset: count,
  hasMore: z.boolean(),
});

export const readResultSchemas = {
  'read.server_details': serverDetails,
  'read.engine_inventory': inventory,
  'read.channel_details': channelDetails,
  'read.channel_code': channelCode,
  'read.code_templates': codeTemplates,
  'read.code_template': codeTemplate,
  'read.global_scripts': globalScripts,
  'read.configuration_map': configurationMap,
  'read.engine_events': engineEvents,
  'read.connection_logs': connectionLogs,
  'read.server_log': serverLog,
  'read.engine_alerts': engineAlerts,
  'read.extensions': extensions,
  'read.pruner_status': prunerStatus,
  'read.certificates': certificates,
  'read.message_counts': messageCounts,
  'read.error_messages': errorMessages,
  'read.global_map': mapKeys,
  'read.channel_map': mapKeys,
  'read.analyze_channel': analysis,
  'read.message_content': messageContent,
  'read.channel_definition': channelDefinition,
  'read.message_list': messageList,
} as const satisfies Record<ReadCommand, z.ZodType>;

export type ReadResult<T extends ReadCommand> = z.infer<(typeof readResultSchemas)[T]>;
export type ChannelDetails = ReadResult<'read.channel_details'>;
export type ChannelConnector = ChannelDetails['source'];
export const ANALYSIS_FINDINGS = FINDINGS;
