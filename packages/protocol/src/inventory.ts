/**
 * Inventory sync (M11 IS1, docs/design/m11-inventory-sync.md): the facts a gateway sends
 * about one engine on each sync, and the `facts` frame that carries them.
 *
 * Facts only: named scalar fields of the engine's objects. Never a definition, code, a
 * connector password or user name, or message content: the gateway's filter drops those
 * before the facts are built (@fivo/engine-connector, reads/inventory-filter.ts).
 *
 * One spec per kind of row names every field and its type. The Zod schema of the frame and
 * the hub's column lists are both made from these specs, so a field cannot be on the wire
 * without a column, or in a column without being checked.
 */
import { z } from 'zod';
import { connectorSecuritySchema } from './connection-security';

/**
 * A field's type: a number is text of at most that many characters; `time` is epoch
 * milliseconds; `texts` is a short list of short words.
 */
export type FactKind = number | 'text' | 'int' | 'bigint' | 'float' | 'bool' | 'time' | 'texts';
export type FactSpec = Readonly<Record<string, FactKind>>;
export type FactValue = string | number | boolean | string[] | null;
export type FactRow = Record<string, FactValue>;

/** The longest value of a transport-specific property; longer ones are dropped. */
export const FACT_VALUE_MAX = 1024;
/** Free text the engine does not limit (descriptions) is cut to this on the wire. */
export const FACT_TEXT_MAX = 65_536;

/** GET /server/about, /system/info, /server/settings, /server/version, /server/time, /server/timezone, /server/encryption. */
export const ENGINE_FACT_SPEC = {
  about_name: 255,
  about_version: 64,
  about_build_date: 64,
  about_database: 255,
  about_channel_count: 'int',
  jvm_version: 255,
  os_name: 255,
  os_version: 255,
  os_architecture: 255,
  db_name: 255,
  db_version: 255,
  environment_name: 255,
  server_name: 255,
  clear_global_map: 'bool',
  queue_buffer_size: 'int',
  smtp_host: 255,
  smtp_port: 16,
  smtp_timeout: 16,
  smtp_from: 255,
  smtp_secure: 16,
  smtp_auth: 'bool',
  login_notification_enabled: 'bool',
  administrator_auto_logout_enabled: 'bool',
  administrator_auto_logout_minutes: 'int',
  version: 64,
  server_time: 'time',
  time_zone: 64,
  encryption_algorithm: 64,
  encryption_fallback_algorithm: 64,
  encryption_base_algorithm: 64,
  digest_algorithm: 64,
  digest_fallback_algorithm: 64,
  // M13 CC1 (0061): the settings the encryption checks read. Never the key itself.
  encryption_key_length: 'int',
  encrypt_export: 'bool',
  encrypt_properties: 'bool',
} as const satisfies FactSpec;

/**
 * Engine facts a gateway from before M13 CC1 does not send: the frame is valid without
 * them, and the hub then stores NULL ("not reported").
 */
export const ENGINE_FACT_OPTIONAL: readonly string[] = [
  'encryption_key_length',
  'encrypt_export',
  'encrypt_properties',
];

/** GET /system/stats: every numeric field. */
export const ENGINE_SAMPLE_SPEC = {
  sampled_at: 'time',
  cpu_usage_pct: 'float',
  allocated_memory_bytes: 'bigint',
  free_memory_bytes: 'bigint',
  max_memory_bytes: 'bigint',
  disk_free_bytes: 'bigint',
  disk_total_bytes: 'bigint',
} as const satisfies FactSpec;

/** One channel of the inventory read: ids and names, ChannelMetadata, its group. */
export const CHANNEL_LIST_SPEC = {
  name: 255,
  enabled: 'bool',
  last_modified: 'time',
  modified_by: 'int',
  prune_metadata_days: 'int',
  prune_content_days: 'int',
  archive_enabled: 'bool',
  prune_errored_messages: 'bool',
  group_id: 255,
} as const satisfies FactSpec;

/** The scalar fields of Channel and ChannelProperties, from a channel detail read. */
export const CHANNEL_DETAIL_SPEC = {
  revision: 'int',
  description: 'text',
  next_meta_data_id: 'int',
  clear_global_channel_map: 'bool',
  message_storage_mode: 32,
  encrypt_attachments: 'bool',
  encrypt_custom_metadata: 'bool',
  encrypt_message_content: 'bool',
  remove_content_on_completion: 'bool',
  remove_only_filtered_on_completion: 'bool',
  remove_attachments_on_completion: 'bool',
  store_attachments: 'bool',
  initial_state: 32,
  attachment_type: 64,
} as const satisfies FactSpec;

/** Connector, its common source and destination properties, data types and network facts. */
export const CONNECTOR_SPEC = {
  name: 255,
  mode: 16,
  transport_name: 255,
  enabled: 'bool',
  wait_for_previous: 'bool',
  response_variable: 255,
  respond_after_processing: 'bool',
  process_batch: 'bool',
  first_response: 'bool',
  processing_threads: 'int',
  queue_buffer_size: 'int',
  queue_enabled: 'bool',
  send_first: 'bool',
  retry_interval_ms: 'int',
  regenerate_template: 'bool',
  retry_count: 'int',
  rotate_queue: 'bool',
  include_filter_transformer: 'bool',
  thread_count: 'int',
  thread_assignment_variable: 255,
  validate_response: 'bool',
  reattach_attachments: 'bool',
  inbound_data_type: 64,
  outbound_data_type: 64,
  response_inbound_data_type: 64,
  response_outbound_data_type: 64,
  host: 255,
  port: 'int',
  path: 255,
  scheme: 32,
  tls: 'bool',
  tls_protocols: 255,
  url: FACT_VALUE_MAX,
} as const satisfies FactSpec;

export const FILTER_STEP_SPEC = {
  name: 255,
  type: 64,
  enabled: 'bool',
  operator: 8,
} as const satisfies FactSpec;
export const TRANSFORMER_STEP_SPEC = {
  name: 255,
  type: 64,
  enabled: 'bool',
} as const satisfies FactSpec;
export const METADATA_COLUMN_SPEC = { type: 16, mapping_name: 255 } as const satisfies FactSpec;
export const GROUP_SPEC = {
  name: 255,
  description: 'text',
  revision: 'int',
  last_modified: 'time',
} as const satisfies FactSpec;
export const TAG_SPEC = { name: 255, background_color: 9 } as const satisfies FactSpec;
export const LIBRARY_SPEC = {
  name: 255,
  description: 'text',
  revision: 'int',
  last_modified: 'time',
  include_new_channels: 'bool',
} as const satisfies FactSpec;
export const CODE_TEMPLATE_SPEC = {
  library_id: 255,
  name: 255,
  revision: 'int',
  last_modified: 'time',
  type: 64,
  context_set: 'texts',
} as const satisfies FactSpec;
export const ENGINE_ALERT_SPEC = {
  name: 255,
  enabled: 'bool',
  trigger_type: 64,
  error_event_types: 'texts',
  new_channel_source: 'bool',
  new_channel_destination: 'bool',
} as const satisfies FactSpec;

function kindSchema(kind: FactKind): z.ZodType {
  if (typeof kind === 'number') return z.string().max(kind).nullable();
  switch (kind) {
    case 'text':
      return z.string().max(FACT_TEXT_MAX).nullable();
    case 'int':
      return z.number().int().min(-2_147_483_648).max(2_147_483_647).nullable();
    case 'bigint':
    case 'time':
      return z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER).nullable();
    case 'float':
      return z.number().nullable();
    case 'bool':
      return z.boolean().nullable();
    case 'texts':
      return z.array(z.string().max(64)).max(64).nullable();
  }
}

/** A strict object of the spec's fields (every one present, null when unknown) and `extra`. */
function rowSchema<E extends z.ZodRawShape>(
  spec: FactSpec,
  extra: E,
  optional: readonly string[] = [],
) {
  const fields: Record<string, z.ZodType> = {};
  for (const [name, kind] of Object.entries(spec)) {
    fields[name] = optional.includes(name) ? kindSchema(kind).optional() : kindSchema(kind);
  }
  return z.strictObject({ ...fields, ...extra }) as unknown as z.ZodType<
    // An optional key of `extra` stays optional (M29 C3c); no extra adds nothing.
    Record<string, unknown> & (keyof E extends never ? unknown : z.infer<z.ZodObject<E>>)
  >;
}

const engineChannelId = z.string().min(1).max(36);
const key = (max: number) => z.string().min(1).max(max);
const channelIds = z.array(engineChannelId).max(10_000);
const sequence = z.number().int().min(0).max(2_147_483_647);

const propertySchema = z.strictObject({
  name: key(255),
  value: z.string().max(FACT_VALUE_MAX).nullable(),
});
export type FactProperty = z.infer<typeof propertySchema>;

const connectorSchema = rowSchema(CONNECTOR_SPEC, {
  meta_data_id: sequence,
  properties: z.array(propertySchema).max(512),
  filter_steps: z.array(rowSchema(FILTER_STEP_SPEC, { sequence_number: sequence })).max(1024),
  transformer_steps: z
    .array(rowSchema(TRANSFORMER_STEP_SPEC, { sequence_number: sequence, response: z.boolean() }))
    .max(2048),
  /**
   * M29 C3c (0143): the alias of the certificate assigned to a listener connector of the
   * certificate plugin; null when none is assigned. Left out ("not reported") by a gateway
   * whose config has no `certificate_alias_facts`, for a connector that is no such listener,
   * and when its TLS settings could not be read. Nothing else of the TLS settings is sent.
   */
  server_certificate_alias: z.string().min(1).max(255).nullable().optional(),
  /**
   * M34 T2 (0165): what the connector's settings say about encryption, the alias it presents,
   * the aliases it trusts and whether a listener asks for a client certificate. Left out
   * ("not reported") by a gateway whose config has no `connection_security_facts`: the hub
   * then stores nothing for the connector. Nothing else of the settings is sent.
   */
  security: connectorSecuritySchema.optional(),
});
export type ConnectorFacts = z.infer<typeof connectorSchema>;

const channelDetailSchema = rowSchema(CHANNEL_DETAIL_SPEC, {
  channel_id: engineChannelId,
  connectors: z.array(connectorSchema).max(512),
  metadata_columns: z.array(rowSchema(METADATA_COLUMN_SPEC, { name: key(255) })).max(256),
});
export type ChannelDetailFacts = z.infer<typeof channelDetailSchema>;

const channelListSchema = rowSchema(CHANNEL_LIST_SPEC, { channel_id: engineChannelId });
export type ChannelListFacts = z.infer<typeof channelListSchema>;

/**
 * Everything one pass learned about one engine. `channels` is the complete list of the
 * engine's channels: a stored channel that is not in it gets `removed_at`. `details` holds
 * only the channels whose definition changed since the gateway last sent it. A list that is
 * null was not read on this pass and stays as stored; a list that is present is complete.
 */
export const engineFactsSchema = z.strictObject({
  engine_id: z.string().regex(/^[A-Za-z0-9._:-]{1,128}$/),
  taken_at: z.number().int().nonnegative(),
  engine: rowSchema(ENGINE_FACT_SPEC, {}, ENGINE_FACT_OPTIONAL).nullable(),
  sample: rowSchema(ENGINE_SAMPLE_SPEC, {}).nullable(),
  channels: z.array(channelListSchema).max(10_000),
  details: z.array(channelDetailSchema).max(10_000),
  groups: z
    .array(rowSchema(GROUP_SPEC, { group_id: key(255), channel_ids: channelIds }))
    .max(2000)
    .nullable(),
  tags: z
    .array(rowSchema(TAG_SPEC, { tag_id: key(255), channel_ids: channelIds }))
    .max(2000)
    .nullable(),
  libraries: z
    .array(
      rowSchema(LIBRARY_SPEC, {
        library_id: key(255),
        enabled_channel_ids: channelIds,
        disabled_channel_ids: channelIds,
      }),
    )
    .max(2000)
    .nullable(),
  code_templates: z
    .array(rowSchema(CODE_TEMPLATE_SPEC, { template_id: key(255) }))
    .max(10_000)
    .nullable(),
  alerts: z
    .array(rowSchema(ENGINE_ALERT_SPEC, { alert_id: key(36) }))
    .max(2000)
    .nullable(),
});
export type EngineFacts = z.infer<typeof engineFactsSchema>;

/**
 * The `facts` frame. The facts of one pass are one JSON text, cut into parts of at most
 * FACTS_PART_CHARS characters so that no frame comes near the link's frame limit; the hub
 * joins the parts of a pass in order and checks the whole against `engineFactsSchema`.
 */
export const FACTS_PART_CHARS = 128 * 1024;
export const FACTS_MAX_PARTS = 128;

export const factsPayloadSchema = z
  .strictObject({
    engine_id: z.string().regex(/^[A-Za-z0-9._:-]{1,128}$/),
    /** Grows with every pass of an engine on a gateway. */
    pass: z.number().int().nonnegative(),
    /** 1 to `parts`. */
    part: z.number().int().min(1).max(FACTS_MAX_PARTS),
    parts: z.number().int().min(1).max(FACTS_MAX_PARTS),
    data: z.string().min(1).max(FACTS_PART_CHARS),
  })
  .refine((frame) => frame.part <= frame.parts, { path: ['part'] });
export type FactsPayload = z.infer<typeof factsPayloadSchema>;

export class FactsTooLargeError extends Error {
  constructor() {
    super('the facts of one pass are too large to send');
    this.name = 'FactsTooLargeError';
  }
}

/** Checks the facts and cuts them into frames. Throws on facts the schema refuses. */
export function splitFacts(facts: EngineFacts, pass: number): FactsPayload[] {
  const text = JSON.stringify(engineFactsSchema.parse(facts));
  const parts = Math.max(1, Math.ceil(text.length / FACTS_PART_CHARS));
  if (parts > FACTS_MAX_PARTS) throw new FactsTooLargeError();
  const frames: FactsPayload[] = [];
  for (let part = 1; part <= parts; part++) {
    frames.push({
      engine_id: facts.engine_id,
      pass,
      part,
      parts,
      data: text.slice((part - 1) * FACTS_PART_CHARS, part * FACTS_PART_CHARS),
    });
  }
  return frames;
}

/** The facts of a pass from its parts in order, or undefined when they do not check. */
export function joinFacts(parts: readonly string[]): EngineFacts | undefined {
  let body: unknown;
  try {
    body = JSON.parse(parts.join(''));
  } catch {
    return undefined;
  }
  const parsed = engineFactsSchema.safeParse(body);
  return parsed.success ? parsed.data : undefined;
}

/** The hub's answer codes for a pass it did not store (sent as `error` with the engine id). */
export const FACTS_REJECTED = 'facts_rejected';
