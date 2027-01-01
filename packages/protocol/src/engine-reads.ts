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
import { engineDatabaseReadArgsSchema, engineDatabaseReadResultSchema } from './engine-database';
import {
  SUPPORTING_DATABASES_FEATURE,
  SUPPORTING_DATABASES_NOT_RELEASED,
  databaseCountArgsSchema,
  databaseCountResultSchema,
  databaseScreenArgsSchema,
  databaseScreenResultSchema,
  databaseStructureArgsSchema,
  databaseStructureResultSchema,
  databaseTestArgsSchema,
  databaseTestResultSchema,
} from './supporting-databases';
import { serverSettingsReadSchema } from './server-settings';
import { engineAlertReadSchema } from './engine-alerts';
import { BACKUP_LIMITS } from './engine-backups';
import type { GatewayFeature } from './gateway-labels';
import {
  LINEAGE_REFUSAL_REASONS,
  messageLineageArgsSchema,
  messageLineageResultSchema,
} from './engine-plugin';
import { StagesViewSchema } from './message-view';
import { STAND_IN_PATTERN } from './stand-ins';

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
  /** M38 C0a: the rules of one filter or the steps of one transformer (Mirth has no limit). */
  maxSteps: 2_000,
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
export const READ_REFUSAL_REASONS = [
  'agent_control_off',
  'read_not_enabled',
  // M32 R1: `read.message_lineage` on an engine without the plugin, or without its lineage.
  ...LINEAGE_REFUSAL_REASONS,
  // M30 L6 is not released (supporting-databases-release.ts): the answer to its four reads.
  SUPPORTING_DATABASES_NOT_RELEASED,
] as const;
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
  /**
   * M20 U7a: `read.message_content` and `read.message_attachment` only: the message, or the
   * attachment, is over CONTENT_LIMITS. Nothing is cut: the whole answer or this code.
   */
  'content_too_large',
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

/**
 * M20 U7a: the stored stages of one connector message, engine-neutral spelling (Mirth: raw,
 * processedRaw, transformed, encoded, sent, response, responseTransformed, processedResponse).
 */
export const MESSAGE_CONTENT_STAGES = [
  'raw',
  'processed_raw',
  'transformed',
  'encoded',
  'sent',
  'response',
  'response_transformed',
  'processed_response',
] as const;
export type MessageContentStage = (typeof MESSAGE_CONTENT_STAGES)[number];

/** M20 U7a: the maps of one connector message. */
export const MESSAGE_CONTENT_MAPS = ['source', 'connector', 'channel', 'response'] as const;
/** M20 U7a: the error texts of one connector message. */
export const MESSAGE_CONTENT_ERRORS = ['processing', 'postprocessor', 'response'] as const;

/**
 * M20 U7a: what a content search of `read.message_list` may search, as OIE's message browser
 * offers it: each stage, each map and each error text.
 */
export const CONTENT_SEARCH_TYPES = [
  ...MESSAGE_CONTENT_STAGES,
  'source_map',
  'connector_map',
  'channel_map',
  'response_map',
  'processing_error',
  'postprocessor_error',
  'response_error',
] as const;
export type ContentSearchType = (typeof CONTENT_SEARCH_TYPES)[number];

/** M20 U7a: the operators of a custom metadata criterion, as Mirth's filter takes them. */
export const METADATA_SEARCH_OPERATORS = [
  '=',
  '!=',
  '<',
  '<=',
  '>',
  '>=',
  'CONTAINS',
  'DOES NOT CONTAIN',
  'STARTS WITH',
  'DOES NOT START WITH',
  'ENDS WITH',
  'DOES NOT END WITH',
] as const;

/**
 * M20 U7a: the limits of the content reads. One reply of the gateway link is one frame of at
 * most 4 MiB (api gateway/routes.ts maxPayload), so a content reply is held to the backup's
 * result limit (engine-backups.ts BACKUP_LIMITS.maxResultBytes); over it the read fails with
 * `content_too_large` and nothing is cut. The engine's own answer may be bigger than other
 * answers (XML escaping, base64), up to maxAnswerBytes.
 */
export const CONTENT_LIMITS = {
  maxResultBytes: BACKUP_LIMITS.maxResultBytes,
  maxAnswerBytes: 16 * 1024 * 1024,
  /** A search text, a metadata column name and value. */
  maxSearchChars: 500,
} as const;

/** Mirth's attachment ids: UUIDs, or the ids of an attachment handler (letters, digits, dashes). */
const attachmentId = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9-]{0,63}$/);
/**
 * A search text: 1 to 500 characters, no control character. The same pattern as the gateway's
 * own allow-list (`SEARCH_TEXT` in packages/engine-connector/src/read-calls.ts), so a text it
 * would refuse is refused here as invalid input (400) and never reaches the gateway (where it
 * was a failed read, 503).
 */
export const CONTENT_SEARCH_TEXT_PATTERN = /^[^\p{Cc}]{1,500}$/u;
/** The value of a custom metadata criterion: as a search text, and it may be empty. */
export const CONTENT_SEARCH_VALUE_PATTERN = /^[^\p{Cc}]{0,500}$/u;
const searchText = z
  .string()
  .min(1)
  .max(CONTENT_LIMITS.maxSearchChars)
  .regex(CONTENT_SEARCH_TEXT_PATTERN);

/**
 * M20 U7a: the content search fields of `read.message_list`. Only a named content viewer's
 * route sends them (never an agent, never the plain people's read route), only to a gateway
 * of the `message_content` release; their text is never logged and only a keyed hash
 * (HMAC-SHA-256) of it is audited.
 */
export const MESSAGE_LIST_CONTENT_SEARCH_FIELDS = [
  'text_search',
  'text_search_regex',
  'content_search',
  'metadata_search',
] as const;

/** M30 L4a: the bounds of `read.message_view` and `read.message_trace`. */
export const MESSAGE_VIEW_LIMITS = { maxConnectors: 20 } as const;
export const MESSAGE_TRACE_LIMITS = { maxHits: 50, maxDays: 31, defaultDays: 7 } as const;
/** Both tools together, per agent, in a rolling window (kept by the api). */
export const SAFE_VIEW_RATE_LIMIT = { max: 30, windowMs: 60_000 } as const;
export const SAFE_VIEW_TOOLS: readonly string[] = ['fivo_get_message_view', 'fivo_trace_stand_in'];
/** The gateway feature of both reads: gateway-v0.1.45 (gateway-labels.ts). */
export const SAFE_VIEW_FEATURE = 'safe_view' as const;

/** M38 C0b: the gateway feature of both connector reads (gateway-labels.ts). */
export const CONNECTOR_SETTINGS_FEATURE = 'connector_settings' as const;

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
  // M38 C0b: one connector by its metaDataId (0 is the source; for the template, a Document Writer).
  'read.connector_settings': z.strictObject({ channel_id: uuid, meta_data_id: metaDataId }),
  'read.document_template': z.strictObject({ channel_id: uuid, meta_data_id: metaDataId }),
  'read.code_templates': z.strictObject({}),
  'read.code_template': z.strictObject({ code_template_id: uuid }),
  'read.global_scripts': z.strictObject({}),
  'read.configuration_map': z.strictObject({}),
  // M20 U8c: the six named server settings, for the people who may read them.
  'read.server_settings': z.strictObject({}),
  // M20 U8c: one engine alert with its addresses and texts, for the people who may read them.
  'read.engine_alert': z.strictObject({ engine_alert_id: uuid }),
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
  // M30 L3: one recipe of the engine's own database, by name, and nothing else.
  'read.engine_database': engineDatabaseReadArgsSchema,
  // M30 L6: a database beside the engine (supporting-databases.ts).
  'read.database_test': databaseTestArgsSchema,
  'read.database_structure': databaseStructureArgsSchema,
  'read.database_screen': databaseScreenArgsSchema,
  'read.database_count': databaseCountArgsSchema,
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
  /**
   * M20 U7a: one message with every connector message (or the one `meta_data_id` names),
   * every stored stage, the maps, the error texts and the attachment list (no bytes).
   */
  'read.message_content': z.strictObject({
    channel_id: uuid,
    message_id: z.number().int().min(1).max(Number.MAX_SAFE_INTEGER),
    meta_data_id: metaDataId.optional(),
  }),
  /** M20 U7a: the bytes of one attachment of one message, base64. */
  'read.message_attachment': z.strictObject({
    channel_id: uuid,
    message_id: z.number().int().min(1).max(Number.MAX_SAFE_INTEGER),
    attachment_id: attachmentId,
  }),
  'read.channel_definition': z.strictObject({ channel_id: uuid }),
  /**
   * M30 L4a: the Safe view of one message: the structure of its stages with made-up values
   * and stand-ins, built on the gateway. `stages` names the stages wanted; all when absent.
   */
  'read.message_view': z.strictObject({
    channel_id: uuid,
    message_id: z.number().int().min(1).max(Number.MAX_SAFE_INTEGER),
    meta_data_id: metaDataId.optional(),
    stages: z
      .array(z.enum(MESSAGE_CONTENT_STAGES))
      .min(1)
      .max(MESSAGE_CONTENT_STAGES.length)
      .optional(),
  }),
  /**
   * M30 L4a: the ids of the messages of one channel that hold the real value a stand-in
   * stands for. Only a stand-in passes this schema: a real number never does. The gateway
   * alone resolves it.
   */
  'read.message_trace': z.strictObject({
    channel_id: uuid,
    stand_in: z.string().length(12).regex(STAND_IN_PATTERN),
    received_from: isoTime.optional(),
    received_to: isoTime.optional(),
    limit: z.number().int().min(1).max(MESSAGE_TRACE_LIMITS.maxHits).default(20),
  }),
  /**
   * M20 U6: one page of a channel's messages, metadata only. M20 U7a adds OIE's content search
   * (MESSAGE_LIST_CONTENT_SEARCH_FIELDS): a text over all content (optionally a regular
   * expression), one text over chosen content types, and one custom metadata criterion. The
   * answer stays metadata only either way. Mirth takes one value per query key here, so one
   * text per search and one metadata criterion.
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
      text_search: searchText.optional(),
      text_search_regex: z.boolean().optional(),
      content_search: z
        .strictObject({
          types: z
            .array(z.enum(CONTENT_SEARCH_TYPES))
            .min(1)
            .max(CONTENT_SEARCH_TYPES.length)
            .refine((types) => new Set(types).size === types.length, {
              message: 'each type once',
            }),
          text: searchText,
        })
        .optional(),
      metadata_search: z
        .strictObject({
          column: z.string().regex(/^[A-Za-z_][A-Za-z0-9_]{0,63}$/),
          operator: z.enum(METADATA_SEARCH_OPERATORS),
          value: z.string().max(CONTENT_LIMITS.maxSearchChars).regex(CONTENT_SEARCH_VALUE_PATTERN),
        })
        .optional(),
    })
    .refine((args) => args.text_search_regex !== true || args.text_search !== undefined, {
      message: 'text_search_regex needs text_search',
      path: ['text_search_regex'],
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
  /** M32 R1: what a message became, or where it came from, from the engine's Fivo plugin. */
  'read.message_lineage': messageLineageArgsSchema,
} as const;

export type ReadCommand = keyof typeof readArgsSchemas;
export type ReadArgs<T extends ReadCommand> = z.output<(typeof readArgsSchemas)[T]>;

/** One read command: its tier, whether the engine must enable it, its gateway release. */
export interface ReadEntry {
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

/** The catalogue of the MCP read tools: the tool name of each read command. */
export interface EngineReadEntry extends ReadEntry {
  tool: string;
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
  // M10's name, kept so a call to it is refused with its sentence and audited. No agent ever
  // gets content: an agent cannot be a named content viewer (D-155; M20 U7a), so the domain
  // refuses it, the hub never turns content on for agents, and the gateway refuses a content
  // read issued by an agent.
  {
    tool: 'fivo_get_message_content',
    command: 'read.message_content',
    tier: 2,
    sensitive: 'message_content',
    minGatewayFeature: 'message_content',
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
  // M32 R1c: which message became which, from the engine plugin's lineage. Ids and numbers
  // only, so tier 0. Like every read here, the people's reads route offers it too.
  {
    tool: 'fivo_message_lineage',
    command: 'read.message_lineage',
    tier: 0,
    minGatewayFeature: 'engine_plugin',
  },
  // M30 L4a: Safe view. Structure, made-up values and stand-ins only; it needs no content
  // switch (Rob, 2026-12-24). Tier 2 like channel code.
  {
    tool: 'fivo_get_message_view',
    command: 'read.message_view',
    tier: 2,
    minGatewayFeature: SAFE_VIEW_FEATURE,
  },
  {
    tool: 'fivo_trace_stand_in',
    command: 'read.message_trace',
    tier: 2,
    minGatewayFeature: SAFE_VIEW_FEATURE,
  },
  // M30 L3: one fixed query of the engine's own database: numbers, times and fixed codes
  // only, so tier 0. The live sibling of fivo_engine_database (the stored facts).
  {
    tool: 'fivo_read_engine_database',
    command: 'read.engine_database',
    tier: 0,
    minGatewayFeature: 'engine_database',
  },
  // M38 C0b: a connector's settings by a list of what may be shown, and a Document Writer's
  // template. Tier 2 like channel code.
  {
    tool: 'fivo_get_connector_settings',
    command: 'read.connector_settings',
    tier: 2,
    minGatewayFeature: CONNECTOR_SETTINGS_FEATURE,
  },
  {
    tool: 'fivo_get_document_template',
    command: 'read.document_template',
    tier: 2,
    minGatewayFeature: CONNECTOR_SETTINGS_FEATURE,
  },
  // M30 L6: the two questions an agent may ask a database beside the engine: names an admin
  // confirmed (or whether names the caller has are there), and an approved count. Tier 0.
  // People ask through the routes of the database, never through the general reads route.
  {
    tool: 'fivo_check_database_structure',
    command: 'read.database_structure',
    tier: 0,
    minGatewayFeature: SUPPORTING_DATABASES_FEATURE,
  },
  {
    tool: 'fivo_count_database_rows',
    command: 'read.database_count',
    tier: 0,
    minGatewayFeature: SUPPORTING_DATABASES_FEATURE,
  },
];

/**
 * M20 U7a: reads with no MCP tool at all. Only a named content viewer's route sends them
 * (D-155: an agent is never a named person).
 */
export const PERSON_ONLY_READS: readonly ReadEntry[] = [
  {
    command: 'read.message_attachment',
    tier: 2,
    sensitive: 'message_content',
    minGatewayFeature: 'message_content',
  },
  // M20 U8c: the six named server settings and three "set" flags. Admin and analyst (tier 2).
  {
    command: 'read.server_settings',
    tier: 2,
    minGatewayFeature: 'engine_alert_settings_save',
  },
  // M20 U8c: one engine alert: its addresses, subject, body and pattern. Admin and analyst
  // (tier 2); an approver and an auditor are refused. `read.engine_alerts` stays as it is.
  {
    command: 'read.engine_alert',
    tier: 2,
    minGatewayFeature: 'engine_alert_settings_save',
  },
];

/**
 * M20 U8c: the person-only reads every admin and analyst of the engine may ask for through
 * the reads route. They have no MCP tool, and the gateway refuses them from an agent.
 */
export const PERSON_VIEW_READS: readonly ReadCommand[] = [
  'read.server_settings',
  'read.engine_alert',
];

/** The reads of a named content viewer (M20 U7a): content and attachments. */
export const CONTENT_READS: readonly ReadCommand[] = [
  'read.message_content',
  'read.message_attachment',
];

/**
 * M32 R1: the reads of the engine plugin. Since R1c part 2a the tool fivo_message_lineage
 * (ENGINE_READS) sends `read.message_lineage`. Ids and numbers only, so tier 0; an agent's
 * answer goes through the agent data filter like every other read.
 */
export const PLUGIN_READS: readonly ReadEntry[] = [
  { command: 'read.message_lineage', tier: 0, minGatewayFeature: 'engine_plugin' },
];

/**
 * M30 L6: the reads of a supporting database. People ask them through the routes of the
 * database (/orgs/:orgId/supporting-databases), agents the structure and the count through two
 * tools (ENGINE_READS). They travel on a linked engine and open the database, never the engine.
 * Not released (supporting-databases-release.ts): the hub sends none and the gateway refuses all.
 */
export const SUPPORTING_DATABASE_READS: readonly ReadEntry[] = [
  { command: 'read.database_test', tier: 0, minGatewayFeature: SUPPORTING_DATABASES_FEATURE },
  { command: 'read.database_structure', tier: 0, minGatewayFeature: SUPPORTING_DATABASES_FEATURE },
  { command: 'read.database_screen', tier: 2, minGatewayFeature: SUPPORTING_DATABASES_FEATURE },
  { command: 'read.database_count', tier: 0, minGatewayFeature: SUPPORTING_DATABASES_FEATURE },
];

export const READ_COMMANDS = [
  ...new Set(
    [...ENGINE_READS, ...PERSON_ONLY_READS, ...PLUGIN_READS, ...SUPPORTING_DATABASE_READS].map(
      (entry) => entry.command,
    ),
  ),
];
export const isReadCommand = (tool: string): tool is ReadCommand =>
  Object.prototype.hasOwnProperty.call(readArgsSchemas, tool);
export const readEntry = (command: ReadCommand): ReadEntry =>
  (ENGINE_READS.find((entry) => entry.command === command) ??
    PERSON_ONLY_READS.find((entry) => entry.command === command) ??
    PLUGIN_READS.find((entry) => entry.command === command) ??
    SUPPORTING_DATABASE_READS.find((entry) => entry.command === command)) as ReadEntry;

/** True when `args` of `read.message_list` carry a content search field (M20 U7a). */
export function hasContentSearch(args: Record<string, unknown>): boolean {
  return MESSAGE_LIST_CONTENT_SEARCH_FIELDS.some((field) => args[field] !== undefined);
}

/**
 * The gateway feature a read needs with these arguments: the read's own, or for a list with
 * a content search field, `message_content` (M20 U7a), and for the recipe `disk` of the engine's
 * database, `engine_database_disk`, and for `older_than` `pruning_limit` (M40). Undefined for reads of M10.
 */
export function readArgsGatewayFeature(
  command: ReadCommand,
  args: Record<string, unknown> = {},
): GatewayFeature | undefined {
  if (command === 'read.message_list' && hasContentSearch(args)) return 'message_content';
  if (command === 'read.engine_database' && args.recipe === 'disk') return 'engine_database_disk';
  if (command === 'read.engine_database' && args.recipe === 'older_than') return 'pruning_limit';
  return readEntry(command)?.minGatewayFeature;
}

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
  filter: list(step, READ_LIMITS.maxSteps),
  transformer: list(step, READ_LIMITS.maxSteps),
  response_transformer: list(step, READ_LIMITS.maxSteps),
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

/** From the engine's error code only: `processing`, `postprocessor`, `response`. */
const errorClasses = list(z.enum(['processing', 'postprocessor', 'response']), 3);

const errorMessages = z.strictObject({
  channel_id: channelId,
  messages: list(
    z.strictObject({
      message_id: count,
      received_at: time,
      meta_data_id: count,
      connector: name.nullable(),
      status: word,
      error_classes: errorClasses,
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

/**
 * M20 U7a: content strings are bounded by the reply's size (CONTENT_LIMITS), not one by one:
 * the gateway sends the whole message or `content_too_large`, never a cut part.
 */
const content = z.string().max(CONTENT_LIMITS.maxResultBytes);
const mapEntry = z.strictObject({ key: text(1024), value: content });

/**
 * M20 U7a: one message as a named content viewer sees it in OIE's message browser. Relayed to
 * that person's browser only: never stored, never logged, never cached (D-170). Every stage
 * the engine stored is there with its data type; a stage the engine did not store is absent.
 * Attachments are listed without their bytes (`read.message_attachment` reads one); Mirth's
 * list does not give a size, so `size_bytes` is null there.
 */
const messageContent = z.strictObject({
  channel_id: channelId,
  message_id: count,
  server_id: word.nullable(),
  received_at: time,
  processed: z.boolean().nullable(),
  original_id: count.nullable(),
  import_id: count.nullable(),
  connectors: list(
    z.strictObject({
      meta_data_id: count,
      connector: name.nullable(),
      status: z.enum(MESSAGE_STATUSES).nullable(),
      received_at: time,
      sent_at: time,
      response_at: time,
      send_attempts: count.nullable(),
      error_code: z.number().int().nullable(),
      stages: list(
        z.strictObject({
          stage: z.enum(MESSAGE_CONTENT_STAGES),
          data_type: word.nullable(),
          content,
          encrypted: z.boolean(),
        }),
        MESSAGE_CONTENT_STAGES.length,
      ),
      maps: z.strictObject(
        Object.fromEntries(MESSAGE_CONTENT_MAPS.map((map) => [map, list(mapEntry)])) as Record<
          (typeof MESSAGE_CONTENT_MAPS)[number],
          z.ZodArray<typeof mapEntry>
        >,
      ),
      errors: z.strictObject(
        Object.fromEntries(
          MESSAGE_CONTENT_ERRORS.map((kind) => [kind, content.nullable()]),
        ) as Record<(typeof MESSAGE_CONTENT_ERRORS)[number], z.ZodNullable<typeof content>>,
      ),
    }),
    200,
  ),
  attachments: list(
    z.strictObject({
      id: text(64),
      type: text(255).nullable(),
      size_bytes: count.nullable(),
    }),
    500,
  ),
});

/**
 * M30 L4a: the Safe view of one message, per connector message. Strict down to each value:
 * `StagesViewSchema` checks a value that is shown as it is by the test the view itself uses.
 */
const messageView = z.strictObject({
  channel_id: channelId,
  message_id: count,
  connectors: list(
    z.strictObject({ meta_data_id: count, view: StagesViewSchema }),
    MESSAGE_VIEW_LIMITS.maxConnectors,
  ),
  more_connectors: z.boolean(),
});

/** M30 L4a: message ids only. Unknown stand-in and no hit are the same answer. */
const messageTrace = z.strictObject({
  channel_id: channelId,
  message_ids: list(count, MESSAGE_TRACE_LIMITS.maxHits),
  more: z.boolean(),
});

/** M20 U7a: one attachment's bytes, base64, for a named content viewer's screen only. */
const messageAttachment = z.strictObject({
  channel_id: channelId,
  message_id: count,
  attachment_id: text(64),
  type: text(255).nullable(),
  size_bytes: count,
  content_base64: z
    .string()
    .max(CONTENT_LIMITS.maxResultBytes)
    .regex(/^[A-Za-z0-9+/]*={0,2}$/),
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
  if (command === 'read.channel_definition') return DEFINITION_READ_LIMITS.maxResultBytes;
  if ((CONTENT_READS as readonly string[]).includes(command)) return CONTENT_LIMITS.maxResultBytes;
  return READ_LIMITS.maxResultBytes;
}

/**
 * M20 U6: the fields kept of one message, and of each of its connectors. System fields only:
 * never content, never the map or error content, never an error text (the flag and the
 * kind from the error code's bits only), never
 * a custom metadata column value (those come only with the content rules of D-155).
 */
export const MESSAGE_LIST_FIELDS = {
  message: ['message_id', 'server_id', 'received_at', 'processed', 'connectors'],
  connector: [
    'meta_data_id',
    'connector',
    'status',
    'error',
    'error_classes',
    'send_attempts',
    'received_at',
    'sent_at',
  ],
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
          /**
           * The kind of the error, as `read.error_messages` gives it. Optional: a gateway from
           * before this field does not send it, and its answer still passes.
           */
          error_classes: errorClasses.optional(),
          send_attempts: count.nullable(),
          /**
           * M20 U8c: the connector's own received date. Optional: a gateway from before this
           * field does not send it, and its answer still passes.
           */
          received_at: time.optional(),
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

// ---------------------------------------------------------------------------------------
// M38 C0b: the settings of one connector, and the template of a Document Writer
// ---------------------------------------------------------------------------------------

/** Why a property is given by its name only. */
export const NOT_SHOWN_REASONS = ['secret', 'unknown_property', 'code', 'content'] as const;
const settingLimit = 1_000;
/**
 * One property and its value. The value stands in the field of its kind, so that the agent
 * data filter treats it by that kind (safe-view-inventory.ts): `setting` a value the engine
 * lets a person choose from, `label` a short text, `folder` a folder or a file name pattern,
 * `template` a message template. `empty`: there is no value. A property with a list has one
 * entry per item; a map one per value, with the entry's name in `key`.
 */
const settingEntry = z.strictObject({
  property: name,
  key: text().optional(),
  empty: z.literal(true).optional(),
  flag: z.boolean().optional(),
  number: z.number().optional(),
  setting: text().optional(),
  label: text().optional(),
  text: text().optional(),
  host: text().optional(),
  folder: text().optional(),
  sql: text(READ_LIMITS.maxCodeChars).optional(),
  code: text(READ_LIMITS.maxCodeChars).optional(),
  template: text(READ_LIMITS.maxCodeChars).optional(),
});
const settingsPart = {
  settings: list(settingEntry, settingLimit),
  not_shown: list(
    z.strictObject({
      property: name,
      reason: z.enum(NOT_SHOWN_REASONS),
      /** The read that returns it, for `code`. */
      read_with: z.enum(['fivo_get_channel_code', 'fivo_get_document_template']).nullable(),
    }),
    settingLimit,
  ),
};
const connectorSettings = z.strictObject({
  channel_id: channelId,
  meta_data_id: count,
  name,
  type: word,
  /** The class of the connector's properties, as a word; `known`: Fivo has a list for it. */
  class: word,
  known: z.boolean(),
  /** Never the user name or the password. Null: this type has no login of its own. */
  login: z.enum(['set', 'not_set', 'default']).nullable(),
  ...settingsPart,
  plugins: list(z.strictObject({ type: word, known: z.boolean(), ...settingsPart }), 50),
  data_types: list(
    z.strictObject({
      place: z.enum(['inbound', 'outbound', 'response_inbound', 'response_outbound']),
      type: word,
      ...settingsPart,
    }),
    4,
  ),
  masked: count,
  /** How many hidden-text markers the answer holds. */
  hidden_markers: count,
  truncated: z.boolean(),
  digest: viewDigest,
});
const documentTemplate = z.strictObject({
  channel_id: channelId,
  meta_data_id: count,
  name,
  document_type: word,
  template: text(READ_LIMITS.maxCodeChars),
  masked: count,
  hidden_markers: count,
  truncated: z.boolean(),
  digest: viewDigest,
});

export const readResultSchemas = {
  'read.server_details': serverDetails,
  'read.engine_inventory': inventory,
  'read.channel_details': channelDetails,
  'read.channel_code': channelCode,
  'read.connector_settings': connectorSettings,
  'read.document_template': documentTemplate,
  'read.code_templates': codeTemplates,
  'read.code_template': codeTemplate,
  'read.global_scripts': globalScripts,
  'read.configuration_map': configurationMap,
  'read.server_settings': serverSettingsReadSchema,
  'read.engine_alert': engineAlertReadSchema,
  'read.engine_events': engineEvents,
  'read.connection_logs': connectionLogs,
  'read.server_log': serverLog,
  'read.engine_alerts': engineAlerts,
  'read.extensions': extensions,
  'read.pruner_status': prunerStatus,
  'read.engine_database': engineDatabaseReadResultSchema,
  'read.database_test': databaseTestResultSchema,
  'read.database_structure': databaseStructureResultSchema,
  'read.database_screen': databaseScreenResultSchema,
  'read.database_count': databaseCountResultSchema,
  'read.certificates': certificates,
  'read.message_counts': messageCounts,
  'read.error_messages': errorMessages,
  'read.global_map': mapKeys,
  'read.channel_map': mapKeys,
  'read.analyze_channel': analysis,
  'read.message_content': messageContent,
  'read.message_attachment': messageAttachment,
  'read.channel_definition': channelDefinition,
  'read.message_list': messageList,
  'read.message_lineage': messageLineageResultSchema,
  'read.message_view': messageView,
  'read.message_trace': messageTrace,
} as const satisfies Record<ReadCommand, z.ZodType>;

export type ReadResult<T extends ReadCommand> = z.infer<(typeof readResultSchemas)[T]>;
export type ChannelDetails = ReadResult<'read.channel_details'>;
export type ChannelConnector = ChannelDetails['source'];
export const ANALYSIS_FINDINGS = FINDINGS;
