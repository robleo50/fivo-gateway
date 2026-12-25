/**
 * M32 R1 (openspec change engine-plugin-watch, design.md "The contract"): the Fivo plugin
 * inside an engine, as the gateway and the hub see it.
 *
 *   - What the plugin answers (`status`, `records`, `rules`, `lineage`), as the gateway reads
 *     it: named fields only, a field the contract does not name is dropped.
 *   - The record chain. `line` is the exact text the plugin wrote; the gateway and the hub
 *     hash that text as it is (`pluginRecordHash`) and never write it again. A line is read
 *     strictly by kind (`parsePluginRecordLine`): a kind or a field the contract does not
 *     name makes the record an "unknown" one, which travels as its number and hash only,
 *     never as its text.
 *   - `checkPluginRecords` (engine-plugin-chain.ts, with node:crypto, under
 *     `@fivo/protocol/signing`; this file stays usable in a browser): the chain check, the same code on the gateway and on the hub. A
 *     fault is a fixed code with numbers only, and the check always says where it goes on.
 *   - The frames: `plugin` (gateway to hub: state, records, a chain fault, a rules answer)
 *     and `plugin_rules` (hub to gateway: one signed rule set for one engine, which the
 *     gateway passes on unread).
 *
 * Watch only (R1): `mode` is `watch` in every schema here and nothing else. No name of a
 * channel, a user, a connector or a host is in any of this: ids, codes, numbers and times.
 */
import { z } from 'zod';

/** The plugin's folder under the engine's extensions, and its name in the plugin list. */
export const PLUGIN_EXTENSION_PATH = 'fivo';
export const PLUGIN_NAME = 'Fivo';

/** The config switch and the gateway feature of the plugin pass. */
export const ENGINE_PLUGIN_FEATURE = 'engine_plugin';

export const PLUGIN_LIMITS = {
  /** A collection turn per engine with the plugin. */
  intervalMs: 10_000,
  /** The engine's plugin list is read again this often, and when the engine came back. */
  detectIntervalMs: 60 * 60_000,
  /** After errors the turns thin out, up to this. */
  maxBackoffMs: 5 * 60_000,
  /** Records in one `records` call. */
  page: 500,
  /** `records` calls in one turn: a long backlog is caught up over several turns. */
  maxCallsPerTurn: 4,
  /** Records in one `plugin` frame, and the bytes of their lines. */
  frameRecords: 500,
  frameLineBytes: 256 * 1024,
  /** A line longer than this travels as an unknown record. */
  maxLineChars: 8192,
  /** A turn that was sent and not acknowledged is read and sent again after this. */
  ackWaitMs: 60_000,
  /** A rule set's exact text, in UTF-8 bytes. */
  maxRulesBytes: 2 * 1024 * 1024,
  /** Hops in one lineage answer. */
  maxHops: 200,
  defaultHops: 50,
} as const;

// ---- shapes -----------------------------------------------------------------------------

const id = z.string().regex(/^[A-Za-z0-9._:-]{1,128}$/);
const time = z.number().int().nonnegative();
const seq = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER);
const uuid = z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);
/** design.md: a chain id is 1 to 64 letters, digits, `-` or `_`. */
export const pluginChainIdSchema = z.string().regex(/^[A-Za-z0-9_-]{1,64}$/);
/** SHA-256, lower-case hex. */
export const pluginHashSchema = z.string().regex(/^[0-9a-f]{64}$/);
const versionText = z.string().regex(/^[0-9A-Za-z.+_-]{1,64}$/);

export const PLUGIN_GUARD_STATES = ['watch', 'taken', 'off'] as const;
export const PLUGIN_LINEAGE_STATES = ['on', 'taken', 'off'] as const;
/** R1 knows one mode. */
export const PLUGIN_MODES = ['watch'] as const;

/** `GET /status`. A field the contract does not name is dropped here. */
export const pluginStatusSchema = z.object({
  format: z.literal(1),
  plugin_version: versionText,
  engine_version: versionText,
  server_id: uuid,
  guard: z.enum(PLUGIN_GUARD_STATES),
  lineage: z.enum(PLUGIN_LINEAGE_STATES),
  /**
   * Handoffs the plugin could not write since the engine started (R1d). A plugin built before
   * the field says nothing, so a status without it is read as well.
   */
  lineage_lost: seq.optional(),
  rules: z.object({ version: seq, received_at: time }).nullable(),
  record: z.object({
    chain_id: pluginChainIdSchema,
    first: seq,
    last: seq,
    last_hash: pluginHashSchema,
    lost: seq,
  }),
  started_at: time,
});
export type PluginStatus = z.infer<typeof pluginStatusSchema>;

/** `GET /records`. The lines are not bounded here: a long one becomes an unknown record. */
export const pluginRecordsAnswerSchema = z.object({
  chain_id: pluginChainIdSchema,
  records: z.array(z.object({ line: z.string(), hash: pluginHashSchema })).max(PLUGIN_LIMITS.page),
  last: seq,
  last_hash: pluginHashSchema,
});
export type PluginRecordsAnswer = z.infer<typeof pluginRecordsAnswerSchema>;

/** Why the plugin refused a rule set. A reason outside this list is reported as `other`. */
export const PLUGIN_RULES_REASONS = [
  'bad_signature',
  'wrong_server',
  'old_version',
  'bad_format',
  'bad_mode',
  'too_large',
  'no_key',
  'bad_request',
  'other',
] as const;
export type PluginRulesReason = (typeof PLUGIN_RULES_REASONS)[number];
export const pluginRulesReasonOf = (value: unknown): PluginRulesReason =>
  (PLUGIN_RULES_REASONS as readonly unknown[]).includes(value)
    ? (value as PluginRulesReason)
    : 'other';

/** `POST /rules`: 200 `{accepted: true, version}` or 400 `{accepted: false, reason}`. */
export const pluginRulesAnswerSchema = z.union([
  z.object({ accepted: z.literal(true), version: seq }),
  z.object({ accepted: z.literal(false), reason: z.unknown() }),
]);

export const PLUGIN_HOP_KINDS = ['writer', 'script', 'other'] as const;
/** One handoff between channels: ids and numbers only. A source may be null. */
export const pluginHopSchema = z.strictObject({
  source_channel_id: uuid.nullable(),
  source_message_id: seq.nullable(),
  target_channel_id: uuid,
  target_message_id: seq,
  at: time,
  kind: z.enum(PLUGIN_HOP_KINDS),
});
export type PluginHop = z.infer<typeof pluginHopSchema>;

// ---- the record line ----------------------------------------------------------------------

export const PLUGIN_RULE_CODES = [
  'outside_no_tls',
  'new_outside_address',
  'tls_checks_off',
  'retention_short',
  'broken_route',
  'address_at_run_time',
] as const;
export type PluginRuleCode = (typeof PLUGIN_RULE_CODES)[number];

/**
 * Why the plugin deleted whole days of its record: older than the days kept, or the files
 * passed the size cap (the oldest day goes first).
 */
export const PLUGIN_PRUNE_REASONS = ['days', 'cap'] as const;
export type PluginPruneReason = (typeof PLUGIN_PRUNE_REASONS)[number];

const head = { n: seq.min(1), t: time };
const user = z.number().int().nonnegative().nullable();
const code = z.string().regex(/^[a-z0-9_.]{1,64}$/);
const className = z.string().regex(/^[A-Za-z0-9_.$]{1,128}$/);

/** A record line by kind, strict: exactly the fields of design.md's table. */
export const pluginRecordSchema = z.discriminatedUnion('k', [
  z.strictObject({
    ...head,
    k: z.literal('start'),
    plugin: versionText,
    engine: versionText,
    guard: z.enum(PLUGIN_GUARD_STATES),
    lineage: z.enum(PLUGIN_LINEAGE_STATES),
  }),
  z.strictObject({
    ...head,
    k: z.literal('save'),
    user,
    system: z.boolean(),
    channel: uuid,
    revision: seq,
    new: z.boolean(),
    hits: z
      .array(
        z.strictObject({
          code: z.enum(PLUGIN_RULE_CODES),
          /** The connector's metaDataId; null for a rule about the whole channel. */
          connector: seq.max(2_147_483_647).nullable(),
        }),
      )
      .max(1000),
  }),
  z.strictObject({ ...head, k: z.literal('deploy'), user, system: z.boolean(), channel: uuid }),
  z.strictObject({
    ...head,
    k: z.literal('event'),
    user,
    action: code,
    ok: z.boolean(),
    channel: uuid.nullable(),
  }),
  z.strictObject({
    ...head,
    k: z.literal('rules'),
    /** Null when the plugin could not read a version out of what it was sent. */
    version: seq.nullable(),
    accepted: z.boolean(),
    /** A fixed code of the plugin's (also `stored_bad_signature` at start); null when accepted. */
    reason: code.nullable(),
  }),
  z.strictObject({ ...head, k: z.literal('guard_error'), hook: code, error: className }),
  z.strictObject({ ...head, k: z.literal('lost'), count: seq }),
  z.strictObject({ ...head, k: z.literal('switch'), on: z.boolean() }),
  /**
   * The plugin deleted its oldest days (R1d): `last` is the last number that went and `hash`
   * that record's hash, so the record after it can be checked against it. Written after the
   * deletion, so it stands above everything that went and travels in the chain like any line.
   */
  z.strictObject({
    ...head,
    k: z.literal('pruned'),
    last: seq.min(1),
    hash: pluginHashSchema,
    reason: z.enum(PLUGIN_PRUNE_REASONS),
  }),
]);
export type PluginRecord = z.infer<typeof pluginRecordSchema>;

/**
 * Reads one line. `record` only when the line is JSON of a known kind with exactly that
 * kind's fields and is not over the length limit; `n` whenever the line names a number.
 */
export function parsePluginRecordLine(line: string): {
  n: number | undefined;
  record: PluginRecord | undefined;
} {
  let raw: unknown;
  try {
    raw = JSON.parse(line);
  } catch {
    return { n: undefined, record: undefined };
  }
  const named = (raw as { n?: unknown } | null)?.n;
  const n =
    typeof named === 'number' && Number.isSafeInteger(named) && named >= 1 ? named : undefined;
  if (line.length > PLUGIN_LIMITS.maxLineChars) return { n, record: undefined };
  const parsed = pluginRecordSchema.safeParse(raw);
  return { n, record: parsed.success ? parsed.data : undefined };
}

// ---- the chain (the hashes and the check are in engine-plugin-chain.ts) ---------------------

/**
 * Where a collector stands: the last number it took of a chain and that record's hash.
 * `hash` is null when the record before the next one was never seen (a first collection of
 * a chain whose start was pruned, or the record after a gap): the next record is then taken
 * on its own hash, and the frame says so (`after_hash: null`).
 */
export const pluginCursorSchema = z.strictObject({
  chain_id: pluginChainIdSchema,
  n: seq,
  hash: pluginHashSchema.nullable(),
});
export type PluginCursor = z.infer<typeof pluginCursorSchema>;

/** A record as it travels to the hub: the exact line, or number and hash only. */
export const pluginRecordItemSchema = z.union([
  z.strictObject({
    n: seq.min(1),
    hash: pluginHashSchema,
    line: z.string().min(1).max(PLUGIN_LIMITS.maxLineChars),
  }),
  z.strictObject({ n: seq.min(1), hash: pluginHashSchema, unknown: z.literal(true) }),
]);
export type PluginRecordItem = z.infer<typeof pluginRecordItemSchema>;

/**
 * The chain faults. Each travels with numbers only.
 *   wrong_hash  record `n` does not hash to what the plugin says. Not taken; the check goes
 *               on after `n` from the hash the plugin states for it.
 *   gap         record `expected` was due and `n` came. The check goes on with `n`, taken on
 *               its own hash.
 *   repeat      record `n` came again, or below the last one taken. Left out; the check goes
 *               on where it was.
 *   rewritten   the plugin's last record is `n`, at or below the last one taken, with another
 *               hash than the one kept for that number (or below it). The check goes on from
 *               the plugin's own end.
 *   new_chain   the plugin answers with another chain id (`new_chain_id`). The check starts
 *               that chain at its first record.
 */
export const PLUGIN_FAULT_CODES = [
  'wrong_hash',
  'gap',
  'repeat',
  'rewritten',
  'new_chain',
] as const;
export type PluginFaultCode = (typeof PLUGIN_FAULT_CODES)[number];

export interface PluginFault {
  code: PluginFaultCode;
  /** The chain the fault was found in (the old one for `new_chain`). */
  chain_id: string;
  n: number | null;
  expected: number | null;
  new_chain_id: string | null;
  /** The stated point: the check goes on with the first record above this number. */
  resume_after: number;
}

/** What one step of the check gives, in the order it happened. */
export type PluginCheckStep =
  | { kind: 'fault'; fault: PluginFault }
  | {
      kind: 'records';
      chain_id: string;
      after: number;
      after_hash: string | null;
      records: PluginRecordItem[];
    };

// ---- the signed rule set --------------------------------------------------------------------

const rulesSig = z.string().regex(/^[A-Za-z0-9_-]{86}$/);

/**
 * The rule set as the hub builds it (R1c) and the plugin reads it. The gateway never parses
 * the text: this schema is for the hub and the tests.
 */
export const pluginRuleSetSchema = z.strictObject({
  format: z.literal(1),
  version: seq.min(1),
  server_id: uuid,
  issued_at: time,
  mode: z.enum(PLUGIN_MODES),
  rules: z.partialRecord(z.enum(PLUGIN_RULE_CODES), z.enum(['on', 'off'])),
  inside: z.array(z.string().min(1).max(255)).max(1000),
  approved: z
    .array(
      z.strictObject({
        channel_id: uuid.nullable(),
        host: z.string().min(1).max(255),
        port: z.number().int().min(1).max(65535).nullable(),
      }),
    )
    .max(20_000),
  channels: z.record(uuid, z.strictObject({ phi: z.boolean() })),
  min_prune_days: z.number().int().nonnegative().max(36_500),
});
export type PluginRuleSet = z.infer<typeof pluginRuleSetSchema>;

/**
 * Hub -> gateway: one signed rule set for one engine. `version` is the set's version, beside
 * the text so that the gateway can compare it with the plugin's without reading the text.
 */
export const pluginRulesPayloadSchema = z.strictObject({
  engine_id: id,
  version: seq.min(1),
  text: z.string().min(2).max(PLUGIN_LIMITS.maxRulesBytes),
  sig: rulesSig,
});
export type PluginRulesPayload = z.infer<typeof pluginRulesPayloadSchema>;

/** The fixed codes the gateway answers a rule set with that it does not pass on (`error`). */
export const PLUGIN_RULES_REFUSALS = [
  'rules_bad_signature',
  'rules_too_large',
  'rules_unknown_engine',
  'rules_rollback',
] as const;

// ---- the `plugin` frame ---------------------------------------------------------------------

/** Why a turn could not read the plugin. Fixed codes, never an engine's answer. */
export const PLUGIN_ERROR_CODES = ['list_failed', 'status_failed', 'records_failed'] as const;
export type PluginErrorCode = (typeof PLUGIN_ERROR_CODES)[number];

/** A turn's id: made fresh for every turn, also after a gateway restart. */
export const pluginTurnIdSchema = z.string().regex(/^[A-Za-z0-9_-]{8,64}$/);

/**
 * Every part of a turn carries the turn's id, and the last part of the turn says so
 * (`turn_end`). The hub stores the parts of a turn together and answers the whole turn
 * once with `plugin_ack`; only then does the gateway move its cursor.
 */
const part = { engine_id: id, taken_at: time, turn: pluginTurnIdSchema, turn_end: z.boolean() };

export const pluginPayloadSchema = z.discriminatedUnion('part', [
  /**
   * What the gateway knows of the plugin: `absent` (not in the engine's plugin list),
   * `present` with its status, or `unreadable` with a code. Sent when it changes, when the
   * link comes up and once an hour.
   */
  z.strictObject({
    ...part,
    part: z.literal('state'),
    plugin: z.enum(['absent', 'present', 'unreadable']),
    code: z.enum(PLUGIN_ERROR_CODES).nullable(),
    status: pluginStatusSchema.strict().nullable(),
  }),
  /**
   * Records in order of number, each checked on the gateway. `after` and `after_hash` are
   * the record before the first one (`after_hash` null: that record was never seen).
   * `last` is the plugin's newest number, so `behind` is plain. The hub stores a record once
   * by engine, chain and number: a frame can come twice after a restart.
   */
  z.strictObject({
    ...part,
    part: z.literal('records'),
    chain_id: pluginChainIdSchema,
    after: seq,
    after_hash: pluginHashSchema.nullable(),
    records: z.array(pluginRecordItemSchema).min(1).max(PLUGIN_LIMITS.frameRecords),
    last: seq,
  }),
  /** One chain fault: a fixed code and numbers (PLUGIN_FAULT_CODES). Can come twice too. */
  z.strictObject({
    ...part,
    part: z.literal('fault'),
    code: z.enum(PLUGIN_FAULT_CODES),
    chain_id: pluginChainIdSchema,
    n: seq.nullable(),
    expected: seq.nullable(),
    new_chain_id: pluginChainIdSchema.nullable(),
    resume_after: seq,
  }),
  /** What the plugin said to a rule set the gateway delivered. */
  z.strictObject({
    ...part,
    part: z.literal('rules'),
    version: seq.min(1),
    accepted: z.boolean(),
    reason: z.enum(PLUGIN_RULES_REASONS).nullable(),
  }),
]);
export type PluginPayload = z.infer<typeof pluginPayloadSchema>;

/**
 * The hub's `error` code when it did not store a turn; the error names the turn (`turn`). The
 * gateway reads that turn again. One that names no turn, or another turn, is ignored.
 */
export const PLUGIN_REJECTED = 'plugin_rejected';

/**
 * Hub -> gateway: the hub stored every part of this turn (after its commit; also for a turn
 * it already had). The gateway's cursor moves on this and on nothing else.
 */
export const pluginAckPayloadSchema = z.strictObject({ engine_id: id, turn: pluginTurnIdSchema });
export type PluginAckPayload = z.infer<typeof pluginAckPayloadSchema>;

/** Splits checked records into frames by count and by the bytes of their lines. */
export function splitPluginRecords(
  step: Extract<PluginCheckStep, { kind: 'records' }>,
): Omit<
  Extract<PluginPayload, { part: 'records' }>,
  'engine_id' | 'taken_at' | 'last' | 'part' | 'turn' | 'turn_end'
>[] {
  const frames: ReturnType<typeof splitPluginRecords> = [];
  let after = step.after;
  let afterHash = step.after_hash;
  let records: PluginRecordItem[] = [];
  let bytes = 0;
  const close = (): void => {
    const lastOne = records[records.length - 1];
    if (lastOne === undefined) return;
    frames.push({ chain_id: step.chain_id, after, after_hash: afterHash, records });
    after = lastOne.n;
    afterHash = lastOne.hash;
    records = [];
    bytes = 0;
  };
  for (const item of step.records) {
    const size = 'line' in item ? new TextEncoder().encode(item.line).length : 0;
    if (
      records.length >= PLUGIN_LIMITS.frameRecords ||
      (records.length > 0 && bytes + size > PLUGIN_LIMITS.frameLineBytes)
    ) {
      close();
    }
    records.push(item);
    bytes += size;
  }
  close();
  return frames;
}

// ---- read.message_lineage -------------------------------------------------------------------

export const LINEAGE_DIRECTIONS = ['next', 'previous'] as const;

/** Why the gateway refuses `read.message_lineage` before any call to the engine. */
export const LINEAGE_REFUSAL_REASONS = ['plugin_absent', 'lineage_off', 'lineage_taken'] as const;
export type LineageRefusalReason = (typeof LINEAGE_REFUSAL_REASONS)[number];

export const messageLineageArgsSchema = z.strictObject({
  channel_id: uuid,
  message_id: z.number().int().min(1).max(Number.MAX_SAFE_INTEGER),
  direction: z.enum(LINEAGE_DIRECTIONS),
  limit: z.number().int().min(1).max(PLUGIN_LIMITS.maxHops).default(PLUGIN_LIMITS.defaultHops),
});

/** Ids and numbers only: a hop holds no name and no text. */
export const messageLineageResultSchema = z.strictObject({
  direction: z.enum(LINEAGE_DIRECTIONS),
  hops: z.array(pluginHopSchema).max(PLUGIN_LIMITS.maxHops),
  complete: z.boolean(),
});

// ---- the per-engine switch (people's routes) --------------------------------------------------

export const PluginSwitchParamsSchema = z.object({ orgId: uuid, engineId: uuid });
/** PUT /orgs/:orgId/engines/:engineId/plugin-switch. */
export const SetPluginSwitchRequestSchema = z.strictObject({ enabled: z.boolean() });
/** GET the same: off until an admin at organization or operator level turns it on. */
export interface PluginSwitchResponse {
  engine_id: string;
  enabled: boolean;
  set_at: string | null;
  set_by_user_id: string | null;
  can_edit: boolean;
}

// ---- an admin's confirmation of what was found (people's routes; R1c part 2a) -----------------

export const PLUGIN_CONFIRMATION_KINDS = ['chain_broken', 'records_lost'] as const;
/** POST /orgs/:orgId/engines/:engineId/plugin-confirmations: 204, or 409 with nothing to confirm. */
export const PluginConfirmationRequestSchema = z.strictObject({
  kind: z.enum(PLUGIN_CONFIRMATION_KINDS),
});
/** GET the same address: newest first. `covers` is the number of faults or lost entries. */
export interface PluginConfirmationsResponse {
  confirmations: {
    kind: (typeof PLUGIN_CONFIRMATION_KINDS)[number];
    at: string;
    by: { id: string; name: string | null };
    covers: number;
  }[];
}
