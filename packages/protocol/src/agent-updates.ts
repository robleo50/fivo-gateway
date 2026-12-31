/**
 * M10 slice AC6b2a: an agent's targeted code edits (docs/design/m10-agent-control.md, "Tool
 * catalogue" action tools, "Safety model"; D-81, D-86). Agents only, tier 3, hard-confirmed,
 * backup first.
 *
 *   channel.update        1 to 10 edits of one channel's code, each addressed exactly as
 *                         `read.channel_code` addresses it (script, metaDataId, step)
 *   code_template.update  the new code of one code template
 *
 * An agent never sends, and never sees, a whole definition. The command row holds
 * `{ backupId, edits }` where `edits` is sealed with BACKUP_SECRETS_KEY: no plain code at
 * rest. At dispatch the hub opens the pre-change backup and the edits, writes each edit into
 * the backup's definition at its address, and builds the frame below: the frame of a
 * rollback, with `expected_revision` the backup's revision. The definition rides only inside
 * the signed frame, hub -> gateway; the engine-side path is the rollback's (read the
 * revision, compare, PUT once with no query, never `override`).
 */
import { z } from 'zod';
import { tlsPayloadSchema } from './certificate-assignment';
import {
  BACKUP_LIMITS,
  CHANGE_TIME_AHEAD,
  CHANGE_TIME_MISSING,
  ROLLBACK_CONFLICT,
  rollbackArgsSchema,
} from './engine-backups';
import { CHANNEL_SCRIPTS } from './engine-reads';

export const UPDATE_TOOLS = [
  'channel.update',
  'code_template.update',
  // M20 U8a: an engine's four global scripts, or its whole configuration map.
  'global_scripts.update',
  'configuration_map.update',
] as const;
export type UpdateTool = (typeof UPDATE_TOOLS)[number];

export const isUpdateTool = (tool: string): tool is UpdateTool =>
  (UPDATE_TOOLS as readonly string[]).includes(tool);

export const UPDATE_LIMITS = {
  /** Edits in one `channel.update`. */
  maxEdits: 10,
  /** One edit's code, in UTF-8 bytes. */
  maxCodeBytes: 64 * 1024,
  /** All the code of one call, in UTF-8 bytes. */
  maxTotalBytes: 256 * 1024,
  /** M20 U8a: entries of one configuration map. */
  maxMapEntries: 2000,
  /** M20 U8a: one configuration key, in characters. */
  maxMapKeyChars: 255,
  /** M20 U8a: one configuration comment, in characters. */
  maxMapCommentChars: 1024,
} as const;

/** One edit: where (as `read.channel_code` addresses code) and the script's whole new code. */
export const channelEditSchema = z.strictObject({
  script: z.enum(CHANNEL_SCRIPTS),
  /** 0 is the source; required for filter, transformer and connector scripts. */
  metaDataId: z.number().int().min(0).max(2_147_483_647).optional(),
  /** The rule's or step's position, from 0, as the channel's details list them. */
  step: z.number().int().min(0).max(999).optional(),
  code: z.string().min(1),
});
export type ChannelEdit = z.infer<typeof channelEditSchema>;

const CHANNEL_LEVEL: readonly string[] = ['deploy', 'undeploy', 'preprocessor', 'postprocessor'];
const STEPPED: readonly string[] = ['filter_rule', 'transformer_step', 'response_transformer_step'];

/** Why a list of edits is refused before anything is asked of a person or an engine. */
export const EDITS_REFUSALS = {
  edit_address:
    'An edit is not addressed as fivo_get_channel_code addresses code: channel scripts take no ' +
    'metaDataId or step, a connector script takes metaDataId only, a rule or step takes both.',
  edit_duplicate: 'Two edits address the same place.',
  edit_too_large: 'The code of one edit is larger than 64 KiB.',
  edits_too_large: 'The code of the edits together is larger than 256 KiB.',
  // M20 U8a.
  map_duplicate_key: 'Two configuration entries have the same key.',
  map_too_large:
    'The configuration map is larger than 256 KiB, or one value is larger than 64 KiB.',
} as const;
export type EditsRefusal = keyof typeof EDITS_REFUSALS;

/** The one address of an edit. Two edits with the same address change the same code. */
export const editAddress = (edit: Pick<ChannelEdit, 'script' | 'metaDataId' | 'step'>): string =>
  `${edit.script}:${edit.metaDataId ?? ''}:${edit.step ?? ''}`;

const bytes = (text: string): number => new TextEncoder().encode(text).length;

/** The size limits of code, for one text or several. */
export function checkCodeSizes(codes: readonly string[]): EditsRefusal | undefined {
  let total = 0;
  for (const code of codes) {
    const size = bytes(code);
    if (size > UPDATE_LIMITS.maxCodeBytes) return 'edit_too_large';
    total += size;
  }
  return total > UPDATE_LIMITS.maxTotalBytes ? 'edits_too_large' : undefined;
}

/** Addresses, duplicates and sizes of a parsed list of edits. No engine call. */
export function checkChannelEdits(edits: readonly ChannelEdit[]): EditsRefusal | undefined {
  const seen = new Set<string>();
  for (const edit of edits) {
    const channelLevel = CHANNEL_LEVEL.includes(edit.script);
    const stepped = STEPPED.includes(edit.script);
    if (channelLevel ? edit.metaDataId !== undefined : edit.metaDataId === undefined) {
      return 'edit_address';
    }
    if (stepped ? edit.step === undefined : edit.step !== undefined) return 'edit_address';
    const address = editAddress(edit);
    if (seen.has(address)) return 'edit_duplicate';
    seen.add(address);
  }
  return checkCodeSizes(edits.map((edit) => edit.code));
}

// ---------------------------------------------------------------------------------------
// M20 U8a: an engine's global scripts and configuration map (docs: openspec change
// m20-script-and-map-writes). Agents only, tier 3, hard-confirmed, backup first, exactly as
// `channel.update`. The agent sends the whole new set, with `expectedDigest`: the `digest`
// of the read it worked from (fivo_get_global_scripts, fivo_get_configuration_map), a
// SHA-256 over what that read shows (masked), never over a secret. The sealed payload is
// opened by the hub at dispatch; the gateway reads the engine again, refuses with
// UPDATE_CONFLICT when either digest differs (the read's, or the full digest of the backup
// made just before), restores every placeholder from the engine's current set, writes once
// and reads again.
//
// The placeholder is the read's mask word, `***masked***`. A configuration value is never
// read out (the read gives only `value_set`), so every value is a secret on this path: an
// unchanged value is sent as the placeholder, and a placeholder is refused on a key the
// engine does not have (`placeholder_unknown`). Masked code or a masked comment is kept
// only when it is exactly what the read showed.
// ---------------------------------------------------------------------------------------

/** The read's mask word, which the write takes as "keep what the engine has". */
export const SETTINGS_PLACEHOLDER = '***masked***';

export const GLOBAL_SCRIPT_NAMES = ['deploy', 'undeploy', 'preprocessor', 'postprocessor'] as const;
export type GlobalScriptName = (typeof GLOBAL_SCRIPT_NAMES)[number];

const sha256Hex = z.string().regex(/^[0-9a-f]{64}$/);

/** The four scripts, each whole (an empty script is allowed: Mirth keeps one). */
export const globalScriptsSchema = z.strictObject({
  deploy: z.string(),
  undeploy: z.string(),
  preprocessor: z.string(),
  postprocessor: z.string(),
});
export type GlobalScriptsSet = z.infer<typeof globalScriptsSchema>;

/** One configuration entry. The value may be the placeholder: keep the engine's value. */
export const configurationEntrySchema = z.strictObject({
  key: z
    .string()
    .min(1)
    .max(UPDATE_LIMITS.maxMapKeyChars)
    // eslint-disable-next-line no-control-regex
    .regex(/^[^\u0000-\u001f\u007f]+$/),
  value: z.string(),
  comment: z.string().max(UPDATE_LIMITS.maxMapCommentChars),
});
export type ConfigurationEntry = z.infer<typeof configurationEntrySchema>;

export const globalScriptsPayloadSchema = z.strictObject({
  expectedDigest: sha256Hex,
  scripts: globalScriptsSchema,
});
export const configurationMapPayloadSchema = z.strictObject({
  expectedDigest: sha256Hex,
  entries: z.array(configurationEntrySchema).max(UPDATE_LIMITS.maxMapEntries),
});

/** Sizes of the four scripts: each at most 64 KiB, together at most 256 KiB. */
export const checkGlobalScripts = (scripts: GlobalScriptsSet): EditsRefusal | undefined =>
  checkCodeSizes(GLOBAL_SCRIPT_NAMES.map((name) => scripts[name]));

/** Keys once each; each value at most 64 KiB; keys, values and comments together 256 KiB. */
export function checkConfigurationMap(
  entries: readonly ConfigurationEntry[],
): EditsRefusal | undefined {
  const seen = new Set<string>();
  let total = 0;
  for (const entry of entries) {
    if (seen.has(entry.key)) return 'map_duplicate_key';
    seen.add(entry.key);
    const value = bytes(entry.value);
    if (value > UPDATE_LIMITS.maxCodeBytes) return 'map_too_large';
    total += value + bytes(entry.key) + bytes(entry.comment);
  }
  return total > UPDATE_LIMITS.maxTotalBytes ? 'map_too_large' : undefined;
}

/** The canonical text of a global scripts update: fixed key order. */
export const canonicalGlobalScripts = (expectedDigest: string, scripts: GlobalScriptsSet): string =>
  JSON.stringify({
    expectedDigest,
    scripts: Object.fromEntries(GLOBAL_SCRIPT_NAMES.map((name) => [name, scripts[name]])),
  });

/**
 * The canonical text of a configuration map update: entries sorted by key, fixed key order.
 * The engine keeps no order of its own that Fivo promises to keep.
 */
export function canonicalConfigurationMap(
  expectedDigest: string,
  entries: readonly ConfigurationEntry[],
): string {
  const sorted = [...entries].sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  return JSON.stringify({
    expectedDigest,
    entries: sorted.map((entry) => ({
      key: entry.key,
      value: entry.value,
      comment: entry.comment,
    })),
  });
}

/** The first form of a channel update's sealed payload: targeted code edits. */
export const channelEditsPayloadSchema = z.strictObject({
  edits: z.array(channelEditSchema).min(1).max(UPDATE_LIMITS.maxEdits),
});

/**
 * What is sealed into `commands.arguments.edits` for each tool, and digested for approval.
 * A channel's update is one of two strict forms, never both (M16): `{ edits }`, the code
 * edits of fivo_update_channel, or `{ tls }`, one connector's TLS settings
 * (certificate-assignment.ts). A payload sealed before M16 is the first form, unchanged.
 */
export const updatePayloadSchemas = {
  'channel.update': z.union([channelEditsPayloadSchema, tlsPayloadSchema]),
  'code_template.update': z.strictObject({ code: z.string().min(1) }),
  'global_scripts.update': globalScriptsPayloadSchema,
  'configuration_map.update': configurationMapPayloadSchema,
} as const;

/**
 * The canonical text of a channel's edits: sorted by address, fixed key order. The same edits
 * in another order give the same text, so the same digest.
 */
export function canonicalChannelEdits(edits: readonly ChannelEdit[]): string {
  const sorted = [...edits].sort((a, b) => {
    const left = editAddress(a);
    const right = editAddress(b);
    return left < right ? -1 : left > right ? 1 : 0;
  });
  return JSON.stringify({
    edits: sorted.map((edit) => ({
      script: edit.script,
      ...(edit.metaDataId === undefined ? {} : { metaDataId: edit.metaDataId }),
      ...(edit.step === undefined ? {} : { step: edit.step }),
      code: edit.code,
    })),
  });
}

/** The canonical text of a code template's new code. */
export const canonicalTemplateEdit = (code: string): string => JSON.stringify({ code });

const uuid = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i)
  .transform((value) => value.toLowerCase());

/**
 * M30 L1: set by the hub exactly when the agent's text holds a hidden-text marker. A gateway
 * from before the agent data filter does not know the field, so its strict schema refuses
 * the frame (`bad_args`) and nothing is written; it could not have put the text back.
 */
const restoreHidden = z.literal(true).optional();

/** The arguments of each signed update frame. Strict: anything else is `bad_args`. */
export const updateArgsSchemas = {
  /** Exactly a rollback's frame: the edited definition and the backup's revision. */
  'channel.update': rollbackArgsSchema,
  'code_template.update': z.strictObject({
    code_template_id: uuid,
    definition: z.string().min(2).max(BACKUP_LIMITS.maxDefinitionBytes),
    expected_revision: z.number().int().min(0),
  }),
  /**
   * M20 U8a. The agent's new set as it sent it (placeholders included: the gateway restores
   * them from the engine), the read's digest it worked from, and the full digest of the
   * backup made just before. Never a value the engine holds.
   */
  'global_scripts.update': z.strictObject({
    scripts: globalScriptsSchema,
    expected_view_sha256: sha256Hex,
    expected_sha256: sha256Hex,
    restore_hidden: restoreHidden,
  }),
  'configuration_map.update': z.strictObject({
    entries: z.array(configurationEntrySchema).max(UPDATE_LIMITS.maxMapEntries),
    expected_view_sha256: sha256Hex,
    expected_sha256: sha256Hex,
    restore_hidden: restoreHidden,
  }),
} as const;

/** M20 U8a: the two update tools whose target is the engine itself (no row, no template). */
export const ENGINE_UPDATE_TOOLS = ['global_scripts.update', 'configuration_map.update'] as const;
export type EngineUpdateTool = (typeof ENGINE_UPDATE_TOOLS)[number];
export const isEngineUpdateTool = (tool: string): tool is EngineUpdateTool =>
  (ENGINE_UPDATE_TOOLS as readonly string[]).includes(tool);
export const engineUpdateKindOf = (
  tool: EngineUpdateTool,
): 'global_scripts' | 'configuration_map' =>
  tool === 'global_scripts.update' ? 'global_scripts' : 'configuration_map';

/** M20 U8a: a placeholder the engine has nothing for (a new or renamed key). */
export const PLACEHOLDER_UNKNOWN = 'placeholder_unknown';

/** The hub could not build the frame: nothing was sent. */
export const UPDATE_NOT_SENT = 'update_not_sent';
/** The definition is no longer at the backup's revision, or the engine did not take it. */
export const UPDATE_CONFLICT = ROLLBACK_CONFLICT;
export const UPDATE_CONFLICT_SENTENCE =
  'the definition changed after its backup; nothing was overwritten';

/** Why an update failed after it was issued. Fixed codes, never engine text, never code. */
export const UPDATE_FAILURE_CODES = [
  UPDATE_NOT_SENT,
  'edit_target_missing',
  'edit_target_not_code',
  // M16: the `{ tls }` form could not be written into the backup's definition.
  'connector_not_found',
  'connector_not_supported',
  'wrong_side',
  'tls_settings_unknown',
  'definition_too_large',
  'backup_key_missing',
  'backup_unreadable',
  'edits_unreadable',
  'engine_not_ready',
  'engine_error',
  'not_found',
  'bad_answer',
  'answer_too_large',
  'bad_definition',
  // M20 U8a.
  'placeholder_unknown',
  // M30 L1 (safe-view.ts HIDDEN_TEXT_CHANGED).
  'hidden_text_changed',
  // M38 C1b (code-view.ts CODE_VIEW_CHANGED).
  'code_view_changed',
  // M38 C0a: a line with a masked secret is not as the read showed it.
  'masked_code',
  // M30 L2 (change-check.ts CHANGE_CHECK_DIFFERS).
  'change_check_differs',
  CHANGE_TIME_MISSING,
  CHANGE_TIME_AHEAD,
  UPDATE_CONFLICT,
] as const;
