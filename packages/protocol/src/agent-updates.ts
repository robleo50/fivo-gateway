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
import { BACKUP_LIMITS, ROLLBACK_CONFLICT, rollbackArgsSchema } from './engine-backups';
import { CHANNEL_SCRIPTS } from './engine-reads';

export const UPDATE_TOOLS = ['channel.update', 'code_template.update'] as const;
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

/** The arguments of each signed update frame. Strict: anything else is `bad_args`. */
export const updateArgsSchemas = {
  /** Exactly a rollback's frame: the edited definition and the backup's revision. */
  'channel.update': rollbackArgsSchema,
  'code_template.update': z.strictObject({
    code_template_id: uuid,
    definition: z.string().min(2).max(BACKUP_LIMITS.maxDefinitionBytes),
    expected_revision: z.number().int().min(0),
  }),
} as const;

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
  UPDATE_CONFLICT,
] as const;
