/**
 * M20 U5a: a person's save of one channel from the editor (docs/design/
 * m20-engine-administrator.md, U5; D-171, D-172, D-174).
 *
 * The command is the existing `channel.update`, issued by a person: a third use of it, beside
 * an agent's code edits and an agent's certificate assignment. What differs is the frame:
 *
 *   { channel_id, definition, expected_revision, restore_masks: true }
 *
 * `definition` is the editor's text: the answer of `read.channel_definition` (every secret
 * replaced by DEFINITION_MASK on the gateway) with the person's changes. The gateway reads
 * the engine's current definition itself, refuses another revision than `expected_revision`
 * (`revision_moved`), puts every value that still holds the mask word back from that
 * definition, refuses a mask word with no source (`mask_without_source`) before any write,
 * and writes once. No value the engine holds is in the frame.
 *
 * A gateway takes this frame only from a person (no `issued_by`); it takes the frame of an
 * agent's update (a rollback's, no `restore_masks`) only from an agent. Neither is ever read
 * as the other: the two schemas are strict.
 */
import { z } from 'zod';
import { BACKUP_LIMITS, CHANGE_TIME_AHEAD, CHANGE_TIME_MISSING } from './engine-backups';

/** The command a save is: the tool of `fivo_update_channel`, issued by a person. */
export const CHANNEL_SAVE_TOOL = 'channel.update';

/** The gateway feature a save needs (GATEWAY_FEATURE_MINIMUMS). */
export const CHANNEL_SAVE_FEATURE = 'channel_save';

/** The engine's revision is not the one the person edited. Nothing was written. */
export const REVISION_MOVED = 'revision_moved';
export const REVISION_MOVED_SENTENCE =
  'The channel changed on the engine after you opened it; nothing was saved. Open it again.';
/** A masked value has nothing on the engine to be restored from. Nothing was written. */
export const MASK_WITHOUT_SOURCE = 'mask_without_source';
export const MASK_WITHOUT_SOURCE_SENTENCE =
  'A masked value no longer has a field on the engine to be kept from: its connector was ' +
  'removed, renamed or retyped, or its line in a script was changed, copied or moved. Put the line ' +
  'back as it was, or type the value again; nothing was saved.';
/** The same with the place named (fixed words, ids and positions; never a value). */
export const maskWithoutSourceSentence = (place: string): string =>
  `In ${place}: ${MASK_WITHOUT_SOURCE_SENTENCE.charAt(0).toLowerCase()}${MASK_WITHOUT_SOURCE_SENTENCE.slice(1)}`;

/**
 * A connector keeps a masked value while a property that may decide where, or how safely,
 * its secrets travel changed (its address, transport security, authentication, or one the
 * gateway does not know). Nothing was written: a masked secret never follows a connector to
 * another destination.
 */
export const SECRET_DESTINATION_CHANGED = 'secret_destination_changed';
export const SECRET_DESTINATION_CHANGED_SENTENCE =
  'A connector’s address or security settings changed while it still holds a masked ' +
  'secret. Type the secrets of that connector again; nothing was saved.';

/**
 * The engine's definition holds a number in a form that would not be written back exactly
 * (`1.0`, `1E3`, more digits than a double holds). Nothing was written: a save never changes
 * a place nobody edited.
 */
export const NUMBER_NOT_KEPT = 'number_not_kept';
export const NUMBER_NOT_KEPT_SENTENCE =
  'This channel holds a number the editor cannot write back exactly as the engine has it; ' +
  'nothing was saved. Change the channel in the engine’s own administrator.';

/**
 * M20 (XML writes): the definition holds a character XML 1.0 does not allow (a control
 * character). Nothing was written.
 */
export const FORBIDDEN_CHARACTER = 'forbidden_character';
export const FORBIDDEN_CHARACTER_SENTENCE =
  'The channel holds a control character the engine cannot store; nothing was saved. ' +
  'Remove it and save again.';

/**
 * M20: the engine took the save, and the read after it shows something other than what was
 * sent. The engine has changed: this is never answered as saved, and nothing is written again.
 */
export const STORED_DIFFERS = 'stored_differs';
export const STORED_DIFFERS_SENTENCE =
  'The engine took the save but holds something other than what was sent. Check the channel ' +
  'on the engine, and roll back from the backup taken before the save if it is wrong.';

/**
 * M20: the save was sent, and its answer was lost or not understood, or the read after it
 * failed: what the engine holds is not known. Never answered as saved, nor as "nothing was
 * saved".
 */
export const SAVE_UNVERIFIED = 'save_unverified';
export const SAVE_UNVERIFIED_SENTENCE =
  'It is not known whether the engine took the save: its answer was lost or could not be ' +
  'checked. Check the channel on the engine; the backup taken before the save is there to ' +
  'roll back from.';

/** The most connectors a `secret_destination_changed` answer names. */
export const SECRET_ROUTE_MAX_CONNECTORS = 50;

/**
 * What a gateway's failed result carries beside `secret_destination_changed`: the connectors
 * by `metaDataId` (0 is the source). Places only, never a value.
 */
export const secretRouteFailureSchema = z.object({
  connectors: z.array(z.number().int().min(0).max(2_147_483_647)).max(SECRET_ROUTE_MAX_CONNECTORS),
});

const uuid = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i)
  .transform((value) => value.toLowerCase());

const definitionText = z.string().min(2).max(BACKUP_LIMITS.maxDefinitionBytes);
const revision = z.number().int().min(0).max(2_147_483_647);

/** The arguments of the signed frame of a person's save. Strict: anything else is `bad_args`. */
export const channelSaveArgsSchema = z.strictObject({
  channel_id: uuid,
  /** The edited definition, masked as the read masked it. Never a value the engine holds. */
  definition: definitionText,
  /** The revision the person edited: the read's, and the pre-save backup's. */
  expected_revision: revision,
  /** Always true: the gateway restores every mask word, and never writes one. */
  restore_masks: z.literal(true),
});
export type ChannelSaveArgs = z.infer<typeof channelSaveArgsSchema>;

/** What is sealed into `commands.arguments.edits` for a person's save. */
export const channelSavePayloadSchema = z.strictObject({
  save: z.strictObject({ definition: definitionText, expectedRevision: revision }),
});

/** What the gateway's result carries on success: the revisions, never a definition. */
export const channelSaveResultSchema = z.object({
  revision_before: revision,
  revision_after: revision.nullable(),
  restored: z.number().int().min(0),
});

/** Why a save failed on the gateway. Fixed codes, never engine text. */
export const CHANNEL_SAVE_FAILURE_CODES = [
  REVISION_MOVED,
  MASK_WITHOUT_SOURCE,
  SECRET_DESTINATION_CHANGED,
  NUMBER_NOT_KEPT,
  FORBIDDEN_CHARACTER,
  STORED_DIFFERS,
  SAVE_UNVERIFIED,
  CHANGE_TIME_MISSING,
  CHANGE_TIME_AHEAD,
  'bad_definition',
  'definition_too_large',
  'not_found',
  'answer_too_large',
  'bad_answer',
  'engine_not_ready',
  'engine_error',
] as const;

// ---------------------------------------------------------------------------------------
// The people's routes (apps/api channel-save-routes.ts).
// ---------------------------------------------------------------------------------------

/** The sections a change is listed under. */
export const CHANNEL_DIFF_SECTIONS = [
  'summary',
  'source',
  'destination',
  'filter',
  'transformer',
  'response_transformer',
  'script',
  'other',
] as const;
export type ChannelDiffSection = (typeof CHANNEL_DIFF_SECTIONS)[number];

/** The most changes one diff lists; `truncated` says there were more. */
export const CHANNEL_DIFF_MAX_CHANGES = 500;

/**
 * One changed place. Never a value: the editor has both texts and shows them itself. A place
 * that holds a secret says only that (`secret: 'changed'`).
 */
export interface ChannelDiffChange {
  /** Keys from the channel down; a connector is `[metaDataId=N]`, another list item `[n]`. */
  path: string;
  section: ChannelDiffSection;
  /** The connector the place is in: 0 is the source. Absent for the channel's own fields. */
  metaDataId?: number;
  kind: 'added' | 'removed' | 'changed';
  /** Present on a place that holds a secret: its value was typed again, added or removed. */
  secret?: 'changed';
}

/**
 * Every masked place of the edited definition: kept from the engine (`unchanged`), typed
 * again (`changed`), or `retype`: still masked, in a connector whose address or security
 * settings changed, so it must be typed again before the save is taken.
 */
export interface ChannelDiffSecret {
  path: string;
  metaDataId?: number;
  state: 'unchanged' | 'changed' | 'retype';
}

/**
 * A connector whose masked values must be typed again (`secret_destination_changed`): its
 * place and the keys of the changed properties that refuse the restore. Never a value.
 */
export interface ChannelDiffRetype {
  /** 0 is the source connector. */
  metaDataId: number;
  /** Key paths under the connector's `properties`. */
  changed: string[];
}

export interface ChannelDiff {
  changes: ChannelDiffChange[];
  secrets: ChannelDiffSecret[];
  /** Not empty: a save of this definition is refused until those secrets are typed again. */
  retype: ChannelDiffRetype[];
  truncated: boolean;
  counts: { added: number; removed: number; changed: number; secretsChanged: number };
}

/** POST .../channels/:channelRowId/save/diff */
export const ChannelSaveDiffRequestSchema = z.strictObject({
  definition: definitionText,
  expectedRevision: revision,
  /** Save and deploy: the confirmation is of this choice too (it is in `confirmDigest`). */
  deploy: z.boolean().optional(),
});
export type ChannelSaveDiffRequest = z.infer<typeof ChannelSaveDiffRequestSchema>;

export interface ChannelSaveDiffResponse {
  /** The engine's revision the diff was made against (the one sent). */
  revision: number;
  diff: ChannelDiff;
  /**
   * Send this back with the save: it confirms this definition against this revision, on this
   * engine and channel, with this `deploy` choice.
   */
  confirmDigest: string;
}

/** POST .../channels/:channelRowId/save */
export const ChannelSaveRequestSchema = z.strictObject({
  definition: definitionText,
  expectedRevision: revision,
  /** The `confirmDigest` of the diff the person was shown and confirmed. */
  confirmDigest: z.string().regex(/^[0-9a-f]{64}$/),
  reason: z.string().trim().min(1).max(BACKUP_LIMITS.maxReasonChars),
  /** The customer's written change approval (D-51): required on an engine not classified test. */
  approvalRef: z.string().trim().min(1).max(160).optional(),
  /** Save and deploy: after a save that succeeded, the existing deploy control. */
  deploy: z.boolean().optional(),
});
export type ChannelSaveRequest = z.infer<typeof ChannelSaveRequestSchema>;

export interface ChannelSaveResponse {
  commandId: string;
  /** The backup of the channel as it was just before the save: roll back from it. */
  backupId: string;
  status: 'succeeded' | 'failed' | 'pending';
  /** A fixed code when failed (`revision_moved`, `mask_without_source`, ...); null otherwise. */
  reason: string | null;
  summary: string;
  revisionBefore: number;
  revisionAfter: number | null;
  /** Save and deploy: the deploy command, issued only after a save that succeeded. */
  deployCommandId: string | null;
  /**
   * Save and deploy, when the save succeeded but the deploy could not be issued (controls
   * switched off, the breaker, a refusal): its fixed code. The answer is still `succeeded`:
   * the channel was saved and not deployed. Absent otherwise.
   */
  deployRefused?: string;
  /**
   * With `secret_destination_changed` from the gateway: the connectors (by `metaDataId`)
   * whose secrets must be typed again. Absent otherwise.
   */
  retypeConnectors?: number[];
}
