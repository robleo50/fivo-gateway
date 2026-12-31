/**
 * M10 slice AC5: channel and code template backups (docs/design/m10-agent-control.md, "Tool
 * catalogue" action tools, "Safety model" point 5; D-86).
 *
 * A backup is one signed command to the gateway: `backup.channel` reads `GET
 * /api/channels/{id}`, `backup.code_template` reads `GET /api/codeTemplates/{id}`, both on the
 * gateway allow-list generated from the backup catalogue (@fivo/engine-connector
 * read-calls.ts). Unlike a read, the answer is the whole definition, unmasked: a backup must be
 * restorable by a person (AC6). It travels only gateway -> hub inside the signed, pinned link
 * as `result.data`, is never written to the gateway's disk queue, never logged, and is
 * encrypted by the hub before it touches the database (D-86). No tool result, log line, error
 * or audit row carries any part of it.
 */
import { z } from 'zod';

export const BACKUP_COMMANDS = [
  'backup.channel',
  'backup.code_template',
  // M20 U8a: an engine's global scripts and its configuration map, whole (no target id).
  'backup.global_scripts',
  'backup.configuration_map',
  // M20 U8c: the engine's six named server settings (no target id). A person's only.
  'backup.server_settings',
  // M20 U8c: one engine alert, whole, by the engine's id of the alert. A person's only.
  'backup.engine_alert',
] as const;
export type BackupCommand = (typeof BACKUP_COMMANDS)[number];

export const isBackupCommand = (tool: string): tool is BackupCommand =>
  (BACKUP_COMMANDS as readonly string[]).includes(tool);

/**
 * What a backup holds: a whole channel, one code template, or (M20 U8a) an engine's four
 * global scripts or its whole configuration map. The last two belong to the engine only:
 * they have no channel row and no template id (0105).
 */
export const BACKUP_KINDS = [
  'channel',
  'code_template',
  'global_scripts',
  'configuration_map',
  // M20 U8c: the six named server settings, and (the alert slice) one engine alert.
  'server_settings',
  'engine_alert',
] as const;
export type BackupKind = (typeof BACKUP_KINDS)[number];

/** M20 U8a: the kinds that belong to the engine itself. */
export const ENGINE_BACKUP_KINDS = ['global_scripts', 'configuration_map'] as const;
export type EngineBackupKind = (typeof ENGINE_BACKUP_KINDS)[number];
export const isEngineBackupKind = (kind: string): kind is EngineBackupKind =>
  (ENGINE_BACKUP_KINDS as readonly string[]).includes(kind);

export const backupKindOf = (command: BackupCommand): BackupKind =>
  command.slice('backup.'.length) as BackupKind;
export const backupCommandOf = (kind: BackupKind): BackupCommand =>
  `backup.${kind}` as BackupCommand;

export const BACKUP_LIMITS = {
  /**
   * The engine's answer, in bytes. The answer travels as a JSON string inside the link's
   * 4 MiB frame (api gateway/routes.ts maxPayload), so it is held well below that.
   */
  maxDefinitionBytes: 3 * 1024 * 1024,
  /** The serialized `result.data`, escaping included. A bigger one fails `result_too_large`. */
  maxResultBytes: 3_900_000,
  /** The optional reason a caller gives, in characters (stored, never a secret). */
  maxReasonChars: 200,
} as const;

const uuid = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i)
  .transform((value) => value.toLowerCase());

/** The arguments of each backup command. Strict: anything else is `bad_args`. */
export const backupArgsSchemas = {
  'backup.channel': z.strictObject({ channel_id: uuid }),
  'backup.code_template': z.strictObject({ code_template_id: uuid }),
  // M20 U8a: the engine is the target; the frame names no id.
  'backup.global_scripts': z.strictObject({}),
  'backup.configuration_map': z.strictObject({}),
  'backup.server_settings': z.strictObject({}),
  'backup.engine_alert': z.strictObject({ engine_alert_id: uuid }),
} as const;

/**
 * `result.data` of a backup. `definition` is the engine's JSON answer exactly as it came, so
 * a person can put it back (AC6); `revision` is the engine's revision of it, when it has one.
 */
export const backupResultSchema = z.strictObject({
  kind: z.enum(BACKUP_KINDS),
  id: uuid,
  revision: z.number().int().nonnegative().nullable(),
  definition: z.string().min(2).max(BACKUP_LIMITS.maxDefinitionBytes),
});
export type BackupResult = z.infer<typeof backupResultSchema>;

/** Why a backup failed after it was accepted. Fixed codes, never engine text. */
export const BACKUP_FAILURE_CODES = [
  'engine_not_ready',
  'engine_error',
  'not_found',
  'answer_too_large',
  'bad_answer',
  'result_too_large',
] as const;
export type BackupFailureCode = (typeof BACKUP_FAILURE_CODES)[number];

/**
 * What the gateway puts on its disk queue in place of a backup's answer: the definition
 * never waits on disk. If the live send fails, this failure is what reaches the hub later.
 */
export const BACKUP_NOT_DELIVERED = 'backup_not_delivered';

/**
 * M10 AC6a: a person's rollback of one channel from a stored backup (D-81: only a person, no
 * agent tool; D-86). The command row holds `{ backupId, preBackupId, reason }` only. At
 * dispatch the hub opens the backup and builds the frame's arguments below: the definition
 * rides only inside the signed command frame, hub -> gateway, and is never written to
 * `commands.arguments`, a result, a log line, an error or an audit row.
 */
export const ROLLBACK_TOOL = 'channel.rollback';

/** The arguments of the signed `channel.rollback` frame. Strict: anything else is `bad_args`. */
export const rollbackArgsSchema = z.strictObject({
  channel_id: uuid,
  /** The stored definition, exactly as the engine gave it for the backup (JSON). */
  definition: z.string().min(2).max(BACKUP_LIMITS.maxDefinitionBytes),
  /**
   * The revision of the person's backup of the channel as it was just before the rollback
   * (`preBackupId`; M10 AC6b1). The gateway reads the channel's revision just before the PUT
   * and sends nothing when it differs: an edit made after that backup is never overwritten
   * without a backup of it.
   */
  expected_revision: z.number().int().min(0),
});
export type RollbackArgs = z.infer<typeof rollbackArgsSchema>;

/**
 * The channel changed: its revision is no longer the one of the backup made just before the
 * rollback (nothing is sent), or the engine did not take the definition because the channel
 * changed between the gateway's read of it and the update (Fivo never sets Mirth's
 * `override`).
 */
export const ROLLBACK_CONFLICT = 'revision_conflict';
export const ROLLBACK_CONFLICT_SENTENCE = 'the channel changed while rolling back; try again';

/**
 * M35: the engine did not take a channel's definition, and not because somebody changed the
 * channel: the engine compares only times (engine-connector writes/channel-guard.ts), and for
 * this channel its answer says nothing. Nothing was written. From a gateway with this repair;
 * an older one answers `revision_conflict` for the same refusal. The way out in the first
 * sentence is the one write such an engine takes: the very definition it holds.
 */
export const CHANGE_TIME_MISSING = 'change_time_missing';
export const CHANGE_TIME_MISSING_SENTENCE =
  'Nothing was written. The engine keeps no time of the last change for this channel, so Fivo ' +
  'cannot make sure that nobody changes it at the same moment. Back the channel up and roll it ' +
  'back to that new backup: this changes nothing in it and gives it a time. Then try again.';
export const CHANGE_TIME_AHEAD = 'change_time_ahead';
export const CHANGE_TIME_AHEAD_SENTENCE =
  'Nothing was written. The channel’s last change has a time ahead of the engine’s own clock, ' +
  'so Fivo cannot make sure that nobody changes it at the same moment. Check the clocks of the ' +
  'engine and of the computer it was changed from; try again once that time has passed.';
/** Every end of a channel write that says why the engine could not be asked. */
export const CHANGE_TIME_SENTENCES: Readonly<Record<string, string>> = {
  [CHANGE_TIME_MISSING]: CHANGE_TIME_MISSING_SENTENCE,
  [CHANGE_TIME_AHEAD]: CHANGE_TIME_AHEAD_SENTENCE,
};

/**
 * M20 U8a: a person's rollback of an engine's global scripts or configuration map from a
 * stored backup. The same path as `channel.rollback` (D-81: a person only; D-86): the row
 * holds `{ backupId, preBackupId, reason }`, the hub opens the backup at dispatch and the
 * stored text rides only inside the signed frame. These kinds have no revision: the frame
 * carries `expected_sha256`, the digest (engine-connector engine-settings.ts) of the
 * person's own backup made just before. Another digest on the engine: nothing is sent.
 */
export const ENGINE_ROLLBACK_TOOLS = [
  'global_scripts.rollback',
  'configuration_map.rollback',
] as const;
export type EngineRollbackTool = (typeof ENGINE_ROLLBACK_TOOLS)[number];
export const isEngineRollbackTool = (tool: string): tool is EngineRollbackTool =>
  (ENGINE_ROLLBACK_TOOLS as readonly string[]).includes(tool);
/**
 * M20 U8b: a person's rollback of one code template from a stored backup. A template has a
 * revision, so its frame is a channel rollback's, with the template's id in place of the
 * channel's: `expected_revision` is the revision of the person's own backup made just before.
 */
export const CODE_TEMPLATE_ROLLBACK_TOOL = 'code_template.rollback';
/** Every rollback: a channel's, a code template's and the two of an engine. */
export const isRollbackTool = (tool: string): boolean =>
  tool === ROLLBACK_TOOL ||
  tool === CODE_TEMPLATE_ROLLBACK_TOOL ||
  // M20 U8c (server-settings.ts).
  tool === 'server_settings.rollback' ||
  tool === 'engine_alert.rollback' ||
  isEngineRollbackTool(tool);
export const engineRollbackKindOf = (tool: EngineRollbackTool): EngineBackupKind =>
  tool === 'global_scripts.rollback' ? 'global_scripts' : 'configuration_map';

const sha256Hex = z.string().regex(/^[0-9a-f]{64}$/);

/** The arguments of a signed engine rollback frame. Strict: anything else is `bad_args`. */
export const engineRollbackArgsSchema = z.strictObject({
  /** The stored text, exactly as the engine gave it for the backup (JSON). */
  definition: z.string().min(2).max(BACKUP_LIMITS.maxDefinitionBytes),
  /** The digest of the person's backup made just before the rollback. */
  expected_sha256: sha256Hex,
});
export type EngineRollbackArgs = z.infer<typeof engineRollbackArgsSchema>;

/** The arguments of the signed `code_template.rollback` frame. Strict. */
export const codeTemplateRollbackArgsSchema = z.strictObject({
  code_template_id: uuid,
  definition: z.string().min(2).max(BACKUP_LIMITS.maxDefinitionBytes),
  expected_revision: z.number().int().min(0),
});

/** Why a rollback failed after it was accepted. Fixed codes, never engine text. */
export const ROLLBACK_FAILURE_CODES = [
  'engine_not_ready',
  'engine_error',
  'not_found',
  'bad_answer',
  'answer_too_large',
  'bad_definition',
  CHANGE_TIME_MISSING,
  CHANGE_TIME_AHEAD,
  ROLLBACK_CONFLICT,
] as const;
export type RollbackFailureCode = (typeof ROLLBACK_FAILURE_CODES)[number];

/** POST /orgs/:orgId/engines/:engineId/channels/:channelRowId/backups (admin or approver). */
export const BackupChannelRequestSchema = z.strictObject({
  reason: z.string().max(BACKUP_LIMITS.maxReasonChars).optional(),
});
export type BackupChannelRequest = z.infer<typeof BackupChannelRequestSchema>;

/** One stored backup as a person sees it: metadata only, never any part of the definition. */
export interface ChannelBackupItem {
  id: string;
  createdAt: string;
  revision: number | null;
  sizeBytes: number;
  /** Who made it: a person or an agent (ids; never a definition, never a secret). */
  /** `system`: the inventory sync stored it for a new revision (M11 IS1b); the id is empty. */
  createdBy: { type: 'user' | 'agent' | 'system'; id: string; name?: string };
  /** Present on a person's backup when the server found the name (M11 IS2, F2). */
  reason: string | null;
  /** M20 U8b: on a code template's backup only: which template, and its name when known. */
  codeTemplate?: { id: string; name: string | null };
}
export interface ChannelBackupsResponse {
  backups: ChannelBackupItem[];
}
export interface BackupChannelResponse {
  backup: ChannelBackupItem;
  commandId: string;
}

/** POST /orgs/:orgId/engines/:engineId/channels/:channelRowId/rollback (admin or approver). */
export const RollbackChannelRequestSchema = z.strictObject({
  backupId: uuid,
  reason: z.string().trim().min(1).max(BACKUP_LIMITS.maxReasonChars),
  /** The customer's written change approval (D-51): required on an engine not classified test. */
  approvalRef: z.string().trim().min(1).max(160).optional(),
  /**
   * M35 F1: `map` when the Topology map asks. The rollback is then refused with
   * `map_changes_off` on a customer engine whose switch "changes from the map" is off.
   */
  from: z.literal('map').optional(),
});
export type RollbackChannelRequest = z.infer<typeof RollbackChannelRequestSchema>;

export interface RollbackChannelResponse {
  commandId: string;
  /** The backup of the channel as it was just before the rollback. */
  preBackupId: string;
  status: 'succeeded' | 'failed' | 'pending';
  /** A fixed code when failed (`revision_conflict`, ...); null otherwise. */
  reason: string | null;
  summary: string;
}

/**
 * M35 F1: GET /orgs/:orgId/engines/:engineId/channels/:channelRowId/backups/compare
 * ?before=<backup id>&after=<backup id> (admin or approver). Two stored backups of one
 * channel, compared: the places that differ and counts, never any part of a definition.
 */
export const CompareChannelBackupsQuerySchema = z.strictObject({ before: uuid, after: uuid });
export type CompareChannelBackupsQuery = z.infer<typeof CompareChannelBackupsQuerySchema>;

/** One place where two backups differ: where, never what. */
export interface ChannelBackupComparisonPlace {
  /** A setting's name, a script's location or a path of keys and positions. Never a value. */
  place: string;
  kind: 'setting' | 'code' | 'other';
  change: 'added' | 'removed' | 'changed';
  linesAdded?: number;
  linesRemoved?: number;
}
export interface CompareChannelBackupsResponse {
  before: ChannelBackupItem;
  after: ChannelBackupItem;
  identical: boolean;
  /** How many places differ, whatever `places` was cut to. */
  placeCount: number;
  places: ChannelBackupComparisonPlace[];
  truncated: boolean;
}
