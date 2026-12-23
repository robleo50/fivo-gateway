/**
 * M20 U8c: a person's save of the engine's named server settings (openspec change
 * m20-engine-alerts-and-settings-writes, design.md sections 4, 6, 7 and 10).
 *
 * Six fields and no other: the environment name, the server name, "clear global map on
 * redeploy", the queue buffer size, and the login notification's switch and text. The mail
 * server block, the pruner and the administrator auto-logoff are out. The gateway sends the
 * engine only the fields that changed, as XML in UTF-8; the engine keeps every field it is not
 * sent (design.md S3).
 *
 * The mail password, the mail user name and the mail host reach the hub as set or not set and
 * in no other form: they are in no read answer, digest, diff, backup, command, log line or
 * audit row. The gateway compares them in memory before and after a write.
 *
 * One mechanism, that of the other engine-tab saves: `backup.server_settings` (the six fields
 * as the engine holds them), `server_settings.update` and `server_settings.rollback`. People
 * only: no agent tool, and the gateway refuses each of them from an agent or the system.
 */
import { z } from 'zod';

export const SERVER_SETTINGS_KIND = 'server_settings';
/** The gateway feature the read and the save need (GATEWAY_FEATURE_MINIMUMS). */
export const ENGINE_ALERT_SETTINGS_SAVE_FEATURE = 'engine_alert_settings_save';
export const SERVER_SETTINGS_READ = 'read.server_settings';
export const SERVER_SETTINGS_BACKUP_TOOL = 'backup.server_settings';
export const SERVER_SETTINGS_UPDATE_TOOL = 'server_settings.update';
export const SERVER_SETTINGS_ROLLBACK_TOOL = 'server_settings.rollback';

/** The six fields, by the engine's own element names, in the one order every digest uses. */
export const SERVER_SETTINGS_FIELDS = [
  'environmentName',
  'serverName',
  'clearGlobalMap',
  'queueBufferSize',
  'loginNotificationEnabled',
  'loginNotificationMessage',
] as const;
export type ServerSettingsField = (typeof SERVER_SETTINGS_FIELDS)[number];
export const isServerSettingsField = (name: string): name is ServerSettingsField =>
  (SERVER_SETTINGS_FIELDS as readonly string[]).includes(name);

/** The three mail fields that are shown as set or not set, by the engine's element names. */
export const SERVER_SETTINGS_SECRET_FIELDS = ['smtpHost', 'smtpUsername', 'smtpPassword'] as const;
export type ServerSettingsSecretField = (typeof SERVER_SETTINGS_SECRET_FIELDS)[number];

export const SERVER_SETTINGS_LIMITS = {
  maxNameChars: 255,
  maxNoticeChars: 10_000,
  minQueueBufferSize: 1,
  maxQueueBufferSize: 100_000,
  /** What a read may answer for a text the engine holds, in characters. */
  maxStoredChars: 65_536,
} as const;

// eslint-disable-next-line no-control-regex
const NAME = /^[^\u0000-\u001F\u007F-\u009F]+$/;
/** A notice may hold line breaks and tabs, and no other control character. */
// eslint-disable-next-line no-control-regex
const NOTICE = /^[^\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]+$/;

const name = z
  .string()
  .min(1)
  .max(SERVER_SETTINGS_LIMITS.maxNameChars)
  .regex(NAME)
  // A text cannot be cleared in this change, and one of spaces only is not a name.
  .refine((value) => value.trim() === value);
const notice = z
  .string()
  .min(1)
  .max(SERVER_SETTINGS_LIMITS.maxNoticeChars)
  .regex(NOTICE)
  .refine((value) => value.trim() !== '');

/**
 * What a save names: the six names, each optional, at least one. Strict: any other name (the
 * mail host among them) is refused by the api, and again by the gateway.
 */
export const serverSettingsFieldsSchema = z
  .strictObject({
    environmentName: name.optional(),
    serverName: name.optional(),
    clearGlobalMap: z.boolean().optional(),
    queueBufferSize: z
      .number()
      .int()
      .min(SERVER_SETTINGS_LIMITS.minQueueBufferSize)
      .max(SERVER_SETTINGS_LIMITS.maxQueueBufferSize)
      .optional(),
    loginNotificationEnabled: z.boolean().optional(),
    loginNotificationMessage: notice.optional(),
  })
  .refine((fields) => Object.values(fields).some((value) => value !== undefined));
export type ServerSettingsFields = z.infer<typeof serverSettingsFieldsSchema>;

const stored = z.string().max(SERVER_SETTINGS_LIMITS.maxStoredChars).nullable();
/** The six fields as the engine holds them. Null: the engine has no value (absent). */
export const serverSettingsStateSchema = z.strictObject({
  environmentName: stored,
  serverName: stored,
  clearGlobalMap: z.boolean().nullable(),
  queueBufferSize: z.number().int().nullable(),
  loginNotificationEnabled: z.boolean().nullable(),
  loginNotificationMessage: stored,
});
export type ServerSettingsState = z.infer<typeof serverSettingsStateSchema>;

const sha256Hex = z.string().regex(/^[0-9a-f]{64}$/);

/** `result.data` of `read.server_settings`. Strict: nothing of the mail block but three flags. */
export const serverSettingsReadSchema = z.strictObject({
  fields: serverSettingsStateSchema,
  smtp_host_set: z.boolean(),
  smtp_user_set: z.boolean(),
  smtp_password_set: z.boolean(),
  /** SHA-256 over the six fields and the three flags: what the person edits from. */
  digest: sha256Hex,
});
export type ServerSettingsRead = z.infer<typeof serverSettingsReadSchema>;

const fieldsInOrder = (fields: ServerSettingsFields): Record<string, unknown> =>
  Object.fromEntries(
    SERVER_SETTINGS_FIELDS.flatMap((field) =>
      fields[field] === undefined ? [] : [[field, fields[field]]],
    ),
  );

/** What is sealed into `commands.arguments.edits`, and what the confirmation is of. */
export const serverSettingsPayloadSchema = z.strictObject({
  expectedDigest: sha256Hex,
  fields: serverSettingsFieldsSchema,
});
export const canonicalServerSettingsEdit = (
  expectedDigest: string,
  fields: ServerSettingsFields,
): string => JSON.stringify({ expectedDigest, fields: fieldsInOrder(fields) });

/** The arguments of the signed `server_settings.update` frame. Strict. */
export const serverSettingsUpdateArgsSchema = z.strictObject({
  fields: serverSettingsFieldsSchema,
  /** The digest of the read the person edited from. */
  expected_view_sha256: sha256Hex,
  /** The full digest of the person's backup made just before. */
  expected_sha256: sha256Hex,
});

/** The arguments of the signed `server_settings.rollback` frame. Strict. */
export const serverSettingsRollbackArgsSchema = z.strictObject({
  /** The stored backup's text (serverSettingsBackupText). */
  definition: z.string().min(2).max(262_144),
  /** The full digest of the person's backup made just before the rollback. */
  expected_sha256: sha256Hex,
});

/** Field names only, in a result: which fields differ, or could not go back to "not set". */
export const serverSettingsFieldNamesSchema = z
  .array(z.enum([...SERVER_SETTINGS_FIELDS, ...SERVER_SETTINGS_SECRET_FIELDS]))
  .max(SERVER_SETTINGS_FIELDS.length + SERVER_SETTINGS_SECRET_FIELDS.length);

/** POST /orgs/:orgId/engines/:engineId/server-settings/save/diff */
export const ServerSettingsDiffRequestSchema = z.strictObject({
  fields: serverSettingsFieldsSchema,
  /** The `digest` of `read.server_settings`. */
  expectedDigest: sha256Hex,
});
/** POST /orgs/:orgId/engines/:engineId/server-settings/save */
export const ServerSettingsSaveRequestSchema = ServerSettingsDiffRequestSchema.extend({
  /** The `confirmDigest` of the diff the person was shown and confirmed. */
  confirmDigest: sha256Hex,
  reason: z.string().trim().min(1).max(200),
  /** The customer's written change approval (D-51): required on an engine not classified test. */
  approvalRef: z.string().trim().min(1).max(160).optional(),
});

/** One changed field: its name and the warning the confirmation shows. Never a value. */
export interface ServerSettingsChange {
  field: ServerSettingsField;
  /** `set`: the engine had no value. */
  kind: 'changed' | 'set';
  warning: string | null;
}
export interface ServerSettingsDiffResponse {
  kind: typeof SERVER_SETTINGS_KIND;
  changes: ServerSettingsChange[];
  /** Send this back with the save: it confirms exactly these fields with these warnings. */
  confirmDigest: string;
}
export interface ServerSettingsSaveResponse {
  commandId: string;
  backupId: string;
  status: 'succeeded' | 'failed' | 'pending';
  reason: string | null;
  summary: string;
  /** False only when it is certain that nothing was written to the engine. */
  mayHaveChanged: boolean;
  /** With `stored_differs`: the names of the fields the engine holds differently. */
  fields?: string[];
}
export interface ServerSettingsRollbackResponse {
  commandId: string;
  preBackupId: string;
  status: 'succeeded' | 'failed' | 'pending';
  reason: string | null;
  summary: string;
  /** Fields the backup had no value for: they could not be put back to "not set". */
  notRestored?: string[];
  /** With `stored_differs`: the names of the fields the engine holds differently. */
  fields?: string[];
}

const NAME_WARNING =
  'The engine shows this name in its own administrator. Fivo’s name for the engine does not change.';

/** The warning of the design's field table for one changed field and its new value. */
export function serverSettingsWarning(field: ServerSettingsField, value: unknown): string | null {
  switch (field) {
    case 'environmentName':
    case 'serverName':
      return NAME_WARNING;
    case 'clearGlobalMap':
      return value === true
        ? 'When all channels are redeployed, the engine empties the global map. Values that scripts keep there are lost.'
        : 'The global map is kept when all channels are redeployed. Scripts that expect an empty map may behave differently.';
    case 'queueBufferSize':
      return 'Sets how many queued messages each channel holds in memory. A high number uses more memory.';
    case 'loginNotificationEnabled':
      return value === true
        ? 'Everybody who signs in to the engine’s own administrator must accept the notice first.'
        : null;
    case 'loginNotificationMessage':
      return null;
  }
}

/** What a person reads when a save or a rollback names fields. Names only. */
export const serverSettingsFieldList = (fields: readonly string[]): string => fields.join(', ');
