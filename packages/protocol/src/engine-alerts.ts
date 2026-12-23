/**
 * M20 U8c: a person creates, changes and switches one engine alert (openspec change
 * m20-engine-alerts-and-settings-writes, design.md sections 5, 6, 7 and 10).
 *
 * The named fields: the name, the watched channels, the error types, the pattern, the actions,
 * the subject and the body. `enabled` is its own action (`engine_alert.set_enabled`); an update
 * never changes it. The alert's `properties`, and every element Fivo does not know, never leave
 * the gateway but sealed in a backup: a read answers how many properties are kept, nothing more.
 *
 * One mechanism, that of the server settings (server-settings.ts): `backup.engine_alert` (the
 * alert's whole XML, sealed), then `engine_alert.update`, `engine_alert.set_enabled` or
 * `engine_alert.rollback`. `engine_alert.create` has no backup: nothing exists yet. People
 * only: no agent tool, and the gateway refuses each of them from an agent or the system. There
 * is no delete.
 *
 * Addresses, the subject, the body and the pattern reach an admin or analyst of the engine and
 * nobody else. They are in the request, the sealed text, the signed frame and the read's answer
 * to those people; never in an audit row, a log line or, unsealed, in a table.
 */
import { z } from 'zod';

export const ENGINE_ALERT_KIND = 'engine_alert';
export const ENGINE_ALERT_READ = 'read.engine_alert';
export const ENGINE_ALERT_BACKUP_TOOL = 'backup.engine_alert';
export const ENGINE_ALERT_UPDATE_TOOL = 'engine_alert.update';
export const ENGINE_ALERT_SET_ENABLED_TOOL = 'engine_alert.set_enabled';
export const ENGINE_ALERT_CREATE_TOOL = 'engine_alert.create';
export const ENGINE_ALERT_ROLLBACK_TOOL = 'engine_alert.rollback';
export const ENGINE_ALERT_WRITE_TOOLS = [
  ENGINE_ALERT_UPDATE_TOOL,
  ENGINE_ALERT_SET_ENABLED_TOOL,
  ENGINE_ALERT_CREATE_TOOL,
  ENGINE_ALERT_ROLLBACK_TOOL,
] as const;
export type EngineAlertWriteTool = (typeof ENGINE_ALERT_WRITE_TOOLS)[number];
export const isEngineAlertWriteTool = (tool: string): tool is EngineAlertWriteTool =>
  (ENGINE_ALERT_WRITE_TOOLS as readonly string[]).includes(tool);

/** The three kinds of action, by the engine's own protocol names (design.md A1). */
export const ENGINE_ALERT_ACTION_KINDS = ['Email', 'Channel', 'User'] as const;
export type EngineAlertActionKind = (typeof ENGINE_ALERT_ACTION_KINDS)[number];

/** The engine's error event types, in the one order every digest uses. */
export const ENGINE_ALERT_ERROR_TYPES = [
  'ANY',
  'SOURCE_CONNECTOR',
  'DESTINATION_CONNECTOR',
  'SERIALIZER',
  'FILTER',
  'TRANSFORMER',
  'USER_DEFINED_TRANSFORMER',
  'RESPONSE_TRANSFORMER',
  'RESPONSE_VALIDATION',
  'ATTACHMENT_HANDLER',
  'DEPLOY_SCRIPT',
  'PREPROCESSOR_SCRIPT',
  'POSTPROCESSOR_SCRIPT',
  'UNDEPLOY_SCRIPT',
] as const;
export type EngineAlertErrorType = (typeof ENGINE_ALERT_ERROR_TYPES)[number];

/** The named fields, as a diff, an audit row and a `stored_differs` name them. */
export const ENGINE_ALERT_FIELDS = [
  'name',
  'channels',
  'error_types',
  'pattern',
  'actions',
  'subject',
  'body',
] as const;
export type EngineAlertField = (typeof ENGINE_ALERT_FIELDS)[number];
/** What a read back can name: a named field, the switch, or anything else in the alert. */
export const ENGINE_ALERT_DIFFER_NAMES = [...ENGINE_ALERT_FIELDS, 'enabled', 'other'] as const;

export const ENGINE_ALERT_LIMITS = {
  maxNameChars: 255,
  maxChannels: 2000,
  maxConnectors: 500,
  maxActions: 100,
  maxRecipientChars: 320,
  maxPatternChars: 2000,
  maxSubjectChars: 998,
  maxBodyChars: 65_536,
  /** What a read may answer for a text the engine holds, in characters. */
  maxStoredChars: 262_144,
} as const;

const uuid = z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
const sha256Hex = z.string().regex(/^[0-9a-f]{64}$/);
// eslint-disable-next-line no-control-regex
const ONE_LINE = /^[^\u0000-\u001F\u007F-\u009F]*$/;
/** Line breaks and tabs, and no other control character. */
// eslint-disable-next-line no-control-regex
const TEXT = /^[^\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]*$/;

const connectors = z.array(z.number().int().min(0).max(1_000_000).nullable());
const channelsShape = (maxChannels: number, maxConnectors: number) =>
  z.strictObject({
    /** The source of a channel created later is watched. */
    new_channel_source: z.boolean(),
    /** The destinations of a channel created later are watched. */
    new_channel_destination: z.boolean(),
    enabled: z.array(uuid).max(maxChannels),
    disabled: z.array(uuid).max(maxChannels),
    /** Channels watched in part. A connector of `null`: destinations added later. */
    partial: z
      .array(
        z.strictObject({
          channel_id: uuid,
          enabled_connectors: connectors.max(maxConnectors),
          disabled_connectors: connectors.max(maxConnectors),
        }),
      )
      .max(maxChannels),
  });

const action = z
  .strictObject({
    kind: z.enum(ENGINE_ALERT_ACTION_KINDS),
    /** An address (Email), the engine's id of a user (User) or of a channel (Channel). */
    recipient: z.string().min(1).max(ENGINE_ALERT_LIMITS.maxRecipientChars).regex(ONE_LINE),
  })
  .refine((a) =>
    a.kind === 'Email'
      ? a.recipient.trim() === a.recipient
      : a.kind === 'User'
        ? /^[0-9]{1,9}$/.test(a.recipient)
        : uuid.safeParse(a.recipient).success,
  );

/**
 * What a person names for a change or a new alert: every named field, each with a value. An
 * empty pattern, subject or body is "none". Strict: `enabled`, `id`, `properties` or any other
 * name is refused by the api, and again by the gateway.
 */
export const engineAlertContentSchema = z.strictObject({
  name: z
    .string()
    .min(1)
    .max(ENGINE_ALERT_LIMITS.maxNameChars)
    .regex(ONE_LINE)
    .refine((value) => value.trim() === value),
  channels: channelsShape(ENGINE_ALERT_LIMITS.maxChannels, ENGINE_ALERT_LIMITS.maxConnectors),
  error_types: z.array(z.enum(ENGINE_ALERT_ERROR_TYPES)).max(ENGINE_ALERT_ERROR_TYPES.length),
  pattern: z.string().max(ENGINE_ALERT_LIMITS.maxPatternChars).regex(TEXT),
  actions: z.array(action).max(ENGINE_ALERT_LIMITS.maxActions),
  subject: z.string().max(ENGINE_ALERT_LIMITS.maxSubjectChars).regex(TEXT),
  body: z.string().max(ENGINE_ALERT_LIMITS.maxBodyChars).regex(TEXT),
});
export type EngineAlertContent = z.infer<typeof engineAlertContentSchema>;
export type EngineAlertChannels = EngineAlertContent['channels'];
export type EngineAlertAction = EngineAlertContent['actions'][number];

const stored = z.string().max(ENGINE_ALERT_LIMITS.maxStoredChars);
/** The named fields as the engine holds them. Looser than what a person may send. */
export const engineAlertStoredSchema = z.strictObject({
  name: stored,
  channels: channelsShape(100_000, 100_000),
  error_types: z.array(z.enum(ENGINE_ALERT_ERROR_TYPES)).max(ENGINE_ALERT_ERROR_TYPES.length),
  pattern: stored,
  actions: z
    .array(z.strictObject({ kind: z.enum(ENGINE_ALERT_ACTION_KINDS), recipient: stored }))
    .max(10_000),
  subject: stored,
  body: stored,
});
export type EngineAlertStored = z.infer<typeof engineAlertStoredSchema>;

/** Why an alert is read only: a fixed code. */
export const ENGINE_ALERT_READ_ONLY_REASONS = [
  'other_trigger',
  'action_groups',
  'other_shape',
] as const;
export type EngineAlertReadOnlyReason = (typeof ENGINE_ALERT_READ_ONLY_REASONS)[number];
export const ENGINE_ALERT_READ_ONLY_SENTENCES: Record<EngineAlertReadOnlyReason, string> = {
  other_trigger:
    'This alert has a trigger Fivo does not know, so it is shown read only. Change it in the engine’s own administrator.',
  action_groups:
    'This alert does not have exactly one group of actions, so it is shown read only. Change it in the engine’s own administrator.',
  other_shape:
    'This alert holds something Fivo cannot read safely, so it is shown read only. Change it in the engine’s own administrator.',
};

/** `result.data` of `read.engine_alert`. Strict: never a property's key or value. */
export const engineAlertReadSchema = z.strictObject({
  id: uuid,
  name: stored,
  enabled: z.boolean(),
  /** False: an alert of another shape. `content` is then null and `reason` says why. */
  editable: z.boolean(),
  reason: z.enum(ENGINE_ALERT_READ_ONLY_REASONS).nullable(),
  content: engineAlertStoredSchema.nullable(),
  /** How many entries the alert's `properties` hold. Never their content. */
  properties_kept: z.number().int().min(0).max(1_000_000),
  /** SHA-256 over exactly what this answer shows: what the person edits from. */
  digest: sha256Hex,
});
export type EngineAlertRead = z.infer<typeof engineAlertReadSchema>;

const sorted = <T>(values: readonly T[], key: (value: T) => string): T[] =>
  [...values].sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0));
const connectorKey = (value: number | null): string =>
  value === null ? '' : String(value).padStart(9, '0');
const unique = <T>(values: readonly T[], key: (value: T) => string): T[] => {
  const seen = new Set<string>();
  return values.filter((value) => !seen.has(key(value)) && seen.add(key(value)) !== undefined);
};

/**
 * The one form every digest and comparison uses: sets in a fixed order and without repeats,
 * the actions in their own order (the engine keeps a list).
 */
export function canonicalEngineAlertContent<T extends EngineAlertStored>(content: T): T {
  const set = (ids: readonly string[]): string[] =>
    unique(
      sorted(ids, (id) => id),
      (id) => id,
    );
  const ints = (ids: readonly (number | null)[]): (number | null)[] =>
    unique(sorted(ids, connectorKey), connectorKey);
  return {
    name: content.name,
    channels: {
      new_channel_source: content.channels.new_channel_source,
      new_channel_destination: content.channels.new_channel_destination,
      enabled: set(content.channels.enabled),
      disabled: set(content.channels.disabled),
      partial: unique(
        sorted(content.channels.partial, (p) => p.channel_id),
        (p) => p.channel_id,
      ).map((p) => ({
        channel_id: p.channel_id,
        enabled_connectors: ints(p.enabled_connectors),
        disabled_connectors: ints(p.disabled_connectors),
      })),
    },
    error_types: ENGINE_ALERT_ERROR_TYPES.filter((type) => content.error_types.includes(type)),
    pattern: content.pattern,
    actions: content.actions.map((a) => ({ kind: a.kind, recipient: a.recipient })),
    subject: content.subject,
    body: content.body,
  } as T;
}

/** The named fields whose value differs between two contents, in the fixed order. */
export function engineAlertChangedFields(
  before: EngineAlertStored,
  after: EngineAlertStored,
): EngineAlertField[] {
  const a = canonicalEngineAlertContent(before);
  const b = canonicalEngineAlertContent(after);
  return ENGINE_ALERT_FIELDS.filter(
    (field) => JSON.stringify(a[field]) !== JSON.stringify(b[field]),
  );
}

/** True when every channel is watched, also ones created later. */
export const engineAlertWatchesEvery = (channels: EngineAlertChannels): boolean =>
  channels.new_channel_source &&
  channels.new_channel_destination &&
  channels.disabled.length === 0 &&
  channels.partial.length === 0;

/** What is sealed into `commands.arguments.edits`, per tool. */
export const engineAlertUpdatePayloadSchema = z.strictObject({
  expectedDigest: sha256Hex,
  content: engineAlertContentSchema,
});
export const engineAlertSwitchPayloadSchema = z.strictObject({
  expectedDigest: sha256Hex,
  enabled: z.boolean(),
});
export const engineAlertCreatePayloadSchema = z.strictObject({
  content: engineAlertContentSchema,
});
export const canonicalEngineAlertEdit = (payload: {
  expectedDigest?: string;
  content?: EngineAlertContent;
  enabled?: boolean;
}): string =>
  JSON.stringify({
    ...(payload.expectedDigest === undefined ? {} : { expectedDigest: payload.expectedDigest }),
    ...(payload.content === undefined
      ? {}
      : { content: canonicalEngineAlertContent(payload.content) }),
    ...(payload.enabled === undefined ? {} : { enabled: payload.enabled }),
  });

/** The arguments of the signed frames. Strict, each of them. */
export const engineAlertBackupArgsSchema = z.strictObject({ engine_alert_id: uuid });
export const engineAlertUpdateArgsSchema = z.strictObject({
  engine_alert_id: uuid,
  content: engineAlertContentSchema,
  /** The digest of the read the person edited from. */
  expected_view_sha256: sha256Hex,
  /** The full digest of the person's backup made just before. */
  expected_sha256: sha256Hex,
});
export const engineAlertSetEnabledArgsSchema = z.strictObject({
  engine_alert_id: uuid,
  enabled: z.boolean(),
  expected_view_sha256: sha256Hex,
  expected_sha256: sha256Hex,
});
/** No `enabled`: a new alert is always created switched off. */
export const engineAlertCreateArgsSchema = z.strictObject({
  engine_alert_id: uuid,
  content: engineAlertContentSchema,
});
export const engineAlertRollbackArgsSchema = z.strictObject({
  engine_alert_id: uuid,
  /** The stored backup's text (engineAlertBackupText). */
  definition: z.string().min(2).max(2_097_152),
  /** The full digest of the person's backup made just before the rollback. */
  expected_sha256: sha256Hex,
});
export const engineAlertArgsSchemas = {
  [ENGINE_ALERT_UPDATE_TOOL]: engineAlertUpdateArgsSchema,
  [ENGINE_ALERT_SET_ENABLED_TOOL]: engineAlertSetEnabledArgsSchema,
  [ENGINE_ALERT_CREATE_TOOL]: engineAlertCreateArgsSchema,
  [ENGINE_ALERT_ROLLBACK_TOOL]: engineAlertRollbackArgsSchema,
} as const;

/** Names only, in a result: which fields the engine holds differently. */
export const engineAlertDifferNamesSchema = z
  .array(z.enum(ENGINE_ALERT_DIFFER_NAMES))
  .max(ENGINE_ALERT_DIFFER_NAMES.length);

export const EngineAlertParamsSchema = z.strictObject({
  orgId: z.string().uuid(),
  engineId: z.string().uuid(),
  alertId: z.string().uuid(),
});
const reason = z.string().trim().min(1).max(200);
const approvalRef = z.string().trim().min(1).max(160).optional();
const confirmed = { confirmDigest: sha256Hex, reason, approvalRef };

/** POST /orgs/:orgId/engines/:engineId/engine-alerts/:alertId/save/diff */
export const EngineAlertDiffRequestSchema = z.strictObject({
  content: engineAlertContentSchema,
  /** The `digest` of `read.engine_alert`. */
  expectedDigest: sha256Hex,
});
/** POST /orgs/:orgId/engines/:engineId/engine-alerts/:alertId/save */
export const EngineAlertSaveRequestSchema = EngineAlertDiffRequestSchema.extend(confirmed);
/** POST .../engine-alerts/:alertId/switch/diff */
export const EngineAlertSwitchDiffRequestSchema = z.strictObject({
  enabled: z.boolean(),
  expectedDigest: sha256Hex,
});
/** POST .../engine-alerts/:alertId/switch */
export const EngineAlertSwitchRequestSchema = EngineAlertSwitchDiffRequestSchema.extend(confirmed);
/** POST /orgs/:orgId/engines/:engineId/engine-alerts/create/diff */
export const EngineAlertCreateDiffRequestSchema = z.strictObject({
  content: engineAlertContentSchema,
});
/** POST /orgs/:orgId/engines/:engineId/engine-alerts/create */
export const EngineAlertCreateRequestSchema = EngineAlertCreateDiffRequestSchema.extend(confirmed);
/** POST .../engine-alerts/:alertId/rollback/diff */
export const EngineAlertRollbackDiffRequestSchema = z.strictObject({ backupId: z.string().uuid() });
/** POST .../engine-alerts/:alertId/rollback */
export const EngineAlertRollbackRequestSchema =
  EngineAlertRollbackDiffRequestSchema.extend(confirmed);

export type EngineAlertActionName = 'update' | 'set_enabled' | 'create' | 'rollback';

/**
 * What the person confirms, made by the server: who is told and what is watched, in plain
 * words. An engine user is named by the user name only; a channel by its name in Fivo.
 */
export interface EngineAlertConfirmation {
  recipients: {
    /** Each address, as the alert holds it. */
    addresses: string[];
    /** Each engine user, by user name. */
    users: string[];
    /** Each channel a message is written into, by name. */
    channels: string[];
    count: number;
  };
  watched: {
    /** True: every channel, also ones created later. */
    every: boolean;
    /** The watched channels by name; with `every`, empty. */
    channels: string[];
    /** One sentence for all of it. */
    sentence: string;
  };
  /** The error types in plain words; "Any error" is said in those words. */
  errorTypes: string[];
  /** One sentence for the recipients. */
  sentence: string;
}
export interface EngineAlertDiffResponse {
  kind: typeof ENGINE_ALERT_KIND;
  action: EngineAlertActionName;
  /** The names of the changed fields (`enabled` for a switch). Never a value. */
  changes: string[];
  /** Null only where nobody is told: a switch off, a rollback that leaves the alert off. */
  confirmation: EngineAlertConfirmation | null;
  /** Each its own sentence: the channel written into, the e-mail text, the mail server. */
  warnings: string[];
  /** Send this back: it confirms exactly this change with exactly these sentences. */
  confirmDigest: string;
}
export interface EngineAlertSaveResponse {
  commandId: string;
  /** The alert's id on the engine (made by the api for a new one). */
  alertId: string;
  /** Null for a create: nothing existed to back up. */
  backupId: string | null;
  status: 'succeeded' | 'failed' | 'pending';
  reason: string | null;
  summary: string;
  /** False only when it is certain that nothing was written to the engine. */
  mayHaveChanged: boolean;
  /** With `stored_differs`: the names of what the engine holds differently. */
  fields?: string[];
}

export const ENGINE_ALERT_NAME_TAKEN = 'name_taken';
export const ENGINE_ALERT_EXISTS = 'alert_exists';
export const ENGINE_ALERT_NOT_EDITABLE = 'alert_not_editable';

export const ENGINE_ALERT_WARNINGS = {
  email:
    'Alert e-mails can carry error text from messages. Every address must be allowed to receive it.',
  channel: (name: string): string => `Each alert writes a message into the channel ${name}.`,
  noMailServer: 'No mail server is set on this engine, so alert e-mails will not be sent.',
  mailUnknown: 'Fivo could not check whether a mail server is set on this engine.',
  properties: (count: number): string =>
    count === 1
      ? '1 further property is kept as it is.'
      : `${count} further properties are kept as they are.`,
  created:
    'A new alert is created switched off; switching it on asks for its own confirmation. Fivo cannot delete an alert: the way back is to switch it off.',
  everyChannel: 'every channel, also ones created later',
} as const;

/** An error type as a person reads it. */
export const engineAlertErrorTypeWords = (type: EngineAlertErrorType): string =>
  type === 'ANY' ? 'Any error' : type.charAt(0) + type.slice(1).toLowerCase().replace(/_/g, ' ');
