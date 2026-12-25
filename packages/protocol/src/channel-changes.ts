/**
 * M17 F9 part one: the saved changes of an engine's channels over time
 * (openspec/changes/m17-change-history/design.md). Read from the stored versions when asked,
 * never stored again. A person is named only from stored facts; everything else says that
 * the person is not known. No answer carries a channel definition: a comparison is the
 * masked one the backups already give (D-86).
 */
import { z } from 'zod';

const Id = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i, 'must be a UUID');
const IsoTime = z.iso.datetime();
const Count = z.number().int().nonnegative();
const Name = z.string().max(255);

export const CHANNEL_CHANGE_LIMITS = {
  /** The most channels one answer for people lists (design decision 7). */
  maxChannels: 200,
  /** The most changes one answer for people lists. */
  maxChanges: 2000,
  /** The period when none is given, in days. */
  defaultDays: 30,
  /** The longest period, in days. */
  maxDays: 400,
} as const;

/** The most characters of `who.text`. The domain cuts the names of the sentence to fit it. */
export const CHANNEL_CHANGE_WHO_TEXT_MAX = 700;

/**
 * Who saved a version, from stored facts only:
 *  - `fivo_command`: a stored Fivo command that succeeded wrote exactly this version;
 *  - `engine_user`: the engine's user with that number;
 *  - `shared_account`: that user is marked a service account, or is the engine's default
 *    `admin`: an account, not a person;
 *  - `gateway_account`: Fivo's own account on the engine, and no stored command made it;
 *  - `unlisted_user`: a number Fivo has no name for (the engine's user list may never have been read);
 *  - `not_recorded`: the engine gave no number.
 */
export const CHANNEL_CHANGE_WHO_KINDS = [
  'fivo_command',
  'engine_user',
  'shared_account',
  'gateway_account',
  'unlisted_user',
  'not_recorded',
] as const;
export type ChannelChangeWhoKind = (typeof CHANNEL_CHANGE_WHO_KINDS)[number];

export const CHANNEL_CHANGE_SHARED_REASONS = ['service_account', 'default_admin'] as const;

/** The two commands that write a channel version through Fivo. */
export const CHANNEL_CHANGE_COMMAND_TOOLS = ['channel.update', 'channel.rollback'] as const;

export const ChannelChangeWhoSchema = z.strictObject({
  kind: z.enum(CHANNEL_CHANGE_WHO_KINDS),
  /** The same fact as a sentence, for a list. Never a guess. */
  text: z.string().max(CHANNEL_CHANGE_WHO_TEXT_MAX),
  /** The engine's user of the stored number; null: no number, or the list does not hold it. */
  engineUser: z
    .strictObject({
      number: Count,
      username: Name,
      name: z.string().max(520).nullable(),
      /** True: a later user list of the engine no longer holds the user. */
      removed: z.boolean(),
    })
    .nullable(),
  /** The number as stored, also when the list does not hold it. */
  engineUserNumber: Count.nullable(),
  sharedReason: z.enum(CHANNEL_CHANGE_SHARED_REASONS).nullable(),
  command: z
    .strictObject({
      commandId: Id,
      tool: z.enum(CHANNEL_CHANGE_COMMAND_TOOLS),
      agentId: Id.nullable(),
      agentName: Name.nullable(),
      userId: Id.nullable(),
      /** A person's name: for people only, null in an agent's answer. */
      userName: Name.nullable(),
      /** Who approved an agent's change; null: no stored row says it. */
      approverUserId: Id.nullable(),
      approverName: Name.nullable(),
    })
    .nullable(),
});
export type ChannelChangeWho = z.infer<typeof ChannelChangeWhoSchema>;

export const ChannelSavedChangeSchema = z.strictObject({
  /** The id of the stored version row. */
  id: Id,
  channelRowId: Id,
  channelName: Name,
  /** The channel's id on the engine. */
  mirthChannelId: Name,
  group: z.strictObject({ id: Name, name: Name.nullable() }).nullable(),
  revision: Count,
  /** The version Fivo saw before this one. */
  previousRevision: Count,
  /** Versions between the two that Fivo never saw (5 then 8: 2). */
  versionsNotSeen: Count,
  /** Where the change stands in time. */
  at: IsoTime,
  /** `saved`: the engine's own time of the save. `seen`: only when Fivo saw it; the save was earlier. */
  atKind: z.enum(['saved', 'seen']),
  firstSeenAt: IsoTime,
  /** The stored copy of each version, for fivo_compare_backups; null: no copy was kept. */
  backupId: Id.nullable(),
  previousBackupId: Id.nullable(),
  who: ChannelChangeWhoSchema,
});
export type ChannelSavedChange = z.infer<typeof ChannelSavedChangeSchema>;

/** One channel with a change in the period, and when Fivo first saw it. */
export const ChannelChangeChannelSchema = z.strictObject({
  channelRowId: Id,
  name: Name,
  mirthChannelId: Name,
  group: z.strictObject({ id: Name, name: Name.nullable() }).nullable(),
  /** True: the engine no longer lists the channel. */
  removed: z.boolean(),
  /** The first sighting: not a change. Null: the row of it is not stored. */
  firstSeen: z.strictObject({ revision: Count, at: IsoTime }).nullable(),
});
export type ChannelChangeChannel = z.infer<typeof ChannelChangeChannelSchema>;

/** An alert on a channel of the engine in the period: a mark on the line, never a cause. */
export const ChannelChangeAlertSchema = z.strictObject({
  id: Id,
  channelRowId: Id,
  at: IsoTime,
  kind: z.string().max(64),
  severity: z.string().max(32),
});
export type ChannelChangeAlert = z.infer<typeof ChannelChangeAlertSchema>;

export const CHANNEL_CHANGE_ALERT_NOTE =
  'An alert near a change is not proof that the change caused it: timing is no proof of the cause.';

/** GET /orgs/:orgId/compliance/changes/engines/:engineId. */
export const ChannelChangeHistoryQuerySchema = z.strictObject({
  from: IsoTime.optional(),
  to: IsoTime.optional(),
});
export const ChannelChangeHistoryResponseSchema = z.strictObject({
  serverTime: IsoTime,
  engineId: Id,
  from: IsoTime,
  to: IsoTime,
  /** Newest first. */
  changes: z.array(ChannelSavedChangeSchema).max(CHANNEL_CHANGE_LIMITS.maxChanges),
  channels: z.array(ChannelChangeChannelSchema).max(CHANNEL_CHANGE_LIMITS.maxChannels),
  alerts: z.array(ChannelChangeAlertSchema).max(CHANNEL_CHANGE_LIMITS.maxChanges),
  alertNote: z.string(),
  /** True: a limit was reached; a filter or a shorter period shows the rest. */
  truncated: z.boolean(),
  /** True: more alerts of the shown channels fell in the period than one answer holds. */
  alertsTruncated: z.boolean(),
});
export type ChannelChangeHistoryResponse = z.infer<typeof ChannelChangeHistoryResponseSchema>;

export const ChannelVersionParamsSchema = z.object({
  orgId: Id,
  engineId: Id,
  channelRowId: Id,
  revision: z.coerce.number().int().min(0).max(2147483647),
});

/** Why two versions cannot be compared. A normal answer, not an error. */
export const CHANNEL_COMPARISON_REASONS = [
  /** The first version Fivo saw: there is none before it. */
  'first_seen',
  'no_copy_of_this_version',
  'no_copy_of_previous_version',
  'no_copy_of_either_version',
  /** A stored copy could not be opened (no key, another key, a damaged copy). */
  'copy_not_readable',
] as const;
export type ChannelComparisonReason = (typeof CHANNEL_COMPARISON_REASONS)[number];

const Line = z.strictObject({ op: z.enum(['+', '-']), text: z.string() });
/** The masked comparison of the backups (engine-connector `DefinitionComparison`). */
export const MaskedComparisonSchema = z.strictObject({
  kind: z.enum(['channel', 'code_template']),
  identical: z.boolean(),
  details: z.array(z.strictObject({ field: z.string(), before: z.unknown(), after: z.unknown() })),
  code: z.array(
    z.strictObject({
      location: z.string(),
      change: z.enum(['added', 'removed', 'changed']),
      lines_added: Count,
      lines_removed: Count,
      lines: z.array(Line),
      truncated: z.boolean(),
    }),
  ),
  changed_paths: z.array(z.string()),
  truncated: z.boolean(),
});
export type MaskedComparison = z.infer<typeof MaskedComparisonSchema>;

/** GET .../changes/engines/:engineId/channels/:channelRowId/versions/:revision/comparison. */
export const ChannelVersionComparisonResponseSchema = z.strictObject({
  channelRowId: Id,
  revision: Count,
  /** The version before it that Fivo saw; null: this is the first one. */
  previousRevision: Count.nullable(),
  /** Versions between the two that Fivo never saw: the comparison spans them. */
  versionsNotSeen: Count,
  compared: z.boolean(),
  reason: z.enum(CHANNEL_COMPARISON_REASONS).nullable(),
  comparison: MaskedComparisonSchema.nullable(),
});
export type ChannelVersionComparisonResponse = z.infer<
  typeof ChannelVersionComparisonResponseSchema
>;

// ---------------------------------------------------------------------------------------
// M33 C5: the saves of all engines the caller sees, paged (docs/design/m33-compliance-pages.md,
// "Changes: explain"). The engine's route above stays as it is.
// ---------------------------------------------------------------------------------------

export const ORG_CHANNEL_CHANGE_LIMITS = {
  /** Saves of one page when none is asked for, and the most one page holds. */
  defaultPage: 50,
  maxPage: 200,
  /** The most choices of "changed by", of groups and of engines one answer lists. */
  maxChoices: 200,
  /** The longest channel name search. */
  maxSearch: 100,
} as const;

/** The kinds of `who` that name no person: an account more than one may use, or nothing. */
export const CHANNEL_CHANGE_NO_PERSON_KINDS = [
  'shared_account',
  'gateway_account',
  'unlisted_user',
  'not_recorded',
] as const satisfies readonly ChannelChangeWhoKind[];

/**
 * A choice of "changed by": `user:<id of the engine's user row>`, `agent:<agent id>` or
 * `person:<Fivo user id>`. Saves without a recorded person have no key: `noPerson` finds them.
 */
const WhoKey = z
  .string()
  .regex(
    /^(user|agent|person):[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
    'must be a key of the answer’s people',
  );

/** GET /orgs/:orgId/compliance/changes. */
export const OrgChannelChangesQuerySchema = z.strictObject({
  from: IsoTime.optional(),
  to: IsoTime.optional(),
  /** One engine; all the caller sees when absent. */
  engine: Id.optional(),
  /** A channel group by its id on the engine, or `none` for channels in no group. */
  group: z.string().min(1).max(255).optional(),
  /** A key of `people`. */
  who: WhoKey.optional(),
  /** Part of a channel name or of its id on the engine. */
  q: z.string().max(ORG_CHANNEL_CHANGE_LIMITS.maxSearch).optional(),
  /** Only saves without a recorded person. */
  noPerson: z.enum(['true']).optional(),
  cursor: z.string().max(200).optional(),
  limit: z.coerce.number().int().min(1).max(ORG_CHANNEL_CHANGE_LIMITS.maxPage).optional(),
});
export type OrgChannelChangesQuery = z.infer<typeof OrgChannelChangesQuerySchema>;

export const OrgChannelSavedChangeSchema = ChannelSavedChangeSchema.extend({
  engineId: Id,
  engineName: Name,
  /** True: the engine was retired. Its saves stay in the list. */
  engineRetired: z.boolean(),
  /** True: the engine no longer lists the channel. */
  channelRemoved: z.boolean(),
});
export type OrgChannelSavedChange = z.infer<typeof OrgChannelSavedChangeSchema>;

export const OrgChannelChangesResponseSchema = z.strictObject({
  serverTime: IsoTime,
  from: IsoTime,
  to: IsoTime,
  /** Newest first; one page. */
  changes: z.array(OrgChannelSavedChangeSchema).max(ORG_CHANNEL_CHANGE_LIMITS.maxPage),
  /** Null: this was the last page. */
  nextCursor: z.string().nullable(),
  /** Saves under all the filters of the call, whatever the page. */
  total: Count,
  /** Saves without a recorded person under the same filters, `noPerson` left aside. */
  withoutPerson: Count,
  /** Every engine the caller sees, retired ones too: the choices of the engine filter. */
  engines: z
    .array(z.strictObject({ id: Id, name: Name, retired: z.boolean() }))
    .max(ORG_CHANNEL_CHANGE_LIMITS.maxChoices),
  /** The groups of the channels saved in the period (and on the engine, when one is given). */
  groups: z
    .array(z.strictObject({ id: Name, name: Name.nullable() }).nullable())
    .max(ORG_CHANNEL_CHANGE_LIMITS.maxChoices),
  /** Who is named by the saves of the period (and of the engine): the choices of "changed by". */
  people: z
    .array(z.strictObject({ key: WhoKey, label: z.string().max(CHANNEL_CHANGE_WHO_TEXT_MAX) }))
    .max(ORG_CHANNEL_CHANGE_LIMITS.maxChoices),
  /** True: more engines, groups or people exist than one answer lists as choices. */
  choicesTruncated: z.boolean(),
});
export type OrgChannelChangesResponse = z.infer<typeof OrgChannelChangesResponseSchema>;
