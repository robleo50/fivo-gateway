/**
 * M40 slice 4 (openspec/changes/m40-pruning-limit): a person changes how long one channel keeps
 * its messages and their content.
 *
 * The command is the existing `channel.update`, issued by a person, with a form of arguments of its
 * own:
 *
 *   { channel_id, limits: { expected_revision, was: {...}, prune_errored, set: {...} } }
 *
 * The gateway edits the definition it has just read (engine-connector pruning-limits.ts): nothing of
 * a definition is in the frame or in the result. The three forms of `channel.update` are strict,
 * so none is ever read as another: an agent's update carries `definition` alone, a person's save
 * carries `restore_masks` too, this one carries `limits`.
 */
import { z } from 'zod';
import {
  CHANNEL_SAVE_TOOL,
  FORBIDDEN_CHARACTER,
  NUMBER_NOT_KEPT,
  SAVE_UNVERIFIED,
  STORED_DIFFERS,
} from './channel-save';
import { BACKUP_LIMITS, CHANGE_TIME_AHEAD, CHANGE_TIME_MISSING } from './engine-backups';

export const PRUNING_LIMIT_TOOL = CHANNEL_SAVE_TOOL;
/** The gateway feature the change and the count `older_than` need (GATEWAY_FEATURE_MINIMUMS). */
export const PRUNING_LIMIT_FEATURE = 'pruning_limit';

export const PRUNING_LIMIT_MIN_DAYS = 1;
export const PRUNING_LIMIT_MAX_DAYS = 3_650;

/** The limits of a channel in days; null: not set. */
export interface PruningLimits {
  messageDays: number | null;
  contentDays: number | null;
}

/** A limit as an engine may hold it: one Fivo would not set is still named. */
const heldDays = z.number().int().min(0).max(2_147_483_647).nullable();
const setDays = z.number().int().min(PRUNING_LIMIT_MIN_DAYS).max(PRUNING_LIMIT_MAX_DAYS).nullable();
const revision = z.number().int().min(0).max(2_147_483_647);
const uuid = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i)
  .transform((value) => value.toLowerCase());

export const samePruningLimits = (a: PruningLimits, b: PruningLimits): boolean =>
  a.messageDays === b.messageDays && a.contentDays === b.contentDays;

/** Why limits cannot be asked for. The api answers with the code, the form says the words. */
export const PRUNING_LIMIT_PROBLEMS = {
  no_changes: 'These are the limits the channel has now.',
  days_out_of_range: `A limit is ${PRUNING_LIMIT_MIN_DAYS} to 3,650 whole days.`,
  content_above_messages: 'Content cannot be kept longer than the messages it belongs to.',
  limit_not_removable:
    'A limit cannot be taken away here: the channel would keep patient data for ever. The ' +
    'channel’s own editor can do it.',
} as const;
export type PruningLimitProblem = keyof typeof PRUNING_LIMIT_PROBLEMS;

/**
 * The first reason these limits cannot be set; null when they can. A message limit is never taken
 * away. The content limit is, while a message limit stands: content then goes with its message.
 */
export function pruningLimitProblem(
  was: PruningLimits,
  set: PruningLimits,
): PruningLimitProblem | null {
  const outside = (days: number | null): boolean =>
    days !== null &&
    (!Number.isInteger(days) || days < PRUNING_LIMIT_MIN_DAYS || days > PRUNING_LIMIT_MAX_DAYS);
  if (outside(set.messageDays) || outside(set.contentDays)) return 'days_out_of_range';
  if (set.messageDays === null && was.messageDays !== null) return 'limit_not_removable';
  if (set.messageDays === null && set.contentDays === null && was.contentDays !== null) {
    return 'limit_not_removable';
  }
  if (set.messageDays !== null && set.contentDays !== null && set.contentDays > set.messageDays) {
    return 'content_above_messages';
  }
  return samePruningLimits(was, set) ? 'no_changes' : null;
}

/** What the change lowers: a number where there was none, or a smaller one. */
export function pruningLimitLowered(
  was: PruningLimits,
  set: PruningLimits,
): { messages: boolean; content: boolean } {
  const lower = (before: number | null, after: number | null): boolean =>
    after !== null && (before === null || after < before);
  return {
    messages: lower(was.messageDays, set.messageDays),
    content: lower(was.contentDays, set.contentDays),
  };
}

/** The arguments of the signed frame of a person's change of the limits. Strict. */
export const pruningLimitArgsSchema = z.strictObject({
  channel_id: uuid,
  limits: z
    .strictObject({
      /** The revision and the limits the person saw. Anything else on the engine: nothing is sent. */
      expected_revision: revision,
      was: z.strictObject({ message_days: heldDays, content_days: heldDays }),
      /**
       * The channel's "prune errored messages" the person's numbers rest on: it decides which
       * messages a limit deletes, and no revision shows a change of it. Another value on the
       * engine: nothing is sent. Null: the page did not know it, so it gave no number.
       */
      prune_errored: z.boolean().nullable(),
      set: z.strictObject({ message_days: setDays, content_days: setDays }),
    })
    .refine(({ was, set }) => pruningLimitProblem(fromWire(was), fromWire(set)) === null, {
      message: 'these limits cannot be set',
    }),
});
export type PruningLimitArgs = z.infer<typeof pruningLimitArgsSchema>;

interface WireLimits {
  message_days: number | null;
  content_days: number | null;
}
export const fromWireLimits = (limits: WireLimits): PruningLimits => ({
  messageDays: limits.message_days,
  contentDays: limits.content_days,
});
// A function declaration: the schema above uses it before this line runs.
function fromWire(limits: WireLimits): PruningLimits {
  return fromWireLimits(limits);
}
export const toWireLimits = (limits: PruningLimits): WireLimits => ({
  message_days: limits.messageDays,
  content_days: limits.contentDays,
});

/**
 * What the gateway's result carries, also a failed one: the limits the engine holds at the end when
 * they were read, and the two revisions. No definition and no value of one.
 */
export const pruningLimitResultSchema = z.object({
  pruning_limits: z.strictObject({
    held: z.strictObject({ message_days: heldDays, content_days: heldDays }).nullable(),
    revision_before: revision.nullable(),
    revision_after: revision.nullable(),
  }),
});
export type PruningLimitResult = z.infer<typeof pruningLimitResultSchema>;

// ---------------------------------------------------------------------------------------
// The ends, in fixed words.
// ---------------------------------------------------------------------------------------

/**
 * The engine holds another revision, other limits or another "prune errored messages" than the person
 * saw. Nothing was sent.
 */
export const LIMITS_MOVED = 'limits_moved';
/** The engine did not hold the asked limits after the save; the old ones stand again. */
export const LIMITS_PUT_BACK = 'limits_put_back';
export const LIMITS_PUT_BACK_FAILED = 'limits_put_back_failed';

const NOTHING = 'Nothing was saved.';

/**
 * Every failed end the gateway can answer and its words. "Nothing was saved" stands only on an
 * end where the engine took nothing: `PRUNING_LIMIT_MAY_HAVE_CHANGED` lists the others.
 */
export const PRUNING_LIMIT_ENDS = {
  [LIMITS_MOVED]: `The channel was changed on the engine since this page read it. ${NOTHING}`,
  [LIMITS_PUT_BACK]:
    'The engine did not hold the new limits after the save. The old limits are back.',
  [LIMITS_PUT_BACK_FAILED]:
    'The engine did not hold the new limits, and the old ones could not be put back. Look at the ' +
    'channel now.',
  [STORED_DIFFERS]:
    'Somebody else changed the channel at the same moment. Fivo wrote nothing more. Look at the ' +
    'channel now.',
  [SAVE_UNVERIFIED]:
    'Whether the limits were saved is not known. Read the engine again before you try once more.',
  [NUMBER_NOT_KEPT]:
    'This channel holds a number that Fivo cannot write back exactly as the engine has it. ' +
    `Change the limit in the engine’s own administrator. ${NOTHING}`,
  [FORBIDDEN_CHARACTER]: `The channel holds a control character that Fivo cannot send to the engine. ${NOTHING}`,
  [CHANGE_TIME_MISSING]: `The engine keeps no time of the last change for this channel and did not take the save. ${NOTHING}`,
  [CHANGE_TIME_AHEAD]:
    'The channel’s last change has a time ahead of the engine’s own clock, and the engine did ' +
    `not take the save. ${NOTHING}`,
  bad_definition: `The channel’s pruning settings are in a form that Fivo does not know. ${NOTHING}`,
  definition_too_large: `The channel is too large for Fivo to save. ${NOTHING}`,
  not_found: `The engine has no channel with this id any more. ${NOTHING}`,
  answer_too_large: `The channel is too large for Fivo to read. ${NOTHING}`,
  bad_answer: `The engine’s answer could not be read. ${NOTHING}`,
  engine_not_ready: `The gateway is not signed in to the engine. ${NOTHING}`,
  engine_error: `The engine could not be read, or it refused the save. ${NOTHING}`,
} as const satisfies Record<string, string>;
export type PruningLimitEnd = keyof typeof PRUNING_LIMIT_ENDS;

/** The ends after which the engine may hold something else than before the save. */
export const PRUNING_LIMIT_MAY_HAVE_CHANGED: readonly string[] = [
  LIMITS_PUT_BACK,
  LIMITS_PUT_BACK_FAILED,
  STORED_DIFFERS,
  SAVE_UNVERIFIED,
];

/** The refusals of the gateway's own checks: made before anything is read or sent. */
const REFUSED_BY_GATEWAY: readonly string[] = [
  'bad_signature',
  'malformed',
  'wrong_org',
  'wrong_gateway',
  'unknown_engine',
  'deadline_passed',
  'replayed',
  'tool_not_allowed',
  'controls_disabled',
  'bad_args',
  'renewal_running',
  'update_not_sent',
  'backup_key_missing',
  'cancelled',
];

const daysWords = (days: number): string =>
  `${days.toLocaleString('en-US')} ${days === 1 ? 'day' : 'days'}`;

/** "messages 60 days, content 30 days", as the end of a sentence. */
export function pruningLimitsWords(limits: PruningLimits): string {
  const messages = limits.messageDays === null ? 'no limit' : daysWords(limits.messageDays);
  const content =
    limits.contentDays === null
      ? limits.messageDays === null
        ? 'no limit'
        : 'as long as the message'
      : daysWords(limits.contentDays);
  return `messages ${messages}, content ${content}`;
}

export const pruningLimitSaved = (held: PruningLimits): string =>
  `Saved and checked on the engine: ${pruningLimitsWords(held)}.`;

/**
 * The words of a failed end. A code that is not known here says that the result is not known: never
 * that nothing was saved.
 */
export function pruningLimitFailure(code: string | null): string {
  if (code !== null && Object.hasOwn(PRUNING_LIMIT_ENDS, code)) {
    return PRUNING_LIMIT_ENDS[code as PruningLimitEnd];
  }
  if (code !== null && REFUSED_BY_GATEWAY.includes(code)) {
    return `The gateway did not take the change. ${NOTHING}`;
  }
  return PRUNING_LIMIT_ENDS[SAVE_UNVERIFIED];
}

// ---------------------------------------------------------------------------------------
// The person's route and what the page needs to offer the change.
// ---------------------------------------------------------------------------------------

const limitsOf = (days: typeof heldDays) =>
  z.strictObject({ messageDays: days, contentDays: days });

/**
 * POST /orgs/:orgId/engines/:engineId/channels/:channelRowId/pruning-limit. The bounds of `set` are
 * checked by the domain, which names the reason.
 */
export const PruningLimitRequestSchema = z.strictObject({
  was: limitsOf(heldDays),
  /**
   * "Prune errored messages" as the page's numbers were made with it; null: the page did not know
   * it. Required: a request without it is refused, never read as null.
   */
  pruneErrored: z.boolean().nullable(),
  set: limitsOf(heldDays),
  expectedRevision: revision,
  reason: z.string().trim().min(1).max(BACKUP_LIMITS.maxReasonChars),
  /** The customer's written approval (D-51): required on an engine that is not a test engine. */
  approvalRef: z.string().trim().min(1).max(160).optional(),
  /** The tick "These messages may be deleted": required when a limit is lowered. */
  deletes: z.boolean(),
});
export type PruningLimitRequest = z.infer<typeof PruningLimitRequestSchema>;

export interface PruningLimitResponse {
  commandId: string;
  /** The backup of the channel as it was just before. */
  backupId: string;
  /** `pending`: no answer in time. What the engine holds is not known. */
  status: 'succeeded' | 'failed' | 'pending';
  reason: string | null;
  summary: string;
  /** What the engine held when the gateway last read it for this change; null: not read. */
  held: PruningLimits | null;
  revision: number | null;
}

/** Why the panel does not offer the change to a person who may otherwise make it. */
export const PRUNING_LIMIT_BLOCKS = [
  'controls_off',
  'gateway_too_old',
  'map_changes_off',
  'limits_not_known',
] as const;
export type PruningLimitBlock = (typeof PRUNING_LIMIT_BLOCKS)[number];

export const PRUNING_LIMIT_BLOCK_WORDS: Record<PruningLimitBlock, string> = {
  controls_off: 'The limit cannot be changed here: channel controls are off for this engine.',
  gateway_too_old: 'The limit cannot be changed here: the gateway of this engine needs an update.',
  map_changes_off:
    'The limit cannot be changed here: changes from the map are off for this engine.',
  limits_not_known:
    'The limit cannot be changed here now: Fivo has not read the limits of this channel in the last day.',
};

/** What the page needs for one channel; the whole is null for a person who may not change it. */
export const PruningLimitOfferSchema = z.strictObject({
  blocked: z.enum(PRUNING_LIMIT_BLOCKS).nullable(),
  /** With `map_changes_off`: whether this person may turn the switch. */
  maySwitch: z.boolean(),
  /** The channel's revision as Fivo last read it. */
  revision: revision.nullable(),
  /** A customer engine: the change needs the reference of the written approval. */
  approvalNeeded: z.boolean(),
});
export type PruningLimitOffer = z.infer<typeof PruningLimitOfferSchema>;

/** Always beside a lower limit. */
export const PRUNING_LIMIT_NO_WAY_BACK =
  'Fivo’s backup holds the channel, not its messages. Deleted messages cannot be brought back.';
/** Under the form, for every change. */
export const PRUNING_LIMIT_HOW =
  'Fivo backs up the channel first and checks the new limit on the engine after saving. The channel keeps running.';
/** After `pruningLimitSaved`: the page's own limits come from the reading of the channels. */
export const PRUNING_LIMIT_LATER = 'This page shows it after the next reading of the channels.';
