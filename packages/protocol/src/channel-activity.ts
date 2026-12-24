import { z } from 'zod';

const Id = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i, 'must be a UUID');
const Time = z.string().min(1);

// ---------------------------------------------------------------------------------------
// M27 U7: what every channel of one engine is doing now, from Fivo's own history tables
// (no engine call). Read as the caller under row-level security, like the channel list.
// Unknown is null, never 0: these values are read as evidence.
// ---------------------------------------------------------------------------------------

/** How exact a last-message time is: the counter table it was found in. */
export const LAST_MESSAGE_PRECISIONS = ['minute', 'hour', 'day'] as const;
/**
 * Why a 24 hour count is in doubt: a counter reset in the window (`reset`), a channel first
 * seen less than 24 hours ago (`young`), or an engine Fivo is not reading now or was not
 * reading when the window began (`unwatched`). An outage that began and ended inside the
 * window is no mark: the counters are cumulative, so nothing is lost and nothing added.
 */
export const ACTIVITY_WINDOW_MARKS = ['reset', 'young', 'unwatched'] as const;
export type ActivityWindowMark = (typeof ACTIVITY_WINDOW_MARKS)[number];
export const ACTIVITY_WINDOW_HOURS = 24;

export const ChannelActivitySchema = z.strictObject({
  /** Start of the newest bucket in which the channel received a message; null: none kept. */
  lastMessageAt: Time.nullable(),
  lastMessagePrecision: z.enum(LAST_MESSAGE_PRECISIONS).nullable(),
  /** The minute row was the first after a lost link: the message came at or before it. */
  lastMessageAfterGap: z.boolean(),
  /** Since when Fivo's history of the channel runs ("none since", never "never"). */
  historySince: Time,
  /** Sums of the last 24 hours; null when Fivo has never measured the channel. */
  received24h: z.number().int().nonnegative().nullable(),
  errored24h: z.number().int().nonnegative().nullable(),
  windowMarks: z.array(z.enum(ACTIVITY_WINDOW_MARKS)),
  /** When the channel entered its current state; null when not known (never the last check). */
  stateSince: Time.nullable(),
  /** Alerts that are firing or acknowledged; null when the caller may not read alerts. */
  alerts: z
    .strictObject({
      open: z.number().int().nonnegative(),
      highestSeverity: z.enum(['warning', 'critical']).nullable(),
      /** The open alert to look at first: highest severity, then newest. */
      firstAlertId: Id.nullable(),
    })
    .nullable(),
});
export type ChannelActivity = z.infer<typeof ChannelActivitySchema>;

export const EngineChannelActivityResponseSchema = z.strictObject({
  engineId: Id,
  /** The database's clock at the read: the end of the 24 hour window. */
  at: Time,
  windowHours: z.literal(ACTIVITY_WINDOW_HOURS),
  channels: z.array(ChannelActivitySchema.extend({ channelRowId: Id })),
});
export type EngineChannelActivityResponse = z.infer<typeof EngineChannelActivityResponseSchema>;
