/**
 * M40 slice 2 (openspec/changes/m40-database-tab, design.md section 2): the answers Fivo works out
 * from the stored facts of an engine's own database, as the page and `fivo_engine_database` both get
 * them, and the words for each, so page and tool say the same.
 *
 * Nothing here is stored: packages/domain engine-database-answers.ts works it out when it is read.
 * "Not known" is an answer of its own with its reason. It is never a zero, and an empty list of what
 * needs attention stands beside the list of the facts that are missing.
 */
import { z } from 'zod';
import {
  DATABASE_DRIVE_HOLDS,
  DATABASE_DRIVE_PATTERN,
  DATABASE_ERROR_CODES,
  DATABASE_MAX_DRIVES,
  DATABASE_PRUNE_GRACE_DAYS,
} from './engine-database';
import {
  compareEngineVersions,
  engineProductOfFamily,
  parseEngineVersion,
} from './supported-engine-versions';

const Uuid = z.uuid();
const IsoTime = z.iso.datetime();
const Day = z.string().regex(/^\d{4}-\d{2}-\d{2}$/);
const count = z.number().int().nonnegative();
const big = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER);
const signed = z.number().int().min(-Number.MAX_SAFE_INTEGER).max(Number.MAX_SAFE_INTEGER);

// ---------------------------------------------------------------------------------------------
// The answer per channel about pruning

export const PRUNING_ANSWERS = [
  'no_messages',
  'not_known',
  'no_limit',
  'content_only',
  'behind',
  'working',
] as const;
export type PruningAnswer = (typeof PRUNING_ANSWERS)[number];

/** Why the answer is not known. */
export const PRUNING_NOT_KNOWN = [
  'oldest_not_read',
  'oldest_old',
  'limits_not_read',
  'limits_old',
] as const;
export type PruningNotKnown = (typeof PRUNING_NOT_KNOWN)[number];

/** Which case a channel that is behind is, from the newest count. */
export const PRUNING_REASONS = [
  /** At least one of the counted messages is one the pruner removes by its rule. */
  'could_remove',
  /** Every counted message is one the pruner leaves by its rule. */
  'leaves',
  /** The count, by the date the pruner compares, found none. */
  'none_counted',
  /** Counted, on an engine version the pruner's rule was not tried on: only what was counted. */
  'counts_only',
  'not_known',
] as const;
export type PruningReason = (typeof PRUNING_REASONS)[number];

/** Why the reason is not known. It never changes the answer. */
export const PRUNING_REASON_NOT_KNOWN = [
  'not_counted',
  'limits_not_known',
  'not_reached',
  'not_granted',
  'failed',
  /** The newest count is older than 14 hours. */
  'count_old',
  /** It was made with another limit, or another "prune errored messages", than the stored one. */
  'limit_changed',
] as const;
export type PruningReasonNotKnown = (typeof PRUNING_REASON_NOT_KNOWN)[number];

export const PruningReasonSchema = z.strictObject({
  kind: z.enum(PRUNING_REASONS),
  notKnown: z.enum(PRUNING_REASON_NOT_KNOWN).nullable(),
  /** When the messages were counted. The numbers are as old as this says. */
  countedAt: IsoTime.nullable(),
  /** Messages past the limit and the two days of grace; `capped`: at least this many. */
  pastLimit: count.nullable(),
  capped: z.boolean().nullable(),
  /** What the pruner could remove by its rule, and what it leaves. Null where the rule is not proven. */
  removable: count.nullable(),
  left: count.nullable(),
  /** Of the messages past the limit. THESE THREE OVERLAP and are never added up. */
  withError: count.nullable(),
  queued: count.nullable(),
  unfinished: count.nullable(),
});
export type PruningReasonView = z.infer<typeof PruningReasonSchema>;

export const ChannelPruningSchema = z.strictObject({
  answer: z.enum(PRUNING_ANSWERS),
  notKnown: z.enum(PRUNING_NOT_KNOWN).nullable(),
  /** The channel's limits in days as Fivo last read them; null: not set, or not known. */
  messageDays: count.nullable(),
  contentDays: count.nullable(),
  /** "Prune errored messages"; null when the limits are not known. */
  pruneErrored: z.boolean().nullable(),
  limitsAt: IsoTime.nullable(),
  /** Only for `behind`. */
  reason: PruningReasonSchema.nullable(),
});
export type ChannelPruning = z.infer<typeof ChannelPruningSchema>;

export const PRUNING_ANSWER_WORDS: Record<PruningAnswer, { title: string; meaning: string }> = {
  no_messages: { title: 'No messages', meaning: 'The channel stores no message.' },
  not_known: {
    title: 'Not known',
    meaning:
      'Fivo has no current reading of the oldest message or of the channel’s limits, so it does not say whether pruning works.',
  },
  no_limit: {
    title: 'No limit',
    meaning: 'The channel has no pruning limit: its messages and their content stay for ever.',
  },
  content_only: {
    title: 'Content only',
    meaning:
      'Only a content limit is set: the message records stay for ever. Whether content is removed on time is not read.',
  },
  behind: {
    title: 'Not keeping up',
    meaning: `Messages older than the message limit plus ${DATABASE_PRUNE_GRACE_DAYS} days are still stored.`,
  },
  working: {
    title: 'Working',
    meaning: `The oldest message is within the message limit plus ${DATABASE_PRUNE_GRACE_DAYS} days. Whether content is removed on time is not read.`,
  },
};

export const PRUNING_NOT_KNOWN_WORDS: Record<PruningNotKnown, string> = {
  oldest_not_read: 'The oldest message has not been read.',
  oldest_old: 'The oldest message was last read more than three hours ago.',
  limits_not_read: 'Fivo has not read this channel’s limits.',
  limits_old: 'This channel’s limits were last read more than a day ago.',
};

const REASON_NOT_KNOWN_WORDS: Record<PruningReasonNotKnown, string> = {
  not_counted: 'The messages past the limit have not been counted yet.',
  limits_not_known:
    'The messages past the limit were not counted: the gateway did not know this channel’s limits.',
  not_reached: 'The count of the messages past the limit did not finish in its time.',
  not_granted: 'The login may not read what the count of the messages past the limit needs.',
  failed: 'The count of the messages past the limit failed.',
  count_old: 'The newest count of the messages past the limit is older than 14 hours.',
  limit_changed:
    'The newest count was made with other pruning settings than the channel has now. It is not known until the next reading.',
};

const n = (value: number): string => value.toLocaleString('en-US');
const messages = (value: number, capped = false): string =>
  `${capped ? 'at least ' : ''}${n(value)} ${value === 1 && !capped ? 'message' : 'messages'}`;

/**
 * Why a channel is behind, one sentence each. The numbers of messages with an error, queued and
 * never finished overlap, so each is a sentence of its own and no text reads as a sum. The time of
 * the count (`countedAt`) is said beside them.
 */
export function pruningReasonWords(reason: PruningReasonView): string[] {
  if (reason.kind === 'not_known') {
    return [`Why is not known. ${REASON_NOT_KNOWN_WORDS[reason.notKnown ?? 'not_counted']}`];
  }
  if (reason.kind === 'none_counted') {
    return [
      'The newest count, by the date the pruner compares, found no message past the limit. The oldest message has an older date.',
    ];
  }
  const capped = reason.capped === true;
  const past = reason.pastLimit ?? 0;
  const words = [
    `${messages(past, capped)} past the limit${capped ? '; the count stops there, and the numbers below are of these' : ''}.`,
  ];
  if ((reason.removable ?? 0) > 0) {
    words.push(
      `The pruner could remove ${messages(reason.removable ?? 0)}: it does not run, or not often enough.`,
    );
  }
  if ((reason.left ?? 0) > 0) words.push(`The pruner leaves ${messages(reason.left ?? 0)}.`);
  const parts: [number | null, string][] = [
    [reason.withError, 'an error'],
    [reason.queued, 'a queued destination'],
  ];
  for (const [value, what] of parts) {
    if ((value ?? 0) > 0) {
      words.push(`${messages(value ?? 0)} past the limit ${value === 1 ? 'has' : 'have'} ${what}.`);
    }
  }
  if ((reason.unfinished ?? 0) > 0) {
    words.push(`${messages(reason.unfinished ?? 0)} past the limit never finished.`);
  }
  return words;
}

/** The engines the trial of the pruner covered (design.md, 2026-12-30), and no other version. */
const PRUNER_TRIED = [
  { product: 'mirth', version: '4.5.2', name: 'Mirth Connect 4.5.2' },
  { product: 'oie', version: '4.7.0', name: 'OIE 4.7.0' },
] as const;

/** What the pruner leaves by its rule; null for an engine version it was not tried on. */
export function prunerRuleWords(
  family: string | null | undefined,
  version: string | null | undefined,
): string | null {
  const read = parseEngineVersion(version ?? '');
  const product = engineProductOfFamily(family);
  const tried = PRUNER_TRIED.find(
    (entry) =>
      entry.product === product &&
      read !== null &&
      compareEngineVersions(read, parseEngineVersion(entry.version) ?? []) === 0,
  );
  return tried === undefined
    ? null
    : `The pruner of ${tried.name} leaves messages that are queued or never finished, and messages with an error while “prune errored messages” is off for this channel. It leaves their content too.`;
}

// ---------------------------------------------------------------------------------------------
// Growth

/** The growth of the whole database over a number of days. */
export const DatabaseGrowthSchema = z.strictObject({
  /** The stored day it is compared with, and the bytes of that day. Null: not known yet. */
  beforeDay: Day.nullable(),
  bytesBefore: big.nullable(),
  growthBytes: signed.nullable(),
  /** While it is not known: the first day it can be. Null when there is no reading at all. */
  knownFrom: Day.nullable(),
});
export type DatabaseGrowth = z.infer<typeof DatabaseGrowthSchema>;

export const DatabaseSizeSchema = z.strictObject({
  /** The newest reading of the whole database's size and its time. */
  bytes: big.nullable(),
  at: IsoTime.nullable(),
  days7: DatabaseGrowthSchema,
  days30: DatabaseGrowthSchema,
});
export type DatabaseSize = z.infer<typeof DatabaseSizeSchema>;

// ---------------------------------------------------------------------------------------------
// Free space and the time until the disk is full

export const FULL_STATES = ['days', 'over_five_years', 'not_growing', 'not_known'] as const;
export const FULL_NOT_KNOWN = [
  /** Fewer than seven days between the readings: `knownFrom` says when it can be known. */
  'too_early',
  /** One of the database's drives could not be read, and that one could be full first. */
  'drive_not_read',
  /** There is no free space to work from. */
  'no_free_space',
] as const;
export const TimeUntilFullSchema = z.strictObject({
  state: z.enum(FULL_STATES),
  notKnown: z.enum(FULL_NOT_KNOWN).nullable(),
  /** Whole days left, rounded down. Only for `days`. */
  days: count.nullable(),
  /** What the used space grew by a day, and over how many days that was measured. */
  growthBytesPerDay: signed.nullable(),
  measuredDays: z.number().nonnegative().nullable(),
  knownFrom: Day.nullable(),
});
export type TimeUntilFull = z.infer<typeof TimeUntilFullSchema>;

export const DISK_SOURCES = ['read', 'typed', 'none'] as const;
export const DISK_NOT_KNOWN = [
  'not_read',
  'failed',
  'old',
  /** The size an admin typed is smaller than the database is now. */
  'typed_too_small',
  /** A size is typed, and there is no current size of the database to take from it. */
  'database_size_old',
] as const;

export const DatabaseDiskSchema = z.strictObject({
  /** `read` by the gateway; `typed` by an admin, other files on the disk not counted; `none`. */
  source: z.enum(DISK_SOURCES),
  /** Why there is no free space; `code` is the gateway's own when the reading failed. */
  notKnown: z.enum(DISK_NOT_KNOWN).nullable(),
  code: z.enum(DATABASE_ERROR_CODES).nullable(),
  at: IsoTime.nullable(),
  /** False: a drive of the database could not be read. Null when nothing was read. */
  complete: z.boolean().nullable(),
  drives: z
    .array(
      z.strictObject({
        /** Tells drives apart; never a path or a name. */
        drive: z.string().regex(DATABASE_DRIVE_PATTERN),
        holds: z.array(z.enum(DATABASE_DRIVE_HOLDS)),
        freeBytes: big,
        totalBytes: big,
        full: TimeUntilFullSchema,
      }),
    )
    .max(DATABASE_MAX_DRIVES),
  /** The size an admin typed, kept also while the gateway reads the drives itself. */
  typedBytes: big.nullable(),
  typedAt: IsoTime.nullable(),
  /** Of the typed size: what is left of it beside the database. Only for `typed`. */
  typedFreeBytes: big.nullable(),
  /** The drive that is full first is the answer; `fullDrive` names it, null for a typed size. */
  full: TimeUntilFullSchema,
  fullDrive: z.string().regex(DATABASE_DRIVE_PATTERN).nullable(),
});
export type DatabaseDiskView = z.infer<typeof DatabaseDiskSchema>;

/** The days the time until full is measured over, and today. */
export const DISK_READINGS_MAX = 31;
/**
 * M40 slice 3, the page only: the readings `disk.full` was measured from, the oldest first, for the
 * page's chart. Taken out of the function that works the answer out, so that the two never differ.
 */
export const DiskReadingsSchema = z.strictObject({
  /** The drive they are of; null for a typed size, and when there is no reading. */
  drive: z.string().regex(DATABASE_DRIVE_PATTERN).nullable(),
  /** Empty when there is no free space to say, or no drive that is the answer. */
  readings: z
    .array(z.strictObject({ at: IsoTime, usedBytes: big, totalBytes: big }))
    .max(DISK_READINGS_MAX),
});
export type DiskReadings = z.infer<typeof DiskReadingsSchema>;

const UNITS = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'] as const;
/** Bytes in the largest unit that keeps a whole part: "512 B", "1.5 GB", "160 GB". */
export function bytesWords(bytes: number): string {
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < UNITS.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${unit === 0 ? value : value.toFixed(1).replace(/\.0$/, '')} ${UNITS[unit]}`;
}

/** The time until full in a sentence. */
export function timeUntilFullWords(full: TimeUntilFull): string {
  switch (full.state) {
    case 'days':
      return `Full in about ${n(full.days ?? 0)} ${full.days === 1 ? 'day' : 'days'} at the present growth.`;
    case 'over_five_years':
      return 'Full in more than 5 years at the present growth.';
    case 'not_growing':
      return 'The used space is not growing.';
    case 'not_known':
      return full.notKnown === 'too_early' && full.knownFrom !== null
        ? `The time until full is not known yet: it needs readings seven days apart, from ${full.knownFrom} on.`
        : full.notKnown === 'drive_not_read'
          ? 'The time until full is not known: one of the database’s drives could not be read, and that one could be full first.'
          : 'The time until full is not known.';
  }
}

/** Where the free space comes from. A typed size is never shown as read. */
export function diskSourceWords(disk: DatabaseDiskView): string {
  if (disk.source === 'read') return 'Read by the gateway on the database’s machine.';
  if (disk.source === 'typed') {
    return `${bytesWords(disk.typedBytes ?? 0)}, typed by an admin. Other files on the disk are not counted.`;
  }
  switch (disk.notKnown) {
    case 'typed_too_small':
      return 'The free space is not known: the size an admin typed is smaller than the database is now.';
    case 'database_size_old':
      return 'The free space is not known: there is no current size of the database to take from the size an admin typed.';
    case 'old':
      return 'The free space is not known: the drives were last read more than three hours ago.';
    case 'failed':
      return disk.code === 'not_same_machine'
        ? 'The free space is not known: the database is not on the gateway’s machine.'
        : 'The free space is not known: the gateway could not read the drives.';
    default:
      return 'The free space is not known: the drives have not been read.';
  }
}

// ---------------------------------------------------------------------------------------------
// Needs attention

export const ATTENTION_LEVELS = ['urgent', 'check'] as const;
export type AttentionLevel = (typeof ATTENTION_LEVELS)[number];
/** Heaviest first: the order inside one level. */
export const ATTENTION_CODES = [
  'disk',
  'queue_waiting',
  'sessions_blocked',
  'connections_near_limit',
  'channels_behind',
  'channels_no_limit',
  'channels_not_granted',
  'roles_no_effect',
] as const;
export type AttentionCode = (typeof ATTENTION_CODES)[number];
export const ATTENTION_NUMBERS = [
  'oldest_minutes',
  'urgent_channels',
  'days_left',
  'free_bytes',
  'total_bytes',
  'stored_bytes',
  'channels_size_not_known',
  'channels_could_remove',
  'channels_reason_not_known',
  'blocked_sessions',
  'longest_wait_seconds',
  'used_server',
  'max_connections',
  'used_database',
  'database_limit',
] as const;
/** Channels named in one entry; `channels` says how many there are. */
export const ATTENTION_CHANNELS_MAX = 5;

const AttentionChannelSchema = z.strictObject({
  channelId: Uuid,
  channelRowId: Uuid.nullable(),
  /**
   * What the channels are ordered by, the largest first: minutes waited (`queue_waiting`), messages
   * past the limit (`channels_behind`), stored bytes (`channels_no_limit`). Null: not known.
   */
  amount: big.nullable(),
});
const attentionFields = {
  code: z.enum(ATTENTION_CODES),
  level: z.enum(ATTENTION_LEVELS),
  /** The oldest fact the entry rests on. */
  at: IsoTime,
  /** How many channels it is about; null for an entry that is about no channel. */
  channels: count.nullable(),
  numbers: z.partialRecord(z.enum(ATTENTION_NUMBERS), big),
};
/** One entry per kind, never one per channel. */
export const AttentionSchema = z.strictObject({
  ...attentionFields,
  largest: z
    .array(AttentionChannelSchema.extend({ channelName: z.string().nullable() }))
    .max(ATTENTION_CHANNELS_MAX),
});
export type Attention = z.infer<typeof AttentionSchema>;
/** As an agent reads it: no name, and the words the page has too. */
export const AttentionToolSchema = z.strictObject({
  ...attentionFields,
  says: z.string().max(600),
  largest: z.array(AttentionChannelSchema).max(ATTENTION_CHANNELS_MAX),
});

const minutesWords = (minutes: number): string => {
  if (minutes < 120) return `${n(minutes)} minutes`;
  const hours = Math.floor(minutes / 60);
  return hours < 48 ? `${n(hours)} hours` : `${n(Math.floor(hours / 24))} days`;
};
const channelsWords = (value: number): string =>
  `${n(value)} ${value === 1 ? 'channel' : 'channels'}`;

export function attentionWords(entry: Omit<Attention, 'largest'>): string {
  const channels = entry.channels ?? 0;
  const v = entry.numbers;
  switch (entry.code) {
    case 'disk': {
      const free = `${bytesWords(v.free_bytes ?? 0)} of ${bytesWords(v.total_bytes ?? 0)} free on a drive of the database.`;
      return v.days_left === undefined
        ? free
        : `${free} Full in about ${n(v.days_left)} ${v.days_left === 1 ? 'day' : 'days'} at the present growth.`;
    }
    case 'queue_waiting':
      return `${channelsWords(channels)} with a message that waits in a queue for more than an hour. The oldest waits for ${minutesWords(v.oldest_minutes ?? 0)}.`;
    case 'sessions_blocked':
      return `${n(v.blocked_sessions ?? 0)} database ${v.blocked_sessions === 1 ? 'session is' : 'sessions are'} blocked by a lock.${
        v.longest_wait_seconds === undefined
          ? ''
          : ` The longest waits for ${n(v.longest_wait_seconds)} seconds.`
      }`;
    case 'connections_near_limit':
      return `The database is close to its connection limit: ${n(v.used_server ?? 0)} of ${n(v.max_connections ?? 0)} connections of the server are in use${
        v.database_limit === undefined
          ? ''
          : `, and ${n(v.used_database ?? 0)} of the ${n(v.database_limit)} this database allows`
      }.`;
    case 'channels_behind': {
      const known = v.channels_could_remove ?? 0;
      const unknown = v.channels_reason_not_known ?? 0;
      return `${channelsWords(channels)} not keeping up with pruning: messages past the limit are still stored.${
        known > 0 ? ` On ${n(known)} the pruner could remove some.` : ''
      }${unknown > 0 ? ` On ${n(unknown)} the reason is not known.` : ''}`;
    }
    case 'channels_no_limit': {
      const unknown = v.channels_size_not_known ?? 0;
      const size =
        unknown >= channels
          ? ` How much ${channels === 1 ? 'it holds' : 'they hold'} is not known.`
          : ` ${channels === 1 ? 'It holds' : 'They hold'} ${bytesWords(v.stored_bytes ?? 0)}${
              unknown > 0 ? `, without ${channelsWords(unknown)} whose size is not known` : ''
            }.`;
      return `${channelsWords(channels)} without a pruning limit: the pruner removes nothing there.${size}`;
    }
    case 'channels_not_granted':
      return `${channelsWords(channels)} the login may not read. Fivo has no current facts of ${channels === 1 ? 'it' : 'them'}.`;
    case 'roles_no_effect':
      return 'The login is a member of a role that has no effect: it does not inherit the rights.';
  }
}

/** A fact the list above could not use. Beside an empty list it says what was not checked. */
export const DATABASE_FACTS = [
  'channels',
  'queues',
  'storage',
  'oldest_messages',
  'limits',
  'past_limit',
  'free_space',
  'time_until_full',
  'connections',
  'locks',
  'login',
] as const;
export type DatabaseFact = (typeof DATABASE_FACTS)[number];
export const MISSING_REASONS = [
  /** No connection, or it is switched off. */
  'not_watched',
  'not_read',
  'failed',
  'old',
  /** Read, but not for every channel or drive. */
  'partly',
  /** It needs more days of readings: `knownFrom`. */
  'too_early',
] as const;
export const MissingFactSchema = z.strictObject({
  fact: z.enum(DATABASE_FACTS),
  why: z.enum(MISSING_REASONS),
  at: IsoTime.nullable(),
  /** How many channels it is missing for; null: for all of them, or it is about none. */
  channels: count.nullable(),
  knownFrom: Day.nullable(),
});
export type MissingFact = z.infer<typeof MissingFactSchema>;

const FACT_WORDS: Record<DatabaseFact, string> = {
  channels: 'The list of channels',
  queues: 'The queues',
  storage: 'The stored bytes',
  oldest_messages: 'The oldest messages',
  limits: 'The pruning limits',
  past_limit: 'The count of messages past the limit',
  free_space: 'The free space',
  time_until_full: 'The time until the disk is full',
  connections: 'The connections',
  locks: 'The locks',
  login: 'The rights of the login',
};
export function missingFactWords(missing: MissingFact): string {
  const fact = FACT_WORDS[missing.fact];
  switch (missing.why) {
    case 'not_watched':
      return `${fact}: not read, no connection is switched on.`;
    case 'not_read':
      return `${fact}: not read yet.`;
    case 'failed':
      return `${fact}: the reading failed.`;
    case 'old':
      return `${fact}: the newest reading is old.`;
    case 'partly':
      return missing.channels === null
        ? `${fact}: not read whole.`
        : `${fact}: not known for ${channelsWords(missing.channels)}.`;
    case 'too_early':
      return `${fact}: not known yet${missing.knownFrom === null ? '' : `, from ${missing.knownFrom} on`}.`;
  }
}

// ---------------------------------------------------------------------------------------------
// The channels as a whole

/** `queued`: a message waits in a queue. The rest but `all` and the 180 days are the answers. */
export const DATABASE_CHANNEL_FILTERS = [
  'all',
  'queued',
  'older_than_180_days',
  ...PRUNING_ANSWERS,
] as const;
export type DatabaseChannelFilter = (typeof DATABASE_CHANNEL_FILTERS)[number];
export const DATABASE_CHANNEL_OLD_DAYS = 180;

export const DATABASE_CHANNEL_SORTS = [
  'name',
  'waiting',
  'stored',
  'growth',
  'oldest',
  'messages',
  /** By the answer, the one that needs work first (`PRUNING_ORDER`), then the larger stored. */
  'pruning',
] as const;
export type DatabaseChannelSort = (typeof DATABASE_CHANNEL_SORTS)[number];
export const SORT_DIRECTIONS = ['asc', 'desc'] as const;

/** The order of the sort `pruning`. `desc` turns it round; inside one answer the larger is first. */
export const PRUNING_ORDER = [
  'no_limit',
  'behind',
  'content_only',
  'not_known',
  'working',
  'no_messages',
] as const satisfies readonly PruningAnswer[];

/** What a person or an agent may ask of the list. Without a sort the order is the channel id. */
export const DATABASE_CHANNEL_QUERY_SHAPE = {
  cursor: Uuid.optional(),
  /** Part of a channel's name, in any case. Never an id, and never a name the reader may not see. */
  search: z.string().trim().min(1).max(100).optional(),
  filter: z.enum(DATABASE_CHANNEL_FILTERS).optional(),
  sort: z.enum(DATABASE_CHANNEL_SORTS).optional(),
  direction: z.enum(SORT_DIRECTIONS).optional(),
};
export type DatabaseChannelQuery = z.infer<z.ZodObject<typeof DATABASE_CHANNEL_QUERY_SHAPE>>;

export const DatabaseChannelCountsSchema = z.strictObject({
  /** Every channel of the engine, whatever was searched. */
  total: count,
  /** Channels the search and the filter leave: all pages together. */
  matching: count,
  /** Per filter, of the channels the search leaves. */
  filters: z.record(z.enum(DATABASE_CHANNEL_FILTERS), count),
  /** Channels for which there is no current fact to filter by: counted here, never as "no". */
  notKnown: z.strictObject({ queued: count, older_than_180_days: count }),
});
export type DatabaseChannelCounts = z.infer<typeof DatabaseChannelCountsSchema>;

// ---------------------------------------------------------------------------------------------
// The typed size

/** PUT /orgs/:orgId/engines/:engineId/database/disk-size. Null takes the typed size away. */
export const SetDatabaseDiskSizeRequestSchema = z.strictObject({
  bytes: z.number().int().positive().max(Number.MAX_SAFE_INTEGER).nullable(),
});
export type SetDatabaseDiskSizeRequest = z.infer<typeof SetDatabaseDiskSizeRequestSchema>;
