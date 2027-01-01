/**
 * M30 L3 (openspec/changes/m30-engine-database): the contracts of the read-only access to an
 * engine's own database.
 *
 * The gateway signs in to the engine's PostgreSQL database with a login that cannot write, runs
 * fixed queries (recipes) and sends numbers, times, fixed codes, channel ids and connector
 * numbers. Nothing else is in these schemas: no text of the database, no table name, no query,
 * no error message. The login may be able to read message content (Rob, 2026-12-30, M40); the
 * fixed queries never select it.
 *
 * Names are chosen so that L6 can add a second kind of connection (an external database)
 * without a rename: a `connection profile` has a `kind`, and the fixed queries of one kind are
 * a `recipe pack`.
 */
import { z } from 'zod';
import { open, seal, SealError } from './sealing';
import type { SealBinding } from './sealing';

const base64Url = z.string().regex(/^[A-Za-z0-9_-]+$/);
const id = z.string().regex(/^[A-Za-z0-9._:-]{1,128}$/);
const time = z.number().int().nonnegative();
const count = z.number().int().nonnegative();
/** A whole number of bytes or milliseconds, inside what JSON carries exactly. */
const big = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER);
const channelId = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);

/** The gateway feature (gateway-labels.ts) and the frame type. */
export const ENGINE_DATABASE_FEATURE = 'engine_database';
/**
 * M40: the gateway accepts a login that may read the whole database. An older gateway refuses
 * such a login and stops reading, so nobody with one is told to widen a login.
 */
export const ENGINE_DATABASE_READ_ALL_FEATURE = 'engine_database_read_all';
/**
 * M40: the gateway knows the recipe `disk`. An older one refuses it as an argument it does not
 * know, so the hub says "too old" itself. (The pass needs no switch: a new field is only sent.)
 */
export const ENGINE_DATABASE_DISK_FEATURE = 'engine_database_disk';
/** The live read's command name (registered with the hub side of the slice). */
export const ENGINE_DATABASE_READ = 'read.engine_database';

// ---------------------------------------------------------------------------------------------
// The connection profile

/** L3 builds `engine` only: the engine's own database. L6 adds its kinds here. */
export const DATABASE_PROFILE_KINDS = ['engine'] as const;
/** What an engine can run on. Only `postgres` is read; the rest answer `not_supported`. */
export const DATABASE_SYSTEMS = ['postgres', 'derby', 'mysql', 'oracle', 'sqlserver'] as const;
export type DatabaseSystem = (typeof DATABASE_SYSTEMS)[number];
export const DATABASE_RECIPE_PACKS = ['engine_health_v1'] as const;

/** A plain PostgreSQL name: never quoted text, never a dot. */
export const DATABASE_NAME_PATTERN = /^[A-Za-z_][A-Za-z0-9_$-]{0,62}$/;
export const DATABASE_SCHEMA_PATTERN = /^[a-z_][a-z0-9_]{0,62}$/;

export const databaseTlsSchema = z.discriminatedUnion('mode', [
  /** The server certificate is checked against the given CA (or the system's) and the host. */
  z.strictObject({ mode: z.literal('verify'), ca_pem: z.string().max(16_384).optional() }),
  /** The server certificate must be exactly this one (SHA-256, colon-separated hex). */
  z.strictObject({
    mode: z.literal('pin'),
    fingerprint: z.string().regex(/^([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$/),
  }),
  /** No TLS. The gateway accepts it only for a loopback host. */
  z.strictObject({ mode: z.literal('loopback_clear') }),
]);
export type DatabaseTls = z.infer<typeof databaseTlsSchema>;

/** The connection profile of an engine's own database, as the signed config carries it. */
export const databaseProfileSchema = z.strictObject({
  kind: z.enum(DATABASE_PROFILE_KINDS),
  system: z.enum(DATABASE_SYSTEMS),
  host: z
    .string()
    .min(1)
    .max(253)
    .regex(/^[A-Za-z0-9.:_-]+$/),
  port: z.number().int().min(1).max(65535),
  database: z.string().regex(DATABASE_NAME_PATTERN),
  /** The schema the engine's tables are in. */
  schema: z.string().regex(DATABASE_SCHEMA_PATTERN).default('public'),
  tls: databaseTlsSchema,
  pack: z.enum(DATABASE_RECIPE_PACKS).default('engine_health_v1'),
  /** The login, sealed to the gateway's key (sealing.ts). Fivo cannot open it. */
  credentials: z.strictObject({ enc: base64Url.max(1024), ct: base64Url.max(8192) }),
});
export type DatabaseProfile = z.infer<typeof databaseProfileSchema>;

// ---------------------------------------------------------------------------------------------
// Limits and the schedule

export const ENGINE_DATABASE_LIMITS = {
  /** The fast set: reachable, queue_age, locks, slow_queries, connections. */
  fastIntervalMs: 5 * 60 * 1000,
  /** The slow set: storage, disk, pruning. */
  slowIntervalMs: 60 * 60 * 1000,
  connectMs: 5_000,
  statementMs: 5_000,
  lockMs: 1_000,
  idleInTransactionMs: 10_000,
  /** One pass or one live read, from connect to close. */
  totalMs: 60_000,
  /** Channels read from `d_channels` in one pass. More are counted, never read. */
  maxChannels: 1_000,
  /** Queued rows counted per connector; at the cap the answer says `capped`. */
  queueCountCap: 50_000,
  /** M40: messages past the limit counted per channel; at the cap the answer says `capped`. */
  pastLimitCap: 50_000,
  /**
   * M40: a channel past its limit is counted again only after this, and at once when its limit, its
   * errored setting or the connection changed: no steady load on an engine (Rob, 2026-12-30).
   */
  pastLimitIntervalMs: 6 * 60 * 60 * 1000,
  /** M40: limits read from the engine longer ago than this are not used for a count. */
  pruneLimitsMaxAgeMs: 24 * 60 * 60 * 1000,
  /** M40: one question to the file system of the gateway's machine. */
  diskMs: 5_000,
  /** Connectors of one channel in an answer. */
  maxConnectors: 200,
  /** Channel ids named in a `not_granted` list; the count is always whole. */
  maxNamedChannels: 200,
  /** A query is "long" above these (the session function's two columns). */
  slowSeconds: [30, 300],
  /** A pass slower than this doubles the wait before the next, up to `maxBackoff` intervals. */
  slowPassMs: 20_000,
  maxBackoff: 12,
} as const;

/**
 * Days past a channel's message limit before a message counts as left behind: the engine's
 * pruner runs once a day or less. The gateway counts from here and the findings use it too.
 */
export const DATABASE_PRUNE_GRACE_DAYS = 2;

/** M40: drives in one answer. */
export const DATABASE_MAX_DRIVES = 16;

// ---------------------------------------------------------------------------------------------
// Codes

/** Why a pass, a recipe or a read did not answer. Fixed words; never a database's message. */
export const DATABASE_ERROR_CODES = [
  'not_supported',
  'no_login',
  'clear_text_refused',
  'connect_failed',
  'connect_timeout',
  'tls_failed',
  /** M40: the server answers "no" to TLS. Before M40 this was `tls_failed` too. */
  'tls_not_offered',
  'certificate_mismatch',
  'auth_failed',
  'login_too_wide',
  'self_test_failed',
  'not_an_engine_database',
  'not_granted',
  'not_available',
  /** M40: `disk` alone. The database is not proved to be on the gateway's own machine. */
  'not_same_machine',
  'statement_timeout',
  'lock_timeout',
  'time_limit',
  'bad_answer',
  'busy',
  'database_error',
] as const;
export type DatabaseErrorCode = (typeof DATABASE_ERROR_CODES)[number];

/** PostgreSQL's five-character code. The only thing of a database error that leaves. */
export const sqlStateSchema = z.string().regex(/^[0-9A-Z]{5}$/);

/**
 * What the self-test refused the login for. The kinds of things, never a table's name or a
 * value. Since M40 a login is refused for what it can write or administer, not for what it can
 * read: `LOGIN_READ_KINDS` below come only from a gateway of an older release.
 */
export const LOGIN_TOO_WIDE_KINDS = [
  'superuser',
  'create_database',
  'create_role',
  'replication',
  'bypass_row_security',
  'role_membership',
  /** M40: it could give one of the roles on the list to others. */
  'role_admin',
  'owns_objects',
  'default_privileges',
  'schema_create',
  'definer_function',
  'write_right',
  'message_columns',
  'message_content',
  'custom_metadata',
  'attachments',
  'configuration',
  'definitions',
  'events',
  'people',
  'other_table',
] as const;
export type LoginTooWideKind = (typeof LOGIN_TOO_WIDE_KINDS)[number];

/** Kinds that name only what a login could read: sent by gateways of before M40. */
export const LOGIN_READ_KINDS: readonly LoginTooWideKind[] = [
  'message_columns',
  'message_content',
  'custom_metadata',
  'attachments',
  'configuration',
  'definitions',
  'events',
  'people',
  'other_table',
];

/** The two PostgreSQL roles the login is made a member of (pg_read_all_data is PostgreSQL 14's). */
export const ENGINE_DATABASE_ROLES = ['pg_read_all_data', 'pg_monitor'] as const;
export type EngineDatabaseRole = (typeof ENGINE_DATABASE_ROLES)[number];
/** The roles a login may be a member of: the two, and the ones pg_monitor itself holds. */
export const ENGINE_DATABASE_ALLOWED_ROLES = [
  ...ENGINE_DATABASE_ROLES,
  'pg_read_all_settings',
  'pg_read_all_stats',
  'pg_stat_scan_tables',
] as const;

/** M40: what the login can do, as the gateway found it after the sign-in. */
export const databaseLoginFactsSchema = z.strictObject({
  /** `all`: pg_read_all_data is in effect. `limited`: it reads what it was granted. */
  reads: z.enum(['all', 'limited']),
  /** pg_monitor is in effect. */
  monitor: z.boolean(),
  /** Of the two roles: the login is a member and the role takes no effect (not inherited). */
  not_inherited: z.array(z.enum(ENGINE_DATABASE_ROLES)).max(ENGINE_DATABASE_ROLES.length),
});
export type DatabaseLoginFacts = z.infer<typeof databaseLoginFactsSchema>;

// ---------------------------------------------------------------------------------------------
// Recipes

export const DATABASE_RECIPES = [
  'reachable',
  'connections',
  'locks',
  'slow_queries',
  'queue_age',
  'storage',
  'disk',
  'pruning',
] as const;
export type DatabaseRecipe = (typeof DATABASE_RECIPES)[number];

export const DATABASE_FAST_RECIPES: readonly DatabaseRecipe[] = [
  'reachable',
  'connections',
  'locks',
  'slow_queries',
  'queue_age',
];
export const DATABASE_SLOW_RECIPES: readonly DatabaseRecipe[] = [
  'storage',
  'disk',
  // Last: its counts may use up the pass's time, and nothing may wait behind them.
  'pruning',
];

/** The channel tables a channel recipe did not read, counted: never skipped in silence. */
const channelCoverage = {
  /** Channels the recipe read. */
  channels_read: count,
  /** Channels whose tables the login has no grant on. */
  not_granted: count,
  /** Channels not reached before the time limit. */
  not_reached: count,
};

/**
 * M40: what became of the count of the messages past a channel's message limit. `limits_not_known`
 * and `not_reached` are not zero: nothing was counted.
 */
export const PAST_LIMIT_STATES = [
  'counted',
  /** The channel has no message limit: nothing can be past it. */
  'no_message_limit',
  /** The gateway has no limits of this channel from the last day. */
  'limits_not_known',
  /** The count ran into a time limit or waited for a lock. */
  'not_reached',
  /** The login may not read a column the count needs. */
  'not_granted',
  'failed',
] as const;
export type PastLimitState = (typeof PAST_LIMIT_STATES)[number];

export const pastLimitSchema = z.discriminatedUnion('state', [
  z
    .strictObject({
      state: z.literal('counted'),
      /** The channel's message limit in days, and "prune errored messages", as the count used them. */
      limit_days: count,
      errored: z.boolean(),
      /**
       * Messages whose source row was received before the limit plus DATABASE_PRUNE_GRACE_DAYS.
       * Counted from the lowest message id up, to the cap; the numbers below are of these.
       *
       * 0 mostly comes without a count: the channel is empty, or its oldest message (the lowest id)
       * is within the limit and the grace. That holds because an engine gives ids in the order it
       * receives and a reprocess only makes the source row newer than its message. A message that
       * kept an old date under a new id (an import) breaks it, so a few old ones may be left while
       * this says 0. Say no more than "the oldest message is within the limit".
       */
      past_limit: count,
      capped: z.boolean(),
      /**
       * Why the pruner may leave one. THESE THREE OVERLAP: a message can have an error at one
       * destination and be queued at another, so they must never be added up.
       */
      with_error: count,
      queued: count,
      /** Received and never finished: `processed` is false, or a row still has the status R. */
      unfinished: count,
      /**
       * What the engine's pruner would remove by the rule the trial of 2026-12-30 proved on Mirth
       * 4.5.2 and OIE 4.7.0: finished, nothing queued, pending or received only, and no error
       * unless `errored`. The rest, `past_limit` less this, it leaves.
       */
      removable: count,
    })
    .refine((n) => Math.max(n.with_error, n.queued, n.unfinished, n.removable) <= n.past_limit, {
      message: 'a part is larger than the whole',
    }),
  z.strictObject({
    state: z.enum(['no_message_limit', 'limits_not_known', 'not_reached', 'not_granted', 'failed']),
  }),
]);
export type PastLimit = z.infer<typeof pastLimitSchema>;

/** M40: what of the database a drive holds. */
export const DATABASE_DRIVE_HOLDS = ['data', 'wal', 'tablespace'] as const;
export type DatabaseDriveHolds = (typeof DATABASE_DRIVE_HOLDS)[number];
/** Tells drives apart: a digest of the device number and the engine's id. Never a path or a name. */
export const DATABASE_DRIVE_PATTERN = /^[0-9a-f]{16}$/;
export const databaseDriveSchema = z.strictObject({
  drive: z.string().regex(DATABASE_DRIVE_PATTERN),
  holds: z.array(z.enum(DATABASE_DRIVE_HOLDS)).min(1).max(DATABASE_DRIVE_HOLDS.length),
  /** Free for a normal user, which is less than the drive has free where it keeps a reserve. */
  free_bytes: big,
  total_bytes: big,
});
export type DatabaseDrive = z.infer<typeof databaseDriveSchema>;

export const recipeDataSchemas = {
  reachable: z.strictObject({ ms: count, server_version_num: count }),
  connections: z.strictObject({
    /** Sessions in the engine's database. */
    used: count,
    /** Sessions on the whole server. */
    used_server: count,
    max_connections: count,
    /** The database's own limit; -1 is none. */
    database_limit: z.number().int().min(-1),
    database_bytes: big,
  }),
  locks: z.strictObject({
    blocked_sessions: count,
    /** Null on a server older than PostgreSQL 14, which does not record it. */
    longest_wait_ms: big.nullable(),
  }),
  slow_queries: z.strictObject({
    /** The engine's own sessions, by state. */
    sessions: count,
    active: count,
    idle: count,
    idle_in_transaction: count,
    waiting: count,
    running_over_30s: count,
    running_over_300s: count,
    longest_running_ms: big,
    longest_transaction_ms: big,
  }),
  queue_age: z.strictObject({
    /** Only connectors with a queue. */
    queues: z
      .array(
        z.strictObject({
          channel_id: channelId,
          /** The connector's number in the channel; 0 is the source. */
          connector: count,
          queued: count,
          /** `queued` stopped at the cap; `oldest_at` is then the oldest of those counted. */
          capped: z.boolean(),
          oldest_at: time.nullable(),
        }),
      )
      .max(ENGINE_DATABASE_LIMITS.maxChannels * 8),
    ...channelCoverage,
  }),
  storage: z.strictObject({
    channels: z
      .array(
        z.strictObject({
          channel_id: channelId,
          message_bytes: big,
          content_bytes: big,
          attachment_bytes: big,
        }),
      )
      .max(ENGINE_DATABASE_LIMITS.maxChannels),
    channels_read: count,
  }),
  /** M40: the drives that hold the database, read only when it is on the gateway's machine. */
  disk: z.strictObject({
    drives: z.array(databaseDriveSchema).min(1).max(DATABASE_MAX_DRIVES),
    /** False when a drive of the database could not be read: that one could fill first. */
    complete: z.boolean(),
  }),
  pruning: z.strictObject({
    channels: z
      .array(
        z.strictObject({
          channel_id: channelId,
          oldest_received_at: time.nullable(),
          /** The planner's estimate, or the span of message ids when there is none. */
          messages_estimate: big,
          estimate_from: z.enum(['statistics', 'id_span', 'empty']),
          /**
           * M40. Absent: nothing new to say, and what was said before stands with its own time. A
           * channel past its limit is counted every 6 hours, by the pass and never by a live read;
           * and a gateway of before never sends it.
           */
          past_limit: pastLimitSchema.optional(),
        }),
      )
      .max(ENGINE_DATABASE_LIMITS.maxChannels),
    /** M40: when the gateway read the limits it counted with; null when it has none. */
    limits_at: time.nullable().optional(),
    ...channelCoverage,
  }),
} as const satisfies Record<DatabaseRecipe, z.ZodType>;
export type RecipeData<R extends DatabaseRecipe> = z.infer<(typeof recipeDataSchemas)[R]>;

const failure = z.strictObject({
  status: z.literal('failed'),
  code: z.enum(DATABASE_ERROR_CODES),
  sqlstate: sqlStateSchema.optional(),
});
const answered = <R extends DatabaseRecipe>(recipe: R) =>
  z.discriminatedUnion('status', [
    z.strictObject({
      status: z.literal('ok'),
      took_ms: count,
      data: recipeDataSchemas[recipe],
    }),
    failure,
  ]);

/** What one recipe answered: its data, or a fixed code. */
export const recipeAnswerSchemas = {
  reachable: answered('reachable'),
  connections: answered('connections'),
  locks: answered('locks'),
  slow_queries: answered('slow_queries'),
  queue_age: answered('queue_age'),
  storage: answered('storage'),
  disk: answered('disk'),
  pruning: answered('pruning'),
} as const satisfies Record<DatabaseRecipe, z.ZodType>;
export type RecipeAnswer<R extends DatabaseRecipe = DatabaseRecipe> = z.infer<
  (typeof recipeAnswerSchemas)[R]
>;

/** The channels of the engine as the pass saw them in `d_channels`. */
export const channelCoverageSchema = z.strictObject({
  listed: count,
  /** More channels than the cap: the rest were not read. */
  over_cap: z.boolean(),
  /** Rows whose channel id is not a channel id: dropped, counted. */
  bad_ids: count,
  not_granted: count,
  /** The first channels without a grant, by id. */
  not_granted_ids: z.array(channelId).max(ENGINE_DATABASE_LIMITS.maxNamedChannels),
});
export type ChannelCoverage = z.infer<typeof channelCoverageSchema>;

// ---------------------------------------------------------------------------------------------
// The pass (gateway to hub)

export const DATABASE_PASS_SETS = ['fast', 'slow'] as const;

/** One pass over one engine's database, as it leaves the gateway. One frame. */
export const engineDatabasePayloadSchema = z.strictObject({
  engine_id: id,
  pass: count,
  at: time,
  sets: z.array(z.enum(DATABASE_PASS_SETS)).min(1).max(2),
  took_ms: count,
  /**
   * `ok`: connected, the login passed the self-test, the recipes ran (each has its own
   * answer). `login_too_wide`: the connection was closed and no recipe ran. `failed`: no
   * connection or no self-test; `code` says why.
   */
  outcome: z.enum(['ok', 'login_too_wide', 'failed']),
  code: z.enum(DATABASE_ERROR_CODES).optional(),
  sqlstate: sqlStateSchema.optional(),
  too_wide: z.array(z.enum(LOGIN_TOO_WIDE_KINDS)).max(LOGIN_TOO_WIDE_KINDS.length).optional(),
  /** Also when the pass failed after the sign-in. A gateway of before M40 does not send it. */
  login: databaseLoginFactsSchema.optional(),
  channels: channelCoverageSchema.optional(),
  /**
   * Every role of the server may create in a schema (a right of PUBLIC, for `public` the
   * default up to PostgreSQL 14) or in the database. A fact, not a refusal: the login holds it
   * as every login does.
   */
  public_can_create: z.boolean().optional(),
  recipes: z
    .strictObject({
      reachable: recipeAnswerSchemas.reachable.optional(),
      connections: recipeAnswerSchemas.connections.optional(),
      locks: recipeAnswerSchemas.locks.optional(),
      slow_queries: recipeAnswerSchemas.slow_queries.optional(),
      queue_age: recipeAnswerSchemas.queue_age.optional(),
      storage: recipeAnswerSchemas.storage.optional(),
      disk: recipeAnswerSchemas.disk.optional(),
      pruning: recipeAnswerSchemas.pruning.optional(),
    })
    .optional(),
});
export type EngineDatabasePass = z.infer<typeof engineDatabasePayloadSchema>;

// ---------------------------------------------------------------------------------------------
// The live read

/**
 * M40 slice 4: a recipe of the live read alone, never of a pass: how many messages of one channel are
 * older than a number of days, and what the pruner would leave of them. Asked once, by a person
 * before a lower limit or by an agent; nothing asks it on a timer.
 */
export const DATABASE_OLDER_THAN = 'older_than';
export const DATABASE_READ_RECIPES = [...DATABASE_RECIPES, DATABASE_OLDER_THAN] as const;
export type DatabaseReadRecipe = (typeof DATABASE_READ_RECIPES)[number];
export const DATABASE_OLDER_THAN_MAX_DAYS = 3_650;

/** The three arguments `older_than` needs, and no other recipe takes. */
export const olderThanArgs = {
  channel_id: channelId.transform((value) => value.toLowerCase()),
  days: z.number().int().min(1).max(DATABASE_OLDER_THAN_MAX_DAYS),
  /** The channel's "prune errored messages": whether the pruner takes those with an error too. */
  errored: z.boolean(),
};

/** A live read names one recipe of the list; `older_than` alone takes more, and needs all of it. */
export const engineDatabaseReadArgsSchema = z
  .strictObject({
    recipe: z.enum(DATABASE_READ_RECIPES),
    channel_id: olderThanArgs.channel_id.optional(),
    days: olderThanArgs.days.optional(),
    errored: olderThanArgs.errored.optional(),
  })
  .refine(
    (args) =>
      [args.channel_id, args.days, args.errored].every(
        (value) => (value !== undefined) === (args.recipe === DATABASE_OLDER_THAN),
      ),
    { message: 'channel, days and errored go with older_than, and only with it' },
  );

/**
 * The answer of `older_than`: the count of `pastLimitSchema` with the asked days and without the days
 * of grace. `with_error`, `queued` and `unfinished` OVERLAP and are never added up.
 */
export const olderThanSchema = z
  .strictObject({
    channel_id: channelId,
    days: count,
    errored: z.boolean(),
    /** Counted to the cap; the numbers below are of these. */
    older_than: count,
    capped: z.boolean(),
    with_error: count,
    queued: count,
    unfinished: count,
    /** What the pruner's rule removes. The rest it leaves. */
    removable: count,
  })
  .refine((n) => Math.max(n.with_error, n.queued, n.unfinished, n.removable) <= n.older_than, {
    message: 'a part is larger than the whole',
  });
export type OlderThan = z.infer<typeof olderThanSchema>;
export const olderThanAnswerSchema = z.discriminatedUnion('status', [
  z.strictObject({ status: z.literal('ok'), took_ms: count, data: olderThanSchema }),
  failure,
]);
export type OlderThanAnswer = z.infer<typeof olderThanAnswerSchema>;

export const engineDatabaseReadResultSchema = z.strictObject({
  recipe: z.enum(DATABASE_READ_RECIPES),
  at: time,
  outcome: z.enum(['ok', 'login_too_wide', 'failed']),
  code: z.enum(DATABASE_ERROR_CODES).optional(),
  sqlstate: sqlStateSchema.optional(),
  too_wide: z.array(z.enum(LOGIN_TOO_WIDE_KINDS)).max(LOGIN_TOO_WIDE_KINDS.length).optional(),
  /** As in the pass. */
  login: databaseLoginFactsSchema.optional(),
  channels: channelCoverageSchema.optional(),
  /** As in the pass: PUBLIC may create in a schema or in the database. */
  public_can_create: z.boolean().optional(),
  answer: z
    .union([
      recipeAnswerSchemas.reachable,
      recipeAnswerSchemas.connections,
      recipeAnswerSchemas.locks,
      recipeAnswerSchemas.slow_queries,
      recipeAnswerSchemas.queue_age,
      recipeAnswerSchemas.storage,
      recipeAnswerSchemas.disk,
      recipeAnswerSchemas.pruning,
      olderThanAnswerSchema,
    ])
    .optional(),
});
export type EngineDatabaseReadResult = z.infer<typeof engineDatabaseReadResultSchema>;

/**
 * The L1 inventory of the live read (safe-view-inventory.ts takes it under
 * ENGINE_DATABASE_READ when the read is registered). Every string of the answer is pinned by
 * its schema: an enum, or a pattern that lets only a channel id, a drive's digest or a
 * five-character SQLSTATE through. Those are listed as `fixed` (ids and codes); no field is free text, and a test
 * holds the list equal to the schema.
 */
export const ENGINE_DATABASE_READ_INVENTORY: Readonly<Record<string, readonly string[]>> = {
  fixed: [
    'sqlstate',
    'channels.not_granted_ids[]',
    'answer.sqlstate',
    'answer.data.queues[].channel_id',
    'answer.data.channels[].channel_id',
    'answer.data.channel_id',
    'answer.data.drives[].drive',
  ],
};

// ---------------------------------------------------------------------------------------------
// The sealed login

/**
 * A database login as it is sealed for the gateway. The field names differ from an engine
 * login's on purpose: neither opens as the other. The address travels inside the sealed text,
 * so a login is used only for the database it was sealed for.
 */
export interface DatabaseLogin {
  user: string;
  password: string;
  host: string;
  port: number;
  database: string;
}

/** Seals a database login to the gateway's raw X25519 public key, bound as an engine login is. */
export function sealDatabaseLogin(
  recipientPublicKey: Uint8Array,
  binding: SealBinding,
  login: DatabaseLogin,
): Promise<{ enc: string; ct: string }> {
  const text = JSON.stringify({
    kind: 'engine_database',
    db_user: login.user,
    db_password: login.password,
    db_host: login.host,
    db_port: login.port,
    db_name: login.database,
  });
  return seal(recipientPublicKey, binding, new TextEncoder().encode(text));
}

/** Opens a sealed database login. Throws SealError; its message never holds a value. */
export async function openDatabaseLogin(
  recipientPrivateKey: Uint8Array,
  binding: SealBinding,
  sealed: { enc: string; ct: string },
): Promise<DatabaseLogin> {
  const text = new TextDecoder().decode(await open(recipientPrivateKey, binding, sealed));
  let value: Record<string, unknown>;
  try {
    value = JSON.parse(text) as Record<string, unknown>;
  } catch {
    throw new SealError('the sealed blob does not hold a database login');
  }
  const { kind, db_user: user, db_password: password, db_host: host, db_port: port } = value;
  const database = value.db_name;
  if (
    kind !== 'engine_database' ||
    typeof user !== 'string' ||
    typeof password !== 'string' ||
    typeof host !== 'string' ||
    typeof port !== 'number' ||
    typeof database !== 'string'
  ) {
    throw new SealError('the sealed blob does not hold a database login');
  }
  return { user, password, host, port, database };
}
