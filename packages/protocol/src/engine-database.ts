/**
 * M30 L3 (openspec/changes/m30-engine-database): the contracts of the read-only access to an
 * engine's own database.
 *
 * The gateway signs in to the engine's PostgreSQL database with a login that cannot read
 * message content, runs fixed queries (recipes) and sends numbers, times, fixed codes, channel
 * ids and connector numbers. Nothing else is in these schemas: no text of the database, no
 * table name, no query, no error message.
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
  /** The slow set: storage, pruning. */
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
  'certificate_mismatch',
  'auth_failed',
  'login_too_wide',
  'self_test_failed',
  'not_an_engine_database',
  'not_granted',
  'not_available',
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
 * What the self-test found too wide. The kinds of things, never a table's name or a value.
 */
export const LOGIN_TOO_WIDE_KINDS = [
  'superuser',
  'create_database',
  'create_role',
  'replication',
  'bypass_row_security',
  'role_membership',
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

// ---------------------------------------------------------------------------------------------
// Recipes

export const DATABASE_RECIPES = [
  'reachable',
  'connections',
  'locks',
  'slow_queries',
  'queue_age',
  'storage',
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
export const DATABASE_SLOW_RECIPES: readonly DatabaseRecipe[] = ['storage', 'pruning'];

/** The channel tables a channel recipe did not read, counted: never skipped in silence. */
const channelCoverage = {
  /** Channels the recipe read. */
  channels_read: count,
  /** Channels whose tables the login has no grant on (the setup script was not run again). */
  not_granted: count,
  /** Channels not reached before the time limit. */
  not_reached: count,
};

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
  pruning: z.strictObject({
    channels: z
      .array(
        z.strictObject({
          channel_id: channelId,
          oldest_received_at: time.nullable(),
          /** The planner's estimate, or the span of message ids when there is none. */
          messages_estimate: big,
          estimate_from: z.enum(['statistics', 'id_span', 'empty']),
        }),
      )
      .max(ENGINE_DATABASE_LIMITS.maxChannels),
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
  channels: channelCoverageSchema.optional(),
  /**
   * Every role of the server may create in the engine's schema (a right of PUBLIC, the default
   * up to PostgreSQL 14). A fact, not a refusal: the login holds it as every login does.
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
      pruning: recipeAnswerSchemas.pruning.optional(),
    })
    .optional(),
});
export type EngineDatabasePass = z.infer<typeof engineDatabasePayloadSchema>;

// ---------------------------------------------------------------------------------------------
// The live read

/** A live read names one recipe of the list, and nothing else. */
export const engineDatabaseReadArgsSchema = z.strictObject({ recipe: z.enum(DATABASE_RECIPES) });

export const engineDatabaseReadResultSchema = z.strictObject({
  recipe: z.enum(DATABASE_RECIPES),
  at: time,
  outcome: z.enum(['ok', 'login_too_wide', 'failed']),
  code: z.enum(DATABASE_ERROR_CODES).optional(),
  sqlstate: sqlStateSchema.optional(),
  too_wide: z.array(z.enum(LOGIN_TOO_WIDE_KINDS)).max(LOGIN_TOO_WIDE_KINDS.length).optional(),
  channels: channelCoverageSchema.optional(),
  /** As in the pass: PUBLIC may create in the engine's schema. */
  public_can_create: z.boolean().optional(),
  answer: z
    .union([
      recipeAnswerSchemas.reachable,
      recipeAnswerSchemas.connections,
      recipeAnswerSchemas.locks,
      recipeAnswerSchemas.slow_queries,
      recipeAnswerSchemas.queue_age,
      recipeAnswerSchemas.storage,
      recipeAnswerSchemas.pruning,
    ])
    .optional(),
});
export type EngineDatabaseReadResult = z.infer<typeof engineDatabaseReadResultSchema>;

/**
 * The L1 inventory of the live read (safe-view-inventory.ts takes it under
 * ENGINE_DATABASE_READ when the read is registered). Every string of the answer is pinned by
 * its schema: an enum, or a pattern that lets only a channel id or a five-character SQLSTATE
 * through. Those five are listed as `fixed` (ids and codes); no field is free text, and a test
 * holds the list equal to the schema.
 */
export const ENGINE_DATABASE_READ_INVENTORY: Readonly<Record<string, readonly string[]>> = {
  fixed: [
    'sqlstate',
    'channels.not_granted_ids[]',
    'answer.sqlstate',
    'answer.data.queues[].channel_id',
    'answer.data.channels[].channel_id',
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
