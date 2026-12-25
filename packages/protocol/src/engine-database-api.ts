/**
 * M30 L3 part 2 (openspec/changes/m30-engine-database): what Fivo answers about an engine's
 * own database, to people (the routes under /orgs/:orgId/engines/:engineId/database) and to
 * agents (fivo_engine_database).
 *
 * Numbers, times, fixed codes and ids. The sealed login is in no schema of this file. The
 * address (host, port, database, schema) is in the people's answer only: an agent sees that
 * a connection exists and how it is doing, never where it is.
 */
import { z } from 'zod';
import {
  DATABASE_ERROR_CODES,
  DATABASE_NAME_PATTERN,
  DATABASE_PROFILE_KINDS,
  DATABASE_RECIPES,
  DATABASE_SCHEMA_PATTERN,
  DATABASE_SYSTEMS,
  LOGIN_TOO_WIDE_KINDS,
  databaseTlsSchema,
  sqlStateSchema,
} from './engine-database';

const Uuid = z.uuid();
const IsoTime = z.iso.datetime();
const count = z.number().int().nonnegative();
const big = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER);

/**
 * How the connection is doing, in one word. Worked out when it is read, never stored
 * (packages/domain engine-database.ts, `databaseUiState`).
 */
export const DATABASE_UI_STATES = [
  'not_set_up',
  'switched_off',
  'not_supported',
  'gateway_too_old',
  'login_unusable',
  'waiting',
  'working',
  'login_too_wide',
  'not_reachable',
] as const;
export type DatabaseUiState = (typeof DATABASE_UI_STATES)[number];

/** Why a stored login cannot be used: it is sealed to one gateway's key. */
export const DATABASE_LOGIN_PROBLEMS = ['missing', 'other_gateway', 'other_key'] as const;
export type DatabaseLoginProblem = (typeof DATABASE_LOGIN_PROBLEMS)[number];

/** One recipe as stored: when it last answered, and the numbers of an engine-level one. */
export const StoredRecipeSchema = z.strictObject({
  status: z.enum(['ok', 'failed']),
  code: z.enum(DATABASE_ERROR_CODES).optional(),
  sqlstate: sqlStateSchema.optional(),
  /** The gateway's time of the pass that gave this answer. */
  at: IsoTime,
  /** Whole numbers only (null where the server does not record one). */
  data: z.record(z.string().max(32), z.number().int().nullable()).optional(),
});
export type StoredRecipe = z.infer<typeof StoredRecipeSchema>;

export const EngineDatabasePassSchema = z.strictObject({
  /** The gateway's time of the newest pass, and its age when the answer was made. */
  at: IsoTime,
  ageSeconds: count,
  outcome: z.enum(['ok', 'login_too_wide', 'failed']),
  code: z.enum(DATABASE_ERROR_CODES).nullable(),
  sqlstate: sqlStateSchema.nullable(),
  /** Kinds of rights beyond the list; never a table's name. */
  tooWide: z.array(z.enum(LOGIN_TOO_WIDE_KINDS)),
  publicCanCreate: z.boolean().nullable(),
  /** The newest pass that ended ok; null when none did. */
  lastOkAt: IsoTime.nullable(),
  coverage: z
    .strictObject({
      at: IsoTime,
      listed: count,
      overCap: z.boolean(),
      badIds: count,
      notGranted: count,
      notGrantedIds: z.array(Uuid).max(200),
    })
    .nullable(),
  recipes: z.partialRecord(z.enum(DATABASE_RECIPES), StoredRecipeSchema),
});
export type EngineDatabasePassView = z.infer<typeof EngineDatabasePassSchema>;

/** The stored facts of one channel. Null: that recipe has not answered for the channel. */
export const EngineDatabaseChannelSchema = z.strictObject({
  /** The channel's id inside the engine. */
  channelId: Uuid,
  /** Fivo's row of the channel; null when Fivo does not list it (or not for this reader). */
  channelRowId: Uuid.nullable(),
  queued: big.nullable(),
  queueConnectors: count.nullable(),
  queueCapped: z.boolean().nullable(),
  oldestQueuedAt: IsoTime.nullable(),
  queueAt: IsoTime.nullable(),
  messageBytes: big.nullable(),
  contentBytes: big.nullable(),
  attachmentBytes: big.nullable(),
  storageAt: IsoTime.nullable(),
  /** Content and attachment bytes of the oldest stored day within a week; null without one. */
  contentBytesBefore: big.nullable(),
  contentBytesBeforeDay: z
    .string()
    .regex(/^\d{4}-\d{2}-\d{2}$/)
    .nullable(),
  oldestReceivedAt: IsoTime.nullable(),
  messagesEstimate: big.nullable(),
  estimateFrom: z.enum(['statistics', 'id_span', 'empty']).nullable(),
  pruningAt: IsoTime.nullable(),
});
export type EngineDatabaseChannel = z.infer<typeof EngineDatabaseChannelSchema>;

/** The channels of one page: the largest content first. */
export const ENGINE_DATABASE_PAGE = 50;

/** The connection as a person reads it. No login, sealed or not. */
export const EngineDatabaseConnectionSchema = z.strictObject({
  kind: z.enum(DATABASE_PROFILE_KINDS),
  system: z.enum(DATABASE_SYSTEMS),
  host: z.string(),
  port: z.number().int(),
  database: z.string(),
  schema: z.string(),
  tlsMode: z.enum(['verify', 'pin', 'loopback_clear']),
  tlsFingerprint: z.string().nullable(),
  /** Whether a CA certificate is stored; the certificate itself is public and not sent back. */
  hasCa: z.boolean(),
  enabled: z.boolean(),
  setAt: IsoTime,
  /** Null when the stored login can be relayed to the engine's gateway. */
  loginProblem: z.enum(DATABASE_LOGIN_PROBLEMS).nullable(),
});
export type EngineDatabaseConnection = z.infer<typeof EngineDatabaseConnectionSchema>;

/** GET /orgs/:orgId/engines/:engineId/database. */
export const EngineDatabaseQuerySchema = z.strictObject({ cursor: Uuid.optional() });
export const EngineDatabaseResponseSchema = z.strictObject({
  engineId: Uuid,
  serverTime: IsoTime,
  state: z.enum(DATABASE_UI_STATES),
  /** An admin at organization or operator level: may set, change, switch and remove. */
  canManage: z.boolean(),
  connection: EngineDatabaseConnectionSchema.nullable(),
  /** What the browser seals a login to. Only for a person who may manage. */
  sealing: z
    .strictObject({ gatewayId: Uuid, publicKey: z.string().regex(/^[A-Za-z0-9_-]{43}$/) })
    .nullable(),
  /** The gateway's release knows the feature. Null: the gateway has reported no version. */
  gatewaySupports: z.boolean().nullable(),
  pass: EngineDatabasePassSchema.nullable(),
  channels: z.array(EngineDatabaseChannelSchema.extend({ channelName: z.string().nullable() })),
  nextCursor: Uuid.nullable(),
});
export type EngineDatabaseResponse = z.infer<typeof EngineDatabaseResponseSchema>;

/**
 * PUT /orgs/:orgId/engines/:engineId/database: the connection as it should now stand.
 * `login` is the login sealed in the browser to the gateway's key (sealDatabaseLogin), with
 * the address inside. Without it the stored login is kept, and only while host, port,
 * database and gateway are unchanged.
 */
export const SetEngineDatabaseRequestSchema = z.strictObject({
  system: z.enum(DATABASE_SYSTEMS),
  host: z
    .string()
    .min(1)
    .max(253)
    .regex(/^[A-Za-z0-9.:_-]+$/),
  port: z.number().int().min(1).max(65535),
  database: z.string().regex(DATABASE_NAME_PATTERN),
  schema: z.string().regex(DATABASE_SCHEMA_PATTERN),
  tls: databaseTlsSchema,
  /** `keep_ca`: leave the stored CA certificate as it is (the form does not get it back). */
  keepCa: z.boolean().optional(),
  enabled: z.boolean(),
  login: z
    .strictObject({
      enc: z
        .string()
        .regex(/^[A-Za-z0-9_-]+$/)
        .max(1024),
      ct: z
        .string()
        .regex(/^[A-Za-z0-9_-]+$/)
        .max(8192),
    })
    .optional(),
});
export type SetEngineDatabaseRequest = z.infer<typeof SetEngineDatabaseRequestSchema>;

/** The audit actions of the connection. Their parameters are fixed codes: no address. */
export const ENGINE_DATABASE_AUDIT_ACTIONS = {
  set: 'engine.database_connection_set',
  changed: 'engine.database_connection_changed',
  switched: 'engine.database_connection_switched',
  removed: 'engine.database_connection_removed',
} as const;

// ---------------------------------------------------------------------------------------
// fivo_engine_database
// ---------------------------------------------------------------------------------------

export const EngineDatabaseToolInputShape = {
  organizationId: Uuid.optional(),
  engineId: Uuid,
  cursor: Uuid.optional(),
};

/** The stored facts as an agent reads them: no address, no login, no name. */
export const EngineDatabaseToolOutputSchema = z.strictObject({
  engineId: Uuid,
  asOf: IsoTime,
  connection: z.strictObject({
    state: z.enum(DATABASE_UI_STATES),
    /** What a person does next, in Fivo's own fixed words. */
    nextStep: z.string().max(400),
    set: z.boolean(),
    enabled: z.boolean().nullable(),
    system: z.enum(DATABASE_SYSTEMS).nullable(),
  }),
  pass: EngineDatabasePassSchema.nullable(),
  channels: z.array(EngineDatabaseChannelSchema).max(ENGINE_DATABASE_PAGE),
  nextCursor: Uuid.nullable(),
});
export type EngineDatabaseToolOutput = z.infer<typeof EngineDatabaseToolOutputSchema>;

/** What each state means for a person, and the next step. Fixed words; they name no table. */
export const DATABASE_STATE_WORDS: Record<DatabaseUiState, { title: string; nextStep: string }> = {
  not_set_up: {
    title: 'Not set up',
    nextStep:
      'An admin runs the setup script on the database server and enters the connection on the engine’s page.',
  },
  switched_off: {
    title: 'Switched off',
    nextStep: 'An admin switches the connection on again on the engine’s page.',
  },
  not_supported: {
    title: 'Not supported',
    nextStep:
      'Fivo reads only PostgreSQL. An engine on Derby, MySQL, Oracle or SQL Server has no database facts.',
  },
  gateway_too_old: {
    title: 'Gateway too old',
    nextStep:
      'Update the engine’s gateway on the Gateways page; the facts start with its next pass.',
  },
  login_unusable: {
    title: 'Login must be entered again',
    nextStep:
      'The stored login was sealed for another gateway or an older gateway key and cannot be opened. An admin enters the login again on the engine’s page.',
  },
  waiting: {
    title: 'Waiting for the first pass',
    nextStep: 'The gateway reads the database within five minutes of getting the connection.',
  },
  working: { title: 'Working', nextStep: 'Nothing to do.' },
  login_too_wide: {
    title: 'The login can read too much',
    nextStep:
      'The gateway refused the login and read nothing. The database administrator runs the setup script again; it takes back every right beyond the list.',
  },
  not_reachable: {
    title: 'Not reachable',
    nextStep:
      'The gateway could not read the database. Check the address, the certificate choice and the login on the engine’s page, and that the database server accepts the gateway.',
  },
};

/** The hub's `error` code for an `engine_database` frame it did not store. */
export const ENGINE_DATABASE_REJECTED = 'engine_database_rejected';
