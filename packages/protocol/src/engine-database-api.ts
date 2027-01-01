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
import { PruningLimitOfferSchema } from './pruning-limit';
import {
  DATABASE_ERROR_CODES,
  DATABASE_NAME_PATTERN,
  DATABASE_PROFILE_KINDS,
  DATABASE_RECIPES,
  DATABASE_SCHEMA_PATTERN,
  DATABASE_SYSTEMS,
  ENGINE_DATABASE_ROLES,
  LOGIN_READ_KINDS,
  LOGIN_TOO_WIDE_KINDS,
  databaseTlsSchema,
  sqlStateSchema,
} from './engine-database';
import type { DatabaseErrorCode, LoginTooWideKind } from './engine-database';
import {
  AttentionSchema,
  AttentionToolSchema,
  ChannelPruningSchema,
  DATABASE_CHANNEL_QUERY_SHAPE,
  DatabaseChannelCountsSchema,
  DatabaseDiskSchema,
  DatabaseSizeSchema,
  DiskReadingsSchema,
  MissingFactSchema,
} from './engine-database-answers';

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
  /** Kinds of rights the login was refused for; never a table's name. */
  tooWide: z.array(z.enum(LOGIN_TOO_WIDE_KINDS)),
  /**
   * M40: what the login can do, from the newest pass that signed in and said it. Null when the
   * gateway is of an older release, or no pass has signed in since the connection was set.
   */
  login: z
    .strictObject({
      at: IsoTime,
      reads: z.enum(['all', 'limited']),
      monitor: z.boolean(),
      notInherited: z.array(z.enum(ENGINE_DATABASE_ROLES)).max(ENGINE_DATABASE_ROLES.length),
    })
    .nullable(),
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
  /**
   * Content AND attachment bytes, without the message rows, of the oldest stored day within a week;
   * null without one. Not comparable with `contentBytes` alone: compare `storedBytes` instead.
   */
  contentBytesBefore: big.nullable(),
  contentBytesBeforeDay: z
    .string()
    .regex(/^\d{4}-\d{2}-\d{2}$/)
    .nullable(),
  oldestReceivedAt: IsoTime.nullable(),
  messagesEstimate: big.nullable(),
  estimateFrom: z.enum(['statistics', 'id_span', 'empty']).nullable(),
  pruningAt: IsoTime.nullable(),
  /**
   * M40: message, content and attachment bytes together, now (`storageAt`) and on the stored day
   * seven days before (up to nine when a day is missing), and the difference. `comparable` false:
   * there is no such day yet, and `growthKnownFrom` is the first day there can be.
   */
  storedBytes: big.nullable(),
  storedBytesBefore: big.nullable(),
  storedBytesBeforeDay: z
    .string()
    .regex(/^\d{4}-\d{2}-\d{2}$/)
    .nullable(),
  growthBytes: z.number().int().nullable(),
  comparable: z.boolean(),
  growthKnownFrom: z
    .string()
    .regex(/^\d{4}-\d{2}-\d{2}$/)
    .nullable(),
  /** M40: does pruning work, and why not (engine-database-answers.ts). */
  pruning: ChannelPruningSchema,
});
export type EngineDatabaseChannel = z.infer<typeof EngineDatabaseChannelSchema>;

/** The channels of one page. */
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

/** M40: what page and tool both answer about the engine, worked out from the stored facts. */
const answers = {
  /** The facts `attention` could not use: an empty `attention` beside these is not "all fine". */
  missing: z.array(MissingFactSchema),
  disk: DatabaseDiskSchema,
  size: DatabaseSizeSchema,
  /** What this engine's pruner leaves by its rule; null for a version it was not tried on. */
  prunerRule: z.string().max(400).nullable(),
  channelCounts: DatabaseChannelCountsSchema,
};

/** GET /orgs/:orgId/engines/:engineId/database. */
export const EngineDatabaseQuerySchema = z.strictObject({
  ...DATABASE_CHANNEL_QUERY_SHAPE,
  /** M40 slice 3: one channel by its id inside the engine, also when it is not on this page. */
  channel: Uuid.optional(),
});
const PersonChannelSchema = EngineDatabaseChannelSchema.extend({
  channelName: z.string().nullable(),
});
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
  /**
   * M40: the gateway accepts a login that may read the whole database. Anything but true: the
   * gateway is updated first, and nobody is told to widen a login.
   */
  gatewayReadsAll: z.boolean().nullable(),
  pass: EngineDatabasePassSchema.nullable(),
  ...answers,
  /** M40 slice 3: what `disk.full` was measured from. For the chart; an agent gets the growth. */
  diskReadings: DiskReadingsSchema,
  attention: z.array(AttentionSchema),
  channels: z.array(PersonChannelSchema),
  /** The channel `channel` asked for; null when none was asked for or the engine has none such. */
  channel: PersonChannelSchema.nullable(),
  /** M40 slice 4: whether this person may change that channel's pruning limits; null: no. */
  limitChange: PruningLimitOfferSchema.nullable(),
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
  /** M40: the size of the disk as an admin typed it. Its one parameter is the number. */
  diskSizeSet: 'engine.database_disk_size_set',
  diskSizeCleared: 'engine.database_disk_size_cleared',
} as const;

// ---------------------------------------------------------------------------------------
// fivo_engine_database
// ---------------------------------------------------------------------------------------

export const EngineDatabaseToolInputShape = {
  organizationId: Uuid.optional(),
  engineId: Uuid,
  ...DATABASE_CHANNEL_QUERY_SHAPE,
};

/** The stored facts as an agent reads them: no address, no login, no name. */
export const EngineDatabaseToolOutputSchema = z.strictObject({
  engineId: Uuid,
  asOf: IsoTime,
  attention: z.array(AttentionToolSchema),
  missing: answers.missing,
  connection: z.strictObject({
    state: z.enum(DATABASE_UI_STATES),
    /** What a person does next, in Fivo's own fixed words. */
    nextStep: z.string().max(400),
    set: z.boolean(),
    enabled: z.boolean().nullable(),
    system: z.enum(DATABASE_SYSTEMS).nullable(),
  }),
  pass: EngineDatabasePassSchema.nullable(),
  disk: answers.disk,
  size: answers.size,
  prunerRule: answers.prunerRule,
  channelCounts: answers.channelCounts,
  channels: z.array(EngineDatabaseChannelSchema).max(ENGINE_DATABASE_PAGE),
  nextCursor: Uuid.nullable(),
});
export type EngineDatabaseToolOutput = z.infer<typeof EngineDatabaseToolOutputSchema>;

/**
 * What each state means for a person, and the next step, when the gateway accepts a login that
 * may read the whole database. Fixed words; they name no table. `databaseStateWords` below
 * chooses the words for an older gateway and for the failures that have a step of their own.
 */
export const DATABASE_STATE_WORDS: Record<DatabaseUiState, { title: string; nextStep: string }> = {
  not_set_up: {
    title: 'Not set up',
    nextStep:
      'The database administrator makes a login that is a member of pg_read_all_data and pg_monitor. An admin enters its user name and password on the engine’s page, Database.',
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
    nextStep:
      'The gateway reads the database within seconds of getting the connection; an older gateway within five minutes.',
  },
  working: { title: 'Working', nextStep: 'Nothing to do.' },
  login_too_wide: {
    title: 'The login can do more than read',
    nextStep:
      'The gateway refused the login and read nothing. The database administrator takes away the rights named on the engine’s page, Database, or makes a new login that is a member of pg_read_all_data and pg_monitor and of nothing else.',
  },
  // Without a code: the newest pass worked and is old. A pass that failed says why (below).
  not_reachable: {
    title: 'No current reading',
    nextStep:
      'Fivo has had no reading of the database for more than 20 minutes. Check on the Gateways page that the engine’s gateway is connected. After a slow reading the gateway waits longer, up to an hour, before the next.',
  },
};

type DatabaseLoginView = NonNullable<z.infer<typeof EngineDatabasePassSchema>['login']>;

/** What the words of a state depend on beside the state. */
export interface DatabaseStateContext {
  /** Whether the gateway accepts a login that may read everything; null when not known. */
  gatewayReadsAll: boolean | null;
  /** Of the newest pass. */
  code?: string | null | undefined;
  sqlstate?: string | null | undefined;
  tooWide?: readonly LoginTooWideKind[] | undefined;
  /** What the newest pass said about the login; an older gateway says nothing. */
  login?: Pick<DatabaseLoginView, 'reads' | 'monitor' | 'notInherited'> | null | undefined;
}

const isReadKind = (kind: LoginTooWideKind): boolean => LOGIN_READ_KINDS.includes(kind);

/**
 * The words of a pass that failed, one entry per code, so a code without words of its own does not
 * compile. Each says what the gateway found and a step that fits it: a step about the address, the
 * certificate or the login only where that is what failed. A pass that got past the sign-in has
 * proved all three.
 */
const FAILURE_WORDS: Record<DatabaseErrorCode, { title: string; nextStep: string }> = {
  not_supported: DATABASE_STATE_WORDS.not_supported,
  no_login: {
    title: 'The gateway has no login it can use',
    nextStep:
      'The gateway holds no login it can open for this address. An admin enters the user name and the password again on the engine’s page, Database.',
  },
  clear_text_refused: {
    title: 'A connection without encryption was refused',
    nextStep:
      'The gateway connects without encryption only to its own machine. An admin chooses an encrypted connection on the engine’s page, Database.',
  },
  connect_failed: {
    title: 'Not reachable',
    nextStep:
      'The gateway got no connection to the database server. An admin checks the host and the port on the engine’s page, Database; the database administrator checks that the server runs and accepts connections from the gateway.',
  },
  connect_timeout: {
    title: 'The database server did not answer',
    nextStep:
      'The gateway waited for a connection and got none. An admin checks the host and the port on the engine’s page, Database; the database administrator checks that the server runs and that no firewall is between it and the gateway.',
  },
  tls_not_offered: {
    title: 'The server offers no encryption',
    nextStep:
      'Switch TLS on at the database server. When the database is on the gateway’s own machine, an admin can choose no encryption on the engine’s page, Database, instead.',
  },
  tls_failed: {
    title: 'The server’s certificate was not accepted',
    nextStep:
      'An admin gives the certificate of the CA that signed it, or pins the server’s certificate, on the engine’s page, Database.',
  },
  certificate_mismatch: {
    title: 'The server shows another certificate than the pinned one',
    nextStep:
      'The gateway did not send the password. When the database administrator confirms that the server’s certificate was replaced, an admin pins the new one on the engine’s page, Database. When it was not replaced, something else answers at this address.',
  },
  auth_failed: {
    title: 'The server refused the login',
    nextStep:
      'The user name or the password is wrong, or the server does not let this login in from the gateway. An admin enters the login again on the engine’s page, Database.',
  },
  login_too_wide: DATABASE_STATE_WORDS.login_too_wide,
  self_test_failed: {
    title: 'The check of the login could not finish',
    nextStep:
      'The sign-in worked, but the gateway could not make sure that the session only reads, so it read nothing. The next reading tries again. When this stays, the database administrator checks whether this login’s sessions can be read-only.',
  },
  not_an_engine_database: {
    title: 'This is not the engine’s database',
    nextStep:
      'The sign-in worked, but the engine’s channel table is not there: the name of the database or of the schema is not the engine’s. An admin checks both names on the engine’s page, Database.',
  },
  not_granted: {
    title: 'The login may not read the engine’s tables',
    nextStep:
      'The sign-in worked. The database administrator makes the login a member of pg_read_all_data and pg_monitor, with the statements on the engine’s page, Database.',
  },
  not_available: {
    title: 'The server does not give this',
    nextStep:
      'The sign-in worked, but the server does not let this login see what was asked. The database administrator makes it a member of pg_monitor.',
  },
  not_same_machine: {
    title: 'The database is not on the gateway’s machine',
    nextStep:
      'The free space is read only where the gateway runs on the database’s own machine. There is nothing to correct; the other facts are read as before.',
  },
  statement_timeout: {
    title: 'The database answered too slowly',
    nextStep:
      'The sign-in worked, but a query ran into its time limit. The gateway tries again by itself. When this stays, the database administrator looks at the load of the server.',
  },
  lock_timeout: {
    title: 'A table was locked',
    nextStep:
      'The sign-in worked, but a query waited too long for a lock. The gateway tries again by itself. When this stays, the database administrator looks for the session that holds the lock.',
  },
  time_limit: {
    title: 'The reading took too long',
    nextStep:
      'The sign-in worked, but the reading did not finish in its time. The gateway tries again by itself. When this stays, the database administrator looks at the load of the server.',
  },
  bad_answer: {
    title: 'The answer was not understood',
    nextStep:
      'The database gave an answer the gateway does not know, so nothing of it is shown. The gateway tries again by itself. When this stays, tell Fivo’s support.',
  },
  busy: {
    title: 'Another reading was running',
    nextStep:
      'Nothing to correct: the gateway runs one reading at a time for an engine. Try again.',
  },
  database_error: {
    title: 'The database server answered with an error',
    nextStep:
      'The code beside the newest pass on the engine’s page, Database, is PostgreSQL’s own. The database administrator looks it up, and the entry in the server’s log.',
  },
};

/** The words of a failed pass: what the login or the gateway's release changes about them. */
function failureWords(
  code: DatabaseErrorCode,
  context: DatabaseStateContext,
): { title: string; nextStep: string } {
  const words = FAILURE_WORDS[code];
  const old = context.gatewayReadsAll !== true;
  const idle = context.login?.notInherited ?? [];
  if (code === 'tls_failed' && old) {
    // An older gateway sends one code for "no TLS" and for a certificate it did not accept.
    return {
      title: 'The encrypted connection failed',
      nextStep:
        'The database server offers no encryption, or its certificate was not accepted. Check TLS at the server, then the encryption choice on the engine’s page, Database.',
    };
  }
  if (code === 'login_too_wide') return databaseStateWords('login_too_wide', context);
  if (code === 'not_granted' && !old && idle.length > 0) {
    return {
      title: 'The login’s rights have no effect',
      nextStep: `The sign-in worked, and the login is a member of ${idle.join(' and ')}, but that has no effect: it does not inherit the rights. The database administrator runs the statement on the engine’s page, Database.`,
    };
  }
  if ((code === 'not_granted' || code === 'not_available') && old) {
    return {
      ...words,
      nextStep:
        'The sign-in worked. Update the engine’s gateway on the Gateways page first: its release does not accept the login Fivo is set up with now.',
    };
  }
  if (code === 'database_error' && context.sqlstate === '3D000') {
    return {
      title: 'The server has no database of this name',
      nextStep: 'An admin checks the name of the database on the engine’s page, Database.',
    };
  }
  return words;
}

/**
 * The words of a state for the page and the agent tool. An older gateway refuses a login that
 * reads everything, so for one the first step is always its update and never a wider login.
 */
export function databaseStateWords(
  state: DatabaseUiState,
  context: DatabaseStateContext,
): { title: string; nextStep: string } {
  const words = DATABASE_STATE_WORDS[state];
  const old = context.gatewayReadsAll !== true;
  const kinds = context.tooWide ?? [];
  if (state === 'working' && !old && context.login) {
    const { reads, monitor, notInherited } = context.login;
    if (notInherited.length > 0) {
      return {
        title: 'Working, with limited rights',
        nextStep: `The login is a member of ${notInherited.join(' and ')}, but that has no effect: it does not inherit the rights. The database administrator runs the statement on the engine’s page, Database.`,
      };
    }
    if (reads === 'limited') {
      return {
        title: 'Working, with a limited login',
        nextStep:
          'The login reads only what it was granted, so the tables of a new channel are not read until the database administrator grants them. A login with pg_read_all_data reads them by itself.',
      };
    }
    if (!monitor) {
      return {
        title: 'Working, without the server’s statistics',
        nextStep:
          'The login may not see the sessions of others, so slow queries can be missing. The database administrator makes it a member of pg_monitor.',
      };
    }
  }
  if (state === 'not_set_up' && old) {
    return {
      ...words,
      nextStep:
        'Update the engine’s gateway on the Gateways page first: its release does not accept the login Fivo is set up with now. A login limited to the health columns works with it already.',
    };
  }
  if (state === 'login_too_wide') {
    // Up to M40 a gateway refused a login for what it could read, and for any role.
    const forReading = kinds.filter(
      (kind) => isReadKind(kind) || (old && kind === 'role_membership'),
    );
    if (old && forReading.length > 0) {
      return {
        title: 'The gateway refused the login',
        nextStep:
          'Nothing was read. This gateway’s release accepts only a login limited to the health columns. Update the gateway on the Gateways page first.' +
          (forReading.length < kinds.length
            ? ' The database administrator also takes away the rights to write or administer that are named on the engine’s page, Database.'
            : ' It then tries the same login again.'),
      };
    }
    if (old) {
      return {
        ...words,
        nextStep:
          'The gateway refused the login and read nothing. The database administrator takes away the rights named on the engine’s page, Database.',
      };
    }
    if (kinds.length > 0 && forReading.length === kinds.length) {
      return {
        title: 'The login was refused before the gateway’s update',
        nextStep: 'The gateway accepts such a login now. Its next pass tries it again.',
      };
    }
  }
  if (state === 'not_reachable') {
    const code = DATABASE_ERROR_CODES.find((known) => known === context.code);
    if (code !== undefined) return failureWords(code, context);
  }
  return words;
}

/** The hub's `error` code for an `engine_database` frame it did not store. */
export const ENGINE_DATABASE_REJECTED = 'engine_database_rejected';
