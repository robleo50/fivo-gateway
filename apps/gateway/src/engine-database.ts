/**
 * M30 L3 (openspec/changes/m30-engine-database): the gateway's read-only access to an engine's
 * own PostgreSQL database. Four walls, each built to hold when the one before it fails:
 *
 *   1. The login. The customer's administrator makes it with the setup script: it can read
 *      named columns of the message index tables and nothing else. The self-test below proves
 *      that on every new connection, from the catalog and with a `LIMIT 0` select, before any
 *      recipe runs. A login that can read more is refused whole (`login_too_wide`).
 *   2. Fixed recipes. Every query's text is in this file. A table name is made only from a
 *      channel's local id read out of `d_channels` and checked to be a whole number; every
 *      value is a bound parameter. No SQL comes from Fivo, an agent or a person.
 *   3. The output. A recipe's rows become numbers, times, fixed codes, channel ids and
 *      connector numbers, checked against a strict schema (@fivo/protocol). A database error
 *      becomes a fixed code and, at most, PostgreSQL's five-character SQLSTATE: never its
 *      message, which can hold data.
 *   4. Light use. One connection at a time, only while a pass or a read runs, read-only, with
 *      time limits on the connection, each statement and the whole pass.
 *
 * Nothing here is logged but ids, fixed codes and counts.
 */
import net from 'node:net';
import type { TLSSocket } from 'node:tls';
import { createHash } from 'node:crypto';
import pg from 'pg';
import {
  ENGINE_DATABASE_GRANTED_COLUMNS,
  ENGINE_DATABASE_LIMITS,
  ENGINE_DATABASE_SESSION_FUNCTION,
  ENGINE_DATABASE_SESSION_FUNCTION_BODY,
  DATABASE_SCHEMA_PATTERN,
  recipeDataSchemas,
} from '@fivo/protocol';
import type {
  ChannelCoverage,
  DatabaseErrorCode,
  DatabaseLogin,
  DatabaseProfile,
  DatabaseRecipe,
  LoginTooWideKind,
  RecipeAnswer,
} from '@fivo/protocol';

type Row = Record<string, unknown>;

/** The limits as numbers, so a test may lower one. */
export type DatabaseLimits = {
  -readonly [K in Exclude<keyof typeof ENGINE_DATABASE_LIMITS, 'slowSeconds'>]: number;
};

/** A refusal or a failure as a fixed code. Its message is the code: nothing else. */
export class DatabaseFailure extends Error {
  readonly code: DatabaseErrorCode;
  readonly sqlstate: string | undefined;

  constructor(code: DatabaseErrorCode, sqlstate?: string) {
    super(code);
    this.code = code;
    this.sqlstate = sqlstate;
  }
}

const SQLSTATE = /^[0-9A-Z]{5}$/;
/**
 * Node's codes for a certificate it did not accept. Several name neither TLS nor a certificate
 * (a private CA that is not given is UNABLE_TO_VERIFY_LEAF_SIGNATURE), so all are listed.
 */
const TLS_CODES = new Set([
  'UNABLE_TO_GET_ISSUER_CERT',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
  'UNABLE_TO_GET_CRL',
  'UNABLE_TO_DECRYPT_CERT_SIGNATURE',
  'UNABLE_TO_DECRYPT_CRL_SIGNATURE',
  'UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY',
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'CERT_SIGNATURE_FAILURE',
  'CRL_SIGNATURE_FAILURE',
  'CERT_NOT_YET_VALID',
  'CERT_HAS_EXPIRED',
  'CRL_NOT_YET_VALID',
  'CRL_HAS_EXPIRED',
  'ERROR_IN_CERT_NOT_BEFORE_FIELD',
  'ERROR_IN_CERT_NOT_AFTER_FIELD',
  'ERROR_IN_CRL_LAST_UPDATE_FIELD',
  'ERROR_IN_CRL_NEXT_UPDATE_FIELD',
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'SELF_SIGNED_CERT_IN_CHAIN',
  'CERT_CHAIN_TOO_LONG',
  'CERT_REVOKED',
  'INVALID_CA',
  'PATH_LENGTH_EXCEEDED',
  'INVALID_PURPOSE',
  'CERT_UNTRUSTED',
  'CERT_REJECTED',
  'HOSTNAME_MISMATCH',
  'EPROTO',
]);
const CONNECT_CODES = new Set([
  'ECONNREFUSED',
  'ECONNRESET',
  'ENOTFOUND',
  'EHOSTUNREACH',
  'ENETUNREACH',
  'EAI_AGAIN',
  'EPIPE',
  'ETIMEDOUT',
]);

/**
 * What an error becomes. Only its class, its `code` and two of the driver's own fixed
 * sentences are read; a database's message is never copied.
 */
export function failureOf(error: unknown): DatabaseFailure {
  if (error instanceof DatabaseFailure) return error;
  const code = (error as { code?: unknown } | null)?.code;
  const text = error instanceof Error ? error.message : '';
  if (typeof code === 'string' && SQLSTATE.test(code) && error instanceof pg.DatabaseError) {
    if (code === '28P01' || code === '28000') return new DatabaseFailure('auth_failed', code);
    if (code === '57014') return new DatabaseFailure('statement_timeout', code);
    if (code === '55P03') return new DatabaseFailure('lock_timeout', code);
    if (code === '42501') return new DatabaseFailure('not_granted', code);
    return new DatabaseFailure('database_error', code);
  }
  if (typeof code === 'string') {
    if (CONNECT_CODES.has(code)) return new DatabaseFailure('connect_failed');
    if (TLS_CODES.has(code) || /^ERR_(TLS|SSL|OSSL)/.test(code)) {
      return new DatabaseFailure('tls_failed');
    }
  }
  // The driver's own sentences (pg), compared whole.
  if (text === 'timeout expired') return new DatabaseFailure('connect_timeout');
  if (text === 'Query read timeout') return new DatabaseFailure('statement_timeout');
  if (text === 'The server does not support SSL connections') {
    return new DatabaseFailure('tls_failed');
  }
  return new DatabaseFailure('connect_failed');
}

/** Loopback only: the one place a connection without TLS is accepted. */
export function isLoopbackHost(host: string): boolean {
  if (host === 'localhost' || host === '::1') return true;
  return net.isIPv4(host) && host.startsWith('127.');
}

/** A whole number from the driver (a bigint arrives as text). Throws `bad_answer`. */
function int(value: unknown): number {
  const n = typeof value === 'string' && /^-?\d{1,16}$/.test(value) ? Number(value) : value;
  if (typeof n !== 'number' || !Number.isSafeInteger(n)) throw new DatabaseFailure('bad_answer');
  return n;
}
const intOrNull = (value: unknown): number | null =>
  value === null || value === undefined ? null : int(value);

const LOCAL_ID = /^\d{1,18}$/;
const CHANNEL_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ident = (schema: string, table: string): string => `"${schema}"."${table}"`;

export interface SessionOptions {
  /** Every statement's text, before it is sent (tests print and check them). */
  trace?: (sql: string) => void;
  limits?: Partial<DatabaseLimits>;
  now?: () => number;
  /** M30 L6: more session settings, as fixed `name=value` texts (never a caller's value). */
  settings?: readonly string[];
}

/** What a session needs of a profile: an engine's own database, or a supporting one (M30 L6). */
export type SessionProfile = Pick<
  DatabaseProfile,
  'system' | 'host' | 'port' | 'database' | 'schema' | 'tls'
>;

/** One open connection: read-only, time-limited, closed by the caller in a `finally`. */
export class DatabaseSession {
  readonly schema: string;
  readonly #client: pg.Client;
  readonly #options: SessionOptions;
  readonly #deadline: number;
  #timer: NodeJS.Timeout | undefined;
  #expired = false;
  #closed = false;

  private constructor(client: pg.Client, schema: string, options: SessionOptions, totalMs: number) {
    this.#client = client;
    this.schema = schema;
    this.#options = options;
    this.#deadline = Date.now() + totalMs;
    this.#timer = setTimeout(() => {
      this.#expired = true;
      this.#destroy();
    }, totalMs);
    this.#timer.unref();
  }

  /** Opens the one connection. Throws DatabaseFailure; nothing of the login is in it. */
  static async open(
    profile: SessionProfile,
    login: DatabaseLogin,
    options: SessionOptions = {},
  ): Promise<DatabaseSession> {
    const limits = { ...ENGINE_DATABASE_LIMITS, ...options.limits };
    if (profile.system !== 'postgres') throw new DatabaseFailure('not_supported');
    if (!DATABASE_SCHEMA_PATTERN.test(profile.schema)) throw new DatabaseFailure('bad_answer');
    // The login is used only for the database it was sealed for.
    if (
      login.host !== profile.host ||
      login.port !== profile.port ||
      login.database !== profile.database
    ) {
      throw new DatabaseFailure('no_login');
    }
    const tls = profile.tls;
    if (tls.mode === 'loopback_clear' && !isLoopbackHost(profile.host)) {
      throw new DatabaseFailure('clear_text_refused');
    }
    const pinned = tls.mode === 'pin' ? tls.fingerprint.toUpperCase() : undefined;
    // eslint-disable-next-line prefer-const
    let client: pg.Client;
    const checkPin = (): void => {
      if (pinned === undefined) return;
      const stream = (client as unknown as { connection: { stream: Partial<TLSSocket> } })
        .connection.stream;
      const raw = stream.getPeerCertificate?.()?.raw;
      const seen =
        raw === undefined
          ? undefined
          : (createHash('sha256').update(raw).digest('hex').match(/../g) ?? [])
              .join(':')
              .toUpperCase();
      if (seen !== pinned) throw new DatabaseFailure('certificate_mismatch');
    };
    client = new pg.Client({
      host: profile.host,
      port: profile.port,
      database: profile.database,
      user: login.user,
      // Asked for only when the server wants it, after the TLS handshake: a server whose
      // certificate is not the pinned one never gets the password.
      password: () => {
        checkPin();
        return login.password;
      },
      ssl:
        tls.mode === 'loopback_clear'
          ? false
          : tls.mode === 'pin'
            ? { rejectUnauthorized: false }
            : { rejectUnauthorized: true, ...(tls.ca_pem ? { ca: tls.ca_pem } : {}) },
      connectionTimeoutMillis: limits.connectMs,
      // The driver's own limit, a little above the server's, for a server that does not answer.
      query_timeout: limits.statementMs + 2_000,
      application_name: 'fivo-gateway',
      // The session is read-only and time-limited whatever the login's own settings say.
      options: [
        '-c default_transaction_read_only=on',
        `-c statement_timeout=${limits.statementMs}`,
        `-c lock_timeout=${limits.lockMs}`,
        `-c idle_in_transaction_session_timeout=${limits.idleInTransactionMs}`,
        ...(options.settings ?? []).map((setting) => `-c ${setting}`),
      ].join(' '),
    });
    // A socket error after connect must not crash the process; queries report it.
    client.on('error', () => undefined);
    try {
      await client.connect();
      // A server that asked for no password is checked here, before any statement.
      checkPin();
    } catch (error) {
      client.end().catch(() => undefined);
      throw failureOf(error);
    }
    return new DatabaseSession(client, profile.schema, options, limits.totalMs);
  }

  /** Milliseconds left of the total limit. */
  left(): number {
    return this.#deadline - Date.now();
  }

  /** One statement: fixed text, bound parameters. Throws DatabaseFailure. */
  async query(sql: string, values: readonly unknown[] = []): Promise<Row[]> {
    if (this.#expired || this.left() <= 0) throw new DatabaseFailure('time_limit');
    if (this.#closed) throw new DatabaseFailure('connect_failed');
    this.#options.trace?.(sql);
    try {
      const result = await this.#client.query<Row>(sql, [...values]);
      return result.rows;
    } catch (error) {
      if (this.#expired) throw new DatabaseFailure('time_limit');
      throw failureOf(error);
    }
  }

  async close(): Promise<void> {
    if (this.#closed) return;
    this.#closed = true;
    clearTimeout(this.#timer);
    // Never waits on a server that stopped answering.
    const ended = this.#client.end().catch(() => undefined);
    const waited = new Promise<void>((resolve) => setTimeout(resolve, 1_000).unref());
    await Promise.race([ended, waited]);
    this.#destroy();
  }

  #destroy(): void {
    const stream = (this.#client as unknown as { connection?: { stream?: { destroy(): void } } })
      .connection?.stream;
    stream?.destroy();
  }
}

// ---------------------------------------------------------------------------------------------
// The self-test

const NOT_SYSTEM = `n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'`;

/** The login's own attributes, memberships and what it owns. Catalog only. */
export const SELF_TEST_ROLE_SQL = `
SELECT r.rolsuper, r.rolcreatedb, r.rolcreaterole, r.rolreplication, r.rolbypassrls,
  (SELECT count(*) FROM pg_catalog.pg_auth_members m
     WHERE m.member = r.oid OR m.roleid = r.oid)::int AS memberships,
  ((SELECT count(*) FROM pg_catalog.pg_class c WHERE c.relowner = r.oid)
   + (SELECT count(*) FROM pg_catalog.pg_proc p WHERE p.proowner = r.oid)
   + (SELECT count(*) FROM pg_catalog.pg_namespace s WHERE s.nspowner = r.oid)
   + (SELECT count(*) FROM pg_catalog.pg_database d WHERE d.datdba = r.oid))::int AS owned,
  (SELECT count(*) FROM pg_catalog.pg_default_acl d, LATERAL aclexplode(d.defaclacl) a
     WHERE a.grantee = r.oid)::int AS default_acls,
  (EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n, LATERAL aclexplode(n.nspacl) a
     WHERE ${NOT_SYSTEM} AND a.grantee = r.oid AND a.privilege_type = 'CREATE')
   OR has_database_privilege(r.oid, current_database(), 'CREATE')) AS can_create,
  EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n, LATERAL aclexplode(n.nspacl) a
     WHERE n.nspname = $1 AND a.grantee = 0 AND a.privilege_type = 'CREATE') AS public_can_create,
  current_setting('server_version_num')::int AS version_num,
  current_setting('transaction_read_only') = 'on' AS read_only
FROM pg_catalog.pg_roles r WHERE r.rolname = current_user`;

/**
 * Every table, view and sequence outside the system schemas, by kind, that the login holds a
 * right on beyond the list. Counts per kind: no name, no row.
 *
 * One exception: a table or view that belongs to an extension (`pg_depend`, type `e`), such as
 * the views of pg_stat_statements, on which the login can do no more than any role can by a
 * SELECT right of PUBLIC. A write right, or a right granted to the login itself, still counts.
 */
export const SELF_TEST_TABLES_SQL = `
WITH rels AS (
  SELECT c.oid, c.relkind,
    EXISTS (SELECT 1 FROM pg_catalog.pg_depend d
            WHERE d.classid = 'pg_catalog.pg_class'::regclass AND d.objid = c.oid
              AND d.refclassid = 'pg_catalog.pg_extension'::regclass AND d.deptype = 'e')
      AS of_extension,
    EXISTS (SELECT 1 FROM aclexplode(c.relacl) a WHERE a.grantee = me.oid)
      OR EXISTS (SELECT 1 FROM pg_catalog.pg_attribute t, LATERAL aclexplode(t.attacl) a
                 WHERE t.attrelid = c.oid AND a.grantee = me.oid)
      AS named,
    CASE
      WHEN n.nspname <> $1 OR c.relkind = 'S' THEN 'other_table'
      WHEN c.relname = 'd_channels' THEN 'd_channels'
      WHEN c.relname ~ '^d_m[0-9]+$' THEN 'd_m'
      WHEN c.relname ~ '^d_mm[0-9]+$' THEN 'd_mm'
      WHEN c.relname ~ '^d_ms[0-9]+$' THEN 'd_ms'
      WHEN c.relname ~ '^d_mc[0-9]+$' THEN 'message_content'
      WHEN c.relname ~ '^d_mcm[0-9]+$' THEN 'custom_metadata'
      WHEN c.relname ~ '^d_ma[0-9]+$' THEN 'attachments'
      WHEN c.relname = 'configuration' THEN 'configuration'
      WHEN c.relname IN ('channel', 'channel_group', 'code_template', 'code_template_library',
                         'script', 'alert') THEN 'definitions'
      WHEN c.relname = 'event' THEN 'events'
      WHEN c.relname IN ('person', 'person_password', 'person_preference') THEN 'people'
      ELSE 'other_table'
    END AS kind
  FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  CROSS JOIN (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = current_user) me
  WHERE c.relkind IN ('r', 'v', 'm', 'f', 'p', 'S') AND ${NOT_SYSTEM}
), found AS (
  SELECT CASE
    WHEN rels.kind = 'other_table' AND rels.of_extension AND rels.relkind <> 'S'
      AND NOT rels.named
      AND NOT has_table_privilege(rels.oid, 'INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')
      AND NOT has_any_column_privilege(rels.oid, 'INSERT, UPDATE, REFERENCES') THEN NULL
    WHEN rels.kind NOT IN ('d_channels', 'd_m', 'd_mm', 'd_ms') THEN
      CASE WHEN (rels.relkind = 'S' AND has_sequence_privilege(rels.oid, 'USAGE, SELECT, UPDATE'))
             OR (rels.relkind <> 'S' AND (
                  has_table_privilege(rels.oid,
                    'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')
                  OR has_any_column_privilege(rels.oid, 'SELECT, INSERT, UPDATE, REFERENCES')))
           THEN rels.kind END
    WHEN has_table_privilege(rels.oid, 'INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')
      OR has_any_column_privilege(rels.oid, 'INSERT, UPDATE, REFERENCES') THEN 'write_right'
    WHEN EXISTS (
      SELECT 1 FROM pg_catalog.pg_attribute a
      WHERE a.attrelid = rels.oid AND a.attnum > 0 AND NOT a.attisdropped
        AND has_column_privilege(rels.oid, a.attnum, 'SELECT')
        AND NOT (a.attname = ANY (CASE rels.kind
              WHEN 'd_channels' THEN $2::text[] WHEN 'd_m' THEN $3::text[]
              WHEN 'd_mm' THEN $4::text[] ELSE $5::text[] END))) THEN 'message_columns'
  END AS wide
  FROM rels
)
SELECT wide AS kind, count(*)::int AS n FROM found WHERE wide IS NOT NULL GROUP BY wide`;

/** Functions that run with their owner's rights and that the login may call, but ours. */
export const SELF_TEST_FUNCTIONS_SQL = `
SELECT count(*)::int AS n
FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
WHERE p.prosecdef AND ${NOT_SYSTEM} AND has_function_privilege(p.oid, 'EXECUTE')
  AND NOT (n.nspname = $1 AND p.proname = $2 AND p.pronargs = 0)`;

/** The session function as it is stored: its shape and a digest of its body, never the body. */
export const SESSION_FUNCTION_SQL = `
SELECT p.prosecdef, p.pronargs::int AS args, l.lanname = 'sql' AS is_sql,
  coalesce(p.proconfig, '{}') = ARRAY['search_path=pg_catalog, pg_temp'] AS path_fixed,
  md5(replace(p.prosrc, chr(13), '')) AS body_md5,
  has_function_privilege(p.oid, 'EXECUTE') AS can_call
FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
JOIN pg_catalog.pg_language l ON l.oid = p.prolang
WHERE n.nspname = $1 AND p.proname = $2`;

const BODY_MD5 = createHash('md5')
  .update(ENGINE_DATABASE_SESSION_FUNCTION_BODY.replaceAll('\r', ''))
  .digest('hex');

/** The channels of `d_channels`, with whether the login holds the grants a recipe needs. */
const channelsSql = (schema: string, sizes: boolean): string => `
SELECT ch.local_channel_id::text AS local_id, ch.channel_id::text AS channel_id,
  coalesce(has_column_privilege(m.oid, 'id', 'SELECT')
       AND has_column_privilege(m.oid, 'received_date', 'SELECT'), false) AS m_ok,
  coalesce(has_column_privilege(mm.oid, 'id', 'SELECT')
       AND has_column_privilege(mm.oid, 'status', 'SELECT')
       AND has_column_privilege(mm.oid, 'received_date', 'SELECT'), false) AS mm_ok,
  coalesce(has_column_privilege(ms.oid, 'metadata_id', 'SELECT'), false) AS ms_ok${
    sizes
      ? `,
  (coalesce(pg_total_relation_size(m.oid), 0) + coalesce(pg_total_relation_size(mm.oid), 0)
   + coalesce(pg_total_relation_size(ms.oid), 0))::text AS message_bytes,
  (coalesce(pg_total_relation_size(mc.oid), 0)
   + coalesce(pg_total_relation_size(mcm.oid), 0))::text AS content_bytes,
  coalesce(pg_total_relation_size(ma.oid), 0)::text AS attachment_bytes`
      : ''
  }
FROM ${ident(schema, 'd_channels')} ch
CROSS JOIN (SELECT oid FROM pg_catalog.pg_namespace WHERE nspname = $1) ns
LEFT JOIN pg_catalog.pg_class m
  ON m.relnamespace = ns.oid AND m.relname = 'd_m' || ch.local_channel_id::text
LEFT JOIN pg_catalog.pg_class mm
  ON mm.relnamespace = ns.oid AND mm.relname = 'd_mm' || ch.local_channel_id::text
LEFT JOIN pg_catalog.pg_class ms
  ON ms.relnamespace = ns.oid AND ms.relname = 'd_ms' || ch.local_channel_id::text${
    sizes
      ? `
LEFT JOIN pg_catalog.pg_class mc
  ON mc.relnamespace = ns.oid AND mc.relname = 'd_mc' || ch.local_channel_id::text
LEFT JOIN pg_catalog.pg_class mcm
  ON mcm.relnamespace = ns.oid AND mcm.relname = 'd_mcm' || ch.local_channel_id::text
LEFT JOIN pg_catalog.pg_class ma
  ON ma.relnamespace = ns.oid AND ma.relname = 'd_ma' || ch.local_channel_id::text`
      : ''
  }
ORDER BY ch.local_channel_id LIMIT $2`;

/** The second proof: a select that asks for no row. `42501` is the answer of a safe login. */
const probeSql = (schema: string, table: string, column = '1'): string =>
  `SELECT ${column} FROM ${ident(schema, table)} LIMIT 0`;

/** The engine's own tables the login must be refused on, by kind. */
const NAMED_PROBES: readonly (readonly [string, LoginTooWideKind])[] = [
  ['configuration', 'configuration'],
  ['channel', 'definitions'],
  ['script', 'definitions'],
  ['code_template', 'definitions'],
  ['event', 'events'],
  ['person', 'people'],
  ['person_password', 'people'],
];
/** Per channel: the three content tables, and the one column of `d_mm` that is text. */
const CHANNEL_PROBES: readonly (readonly [string, LoginTooWideKind, string?])[] = [
  ['d_mc', 'message_content'],
  ['d_mcm', 'custom_metadata'],
  ['d_ma', 'attachments'],
  ['d_mm', 'message_columns', 'connector_name'],
];
/** Channels whose tables get the `LIMIT 0` proof on one connection (it rotates). */
const PROBED_CHANNELS = 4;

export interface ChannelRow {
  localId: string;
  channelId: string;
  mOk: boolean;
  mmOk: boolean;
  msOk: boolean;
  bytes?: { message: number; content: number; attachment: number };
}

export interface SelfTest {
  /** Empty when the login is as narrow as the setup script makes it. */
  tooWide: LoginTooWideKind[];
  versionNum: number;
  /** PUBLIC may create in the engine's schema: said, not refused. */
  publicCanCreate: boolean;
  /** The session function is there, unchanged, and may be called. */
  sessionFunction: boolean;
  channels: ChannelRow[];
  coverage: ChannelCoverage;
  /** How many `LIMIT 0` selects ran and how many the server refused with 42501. */
  probes: { run: number; refused: number; absent: number };
  /** The sizes could not be read (a lock or a time limit): `storage` answers this code. */
  sizesFailure?: DatabaseFailure;
}

/**
 * The self-test: run on every new connection, before any recipe. It selects no row value: the
 * catalog's privilege functions first, then a `LIMIT 0` select per table as a second proof.
 */
export async function selfTest(
  session: DatabaseSession,
  options: { rotate?: number; sizes?: boolean; limits?: Partial<DatabaseLimits> } = {},
): Promise<SelfTest> {
  const limits = { ...ENGINE_DATABASE_LIMITS, ...options.limits };
  const { schema } = session;
  const wide = new Set<LoginTooWideKind>();
  let roleRows: Row[];
  try {
    roleRows = await session.query(SELF_TEST_ROLE_SQL, [schema]);
  } catch (error) {
    const failure = failureOf(error);
    // 3F000: no such schema.
    if (failure.sqlstate === '3F000') throw new DatabaseFailure('not_an_engine_database', '3F000');
    throw failure;
  }
  const role = roleRows[0];
  if (role === undefined || role.read_only !== true) throw new DatabaseFailure('self_test_failed');
  if (role.rolsuper === true) wide.add('superuser');
  if (role.rolcreatedb === true) wide.add('create_database');
  if (role.rolcreaterole === true) wide.add('create_role');
  if (role.rolreplication === true) wide.add('replication');
  if (role.rolbypassrls === true) wide.add('bypass_row_security');
  if (int(role.memberships) > 0) wide.add('role_membership');
  if (int(role.owned) > 0) wide.add('owns_objects');
  if (int(role.default_acls) > 0) wide.add('default_privileges');
  if (role.can_create === true) wide.add('schema_create');
  const versionNum = int(role.version_num);
  const publicCanCreate = role.public_can_create === true;

  const granted = ENGINE_DATABASE_GRANTED_COLUMNS;
  const tables = await session.query(SELF_TEST_TABLES_SQL, [
    schema,
    [...granted.d_channels],
    [...granted.d_m],
    [...granted.d_mm],
    [...granted.d_ms],
  ]);
  for (const row of tables) wide.add(row.kind as LoginTooWideKind);
  const functions = await session.query(SELF_TEST_FUNCTIONS_SQL, [
    schema,
    ENGINE_DATABASE_SESSION_FUNCTION,
  ]);
  if (int(functions[0]?.n) > 0) wide.add('definer_function');

  const empty: ChannelCoverage = {
    listed: 0,
    over_cap: false,
    bad_ids: 0,
    not_granted: 0,
    not_granted_ids: [],
  };
  const probes = { run: 0, refused: 0, absent: 0 };
  if (wide.size > 0) {
    return {
      tooWide: [...wide],
      versionNum,
      publicCanCreate,
      sessionFunction: false,
      channels: [],
      coverage: empty,
      probes,
    };
  }

  // The channel list: local ids and channel ids, the only rows of the engine the gateway keeps.
  let listed: Row[] | undefined;
  let sizes = options.sizes === true;
  let sizesFailure: DatabaseFailure | undefined;
  try {
    if (sizes) {
      // Reading a size waits for a table that is locked: then the list is read without sizes,
      // and only `storage` fails.
      try {
        listed = await session.query(channelsSql(schema, true), [schema, limits.maxChannels + 1]);
      } catch (error) {
        sizesFailure = failureOf(error);
        if (sizesFailure.code !== 'lock_timeout' && sizesFailure.code !== 'statement_timeout') {
          throw sizesFailure;
        }
        sizes = false;
      }
    }
    listed ??= await session.query(channelsSql(schema, false), [schema, limits.maxChannels + 1]);
  } catch (error) {
    const failure = failureOf(error);
    // 42P01: no such table. 42501 stays `not_granted`: the setup script was not run.
    if (failure.sqlstate === '42P01') throw new DatabaseFailure('not_an_engine_database', '42P01');
    throw failure;
  }
  const coverage: ChannelCoverage = { ...empty, not_granted_ids: [] };
  coverage.over_cap = listed.length > limits.maxChannels;
  const channels: ChannelRow[] = [];
  for (const row of listed.slice(0, limits.maxChannels)) {
    const localId = row.local_id;
    const channelId = row.channel_id;
    if (
      typeof localId !== 'string' ||
      !LOCAL_ID.test(localId) ||
      typeof channelId !== 'string' ||
      !CHANNEL_ID.test(channelId)
    ) {
      coverage.bad_ids += 1;
      continue;
    }
    const channel: ChannelRow = {
      localId,
      channelId: channelId.toLowerCase(),
      mOk: row.m_ok === true,
      mmOk: row.mm_ok === true,
      msOk: row.ms_ok === true,
    };
    if (sizes) {
      channel.bytes = {
        message: int(row.message_bytes),
        content: int(row.content_bytes),
        attachment: int(row.attachment_bytes),
      };
    }
    channels.push(channel);
    if (!(channel.mOk && channel.mmOk && channel.msOk)) {
      coverage.not_granted += 1;
      if (coverage.not_granted_ids.length < limits.maxNamedChannels) {
        coverage.not_granted_ids.push(channel.channelId);
      }
    }
  }
  coverage.listed = channels.length;

  // The second proof. A select that succeeds is a right the catalog check did not show.
  const probe = async (table: string, kind: LoginTooWideKind, column?: string): Promise<void> => {
    probes.run += 1;
    try {
      await session.query(probeSql(schema, table, column));
      wide.add(kind);
    } catch (error) {
      const failure = failureOf(error);
      if (failure.sqlstate === '42501') probes.refused += 1;
      else if (failure.sqlstate === '42P01' || failure.sqlstate === '42703') probes.absent += 1;
      else throw failure;
    }
  };
  for (const [table, kind] of NAMED_PROBES) await probe(table, kind);
  const start = channels.length === 0 ? 0 : (options.rotate ?? 0) % channels.length;
  for (let i = 0; i < Math.min(PROBED_CHANNELS, channels.length); i += 1) {
    const channel = channels[(start + i) % channels.length] as ChannelRow;
    for (const [prefix, kind, column] of CHANNEL_PROBES) {
      await probe(`${prefix}${channel.localId}`, kind, column);
    }
  }

  let sessionFunction = false;
  const fn = (
    await session.query(SESSION_FUNCTION_SQL, [schema, ENGINE_DATABASE_SESSION_FUNCTION])
  )[0];
  if (fn !== undefined) {
    sessionFunction =
      fn.prosecdef === true &&
      fn.args === 0 &&
      fn.is_sql === true &&
      fn.path_fixed === true &&
      fn.body_md5 === BODY_MD5 &&
      fn.can_call === true;
  }
  return {
    tooWide: [...wide],
    versionNum,
    publicCanCreate,
    sessionFunction,
    channels,
    coverage,
    probes,
    ...(sizesFailure === undefined ? {} : { sizesFailure }),
  };
}

// ---------------------------------------------------------------------------------------------
// The recipes

export const REACHABLE_SQL = 'SELECT 1 AS ok';

export const CONNECTIONS_SQL = `
SELECT
  (SELECT count(*) FROM pg_catalog.pg_stat_activity a
     WHERE a.datname = current_database())::int AS used,
  (SELECT count(*) FROM pg_catalog.pg_stat_activity a WHERE a.datid IS NOT NULL)::int AS used_server,
  current_setting('max_connections')::int AS max_connections,
  (SELECT d.datconnlimit FROM pg_catalog.pg_database d
     WHERE d.datname = current_database())::int AS database_limit,
  pg_catalog.pg_database_size(current_database())::text AS database_bytes`;

/** `waitstart` is PostgreSQL 14's; an older server gives the count alone. */
export const locksSql = (versionNum: number): string => `
SELECT count(DISTINCT l.pid)::int AS blocked_sessions,
  ${
    versionNum >= 140000
      ? `floor(extract(epoch FROM max(clock_timestamp() - l.waitstart)) * 1000)::bigint`
      : 'NULL::bigint'
  } AS longest_wait_ms
FROM pg_catalog.pg_locks l JOIN pg_catalog.pg_stat_activity a ON a.pid = l.pid
WHERE NOT l.granted AND a.datname = current_database()`;

export const slowQueriesSql = (schema: string): string => `
SELECT sessions, active, idle, idle_in_transaction, waiting, running_over_30s, running_over_300s,
  longest_running_ms, longest_transaction_ms
FROM ${ident(schema, ENGINE_DATABASE_SESSION_FUNCTION)}()`;

/** Per connector with a queue: how many (counted to a cap) and the oldest of those. */
export const queueAgeSql = (schema: string, localId: string): string => `
SELECT s.metadata_id::int AS connector, q.queued,
  floor(extract(epoch FROM q.oldest) * 1000)::bigint AS oldest_ms
FROM (SELECT DISTINCT metadata_id FROM ${ident(schema, `d_ms${localId}`)}
      WHERE metadata_id IS NOT NULL) s
CROSS JOIN LATERAL (
  SELECT count(*)::int AS queued, min(x.received_date) AS oldest
  FROM (SELECT received_date FROM ${ident(schema, `d_mm${localId}`)}
        WHERE id = s.metadata_id AND status = 'Q' LIMIT $1) x) q
WHERE q.queued > 0
ORDER BY 1 LIMIT $2`;

/** The oldest message and an estimate of how many: two index probes and the catalog. */
export const pruningSql = (schema: string, localId: string): string => `
SELECT floor(extract(epoch FROM o.received_date) * 1000)::bigint AS oldest_ms, o.id AS min_id,
  (SELECT x.id FROM ${ident(schema, `d_m${localId}`)} x ORDER BY x.id DESC LIMIT 1) AS max_id,
  (SELECT c.reltuples::bigint FROM pg_catalog.pg_class c
     JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = $1 AND c.relname = $2) AS estimate
FROM (SELECT id, received_date FROM ${ident(schema, `d_m${localId}`)}
      ORDER BY id ASC LIMIT 1) o`;

/** Every recipe's SQL as it is sent, for a made-up channel 1 (docs and the EXPLAIN test). */
export function recipeSqlTexts(schema: string, versionNum: number): Record<string, string> {
  return {
    reachable: REACHABLE_SQL,
    connections: CONNECTIONS_SQL,
    locks: locksSql(versionNum),
    slow_queries: slowQueriesSql(schema),
    queue_age: queueAgeSql(schema, '1'),
    storage: channelsSql(schema, true),
    pruning: pruningSql(schema, '1'),
    channels: channelsSql(schema, false),
  };
}

export const needsChannels = (recipe: DatabaseRecipe): boolean =>
  recipe === 'queue_age' || recipe === 'storage' || recipe === 'pruning';

type Limits = DatabaseLimits;

/**
 * One channel's query. A table that is locked or slow is counted as not reached, a right that
 * was taken away since the list was read as not granted; the other channels are still read.
 */
async function perChannel(
  cover: { not_granted: number; not_reached: number },
  query: () => Promise<Row[]>,
): Promise<Row[] | undefined> {
  try {
    return await query();
  } catch (error) {
    const failure = failureOf(error);
    if (failure.code === 'lock_timeout' || failure.code === 'statement_timeout') {
      cover.not_reached += 1;
      return undefined;
    }
    if (failure.code === 'not_granted') {
      cover.not_granted += 1;
      return undefined;
    }
    throw failure;
  }
}

async function build<R extends DatabaseRecipe>(
  recipe: R,
  session: DatabaseSession,
  test: SelfTest,
  limits: Limits,
): Promise<unknown> {
  const { schema } = session;
  switch (recipe) {
    case 'reachable': {
      const started = performance.now();
      await session.query(REACHABLE_SQL);
      return { ms: Math.round(performance.now() - started), server_version_num: test.versionNum };
    }
    case 'connections': {
      const row = (await session.query(CONNECTIONS_SQL))[0] ?? {};
      return {
        used: int(row.used),
        used_server: int(row.used_server),
        max_connections: int(row.max_connections),
        database_limit: int(row.database_limit),
        database_bytes: int(row.database_bytes),
      };
    }
    case 'locks': {
      const row = (await session.query(locksSql(test.versionNum)))[0] ?? {};
      return {
        blocked_sessions: int(row.blocked_sessions),
        longest_wait_ms: intOrNull(row.longest_wait_ms),
      };
    }
    case 'slow_queries': {
      if (!test.sessionFunction) throw new DatabaseFailure('not_available');
      const row = (await session.query(slowQueriesSql(schema)))[0] ?? {};
      return {
        sessions: int(row.sessions),
        active: int(row.active),
        idle: int(row.idle),
        idle_in_transaction: int(row.idle_in_transaction),
        waiting: int(row.waiting),
        running_over_30s: int(row.running_over_30s),
        running_over_300s: int(row.running_over_300s),
        longest_running_ms: int(row.longest_running_ms),
        longest_transaction_ms: int(row.longest_transaction_ms),
      };
    }
    case 'storage': {
      if (test.sizesFailure !== undefined) throw test.sizesFailure;
      if (test.channels.some((channel) => channel.bytes === undefined)) {
        throw new DatabaseFailure('not_available');
      }
      return {
        channels: test.channels.map((channel) => ({
          channel_id: channel.channelId,
          message_bytes: channel.bytes?.message ?? 0,
          content_bytes: channel.bytes?.content ?? 0,
          attachment_bytes: channel.bytes?.attachment ?? 0,
        })),
        channels_read: test.channels.length,
      };
    }
    case 'queue_age': {
      const queues: unknown[] = [];
      const cover = { channels_read: 0, not_granted: 0, not_reached: 0 };
      for (const channel of test.channels) {
        if (!(channel.mmOk && channel.msOk)) cover.not_granted += 1;
        else if (session.left() < limits.statementMs) cover.not_reached += 1;
        else {
          const rows = await perChannel(cover, () =>
            session.query(queueAgeSql(schema, channel.localId), [
              limits.queueCountCap,
              limits.maxConnectors,
            ]),
          );
          if (rows === undefined) continue;
          cover.channels_read += 1;
          for (const row of rows) {
            const queued = int(row.queued);
            queues.push({
              channel_id: channel.channelId,
              connector: int(row.connector),
              queued,
              capped: queued >= limits.queueCountCap,
              oldest_at: intOrNull(row.oldest_ms),
            });
          }
        }
      }
      return { queues, ...cover };
    }
    case 'pruning': {
      const channels: unknown[] = [];
      const cover = { channels_read: 0, not_granted: 0, not_reached: 0 };
      for (const channel of test.channels) {
        if (!channel.mOk) cover.not_granted += 1;
        else if (session.left() < limits.statementMs) cover.not_reached += 1;
        else {
          const rows = await perChannel(cover, () =>
            session.query(pruningSql(schema, channel.localId), [schema, `d_m${channel.localId}`]),
          );
          if (rows === undefined) continue;
          const row = rows[0];
          cover.channels_read += 1;
          const estimate = row === undefined ? 0 : (intOrNull(row.estimate) ?? -1);
          channels.push({
            channel_id: channel.channelId,
            oldest_received_at: row === undefined ? null : intOrNull(row.oldest_ms),
            messages_estimate:
              row === undefined
                ? 0
                : estimate > 0
                  ? estimate
                  : int(row.max_id) - int(row.min_id) + 1,
            estimate_from: row === undefined ? 'empty' : estimate > 0 ? 'statistics' : 'id_span',
          });
        }
      }
      return { channels, ...cover };
    }
    default:
      throw new DatabaseFailure('not_supported');
  }
}

/**
 * Runs one recipe on a connection that passed the self-test. Never throws: a failure is a
 * fixed code. The answer is checked against the recipe's strict schema before it is returned.
 */
export async function runRecipe<R extends DatabaseRecipe>(
  recipe: R,
  session: DatabaseSession,
  test: SelfTest,
  limitOverrides: Partial<Limits> = {},
): Promise<RecipeAnswer<R>> {
  const limits: Limits = { ...ENGINE_DATABASE_LIMITS, ...limitOverrides };
  if (test.tooWide.length > 0) {
    return { status: 'failed', code: 'login_too_wide' } as RecipeAnswer<R>;
  }
  const started = performance.now();
  try {
    const data = await build(recipe, session, test, limits);
    const checked = recipeDataSchemas[recipe].safeParse(data);
    if (!checked.success) return { status: 'failed', code: 'bad_answer' } as RecipeAnswer<R>;
    return {
      status: 'ok',
      took_ms: Math.round(performance.now() - started),
      data: checked.data,
    } as RecipeAnswer<R>;
  } catch (error) {
    const failure = failureOf(error);
    return {
      status: 'failed',
      code: failure.code,
      ...(failure.sqlstate === undefined ? {} : { sqlstate: failure.sqlstate }),
    } as RecipeAnswer<R>;
  }
}
