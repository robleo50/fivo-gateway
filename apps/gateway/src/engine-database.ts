/**
 * M30 L3 (openspec/changes/m30-engine-database): the gateway's read-only access to an engine's
 * own PostgreSQL database. Four walls:
 *
 *   1. Fixed queries, the main wall since M40: the login may be able to read message content
 *      (Rob, 2026-12-30), and no text here selects it. Every text the gateway can send is in the
 *      one list `ENGINE_SQL` and is sent by `ask` alone; a test holds each text to the allowed
 *      tables and columns. A table name is made only from a channel's local id read out of
 *      `d_channels` and checked to be a whole number; every value is a bound parameter. No SQL
 *      comes from Fivo, an agent or a person.
 *   2. The login. It can write nothing and administer nothing. The self-test below proves that
 *      on every new connection, from the catalog, before any recipe runs. A login that can is
 *      refused whole (`login_too_wide`).
 *   3. The output. A recipe's rows become numbers, times, fixed codes, channel ids and
 *      connector numbers, checked against a strict schema (@fivo/protocol). A database error
 *      becomes a fixed code and, at most, PostgreSQL's five-character SQLSTATE: never its
 *      message, which can hold data.
 *   4. Light use. One connection at a time, only while a pass or a read runs, read-only, with
 *      time limits on the connection, each statement and the whole pass.
 *
 * Nothing here is logged but ids, fixed codes and counts. The server's own folders (M40, `disk`)
 * are read to ask this machine how full their drives are and go no further than its memory.
 */
import net from 'node:net';
import type { TLSSocket } from 'node:tls';
import { createHash } from 'node:crypto';
import pg from 'pg';
import {
  DATABASE_PRUNE_GRACE_DAYS,
  ENGINE_DATABASE_ALLOWED_ROLES,
  ENGINE_DATABASE_LIMITS,
  ENGINE_DATABASE_ROLES,
  ENGINE_DATABASE_SESSION_FUNCTION,
  ENGINE_DATABASE_SESSION_FUNCTION_BODY,
  DATABASE_MAX_DRIVES,
  DATABASE_SCHEMA_PATTERN,
  olderThanAnswerSchema,
  recipeDataSchemas,
} from '@fivo/protocol';
import type {
  ChannelCoverage,
  DatabaseErrorCode,
  DatabaseLogin,
  DatabaseLoginFacts,
  DatabaseProfile,
  DatabaseRecipe,
  LoginTooWideKind,
  OlderThanAnswer,
  PastLimit,
  RecipeAnswer,
} from '@fivo/protocol';
import { endsHere, plainAddress, readDrives } from './engine-database-disk';
import type { FileSystem, SocketEnds } from './engine-database-disk';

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
    return new DatabaseFailure('tls_not_offered');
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

  /** The two ends of this connection's own socket, as the gateway's machine sees them. */
  ends(): SocketEnds {
    const stream = (this.#client as unknown as { connection?: { stream?: Partial<TLSSocket> } })
      .connection?.stream;
    return {
      localAddress: stream?.localAddress,
      localPort: stream?.localPort,
      remoteAddress: stream?.remoteAddress,
      remotePort: stream?.remotePort,
    };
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

/**
 * The login and every role it is a member of, directly or through another one, to the end. A
 * right of any of them counts as the login's own, also while the role takes no effect: a member
 * can switch to its role, so "not inherited" protects nothing.
 */
const HELD = `me AS (
  SELECT r.oid, r.rolsuper, r.rolcreatedb, r.rolcreaterole, r.rolreplication, r.rolbypassrls
  FROM pg_catalog.pg_roles r WHERE r.rolname = current_user
), held AS (
  SELECT me.oid FROM me
  UNION
  SELECT m.roleid FROM held h JOIN pg_catalog.pg_auth_members m ON m.member = h.oid
)`;

/**
 * The login's own attributes, its roles, what it owns and may create, and which of the two roles
 * of the setup are in effect. `$1` the roles on the list. Catalog only.
 *
 * `pg_has_role(..., 'USAGE')` is true only for a role whose rights are inherited: on 14 and 15
 * by the login's own setting, from 16 on by the option of each grant.
 */
export const ENGINE_LOGIN_ROLE_SQL = `
WITH RECURSIVE ${HELD}, listed AS (
  SELECT r.oid, r.rolname::text AS name FROM pg_catalog.pg_roles r WHERE r.rolname = ANY ($1::text[])
)
SELECT me.rolsuper, me.rolcreatedb, me.rolcreaterole, me.rolreplication, me.rolbypassrls,
  (SELECT count(*) FROM held h WHERE h.oid <> me.oid
     AND NOT EXISTS (SELECT 1 FROM listed l WHERE l.oid = h.oid))::int AS other_roles,
  (SELECT count(*) FROM held h JOIN pg_catalog.pg_auth_members m ON m.member = h.oid
     JOIN listed l ON l.oid = m.roleid WHERE m.admin_option)::int AS role_admins,
  (SELECT count(*) FROM held h JOIN pg_catalog.pg_shdepend d ON d.refobjid = h.oid
     WHERE d.refclassid = 'pg_catalog.pg_authid'::regclass AND d.deptype = 'o'
       AND d.classid <> 'pg_catalog.pg_default_acl'::regclass
       AND (d.dbid = 0 OR d.dbid = (SELECT b.oid FROM pg_catalog.pg_database b
                                    WHERE b.datname = current_database())))::int AS owned,
  (SELECT count(*) FROM pg_catalog.pg_default_acl d CROSS JOIN LATERAL aclexplode(d.defaclacl) a
     JOIN held h ON h.oid = a.grantee WHERE a.privilege_type <> 'SELECT')::int AS default_acls,
  (EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n CROSS JOIN LATERAL aclexplode(n.nspacl) a
     JOIN held h ON h.oid = a.grantee WHERE a.privilege_type = 'CREATE')
   OR EXISTS (SELECT 1 FROM pg_catalog.pg_database b CROSS JOIN LATERAL aclexplode(b.datacl) a
     JOIN held h ON h.oid = a.grantee
     WHERE b.datname = current_database() AND a.privilege_type = 'CREATE')) AS can_create,
  (EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n CROSS JOIN LATERAL aclexplode(n.nspacl) a
     WHERE ${NOT_SYSTEM} AND a.grantee = 0 AND a.privilege_type = 'CREATE')
   OR EXISTS (SELECT 1 FROM pg_catalog.pg_database b CROSS JOIN LATERAL aclexplode(b.datacl) a
     WHERE b.datname = current_database() AND a.grantee = 0
       AND a.privilege_type = 'CREATE')) AS public_can_create,
  ARRAY(SELECT l.name FROM listed l WHERE pg_has_role(me.oid, l.oid, 'USAGE')) AS in_effect,
  ARRAY(SELECT l.name FROM listed l WHERE pg_has_role(me.oid, l.oid, 'MEMBER')
     AND NOT pg_has_role(me.oid, l.oid, 'USAGE')) AS not_inherited,
  current_setting('server_version_num')::int AS version_num,
  current_setting('transaction_read_only') = 'on' AS read_only
FROM me`;

/**
 * How many tables, views and sequences the login, or a role it holds, has any right on but
 * `SELECT`, on the whole or on a column, from whomever. Read from the stored rights, so a right
 * a newer server adds (`MAINTAIN`, PostgreSQL 17) counts without its name being here, and the
 * same text runs on every version. A right of PUBLIC counts outside the system schemas: inside
 * them PostgreSQL itself gives PUBLIC one (`UPDATE` on the view pg_settings).
 */
export const ENGINE_LOGIN_WRITE_SQL = `
WITH RECURSIVE ${HELD}
SELECT count(*)::int AS n
FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r', 'v', 'm', 'f', 'p', 'S') AND (
  EXISTS (SELECT 1 FROM aclexplode(c.relacl) a WHERE a.privilege_type <> 'SELECT'
    AND (a.grantee IN (SELECT h.oid FROM held h) OR (a.grantee = 0 AND ${NOT_SYSTEM})))
  OR EXISTS (SELECT 1 FROM pg_catalog.pg_attribute t CROSS JOIN LATERAL aclexplode(t.attacl) a
    WHERE t.attrelid = c.oid AND t.attacl IS NOT NULL AND a.privilege_type <> 'SELECT'
    AND (a.grantee IN (SELECT h.oid FROM held h) OR (a.grantee = 0 AND ${NOT_SYSTEM}))))`;

/** Functions that run with their owner's rights and that the login may call, but ours. */
export const ENGINE_LOGIN_FUNCTIONS_SQL = `
WITH RECURSIVE ${HELD}
SELECT count(*)::int AS n
FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
WHERE p.prosecdef AND ${NOT_SYSTEM}
  AND EXISTS (SELECT 1 FROM held h WHERE has_function_privilege(h.oid, p.oid, 'EXECUTE'))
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

/**
 * The channels of `d_channels`, with whether the login holds the grants a recipe needs. The size
 * of a content table is asked from the catalog by its name: no text here reads from one.
 */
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

export interface ChannelRow {
  localId: string;
  channelId: string;
  mOk: boolean;
  mmOk: boolean;
  msOk: boolean;
  bytes?: { message: number; content: number; attachment: number };
}

export interface SelfTest {
  /** Empty when the login can only read. */
  tooWide: LoginTooWideKind[];
  /** What the login can do: said also when it is refused. */
  login: DatabaseLoginFacts;
  versionNum: number;
  /** PUBLIC may create in a schema or in the database: said, not refused. */
  publicCanCreate: boolean;
  /** pg_read_all_stats is in effect: the sessions are counted from the server's own view. */
  activityView: boolean;
  /** The session function is there, unchanged, and may be called. */
  sessionFunction: boolean;
  channels: ChannelRow[];
  coverage: ChannelCoverage;
  /** The sizes could not be read (a lock or a time limit): `storage` answers this code. */
  sizesFailure?: DatabaseFailure;
}

const names = (value: unknown): string[] => {
  if (!Array.isArray(value) || !value.every((name) => typeof name === 'string')) {
    throw new DatabaseFailure('bad_answer');
  }
  return value as string[];
};

/**
 * The self-test: run on every new connection, before any recipe. It reads the catalog and
 * selects no row value but the channels' ids. `onLogin` gets what the login can do as soon as it
 * is known, so it is said also when something after it fails.
 */
export async function selfTest(
  session: DatabaseSession,
  options: {
    sizes?: boolean;
    limits?: Partial<DatabaseLimits>;
    onLogin?: (login: DatabaseLoginFacts) => void;
  } = {},
): Promise<SelfTest> {
  const limits = { ...ENGINE_DATABASE_LIMITS, ...options.limits };
  const { schema } = session;
  const wide = new Set<LoginTooWideKind>();
  const role = (await ask(session, 'login_role', [[...ENGINE_DATABASE_ALLOWED_ROLES]]))[0];
  if (role === undefined || role.read_only !== true) throw new DatabaseFailure('self_test_failed');
  const inEffect = names(role.in_effect);
  const idle = names(role.not_inherited);
  const login: DatabaseLoginFacts = {
    reads: inEffect.includes('pg_read_all_data') ? 'all' : 'limited',
    monitor: inEffect.includes('pg_monitor'),
    not_inherited: ENGINE_DATABASE_ROLES.filter((name) => idle.includes(name)),
  };
  options.onLogin?.(login);
  if (role.rolsuper === true) wide.add('superuser');
  if (role.rolcreatedb === true) wide.add('create_database');
  if (role.rolcreaterole === true) wide.add('create_role');
  if (role.rolreplication === true) wide.add('replication');
  if (role.rolbypassrls === true) wide.add('bypass_row_security');
  if (int(role.other_roles) > 0) wide.add('role_membership');
  if (int(role.role_admins) > 0) wide.add('role_admin');
  if (int(role.owned) > 0) wide.add('owns_objects');
  if (int(role.default_acls) > 0) wide.add('default_privileges');
  if (role.can_create === true) wide.add('schema_create');
  const versionNum = int(role.version_num);
  const publicCanCreate = role.public_can_create === true;
  const activityView = inEffect.includes('pg_read_all_stats');

  if (int((await ask(session, 'login_write'))[0]?.n) > 0) wide.add('write_right');
  const functions = await ask(session, 'login_functions', [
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
  if (wide.size > 0) {
    return {
      tooWide: [...wide],
      login,
      versionNum,
      publicCanCreate,
      activityView,
      sessionFunction: false,
      channels: [],
      coverage: empty,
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
        listed = await ask(session, 'channel_sizes', [schema, limits.maxChannels + 1]);
      } catch (error) {
        sizesFailure = failureOf(error);
        if (sizesFailure.code !== 'lock_timeout' && sizesFailure.code !== 'statement_timeout') {
          throw sizesFailure;
        }
        sizes = false;
      }
    }
    listed ??= await ask(session, 'channels', [schema, limits.maxChannels + 1]);
  } catch (error) {
    const failure = failureOf(error);
    // 42P01: no such table (or schema). 42501 stays `not_granted`: the login was granted nothing.
    if (failure.sqlstate === '42P01' || failure.sqlstate === '3F000') {
      throw new DatabaseFailure('not_an_engine_database', failure.sqlstate);
    }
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

  let sessionFunction = false;
  const fn = (
    await ask(session, 'session_function', [schema, ENGINE_DATABASE_SESSION_FUNCTION])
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
    tooWide: [],
    login,
    versionNum,
    publicCanCreate,
    activityView,
    sessionFunction,
    channels,
    coverage,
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

/**
 * The engine's own sessions from the server's view, for the role that owns `d_channels`: the same
 * nine numbers the setup script's function gives. Never query text, an address or a name.
 */
export const SESSIONS_SQL = `
SELECT count(*)::int AS sessions,
  (count(*) FILTER (WHERE a.state = 'active'))::int AS active,
  (count(*) FILTER (WHERE a.state = 'idle'))::int AS idle,
  (count(*) FILTER (WHERE a.state IN ('idle in transaction', 'idle in transaction (aborted)')))::int
    AS idle_in_transaction,
  (count(*) FILTER (WHERE a.wait_event_type = 'Lock'))::int AS waiting,
  (count(*) FILTER (WHERE a.state = 'active'
     AND clock_timestamp() - a.query_start > interval '30 seconds'))::int AS running_over_30s,
  (count(*) FILTER (WHERE a.state = 'active'
     AND clock_timestamp() - a.query_start > interval '300 seconds'))::int AS running_over_300s,
  coalesce(floor(extract(epoch FROM
    max(clock_timestamp() - a.query_start) FILTER (WHERE a.state = 'active')) * 1000), 0)::bigint
    AS longest_running_ms,
  coalesce(floor(extract(epoch FROM max(clock_timestamp() - a.xact_start)) * 1000), 0)::bigint
    AS longest_transaction_ms
FROM pg_catalog.pg_stat_activity a
WHERE a.datname = current_database() AND a.usesysid = (
  SELECT c.relowner FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = $1 AND c.relname = 'd_channels' AND c.relkind IN ('r', 'p'))`;

/** The same numbers from the function of the setup script, for a login without the view. */
export const slowQueriesSql = (schema: string): string => `
SELECT f.sessions, f.active, f.idle, f.idle_in_transaction, f.waiting, f.running_over_30s,
  f.running_over_300s, f.longest_running_ms, f.longest_transaction_ms
FROM ${ident(schema, ENGINE_DATABASE_SESSION_FUNCTION)}() f`;

/** Per connector with a queue: how many (counted to a cap) and the oldest of those. */
export const queueAgeSql = (schema: string, localId: string): string => `
SELECT s.metadata_id::int AS connector, q.queued,
  floor(extract(epoch FROM q.oldest) * 1000)::bigint AS oldest_ms
FROM (SELECT DISTINCT ms.metadata_id FROM ${ident(schema, `d_ms${localId}`)} ms
      WHERE ms.metadata_id IS NOT NULL) s
CROSS JOIN LATERAL (
  SELECT count(*)::int AS queued, min(x.received_date) AS oldest
  FROM (SELECT mm.received_date FROM ${ident(schema, `d_mm${localId}`)} mm
        WHERE mm.id = s.metadata_id AND mm.status = 'Q' LIMIT $1) x) q
WHERE q.queued > 0
ORDER BY 1 LIMIT $2`;

/** The oldest message and an estimate of how many: two index probes and the catalog. */
export const pruningSql = (schema: string, localId: string): string => `
SELECT floor(extract(epoch FROM o.received_date) * 1000)::bigint AS oldest_ms, o.id AS min_id,
  (SELECT last.id FROM ${ident(schema, `d_m${localId}`)} last ORDER BY last.id DESC LIMIT 1) AS max_id,
  (SELECT c.reltuples::bigint FROM pg_catalog.pg_class c
     JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = $1 AND c.relname = $2) AS estimate
FROM (SELECT m.id, m.received_date FROM ${ident(schema, `d_m${localId}`)} m
      ORDER BY m.id ASC LIMIT 1) o`;

/**
 * M40: the messages past the channel's message limit, from the lowest id up to a cap, and why the
 * engine's pruner would leave them. `$1` how long ago a message must have been received, `$2` the
 * cap, `$3` whether the channel's pruner takes messages with an error too.
 *
 * As the pruner does (the trial in design.md): the date is that of the source row in `d_mm`
 * (`id` 0), which a reprocessed message gets anew, and a message stays when it is not processed or
 * when any of its rows is queued, pending or received only.
 */
export const pastLimitSql = (schema: string, localId: string): string => `
SELECT count(*)::int AS past_limit,
  (count(*) FILTER (WHERE s.with_error))::int AS with_error,
  (count(*) FILTER (WHERE s.queued))::int AS queued,
  (count(*) FILTER (WHERE s.received OR NOT m.processed))::int AS unfinished,
  (count(*) FILTER (WHERE m.processed AND NOT s.received AND NOT s.queued
     AND ($3::boolean OR NOT s.with_error)))::int AS removable
FROM (SELECT mm.message_id AS id FROM ${ident(schema, `d_mm${localId}`)} mm
      WHERE mm.id = 0 AND mm.received_date < now() - $1::interval
      ORDER BY mm.message_id LIMIT $2) o
JOIN ${ident(schema, `d_m${localId}`)} m ON m.id = o.id
CROSS JOIN LATERAL (
  SELECT coalesce(bool_or(x.status = 'E'), false) AS with_error,
    coalesce(bool_or(x.status IN ('Q', 'P')), false) AS queued,
    coalesce(bool_or(x.status = 'R'), false) AS received
  FROM ${ident(schema, `d_mm${localId}`)} x WHERE x.message_id = o.id) s`;

/**
 * M40: whether the server's own view of this connection is the gateway's: the server's address
 * and port and the client's port. A forwarded port or a tunnel shows other values. One boolean
 * comes back; the gateway's values go in as `$1` to `$3`. Null (a local socket) is not a yes.
 */
export const SAME_MACHINE_SQL = `
SELECT coalesce(inet_server_addr() = $1::inet AND inet_server_port() = $2::int
  AND inet_client_port() = $3::int, false) AS same_machine`;

/**
 * M40: the server's data folder and the places of the tablespaces the engine's database uses, but
 * the server's own two (they are in the data folder). Asked only after the answer above is yes;
 * what comes back stays in the gateway's memory. `$1` how many.
 *
 * The data folder is a setting only `pg_read_all_settings` may see (`pg_monitor` holds it). A login
 * without it gets null, not an error: an error would stay in the server's log at each pass. The role
 * is found in `pg_roles`, as a server before PostgreSQL 10 has none of this name, and naming it
 * there would be an error too.
 */
export const FOLDERS_SQL = `
SELECT CASE WHEN (SELECT pg_has_role(current_user, r.oid, 'USAGE') FROM pg_catalog.pg_roles r
      WHERE r.rolname = 'pg_read_all_settings')
    THEN current_setting('data_directory') END AS data_folder, ARRAY(
  SELECT pg_tablespace_location(t.oid) FROM pg_catalog.pg_tablespace t
  WHERE pg_tablespace_location(t.oid) <> ''
    AND (t.oid IN (SELECT c.reltablespace FROM pg_catalog.pg_class c)
      OR t.oid = (SELECT d.dattablespace FROM pg_catalog.pg_database d
                  WHERE d.datname = current_database()))
  ORDER BY t.oid LIMIT $1) AS tablespaces`;

/** What a text is made from: nothing of it comes from a person, an agent or Fivo's app. */
export interface SqlParts {
  schema: string;
  versionNum: number;
  /** A channel's local id out of `d_channels`, checked to be a whole number. */
  localId: string;
}

/**
 * The one list of every SQL text the gateway can send for an engine's database. `ask` below is
 * the only sender, and engine-database-sql.test.ts holds each text to the allowed tables and
 * columns. A text that is not here cannot be sent.
 */
export const ENGINE_SQL = {
  // The self-test.
  login_role: () => ENGINE_LOGIN_ROLE_SQL,
  login_write: () => ENGINE_LOGIN_WRITE_SQL,
  login_functions: () => ENGINE_LOGIN_FUNCTIONS_SQL,
  session_function: () => SESSION_FUNCTION_SQL,
  channels: ({ schema }) => channelsSql(schema, false),
  // The recipes. `channel_sizes` is `storage`.
  channel_sizes: ({ schema }) => channelsSql(schema, true),
  reachable: () => REACHABLE_SQL,
  connections: () => CONNECTIONS_SQL,
  locks: ({ versionNum }) => locksSql(versionNum),
  slow_queries: () => SESSIONS_SQL,
  slow_queries_function: ({ schema }) => slowQueriesSql(schema),
  queue_age: ({ schema, localId }) => queueAgeSql(schema, localId),
  pruning: ({ schema, localId }) => pruningSql(schema, localId),
  past_limit: ({ schema, localId }) => pastLimitSql(schema, localId),
  same_machine: () => SAME_MACHINE_SQL,
  folders: () => FOLDERS_SQL,
} as const satisfies Record<string, (parts: SqlParts) => string>;
export type EngineSqlName = keyof typeof ENGINE_SQL;

/** Sends one text of the list: the only place that sends anything to an engine's database. */
function ask(
  session: DatabaseSession,
  name: EngineSqlName,
  values: readonly unknown[] = [],
  parts: Partial<Omit<SqlParts, 'schema'>> = {},
): Promise<Row[]> {
  const localId = parts.localId ?? '0';
  if (!LOCAL_ID.test(localId)) throw new DatabaseFailure('bad_answer');
  const text: (parts: SqlParts) => string = ENGINE_SQL[name];
  return session.query(
    text({ schema: session.schema, versionNum: parts.versionNum ?? 0, localId }),
    values,
  );
}

export const needsChannels = (recipe: DatabaseRecipe): boolean =>
  recipe === 'queue_age' || recipe === 'storage' || recipe === 'pruning';

type Limits = DatabaseLimits;

/** M40: the pruning limits of an engine's channels, as the gateway last read them from it. */
export interface PruneLimits {
  /** When they were read. */
  at: number;
  /** By channel id in lower case. `days` null: the channel has no message limit. */
  channels: ReadonlyMap<string, { days: number | null; errored: boolean }>;
}

/** M40: the last count of a channel past its limit that was sent to the database, and with what. */
export interface CountMade {
  at: number;
  days: number;
  errored: boolean;
}

/** M40: what a recipe needs beside the connection. */
export interface RecipeContext {
  /** Tells an engine's drives apart from the same drives under another engine. */
  engineId?: string;
  pruneLimits?: PruneLimits | undefined;
  /**
   * The counts made before, by channel id: one made within `pastLimitIntervalMs` with the same limit
   * is not made again. This run writes its own in. `never`: a live read, which starts no count.
   * Absent: every count is made (tests).
   */
  counts?: Map<string, CountMade> | 'never';
  now?: () => number;
  /** Tests choose the drives; the gateway uses the real file system. */
  files?: FileSystem;
}

/** A limit above this is no date PostgreSQL can work out reliably, and no limit a person set. */
const MAX_LIMIT_DAYS = 100_000;

const DAY_MS = 24 * 60 * 60 * 1000;

/**
 * One channel's count past its limit; undefined when there is nothing new to say. Never throws: the
 * oldest message (`oldest`, null for an empty channel) is already answered.
 *
 * The healthiest channel would cost the most, as a count that finds nothing reads every message. So
 * no query is sent when the oldest message already gives the answer (pastLimitSchema says what that
 * rests on), nor for a channel that was counted within the last hours.
 */
async function countPastLimit(
  session: DatabaseSession,
  channel: ChannelRow,
  oldest: number | null,
  known: PruneLimits | undefined,
  now: number,
  limits: Limits,
  counts: RecipeContext['counts'],
): Promise<PastLimit | undefined> {
  const made = counts instanceof Map ? counts.get(channel.channelId) : undefined;
  // Whatever is answered below replaces what the hub holds, so the next count is a new one.
  if (counts instanceof Map) counts.delete(channel.channelId);
  const limit = known?.channels.get(channel.channelId);
  if (limit === undefined) return { state: 'limits_not_known' };
  if (limit.days === null) return { state: 'no_message_limit' };
  if (limit.days < 0 || limit.days > MAX_LIMIT_DAYS) return { state: 'limits_not_known' };
  if (oldest === null || oldest >= now - (limit.days + DATABASE_PRUNE_GRACE_DAYS) * DAY_MS) {
    return {
      state: 'counted',
      limit_days: limit.days,
      errored: limit.errored,
      past_limit: 0,
      capped: false,
      with_error: 0,
      queued: 0,
      unfinished: 0,
      removable: 0,
    };
  }
  if (!channel.mmOk) return { state: 'not_granted' };
  if (counts === 'never') return undefined;
  if (
    made !== undefined &&
    made.days === limit.days &&
    made.errored === limit.errored &&
    Math.abs(now - made.at) < limits.pastLimitIntervalMs
  ) {
    counts?.set(channel.channelId, made);
    return undefined;
  }
  // Started only when it can end inside the pass, so its end never costs the recipe's answer.
  if (session.left() < limits.statementMs) return { state: 'not_reached' };
  // Noted before it is sent: one that runs out of time is as dear, and waits as long.
  counts?.set(channel.channelId, { at: now, days: limit.days, errored: limit.errored });
  try {
    const row = (
      await ask(
        session,
        'past_limit',
        [`${limit.days + DATABASE_PRUNE_GRACE_DAYS} days`, limits.pastLimitCap, limit.errored],
        channel,
      )
    )[0];
    const past = int(row?.past_limit);
    return {
      state: 'counted',
      limit_days: limit.days,
      errored: limit.errored,
      past_limit: past,
      capped: past >= limits.pastLimitCap,
      with_error: int(row?.with_error),
      queued: int(row?.queued),
      unfinished: int(row?.unfinished),
      removable: int(row?.removable),
    };
  } catch (error) {
    const { code } = failureOf(error);
    if (code === 'not_granted') return { state: 'not_granted' };
    return {
      state:
        code === 'statement_timeout' || code === 'lock_timeout' || code === 'time_limit'
          ? 'not_reached'
          : 'failed',
    };
  }
}

/**
 * M40 slice 4, the live read `older_than`: the count above for one channel and any number of days,
 * without the days of grace. The same fixed text, the same cap, the same statement limit. It is
 * asked by a person or an agent once and never by a pass, so the wait between counts is not asked.
 * Never throws; a channel the database does not list is `not_available`, never 0.
 */
export async function runOlderThan(
  session: DatabaseSession,
  test: SelfTest,
  asked: { channelId: string; days: number; errored: boolean },
  limitOverrides: Partial<Limits> = {},
): Promise<OlderThanAnswer> {
  const limits: Limits = { ...ENGINE_DATABASE_LIMITS, ...limitOverrides };
  if (test.tooWide.length > 0) return { status: 'failed', code: 'login_too_wide' };
  const channel = test.channels.find((one) => one.channelId === asked.channelId);
  if (channel === undefined) return { status: 'failed', code: 'not_available' };
  if (!channel.mOk || !channel.mmOk) return { status: 'failed', code: 'not_granted' };
  const started = performance.now();
  try {
    const row = (
      await ask(
        session,
        'past_limit',
        [`${asked.days} days`, limits.pastLimitCap, asked.errored],
        channel,
      )
    )[0];
    const older = int(row?.past_limit);
    const answer = olderThanAnswerSchema.safeParse({
      status: 'ok',
      took_ms: Math.round(performance.now() - started),
      data: {
        channel_id: channel.channelId,
        days: asked.days,
        errored: asked.errored,
        older_than: older,
        capped: older >= limits.pastLimitCap,
        with_error: int(row?.with_error),
        queued: int(row?.queued),
        unfinished: int(row?.unfinished),
        removable: int(row?.removable),
      },
    });
    return answer.success ? answer.data : { status: 'failed', code: 'bad_answer' };
  } catch (error) {
    const { code, sqlstate } = failureOf(error);
    return { status: 'failed', code, ...(sqlstate === undefined ? {} : { sqlstate }) };
  }
}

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
  context: RecipeContext,
): Promise<unknown> {
  const { schema } = session;
  switch (recipe) {
    case 'reachable': {
      const started = performance.now();
      await ask(session, 'reachable');
      return { ms: Math.round(performance.now() - started), server_version_num: test.versionNum };
    }
    case 'connections': {
      const row = (await ask(session, 'connections'))[0] ?? {};
      return {
        used: int(row.used),
        used_server: int(row.used_server),
        max_connections: int(row.max_connections),
        database_limit: int(row.database_limit),
        database_bytes: int(row.database_bytes),
      };
    }
    case 'locks': {
      const row = (await ask(session, 'locks', [], test))[0] ?? {};
      return {
        blocked_sessions: int(row.blocked_sessions),
        longest_wait_ms: intOrNull(row.longest_wait_ms),
      };
    }
    case 'slow_queries': {
      if (!test.activityView && !test.sessionFunction) throw new DatabaseFailure('not_available');
      const row =
        (test.activityView
          ? await ask(session, 'slow_queries', [schema])
          : await ask(session, 'slow_queries_function'))[0] ?? {};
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
            ask(session, 'queue_age', [limits.queueCountCap, limits.maxConnectors], channel),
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
    case 'disk': {
      const ends = session.ends();
      const server = plainAddress(ends.remoteAddress);
      if (server === undefined || !endsHere(ends)) throw new DatabaseFailure('not_same_machine');
      const same = await ask(session, 'same_machine', [server, ends.remotePort, ends.localPort]);
      if (same[0]?.same_machine !== true) throw new DatabaseFailure('not_same_machine');
      let row: Row | undefined;
      try {
        row = (await ask(session, 'folders', [DATABASE_MAX_DRIVES + 1]))[0];
      } catch (error) {
        // FOLDERS_SQL asks no setting the login may not see; a right taken away since then.
        if (failureOf(error).code === 'not_granted') throw new DatabaseFailure('not_available');
        throw error;
      }
      const tablespaces = names(row?.tablespaces);
      if (typeof row?.data_folder !== 'string') throw new DatabaseFailure('not_available');
      const answer = await readDrives(
        {
          data: row.data_folder,
          tablespaces: tablespaces.slice(0, DATABASE_MAX_DRIVES),
          more: tablespaces.length > DATABASE_MAX_DRIVES,
          versionNum: test.versionNum,
        },
        context.engineId ?? '',
        { ms: limits.diskMs, ...(context.files === undefined ? {} : { files: context.files }) },
      );
      if (typeof answer === 'string') throw new DatabaseFailure(answer);
      return answer;
    }
    case 'pruning': {
      const channels: {
        row: ChannelRow;
        answer: Record<string, unknown> & { oldest_received_at: number | null };
      }[] = [];
      const cover = { channels_read: 0, not_granted: 0, not_reached: 0 };
      for (const channel of test.channels) {
        if (!channel.mOk) cover.not_granted += 1;
        else if (session.left() < limits.statementMs) cover.not_reached += 1;
        else {
          const rows = await perChannel(cover, () =>
            ask(session, 'pruning', [schema, `d_m${channel.localId}`], channel),
          );
          if (rows === undefined) continue;
          const row = rows[0];
          cover.channels_read += 1;
          const estimate = row === undefined ? 0 : (intOrNull(row.estimate) ?? -1);
          const answer = {
            channel_id: channel.channelId,
            oldest_received_at: row === undefined ? null : intOrNull(row.oldest_ms),
            messages_estimate:
              row === undefined
                ? 0
                : estimate > 0
                  ? estimate
                  : int(row.max_id) - int(row.min_id) + 1,
            estimate_from: row === undefined ? 'empty' : estimate > 0 ? 'statistics' : 'id_span',
          };
          channels.push({ row: channel, answer });
        }
      }
      // The counts come after every oldest message: a slow one costs no other channel its answer.
      const now = (context.now ?? Date.now)();
      const read = context.pruneLimits;
      const usable =
        read !== undefined && Math.abs(now - read.at) <= limits.pruneLimitsMaxAgeMs
          ? read
          : undefined;
      for (const { row, answer } of channels) {
        const past = await countPastLimit(
          session,
          row,
          answer.oldest_received_at,
          usable,
          now,
          limits,
          context.counts,
        );
        if (past !== undefined) answer.past_limit = past;
      }
      return {
        channels: channels.map(({ answer }) => answer),
        limits_at: read?.at ?? null,
        ...cover,
      };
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
  context: RecipeContext = {},
): Promise<RecipeAnswer<R>> {
  const limits: Limits = { ...ENGINE_DATABASE_LIMITS, ...limitOverrides };
  if (test.tooWide.length > 0) {
    return { status: 'failed', code: 'login_too_wide' } as RecipeAnswer<R>;
  }
  const started = performance.now();
  try {
    const data = await build(recipe, session, test, limits, context);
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
