/**
 * M30 L6 (openspec/changes/m30-supporting-databases): a database beside an engine. The
 * connection is the one of the engine's own database (engine-database.ts); this file holds what
 * is asked on it:
 *
 *   - the self-test, before any question: the login may read exactly the columns the approved
 *     counts use and may do nothing else, also not through a right of PUBLIC;
 *   - the check of the screener's two functions: body, settings, owner and rights as the script
 *     makes them, or they are not called;
 *   - the structure, from the catalog alone;
 *   - a count, from one confirmed code column and at most one confirmed time column.
 *
 * Every statement's text is made here. A name of the customer is a bound value matched against
 * the catalog; where a table has to be named in a statement, PostgreSQL's own quoting of the
 * object it found is used. A database's error message is never read (engine-database.ts).
 */
import { createHash } from 'node:crypto';
import {
  COUNT_STOPS,
  READ_LIMITS,
  SCREENER_FUNCTIONS,
  SCREENER_FUNCTION_SETTINGS,
  SCREENER_NAME,
  SCREENER_RULES,
  SUPPORTING_DATABASE_LIMITS,
  grantedColumns,
  splitTableSql,
} from '@fivo/protocol';
import type {
  ColumnKind,
  CountGroup,
  CountsFound,
  DatabaseCount,
  DatabaseErrorCode,
  DatabaseLogin,
  GrantedColumn,
  NameState,
  RowAge,
  SupportingDatabase,
  SupportingDatabaseErrorCode,
  SupportingLoginWideKind,
} from '@fivo/protocol';
import {
  CONNECTIONS_SQL,
  DatabaseFailure,
  DatabaseSession,
  failureOf,
  locksSql,
} from './engine-database';
import type { SessionOptions } from './engine-database';

export type Row = Record<string, unknown>;

/** A refusal or a failure as a fixed code; at most PostgreSQL's five-character code beside it. */
export class SupportingFailure extends Error {
  readonly code: SupportingDatabaseErrorCode;
  readonly sqlstate: string | undefined;

  constructor(code: SupportingDatabaseErrorCode, sqlstate?: string) {
    super(code);
    this.code = code;
    this.sqlstate = sqlstate;
  }
}

export function supportingFailureOf(error: unknown): SupportingFailure {
  if (error instanceof SupportingFailure) return error;
  const { code, sqlstate } = failureOf(error);
  return new SupportingFailure(
    // M40 tells "no TLS" apart for an engine's own database; here it is `tls_failed`, as before.
    code === 'tls_not_offered'
      ? 'tls_failed'
      : (code as Exclude<
          DatabaseErrorCode,
          'not_an_engine_database' | 'tls_not_offered' | 'not_same_machine'
        >),
    sqlstate,
  );
}

/** A whole number from the driver (a bigint arrives as text). */
export function whole(value: unknown): number {
  const n = typeof value === 'string' && /^-?\d{1,16}$/.test(value) ? Number(value) : value;
  if (typeof n !== 'number' || !Number.isSafeInteger(n)) throw new DatabaseFailure('bad_answer');
  return n;
}
export function text(value: unknown): string {
  if (typeof value !== 'string') throw new DatabaseFailure('bad_answer');
  return value;
}
export const textOrNull = (value: unknown): string | null =>
  value === null || value === undefined ? null : text(value);

/**
 * Settings of the session beside the shared ones. With this `search_path` every object of the
 * customer is written with its schema by the catalog's functions, so a rule or a default that
 * uses a function of the customer never reads like a built-in one.
 */
const SESSION_SETTINGS = [
  'search_path=pg_catalog,pg_temp',
  'max_parallel_workers_per_gather=0',
  'quote_all_identifiers=off',
] as const;

export function openSupporting(
  database: SupportingDatabase,
  login: DatabaseLogin,
  options: Omit<SessionOptions, 'settings'> = {},
): Promise<DatabaseSession> {
  const { system, host, port, tls } = database;
  return DatabaseSession.open(
    { system, host, port, database: database.database, schema: 'public', tls },
    login,
    { ...options, settings: SESSION_SETTINGS },
  );
}

const NOT_SYSTEM = `n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'`;

/** The closed kind of a column's type, from `t` (pg_type) and `tn` (its schema). */
export const KIND_SQL = `CASE
    WHEN t.typtype = 'e' THEN 'enumeration'
    WHEN tn.nspname <> 'pg_catalog' THEN 'other'
    WHEN t.typname IN ('text', 'varchar', 'bpchar') THEN 'text'
    WHEN t.typname IN ('int2', 'int4', 'int8') THEN 'whole_number'
    WHEN t.typname = 'bool' THEN 'yes_no'
    WHEN t.typname = 'timestamptz' THEN 'time'
    WHEN t.typname = 'timestamp' THEN 'time_without_zone'
    WHEN t.typname = 'date' THEN 'date'
    ELSE 'other' END`;

/** The labels of the enumeration `t`, by their type's own output, never by a customer's cast. */
export const ENUM_LABELS_SQL = `ARRAY(SELECT concat(e.enumlabel) FROM pg_enum e
    WHERE e.enumtypid = t.oid ORDER BY concat(e.enumlabel) COLLATE "C")`;

/**
 * Whether the confirmed words `$4` are still the labels of the enumeration `t`. An enumeration of
 * at most `maxDifferent` labels was cleared with all of them, so they have to be exactly the
 * labels. A longer one was cleared by its sample, so its words are some of the labels: each has
 * to be one still. The answer is yes or no: no label leaves the database.
 */
const WORDS_ARE_LABELS_SQL = `$4::text[] <@ ${ENUM_LABELS_SQL}
    AND (cardinality(${ENUM_LABELS_SQL}) > ${SCREENER_RULES.maxDifferent}
      OR ${ENUM_LABELS_SQL} <@ $4::text[])`;

// ---------------------------------------------------------------------------------------------
// The self-test

/**
 * The login's own attributes, memberships and what it owns. Catalog only. The engine's own
 * database has another test since M40 (engine-database.ts): there the login may read everything.
 */
const SELF_TEST_ROLE_SQL = `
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
 * Every right on a table, view or sequence outside the system schemas beyond the list, with its
 * kind. `$1` is the list as JSON. No exception for an extension: a login that can read more is
 * refused, also through PUBLIC (Rob, 2026-12-28).
 */
export const wideRightsSql = (versionNum: number): string => `
WITH allowed AS (
  SELECT x.s, x.t, x.c FROM jsonb_to_recordset($1::jsonb) AS x(s text, t text, c text)
), rels AS (
  SELECT c.oid, c.relkind, n.nspname::text AS s, c.relname::text AS t,
    EXISTS (SELECT 1 FROM allowed w WHERE w.s = n.nspname AND w.t = c.relname) AS listed
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relkind IN ('r', 'v', 'm', 'f', 'p', 'S') AND ${NOT_SYSTEM}
), found AS (
  SELECT 'other_table' AS kind, s, t, NULL::text AS c FROM rels
    WHERE CASE WHEN relkind = 'S' THEN has_sequence_privilege(oid, 'USAGE, SELECT, UPDATE') END
  UNION ALL
  SELECT 'write_right', s, t, NULL FROM rels
    WHERE relkind <> 'S' AND (
      has_table_privilege(oid, 'INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER${versionNum >= 170000 ? ', MAINTAIN' : ''}')
      OR has_any_column_privilege(oid, 'INSERT, UPDATE, REFERENCES'))
  UNION ALL
  SELECT 'other_table', s, t, NULL FROM rels
    WHERE relkind <> 'S' AND NOT listed
      AND (has_table_privilege(oid, 'SELECT') OR has_any_column_privilege(oid, 'SELECT'))
  UNION ALL
  SELECT 'other_column', rels.s, rels.t, a.attname::text
    FROM rels JOIN pg_attribute a ON a.attrelid = rels.oid
    WHERE rels.relkind <> 'S' AND rels.listed AND a.attnum > 0 AND NOT a.attisdropped
      AND has_column_privilege(rels.oid, a.attnum, 'SELECT')
      AND NOT EXISTS (SELECT 1 FROM allowed w
        WHERE w.s = rels.s AND w.t = rels.t AND w.c = a.attname)
)
SELECT kind, s, t, c, (count(*) OVER (PARTITION BY kind))::int AS of_kind,
  (row_number() OVER (PARTITION BY kind ORDER BY s, t, c))::int AS nr
FROM found ORDER BY nr, kind LIMIT ${SUPPORTING_DATABASE_LIMITS.maxWideNames}`;

/** Rights that are not on a table: functions, large objects, the server's own tables. */
export const OTHER_RIGHTS_SQL = `
SELECT
  (SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace,
     LATERAL aclexplode(p.proacl) a
     WHERE a.grantee = me.oid AND NOT (n.nspname = $1
       AND p.proname IN ('column_facts', 'column_words')))::int AS functions,
  (SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE p.prosecdef AND ${NOT_SYSTEM} AND n.nspname <> $1
       AND has_function_privilege(p.oid, 'EXECUTE'))::int AS public_definer,
  (EXISTS (SELECT 1 FROM pg_largeobject_metadata l, LATERAL aclexplode(l.lomacl) a
     WHERE a.grantee IN (0, me.oid))
   OR (current_setting('lo_compat_privileges') = 'on'
     AND EXISTS (SELECT 1 FROM pg_largeobject_metadata))) AS large_objects,
  (has_table_privilege('pg_catalog.pg_statistic', 'SELECT')
   OR has_table_privilege('pg_catalog.pg_statistic_ext_data', 'SELECT')
   OR has_table_privilege('pg_catalog.pg_largeobject', 'SELECT')
   OR has_table_privilege('pg_catalog.pg_authid', 'SELECT')
   OR has_any_column_privilege('pg_catalog.pg_statistic', 'SELECT')) AS system_tables,
  (SELECT count(*) FROM pg_type t WHERE t.typowner = me.oid)::int AS types,
  pg_is_in_recovery() AS from_copy
FROM pg_roles me WHERE me.rolname = current_user`;

/** Tables without a listed column, for the second proof (it moves on with each question). */
const PROBE_TABLES_SQL = `
SELECT concat(c.oid::regclass) AS name FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r', 'p') AND ${NOT_SYSTEM}
  AND NOT EXISTS (SELECT 1 FROM jsonb_to_recordset($1::jsonb) AS x(s text, t text)
    WHERE x.s = n.nspname AND x.t = c.relname)
ORDER BY md5(concat(c.oid, $2::text)) LIMIT 4`;

export interface SupportingSelfTest {
  /** Empty when the login can do exactly what the scripts gave it. */
  tooWide: SupportingLoginWideKind[];
  /** What it can read or write beyond the list: for an admin alone. */
  wideNames: { schema: string; table: string; column: string | null }[];
  versionNum: number;
  fromCopy: boolean;
  publicDefinerFunctions: number;
  probes: { run: number; refused: number };
}

const recordset = (columns: readonly GrantedColumn[]): string =>
  JSON.stringify(columns.map(({ schema, table, column }) => ({ s: schema, t: table, c: column })));

/** Run on every new connection, before any question. It selects no row. */
export async function supportingSelfTest(
  session: DatabaseSession,
  database: SupportingDatabase,
  options: { screener?: string; turn?: number } = {},
): Promise<SupportingSelfTest> {
  const wide = new Set<SupportingLoginWideKind>();
  const role = (await session.query(SELF_TEST_ROLE_SQL, ['public']))[0];
  if (role === undefined || role.read_only !== true) throw new DatabaseFailure('self_test_failed');
  if (role.rolsuper === true) wide.add('superuser');
  if (role.rolcreatedb === true) wide.add('create_database');
  if (role.rolcreaterole === true) wide.add('create_role');
  if (role.rolreplication === true) wide.add('replication');
  if (role.rolbypassrls === true) wide.add('bypass_row_security');
  if (whole(role.memberships) > 0) wide.add('role_membership');
  if (whole(role.owned) > 0) wide.add('owns_objects');
  if (whole(role.default_acls) > 0) wide.add('default_privileges');
  if (role.can_create === true) wide.add('schema_create');
  const versionNum = whole(role.version_num);

  const allowed = recordset(grantedColumns(database.counts));
  const rows = await session.query(wideRightsSql(versionNum), [allowed]);
  const wideNames = rows.map((row) => {
    wide.add(row.kind as SupportingLoginWideKind);
    return { schema: text(row.s), table: text(row.t), column: textOrNull(row.c) };
  });
  const other = (await session.query(OTHER_RIGHTS_SQL, [options.screener ?? SCREENER_NAME]))[0];
  if (other === undefined) throw new DatabaseFailure('self_test_failed');
  if (whole(other.functions) > 0) wide.add('function_right');
  if (whole(other.types) > 0) wide.add('owns_objects');
  if (other.large_objects === true) wide.add('large_object');
  if (other.system_tables === true) wide.add('system_table');

  // The second proof: a select of no row on tables that are not listed. `42501` is the answer
  // of a safe login. A table that is locked proves nothing and is passed over: the catalog
  // check above covered it.
  const probes = { run: 0, refused: 0 };
  if (wide.size === 0) {
    const turn = String(options.turn ?? 0);
    for (const row of await session.query(PROBE_TABLES_SQL, [allowed, turn])) {
      probes.run += 1;
      try {
        await session.query(`SELECT 1 FROM ${text(row.name)} LIMIT 0`);
        wide.add('other_table');
      } catch (error) {
        const failure = failureOf(error);
        if (failure.sqlstate === '42501') probes.refused += 1;
        else if (failure.sqlstate !== '42P01' && failure.code !== 'lock_timeout') throw failure;
      }
    }
  }
  return {
    tooWide: [...wide],
    wideNames,
    versionNum,
    fromCopy: other.from_copy === true,
    publicDefinerFunctions: whole(other.public_definer),
    probes,
  };
}

// ---------------------------------------------------------------------------------------------
// The screener's functions, as they are stored

const SCREENER_SQL = `
SELECT p.proname::text AS name, pg_get_function_arguments(p.oid) AS args,
  pg_get_function_result(p.oid) AS result, p.prosecdef AS definer, p.provolatile = 's' AS stable,
  l.lanname = 'plpgsql' AS plpgsql, p.proconfig AS settings,
  encode(sha256(convert_to(replace(p.prosrc, chr(13), ''), 'UTF8')), 'hex') AS digest,
  (SELECT array_agg(concat(g.rolname, ':', a.privilege_type, ':', a.is_grantable)
      ORDER BY concat(g.rolname))
     FROM aclexplode(p.proacl) a LEFT JOIN pg_roles g ON g.oid = a.grantee) AS rights,
  (o.rolname = $1 AND n.nspowner = o.oid AND NOT o.rolsuper AND NOT o.rolcanlogin
    AND NOT o.rolbypassrls AND NOT o.rolcreaterole AND NOT o.rolcreatedb AND NOT o.rolreplication
    AND NOT EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member = o.oid)) AS owner_ok,
  current_user::text AS me
FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
JOIN pg_language l ON l.oid = p.prolang JOIN pg_roles o ON o.oid = p.proowner
WHERE n.nspname = $1 ORDER BY 1, 2`;

/** Whether the two functions are the script's own. Anything else is not called. */
export async function screenerState(
  session: DatabaseSession,
  screener: string = SCREENER_NAME,
): Promise<'ready' | 'changed' | 'missing'> {
  const rows = await session.query(SCREENER_SQL, [screener]);
  if (rows.length === 0) return 'missing';
  if (rows.length !== SCREENER_FUNCTIONS.length) return 'changed';
  const same = SCREENER_FUNCTIONS.every((fn, i) => {
    const row = rows[i] as Row;
    const digest = createHash('sha256').update(fn.body(screener)).digest('hex');
    const rights = [`${screener}:EXECUTE:f`, `${text(row.me)}:EXECUTE:f`].sort();
    return (
      row.name === fn.name &&
      row.args === fn.args &&
      row.result === fn.result &&
      row.definer === true &&
      row.stable === true &&
      row.plpgsql === true &&
      row.owner_ok === true &&
      row.digest === digest &&
      JSON.stringify(row.settings) === JSON.stringify(SCREENER_FUNCTION_SETTINGS) &&
      Array.isArray(row.rights) &&
      JSON.stringify([...(row.rights as string[])].sort()) === JSON.stringify(rights)
    );
  });
  return same ? 'ready' : 'changed';
}

// ---------------------------------------------------------------------------------------------
// Structure

/** Characters PostgreSQL keeps in a rule, a default or a comment that is shown. */
const cut = (expression: string): string =>
  `left(${expression}, ${SUPPORTING_DATABASE_LIMITS.maxRuleChars})`;

const TABLES_SQL = `
SELECT c.oid::int8 AS oid, n.nspname::text AS s, c.relname::text AS t,
  CASE c.relkind WHEN 'r' THEN 'table' WHEN 'p' THEN 'divided_table' WHEN 'f' THEN 'foreign_table'
    ELSE 'view' END AS what, c.relrowsecurity AS hides,
  ARRAY(SELECT ${cut('pg_get_constraintdef(k.oid)')} FROM pg_constraint k
    WHERE k.conrelid = c.oid AND k.contype IN ('c', 'f', 'p', 'u') ORDER BY k.conname LIMIT 100) AS rules
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') AND NOT c.relispartition AND ${NOT_SYSTEM}
  AND ($1::text IS NULL
    OR (n.nspname COLLATE "C", c.relname COLLATE "C") > ($1::text COLLATE "C", $2::text COLLATE "C"))
ORDER BY n.nspname COLLATE "C", c.relname COLLATE "C" LIMIT $3`;

const TABLE_COLUMNS_SQL = `
SELECT a.attrelid::int8 AS oid, a.attname::text AS c, format_type(a.atttypid, a.atttypmod) AS type,
  ${KIND_SQL} AS kind, NOT a.attnotnull AS may_be_empty,
  ${cut('pg_get_expr(d.adbin, d.adrelid)')} AS default_text,
  ${cut('col_description(a.attrelid, a.attnum)')} AS comment
FROM pg_attribute a JOIN pg_type t ON t.oid = a.atttypid
JOIN pg_namespace tn ON tn.oid = t.typnamespace
LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
WHERE a.attrelid = ANY ($1::oid[]) AND a.attnum > 0 AND NOT a.attisdropped
ORDER BY a.attrelid, a.attnum`;

/** One page of everything: for an admin. */
export async function fullStructure(
  session: DatabaseSession,
  after: { schema: string; table: string } | undefined,
  page: number = SUPPORTING_DATABASE_LIMITS.structurePage,
  maxBytes: number = READ_LIMITS.maxResultBytes * 0.8,
): Promise<{ tables: unknown[]; next: { schema: string; table: string } | null }> {
  const found = await session.query(TABLES_SQL, [
    after?.schema ?? null,
    after?.table ?? null,
    page + 1,
  ]);
  const shown = found.slice(0, page);
  const columns = await session.query(TABLE_COLUMNS_SQL, [shown.map((row) => whole(row.oid))]);
  const tables = shown.map((row) => ({
    schema: text(row.s),
    table: text(row.t),
    what: row.what,
    row_security: row.hides,
    rules: row.rules,
    columns: columns
      .filter((column) => column.oid === row.oid)
      .map((column) => ({
        column: column.c,
        type: column.type,
        kind: column.kind,
        may_be_empty: column.may_be_empty,
        default: column.default_text,
        comment: column.comment,
      })),
  }));
  // A page of wide tables is made shorter, so that it fits one answer.
  let bytes = 0;
  let fits = 0;
  for (const table of tables) {
    bytes += Buffer.byteLength(JSON.stringify(table), 'utf8');
    if (fits > 0 && bytes > maxBytes) break;
    fits += 1;
  }
  const last = tables[fits - 1];
  return {
    tables: tables.slice(0, fits),
    next:
      found.length > fits && last !== undefined ? { schema: last.schema, table: last.table } : null,
  };
}

export interface AskedName {
  schema?: string | undefined;
  table: string;
  column?: string | undefined;
  type?: string | undefined;
}

const NAMES_SQL = `
SELECT x.i::int AS i, c.oid IS NOT NULL AND (x.c IS NULL OR a.attnum IS NOT NULL) AS there,
  x.type IS NULL OR a.attnum IS NULL OR x.type IN (
    format_type(a.atttypid, a.atttypmod), format_type(a.atttypid, NULL), concat(ty.typname))
    AS same_type
FROM jsonb_to_recordset($1::jsonb) AS x(i int, s text, t text, c text, type text)
LEFT JOIN pg_namespace n ON n.nspname = x.s AND ${NOT_SYSTEM}
LEFT JOIN pg_class c ON c.relnamespace = n.oid AND c.relname = x.t AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
LEFT JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = x.c AND a.attnum > 0 AND NOT a.attisdropped
LEFT JOIN pg_type ty ON ty.oid = a.atttypid
ORDER BY 1`;

/** There, missing or of another type, by position. The names go nowhere but into the question. */
export async function nameStates(
  session: DatabaseSession,
  names: readonly AskedName[],
): Promise<NameState[]> {
  if (names.length === 0) return [];
  const asked = names.map((name, i) => ({
    i,
    s: name.schema ?? 'public',
    t: name.table,
    c: name.column ?? null,
    type: name.type ?? null,
  }));
  const rows = await session.query(NAMES_SQL, [JSON.stringify(asked)]);
  if (rows.length !== names.length) throw new DatabaseFailure('bad_answer');
  return rows.map((row) =>
    row.there !== true ? 'missing' : row.same_type === true ? 'there' : 'other_type',
  );
}

const COLUMN_TOTAL_SQL = `
SELECT count(*)::int AS n FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') AND NOT c.relispartition AND ${NOT_SYSTEM}
  AND a.attnum > 0 AND NOT a.attisdropped`;

/** The confirmed columns with their state, and how many columns hold no label. */
export async function confirmedStructure(
  session: DatabaseSession,
  database: SupportingDatabase,
): Promise<{ confirmed: unknown[]; unlabelled_columns: number }> {
  const states = await nameStates(session, database.columns);
  const total = whole((await session.query(COLUMN_TOTAL_SQL))[0]?.n);
  const present = states.filter((state) => state !== 'missing').length;
  return {
    confirmed: database.columns.map(({ schema, table, column, kind, label }, i) => ({
      schema,
      table,
      column,
      kind,
      label,
      state: states[i],
    })),
    unlabelled_columns: Math.max(0, total - present),
  };
}

// ---------------------------------------------------------------------------------------------
// Load

/** Sessions that wait on a lock, or connections near the limit: the question is not asked. */
export async function refuseWhenBusy(session: DatabaseSession, versionNum: number): Promise<void> {
  const locks = (await session.query(locksSql(versionNum)))[0] ?? {};
  if (whole(locks.blocked_sessions) > 0) throw new SupportingFailure('busy');
  const row = (await session.query(CONNECTIONS_SQL))[0] ?? {};
  const share = SUPPORTING_DATABASE_LIMITS.busyShare;
  const limit = whole(row.database_limit);
  if (
    whole(row.used_server) >= whole(row.max_connections) * share ||
    (limit > 0 && whole(row.used) >= limit * share)
  ) {
    throw new SupportingFailure('busy');
  }
}

// ---------------------------------------------------------------------------------------------
// Counts

/**
 * The table and its columns of one count, found by name in the catalog. The size is the one part
 * that waits for a lock on the table: `sized` false leaves it out (`bytes` is null).
 */
const countTargetSql = (sized: boolean): string => `
WITH RECURSIVE target AS (
  SELECT c.oid, c.relkind, c.relnamespace FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = $1 AND c.relname = $2 AND c.relkind IN ('r', 'p') AND ${NOT_SYSTEM}
), tree(oid) AS (
  SELECT oid FROM target UNION SELECT i.inhrelid FROM pg_inherits i JOIN tree ON i.inhparent = tree.oid
), facts AS (
  SELECT bool_or(c.relrowsecurity) AS hides, bool_or(c.relkind = 'f') AS elsewhere,
    ${sized ? `sum(CASE WHEN c.relkind = 'r' THEN pg_relation_size(c.oid) ELSE 0 END)::int8` : 'NULL::int8'} AS bytes
  FROM tree JOIN pg_class c ON c.oid = tree.oid
)
SELECT concat(target.oid::regclass) AS name, ${splitTableSql('target.oid')} AS split, facts.hides, facts.elsewhere, facts.bytes,
  a.attname::text AS c, quote_ident(a.attname) AS quoted, format_type(a.atttypid, a.atttypmod) AS type,
  ${KIND_SQL} AS kind,
  has_schema_privilege(target.relnamespace, 'USAGE')
    AND has_column_privilege(target.oid, a.attnum, 'SELECT') AS granted,
  CASE WHEN t.typtype = 'e' THEN ${WORDS_ARE_LABELS_SQL} END AS words_are_labels,
  EXISTS (SELECT 1 FROM pg_collation l WHERE l.oid = a.attcollation
    AND NOT l.collisdeterministic) AS folds,
  EXISTS (SELECT 1 FROM pg_index i JOIN pg_class ic ON ic.oid = i.indexrelid
      JOIN pg_am am ON am.oid = ic.relam
    WHERE i.indrelid = target.oid AND i.indisvalid AND i.indisready AND i.indpred IS NULL
      AND i.indkey[0] = a.attnum AND i.indcollation[0] = a.attcollation AND am.amname = 'btree')
    AS indexed
FROM target CROSS JOIN facts JOIN pg_attribute a ON a.attrelid = target.oid
JOIN pg_type t ON t.oid = a.atttypid JOIN pg_namespace tn ON tn.oid = t.typnamespace
WHERE a.attname = ANY ($3::text[]) AND a.attnum > 0 AND NOT a.attisdropped`;

const TARGET_THERE_SQL = `
SELECT 1 AS there FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = $1 AND c.relname = $2 AND c.relkind IN ('r', 'p') AND ${NOT_SYSTEM}`;

export interface CountColumn {
  quoted: string;
  kind: ColumnKind;
}

/** A value as text by its type's own output, never by a cast of the customer. */
const valueText = ({ quoted, kind }: CountColumn): string =>
  `(${kind === 'text' ? `x.${quoted}::text` : `concat(x.${quoted})`} COLLATE "C")`;

/**
 * The whole table once, grouped by the position of the value in the confirmed list: -1 empty,
 * 0 any other value, else 1 and up. The value itself never leaves the database.
 */
export function wholeCountSql(name: string, code: CountColumn, timeColumn?: CountColumn): string {
  const position = `CASE WHEN x.${code.quoted} IS NULL OR ${valueText(code)} = '' THEN -1
    ELSE coalesce(array_position($1::text[], ${valueText(code)}), 0) END`;
  if (timeColumn === undefined) {
    return `SELECT ${position} AS pos, count(*) AS n FROM ${name} AS x GROUP BY 1`;
  }
  const raw = `x.${timeColumn.quoted}`;
  const zoned = timeColumn.kind === 'time' ? raw : `(${raw} AT TIME ZONE $2::text)`;
  return `SELECT ${position} AS pos, count(*) AS n,
    floor(extract(epoch FROM now() - min(${zoned}) FILTER (WHERE isfinite(${raw}))))::int8 AS age_s,
    coalesce(bool_or(NOT isfinite(${raw})), false) AS endless
  FROM ${name} AS x GROUP BY 1`;
}

/**
 * One word of a larger table, through the index, up to the limit. The word is given no type:
 * PostgreSQL reads it as a value of the column's own type. To name that type would need `USAGE`
 * on its schema, which no script gives, and a written type can also change the word
 * (`character` without a length keeps one letter).
 */
export const wordCountSql = (name: string, code: CountColumn): string =>
  `SELECT count(*) AS n FROM (SELECT 1 FROM ${name} AS x
    WHERE x.${code.quoted} = $1 LIMIT ${SUPPORTING_DATABASE_LIMITS.countCap}) y`;
export const emptyCountSql = (name: string, code: CountColumn): string =>
  `SELECT count(*) AS n FROM (SELECT 1 FROM ${name} AS x
    WHERE x.${code.quoted} IS NULL LIMIT ${SUPPORTING_DATABASE_LIMITS.countCap}) y`;

/** Minutes under 2 hours, hours under 48 hours, then days; above 90 days only that it is. */
export function rowAge(seconds: number | null): RowAge {
  if (seconds === null) return { state: 'no_time' };
  if (seconds < 0) return { state: 'not_trusted' };
  if (seconds < 2 * 3600) return { state: 'minutes', value: Math.floor(seconds / 60) };
  if (seconds < 48 * 3600) return { state: 'hours', value: Math.floor(seconds / 3600) };
  // Above 90 days, not from the 91st on.
  if (seconds > 90 * 86_400) return { state: 'over_90_days' };
  return { state: 'days', value: Math.floor(seconds / 86_400) };
}

export interface CountNumbers {
  words: CountGroup[];
  other: CountGroup | null;
  empty: CountGroup;
}

/** The limits a test may lower. */
export interface CountLimits {
  wholeCountBytes: number;
}

type Confirmed = SupportingDatabase['columns'][number];
interface CountTarget {
  code: Confirmed;
  timeOf: Confirmed | undefined;
  words: readonly string[];
  codeRow: Row;
  timeRow: Row | undefined;
  /** Counted word by word, through the index. */
  large: boolean;
}

/**
 * What a count needs before it reads a row, from the config and the catalog alone. Ends with the
 * code of what is in the way (COUNT_STOPS). A count and the test of the connection ask it both.
 */
async function countTarget(
  session: DatabaseSession,
  database: SupportingDatabase,
  count: DatabaseCount,
  limits: CountLimits,
  sized = true,
): Promise<CountTarget> {
  const confirmed = (column: string): SupportingDatabase['columns'][number] | undefined =>
    database.columns.find(
      (known) =>
        known.schema === count.schema && known.table === count.table && known.column === column,
    );
  const code = confirmed(count.code_column);
  const timeOf = count.time_column === undefined ? undefined : confirmed(count.time_column);
  const words = code?.label === 'safe' ? ['true', 'false'] : code?.words;
  if (
    code === undefined ||
    words === undefined ||
    (code.label !== 'code' && !(code.label === 'safe' && code.kind === 'yes_no')) ||
    (count.time_column !== undefined && timeOf?.label !== 'time')
  ) {
    throw new SupportingFailure('not_confirmed');
  }

  const names = [
    count.code_column,
    ...(count.time_column === undefined ? [] : [count.time_column]),
  ];
  const rows = await session.query(countTargetSql(sized), [
    count.schema,
    count.table,
    names,
    code.kind === 'enumeration' ? words : [],
  ]);
  const at = (column: string): Row | undefined => rows.find((row) => row.c === column);
  const codeRow = at(count.code_column);
  const timeRow = count.time_column === undefined ? undefined : at(count.time_column);
  if (codeRow === undefined || (count.time_column !== undefined && timeRow === undefined)) {
    const there = await session.query(TARGET_THERE_SQL, [count.schema, count.table]);
    throw new SupportingFailure(there.length === 0 ? 'table_missing' : 'column_missing');
  }
  // Split since the screen: no script, no index and no new screen helps, so it is said first.
  if (codeRow.split !== false) throw new SupportingFailure('split_table');
  if (codeRow.hides === true) throw new SupportingFailure('row_security');
  if (codeRow.elsewhere === true) throw new SupportingFailure('foreign_part');
  if (
    codeRow.type !== code.type ||
    codeRow.kind !== code.kind ||
    (timeRow !== undefined && (timeRow.type !== timeOf?.type || timeRow.kind !== timeOf?.kind))
  ) {
    throw new SupportingFailure('label_suspended');
  }
  // A collation that takes words that differ as equal, given to the column after the screen: its
  // rows are not counted the way its owner counts them, whole or by word, with an index or not.
  if (codeRow.folds === true) throw new SupportingFailure('label_suspended');
  // A label renamed, added or taken away since: a word would be an error or a wrong 0.
  if (code.kind === 'enumeration' && codeRow.words_are_labels !== true) {
    throw new SupportingFailure('label_suspended');
  }
  if (codeRow.granted !== true || (timeRow !== undefined && timeRow.granted !== true)) {
    throw new SupportingFailure('not_granted');
  }
  const large = sized && whole(codeRow.bytes) > limits.wholeCountBytes;
  if (large && codeRow.indexed !== true) throw new SupportingFailure('needs_index');
  return { code, timeOf, words, codeRow, timeRow, large };
}

interface Question {
  sql: string;
  args: readonly unknown[];
}
/** Everything a count sends to the database after `countTarget`, and how its answers are read. */
interface CountPlan {
  settings: readonly string[];
  /** Asked before the table and reads none: a time zone this server does not know ends here. */
  before: readonly Question[];
  /** The statements that read the table. */
  questions: readonly Question[];
  numbers: (answers: readonly Row[][]) => CountNumbers;
}

const ZONE_KNOWN_SQL = `SELECT 1 AS known WHERE timezone($1::text, timestamp '2000-01-01') IS NOT NULL`;

/**
 * The one place where the statements of a count are made. The count runs them; the test of the
 * connection has PostgreSQL plan the same ones. So a statement cannot need a right, a type or an
 * object that the test did not meet too.
 */
function countPlan(count: DatabaseCount, target: CountTarget): CountPlan {
  const { code, timeOf, words, codeRow, timeRow, large } = target;
  const name = text(codeRow.name);
  const column: CountColumn = { quoted: text(codeRow.quoted), kind: code.kind };
  // A yes/no value's own output is `t` or `f`.
  const values = code.kind === 'yes_no' ? ['t', 'f'] : words;
  if (large) return largeCountPlan(name, column, values);

  const timeColumn: CountColumn | undefined =
    timeRow === undefined || timeOf === undefined
      ? undefined
      : { quoted: text(timeRow.quoted), kind: timeOf.kind };
  // Without its zone a time of day could be hours off: said, not guessed.
  const zoneKnown = timeColumn?.kind === 'time' || count.time_zone !== undefined;
  const asked = zoneKnown ? timeColumn : undefined;
  const zone = asked?.kind === 'time_without_zone' ? [count.time_zone] : [];
  return {
    settings: [],
    before: zone.length === 0 ? [] : [{ sql: ZONE_KNOWN_SQL, args: zone }],
    questions: [{ sql: wholeCountSql(name, column, asked), args: [values, ...zone] }],
    numbers: ([groups = []]) => {
      const group = (position: number): CountGroup => {
        const row = groups.find((found) => whole(found.pos) === position);
        const base = { count: row === undefined ? 0 : whole(row.n), capped: false };
        if (timeColumn === undefined) return base;
        if (row === undefined) return { ...base, oldest: { state: 'no_time' } };
        if (!zoneKnown || row.endless === true) {
          return { ...base, oldest: { state: 'not_trusted' } };
        }
        return { ...base, oldest: rowAge(row.age_s === null ? null : whole(row.age_s)) };
      };
      return { words: values.map((_, i) => group(i + 1)), other: group(0), empty: group(-1) };
    },
  };
}

function largeCountPlan(name: string, column: CountColumn, values: readonly string[]): CountPlan {
  const cap = SUPPORTING_DATABASE_LIMITS.countCap;
  const word = wordCountSql(name, column);
  return {
    // A stale estimate must not turn a question for one word into a read of the whole table.
    settings: ['SET enable_seqscan = off', 'SET enable_bitmapscan = off'],
    before: [],
    questions: [
      ...values.map((value) => ({ sql: word, args: [value] })),
      { sql: emptyCountSql(name, column), args: [] },
      ...(column.kind === 'text' ? [{ sql: word, args: [''] }] : []),
    ],
    numbers: (answers) => {
      const found = answers.map((rows) => whole(rows[0]?.n));
      const empty = found.slice(values.length).reduce((sum, n) => sum + n, 0);
      return {
        words: found.slice(0, values.length).map((n) => ({ count: n, capped: n >= cap })),
        // "Any other value" would need the whole table: not given, and said so.
        other: null,
        empty: { count: Math.min(empty, cap), capped: empty >= cap },
      };
    },
  };
}

/**
 * What a count ended with. A stop Fivo itself found is said as it is. What PostgreSQL refused is
 * never a right of the second script: `countTarget` looks for those by name, so another right is
 * missing and no script helps (`count_refused`). So is whatever else it has against a statement or
 * a value in it (classes 42 and 22).
 */
function countFailureOf(error: unknown): SupportingFailure {
  if (error instanceof SupportingFailure) return error;
  const failure = supportingFailureOf(error);
  const against =
    failure.code === 'not_granted' ||
    (failure.code === 'database_error' && /^(22|42)/.test(failure.sqlstate ?? ''));
  return against ? new SupportingFailure('count_refused', failure.sqlstate) : failure;
}

/** Runs what the plan asks before the table, then each statement: as it is, or only planned. */
async function askPlan(
  session: DatabaseSession,
  plan: CountPlan,
  how: 'run' | 'plan',
): Promise<Row[][]> {
  for (const setting of plan.settings) await session.query(setting);
  for (const { sql, args } of plan.before) await session.query(sql, args);
  const answers: Row[][] = [];
  for (const { sql, args } of plan.questions) {
    // EXPLAIN reads no row, and checks what the statement itself is checked for: that names and
    // types are found, that each word is a value of the column, and every right. Its answer (the
    // plan) is not looked at.
    answers.push(await session.query(how === 'run' ? sql : `EXPLAIN (COSTS OFF) ${sql}`, args));
  }
  return answers;
}

/**
 * For the test of the connection: `ready` only when PostgreSQL planned every statement of every
 * running count, else the first stop in the order of COUNT_STOPS. No row is read. A table that
 * something else holds locked cannot be planned: that is a stop too (`lock_timeout`), never
 * `ready`. After it the other counts are looked up in the catalog alone, so that a test does not
 * wait for one lock after another, and a stop that somebody has to act on is still said first.
 */
export async function countsFound(
  session: DatabaseSession,
  database: SupportingDatabase,
  versionNum: number,
  limits: CountLimits = SUPPORTING_DATABASE_LIMITS,
): Promise<CountsFound> {
  const stops = new Set<SupportingDatabaseErrorCode>();
  const look = async (count: DatabaseCount, catalogOnly: boolean): Promise<void> => {
    try {
      const target = await countTarget(session, database, count, limits, !catalogOnly);
      if (catalogOnly) return;
      // Asked as the count asks it. That the database is busy now is for the count alone to say.
      await refuseWhenBusy(session, versionNum).catch((error: unknown) => {
        if (supportingFailureOf(error).code !== 'busy') throw error;
      });
      await askPlan(session, countPlan(count, target), 'plan');
    } catch (error) {
      const failure = countFailureOf(error);
      if (!(COUNT_STOPS as readonly string[]).includes(failure.code)) throw error;
      stops.add(failure.code);
    }
  };
  for (const count of database.counts) {
    const locked = stops.has('lock_timeout');
    await look(count, locked);
    if (!locked && stops.has('lock_timeout')) await look(count, true);
  }
  return COUNT_STOPS.find((code) => stops.has(code)) ?? 'ready';
}

/**
 * One approved count. A number that could be too low is not given: a split table, row security, a
 * part on another server, a changed type or a missing index end with their code.
 */
export async function runCount(
  session: DatabaseSession,
  database: SupportingDatabase,
  count: DatabaseCount,
  versionNum: number,
  limits: CountLimits = SUPPORTING_DATABASE_LIMITS,
): Promise<CountNumbers> {
  try {
    const target = await countTarget(session, database, count, limits);
    await refuseWhenBusy(session, versionNum);
    const plan = countPlan(count, target);
    return plan.numbers(await askPlan(session, plan, 'run'));
  } catch (error) {
    throw countFailureOf(error);
  }
}
