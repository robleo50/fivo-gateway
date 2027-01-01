import { ENGINE_DATABASE_GRANTED_COLUMNS } from '@fivo/protocol';

/**
 * M40: what a text sent to an engine's own database may hold. The login may read everything, so
 * this is the wall that keeps message content in the database. It is a list of what is allowed,
 * not of what is forbidden: a word, a table, a function or a column nobody thought of fails.
 */

/** Relations of the server's catalog a text may read. Never pg_stats, which holds values. */
const CATALOG = new Set([
  'pg_attribute',
  'pg_auth_members',
  'pg_class',
  'pg_database',
  'pg_default_acl',
  'pg_language',
  'pg_locks',
  'pg_namespace',
  'pg_proc',
  'pg_roles',
  'pg_shdepend',
  'pg_stat_activity',
  'pg_tablespace', // M40, `disk`: which ones the database uses
  'pg_database_size', // a function, written with its schema
]);
/** What may be read of the sessions: never the query, an address or a program's name. */
const ACTIVITY = new Set(
  'datid datname pid usesysid state wait_event_type query_start xact_start'.split(' '),
);
/** Every bare word: SQL, functions, the names our texts give, and columns of the catalog. */
const WORDS = new Set(
  // SQL
  (
    'with recursive as select distinct from cross join left lateral on where and or not is null in ' +
    'any exists union order by asc desc limit filter coalesce extract epoch interval array case ' +
    'when then else end true false ' +
    // types
    'int bigint text regclass boolean inet ' +
    // functions
    'count min max floor clock_timestamp current_database current_setting current_user aclexplode ' +
    'bool_or now inet_server_addr inet_server_port inet_client_port pg_tablespace_location ' +
    'pg_has_role has_function_privilege has_column_privilege pg_total_relation_size md5 replace chr ' +
    // the names of our own results, sub-selects and aliases
    'me held listed ch ns s q x o last m mm ms mc mcm ma n c a b d f h l p r t ok name ' +
    'other_roles role_admins owned default_acls can_create public_can_create in_effect ' +
    'not_inherited version_num read_only args is_sql path_fixed body_md5 can_call local_id ' +
    'm_ok mm_ok ms_ok message_bytes content_bytes attachment_bytes used used_server ' +
    'max_connections database_limit database_bytes blocked_sessions longest_wait_ms sessions ' +
    'active idle idle_in_transaction waiting running_over_30s running_over_300s ' +
    'longest_running_ms longest_transaction_ms connector queued oldest oldest_ms min_id max_id ' +
    'estimate past_limit with_error unfinished removable received same_machine data_folder ' +
    'tablespaces ' +
    // columns of the catalog
    'oid rolname rolsuper rolcreatedb rolcreaterole rolreplication rolbypassrls roleid member ' +
    'admin_option refobjid refclassid deptype classid dbid datname datacl datconnlimit defaclacl ' +
    'grantee privilege_type nspacl nspname relnamespace relname relkind relacl relowner reltuples ' +
    'attrelid attacl prosecdef pronamespace proname pronargs prolang proconfig prosrc lanname ' +
    'reltablespace dattablespace ' +
    'granted waitstart pid datid usesysid state wait_event_type query_start xact_start ' +
    // columns of the engine's tables (which one of which table is checked below)
    'local_channel_id channel_id id received_date status metadata_id message_id processed'
  ).split(' '),
);
const FIVO_FUNCTION = 'fivo_engine_sessions';
const TABLE_KIND = /^(d_channels|d_m|d_mm|d_ms)(\d{1,18})?$/;

/** What is wrong with a text; empty when nothing is. */
export function sqlOffences(sql: string): string[] {
  const found: string[] = [];
  if (/--|\/\*|\$\$|\\/.test(sql)) found.push('a comment, a dollar quote or a backslash');
  // Literals hold no code: without EXECUTE and with the functions listed, nothing runs one.
  const text = sql.replace(/'(?:[^']|'')*'/g, "''");
  if (text.includes(';')) found.push('more than one statement');
  if (!/^\s*(SELECT|WITH)\b/.test(text)) found.push('not a SELECT');
  // `*` counts rows or multiplies by a number; it never lists columns.
  if (
    text
      .replace(/count\(\*\)/g, '')
      .replace(/\)\s*\*\s*\d+/g, ')')
      .includes('*')
  ) {
    found.push('* as a column list');
  }

  // The engine's tables: always quoted, with their schema and an alias of their own.
  let rest = text;
  for (const [whole, table, call, alias] of text.matchAll(
    /"[a-z_][a-z0-9_]*"\."([^"]+)"(\(\))?(?:\s+([a-z_]+))?/g,
  )) {
    rest = rest.replace(whole, ` ${alias ?? ''} `);
    if (table === FIVO_FUNCTION && call !== undefined) continue;
    const kind = TABLE_KIND.exec(table ?? '')?.[1] as
      keyof typeof ENGINE_DATABASE_GRANTED_COLUMNS | undefined;
    if (kind === undefined || (kind === 'd_channels') !== (table === 'd_channels')) {
      found.push(`reads from ${table}`);
      continue;
    }
    if (alias === undefined || !WORDS.has(alias)) {
      found.push(`${table} without an alias`);
      continue;
    }
    const allowed: readonly string[] = ENGINE_DATABASE_GRANTED_COLUMNS[kind];
    for (const [, column] of text.matchAll(new RegExp(`\\b${alias}\\.([a-z_0-9]+)`, 'g'))) {
      if (!allowed.includes(column ?? '')) found.push(`${table}.${column}`);
    }
    // The alias alone is the whole row: it stands once, where it is given.
    const bare = [...text.matchAll(new RegExp(`(?<![.\\w"])${alias}\\b(?!\\s*\\.)`, 'g'))];
    if (bare.length !== 1) found.push(`the whole row of ${table}`);
  }
  if (rest.includes('"')) found.push('a quoted name that is not an engine table');

  for (const [, name] of text.matchAll(/pg_catalog\.([a-z_0-9]+)/g)) {
    if (!CATALOG.has(name ?? '')) found.push(`reads from pg_catalog.${name}`);
  }
  for (const [, alias] of text.matchAll(/pg_catalog\.pg_stat_activity\s+([a-z]+)/g)) {
    for (const [, column] of text.matchAll(new RegExp(`\\b${alias}\\.([a-z_0-9]+)`, 'g'))) {
      if (!ACTIVITY.has(column ?? '')) found.push(`pg_stat_activity.${column}`);
    }
  }
  for (const [word] of rest
    .replace(/pg_catalog\.[a-z_0-9]+/g, ' ')
    .toLowerCase()
    .matchAll(/[a-z_][a-z_0-9]*/g)) {
    if (!WORDS.has(word)) found.push(`the word ${word}`);
  }
  return [...new Set(found)];
}
