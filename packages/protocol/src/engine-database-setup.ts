/**
 * The login Fivo's gateway reads an engine's own PostgreSQL database with.
 *
 * Since M40 (Rob, 2026-12-30) the database administrator makes a login that is a member of
 * pg_read_all_data and pg_monitor; the statements for it are at the end of this file. The
 * script below is M30's: it makes a login limited to the health columns. It is in no screen any
 * more. `fivo-gateway database-setup-script` still prints it for a customer who wants the
 * limited login, and a login it made keeps working. It holds no password and no name of a
 * customer.
 */

/** The login the script makes when the administrator does not choose another name. */
export const ENGINE_DATABASE_DEFAULT_LOGIN = 'fivo_reader';
/** The one function the script makes: counts and durations of the engine's own sessions. */
export const ENGINE_DATABASE_SESSION_FUNCTION = 'fivo_engine_sessions';

/**
 * The columns the login may read, per kind of table (`N` is the channel's local id). Numbers,
 * times, one status letter and ids. Never `connector_name`, never a content column.
 */
export const ENGINE_DATABASE_GRANTED_COLUMNS = {
  d_channels: ['local_channel_id', 'channel_id'],
  d_m: ['id', 'received_date', 'processed'],
  d_mm: ['id', 'message_id', 'received_date', 'status'],
  d_ms: [
    'metadata_id',
    'received',
    'received_lifetime',
    'filtered',
    'filtered_lifetime',
    'sent',
    'sent_lifetime',
    'error',
    'error_lifetime',
  ],
} as const;

/** The session settings the script gives the login (the gateway sets the same per session). */
export const ENGINE_DATABASE_LOGIN_SETTINGS = {
  default_transaction_read_only: 'on',
  statement_timeout: '5s',
  lock_timeout: '1s',
  idle_in_transaction_session_timeout: '10s',
} as const;

/**
 * The body of the session function, exactly as the script stores it. The gateway compares a
 * digest of the stored body with this text before it calls the function.
 */
export const ENGINE_DATABASE_SESSION_FUNCTION_BODY = `
  SELECT
    count(*)::integer,
    (count(*) FILTER (WHERE state = 'active'))::integer,
    (count(*) FILTER (WHERE state = 'idle'))::integer,
    (count(*) FILTER (WHERE state IN ('idle in transaction', 'idle in transaction (aborted)')))::integer,
    (count(*) FILTER (WHERE wait_event_type = 'Lock'))::integer,
    (count(*) FILTER (WHERE state = 'active'
       AND clock_timestamp() - query_start > interval '30 seconds'))::integer,
    (count(*) FILTER (WHERE state = 'active'
       AND clock_timestamp() - query_start > interval '300 seconds'))::integer,
    coalesce(floor(extract(epoch FROM
      max(clock_timestamp() - query_start) FILTER (WHERE state = 'active')) * 1000), 0)::bigint,
    coalesce(floor(extract(epoch FROM
      max(clock_timestamp() - xact_start)) * 1000), 0)::bigint
  FROM pg_catalog.pg_stat_activity
  WHERE datname = current_database() AND usename = current_user
`;

const list = (columns: readonly string[]): string => columns.map((c) => `'${c}'`).join(', ');

/**
 * The script. Run it as a superuser, connected to the engine's database; run it again after
 * new channels were made. It is one transaction: it finishes whole or changes nothing.
 */
export const ENGINE_DATABASE_SETUP_SQL = `-- Fivo: a LIMITED read-only login for the engine's own PostgreSQL database.
--
-- Optional. Fivo is normally set up with a login that is a member of pg_read_all_data and
-- pg_monitor (the engine's page, Database). Use this script only for a login that must not be
-- able to read message content.
--
-- Run as a superuser, connected to the ENGINE'S database (psql, pgAdmin or DBeaver).
-- Run it again whenever channels were added: a new channel has new tables, and the login
-- has no right on them until this script has run again.
--
-- What it does:
--   * makes (or adopts) the login named below: no superuser, owns nothing, creates nothing,
--     member of no role, 2 connections at most, read-only, short time limits;
--   * takes back every right the login holds, then grants SELECT on named columns of
--     d_channels and of each channel's d_m, d_mm and d_ms tables. Nothing else: no message
--     content (d_mc, d_mcm, d_ma), no configuration, no channel definitions, no events, no
--     users. No default privileges, no monitoring role;
--   * makes one function, ${ENGINE_DATABASE_SESSION_FUNCTION}(), owned by the engine's own database
--     role: counts and durations of the engine's own sessions. No query text, no address.
--
-- It holds NO password. Set one yourself afterwards and give it to Fivo's connection form:
--     \\password ${ENGINE_DATABASE_DEFAULT_LOGIN}
--
-- Settings (change the values, not the names):
SELECT set_config('fivo.login', '${ENGINE_DATABASE_DEFAULT_LOGIN}', false);
SELECT set_config('fivo.schema', 'public', false);

DO $fivo$
DECLARE
  v_login text := current_setting('fivo.login');
  v_schema text := current_setting('fivo.schema');
  v_oid oid;
  v_schema_oid oid;
  v_engine_role text;
  v_role text;
  v_table text;
  v_kind text;
  v_columns text;
  v_allowed text[];
  v_channel record;
  v_channels integer := 0;
  v_tables integer := 0;
  v_count bigint;
BEGIN
  IF v_login !~ '^[a-z_][a-z0-9_]{0,62}$' THEN
    RAISE EXCEPTION 'Fivo setup: the login name must be lower-case letters, digits and _';
  END IF;
  IF v_schema !~ '^[a-z_][a-z0-9_]{0,62}$' THEN
    RAISE EXCEPTION 'Fivo setup: the schema name must be lower-case letters, digits and _';
  END IF;
  SELECT n.oid INTO v_schema_oid FROM pg_catalog.pg_namespace n WHERE n.nspname = v_schema;
  SELECT r.rolname INTO v_engine_role
    FROM pg_catalog.pg_class c JOIN pg_catalog.pg_roles r ON r.oid = c.relowner
    WHERE c.relnamespace = v_schema_oid AND c.relname = 'd_channels' AND c.relkind = 'r';
  IF v_engine_role IS NULL THEN
    RAISE EXCEPTION 'Fivo setup: no d_channels table in schema %: this is not the engine''s database', v_schema;
  END IF;
  IF v_login = v_engine_role OR v_login = current_user OR v_login = session_user THEN
    RAISE EXCEPTION 'Fivo setup: the login must not be the engine''s own role or the role that runs this script';
  END IF;

  -- 1. The login: made or adopted, with every attribute off.
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = v_login) THEN
    EXECUTE format('CREATE ROLE %I', v_login);
  END IF;
  EXECUTE format(
    'ALTER ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 2',
    v_login);
  SELECT oid INTO v_oid FROM pg_catalog.pg_roles WHERE rolname = v_login;
  EXECUTE format('ALTER ROLE %I SET default_transaction_read_only = ${ENGINE_DATABASE_LOGIN_SETTINGS.default_transaction_read_only}', v_login);
  EXECUTE format('ALTER ROLE %I SET statement_timeout = %L', v_login, '${ENGINE_DATABASE_LOGIN_SETTINGS.statement_timeout}');
  EXECUTE format('ALTER ROLE %I SET lock_timeout = %L', v_login, '${ENGINE_DATABASE_LOGIN_SETTINGS.lock_timeout}');
  EXECUTE format('ALTER ROLE %I SET idle_in_transaction_session_timeout = %L', v_login, '${ENGINE_DATABASE_LOGIN_SETTINGS.idle_in_transaction_session_timeout}');
  IF current_setting('server_version_num')::integer >= 140000 THEN
    EXECUTE format('ALTER ROLE %I SET idle_session_timeout = %L', v_login, '60s');
  END IF;

  -- 2. It owns nothing. The script does not move or drop what it owns: an administrator does.
  SELECT (SELECT count(*) FROM pg_catalog.pg_class WHERE relowner = v_oid)
       + (SELECT count(*) FROM pg_catalog.pg_proc WHERE proowner = v_oid)
       + (SELECT count(*) FROM pg_catalog.pg_namespace WHERE nspowner = v_oid)
       + (SELECT count(*) FROM pg_catalog.pg_type WHERE typowner = v_oid)
       + (SELECT count(*) FROM pg_catalog.pg_database WHERE datdba = v_oid)
    INTO v_count;
  IF v_count > 0 THEN
    RAISE EXCEPTION 'Fivo setup: the login % owns % object(s). Give them to another role, or choose a new login name', v_login, v_count;
  END IF;
  SELECT count(*) INTO v_count
    FROM pg_catalog.pg_default_acl d, LATERAL aclexplode(d.defaclacl) a WHERE a.grantee = v_oid;
  IF v_count > 0 THEN
    RAISE EXCEPTION 'Fivo setup: default privileges name the login %. Remove them (ALTER DEFAULT PRIVILEGES ... REVOKE) and run this script again', v_login;
  END IF;

  -- 3. Member of no role, and no role is a member of it.
  FOR v_role IN SELECT r.rolname FROM pg_catalog.pg_auth_members m
      JOIN pg_catalog.pg_roles r ON r.oid = m.roleid WHERE m.member = v_oid LOOP
    EXECUTE format('REVOKE %I FROM %I', v_role, v_login);
  END LOOP;
  FOR v_role IN SELECT r.rolname FROM pg_catalog.pg_auth_members m
      JOIN pg_catalog.pg_roles r ON r.oid = m.member WHERE m.roleid = v_oid LOOP
    EXECUTE format('REVOKE %I FROM %I', v_login, v_role);
  END LOOP;

  -- 4. Take back everything the login holds in this database, in every schema.
  FOR v_role IN SELECT n.nspname FROM pg_catalog.pg_namespace n
      WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema' LOOP
    EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA %I FROM %I', v_role, v_login);
    EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA %I FROM %I', v_role, v_login);
    EXECUTE format('REVOKE ALL ON ALL FUNCTIONS IN SCHEMA %I FROM %I', v_role, v_login);
    EXECUTE format('REVOKE ALL ON SCHEMA %I FROM %I', v_role, v_login);
  END LOOP;
  EXECUTE format('REVOKE ALL ON DATABASE %I FROM %I', current_database(), v_login);
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), v_login);

  -- 5. The grants: named columns of the safe tables, and nothing else.
  EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', v_schema, v_login);
  EXECUTE format('GRANT SELECT (${ENGINE_DATABASE_GRANTED_COLUMNS.d_channels.join(', ')}) ON %I.d_channels TO %I', v_schema, v_login);
  FOR v_channel IN EXECUTE format('SELECT local_channel_id FROM %I.d_channels ORDER BY 1', v_schema) LOOP
    v_channels := v_channels + 1;
    FOREACH v_kind IN ARRAY ARRAY['d_m', 'd_mm', 'd_ms'] LOOP
      v_table := v_kind || v_channel.local_channel_id::text;
      v_allowed := CASE v_kind
        WHEN 'd_m' THEN ARRAY[${list(ENGINE_DATABASE_GRANTED_COLUMNS.d_m)}]
        WHEN 'd_mm' THEN ARRAY[${list(ENGINE_DATABASE_GRANTED_COLUMNS.d_mm)}]
        ELSE ARRAY[${list(ENGINE_DATABASE_GRANTED_COLUMNS.d_ms)}]
      END;
      SELECT string_agg(quote_ident(a.attname), ', ' ORDER BY a.attnum) INTO v_columns
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid
        WHERE c.relnamespace = v_schema_oid AND c.relname = v_table AND c.relkind IN ('r', 'p')
          AND a.attnum > 0 AND NOT a.attisdropped AND a.attname = ANY (v_allowed);
      IF v_columns IS NOT NULL THEN
        EXECUTE format('GRANT SELECT (%s) ON %I.%I TO %I', v_columns, v_schema, v_table, v_login);
        v_tables := v_tables + 1;
      END IF;
    END LOOP;
  END LOOP;

  -- 6. The session function: the engine's own sessions as numbers. No text, no address.
  EXECUTE format($make$
    CREATE OR REPLACE FUNCTION %I.${ENGINE_DATABASE_SESSION_FUNCTION}()
    RETURNS TABLE (
      sessions integer, active integer, idle integer, idle_in_transaction integer,
      waiting integer, running_over_30s integer, running_over_300s integer,
      longest_running_ms bigint, longest_transaction_ms bigint)
    LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
    AS $body$${ENGINE_DATABASE_SESSION_FUNCTION_BODY}$body$
  $make$, v_schema);
  EXECUTE format('REVOKE ALL ON FUNCTION %I.${ENGINE_DATABASE_SESSION_FUNCTION}() FROM PUBLIC', v_schema);
  EXECUTE format('ALTER FUNCTION %I.${ENGINE_DATABASE_SESSION_FUNCTION}() OWNER TO %I', v_schema, v_engine_role);
  EXECUTE format('GRANT EXECUTE ON FUNCTION %I.${ENGINE_DATABASE_SESSION_FUNCTION}() TO %I', v_schema, v_login);
  RAISE NOTICE 'Fivo setup: login % is ready for % channel(s), % table(s). Set its password now; this script holds none.', v_login, v_channels, v_tables;
END
$fivo$;
`;

// ---------------------------------------------------------------------------------------------
// M40: the login without a script. One place for the statements: the page shows them, and the
// gateway's tests run them on PostgreSQL 14, 16 and 18.

/** What stands where the password goes. The administrator replaces it in their own tool. */
export const ENGINE_DATABASE_PASSWORD_PLACEHOLDER = '<choose-a-password>';
/** What stands where the login's name goes: Fivo does not know the name (it is sealed). */
export const ENGINE_DATABASE_LOGIN_PLACEHOLDER = '<login>';

/** Makes the login, on PostgreSQL 14 and newer. Two statements; no password in them. */
export const engineDatabaseLoginSql = (login: string = ENGINE_DATABASE_DEFAULT_LOGIN): string =>
  `CREATE ROLE ${login} LOGIN PASSWORD '${ENGINE_DATABASE_PASSWORD_PLACEHOLDER}';
GRANT pg_read_all_data, pg_monitor TO ${login};`;

/** What to grant instead on PostgreSQL 13 and older, which has no pg_read_all_data. */
export const engineDatabaseOldServerSql = (
  login: string = ENGINE_DATABASE_LOGIN_PLACEHOLDER,
  schema = 'public',
  engineRole = '<engine-login>',
): string =>
  `GRANT USAGE ON SCHEMA ${schema} TO ${login};
GRANT SELECT ON ALL TABLES IN SCHEMA ${schema} TO ${login};
ALTER DEFAULT PRIVILEGES FOR ROLE ${engineRole} IN SCHEMA ${schema} GRANT SELECT ON TABLES TO ${login};
GRANT pg_monitor TO ${login};`;

/**
 * The statement that lets roles take effect that the login holds and does not inherit. Up to
 * PostgreSQL 15 that is the login's own setting; from 16 on it is an option of each grant.
 */
export const engineDatabaseInheritSql = (
  versionNum: number,
  roles: readonly string[],
  login: string = ENGINE_DATABASE_LOGIN_PLACEHOLDER,
): string =>
  versionNum >= 160000
    ? `GRANT ${roles.join(', ')} TO ${login} WITH INHERIT TRUE;`
    : `ALTER ROLE ${login} INHERIT;`;
