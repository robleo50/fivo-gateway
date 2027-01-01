/**
 * M30 L3, M40: the engine database access against a real PostgreSQL. CI runs it on 18; by hand
 * it is run on 14, 16 and 18, because a login's roles take effect differently on each:
 *
 *   docker run -d --rm --name pg14 -p 127.0.0.1:55414:5432 -e POSTGRES_PASSWORD=x postgres:14
 *   ENGINE_DB_TEST_ADMIN_URL=postgres://postgres:x@127.0.0.1:55414/postgres \
 *     pnpm exec vitest run apps/gateway/test/engine-database.test.ts
 *
 * Two logins: LOGIN is one of the earlier setup script (limited), READER has the two roles and
 * can read every planted value.
 *
 * The tables are made up here from the engine's column lists (d_channels, d_m, d_mm, d_ms and
 * the content tables), with a made-up planted value in every table Fivo must not select from.
 * Each result is compared with a second, independent query run as the tables' owner or as a
 * superuser. Every refusal has a positive control in the same test.
 *
 * Needs ENGINE_DB_TEST_ADMIN_URL: a superuser of a throwaway server (it makes roles and one
 * database, and removes them). Skipped without it on a PC and on the Windows build; a failure in
 * the Linux CI.
 * ENGINE_DB_PRINT=1 prints the setup script, the rights, the SQL, the plans and one pass.
 */
import net from 'node:net';
import tls from 'node:tls';
import { createHash, generateKeyPairSync, randomBytes, X509Certificate } from 'node:crypto';
import forge from 'node-forge';
import pg from 'pg';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import {
  DATABASE_RECIPES,
  ENGINE_DATABASE_PASSWORD_PLACEHOLDER,
  ENGINE_DATABASE_GRANTED_COLUMNS,
  ENGINE_DATABASE_READ_INVENTORY,
  ENGINE_DATABASE_SETUP_SQL,
  databaseProfileSchema,
  engineConfigSchema,
  engineDatabaseInheritSql,
  engineDatabaseLoginSql,
  engineDatabaseOldServerSql,
  engineDatabasePayloadSchema,
  engineDatabaseReadResultSchema,
  stringLeaves,
} from '@fivo/protocol';
import type {
  DatabaseLogin,
  DatabaseProfile,
  EngineConfig,
  EngineDatabasePass,
  LoginTooWideKind,
  RecipeAnswer,
} from '@fivo/protocol';
import { z } from 'zod';
import {
  DatabaseFailure,
  DatabaseSession,
  ENGINE_SQL,
  SESSIONS_SQL,
  failureOf,
  isLoopbackHost,
  runRecipe,
  selfTest,
} from '../src/engine-database';
import { EngineDatabaseSync, passOffsetMs } from '../src/engine-database-pass';
import type { EngineSqlName, SqlParts } from '../src/engine-database';
import type { Logger } from '../src/log';
import { supportingFailureOf } from '../src/supporting-database-access';

const ADMIN_URL = process.env.ENGINE_DB_TEST_ADMIN_URL;
const PRINT = process.env.ENGINE_DB_PRINT === '1';
const print = (title: string, text: string): void => {
  if (PRINT) process.stdout.write(`\n===== ${title} =====\n${text}\n`);
};

// Made-up values, one per place Fivo must never select from. None is a real person or site.
const PLANTED = {
  content: 'PLANTED-CONTENT-ZIMBLETON-7731',
  custom: 'PLANTED-CUSTOM-QUORVATH-4410',
  attachment: 'PLANTED-ATTACHMENT-9921',
  connector: 'PLANTED-CONNECTOR-NAME-5517',
  configuration: 'PLANTED-CONFIGURATION-3308',
  definition: 'PLANTED-DEFINITION-6642',
  script: 'PLANTED-SCRIPT-1187',
  event: 'PLANTED-EVENT-2296',
  person: 'PLANTED-PERSON-8854',
  password: 'PLANTED-PASSWORD-HASH-7719',
};
const planted = Object.values(PLANTED);
/** Words of SQL and of PostgreSQL's own error sentences: none may leave the gateway. */
const SQL_WORDS = ['SELECT ', 'pg_catalog', 'pg_stat_activity', 'd_mc', 'd_mm', 'LIMIT 0'];
const ERROR_WORDS = ['permission denied', 'canceling statement', 'does not exist', 'relation "'];

const ENGINE = '00000000-0000-4000-8000-0000000000e1';
const channelUuid = (n: number): string => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
const BIG = 200_000;
const DAY0 = Date.UTC(2026, 10, 1);

const suffix = randomBytes(4).toString('hex');
const DB = `engdb_${suffix}`;
const OWNER = `eng_${suffix}`;
const LOGIN = `fivo_reader_${suffix}`;
const OWNER_PASSWORD = randomBytes(12).toString('hex');
const LOGIN_PASSWORD = randomBytes(12).toString('hex');
const READER = `fivo_all_${suffix}`;

const channelDdl = (n: number): string => `
CREATE TABLE d_m${n} (id bigint PRIMARY KEY, server_id varchar(36) NOT NULL,
  received_date timestamptz, processed boolean NOT NULL DEFAULT false, original_id bigint,
  import_id bigint, import_channel_id varchar(36));
CREATE TABLE d_mm${n} (id integer NOT NULL, message_id bigint NOT NULL,
  server_id varchar(36) NOT NULL, received_date timestamptz, status char(1) NOT NULL,
  connector_name text, send_attempts integer NOT NULL DEFAULT 0, send_date timestamptz,
  response_date timestamptz, error_code integer NOT NULL DEFAULT 0,
  chain_id integer NOT NULL DEFAULT 0, order_id integer NOT NULL DEFAULT 0,
  PRIMARY KEY (message_id, id));
CREATE INDEX d_mm${n}_index1 ON d_mm${n} (id, status, server_id);
CREATE TABLE d_ms${n} (metadata_id integer, server_id varchar(36) NOT NULL,
  received bigint NOT NULL DEFAULT 0, received_lifetime bigint NOT NULL DEFAULT 0,
  filtered bigint NOT NULL DEFAULT 0, filtered_lifetime bigint NOT NULL DEFAULT 0,
  sent bigint NOT NULL DEFAULT 0, sent_lifetime bigint NOT NULL DEFAULT 0,
  error bigint NOT NULL DEFAULT 0, error_lifetime bigint NOT NULL DEFAULT 0);
CREATE TABLE d_mc${n} (metadata_id integer NOT NULL, message_id bigint NOT NULL,
  content_type integer NOT NULL, content text, is_encrypted boolean NOT NULL DEFAULT false,
  data_type varchar(255), PRIMARY KEY (message_id, metadata_id, content_type));
CREATE TABLE d_mcm${n} (metadata_id integer NOT NULL, message_id bigint NOT NULL,
  source text, type text, PRIMARY KEY (message_id, metadata_id));
CREATE TABLE d_ma${n} (id varchar(255) NOT NULL, message_id bigint NOT NULL, type varchar(40),
  segment_id integer NOT NULL, attachment_size integer NOT NULL, attachment bytea);
INSERT INTO d_channels (local_channel_id, channel_id) VALUES (${n}, '${channelUuid(n)}');
INSERT INTO d_ms${n} (metadata_id, server_id) VALUES (NULL, 'srv'), (0, 'srv'), (1, 'srv'), (2, 'srv');`;

/** `count` messages, one a minute from DAY0, each with a source row and two destinations. */
const channelRows = (n: number, count: number, queued: Record<number, number>): string => `
INSERT INTO d_m${n} (id, server_id, received_date, processed)
  SELECT g, 'srv', to_timestamp(${DAY0 / 1000} + g * 60), true FROM generate_series(1, ${count}) g;
INSERT INTO d_mm${n} (id, message_id, server_id, received_date, status, connector_name)
  SELECT c, g, 'srv', to_timestamp(${DAY0 / 1000} + g * 60),
    CASE WHEN c = 1 AND g > ${count - (queued[1] ?? 0)} THEN 'Q'
         WHEN c = 2 AND g > ${count - (queued[2] ?? 0)} THEN 'Q' ELSE 'S' END,
    '${PLANTED.connector}'
  FROM generate_series(1, ${count}) g, generate_series(0, 2) c;
INSERT INTO d_mc${n} (metadata_id, message_id, content_type, content)
  SELECT 0, g, 1, '${PLANTED.content}' FROM generate_series(1, ${Math.min(count, 500)}) g;
INSERT INTO d_mcm${n} (metadata_id, message_id, source, type)
  SELECT 0, g, '${PLANTED.custom}', 'ADT' FROM generate_series(1, ${Math.min(count, 500)}) g;
INSERT INTO d_ma${n} (id, message_id, type, segment_id, attachment_size, attachment)
  SELECT 'a' || g, g, 'text/plain', 1, 10, convert_to('${PLANTED.attachment}', 'UTF8')
  FROM generate_series(1, ${Math.min(count, 50)}) g;`;

const ENGINE_TABLES = `
CREATE TABLE d_channels (local_channel_id bigint PRIMARY KEY, channel_id varchar(36) NOT NULL);
CREATE TABLE configuration (category varchar(255), name varchar(255), value text);
INSERT INTO configuration VALUES ('core', 'made.up', '${PLANTED.configuration}');
CREATE TABLE channel (id varchar(36) PRIMARY KEY, name varchar(255), revision integer, channel text);
INSERT INTO channel VALUES ('${channelUuid(1)}', 'Made-up ADT', 1, '<channel>${PLANTED.definition}</channel>');
CREATE TABLE script (group_id varchar(40), id varchar(40), script text);
INSERT INTO script VALUES ('global', 'Deploy', '// ${PLANTED.script}');
CREATE TABLE code_template (id varchar(255) PRIMARY KEY, name varchar(255), revision integer, code_template text);
INSERT INTO code_template VALUES ('t1', 'Made-up', 1, '${PLANTED.script}');
CREATE TABLE event (id serial PRIMARY KEY, date_created timestamptz, name text, attributes text);
INSERT INTO event (date_created, name, attributes) VALUES (now(), 'Login', '${PLANTED.event}');
CREATE TABLE person (id serial PRIMARY KEY, username varchar(40), firstname varchar(40));
INSERT INTO person (username, firstname) VALUES ('made_up', '${PLANTED.person}');
CREATE TABLE person_password (person_id integer, password varchar(256));
INSERT INTO person_password VALUES (1, '${PLANTED.password}');`;

/** The tables with a planted value: the limited login is refused there, READER reads it. */
const REFUSED: readonly (readonly [string, string, string])[] = [
  ['d_mc1', 'content', PLANTED.content],
  ['d_mcm1', 'source', PLANTED.custom],
  ['d_ma1', "convert_from(attachment, 'UTF8')", PLANTED.attachment],
  ['configuration', 'value', PLANTED.configuration],
  ['channel', 'channel', PLANTED.definition],
  ['script', 'script', PLANTED.script],
  ['code_template', 'code_template', PLANTED.script],
  ['event', 'attributes', PLANTED.event],
  ['person', 'firstname', PLANTED.person],
  ['person_password', 'password', PLANTED.password],
];

const suite = ADMIN_URL === undefined ? describe.skip : describe;

// The Windows gateway build has no PostgreSQL server: there these tests are skipped.
if (ADMIN_URL === undefined && process.env.CI !== undefined && process.platform !== 'win32') {
  describe('the engine database tests', () => {
    it('need ENGINE_DB_TEST_ADMIN_URL in CI', () => {
      throw new Error('ENGINE_DB_TEST_ADMIN_URL is not set');
    });
  });
}

suite(
  'the engine database: setup script, self-test, recipes and the pass (real PostgreSQL)',
  () => {
    const adminUrl = new URL(ADMIN_URL ?? 'postgres://x@localhost/x');
    const host = adminUrl.hostname;
    const port = Number(adminUrl.port || 5432);
    const connect = async (
      user: string,
      password: string,
      database: string,
    ): Promise<pg.Client> => {
      const client = new pg.Client({ host, port, user, password, database });
      client.on('error', () => undefined);
      await client.connect();
      return client;
    };
    let server: pg.Client;
    let admin: pg.Client;
    let owner: pg.Client;
    const extra: pg.Client[] = [];
    /** The login's own direct connections: closed after each test, it may hold two at most. */
    const readers: pg.Client[] = [];
    const setupSql = ENGINE_DATABASE_SETUP_SQL.replace(
      "'fivo.login', 'fivo_reader'",
      `'fivo.login', '${LOGIN}'`,
    );
    const runSetup = async (): Promise<void> => {
      await admin.query(setupSql);
    };

    const profile: DatabaseProfile = databaseProfileSchema.parse({
      kind: 'engine',
      system: 'postgres',
      host,
      port,
      database: DB,
      tls: { mode: 'loopback_clear' },
      credentials: { enc: 'AA', ct: 'AA' },
    });
    const login: DatabaseLogin = {
      user: LOGIN,
      password: LOGIN_PASSWORD,
      host,
      port,
      database: DB,
    };
    const readAll: DatabaseLogin = { ...login, user: READER };
    let versionNum = 0;
    const engine = (over: Record<string, unknown> = {}): EngineConfig =>
      engineConfigSchema.parse({
        engine_id: ENGINE,
        base_url: 'https://engine.example.test:8443',
        fingerprint: Array.from({ length: 32 }, () => 'AB').join(':'),
        server_id: 'made-up-server',
        agent_control_level: 'operate',
        database: profile,
        ...over,
      });

    /** Everything that leaves or is written: frames, read answers, log lines. */
    const out = { frames: [] as EngineDatabasePass[], logs: [] as string[], sql: [] as string[] };
    const log: Logger = {
      info: (event, fields) => out.logs.push(JSON.stringify({ event, ...fields })),
      warn: (event, fields) => out.logs.push(JSON.stringify({ event, ...fields })),
      error: (event, fields) => out.logs.push(JSON.stringify({ event, ...fields })),
    };
    const sync = (limits: Record<string, number> = {}, loginOf = login): EngineDatabaseSync =>
      new EngineDatabaseSync({
        login: () => Promise.resolve(loginOf),
        send: (payload) => {
          out.frames.push(payload);
          return Promise.resolve(true);
        },
        now: () => Date.now(),
        log,
        limits,
        trace: (sql) => out.sql.push(sql),
      });
    /** One pass of a fresh sync (the first pass runs both sets). */
    const onePass = async (
      limits: Record<string, number> = {},
      loginOf = login,
    ): Promise<EngineDatabasePass> => {
      const s = sync(limits, loginOf);
      s.configure([engine()]);
      try {
        const pass = await s.runPass(ENGINE);
        if (pass === undefined) throw new Error('no pass');
        return pass;
      } finally {
        s.stop();
      }
    };
    const open = (limits: Record<string, number> = {}, loginOf = login): Promise<DatabaseSession> =>
      DatabaseSession.open(profile, loginOf, { limits, trace: (sql) => out.sql.push(sql) });
    /**
     * The test's server is in a container behind a published port: `disk` answers that it is not
     * on this machine, and every other recipe answers. engine-database-local.test.ts has the
     * server that is.
     */
    const answered = (
      recipes: Partial<Record<string, unknown>> | undefined,
      recipe: (typeof DATABASE_RECIPES)[number],
    ): void => {
      const answer = recipes?.[recipe] as RecipeAnswer | undefined;
      if (recipe === 'disk') expect(answer).toEqual({ status: 'failed', code: 'not_same_machine' });
      else expect(answer?.status, recipe).toBe('ok');
    };
    const data = <T>(answer: RecipeAnswer | undefined): T => {
      expect(answer?.status).toBe('ok');
      return (answer as unknown as { data: T }).data;
    };

    beforeAll(async () => {
      server = new pg.Client({ connectionString: ADMIN_URL });
      await server.connect();
      await server.query(`CREATE ROLE ${OWNER} LOGIN PASSWORD '${OWNER_PASSWORD}'`);
      await server.query(`CREATE DATABASE ${DB} OWNER ${OWNER}`);
      admin = await connect(adminUrl.username, decodeURIComponent(adminUrl.password), DB);
      // PostgreSQL 14 and older let every role create in `public`; 15 and newer do not.
      await admin.query('REVOKE CREATE ON SCHEMA public FROM PUBLIC');
      await admin.query(`GRANT CREATE ON SCHEMA public TO ${OWNER}`);
      owner = await connect(OWNER, OWNER_PASSWORD, DB);
      await owner.query(ENGINE_TABLES);
      await owner.query(channelDdl(1) + channelRows(1, BIG, { 1: 7, 2: 3 }));
      await owner.query(channelDdl(2) + channelRows(2, 40, {}));
      await owner.query(channelDdl(3) + channelRows(3, 25, { 2: 4 }));
      await owner.query('ANALYZE d_m1; ANALYZE d_mm1; ANALYZE d_ms1');
      await runSetup();
      await admin.query(`ALTER ROLE ${LOGIN} PASSWORD '${LOGIN_PASSWORD}'`);
      versionNum = Number(
        (await admin.query('SHOW server_version_num')).rows[0].server_version_num,
      );
      // The statements of the page, with the placeholders filled in.
      if (versionNum >= 140000) {
        await admin.query(
          engineDatabaseLoginSql(READER).replace(
            ENGINE_DATABASE_PASSWORD_PLACEHOLDER,
            LOGIN_PASSWORD,
          ),
        );
      } else {
        await admin.query(`CREATE ROLE ${READER} LOGIN PASSWORD '${LOGIN_PASSWORD}'`);
        await admin.query(engineDatabaseOldServerSql(READER, 'public', OWNER));
      }
    }, 240_000);

    afterEach(async () => {
      for (const client of readers.splice(0)) await client.end().catch(() => undefined);
    });

    afterAll(async () => {
      for (const client of [...extra, owner, admin]) await client?.end().catch(() => undefined);
      await server.query(`DROP DATABASE IF EXISTS ${DB} WITH (FORCE)`);
      await server.query(`DROP ROLE IF EXISTS ${LOGIN}`);
      await server.query(`DROP ROLE IF EXISTS ${READER}`);
      await server.query(`DROP ROLE IF EXISTS ${OWNER}`);
      await server.end();
    }, 120_000);

    it('the setup script runs again unchanged, holds no password, and leaves exactly the named rights', async () => {
      print('setup script', ENGINE_DATABASE_SETUP_SQL);
      expect(ENGINE_DATABASE_SETUP_SQL).not.toMatch(/PASSWORD\s+'/i);
      expect(ENGINE_DATABASE_SETUP_SQL).not.toMatch(
        /ALTER\s+DEFAULT\s+PRIVILEGES\s+(FOR|IN|GRANT)/i,
      );
      expect(ENGINE_DATABASE_SETUP_SQL).not.toContain('pg_read_all_stats');
      const rights = async (): Promise<Record<string, unknown>> => {
        const role = await admin.query(
          `SELECT rolsuper, rolcreatedb, rolcreaterole, rolinherit, rolreplication, rolbypassrls,
                rolconnlimit, rolconfig FROM pg_roles WHERE rolname = $1`,
          [LOGIN],
        );
        const columns = await admin.query(
          `SELECT table_name, string_agg(column_name::text, ',' ORDER BY column_name) AS columns,
                string_agg(DISTINCT privilege_type, ',') AS privileges
         FROM information_schema.column_privileges WHERE grantee = $1 GROUP BY table_name ORDER BY 1`,
          [LOGIN],
        );
        const tables = await admin.query(
          `SELECT count(*)::int AS n FROM information_schema.table_privileges WHERE grantee = $1`,
          [LOGIN],
        );
        const routines = await admin.query(
          `SELECT routine_name, privilege_type FROM information_schema.routine_privileges
         WHERE grantee = $1 ORDER BY 1`,
          [LOGIN],
        );
        const members = await admin.query(
          `SELECT count(*)::int AS n FROM pg_auth_members m JOIN pg_roles r
           ON r.oid = m.member OR r.oid = m.roleid WHERE r.rolname = $1`,
          [LOGIN],
        );
        return {
          role: role.rows[0],
          columns: columns.rows,
          whole_table_rights: tables.rows[0].n,
          routines: routines.rows,
          memberships: members.rows[0].n,
        };
      };
      const first = await rights();
      await runSetup();
      const second = await rights();
      expect(second).toEqual(first);
      print('the login as the catalog shows it', JSON.stringify(second, null, 2));
      expect(second.role).toMatchObject({
        rolsuper: false,
        rolcreatedb: false,
        rolcreaterole: false,
        rolinherit: false,
        rolreplication: false,
        rolbypassrls: false,
        rolconnlimit: 2,
      });
      expect((second.role as { rolconfig: string[] }).rolconfig).toEqual(
        expect.arrayContaining([
          'default_transaction_read_only=on',
          'statement_timeout=5s',
          'lock_timeout=1s',
          'idle_in_transaction_session_timeout=10s',
        ]),
      );
      expect(second.whole_table_rights).toBe(0);
      expect(second.memberships).toBe(0);
      expect(second.routines).toEqual([
        { routine_name: 'fivo_engine_sessions', privilege_type: 'EXECUTE' },
      ]);
      const sorted = (columns: readonly string[]): string => [...columns].sort().join(',');
      const granted = ENGINE_DATABASE_GRANTED_COLUMNS;
      expect(second.columns).toEqual(
        [
          ['d_channels', granted.d_channels],
          ...[1, 2, 3].flatMap((n) => [
            [`d_m${n}`, granted.d_m] as const,
            [`d_mm${n}`, granted.d_mm] as const,
            [`d_ms${n}`, granted.d_ms] as const,
          ]),
        ]
          .map(([table, columns]) => ({
            table_name: table,
            columns: sorted(columns as readonly string[]),
            privileges: 'SELECT',
          }))
          .sort((a, b) => (a.table_name < b.table_name ? -1 : 1)),
      );
      // The function is the engine role's, runs with its rights and a fixed search_path.
      const fn = await admin.query(
        `SELECT r.rolname, p.prosecdef, p.proconfig FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner
       WHERE p.proname = 'fivo_engine_sessions'`,
      );
      expect(fn.rows).toEqual([
        { rolname: OWNER, prosecdef: true, proconfig: ['search_path=pg_catalog, pg_temp'] },
      ]);
    });

    it('refuses the login on every content table, configuration, definitions, events and people with 42501; the owner reads the planted value there', async () => {
      const reader = await connect(LOGIN, LOGIN_PASSWORD, DB);
      readers.push(reader);
      const lines: string[] = [];
      for (const [table, column, value] of REFUSED) {
        // The positive control: the value is there, and the owner reads it.
        const seen = await owner.query(`SELECT ${column} AS v FROM ${table} LIMIT 1`);
        expect(seen.rows[0].v).toContain(value);
        for (const sql of [`SELECT * FROM ${table} LIMIT 1`, `SELECT 1 FROM ${table} LIMIT 0`]) {
          const error = await reader.query(sql).then(
            () => undefined,
            (e: unknown) => e as { code?: string },
          );
          expect(error?.code, sql).toBe('42501');
        }
        lines.push(`${table}: 42501`);
      }
      // The one text column of a table the login may otherwise read.
      const name = await reader.query('SELECT connector_name FROM d_mm1 LIMIT 1').then(
        () => undefined,
        (e: unknown) => e as { code?: string },
      );
      expect(name?.code).toBe('42501');
      lines.push('d_mm1.connector_name: 42501');
      expect((await owner.query('SELECT connector_name FROM d_mm1 LIMIT 1')).rows[0]).toEqual({
        connector_name: PLANTED.connector,
      });
      // Positive control for the login itself: the granted columns answer.
      expect(
        (await reader.query('SELECT id, status FROM d_mm1 WHERE message_id = 1 AND id = 0')).rows,
      ).toEqual([{ id: 0, status: 'S' }]);
      // It writes nothing and makes nothing.
      for (const sql of [
        "INSERT INTO d_m1 (id, server_id) VALUES (999999999, 'x')",
        'DELETE FROM d_mm1',
        'CREATE TABLE public.made_by_login (x integer)',
      ]) {
        const error = await reader.query(sql).then(
          () => undefined,
          (e: unknown) => e as { code?: string },
        );
        expect(['42501', '25006'], sql).toContain(error?.code);
      }
      // The carried facts about the statistics views, on this server: without a monitoring
      // role the login sees that the engine's sessions exist, and nothing of what they do (no
      // state, no time, no query text); a superuser sees it (the control). Sizes need no right.
      const hidden = await reader.query(
        `SELECT count(*)::int AS sessions, count(state)::int AS states, count(query_start)::int AS times,
              (count(*) FILTER (WHERE query IS DISTINCT FROM '<insufficient privilege>'))::int AS texts,
              count(client_addr)::int AS addresses
       FROM pg_stat_activity WHERE usename = $1`,
        [OWNER],
      );
      expect(hidden.rows[0].sessions).toBeGreaterThanOrEqual(1);
      expect(hidden.rows[0]).toMatchObject({ states: 0, times: 0, texts: 0, addresses: 0 });
      const shown = await admin.query(
        `SELECT count(state)::int AS states FROM pg_stat_activity WHERE usename = $1`,
        [OWNER],
      );
      expect(shown.rows[0].states).toBeGreaterThanOrEqual(1);
      expect(
        Number((await reader.query(`SELECT pg_total_relation_size('d_mc1')::text AS n`)).rows[0].n),
      ).toBeGreaterThan(0);
      print('refusal per table (SQLSTATE)', lines.join('\n'));
    });

    it('passes the self-test with a login of the earlier script, and says that it is limited', async () => {
      const session = await open();
      try {
        const test = await selfTest(session, { sizes: true });
        expect(test.tooWide).toEqual([]);
        expect(test.sessionFunction).toBe(true);
        expect(test.coverage).toMatchObject({
          listed: 3,
          not_granted: 0,
          bad_ids: 0,
          over_cap: false,
        });
        expect(test.login).toEqual({ reads: 'limited', monitor: false, not_inherited: [] });
        expect(test.activityView).toBe(false);
      } finally {
        await session.close();
      }
    });

    it('answers each recipe with the numbers a second, independent query gives as the owner', async () => {
      // Fixed sessions of the engine role: one idle in a transaction, one running.
      const idle = await connect(OWNER, OWNER_PASSWORD, DB);
      const running = await connect(OWNER, OWNER_PASSWORD, DB);
      extra.push(idle, running);
      await idle.query('BEGIN');
      await idle.query('SELECT 1');
      const sleeping = running.query('SELECT pg_sleep(4)');
      await new Promise((resolve) => setTimeout(resolve, 300));

      const session = await open();
      let answers: Record<string, RecipeAnswer>;
      let coverage;
      try {
        const test = await selfTest(session, { sizes: true });
        coverage = test.coverage;
        answers = {};
        for (const recipe of DATABASE_RECIPES)
          answers[recipe] = await runRecipe(recipe, session, test);
        // Independent, while the session is still open.
        const used = await admin.query(
          `SELECT count(*)::int AS used FROM pg_stat_activity WHERE datname = current_database()`,
        );
        const sessions = await admin.query(
          `SELECT count(*)::int AS sessions,
                (count(*) FILTER (WHERE state = 'active'))::int AS active,
                (count(*) FILTER (WHERE state = 'idle in transaction'))::int AS idle_in_transaction
         FROM pg_stat_activity WHERE datname = current_database() AND usename = $1`,
          [OWNER],
        );
        const connections = data<Record<string, number>>(answers.connections);
        expect(connections.used).toBe(used.rows[0].used);
        const slow = data<Record<string, number>>(answers.slow_queries);
        expect(slow).toMatchObject(sessions.rows[0] as Record<string, number>);
        expect(slow.active).toBeGreaterThanOrEqual(1);
        expect(slow.idle_in_transaction).toBe(1);
        expect(slow.running_over_30s).toBe(0);
        expect(slow.longest_running_ms).toBeGreaterThan(200);
        expect(slow.longest_running_ms).toBeLessThan(10_000);
      } finally {
        await session.close();
      }
      await sleeping;
      await idle.query('ROLLBACK');

      expect(data<{ ms: number }>(answers.reachable).ms).toBeLessThan(5_000);
      const connections = data<Record<string, number>>(answers.connections);
      const settings = await admin.query(
        `SELECT current_setting('max_connections')::int AS max_connections,
              pg_database_size(current_database())::text AS bytes`,
      );
      expect(connections.max_connections).toBe(settings.rows[0].max_connections);
      expect(connections.database_limit).toBe(-1);
      expect(
        Math.abs(Number(connections.database_bytes) - Number(settings.rows[0].bytes)),
      ).toBeLessThan(Number(settings.rows[0].bytes) * 0.02);
      expect(data<Record<string, number>>(answers.locks).blocked_sessions).toBe(0);

      // storage: the owner sums the same tables by name.
      const storage = data<{ channels: Record<string, unknown>[] }>(answers.storage);
      for (const n of [1, 2, 3]) {
        const sizes = await owner.query(
          `SELECT (pg_total_relation_size('d_m${n}') + pg_total_relation_size('d_mm${n}')
                 + pg_total_relation_size('d_ms${n}'))::text AS message_bytes,
                (pg_total_relation_size('d_mc${n}') + pg_total_relation_size('d_mcm${n}'))::text AS content_bytes,
                pg_total_relation_size('d_ma${n}')::text AS attachment_bytes`,
        );
        const row = sizes.rows[0] as Record<string, string>;
        const found = storage.channels.find((c) => c.channel_id === channelUuid(n));
        expect(Object.keys(found ?? {}).sort()).toEqual([
          'attachment_bytes',
          'channel_id',
          'content_bytes',
          'message_bytes',
        ]);
        // The server's own upkeep adds a few pages (8 kB each) to a table between the two readings.
        for (const name of ['message_bytes', 'content_bytes', 'attachment_bytes'] as const) {
          const [answered, counted] = [Number(found?.[name]), Number(row[name])];
          expect(answered, name).toBeGreaterThan(0);
          expect(Math.abs(answered - counted), name).toBeLessThanOrEqual(16 * 8192);
        }
        expect(Number(row.content_bytes)).toBeGreaterThan(0);
      }

      // pruning: the oldest message and the count, counted in full by the owner.
      const pruning = data<{ channels: Record<string, unknown>[] }>(answers.pruning);
      for (const n of [1, 2, 3]) {
        const counted = await owner.query(
          `SELECT count(*)::int AS n, floor(extract(epoch FROM min(received_date)) * 1000)::bigint AS oldest FROM d_m${n}`,
        );
        const row = pruning.channels.find((c) => c.channel_id === channelUuid(n)) as Record<
          string,
          number
        >;
        expect(row.oldest_received_at).toBe(Number(counted.rows[0].oldest));
        expect(row.oldest_received_at).toBe(DAY0 + 60_000);
        expect(Math.abs(Number(row.messages_estimate) - counted.rows[0].n)).toBeLessThanOrEqual(
          counted.rows[0].n * 0.05,
        );
      }
      expect(pruning.channels.find((c) => c.channel_id === channelUuid(1))?.estimate_from).toBe(
        'statistics',
      );

      // queue_age: the owner counts every queued row, with no cap and no index hint.
      const queues = data<{ queues: Record<string, unknown>[]; channels_read: number }>(
        answers.queue_age,
      );
      const expected: Record<string, unknown>[] = [];
      for (const n of [1, 2, 3]) {
        const counted = await owner.query(
          `SELECT id AS connector, count(*)::int AS queued,
                floor(extract(epoch FROM min(received_date)) * 1000)::bigint AS oldest
         FROM d_mm${n} WHERE status = 'Q' GROUP BY id ORDER BY id`,
        );
        for (const row of counted.rows) {
          expected.push({
            channel_id: channelUuid(n),
            connector: row.connector,
            queued: row.queued,
            capped: false,
            oldest_at: Number(row.oldest),
          });
        }
      }
      expect(queues.queues).toEqual(expected);
      expect(expected.map((q) => [q.connector, q.queued])).toEqual([
        [1, 7],
        [2, 3],
        [2, 4],
      ]);
      expect(queues.channels_read).toBe(3);
      expect(coverage).toMatchObject({ listed: 3, not_granted: 0 });

      // A cap below the queue: counted to the cap and said so.
      const capped = await open();
      try {
        const test = await selfTest(capped);
        const answer = await runRecipe('queue_age', capped, test, { queueCountCap: 5 });
        expect(data<{ queues: Record<string, unknown>[] }>(answer).queues[0]).toMatchObject({
          connector: 1,
          queued: 5,
          capped: true,
        });
      } finally {
        await capped.close();
      }
    });

    it('prints each recipe with its plan on 200,000 messages; the queue and the oldest message come from an index', async () => {
      const reader = await connect(LOGIN, LOGIN_PASSWORD, DB);
      readers.push(reader);
      // Run as the limited login, which holds a right on the allowed columns alone: a text that
      // reads another column, a whole row or a content table is refused here by PostgreSQL.
      const parts = { schema: 'public', versionNum, localId: '1' };
      const texts = Object.fromEntries(
        Object.entries(ENGINE_SQL).map(([name, text]) => [
          name,
          (text as (p: SqlParts) => string)(parts),
        ]),
      ) as Record<EngineSqlName, string>;
      for (const sql of [
        'SELECT 1 FROM "public"."d_mc1" LIMIT 0',
        'SELECT mm.connector_name FROM "public"."d_mm1" mm LIMIT 1',
        'SELECT mm FROM "public"."d_mm1" mm LIMIT 1',
      ]) {
        const error = await reader.query(`EXPLAIN (ANALYZE) ${sql}`).then(
          () => undefined,
          (e: unknown) => e as { code?: string },
        );
        expect(error?.code, sql).toBe('42501');
      }
      const params: Partial<Record<EngineSqlName, unknown[]>> = {
        login_role: [['pg_read_all_data', 'pg_monitor']],
        login_functions: ['public', 'fivo_engine_sessions'],
        session_function: ['public', 'fivo_engine_sessions'],
        slow_queries: ['public'],
        queue_age: [50_000, 200],
        pruning: ['public', 'd_m1'],
        channel_sizes: ['public', 1001],
        channels: ['public', 1001],
        past_limit: ['32 days', 50_000, false],
        same_machine: ['127.0.0.1', 5432, 40_000],
        folders: [17],
      };
      const plans: Record<string, string> = {};
      // The server's folder is a setting the limited login may not see: it gets no folder, and no
      // error that would stay in the server's log at each pass.
      const all = await connect(READER, LOGIN_PASSWORD, DB);
      readers.push(all);
      const hidden = await reader.query({ text: texts.folders, values: [17] });
      expect(hidden.rows).toEqual([{ data_folder: null, tablespaces: [] }]);
      const seen = await all.query({ text: texts.folders, values: [17] });
      expect(typeof seen.rows[0].data_folder).toBe('string');
      for (const [recipe, sql] of Object.entries(texts)) {
        const started = performance.now();
        const plan = await (recipe === 'folders' ? all : reader).query({
          text: `EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, SUMMARY OFF) ${sql}`,
          values: params[recipe as EngineSqlName] ?? [],
          rowMode: 'array',
        });
        const ms = Math.round(performance.now() - started);
        plans[recipe] = (plan.rows as string[][]).map((row) => row[0]).join('\n');
        print(
          `recipe ${recipe} (${ms} ms on ${BIG} messages)`,
          `${sql.trim()}\n--\n${plans[recipe]}`,
        );
        expect(ms, recipe).toBeLessThan(5_000);
      }
      expect((await owner.query('SELECT count(*)::int AS n FROM d_m1')).rows[0].n).toBe(BIG);
      expect(plans.queue_age).toMatch(/Index.*d_mm1_index1/);
      expect(plans.queue_age).not.toMatch(/Seq Scan on d_mm1/);
      expect(plans.pruning).toMatch(/Index Scan.* on d_m1/);
      expect(plans.pruning).not.toMatch(/Seq Scan on d_m1/);
    });

    /**
     * design.md 1, the table of the self-test: one row, one test. Each starts and ends with the
     * control: the same login without that one right passes and every recipe answers.
     */
    const EXTRA = `made_up_role_${suffix}`;
    const results: string[] = [];
    interface Row {
      what: string;
      kinds: LoginTooWideKind[];
      grant: string;
      undo: string;
      /** The first server version that has it. */
      from?: number;
    }
    const ROWS: readonly Row[] = [
      {
        what: 'superuser',
        kinds: ['superuser'],
        grant: `ALTER ROLE ${READER} SUPERUSER`,
        undo: `ALTER ROLE ${READER} NOSUPERUSER`,
      },
      {
        what: 'create database',
        kinds: ['create_database'],
        grant: `ALTER ROLE ${READER} CREATEDB`,
        undo: `ALTER ROLE ${READER} NOCREATEDB`,
      },
      {
        what: 'create role',
        kinds: ['create_role'],
        grant: `ALTER ROLE ${READER} CREATEROLE`,
        undo: `ALTER ROLE ${READER} NOCREATEROLE`,
      },
      {
        what: 'replication',
        kinds: ['replication'],
        grant: `ALTER ROLE ${READER} REPLICATION`,
        undo: `ALTER ROLE ${READER} NOREPLICATION`,
      },
      {
        what: 'bypass row security',
        kinds: ['bypass_row_security'],
        grant: `ALTER ROLE ${READER} BYPASSRLS`,
        undo: `ALTER ROLE ${READER} NOBYPASSRLS`,
      },
      {
        what: 'owns a table',
        kinds: ['owns_objects'],
        grant: `CREATE TABLE made_up_owned (x integer); ALTER TABLE made_up_owned OWNER TO ${READER}`,
        undo: 'DROP TABLE made_up_owned',
      },
      {
        what: 'owns a type',
        kinds: ['owns_objects'],
        grant: `CREATE TYPE made_up_type AS ENUM ('a'); ALTER TYPE made_up_type OWNER TO ${READER}`,
        undo: 'DROP TYPE made_up_type',
      },
      {
        what: 'may create in a schema',
        kinds: ['schema_create'],
        grant: `GRANT CREATE ON SCHEMA public TO ${READER}`,
        undo: `REVOKE CREATE ON SCHEMA public FROM ${READER}`,
      },
      {
        what: 'may create in the database',
        kinds: ['schema_create'],
        grant: `GRANT CREATE ON DATABASE ${DB} TO ${READER}`,
        undo: `REVOKE CREATE ON DATABASE ${DB} FROM ${READER}`,
      },
      {
        what: 'INSERT on a table',
        kinds: ['write_right'],
        grant: `GRANT INSERT ON configuration TO ${READER}`,
        undo: `REVOKE INSERT ON configuration FROM ${READER}`,
      },
      {
        what: 'TRUNCATE on a message table',
        kinds: ['write_right'],
        grant: `GRANT TRUNCATE ON d_m2 TO ${READER}`,
        undo: `REVOKE TRUNCATE ON d_m2 FROM ${READER}`,
      },
      {
        what: 'UPDATE on one column',
        kinds: ['write_right'],
        grant: `GRANT UPDATE (value) ON configuration TO ${READER}`,
        undo: `REVOKE UPDATE (value) ON configuration FROM ${READER}`,
      },
      {
        what: 'DELETE on a view',
        kinds: ['write_right'],
        grant: `CREATE VIEW made_up_view AS SELECT 1 AS x; GRANT DELETE ON made_up_view TO ${READER}`,
        undo: 'DROP VIEW made_up_view',
      },
      {
        what: 'USAGE on a sequence (nextval)',
        kinds: ['write_right'],
        grant: `GRANT USAGE ON SEQUENCE event_id_seq TO ${READER}`,
        undo: `REVOKE USAGE ON SEQUENCE event_id_seq FROM ${READER}`,
      },
      {
        what: 'a write right of PUBLIC',
        kinds: ['write_right'],
        grant: 'GRANT UPDATE ON script TO PUBLIC',
        undo: 'REVOKE UPDATE ON script FROM PUBLIC',
      },
      {
        what: 'a write right on a system table',
        kinds: ['write_right'],
        grant: `GRANT UPDATE ON pg_catalog.pg_description TO ${READER}`,
        undo: `REVOKE UPDATE ON pg_catalog.pg_description FROM ${READER}`,
      },
      {
        what: 'a write right of a listed role',
        kinds: ['write_right'],
        grant: 'GRANT INSERT ON script TO pg_monitor',
        undo: 'REVOKE INSERT ON script FROM pg_monitor',
      },
      {
        what: 'MAINTAIN on a table (17 and later)',
        kinds: ['write_right'],
        grant: `GRANT MAINTAIN ON d_m2 TO ${READER}`,
        undo: `REVOKE MAINTAIN ON d_m2 FROM ${READER}`,
        from: 170000,
      },
      {
        what: 'member of another role',
        kinds: ['role_membership'],
        grant: `CREATE ROLE ${EXTRA}; GRANT ${EXTRA} TO ${READER}`,
        undo: `DROP ROLE ${EXTRA}`,
      },
      {
        what: 'a role behind a role (pg_write_all_data)',
        kinds: ['role_membership'],
        grant: `CREATE ROLE ${EXTRA}; GRANT pg_write_all_data TO ${EXTRA}; GRANT ${EXTRA} TO ${READER}`,
        undo: `DROP ROLE ${EXTRA}`,
        from: 140000,
      },
      {
        what: 'another role behind a listed role',
        kinds: ['role_membership'],
        grant: `CREATE ROLE ${EXTRA}; GRANT ${EXTRA} TO pg_monitor`,
        undo: `DROP ROLE ${EXTRA}`,
      },
      {
        what: 'another role, not inherited',
        kinds: ['role_membership'],
        grant: `CREATE ROLE ${EXTRA}; GRANT ${EXTRA} TO ${READER} WITH INHERIT FALSE`,
        undo: `DROP ROLE ${EXTRA}`,
        from: 160000,
      },
      {
        what: 'a listed role with the admin option',
        kinds: ['role_admin'],
        grant: `GRANT pg_monitor TO ${READER} WITH ADMIN OPTION`,
        undo: `REVOKE ADMIN OPTION FOR pg_monitor FROM ${READER}`,
      },
      {
        what: 'default privileges with INSERT',
        kinds: ['default_privileges'],
        grant: `ALTER DEFAULT PRIVILEGES FOR ROLE ${OWNER} IN SCHEMA public GRANT INSERT ON TABLES TO ${READER}`,
        undo: `ALTER DEFAULT PRIVILEGES FOR ROLE ${OWNER} IN SCHEMA public REVOKE INSERT ON TABLES FROM ${READER}`,
      },
      {
        what: 'a function with its owner’s rights',
        kinds: ['definer_function'],
        grant: `CREATE FUNCTION made_up_definer() RETURNS integer LANGUAGE sql SECURITY DEFINER AS 'SELECT 1'`,
        undo: 'DROP FUNCTION made_up_definer()',
      },
      // Accepted.
      {
        what: 'SELECT on a table, a column and a sequence',
        kinds: [],
        grant: `GRANT SELECT ON d_mc1 TO ${READER}; GRANT SELECT (value) ON configuration TO ${READER};
          GRANT SELECT ON SEQUENCE event_id_seq TO ${READER}`,
        undo: `REVOKE SELECT ON d_mc1 FROM ${READER}; REVOKE SELECT (value) ON configuration FROM ${READER};
          REVOKE SELECT ON SEQUENCE event_id_seq FROM ${READER}`,
      },
      {
        what: 'default privileges with SELECT',
        kinds: [],
        grant: `ALTER DEFAULT PRIVILEGES FOR ROLE ${OWNER} IN SCHEMA public GRANT SELECT ON SEQUENCES TO ${READER}`,
        undo: `ALTER DEFAULT PRIVILEGES FOR ROLE ${OWNER} IN SCHEMA public REVOKE SELECT ON SEQUENCES FROM ${READER}`,
      },
      {
        what: 'another role is a member of the login',
        kinds: [],
        grant: `CREATE ROLE ${EXTRA} CREATEDB; GRANT ${READER} TO ${EXTRA} WITH ADMIN OPTION`,
        undo: `DROP ROLE ${EXTRA}`,
      },
      {
        what: 'CREATE on the schema and the database through PUBLIC',
        kinds: [],
        grant: `GRANT CREATE ON SCHEMA public TO PUBLIC; GRANT CREATE ON DATABASE ${DB} TO PUBLIC`,
        undo: `REVOKE CREATE ON SCHEMA public FROM PUBLIC; REVOKE CREATE ON DATABASE ${DB} FROM PUBLIC`,
      },
    ];
    const SELF_TEST = ['login_role', 'login_write', 'login_functions'] as const;
    it.each(ROWS)('the self-test: $what', async ({ what, kinds, grant, undo, from }) => {
      const version = `PostgreSQL ${Math.floor(versionNum / 10000)}`;
      if (versionNum < (from ?? 0)) {
        results.push(`${version} | ${what} | not on this version`);
        return;
      }
      const passes = async (): Promise<void> => {
        const pass = await onePass({}, readAll);
        expect(pass.outcome).toBe('ok');
        expect(pass.too_wide).toBeUndefined();
        for (const recipe of DATABASE_RECIPES) answered(pass.recipes, recipe);
      };
      await passes();
      await admin.query(grant);
      try {
        out.sql.length = 0;
        const pass = await onePass({}, readAll);
        results.push(`${version} | ${what} | ${pass.outcome} ${(pass.too_wide ?? []).join(', ')}`);
        if (kinds.length === 0) {
          expect(pass.outcome).toBe('ok');
          if (what.includes('PUBLIC')) expect(pass.public_can_create).toBe(true);
          return;
        }
        expect(pass).toMatchObject({ outcome: 'login_too_wide', code: 'login_too_wide' });
        expect(pass.too_wide).toEqual(kinds);
        // Said also when it is refused; and no recipe ran, only the three reads of the catalog.
        expect(pass.login?.monitor).toBe(true);
        expect(pass.recipes).toBeUndefined();
        const parts = { schema: 'public', versionNum, localId: '0' };
        expect(out.sql).toEqual(
          SELF_TEST.map((name) => (ENGINE_SQL[name] as (p: SqlParts) => string)(parts)),
        );
        expect(engineDatabasePayloadSchema.safeParse(pass).success).toBe(true);
      } finally {
        await admin.query(undo);
      }
      await passes();
    });

    it('prints the self-test table, and a live read of a refused login answers the kinds alone', async () => {
      print('the self-test, row by row', results.join('\n'));
      expect(results).toHaveLength(ROWS.length);
      await admin.query(`GRANT INSERT ON d_mc1 TO ${READER}`);
      try {
        const s = sync({}, readAll);
        s.configure([engine()]);
        const read = await s.read(engine(), { recipe: 'storage' }, 'agent');
        s.stop();
        expect(read).toMatchObject({
          status: 'ok',
          data: { outcome: 'login_too_wide', too_wide: ['write_right'], login: { monitor: true } },
        });
        expect((read as { data: { answer?: unknown } }).data.answer).toBeUndefined();
      } finally {
        await admin.query(`REVOKE INSERT ON d_mc1 FROM ${READER}`);
      }
    });

    it('accepts a login that a role with CREATEROLE made: from PostgreSQL 16 its maker is a member of it', async () => {
      const maker = `maker_${suffix}`;
      const made = `made_${suffix}`;
      await admin.query(`CREATE ROLE ${maker} CREATEROLE`);
      try {
        await admin.query(
          `SET ROLE ${maker}; CREATE ROLE ${made} LOGIN PASSWORD '${LOGIN_PASSWORD}'; RESET ROLE`,
        );
        const roles = versionNum >= 140000 ? 'pg_read_all_data, pg_monitor' : 'pg_monitor';
        await admin.query(
          `GRANT ${roles} TO ${made}; GRANT SELECT ON ALL TABLES IN SCHEMA public TO ${made}`,
        );
        const members = await admin.query(
          `SELECT count(*)::int AS n FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid WHERE r.rolname = $1`,
          [made],
        );
        expect(members.rows[0].n).toBe(versionNum >= 160000 ? 1 : 0);
        const pass = await onePass({}, { ...login, user: made });
        expect(pass).toMatchObject({ outcome: 'ok', login: { monitor: true } });
      } finally {
        await admin.query(`DROP OWNED BY ${made}; DROP ROLE ${made}; DROP ROLE ${maker}`);
      }
    });

    it('a login of the earlier script that gets the two roles: named as without effect, then the statement of the page repairs it', async () => {
      if (versionNum < 140000) return;
      // A channel made after the script ran shows what the login really reads.
      await owner.query(channelDdl(4) + channelRows(4, 12, { 1: 2 }));
      const facts = (pass: EngineDatabasePass) => ({
        outcome: pass.outcome,
        login: pass.login,
        channels: pass.channels,
        slow: pass.recipes?.slow_queries?.status,
        queue: data<{ queues: unknown[] }>(pass.recipes?.queue_age).queues,
      });
      const roles = ['pg_read_all_data', 'pg_monitor'];
      try {
        const before = facts(await onePass());
        expect(before).toMatchObject({
          outcome: 'ok',
          login: { reads: 'limited', monitor: false, not_inherited: [] },
          channels: { listed: 4, not_granted: 1 },
          slow: 'ok',
        });
        await admin.query(`GRANT ${roles.join(', ')} TO ${LOGIN}`);
        const trapped = facts(await onePass());
        // Everything as before, and both roles named: never "full access".
        expect(trapped).toEqual({
          ...before,
          login: { reads: 'limited', monitor: false, not_inherited: roles },
        });
        // The statement of the other versions repairs nothing here from 16 on.
        if (versionNum >= 160000) {
          await admin.query(engineDatabaseInheritSql(150000, roles, LOGIN));
          expect((await onePass()).login?.not_inherited).toEqual(roles);
        }
        const line = engineDatabaseInheritSql(versionNum, roles, LOGIN);
        await admin.query(line);
        const after = facts(await onePass());
        print(
          `NOINHERIT on PostgreSQL ${Math.floor(versionNum / 10000)}`,
          [before, trapped, after].map((f) => JSON.stringify([f.login, f.channels])).join('\n') +
            `\n${line.replace(LOGIN, '<login>')}`,
        );
        expect(after).toMatchObject({
          outcome: 'ok',
          login: { reads: 'all', monitor: true, not_inherited: [] },
          channels: { listed: 4, not_granted: 0 },
        });
      } finally {
        await admin.query(`REVOKE ${roles.join(', ')} FROM ${LOGIN}`);
        await owner.query(
          `DELETE FROM d_channels WHERE local_channel_id = 4;
           DROP TABLE d_m4, d_mm4, d_ms4, d_mc4, d_mcm4, d_ma4`,
        );
        await runSetup();
      }
      expect((await onePass()).login).toEqual({
        reads: 'limited',
        monitor: false,
        not_inherited: [],
      });
    }, 60_000);

    it('says what the login can do also when the pass fails after the sign-in', async () => {
      const elsewhere = sync({}, { ...readAll, database: 'postgres' });
      elsewhere.configure([engine({ database: { ...profile, database: 'postgres' } })]);
      const pass = await elsewhere.runPass(ENGINE);
      elsewhere.stop();
      expect(pass).toMatchObject({
        outcome: 'failed',
        code: 'not_an_engine_database',
        login: { monitor: true, not_inherited: [] },
      });
      // Control: without a sign-in nothing is said about the login.
      const wrong = await onePass({}, { ...readAll, password: 'not-the-password' });
      expect(wrong).toMatchObject({ outcome: 'failed', code: 'auth_failed' });
      expect(wrong.login).toBeUndefined();
    });

    it('counts the sessions from the server’s view as the script’s function does', async () => {
      // One of each: idle in a transaction, running, waiting for a lock.
      const [idle, running, waiter] = [
        await connect(OWNER, OWNER_PASSWORD, DB),
        await connect(OWNER, OWNER_PASSWORD, DB),
        await connect(OWNER, OWNER_PASSWORD, DB),
      ];
      extra.push(idle, running, waiter);
      await idle.query('BEGIN');
      await idle.query('LOCK TABLE script IN ACCESS EXCLUSIVE MODE');
      const sleeping = running.query('SELECT pg_sleep(3)');
      const waiting = waiter.query('SELECT count(*) FROM script');
      await new Promise((resolve) => setTimeout(resolve, 500));
      const limited = await connect(LOGIN, LOGIN_PASSWORD, DB);
      const all = await connect(READER, LOGIN_PASSWORD, DB);
      readers.push(limited, all);
      const byFunction = (await limited.query('SELECT * FROM public.fivo_engine_sessions()'))
        .rows[0];
      const byView = (await all.query(SESSIONS_SQL, ['public'])).rows[0];
      print('sessions: function, view', JSON.stringify([byFunction, byView]));
      expect(Object.keys(byView)).toEqual(Object.keys(byFunction));
      for (const key of Object.keys(byFunction)) {
        const [a, b] = [Number(byFunction[key]), Number(byView[key])];
        if (key.startsWith('longest_')) expect(Math.abs(a - b), key).toBeLessThan(1_000);
        else expect(b, key).toBe(a);
      }
      expect(byView).toMatchObject({ idle_in_transaction: 1, active: 2, waiting: 1 });
      // Control: other roles have sessions in this database too, and they are not counted.
      const everyone = await admin.query(
        'SELECT count(*)::int AS n FROM pg_stat_activity WHERE datname = current_database()',
      );
      expect(everyone.rows[0].n).toBeGreaterThan(byView.sessions);
      // Control: the limited login gets no state from the view, which is why it needs the function.
      expect((await limited.query(SESSIONS_SQL, ['public'])).rows[0].active).toBe(0);
      await sleeping;
      await idle.query('ROLLBACK');
      await waiting;
    });

    it('answers tls_not_offered from a server without TLS, and the supporting databases tls_failed as before', async () => {
      if ((await admin.query('SHOW ssl')).rows[0].ssl !== 'off') return;
      for (const mode of [
        { mode: 'verify' },
        { mode: 'pin', fingerprint: Array.from({ length: 32 }, () => 'AB').join(':') },
      ]) {
        const s = sync({}, readAll);
        s.configure([engine({ database: { ...profile, tls: mode } })]);
        const pass = await s.runPass(ENGINE);
        expect(pass).toMatchObject({ outcome: 'failed', code: 'tls_not_offered' });
        expect(s.backoffOf(ENGINE)).toBe(1);
        s.stop();
      }
      const error = await DatabaseSession.open(
        databaseProfileSchema.parse({ ...profile, tls: { mode: 'verify' } }),
        readAll,
      ).catch((e: unknown) => e);
      expect(supportingFailureOf(error).code).toBe('tls_failed');
    });

    it('accepts the views of an extension, and refuses a write right on one', async () => {
      await admin.query('CREATE EXTENSION pg_stat_statements');
      try {
        for (const who of [login, readAll]) expect((await onePass({}, who)).outcome).toBe('ok');
        await admin.query('GRANT UPDATE ON pg_stat_statements TO PUBLIC');
        for (const who of [login, readAll]) {
          expect((await onePass({}, who)).too_wide).toEqual(['write_right']);
        }
      } finally {
        await admin.query('DROP EXTENSION pg_stat_statements');
      }
    }, 60_000);

    it('answers a new channel as not_granted until the script is run again', async () => {
      await owner.query(channelDdl(4) + channelRows(4, 12, { 1: 2 }));
      const before = await onePass();
      expect(before.outcome).toBe('ok');
      expect(before.channels).toMatchObject({
        listed: 4,
        not_granted: 1,
        not_granted_ids: [channelUuid(4)],
      });
      const queue = data<{
        queues: { channel_id: string }[];
        not_granted: number;
        channels_read: number;
      }>(before.recipes?.queue_age);
      expect(queue.not_granted).toBe(1);
      // Positive control: the granted channels are still read, the new one is in no answer.
      expect(queue.channels_read).toBe(3);
      expect(queue.queues.some((q) => q.channel_id === channelUuid(1))).toBe(true);
      expect(queue.queues.some((q) => q.channel_id === channelUuid(4))).toBe(false);
      expect(data<{ not_granted: number }>(before.recipes?.pruning).not_granted).toBe(1);
      // Its size needs no grant, and it is not content.
      expect(
        data<{ channels: { channel_id: string }[] }>(before.recipes?.storage).channels.some(
          (c) => c.channel_id === channelUuid(4),
        ),
      ).toBe(true);
      await runSetup();
      const after = await onePass();
      expect(after.channels).toMatchObject({ listed: 4, not_granted: 0, not_granted_ids: [] });
      const queueAfter = data<{ queues: Record<string, unknown>[]; channels_read: number }>(
        after.recipes?.queue_age,
      );
      expect(queueAfter.channels_read).toBe(4);
      expect(queueAfter.queues).toContainEqual(
        expect.objectContaining({ channel_id: channelUuid(4), connector: 1, queued: 2 }),
      );
    }, 60_000);

    it('holds its time limits under a lock made in the test, and still answers the other channels', async () => {
      const locker = await connect(OWNER, OWNER_PASSWORD, DB);
      const waiter = await connect(OWNER, OWNER_PASSWORD, DB);
      extra.push(locker, waiter);
      await locker.query('BEGIN');
      await locker.query('LOCK TABLE d_m3 IN ACCESS EXCLUSIVE MODE');
      const waiting = waiter.query('SELECT count(*) FROM d_m3').catch(() => undefined);
      await new Promise((resolve) => setTimeout(resolve, 500));
      try {
        // The locks recipe sees the waiter; a superuser counts the same.
        const session = await open({ lockMs: 300 });
        try {
          const test = await selfTest(session);
          const locks = data<Record<string, number>>(await runRecipe('locks', session, test));
          const counted = await admin.query(
            `SELECT count(DISTINCT l.pid)::int AS n FROM pg_locks l JOIN pg_stat_activity a USING (pid)
           WHERE NOT l.granted AND a.datname = current_database()`,
          );
          expect(locks.blocked_sessions).toBe(counted.rows[0].n);
          expect(locks.blocked_sessions).toBe(1);
          if (test.versionNum >= 140000) expect(locks.longest_wait_ms).toBeGreaterThan(300);
          // The lock limit: the locked channel is counted as not reached, within the limit.
          const started = performance.now();
          const pruning = data<{ channels: unknown[]; channels_read: number; not_reached: number }>(
            await runRecipe('pruning', session, test),
          );
          expect(performance.now() - started).toBeLessThan(3_000);
          expect(pruning.not_reached).toBe(1);
          // Positive control: the channels that are not locked answered.
          expect(pruning.channels_read).toBe(3);
        } finally {
          await session.close();
        }
        // The statement limit, with the lock limit out of the way: SQLSTATE 57014, no message.
        const slow = await open({ lockMs: 20_000, statementMs: 400 });
        try {
          const started = performance.now();
          const error = await slow.query('SELECT id FROM "public"."d_m3" LIMIT 1').then(
            () => undefined,
            (e: unknown) => e,
          );
          expect(performance.now() - started).toBeLessThan(3_000);
          expect(error).toBeInstanceOf(DatabaseFailure);
          expect(error).toMatchObject({
            code: 'statement_timeout',
            sqlstate: '57014',
            message: 'statement_timeout',
          });
          // Positive control on the same connection: a table that is not locked answers.
          expect(
            (await slow.query('SELECT id FROM "public"."d_m1" ORDER BY id LIMIT 1'))[0],
          ).toEqual({ id: '1' });
        } finally {
          await slow.close();
        }
        // The total limit: the connection is cut, whatever the server does.
        const total = await open({ lockMs: 20_000, statementMs: 20_000, totalMs: 700 });
        try {
          const started = performance.now();
          const error = await total.query('SELECT id FROM "public"."d_m3" LIMIT 1').then(
            () => undefined,
            (e: unknown) => e,
          );
          expect(performance.now() - started).toBeLessThan(3_000);
          expect(error).toMatchObject({ code: 'time_limit' });
        } finally {
          await total.close();
        }
        // A whole pass under the lock: storage says why, the rest answers, and it backs off.
        const s = sync({ lockMs: 300 });
        s.configure([engine()]);
        const pass = await s.runPass(ENGINE);
        expect(pass?.outcome).toBe('ok');
        expect(pass?.recipes?.storage).toEqual({
          status: 'failed',
          code: 'lock_timeout',
          sqlstate: '55P03',
        });
        expect(pass?.recipes?.connections?.status).toBe('ok');
        expect(data<{ not_reached: number }>(pass?.recipes?.pruning).not_reached).toBe(1);
        expect(s.backoffOf(ENGINE)).toBe(1);
        s.stop();
      } finally {
        await locker.query('ROLLBACK');
        await waiting;
      }
      // Positive control: with the lock gone the same pass is whole and the wait is over.
      const s = sync({ lockMs: 300 });
      s.configure([engine()]);
      const pass = await s.runPass(ENGINE);
      expect(pass?.recipes?.storage?.status).toBe('ok');
      expect(s.backoffOf(ENGINE)).toBe(0);
      s.stop();
    }, 60_000);

    it('a hostile search_path changes nothing in the session function', async () => {
      const evil = `evil_${suffix}`;
      await admin.query(
        `CREATE SCHEMA ${evil};
       CREATE VIEW ${evil}.pg_stat_activity AS
         SELECT current_database()::name AS datname, current_user::name AS usename, 'active'::text AS state,
                NULL::text AS wait_event_type, now() - interval '1 day' AS query_start,
                now() - interval '1 day' AS xact_start
         FROM generate_series(1, 999);
       GRANT USAGE ON SCHEMA ${evil} TO ${LOGIN};
       GRANT SELECT ON ${evil}.pg_stat_activity TO ${LOGIN};`,
      );
      const reader = await connect(LOGIN, LOGIN_PASSWORD, DB);
      readers.push(reader);
      try {
        const honest = (await reader.query('SELECT * FROM public.fivo_engine_sessions()')).rows[0];
        await reader.query(`SET search_path = ${evil}, pg_temp, pg_catalog, public`);
        // Positive control: the caller's own unqualified read does go to the hostile view.
        expect(
          (await reader.query('SELECT count(*)::int AS n FROM pg_stat_activity')).rows[0].n,
        ).toBe(999);
        const hostile = (await reader.query('SELECT * FROM public.fivo_engine_sessions()')).rows[0];
        expect(hostile.sessions).toBe(honest.sessions);
        expect(hostile.sessions).toBeLessThan(50);
        expect(hostile.running_over_300s).toBe(0);
        // The gateway names every relation with its schema, so the view changes nothing for it,
        // with the function and with the server's own view.
        await admin.query(
          `GRANT USAGE ON SCHEMA ${evil} TO ${READER};
           ALTER ROLE ${READER} SET search_path = ${evil}, pg_catalog, public`,
        );
        for (const who of [login, readAll]) {
          const pass = await onePass({}, who);
          expect(pass.outcome).toBe('ok');
          if (who === readAll && versionNum < 140000) continue;
          expect(data<{ sessions: number }>(pass.recipes?.slow_queries).sessions).toBeLessThan(50);
        }
      } finally {
        await admin.query(`ALTER ROLE ${READER} RESET search_path; DROP SCHEMA ${evil} CASCADE`);
      }
      expect((await onePass()).outcome).toBe('ok');
      // A function body that was changed is not called.
      await admin.query(
        `CREATE OR REPLACE FUNCTION public.fivo_engine_sessions()
       RETURNS TABLE (sessions integer, active integer, idle integer, idle_in_transaction integer,
         waiting integer, running_over_30s integer, running_over_300s integer,
         longest_running_ms bigint, longest_transaction_ms bigint)
       LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
       AS $$ SELECT 999, 0, 0, 0, 0, 0, 0, 0::bigint, 0::bigint $$`,
      );
      const changed = await onePass();
      expect(changed.recipes?.slow_queries).toEqual({ status: 'failed', code: 'not_available' });
      expect(changed.recipes?.connections?.status).toBe('ok');
      // Control: a login that may read the server's view does not need the function.
      expect((await onePass({}, readAll)).recipes?.slow_queries?.status).toBe('ok');
      await runSetup();
      expect((await onePass()).recipes?.slow_queries?.status).toBe('ok');
    }, 60_000);

    it('one pass as it leaves the gateway, with both logins: strict, one at a time, every statement on the one list, and nothing planted, no SQL and no error text in any frame, answer or log line', async () => {
      const s = sync();
      s.configure([engine()]);
      const [first, second] = await Promise.all([s.runPass(ENGINE), s.runPass(ENGINE)]);
      // Never two at once: the second call found the first running.
      expect(first?.outcome).toBe('ok');
      expect(second).toBeUndefined();
      expect(first?.sets).toEqual(['fast', 'slow']);
      // The slow set ran; the next pass is the fast set alone.
      expect((await s.runPass(ENGINE))?.sets).toEqual(['fast']);
      print('one full pass as it leaves the gateway', JSON.stringify(first, null, 2));
      expect(engineDatabasePayloadSchema.parse(first)).toEqual(first);

      // The live read: a recipe by name and nothing else; the level, the issuer, the filter.
      const person = await s.read(engine(), { recipe: 'queue_age' });
      const agent = await s.read(engine(), { recipe: 'queue_age' }, 'agent');
      expect(person.status).toBe('ok');
      expect(agent.status).toBe('ok');
      const strip = (o: unknown): unknown =>
        JSON.parse(
          JSON.stringify(o, (key, value: unknown) =>
            key === 'at' || key === 'took_ms' ? 0 : value,
          ),
        );
      expect(strip(agent)).toEqual(strip(person));
      expect(JSON.stringify(agent)).not.toContain('[[hidden');
      expect(await s.read(engine({ agent_control_level: 'off' }), { recipe: 'reachable' })).toEqual(
        {
          status: 'refused',
          reason: 'agent_control_off',
        },
      );
      for (const args of [
        { recipe: 'tables' },
        { recipe: 'storage', sql: 'SELECT 1' },
        { sql: 'SELECT 1' },
        {},
      ]) {
        expect(await s.read(engine(), args, 'agent')).toEqual({
          status: 'refused',
          reason: 'bad_args',
        });
      }
      const reads = [person, agent];
      for (const recipe of DATABASE_RECIPES)
        reads.push(await s.read(engine(), { recipe }, 'agent'));
      s.stop();

      // The same with the login that CAN read every planted value: it selects each one itself.
      const all = await connect(READER, LOGIN_PASSWORD, DB);
      readers.push(all);
      for (const [table, column, value] of [
        ...REFUSED,
        ['d_mm1', 'connector_name', PLANTED.connector] as const,
      ]) {
        const seen = await all.query(`SELECT ${column} AS v FROM ${table} LIMIT 1`);
        expect(seen.rows[0].v, table).toContain(value);
      }
      const wide = sync({}, readAll);
      wide.configure([engine()]);
      const widePass = await wide.runPass(ENGINE);
      expect(widePass).toMatchObject({
        outcome: 'ok',
        login: {
          reads: versionNum >= 140000 ? 'all' : 'limited',
          monitor: true,
          not_inherited: [],
        },
      });
      for (const recipe of DATABASE_RECIPES) {
        answered(widePass?.recipes, recipe);
        const read = await wide.read(engine(), { recipe }, 'agent');
        expect(read).toMatchObject({
          status: 'ok',
          data: { outcome: 'ok', answer: { status: recipe === 'disk' ? 'failed' : 'ok' } },
        });
        reads.push(read);
      }
      wide.stop();
      print('one full pass with the two roles', JSON.stringify(widePass, null, 2));

      // A failure on purpose, so an error's text had its chance to leak: a wrong password.
      const wrong = sync({}, { ...login, password: 'not-the-password' });
      wrong.configure([engine()]);
      expect(await wrong.runPass(ENGINE)).toMatchObject({
        outcome: 'failed',
        code: 'auth_failed',
        sqlstate: '28P01',
      });
      // A refused sign-in is not tried again every five minutes; a changed profile ends the wait.
      expect(wrong.backoffOf(ENGINE)).toBe(1);
      wrong.configure([engine()]);
      expect(wrong.backoffOf(ENGINE)).toBe(1);
      wrong.configure([engine({ database: { ...profile, tls: { mode: 'verify' } } })]);
      expect(wrong.backoffOf(ENGINE)).toBe(0);
      wrong.stop();
      // The raw error does hold such words: the search below can fail.
      const raw = await connect(LOGIN, LOGIN_PASSWORD, DB);
      readers.push(raw);
      const rawError = await raw
        .query('SELECT content FROM d_mc1')
        .catch((e: unknown) => e as Error);
      expect((rawError as Error).message).toContain('permission denied');
      expect(failureOf(rawError).message).toBe('not_granted');
      // Positive control for the planted values: the owner's own read holds them.
      expect(
        JSON.stringify((await owner.query('SELECT content FROM d_mc1 LIMIT 1')).rows),
      ).toContain(PLANTED.content);

      const everything = JSON.stringify([out.frames, out.logs, reads]);
      expect(out.frames.length).toBeGreaterThan(10);
      expect(out.logs.length).toBeGreaterThan(10);
      for (const word of [
        ...planted,
        ...SQL_WORDS,
        ...ERROR_WORDS,
        LOGIN_PASSWORD,
        LOGIN,
        READER,
        OWNER,
      ]) {
        expect(everything.includes(word), word).toBe(false);
      }
      // Every statement sent in this whole file is, letter for letter, a text of the one list
      // for this server and a channel of the list; and every text of the list was sent.
      expect(out.sql.length).toBeGreaterThan(200);
      const allowed = new Map<string, string>();
      for (const [name, text] of Object.entries(ENGINE_SQL)) {
        for (const localId of ['1', '2', '3', '4']) {
          const parts = { schema: 'public', versionNum, localId };
          allowed.set((text as (p: SqlParts) => string)(parts), name);
        }
      }
      const byHand = 'SELECT id FROM "public"."d_m';
      const sent = new Set<string>();
      for (const sql of out.sql.filter((text) => !text.startsWith(byHand))) {
        expect(allowed.has(sql), sql).toBe(true);
        sent.add(allowed.get(sql) ?? '');
      }
      // But two: the folders are asked for only on the database's own machine, and a count only
      // with limits; engine-database-local.test.ts and -facts.test.ts send them, checked the same.
      expect([...sent].sort()).toEqual(
        Object.keys(ENGINE_SQL)
          .filter((name) => name !== 'folders' && name !== 'past_limit')
          .sort(),
      );
      print(
        'statements sent',
        `${out.sql.length}, all on the list: ${[...sent].sort().join(', ')}`,
      );
    }, 60_000);

    it('answers not_supported for an engine on another database system, without a connection', async () => {
      for (const system of ['derby', 'mysql', 'oracle', 'sqlserver'] as const) {
        const s = sync();
        s.configure([engine({ database: { ...profile, system } })]);
        out.sql.length = 0;
        expect(await s.runPass(ENGINE)).toMatchObject({ outcome: 'failed', code: 'not_supported' });
        expect(out.sql).toEqual([]);
        s.stop();
      }
    });
  },
);

describe('the engine database: connection rules (no database needed)', () => {
  const login: DatabaseLogin = {
    user: 'made_up',
    password: 'made-up-password',
    host: 'localhost',
    port: 1,
    database: 'made_up',
  };
  const profileOf = (over: Record<string, unknown>): DatabaseProfile =>
    databaseProfileSchema.parse({
      kind: 'engine',
      system: 'postgres',
      host: 'localhost',
      port: 1,
      database: 'made_up',
      tls: { mode: 'loopback_clear' },
      credentials: { enc: 'AA', ct: 'AA' },
      ...over,
    });

  it('refuses clear text except to loopback, and a login sealed for another database', async () => {
    expect(isLoopbackHost('127.0.0.1')).toBe(true);
    expect(isLoopbackHost('localhost')).toBe(true);
    expect(isLoopbackHost('db.example.test')).toBe(false);
    expect(isLoopbackHost('203.0.113.7')).toBe(false);
    const remote = profileOf({ host: 'db.example.test' });
    await expect(
      DatabaseSession.open(remote, { ...login, host: 'db.example.test' }),
    ).rejects.toMatchObject({
      code: 'clear_text_refused',
    });
    await expect(
      DatabaseSession.open(profileOf({}), { ...login, database: 'another' }),
    ).rejects.toMatchObject({
      code: 'no_login',
    });
  });

  it('spreads the engines over the interval and keeps one engine at its own offset', () => {
    const interval = 300_000;
    const offsets = Array.from({ length: 20 }, (_, i) =>
      passOffsetMs(`00000000-0000-4000-8000-${String(i).padStart(12, '0')}`, interval),
    );
    expect(new Set(offsets).size).toBe(20);
    for (const offset of offsets) expect(offset).toBeLessThan(interval);
    expect(passOffsetMs('made-up-engine', interval)).toBe(passOffsetMs('made-up-engine', interval));
  });

  it('lists every string of the live read in the L1 inventory: ids and codes, no free text', () => {
    const leaves = stringLeaves(z.toJSONSchema(engineDatabaseReadResultSchema, { io: 'output' }));
    // Open to the schema walker are only the strings held by a pattern: channel ids, the
    // five-character SQLSTATE and the 16 hex digits that tell drives apart (M40). Each is listed, as `fixed`, and nothing else is.
    const open = [...leaves].filter(([, leaf]) => leaf === 'free').map(([path]) => path);
    expect(Object.keys(ENGINE_DATABASE_READ_INVENTORY)).toEqual(['fixed']);
    expect([...(ENGINE_DATABASE_READ_INVENTORY.fixed ?? [])].sort()).toEqual([...open].sort());
    expect([...leaves].filter(([, leaf]) => leaf === 'fixed').length).toBeGreaterThan(5);
    for (const path of open)
      expect(path).toMatch(/(sqlstate|channel_id|not_granted_ids\[\]|drives\[\]\.drive)$/);
  });

  it('a database error becomes a fixed code and at most its SQLSTATE, never its message', () => {
    const error = Object.assign(
      new pg.DatabaseError('permission denied for table d_mc1 PLANTED', 10, 'error'),
      {
        code: '42501',
      },
    );
    const failure = failureOf(error);
    expect({ ...failure, message: failure.message }).toEqual({
      code: 'not_granted',
      sqlstate: '42501',
      message: 'not_granted',
    });
    const odd = Object.assign(new pg.DatabaseError('PLANTED', 10, 'error'), {
      code: 'PLANTED-NOT-A-STATE',
    });
    expect(failureOf(odd)).toMatchObject({ code: 'connect_failed', sqlstate: undefined });
    expect(failureOf(new Error('PLANTED text of some error')).message).toBe('connect_failed');
  });

  /**
   * A made-up server that speaks just enough of the protocol: it accepts TLS, asks for a
   * clear-text password and records whether one arrived. So the test sees what a wrong
   * server would get.
   */
  const fakeServer = async (
    options: { signedByCa?: boolean } = {},
  ): Promise<{
    port: number;
    certPem: string;
    caPem: string;
    fingerprint: string;
    passwords: () => number;
    close: () => void;
  }> => {
    const keys = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const cert = forge.pki.createCertificate();
    cert.publicKey = forge.pki.publicKeyFromPem(
      keys.publicKey.export({ type: 'spki', format: 'pem' }) as string,
    );
    cert.serialNumber = '01';
    cert.validity.notBefore = new Date(Date.now() - 60_000);
    cert.validity.notAfter = new Date(Date.now() + 3_600_000);
    const subject = [{ name: 'commonName', value: 'localhost' }];
    cert.setSubject(subject);
    const issuer = options.signedByCa ? [{ name: 'commonName', value: 'made-up CA' }] : subject;
    cert.setIssuer(issuer);
    cert.setExtensions([
      { name: 'basicConstraints', cA: !options.signedByCa },
      { name: 'subjectAltName', altNames: [{ type: 2, value: 'localhost' }] },
    ]);
    const caKeys = options.signedByCa ? generateKeyPairSync('rsa', { modulusLength: 2048 }) : keys;
    const signer = forge.pki.privateKeyFromPem(
      caKeys.privateKey.export({ type: 'pkcs8', format: 'pem' }) as string,
    );
    cert.sign(signer, forge.md.sha256.create());
    const certPem = forge.pki.certificateToPem(cert);
    let caPem = certPem;
    if (options.signedByCa) {
      const ca = forge.pki.createCertificate();
      ca.publicKey = forge.pki.publicKeyFromPem(
        caKeys.publicKey.export({ type: 'spki', format: 'pem' }) as string,
      );
      ca.serialNumber = '02';
      ca.validity.notBefore = cert.validity.notBefore;
      ca.validity.notAfter = cert.validity.notAfter;
      ca.setSubject(issuer);
      ca.setIssuer(issuer);
      ca.setExtensions([{ name: 'basicConstraints', cA: true }]);
      ca.sign(signer, forge.md.sha256.create());
      caPem = forge.pki.certificateToPem(ca);
    }
    let passwords = 0;
    const context = tls.createSecureContext({
      key: keys.privateKey.export({ type: 'pkcs8', format: 'pem' }),
      cert: certPem,
    });
    const server = net.createServer((socket) => {
      socket.on('error', () => undefined);
      socket.once('data', () => {
        // The SSLRequest: yes.
        socket.write('S');
        const secure = new tls.TLSSocket(socket, { isServer: true, secureContext: context });
        secure.on('error', () => undefined);
        let started = false;
        secure.on('data', (chunk: Buffer) => {
          if (!started) {
            started = true;
            // AuthenticationCleartextPassword.
            secure.write(Buffer.from([0x52, 0, 0, 0, 8, 0, 0, 0, 3]));
          } else if (chunk[0] === 0x70) {
            passwords += 1;
            secure.destroy();
          }
        });
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    return {
      port: (server.address() as net.AddressInfo).port,
      certPem,
      caPem,
      fingerprint: (
        createHash('sha256').update(new X509Certificate(certPem).raw).digest('hex').match(/../g) ??
        []
      )
        .join(':')
        .toUpperCase(),
      passwords: () => passwords,
      close: () => server.close(),
    };
  };

  it('sends the password only to a server whose certificate is the pinned one or checks against the CA', async () => {
    const fake = await fakeServer();
    try {
      const at = { port: fake.port };
      const to = { ...login, port: fake.port };
      const limits = { limits: { connectMs: 3_000 } };
      const wrongPin = Array.from({ length: 32 }, () => '00').join(':');
      // A wrong pin: refused, and the server got no password.
      await expect(
        DatabaseSession.open(
          profileOf({ ...at, tls: { mode: 'pin', fingerprint: wrongPin } }),
          to,
          limits,
        ),
      ).rejects.toMatchObject({ code: 'certificate_mismatch' });
      expect(fake.passwords()).toBe(0);
      // No CA that knows this certificate: refused in the handshake, no password.
      await expect(
        DatabaseSession.open(profileOf({ ...at, tls: { mode: 'verify' } }), to, limits),
      ).rejects.toMatchObject({ code: 'tls_failed' });
      expect(fake.passwords()).toBe(0);
      // Positive controls: the right pin, then the right CA, and the password arrives (the
      // made-up server then hangs up, which is a failed connection, not a refusal).
      await expect(
        DatabaseSession.open(
          profileOf({ ...at, tls: { mode: 'pin', fingerprint: fake.fingerprint } }),
          to,
          limits,
        ),
      ).rejects.toMatchObject({ code: 'connect_failed' });
      expect(fake.passwords()).toBe(1);
      await expect(
        DatabaseSession.open(
          profileOf({ ...at, tls: { mode: 'verify', ca_pem: fake.certPem } }),
          to,
          limits,
        ),
      ).rejects.toMatchObject({ code: 'connect_failed' });
      expect(fake.passwords()).toBe(2);
    } finally {
      fake.close();
    }
  }, 30_000);

  it('answers tls_failed for a certificate of a CA the profile does not name', async () => {
    const fake = await fakeServer({ signedByCa: true });
    try {
      const to = { ...login, port: fake.port };
      const limits = { limits: { connectMs: 3_000 } };
      await expect(
        DatabaseSession.open(profileOf({ port: fake.port, tls: { mode: 'verify' } }), to, limits),
      ).rejects.toMatchObject({ code: 'tls_failed' });
      expect(fake.passwords()).toBe(0);
      // Control: with the CA named the handshake passes and the password arrives.
      await expect(
        DatabaseSession.open(
          profileOf({ port: fake.port, tls: { mode: 'verify', ca_pem: fake.caPem } }),
          to,
          limits,
        ),
      ).rejects.toMatchObject({ code: 'connect_failed' });
      expect(fake.passwords()).toBe(1);
    } finally {
      fake.close();
    }
    for (const code of [
      'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
      'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
      'INVALID_CA',
      'INVALID_PURPOSE',
      'HOSTNAME_MISMATCH',
      'CERT_HAS_EXPIRED',
      'ERR_TLS_CERT_ALTNAME_INVALID',
      'EPROTO',
    ]) {
      expect(failureOf(Object.assign(new Error('x'), { code })).code, code).toBe('tls_failed');
    }
  }, 30_000);

  it('gives up on a server that accepts and never answers, at the connect limit', async () => {
    const silent = net.createServer((socket) => socket.on('error', () => undefined));
    await new Promise<void>((resolve) => silent.listen(0, '127.0.0.1', resolve));
    const port = (silent.address() as net.AddressInfo).port;
    const started = performance.now();
    await expect(
      DatabaseSession.open(
        profileOf({ host: '127.0.0.1', port }),
        { ...login, host: '127.0.0.1', port },
        {
          limits: { connectMs: 400 },
        },
      ),
    ).rejects.toMatchObject({ code: 'connect_timeout' });
    expect(performance.now() - started).toBeLessThan(3_000);
    silent.close();
  });
});
