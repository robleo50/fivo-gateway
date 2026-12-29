/**
 * M30 L3: the engine database access against a real PostgreSQL.
 *
 * The tables are made up here from the engine's column lists (d_channels, d_m, d_mm, d_ms and
 * the content tables), with a made-up planted value in every table the login must not read.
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
  ENGINE_DATABASE_GRANTED_COLUMNS,
  ENGINE_DATABASE_READ_INVENTORY,
  ENGINE_DATABASE_SETUP_SQL,
  LOGIN_TOO_WIDE_KINDS,
  databaseProfileSchema,
  engineConfigSchema,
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
  failureOf,
  isLoopbackHost,
  recipeSqlTexts,
  runRecipe,
  selfTest,
} from '../src/engine-database';
import { EngineDatabaseSync, passOffsetMs } from '../src/engine-database-pass';
import type { Logger } from '../src/log';

const ADMIN_URL = process.env.ENGINE_DB_TEST_ADMIN_URL;
const PRINT = process.env.ENGINE_DB_PRINT === '1';
const print = (title: string, text: string): void => {
  if (PRINT) process.stdout.write(`\n===== ${title} =====\n${text}\n`);
};

// Made-up values, one per place the login must never read. None is a real person or site.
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

/** The tables the login must be refused on, with the value an owner reads there. */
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
    const onePass = async (limits: Record<string, number> = {}): Promise<EngineDatabasePass> => {
      const s = sync(limits);
      s.configure([engine()]);
      try {
        const pass = await s.runPass(ENGINE);
        if (pass === undefined) throw new Error('no pass');
        return pass;
      } finally {
        s.stop();
      }
    };
    const open = (limits: Record<string, number> = {}): Promise<DatabaseSession> =>
      DatabaseSession.open(profile, login, { limits, trace: (sql) => out.sql.push(sql) });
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
    }, 240_000);

    afterEach(async () => {
      for (const client of readers.splice(0)) await client.end().catch(() => undefined);
    });

    afterAll(async () => {
      for (const client of [...extra, owner, admin]) await client?.end().catch(() => undefined);
      await server.query(`DROP DATABASE IF EXISTS ${DB} WITH (FORCE)`);
      await server.query(`DROP ROLE IF EXISTS ${LOGIN}`);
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

    it('passes the self-test with the narrow login: nothing too wide, every probe refused', async () => {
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
        // 7 named tables and 4 per channel, all there, all refused: none absent, none allowed.
        expect(test.probes).toEqual({ run: 19, refused: 19, absent: 0 });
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
      const version = Number(
        (await reader.query('SHOW server_version_num')).rows[0].server_version_num,
      );
      const texts = recipeSqlTexts('public', version);
      const params: Record<string, unknown[]> = {
        queue_age: [50_000, 200],
        pruning: ['public', 'd_m1'],
        storage: ['public', 1001],
        channels: ['public', 1001],
      };
      const plans: Record<string, string> = {};
      for (const [recipe, sql] of Object.entries(texts)) {
        const started = performance.now();
        const plan = await reader.query({
          text: `EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF, SUMMARY OFF) ${sql}`,
          values: params[recipe] ?? [],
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

    it('refuses a login made too wide on purpose as a whole, by kind, and the script takes each right back', async () => {
      const cases: readonly (readonly [string, LoginTooWideKind, string?])[] = [
        [`GRANT SELECT ON d_mc1 TO ${LOGIN}`, 'message_content'],
        [`GRANT SELECT (source) ON d_mcm2 TO ${LOGIN}`, 'custom_metadata'],
        [`GRANT SELECT ON d_ma3 TO ${LOGIN}`, 'attachments'],
        [`GRANT SELECT (connector_name) ON d_mm1 TO ${LOGIN}`, 'message_columns'],
        [`GRANT INSERT ON d_m1 TO ${LOGIN}`, 'write_right'],
        [`GRANT SELECT ON configuration TO ${LOGIN}`, 'configuration'],
        [`GRANT SELECT ON channel TO ${LOGIN}`, 'definitions'],
        [`GRANT SELECT ON event TO ${LOGIN}`, 'events'],
        [`GRANT SELECT ON person_password TO ${LOGIN}`, 'people'],
        [`GRANT pg_read_all_stats TO ${LOGIN}`, 'role_membership'],
        [`ALTER ROLE ${LOGIN} CREATEDB`, 'create_database'],
      ];
      for (const [grant, kind] of cases) {
        await admin.query(grant);
        out.sql.length = 0;
        const pass = await onePass();
        expect(pass.outcome, grant).toBe('login_too_wide');
        expect(pass.too_wide, grant).toContain(kind);
        // No recipe ran: no recipe answer, and no statement but the self-test's catalog reads.
        expect(pass.recipes).toBeUndefined();
        expect(
          out.sql.some((sql) => /d_m\d|d_mm\d|d_ms\d|fivo_engine_sessions\(\)/.test(sql)),
        ).toBe(false);
        expect(engineDatabasePayloadSchema.safeParse(pass).success).toBe(true);
        await runSetup();
      }
      print('the self-test refusing a wide login', JSON.stringify(out.frames.at(-1), null, 2));
      for (const kind of out.frames.flatMap((frame) => frame.too_wide ?? [])) {
        expect(LOGIN_TOO_WIDE_KINDS).toContain(kind);
      }
      // The positive control: after the script ran again the same login passes.
      const pass = await onePass();
      expect(pass.outcome).toBe('ok');
      expect(pass.recipes?.queue_age?.status).toBe('ok');
      // A live read of a wide login answers the kinds and no recipe either.
      await admin.query(`GRANT SELECT ON d_mc1 TO ${LOGIN}`);
      const s = sync();
      s.configure([engine()]);
      const read = await s.read(engine(), { recipe: 'storage' }, 'agent');
      s.stop();
      await runSetup();
      expect(read).toMatchObject({
        status: 'ok',
        data: { outcome: 'login_too_wide', too_wide: ['message_content'] },
      });
      expect((read as { data: { answer?: unknown } }).data.answer).toBeUndefined();
    }, 120_000);

    it('lets a CREATE right of PUBLIC pass as a fact, and refuses one granted to the login', async () => {
      expect((await onePass()).public_can_create).toBe(false);
      // As up to PostgreSQL 14: the engine's role creates its tables through PUBLIC's right only.
      await admin.query(`REVOKE CREATE ON SCHEMA public FROM ${OWNER}`);
      await admin.query('GRANT CREATE ON SCHEMA public TO PUBLIC');
      try {
        await runSetup();
        const pass = await onePass();
        print(
          'PUBLIC may create',
          JSON.stringify({
            outcome: pass.outcome,
            too_wide: pass.too_wide,
            public_can_create: pass.public_can_create,
          }),
        );
        expect(pass.outcome).toBe('ok');
        expect(pass.public_can_create).toBe(true);
        const s = sync();
        s.configure([engine()]);
        const read = await s.read(engine(), { recipe: 'reachable' }, 'agent');
        s.stop();
        expect(read).toMatchObject({
          status: 'ok',
          data: { outcome: 'ok', public_can_create: true },
        });
        // The engine's role still makes the tables of a new channel.
        await owner.query('CREATE TABLE made_by_the_engine (x integer)');
        await owner.query('DROP TABLE made_by_the_engine');
        // Control: the same right granted to the login itself is refused.
        await admin.query(`GRANT CREATE ON SCHEMA public TO ${LOGIN}`);
        const wide = await onePass();
        print(
          'CREATE granted to the login',
          JSON.stringify({
            outcome: wide.outcome,
            too_wide: wide.too_wide,
            public_can_create: wide.public_can_create,
          }),
        );
        expect(wide.outcome).toBe('login_too_wide');
        expect(wide.too_wide).toEqual(['schema_create']);
      } finally {
        await admin.query('REVOKE CREATE ON SCHEMA public FROM PUBLIC');
        await admin.query(`GRANT CREATE ON SCHEMA public TO ${OWNER}`);
        await runSetup();
      }
      expect((await onePass()).outcome).toBe('ok');
    }, 60_000);

    it('passes over a view of an extension that PUBLIC may read, and refuses the same view outside it', async () => {
      const answer = async (title: string): Promise<EngineDatabasePass> => {
        const pass = await onePass();
        print(title, JSON.stringify({ outcome: pass.outcome, too_wide: pass.too_wide }));
        return pass;
      };
      await admin.query('CREATE EXTENSION pg_stat_statements');
      try {
        expect((await answer('view of an extension, SELECT through PUBLIC')).outcome).toBe('ok');
        // The same view, taken out of the extension.
        await admin.query('ALTER EXTENSION pg_stat_statements DROP VIEW pg_stat_statements');
        const outside = await answer('the same view outside the extension');
        expect(outside.too_wide).toEqual(['other_table']);
        await admin.query('ALTER EXTENSION pg_stat_statements ADD VIEW pg_stat_statements');
        // In the extension again, but with more than a SELECT of PUBLIC.
        for (const [grant, undo, title] of [
          [
            `SELECT ON pg_stat_statements TO ${LOGIN}`,
            `SELECT ON pg_stat_statements FROM ${LOGIN}`,
            'extension view, SELECT granted to the login',
          ],
          [
            'UPDATE ON pg_stat_statements TO PUBLIC',
            'UPDATE ON pg_stat_statements FROM PUBLIC',
            'extension view, a write right',
          ],
        ] as const) {
          await admin.query(`GRANT ${grant}`);
          expect((await answer(title)).too_wide).toEqual(['other_table']);
          await admin.query(`REVOKE ${undo}`);
        }
        expect((await onePass()).outcome).toBe('ok');
        // The query texts, where the server loaded the library (it needs a restart to load).
        const loaded = String(
          (await admin.query('SHOW shared_preload_libraries')).rows[0].shared_preload_libraries,
        );
        if (loaded.includes('pg_stat_statements')) {
          await owner.query('SELECT count(*) AS made_up_marker_query FROM d_channels');
          const seen = (client: pg.Client) =>
            client.query(
              `SELECT count(*)::int AS rows,
                    (count(*) FILTER (WHERE query LIKE '%made_up_marker_query%'))::int AS texts
             FROM pg_stat_statements WHERE userid = (SELECT oid FROM pg_roles WHERE rolname = $1)`,
              [OWNER],
            );
          const reader = await connect(LOGIN, LOGIN_PASSWORD, DB);
          readers.push(reader);
          const byLogin = (await seen(reader)).rows[0];
          const byAdmin = (await seen(admin)).rows[0];
          print('pg_stat_statements, another role', JSON.stringify({ byLogin, byAdmin }));
          expect(byAdmin.texts).toBeGreaterThanOrEqual(1);
          expect(byLogin.rows).toBeGreaterThanOrEqual(1);
          expect(byLogin.texts).toBe(0);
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
        // And the gateway refuses a login that holds such a right at all.
        const pass = await onePass();
        expect(pass.outcome).toBe('login_too_wide');
        expect(pass.too_wide).toContain('other_table');
      } finally {
        await admin.query(`DROP SCHEMA ${evil} CASCADE`);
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
      await runSetup();
      expect((await onePass()).recipes?.slow_queries?.status).toBe('ok');
    }, 60_000);

    it('one pass as it leaves the gateway: strict, one at a time, and nothing planted, no SQL and no error text in any frame, answer or log line', async () => {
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
      for (const word of [...planted, ...SQL_WORDS, ...ERROR_WORDS, LOGIN_PASSWORD, LOGIN, OWNER]) {
        expect(everything.includes(word), word).toBe(false);
      }
      // Every statement the gateway sent is fixed text: no planted value, and a table name only
      // of the fixed list or made from a whole number.
      expect(out.sql.length).toBeGreaterThan(50);
      for (const sql of out.sql) {
        for (const word of planted) expect(sql.includes(word)).toBe(false);
        for (const [, table] of sql.matchAll(/"public"\."([^"]+)"/g)) {
          expect(table).toMatch(
            /^(d_channels|fivo_engine_sessions|configuration|channel|script|code_template|event|person|person_password|d_(m|mm|ms|mc|mcm|ma)\d{1,18})$/,
          );
        }
      }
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
    // Open to the schema walker are only the strings held by a pattern: channel ids and the
    // five-character SQLSTATE. Each is listed, as `fixed`, and nothing else is.
    const open = [...leaves].filter(([, leaf]) => leaf === 'free').map(([path]) => path);
    expect(Object.keys(ENGINE_DATABASE_READ_INVENTORY)).toEqual(['fixed']);
    expect([...(ENGINE_DATABASE_READ_INVENTORY.fixed ?? [])].sort()).toEqual([...open].sort());
    expect([...leaves].filter(([, leaf]) => leaf === 'fixed').length).toBeGreaterThan(5);
    for (const path of open) expect(path).toMatch(/(sqlstate|channel_id|not_granted_ids\[\])$/);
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
