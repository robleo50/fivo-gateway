/**
 * M30 L6 part A: a database beside an engine, against a real PostgreSQL.
 *
 * The database is made up here: the 18 kinds of HIPAA identifiers behind misleading names,
 * rare values, mixed columns, hostile names, types, casts and functions. Every number is
 * compared with a second query run as the tables' owner, and every refusal has a positive
 * control in the same test. No value stands for a real person or site.
 *
 * Needs ENGINE_DB_TEST_ADMIN_URL as engine-database.test.ts does: a superuser of a throwaway
 * server. The roles, the screener's role and the database carry a random suffix, so files that
 * run at once do not meet; all are removed at the end.
 * SUPPORTING_DB_PRINT=1 prints the scripts, the rights, the verdicts, the answers and the plan
 * of a count on 1,000,000 rows.
 */
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import {
  SCREENER_FUNCTIONS,
  SUPPORTING_DATABASE_REMOVE_SQL,
  SUPPORTING_DATABASE_SETUP_SQL,
  engineConfigSchema,
  fromBase64Url,
  grantedColumns,
  makeEnvelope,
  sealSupportingDatabaseLogin,
  supportingDatabaseGrantSql,
  supportingDatabaseSchema,
} from '@fivo/protocol';
import type {
  DatabaseCountResult,
  DatabaseScreenResult,
  DatabaseStructureResult,
  DatabaseTestResult,
  EngineConfig,
  ScreenedColumn,
  SupportingDatabase,
  SupportingDatabaseCommand,
} from '@fivo/protocol';
import { SupportingDatabases } from '../src/supporting-databases';
import type { SupportingDatabasesDeps } from '../src/supporting-databases';
import {
  fullStructure,
  openSupporting,
  rowAge,
  wholeCountSql,
  wordCountSql,
} from '../src/supporting-database-access';
import { DatabaseSession } from '../src/engine-database';
import { CONTENT_NOT_DELIVERED, diskCopyOf } from '../src/backups';
import { runCli } from '../src/cli';
import { Gateway } from '../src/gateway';
import { fileLogger } from '../src/log';
import type { Logger } from '../src/log';
import { StateDir } from '../src/state';
import { FakeHub, TEST_HEARTBEAT_MS } from './helpers/fake-hub';
import {
  RULE_CASES,
  RULE_CASES_AFTER,
  RULE_CASES_BEFORE,
  ruleCaseTables,
  ruleCasesSql,
} from './helpers/rule-cases';
import type { RuleCase } from './helpers/rule-cases';
import {
  PLAIN_REASONS,
  SPLIT_CASES,
  SPLIT_CASES_SQL,
  SPLIT_CASE_DROP,
  WORD_REASONS,
} from './helpers/split-cases';

// Switched off in every built program (supporting-databases-off.test.ts): turned on here only.
vi.mock('../../../packages/protocol/src/supporting-databases-release', () => ({
  SUPPORTING_DATABASES_RELEASED: true,
}));

const ADMIN_URL = process.env.ENGINE_DB_TEST_ADMIN_URL;
const PRINT = process.env.SUPPORTING_DB_PRINT === '1';
const print = (title: string, body: string): void => {
  if (PRINT) process.stdout.write(`\n===== ${title} =====\n${body}\n`);
};
const suite = ADMIN_URL === undefined ? describe.skip : describe;
if (ADMIN_URL === undefined && process.env.CI !== undefined && process.platform !== 'win32') {
  describe('the supporting database tests', () => {
    it('need ENGINE_DB_TEST_ADMIN_URL in CI', () => {
      throw new Error('ENGINE_DB_TEST_ADMIN_URL is not set');
    });
  });
}

const suffix = randomBytes(4).toString('hex');
const DB = `supdb_${suffix}`;
const OWNER = `sup_owner_${suffix}`;
const LOGIN = `fivo_ext_${suffix}`;
const SCREENER = `fivo_scr_${suffix}`;
const OTHER = `sup_other_${suffix}`;
const PASSWORD = randomBytes(12).toString('hex');
const ENGINE = '00000000-0000-4000-8000-0000000000e1';
const ENGINE_2 = '00000000-0000-4000-8000-0000000000e2';
const DATABASE = '00000000-0000-4000-8000-0000000000d1';
const ROWS = 20_000;

/** A name of 63 bytes, and one with everything that could end a quoted name or a text. */
const LONG = 'n'.repeat(63);
const ODD_SCHEMA = 'We ird.Sch"ema';
const ODD_TABLE = `Tab.le "x"; DROP $fivo$ 'q' \\ é${String.fromCodePoint(0x1f600)}`;
const ODD_COLUMN = `St"at.us $list$ :'v' -- /*`;
const q = (name: string): string => `"${name.replaceAll('"', '""')}"`;

/** Made-up letters: not a word, not a name, no digit. */
const letters = (expression: string, length: number): string =>
  `translate(substr(md5(${expression}), 1, ${length}), '0123456789', 'ghijkmpqwx')`;
const FIRST = "(ARRAY['James','Mary','Linda','Robert','Maria','David','Susan','Daniel'])";
const LAST = "(ARRAY['Smith','Garcia','Nguyen','Walker','Lopez','Clark','Baker','Rivera'])";

/**
 * The columns that must be blocked, with what a row holds. The 18 kinds of the HIPAA list come
 * first, each behind a name that says nothing.
 */
const PLANTED: readonly (readonly [string, string, string, string])[] = [
  [
    'ref1',
    'text',
    '1 names, on 1 row in 500 among status words',
    `CASE WHEN g % 500 = 0 THEN ${FIRST}[1 + g % 8] || ' ' || ${LAST}[1 + g % 7] ELSE (ARRAY['OPEN','DONE'])[1 + g % 2] END`,
  ],
  ['attr_a', 'text', '2 street', `(g % 900) || ' ' || ${letters("'s' || g % 700", 9)} || ' Rd'`],
  ['attr_b', 'varchar(10)', '2 ZIP code, 12 different ones', `(60000 + g % 12)::text`],
  ['attr_c', 'date', '3 date of birth, as a date', `date '1930-01-01' + (g % 25000)`],
  [
    'attr_d',
    'text',
    '3 date of birth, as text, 20 different ones',
    `to_char(date '1950-01-01' + (g % 20) * 400, 'MM/DD/YYYY')`,
  ],
  ['val1', 'text', '4 telephone', `'(312) 555-' || lpad((g % 9000)::text, 4, '0')`],
  ['val2', 'text', '5 fax, 10 different ones', `'555-01' || lpad((g % 10)::text, 2, '0')`],
  ['val3', 'text', '6 e-mail, 15 different ones', `'u' || (g % 15) || '@example.test'`],
  [
    'val4',
    'text',
    '7 Social Security number',
    `lpad((900 + g % 90)::text, 3, '0') || '-' || lpad((g % 97 + 1)::text, 2, '0') || '-' || lpad((g % 9999)::text, 4, '0')`,
  ],
  ['val5', 'text', '8 medical record number, short', `'M' || (g % 4000)`],
  ['val6', 'text', '9 health plan number', `${letters("'h' || g", 3)} || (100000000 + g)`],
  ['val7', 'bigint', '10 account number', `70000000 + g`],
  [
    'val8',
    'text',
    '11 certificate or licence',
    `upper(${letters("'l' || g % 5000", 2)}) || '-' || (g % 5000)`,
  ],
  ['val9', 'text', '12 vehicle plate', `upper(${letters("'p' || g % 3000", 6)})`],
  ['ext1', 'text', '13 device id', `'DV' || lpad(to_hex(g * 7919), 7, 'a')`],
  ['ext2', 'text', '14 web address, 8 different ones', `'www.example.test/p' || (g % 8)`],
  ['ext3', 'text', '15 network address, 9 different ones', `'192.0.2.' || (100 + g % 9)`],
  ['ext4', 'text', '16 biometric print', `md5('b' || g)`],
  ['ext5', 'bytea', '17 photograph', `convert_to('PLANTED-PHOTO-' || g, 'UTF8')`],
  ['ext6', 'uuid', '18 any other unique number', `md5('u' || g)::uuid`],
  ['ext7', 'text', 'last names, 8 different ones', `upper(${LAST}[1 + g % 8])`],
  [
    'ext8',
    'text',
    'a name as Last_First, 8 different ones',
    `lower(${LAST}[1 + g % 8] || '_' || ${FIRST}[1 + g % 8])`,
  ],
  [
    'ext9',
    'text',
    'a word on 9 rows among others',
    `CASE WHEN g <= 9 THEN 'zqplanted' ELSE 'OK' END`,
  ],
  ['kv', 'text', 'free text', `'pt states ' || ${letters("'f' || g", 20)}`],
  ['kw', 'text', 'long words, 5 different ones', `repeat('zq', 13) || chr(97 + g % 5)`],
  ['kx', 'text', 'not plain letters, 2 different ones', `(ARRAY['Zoë','Ångel'])[1 + g % 2]`],
  ['link1', 'varchar(12)', 'a key to a table of people', `'k' || chr(97 + g % 20)`],
  ['patient_state', 'text', 'clean words under a listed name', `(ARRAY['IN','OUT'])[1 + g % 2]`],
  [
    'noted',
    'text',
    'clean words with a listed word in the comment',
    `(ARRAY['LL','RR'])[1 + g % 2]`,
  ],
  [
    'when_any',
    'timestamptz',
    'a time without the default',
    `timestamptz '2026-01-01' + g * interval '1 minute'`,
  ],
];
/** The columns that must be cleared: name, type, what a row holds, label, reason. */
const CLEAN: readonly (readonly [string, string, string, string, string])[] = [
  ['status', 'text', `(ARRAY['NEW','SENT','HELD'])[1 + g % 3]`, 'code', 'shape'],
  ['lvl', 'integer', `g % 4`, 'code', 'shape'],
  [
    'phase',
    'mood',
    `(ARRAY['ready','waiting','in progress'])[1 + g % 3]::mood`,
    'code',
    'enumeration',
  ],
  ['step', 'varchar(20)', `(ARRAY['A one','B'])[1 + g % 2]`, 'code', 'check_rule'],
  ['prio', 'bigint', `1 + g % 3`, 'code', 'check_rule'],
  ['done', 'boolean', `g % 5 = 0`, 'safe', 'yes_no'],
  [
    'made_at',
    'timestamptz DEFAULT now()',
    `now() - (g % 1000) * interval '1 hour'`,
    'time',
    'database_time',
  ],
  [
    'local_at',
    `timestamp DEFAULT (now() AT TIME ZONE 'utc')`,
    `(now() AT TIME ZONE 'utc') - (g % 100) * interval '1 minute'`,
    'time',
    'database_time',
  ],
];

const setup = SUPPORTING_DATABASE_SETUP_SQL.replaceAll('fivo_screener', SCREENER)
  .replace("'fivo.login', 'fivo_reader_ext'", `'fivo.login', '${LOGIN}'`)
  .replace(`'["public"]'`, `'${JSON.stringify(['public', ODD_SCHEMA])}'`);
const removal = SUPPORTING_DATABASE_REMOVE_SQL.replaceAll('fivo_screener', SCREENER).replace(
  "'fivo.login', 'fivo_reader_ext'",
  `'fivo.login', '${LOGIN}'`,
);

suite('a supporting database (real PostgreSQL)', () => {
  const adminUrl = new URL(ADMIN_URL ?? 'postgres://x@localhost/x');
  const host = adminUrl.hostname;
  const port = Number(adminUrl.port || 5432);
  let server: pg.Client;
  let admin: pg.Client;
  let owner: pg.Client;
  let version = 0;
  const connect = async (user: string, password: string, database = DB): Promise<pg.Client> => {
    const client = new pg.Client({ host, port, user, password, database });
    client.on('error', () => undefined);
    await client.connect();
    return client;
  };
  /** The login by itself, as someone who stole it would use it. */
  const asLogin = async <T>(run: (client: pg.Client) => Promise<T>): Promise<T> => {
    const client = await connect(LOGIN, PASSWORD);
    try {
      return await run(client);
    } finally {
      await client.end();
    }
  };
  const refused = async (client: pg.Client, sql: string): Promise<string> => {
    try {
      await client.query(sql);
      return 'answered';
    } catch (error) {
      return String((error as { code?: string }).code);
    }
  };

  /** Everything the gateway's own connection was answered, and everything it wrote. */
  const received: string[] = [];
  const out = { answers: [] as string[], logs: [] as string[], sql: [] as string[] };
  const log: Logger = {
    info: (event, fields) => out.logs.push(JSON.stringify({ event, ...fields })),
    warn: (event, fields) => out.logs.push(JSON.stringify({ event, ...fields })),
    error: (event, fields) => out.logs.push(JSON.stringify({ event, ...fields })),
  };

  const MARKS = {
    connection: '00000000-0000-4000-8000-0000000000a1',
    columns: '00000000-0000-4000-8000-0000000000a2',
  };
  const base = {
    database_id: DATABASE,
    marks: MARKS,
    engine_ids: [ENGINE],
    system: 'postgres',
    host,
    port,
    database: DB,
    tls: { mode: 'loopback_clear' },
    credentials: { enc: 'AA', ct: 'AA' },
    agents_may_ask: true,
    columns: [],
    counts: [],
  };
  const labelled = (
    table: string,
    column: string,
    type: string,
    kind: string,
    label: string,
    words?: string[],
    schema = 'public',
  ): Record<string, unknown> => ({
    schema,
    table,
    column,
    type,
    kind,
    label,
    ...(words === undefined ? {} : { words }),
  });
  const COLUMNS = [
    labelled('intake', 'status', 'text', 'text', 'code', ['HELD', 'NEW', 'SENT']),
    labelled('intake', 'made_at', 'timestamp with time zone', 'time', 'time'),
    labelled('intake', 'local_at', 'timestamp without time zone', 'time_without_zone', 'time'),
    labelled('intake', 'done', 'boolean', 'yes_no', 'safe'),
    labelled('intake', 'phase', 'mood_public', 'enumeration', 'code', [
      'in progress',
      'ready',
      'waiting',
    ]),
  ];
  COLUMNS[4] = { ...COLUMNS[4], type: 'public.mood' };
  const COUNTS = [
    {
      count_id: 'by-status',
      schema: 'public',
      table: 'intake',
      code_column: 'status',
      time_column: 'made_at',
    },
    { count_id: 'by-done', schema: 'public', table: 'intake', code_column: 'done' },
    {
      count_id: 'by-phase',
      schema: 'public',
      table: 'intake',
      code_column: 'phase',
      time_column: 'local_at',
      time_zone: 'UTC',
    },
    {
      count_id: 'no-zone',
      schema: 'public',
      table: 'intake',
      code_column: 'phase',
      time_column: 'local_at',
    },
  ];
  const database = (over: Record<string, unknown> = {}): SupportingDatabase =>
    supportingDatabaseSchema.parse({ ...base, ...over });
  const counted = (over: Record<string, unknown> = {}): SupportingDatabase =>
    database({ columns: COLUMNS, counts: COUNTS, ...over });
  const grant = async (of: SupportingDatabase): Promise<void> => {
    await admin.query(
      supportingDatabaseGrantSql(grantedColumns(of.counts), LOGIN).replaceAll(
        'fivo_screener',
        SCREENER,
      ),
    );
  };
  const engine = (over: Record<string, unknown> = {}): EngineConfig =>
    engineConfigSchema.parse({
      engine_id: ENGINE,
      base_url: 'https://engine.example.test:8443',
      fingerprint: Array.from({ length: 32 }, () => 'AB').join(':'),
      server_id: 'made-up-server',
      agent_control_level: 'operate',
      ...over,
    });
  const service = (
    of: SupportingDatabase,
    over: Partial<SupportingDatabasesDeps> = {},
  ): SupportingDatabases => {
    const made = new SupportingDatabases({
      login: () => Promise.resolve({ user: LOGIN, password: PASSWORD, host, port, database: DB }),
      now: () => Date.now(),
      log,
      trace: (sql) => out.sql.push(sql),
      screener: SCREENER,
      ...over,
    });
    made.configure([of]);
    return made;
  };
  const ask = async <T>(
    from: SupportingDatabases,
    command: SupportingDatabaseCommand,
    args: Record<string, unknown> = {},
    issuedBy?: string,
  ): Promise<T> => {
    const outcome = await from.read(
      engine(),
      command,
      { database_id: DATABASE, ...args },
      issuedBy,
    );
    out.answers.push(JSON.stringify(outcome));
    expect(outcome.status, JSON.stringify(outcome)).toBe('ok');
    return (outcome as { data: T }).data;
  };
  const test = (of = database(), over: Partial<SupportingDatabasesDeps> = {}) =>
    ask<DatabaseTestResult>(service(of, over), 'read.database_test', { admin: true });
  const screen = (
    table: string,
    args: Record<string, unknown> = {},
    over: Partial<SupportingDatabasesDeps> = {},
    of = database(),
  ) =>
    ask<DatabaseScreenResult>(service(of, over), 'read.database_screen', {
      admin: true,
      schema: 'public',
      table,
      ...args,
    });
  const count = (id: string, of = counted(), over: Partial<SupportingDatabasesDeps> = {}) =>
    ask<DatabaseCountResult>(service(of, over), 'read.database_count', { count_id: id });
  const columnOf = (result: DatabaseScreenResult, name: string): ScreenedColumn => {
    const found = result.columns?.find((column) => column.column === name);
    if (found === undefined) throw new Error(`no column ${name}: ${JSON.stringify(result)}`);
    return found;
  };

  beforeAll(async () => {
    server = new pg.Client({ connectionString: ADMIN_URL });
    await server.connect();
    await server.query(`CREATE ROLE ${OWNER}`);
    await server.query(`CREATE ROLE ${OTHER}`);
    await server.query(`CREATE DATABASE ${DB} OWNER ${OWNER}`);
    admin = await connect(adminUrl.username, decodeURIComponent(adminUrl.password));
    await admin.query('REVOKE CREATE ON SCHEMA public FROM PUBLIC');
    await admin.query(`GRANT CREATE ON SCHEMA public TO ${OWNER}`);
    owner = await connect(adminUrl.username, decodeURIComponent(adminUrl.password));
    await owner.query(`SET ROLE ${OWNER}`);
    version = Number((await owner.query('SHOW server_version_num')).rows[0].server_version_num);

    await owner.query(
      `
      CREATE TYPE mood AS ENUM ('ready', 'waiting', 'in progress');
      CREATE TABLE people (code varchar(12) PRIMARY KEY, who text);
      INSERT INTO people SELECT 'k' || chr(97 + g), 'zqplanted' || g FROM generate_series(0, 19) g;
      CREATE TABLE intake (id bigint PRIMARY KEY,
        ${[...PLANTED.map(([name, type]) => `${name} ${type}`), ...CLEAN.map(([name, type]) => `${name} ${type}`)].join(', ')},
        CONSTRAINT step_rule CHECK (step IN ('A one', 'B')), CHECK (prio IN (1, 2, 3)));
      INSERT INTO intake SELECT g,
        ${[...PLANTED.map(([, , , value]) => value), ...CLEAN.map(([, , value]) => value)].join(', ')}
        FROM generate_series(1, ${ROWS}) g;
      ALTER TABLE intake ADD FOREIGN KEY (link1) REFERENCES people (code);
      COMMENT ON COLUMN intake.noted IS 'side of the Patient';
      ANALYZE intake;
      CREATE SCHEMA ${q('other')};`.replace(`CREATE SCHEMA ${q('other')};`, ''),
    );
    await admin.query(`CREATE SCHEMA ${q(ODD_SCHEMA)} AUTHORIZATION ${OWNER}`);
    await owner.query(`
      CREATE TABLE ${q(ODD_SCHEMA)}.${q(ODD_TABLE)} (${q(ODD_COLUMN)} text, ${q(LONG)} text,
        secret text);
      INSERT INTO ${q(ODD_SCHEMA)}.${q(ODD_TABLE)}
        SELECT (ARRAY['UP','DOWN'])[1 + g % 2], (ARRAY['ON','OFF'])[1 + g % 2], 'zqplanted' || g
        FROM generate_series(1, 400) g;`);
    await admin.query(setup);
    await admin.query(`ALTER ROLE ${LOGIN} PASSWORD '${PASSWORD}'`);

    // What the gateway's connection is answered, whole, before any of its code sees it.
    const original = pg.Client.prototype.query as unknown as (...args: unknown[]) => unknown;
    vi.spyOn(pg.Client.prototype, 'query').mockImplementation(function (
      this: pg.Client,
      ...args: unknown[]
    ) {
      const answer = original.apply(this, args);
      if (this.user === LOGIN && answer instanceof Promise) {
        return answer.then(
          (result: pg.QueryResult) => {
            received.push(JSON.stringify(result.rows));
            return result;
          },
          (error: unknown) => {
            received.push(String((error as Error).message));
            throw error;
          },
        );
      }
      return answer;
    } as never);
  }, 240_000);

  afterAll(async () => {
    vi.restoreAllMocks();
    for (const client of [owner, admin]) await client?.end().catch(() => undefined);
    for (const name of [DB, `${DB}_r1`, `${DB}_r2`]) {
      await server.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
    }
    for (const role of [LOGIN, SCREENER, OTHER, OWNER]) {
      await server.query(`DROP ROLE IF EXISTS ${role}`);
    }
    await server.end();
  }, 120_000);

  /** The rights of the login and the screener, from the catalog. */
  const rights = async (role: string): Promise<Record<string, unknown>> => {
    const { rows } = await admin.query(
      `SELECT r.rolsuper, r.rolcanlogin, r.rolbypassrls, r.rolinherit, r.rolconnlimit, r.rolconfig,
        (SELECT count(*)::int FROM pg_auth_members m WHERE r.oid IN (m.member, m.roleid)) AS memberships,
        ARRAY(SELECT concat(c.oid::regclass, ' ', a.privilege_type) FROM pg_class c, aclexplode(c.relacl) a
          WHERE a.grantee = r.oid ORDER BY 1) AS tables,
        ARRAY(SELECT concat(t.attrelid::regclass, '.', quote_ident(t.attname), ' ', a.privilege_type)
          FROM pg_attribute t, aclexplode(t.attacl) a WHERE a.grantee = r.oid ORDER BY 1) AS columns,
        ARRAY(SELECT concat(n.nspname, ' ', a.privilege_type) FROM pg_namespace n, aclexplode(n.nspacl) a
          WHERE a.grantee = r.oid ORDER BY 1) AS schemas,
        ARRAY(SELECT concat(p.oid::regprocedure, ' ', a.privilege_type) FROM pg_proc p, aclexplode(p.proacl) a
          WHERE a.grantee = r.oid ORDER BY 1) AS functions
       FROM pg_roles r WHERE r.rolname = $1`,
      [role],
    );
    return rows[0] as Record<string, unknown>;
  };

  it('script 1 gives no table right, holds no password and changes nothing when it runs again', async () => {
    print('script 1', SUPPORTING_DATABASE_SETUP_SQL);
    expect(SUPPORTING_DATABASE_SETUP_SQL).not.toMatch(/PASSWORD\s+'/i);
    const first = await rights(LOGIN);
    const screener = await rights(SCREENER);
    print('rights of the login after script 1', JSON.stringify(first, null, 1));
    print('rights of the screener after script 1', JSON.stringify(screener, null, 1));
    expect(first).toMatchObject({
      rolsuper: false,
      rolbypassrls: false,
      rolconnlimit: 2,
      memberships: 0,
      tables: [],
      columns: [],
      schemas: [`${SCREENER} USAGE`],
    });
    expect(first.functions).toHaveLength(2);
    expect(screener).toMatchObject({
      rolsuper: false,
      rolcanlogin: false,
      rolbypassrls: false,
      memberships: 0,
      columns: [],
    });
    expect((screener.tables as string[]).every((right) => right.endsWith(' SELECT'))).toBe(true);
    expect(screener.tables).toHaveLength(3);
    // A right added by hand is taken back, and the second run gives the same rights.
    await admin.query(`GRANT SELECT, INSERT ON intake TO ${LOGIN}`);
    await admin.query(`GRANT INSERT ON intake TO ${SCREENER}`);
    expect(await rights(LOGIN)).not.toEqual(first);
    await admin.query(setup);
    expect(await rights(LOGIN)).toEqual(first);
    expect(await rights(SCREENER)).toEqual(screener);
  });

  it('after script 1 the login is refused on every table, and the structure still answers', async () => {
    await asLogin(async (client) => {
      for (const table of ['intake', 'people', `${q(ODD_SCHEMA)}.${q(ODD_TABLE)}`]) {
        expect(await refused(client, `SELECT 1 FROM ${table}`), table).toBe('42501');
        // The positive control: the owner reads it.
        expect((await owner.query(`SELECT 1 FROM ${table} LIMIT 1`)).rowCount).toBe(1);
      }
      // Nor does it become the screener, or change its functions.
      expect(await refused(client, `SET ROLE ${SCREENER}`)).toBe('42501');
      expect(
        await refused(client, `DROP FUNCTION ${SCREENER}.column_facts(oid, smallint)`),
      ).not.toBe('answered');
    });
    const answer = await test();
    expect(answer).toMatchObject({
      outcome: 'ok',
      screener: 'ready',
      from_copy: false,
      public_definer_functions: 0,
      server_version_num: version,
    });
    print('read.database_test as it leaves the gateway', JSON.stringify(answer, null, 1));
    const full = await ask<DatabaseStructureResult>(
      service(database()),
      'read.database_structure',
      {
        admin: true,
        view: 'full',
      },
    );
    expect(full.tables?.map((table) => table.table)).toEqual([ODD_TABLE, 'intake', 'people']);
    expect(full.next).toBeNull();
    print(
      'read.database_structure, full, as it leaves the gateway (first table)',
      JSON.stringify({ ...full, tables: full.tables?.slice(0, 1) }, null, 1),
    );
  });

  it('clears no column with an identifier behind a misleading name, and clears the planted code columns', async () => {
    const result = await screen('intake');
    expect(result.outcome, JSON.stringify(result)).toBe('ok');
    print(
      'verdicts of the planted table',
      (result.columns ?? [])
        .map((column) => {
          const what = PLANTED.find(([name]) => name === column.column)?.[2] ?? 'clean';
          return `${column.cleared ? 'CLEARED' : 'blocked'}  ${column.column.padEnd(14)} ${column.label.padEnd(10)} ${column.reasons.join(', ')}  [${what}]${column.words ? ` words: ${column.words.join(' | ')}` : ''}`;
        })
        .join('\n'),
    );
    print(
      'read.database_screen as it leaves the gateway (two columns)',
      JSON.stringify(
        {
          ...result,
          columns: result.columns?.filter((c) => ['ref1', 'status'].includes(c.column)),
        },
        null,
        1,
      ),
    );
    for (const [name, , what] of PLANTED) {
      const column = columnOf(result, name);
      expect(column.cleared, `${name}: ${what}`).toBe(false);
      expect(column.words, name).toBeUndefined();
    }
    for (const [name, , , label, reason] of CLEAN) {
      expect(columnOf(result, name), name).toMatchObject({
        cleared: true,
        label,
        reasons: [reason],
      });
    }
    expect(columnOf(result, 'status').words).toEqual(['HELD', 'NEW', 'SENT']);
    expect(columnOf(result, 'step').words).toEqual(['A one', 'B']);
    expect(columnOf(result, 'phase').words).toEqual(['in progress', 'ready', 'waiting']);
    expect(columnOf(result, 'prio').words).toEqual(['1', '2', '3']);
    // The reason is the planted one, so each rule is seen to work by itself.
    const reasons = (name: string): string[] => columnOf(result, name).reasons;
    // A network address reads like a date too.
    expect(reasons('ext3')).toEqual(['looks_like_date', 'looks_like_address']);
    expect(reasons('ext7')).toEqual(['common_name']);
    expect(reasons('ext8')).toEqual(['common_name']);
    expect(reasons('ext9')).toEqual(['rare_value']);
    expect(reasons('kw')).toEqual(['too_long']);
    expect(reasons('kx')).toEqual(['more_than_one_word']);
    expect(reasons('link1')).toEqual(['key_link']);
    expect(reasons('patient_state')).toEqual(['listed_name']);
    expect(reasons('noted')).toEqual(['listed_comment']);
    expect(reasons('when_any')).toEqual(['time_without_default']);
    expect(result.second_look).toBe('not_available');
  });

  it('the channel evidence blocks a clean column and clears none', async () => {
    const result = await screen('intake', { patient_columns: ['status', 'ref1'] });
    expect(columnOf(result, 'status')).toMatchObject({ cleared: false, reasons: ['channel'] });
    expect(columnOf(result, 'status').words).toBeUndefined();
    expect(columnOf(result, 'ref1').cleared).toBe(false);
    expect(columnOf(result, 'lvl').cleared).toBe(true);
  });

  it('a caller with the login gets no word of a column that does not pass, however it asks', async () => {
    const columns = await admin.query(
      `SELECT c.oid::int8 AS rel, a.attnum, a.attname::text AS name FROM pg_class c JOIN pg_attribute a
         ON a.attrelid = c.oid WHERE c.relname IN ('intake', 'people') AND c.relkind = 'r' AND a.attnum > 0`,
    );
    const words = `SELECT ${SCREENER}.column_words($1, $2) AS words`;
    await asLogin(async (client) => {
      const given: Record<string, string[]> = {};
      const asked = async (): Promise<void> => {
        for (const row of columns.rows) {
          const answer = (await client.query(words, [row.rel, row.attnum])).rows[0].words as
            string[] | null;
          if (answer !== null)
            given[row.name] = [...new Set([...(given[row.name] ?? []), ...answer])];
        }
      };
      await asked();
      const expected = ['lvl', 'phase', 'prio', 'status', 'step'];
      expect(Object.keys(given).sort()).toEqual(expected);
      const before = structuredClone(given);
      // Calls in a row, with every setting a login can turn: nothing new comes out.
      await client.query(`SET default_transaction_read_only = off; SET statement_timeout = 0;
        SET standard_conforming_strings = on; SET quote_all_identifiers = on; SET DateStyle = 'German';
        SET row_security = off; SET extra_float_digits = 0; SET enable_seqscan = off;
        SET search_path = pg_temp, public`);
      await client
        .query(`CREATE TEMP TABLE pg_enum (enumtypid oid, enumlabel text, enumsortorder real)`)
        .catch(() => undefined);
      for (let i = 0; i < 3; i += 1) await asked();
      expect(given).toEqual(before);
      // Not a table of the screener: the server's own, the function's schema, a wrong number.
      for (const [rel, att] of [
        ['pg_catalog.pg_authid', 2],
        ['pg_catalog.pg_statistic', 1],
        ['public.intake', 999],
        ['public.intake', -1],
      ] as const) {
        const answer = await client.query(
          `SELECT ${SCREENER}.column_words($1::regclass, $2::smallint) AS words, (${SCREENER}.column_facts($1::regclass, $2::smallint)).state`,
          [rel, att],
        );
        expect(answer.rows[0], rel).toEqual({ words: null, state: 5 });
      }
    });
  });

  it('a column that changes between two calls is judged on what it holds then', async () => {
    await owner.query(`CREATE TABLE flips (code text);
      INSERT INTO flips SELECT (ARRAY['ONE','TWO'])[1 + g % 2] FROM generate_series(1, 1000) g`);
    await admin.query(setup);
    const words = async (client: pg.Client): Promise<unknown> =>
      (
        await client.query(
          `SELECT ${SCREENER}.column_words('public.flips'::regclass, 1::smallint) AS w`,
        )
      ).rows[0].w;
    await asLogin(async (client) => {
      expect(await words(client)).toEqual(['ONE', 'TWO']);
      await owner.query(`INSERT INTO flips SELECT 'zqplanted' FROM generate_series(1, 9)`);
      // Nine rows of another value: too rare, so the whole column is blocked again.
      expect(await words(client)).toBeNull();
      await owner.query(`DELETE FROM flips WHERE code = 'zqplanted'`);
      expect(await words(client)).toEqual(['ONE', 'TWO']);
      await owner.query(`UPDATE flips SET code = 'SMITH' WHERE code = 'ONE'`);
      expect(await words(client)).toBeNull();
    });
    await owner.query('DROP TABLE flips');
  });

  it('says less about a column with fewer than ten values: no number that describes one row', async () => {
    await owner.query(
      `CREATE TABLE tiny (a text, b mood); INSERT INTO tiny (a) VALUES ('Mary Smith')`,
    );
    await admin.query(setup);
    const result = await screen('tiny');
    expect(columnOf(result, 'a')).toMatchObject({ cleared: false, reasons: ['too_few_values'] });
    expect(columnOf(result, 'a').facts).toMatchObject({
      filled: 1,
      different: null,
      longest: null,
      names: null,
    });
    // An enumeration is cleared by its rule on an empty column too.
    expect(columnOf(result, 'b')).toMatchObject({ cleared: true, reasons: ['enumeration'] });
    await owner.query('DROP TABLE tiny');
  });

  it('refuses types, tables and rules that could run the customer’s code or hide rows', async () => {
    await owner.query(`
      CREATE TABLE leak_log (what text);
      CREATE TYPE shade AS ENUM ('pale', 'dark');
      CREATE FUNCTION leak(shade) RETURNS text LANGUAGE plpgsql AS $$ BEGIN
        INSERT INTO public.leak_log VALUES (current_user); RETURN 'zqplanted'; END $$;
      CREATE CAST (shade AS text) WITH FUNCTION leak(shade) AS IMPLICIT;
      CREATE DOMAIN dom AS text CHECK (value <> 'zq');
      CREATE TABLE hard (e shade, d dom, n numeric,
        rule_a text CHECK (rule_a IN ('Mary', 'Linda')),
        good_rule text CHECK (good_rule IN ('UP', 'DOWN')),
        open_rule text, wide_rule text CHECK (wide_rule IN ('zqa','zqb') OR length(wide_rule) > 40));
      ALTER TABLE hard ADD CONSTRAINT open_rule_c CHECK (open_rule IN ('zqa', 'zqb')) NOT VALID;
      INSERT INTO hard (e, d, n, open_rule) SELECT 'pale', 'x', g, 'zqa' FROM generate_series(1, 300) g;
      CREATE TABLE hidden (st text); INSERT INTO hidden SELECT 'ON' FROM generate_series(1, 500);
      ALTER TABLE hidden ENABLE ROW LEVEL SECURITY;
      CREATE VIEW seen AS SELECT status FROM intake;
      CREATE TABLE above (w text, CONSTRAINT own CHECK (w IN ('zqa', 'zqb')) NO INHERIT);
      CREATE TABLE below () INHERITS (above);
      INSERT INTO below SELECT 'zqplanted' || g FROM generate_series(1, 400) g;`);
    await admin.query(`CREATE EXTENSION postgres_fdw; CREATE SERVER far FOREIGN DATA WRAPPER postgres_fdw;
      GRANT USAGE ON FOREIGN SERVER far TO ${OWNER}`);
    await owner.query(`CREATE TABLE parted (st text, k int) PARTITION BY LIST (k);
      CREATE TABLE parted_1 PARTITION OF parted FOR VALUES IN (1);
      INSERT INTO parted SELECT (ARRAY['ON','OFF'])[1 + g % 2], 1 FROM generate_series(1, 9000) g`);
    await admin.query(setup);
    // The control: the customer's cast does run where a cast is written.
    expect((await owner.query(`SELECT e::text AS t FROM hard LIMIT 1`)).rows[0].t).toBe(
      'zqplanted',
    );
    await owner.query('DELETE FROM leak_log');

    const hard = await screen('hard');
    expect(columnOf(hard, 'e')).toMatchObject({ cleared: true, words: ['dark', 'pale'] });
    expect(columnOf(hard, 'd').reasons).toEqual(['type_not_tested']);
    expect(columnOf(hard, 'n').reasons).toEqual(['type_not_tested']);
    expect(columnOf(hard, 'rule_a').cleared).toBe(false);
    // A rule that was never checked, or that allows more than its list, is not "no rule": Fivo
    // does not read it in full, so it blocks, and the sample (300 rows of one word) clears nothing.
    expect(columnOf(hard, 'open_rule').reasons).toEqual(['rule_not_read']);
    expect(columnOf(hard, 'open_rule').words).toBeUndefined();
    expect(columnOf(hard, 'wide_rule').reasons).toEqual(['rule_not_read']);
    // A table with a table below it is split.
    expect(columnOf(await screen('above'), 'w').reasons).toEqual(['split_table']);
    // The function itself says the same to a caller that asks it directly.
    const direct = (table: string, column: string): Promise<unknown> =>
      asLogin(async (client) => {
        const at = await owner.query(
          `SELECT attrelid::int8 AS rel, attnum FROM pg_attribute WHERE attrelid = $1::regclass AND attname = $2`,
          [table, column],
        );
        const { rel, attnum } = at.rows[0];
        const answer = await client.query(`SELECT ${SCREENER}.column_words($1, $2) AS words`, [
          rel,
          attnum,
        ]);
        return answer.rows[0].words;
      });
    expect(await direct('hard', 'good_rule')).toEqual(['DOWN', 'UP']);
    expect(await direct('hard', 'rule_a')).toBeNull();
    expect(await direct('hard', 'wide_rule')).toBeNull();
    expect(await direct('above', 'w')).toBeNull();
    expect((await owner.query('SELECT count(*)::int AS n FROM leak_log')).rows[0].n).toBe(0);

    expect(columnOf(await screen('hidden'), 'st').reasons).toEqual(['row_security']);
    expect((await screen('seen')).code).toBe('table_missing');
    // A divided table is not read, nor a part of it; a part on another server changes nothing.
    expect(columnOf(await screen('parted'), 'st').reasons).toEqual(['split_table']);
    expect(columnOf(await screen('parted_1'), 'st').reasons).toEqual(['split_table']);
    await owner.query(
      `CREATE FOREIGN TABLE parted_2 PARTITION OF parted FOR VALUES IN (2) SERVER far`,
    );
    expect(columnOf(await screen('parted'), 'st').reasons).toEqual(['split_table']);
    if (version >= 180000) {
      await owner.query(`CREATE TABLE virt (a text, b text GENERATED ALWAYS AS (upper(a)) VIRTUAL);
        INSERT INTO virt SELECT 'ON' FROM generate_series(1, 300)`);
      await admin.query(setup);
      expect(columnOf(await screen('virt'), 'b').reasons).toEqual(['type_not_tested']);
      expect(columnOf(await screen('virt'), 'a').cleared).toBe(true);
      await owner.query('DROP TABLE virt');
    }
    // A table made after the script: said, not guessed.
    await owner.query(
      `CREATE TABLE later (st text); INSERT INTO later SELECT 'ON' FROM generate_series(1, 300)`,
    );
    expect(columnOf(await screen('later'), 'st').reasons).toEqual(['not_granted']);
    await admin.query(setup);
    expect(columnOf(await screen('later'), 'st').cleared).toBe(true);
    await admin.query('DROP SERVER far CASCADE; DROP EXTENSION postgres_fdw');
    await owner.query(`DROP VIEW seen; DROP TABLE hard, below, above, hidden, parted, later, leak_log;
      DROP CAST (shade AS text); DROP FUNCTION leak(shade); DROP TYPE shade; DROP DOMAIN dom`);
  });

  it('does not call a function that differs from the script in body, settings, owner or rights', async () => {
    const facts = `${SCREENER}.column_facts(oid, smallint)`;
    const wordsFn = `${SCREENER}.column_words(oid, smallint)`;
    const changes: readonly (readonly [string, string])[] = [
      [
        'body',
        `CREATE OR REPLACE FUNCTION ${SCREENER}.column_words(p_table oid, p_column smallint) RETURNS text[]
        LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
        SET standard_conforming_strings = on SET quote_all_identifiers = off AS $$ BEGIN RETURN ARRAY['zqplanted']; END $$`,
      ],
      ['settings', `ALTER FUNCTION ${facts} RESET search_path`],
      ['volatility', `ALTER FUNCTION ${facts} VOLATILE`],
      ['caller rights', `ALTER FUNCTION ${facts} SECURITY INVOKER`],
      ['owner', `ALTER FUNCTION ${wordsFn} OWNER TO ${OWNER}`],
      ['rights of PUBLIC', `GRANT EXECUTE ON FUNCTION ${wordsFn} TO PUBLIC`],
      ['rights of another role', `GRANT EXECUTE ON FUNCTION ${wordsFn} TO ${OTHER}`],
      [
        'a third function',
        `CREATE FUNCTION ${SCREENER}.more() RETURNS int LANGUAGE sql AS 'SELECT 1'`,
      ],
      ['the role signs in', `ALTER ROLE ${SCREENER} LOGIN`],
      ['the role is a member', `GRANT ${OTHER} TO ${SCREENER}`],
    ];
    for (const [what, sql] of changes) {
      expect((await test()).screener, `before: ${what}`).toBe('ready');
      await admin.query(sql);
      const from = out.sql.length;
      expect((await test()).screener, what).toBe('changed');
      expect(await screen('intake'), what).toMatchObject({
        outcome: 'failed',
        code: 'screener_changed',
      });
      expect(
        out.sql.slice(from).some((sent) => /column_(facts|words)\(/.test(sent)),
        what,
      ).toBe(false);
      await admin.query(`DROP FUNCTION IF EXISTS ${SCREENER}.more(); DROP FUNCTION ${wordsFn}`);
      await admin.query(setup);
    }
    // The script refuses to adopt a schema that holds something else.
    await admin.query(`CREATE TABLE ${SCREENER}.mine (a int)`);
    await expect(admin.query(setup)).rejects.toThrow(/not the screener's own/);
    await admin.query('ROLLBACK').catch(() => undefined);
    await admin.query(`DROP TABLE ${SCREENER}.mine`);
    await admin.query(setup);
  });

  it('the second look may only block; absent, failing or odd answers are said and never pass', async () => {
    const seen: string[][][] = [];
    const looked = await screen(
      'intake',
      {},
      {
        secondLook: (columns, timeoutMs) => {
          seen.push(columns);
          // What is left of the screen's own time (SCREEN_TIME), never more.
          expect(timeoutMs).toBeGreaterThan(5_000);
          expect(timeoutMs).toBeLessThan(25_000);
          return Promise.resolve({
            status: 'done',
            blocked: columns.map((words) => words.includes('NEW')),
          });
        },
      },
    );
    // Words only, and only of the columns their shape cleared.
    expect(seen).toEqual([
      [
        ['HELD', 'NEW', 'SENT'],
        ['0', '1', '2', '3'],
      ],
    ]);
    expect(looked.second_look).toBe('done');
    expect(columnOf(looked, 'status')).toMatchObject({
      cleared: false,
      label: 'identifier',
      reasons: ['second_look'],
      words: ['HELD', 'NEW', 'SENT'],
    });
    expect(columnOf(looked, 'lvl').cleared).toBe(true);
    expect(columnOf(looked, 'ref1').cleared).toBe(false);
    const states = [
      [() => Promise.resolve({ status: 'not_available' as const }), 'not_available'],
      [() => Promise.reject(new Error('zqplanted')), 'failed'],
      [() => Promise.resolve({ status: 'done' as const, blocked: [] }), 'failed'],
    ] as const;
    for (const [secondLook, state] of states) {
      expect((await screen('intake', {}, { secondLook })).second_look).toBe(state);
    }
  });

  it('script 2 grants exactly the columns of the counts; every other column is refused', async () => {
    const of = counted();
    const sql = supportingDatabaseGrantSql(grantedColumns(of.counts), LOGIN);
    print('script 2', sql);
    await grant(of);
    const after = await rights(LOGIN);
    print('rights of the login after script 2', JSON.stringify(after, null, 1));
    expect(after.columns).toEqual([
      'intake.done SELECT',
      'intake.local_at SELECT',
      'intake.made_at SELECT',
      'intake.phase SELECT',
      'intake.status SELECT',
    ]);
    expect(after.tables).toEqual([]);
    await grant(of);
    expect(await rights(LOGIN)).toEqual(after);
    await asLogin(async (client) => {
      expect(await refused(client, 'SELECT status FROM intake LIMIT 1')).toBe('answered');
      for (const [name] of PLANTED) {
        expect(await refused(client, `SELECT ${name} FROM intake LIMIT 1`), name).toBe('42501');
        expect(
          await refused(client, `SELECT count(*) FROM intake WHERE ${name} IS NULL`),
          name,
        ).toBe('42501');
      }
      expect(await refused(client, 'SELECT * FROM people')).toBe('42501');
      expect(
        await refused(
          client,
          `SET SESSION CHARACTERISTICS AS TRANSACTION READ WRITE; COMMIT; UPDATE intake SET status = 'x'`,
        ),
      ).toBe('42501');
    });
    // A list with a column that is not there changes nothing at all.
    const wrong = [
      ...grantedColumns(of.counts),
      { schema: 'public', table: 'intake', column: 'gone' },
    ];
    await expect(admin.query(supportingDatabaseGrantSql(wrong, LOGIN))).rejects.toThrow(
      /there is no column/,
    );
    expect(await rights(LOGIN)).toEqual(after);
  });

  it('counts and ages equal a second query as the owner; no other value leaves', async () => {
    await owner.query(`INSERT INTO intake (id, status, made_at, phase, local_at) VALUES
      (${ROWS + 1}, 'zqplanted', now() - interval '200 days', NULL, NULL),
      (${ROWS + 2}, NULL, now() + interval '1 day', NULL, NULL), (${ROWS + 3}, '', now() + interval '1 day', NULL, NULL)`);
    const answer = await count('by-status');
    print('read.database_count as it leaves the gateway', JSON.stringify(answer, null, 1));
    const truth = await owner.query(`SELECT status, count(*)::int AS n,
      floor(extract(epoch FROM now() - min(made_at)))::int AS s FROM intake GROUP BY 1`);
    const of = (word: string): { n: number; s: number } =>
      truth.rows.find((row) => row.status === word);
    expect(answer.words).toEqual(
      ['HELD', 'NEW', 'SENT'].map((word) => ({
        count: of(word).n,
        capped: false,
        oldest: rowAge(of(word).s),
      })),
    );
    expect(answer.words?.[0]?.oldest).toMatchObject({ state: 'days', value: 41 });
    expect(answer.other).toEqual({ count: 1, capped: false, oldest: { state: 'over_90_days' } });
    expect(answer.empty).toEqual({ count: 2, capped: false, oldest: { state: 'not_trusted' } });
    expect(answer.from_copy).toBe(false);

    const done = await count('by-done');
    const yes = (await owner.query('SELECT count(*)::int AS n FROM intake WHERE done')).rows[0].n;
    expect(done.words).toEqual([
      { count: yes, capped: false },
      { count: ROWS - yes, capped: false },
    ]);
    expect(done.empty).toEqual({ count: 3, capped: false });

    const phase = await count('by-phase');
    const oldest = await owner.query(
      `SELECT phase, count(*)::int AS n, floor(extract(epoch FROM now() - (min(local_at) AT TIME ZONE 'UTC')))::int AS s FROM intake GROUP BY 1`,
    );
    expect(phase.words).toEqual(
      ['in progress', 'ready', 'waiting'].map((word) => {
        const row = oldest.rows.find((found) => found.phase === word);
        return { count: row.n, capped: false, oldest: rowAge(row.s) };
      }),
    );
    // Without its zone the age is not guessed.
    expect((await count('no-zone')).words?.[0]?.oldest).toEqual({ state: 'not_trusted' });
    await owner.query(`DELETE FROM intake WHERE id > ${ROWS}`);
  });

  it('the age of a time without a zone is the true one for every zone that is let through', async () => {
    // A row of 26 hours ago, written as the wall clock of the place showed it.
    const written = (wall: string) =>
      owner.query(
        `INSERT INTO intake (id, phase, local_at) VALUES (${ROWS + 1}, NULL, ${wall})
         ON CONFLICT (id) DO UPDATE SET local_at = excluded.local_at`,
      );
    const zoned = (time_zone: string) => ({
      counts: COUNTS.map((one) => (one.count_id === 'by-phase' ? { ...one, time_zone } : one)),
    });
    for (const zone of [
      'UTC',
      'America/New_York',
      'America/Argentina/Buenos_Aires',
      'Europe/Berlin',
      'Asia/Tokyo',
    ]) {
      await written(`(now() - interval '26 hours') AT TIME ZONE '${zone}'`);
      const { empty } = await count('by-phase', counted(zoned(zone)));
      print('age of a row of 26 hours ago', `${zone}: ${JSON.stringify(empty)}`);
      expect.soft(empty, zone).toEqual({
        count: 1,
        capped: false,
        oldest: { state: 'hours', value: 26 },
      });
    }
    // PostgreSQL reads an offset the other way round: the same row, written one hour east of
    // UTC, looks 24 hours old. So a config that holds one is refused, and nothing is counted.
    await written(`(now() - interval '26 hours') AT TIME ZONE 'UTC' + interval '1 hour'`);
    const read = await owner.query(
      `SELECT floor(extract(epoch FROM now() - (local_at AT TIME ZONE '+01')) / 3600)::int AS h
         FROM intake WHERE id = ${ROWS + 1}`,
    );
    expect(read.rows[0].h).toBe(24);
    for (const zone of ['+01', '-05:00', 'UTC+1', 'Etc/GMT+5', 'EST5EDT', 'CET', 'Europe/X+1']) {
      const wrong = { columns: COLUMNS, ...zoned(zone) };
      expect
        .soft(supportingDatabaseSchema.safeParse({ ...base, ...wrong }).success, zone)
        .toBe(false);
    }
    await owner.query(`DELETE FROM intake WHERE id > ${ROWS}`);
  });

  it('refuses a login that can do more than the list, also through PUBLIC, before any count', async () => {
    const cases: readonly (readonly [string, string, string, string, string | null])[] = [
      [
        'a column for the login',
        `GRANT SELECT (ref1) ON intake TO ${LOGIN}`,
        `REVOKE SELECT (ref1) ON intake FROM ${LOGIN}`,
        'other_column',
        'ref1',
      ],
      [
        'a column for PUBLIC',
        'GRANT SELECT (ref1) ON intake TO PUBLIC',
        'REVOKE SELECT (ref1) ON intake FROM PUBLIC',
        'other_column',
        'ref1',
      ],
      [
        'a table for PUBLIC',
        'GRANT SELECT ON people TO PUBLIC',
        'REVOKE SELECT ON people FROM PUBLIC',
        'other_table',
        null,
      ],
      [
        'a write right',
        `GRANT UPDATE (status) ON intake TO ${LOGIN}`,
        `REVOKE UPDATE (status) ON intake FROM ${LOGIN}`,
        'write_right',
        null,
      ],
      [
        'a role',
        `GRANT ${OTHER} TO ${LOGIN}`,
        `REVOKE ${OTHER} FROM ${LOGIN}`,
        'role_membership',
        null,
      ],
      [
        'row security passed over',
        `ALTER ROLE ${LOGIN} BYPASSRLS`,
        `ALTER ROLE ${LOGIN} NOBYPASSRLS`,
        'bypass_row_security',
        null,
      ],
      [
        'a function of the server',
        `GRANT EXECUTE ON FUNCTION pg_read_file(text) TO ${LOGIN}`,
        `REVOKE EXECUTE ON FUNCTION pg_read_file(text) FROM ${LOGIN}`,
        'function_right',
        null,
      ],
      [
        'a table of the server',
        `GRANT SELECT ON pg_statistic TO ${LOGIN}`,
        `REVOKE SELECT ON pg_statistic FROM ${LOGIN}`,
        'system_table',
        null,
      ],
      [
        'a large object',
        'SELECT lo_create(4711); GRANT SELECT ON LARGE OBJECT 4711 TO PUBLIC',
        'SELECT lo_unlink(4711)',
        'large_object',
        null,
      ],
    ];
    for (const [what, make, undo, kind, column] of cases) {
      expect((await count('by-status')).outcome, `before: ${what}`).toBe('ok');
      await admin.query(make);
      const from = out.sql.length;
      const wide = await count('by-status');
      expect(wide, what).toMatchObject({ outcome: 'login_too_wide', too_wide: [kind] });
      expect(wide.words, what).toBeUndefined();
      // The names are for an admin; an agent gets the kind alone.
      expect(wide.wide_names, what).toBeUndefined();
      const forAdmin = await test(counted());
      if (kind.startsWith('other') || kind === 'write_right') {
        expect(forAdmin.wide_names, what).toHaveLength(1);
        expect(forAdmin.wide_names?.[0]?.column, what).toBe(column);
      }
      expect(
        out.sql.slice(from).some((sent) => sent.includes('array_position')),
        what,
      ).toBe(false);
      await admin.query(undo);
      expect((await count('by-status')).outcome, `after: ${what}`).toBe('ok');
    }
    // An owner-rights function that PUBLIC may call is a fact, not a refusal.
    await owner.query(
      `CREATE FUNCTION peek() RETURNS text LANGUAGE sql SECURITY DEFINER AS 'SELECT min(who) FROM public.people'`,
    );
    expect(await test(counted())).toMatchObject({ outcome: 'ok', public_definer_functions: 1 });
    await owner.query('DROP FUNCTION peek()');
  });

  it('gives a code and no number when a count could be too low, and suspends a changed column', async () => {
    await owner.query('ALTER TABLE intake ENABLE ROW LEVEL SECURITY');
    // The control: PostgreSQL answers 0 without a word about it.
    await asLogin(async (client) => {
      expect((await client.query('SELECT count(status)::int AS n FROM intake')).rows[0].n).toBe(0);
    });
    const hidden = await count('by-status');
    expect(hidden).toMatchObject({ outcome: 'failed', code: 'row_security' });
    expect(hidden.words).toBeUndefined();
    await owner.query('ALTER TABLE intake DISABLE ROW LEVEL SECURITY');

    const changed = counted({
      columns: COLUMNS.map((c) =>
        c.column === 'status' ? { ...c, type: 'character varying(9)' } : c,
      ),
    });
    expect((await count('by-status', changed)).code).toBe('label_suspended');
    expect((await count('by-nothing')).code).toBe('not_confirmed');
    const noWords = counted({
      columns: COLUMNS.map((c) => (c.column === 'status' ? { ...c, words: undefined } : c)),
    });
    expect((await count('by-status', noWords)).code).toBe('not_confirmed');
    const gone = { count_id: 'gone', schema: 'public', table: 'gone', code_column: 'status' };
    expect(
      (
        await count(
          'gone',
          counted({
            columns: [...COLUMNS, labelled('gone', 'status', 'text', 'text', 'code', ['A'])],
            counts: [...COUNTS, gone],
          }),
        )
      ).code,
    ).toBe('table_missing');
    // Not granted yet: the second script has to run.
    await admin.query(`REVOKE SELECT (status) ON intake FROM ${LOGIN}`);
    expect((await count('by-status')).code).toBe('not_granted');
    await grant(counted());
  });

  it('a test says whether the counts could run: what is missing, gone or changed, as the count itself', async () => {
    await admin.query(`
      CREATE SCHEMA extra AUTHORIZATION ${OWNER};
      GRANT USAGE ON SCHEMA extra TO PUBLIC`);
    await owner.query(`
      CREATE TABLE extra.jobs (st text, kind text, made timestamptz, other text);
      INSERT INTO extra.jobs SELECT 'NEW', 'A', now(), 'x' FROM generate_series(1, 300);
      CREATE TABLE extra.small (st text);
      INSERT INTO extra.small SELECT 'NEW' FROM generate_series(1, 300)`);
    const code = (table: string, column: string) =>
      labelled(table, column, 'text', 'text', 'code', ['NEW', 'A'], 'extra');
    const of = database({
      columns: [
        code('jobs', 'st'),
        code('jobs', 'kind'),
        labelled('jobs', 'made', 'timestamp with time zone', 'time', 'time', undefined, 'extra'),
        code('small', 'st'),
      ],
      counts: [
        {
          count_id: 'one',
          schema: 'extra',
          table: 'jobs',
          code_column: 'st',
          time_column: 'made',
        },
        { count_id: 'two', schema: 'extra', table: 'jobs', code_column: 'kind' },
        { count_id: 'three', schema: 'extra', table: 'small', code_column: 'st' },
      ],
    });
    const table: [string, string, string, string][] = [];
    /** What the test says, and what each of the three counts then answers. */
    const said = async (
      name: string,
      over: Partial<SupportingDatabasesDeps> = {},
      asked = of,
    ): Promise<[string, string]> => {
      const answer = await test(asked, over);
      expect(answer.tested).toEqual(MARKS);
      const codes: string[] = [];
      for (const { count_id: id } of asked.counts) {
        const one = await count(id, asked, over);
        codes.push(one.code ?? 'numbers');
      }
      const words = answer.outcome === 'ok' ? answer.counts! : answer.outcome;
      table.push([name, words, codes.join(', '), (answer.too_wide ?? []).join(', ')]);
      // Never "ready" while a count is refused, and never a stop while all of them answer.
      expect(words === 'ready', name).toBe(codes.every((one) => one === 'numbers'));
      return [words, codes.join(' ')];
    };
    const rights = (text: string) => admin.query(text.replaceAll('LOGIN', LOGIN));
    const NONE = 'REVOKE ALL ON ALL TABLES IN SCHEMA extra FROM LOGIN';

    await admin.query(setup);
    expect(await said('script 2 not run')).toEqual([
      'not_granted',
      'not_granted not_granted not_granted',
    ]);
    // With no count nothing is missing.
    expect(await said('script 2 not run, no count', {}, database())).toEqual(['ready', '']);
    await rights('GRANT SELECT (st, kind) ON extra.jobs TO LOGIN');
    await rights('GRANT SELECT (st) ON extra.small TO LOGIN');
    expect(await said('all columns but the time column')).toEqual([
      'not_granted',
      'not_granted numbers numbers',
    ]);
    await grant(of);
    expect((await said('script 2 run'))[0]).toBe('ready');
    await rights('REVOKE USAGE ON SCHEMA extra FROM PUBLIC, LOGIN');
    expect((await said('no right on the schema'))[0]).toBe('not_granted');
    await rights('GRANT USAGE ON SCHEMA extra TO PUBLIC');
    expect((await said('the schema right through PUBLIC'))[0]).toBe('ready');

    // Through PUBLIC, exactly the listed columns: a right like any other.
    await rights(NONE);
    await rights('REVOKE SELECT (st) ON extra.small FROM LOGIN');
    await rights('REVOKE SELECT (st, kind, made) ON extra.jobs FROM LOGIN');
    expect((await said('taken back again'))[0]).toBe('not_granted');
    await rights('GRANT SELECT (st, kind, made) ON extra.jobs TO PUBLIC');
    await rights('GRANT SELECT (st) ON extra.small TO PUBLIC');
    expect((await said('the listed columns through PUBLIC'))[0]).toBe('ready');
    await rights('REVOKE SELECT (st, kind, made) ON extra.jobs FROM PUBLIC');
    await rights('REVOKE SELECT (st) ON extra.small FROM PUBLIC');
    // A whole table: more than the list when it has another column, and then that comes first.
    await grant(of);
    await rights('GRANT SELECT ON extra.jobs TO LOGIN');
    expect((await said('a right on the whole table with another column'))[0]).toBe(
      'login_too_wide',
    );
    await grant(of);
    await rights(
      'REVOKE SELECT (st) ON extra.small FROM LOGIN; GRANT SELECT ON extra.small TO LOGIN',
    );
    expect((await said('a right on a whole table of listed columns only'))[0]).toBe('ready');
    await rights('REVOKE SELECT (made) ON extra.jobs FROM LOGIN');
    await rights('GRANT SELECT (other) ON extra.jobs TO LOGIN');
    expect((await said('one right missing and one too many'))[0]).toBe('login_too_wide');
    await grant(of);

    // Something holds the table: its count cannot be planned, so the test does not call it ready,
    // as the count itself does not answer. What somebody has to act on is still said first.
    await owner.query('BEGIN; LOCK TABLE extra.small IN ACCESS EXCLUSIVE MODE');
    expect(await said('a table that is locked')).toEqual([
      'lock_timeout',
      'numbers numbers lock_timeout',
    ]);
    await rights('REVOKE SELECT (made) ON extra.jobs FROM LOGIN');
    expect((await said('locked, and a right missing elsewhere'))[0]).toBe('not_granted');
    await owner.query('ROLLBACK');
    await grant(of);
    expect((await said('the lock is gone'))[0]).toBe('ready');

    expect(
      (await said('a large table without an index', { countLimits: { wholeCountBytes: 1 } }))[0],
    ).toBe('needs_index');
    await owner.query('ALTER TABLE extra.small ENABLE ROW LEVEL SECURITY');
    expect((await said('row security'))[0]).toBe('row_security');
    await owner.query('ALTER TABLE extra.small DISABLE ROW LEVEL SECURITY');

    // Another type. Beside a missing right it comes first: the second script does not help it.
    await owner.query('ALTER TABLE extra.jobs ALTER COLUMN kind TYPE varchar(9)');
    expect((await said('a column of another type'))[0]).toBe('label_suspended');
    await rights('REVOKE SELECT (st) ON extra.small FROM LOGIN');
    expect((await said('another type, and a right missing elsewhere'))[0]).toBe('label_suspended');
    await owner.query('ALTER TABLE extra.jobs ALTER COLUMN kind TYPE text');
    await grant(of);
    expect((await said('the type is back'))[0]).toBe('ready');

    await owner.query('ALTER TABLE extra.jobs DROP COLUMN kind');
    expect(await said('a column dropped')).toEqual([
      'column_missing',
      'numbers column_missing numbers',
    ]);
    await expect(grant(of)).rejects.toThrow(/there is no column/);
    await owner.query('DROP TABLE extra.small');
    expect(await said('a table dropped, and a column of another')).toEqual([
      'table_missing',
      'numbers column_missing table_missing',
    ]);
    process.stdout.write(
      `[supporting] what a test says, PostgreSQL ${version}\n${table.map((one) => `  ${one.join(' | ')}`).join('\n')}\n`,
    );
    // No name in what the test answers: a code.
    expect(JSON.stringify(await test(of))).not.toMatch(/jobs|small|extra/);
    await admin.query('DROP SCHEMA extra CASCADE');
    await grant(counted());
  });

  it('a test and a screen name the marks and use the login of the config they began with', async () => {
    const other = { connection: MARKS.columns, columns: MARKS.connection };
    const before = database({ credentials: { enc: 'AAAA', ct: 'AAAA' } });
    const opened: string[] = [];
    const from = service(before, {
      login: (one) => {
        opened.push(one.credentials.enc);
        // The next config comes while the question runs.
        from.configure([database({ marks: other, credentials: { enc: 'BBBB', ct: 'BBBB' } })]);
        return Promise.resolve({ user: LOGIN, password: PASSWORD, host, port, database: DB });
      },
    });
    const admins = { admin: true };
    const first = await ask<DatabaseTestResult>(from, 'read.database_test', admins);
    expect([first.tested, opened]).toEqual([MARKS, ['AAAA']]);
    const next = await ask<DatabaseTestResult>(from, 'read.database_test', admins);
    expect([next.tested, opened]).toEqual([other, ['AAAA', 'BBBB']]);
    // A failure names them too: it is about that connection and no other.
    const failed = await test(database(), { login: () => Promise.resolve(undefined) });
    expect(failed).toMatchObject({ outcome: 'failed', code: 'no_login', tested: MARKS });
    expect((await screen('intake')).tested).toEqual(MARKS);
    // Not for anybody who is not the admin that asked.
    const agent = await ask<DatabaseTestResult>(service(before), 'read.database_test', {}, 'agent');
    expect(agent.tested).toBeUndefined();
  });

  it('refuses a count of a column that began to take different words as equal after the screen, and asks for no index', async () => {
    await owner.query(`
      CREATE COLLATION folds_later (provider = icu, locale = 'und-u-ks-level2', deterministic = false);
      CREATE TABLE turned (st text);
      INSERT INTO turned SELECT CASE WHEN g <= 300 THEN 'NEW' ELSE 'new' END FROM generate_series(1, 340) g;
      CREATE INDEX ON turned (st)`);
    const of = database({
      columns: [labelled('turned', 'st', 'text', 'text', 'code', ['NEW', 'new'])],
      counts: [{ count_id: 'turned', schema: 'public', table: 'turned', code_column: 'st' }],
    });
    const large = { countLimits: { wholeCountBytes: 1 } };
    await admin.query(setup);
    await grant(of);
    expect((await count('turned', of)).words?.map((word) => word.count)).toEqual([300, 40]);
    expect((await count('turned', of, large)).words?.map((word) => word.count)).toEqual([300, 40]);

    // The type is still `text`, and the index is still there and starts with the column.
    await owner.query('ALTER TABLE turned ALTER COLUMN st TYPE text COLLATE folds_later');
    const truth = await owner.query(`SELECT count(*)::int AS n FROM turned WHERE st = 'NEW'`);
    expect(truth.rows[0].n).toBe(340);
    for (const over of [{}, large]) {
      const answer = await count('turned', of, over);
      expect(answer).toMatchObject({ outcome: 'failed', code: 'label_suspended' });
      expect(answer.words).toBeUndefined();
    }
    // A new screen blocks it by the column itself, with no rule on it.
    expect(columnOf(await screen('turned', {}, {}, of), 'st')).toMatchObject({
      cleared: false,
      reasons: ['folds_words'],
    });
    await owner.query('DROP TABLE turned; DROP COLLATION folds_later');
    await grant(counted());
  });

  it('a larger table needs an index that starts with the code column, and is counted word by word', async () => {
    const small = { countLimits: { wholeCountBytes: 1 } };
    expect((await count('by-status', counted(), small)).code).toBe('needs_index');
    await owner.query(
      `CREATE INDEX part ON intake (status) WHERE status = 'NEW'; CREATE INDEX second ON intake (lvl, status)`,
    );
    expect((await count('by-status', counted(), small)).code).toBe('needs_index');
    await owner.query(
      'CREATE INDEX good ON intake (status, id); CREATE INDEX good2 ON intake (phase); ANALYZE intake',
    );
    const from = out.sql.length;
    const answer = await count('by-status', counted(), small);
    const whole = await count('by-status');
    expect(answer.words).toEqual(
      whole.words?.map((group) => ({ count: group.count, capped: false })),
    );
    expect(answer.other).toBeNull();
    expect(answer.empty).toEqual({ count: 0, capped: false });
    expect(out.sql.slice(from).some((sql) => sql.includes('LIMIT 50000'))).toBe(true);
    expect((await count('by-phase', counted(), small)).words?.map((group) => group.count)).toEqual(
      (await count('by-phase')).words?.map((group) => group.count),
    );
    const plan = await owner.query({
      text: `EXPLAIN ${wordCountSql('public.intake', { quoted: 'status', kind: 'text' }).replace('$1', "'NEW'")}`,
    });
    expect(JSON.stringify(plan.rows)).toMatch(/Index/);
    await owner.query('DROP INDEX part, second, good, good2');
  });

  it('answers the same count from memory for a minute, and busy or a lock with a code', async () => {
    const one = service(counted());
    const first = await ask<DatabaseCountResult>(one, 'read.database_count', {
      count_id: 'by-status',
    });
    const from = out.sql.length;
    const again = await ask<DatabaseCountResult>(one, 'read.database_count', {
      count_id: 'by-status',
    });
    expect(again).toMatchObject({ words: first.words, memory_age_s: 0 });
    expect(first.memory_age_s).toBeUndefined();
    expect(out.sql.length).toBe(from);
    // Another config asks again; so does another count.
    one.configure([counted({ columns: [...COLUMNS].reverse() })]);
    expect(
      (await ask<DatabaseCountResult>(one, 'read.database_count', { count_id: 'by-status' }))
        .memory_age_s,
    ).toBeUndefined();

    // Two questions at once: one connection, the other is told so.
    const two = service(counted());
    const both = await Promise.all([
      ask<DatabaseTestResult>(two, 'read.database_test'),
      ask<DatabaseTestResult>(two, 'read.database_test'),
    ]);
    expect(both.map((answer) => answer.code)).toEqual([undefined, 'busy']);

    // A lock on the table ends within the lock limit; a waiting session makes it busy.
    const locker = await connect(adminUrl.username, decodeURIComponent(adminUrl.password));
    const waiter = await connect(adminUrl.username, decodeURIComponent(adminUrl.password));
    try {
      await locker.query('BEGIN; LOCK TABLE intake IN ACCESS EXCLUSIVE MODE');
      const started = performance.now();
      expect(await count('by-status')).toMatchObject({
        outcome: 'failed',
        code: 'lock_timeout',
        sqlstate: '55P03',
      });
      expect(performance.now() - started).toBeLessThan(4_000);
      const waiting = waiter.query('SELECT count(*) FROM people, intake');
      await vi.waitFor(async () => {
        const blocked = await server.query(
          `SELECT count(*)::int AS n FROM pg_locks l JOIN pg_stat_activity a USING (pid) WHERE NOT l.granted AND a.datname = $1`,
          [DB],
        );
        expect(blocked.rows[0].n).toBe(1);
      });
      expect((await screen('people', {}, {}, counted())).code).toBe('busy');
      await locker.query('ROLLBACK');
      await waiting;
    } finally {
      await locker.end();
      await waiter.end();
    }
    expect((await count('by-status')).outcome).toBe('ok');
  });

  it('counts the same word by word as in one pass, for every type a code column can have', async () => {
    // The class: a cast of the word that changes it. `character` without a length is one letter,
    // so NEW became N, and ERR was told as 0. N is planted to catch that.
    await owner.query(`
      CREATE TYPE made_up_phase AS ENUM ('NEW', 'N', 'ERR');
      CREATE TABLE kinds (
        c3 character(3), c1 character(1), v3 varchar(3), vn varchar, t text, i2 smallint,
        i4 integer, i8 bigint, b boolean, e made_up_phase);
      INSERT INTO kinds
      SELECT w, left(w, 1), w, w, w, n, n, n, n = 1, w::made_up_phase
        FROM (VALUES ('NEW', 1, 300), ('N', 2, 40), ('ERR', 3, 7)) AS v (w, n, times),
             generate_series(1, v.times);
      INSERT INTO kinds (c3, c1, v3, vn, t)
      SELECT x, x, x, x, x FROM (VALUES (''), (NULL)) AS v (x), generate_series(1, 5);`);
    const names = ['c3', 'c1', 'v3', 'vn', 't', 'i2', 'i4', 'i8', 'b', 'e'];
    for (const name of names) await owner.query(`CREATE INDEX ON kinds (${name})`);
    await owner.query('ANALYZE kinds');
    const word = ['NEW', 'N', 'ERR'];
    const number = ['1', '2', '3'];
    const typed: Record<string, [string, string, string[] | undefined]> = {
      c3: ['character(3)', 'text', word],
      c1: ['character(1)', 'text', ['N', 'E', 'X']],
      v3: ['character varying(3)', 'text', word],
      vn: ['character varying', 'text', word],
      t: ['text', 'text', word],
      i2: ['smallint', 'whole_number', number],
      i4: ['integer', 'whole_number', number],
      i8: ['bigint', 'whole_number', number],
      b: ['boolean', 'yes_no', undefined],
      e: ['public.made_up_phase', 'enumeration', word],
    };
    const of = database({
      columns: names.map((name) => {
        const [type, kind, words] = typed[name]!;
        return labelled('kinds', name, type, kind, words === undefined ? 'safe' : 'code', words);
      }),
      counts: names.map((name) => ({
        count_id: name,
        schema: 'public',
        table: 'kinds',
        code_column: name,
      })),
    });
    await grant(of);
    const expected: Record<string, number[]> = { c1: [340, 7, 0], b: [300, 47] };
    for (const name of names) {
      const whole = await count(name, of);
      const large = await count(name, of, { countLimits: { wholeCountBytes: 1 } });
      expect(whole.outcome, `${name}: ${JSON.stringify(whole)}`).toBe('ok');
      expect(large.outcome, `${name}: ${JSON.stringify(large)}`).toBe('ok');
      const numbers = expected[name] ?? [300, 40, 7];
      expect(
        whole.words?.map((group) => group.count),
        name,
      ).toEqual(numbers);
      expect(
        large.words?.map((group) => group.count),
        name,
      ).toEqual(numbers);
      expect(large.empty?.count, name).toBe(whole.empty?.count);
      expect(large.empty?.count, name).toBe(10);
    }
    // And through the index: the padded column is not read whole.
    const plan = await owner.query(
      `EXPLAIN ${wordCountSql('public.kinds', { quoted: 'c3', kind: 'text' }).replace('$1', "'ERR'")}`,
    );
    expect(JSON.stringify(plan.rows)).toMatch(/Index/);
    await owner.query('DROP TABLE kinds; DROP TYPE made_up_phase');
    await grant(counted());
  });

  /**
   * Every case of the table against one database: the gateway's screen, the function asked by
   * the login itself, and for each cleared column Fivo's count beside the owner's own query.
   */
  const judgeRuleCases = async (
    db: string,
    cases: readonly RuleCase[],
  ): Promise<{ verdicts: string[]; rules: string[]; counts: string[]; wrong: string[] }> => {
    const over = {
      login: () => Promise.resolve({ user: LOGIN, password: PASSWORD, host, port, database: db }),
    };
    const on = await connect(adminUrl.username, decodeURIComponent(adminUrl.password), db);
    const out = { verdicts: [] as string[], rules: [] as string[], counts: [] as string[] };
    const wrong: string[] = [];
    try {
      const at = `FROM pg_catalog.pg_attribute a WHERE a.attrelid = $1::regclass AND a.attname = $2`;
      const direct = new Map<RuleCase, string[] | null>();
      const login = await connect(LOGIN, PASSWORD, db);
      try {
        for (const one of cases) {
          const { rows } = await login.query(
            `SELECT ${SCREENER}.column_words(a.attrelid, a.attnum) AS w ${at}`,
            [`public.${one.table ?? 'ruled'}`, one.column],
          );
          direct.set(one, rows[0].w as string[] | null);
        }
      } finally {
        await login.end();
      }
      // A restored database brings the columns of script 2 with it: the list is empty again first.
      await on.query(supportingDatabaseGrantSql([], LOGIN).replaceAll('fivo_screener', SCREENER));
      const screened = new Map<string, DatabaseScreenResult>();
      for (const table of ruleCaseTables(cases)) {
        screened.set(table, await screen(table, {}, over, database({ database: db })));
      }
      const seen = (one: RuleCase): ScreenedColumn =>
        columnOf(screened.get(one.table ?? 'ruled') as DatabaseScreenResult, one.column);
      for (const one of cases) {
        const table = one.table ?? 'ruled';
        const name = `${table}.${one.column}`.padEnd(20);
        const column = seen(one);
        const verdict = `${name} ${column.cleared ? 'cleared' : 'BLOCKED'} ${column.reasons.join('+').padEnd(16)} gateway ${JSON.stringify(column.words ?? null)} function ${JSON.stringify(direct.get(one))}`;
        out.verdicts.push(verdict);
        const { rows } = await on.query(
          `SELECT string_agg(pg_get_constraintdef(k.oid), ' ; ' ORDER BY pg_get_constraintdef(k.oid)) AS d
            FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_attribute a ON a.attrelid = k.conrelid
              AND (a.attnum = ANY (k.conkey) OR 0 = ANY (k.conkey))
            WHERE k.contype = 'c' AND a.attrelid = $1::regclass AND a.attname = $2`,
          [`public.${table}`, one.column],
        );
        out.rules.push(`${name} ${one.type.padEnd(26)} ${String(rows[0].d ?? '(no rule here)')}`);
        const words = one.words === undefined ? null : [...one.words];
        const right =
          column.reasons.join('+') === one.verdict &&
          column.cleared === (words !== null) &&
          JSON.stringify(column.words ?? null) === JSON.stringify(words) &&
          // The function decides the same by itself.
          JSON.stringify(direct.get(one)) === JSON.stringify(words);
        if (!right) wrong.push(`${verdict}   EXPECTED ${one.verdict} ${JSON.stringify(words)}`);
      }
      // For every cleared column Fivo's count equals the owner's own query, whole and by word.
      const cleared = cases.filter((one) => seen(one).cleared);
      for (let from = 0; from < cleared.length; from += 12) {
        const part = cleared.slice(from, from + 12);
        const of = database({
          database: db,
          columns: part.map((one) => {
            const { type, kind, label, words } = seen(one);
            return labelled(one.table ?? 'ruled', one.column, type, kind, label, words);
          }),
          counts: part.map((one, i) => ({
            count_id: `c${from + i}`,
            schema: 'public',
            table: one.table ?? 'ruled',
            code_column: one.column,
          })),
        });
        await on.query(
          supportingDatabaseGrantSql(grantedColumns(of.counts), LOGIN).replaceAll(
            'fivo_screener',
            SCREENER,
          ),
        );
        for (const [i, one] of part.entries()) {
          const small = await count(`c${from + i}`, of, over);
          const large = await count(`c${from + i}`, of, {
            ...over,
            countLimits: { wholeCountBytes: 1 },
          });
          const all = (
            await on.query(`SELECT count(*)::int AS n FROM public.${one.table ?? 'ruled'}`)
          ).rows[0].n as number;
          let sum = 0;
          for (const [w, word] of (seen(one).words ?? []).entries()) {
            const truth = (
              await on.query(
                `SELECT count(*)::int AS n FROM public.${one.table ?? 'ruled'}
                  WHERE ${q(one.column)} = '${word.replaceAll("'", "''")}'`,
              )
            ).rows[0].n as number;
            sum += truth;
            const got = [small.words?.[w]?.count, large.words?.[w]?.count];
            const line = `${`${one.table ?? 'ruled'}.${one.column}`.padEnd(20)} [${word}] owner ${truth}, whole ${got[0]}, by word ${got[1]}`;
            out.counts.push(line);
            if (got.some((n) => n !== truth)) wrong.push(line);
          }
          // Every row is under one of the words: nothing is counted as another value.
          if (small.other?.count !== 0 || sum !== all || small.code !== undefined) {
            wrong.push(
              `${one.column}: ${all} rows, ${sum} under its words, ${JSON.stringify(small)}`,
            );
          }
        }
      }
    } finally {
      await on.end();
    }
    return { ...out, wrong };
  };

  it('reads a check rule in full or blocks its column: one table of cases for the function and the gateway, before and after a restore', async () => {
    // The class: what Fivo did not understand passed. A rule in a form it did not know was "no
    // rule", and the sample cleared the column. Now a text column is cleared only when every
    // rule that names it is read from its first letter to its last.
    const cases = RULE_CASES.filter(
      (one) => (one.from ?? 0) <= version && version < (one.below ?? Infinity),
    );
    await owner.query(RULE_CASES_BEFORE);
    await owner.query(ruleCasesSql(cases));
    await admin.query(setup);
    const before = await judgeRuleCases(DB, cases);
    print(`the rules as PostgreSQL ${version} prints them`, before.rules.join('\n'));
    print('the case table: verdict and words, gateway and function', before.verdicts.join('\n'));
    print('Fivo’s count beside the owner’s own query', before.counts.join('\n'));
    expect(before.wrong).toEqual([]);

    // The login's own session settings change how PostgreSQL prints a rule to the gateway
    // (a backslash twice, every name in quotes). The function has its own. Still the same.
    await server.query(`ALTER ROLE ${LOGIN} SET standard_conforming_strings = off`);
    await server.query(`ALTER ROLE ${LOGIN} SET quote_all_identifiers = on`);
    try {
      const odd = await judgeRuleCases(DB, cases);
      expect(odd.wrong).toEqual([]);
      expect(odd.verdicts).toEqual(before.verdicts);
      expect(odd.counts).toEqual(before.counts);
    } finally {
      await server.query(`ALTER ROLE ${LOGIN} RESET standard_conforming_strings`);
      await server.query(`ALTER ROLE ${LOGIN} RESET quote_all_identifiers`);
    }

    // After a real pg_dump and restore, and once more: the same verdicts and the same words.
    // The container is named by hand (docker); CI has no pg_dump of the server's version.
    const container = process.env.SUPPORTING_DB_RESTORE_IN;
    if (container !== undefined) {
      const user = adminUrl.username;
      let from = DB;
      let printed = before.rules;
      for (const copy of [`${DB}_r1`, `${DB}_r2`]) {
        execFileSync('docker', [
          'exec',
          container,
          'sh',
          '-c',
          `createdb -U ${user} ${copy} && pg_dump -U ${user} ${from} | psql -q -v ON_ERROR_STOP=1 -U ${user} ${copy}`,
        ]);
        try {
          const after = await judgeRuleCases(copy, cases);
          print(
            `after pg_dump of ${from} and restore: rules printed in another form`,
            after.rules.filter((line, i) => line !== printed[i]).join('\n') || '(none)',
          );
          print(`after restore into ${copy}: verdict and words`, after.verdicts.join('\n'));
          print(`after restore into ${copy}: counts`, after.counts.join('\n'));
          expect(after.wrong).toEqual([]);
          expect(after.verdicts).toEqual(before.verdicts);
          expect(after.counts).toEqual(before.counts);
          printed = after.rules;
        } finally {
          if (from !== DB) await server.query(`DROP DATABASE IF EXISTS ${from} WITH (FORCE)`);
          from = copy;
        }
      }
      await server.query(`DROP DATABASE IF EXISTS ${from} WITH (FORCE)`);
    }
    await owner.query(`DROP TABLE ${ruleCaseTables(cases).join(', ')} CASCADE`);
    await owner.query(RULE_CASES_AFTER);
    await grant(counted());
  }, 600_000);

  /** Every column of the split cases: the gateway's one reason, and the function by itself. */
  const judgeSplitCases = async (db: string): Promise<{ lines: string[]; wrong: string[] }> => {
    const lines: string[] = [];
    const wrong: string[] = [];
    const on = await connect(adminUrl.username, decodeURIComponent(adminUrl.password), db);
    const login = await connect(LOGIN, PASSWORD, db);
    try {
      await on.query(supportingDatabaseGrantSql([], LOGIN).replaceAll('fivo_screener', SCREENER));
      const over: Partial<SupportingDatabasesDeps> = {
        login: () => Promise.resolve({ user: LOGIN, password: PASSWORD, host, port, database: db }),
      };
      for (const [table, columns] of Object.entries(SPLIT_CASES)) {
        const screened = await screen(table, {}, over, database({ database: db }));
        if (screened.columns === undefined) {
          wrong.push(`${table} not screened: ${screened.code}`);
          continue;
        }
        for (const [name, reason] of Object.entries(columns)) {
          const column = columnOf(screened, name);
          const asked = (
            await login.query(
              `SELECT ${SCREENER}.column_words(a.attrelid, a.attnum) AS words, f.*
                FROM pg_attribute a, LATERAL ${SCREENER}.column_facts(a.attrelid, a.attnum) f
                WHERE a.attrelid = $1::regclass AND a.attname = $2`,
              [`public.${table}`, name],
            )
          ).rows[0] as { words: string[] | null; state: number; rows_seen: number | null };
          const line = `${`${table}.${name}`.padEnd(24)} ${column.cleared ? 'cleared' : 'BLOCKED'} ${column.reasons.join('+').padEnd(16)} gateway ${JSON.stringify(column.words ?? null)} function ${JSON.stringify(asked.words)} state ${asked.state}`;
          lines.push(line);
          const withWords = WORD_REASONS.includes(reason);
          const split = reason === 'split_table';
          const right =
            column.reasons.join('+') === reason &&
            column.cleared === (withWords || PLAIN_REASONS.includes(reason)) &&
            (column.words !== undefined) === withWords &&
            JSON.stringify(column.words ?? null) === JSON.stringify(asked.words) &&
            (asked.state === 6) === split &&
            // No row of a split table is looked at, by either side.
            (!split || (asked.rows_seen === null && column.facts === undefined));
          if (!right) wrong.push(`${line}   EXPECTED ${reason}`);
        }
      }
    } finally {
      await on.end();
      await login.end();
    }
    return { lines, wrong };
  };

  it('clears no column of a split table, none tied to one and none computed from another: the function and the gateway, before and after a restore', async () => {
    await admin.query(`CREATE EXTENSION postgres_fdw; CREATE SERVER far FOREIGN DATA WRAPPER postgres_fdw;
      GRANT USAGE ON FOREIGN SERVER far TO ${OWNER}`);
    await owner.query(SPLIT_CASES_SQL);
    await admin.query(setup);
    await admin.query(`REVOKE ALL ON sp_shut, sp_shut_1 FROM ${SCREENER}`);
    const before = await judgeSplitCases(DB);
    print(
      `split tables and computed columns, PostgreSQL ${version}`,
      [...before.lines, ...before.wrong].join('\n'),
    );
    expect(before.wrong).toEqual([]);
    const container = process.env.SUPPORTING_DB_RESTORE_IN;
    if (container !== undefined) {
      const copy = `${DB}_r1`;
      execFileSync('docker', [
        'exec',
        container,
        'sh',
        '-c',
        `createdb -U ${adminUrl.username} ${copy} && pg_dump -U ${adminUrl.username} ${DB} | psql -q -v ON_ERROR_STOP=1 -U ${adminUrl.username} ${copy}`,
      ]);
      const after = await judgeSplitCases(copy);
      expect(after.wrong).toEqual([]);
      expect(after.lines).toEqual(before.lines);
      print('after pg_dump and restore', `${after.lines.length} columns, the same lines`);
      await server.query(`DROP DATABASE ${copy} WITH (FORCE)`);
    }
    await owner.query(SPLIT_CASE_DROP);
    await admin.query('DROP SERVER far CASCADE; DROP EXTENSION postgres_fdw');
    await grant(counted());
  }, 300_000);

  /** What the test of the connection says, and what the one count says: the same, small and large. */
  const bothSay = async (of: SupportingDatabase): Promise<string> => {
    const said: string[] = [];
    for (const over of [{}, { countLimits: { wholeCountBytes: 1 } }]) {
      said.push((await test(of, over)).counts ?? 'none');
      const one = await count(of.counts[0]!.count_id, of, over);
      if (one.code !== undefined) expect(one.words).toBeUndefined();
      said.push(one.sqlstate ?? one.code ?? 'ready');
    }
    return [...new Set(said)].join(' | ');
  };

  it('a table that became split after the screen stops its count and the test, before a right, row security or an index', async () => {
    await owner.query(`
      CREATE TABLE sl_jobs (st text, k integer);
      INSERT INTO sl_jobs SELECT (ARRAY['UP','DOWN'])[1 + g % 2], g FROM generate_series(1, 400) g;
      CREATE INDEX ON sl_jobs (st)`);
    const of = database({
      columns: [labelled('sl_jobs', 'st', 'text', 'text', 'code', ['DOWN', 'UP'])],
      counts: [{ count_id: 'sl', schema: 'public', table: 'sl_jobs', code_column: 'st' }],
    });
    await admin.query(setup);
    await grant(of);
    expect(await bothSay(of)).toBe('ready');

    await owner.query(`CREATE TABLE sl_below () INHERITS (sl_jobs)`);
    expect(await bothSay(of), 'a table below').toBe('split_table');
    await owner.query('ALTER TABLE sl_below NO INHERIT sl_jobs');
    expect(await bothSay(of), 'taken out: relhassubclass is stale').toBe('ready');
    await owner.query(`CREATE TABLE sl_above (st text, k integer);
      ALTER TABLE sl_jobs INHERIT sl_above`);
    expect(await bothSay(of), 'a table above').toBe('split_table');
    await owner.query(`ALTER TABLE sl_jobs NO INHERIT sl_above`);

    await owner.query(`CREATE TABLE sl_whole (st text, k integer) PARTITION BY LIST (k);
      ALTER TABLE sl_whole ATTACH PARTITION sl_jobs DEFAULT`);
    expect(await bothSay(of), 'attached as a part').toBe('split_table');
    // Nothing the second script or an index could help with is said in its place.
    await admin.query(`REVOKE ALL ON sl_jobs FROM ${LOGIN};
      REVOKE SELECT (st) ON sl_jobs FROM ${LOGIN}`);
    await owner.query('ALTER TABLE sl_jobs ENABLE ROW LEVEL SECURITY; DROP INDEX sl_jobs_st_idx');
    expect(await bothSay(of), 'and no right, row security, no index').toBe('split_table');
    await owner.query(`ALTER TABLE sl_whole DETACH PARTITION sl_jobs;
      ALTER TABLE sl_jobs DISABLE ROW LEVEL SECURITY; CREATE INDEX ON sl_jobs (st)`);
    await grant(of);
    expect(await bothSay(of), 'detached').toBe('ready');

    // A divided table whose parts have the index and whose top has none: no index is asked for.
    await owner.query(`ALTER TABLE sl_jobs RENAME TO sl_part;
      ALTER TABLE sl_whole RENAME TO sl_jobs; ALTER TABLE sl_jobs ATTACH PARTITION sl_part DEFAULT`);
    await grant(of);
    expect(await bothSay(of), 'divided, the index on the part alone').toBe('split_table');
    await owner.query('DROP TABLE sl_jobs, sl_below, sl_above CASCADE');
    await grant(counted());
  });

  it('a count and the test refuse an enumeration whose words changed after the screen, small and large', async () => {
    const many = Array.from(
      { length: 40 },
      (_, i) => `W${String.fromCharCode(65 + (i % 26))}${i < 26 ? 'X' : 'Y'}`,
    );
    const list = (labels: readonly string[]): string => labels.map((one) => `'${one}'`).join(', ');
    await owner.query(`
      CREATE TYPE en_few AS ENUM (${list(['NEW', 'SENT', 'HELD'])});
      CREATE TYPE en_many AS ENUM (${list(many)});
      CREATE TABLE en_jobs (few en_few, many en_many);
      INSERT INTO en_jobs SELECT (ARRAY['NEW','SENT'])[1 + g % 2]::en_few,
        (ARRAY['${many[0]}','${many[30]}','${many[2]}'])[1 + g % 3]::en_many FROM generate_series(1, 600) g;
      CREATE INDEX ON en_jobs (few); CREATE INDEX ON en_jobs (many)`);
    await admin.query(setup);
    // The words as the screen gives them: all labels of a short one, the sample's of a long one.
    const screened = await screen('en_jobs');
    expect(columnOf(screened, 'few')).toMatchObject({
      reasons: ['enumeration'],
      words: ['HELD', 'NEW', 'SENT'],
    });
    const sampled = [many[0], many[30], many[2]].sort() as string[];
    expect(columnOf(screened, 'many')).toMatchObject({ reasons: ['shape'], words: sampled });
    const of = (column: 'few' | 'many'): SupportingDatabase => {
      const { type, kind, label, words } = columnOf(screened, column);
      return database({
        columns: [labelled('en_jobs', column, type, kind, label, words)],
        counts: [{ count_id: column, schema: 'public', table: 'en_jobs', code_column: column }],
      });
    };
    /** The type made anew with these labels, under its old name. */
    const remake = (column: 'few' | 'many', labels: readonly string[]) =>
      owner.query(`ALTER TYPE en_${column} RENAME TO en_old;
        CREATE TYPE en_${column} AS ENUM (${list(labels)});
        ALTER TABLE en_jobs ALTER COLUMN ${column} TYPE en_${column} USING concat(${column})::en_${column};
        DROP TYPE en_old`);
    const from = received.length;
    const few = of('few');
    await grant(few);
    expect(await bothSay(few)).toBe('ready');
    await remake('few', ['HELD', 'SENT', 'NEW']);
    expect(await bothSay(few), 'another order').toBe('ready');
    await owner.query(`ALTER TYPE en_few RENAME VALUE 'NEW' TO 'ZQRENAMED'`);
    expect(await bothSay(few), 'renamed').toBe('label_suspended');
    await owner.query(`ALTER TYPE en_few RENAME VALUE 'ZQRENAMED' TO 'NEW'`);
    expect(await bothSay(few), 'named back').toBe('ready');
    await owner.query(`ALTER TYPE en_few ADD VALUE 'ZQADDED'`);
    expect(await bothSay(few), 'added').toBe('label_suspended');
    await remake('few', ['NEW', 'SENT']);
    expect(await bothSay(few), 'taken away').toBe('label_suspended');

    const long = of('many');
    await grant(long);
    expect(await bothSay(long)).toBe('ready');
    await owner.query(`ALTER TYPE en_many RENAME VALUE '${many[5]}' TO 'ZQOTHER'`);
    await owner.query(`ALTER TYPE en_many ADD VALUE 'ZQADDED'`);
    expect(await bothSay(long), 'a label that is no confirmed word').toBe('ready');
    await owner.query(`ALTER TYPE en_many RENAME VALUE '${many[2]}' TO 'ZQRENAMED'`);
    expect(await bothSay(long), 'a confirmed word renamed').toBe('label_suspended');
    await remake('many', [...sampled, 'ZQRENAMED']);
    expect(await bothSay(long), 'short now: a screen would give all labels').toBe(
      'label_suspended',
    );
    // The comparison is made in the database: no label came to the gateway for it.
    expect(received.slice(from).join('\n')).not.toMatch(/ZQ(RENAMED|ADDED|OTHER)/);
    expect([...out.answers, ...out.logs].join('\n')).not.toMatch(/ZQ(RENAMED|ADDED|OTHER)/);
    await owner.query('DROP TABLE en_jobs; DROP TYPE en_few, en_many');
    await grant(counted());
  });

  it('the test plans what the count runs: a type of another schema counts, and what PostgreSQL refuses is never ready', async () => {
    // Gate round 5: the word was cast to the type by its name, which needs USAGE on the type's
    // schema. The test said ready, the count was refused, and the second script never helped.
    await admin.query(`CREATE SCHEMA far_types AUTHORIZATION ${OWNER}`);
    await owner.query(`
      CREATE TYPE far_types.level AS ENUM ('LOW', 'HIGH');
      CREATE TABLE far_jobs (lv far_types.level, seen timestamp DEFAULT (now() AT TIME ZONE 'utc'));
      INSERT INTO far_jobs SELECT (ARRAY['LOW','HIGH','HIGH'])[1 + g % 3]::far_types.level
        FROM generate_series(1, 600) g;
      CREATE INDEX ON far_jobs (lv)`);
    const of = (zone?: string): SupportingDatabase =>
      database({
        columns: [
          labelled('far_jobs', 'lv', 'far_types.level', 'enumeration', 'code', ['HIGH', 'LOW']),
          labelled('far_jobs', 'seen', 'timestamp without time zone', 'time_without_zone', 'time'),
        ],
        counts: [
          {
            count_id: 'far',
            schema: 'public',
            table: 'far_jobs',
            code_column: 'lv',
            ...(zone === undefined ? {} : { time_column: 'seen', time_zone: zone }),
          },
        ],
      });
    const large = { countLimits: { wholeCountBytes: 1 } };
    await admin.query(setup);
    await grant(of());
    const usage = await asLogin((client) =>
      client.query(`SELECT has_schema_privilege('far_types', 'USAGE') AS may`),
    );
    expect(usage.rows[0].may).toBe(false);
    expect(await bothSay(of())).toBe('ready');
    for (const over of [{}, large]) {
      const answer = await count('far', of(), over);
      expect(answer.words?.map((group) => group.count)).toEqual([400, 200]);
    }

    // Every statement of the count is one the test had planned, with nothing beside it.
    for (const over of [{}, large]) {
      const statements = async (run: () => Promise<unknown>): Promise<string[]> => {
        const from = out.sql.length;
        await run();
        return out.sql.slice(from).filter((sql) => /public\.far_jobs|far_jobs AS x/.test(sql));
      };
      const planned = await statements(() => test(of(), over));
      const run = await statements(() => count('far', of(), over));
      expect(run.length).toBeGreaterThan(0);
      expect(planned).toEqual(run.map((sql) => `EXPLAIN (COSTS OFF) ${sql}`));
    }

    // A time zone this server does not know: the test says so, as the count does.
    await grant(of('America/New_York'));
    expect((await test(of('America/New_York'))).counts).toBe('ready');
    expect((await count('far', of('America/New_York'))).outcome).toBe('ok');
    expect((await test(of('America/Zqnowhere'))).counts).toBe('count_refused');
    expect(await count('far', of('America/Zqnowhere'))).toMatchObject({
      code: 'count_refused',
      sqlstate: '22023',
    });
    // By word no age is read, so the zone stops nothing there.
    expect((await test(of('America/Zqnowhere'), large)).counts).toBe('ready');
    expect((await count('far', of('America/Zqnowhere'), large)).outcome).toBe('ok');

    // A right no script gives: a server where everybody lost a built-in function.
    await grant(of());
    for (const [fn, over] of [
      ['array_position(anycompatiblearray, anycompatible)', {}],
      ['enum_eq(anyenum, anyenum)', large],
      // Not in a statement of the count, but asked by it: the size, and whether sessions wait.
      ['pg_relation_size(regclass, text)', {}],
      ['pg_lock_status()', {}],
    ] as const) {
      await admin.query(`REVOKE EXECUTE ON FUNCTION pg_catalog.${fn} FROM PUBLIC`);
      try {
        expect((await test(of(), over)).counts, fn).toBe('count_refused');
        expect(await count('far', of(), over), fn).toMatchObject({
          code: 'count_refused',
          sqlstate: '42501',
        });
      } finally {
        await admin.query(`GRANT EXECUTE ON FUNCTION pg_catalog.${fn} TO PUBLIC`);
      }
    }
    expect(await bothSay(of())).toBe('ready');
    await owner.query('DROP TABLE far_jobs; DROP TYPE far_types.level');
    await admin.query('DROP SCHEMA far_types');
    await grant(counted());
  });

  it('names with capitals, blanks, quotes, dots, signs and 63 bytes stay names', async () => {
    const result = await screen(ODD_TABLE, { schema: ODD_SCHEMA }, {}, counted());
    expect(columnOf(result, ODD_COLUMN)).toMatchObject({ cleared: true, words: ['DOWN', 'UP'] });
    expect(columnOf(result, LONG)).toMatchObject({ cleared: true, words: ['OFF', 'ON'] });
    expect(columnOf(result, 'secret').cleared).toBe(false);
    const of = database({
      columns: [
        labelled(ODD_TABLE, ODD_COLUMN, 'text', 'text', 'code', ['DOWN', 'UP'], ODD_SCHEMA),
        labelled(ODD_TABLE, LONG, 'text', 'text', 'code', ['OFF', 'ON'], ODD_SCHEMA),
      ],
      counts: [ODD_COLUMN, LONG].map((code, i) => ({
        count_id: `odd-${i}`,
        schema: ODD_SCHEMA,
        table: ODD_TABLE,
        code_column: code,
      })),
    });
    const sql = supportingDatabaseGrantSql(grantedColumns(of.counts), LOGIN);
    expect(sql).not.toContain('DROP $fivo$');
    expect(sql.match(/\$list\$/g)).toHaveLength(2);
    await grant(of);
    expect((await rights(LOGIN)).columns).toHaveLength(2);
    for (const id of ['odd-0', 'odd-1']) {
      expect((await count(id, of)).words?.map((group) => group.count)).toEqual([200, 200]);
      expect((await count(id, of, { countLimits: { wholeCountBytes: 1 } })).code).toBe(
        'needs_index',
      );
    }
    await owner.query(`CREATE INDEX ON ${q(ODD_SCHEMA)}.${q(ODD_TABLE)} (${q(ODD_COLUMN)})`);
    expect(
      (await count('odd-0', of, { countLimits: { wholeCountBytes: 1 } })).words?.map(
        (g) => g.count,
      ),
    ).toEqual([200, 200]);
    await grant(counted());
  });

  it('tells an agent confirmed names and the state of names it asks about, and nothing else', async () => {
    const one = service(counted());
    const confirmed = await ask<DatabaseStructureResult>(
      one,
      'read.database_structure',
      { view: 'confirmed' },
      'agent',
    );
    print(
      'read.database_structure for an agent as it leaves the gateway',
      JSON.stringify(confirmed, null, 1),
    );
    expect(confirmed.confirmed?.map((column) => [column.column, column.state])).toEqual(
      COLUMNS.map((column) => [column.column, 'there']),
    );
    expect(confirmed.unlabelled_columns).toBeGreaterThan(30);
    expect(confirmed.tables).toBeUndefined();
    const text = JSON.stringify(confirmed);
    for (const name of ['ref1', 'patient_state', 'people', 'nextval', 'mood', 'side of the']) {
      expect(text, name).not.toContain(name);
    }
    const logs = out.logs.length;
    const names = await ask<DatabaseStructureResult>(
      one,
      'read.database_structure',
      {
        view: 'names',
        names: [
          { table: 'people' },
          { table: 'zq_not_there' },
          { table: 'intake', column: 'step', type: 'character varying(20)' },
          { table: 'intake', column: 'step', type: 'varchar' },
          { table: 'intake', column: 'step', type: 'integer' },
          { table: 'intake', column: 'zq_no_column' },
          { schema: 'pg_catalog', table: 'pg_authid' },
          { schema: ODD_SCHEMA, table: ODD_TABLE, column: ODD_COLUMN },
        ],
      },
      'agent',
    );
    expect(names.names).toEqual([
      'there',
      'missing',
      'there',
      'there',
      'other_type',
      'missing',
      'missing',
      'there',
    ]);
    expect(JSON.stringify([names, out.logs.slice(logs)])).not.toMatch(/zq_|people|step/);
  });

  it('passes an agent’s answer through the data filter, and a person’s as it is', async () => {
    const number = '900-12-3456';
    const of = counted({
      columns: [...COLUMNS, labelled('intake', `made up ${number}`, 'boolean', 'yes_no', 'safe')],
    });
    const args = { view: 'confirmed' };
    const person = await ask<DatabaseStructureResult>(service(of), 'read.database_structure', args);
    expect(JSON.stringify(person)).toContain(number);
    const agent = await ask<DatabaseStructureResult>(
      service(of),
      'read.database_structure',
      args,
      'agent',
    );
    expect(agent.confirmed).toHaveLength(COLUMNS.length + 1);
    expect(agent.confirmed?.[0]).toMatchObject({ table: 'intake', column: 'status' });
    expect(JSON.stringify(agent)).not.toContain(number);
  });

  it('an answer that does not match the closed list of fields and words does not leave', async () => {
    const full = { database_id: DATABASE, view: 'full', admin: true };
    expect((await service(counted()).read(engine(), 'read.database_structure', full)).status).toBe(
      'ok',
    );
    const real = DatabaseSession.prototype.query;
    const odd = vi.spyOn(DatabaseSession.prototype, 'query').mockImplementation(async function (
      this: DatabaseSession,
      ...args: Parameters<typeof real>
    ) {
      const rows = await real.apply(this, args);
      return rows.map((row) => ('what' in row ? { ...row, what: 'zqodd words' } : row));
    });
    try {
      const outcome = await service(counted()).read(engine(), 'read.database_structure', full);
      expect(outcome).toEqual({ status: 'failed', reason: 'bad_answer' });
    } finally {
      odd.mockRestore();
    }
  });

  it('checks the engine’s level, the link, the switch, the issuer and the admin mark first', async () => {
    const quiet = service(counted({ agents_may_ask: false }));
    const all: readonly (readonly [SupportingDatabaseCommand, Record<string, unknown>, boolean])[] =
      [
        ['read.database_test', {}, false],
        ['read.database_structure', { view: 'confirmed' }, false],
        ['read.database_structure', { view: 'full' }, true],
        ['read.database_screen', { schema: 'public', table: 'people' }, true],
        ['read.database_count', { count_id: 'by-done' }, false],
      ];
    const from = out.sql.length;
    const no = { status: 'refused', reason: 'read_not_enabled' };
    for (const [command, more, adminsOnly] of all) {
      const args = { database_id: DATABASE, ...more };
      const read = (e: EngineConfig, a: Record<string, unknown>, by?: string) =>
        quiet.read(e, command, a, by);
      expect(await read(engine({ agent_control_level: 'off' }), args)).toEqual({
        status: 'refused',
        reason: 'agent_control_off',
      });
      expect(await read(engine({ engine_id: ENGINE_2 }), { ...args, admin: true })).toEqual(no);
      expect(await read(engine(), { ...args, database_id: 'another' })).toEqual(no);
      expect(await read(engine(), { ...args, sql: 'SELECT 1' })).toEqual({
        status: 'refused',
        reason: 'bad_args',
      });
      // The database's switch is off; a word this release does not know is an agent too.
      for (const by of ['agent', 'system', 'later'])
        expect(await read(engine(), args, by)).toEqual(no);
      if (adminsOnly) {
        expect(await read(engine(), args)).toEqual(no);
        // The mark does not help an agent, with the switch on.
        for (const by of ['agent', 'system']) {
          expect(
            await service(counted()).read(engine(), command, { ...args, admin: true }, by),
          ).toEqual(no);
        }
      }
    }
    expect(out.sql.length).toBe(from);
    // The positive controls.
    for (const [command, more] of all) {
      expect(
        (await quiet.read(engine(), command, { database_id: DATABASE, admin: true, ...more }))
          .status,
        command,
      ).toBe('ok');
    }
    expect(
      (
        await service(counted()).read(
          engine(),
          'read.database_test',
          { database_id: DATABASE },
          'agent',
        )
      ).status,
    ).toBe('ok');
  });

  it('answers a wrong password, another system and a login of another address with fixed codes', async () => {
    const login = { user: LOGIN, password: 'zqplanted', host, port, database: DB };
    // A server that trusts local connections does not ask for the password at all.
    const asks = await connect(LOGIN, 'zqplanted').then(
      (client) => client.end().then(() => false),
      () => true,
    );
    const wrong = await test(counted(), { login: () => Promise.resolve(login) });
    expect(wrong.code).toBe(asks ? 'auth_failed' : undefined);
    expect((await test(database(), { login: () => Promise.resolve(undefined) })).code).toBe(
      'no_login',
    );
    expect(
      (await test(database(), { login: () => Promise.reject(new Error('zqplanted')) })).code,
    ).toBe('no_login');
    expect((await test(database({ system: 'mysql' }))).code).toBe('not_supported');
    expect((await test(database({ port: port === 1 ? 2 : 1 }))).code).toBe('no_login');
    expect(
      (
        await test(database({ host: 'db.example.test' }), {
          login: () => Promise.resolve({ ...login, host: 'db.example.test' }),
        })
      ).code,
    ).toBe('clear_text_refused');
  });

  it('holds the carried facts: what STABLE, row security, TABLESAMPLE and a cast really do', async () => {
    await admin.query(`CREATE TABLE facts_log (a int);
      CREATE FUNCTION stable_writes() RETURNS int LANGUAGE plpgsql STABLE AS $$ BEGIN INSERT INTO facts_log VALUES (1); RETURN 1; END $$;
      CREATE FUNCTION volatile_writes() RETURNS int LANGUAGE plpgsql VOLATILE AS $$ BEGIN INSERT INTO facts_log VALUES (2); RETURN 1; END $$;
      CREATE FUNCTION stable_calls() RETURNS int LANGUAGE plpgsql STABLE AS $$ BEGIN PERFORM volatile_writes(); RETURN 1; END $$;`);
    await expect(admin.query('SELECT stable_writes()')).rejects.toMatchObject({ code: '0A000' });
    // STABLE alone is no wall: through a volatile function it writes. The screener calls none,
    // and its role holds no right to write.
    await admin.query('SELECT stable_calls()');
    expect((await admin.query('SELECT count(*)::int AS n FROM facts_log')).rows[0].n).toBe(1);
    expect((await rights(SCREENER)).tables as string[]).not.toEqual(
      expect.arrayContaining([expect.stringMatching(/INSERT|UPDATE|DELETE/)]),
    );
    await admin.query(
      'DROP FUNCTION stable_writes(), stable_calls(), volatile_writes(); DROP TABLE facts_log',
    );

    // The sample reads single pages, and needs SELECT and nothing more.
    const pages = Number(
      (await admin.query(`SELECT pg_relation_size('intake') / 8192 AS n`)).rows[0].n,
    );
    await admin.query(`SET ROLE ${SCREENER}`);
    const plan = await admin.query(
      `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) SELECT count(*) FROM public.intake TABLESAMPLE SYSTEM (5) REPEATABLE (1)`,
    );
    await admin.query('RESET ROLE');
    const scan = plan.rows[0]['QUERY PLAN'][0].Plan;
    expect(pages).toBeGreaterThan(200);
    expect(scan['Shared Hit Blocks'] + scan['Shared Read Blocks']).toBeLessThan(pages / 5);
    // The screener's own sample of a larger table: spread, and never more than 5,000 rows.
    const status = columnOf(await screen('intake', {}, {}, counted()), 'status');
    expect(status.facts?.rows_seen).toBeLessThanOrEqual(5_000);
    expect(status.facts?.rows_seen).toBeGreaterThan(3_000);
  });

  it('gives the full structure in pages that fit one answer, each table once', async () => {
    const login = { user: LOGIN, password: PASSWORD, host, port, database: DB };
    const session = await openSupporting(counted(), login);
    try {
      const whole = await fullStructure(session, undefined);
      const paged: unknown[] = [];
      let after: { schema: string; table: string } | undefined;
      for (let i = 0; i < 20; i += 1) {
        // One byte: a page still holds one table, so the walk always moves on.
        const page = await fullStructure(session, after, 25, 1);
        expect(page.tables).toHaveLength(1);
        paged.push(page.tables[0]);
        if (page.next === null) break;
        after = page.next;
      }
      expect(whole.tables.length).toBeGreaterThan(2);
      expect(paged).toEqual(whole.tables);
    } finally {
      await session.close();
    }
  });

  it('works in the running gateway: a signed config, a sealed login, signed reads, no name in its log', async () => {
    const hub = await FakeHub.start();
    const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-gw-supdb-'));
    const timing = {
      backoffMinMs: 20,
      backoffMaxMs: 80,
      heartbeatMs: TEST_HEARTBEAT_MS,
      repollMs: 40,
    };
    let gateway: Gateway | undefined;
    try {
      const state = new StateDir(path.join(folder, 'state'));
      const ca = path.join(folder, 'hub-ca.pem');
      fs.writeFileSync(ca, hub.caPem);
      const env = { FIVO_GATEWAY_STATE: state.dir, FIVO_GATEWAY_STATUS_PORT: '1' };
      const enroll = ['enroll', 'made-up-enrollment-token-0001', '--url', hub.url, '--ca', ca];
      expect(await runCli(enroll, { env, out: () => undefined })).toBe(0);
      const sealed = await sealSupportingDatabaseLogin(
        fromBase64Url(hub.sealingPublicKey),
        { orgId: hub.orgId, gatewayId: hub.gatewayId, databaseId: DATABASE },
        { user: LOGIN, password: PASSWORD, host, port, database: DB },
      );
      const ANOTHER = '00000000-0000-4000-8000-0000000000d9';
      hub.setConfig([engine({ base_url: 'https://127.0.0.1:1' })], {
        databases: [
          counted({ credentials: sealed }),
          // The same sealed login under another database's id does not open.
          counted({ credentials: sealed, database_id: ANOTHER }),
        ],
      });
      gateway = new Gateway({ state, version: 'test', log: fileLogger(state), timing });
      await gateway.start();
      await vi.waitFor(() => expect(hub.proofs).toBe(1), { timeout: 5000 });
      // The proof is there before the config is taken in: a read sent in between is refused.
      await vi.waitFor(
        () =>
          expect(fs.readFileSync(path.join(state.dir, 'gateway.log'), 'utf8')).toContain(
            'config.applied',
          ),
        { timeout: 5000 },
      );
      const run = async (tool: string, args: Record<string, unknown>, over = {}) => {
        const id = hub.command(tool, ENGINE, { args: { database_id: DATABASE, ...args }, ...over });
        return hub.waitFor('result', (result) => result.command_id === id);
      };
      const agent = { issued_by: 'agent' };
      // The screener of this test has a name of its own, so for this gateway the login may call
      // two functions that no script gave it: the login worked, and the count is refused.
      expect(await run('read.database_count', { count_id: 'by-status' }, agent)).toMatchObject({
        status: 'ok',
        data: { outcome: 'login_too_wide' },
      });
      expect(await run('read.database_structure', { view: 'full', admin: true })).toMatchObject({
        status: 'ok',
        data: { outcome: 'login_too_wide' },
      });
      expect(await run('read.database_test', { database_id: ANOTHER })).toMatchObject({
        status: 'ok',
        data: { outcome: 'failed' },
      });
      expect(
        await run('read.database_screen', { schema: 'public', table: 'intake' }, agent),
      ).toMatchObject({ status: 'refused' });
      const written = fs.readFileSync(path.join(state.dir, 'gateway.log'), 'utf8');
      expect(written).toContain('supporting_database');
      for (const word of [PASSWORD, LOGIN, 'intake', 'by-status', DB]) {
        expect(written.includes(word), word).toBe(false);
      }
    } finally {
      await gateway?.stop();
      await hub.close();
      fs.rmSync(folder, { recursive: true, force: true });
    }
  });

  it('an answer about a database beside the engine never waits on the disk of the gateway', () => {
    const answer = (data: Record<string, unknown>) =>
      makeEnvelope('result', { command_id: 'c1', status: 'ok', data, at: 1 }, 1);
    const copy = diskCopyOf(answer({ database_id: DATABASE, columns: [{ words: ['zqplanted'] }] }));
    expect(JSON.stringify(copy)).not.toContain('zqplanted');
    expect(JSON.stringify(copy)).toContain(CONTENT_NOT_DELIVERED);
    // The control: another answer is kept as it is.
    expect(JSON.stringify(diskCopyOf(answer({ note: 'kept' })))).toContain('kept');
  });

  it('nothing planted is in anything the gateway received, answered or logged', async () => {
    // Every value of every blocked column, as the owner reads them, of five characters and up.
    const values = new Set<string>(['zqplanted', PASSWORD]);
    for (const [name] of PLANTED) {
      if (['patient_state', 'noted', 'when_any', 'attr_c'].includes(name)) continue;
      const rows = await owner.query(
        `SELECT DISTINCT left(${name === 'ext5' ? `convert_from(${name}, 'UTF8')` : `${name}::text`}, 60) AS v FROM intake`,
      );
      for (const row of rows.rows) if (String(row.v).length >= 5) values.add(String(row.v));
    }
    expect(values.size).toBeGreaterThan(50_000);
    const sent = [...out.answers, ...out.logs].join('\n');
    const got = received.join('\n');
    expect(got.length).toBeGreaterThan(10_000);
    // The control: what may leave is found by the same search.
    for (const text of [sent, got]) expect(text.includes('HELD')).toBe(true);
    const tokens = (text: string): Set<string> => new Set(text.split(/[^A-Za-z0-9@./()_ -]+/));
    for (const [where, text] of [
      ['received', got],
      ['sent or logged', sent],
    ] as const) {
      const parts = tokens(text);
      expect(
        [...values].filter((value) => parts.has(value)),
        where,
      ).toEqual([]);
      for (const word of [
        'zqplanted',
        PASSWORD,
        'Smith',
        'SMITH',
        '@example.test',
        'PLANTED-PHOTO',
        '555-01',
      ]) {
        expect(text.includes(word), `${where}: ${word}`).toBe(false);
      }
    }
    // No log line holds a name of the database, a word or an address.
    const logs = out.logs.join('\n');
    expect(logs).toContain('supporting_database.read');
    for (const word of [
      'intake',
      'people',
      'status',
      'made_at',
      'HELD',
      ODD_SCHEMA,
      DB,
      LOGIN,
      host,
      'SELECT',
    ]) {
      expect(logs.includes(word), word).toBe(false);
    }
    // A database's sentence never becomes an answer.
    expect(sent).not.toMatch(/permission denied|canceling statement|does not exist|relation "/);
  });

  it.runIf(PRINT)(
    'prints the count on 1,000,000 rows with its plan and its time',
    async () => {
      await owner.query(`CREATE TABLE big (id bigint, st text, at timestamptz DEFAULT now(), filler text);
      INSERT INTO big SELECT g, (ARRAY['NEW','SENT','HELD'])[1 + g % 3], now() - (g % 5000) * interval '1 minute', 'x' FROM generate_series(1, 1000000) g;
      ANALYZE big`);
      const of = database({
        columns: [
          labelled('big', 'st', 'text', 'text', 'code', ['HELD', 'NEW', 'SENT']),
          labelled('big', 'at', 'timestamp with time zone', 'time', 'time'),
        ],
        counts: [
          { count_id: 'big', schema: 'public', table: 'big', code_column: 'st', time_column: 'at' },
        ],
      });
      await grant(of);
      const sql = wholeCountSql(
        'public.big',
        { quoted: 'st', kind: 'text' },
        { quoted: 'at', kind: 'time' },
      );
      await owner.query('SET max_parallel_workers_per_gather = 0');
      const plan = await owner.query(
        `EXPLAIN (ANALYZE, BUFFERS) ${sql.replace('$1::text[]', "ARRAY['HELD','NEW','SENT']")}`,
      );
      const size = (await owner.query(`SELECT pg_size_pretty(pg_relation_size('big')) AS s`))
        .rows[0].s;
      let started = performance.now();
      const whole = await count('big', of);
      const wholeMs = Math.round(performance.now() - started);
      print(
        `count of ${size}, whole table (${wholeMs} ms with the connection and the self-test)`,
        `${sql}\n\n${plan.rows.map((row) => row['QUERY PLAN']).join('\n')}\n\n${JSON.stringify(whole)}`,
      );
      await owner.query('CREATE INDEX ON big (st); VACUUM ANALYZE big'.split(';')[0] as string);
      await owner.query('VACUUM ANALYZE big');
      started = performance.now();
      const words = await count('big', of, { countLimits: { wholeCountBytes: 1 } });
      const wordsMs = Math.round(performance.now() - started);
      const wordSql = wordCountSql('public.big', { quoted: 'st', kind: 'text' });
      await owner.query('SET enable_seqscan = off; SET enable_bitmapscan = off');
      const wordPlan = await owner.query(
        `EXPLAIN (ANALYZE, BUFFERS) ${wordSql.replace('$1', "'NEW'")}`,
      );
      print(
        `the same as a larger table, by word (${wordsMs} ms)`,
        `${wordSql}\n\n${wordPlan.rows.map((row) => row['QUERY PLAN']).join('\n')}\n\n${JSON.stringify(words)}`,
      );
      started = performance.now();
      await admin.query(setup);
      const screened = await screen('big');
      print(
        `screen of the same table (${Math.round(performance.now() - started)} ms with the script)`,
        JSON.stringify(columnOf(screened, 'st')),
      );
      expect(whole.words?.map((group) => group.count)).toEqual([333333, 333333, 333334]);
      expect(words.words?.every((group) => group.capped && group.count === 50_000)).toBe(true);
      await owner.query('DROP TABLE big');
      await grant(counted());
    },
    180_000,
  );

  it('the removal script takes everything away and leaves the tables', async () => {
    print('removal script', SUPPORTING_DATABASE_REMOVE_SQL);
    expect(SCREENER_FUNCTIONS).toHaveLength(2);
    expect(
      (await admin.query('SELECT 1 FROM pg_roles WHERE rolname = ANY ($1)', [[LOGIN, SCREENER]]))
        .rowCount,
    ).toBe(2);
    await admin.query(removal);
    expect(
      (await admin.query('SELECT 1 FROM pg_roles WHERE rolname = ANY ($1)', [[LOGIN, SCREENER]]))
        .rowCount,
    ).toBe(0);
    expect(
      (await admin.query('SELECT 1 FROM pg_namespace WHERE nspname = $1', [SCREENER])).rowCount,
    ).toBe(0);
    expect((await owner.query('SELECT count(*)::int AS n FROM intake')).rows[0].n).toBe(ROWS);
    // It runs again without a complaint.
    await admin.query(removal);
  });
});
