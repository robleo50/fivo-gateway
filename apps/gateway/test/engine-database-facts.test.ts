/**
 * M40 slice 2: the messages past a channel's limit, against a real PostgreSQL (as
 * engine-database.test.ts: CI on 18, by hand on 14, 16 and 18, ENGINE_DB_TEST_ADMIN_URL).
 *
 * The rule under test is the one the trial of 2026-12-30 found in the engine's own pruner
 * (openspec/changes/m40-database-tab/design.md). Every number is compared with a second query,
 * written another way and run as the tables' owner.
 */
import { randomBytes } from 'node:crypto';
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  ENGINE_DATABASE_PASSWORD_PLACEHOLDER,
  ENGINE_DATABASE_SETUP_SQL,
  engineDatabaseLoginSql,
} from '@fivo/protocol';
import type { DatabaseLogin, EngineDatabasePass, RecipeAnswer, RecipeData } from '@fivo/protocol';
import {
  DatabaseSession,
  ENGINE_SQL,
  runOlderThan,
  runRecipe,
  selfTest,
} from '../src/engine-database';
import type { CountMade, DatabaseLimits, PruneLimits, SqlParts } from '../src/engine-database';
import type { FileSystem } from '../src/engine-database-disk';
import { EngineDatabaseSync } from '../src/engine-database-pass';
import {
  CHANNELS_DDL,
  channelTables,
  channelUuid,
  engineWith,
  profileAt,
} from './helpers/engine-tables';

const ADMIN_URL = process.env.ENGINE_DB_TEST_ADMIN_URL;
const PRINT = process.env.ENGINE_DB_PRINT === '1';
const print = (title: string, text: string): void => {
  if (PRINT) process.stdout.write(`\n===== ${title} =====\n${text}\n`);
};
if (ADMIN_URL === undefined && process.env.CI !== undefined && process.platform !== 'win32') {
  it('needs ENGINE_DB_TEST_ADMIN_URL in CI', () => {
    throw new Error('ENGINE_DB_TEST_ADMIN_URL is not set');
  });
}

const suffix = randomBytes(4).toString('hex');
const DB = `engfacts_${suffix}`;
const OWNER = `engf_${suffix}`;
const LIMITED = `fivo_lim_${suffix}`;
const READER = `fivo_allf_${suffix}`;
const PASSWORD = randomBytes(12).toString('hex');
const ENGINE = '00000000-0000-4000-8000-0000000000e1';
const LIMIT = 30;
const BIG = 200_000;

/**
 * A kind of message: the statuses of its rows (the source first), whether it is `processed`, how
 * old its two dates are in days, and how many there are.
 */
interface Kind {
  what: string;
  rows: string;
  processed?: boolean;
  age: number;
  /** The date in `d_m`, when it is another than that of the source row. */
  outerAge?: number;
  n: number;
}
const KINDS: readonly Kind[] = [
  { what: 'sent', rows: 'TSS', age: 45, n: 6 },
  { what: 'filtered at the source', rows: 'F', age: 45, n: 2 },
  { what: 'an error at the destination', rows: 'TE', age: 45, n: 5 },
  { what: 'an error at the source', rows: 'E', age: 45, n: 1 },
  { what: 'queued', rows: 'TQ', age: 45, n: 4 },
  { what: 'an error and queued', rows: 'TEQ', age: 45, n: 3 },
  { what: 'pending', rows: 'TP', age: 45, n: 2 },
  { what: 'received and never finished', rows: 'TRS', processed: false, age: 45, n: 2 },
  { what: 'finished with a row still received', rows: 'TR', age: 45, n: 1 },
  { what: 'not processed, all sent', rows: 'TS', processed: false, age: 45, n: 1 },
  { what: 'an error and never finished', rows: 'TE', processed: false, age: 45, n: 1 },
  // The date is the source row's.
  { what: 'reprocessed in place: old in d_m, new in d_mm', rows: 'TS', age: 1, outerAge: 45, n: 7 },
  { what: 'old in d_mm alone', rows: 'TS', age: 45, outerAge: 1, n: 3 },
  // On both sides of the limit and its two days of grace.
  { what: 'past the limit, inside the grace', rows: 'TS', age: LIMIT + 1.9, n: 9 },
  { what: 'just past the grace', rows: 'TS', age: LIMIT + 2.1, n: 2 },
  { what: 'new', rows: 'TSS', age: 1, n: 11 },
];

const channelMessages = (channel: number, kinds: readonly Kind[]): string => {
  let id = 0;
  return kinds
    .flatMap((kind) =>
      Array.from({ length: kind.n }, () => {
        id += 1;
        const date = (days: number) => `now() - interval '${days} days'`;
        return [
          `INSERT INTO d_m${channel} (id, received_date, processed)
             VALUES (${id}, ${date(kind.outerAge ?? kind.age)}, ${kind.processed ?? true});`,
          ...[...kind.rows].map(
            (status, row) => `INSERT INTO d_mm${channel} (id, message_id, received_date, status)
              VALUES (${row}, ${id}, ${date(row === 0 ? kind.age : (kind.outerAge ?? kind.age))}, '${status}');`,
          ),
        ];
      }),
    )
    .flat()
    .join('\n');
};

/** The same numbers another way: sets of ids, no lateral, no cap. */
const independent = (channel: number, days: number, errored: boolean, grace = 2): string => `
WITH old AS (SELECT message_id FROM d_mm${channel} WHERE id = 0
               AND extract(epoch FROM now() - received_date) > ${(days + grace) * 86_400}),
  err AS (SELECT DISTINCT message_id FROM d_mm${channel} WHERE status = 'E'),
  que AS (SELECT DISTINCT message_id FROM d_mm${channel} WHERE status = ANY ('{Q,P}')),
  unf AS (SELECT id AS message_id FROM d_m${channel} WHERE processed IS FALSE
          UNION SELECT message_id FROM d_mm${channel} WHERE status = 'R'),
  stays AS (SELECT message_id FROM que UNION SELECT message_id FROM unf
            ${errored ? '' : 'UNION SELECT message_id FROM err'})
SELECT (SELECT count(*) FROM old)::int AS past_limit,
  (SELECT count(*) FROM old NATURAL JOIN err)::int AS with_error,
  (SELECT count(*) FROM old NATURAL JOIN que)::int AS queued,
  (SELECT count(*) FROM old NATURAL JOIN unf)::int AS unfinished,
  (SELECT count(*) FROM (SELECT * FROM old EXCEPT SELECT * FROM stays) g)::int AS removable`;

/** The count, whatever the channel. */
const isCount = (text: string): boolean => text.includes('AS removable');

(ADMIN_URL === undefined ? describe.skip : describe)(
  'the messages past the limit (real PostgreSQL)',
  () => {
    const url = new URL(ADMIN_URL ?? 'postgres://x@localhost/x');
    const at = { host: url.hostname, port: Number(url.port || 5432), database: DB };
    const profile = profileAt(at);
    const loginOf = (user: string): DatabaseLogin => ({ ...at, user, password: PASSWORD });
    const connect = async (user: string, password: string): Promise<pg.Client> => {
      const client = new pg.Client({ ...at, user, password });
      client.on('error', () => undefined);
      await client.connect();
      return client;
    };
    let server: pg.Client;
    let admin: pg.Client;
    let owner: pg.Client;
    let versionNum = 0;

    const limitsOf = (
      entries: Record<number, { days: number | null; errored?: boolean }>,
      readAt = Date.now(),
    ): PruneLimits => ({
      at: readAt,
      channels: new Map(
        Object.entries(entries).map(([n, limit]) => [
          channelUuid(Number(n)),
          { days: limit.days, errored: limit.errored ?? false },
        ]),
      ),
    });
    type Pruning = RecipeData<'pruning'>;
    const pruning = async (
      pruneLimits: PruneLimits | undefined,
      user = READER,
      limits: Partial<DatabaseLimits> = {},
      more: { trace?: (text: string) => void; counts?: Map<string, CountMade>; now?: number } = {},
    ): Promise<Pruning> => {
      const session = await DatabaseSession.open(profile, loginOf(user), {
        limits,
        ...(more.trace === undefined ? {} : { trace: more.trace }),
      });
      try {
        const test = await selfTest(session, { limits });
        const answer = await runRecipe('pruning', session, test, limits, {
          pruneLimits,
          ...(more.counts === undefined ? {} : { counts: more.counts }),
          ...(more.now === undefined ? {} : { now: () => more.now! }),
        });
        if (answer.status !== 'ok') throw new Error(answer.code);
        return answer.data;
      } finally {
        await session.close();
      }
    };
    const of = (data: Pruning, n: number) => {
      const found = data.channels.find((c) => c.channel_id === channelUuid(n));
      if (found === undefined) throw new Error(`channel ${n} was not read`);
      return found;
    };

    beforeAll(async () => {
      server = new pg.Client({ connectionString: ADMIN_URL });
      await server.connect();
      versionNum = Number(
        (await server.query('SHOW server_version_num')).rows[0].server_version_num,
      );
      await server.query(`CREATE ROLE ${OWNER} LOGIN PASSWORD '${PASSWORD}'`);
      await server.query(`CREATE DATABASE ${DB} OWNER ${OWNER}`);
      admin = await connect(url.username, decodeURIComponent(url.password));
      await admin.query(
        `REVOKE CREATE ON SCHEMA public FROM PUBLIC; GRANT CREATE ON SCHEMA public TO ${OWNER}`,
      );
      owner = await connect(OWNER, PASSWORD);
      await owner.query(CHANNELS_DDL + [1, 2, 3].map(channelTables).join('\n'));
      await owner.query(channelMessages(1, KINDS));
      // Channel 2: 200,000 messages with two destinations each, half of them past the limit.
      await owner.query(`
        INSERT INTO d_m2 (id, received_date, processed)
          SELECT g, now() - (CASE WHEN g <= ${BIG / 2} THEN interval '60 days' ELSE interval '2 days' END), true
          FROM generate_series(1, ${BIG}) g;
        INSERT INTO d_mm2 (id, message_id, received_date, status)
          SELECT c, m.id, m.received_date,
            CASE WHEN c = 0 THEN 'T' WHEN c = 1 AND m.id % 10 = 0 THEN 'E' ELSE 'S' END
          FROM d_m2 m, generate_series(0, 2) c;
        ANALYZE d_m2; ANALYZE d_mm2;`);
      await admin.query(
        ENGINE_DATABASE_SETUP_SQL.replace(
          "'fivo.login', 'fivo_reader'",
          `'fivo.login', '${LIMITED}'`,
        ),
      );
      await admin.query(`ALTER ROLE ${LIMITED} PASSWORD '${PASSWORD}'`);
      await admin.query(
        engineDatabaseLoginSql(READER).replace(ENGINE_DATABASE_PASSWORD_PLACEHOLDER, PASSWORD),
      );
    }, 240_000);

    afterAll(async () => {
      for (const client of [owner, admin]) await client?.end().catch(() => undefined);
      await server.query(`DROP DATABASE IF EXISTS ${DB} WITH (FORCE)`);
      for (const role of [LIMITED, READER, OWNER])
        await server.query(`DROP ROLE IF EXISTS ${role}`);
      await server.end();
    }, 120_000);

    it('counts what an independent query of the owner counts, with "prune errored messages" off and on, with both logins', async () => {
      for (const errored of [false, true]) {
        const expected = (await owner.query(independent(1, LIMIT, errored))).rows[0];
        for (const user of [READER, LIMITED]) {
          const data = await pruning(limitsOf({ 1: { days: LIMIT, errored } }), user);
          const past = of(data, 1).past_limit;
          print(
            `PostgreSQL ${versionNum}: errored ${errored}, ${user === READER ? 'full' : 'limited'} login`,
            JSON.stringify(past),
          );
          expect(past).toEqual({
            state: 'counted',
            limit_days: LIMIT,
            errored,
            capped: false,
            ...expected,
          });
        }
        // By hand, from KINDS: 33 past the limit; what stays is queued, pending, unfinished and,
        // while the setting is off, in error.
        expect(expected).toEqual({
          past_limit: 33,
          with_error: 5 + 1 + 3 + 1,
          queued: 4 + 3 + 2,
          unfinished: 2 + 1 + 1 + 1,
          removable: errored ? 6 + 2 + 5 + 1 + 3 + 2 : 6 + 2 + 3 + 2,
        });
        // They overlap: added up they are more than there are.
        expect(expected.with_error + expected.queued + expected.unfinished + 13).toBeGreaterThan(
          33,
        );
      }
    });

    it('never answers zero where nothing was counted: no limit, not known, too old, no right', async () => {
      const data = await pruning(limitsOf({ 1: { days: null }, 2: { days: 40 } }));
      expect(of(data, 1).past_limit).toEqual({ state: 'no_message_limit' });
      expect(of(data, 3).past_limit).toEqual({ state: 'limits_not_known' });
      expect(of(data, 2).past_limit?.state).toBe('counted');
      const day = 24 * 60 * 60 * 1000;
      for (const known of [undefined, limitsOf({ 1: { days: 30 } }, Date.now() - day - 60_000)]) {
        const old = await pruning(known);
        expect(old.limits_at).toBe(known?.at ?? null);
        for (const n of [1, 2, 3]) {
          expect(of(old, n).past_limit).toEqual({ state: 'limits_not_known' });
          if (n !== 3) expect(of(old, n).oldest_received_at).toBeGreaterThan(0);
        }
      }
      // Control: a day less a minute is still used. A channel with no message counts none.
      const fresh = await pruning(
        limitsOf({ 1: { days: 30 }, 3: { days: 30 } }, Date.now() - day + 60_000),
      );
      expect(of(fresh, 1).past_limit).toMatchObject({ state: 'counted', past_limit: 33 });
      expect(of(fresh, 3).past_limit).toMatchObject({
        state: 'counted',
        past_limit: 0,
        removable: 0,
      });
      // The count needs one column more than the oldest message does.
      await admin.query(`REVOKE SELECT (processed) ON d_m1 FROM ${LIMITED}`);
      try {
        const less = await pruning(limitsOf({ 1: { days: 30 } }), LIMITED);
        expect(of(less, 1).past_limit).toEqual({ state: 'not_granted' });
        expect(of(less, 1).oldest_received_at).toBeGreaterThan(0);
      } finally {
        await admin.query(`GRANT SELECT (processed) ON d_m1 TO ${LIMITED}`);
      }
    });

    // M40 slice 4 (openspec/changes/m40-pruning-limit, task 1.4): the live count before a lower limit.
    const olderThan = async (
      asked: { channel: number; days: number; errored: boolean },
      user = READER,
      limits: Partial<DatabaseLimits> = {},
      trace?: (text: string) => void,
    ) => {
      const session = await DatabaseSession.open(profile, loginOf(user), {
        limits,
        ...(trace === undefined ? {} : { trace }),
      });
      try {
        return await runOlderThan(
          session,
          await selfTest(session, { limits }),
          { channelId: channelUuid(asked.channel), days: asked.days, errored: asked.errored },
          limits,
        );
      } finally {
        await session.close();
      }
    };

    it('older_than: the owner’s numbers for message days and content days, without the grace, with both logins', async () => {
      // 30 days takes the nine inside the grace too; 31 not; 1 and 44 stand between the others.
      for (const days of [1, 30, 31, 33, 44, 90]) {
        for (const errored of [false, true]) {
          const { past_limit, ...expected } = (await owner.query(independent(1, days, errored, 0)))
            .rows[0];
          for (const user of [READER, LIMITED]) {
            const sql: string[] = [];
            const answer = await olderThan({ channel: 1, days, errored }, user, {}, (text) =>
              sql.push(text),
            );
            expect(answer).toMatchObject({
              status: 'ok',
              data: {
                channel_id: channelUuid(1),
                days,
                errored,
                older_than: past_limit,
                capped: false,
                ...expected,
              },
            });
            // One count, and its text is the one on the list.
            const counts = sql.filter(isCount);
            expect(counts).toEqual([
              (ENGINE_SQL.past_limit as (p: SqlParts) => string)({
                schema: 'public',
                versionNum,
                localId: '1',
              }),
            ]);
          }
          print(`older_than ${days} days, errored ${errored}`, JSON.stringify(expected));
          if (days === 30) expect(past_limit).toBe(33 + 9);
        }
      }
    });

    it('older_than: 12 messages between 14 and 30 days old, two of them queued: 10 go, 2 stay', async () => {
      const kinds: Kind[] = [
        { what: 'sent', rows: 'TS', age: 20, n: 10 },
        { what: 'queued', rows: 'TQ', age: 16, n: 2 },
        { what: 'new', rows: 'TS', age: 3, n: 5 },
      ];
      await owner.query(channelMessages(3, kinds));
      try {
        expect(await olderThan({ channel: 3, days: 14, errored: false })).toMatchObject({
          status: 'ok',
          data: { older_than: 12, removable: 10, queued: 2, with_error: 0, unfinished: 0 },
        });
      } finally {
        await owner.query('TRUNCATE d_m3, d_mm3 CASCADE');
      }
      // An empty channel is 0 because it was counted.
      expect(await olderThan({ channel: 3, days: 14, errored: false })).toMatchObject({
        status: 'ok',
        data: { older_than: 0, removable: 0, capped: false },
      });
    });

    it('older_than: the cap, a channel that is not there, a right that is missing, a lock; never 0 for what was not counted', async () => {
      expect(
        await olderThan({ channel: 2, days: 14, errored: true }, READER, { pastLimitCap: 500 }),
      ).toMatchObject({ status: 'ok', data: { older_than: 500, capped: true, removable: 500 } });
      const whole = await olderThan({ channel: 2, days: 14, errored: true });
      expect(whole).toMatchObject({ status: 'ok', data: { older_than: 50_000, capped: true } });
      expect(await olderThan({ channel: 9, days: 14, errored: true })).toEqual({
        status: 'failed',
        code: 'not_available',
      });
      await admin.query(`REVOKE SELECT (processed) ON d_m1 FROM ${LIMITED}`);
      try {
        expect(await olderThan({ channel: 1, days: 14, errored: true }, LIMITED)).toMatchObject({
          status: 'failed',
          code: 'not_granted',
        });
      } finally {
        await admin.query(`GRANT SELECT (processed) ON d_m1 TO ${LIMITED}`);
      }
      await owner.query('BEGIN; LOCK TABLE d_mm1 IN ACCESS EXCLUSIVE MODE');
      try {
        expect(await olderThan({ channel: 1, days: 14, errored: true })).toMatchObject({
          status: 'failed',
          code: 'lock_timeout',
        });
        expect(
          await olderThan({ channel: 1, days: 14, errored: true }, READER, {
            statementMs: 200,
            lockMs: 5_000,
          }),
        ).toMatchObject({ status: 'failed', code: 'statement_timeout' });
      } finally {
        await owner.query('ROLLBACK');
      }
    });

    it('stops at the cap and says so', async () => {
      const capped = await pruning(limitsOf({ 1: { days: LIMIT } }), READER, { pastLimitCap: 10 });
      // From the oldest id: six sent, two filtered, two of the five with an error.
      expect(of(capped, 1).past_limit).toMatchObject({
        past_limit: 10,
        capped: true,
        with_error: 2,
        queued: 0,
        removable: 8,
      });
    });

    it('is bounded on 200,000 messages: the plan stops at the cap, inside the statement limit', async () => {
      const text = (ENGINE_SQL.past_limit as (p: SqlParts) => string)({
        schema: 'public',
        versionNum,
        localId: '2',
      });
      const reader = await connect(LIMITED, PASSWORD);
      try {
        const explain = async (days: number): Promise<{ plan: string; ms: number }> => {
          const started = performance.now();
          const found = await reader.query({
            text: `EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) ${text}`,
            values: [`${days} days`, 50_000, false],
            rowMode: 'array',
          });
          return {
            plan: (found.rows as string[][]).map((r) => r[0]).join('\n'),
            ms: Math.round(performance.now() - started),
          };
        };
        const half = await explain(32);
        print(
          `the count on ${BIG} messages, half past the limit: ${half.ms} ms`,
          `${text.trim()}\n--\n${half.plan}`,
        );
        expect(half.plan).toMatch(/Limit \(actual rows=50000(\.00)? loops=1\)/);
        expect(half.ms).toBeLessThan(5_000);
        // The dearest case: nothing is past the limit, so every source row is looked at. That is why
        // it is never sent for such a channel (the test after next).
        const none = await explain(365);
        print(`the same with nothing past the limit: ${none.ms} ms`, none.plan);
        expect(none.ms).toBeLessThan(5_000);
      } finally {
        await reader.end();
      }
      const past = of(await pruning(limitsOf({ 2: { days: LIMIT } })), 2).past_limit;
      expect(past).toMatchObject({
        past_limit: 50_000,
        capped: true,
        with_error: 5_000,
        removable: 45_000,
      });
      // Without the cap in the way it is the owner's number.
      const whole = of(
        await pruning(limitsOf({ 2: { days: LIMIT } }), READER, { pastLimitCap: 150_000 }),
        2,
      );
      expect(whole.past_limit).toMatchObject({
        capped: false,
        ...(await owner.query(independent(2, LIMIT, false))).rows[0],
      });
      expect(whole.past_limit).toMatchObject({ past_limit: BIG / 2 });
    }, 60_000);

    it('a count that runs out of time or waits for a lock is not reached; every oldest message is still answered', async () => {
      const locker = await connect(OWNER, PASSWORD);
      const limits = limitsOf({ 1: { days: LIMIT }, 2: { days: LIMIT }, 3: { days: LIMIT } });
      try {
        await locker.query('BEGIN; LOCK TABLE d_mm1 IN ACCESS EXCLUSIVE MODE');
        const locked = await pruning(limits, READER, { lockMs: 200 });
        expect(of(locked, 1).past_limit).toEqual({ state: 'not_reached' });
        expect(of(locked, 1).oldest_received_at).toBeGreaterThan(0);
        // Control: the others are counted, and the recipe itself lost no channel.
        expect(of(locked, 2).past_limit?.state).toBe('counted');
        expect(locked).toMatchObject({ channels_read: 3, not_reached: 0 });
        // The statement's own limit, with the lock limit out of the way.
        const slow = await pruning(limits, READER, { lockMs: 20_000, statementMs: 500 });
        expect(of(slow, 1).past_limit).toEqual({ state: 'not_reached' });
        expect(of(slow, 1).oldest_received_at).toBeGreaterThan(0);
        expect(of(slow, 3).past_limit?.state).toBe('counted');
      } finally {
        await locker.query('ROLLBACK');
        await locker.end();
      }
      // No time left in the pass: no count is started.
      const late = await pruning(limits, READER, { totalMs: 4_900, statementMs: 5_000 }).catch(
        (error: unknown) => error,
      );
      expect(late).toMatchObject({ channels_read: 0, not_reached: 3 });
    }, 60_000);

    it('the pass counts with the limits of the last inventory read, and counts again as soon as it has some', async () => {
      let known: PruneLimits | undefined;
      const sent: EngineDatabasePass[] = [];
      // A machine where every folder exists: the server is in a container behind a published
      // port, so nothing of it may be asked.
      let asked = 0;
      const yes =
        <T>(value: T) =>
        () => {
          asked += 1;
          return Promise.resolve(value);
        };
      const everywhere: FileSystem = {
        readText: yes(String(Math.floor(versionNum / 10_000))),
        realpath: (folder) => yes(folder)(),
        device: yes(1n),
        space: yes({ free: 1n, total: 2n }),
      };
      const sql: string[] = [];
      const sync = new EngineDatabaseSync({
        login: () => Promise.resolve(loginOf(READER)),
        send: (pass) => {
          sent.push(pass);
          return Promise.resolve(true);
        },
        now: () => Date.now(),
        log: { info: () => undefined, warn: () => undefined, error: () => undefined },
        pruneLimits: () => known,
        files: everywhere,
        trace: (text) => sql.push(text),
      });
      const engine = engineWith(ENGINE, profile);
      sync.configure([engine]);
      const answer = (pass: EngineDatabasePass | undefined): RecipeAnswer<'pruning'> | undefined =>
        pass?.recipes?.pruning;
      try {
        const first = await sync.runPass(ENGINE);
        expect(answer(first)).toMatchObject({ status: 'ok', data: { limits_at: null } });
        // Still none: the hourly set waits for its hour.
        expect((await sync.runPass(ENGINE))?.sets).toEqual(['fast']);
        known = limitsOf({ 1: { days: LIMIT } });
        const next = await sync.runPass(ENGINE);
        expect(next?.sets).toEqual(['fast', 'slow']);
        expect(next?.recipes?.pruning).toMatchObject({
          data: {
            limits_at: known.at,
            channels: expect.arrayContaining([
              expect.objectContaining({ past_limit: expect.objectContaining({ past_limit: 33 }) }),
            ]),
          },
        });
        expect((await sync.runPass(ENGINE))?.sets).toEqual(['fast']);
        // A live read starts no count, however often it is asked; what is known it answers.
        const counts = () => sql.filter(isCount).length;
        expect(counts()).toBe(1);
        known = limitsOf({ 1: { days: LIMIT }, 2: { days: 365 } });
        const read = await sync.read(engine, { recipe: 'pruning' }, 'agent');
        if (read.status !== 'ok' || read.data.answer?.status !== 'ok') throw new Error('no answer');
        const live = read.data.answer.data as Pruning;
        expect(of(live, 1)).not.toHaveProperty('past_limit');
        expect(of(live, 1).oldest_received_at).toBeGreaterThan(0);
        expect(of(live, 2).past_limit).toMatchObject({ state: 'counted', past_limit: 0 });
        expect(counts()).toBe(1);
        expect(JSON.stringify(read)).not.toContain('[[hidden');
        // `older_than` is the one live read that counts: once, for a person and for an agent.
        const question = {
          recipe: 'older_than',
          channel_id: channelUuid(1),
          days: 14,
          errored: false,
        };
        for (const [n, issuer] of [
          [2, undefined],
          [3, 'agent'],
        ] as const) {
          const older = await sync.read(engine, question, issuer);
          expect(older).toMatchObject({
            status: 'ok',
            data: {
              recipe: 'older_than',
              outcome: 'ok',
              channels: { listed: 3 },
              answer: { data: { channel_id: channelUuid(1), days: 14, older_than: 42 } },
            },
          });
          expect(JSON.stringify(older)).not.toContain('[[hidden');
          expect(counts()).toBe(n);
        }

        // A published port: the folder of that name "exists" here, and it is still a no.
        expect(next?.recipes?.disk).toEqual({ status: 'failed', code: 'not_same_machine' });
        expect(await sync.read(engine, { recipe: 'disk' }, 'agent')).toMatchObject({
          status: 'ok',
          data: { outcome: 'ok', answer: { status: 'failed', code: 'not_same_machine' } },
        });
        expect(asked).toBe(0);
        expect(sql).toContain(ENGINE_SQL.same_machine());
        expect(sql).not.toContain(ENGINE_SQL.folders());
      } finally {
        sync.stop();
      }
      expect(sent.length).toBe(4);
    }, 60_000);

    it('sends no count where the oldest message gives the answer: 200,000 messages and none past the limit', async () => {
      const sent: string[] = [];
      const ask = (days: number, channel = 2) =>
        pruning(
          limitsOf({ [channel]: { days } }),
          READER,
          {},
          { trace: (text) => sent.push(text) },
        );
      const started = performance.now();
      const none = of(await ask(365), 2);
      print(
        `none past the limit: ${Math.round(performance.now() - started)} ms with the connection`,
        `${sent.filter(isCount).length} counts sent, ${JSON.stringify(none)}`,
      );
      expect(none.past_limit).toEqual({
        state: 'counted',
        limit_days: 365,
        errored: false,
        past_limit: 0,
        capped: false,
        with_error: 0,
        queued: 0,
        unfinished: 0,
        removable: 0,
      });
      // An empty channel, too. The oldest message inside the two days of grace: channel 2's is of 60
      // days, so 58 days and a bit is inside and 57 is not.
      expect(of(await ask(30, 3), 3).past_limit).toMatchObject({ state: 'counted', past_limit: 0 });
      expect(of(await ask(59), 2).past_limit).toMatchObject({ state: 'counted', past_limit: 0 });
      expect(sent.filter(isCount)).toEqual([]);
      // Control: one that is past it is counted, and the search finds that text.
      expect(of(await ask(57), 2).past_limit).toMatchObject({ past_limit: 50_000 });
      expect(sent.filter(isCount)).toHaveLength(1);
    }, 60_000);

    it('12 past the limit and 199,988 new ones: the plan, the time, and the owner’s number', async () => {
      await owner.query(`${channelTables(4)}
        INSERT INTO d_m4 (id, received_date, processed)
          SELECT g, now() - (CASE WHEN g <= 12 THEN interval '60 days' ELSE interval '2 days' END), true
          FROM generate_series(1, ${BIG}) g;
        INSERT INTO d_mm4 (id, message_id, received_date, status)
          SELECT c, m.id, m.received_date,
            CASE WHEN c = 0 THEN 'T' WHEN c = 1 AND m.id % 4 = 0 THEN 'E' ELSE 'S' END
          FROM d_m4 m, generate_series(0, 2) c;
        ANALYZE d_m4; ANALYZE d_mm4;`);
      const reader = await connect(READER, PASSWORD);
      try {
        const text = (ENGINE_SQL.past_limit as (p: SqlParts) => string)({
          schema: 'public',
          versionNum,
          localId: '4',
        });
        const started = performance.now();
        const found = await reader.query({
          text: `EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) ${text}`,
          values: ['32 days', 50_000, false],
          rowMode: 'array',
        });
        const ms = Math.round(performance.now() - started);
        print(
          `the count on ${BIG} messages, 12 past the limit: ${ms} ms`,
          (found.rows as string[][]).map((r) => r[0]).join('\n'),
        );
        expect(ms).toBeLessThan(5_000);
      } finally {
        await reader.end();
      }
      const past = of(await pruning(limitsOf({ 4: { days: LIMIT } })), 4).past_limit;
      expect(past).toMatchObject({
        capped: false,
        ...(await owner.query(independent(4, LIMIT, false))).rows[0],
      });
      expect(past).toMatchObject({ past_limit: 12, with_error: 3, removable: 9 });
    }, 120_000);

    it('where ids do not rise with the date, 0 says only that the oldest message is within the limit', async () => {
      await owner.query(channelTables(5));
      await owner.query(
        channelMessages(5, [
          { what: 'new', rows: 'TS', age: 1, n: 2 },
          { what: 'an old date under a new id', rows: 'TS', age: 45, n: 3 },
        ]),
      );
      const channel = of(await pruning(limitsOf({ 5: { days: LIMIT } })), 5);
      expect(channel.past_limit).toMatchObject({ state: 'counted', past_limit: 0 });
      expect(Date.now() - channel.oldest_received_at!).toBeLessThan(2 * 86_400_000);
      expect((await owner.query(independent(5, LIMIT, false))).rows[0]).toMatchObject({
        past_limit: 3,
      });
    });

    it('counts a channel past its limit every six hours, and at once when its limit or its setting changed', async () => {
      const HOUR = 60 * 60 * 1000;
      const start = Date.now();
      const counts = new Map<string, CountMade>();
      let sent = 0;
      const at = async (
        hours: number,
        limit: { days: number | null; errored?: boolean } | undefined,
        limits: Partial<DatabaseLimits> = {},
      ) => {
        sent = 0;
        const now = start + hours * HOUR;
        const data = await pruning(
          limitsOf(limit === undefined ? {} : { 1: limit }, now),
          READER,
          limits,
          {
            counts,
            now,
            trace: (text) => {
              if (isCount(text)) sent += 1;
            },
          },
        );
        return of(data, 1);
      };
      const LIMITED_30 = { days: LIMIT };
      expect((await at(0, LIMITED_30)).past_limit).toMatchObject({ past_limit: 33 });
      expect(sent).toBe(1);
      for (const hours of [1, 2, 3, 4, 5, 5.9]) {
        const between = await at(hours, LIMITED_30);
        expect(between, String(hours)).not.toHaveProperty('past_limit');
        expect(between.oldest_received_at).toBeGreaterThan(0);
        expect(sent).toBe(0);
      }
      expect((await at(6, LIMITED_30)).past_limit?.state).toBe('counted');
      expect(sent).toBe(1);
      // Another limit, another setting: at once, then the six hours again.
      for (const changed of [{ days: LIMIT + 1 }, { days: LIMIT + 1, errored: true }]) {
        expect((await at(7, changed)).past_limit).toMatchObject({
          limit_days: changed.days,
          errored: 'errored' in changed,
        });
        expect(sent).toBe(1);
        expect(await at(8, changed)).not.toHaveProperty('past_limit');
      }
      // What was said in between replaced the count at the hub: back at the limit, it is made anew.
      for (const [other, state] of [
        [{ days: null }, 'no_message_limit'],
        [undefined, 'limits_not_known'],
      ] as const) {
        await at(20, LIMITED_30);
        expect((await at(21, other)).past_limit).toEqual({ state });
        expect((await at(22, LIMITED_30)).past_limit?.state).toBe('counted');
        expect(sent).toBe(1);
        counts.clear();
      }
      // A count that ran out of time was as dear: it is said once and waits as long.
      const locker = await connect(OWNER, PASSWORD);
      try {
        await locker.query('BEGIN; LOCK TABLE d_mm1 IN ACCESS EXCLUSIVE MODE');
        expect((await at(30, LIMITED_30, { lockMs: 200 })).past_limit).toEqual({
          state: 'not_reached',
        });
        expect(sent).toBe(1);
        expect(await at(31, LIMITED_30, { lockMs: 200 })).not.toHaveProperty('past_limit');
        expect(sent).toBe(0);
      } finally {
        await locker.query('ROLLBACK');
        await locker.end();
      }
      expect((await at(36, LIMITED_30)).past_limit?.state).toBe('counted');
    }, 60_000);

    it('counts at once after the connection changed; the load of one pass on 250 channels', async () => {
      const CHANNELS = 250;
      // Each with 100 messages of two destinations; every fifth has some past the limit.
      const ids = Array.from({ length: CHANNELS - 5 }, (_, i) => 101 + i);
      for (const n of ids) {
        await owner.query(`${channelTables(n)}
          INSERT INTO d_m${n} (id, received_date, processed)
            SELECT g, now() - (CASE WHEN g <= 20 AND ${n % 5} = 0 THEN interval '60 days' ELSE interval '2 days' END), true
            FROM generate_series(1, 100) g;
          INSERT INTO d_mm${n} (id, message_id, received_date, status)
            SELECT c, m.id, m.received_date,
              CASE WHEN c = 0 THEN 'T' WHEN m.id % 50 = 0 THEN 'Q' ELSE 'S' END
            FROM d_m${n} m, generate_series(0, 2) c;`);
      }
      const all = [1, 2, 3, 4, 5, ...ids];
      const known = limitsOf(Object.fromEntries(all.map((n) => [n, { days: LIMIT }])));
      let sql: string[] = [];
      let hours = 0;
      const sync = new EngineDatabaseSync({
        login: () => Promise.resolve(loginOf(READER)),
        send: () => Promise.resolve(true),
        now: () => Date.now() + hours * 3_600_000,
        log: { info: () => undefined, warn: () => undefined, error: () => undefined },
        pruneLimits: () => known,
        trace: (text) => sql.push(text),
      });
      const run = async (title: string) => {
        sql = [];
        const pass = await sync.runPass(ENGINE);
        const kinds = new Map<string, number>();
        for (const text of sql) {
          const kind = text
            .replace(/d_(m{1,2}|ms)\d+/g, 'd_$1N')
            .replace(/\s+/g, ' ')
            .trim();
          kinds.set(kind, (kinds.get(kind) ?? 0) + 1);
        }
        print(
          `${title}, ${CHANNELS} channels: ${sql.length} statements, ${pass?.took_ms} ms`,
          [
            ...Object.entries((pass?.recipes ?? {}) as Record<string, RecipeAnswer>).map(
              ([name, a]) => `${name}: ${a.status === 'ok' ? `${a.took_ms} ms` : a.code}`,
            ),
            ...[...kinds]
              .filter(([, n]) => n > 1)
              .map(([kind, n]) => `${n} x ${kind.slice(0, 90)}`),
          ].join('\n'),
        );
        return { pass, counts: sql.filter(isCount).length };
      };
      // Channels 1, 2 and 4, and every fifth of the others.
      const past = 3 + ids.filter((n) => n % 5 === 0).length;
      try {
        sync.configure([engineWith(ENGINE, profile)]);
        const first = await run('the first pass, both sets');
        expect(first.pass?.channels?.listed).toBe(CHANNELS);
        expect(first.counts).toBe(past);
        const fast = await run('a fast pass');
        expect(fast.pass?.sets).toEqual(['fast']);
        expect(fast.counts).toBe(0);
        hours = 1;
        const hourly = await run('an hourly pass between the counts');
        expect(hourly.pass?.sets).toEqual(['fast', 'slow']);
        expect(hourly.counts).toBe(0);
        // The connection changed: what was counted was counted elsewhere.
        sync.configure([
          engineWith(ENGINE, profileAt(at, { credentials: { enc: 'BB', ct: 'BB' } })),
        ]);
        expect((await run('after a change of the connection')).counts).toBe(past);
      } finally {
        sync.stop();
      }
    }, 180_000);
  },
);
