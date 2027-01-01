/**
 * M40, slice 1: the one list of SQL texts the gateway can send for an engine's own database. The
 * login may read message content (Rob, 2026-12-30); these texts are what keeps it in the
 * database. No database is needed here. engine-database.test.ts proves on a real PostgreSQL that
 * nothing outside this list is sent, and runs each text as a login that may read only the
 * allowed columns.
 */
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { ENGINE_SQL } from '../src/engine-database';
import type { SqlParts } from '../src/engine-database';
import { sqlOffences } from './helpers/engine-sql-check';

/** PostgreSQL 13 has another text for `locks`. */
const VERSIONS = [130000, 140000, 160000, 180000];
const texts = VERSIONS.flatMap((versionNum) =>
  Object.entries(ENGINE_SQL).map(([name, text]) => ({
    name,
    versionNum,
    sql: (text as (parts: SqlParts) => string)({ schema: 'public', versionNum, localId: '1' }),
  })),
);

describe('every SQL text the gateway can send to an engine’s database', () => {
  it('reads only the allowed tables and columns, in one SELECT', () => {
    if (process.env.ENGINE_DB_PRINT === '1') {
      for (const { name, sql } of texts.filter((t) => t.versionNum === 180000)) {
        process.stdout.write(`\n===== ${name} =====\n${sql.trim()}\n`);
      }
    }
    expect(texts.length).toBe(VERSIONS.length * Object.keys(ENGINE_SQL).length);
    const wrong = texts
      .map(({ name, versionNum, sql }) => ({ name, versionNum, offences: sqlOffences(sql) }))
      .filter(({ offences }) => offences.length > 0);
    expect(wrong).toEqual([]);
  });

  it('refuses a text that reads anything else: the check can fail', () => {
    for (const [sql, why] of [
      ['SELECT mc.content FROM "public"."d_mc1" mc', 'reads from d_mc1'],
      ['SELECT count(*)::int AS n FROM "public"."d_mcm1" m', 'reads from d_mcm1'],
      ['SELECT 1 AS ok FROM "public"."d_ma1" m LIMIT 0', 'reads from d_ma1'],
      ['SELECT x.value FROM "public"."configuration" x', 'reads from configuration'],
      ['SELECT content FROM d_mc1', 'the word d_mc1'],
      ['SELECT value FROM configuration', 'the word configuration'],
      ['SELECT * FROM "public"."d_m1" m', '* as a column list'],
      ['SELECT m.* FROM "public"."d_m1" m', '* as a column list'],
      ['SELECT mm.connector_name FROM "public"."d_mm1" mm', 'd_mm1.connector_name'],
      ['SELECT connector_name FROM "public"."d_mm1" mm', 'the word connector_name'],
      ['SELECT mm.status AS ok, mm FROM "public"."d_mm1" mm', 'the whole row of d_mm1'],
      ['SELECT max(mm::text) AS ok FROM "public"."d_mm1" mm', 'the whole row of d_mm1'],
      ['SELECT m.status FROM "public"."d_m1" m', 'd_m1.status'],
      ['SELECT a.query FROM pg_catalog.pg_stat_activity a', 'the word query'],
      ['SELECT a.client_addr FROM pg_catalog.pg_stat_activity a', 'the word client_addr'],
      ['SELECT s.x FROM pg_catalog.pg_stats s', 'reads from pg_catalog.pg_stats'],
      ['SELECT s.x FROM pg_stats s', 'the word pg_stats'],
      ["SELECT query_to_xml('SELECT content FROM d_mc1', true, true, '')", 'the word query_to_xml'],
      ["SELECT pg_read_file('x')", 'the word pg_read_file'],
      ['SELECT 1 AS ok; SELECT 1 AS ok', 'more than one statement'],
      ['DELETE FROM "public"."d_m1" m', 'not a SELECT'],
      [
        'WITH x AS (DELETE FROM "public"."d_m1" m RETURNING m.id) SELECT x.id FROM x',
        'the word delete',
      ],
      ['SELECT m.id FROM "public"."d_m1" m FOR UPDATE', 'the word for'],
      ['SELECT 1 AS ok -- x', 'a comment, a dollar quote or a backslash'],
    ] as const) {
      expect(sqlOffences(sql), sql).toContain(why);
    }
    // Control: the same form with allowed columns passes.
    expect(
      sqlOffences(
        'SELECT mm.id, mm.received_date FROM "public"."d_mm1" mm WHERE mm.status = \'Q\'',
      ),
    ).toEqual([]);
  });

  it('is sent from one place: no other code of the access holds or sends SQL', () => {
    const source = (file: string): string =>
      fs.readFileSync(fileURLToPath(new URL(`../src/${file}`, import.meta.url)), 'utf8');
    const access = source('engine-database.ts');
    expect(access.match(/session\.query\(/g)).toHaveLength(1);
    expect(access.match(/#client\.query/g)).toHaveLength(1);
    const pass = source('engine-database-pass.ts');
    expect(pass).not.toMatch(/\.query\(|SELECT /);
  });
});
