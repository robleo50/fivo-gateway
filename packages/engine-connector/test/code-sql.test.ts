import { describe, expect, it } from 'vitest';
import { holeChar } from '../src/code/shapes';
import { MAX_SQL_CHARS, sqlUses } from '../src/code/sql';
import type { SqlProduct } from '../src/code/sql';

// M35 O2, task 1.3: the tables of a SQL text and what is done with them. Made-up tables only.

const H = holeChar(0);
/** `write queue | read patient, visit | read ?1`: one line per operation. */
const said = (sql: string, product?: SqlProduct): string =>
  (sqlUses(sql, true, product) ?? [{ operation: 'unreadable', tables: [], notKnown: 0 }])
    .map((use) =>
      [use.operation, use.tables.join(','), use.notKnown > 0 ? `?${use.notKnown}` : '']
        .filter((part) => part !== '')
        .join(' '),
    )
    .sort()
    .join(' | ');

describe('the tables of a SQL text', () => {
  it.each([
    // each verb of the design
    ['select a, b from patient', 'read patient'],
    ['select 1', 'read'],
    ['insert into queue (id, body) values (?, ?)', 'write queue'],
    ['insert queue (id) values (1)', 'write queue'],
    ['insert ignore into queue values (1)', 'write queue'],
    ['replace into queue values (1)', 'write queue'],
    ["update patient set name = 'x', b = 2 where id = 1", 'write patient'],
    ['delete from patient where id = 1', 'delete patient'],
    ['truncate table patient', 'delete patient'],
    ['truncate patient', 'delete patient'],
    ['drop table if exists old_rows', 'delete old_rows'],
    [
      'create table if not exists copy_rows as select * from patient',
      'read patient | write copy_rows',
    ],
    // joins, comma joins, short names, sub-selects
    [
      'select * from patient p join visit v on v.pid = p.id left outer join site as s on s.id = v.site',
      'read patient,visit,site',
    ],
    [
      'select * from patient p, visit v, site where p.id = v.pid order by p.a, p.b',
      'read patient,visit,site',
    ],
    ['select a, b from (select a, b from inner_rows) x, other', 'read inner_rows,other'],
    ['select * from (patient p join visit v on p.id = v.pid)', 'read patient,visit'],
    ['select a from patient where id in (select pid from visit) and b = 1', 'read patient,visit'],
    ['select (select max(a) from visit) m from patient', 'read visit,patient'],
    ['select a from patient union all select b from visit', 'read patient,visit'],
    // names
    ['select * from dbo.Patient', 'read dbo.patient'],
    ['select * from srv.results.dbo.patient', 'read srv.results.dbo.patient'],
    ['select * from results..patient', 'read results.patient'],
    ['select * from "Patient"', 'read Patient', 'postgres'],
    ['select * from [dbo].[Order Rows]', 'read dbo.Order Rows', 'mssql'],
    ['select * from `patient`', 'read patient', 'mysql'],
    ['select * from PATIENT join Patient on 1 = 1', 'read patient'],
    // WITH: a query's name is not a table
    [
      'with a as (select * from patient), b (x) as (select x from a) select * from a join b on 1=1',
      'read patient',
    ],
    [
      'with recursive t as (select id from node union all select n.id from node n join t on 1=1) select * from t',
      'read node',
    ],
    [
      'with a as (select id from patient) update visit set x = 1 where id in (select id from a)',
      'read patient | write visit',
    ],
    ['select * from patient with (nolock) where a = 1', 'read patient', 'mssql'],
    [
      'select * from patient p (nolock) join visit v with (nolock, readpast) on 1=1',
      'read patient,visit',
      'mssql',
    ],
    // Only SQL Server has these hints: elsewhere the statement is not understood.
    ['select * from patient with (nolock) where a = 1', 'read ?1'],
    ['select * from patient with (nolock) where a = 1', 'read ?1', 'mysql'],
    // read and write in one statement
    ['insert into queue (id) select id from patient p where p.a = 1', 'read patient | write queue'],
    [
      'update visit set a = p.a from patient p where p.id = visit.pid',
      'read patient | write visit',
    ],
    [
      'update p set p.a = 1 from patient p join visit v on v.pid = p.id',
      'read visit | write patient',
    ],
    ['delete p from patient p join visit v on v.pid = p.id', 'delete patient | read visit'],
    ['delete from patient using visit where visit.pid = patient.id', 'delete patient | read visit'],
    [
      'merge into queue q using (select id from patient) s on (q.id = s.id) when matched then update set a = 1 when matched then delete when not matched then insert (id) values (s.id)',
      'read patient | write queue',
    ],
    [
      'merge queue as q using staging as s on q.id = s.id when not matched then insert (id) values (1);',
      'read staging | write queue',
    ],
    ['select a, b into copy_rows from patient', 'read patient | write copy_rows'],
    ['insert into queue values (1) on conflict (id) do update set a = 1', 'write queue'],
    ['insert into queue values (1) on duplicate key update a = 1', 'write queue'],
    ['select a from patient for update', 'read patient'],
    ['update top (5) queue set a = 1', 'write queue'],
    ['delete top (5) from queue', 'delete queue'],
    ['select top 5 a from queue', 'read queue'],
    // procedures
    ['exec dbo.add_row 1, 2', 'call dbo.add_row'],
    ['exec @rc = add_row 1', 'call add_row', 'mssql'],
    ['{call add_row(?, ?)}', 'call add_row', 'oracle'],
    ['{? = call add_row(?)}', 'call add_row', 'db2'],
    ['call add_row(1)', 'call add_row'],
    ['exec (@text)', 'call ?1'],
    ['execute immediate x', 'call ?1'],
    // several statements
    [
      'delete from queue; insert into queue select * from staging;',
      'delete queue | read staging | write queue',
      'mysql',
    ],
    // What ends a statement is not the same everywhere.
    ['delete from queue; insert into queue select * from staging;', 'not_known ?1'],
    // words that are not what they look like
    ["select a from patient where note = 'copied from visit; delete from site'", 'read patient'],
    ["select a from patient where note = 'it''s from visit'", 'read patient'],
    ['select a -- from visit\n from patient', 'read patient', 'mssql'],
    ['select a /* from visit */ from patient', 'read patient', 'oracle'],
    // What a comment is, is not the same everywhere.
    ['select a -- from visit\n from patient', 'read ?1'],
    ['select a /* from visit */ from patient', 'read ?1'],
    [
      'select extract(year from born), trim(both from a), substring(b from 2) from patient',
      'read patient',
    ],
    ['select a from patient where a is distinct from b', 'read patient'],
    // N8: a function where a table stands is a table that is not known.
    ['select * from rows_of(1) r join patient on 1=1', 'read ?1', 'postgres'],
    ['select * from fn(1)', 'read ?1'],
    ["select * from openrowset('SQLNCLI', 'x', 'select 1')", 'read ?1', 'mssql'],
    ["select * from openquery(srv, 'select 1') q join patient on 1=1", 'read ?1', 'mssql'],
    ['select * from patient cross apply dbo.rows_of(patient.id) r', 'read ?1', 'mssql'],
    ['select a from dual', 'read'],
    ['select a into :value from patient', 'read patient | write'],
    ['select a from patient join visit using (pid)', 'read patient,visit'],
  ] as [string, string, SqlProduct?][])('%s', (sql, expected, product) => {
    expect(said(sql, product)).toBe(expected);
  });

  it.each([
    [`select * from patient_${H}`, 'read ?1'],
    [`select * from ${H}`, 'read ?1'],
    [`select * from ${H}.patient`, 'read ?1'],
    [`select * from dbo.${H} join visit on 1=1`, 'read visit ?1'],
    ['select * from patient_${year}', 'read ?1'],
    ['select * from ${table} t, visit', 'read visit ?1'],
    [`select * from "p${H}"`, 'read ?1'],
    [`insert into queue values (${H}, '${H}')`, 'write queue'],
    [`${H} from patient`, 'not_known patient'],
    [H, 'not_known'],
  ])('a value filled in when it runs: %s', (sql, expected) => {
    expect(said(sql)).toBe(expected);
  });

  it('a quote or a comment that does not end is not read', () => {
    expect(sqlUses("select a from patient where b = 'x")).toBeUndefined();
    expect(sqlUses('select a /* from patient', true, 'mysql')).toBeUndefined();
    expect(said('select a /* from patient')).toBe('read ?1');
  });

  it('300,000 characters of brackets, and one name of that length', () => {
    const start = performance.now();
    sqlUses('select * from ('.repeat(20_000));
    sqlUses(`select * from ${'a'.repeat(300_000)}`);
    sqlUses('with a as ('.repeat(27_000));
    expect(performance.now() - start).toBeLessThan(5_000);
  });

  // Gate B, C4. JOHNSON stands where one database at least sees a comment or a text.
  const EVERY = [undefined, 'mysql', 'postgres', 'mssql', 'oracle', 'db2'] as const;
  it.each([
    'select * from t # from JOHNSON',
    'select * from t #from JOHNSON\n',
    'select * from t --from JOHNSON',
    'select * from t -- x\r from JOHNSON',
    'select * from t /* a /* b */ , JOHNSON */',
    'select * from t /*! , JOHNSON */',
    'select * from t /*!50000 join JOHNSON on 1=1 */',
    'select * from t /*M! , JOHNSON */',
    'select /*+ index(t) from JOHNSON */ a from t',
    "select a from t where b = 'x\\' from JOHNSON -- '",
    "select a from t where b = 'x\\', c = ' , JOHNSON '",
    "select a from t where b = $$ it's $$ or c = $$ from JOHNSON $$",
    "select a from t where b = $m$ ' $$ , JOHNSON $m$",
    "select a from t where b = E'x\\' from JOHNSON'",
    "select a from t where b = q'[it's from JOHNSON]'",
    "select a from t where b = nq'!it's from JOHNSON!'",
    'select a from t where b = "x\\" from JOHNSON "',
    'select a as [from JOHNSON] from t',
    'select a as `x from JOHNSON` from t',
    'select a from t from JOHNSON',
    'revoke select on t from JOHNSON',
    'grant select on t to JOHNSON',
    'create user JOHNSON',
    'copy t from JOHNSON',
    'fetch next from JOHNSON',
    'show tables from JOHNSON',
    'select a, b from t into x, JOHNSON',
    'insert into t select a from u on duplicate key update a = 1, JOHNSON = 2',
    'select a from t ${more}, JOHNSON',
    'select a from t order by a, JOHNSON',
    'select trim(both from JOHNSON) from t',
    'select greatest(a from JOHNSON) from t',
    "select a from t where b = 'JOHNSON' or c = N'from JOHNSON'",
    "select a from t where b = U&'\\0041 from JOHNSON'",
    'select a from t where b = "from JOHNSON"',
    'select a from t for update of JOHNSON',
    'exec addlogin JOHNSON',
  ])('a word of a comment, a text or a person is no table: %s', (sql) => {
    for (const product of EVERY) expect(said(sql, product)).not.toMatch(/johnson/i);
  });
  it('the control: the same word where only a table stands', () => {
    for (const product of EVERY) {
      expect(said('select a from t join JOHNSON j on 1 = 1', product)).toBe('read t,johnson');
      // A comment is understood only where the database is known.
      expect(said('select a /* b */ from t join JOHNSON j on 1 = 1 -- c', product)).toBe(
        product === undefined ? 'read ?1' : 'read t,johnson',
      );
    }
  });
  it.each<[SqlProduct | undefined, string, string]>([
    ['mysql', 'select * from t # from u', 'read t'],
    [undefined, 'select * from t # from u', 'read ?1'],
    ['mssql', 'insert into #work select a from patient', 'read patient | write'],
    [undefined, 'insert into #work select a from patient', 'write ?1'],
    ['mssql', 'select "from", [join] from patient', 'read patient'],
    ['mssql', 'select a from t /* a /* b */ c */ join u on 1=1', 'read t,u'],
    ['oracle', "select a from t where b = q'[it's]' and c in (select d from u)", 'read t,u'],
    ['postgres', "select a from t where b = $x$ it's $x$ and c in (select d from u)", 'read t,u'],
    ['postgres', "select a from t where b = E'it\\'s' and c in (select d from u)", 'read t,u'],
    ['mysql', 'select 5--1 from t', 'read t'],
    [undefined, 'select a from "Patient" where b = 1', 'read ?1'],
    ['db2', 'select a from "Patient" where b = 1', 'read Patient'],
    [undefined, 'select a from `Patient`', 'read ?1'],
    ['mysql', 'select a from `Patient`', 'read Patient'],
    [undefined, "select a from t where b = 'c:\\' ", 'read ?1'],
    ['oracle', "select a from t where b = 'c:\\' ", 'read t'],
  ])('%s: %s', (product, sql, expected) => {
    // Lower case only where the text is not in quotes.
    expect(said(sql, product)).toBe(expected);
  });
  it('a text over the limit is not read', () => {
    expect(sqlUses(`select a from t where ${'b = 1 and '.repeat(MAX_SQL_CHARS / 10)}c = 1`)).toBe(
      undefined,
    );
  });
});
