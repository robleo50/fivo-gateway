import { describe, expect, it } from 'vitest';
import { sqlUses } from '../src/code/sql';
import type { SqlProduct } from '../src/code/sql';

// M35, gate B, second run, CRITICAL 2: the grammar of the SQL reader is positive. Generated: what
// nobody listed must come out as "a table, not known", never as a table. JOHNSON is the word
// that must not leave. All made up.

const PRODUCTS: (SqlProduct | undefined)[] = [
  undefined,
  'mysql',
  'postgres',
  'mssql',
  'oracle',
  'db2',
];
const nameOf = (product: SqlProduct | undefined): string => product ?? 'not known';
/** Every table name the reader gives, in one line; `unreadable` when it gives none at all. */
const tables = (sql: string, product?: SqlProduct): string =>
  (sqlUses(sql, true, product) ?? [])
    .flatMap((use) => use.tables)
    .sort()
    .join(',');
const hasJohnson = (sql: string, product?: SqlProduct): boolean =>
  /johnson/i.test(JSON.stringify(sqlUses(sql, true, product) ?? []));

const PRINTABLE = Array.from({ length: 95 }, (_, i) => String.fromCharCode(32 + i));
const PUNCTUATION = PRINTABLE.filter((c) => c !== ' ' && !/[A-Za-z0-9]/.test(c));
const PAIRS = PUNCTUATION.flatMap((a) => PUNCTUATION.map((b) => a + b));
const WORDS = ['rem', 'comment', 'go', 'then'];
const BETWEEN = [...PRINTABLE, ...PAIRS, ...WORDS];

describe('what stands between two tables', () => {
  // The only texts of the list that make a join or a list of tables, in every database: nothing
  // at all, and one letter, which is the short name of t.
  const isTrulyBetween = (x: string): boolean => x === ' ' || /^[A-Za-z]$/.test(x);

  it(`${BETWEEN.length} texts between "from t" and "join Johnson" or ", Johnson", by database`, () => {
    const rows: string[] = [];
    const wrong: string[] = [];
    for (const product of PRODUCTS) {
      for (const tail of [' join Johnson', ' , Johnson']) {
        const found: string[] = [];
        for (const x of BETWEEN) {
          const has = hasJohnson(`select * from t ${x}${tail}`, product);
          if (has) found.push(x);
          if (has !== isTrulyBetween(x))
            wrong.push(`${nameOf(product)}: ${JSON.stringify(x + tail)}`);
        }
        const letters = found.filter((x) => /^[A-Za-z]$/.test(x)).length;
        const others = found.filter((x) => !/^[A-Za-z]$/.test(x)).map((x) => JSON.stringify(x));
        rows.push(
          `| ${nameOf(product).padEnd(9)} | ${tail.trim().padEnd(12)} | ${letters} letters (a short name), ${others.join(' ') || 'nothing else'} |`,
        );
      }
    }
    process.stdout.write(
      `SQL GRAMMAR: where JOHNSON is reported as a table, of ${BETWEEN.length} texts between\n| database  | behind it    | the texts |\n${rows.join('\n')}\n`,
    );
    expect(wrong).toEqual([]);
  });

  it.each([
    ['two words that are no short name', 'select * from t a b join Johnson'],
    ['two words in front of a comma', 'select * from t a b , Johnson'],
    ['a number', 'select * from t 1 join Johnson'],
    ['a text', "select * from t 'x' join Johnson"],
    ['a word of the grammar as a short name', 'select * from t as join Johnson'],
    ['a join behind the end of the list', 'select * from t where a = 1 join Johnson'],
    ['a second list behind the end of the list', 'select * from t where a = 1 from Johnson'],
    [
      'two names in a row in a condition',
      'select * from t a join u b on a.x = b.x zz join Johnson',
    ],
    ['two names in a row behind SET', 'update t set a = 1 zz from Johnson'],
    ['a join behind the condition of a DELETE', 'delete from t where a = 1 zz join Johnson'],
    ['a bracket that does not close', 'select * from t where a in (1 join Johnson'],
    ['a bracket that was not opened', 'select * from t ) join Johnson'],
    ['a word of the grammar in a name', 'select * from t.join Johnson'],
    ['a text of another alphabet between', 'select * from t \u00a0 join Johnson'],
    ['a control character between', 'select * from t \u000b join Johnson'],
    ['a dash of Unicode between', 'select * from t \u2014 join Johnson'],
  ])('%s: no table is known', (_, sql) => {
    for (const product of PRODUCTS) expect(tables(sql, product), nameOf(product)).toBe('');
  });

  it('the control: what the grammar does read', () => {
    for (const product of PRODUCTS) {
      const read = (sql: string): string => tables(sql, product);
      expect(read('select * from t a join Johnson j on a.x = j.x where a.y = 1')).toBe('johnson,t');
      expect(read('select * from t as a, Johnson')).toBe('johnson,t');
      expect(read('select * from t left outer join Johnson on t.x = Johnson.x')).toBe('johnson,t');
      expect(read('update t set a = 1 from Johnson j where j.x = t.x')).toBe('johnson,t');
      expect(read('insert into t (a) select a from Johnson')).toBe('johnson,t');
      expect(read("select * from (select a from Johnson where b = 'x') s, t")).toBe('johnson,t');
    }
  });
});

describe('a word in something that is a comment somewhere', () => {
  const INSIDE = ['join Johnson on 1=1', ', Johnson', 'from Johnson'];
  const FORMS: [string, (inside: string) => string][] = [
    ['-- to the end of the line', (w) => `-- ${w}\n`],
    ['-- without a space', (w) => `--${w}\n`],
    ['/* */', (w) => `/* ${w} */`],
    ['/* /* */ */', (w) => `/* a /* b */ ${w} */`],
    ['#', (w) => `# ${w}\n`],
    ['//', (w) => `// ${w}\n`],
    ['{ }', (w) => `{ ${w} }`],
    ['rem', (w) => `rem ${w}\n`],
    ['REMARK', (w) => `REMARK ${w}\n`],
    ['comment', (w) => `comment ${w}\n`],
    ['%', (w) => `% ${w}\n`],
    ['!', (w) => `! ${w}\n`],
    ['<!-- -->', (w) => `<!-- ${w} -->`],
    ['(* *)', (w) => `(* ${w} *)`],
    ["'", (w) => `' ${w}\n`],
  ];
  const PLACES: [string, (comment: string) => string][] = [
    ['at the start', (c) => `${c} select * from t`],
    ['before FROM', (c) => `select a ${c} from t`],
    ['behind a table', (c) => `select * from t ${c} where a = 1`],
    ['in a condition', (c) => `select * from t a join u b on a.x = b.x ${c} where a.y = 1`],
    ['at the end', (c) => `select * from t ${c}`],
    ['behind the end of the list', (c) => `select * from t where a = 1 ${c}`],
    ['inside brackets, behind a table', (c) => `select * from (select * from t ${c}) s`],
    ['inside brackets, in a list of values', (c) => `select * from t where a in (1 ${c})`],
  ];

  it(`${FORMS.length} forms, ${PLACES.length} places, ${INSIDE.length} texts, by database: never a table`, () => {
    const wrong: string[] = [];
    const rows: string[] = [];
    for (const product of PRODUCTS) {
      /** The forms that left the table t readable in some place: those are comments there. */
      const readable = new Set<string>();
      let count = 0;
      for (const [form, make] of FORMS) {
        for (const [place, put] of PLACES) {
          for (const inside of INSIDE) {
            const sql = put(make(inside));
            count += 1;
            if (hasJohnson(sql, product))
              wrong.push(`${nameOf(product)}, ${form}, ${place}: ${inside}`);
            else if (tables(sql, product).split(',').includes('t')) readable.add(form);
          }
        }
      }
      rows.push(
        `| ${nameOf(product).padEnd(9)} | ${count} | 0 | ${[...readable].join('   ') || 'none: no comment is read'} |`,
      );
    }
    process.stdout.write(
      `SQL GRAMMAR: a word in a comment form\n| database  | cases | JOHNSON reported | forms behind which t is still read in some place |\n${rows.join('\n')}\n`,
    );
    expect(wrong).toEqual([]);
  });

  it('the control: a comment of the database itself leaves the statement read', () => {
    expect(tables('select * from t /* , Johnson */ where a = 1', 'oracle')).toBe('t');
    expect(tables('select * from t -- join Johnson on 1=1\n where a = 1', 'mssql')).toBe('t');
    expect(tables('select * from t # join Johnson on 1=1\n where a = 1', 'mysql')).toBe('t');
  });
});

describe('the inputs of the second gate run', () => {
  it.each(['//', '{', '%', '!', '@', 'rem'])(
    'no database known: "select * from t %s join Johnson" names no table',
    (x) => {
      expect(tables(`select * from t ${x} join Johnson`)).toBe('');
    },
  );
  it('H2 and Informix are not among the five: their comments are not read as tables', () => {
    expect(tables('select * from t // join Johnson')).toBe('');
    expect(tables('select * from t { join Johnson }')).toBe('');
    expect(tables('select * from t % join Johnson')).toBe('');
  });
  it.each([
    'select * from fn(1)',
    "select * from openrowset('a', 'b', 'c')",
    "select * from openquery(srv, 'select 1')",
  ])('N8: %s is a table that is not known', (sql) => {
    for (const product of PRODUCTS) {
      expect(sqlUses(sql, true, product)).toEqual([{ operation: 'read', tables: [], notKnown: 1 }]);
    }
  });
  it('the plain common part, and what is not in it', () => {
    const read = (sql: string): string => tables(sql);
    expect(read("select a, b from t where c = 'x' and d <> ? and e = :name;")).toBe('t');
    expect(read('select a from t where b = c + 1 and d > 2 and e < (f * 3)')).toBe('t');
    for (const sql of [
      'select a from t where b = c - 1',
      'select a from t where b = c / 2',
      'select a from t where b != 1',
      'select a from t where b = "x"',
      "select a from t where b = 'x\\\\'",
      'select a from t where b = @c',
      'select a from #t',
      'select a from t; select b from u',
      'select a from t$1',
      'select a from t\u00e9',
    ])
      expect(read(sql), sql).toBe('');
  });
});
