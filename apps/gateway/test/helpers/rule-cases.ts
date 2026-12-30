/**
 * M30 L6: the shapes a check rule can have, each with the verdict Fivo owes it. ONE table: the
 * test builds every case in a real PostgreSQL, asks the screener's function there and the
 * gateway's own reading, and holds both to the verdict and the words written here. Made-up data.
 *
 * The class this closes: a rule Fivo did not understand was read as "no rule". Now every rule
 * that names a text column is read in full or blocks it (`rule_not_read`).
 */
export interface RuleCase {
  /** The column, in the table `ruled` unless `table` names another one. */
  column: string;
  type: string;
  /** The column's own constraints, as its owner writes them. */
  rule: string;
  /** What 300 and 40 of the 340 rows hold. */
  values: readonly [string, string];
  /** What clears it (`check_rule`, `shape`, `enumeration`) or the reason that blocks it. */
  verdict:
    | 'check_rule'
    | 'shape'
    | 'enumeration'
    | 'rule_not_read'
    | 'folds_words'
    | 'function_refused'
    | 'more_than_one_word'
    | 'key_link'
    | 'split_table';
  /** The words of a cleared column, sorted as the function gives them. */
  words?: readonly string[];
  /** A rule of the table `ruled`, beside its columns. */
  tableRule?: string;
  /** Run after the rows are in. */
  after?: string;
  /** A table of its own, made and filled by `make`; the column is `st`. */
  table?: string;
  make?: string;
  /** server_version_num from which, or below which, the case can be built. */
  from?: number;
  below?: number;
}

const IN = (column: string): string => `CHECK (${column} IN ('NEW', 'ERR'))`;
const both = ['ERR', 'NEW'] as const;
const NE = ['NEW', 'ERR'] as const;
const FILL = `SELECT CASE WHEN g <= 300 THEN 'NEW' ELSE 'ERR' END, g FROM generate_series(1, 340) g`;

/** Made before the cases: a collation that folds, an enumeration, the tables keys point at. */
export const RULE_CASES_BEFORE = `
  CREATE COLLATION folds (provider = icu, locale = 'und-u-ks-level2', deterministic = false);
  CREATE TYPE made_up_end AS ENUM ('NEW ', 'NEW', 'ERR');
  CREATE TABLE ends_bad (code text PRIMARY KEY CHECK (code IN ('UP ', 'DOWN')));
  CREATE TABLE ends_ok (code text PRIMARY KEY CHECK (code IN ('UP', 'DOWN')));
  CREATE TABLE ends_fold (code text COLLATE folds PRIMARY KEY);
  INSERT INTO ends_bad VALUES ('UP '), ('DOWN');
  INSERT INTO ends_ok VALUES ('UP'), ('DOWN');
  INSERT INTO ends_fold VALUES ('UP'), ('DOWN');`;
export const RULE_CASES_AFTER = `DROP TYPE made_up_end; DROP TABLE ends_bad, ends_ok, ends_fold;
  DROP COLLATION folds`;

export const RULE_CASES: readonly RuleCase[] = [
  // --- A list of words in a form Fivo reads: cleared by the rule, with the rule's words.
  {
    column: 't_in',
    type: 'text',
    rule: IN('t_in'),
    values: NE,
    verdict: 'check_rule',
    words: both,
  },
  {
    column: 't_any',
    type: 'text',
    rule: `CHECK (t_any = ANY (ARRAY['NEW', 'ERR']))`,
    values: NE,
    verdict: 'check_rule',
    words: both,
  },
  // The form of a varchar changes with pg_dump and a restore; the verdict must not.
  {
    column: 'v_in',
    type: 'varchar(4)',
    rule: IN('v_in'),
    values: NE,
    verdict: 'check_rule',
    words: both,
  },
  {
    column: 'v_any',
    type: 'varchar(4)',
    rule: `CHECK (v_any = ANY (ARRAY['NEW', 'ERR']::varchar[]))`,
    values: NE,
    verdict: 'check_rule',
    words: both,
  },
  {
    column: 'v_free',
    type: 'varchar',
    rule: IN('v_free'),
    values: NE,
    verdict: 'check_rule',
    words: both,
  },
  {
    column: 'c_pad',
    type: 'character(4)',
    rule: `CHECK (c_pad IN ('NEW ', 'ERR '))`,
    values: NE,
    verdict: 'check_rule',
    words: both,
  },
  {
    column: 'c_any',
    type: 'character(4)',
    rule: `CHECK (c_any = ANY (ARRAY['NEW', 'N ']::bpchar[]))`,
    values: ['NEW', 'N'],
    verdict: 'check_rule',
    words: ['N', 'NEW'],
  },
  {
    column: 't_lead',
    type: 'text',
    rule: `CHECK (t_lead IN (' NEW', 'NEW'))`,
    values: [' NEW', 'NEW'],
    verdict: 'check_rule',
    words: [' NEW', 'NEW'],
  },
  {
    column: 't_inner',
    type: 'text',
    rule: `CHECK (t_inner IN ('IN IT', 'it''s'))`,
    values: ['IN IT', "it's"],
    verdict: 'check_rule',
    words: ['IN IT', "it's"],
  },
  // A U& word is stored as the letters it stands for.
  {
    column: 't_uni',
    type: 'text',
    rule: `CHECK (t_uni IN (U&'\\004EEW', 'ERR'))`,
    values: NE,
    verdict: 'check_rule',
    words: both,
  },
  // A comma, brackets and the pattern's own text inside a word.
  {
    column: 't_comma',
    type: 'text',
    rule: `CHECK (t_comma IN ('A, B', 'ERR'))`,
    values: ['A, B', 'ERR'],
    verdict: 'check_rule',
    words: ['A, B', 'ERR'],
  },
  {
    column: 't_brackets',
    type: 'text',
    rule: `CHECK (t_brackets IN ('[A])', '(B]'))`,
    values: ['[A])', '(B]'],
    verdict: 'check_rule',
    words: ['(B]', '[A])'],
  },
  {
    column: 't_pattern',
    type: 'text',
    rule: `CHECK (t_pattern IN ('x''::text, ''y', 'ERR'))`,
    values: [`x'::text, 'y`, 'ERR'],
    verdict: 'check_rule',
    words: ['ERR', `x'::text, 'y`],
  },
  // Names that need quotes.
  {
    column: 'St at',
    type: 'text',
    rule: `CHECK ("St at" IN ('NEW', 'ERR'))`,
    values: NE,
    verdict: 'check_rule',
    words: both,
  },
  {
    column: 'Q"t',
    type: 'varchar(4)',
    rule: `CHECK ("Q""t" IN ('NEW', 'ERR'))`,
    values: NE,
    verdict: 'check_rule',
    words: both,
  },
  // Several rules, each read: the list is what all of them allow.
  {
    column: 't_two_ok',
    type: 'text',
    rule: `CHECK (t_two_ok IN ('OUT', 'ERR', 'NEW')) CHECK (t_two_ok IN ('OUT', 'ERR'))`,
    values: ['OUT', 'ERR'],
    verdict: 'check_rule',
    words: ['ERR', 'OUT'],
  },
  // --- No rule: the sample decides, as before.
  { column: 't_plain', type: 'text', rule: '', values: NE, verdict: 'shape', words: both },
  {
    column: 'k_ok',
    type: 'text',
    rule: 'REFERENCES ends_ok',
    values: ['DOWN', 'UP'],
    verdict: 'shape',
    words: ['DOWN', 'UP'],
  },
  {
    column: 'e_end',
    type: 'made_up_end',
    rule: '',
    values: ['NEW ', 'NEW'],
    verdict: 'enumeration',
    words: ['ERR', 'NEW', 'NEW '],
  },
  // --- Whole numbers: a rule cannot change how they are written. Read, it is the list; not
  // read, the sample decides as before.
  {
    column: 'n_in',
    type: 'integer',
    rule: `CHECK (n_in IN (1, 2))`,
    values: ['1', '2'],
    verdict: 'check_rule',
    words: ['1', '2'],
  },
  {
    column: 'n_free',
    type: 'integer',
    rule: `CHECK (n_free > 0)`,
    values: ['1', '2'],
    verdict: 'shape',
    words: ['1', '2'],
  },

  // --- A word that ends in a blank (decided in #617): blocked, also when no row holds it.
  {
    column: 'v_bad',
    type: 'varchar(4)',
    rule: `CHECK (v_bad IN ('NEW ', 'ERR '))`,
    values: ['NEW ', 'ERR '],
    verdict: 'function_refused',
  },
  {
    column: 'v_mix',
    type: 'varchar(4)',
    rule: `CHECK (v_mix IN ('NEW', 'ERR ', 'OLD'))`,
    values: ['NEW', 'ERR '],
    verdict: 'function_refused',
  },
  {
    column: 'v_any_bad',
    type: 'varchar(4)',
    rule: `CHECK (v_any_bad = ANY (ARRAY['NEW ', 'ERR']::varchar[]))`,
    values: ['NEW ', 'ERR'],
    verdict: 'function_refused',
  },
  {
    column: 't_bad',
    type: 'text',
    rule: `CHECK (t_bad IN ('NEW ', 'ERR'))`,
    values: ['NEW ', 'ERR'],
    verdict: 'function_refused',
  },
  {
    column: 't_unused',
    type: 'text',
    rule: `CHECK (t_unused IN ('NEW ', 'OUT', 'ERR'))`,
    values: ['OUT', 'ERR'],
    verdict: 'function_refused',
  },
  {
    column: 't_two',
    type: 'text',
    rule: `CHECK (t_two IN ('OUT', 'ERR')) CHECK (t_two IN ('OUT', 'ERR', 'NEW '))`,
    values: ['OUT', 'ERR'],
    verdict: 'function_refused',
  },

  // --- A rule that is not, in full, a list of this one column: blocked, whatever the rows hold.
  {
    column: 't_eq',
    type: 'text',
    rule: `CHECK (t_eq = 'NEW')`,
    values: ['NEW', 'NEW'],
    verdict: 'rule_not_read',
  },
  {
    column: 't_ne',
    type: 'text',
    rule: `CHECK (t_ne <> 'OLD')`,
    values: NE,
    verdict: 'rule_not_read',
  },
  {
    column: 't_or_null',
    type: 'text',
    rule: `CHECK (t_or_null IN ('NEW', 'ERR') OR t_or_null IS NULL)`,
    values: NE,
    verdict: 'rule_not_read',
  },
  {
    column: 't_and',
    type: 'text',
    rule: `CHECK (t_and IS NOT NULL AND t_and IN ('NEW', 'ERR'))`,
    values: NE,
    verdict: 'rule_not_read',
  },
  {
    column: 't_len',
    type: 'text',
    rule: `CHECK (length(t_len) <= 3)`,
    values: NE,
    verdict: 'rule_not_read',
  },
  {
    column: 't_regex',
    type: 'text',
    rule: `CHECK (t_regex ~ '^[A-Z]+$')`,
    values: NE,
    verdict: 'rule_not_read',
  },
  {
    column: 't_like',
    type: 'text',
    rule: `CHECK (t_like LIKE 'N%' OR t_like LIKE 'E%')`,
    values: NE,
    verdict: 'rule_not_read',
  },
  {
    column: 't_fn',
    type: 'text',
    rule: `CHECK (upper(t_fn) IN ('NEW', 'ERR'))`,
    values: NE,
    verdict: 'rule_not_read',
  },
  {
    column: 't_cast',
    type: 'text',
    rule: `CHECK (t_cast::varchar IN ('NEW', 'ERR'))`,
    values: NE,
    verdict: 'rule_not_read',
  },
  {
    column: 'v_cast',
    type: 'varchar(4)',
    rule: `CHECK (v_cast::text IN ('NEW', 'ERR'))`,
    values: NE,
    verdict: 'rule_not_read',
  },
  {
    column: 'v_typmod',
    type: 'varchar(4)',
    rule: `CHECK (v_typmod IN ('NEW'::varchar(3), 'ERR'))`,
    values: NE,
    verdict: 'rule_not_read',
  },
  {
    column: 't_collate',
    type: 'text',
    rule: `CHECK (t_collate COLLATE "C" IN ('NEW', 'ERR'))`,
    values: NE,
    verdict: 'rule_not_read',
  },
  {
    column: 't_num',
    type: 'text',
    rule: `CHECK (t_num::integer IN (1, 2))`,
    values: ['1', '2'],
    verdict: 'rule_not_read',
  },
  {
    column: 't_arr',
    type: 'text',
    rule: `CHECK (t_arr = ANY ('{NEW,ERR}'::text[]))`,
    values: NE,
    verdict: 'rule_not_read',
  },
  // An E'' word with a backslash, and one with a line break: not words Fivo knows letter for letter.
  {
    column: 't_esc',
    type: 'text',
    rule: `CHECK (t_esc IN (E'N\\\\W', 'ERR'))`,
    values: ['ERR', 'ERR'],
    verdict: 'rule_not_read',
  },
  {
    column: 't_break',
    type: 'text',
    rule: `CHECK (t_break IN (E'N\\nW', 'ERR'))`,
    values: ['ERR', 'ERR'],
    verdict: 'rule_not_read',
  },
  // Several rules: one that is not read blocks, whatever the other says.
  {
    column: 't_two_bad',
    type: 'text',
    rule: `CHECK (t_two_bad IN ('NEW', 'ERR')) CHECK (length(t_two_bad) < 9)`,
    values: NE,
    verdict: 'rule_not_read',
  },
  // A rule of several columns names each of them.
  {
    column: 't_multi_a',
    type: 'text',
    rule: '',
    tableRule: `CHECK (t_multi_a IN ('NEW', 'ERR') AND t_multi_b IS NOT NULL)`,
    values: NE,
    verdict: 'rule_not_read',
  },
  { column: 't_multi_b', type: 'text', rule: '', values: NE, verdict: 'rule_not_read' },
  // Not validated, not shared with the tables below, not enforced.
  {
    column: 't_notvalid',
    type: 'text',
    rule: '',
    after: `ALTER TABLE ruled ADD CONSTRAINT not_valid CHECK (t_notvalid IN ('NEW', 'ERR')) NOT VALID`,
    values: NE,
    verdict: 'rule_not_read',
  },
  {
    column: 't_noinherit',
    type: 'text',
    rule: `${IN('t_noinherit')} NO INHERIT`,
    values: NE,
    verdict: 'rule_not_read',
  },
  {
    column: 't_notenf',
    type: 'text',
    rule: `${IN('t_notenf')} NOT ENFORCED`,
    values: NE,
    verdict: 'rule_not_read',
    from: 180000,
  },

  // --- A collation that takes NEW and new as equal: blocked by the column itself.
  {
    column: 'f_rule',
    type: 'text COLLATE folds',
    rule: `CHECK (f_rule IN ('new', 'err'))`,
    values: ['NEW', 'err'],
    verdict: 'folds_words',
  },
  {
    column: 'f_plain',
    type: 'text COLLATE folds',
    rule: '',
    values: ['NEW', 'new'],
    verdict: 'folds_words',
  },
  {
    column: 'f_var',
    type: 'varchar(4) COLLATE folds',
    rule: '',
    values: ['NEW', 'new'],
    verdict: 'folds_words',
  },
  {
    column: 'f_pad',
    type: 'character(4) COLLATE folds',
    rule: '',
    values: ['NEW', 'new'],
    verdict: 'folds_words',
  },
  // --- Tried against it (the self-attack before round 4).
  // A padded word that is nothing but blanks is no word.
  {
    column: 'c_blank',
    type: 'character(4)',
    rule: `CHECK (c_blank IN ('  ', 'NEW'))`,
    values: ['NEW', 'NEW'],
    verdict: 'rule_not_read',
  },
  // The same word twice in a rule, and a rule that is twice the same.
  {
    column: 't_twice',
    type: 'text',
    rule: `CHECK (t_twice IN ('NEW', 'NEW', 'ERR')) CHECK (t_twice IN ('ERR', 'NEW'))`,
    values: NE,
    verdict: 'check_rule',
    words: both,
  },
  // No rule, and rows that differ in a blank at the end: the sample takes the blank for the
  // start of a second word, and the column stays blocked.
  {
    column: 'v_trail',
    type: 'varchar(4)',
    rule: '',
    values: ['NEW ', 'NEW'],
    verdict: 'more_than_one_word',
  },
  // A table below asked by itself is a split table, whatever its rule says.
  {
    table: 'rc_child',
    column: 'st',
    type: 'text',
    rule: '',
    make: `CREATE TABLE rc_above (st text CHECK (upper(st) = st), g integer);
      CREATE TABLE rc_child () INHERITS (rc_above);
      INSERT INTO rc_child ${FILL}`,
    values: NE,
    verdict: 'split_table',
  },
  // --- Tied by keys to a column that is blocked.
  {
    column: 'k_bad',
    type: 'text',
    rule: 'REFERENCES ends_bad',
    values: ['DOWN', 'DOWN'],
    verdict: 'key_link',
  },
  // PostgreSQL 18 refuses a key between a column that folds and one that does not.
  {
    column: 'k_fold',
    type: 'text',
    rule: 'REFERENCES ends_fold',
    values: ['DOWN', 'UP'],
    verdict: 'key_link',
    below: 180000,
  },

  {
    table: 'rc_row',
    column: 'st',
    type: 'text',
    rule: '',
    make: `CREATE TABLE rc_row (st text, g integer, CHECK (rc_row.* IS NOT NULL)); INSERT INTO rc_row ${FILL}`,
    values: NE,
    verdict: 'rule_not_read',
  },
  // --- Divided and inherited: a split table is blocked whatever its rules say.
  {
    table: 'rc_part',
    column: 'st',
    type: 'text',
    rule: '',
    make: `CREATE TABLE rc_part (st text CHECK (st IN ('NEW', 'ERR')), g integer) PARTITION BY RANGE (g);
      CREATE TABLE rc_part_1 PARTITION OF rc_part FOR VALUES FROM (0) TO (200);
      CREATE TABLE rc_part_2 PARTITION OF rc_part FOR VALUES FROM (200) TO (999);
      INSERT INTO rc_part ${FILL}`,
    values: NE,
    verdict: 'split_table',
  },
  {
    table: 'rc_part_own',
    column: 'st',
    type: 'text',
    rule: '',
    make: `CREATE TABLE rc_part_own (st text, g integer) PARTITION BY RANGE (g);
      CREATE TABLE rc_part_own_1 PARTITION OF rc_part_own FOR VALUES FROM (0) TO (200);
      CREATE TABLE rc_part_own_2 PARTITION OF rc_part_own FOR VALUES FROM (200) TO (999);
      ALTER TABLE rc_part_own_1 ADD CHECK (st IN ('NEW', 'ERR'));
      INSERT INTO rc_part_own ${FILL}`,
    values: NE,
    verdict: 'split_table',
  },
  {
    table: 'rc_part_odd',
    column: 'st',
    type: 'text',
    rule: '',
    make: `CREATE TABLE rc_part_odd (st text, g integer) PARTITION BY RANGE (g);
      CREATE TABLE rc_part_odd_1 PARTITION OF rc_part_odd FOR VALUES FROM (0) TO (200);
      CREATE TABLE rc_part_odd_2 PARTITION OF rc_part_odd FOR VALUES FROM (200) TO (999);
      ALTER TABLE rc_part_odd_2 ADD CHECK (length(st) < 9);
      INSERT INTO rc_part_odd ${FILL}`,
    values: NE,
    verdict: 'split_table',
  },
  {
    table: 'rc_inh',
    column: 'st',
    type: 'text',
    rule: '',
    make: `CREATE TABLE rc_inh (st text CHECK (st IN ('NEW', 'ERR')), g integer);
      CREATE TABLE rc_inh_1 () INHERITS (rc_inh);
      INSERT INTO rc_inh_1 ${FILL}`,
    values: NE,
    verdict: 'split_table',
  },
  // The column of the table below has another number there, and a rule of its own.
  {
    table: 'rc_inh_odd',
    column: 'st',
    type: 'text',
    rule: '',
    make: `CREATE TABLE rc_inh_odd (st text, g integer);
      CREATE TABLE rc_inh_odd_1 (extra integer, g integer, st text CHECK (upper(st) = st));
      ALTER TABLE rc_inh_odd_1 INHERIT rc_inh_odd;
      INSERT INTO rc_inh_odd ${FILL}`,
    values: NE,
    verdict: 'split_table',
  },
];

const quote = (name: string): string => `"${name.replaceAll('"', '""')}"`;
const literal = (value: string): string => `'${value.replaceAll("'", "''")}'`;

/** The SQL that builds the cases a server of this version can hold. */
export function ruleCasesSql(cases: readonly RuleCase[]): string {
  const ruled = cases.filter((one) => one.table === undefined);
  const rules = ruled.flatMap((one) => (one.tableRule === undefined ? [] : [one.tableRule]));
  return [
    `CREATE TABLE ruled (${[...ruled.map((one) => `${quote(one.column)} ${one.type} ${one.rule}`), ...rules].join(', ')})`,
    `INSERT INTO ruled SELECT ${ruled
      .map(
        ({ type, values: [first, second] }) =>
          `(CASE WHEN g <= 300 THEN ${literal(first)} ELSE ${literal(second)} END)::${type.replace(' COLLATE folds', '')}`,
      )
      .join(', ')} FROM generate_series(1, 340) g`,
    ...ruled.map((one) => `CREATE INDEX ON ruled (${quote(one.column)})`),
    ...cases.flatMap((one) => (one.after === undefined ? [] : [one.after])),
    ...cases.flatMap((one) =>
      one.make === undefined || one.table === undefined
        ? []
        : [one.make, `CREATE INDEX ON ${one.table} (st)`],
    ),
    ...[...new Set(cases.map((one) => one.table ?? 'ruled'))].map((table) => `ANALYZE ${table}`),
  ].join(';\n');
}

export const ruleCaseTables = (cases: readonly RuleCase[]): string[] => [
  ...new Set(cases.map((one) => one.table ?? 'ruled')),
];
