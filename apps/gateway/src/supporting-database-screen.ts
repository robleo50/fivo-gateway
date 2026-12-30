/**
 * M30 L6: the screen of one table of a supporting database. Each column is tested inside the
 * database by the screener's function, which returns numbers; the rules here and the rules in
 * the function that returns words are the same ones, and both have to agree before a word is
 * kept. A column is blocked unless a rule clears it. Whatever fails, is in doubt or was not
 * reached is blocked.
 */
import {
  SCREENER_NAME,
  SCREENER_RULES,
  codeWord,
  holdsPersonalWord,
  foldsSql,
  linkedColumnsSql,
  namingRulesSql,
  readRules,
  ruleWordsAreWords,
  ruleWordsPass,
  splitTableSql,
  valuePatternsOf,
} from '@fivo/protocol';
import type {
  ColumnFacts,
  ColumnKind,
  ColumnLabel,
  NamingRule,
  ScreenReason,
  ScreenedColumn,
  SecondLookState,
} from '@fivo/protocol';
import { DatabaseFailure, failureOf } from './engine-database';
import type { DatabaseSession } from './engine-database';
import {
  ENUM_LABELS_SQL,
  KIND_SQL,
  SupportingFailure,
  text,
  textOrNull,
  whole,
} from './supporting-database-access';
import type { Row } from './supporting-database-access';

/**
 * The second look (part B): the words of each code column in, one verdict per column out. It may
 * block a column and never clear one. Anything but one verdict per list is `failed`.
 */
export type SecondLookAnswer =
  { status: 'done'; blocked: boolean[] } | { status: 'not_available' } | { status: 'failed' };
export type SecondLook = (columns: string[][], timeoutMs: number) => Promise<SecondLookAnswer>;

/**
 * The hub waits 30 seconds for the answer of a read (ENGINE_READ_WAIT_MS), and that wait is not
 * made longer for a screen. So a screen has a time of its own that ends before it: the database
 * part first, then one look with what is left. A column the database part did not reach is
 * blocked (`not_reached`), and a look that was not ready is `failed`: never passed.
 */
export const SCREEN_TIME = { wholeMs: 25_000, connectMs: 5_000, databaseMs: 12_000 } as const;

/** Defaults that are the database's own time, as PostgreSQL writes them. */
const DATABASE_TIMES = new Set([
  'now()',
  'CURRENT_TIMESTAMP',
  'LOCALTIMESTAMP',
  'transaction_timestamp()',
  'statement_timestamp()',
  'clock_timestamp()',
  "(now() AT TIME ZONE 'utc'::text)",
  "(now() AT TIME ZONE 'UTC'::text)",
  "timezone('utc'::text, now())",
  "timezone('UTC'::text, now())",
  "(CURRENT_TIMESTAMP AT TIME ZONE 'utc'::text)",
  "(CURRENT_TIMESTAMP AT TIME ZONE 'UTC'::text)",
]);

const COLUMNS_SQL = `
SELECT a.attrelid::int8 AS rel, a.attnum::int AS att, a.attname::text AS c, quote_ident(a.attname) AS quoted,
  format_type(a.atttypid, a.atttypmod) AS type, ${KIND_SQL} AS kind,
  pg_get_expr(d.adbin, d.adrelid) AS default_text, col_description(a.attrelid, a.attnum) AS comment,
  CASE WHEN t.typtype = 'e' THEN ${ENUM_LABELS_SQL} END AS labels,
  CASE WHEN t.typtype = 'e' THEN t.typname::text END AS enum_name,
  CASE WHEN t.typtype = 'e' THEN obj_description(t.oid, 'pg_type') END AS enum_comment,
  CASE WHEN tn.nspname = 'pg_catalog' THEN t.typname::text END AS base,
  (SELECT coalesce(jsonb_agg(to_jsonb(r)), '[]'::jsonb)
    FROM (${namingRulesSql('a.attrelid', 'a.attname')}) r) AS rules,
  ${foldsSql('a.attrelid', 'a.attnum')} AS folds, ${splitTableSql('a.attrelid')} AS split,
  a.attgenerated <> '' AS computed
FROM pg_attribute a JOIN pg_type t ON t.oid = a.atttypid
JOIN pg_namespace tn ON tn.oid = t.typnamespace
LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
WHERE a.attrelid = $1::oid AND ($2::int IS NULL OR a.attnum = $2::int)
  AND a.attnum > 0 AND NOT a.attisdropped
ORDER BY a.attnum`;

const TABLE_SQL = `
SELECT c.oid::int8 AS oid FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = $1 AND c.relname = $2 AND c.relkind IN ('r', 'p')
  AND n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'`;

interface Column {
  rel: number;
  att: number;
  name: string;
  type: string;
  kind: ColumnKind;
  defaultText: string | null;
  comment: string | null;
  /** The name and the comment of its type, for an enumeration. */
  enumName: string | null;
  enumComment: string | null;
  /** On a split table: nothing else is asked about it. */
  split: boolean;
  /** The database computes it from other columns, whose names and comments are not looked at. */
  computed: boolean;
  /** The database's own list of words, when it has one. */
  rule: { words: string[]; from: 'enumeration' | 'check_rule' } | undefined;
  /**
   * What blocks the column before any sample: its collation takes words that differ as equal, a
   * check rule that names it is not read in full, or a word of a rule ends in a blank. No sample
   * clears it after that.
   */
  refusedBy: 'folds_words' | 'rule_not_read' | 'function_refused' | undefined;
}

const namingRules = (value: unknown): NamingRule[] =>
  (Array.isArray(value) ? value : []).map(
    (rule: { def?: unknown; plain?: unknown; own?: unknown }) => ({
      def: text(rule.def),
      plain: rule.plain === true,
      own: rule.own === true,
    }),
  );

function columnOf(row: Row): Column {
  const kind = row.kind as ColumnKind;
  let rule: Column['rule'];
  let refusedBy: Column['refusedBy'];
  if (kind === 'enumeration') rule = { words: row.labels as string[], from: 'enumeration' };
  else if (kind === 'text' && row.folds === true) refusedBy = 'folds_words';
  else if (kind === 'text' || kind === 'whole_number') {
    // A rule Fivo does not read in full blocks a text column: doubt is never "no rule".
    const read = readRules(text(row.base), text(row.quoted), namingRules(row.rules));
    if (read.state === 'rule_not_read') refusedBy = 'rule_not_read';
    else if (read.state === 'blank_at_end') refusedBy = 'function_refused';
    else if (read.words !== undefined) rule = { words: read.words, from: 'check_rule' };
  }
  if (
    rule !== undefined &&
    (rule.words.length === 0 || rule.words.length > SCREENER_RULES.maxDifferent)
  ) {
    rule = undefined;
  }
  return {
    rel: whole(row.rel),
    att: whole(row.att),
    name: text(row.c),
    type: text(row.type),
    kind,
    defaultText: textOrNull(row.default_text),
    comment: textOrNull(row.comment),
    enumName: textOrNull(row.enum_name),
    enumComment: textOrNull(row.enum_comment),
    // Anything but a plain "no" blocks.
    split: row.split !== false,
    computed: row.computed !== false,
    rule,
    refusedBy,
  };
}

/** What the numbers of a column say against it. Empty: its shape is that of a code. */
export function shapeReasons(facts: ColumnFacts): ScreenReason[] {
  const reasons: ScreenReason[] = [];
  const hit = (n: number | null, reason: ScreenReason): void => {
    if (n !== null && n > 0) reasons.push(reason);
  };
  hit(facts.digits, 'five_digits');
  hit(facts.dates, 'looks_like_date');
  hit(facts.ssns, 'looks_like_ssn');
  hit(facts.phones, 'looks_like_phone');
  hit(facts.addresses, 'looks_like_address');
  hit(facts.names, 'common_name');
  hit(facts.several_words, 'more_than_one_word');
  if (facts.longest !== null && facts.longest > SCREENER_RULES.maxLength) reasons.push('too_long');
  if (facts.filled < SCREENER_RULES.minFilled) reasons.push('too_few_values');
  if (facts.different !== null && facts.different > SCREENER_RULES.maxDifferent) {
    reasons.push('too_many_values');
  }
  if (facts.rarest === null || facts.rarest < SCREENER_RULES.minRowsPerValue) {
    if (facts.filled >= SCREENER_RULES.minFilled) reasons.push('rare_value');
  }
  return reasons;
}

const IDENTIFIER_REASONS: readonly ScreenReason[] = [
  'listed_name',
  'listed_comment',
  'key_link',
  'channel',
  'five_digits',
  'looks_like_date',
  'looks_like_ssn',
  'looks_like_phone',
  'looks_like_address',
  'common_name',
  'date_only',
  'second_look',
];
/** The label of a blocked column: a help for the person who reads it, never a clearance. */
const blockedLabel = (reasons: readonly ScreenReason[]): ColumnLabel =>
  reasons.some((reason) => IDENTIFIER_REASONS.includes(reason))
    ? 'identifier'
    : reasons.includes('too_long') || reasons.includes('more_than_one_word')
      ? 'free_text'
      : 'none';

/** What the function answers when it does not test a column (`state` of column_facts). */
const STATE_REASONS: Readonly<Record<number, ScreenReason>> = {
  1: 'not_granted',
  2: 'row_security',
  3: 'foreign_part',
  4: 'type_not_tested',
  6: 'split_table',
};

const FACT_FIELDS = [
  'rows_seen',
  'filled',
  'different',
  'rarest',
  'longest',
  'digits',
  'dates',
  'ssns',
  'phones',
  'addresses',
  'names',
  'several_words',
] as const satisfies readonly (keyof ColumnFacts)[];

interface Judged {
  cleared: boolean;
  label: ColumnLabel;
  reasons: ScreenReason[];
  facts?: ColumnFacts;
}

export interface ScreenOptions {
  screener?: string;
  /** Columns a channel's settings write a patient field into. */
  patientColumns?: readonly string[];
}

class Screen {
  readonly #session: DatabaseSession;
  readonly #screener: string;
  readonly #judged = new Map<string, Judged>();

  constructor(session: DatabaseSession, screener: string) {
    this.#session = session;
    this.#screener = screener;
  }

  async #facts(column: Column): Promise<ColumnFacts | ScreenReason> {
    const row = (
      await this.#session.query(
        `SELECT * FROM "${this.#screener}".column_facts($1::oid, $2::smallint)`,
        [column.rel, column.att],
      )
    )[0];
    if (row === undefined) return 'not_readable';
    const state = whole(row.state);
    if (state !== 0) return STATE_REASONS[state] ?? 'not_readable';
    return Object.fromEntries(
      FACT_FIELDS.map((field) => [field, row[field] === null ? null : whole(row[field])]),
    ) as unknown as ColumnFacts;
  }

  /** A column by itself: its name, its comment, its rule and its values. Key links come after. */
  async judge(column: Column): Promise<Judged> {
    const key = `${column.rel}.${column.att}`;
    const known = this.#judged.get(key);
    if (known !== undefined) return known;
    const judged = await this.#judge(column);
    this.#judged.set(key, judged);
    return judged;
  }

  async #judge(column: Column): Promise<Judged> {
    // Before everything else, and with no question to the function: no sample is read.
    if (column.split) return { cleared: false, label: 'none', reasons: ['split_table'] };
    const against: ScreenReason[] = [];
    const listed = (texts: readonly (string | null)[]): boolean =>
      texts.some((one) => one !== null && holdsPersonalWord(one));
    if (listed([column.name, column.enumName])) against.push('listed_name');
    if (listed([column.comment, column.enumComment])) against.push('listed_comment');
    if (column.computed) {
      const reasons: ScreenReason[] = [...against, 'type_not_tested'];
      return { cleared: false, label: blockedLabel(reasons), reasons };
    }
    let facts: ColumnFacts | undefined;
    try {
      const answer = await this.#facts(column);
      if (typeof answer === 'string') against.push(answer);
      else facts = answer;
    } catch (error) {
      const failure = failureOf(error);
      // The connection is gone or the time is up: the other columns say so too.
      if (failure.sqlstate === undefined && failure.code !== 'statement_timeout') throw failure;
      against.push('not_readable');
    }
    const blocked = (reasons: ScreenReason[]): Judged => ({
      cleared: false,
      label: blockedLabel(reasons),
      reasons,
      ...(facts === undefined ? {} : { facts }),
    });
    const cleared = (label: ColumnLabel, reason: ScreenReason): Judged => ({
      cleared: true,
      label,
      reasons: [reason],
      ...(facts === undefined ? {} : { facts }),
    });
    if (facts === undefined) return blocked(against.length === 0 ? ['not_readable'] : against);

    switch (column.kind) {
      case 'yes_no':
        return against.length > 0 ? blocked(against) : cleared('safe', 'yes_no');
      case 'time':
      case 'time_without_zone':
        if (column.defaultText === null || !DATABASE_TIMES.has(column.defaultText)) {
          against.push('time_without_default');
        }
        return against.length > 0 ? blocked(against) : cleared('time', 'database_time');
      case 'date':
        return blocked([...against, 'date_only']);
      case 'enumeration':
      case 'text':
      case 'whole_number': {
        // The function gives no word of such a column either.
        if (column.refusedBy !== undefined) return blocked([...against, column.refusedBy]);
        if (column.rule !== undefined) {
          if (column.rule.from === 'check_rule' && !ruleWordsAreWords(column.rule.words)) {
            against.push('rule_not_read');
          } else if (!ruleWordsPass(column.rule.words)) against.push('common_name');
          return against.length > 0 ? blocked(against) : cleared('code', column.rule.from);
        }
        const reasons = [...against, ...shapeReasons(facts)];
        return reasons.length > 0 ? blocked(reasons) : cleared('code', 'shape');
      }
      default:
        return blocked([...against, 'type_not_tested']);
    }
  }

  /** True when a column tied to this one by keys does not pass by itself, or there are too many. */
  async tiedToBlocked(column: Column): Promise<boolean> {
    const rows = await this.#session.query(linkedColumnsSql('$1::oid', '$2::smallint'), [
      column.rel,
      column.att,
    ]);
    if (rows.length > SCREENER_RULES.maxLinks + 1) return true;
    for (const row of rows) {
      const rel = whole(row.rel);
      const att = whole(row.att);
      if (rel === column.rel && att === column.att) continue;
      const other = (await this.#session.query(COLUMNS_SQL, [rel, att]))[0];
      if (other === undefined || !(await this.judge(columnOf(other))).cleared) return true;
    }
    return false;
  }

  /** The words the function gives for a column both sides cleared; undefined when it does not. */
  async words(column: Column): Promise<string[] | undefined> {
    const row = (
      await this.#session.query(
        `SELECT "${this.#screener}".column_words($1::oid, $2::smallint) AS words`,
        [column.rel, column.att],
      )
    )[0];
    const words = row?.words;
    if (!Array.isArray(words) || words.length === 0) return undefined;
    if (words.length > SCREENER_RULES.maxDifferent) return undefined;
    if (!words.every((word) => codeWord.safeParse(word).success)) return undefined;
    const given = words as string[];
    if (column.rule !== undefined) {
      const listed = new Set(column.rule.words);
      return given.every((word) => listed.has(word)) && ruleWordsPass(given) ? given : undefined;
    }
    return given.every(
      (word) => word.length <= SCREENER_RULES.maxLength && valuePatternsOf(word).length === 0,
    )
      ? given
      : undefined;
  }
}

/** Screens every column of one table. The words of a column are asked for only once it passed. */
export async function screenTable(
  session: DatabaseSession,
  table: { schema: string; table: string },
  options: ScreenOptions = {},
): Promise<ScreenedColumn[]> {
  const target = (await session.query(TABLE_SQL, [table.schema, table.table]))[0];
  if (target === undefined) throw new SupportingFailure('table_missing');
  const columns = (await session.query(COLUMNS_SQL, [whole(target.oid), null])).map(columnOf);
  const screen = new Screen(session, options.screener ?? SCREENER_NAME);
  const fromChannels = new Set(options.patientColumns ?? []);
  const answer: ScreenedColumn[] = [];
  for (const column of columns) {
    const base = { column: column.name, type: column.type, kind: column.kind };
    try {
      let judged = await screen.judge(column);
      const against: ScreenReason[] = [];
      if (fromChannels.has(column.name)) against.push('channel');
      if (judged.cleared && (await screen.tiedToBlocked(column))) against.push('key_link');
      let words: string[] | undefined;
      if (judged.cleared && against.length === 0 && judged.label === 'code') {
        words = await screen.words(column);
        if (words === undefined) against.push('function_refused');
      }
      if (against.length > 0) {
        const reasons = [...(judged.cleared ? [] : judged.reasons), ...against];
        judged = { ...judged, cleared: false, label: blockedLabel(reasons), reasons };
      }
      answer.push({ ...base, ...judged, ...(words === undefined ? {} : { words }) });
    } catch (error) {
      const failure = failureOf(error);
      // Not reached, or not readable: blocked, and the answer says which.
      const reason: ScreenReason =
        failure.sqlstate === undefined && failure.code !== 'statement_timeout'
          ? 'not_reached'
          : 'not_readable';
      if (error instanceof DatabaseFailure && failure.code === 'bad_answer') throw error;
      answer.push({ ...base, cleared: false, label: 'none', reasons: [reason] });
    }
  }
  return answer;
}

/**
 * The second look over the code columns that their shape cleared; a yes/no column and one
 * cleared by the database's own rule skip it. A blocked column keeps its words: an admin sees
 * them and may clear it.
 */
export async function applySecondLook(
  columns: ScreenedColumn[],
  look: SecondLook | undefined,
  timeoutMs: number = SCREEN_TIME.wholeMs,
): Promise<{ columns: ScreenedColumn[]; state: SecondLookState }> {
  const asked = columns.filter((column) => column.cleared && column.reasons.includes('shape'));
  if (asked.length === 0) return { columns, state: 'not_needed' };
  if (look === undefined) return { columns, state: 'not_available' };
  // Nothing left of the screen's time: the look did not take place.
  if (timeoutMs <= 0) return { columns, state: 'failed' };
  let answer: SecondLookAnswer;
  try {
    answer = await look(
      asked.map((column) => [...(column.words ?? [])]),
      timeoutMs,
    );
  } catch {
    return { columns, state: 'failed' };
  }
  if (answer.status !== 'done') return { columns, state: answer.status };
  const { blocked } = answer;
  if (blocked.length !== asked.length || !blocked.every((one) => typeof one === 'boolean')) {
    return { columns, state: 'failed' };
  }
  const refused = new Set(asked.filter((_, i) => blocked[i]));
  return {
    state: 'done',
    columns: columns.map((column) =>
      refused.has(column)
        ? { ...column, cleared: false, label: 'identifier', reasons: ['second_look'] }
        : column,
    ),
  };
}
