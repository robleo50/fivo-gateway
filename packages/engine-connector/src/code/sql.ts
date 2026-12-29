import { firstHole } from './shapes';
import type { Operation } from './result';

// The tables of a SQL text and what is done with them (M35 O2). Read as tokens, one pass. Only
// table names and procedure names come out: no column, no condition and no value. A value the
// script fills in when it runs is a private-use character (shapes.ts): inside a table's name it
// makes the name not known.
//
// THE RULE, AND WHY IT MUST NOT BE TURNED BACK. The grammar is positive: outside a quoted text or
// a quoted name, only the characters and the words the reader itself understands are allowed.
// Any other character, word or order of words makes its statement "a table, not known", and no
// word of that statement comes out. Twice a list of the characters "in dispute" was kept
// instead, and every character nobody had thought of counted as agreed: `//` (H2), `{` (Informix),
// `%`, `rem` each let a word of a comment out as a table. So nothing is added here as an
// exception to "not understood"; a form is added only by saying what it means.
//
// What is a comment, a text or a name is not the same in every database: `#` starts a comment in
// MySQL, a name in SQL Server and is an operator in PostgreSQL. A text for one of the five
// databases whose rules are known here is read by those rules. For any other database, and when
// the database is not known, only the plain common part is read: letters, digits, `_` and
// `. , ( ) = < > + * ? :`, a quoted text without a backslash, and one `;` at the end. No comment,
// no quoted name, no `-`, `/`, `#`, `%`, `{`: with one of them the tables are not known.
//
// A name is a table only where the grammar wants one (after FROM, JOIN, INTO, UPDATE, TABLE and
// the like, or a comma in such a list), and only when what follows it is a short name, a comma, a
// join word or a word that ends the list. A function where a table stands is a table that is
// not known.

export interface SqlUse {
  operation: Operation;
  /** Lower case unless quoted, with the schema as written. */
  tables: string[];
  notKnown: number;
}

/** The databases whose rules for comments, texts and names are known here. */
export type SqlProduct = 'mysql' | 'postgres' | 'mssql' | 'oracle' | 'db2';

/** A longer text is not read: each database's rules are a pass of their own. */
export const MAX_SQL_CHARS = 32_000;
/** What reading a text costs, in steps for each character: up to ten rules. */
export const SQL_STEPS = 12;

interface Rules {
  product: SqlProduct | 'common';
  /** The punctuation that is understood outside a text and a name. */
  punct: string;
  /** `#`: to the end of the line, a letter of a name, or an operator. */
  hash: 'comment' | 'name' | 'operator';
  /** `--` starts a comment only before a space (MySQL: `5--1` is 6). */
  dashSpace?: true;
  /** A bare CR ends a `--` comment as well. */
  dashCr?: true;
  /** A comment in a comment. */
  nested?: true;
  /** `\'` inside a text does not end it. */
  backslash?: true;
  /** `"x"` is a text, not a name. */
  doubleIsText?: true;
  backtick?: true;
  bracket?: true;
  /** `$tag$ ... $tag$` */
  dollar?: true;
  /** `q'[ ... ]'` */
  q?: true;
  /** A text runs on behind `/*!`: whether depends on the version of the server. */
  conditional?: true;
}
/** What every database reads the same way. */
const COMMON_PUNCT = '.,()=<>+*?:;';
/** Operators in the five databases; `{ }` is an escape of JDBC there, never a comment. */
const OPERATORS = `${COMMON_PUNCT}-/%!|&^~{}`;
const MYSQL = {
  product: 'mysql',
  punct: OPERATORS,
  hash: 'comment',
  dashSpace: true,
  backtick: true,
} as const;
const POSTGRES = {
  product: 'postgres',
  punct: `${OPERATORS}#[]$`,
  hash: 'operator',
  dashCr: true,
  nested: true,
  dollar: true,
} as const;
const MSSQL = {
  product: 'mssql',
  punct: OPERATORS,
  hash: 'name',
  nested: true,
  bracket: true,
} as const;
/** Both settings of a server that has two (quotes, backslashes): it may run with either. */
const RULES: readonly Rules[] = [
  { ...MYSQL, conditional: true, backslash: true, doubleIsText: true },
  { ...MYSQL, conditional: true, backslash: true },
  { ...MYSQL, conditional: true, doubleIsText: true },
  { ...MYSQL, conditional: true },
  POSTGRES,
  { ...POSTGRES, backslash: true },
  MSSQL,
  { ...MSSQL, dashCr: true, doubleIsText: true },
  { product: 'oracle', punct: OPERATORS, hash: 'name', q: true },
  { product: 'db2', punct: OPERATORS, hash: 'name', nested: true },
];
/** For a database that is not known, or not one of the five. */
const COMMON: Rules = { product: 'common', punct: COMMON_PUNCT, hash: 'operator' };

interface Word {
  /**
   * w: a word; q: a quoted name; s: a text; n: a number; p: punctuation; hole. d: a text in
   * double quotes. bad: a character the reader does not understand by these rules.
   */
  t: 'w' | 'q' | 's' | 'd' | 'n' | 'p' | 'hole' | 'bad';
  v: string;
  /** In upper case, for a word. */
  up: string;
}

const isSpace = (c: number): boolean => c === 32 || c === 9 || c === 10 || c === 13;
const isDigit = (c: number): boolean => c >= 48 && c <= 57;
const isLetter = (c: number): boolean =>
  (c >= 65 && c <= 90) ||
  (c >= 97 && c <= 122) ||
  c === 95 ||
  (c > 127 && c < 0xd800 && /\p{L}/u.test(String.fromCharCode(c)));

const NAMES = new Set(['w', 'n', 'hole']);
const CLOSING: Readonly<Record<string, string>> = { '[': ']', '(': ')', '{': '}', '<': '>' };

/** The words of the text, or undefined when a quote or a comment does not end. */
function wordsOf(sql: string, rules: Rules): Word[] | undefined {
  const words: Word[] = [];
  const n = sql.length;
  let i = 0;
  let lastEnd = -1;
  const push = (t: Word['t'], v: string, from: number, to: number): void => {
    const last = words.at(-1);
    const joins = last !== undefined && lastEnd === from && NAMES.has(t) && NAMES.has(last.t);
    // N'text', _utf8'text', E'text': the letters belong to the text.
    const prefix = last !== undefined && lastEnd === from && t === 's' && last.t === 'w';
    lastEnd = to;
    // Text that touches a value filled in is one name with it: patient_ + year.
    if (joins && (t === 'hole' || last.t === 'hole')) {
      words[words.length - 1] = { t: 'hole', v: '', up: '' };
    } else if (prefix) words[words.length - 1] = { t: 's', v: '', up: '' };
    else words.push({ t, v, up: t === 'w' && v.length <= 32 ? v.toUpperCase() : '' });
  };
  const common = rules.product === 'common';
  const isWordStart = (c: number): boolean =>
    common
      ? (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95
      : isLetter(c) || c === 64 || c === 36 || (c === 35 && rules.hash === 'name');
  /** Behind the text that opens at `from`; -1 when it does not end. */
  const behind = (from: number, close: string, backslash: boolean): number => {
    for (let k = from + 1; k < n; k += 1) {
      const ch = sql[k];
      if (backslash && ch === '\\') k += 1;
      else if (ch === close) {
        if (sql[k + 1] !== close) return k + 1;
        k += 1;
      }
    }
    return -1;
  };
  while (i < n) {
    const c = sql.charCodeAt(i);
    const next = sql.charCodeAt(i + 1);
    if (isSpace(c)) {
      i += 1;
    } else if (
      !common &&
      ((c === 45 &&
        next === 45 &&
        (!rules.dashSpace || i + 2 >= n || sql.charCodeAt(i + 2) <= 32)) ||
        (c === 35 && rules.hash === 'comment'))
    ) {
      while (i < n && sql[i] !== '\n' && !(rules.dashCr && sql[i] === '\r')) i += 1;
    } else if (!common && c === 47 && next === 42) {
      if (rules.conditional && /^(?:!|M!)/.test(sql.slice(i + 2, i + 4))) return undefined;
      let depth = 1;
      i += 2;
      while (depth > 0) {
        if (i >= n) return undefined;
        if (sql[i] === '*' && sql[i + 1] === '/') {
          depth -= 1;
          i += 2;
        } else if (rules.nested && sql[i] === '/' && sql[i + 1] === '*') {
          depth += 1;
          i += 2;
        } else i += 1;
      }
      lastEnd = -1;
    } else if (
      c === 39 ||
      (c === 34 && !common) ||
      (c === 96 && rules.backtick) ||
      (c === 91 && rules.bracket)
    ) {
      const last = lastEnd === i ? words.at(-1) : undefined;
      if (c === 39 && rules.q && last?.t === 'w' && /^N?Q$/.test(last.up)) {
        const open = sql[i + 1] ?? '';
        const end = sql.indexOf(`${CLOSING[open] ?? open}'`, i + 2);
        if (open === '' || end < 0) return undefined;
        push('s', '', i, end + 2);
        i = end + 2;
        continue;
      }
      const isText = c === 39 || (c === 34 && rules.doubleIsText === true);
      const escapes =
        isText &&
        (rules.backslash === true ||
          (rules.product === 'postgres' && last?.t === 'w' && last.up === 'E'));
      const close = c === 91 ? ']' : (sql[i] as string);
      const end = behind(i, close, escapes);
      if (end < 0) return undefined;
      // A backslash in a text ends it in one database and not in another.
      if (common && sql.slice(i, end).includes('\\')) push('bad', '', i, end);
      else if (isText) push(c === 39 ? 's' : 'd', '', i, end);
      else push('q', sql.slice(i + 1, end - 1).replaceAll(close + close, close), i, end);
      i = end;
    } else if (c === 36 && next === 123) {
      // ${name}: filled in by the engine.
      const end = sql.indexOf('}', i);
      if (end < 0) return undefined;
      push('hole', '', i, end + 1);
      i = end + 1;
    } else if (c === 36 && rules.dollar && lastEnd !== i) {
      let end = i + 1;
      while (isLetter(sql.charCodeAt(end)) || (end > i + 1 && isDigit(sql.charCodeAt(end))))
        end += 1;
      if (sql[end] !== '$') {
        push('p', '$', i, i + 1);
        i += 1;
        continue;
      }
      const tag = sql.slice(i, end + 1);
      const close = sql.indexOf(tag, end + 1);
      if (close < 0) return undefined;
      push('s', '', i, close + tag.length);
      i = close + tag.length;
    } else if (firstHole(sql[i] as string) === 0) {
      push('hole', '', i, i + 1);
      i += 1;
    } else if (isWordStart(c)) {
      let j = i + 1;
      while (j < n && (isWordStart(sql.charCodeAt(j)) || isDigit(sql.charCodeAt(j)))) {
        if (sql[j] === '$' && sql[j + 1] === '{') break;
        j += 1;
      }
      push('w', sql.slice(i, j), i, j);
      i = j;
    } else if (isDigit(c)) {
      let j = i + 1;
      while (j < n && (isWordStart(sql.charCodeAt(j)) || isDigit(sql.charCodeAt(j)))) j += 1;
      push('n', '', i, j);
      i = j;
    } else {
      push(rules.punct.includes(sql[i] as string) ? 'p' : 'bad', sql[i] as string, i, i + 1);
      i += 1;
    }
  }
  return words;
}

/** Before a `(`: a `FROM` inside is a part of the function, not of a query. */
const FROM_FUNCTIONS = new Set(['EXTRACT', 'TRIM', 'SUBSTRING', 'OVERLAY', 'POSITION']);
/** The list of tables ends here. */
const ENDS_TABLES = new Set([
  ...['WHERE', 'GROUP', 'ORDER', 'HAVING', 'UNION', 'INTERSECT', 'EXCEPT', 'MINUS', 'LIMIT'],
  ...['WINDOW', 'FETCH', 'OFFSET', 'FOR', 'RETURNING', 'OUTPUT', 'VALUES', 'CONNECT', 'START'],
  ...['LOCK', 'PROCEDURE', 'OPTION', 'MODEL', 'QUALIFY'],
]);
/** What a statement that is read begins with. `REVOKE ... FROM name` names a person. */
const STARTS = new Set([
  ...['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'MERGE', 'REPLACE', 'UPSERT', 'WITH', 'CALL', 'EXEC'],
  ...['EXECUTE', 'TRUNCATE', 'DROP', 'CREATE', 'ALTER', 'BEGIN', 'DECLARE', 'IF', 'SET', 'END'],
  ...['EXPLAIN', 'COMMIT', 'USE'],
]);
/** Behind these a procedure can be called without a mark in between. */
const BLOCKS = new Set(['BEGIN', 'DECLARE', 'IF', 'SET', 'END']);
/** Never a table, and never the short name of one. */
const NOT_A_TABLE = new Set([
  ...ENDS_TABLES,
  ...['SELECT', 'FROM', 'JOIN', 'INNER', 'LEFT', 'RIGHT', 'FULL', 'CROSS', 'OUTER', 'NATURAL'],
  ...['ON', 'USING', 'SET', 'INTO', 'WHEN', 'AS', 'WITH', 'AND', 'OR', 'NOT', 'APPLY', 'DEFAULT'],
  ...['UPDATE', 'DELETE', 'INSERT', 'MERGE', 'CALL', 'EXEC', 'EXECUTE', 'TRUNCATE', 'DUAL'],
]);
/** Words between the verb and the table's name. */
const BETWEEN = new Set([
  ...['INTO', 'ONLY', 'LATERAL', 'TABLE', 'IGNORE', 'LOW_PRIORITY', 'HIGH_PRIORITY', 'DELAYED'],
  ...['QUICK', 'IF', 'NOT', 'EXISTS', 'OVERWRITE', 'OR', 'REPLACE', 'ROLLBACK', 'ABORT', 'ALL'],
]);

/** Behind a table, or its short name: the list goes on, ends, or the statement does. */
const FOLLOWS = new Set([
  ...ENDS_TABLES,
  ...['JOIN', 'STRAIGHT_JOIN', 'INNER', 'LEFT', 'RIGHT', 'FULL', 'CROSS', 'OUTER', 'NATURAL'],
  ...['ON', 'USING', 'SET', 'SELECT', 'DEFAULT', 'WHEN', 'FROM', 'ADD', 'ALTER', 'DROP'],
  ...['RENAME', 'MODIFY', 'CASCADE', 'RESTRICT', 'RESTART', 'CONTINUE', 'LIKE', 'ENABLE'],
  ...['DISABLE'],
]);
/** Behind the table of CREATE, ALTER, DROP and TRUNCATE: no table can come any more. */
const ENDS_DEFINITION = new Set([
  ...['ADD', 'ALTER', 'DROP', 'RENAME', 'MODIFY', 'CASCADE', 'RESTRICT', 'RESTART', 'CONTINUE'],
  ...['ENABLE', 'DISABLE'],
]);
/** Words of a condition or a value that are no name: two names in a row are not understood. */
const CONDITION_WORDS = new Set([
  ...['AND', 'OR', 'NOT', 'IS', 'NULL', 'IN', 'LIKE', 'ILIKE', 'BETWEEN', 'EXISTS', 'CASE', 'WHEN'],
  ...['THEN', 'ELSE', 'END', 'AS', 'ESCAPE', 'COLLATE', 'ANY', 'ALL', 'SOME', 'TRUE', 'FALSE'],
  ...['DISTINCT', 'BY', 'DO', 'NOTHING', 'CONFLICT', 'DUPLICATE', 'KEY', 'MATCHED', 'ASC', 'DESC'],
]);
/**
 * Words that start a comment or end a batch in some database or tool. Nowhere outside a quote
 * are they taken for a name: the statement is not understood.
 */
const DOUBTFUL = new Set(['REM', 'REMARK', 'COMMENT', 'GO', 'PRINT', 'ECHO', 'PROMPT']);
/** The hints of SQL Server in brackets behind a table. */
const HINTS = new Set([
  ...['NOLOCK', 'READPAST', 'UPDLOCK', 'ROWLOCK', 'HOLDLOCK', 'TABLOCK', 'TABLOCKX', 'XLOCK'],
  ...['PAGLOCK', 'READUNCOMMITTED', 'READCOMMITTED', 'REPEATABLEREAD', 'SERIALIZABLE', 'NOWAIT'],
  ...['FORCESEEK', 'FORCESCAN', 'SNAPSHOT', 'READCOMMITTEDLOCK'],
]);
/** What the first word of a statement does, where one word says it. */
const VERBS: Readonly<Record<string, Operation>> = {
  SELECT: 'read',
  INSERT: 'write',
  UPDATE: 'write',
  MERGE: 'write',
  DELETE: 'delete',
  TRUNCATE: 'delete',
  CALL: 'call',
  EXEC: 'call',
  EXECUTE: 'call',
};

const KEYWORDS = new Set([
  ...NOT_A_TABLE,
  ...FOLLOWS,
  ...STARTS,
  ...BETWEEN,
  ...CONDITION_WORDS,
  ...DOUBTFUL,
]);

interface Frame {
  /** The last word was a name or a value: another one right behind it is not understood. */
  operand: boolean;
  /** The last word was an operator: a value must follow, not a join, a comma or the end. */
  pending: boolean;
  /** The bracket stands where a table does. */
  table: boolean;
  /** What the next name is used for; null: it is not a table's. */
  expect: Operation | null;
  /** In a list of tables: a comma starts the next one. */
  list: Operation | null;
  /** Inside a function that has a `FROM` of its own. */
  func: boolean;
  /**
   * `select`: a `FROM` can come; `from`: it came; `verb`: one can, and tables can be joined;
   * `done`: the list of tables has ended, and no table can come.
   */
  at: 'none' | 'select' | 'verb' | 'from' | 'done';
}

/** A statement the grammar has no reading for: its tables are not known, and nothing of it leaves. */
class NotUnderstood extends Error {
  constructor() {
    super('not understood');
  }
}

/** Not a statement by the rules it is read with. `other`: a name in quotes it does not have. */
class NotSql extends Error {
  constructor(readonly other = false) {
    super('not a statement');
  }
}

/**
 * What each statement of a SQL text does with which tables. `undefined`: it cannot be read.
 * `intoTable`: `SELECT ... INTO name` makes a table; in other databases the name is a variable.
 * `product`: whose rules count. Not known: all of them, and where they differ no table is known.
 */
export function sqlUses(sql: string, intoTable = true, product?: SqlProduct): SqlUse[] | undefined {
  if (sql.length > MAX_SQL_CHARS) return undefined;
  const own = product === undefined ? [COMMON] : RULES.filter((one) => one.product === product);
  const answers: (SqlUse[] | undefined)[] = [];
  for (const rules of own.length > 0 ? own : [COMMON]) {
    const answer = usesBy(sql, intoTable, rules);
    if (answer !== 'other') answers.push(answer);
  }
  const said = new Set(answers.map((one) => JSON.stringify(one?.toSorted(byOperation))));
  if (said.size <= 1) return answers[0];
  const operations = answers.map((one) => one?.map((use) => use.operation).sort());
  const [first] = operations;
  const isSame = operations.every((one) => one?.join() === first?.join());
  return (isSame && first !== undefined ? first : (['not_known'] as const)).map((operation) => ({
    operation,
    tables: [],
    notKnown: 1,
  }));
}
const byOperation = (a: SqlUse, b: SqlUse): number => (a.operation < b.operation ? -1 : 1);

/** By the rules of one database. `other`: this text is not meant for it. */
function usesBy(sql: string, intoTable: boolean, rules: Rules): SqlUse[] | undefined | 'other' {
  const words = wordsOf(sql, rules);
  if (words === undefined) return undefined;
  const found = new Map<Operation, { tables: Map<string, string>; notKnown: number }>();
  const of = (operation: Operation): { tables: Map<string, string>; notKnown: number } => {
    const entry = found.get(operation) ?? { tables: new Map<string, string>(), notKnown: 0 };
    found.set(operation, entry);
    return entry;
  };
  try {
    statements(words, of, intoTable, rules.product);
  } catch (error) {
    if (!(error instanceof NotSql)) throw error;
    return error.other ? 'other' : undefined;
  }
  return [...found].map(([operation, { tables, notKnown }]) => ({
    operation,
    tables: [...tables.values()],
    notKnown,
  }));
}

type Found = (operation: Operation) => { tables: Map<string, string>; notKnown: number };

function statements(
  words: readonly Word[],
  of: Found,
  intoTable: boolean,
  product: Rules['product'],
): void {
  const ranges: [number, number][] = [];
  let from = 0;
  for (let i = 0; i <= words.length; i += 1) {
    const word = words[i];
    if (word !== undefined && !(word.t === 'p' && word.v === ';')) continue;
    if (i > from) ranges.push([from, i]);
    from = i + 1;
  }
  // What ends a statement is not the same everywhere: the common part is one statement.
  if (product === 'common' && ranges.length > 1) {
    of('not_known').notKnown += 1;
    return;
  }
  for (const [start, end] of ranges) {
    const first = words[start] as Word;
    const verb =
      (first.t === 'w' && Object.hasOwn(VERBS, first.up) && VERBS[first.up]) || 'not_known';
    const own = new Map<Operation, { tables: Map<string, string>; notKnown: number }>();
    const ofOwn: Found = (operation) => {
      const entry = own.get(operation) ?? { tables: new Map<string, string>(), notKnown: 0 };
      own.set(operation, entry);
      return entry;
    };
    try {
      if (words.slice(start, end).some((word) => word.t === 'bad')) throw new NotUnderstood();
      statement(words, start, end, ofOwn, intoTable, product);
    } catch (error) {
      if (!(error instanceof NotUnderstood)) throw error;
      of(verb).notKnown += 1;
      continue;
    }
    for (const [operation, { tables, notKnown }] of own) {
      const entry = of(operation);
      for (const [key, name] of tables) entry.tables.set(key, name);
      entry.notKnown += notKnown;
    }
  }
}

function statement(
  words: readonly Word[],
  from: number,
  to: number,
  of: Found,
  intoTable: boolean,
  product: Rules['product'],
): void {
  const up = (i: number): string => (i >= from && i < to ? (words[i] as Word).up : '');
  const is = (i: number, v: string): boolean =>
    i >= from && i < to && words[i]?.t === 'p' && words[i]?.v === v;
  /** Names of `WITH name AS (...)`: queries, not tables. */
  const queries = new Set<string>();
  /** The short names, and the tables a verb named before its `FROM`. */
  const short = new Map<string, string>();
  const used: { operation: Operation; key: string; name: string; at: number }[] = [];
  const notKnown: Operation[] = [];
  const frames: Frame[] = [
    {
      operand: false,
      pending: false,
      table: false,
      expect: null,
      list: null,
      func: false,
      at: 'none',
    },
  ];
  const begin = words[from] as Word;
  const begins =
    begin.t === 'hole' ||
    (begin.t === 'w' && STARTS.has(begin.up)) ||
    (begin.t === 'p' && (begin.v === '(' || begin.v === '{'));
  if (!begins) {
    of('not_known').notKnown += 1;
    return;
  }
  let verb: Operation | undefined;
  let merges = false;
  let deletes = false;
  let returning = false;

  const partner = new Map<number, number>();
  const brackets: number[] = [];
  let braces = 0;
  for (let i = from; i < to; i += 1) {
    if (words[i]?.t === 'w' && DOUBTFUL.has(up(i))) throw new NotUnderstood();
    // { } is read only as an escape of JDBC: {call ...}, {? = call ...}, {d '...'}, {fn ...}.
    if (is(i, '{')) {
      const escape = i === from || ['D', 'T', 'TS', 'FN'].includes(up(i + 1));
      if (!escape || braces > 0) throw new NotUnderstood();
      braces += 1;
    } else if (is(i, '}')) {
      if (braces === 0) throw new NotUnderstood();
      braces -= 1;
    }
    if (is(i, '(')) brackets.push(i);
    else if (is(i, ')')) {
      const open = brackets.pop();
      if (open === undefined) throw new NotUnderstood();
      partner.set(open, i);
    }
  }
  if (brackets.length > 0 || braces > 0) throw new NotUnderstood();
  const isShortName = (word: Word | undefined): boolean =>
    word !== undefined &&
    ((word.t === 'q' && word.v !== '' && firstHole(word.v) < 0) ||
      (word.t === 'w' && /^\p{L}[\p{L}\p{N}_]*$/u.test(word.v) && !KEYWORDS.has(word.up)));
  const isHints = (open: number): boolean => {
    const close = partner.get(open) ?? -1;
    if (close <= open + 1) return false;
    for (let k = open + 1; k < close; k += 1) {
      if (!is(k, ',') && !(words[k]?.t === 'w' && HINTS.has(up(k)))) return false;
    }
    return true;
  };
  /**
   * Behind a table: a short name, then only what can follow one. Gives the last word it took.
   * `name`: the table, for its short name.
   */
  const afterTable = (last: number, operation: Operation, name?: string): number => {
    if (operation === 'call') return last;
    let j = last + 1;
    const hasAs = up(j) === 'AS';
    // CREATE TABLE t AS SELECT ...
    if (hasAs && (up(j + 1) === 'SELECT' || up(j + 1) === 'WITH' || is(j + 1, '('))) return last;
    if (hasAs) j += 1;
    if (j < to && isShortName(words[j])) {
      if (name !== undefined && operation === 'read') {
        short.set((words[j] as Word).v.toLowerCase(), name);
      }
      j += 1;
    } else if (hasAs) throw new NotUnderstood();
    if (product === 'mssql') {
      // t WITH (NOLOCK), t (NOLOCK)
      const open = up(j) === 'WITH' && is(j + 1, '(') ? j + 1 : j;
      if (is(open, '(') && isHints(open)) j = (partner.get(open) as number) + 1;
    }
    if (j >= to) return j - 1;
    const next = words[j] as Word;
    const follows =
      next.t === 'p'
        ? next.v === ',' || next.v === ')' || (next.v === '(' && operation === 'write')
        : next.t === 'w' && FOLLOWS.has(next.up);
    if (!follows) throw new NotUnderstood();
    return j - 1;
  };
  const hasSet = (at: number): boolean =>
    Array.from({ length: 8 }, (_, k) => up(at + 2 + k)).includes('SET');
  const closing = (open: number): number => partner.get(open) ?? to;
  let withDone = from;
  const readWith = (at: number): void => {
    let i = up(at + 1) === 'RECURSIVE' ? at + 2 : at + 1;
    while (i < to && (words[i]?.t === 'w' || words[i]?.t === 'q')) {
      const name = (words[i] as Word).v.toLowerCase();
      i += 1;
      if (is(i, '(')) i = closing(i) + 1;
      if (up(i) !== 'AS') return;
      queries.add(name);
      i += 1;
      while (up(i) === 'NOT' || up(i) === 'MATERIALIZED') i += 1;
      if (!is(i, '(')) return;
      i = closing(i) + 1;
      withDone = i;
      if (!is(i, ',')) return;
      i += 1;
    }
  };

  for (let i = from; i < to; i += 1) {
    const word = words[i] as Word;
    const frame = frames.at(-1) as Frame;
    const prev = up(i - 1);

    /** Where a table can still come: the order of names, values and operators is checked there. */
    const inList = frame.at === 'from' || frame.at === 'verb';
    if (word.t === 'p') {
      // The end of a comment nobody began: another database reads this text.
      if (word.v === '*' && is(i + 1, '/')) throw new NotSql();
      /** A table must stand here: anything else is not understood. */
      const strict =
        frame.expect === 'read' || frame.expect === 'delete' || frame.expect === 'not_known';
      if (word.v === '(') {
        // FROM (select ...) or FROM (a JOIN b): the bracket stands where a table does.
        const inside = frame.expect === 'read' ? 'read' : null;
        if (inside !== null) frame.expect = null;
        else if (strict) throw new NotUnderstood();
        else if (frame.expect === 'call') {
          // EXEC (@text): the statement is built when it runs.
          notKnown.push('call');
          frame.expect = null;
        }
        const func = FROM_FUNCTIONS.has(prev);
        frame.pending = false;
        frames.push({
          operand: false,
          pending: false,
          table: inside !== null,
          expect: inside,
          list: inside,
          func,
          at: inside === null ? 'none' : 'from',
        });
      } else if (strict) {
        if (word.v === '[' || word.v === '`') throw new NotSql(true);
        throw new NotUnderstood();
      } else if (word.v === ')') {
        const done = frames.pop();
        const outer = frames.at(-1);
        if (done === undefined || outer === undefined) throw new NotUnderstood();
        // FROM (select ...) s: behind the bracket as behind a table.
        if (done.table) i = afterTable(i, 'read');
        outer.operand = !done.table;
      } else if (word.v === ',') {
        if (frame.pending && inList) throw new NotUnderstood();
        // Behind a value filled in: it can have ended the list of tables.
        if (frame.list === 'not_known') notKnown.push('read');
        else frame.expect = frame.list;
        frame.operand = false;
      } else {
        if (frame.expect !== null && (word.v === '[' || word.v === '`')) throw new NotSql(true);
        // INTO :name: a place for a value, not a table.
        if (word.v !== '{') frame.expect = null;
        // `?` stands for a value; any other one is an operator, and a value must follow it.
        const isValue = word.v === '?' || word.v === '}';
        if (isValue && frame.operand && inList) throw new NotUnderstood();
        frame.operand = isValue;
        frame.pending = !isValue && word.v !== '{';
      }
      continue;
    }
    // No database takes a text where a table stands: "name" is a name in the one it is meant for.
    if (word.t === 'd' && frame.expect !== null) throw new NotSql(true);
    if (word.t === 'hole' && frame.expect === null && frame.list !== null) frame.list = 'not_known';

    if (frame.expect !== null) {
      const operation = frame.expect;
      const strict = operation === 'read' || operation === 'delete' || operation === 'not_known';
      if (word.t === 'w' && BETWEEN.has(word.up)) continue;
      if (word.t === 'w' && word.up === 'TOP') {
        // TOP (5), TOP 5
        i = is(i + 1, '(') ? closing(i + 1) : i + 1;
        continue;
      }
      if (
        word.t === 'hole' ||
        word.t === 's' ||
        (word.t === 'w' && !NOT_A_TABLE.has(word.up)) ||
        word.t === 'q'
      ) {
        frame.expect = null;
        const parts: string[] = [];
        let known = true;
        let end = i;
        for (;;) {
          const part = words[end] as Word;
          // A name has a letter in it: `_`, `@` and `#` alone are none.
          if (part.t === 'w' && !/\p{L}/u.test(part.v)) throw new NotUnderstood();
          if (part.t === 'w') parts.push(part.v.toLowerCase());
          else if (part.t === 'q' && firstHole(part.v) < 0) parts.push(part.v);
          else known = false;
          if (!is(end + 1, '.')) break;
          // server.db..table: the schema is left out.
          end += is(end + 2, '.') ? 3 : 2;
          const next = words[end];
          // A name ends in a name.
          if (end >= to || next === undefined || next.t === 'p') throw new NotUnderstood();
        }
        const start = i;
        i = end;
        // No part of a name is a word of the grammar.
        for (let k = start + 1; k <= end; k += 1) {
          if (words[k]?.t === 'w' && KEYWORDS.has(up(k))) throw new NotUnderstood();
        }
        // @rc = procedure
        if (operation === 'call' && word.v.startsWith('@') && is(i + 1, '=')) {
          frame.expect = 'call';
          i += 1;
          continue;
        }
        // rows(...), openquery(...): a function where a table stands. Which tables, nobody knows.
        const isHinted = product === 'mssql' && is(i + 1, '(') && isHints(i + 1);
        if (strict && is(i + 1, '(') && !isHinted) throw new NotUnderstood();
        const name = parts.join('.');
        const first = parts[0] ?? '';
        const last = afterTable(i, operation, known ? name : undefined);
        i = last;
        frame.operand = false;
        if (!known) {
          notKnown.push(operation);
          continue;
        }
        // A variable or a table of the session: no other channel sees it.
        if (first.startsWith('@') || first.startsWith('#') || first.startsWith('$')) {
          if (operation === 'call') notKnown.push('call');
          continue;
        }
        if (parts.length === 1 && queries.has(first.toLowerCase())) continue;
        if (operation === 'call' && first === 'immediate') {
          notKnown.push('call');
          continue;
        }
        used.push({ operation, key: name, name, at: start });
        continue;
      }
      // FROM DUAL: no table.
      if (word.t === 'w' && word.up === 'DUAL') {
        frame.expect = null;
        i = afterTable(i, operation);
        continue;
      }
      // FROM (select ...), FROM (values ...): the bracket stands where a table does.
      const opens = is(i - 1, '(') && frame.table && ['SELECT', 'WITH', 'VALUES'].includes(word.up);
      if (strict && !opens) throw new NotUnderstood();
      frame.expect = null;
      if (word.t !== 'w') continue;
    }
    if (word.t !== 'w') {
      if (frame.operand && inList) throw new NotUnderstood();
      frame.operand = true;
      frame.pending = false;
      continue;
    }
    if (KEYWORDS.has(word.up)) {
      // a.x = b.x % JOIN ...: an operator with nothing behind it.
      if (frame.pending && inList && FOLLOWS.has(word.up)) throw new NotUnderstood();
      frame.operand = false;
    } else {
      if (frame.operand && inList) throw new NotUnderstood();
      frame.operand = true;
    }
    frame.pending = false;
    if (i > from && frame.at === 'verb' && ENDS_DEFINITION.has(word.up)) frame.at = 'done';

    // The first word of the statement, or of what follows WITH ... or a bracket.
    const starts =
      i === from ||
      i === withDone ||
      is(i - 1, '(') ||
      is(i - 1, '{') ||
      is(i - 1, '=') ||
      prev === 'BEGIN' ||
      prev === 'THEN';
    const table = (operation: Operation, list = false): void => {
      verb ??= operation;
      of(operation);
      frame.expect = operation;
      frame.list = list ? 'read' : null;
      frame.at = 'verb';
    };
    switch (word.up) {
      case 'WITH':
        if (!is(i + 1, '(')) readWith(i);
        break;
      case 'SELECT':
        frame.expect = null;
        frame.list = null;
        frame.at = 'select';
        if (verb === undefined) verb = 'read';
        of('read');
        break;
      case 'FROM':
        if (frame.func || (prev === 'DISTINCT' && ['IS', 'NOT'].includes(up(i - 2)))) break;
        if (frame.at === 'none') {
          // f(a FROM b): a part of a function.
          if (frames.length > 1) break;
          if (begin.t !== 'hole') throw new NotSql();
          // The verb is filled in when the script runs.
          of('not_known');
          frame.at = 'from';
          frame.expect = 'not_known';
          break;
        }
        // A second one in the same query: what stands behind it is no table.
        if (frame.at === 'from') throw new NotSql();
        if (frame.at === 'done') throw new NotUnderstood();
        frame.at = 'from';
        frame.expect = 'read';
        frame.list = 'read';
        break;
      case 'JOIN':
      case 'STRAIGHT_JOIN':
      case 'APPLY':
        if (frame.at === 'done') throw new NotUnderstood();
        if (frame.at !== 'from' && frame.at !== 'verb') throw new NotSql();
        frame.expect = 'read';
        break;
      case 'USING':
        if ((merges || deletes) && frames.length === 1) {
          frame.expect = 'read';
          merges = false;
        }
        break;
      case 'INTO':
        // SELECT ... INTO t. (INSERT INTO is read with its verb.)
        // RETURNING id INTO x, SELECT a INTO x: a variable takes the value.
        frame.list = null;
        if (returning) break;
        if (verb === 'read' || (frame.at === 'select' && prev !== 'INSERT')) {
          if (frame.at !== 'select' || !intoTable || ['OUTFILE', 'DUMPFILE'].includes(up(i + 1)))
            break;
          of('write');
          frame.expect = 'write';
          frame.list = null;
        } else if (verb === 'write' && prev !== 'INSERT') frame.expect = 'write';
        break;
      case 'INSERT':
        if (!starts && prev !== 'THEN' && up(i + 1) !== 'INTO') throw new NotSql();
        if (prev !== 'THEN') table('write');
        break;
      case 'REPLACE':
        if (starts && !is(i + 1, '(')) table('write');
        break;
      case 'UPDATE':
        if (up(i + 1) !== 'SET' && !['FOR', 'KEY', 'DO', 'ON', 'OR'].includes(prev)) {
          if (!starts && !hasSet(i)) throw new NotSql();
          if (prev !== 'THEN') table('write', true);
        } else if (prev === 'KEY') frame.list = null;
        break;
      case 'MERGE':
        if (starts) {
          table('write');
          merges = true;
        }
        break;
      case 'DELETE':
        if (prev === 'THEN' || prev === 'ON') break;
        if (!starts && up(i + 1) !== 'FROM') throw new NotSql();
        deletes = true;
        table('delete');
        if (up(i + 1) === 'TOP') i = is(i + 2, '(') ? closing(i + 2) : i + 2;
        if (up(i + 1) === 'FROM') i += 1;
        break;
      case 'TRUNCATE':
      case 'DROP':
        if (starts && (word.up === 'TRUNCATE' || up(i + 1) === 'TABLE')) table('delete');
        break;
      case 'CREATE':
      case 'ALTER': {
        if (!starts) break;
        let next = i + 1;
        while (
          next < i + 5 &&
          ['GLOBAL', 'LOCAL', 'TEMPORARY', 'TEMP', 'UNLOGGED'].includes(up(next))
        ) {
          next += 1;
        }
        if (up(next) === 'TABLE') {
          table('write');
          i = next;
        }
        break;
      }
      case 'CALL':
      case 'EXEC':
      case 'EXECUTE':
        if (starts || (verb === undefined && BLOCKS.has(begin.up))) {
          verb ??= 'call';
          of('call');
          frame.expect = 'call';
          if (up(i + 1) === 'IMMEDIATE') {
            notKnown.push('call');
            frame.expect = null;
          }
        }
        break;
      case 'SET':
        frame.list = null;
        break;
      default:
        if (word.up === 'RETURNING') returning = true;
        if (ENDS_TABLES.has(word.up)) {
          frame.list = null;
          if (frame.at === 'from' || frame.at === 'verb') frame.at = 'done';
        }
    }
  }

  // UPDATE p SET ... FROM patient p: the verb's name is the short name of a table.
  const targets = new Set<string>();
  for (const use of used) {
    if (use.operation !== 'write' && use.operation !== 'delete') continue;
    const real = short.get(use.name.toLowerCase());
    if (real !== undefined && real !== use.name) {
      use.name = real;
      targets.add(real);
    }
  }
  const skipped = new Set<string>();
  for (const use of used) {
    // The FROM only says which table the short name is: that is no read of its own.
    if (use.operation === 'read' && targets.has(use.name) && !skipped.has(use.name)) {
      skipped.add(use.name);
      continue;
    }
    of(use.operation).tables.set(use.name, use.name);
  }
  for (const operation of notKnown) of(operation).notKnown += 1;
  if (verb === undefined && used.length === 0 && notKnown.length === 0) of('not_known');
}
