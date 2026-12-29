/**
 * M38 C1b: what an open code view shows of a text the filter would hide (code-view.ts). A text
 * is shown unless one of the rules below finds something in it. Hidden in both positions:
 *
 *   personal details   an e-mail address, a phone number, seven or more digits in a run (also
 *                      cut by signs), a full date (also six digits that read as one), an age, a
 *                      street address, a person's name in one of the written forms of nameSpans;
 *   web addresses      also of a database (`jdbc:...://`);
 *   messages           an HL7 segment or its separators beside text, XML or JSON that holds a
 *                      value, a data: address, base64 of 64 or more characters, encoded text;
 *   what looks like a key;
 *   what cannot be read: a sign outside the known ones, an unknown entity or escape, a text
 *                      over the limit.
 *
 * The secret mask is not here: it runs on the gateway before the filter. What these rules cannot
 * find is in openspec/changes/m38-code-view/design.md ("What can slip through").
 *
 * Every regular expression has bounded repeats, and a text is at most OPEN_LIMITS.maxText long.
 */
import {
  DATE_SHAPES,
  MONTH,
  NAME_ADDRESS,
  NAME_AGES,
  NAME_DATES,
  NAME_EMAIL,
  isDigit,
  looksEncoded,
} from './safe-view-shapes';
import type { Span } from './safe-view-shapes';
import { HL7_MESSAGE_TYPES, HL7_SEGMENTS, SAFE_WORDS } from './safe-view-words';

export const OPEN_LIMITS = {
  /** One literal, comment, setting or piece of text. A longer one stays as with a closed view. */
  maxText: 20_000,
  /** A template read as one text, tags taken out. A longer one stays closed. */
  maxFlat: 300_000,
} as const;

/** Where a text stands: `sql` is SQL outside its quotes, where names of tables may stand. */
export type OpenPlace = 'text' | 'sql';

/** Fivo's own words: the markers and the secret mask. */
const OWN =
  /\[\[hidden:(?:text|number|date|email|phone|unchecked)\]\]|\*\*\*masked\*\*\*|__FIVO_MASKED__/g;

/** Signs outside ASCII that people type in a text, each with the sign it is read as. */
const SIGNS: Readonly<Record<string, string>> = {
  '\u2013': '-',
  '\u2014': '-',
  '\u2018': "'",
  '\u2019': "'",
  '\u201c': '"',
  '\u201d': '"',
  '\u2026': '.',
  '\u2022': '*',
  '\u00a0': ' ',
  '\u00a9': ' ',
  '\u00ae': ' ',
  '\u2122': ' ',
  '\u00b0': ' ',
  '\u00b7': '.',
  '\u00bf': '?',
  '\u00a1': '!',
};
const isLatin = (c: string): boolean =>
  c >= '\u00c0' && c <= '\u024f' && c !== '\u00d7' && c !== '\u00f7';

/**
 * A text of the same length to look for shapes in: Fivo's own words as letters, known signs as
 * their ASCII form. Undefined when it holds a character that cannot be read.
 */
export function readable(text: string): string | undefined {
  const own = text.replace(OWN, (word) => ` ${'x'.repeat(word.length - 2)} `);
  let plain = '';
  for (let i = 0; i < own.length; i++) {
    const c = own.charAt(i);
    if ((c >= ' ' && c <= '~') || c === '\n' || c === '\r' || c === '\t' || isLatin(c)) plain += c;
    else {
      const sign = SIGNS[c];
      if (sign === undefined) return undefined;
      plain += sign;
    }
  }
  return plain;
}

/** SQL words, so that `LEFT JOIN` or `ORDER BY` is no name. */
const SQL_WORDS = new Set(
  (
    'select from where and or not in is null like between exists join left right inner outer cross full on as order ' +
    'group by having union all distinct top limit offset insert into values update set delete merge using exec ' +
    'execute call create alter drop truncate table view index procedure begin end commit rollback case when then ' +
    'else cast convert coalesce isnull varchar nvarchar char int integer bigint decimal numeric datetime date time ' +
    'timestamp count sum min max avg row rows only fetch next first with nolock desc asc over partition returning'
  ).split(' '),
);
/**
 * A word that is no part of a person's name: on a list of the filter, of SQL or of HL7. The words
 * of HTML and CSS and the months are not asked here: many are people's names (White, Maria).
 */
function knownWord(word: string): boolean {
  const lower = word.toLowerCase();
  return (
    SAFE_WORDS.has(lower) ||
    (lower.length > 3 && lower.endsWith('s') && SAFE_WORDS.has(lower.slice(0, -1))) ||
    SQL_WORDS.has(lower) ||
    HL7_SEGMENTS.has(word) ||
    HL7_MESSAGE_TYPES.has(word)
  );
}

const CAP = "[A-Z\\u00c0-\\u00de][A-Za-z\\u00c0-\\u024f'-]{1,30}";
const BEFORE = '(?<![A-Za-z\\u00c0-\\u024f_$])';
const AFTER = '(?![A-Za-z\\u00c0-\\u024f_$(])';
const PARTICLE =
  '(?:(?:de|del|da|di|la|los|van|von|der|den|bin|ibn|al|el|y|san|st\\.?)[ \\t]{1,3}){0,3}';
/** Two words that begin with a capital: `Maria Garcia`, `GARCIA, MARIA`, `Maria G. Garcia`. */
const NAME_PAIR = new RegExp(
  `${BEFORE}(${CAP})([ \\t]{0,3},[ \\t]{0,80}|[ \\t]{1,80})(?:[A-Z]\\.?[ \\t]{1,3})?${PARTICLE}(${CAP})${AFTER}`,
  'g',
);
/** An initial and a name, either way round: `M. Garcia`, `Garcia, M`. */
const NAME_INITIAL = [
  new RegExp(`${BEFORE}[A-Z]\\.[ \\t]{0,3}(${CAP})${AFTER}`, 'g'),
  new RegExp(`${BEFORE}(${CAP})[ \\t]{0,3},[ \\t]{0,3}[A-Z]\\.?${AFTER}`, 'g'),
];
/** A title or a word for a person, then a name: `Dr. Garcia`, `Patient: Garcia`. */
const NAME_TITLE = new RegExp(
  '(?<![A-Za-z])(?:[Mm][Rr][Ss]?|M[Ss]|Miss|MISS|[Dd][Rr]|[Dd]octor|DOCTOR|Prof|PROF|[Pp]atient|PATIENT|[Pp]t|PT|' +
    `[Nn]urse|NURSE|[Nn]ame|NAME|[Aa]uthor|AUTHOR|[Bb]y|BY)(?:[ \\t]{1,3}|[ \\t]{0,3}[.:=,-]{1,2}[ \\t]{0,3})["']?(${CAP})${AFTER}`,
  'g',
);

/** What a name may follow in SQL without being a person's: `FROM Orders Ord`. */
const SQL_TABLE_BEFORE = /(?:\b(?:from|join|update|into|table|as)\s{1,20}|[.,]\s{0,20})$/i;

/** The written forms of a person's name. One word alone is none (the recorded limit). */
function nameSpans(plain: string, place: OpenPlace): Span[] {
  const spans: Span[] = [];
  const add = (from: number, to: number): void => void spans.push({ from, to, kind: 'text' });
  NAME_PAIR.lastIndex = 0;
  for (let m = NAME_PAIR.exec(plain); m !== null; m = NAME_PAIR.exec(plain)) {
    const [whole, first = '', between = '', second = ''] = m;
    const found = !knownWord(first) && !knownWord(second);
    const table =
      place === 'sql' &&
      (between.includes(',') ||
        second.length <= 3 ||
        SQL_TABLE_BEFORE.test(plain.slice(Math.max(0, m.index - 40), m.index)));
    if (found && !table) add(m.index, m.index + whole.length);
    // The second word may be the first of the next pair.
    NAME_PAIR.lastIndex = m.index + first.length;
  }
  // In SQL a list of columns and an alias with a point look like the other forms (`O.ORDNO`).
  if (place === 'sql') return spans;
  for (const shape of [...NAME_INITIAL, NAME_TITLE]) {
    shape.lastIndex = 0;
    for (let m = shape.exec(plain); m !== null; m = shape.exec(plain)) {
      if (!knownWord(m[1] ?? '')) add(m.index, m.index + m[0].length);
      shape.lastIndex = m.index + 1;
    }
  }
  return spans;
}

const LOOSE_DATES = [
  ...NAME_DATES,
  /\d{1,4}\s{0,3}[-/.]\s{0,3}\d{1,2}\s{0,3}[-/.]\s{0,3}\d{2,4}/g,
  new RegExp(`\\d{4}[\\s,._/-]{0,3}${MONTH}[\\s,._/-]{0,3}\\d{1,2}(?!\\d)`, 'gi'),
];
const UUIDS =
  /(?<![0-9a-f])[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![0-9a-f])/gi;

/** Six digits that read as a date with a year of two digits, in any of the three orders. */
export function sixDigitDate(digits: string): boolean {
  const [a, b, c] = [digits.slice(0, 2), digits.slice(2, 4), digits.slice(4, 6)].map(Number);
  const day = (n = 0): boolean => n >= 1 && n <= 31;
  const month = (n = 0): boolean => n >= 1 && n <= 12;
  return (month(a) && day(b)) || (day(a) && month(b)) || (month(b) && day(c));
}

const isLetter = (c: string): boolean =>
  (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || isLatin(c);

/** A part of a path or a plain word, not a piece of base64. */
const WORD_PART = /^(?:[A-Z]?[a-z]{2,30}|[A-Z]{2,30}){0,4}\d{0,4}$/;
const LONG_RUN = /[A-Za-z0-9+/=_-]{64,}/g;
/**
 * The lines of a base64 text: two or more long runs with only a line end between them. It starts
 * only where a run starts: started at every character of one long run, it took quadratic time.
 */
const LONG_LINES = /(?<![A-Za-z0-9+/=])[A-Za-z0-9+/=]{24,}(?:\s{1,4}[A-Za-z0-9+/=]{24,}){1,}/g;
const TOKEN = /[A-Za-z0-9+/_-]{8,}={0,2}/g;

/** Whether a long run of letters and digits changes between them as a key does, not a word. */
function looksKey(token: string): boolean {
  const digits = token.replace(/\D/g, '').length;
  if (token.length < 12 || digits === 0 || digits === token.length) return false;
  // The number of a vehicle, a licence or a device: digits in more than one place.
  if (digits >= 6 && (token.match(/\d+/g) ?? []).length >= 2) return true;
  if (token.length < 20) return false;
  const kindOf = (c: string): number =>
    isDigit(c) ? 0 : c >= 'a' && c <= 'z' ? 1 : c >= 'A' && c <= 'Z' ? 2 : 3;
  let changes = 0;
  for (let i = 1; i < token.length; i++)
    if (kindOf(token.charAt(i)) !== kindOf(token.charAt(i - 1))) changes++;
  return changes * 4 > token.length;
}

/**
 * The parts of a readable text with the shape of a personal detail, of encoded text or of a key.
 * An id Fivo or the engine made (a UUID) is none.
 */
export function openSpans(text: string, place: OpenPlace): Span[] {
  const plain = text.replace(UUIDS, (id) => 'x'.repeat(id.length));
  const spans: Span[] = [];
  const all = (shape: RegExp, kind: Span['kind']): void => {
    shape.lastIndex = 0;
    for (let m = shape.exec(plain); m !== null; m = shape.exec(plain)) {
      if (m[0] === '') shape.lastIndex++;
      else spans.push({ from: m.index, to: m.index + m[0].length, kind });
    }
  };
  all(NAME_EMAIL, 'email');
  for (const shape of LOOSE_DATES) all(shape, 'date');
  for (const shape of NAME_AGES) all(shape, 'number');
  all(NAME_ADDRESS, 'text');
  // Digits with nothing but signs and white space between them: seven or more are a number of
  // a person (a phone, a social security or a record number), whatever cuts them.
  let i = 0;
  while (i < plain.length) {
    if (!isDigit(plain.charAt(i))) {
      i++;
      continue;
    }
    let digits = 0;
    let last = i;
    let j = i;
    while (j < plain.length && !isLetter(plain.charAt(j))) {
      if (isDigit(plain.charAt(j))) {
        digits++;
        last = j;
      }
      j++;
    }
    if (digits >= 7) {
      const run = plain.slice(i, last + 1);
      const dated = DATE_SHAPES.some((shape) => shape.test(run));
      const kind = dated ? 'date' : digits === run.length ? 'number' : 'phone';
      spans.push({ from: i, to: last + 1, kind });
    }
    i = j;
  }
  const six = /(?<!\d)\d{6}(?!\d)/g;
  for (let m = six.exec(plain); m !== null; m = six.exec(plain))
    if (sixDigitDate(m[0])) spans.push({ from: m.index, to: m.index + 6, kind: 'date' });
  for (const shape of [LONG_RUN, LONG_LINES]) {
    shape.lastIndex = 0;
    for (let m = shape.exec(plain); m !== null; m = shape.exec(plain)) {
      if (!m[0].split(/[/\s_-]/).every((part) => WORD_PART.test(part)))
        spans.push({ from: m.index, to: m.index + m[0].length, kind: 'text' });
    }
  }
  TOKEN.lastIndex = 0;
  for (let m = TOKEN.exec(plain); m !== null; m = TOKEN.exec(plain)) {
    for (const part of m[0].split(/[/_-]/)) {
      const token = part.replace(/=+$/, '');
      if (looksEncoded(token, part.endsWith('=')) || looksKey(token)) {
        spans.push({ from: m.index, to: m.index + m[0].length, kind: 'text' });
        break;
      }
    }
  }
  spans.push(...nameSpans(plain, place));
  return spans;
}

/** `${name}`: what stands in for a value that is not here. Taken out before a message is looked for. */
const REFERENCE = /\$\{[^{}\n\r<]{0,256}\}/g;
const HL7_LINE = /(?:^|[^A-Za-z0-9])[A-Z][A-Z0-9]{2}\|/;
/** A key, a colon and a value; `{ key: value`. A key whose value is a reference has none. */
const JSON_VALUE = /["']\s{0,20}:\s{0,20}(?:["']\s{0,20}[^"'\s]|[A-Za-z0-9-])/;
const JSON_OPEN = /[{,]\s{0,20}[A-Za-z_][A-Za-z0-9_]{0,60}\s{0,20}:\s{0,20}["'A-Za-z0-9]/;
/** An address with its scheme, or a host with a path behind it. */
const WEB_ADDRESS =
  /:\/\/|(?<![A-Za-z0-9])www\.|(?<![A-Za-z0-9.-])[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,5}\/[A-Za-z0-9]/i;
const DATA_ADDRESS = /data:[a-z]{1,20}\/[^,]{0,200},/i;

/** Whether markup holds a value: a text between tags or in an attribute. */
function markupValue(text: string): boolean {
  if (!/<[A-Za-z/!?]/.test(text)) return false;
  if (/<[A-Za-z][^<>]{0,2000}=\s{0,20}["']?[^"'\s<>]/.test(text)) return true;
  return /[A-Za-z0-9\u00c0-\u024f]/.test(text.replace(/<[^<>]{0,2000}>/g, '\n'));
}

/** Whether a text holds JSON or markup with a value in it. */
const holdsDocument = (plain: string): boolean =>
  JSON_VALUE.test(plain) || (plain.includes('{') && JSON_OPEN.test(plain)) || markupValue(plain);

/** Whether a text is a message, holds a piece of one, or holds a web address. */
export function holdsMessage(text: string, place: OpenPlace): boolean {
  const plain = text.replace(REFERENCE, '');
  if (HL7_LINE.test(plain) || DATA_ADDRESS.test(plain) || WEB_ADDRESS.test(plain)) return true;
  // The separators of HL7 beside anything else. In SQL `||` joins two texts.
  const signs = place === 'sql' ? plain.split('||').join('  ') : plain;
  if (/[|^~]/.test(signs) && /[A-Za-z0-9]/.test(signs)) return true;
  return holdsDocument(plain);
}

const ENTITIES: Readonly<Record<string, string>> = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
};
const ENTITY = /&(#?[A-Za-z0-9]{1,10});/g;

/** Whether a piece of text may be shown: nothing of the lists above is in it. */
function clean(text: string, place: OpenPlace): boolean {
  if (text.length > OPEN_LIMITS.maxText) return false;
  let plain = readable(text);
  if (plain === undefined) return false;
  if (plain.includes('&')) {
    // Read once; an entity that is left, or not known, is not read through.
    plain = plain.replace(ENTITY, (whole, name: string) => ENTITIES[name] ?? whole);
    ENTITY.lastIndex = 0;
    if (ENTITY.test(plain)) return false;
  }
  if (holdsMessage(plain, place) || openSpans(plain, place).length > 0) return false;
  const codes = plain.match(/%[0-9A-Fa-f]{2}/g) ?? [];
  if (codes.length === 0) return true;
  // One percent code may be a pattern of SQL (`%AB`): read both ways. More are encoded text.
  if (codes.length > 1) return false;
  const decoded = plain.replace(/%([0-9A-Fa-f]{2})/, (_, hex: string) =>
    String.fromCharCode(parseInt(hex, 16)),
  );
  return !holdsMessage(decoded, place) && openSpans(decoded, place).length === 0;
}

/** A piece of SQL: outside quotes, a string or a quoted name with its quotes, or a comment. */
export interface SqlPart {
  kind: 'code' | 'string' | 'comment';
  from: number;
  to: number;
  /** False: a string or a comment that does not end. It is not read. */
  closed: boolean;
}

export function sqlParts(text: string): SqlPart[] {
  const parts: SqlPart[] = [];
  let i = 0;
  let from = 0;
  const push = (kind: SqlPart['kind'], to: number, closed = true): void => {
    if (i > from) parts.push({ kind: 'code', from, to: i, closed: true });
    parts.push({ kind, from: i, to, closed });
    i = to;
    from = to;
  };
  while (i < text.length) {
    const c = text.charAt(i);
    if (c === "'" || c === '"' || c === '`') {
      let j = text.indexOf(c, i + 1);
      // A doubled quote stands for the quote itself.
      while (j >= 0 && text.charAt(j + 1) === c) j = text.indexOf(c, j + 2);
      push('string', j < 0 ? text.length : j + 1, j >= 0);
    } else if (
      (c === '-' && text.charAt(i + 1) === '-') ||
      (c === '#' && text.charAt(i + 1) === ' ')
    ) {
      const j = text.indexOf('\n', i);
      push('comment', j < 0 ? text.length : j);
    } else if (c === '/' && text.charAt(i + 1) === '*') {
      const j = text.indexOf('*/', i + 2);
      push('comment', j < 0 ? text.length : j + 2, j >= 0);
    } else i++;
  }
  if (i > from) parts.push({ kind: 'code', from, to: i, closed: true });
  return parts;
}

/** Whether a text is SQL, or a piece of a statement put together there. */
const SQL_TEXT = new RegExp(
  '^[\\s\'")]*(?:' +
    [
      '(?:exec(?:ute)?|\\{?\\s{0,20}call)\\s',
      'select\\b[\\s\\S]{1,4000}\\bfrom\\b',
      'insert\\s{1,20}into\\s',
      'update\\b[\\s\\S]{1,400}\\bset\\b',
      'delete\\s{1,20}from\\s',
      'merge\\s{1,20}into\\s',
      'from\\s{1,20}[\\w.[\\]]{1,128}(?:\\s{0,20}$|\\s{1,20}(?:where|join|left|right|inner|order|group|with)\\b)',
      '(?:(?:left|right|inner|outer|cross|full)\\s{1,20}){0,2}join\\s{1,20}[\\w.[\\]]{1,128}[\\s\\S]{0,400}\\bon\\b',
      '(?:where|and|or|on|having)\\s[\\s\\S]{0,400}(?:[=<>]|\\b(?:like|in|between)\\b)',
      '(?:order|group)\\s{1,20}by\\s',
      'values\\s{0,20}\\(',
      'set\\s{1,20}\\w{1,128}\\s{0,20}=',
    ].join('|') +
    ')',
  'i',
);

/** Asks the filter's clock before a piece is read; it throws when the field is out of time. */
export type Ask = () => void;

const sqlPartShown = (text: string, part: SqlPart, comments: boolean, ask: Ask): boolean => {
  ask();
  if (!part.closed) return false;
  const body = text.slice(part.from, part.to);
  if (part.kind === 'code') return clean(body, 'sql');
  if (part.kind === 'comment') return comments && clean(body, 'text');
  return clean(body.slice(1, -1), 'text');
};

/**
 * Whether an open view shows this text whole: a literal of a script, a comment, a folder, a
 * name of a setting, a piece of text of a template. `comments` is position 2: a literal that
 * holds SQL with a comment in it needs it. `code`: a literal or a comment of a script or an SQL
 * text, the only places where the words of a statement are read as names of tables and columns.
 */
export function openShown(text: string, comments: boolean, ask: Ask, code = false): boolean {
  ask();
  if (text.length > OPEN_LIMITS.maxText) return false;
  if (code && SQL_TEXT.test(text) && !holdsDocument(text.replace(REFERENCE, '')))
    return sqlParts(text).every((part) => sqlPartShown(text, part, comments, ask));
  return clean(text, 'text');
}

/** The pieces of an SQL statement an open view shows. */
export function openSql(text: string, comments: boolean, ask: Ask): Span[] {
  ask();
  const shown: Span[] = [];
  const parts = sqlParts(text);
  const code = parts.map((part) =>
    part.kind === 'comment' ? ' ' : text.slice(part.from, part.to),
  );
  // Not a statement: read as any other text, shown whole or not at all.
  if (!SQL_TEXT.test(code.join('')) || holdsDocument(text.replace(REFERENCE, '')))
    return parts.every(({ kind }) => kind !== 'comment') && openShown(text, comments, ask, true)
      ? [{ from: 0, to: text.length, kind: 'text' }]
      : [];
  for (const part of parts) {
    if (part.kind !== 'code' || part.to - part.from > OPEN_LIMITS.maxText) {
      if (sqlPartShown(text, part, comments, ask))
        shown.push({ from: part.from, to: part.to, kind: 'text' });
      continue;
    }
    // Line by line, so that one number of a statement does not hide the whole of it.
    let from = part.from;
    while (from < part.to) {
      const end = text.indexOf('\n', from);
      const to = end < 0 || end >= part.to ? part.to : end + 1;
      ask();
      if (clean(text.slice(from, to), 'sql')) shown.push({ from, to, kind: 'text' });
      from = to;
    }
  }
  return shown;
}

/**
 * How many digits stand in one run with the number at `from`..`to` of a script, whatever signs
 * cut them, on its line: `[123, 45, 6789]` is nine.
 */
export function digitsAround(text: string, from: number, to: number): number {
  let digits = 0;
  const stops = (c: string): boolean =>
    c === '\n' || c === '"' || c === "'" || c === '`' || c === '_' || c === '$' || isLetter(c);
  for (let i = from; i < to; i++) if (isDigit(text.charAt(i))) digits++;
  for (let i = from - 1; i >= Math.max(0, from - 80) && !stops(text.charAt(i)); i--)
    if (isDigit(text.charAt(i))) digits++;
  for (let i = to; i < Math.min(text.length, to + 80) && !stops(text.charAt(i)); i++)
    if (isDigit(text.charAt(i))) digits++;
  return digits;
}

const CHAIN_PIECES = 6;
const CHAIN_CHARS = 1_000;
const isGap = (c: string): boolean => c === ' ' || c === '\t' || c === '\n' || c === '\r';

/** The simple literal joined by `+` behind (or before) a place: its text and its far end. */
function joinedTo(text: string, at: number, step: 1 | -1): { body: string; end: number } | null {
  // `at` is the first character outside the literal, in the direction looked at.
  let i = at;
  const gap = (): void => {
    for (let n = 0; n < 200 && isGap(text.charAt(i)); n++) i += step;
  };
  gap();
  if (text.charAt(i) !== '+') return null;
  i += step;
  gap();
  const quote = text.charAt(i);
  if (quote !== '"' && quote !== "'") return null;
  for (let j = i + step, n = 0; n < CHAIN_CHARS && j >= 0 && j < text.length; j += step, n++) {
    const c = text.charAt(j);
    if (c === '\\' || c === '\n') return null;
    if (c === quote)
      return { body: step === 1 ? text.slice(i + 1, j) : text.slice(j + 1, i), end: j + step };
  }
  return null;
}

/**
 * A literal with the literals joined to it by `+` alone, so that a value cut in two literals is
 * read as one. `from`..`to` is the literal with its quotes, `plain` what it stands for.
 */
export function joinedLiterals(text: string, from: number, to: number, plain: string): string {
  let whole = plain;
  let end = to;
  for (let n = 0; n < CHAIN_PIECES; n++) {
    const next = joinedTo(text, end, 1);
    if (next === null) break;
    whole += next.body;
    end = next.end;
  }
  let start = from - 1;
  for (let n = 0; n < CHAIN_PIECES; n++) {
    const before = joinedTo(text, start, -1);
    if (before === null) break;
    whole = before.body + whole;
    start = before.end;
  }
  return whole;
}

/** The place in front of a simple literal that ends at `end` (its quote included), or -1. */
function beforeLiteral(text: string, end: number): number {
  const quote = text.charAt(end);
  if (quote !== '"' && quote !== "'") return -1;
  for (let i = end - 1; i >= Math.max(0, end - CHAIN_CHARS); i--) {
    const c = text.charAt(i);
    if (c === '\n') return -1;
    if (c === quote) return i - 1;
  }
  return -1;
}

/**
 * Whether the literal at `from` is a value of a JSON document written into the script:
 * `{ "key": "value"`, also in a list (`"key": ["value", "value"`). A key without quotes, a
 * `case` and `a ? "b" : "c"` are none.
 */
export function isJsonValue(text: string, from: number): boolean {
  let i = from - 1;
  const gap = (): void => {
    for (let n = 0; n < 200 && isGap(text.charAt(i)); n++) i--;
  };
  gap();
  for (let n = 0; n < 50 && text.charAt(i) === ','; n++) {
    i--;
    gap();
    i = beforeLiteral(text, i);
    if (i < 0) return false;
    gap();
  }
  if (text.charAt(i) === '[') {
    i--;
    gap();
  }
  if (text.charAt(i) !== ':') return false;
  i--;
  gap();
  i = beforeLiteral(text, i);
  if (i < 0) return false;
  gap();
  return text.charAt(i) === '{' || text.charAt(i) === ',';
}
