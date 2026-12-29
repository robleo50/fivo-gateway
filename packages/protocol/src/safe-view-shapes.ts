/**
 * The character tests and the shapes of a personal detail that the agent data filter looks for
 * (safe-view.ts, safe-view-open.ts). Taken out of safe-view.ts as they were (M38 C1b); no rule
 * changed.
 */
import type { HiddenKind } from './safe-view';

export const isDigit = (c: string): boolean => c >= '0' && c <= '9';
export const isAscii = (c: string): boolean => (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
/** A letter: ASCII, or anything outside ASCII (which is never on the list). */
export const isAlpha = (c: string): boolean => isAscii(c) || c > '\u007f';
export const isSpace = (c: string): boolean =>
  c === ' ' || c === '\t' || c === '\n' || c === '\r' || c === '\f' || c === '\v';
/** A control character. The white space among them is taken out before this is asked. */
export const isControl = (c: string): boolean => c < ' ' || c === '\u007f';

export const UNSEEN = /[\p{C}\p{M}\p{N}\p{Z}]/u;
/**
 * Whether a text holds a character that can cut or disguise a value: a control character, an
 * invisible format character (zero width, bidi, soft hyphen), a combining mark, a space that
 * is not the ASCII space, or a digit or number sign outside ASCII. Letters outside ASCII are
 * not among them.
 */
export function holdsDisguise(text: string): boolean {
  for (const c of text) {
    if (c >= ' ' && c <= '~') continue;
    if (c <= '\u007f' || UNSEEN.test(c)) return true;
  }
  return false;
}

/** Words that make a small number next to them an age or a length of stay. */
export const AGE_WORDS = new Set(
  'age aged ages year years yr yrs yo old month months mo mos day days week weeks wk wks born dob'.split(
    ' ',
  ),
);

export const DATE_SHAPES = [
  /^\d{4}[-/.]\d{1,2}[-/.]\d{1,2}(?:[T ][\d:.,+Z-]{0,24})?$/,
  /^\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4}$/,
  /^(?:19|20)\d{6}(?:\d{2,6})?(?:[+-]\d{4})?$/,
  /^\d{1,2}:\d{2}(?::\d{2})?(?:[.,]\d{1,6})?$/,
];
export interface Span {
  from: number;
  to: number;
  kind: HiddenKind;
}

export const NAME_UUID = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;
/** An IPv4 address, with or without a port, that stands alone. */
export const NAME_IPV4 = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?![\d.])/g;
export const isAddress = (found: string): boolean =>
  (found.split(':')[0] ?? '')
    .split('.')
    .every((part) => Number(part) <= 255 && (part === '0' || !part.startsWith('0')));
export const NAME_ENCODED = /%[0-9A-Fa-f]{2}|&#?[A-Za-z0-9]{1,8};|:\/\/|^www\./i;
export const NAME_EMAIL = /[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,128}/g;
export const MONTH = '(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]{0,6}';
export const NAME_DATES = [
  /\d{4}[-/.]\d{1,2}[-/.]\d{1,2}/g,
  /\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4}/g,
  new RegExp(`\\d{1,2}(?:st|nd|rd|th)?[\\s,._/-]{0,3}${MONTH}[\\s,._/-]{0,3}\\d{2,4}`, 'gi'),
  new RegExp(`\\b${MONTH}[\\s,._/-]{0,3}\\d{1,2}(?:st|nd|rd|th)?[\\s,]{1,3}\\d{2,4}`, 'gi'),
];
export const AGE = [...AGE_WORDS].join('|');
/** A small number beside an age word; the number is the first group. */
export const NAME_AGES = [
  new RegExp(`(?<![A-Za-z0-9])(\\d{1,3})[\\s-]{0,2}(?:${AGE})(?![A-Za-z])`, 'gi'),
  new RegExp(`(?<![A-Za-z])(?:${AGE})[\\s:=-]{0,3}(\\d{1,3})(?![A-Za-z0-9])`, 'gi'),
];
/** A house number, up to three words and a street word; then up to a postal code. */
export const NAME_ADDRESS =
  /(?<![A-Za-z0-9])\d{1,6}[A-Za-z]?\s+(?:[A-Za-z'.]{1,40}\s+){0,3}(?:street|st|avenue|ave|road|rd|boulevard|blvd|lane|ln|drive|dr|crescent|terrace|highway|hwy|parkway)(?![A-Za-z])\.?/gi;
export const NAME_POSTAL =
  /^(?:[\s,]{1,3}[A-Za-z'.]{1,40}){0,4}[\s,]{1,3}\d{5}(?:-\d{4})?(?![A-Za-z0-9])/;
export const BASE64_INDEX = new Map(
  [...'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'].map((c, at) => [c, at]),
);

/** Whether a run of base64 characters is base64 of plain text, or of a document. */
export function looksEncoded(token: string, padded: boolean): boolean {
  if (token.length < 8) return padded && token.length >= 2;
  if (padded) return true;
  // Three or more runs of digits inside the letters of a long run: not a word.
  if (token.length >= 16 && (token.match(/[A-Za-z]\d+(?=[A-Za-z])/g) ?? []).length >= 3)
    return true;
  if (token.length % 4 === 1) return false;
  let bits = 0;
  let held = 0;
  let bytes = 0;
  for (const c of token) {
    bits = ((bits << 6) | (BASE64_INDEX.get(c) ?? 0)) & 0xffff;
    held += 6;
    if (held < 8) continue;
    held -= 8;
    const byte = (bits >> held) & 0xff;
    if (!(byte === 9 || byte === 10 || byte === 13 || (byte >= 32 && byte <= 126))) return false;
    bytes++;
  }
  return bytes >= 6;
}

/** The parts of a name that have the shape of a personal detail. The name is short. */
export function shapeRuns(name: string): Span[] {
  const spans: Span[] = [];
  // An id Fivo or the engine made is never cut: it is taken out of the search.
  // Nor is an IPv4 address with its port: the address of a system may stand in a name.
  const text = name
    .replace(NAME_UUID, (id) => '#'.repeat(id.length))
    .replace(NAME_IPV4, (found) => (isAddress(found) ? '#'.repeat(found.length) : found));
  const all = (shape: RegExp, kind: HiddenKind, group = 0): void => {
    shape.lastIndex = 0;
    for (let m = shape.exec(text); m !== null; m = shape.exec(text)) {
      const part = m[group] ?? '';
      const from = group === 0 ? m.index : m.index + m[0].indexOf(part);
      if (part !== '') spans.push({ from, to: from + part.length, kind });
      if (m[0] === '') shape.lastIndex++;
    }
  };
  // An encoded value or a web address: the run without white space it stands in.
  let i = 0;
  while (i < text.length) {
    if (isSpace(text.charAt(i))) {
      i++;
      continue;
    }
    let j = i + 1;
    while (j < text.length && !isSpace(text.charAt(j))) j++;
    if (NAME_ENCODED.test(text.slice(i, j))) spans.push({ from: i, to: j, kind: 'text' });
    i = j;
  }
  all(NAME_EMAIL, 'email');
  for (const shape of NAME_DATES) all(shape, 'date');
  for (const shape of NAME_AGES) all(shape, 'number', 1);
  NAME_ADDRESS.lastIndex = 0;
  for (let m = NAME_ADDRESS.exec(text); m !== null; m = NAME_ADDRESS.exec(text)) {
    const end = m.index + m[0].length;
    const postal = NAME_POSTAL.exec(text.slice(end));
    spans.push({ from: m.index, to: end + (postal?.[0].length ?? 0), kind: 'text' });
  }
  // A phone number written with separators: seven to fifteen digits in one run of digits,
  // spaces and separators.
  const inRegion = (c: string): boolean => isDigit(c) || ' ()._-/+'.includes(c);
  i = 0;
  while (i < text.length) {
    if (!isDigit(text.charAt(i))) {
      i++;
      continue;
    }
    let j = i;
    let last = i;
    let digits = 0;
    while (j < text.length && inRegion(text.charAt(j))) {
      if (isDigit(text.charAt(j))) {
        digits++;
        last = j;
      }
      j++;
    }
    let from = i;
    while (from > 0 && '(+'.includes(text.charAt(from - 1))) from--;
    const separated = last + 1 - i > digits;
    const region = text.slice(i, last + 1);
    // A date with separators is a date (NAME_DATES), not a phone number.
    const dated = DATE_SHAPES[0]?.test(region) === true || DATE_SHAPES[1]?.test(region) === true;
    if (separated && digits >= 7 && !dated) spans.push({ from, to: last + 1, kind: 'phone' });
    i = last + 1;
  }
  // A run of letters and digits: one that holds five or more digits in a row (a date when
  // it is eight digits of one), and one that is encoded text.
  const inToken = (c: string): boolean => isAscii(c) || isDigit(c) || c === '+' || c === '/';
  i = 0;
  while (i < text.length) {
    if (!inToken(text.charAt(i))) {
      i++;
      continue;
    }
    let j = i + 1;
    while (j < text.length && inToken(text.charAt(j))) j++;
    let padEnd = j;
    while (padEnd < text.length && padEnd - j < 2 && text.charAt(padEnd) === '=') padEnd++;
    const token = text.slice(i, j);
    if (looksEncoded(token, padEnd > j)) spans.push({ from: i, to: padEnd, kind: 'text' });
    // Within it, each run of letters and digits alone.
    let a = i;
    while (a < j) {
      if (text.charAt(a) === '+' || text.charAt(a) === '/') {
        a++;
        continue;
      }
      let b = a + 1;
      while (b < j && text.charAt(b) !== '+' && text.charAt(b) !== '/') b++;
      const word = text.slice(a, b);
      if (/\d{5}/.test(word)) {
        const date = DATE_SHAPES[2]?.test(word) === true;
        spans.push({ from: a, to: b, kind: date ? 'date' : 'number' });
      }
      a = b;
    }
    i = j;
  }
  return spans;
}

/** Sorted, and joined where two overlap or touch. */
export function joined(spans: Span[]): Span[] {
  spans.sort((a, b) => a.from - b.from || a.to - b.to);
  const out: Span[] = [];
  for (const span of spans) {
    const last = out[out.length - 1];
    if (last !== undefined && span.from <= last.to) {
      if (span.kind !== last.kind) last.kind = 'text';
      last.to = Math.max(last.to, span.to);
    } else out.push({ ...span });
  }
  return out;
}
