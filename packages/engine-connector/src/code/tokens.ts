import { HIDDEN_PREFIX } from '../reads/mask';

// The token reader of channel code (M30 L2; moved here from the change check by M35 O2, so that
// the hub's change check and the gateway's script reader read code by one rule). One pass over
// the characters, no regular expression. It takes E4X, which is why it is not a JavaScript
// parser.

export const TOKEN_LIMITS = {
  /** One script, in characters. A longer one is not read. */
  maxScriptChars: 300_000,
  /** The tokens of one script. */
  maxTokens: 150_000,
} as const;

export interface Tok {
  /** id: a name or keyword; str: a literal's text; num; p: punctuation; mark: hidden text. */
  t: 'id' | 'str' | 'num' | 'p' | 'mark';
  v: string;
  /** A line break stands before this token. */
  nl: boolean;
  /** A template literal with `${`: built when the code runs. */
  dyn?: boolean;
  /** Where it starts in the script, in characters. */
  at?: number;
  /** Of a template literal: each `${...}`, its place in `v` and its text's place in the script. */
  holes?: { at: number; from: number; to: number }[];
  /** The start of an XML literal (E4X): its value is not text a reader can tell. */
  xml?: true;
  /** A regular expression, for the script reader: an object, not a text. */
  regex?: true;
  /** A token the reader added for a name inside `${...}`. */
  added?: true;
}

/** What the script reader asks for beside the change check; without them the tokens are the same. */
export interface LexOptions {
  /** Keep a `\n` of a literal as a line break: a comment inside SQL ends there. */
  breaks?: boolean;
  /**
   * Where the engine's Rhino and this reader could take a text apart in two ways, say `bad`: a
   * `/` behind `}`, a character that is dropped, an escape this reader does not work out.
   */
  strict?: boolean;
  /** The characters that may be looked at ahead in vain (a `/` that starts nothing). More: bad. */
  maxLookahead?: number;
}

export const isIdStart = (c: number): boolean =>
  (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 36 || c > 127;
export const isDigit = (c: number): boolean => c >= 48 && c <= 57;
export const isIdPart = (c: number): boolean => isIdStart(c) || isDigit(c);
export const isSpace = (c: number): boolean =>
  c === 32 || c === 9 || c === 10 || c === 13 || c === 11 || c === 12 || c === 0xa0 || c === 0xfeff;

/** Rhino 1.7.13 (Mirth 4.5.2 and OIE 4.7.0) ends a line at each of these, also after a CR alone. */
const isLineEnd = (c: number): boolean => c === 10 || c === 13 || c === 0x2028 || c === 0x2029;
/** The next line end at or after `from`, or `to` when there is none before it. */
function lineEnd(code: string, from: number, to = code.length): number {
  let i = from;
  while (i < to && !isLineEnd(code.charCodeAt(i))) i += 1;
  return i;
}
/** Beyond ASCII: a space, a part of a name, or something Rhino drops or refuses. */
function wide(c: number): 'space' | 'name' | 'other' {
  if (isSpace(c) || isLineEnd(c)) return 'space';
  const ch = String.fromCharCode(c);
  if (/\p{Zs}/u.test(ch)) return 'space';
  return /[\p{L}\p{Nl}\p{Mn}\p{Mc}\p{Nd}\p{Pc}]/u.test(ch) ? 'name' : 'other';
}
/** A comment that Rhino ends earlier, because it drops the character between the two. */
const HIDDEN_END = /\*(?:(?!\ufeff)\p{Cf})+\//u;
const DROPPED = /(?!\ufeff)\p{Cf}/u;
/** Words a value stands behind, beside those of BEFORE_REGEX. */
const VALUE_WORDS = new Set(['else', 'do', 'void', 'delete', 'throw', 'instanceof', 'new', 'in']);

const TWO = new Set(['==', '!=', '<=', '>=', '=>', '+=', '-=', '*=', '/=', '&&', '||', '++', '--']);
/** After one of these a `/` starts a regular expression, not a division. */
const BEFORE_REGEX = new Set([
  '(',
  ',',
  '=',
  ':',
  '[',
  '!',
  '&',
  '|',
  '?',
  '{',
  '}',
  ';',
  '+',
  '-',
  '*',
  '%',
  '<',
  '>',
  '~',
  '^',
  '==',
  '!=',
  '<=',
  '>=',
  '=>',
  '+=',
  '-=',
  '*=',
  '/=',
  '&&',
  '||',
  'return',
  'typeof',
  'case',
  'in',
  'of',
]);

function hexValue(text: string, from: number, length: number): number | undefined {
  let value = 0;
  for (let k = 0; k < length; k += 1) {
    const c = text.charCodeAt(from + k);
    const digit =
      c >= 48 && c <= 57 ? c - 48 : c >= 97 && c <= 102 ? c - 87 : c >= 65 && c <= 70 ? c - 55 : -1;
    if (digit < 0) return undefined;
    value = value * 16 + digit;
  }
  return value;
}

/** An XML literal that is open: how deep, inside a tag, and the brackets of a `{...}` in it. */
interface XmlState {
  depth: number;
  tag: 'no' | 'open' | 'close';
  braces: number;
}

/** The tokens of one script, and whether some of it could not be read. */
export function lex(code: string, options: LexOptions = {}): { toks: Tok[]; bad: boolean } {
  const toks: Tok[] = [];
  let bad = false;
  let nl = false;
  let i = 0;
  const n = code.length;
  const maxLookahead = options.maxLookahead ?? Number.POSITIVE_INFINITY;
  let lookahead = 0;
  const strict = options.strict === true;
  /** The next `]]` at or after the last mark's start; -1: none is left, -2: not looked for yet. */
  let markEnd = -2;
  /**
   * For each place, outside and inside a `[...]`: the search for the end of a regular expression
   * that passed it (from 1), and where each search stopped. Two searches that meet go on alike,
   * so a later one stops there: many `(/[` on one long line stay cheap. A search that found its
   * end leaves marks only on text that is then behind the reader.
   */
  let passed: Int32Array | undefined;
  const stops: number[] = [0];
  /** The `/` that ends a regular expression from `from`, or where its line ends without one. */
  const regexEnd = (from: number): { found: boolean; at: number } => {
    passed ??= new Int32Array(2 * n);
    const search = stops.length;
    let j = from + 1;
    let inClass = false;
    let found = false;
    while (j < n) {
      const place = 2 * j + (inClass ? 1 : 0);
      const met = passed[place] as number;
      if (met > 0) {
        j = stops[met] as number;
        break;
      }
      passed[place] = search;
      const d = code.charCodeAt(j);
      if (strict ? isLineEnd(d) : d === 10 || d === 13) break;
      if (d === 92) {
        j += 2;
        continue;
      }
      if (d === 91) inClass = true;
      else if (d === 93) inClass = false;
      else if (d === 47 && !inClass) {
        found = true;
        break;
      }
      j += 1;
    }
    stops.push(j);
    return { found, at: j };
  };
  /** Only spaces so far on this line: `-->` is then a comment to its end. */
  let clean = true;
  /** For each open bracket: whether it is the condition of an `if` or a loop. */
  const conditions: boolean[] = [];
  let afterCondition = false;
  /** Whether a value is wanted next, so that `/` starts a regular expression and `<` XML. */
  const wantsValue = (): boolean => {
    const last = toks.at(-1);
    if (last === undefined) return true;
    if (last.t === 'p') return BEFORE_REGEX.has(last.v) || (last.v === ')' && afterCondition);
    if (last.t !== 'id') return false;
    const before = toks.at(-2);
    // msg.in / 2: a member with the name of a word.
    if (before?.t === 'p' && before.v === '.') return false;
    if (last.v === 'of') bad = true;
    return BEFORE_REGEX.has(last.v) || VALUE_WORDS.has(last.v);
  };
  const push = (t: Tok['t'], v: string, dyn?: boolean): void => {
    toks.push(dyn === true ? { t, v, nl, dyn, at: i } : { t, v, nl, at: i });
    nl = false;
    clean = false;
    if (!strict || t !== 'p') return;
    if (v === '(') {
      const word = toks.at(-2);
      const holder = word?.v === 'each' ? toks.at(-3) : word;
      const isMember = toks.at(-3)?.v === '.';
      conditions.push(
        holder?.t === 'id' && !isMember && ['if', 'for', 'while', 'with'].includes(holder.v),
      );
    } else if (v === ')') afterCondition = conditions.pop() === true;
  };
  // An XML literal is data: its texts and attribute values are literals, and only what stands
  // in `{...}` is code. It comes out as ('' + 'text' + (code) + ...).
  const xml: XmlState[] = [];
  const data = (from: number, to: number): void => {
    const text = code.slice(from, to).trim();
    if (text === '') return;
    if (strict && DROPPED.test(text)) bad = true;
    push('p', '+');
    // Hidden text stays a mark of its own.
    push(text.includes(HIDDEN_PREFIX) ? 'mark' : 'str', text);
  };
  /** Reads on to the next `{` or behind the literal; false when it does not end. */
  const readXml = (state: XmlState): boolean => {
    let from = i;
    while (i < n) {
      if (toks.length >= TOKEN_LIMITS.maxTokens) return false;
      const ch = code[i];
      if (ch === '{') {
        if (state.tag === 'no') data(from, i);
        push('p', '+');
        push('p', '(');
        state.braces = 1;
        i += 1;
        return true;
      }
      if (state.tag !== 'no') {
        if (ch === '"' || ch === "'") {
          const end = code.indexOf(ch, i + 1);
          if (end < 0) return false;
          data(i + 1, end);
          i = end + 1;
          continue;
        }
        const alone = ch === '/' && code[i + 1] === '>';
        if (ch === '>' || alone) {
          if (!alone) state.depth += state.tag === 'close' ? -1 : 1;
          state.tag = 'no';
          i += alone ? 2 : 1;
          from = i;
          if (state.depth <= 0) {
            push('p', ')');
            xml.pop();
            return true;
          }
          continue;
        }
        i += 1;
        continue;
      }
      if (ch !== '<') {
        i += 1;
        continue;
      }
      data(from, i);
      const special = (
        [
          ['<!--', '-->'],
          ['<![CDATA[', ']]>'],
          ['<?', '?>'],
        ] as const
      ).find(([start]) => code.startsWith(start, i));
      if (special === undefined) {
        state.tag = code[i + 1] === '/' ? 'close' : 'open';
        i += state.tag === 'close' ? 2 : 1;
        continue;
      }
      const end = code.indexOf(special[1], i + special[0].length);
      if (end < 0) return false;
      if (special[0] === '<![CDATA[') data(i + special[0].length, end);
      i = end + special[1].length;
      from = i;
      if (state.depth === 0) {
        push('p', ')');
        xml.pop();
        return true;
      }
    }
    return false;
  };
  while (i < n) {
    if (toks.length >= TOKEN_LIMITS.maxTokens) return { toks, bad: true };
    const c = code.charCodeAt(i);
    if (isSpace(c) || c === 0x2028 || c === 0x2029) {
      if (isLineEnd(c)) {
        nl = true;
        clean = true;
      }
      i += 1;
      continue;
    }
    if (strict && c > 127) {
      const kind = wide(c);
      if (kind !== 'name') {
        if (kind === 'other') bad = true;
        i += 1;
        continue;
      }
    }
    // As Rhino does it: both are comments to the end of the line, `<!--` wherever it stands.
    if (
      (c === 60 && code.startsWith('<!--', i)) ||
      (c === 45 && clean && code.startsWith('-->', i))
    ) {
      i = lineEnd(code, i);
      continue;
    }
    const next = code.charCodeAt(i + 1);
    const open = xml.at(-1);
    if (open !== undefined && (c === 123 || c === 125)) {
      open.braces += c === 123 ? 1 : -1;
      if (open.braces === 0) {
        push('p', ')');
        i += 1;
        if (!readXml(open)) return { toks, bad: true };
        continue;
      }
    }
    if (
      c === 60 &&
      (isIdStart(next) || next === 62 || next === 33 || next === 63 || next === 123)
    ) {
      const last = toks.at(-1);
      // Where a value is wanted, `<` starts an XML literal; elsewhere it compares.
      if (
        strict
          ? wantsValue()
          : last === undefined ||
            ((last.t === 'p' || last.t === 'id') && BEFORE_REGEX.has(last.v)) ||
            (last.t === 'id' && last.v === 'else')
      ) {
        push('p', '(');
        push('str', '');
        (toks.at(-1) as Tok).xml = true;
        xml.push({ depth: 0, tag: 'no', braces: 0 });
        if (!readXml(xml.at(-1) as XmlState)) return { toks, bad: true };
        continue;
      }
    }
    // Comments are not code: a comment that looks like code gives no finding.
    if (c === 47 && next === 47) {
      i = lineEnd(code, i);
      continue;
    }
    if (c === 47 && next === 42) {
      const end = code.indexOf('*/', i + 2);
      if (end < 0) return { toks, bad: true };
      // Looked for inside the comment only: many comments on one long line stay cheap.
      if (lineEnd(code, i, end) < end) nl = true;
      if (strict && HIDDEN_END.test(code.slice(i, end))) bad = true;
      i = end + 2;
      continue;
    }
    // Hidden text outside a literal: a number, an identifier or a whole line the filter hid.
    if (c === 91 && code.startsWith(HIDDEN_PREFIX, i)) {
      if (markEnd !== -1 && markEnd < i) markEnd = code.indexOf(']]', i);
      const end = markEnd;
      lookahead += end < 0 ? n - i : end - i;
      if (lookahead > maxLookahead) return { toks, bad: true };
      if (end > 0 && end - i <= 32) {
        push('mark', code.slice(i, end + 2));
        i = end + 2;
        continue;
      }
    }
    if (c === 39 || c === 34 || c === 96) {
      let text = '';
      let j = i + 1;
      let closed = false;
      let dyn = false;
      const inside: string[] = [];
      const holes: { at: number; from: number; to: number }[] = [];
      while (j < n) {
        const d = code.charCodeAt(j);
        if (d === c) {
          closed = true;
          break;
        }
        if (d === 92) {
          const e = code[j + 1] ?? '';
          if (strict && /[\r\n\u2028\u2029]/.test(e)) {
            // The text goes on in the next line.
            j += e === '\r' && code[j + 2] === '\n' ? 3 : 2;
            continue;
          }
          if (strict && /[0-7]/.test(e)) {
            const digits = /^[0-3]?[0-7]{1,2}/.exec(code.slice(j + 1, j + 4))?.[0] ?? e;
            text += String.fromCharCode(Number.parseInt(digits, 8));
            j += 1 + digits.length;
            continue;
          }
          if (strict && /[bvfr]/.test(e)) {
            text += { b: '\b', v: '\v', f: '\f', r: '\r' }[e];
            j += 2;
            continue;
          }
          const hex =
            e === 'x' ? hexValue(code, j + 2, 2) : e === 'u' ? hexValue(code, j + 2, 4) : undefined;
          if (hex !== undefined) {
            text += String.fromCharCode(hex);
            j += e === 'x' ? 4 : 6;
          } else {
            if (e === 'n' && options.breaks === true) text += '\n';
            else text += e === 'n' || e === 'r' || e === 't' ? ' ' : e;
            j += 2;
          }
          continue;
        }
        if ((strict ? isLineEnd(d) : d === 10 || d === 13) && c !== 96) break;
        if (c === 96 && d === 36 && code.charCodeAt(j + 1) === 123) {
          // `${ ... }`: the names inside are read as names the literal is joined with.
          dyn = true;
          const end = code.indexOf('}', j);
          const stop = end < 0 ? n : end;
          holes.push({ at: text.length, from: Math.min(j + 2, stop), to: stop });
          let k = j + 2;
          while (k < stop) {
            if (isIdStart(code.charCodeAt(k))) {
              let m = k + 1;
              while (m < stop && isIdPart(code.charCodeAt(m))) m += 1;
              inside.push(code.slice(k, m));
              k = m;
            } else k += 1;
          }
          j = stop + 1;
          continue;
        }
        text += code[j];
        j += 1;
      }
      if (!closed) bad = true;
      // name`text` calls the name.
      const before = c === 96 ? toks.at(-1) : undefined;
      if (strict && before !== undefined && !wantsValue()) bad = true;
      push('str', text, dyn);
      if (dyn) (toks.at(-1) as Tok).holes = holes;
      for (const name of inside) {
        push('p', '+');
        (toks.at(-1) as Tok).added = true;
        push('id', name);
        (toks.at(-1) as Tok).added = true;
      }
      i = closed ? j + 1 : j;
      continue;
    }
    if (isDigit(c)) {
      let j = i + 1;
      while (j < n && (isIdPart(code.charCodeAt(j)) || code.charCodeAt(j) === 46)) j += 1;
      push('num', code.slice(i, j));
      i = j;
      continue;
    }
    if (isIdStart(c)) {
      let j = i + 1;
      while (j < n && isIdPart(code.charCodeAt(j))) {
        if (strict && code.charCodeAt(j) > 127 && wide(code.charCodeAt(j)) !== 'name') break;
        j += 1;
      }
      push('id', code.slice(i, j));
      i = j;
      continue;
    }
    // An escape outside a literal can spell any name (`\u0065val`): not read.
    if (c === 92) {
      bad = true;
      i += 1;
      continue;
    }
    if (c === 47) {
      const last = toks.at(-1);
      if (
        strict
          ? wantsValue()
          : last === undefined ||
            (last.t === 'p' && BEFORE_REGEX.has(last.v)) ||
            BEFORE_REGEX.has(last.v)
      ) {
        // `{...} / 2` or a block and then a regular expression: only a parser can tell.
        if (strict && last?.t === 'p' && last.v === '}') bad = true;
        // A regular expression that ends on its line; otherwise a plain `/`.
        const { found, at } = regexEnd(i);
        const end = found ? at : -1;
        if (strict && (end < 0 || DROPPED.test(code.slice(i, end)))) bad = true;
        if (end < 0) {
          lookahead += at - i;
          if (lookahead > maxLookahead) return { toks, bad: true };
        }
        if (end > 0) {
          let j = end + 1;
          while (j < n && isIdPart(code.charCodeAt(j))) j += 1;
          push('str', '');
          if (strict) (toks.at(-1) as Tok).regex = true;
          i = j;
          continue;
        }
      }
    }
    const pair = code.slice(i, i + 2);
    if (TWO.has(pair)) {
      // `===`, `!==`: one comparison.
      const three = code[i + 2] === '=' && (pair === '==' || pair === '!=') ? 1 : 0;
      push('p', pair);
      i += 2 + three;
      continue;
    }
    push('p', code[i] ?? '');
    i += 1;
  }
  return { toks, bad: bad || xml.length > 0 };
}
