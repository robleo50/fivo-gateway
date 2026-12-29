/**
 * M30 L1: the agent data filter (openspec/changes/m30-agent-data-filter). One module, used by
 * the gateway on every live read an agent issued, before the answer leaves the customer
 * network, and by the api on the whole answer of every tool of /mcp and /mcp/code.
 *
 * The rule is a list of what may be shown (Rob, 2026-12-24), never a list of what to hide:
 *   - in code: the code itself, HL7 and FHIR paths, segment, field and message type names,
 *     and literals and comments made only of words of the built-in list (safe-view-words.ts);
 *     any other string literal, comment, regular expression, XML text or number of four or
 *     more digits is replaced by a marker;
 *   - in other free text: the words of the list stay, every other run of text is one marker.
 * A marker gives the kind of what it hides (text, number, date, e-mail, phone) and nothing
 * else: never a length, never a part. It is a word of its own, not the secret mask.
 *
 * The filter fails closed: an error, a time-out or a text over the size limit hides the whole
 * field behind `[[hidden:unchecked]]`. It is written as one pass over the characters; the few
 * regular expressions run on pieces of at most SAFE_VIEW_LIMITS.maxChunk characters and have
 * no nested or overlapping repeats.
 *
 * M38 C1b: an open code view (code-view.ts) shows more of some kinds: a piece the rules above
 * hide is shown when safe-view-open.ts finds nothing in it that always stays hidden. It never
 * hides a piece the rules above show, so each view shows all the narrower one does. While the
 * code view is not released (code-view-release.ts), `piecesOf` reads every view as closed.
 *
 * A save never writes a marker to an engine: `restoreHidden` puts the engine's current text
 * back at each marker whose line is unchanged, and says no otherwise (HIDDEN_TEXT_CHANGED).
 */
import { CODE_VIEW_CHANGED, CODE_VIEW_CHANGED_SENTENCE, heldCodeView } from './code-view';
import type { CodeView } from './code-view';
import {
  OPEN_LIMITS,
  digitsAround,
  isJsonValue,
  joinedLiterals,
  openShown,
  openSpans,
  openSql,
  readable,
  sixDigitDate,
} from './safe-view-open';
import { SET_KINDS, wholeValueShown } from './safe-view-sets';
import {
  AGE_WORDS,
  DATE_SHAPES,
  holdsDisguise,
  isAlpha,
  isAscii,
  isControl,
  isDigit,
  isSpace,
  joined,
  looksEncoded,
  shapeRuns,
} from './safe-view-shapes';
import type { Span } from './safe-view-shapes';

export { holdsDisguise } from './safe-view-shapes';
import {
  CSS_WORDS,
  HL7_MESSAGE_TYPES,
  HL7_SEGMENTS,
  HTML_ATTRIBUTES,
  HTML_TAGS,
  SAFE_WORDS,
} from './safe-view-words';

export const HIDDEN_KINDS = ['text', 'number', 'date', 'email', 'phone', 'unchecked'] as const;
export type HiddenKind = (typeof HIDDEN_KINDS)[number];

/** Every marker starts with this; a save that holds it is restored or refused. */
export const HIDDEN_PREFIX = '[[hidden:';
export const hiddenMark = (kind: HiddenKind): string => `${HIDDEN_PREFIX}${kind}]]`;
export const holdsHiddenMark = (text: string): boolean => text.includes(HIDDEN_PREFIX);

/** The gateway feature (GATEWAY_FEATURE_MINIMUMS): the gateway filters an agent's reads. */
export const AGENT_DATA_FILTER_FEATURE = 'agent_data_filter' as const;

/** A save whose hidden text cannot be put back, or that puts a marker in a new place. */
export const HIDDEN_TEXT_CHANGED = 'hidden_text_changed';
export const HIDDEN_TEXT_CHANGED_SENTENCE =
  'The new text holds a hidden-text marker ([[hidden:...]]) on a line that is new or changed. ' +
  'Fivo puts hidden text back only on a line left exactly as the read showed it; nothing was saved.';

/**
 * Fivo's own sentence for the code a command ended with, chosen by the code alone: never a
 * value of an engine or a person, so a field that holds it is `fixed`. A code is added here
 * only with a sentence Fivo already has.
 */
export const RESULT_EXPLANATIONS: Readonly<Record<string, string>> = {
  [HIDDEN_TEXT_CHANGED]: HIDDEN_TEXT_CHANGED_SENTENCE,
  [CODE_VIEW_CHANGED]: CODE_VIEW_CHANGED_SENTENCE,
  // M38 C1a (commands.ts AI_CHANNEL_REFUSED_AT_HUB): the switch or the lock, whichever it was.
  ai_channel_changes_at_hub:
    'AI agents may not change the channels of this engine now: AI channel changes are off for ' +
    'this organization, or the channels of this engine are locked to AI. Fivo stopped the ' +
    'change before it was sent; nothing was changed.',
};

/** The sentence for the first known code in a result summary, or null. Nothing of the summary is passed on. */
export function explanationOf(resultSummary: string | null | undefined): string | null {
  for (const word of resultSummary?.match(/[a-z][a-z0-9_]*/g) ?? [])
    if (Object.hasOwn(RESULT_EXPLANATIONS, word)) return RESULT_EXPLANATIONS[word] ?? null;
  return null;
}

export const SAFE_VIEW_LIMITS = {
  /** One field, in characters. A longer one is hidden whole. */
  maxChars: 2_000_000,
  /** One field, in milliseconds. */
  maxMs: 2_000,
  /** One run of characters without white space. A longer one is hidden. */
  maxChunk: 256,
} as const;

/** How a field of an answer is treated (safe-view-inventory.ts names the kind of each). */
export const SAFE_KINDS = [
  /** Made by Fivo or the engine from a fixed set: an id, a code, a time, a digest. Shown. */
  'fixed',
  /** Script or template code. */
  'code',
  /** Free text: a description, a comment, a reason, a log line. */
  'text',
  /**
   * The name a person gave to a thing Fivo or the engine manages (an organization, a facility,
   * an agent, a gateway, an engine, a channel, a channel group, a connector, a code template,
   * a template library, an engine alert, an extension, a certificate alias). The words are
   * shown; only a part with the shape of a personal detail is hidden (filterName).
   */
  'name',
  /**
   * Any other short value: a map key, an event or log name, a person's name or username, a
   * state the engine made, a product, a version. Listed words and small numbers stay.
   */
  'label',
  /** A host, an address or a path: free text that may keep an IPv4 address and a port. */
  'host',
  /** A whole channel definition (XML). */
  'definition',
  /**
   * M38 C0b, the settings of a connector. Kinds of their own, so that one can be changed
   * without the others; each has the rule of a kind above, and shows nothing more than it.
   * A folder or a file name pattern: the rule of a `host`.
   */
  'folder',
  /** An SQL statement: the rule of a `label`. A table or column name is hidden. */
  'sql',
  /** The message template of a writer (never a pasted message: the gateway's rule). */
  'template',
  /** The HTML template of a Document Writer. `template` and `html` are read as markup. */
  'html',
  /** Never shown to an agent. */
  'opaque',
  /**
   * A value from a small set, or a time the engine made (safe-view-sets.ts): shown only when
   * the whole value is on the list of its kind; anything else gets the rule of a `label`.
   */
  ...SET_KINDS,
] as const;
export type SafeKind = (typeof SAFE_KINDS)[number];

/** The secret mask words: they pass, so the save paths that know them keep working. */
export const MASK_WORDS = ['***masked***', '__FIVO_MASKED__'] as const;

type Piece = { keep: string } | { hide: string; kind: HiddenKind };

class Out {
  readonly pieces: Piece[] = [];
  keep(text: string): number {
    if (text !== '') this.pieces.push({ keep: text });
    return this.pieces.length - 1;
  }
  hide(text: string, kind: HiddenKind): void {
    if (text !== '') this.pieces.push({ hide: text, kind });
  }
  /** Turns a kept piece into a hidden one. */
  retract(index: number): void {
    const piece = this.pieces[index];
    if (piece !== undefined && 'keep' in piece)
      this.pieces[index] = { hide: piece.keep, kind: 'text' };
  }
  text(): string {
    return this.pieces
      .map((piece) => ('keep' in piece ? piece.keep : hiddenMark(piece.kind)))
      .join('');
  }
}

class TimedOut extends Error {}

class Clock {
  #steps = 0;
  readonly #end: number;
  readonly #now: () => number;
  constructor(now: () => number) {
    this.#now = now;
    this.#end = now() + SAFE_VIEW_LIMITS.maxMs;
  }
  tick(): void {
    if ((++this.#steps & 255) === 0) this.ask();
  }
  /** Asks the time now: before a piece an open view reads, which can be long. */
  readonly ask = (): void => {
    if (this.#now() > this.#end) throw new TimedOut();
  };
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const IPV4 = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?::\d{1,5})?$/;
const HL7_PATH = /^([A-Z][A-Z0-9]{2})((?:[.-]\d{1,3}){0,4})$/;
const HL7_TYPE = /^([A-Z]{3})(?:[\^_][A-Z]\d{2})?(?:[\^_][A-Z]{3}_[A-Z]\d{2})?$/;
const HL7_EVENT = /^[A-Z]\d{2}$/;
const VERSION = /^[vV]\d{1,2}(?:\.\d{1,2}){0,3}$/;
const SMALL_VERSION = /^\d{1,2}(?:\.\d{1,2}){1,3}$/;
const CAMEL = /[A-Z]+(?![a-z])|[A-Z]?[a-z]+/g;
/** A date format of code: yyyyMMdd, HH:mm:ss. Groups of one repeated letter. */
const DATE_FORMAT = /^(?:yy|yyyy|MM|dd|HH|hh|mm|ss|SSS|ZZ)+$/;
const TRIM = new Set([
  '"',
  "'",
  '(',
  ')',
  '[',
  ']',
  '{',
  '}',
  '<',
  '>',
  ',',
  ';',
  ':',
  '.',
  '!',
  '?',
  '=',
  '|',
  '*',
  '#',
]);

type TextMode = 'text' | 'label' | 'host' | 'literal';
/** `weak`: shown unless it stands next to something hidden or to an age word. */
type Verdict =
  | { hidden: HiddenKind }
  | { weak: 'number' | 'text' }
  /** `digits`: words with a number among them; hidden beside an age word (M38 C0b). */
  | { ok: true; ageWord?: boolean; digits?: boolean };

const OK: Verdict = { ok: true };

function wordAllowed(word: string, mode: TextMode): boolean {
  const lower = word.toLowerCase();
  if (SAFE_WORDS.has(lower)) return true;
  if (lower.length > 3 && lower.endsWith('s') && SAFE_WORDS.has(lower.slice(0, -1))) return true;
  return mode === 'literal' && DATE_FORMAT.test(word);
}

/** One run of characters without white space. */
function judge(chunk: string, mode: TextMode): Verdict {
  if (chunk.length > SAFE_VIEW_LIMITS.maxChunk) return { hidden: 'text' };
  // Markers and mask words inside the run are taken out first: they are Fivo's own words.
  let rest = chunk;
  for (const word of MASK_WORDS) if (rest.includes(word)) rest = rest.split(word).join(' ');
  for (const kind of HIDDEN_KINDS) {
    const mark = hiddenMark(kind);
    if (rest.includes(mark)) rest = rest.split(mark).join(' ');
  }
  if (rest !== chunk) {
    let weak = false;
    for (const part of rest.split(' ')) {
      const verdict = judge(part, mode);
      if ('hidden' in verdict) return verdict;
      weak ||= 'weak' in verdict;
    }
    return weak ? { hidden: 'text' } : OK;
  }
  let from = 0;
  let to = chunk.length;
  while (from < to && TRIM.has(chunk.charAt(from))) from++;
  while (to > from && TRIM.has(chunk.charAt(to - 1))) to--;
  const core = chunk.slice(from, to);
  if (core === '') return OK;

  let digits = 0;
  let letters = 0;
  let others = 0;
  for (const c of core) {
    if (isDigit(c)) digits++;
    else if (isAlpha(c)) letters++;
    // A control character cuts a value in parts that each look harmless: never read through.
    else if (isControl(c)) return { hidden: 'text' };
    else others++;
  }
  // An id Fivo or the engine made: shown (it is all digits and dashes for some).
  if (UUID.test(core)) return OK;
  const at = core.indexOf('@');
  if (at > 0 && at < core.length - 1 && letters > 0) return { hidden: 'email' };
  if (digits > 0 && DATE_SHAPES.some((shape) => shape.test(core))) return { hidden: 'date' };
  if (letters === 0 && digits > 0) {
    if (mode === 'host' && IPV4.test(core)) return OK;
    if (mode !== 'text' && SMALL_VERSION.test(core)) return { weak: 'number' };
    if (digits >= 7 && digits <= 15 && (others > 0 || core.startsWith('+')))
      return { hidden: 'phone' };
    const small = others === 0 && digits <= (mode === 'host' ? 5 : 3);
    return mode !== 'text' && small ? { weak: 'number' } : { hidden: 'number' };
  }
  const path = HL7_PATH.exec(core);
  // Six or more digits in the run are a number cut in parts, not a path (the loop below).
  if (path !== null && digits < 6) {
    const segment = path[1] ?? '';
    if (HL7_SEGMENTS.has(segment)) return OK;
    if (segment.startsWith('Z') && (path[2] !== '' || mode === 'literal')) return OK;
  }
  const type = HL7_TYPE.exec(core);
  if (type !== null && HL7_MESSAGE_TYPES.has(type[1] ?? '')) return OK;
  if (HL7_EVENT.test(core) || VERSION.test(core)) return OK;

  // Runs of letters and runs of digits; everything else only separates them.
  let ageWord = false;
  let single = false;
  let hasDigits = false;
  let digitRuns = 0;
  let i = 0;
  while (i < core.length) {
    const c = core.charAt(i);
    let j = i + 1;
    if (isDigit(c)) {
      while (j < core.length && isDigit(core.charAt(j))) j++;
      if (j - i > 3) return { hidden: 'text' };
      hasDigits = true;
      digitRuns++;
    } else if (isAlpha(c)) {
      while (j < core.length && isAlpha(core.charAt(j))) j++;
      const run = core.slice(i, j);
      for (const c2 of run) if (!isAscii(c2)) return { hidden: 'text' };
      if (mode === 'literal' && HL7_SEGMENTS.has(run)) {
        i = j;
        continue;
      }
      const words = wordAllowed(run, mode) ? [run] : (run.match(CAMEL) ?? []);
      for (const word of words) {
        if (word.length === 1) single = true;
        else if (!wordAllowed(word, mode)) return { hidden: 'text' };
        if (AGE_WORDS.has(word.toLowerCase())) ageWord = true;
      }
    } else if (c === '\\' || c === '%' || c === '&') {
      // An escape, a percent code or an entity: an encoded value is never read through.
      return { hidden: 'text' };
    }
    i = j;
  }
  if (hasDigits && ageWord) return { hidden: 'number' };
  // A number of six or more digits cut in short groups by signs (123-456-789) beside a word.
  if (digitRuns >= 2 && digits >= 6) return { hidden: 'number' };
  if (single && letters === 1) return { weak: 'text' };
  if (ageWord) return { ok: true, ageWord: true };
  return hasDigits ? { ok: true, digits: true } : OK;
}

interface Chunk {
  from: number;
  to: number;
  verdict: Verdict;
}

function chunksOf(text: string, mode: TextMode, clock: Clock): Chunk[] {
  const chunks: Chunk[] = [];
  let i = 0;
  while (i < text.length) {
    clock.tick();
    if (isSpace(text.charAt(i))) {
      i++;
      continue;
    }
    let j = i + 1;
    while (j < text.length && !isSpace(text.charAt(j))) j++;
    chunks.push({ from: i, to: j, verdict: judge(text.slice(i, j), mode) });
    i = j;
  }
  // A weak piece (a small number, a single letter) next to a hidden one or to an age word
  // is hidden too: forward, then backward, so a run of them goes together.
  const settle = (at: number, neighbour: Chunk | undefined): void => {
    const chunk = chunks[at];
    if (chunk === undefined || neighbour === undefined) return;
    const next = neighbour.verdict;
    // A number joined to a word or a tag, before an age word: `<b>93 years`.
    if ('ok' in chunk.verdict && chunk.verdict.digits === true) {
      if ('ok' in next && next.ageWord === true) chunk.verdict = { hidden: 'number' };
      return;
    }
    if (!('weak' in chunk.verdict)) return;
    if (
      'hidden' in next ||
      // A small number beside a single letter: a unit, an initial, a part of something cut.
      // Or beside another number: a phone number written with spaces.
      ('weak' in next && (next.weak !== chunk.verdict.weak || next.weak === 'number')) ||
      ('ok' in next && next.ageWord === true && chunk.verdict.weak === 'number')
    ) {
      chunk.verdict = { hidden: chunk.verdict.weak };
    }
  };
  for (let at = 0; at < chunks.length; at++) settle(at, chunks[at - 1]);
  for (let at = chunks.length - 1; at >= 0; at--) settle(at, chunks[at + 1]);
  for (let at = 0; at < chunks.length; at++) settle(at, chunks[at - 1]);
  return chunks;
}

/** The runs of a free text that are hidden: every run of chunks that are not shown. */
const hiddenRuns = (text: string, mode: TextMode, clock: Clock): Span[] =>
  runsOf(chunksOf(text, mode, clock));

function runsOf(chunks: readonly Chunk[]): Span[] {
  const runs: Span[] = [];
  let index = 0;
  while (index < chunks.length) {
    const chunk = chunks[index];
    if (chunk === undefined) break;
    if (!('hidden' in chunk.verdict)) {
      index++;
      continue;
    }
    let last = index;
    let kind: HiddenKind = chunk.verdict.hidden;
    for (;;) {
      const next = chunks[last + 1];
      if (next === undefined || !('hidden' in next.verdict)) break;
      if (next.verdict.hidden !== kind) kind = 'text';
      last++;
    }
    runs.push({ from: chunk.from, to: chunks[last]?.to ?? chunk.to, kind });
    index = last + 1;
  }
  return runs;
}

/** The hidden runs without the parts that are shown. Both are sorted and do not overlap. */
function without(hidden: readonly Span[], shown: readonly Span[]): Span[] {
  const left: Span[] = [];
  let next = 0;
  for (const run of hidden) {
    let from = run.from;
    while (next < shown.length && (shown[next]?.to ?? 0) <= from) next++;
    for (let at = next; at < shown.length; at++) {
      const part = shown[at];
      if (part === undefined || part.from >= run.to) break;
      if (part.from > from) left.push({ from, to: part.from, kind: run.kind });
      from = Math.max(from, part.to);
    }
    if (from < run.to) left.push({ from, to: run.to, kind: run.kind });
  }
  return left;
}

/** Writes a text with its hidden runs (sorted, not overlapping) as markers. */
function emit(text: string, runs: readonly Span[], out: Out): void {
  let at = 0;
  for (const run of runs) {
    out.keep(text.slice(at, run.from));
    out.hide(text.slice(run.from, run.to), run.kind);
    at = run.to;
  }
  out.keep(text.slice(at));
}

/** Free text: listed words stay, each run of anything else becomes one marker. */
function filterText(text: string, mode: TextMode, out: Out, clock: Clock): void {
  emit(text, hiddenRuns(text, mode, clock), out);
}

/** A name longer than this is not read as a name: the strict rule of a label. */
const NAME_MAX = 256;
/** A name that holds one of these is pasted HL7, XML or JSON: the strict rule of a label. */
const PASTED = /[<>{}\\|~`\r\n]|["']\s*:|\^[^^]*\^/;
function nameRuns(text: string, clock: Clock): Span[] {
  // A disguised digit or an invisible character is not read by the shapes below.
  const strict = text.length > NAME_MAX || PASTED.test(text) || holdsDisguise(text);
  const spans = strict ? hiddenRuns(text, 'label', clock) : [];
  if (text.length <= NAME_MAX) spans.push(...shapeRuns(text));
  return joined(spans);
}

/**
 * The name of a thing: its words are shown. Hidden is the part with the shape of an e-mail
 * address, a phone number, a date, five or more digits in a row, a small number beside an
 * age word, a street address, a web address or an encoded value. A name that is long, or
 * that looks like pasted HL7, XML or JSON, gets the strict rule of a label as well. A
 * person's name written in words is shown: the recorded limit (design.md).
 */
function filterName(text: string, out: Out, clock: Clock): void {
  const runs = nameRuns(text, clock);
  if (runs.length > 0) {
    // The same after a second pass, always: when what is shown would be cut again, the
    // whole name is one marker.
    const shown = new Out();
    emit(text, runs, shown);
    if (nameRuns(shown.text(), clock).length > 0) {
      out.hide(text, 'text');
      return;
    }
  }
  emit(text, runs, out);
}

/** A literal, a comment or an XML text: shown whole or not at all. Undefined: shown. */
function literalKind(
  body: string,
  clock: Clock,
  mode: 'literal' | 'host' = 'literal',
): HiddenKind | undefined {
  if (body === '') return undefined;
  const chunks = chunksOf(body, mode, clock);
  let kind: HiddenKind | undefined;
  let all = true;
  for (const chunk of chunks) {
    if ('hidden' in chunk.verdict) {
      kind = kind === undefined || kind === chunk.verdict.hidden ? chunk.verdict.hidden : 'text';
    } else all = false;
  }
  return kind === undefined ? undefined : all ? kind : 'text';
}

/** A literal of code: the usual escapes count as white space, any other escape hides it. */
function codeLiteralKind(body: string, clock: Clock): HiddenKind | undefined {
  let plain = '';
  for (let i = 0; i < body.length; i++) {
    const c = body.charAt(i);
    if (c !== '\\') {
      plain += c;
      continue;
    }
    const next = body.charAt(i + 1);
    if (!'nrt\\\'"/`'.includes(next) || next === '') return 'text';
    plain += ' ';
    i++;
  }
  return literalKind(plain, clock);
}

/** A comment: position 2 of the code view shows it when nothing in it always stays hidden. */
function commentKind(body: string, clock: Clock, comments: boolean): HiddenKind | undefined {
  const kind = literalKind(body, clock);
  return kind !== undefined && comments && openShown(body, true, clock.ask, true)
    ? undefined
    : kind;
}

/** What a literal of code stands for, the usual escapes read. Undefined: another escape. */
function literalText(body: string): string | undefined {
  let plain = '';
  for (let i = 0; i < body.length; i++) {
    const c = body.charAt(i);
    if (c !== '\\') {
      plain += c;
      continue;
    }
    const next = body.charAt(++i);
    if (next === 'n' || next === 'r') plain += '\n';
    else if (next === 't') plain += '\t';
    else if (next !== '' && '\\\'"/`'.includes(next)) plain += next;
    else return undefined;
  }
  return plain;
}

/** The same for a regular expression: a class such as \d is a space; \x, \u and \c are not read. */
function expressionText(body: string): string | undefined {
  let plain = '';
  for (let i = 0; i < body.length; i++) {
    const c = body.charAt(i);
    if (c !== '\\') {
      plain += c;
      continue;
    }
    const next = body.charAt(++i);
    if (next === '' || 'xuckpP'.includes(next) || isDigit(next)) return undefined;
    plain += isAlpha(next) ? ' ' : next;
  }
  return plain;
}

/** Words after which a name, a literal or a number may follow on the same line. */
const KEYWORDS = new Set(
  (
    'var let const return typeof new in of instanceof function else case throw delete void yield await async ' +
    'class extends get set static do default export import from as if for each while with switch try catch finally'
  ).split(' '),
);

/** Keywords that are only followed by `(`; anywhere else the word is a plain word. */
const PAREN_KEYWORDS = new Set('for if while switch with catch'.split(' '));

const NONE = -1;
const HIDDEN = -2;

const isNameStart = (c: string): boolean => isAlpha(c) || c === '_' || c === '$';
const isNamePart = (c: string): boolean => isNameStart(c) || isDigit(c);

const IDENTIFIER_DATE = /\d{4}[_$]\d{1,2}[_$]\d{1,2}|\d{1,2}[_$]\d{1,2}[_$]\d{2,4}/;

/**
 * An identifier is code and is shown, unless it holds six or more digits in a row, the
 * shape of a date, or sixteen or more characters that read as base64: then it is one marker. A person's name used as an identifier is shown
 * (the recorded limit, design.md).
 */
function identifierKind(name: string): HiddenKind | undefined {
  if (name.length > SAFE_VIEW_LIMITS.maxChunk) return 'text';
  // A character outside ASCII: a digit of another script or an invisible one could be in it.
  for (const c of name) if (c > '\u007f') return 'text';
  if (IDENTIFIER_DATE.test(name)) return 'date';
  // A long run that reads as base64 (an embedded document pasted outside a literal) is no name.
  if (name.length >= 16 && looksEncoded(name, false)) return 'text';
  return /\d{6}/.test(name) ? 'number' : undefined;
}

/** Script or template code. */
function filterCode(text: string, out: Out, clock: Clock, view: CodeView = 'closed'): void {
  const open = view !== 'closed';
  const comments = view === 'code_and_comments';
  let i = 0;
  /** Whether the last token ends a value: then `/` divides and `<` compares. */
  let afterValue = false;
  /** The piece of the last name, literal or number of this line, when nothing but spaces followed. */
  let adjacent = NONE;

  /** The kept names, literals and numbers of this line, and whether the line is not code. */
  let lineValues: number[] = [];
  let notCode = false;
  /** This line is not code as Fivo reads it: every name, literal and number of it is hidden. */
  const taint = (): void => {
    for (const index of lineValues) out.retract(index);
    lineValues = [];
    notCode = true;
  };
  /** `opened`: shown by the open view alone; hidden again, it keeps its quotes as a hidden one. */
  const value = (raw: string, kind?: HiddenKind, start = '', end = '', opened = false): void => {
    if (adjacent !== NONE && !notCode) taint(); // Two values side by side is not code.
    if (notCode) {
      out.hide(start + raw + end, 'text');
      adjacent = HIDDEN;
    } else if (kind !== undefined) {
      out.keep(start);
      out.hide(raw, kind);
      out.keep(end);
      adjacent = HIDDEN;
    } else if (opened) {
      out.keep(start);
      adjacent = out.keep(raw);
      out.keep(end);
      lineValues.push(adjacent);
    } else {
      adjacent = out.keep(start + raw + end);
      lineValues.push(adjacent);
    }
    afterValue = true;
  };
  const rest = (from: number): void => {
    out.hide(text.slice(from), 'unchecked');
    i = text.length;
  };

  while (i < text.length) {
    clock.tick();
    const c = text.charAt(i);
    const next = text.charAt(i + 1);
    if (c === '\n') {
      out.keep(c);
      adjacent = NONE;
      lineValues = [];
      notCode = false;
      i++;
    } else if (isSpace(c)) {
      out.keep(c);
      i++;
    } else if (c === '/' && next === '/') {
      let j = text.indexOf('\n', i);
      if (j < 0) j = text.length;
      const body = text.slice(i + 2, j);
      const kind = commentKind(body, clock, comments);
      out.keep('//');
      if (kind === undefined) out.keep(body);
      else out.hide(body, kind);
      i = j;
    } else if (c === '/' && next === '*') {
      const found = text.indexOf('*/', i + 2);
      const j = found < 0 ? text.length : found;
      const body = text.slice(i + 2, j);
      const kind = commentKind(body, clock, comments && found >= 0);
      out.keep('/*');
      if (kind === undefined) out.keep(body);
      else out.hide(body, kind);
      out.keep(found < 0 ? '' : '*/');
      i = found < 0 ? text.length : found + 2;
    } else if (c === '"' || c === "'" || c === '`') {
      let j = i + 1;
      let closed = false;
      while (j < text.length) {
        const d = text.charAt(j);
        if (d === '\\') j += 2;
        else if (d === c) {
          closed = true;
          break;
        } else if (d === '\n' && c !== '`') break;
        else j++;
      }
      if (!closed) {
        // A literal that does not end is not code as Fivo reads it: nothing after it is shown.
        rest(i);
        break;
      }
      const body = text.slice(i + 1, j);
      let kind = codeLiteralKind(body, clock);
      const closedKind = kind;
      if (open && kind !== undefined && !isJsonValue(text, i)) {
        const plain = literalText(body);
        if (
          plain !== undefined &&
          openShown(joinedLiterals(text, i, j + 1, plain), comments, clock.ask, true)
        )
          kind = undefined;
      }
      value(body, kind, c, c, kind !== closedKind);
      i = j + 1;
    } else if (c === '/' && !afterValue && !notCode) {
      // A regular expression, when it ends on its line; else a division sign.
      let j = i + 1;
      let inClass = false;
      let closed = false;
      while (j < text.length) {
        const d = text.charAt(j);
        if (d === '\n') break;
        if (d === '\\') j += 2;
        else if (d === '[') {
          inClass = true;
          j++;
        } else if (d === ']') {
          inClass = false;
          j++;
        } else if (d === '/' && !inClass) {
          closed = true;
          break;
        } else j++;
      }
      if (!closed) {
        // No regular expression ends here: the line is not read as code (and is not
        // scanned again for one).
        taint();
        out.keep(c);
        adjacent = NONE;
        afterValue = false;
        i++;
        continue;
      }
      const body = text.slice(i + 1, j);
      let plain = '';
      for (let k = 0; k < body.length; k++) {
        const d = body.charAt(k);
        if (d === '\\') {
          plain += ' ';
          k++;
        } else plain += isAlpha(d) || isDigit(d) ? d : ' ';
      }
      j++;
      const flagsFrom = j;
      while (j < text.length && isAscii(text.charAt(j))) j++;
      let kind = literalKind(plain, clock);
      const closedKind = kind;
      if (open && kind !== undefined) {
        const read = expressionText(body);
        if (read !== undefined && openShown(read, comments, clock.ask, true)) kind = undefined;
      }
      value(body, kind, '/', `/${text.slice(flagsFrom, j)}`, kind !== closedKind);
      i = j;
    } else if (
      c === '<' &&
      !afterValue &&
      (isNameStart(next) || next === '>' || next === '!' || next === '?')
    ) {
      // An XML literal (E4X).
      const end = filterXml(text, i, out, clock, true, view);
      if (end < 0) {
        rest(-end - 1);
        break;
      }
      i = end;
      afterValue = true;
      adjacent = NONE;
    } else if (isDigit(c)) {
      let j = i + 1;
      let digits = 1;
      while (j < text.length && (isNamePart(text.charAt(j)) || text.charAt(j) === '.')) {
        if (isDigit(text.charAt(j))) digits++;
        j++;
      }
      const number = text.slice(i, j);
      let foreign = false;
      for (const d of number) foreign ||= d > '\u007f';
      // An open view: a plain number of four to six digits that is no date and no part of a longer
      // one cut by signs.
      const shown =
        open &&
        /^\d{4,6}$/.test(number) &&
        !(digits === 6 && sixDigitDate(number)) &&
        digitsAround(text, i, j) < 7;
      value(number, (digits >= 4 || foreign) && !shown ? 'number' : undefined);
      i = j;
    } else if (isNameStart(c)) {
      let j = i + 1;
      while (j < text.length && isNamePart(text.charAt(j))) j++;
      const name = text.slice(i, j);
      let after = j;
      while (after < text.length && (text.charAt(after) === ' ' || text.charAt(after) === '\t'))
        after++;
      const opens =
        text.charAt(after) === '(' || (name === 'for' && text.startsWith('each', after));
      if (KEYWORDS.has(name) && (opens || !PAREN_KEYWORDS.has(name))) {
        out.keep(name);
        adjacent = NONE;
        afterValue = false;
      } else value(name, identifierKind(name));
      i = j;
    } else {
      // The separators of an HL7 message (| ^ ~ \) are not operators of the scripts Fivo
      // reads: a line that holds one is a pasted message, not code.
      const pipe = c === '|' && next !== '|' && text.charAt(i - 1) !== '|';
      // A control character between two values cuts one value in parts: not code either.
      if (pipe || c === '^' || c === '~' || c === '\\' || isControl(c)) taint();
      out.keep(c);
      adjacent = NONE;
      afterValue = c === ')' || c === ']';
      i++;
    }
  }
}

const ENTITIES: Readonly<Record<string, string>> = {
  '&lt;': '<',
  '&gt;': '>',
  '&amp;': '&',
  '&quot;': '"',
  '&apos;': "'",
  '&#xd;': '\r',
  '&#xD;': '\r',
  '&#13;': '\r',
  '&#xa;': '\n',
  '&#xA;': '\n',
  '&#10;': '\n',
  '&#x9;': '\t',
  '&#9;': '\t',
};

function decodeEntities(text: string): string {
  if (!text.includes('&')) return text;
  let outText = '';
  let i = 0;
  while (i < text.length) {
    const c = text.charAt(i);
    if (c === '&') {
      const end = text.indexOf(';', i);
      const entity = end > i && end - i <= 6 ? ENTITIES[text.slice(i, end + 1)] : undefined;
      if (entity !== undefined && end > i) {
        outText += entity;
        i = end + 1;
        continue;
      }
    }
    outText += c;
    i++;
  }
  return outText;
}

const encodeEntities = (text: string): string =>
  text.split('&').join('&amp;').split('<').join('&lt;').split('>').join('&gt;');

/** Elements of a channel definition whose text is code, and those whose text is free text. */
const XML_CODE = new Set(
  'script code deployScript undeployScript preprocessingScript postprocessingScript'.split(' '),
);
const XML_TEXT = new Set('description comment notes'.split(' '));
/** The elements whose <name> is the name of a thing: a channel, a connector, a template, a library. */
const XML_NAMED = new Set(
  'channel connector sourceConnector codeTemplate codeTemplateLibrary'.split(' '),
);

/**
 * XML from `start` to the end of its first element (or, for a definition, of the text).
 * Returns where it ended; when the XML does not close, minus the place it stopped, minus one.
 */
function filterXml(
  text: string,
  start: number,
  out: Out,
  clock: Clock,
  e4x: boolean,
  /** For the code in an E4X literal alone: its own texts are values and stay as they are. */
  view: CodeView = 'closed',
): number {
  const stack: string[] = [];
  let i = start;
  const failed = (at: number): number => -at - 1;
  const shown = (word: string): void => {
    const kind = literalKind(word, clock);
    if (kind === undefined) out.keep(word);
    else out.hide(word, kind);
  };
  const textNode = (raw: string): void => {
    let from = 0;
    let to = raw.length;
    while (from < to && isSpace(raw.charAt(from))) from++;
    while (to > from && isSpace(raw.charAt(to - 1))) to--;
    out.keep(raw.slice(0, from));
    const core = raw.slice(from, to);
    const element = stack[stack.length - 1] ?? '';
    if (core !== '') {
      if (e4x) {
        const kind = literalKind(core, clock);
        if (kind === undefined) out.keep(core);
        else out.hide(core, kind);
      } else if (XML_CODE.has(element) || XML_TEXT.has(element) || element === 'name') {
        const inner = new Out();
        if (XML_CODE.has(element)) filterCode(decodeEntities(core), inner, clock);
        else if (XML_TEXT.has(element)) filterText(decodeEntities(core), 'text', inner, clock);
        else if (XML_NAMED.has(stack[stack.length - 2] ?? ''))
          filterName(decodeEntities(core), inner, clock);
        else filterText(decodeEntities(core), 'label', inner, clock);
        for (const piece of inner.pieces) {
          if ('keep' in piece) out.keep(encodeEntities(piece.keep));
          else out.hide(piece.hide, piece.kind);
        }
      } else {
        const kind = literalKind(decodeEntities(core), clock, 'host');
        if (kind === undefined) out.keep(core);
        else out.hide(core, kind);
      }
    }
    out.keep(raw.slice(to));
  };

  while (i < text.length) {
    clock.tick();
    if (text.startsWith('<!--', i)) {
      const end = text.indexOf('-->', i + 4);
      if (end < 0) return failed(i);
      out.keep('<!--');
      const body = text.slice(i + 4, end);
      const kind = literalKind(body, clock);
      if (kind === undefined) out.keep(body);
      else out.hide(body, kind);
      out.keep('-->');
      i = end + 3;
    } else if (text.startsWith('<![CDATA[', i)) {
      const end = text.indexOf(']]>', i + 9);
      if (end < 0) return failed(i);
      out.keep('<![CDATA[');
      textNode(text.slice(i + 9, end));
      out.keep(']]>');
      i = end + 3;
    } else if (text.startsWith('<?', i)) {
      const end = text.indexOf('?>', i + 2);
      if (end < 0) return failed(i);
      out.keep('<?');
      shown(text.slice(i + 2, end));
      out.keep('?>');
      i = end + 2;
    } else if (text.startsWith('</', i)) {
      const end = text.indexOf('>', i + 2);
      if (end < 0) return failed(i);
      out.keep('</');
      shown(text.slice(i + 2, end));
      out.keep('>');
      i = end + 1;
      stack.pop();
      if (stack.length === 0 && e4x) return i;
    } else if (text.charAt(i) === '<') {
      // An opening tag: its name, then attributes.
      let j = i + 1;
      while (
        j < text.length &&
        !isSpace(text.charAt(j)) &&
        text.charAt(j) !== '>' &&
        text.charAt(j) !== '/'
      )
        j++;
      const name = text.slice(i + 1, j);
      out.keep('<');
      shown(name);
      let selfClosing = false;
      for (;;) {
        clock.tick();
        if (j >= text.length) return failed(i);
        const c = text.charAt(j);
        if (isSpace(c)) {
          out.keep(c);
          j++;
        } else if (c === '>') {
          out.keep('>');
          j++;
          break;
        } else if (c === '/' && text.charAt(j + 1) === '>') {
          out.keep('/>');
          j += 2;
          selfClosing = true;
          break;
        } else {
          let k = j;
          while (
            k < text.length &&
            text.charAt(k) !== '=' &&
            !isSpace(text.charAt(k)) &&
            text.charAt(k) !== '>'
          )
            k++;
          if (text.charAt(k) !== '=') return failed(i);
          shown(text.slice(j, k));
          out.keep('=');
          const quote = text.charAt(k + 1);
          if (quote === '"' || quote === "'") {
            const end = text.indexOf(quote, k + 2);
            if (end < 0) return failed(i);
            const body = text.slice(k + 2, end);
            const kind = literalKind(decodeEntities(body), clock, 'host');
            out.keep(quote);
            if (kind === undefined) out.keep(body);
            else out.hide(body, kind);
            out.keep(quote);
            j = end + 1;
          } else if (e4x && quote === '{') {
            const end = text.indexOf('}', k + 2);
            if (end < 0) return failed(i);
            out.keep('{');
            filterCode(text.slice(k + 2, end), out, clock, view);
            out.keep('}');
            j = end + 1;
          } else return failed(i);
        }
      }
      i = j;
      if (!selfClosing) stack.push(name);
      else if (stack.length === 0 && e4x) return i;
    } else {
      let end = text.indexOf('<', i);
      if (end < 0) {
        if (e4x || stack.length > 0) return failed(i);
        end = text.length;
      }
      const raw = text.slice(i, end);
      const brace = e4x ? raw.indexOf('{') : -1;
      if (brace >= 0) {
        // E4X: `{expression}` inside XML is code.
        const close = text.indexOf('}', i + brace);
        if (close < 0) return failed(i);
        textNode(raw.slice(0, brace));
        out.keep('{');
        filterCode(text.slice(i + brace + 1, close), out, clock, view);
        out.keep('}');
        i = close + 1;
      } else {
        if (stack.length === 0 && !e4x) {
          // Outside the root of a definition only white space may stand.
          for (const c of raw) if (!isSpace(c)) return failed(i);
          out.keep(raw);
        } else textNode(raw);
        i = end;
      }
    }
  }
  return stack.length === 0 && !e4x ? i : failed(i);
}

// ---------------------------------------------------------------------------------------
// M38 C0b: a template with markup (a Document Writer's HTML, a writer's message template)
// ---------------------------------------------------------------------------------------

/** The filter's own words at a place: a whole marker or a secret mask word. Its length, or 0. */
function ownWordAt(text: string, at: number): number {
  const c = text.charAt(at);
  if (c === '[') {
    for (const kind of HIDDEN_KINDS) {
      const mark = hiddenMark(kind);
      if (text.startsWith(mark, at)) return mark.length;
    }
  } else if (c === '*' || c === '_') {
    for (const word of MASK_WORDS) if (text.startsWith(word, at)) return word.length;
  }
  return 0;
}

const REFERENCE_MAX = SAFE_VIEW_LIMITS.maxChunk;
/** The end of a `${...}` reference that starts at `at` (behind its brace), or 0. */
function referenceEnd(text: string, at: number): number {
  if (text.charAt(at) !== '$' || text.charAt(at + 1) !== '{') return 0;
  const last = Math.min(text.length, at + REFERENCE_MAX);
  for (let i = at + 2; i < last; i++) {
    const c = text.charAt(i);
    if (c === '}') return i + 1;
    if (c === '{' || c === '\n' || c === '\r' || c === '<') return 0;
  }
  return 0;
}

/** `${name}`: its inside is code, so a name is shown and a literal in it is filtered. */
function filterReference(
  text: string,
  from: number,
  to: number,
  out: Out,
  clock: Clock,
  view: CodeView = 'closed',
): void {
  out.keep('${');
  filterCode(text.slice(from + 2, to - 1), out, clock, view);
  out.keep('}');
}

const CSS_NUMBER =
  /^[-+]?(?:\d{1,3}(?:\.\d{1,3})?|\.\d{1,3})(px|pt|pc|em|rem|ex|ch|cm|mm|in|vh|vw|deg|ms|s|%)?$/i;
const CSS_HEX = /^#(?:[0-9a-f]{3}|[0-9a-f]{6})$/i;
const CSS_GREY = /^#(..)\1\1$/;
const isCssToken = (c: string): boolean =>
  isNamePart(c) ||
  c === '-' ||
  c === '.' ||
  c === '%' ||
  c === '#' ||
  c === '+' ||
  c === '/' ||
  c === '\\' ||
  c === '&' ||
  c === '@';

/** A selector, a property name or a word of a value: every part of it is on a list. */
function cssNameShown(token: string): boolean {
  if (/^h[1-6]$/i.test(token)) return true;
  for (const part of token.replace(/^@/, '').split(/[-_.#]/)) {
    if (part === '' || /^\d{1,2}$/.test(part)) continue;
    const lower = part.toLowerCase();
    if (AGE_WORDS.has(lower)) return false;
    if (CSS_WORDS.has(lower) || HTML_TAGS.has(lower)) continue;
    for (const c of part) if (!isAscii(c)) return false;
    if (wordAllowed(part, 'text')) continue;
    const words = part.match(CAMEL) ?? [];
    if (words.length === 0 || !words.every((w) => w.length > 1 && wordAllowed(w, 'text')))
      return false;
  }
  return true;
}

/**
 * CSS: selectors, property names and values of listed words, sizes and colours. A string, a
 * url, a comment and any other token is hidden; one hidden token in a declaration takes the
 * numbers of that declaration with it, and so do more than six digits without a unit.
 */
function filterCss(text: string, out: Out, clock: Clock): void {
  let numbers: number[] = [];
  let bare = 0;
  let dirty = false;
  const taint = (): void => {
    for (const index of numbers) out.retract(index);
    numbers = [];
    dirty = true;
  };
  const hide = (raw: string, kind: HiddenKind): void => {
    if (raw === '') return;
    out.hide(raw, kind);
    taint();
  };
  let i = 0;
  while (i < text.length) {
    clock.tick();
    const c = text.charAt(i);
    const own = ownWordAt(text, i);
    const reference = own > 0 ? 0 : referenceEnd(text, i);
    if (own > 0) {
      out.keep(text.slice(i, i + own));
      taint();
      i += own;
    } else if (reference > 0) {
      filterReference(text, i, reference, out, clock);
      i = reference;
    } else if (c === '/' && text.charAt(i + 1) === '*') {
      const end = text.indexOf('*/', i + 2);
      if (end < 0) {
        hide(text.slice(i), 'unchecked');
        return;
      }
      const body = text.slice(i + 2, end);
      const kind = literalKind(body, clock);
      out.keep('/*');
      if (kind === undefined) out.keep(body);
      else hide(body, kind);
      out.keep('*/');
      i = end + 2;
    } else if (c === '"' || c === "'") {
      const end = text.indexOf(c, i + 1);
      if (end < 0) {
        hide(text.slice(i), 'unchecked');
        return;
      }
      const body = text.slice(i + 1, end);
      out.keep(c);
      if (body.split(' ').every((word) => CSS_WORDS.has(word.toLowerCase()))) out.keep(body);
      else {
        const kind = literalKind(body, clock);
        if (kind === undefined) out.keep(body);
        else hide(body, kind);
      }
      out.keep(c);
      i = end + 1;
    } else if (c === ';' || c === '{' || c === '}') {
      out.keep(c);
      numbers = [];
      bare = 0;
      dirty = false;
      i++;
    } else if (isCssToken(c)) {
      let j = i + 1;
      while (j < text.length && isCssToken(text.charAt(j)) && ownWordAt(text, j) === 0) j++;
      const token = text.slice(i, j);
      if (token.toLowerCase() === 'url' && text.charAt(j) === '(') {
        const end = text.indexOf(')', j);
        if (end < 0) {
          hide(text.slice(i), 'unchecked');
          return;
        }
        out.keep(`${token}(`);
        const body = text.slice(j + 1, end);
        if (ownWordAt(body, 0) === body.length) out.keep(body);
        else hide(body, 'text');
        out.keep(')');
        i = end + 1;
        continue;
      }
      const number = token.length <= 16 ? CSS_NUMBER.exec(token) : null;
      if (number !== null) {
        if (number[1] === undefined) for (const d of token) if (isDigit(d)) bare++;
        if (dirty) out.hide(token, 'text');
        else {
          numbers.push(out.keep(token));
          if (bare > 6) taint();
        }
      } else if (
        token.length <= SAFE_VIEW_LIMITS.maxChunk &&
        ((CSS_HEX.test(token) && (!/\d{4}/.test(token) || CSS_GREY.test(token))) ||
          cssNameShown(token))
      ) {
        out.keep(token);
      } else hide(token, 'text');
      i = j;
    } else if (!isSpace(c) && isControl(c)) {
      hide(c, 'text');
      i++;
    } else {
      out.keep(c);
      i++;
    }
  }
}

/** Attributes whose value is a size, a colour or an alignment: read as CSS. */
const CSS_ATTRIBUTES = new Set(
  'style width height size border cellpadding cellspacing align valign bgcolor color colspan rowspan'.split(
    ' ',
  ),
);

/** A name, a comment or an attribute's value of markup: any digit in it hides it whole. */
function markupKind(text: string, clock: Clock): HiddenKind | undefined {
  const kind = literalKind(text, clock);
  return kind ?? (/\d/.test(text) ? 'number' : undefined);
}

function filterAttribute(name: string, body: string, out: Out, clock: Clock, view: CodeView): void {
  const lower = name.toLowerCase();
  if (CSS_ATTRIBUTES.has(lower)) return filterCss(body, out, clock);
  if ((lower === 'type' || lower === 'charset') && wholeValueShown(body, 'setting')) {
    out.keep(body);
    return;
  }
  // The parts between the references, each shown whole or not at all.
  const shownOpen = view !== 'closed' && openShown(body, view === 'code_and_comments', clock.ask);
  let from = 0;
  const part = (to: number): void => {
    const raw = body.slice(from, to);
    // The whole value is read, so that a reference in it cuts nothing in harmless parts.
    const kind = shownOpen ? undefined : markupKind(raw, clock);
    if (kind === undefined) out.keep(raw);
    else out.hide(raw, kind);
  };
  for (let i = 0; i < body.length; i++) {
    clock.tick();
    const end = referenceEnd(body, i);
    if (end === 0) continue;
    part(i);
    filterReference(body, i, end, out, clock, view);
    from = end;
    i = end - 1;
  }
  part(body.length);
}

/** Entities that are a sign and never a letter or a digit of a value. */
const SIGN_ENTITY =
  /&(?:nbsp|amp|lt|gt|quot|apos|copy|reg|trade|bull|middot|ndash|mdash|hellip|deg);/y;
const signEntityAt = (text: string, at: number): number => {
  if (text.charAt(at) !== '&') return 0;
  SIGN_ENTITY.lastIndex = at;
  return SIGN_ENTITY.exec(text)?.[0].length ?? 0;
};
const isMarkup = (text: string, at: number): boolean => {
  if (text.charAt(at) !== '<') return false;
  const next = text.charAt(at + 1);
  return isNameStart(next) || next === '/' || next === '!' || next === '?';
};

/** Tags that stand inside a line of text: two words cut by one are still one text. */
const INLINE_TAG =
  /^<\/?(?:a|b|i|u|s|em|strong|small|big|sub|sup|font|span|label)(?![A-Za-z0-9-])/i;

/**
 * Whether every element of a template is one of HTML. The text of any other element is a value
 * of an XML document, not a word of the template.
 */
function onlyHtml(text: string): boolean {
  for (const [, name = ''] of text.matchAll(/<\/?([A-Za-z_][A-Za-z0-9_:.-]{0,63})/g))
    if (!HTML_TAGS.has(name.toLowerCase())) return false;
  return true;
}

/**
 * A template as the text a reader sees, of the same length: tags are spaces (a line end for one
 * that starts a new place), references letters, signs a space. What always stays hidden is
 * looked for in it, so that a tag cuts no number and no name in harmless parts.
 */
function flatSpans(text: string, clock: Clock): Span[] | undefined {
  clock.ask();
  if (text.length > OPEN_LIMITS.maxFlat || !onlyHtml(text)) return undefined;
  let flat = '';
  let i = 0;
  while (i < text.length) {
    let end = referenceEnd(text, i);
    let as = 'x';
    if (end === 0) {
      const entity = signEntityAt(text, i);
      if (entity > 0) {
        end = i + entity;
        as = ' ';
      } else if (isMarkup(text, i)) {
        const comment = text.startsWith('<!--', i);
        const close = text.indexOf(comment ? '-->' : '>', i);
        end = close < 0 ? text.length : close + (comment ? 3 : 1);
        as = INLINE_TAG.test(text.slice(i, i + 12)) ? ' ' : '\n';
      }
    }
    if (end === 0) flat += text.charAt(i++);
    else {
      flat += as.repeat(end - i);
      i = end;
    }
  }
  const plain = readable(flat);
  clock.ask();
  return plain === undefined ? undefined : openSpans(plain, 'text');
}

const XML_DECLARATION = /^xml version="1\.[01]"(?: encoding="[Uu][Tt][Ff]-(?:8|16)")? ?\?$/;

/** Free text between tags: listed words stay; a run that holds any digit is hidden. */
function filterMarkupText(text: string, out: Out, clock: Clock): void {
  const chunks = chunksOf(text, 'text', clock);
  for (const chunk of chunks) {
    if ('hidden' in chunk.verdict) continue;
    for (let i = chunk.from; i < chunk.to; i++) {
      if (isDigit(text.charAt(i))) {
        chunk.verdict = { hidden: 'number' };
        break;
      }
    }
  }
  emit(text, runsOf(chunks), out);
}

/**
 * HTML, or an XML or JSON template: tags, attribute names, CSS and `${...}` references are
 * shown, and the words of the list; every other text, comment, attribute value, embedded
 * image and number is one marker. One pass. Markup that does not close hides all that is left.
 */
function filterMarkup(text: string, out: Out, clock: Clock, view: CodeView = 'closed'): void {
  // An open view: the places where something hidden is cut by tags. Without them (a template
  // over the limit, or one that cannot be read) its text stays as with a closed view.
  const cutByTags = view === 'closed' ? undefined : flatSpans(text, clock);
  const openText = (from: number, to: number): boolean =>
    cutByTags !== undefined &&
    !cutByTags.some((span) => span.from < to && span.to > from) &&
    openShown(text.slice(from, to), false, clock.ask);
  const rest = (from: number): void => out.hide(text.slice(from), 'unchecked');
  const shown = (word: string, known?: ReadonlySet<string>): void => {
    if (known?.has(word.toLowerCase()) === true) {
      out.keep(word);
      return;
    }
    const kind = markupKind(word, clock);
    const name = view !== 'closed' && /^[A-Za-z_][A-Za-z0-9_:.-]{0,63}$/.test(word);
    if (kind === undefined || (name && openShown(word, false, clock.ask))) out.keep(word);
    else out.hide(word, kind);
  };
  let i = 0;
  while (i < text.length) {
    clock.tick();
    const reference = referenceEnd(text, i);
    const entity = signEntityAt(text, i);
    if (reference > 0) {
      filterReference(text, i, reference, out, clock, view);
      i = reference;
    } else if (entity > 0) {
      out.keep(text.slice(i, i + entity));
      i += entity;
    } else if (!isMarkup(text, i)) {
      let j = i + 1;
      while (
        j < text.length &&
        !isMarkup(text, j) &&
        referenceEnd(text, j) === 0 &&
        signEntityAt(text, j) === 0
      )
        j++;
      if (openText(i, j)) out.keep(text.slice(i, j));
      else filterMarkupText(text.slice(i, j), out, clock);
      i = j;
    } else if (text.startsWith('<!--', i)) {
      const end = text.indexOf('-->', i + 4);
      if (end < 0) return rest(i);
      out.keep('<!--');
      const comment = text.slice(i + 4, end);
      if (view === 'code_and_comments' && openShown(comment, true, clock.ask)) out.keep(comment);
      else shown(comment);
      out.keep('-->');
      i = end + 3;
    } else if (text.startsWith('<![CDATA[', i)) {
      out.keep('<![CDATA[');
      i += 9;
    } else if (text.charAt(i + 1) === '!' || text.charAt(i + 1) === '?') {
      const end = text.indexOf('>', i + 2);
      if (end < 0) return rest(i);
      out.keep(text.slice(i, i + 2));
      const body = text.slice(i + 2, end);
      if (/^doctype html$/i.test(body) || XML_DECLARATION.test(body)) out.keep(body);
      else shown(body);
      out.keep('>');
      i = end + 1;
    } else if (text.charAt(i + 1) === '/') {
      const end = text.indexOf('>', i + 2);
      if (end < 0) return rest(i);
      out.keep('</');
      shown(text.slice(i + 2, end), HTML_TAGS);
      out.keep('>');
      i = end + 1;
    } else {
      let j = i + 1;
      while (j < text.length && !isSpace(text.charAt(j)) && !'>/'.includes(text.charAt(j))) j++;
      const name = text.slice(i + 1, j);
      out.keep('<');
      shown(name, HTML_TAGS);
      let selfClosing = false;
      for (;;) {
        clock.tick();
        if (j >= text.length) return rest(j);
        const c = text.charAt(j);
        if (c === '>') {
          out.keep(c);
          j++;
          break;
        }
        if (isSpace(c) || c === '/') {
          selfClosing = c === '/' && text.charAt(j + 1) === '>';
          out.keep(c);
          j++;
          continue;
        }
        let k = j;
        while (k < text.length && !isSpace(text.charAt(k)) && !'=>/'.includes(text.charAt(k))) k++;
        const attribute = text.slice(j, k);
        shown(attribute, HTML_ATTRIBUTES);
        j = k;
        if (text.charAt(j) !== '=') continue;
        out.keep('=');
        j++;
        const quote = text.charAt(j);
        if (quote === '"' || quote === "'") {
          const end = text.indexOf(quote, j + 1);
          if (end < 0) return rest(j);
          out.keep(quote);
          filterAttribute(attribute, text.slice(j + 1, end), out, clock, view);
          out.keep(quote);
          j = end + 1;
        } else {
          while (k < text.length && !isSpace(text.charAt(k)) && text.charAt(k) !== '>') k++;
          filterAttribute(attribute, text.slice(j, k), out, clock, view);
          j = k;
        }
      }
      i = j;
      const lower = name.toLowerCase();
      if (!selfClosing && (lower === 'style' || lower === 'script')) {
        const closing = lower === 'style' ? /<\/style/gi : /<\/script/gi;
        closing.lastIndex = i;
        const end = closing.exec(text)?.index;
        if (end === undefined) return rest(i);
        const body = text.slice(i, end);
        if (lower === 'style') filterCss(body, out, clock);
        else filterCode(body, out, clock, view);
        i = end;
      }
    }
  }
}

/** Every text goes through here: the one place where a view counts, and it is closed until released. */
function piecesOf(
  value: string,
  kind: Exclude<SafeKind, 'fixed' | 'opaque'>,
  now: () => number,
  asked: CodeView = 'closed',
): Piece[] {
  const view = heldCodeView(asked);
  if (value.length > SAFE_VIEW_LIMITS.maxChars) throw new Error('too large');
  const out = new Out();
  const clock = new Clock(now);
  const comments = view === 'code_and_comments';
  if (kind === 'code') filterCode(value, out, clock, view);
  else if (kind === 'definition') {
    if (filterXml(value, 0, out, clock, false) < 0) throw new Error('not a definition');
  } else if (kind === 'name') filterName(value, out, clock);
  else if (
    view !== 'closed' &&
    (kind === 'folder' || kind === 'label' || kind === 'setting_name') &&
    openShown(value, false, clock.ask)
  )
    out.keep(value);
  else if (kind === 'text' || kind === 'label' || kind === 'host')
    filterText(value, kind, out, clock);
  else if (kind === 'folder') filterText(value, 'host', out, clock);
  else if (kind === 'sql') {
    const hidden = hiddenRuns(value, 'label', clock);
    emit(
      value,
      view === 'closed' ? hidden : without(hidden, openSql(value, comments, clock.ask)),
      out,
    );
  } else if (kind === 'template' || kind === 'html') filterMarkup(value, out, clock, view);
  else if (wholeValueShown(value, kind)) out.keep(value);
  else filterText(value, 'label', out, clock);
  return out.pieces;
}

export interface SafeText {
  text: string;
  /** How many markers were put in. */
  hidden: number;
  /** The filter failed closed: the whole field is `[[hidden:unchecked]]`. */
  failed: boolean;
}

/**
 * One field as an agent may see it. Never throws: a failure hides the field. `view` is the
 * agent's code view, for a field that view opens (CODE_VIEW_OPENED); left out, it is closed.
 */
export function safeText(
  value: string,
  kind: SafeKind,
  now: () => number = Date.now,
  view: CodeView = 'closed',
): SafeText {
  if (kind === 'fixed' || value === '') return { text: value, hidden: 0, failed: false };
  if (kind === 'opaque') return { text: hiddenMark('text'), hidden: 1, failed: false };
  try {
    const pieces = piecesOf(value, kind, now, view);
    const out = new Out();
    out.pieces.push(...pieces);
    return {
      text: out.text(),
      hidden: pieces.filter((piece) => 'hide' in piece).length,
      failed: false,
    };
  } catch {
    return { text: hiddenMark('unchecked'), hidden: 1, failed: true };
  }
}

const MARK = /\[\[hidden:(?:text|number|date|email|phone|unchecked)\]\]/g;

/** The same-line text on both sides of each marker: the place a marker stands at. */
function places(parts: readonly string[], marks: readonly string[]): string[] {
  return marks.map((mark, at) => {
    const before = parts[at] ?? '';
    const after = parts[at + 1] ?? '';
    const lineStart = before.lastIndexOf('\n');
    const lineEnd = after.indexOf('\n');
    const left = lineStart < 0 ? (at === 0 ? '' : '\u0000') + before : before.slice(lineStart + 1);
    const right =
      lineEnd < 0 ? after + (at === marks.length - 1 ? '' : '\u0000') : after.slice(0, lineEnd);
    return `${left}\u0001${mark}\u0001${right}`;
  });
}

/**
 * An agent's new text with the engine's current text put back at every marker. `current` is
 * the text the read filtered (so, the secret-masked view). A marker is restored only when
 * its line is exactly as the read showed it and that place is not ambiguous; otherwise, or
 * when a marker is broken, the answer is undefined and nothing may be written. `view` is the
 * code view the read was made in.
 */
export function restoreHidden(
  edited: string,
  current: string,
  kind: 'code' | 'text' | 'name' | 'label' | 'host',
  now: () => number = Date.now,
  view: CodeView = 'closed',
): string | undefined {
  if (!holdsHiddenMark(edited)) return edited;
  let pieces: Piece[];
  try {
    pieces = piecesOf(current, kind, now, view);
  } catch {
    // The read showed the whole field as one marker: only the unchanged field goes back.
    return edited === hiddenMark('unchecked') ? current : undefined;
  }
  const shownParts: string[] = [''];
  const shownMarks: string[] = [];
  const originals: string[] = [];
  for (const piece of pieces) {
    if ('keep' in piece) shownParts[shownParts.length - 1] += piece.keep;
    else {
      shownMarks.push(hiddenMark(piece.kind));
      originals.push(piece.hide);
      shownParts.push('');
    }
  }
  const byPlace = new Map<string, string[]>();
  places(shownParts, shownMarks).forEach((place, at) => {
    const list = byPlace.get(place) ?? [];
    list.push(originals[at] ?? '');
    byPlace.set(place, list);
  });

  const parts = edited.split(MARK);
  const marks = edited.match(MARK) ?? [];
  if (parts.some((part) => holdsHiddenMark(part))) return undefined;
  const editedPlaces = places(parts, marks);
  const counts = new Map<string, number>();
  for (const place of editedPlaces) counts.set(place, (counts.get(place) ?? 0) + 1);
  for (const [place, count] of counts) if (byPlace.get(place)?.length !== count) return undefined;
  const taken = new Map<string, number>();
  let text = parts[0] ?? '';
  editedPlaces.forEach((place, at) => {
    const index = taken.get(place) ?? 0;
    taken.set(place, index + 1);
    text += (byPlace.get(place)?.[index] ?? '') + (parts[at + 1] ?? '');
  });
  return holdsHiddenMark(text) ? undefined : text;
}

/**
 * The filter as the engine connector takes it for a save (its HiddenText; it does not import
 * this module), in the code view the agent's read was made in.
 */
export const hiddenTextIn = (view: CodeView) => ({
  restore: (
    edited: string,
    current: string,
    kind: 'code' | 'text' | 'name' | 'label',
  ): string | undefined => restoreHidden(edited, current, kind, Date.now, view),
  show: (text: string, kind: 'code' | 'text' | 'name' | 'label'): string =>
    safeText(text, kind, Date.now, view).text,
});
