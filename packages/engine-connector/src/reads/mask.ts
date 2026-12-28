/**
 * Secret masking for the read tools (M10 AC2a). Runs on the gateway, before anything leaves
 * it. The field lists already drop every field that is a secret by name (connector passwords
 * and user names, SMTP settings, configuration map values, private keys); this module masks
 * what can hide inside text the tools do return: script and template code, descriptions,
 * comments and log lines.
 *
 * Masked, in code and text:
 * - a string literal on the same line as, and after, a name that sounds secret (password,
 *   passwd, pwd, secret, token, apikey, api_key, auth, credential, private_key, bearer, ...);
 * - a literal or word that is itself credential-shaped: `Bearer x`, `Basic x`, a JWT, a PEM
 *   block, a URL with a user part, inline `user/password@` credentials (Oracle JDBC),
 *   `password=x` style pairs, and long high-entropy runs.
 * - M38 C0a: the login of a known login call, wherever it stands in the call (mask-spans.ts),
 *   and any literal that repeats a password of the same channel's connectors;
 * - M38 C0a2: the literals given to a variable, property, map entry or parameter that a login
 *   call of the same text receives.
 * The mask is a fixed word, so the length of the secret is not given away either.
 */
import {
  SECRET_NAME,
  inlineUserSpans,
  jwtSpans,
  literalSpans,
  loginSpans,
  pemSpans,
  sameLoginRoutes,
} from './mask-spans';
import type { Span } from './mask-spans';

export const MASK = '***masked***';

/**
 * The word the definition read puts in place of a secret. The same as @fivo/protocol
 * DEFINITION_MASK (this package does not depend on the protocol; a gateway test checks the two
 * are equal).
 */
export const DEFINITION_MASK = '__FIVO_MASKED__';

/**
 * M30 L1: how every hidden-text marker of the agent data filter starts. The same as
 * @fivo/protocol HIDDEN_PREFIX (this package does not depend on it; a test compares them).
 * Nothing here ever writes a text that holds it to an engine.
 */
export const HIDDEN_PREFIX = '[[hidden:';

/**
 * M30 L1: the agent data filter, handed in by the caller (the gateway, the hub). `restore`
 * puts the engine's text back at each marker of an agent's text, given the view the read
 * filtered, and answers undefined when it cannot; `show` is the filter itself.
 */
export interface HiddenText {
  restore: (
    edited: string,
    view: string,
    kind: 'code' | 'text' | 'name' | 'label',
  ) => string | undefined;
  show: (text: string, kind: 'code' | 'text' | 'name' | 'label') => string;
}

const AUTH_SCHEME = /\b(Bearer|Basic|Digest)(\s{1,20})([A-Za-z0-9._~+/=-]{6,})/gi;
const URL_USER = /\b([a-z][a-z0-9+.-]{1,20}:\/\/)([^\s:@/'"`]+(?::[^\s@/'"`]*)?)@/gi;
const PAIR =
  /\b((?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|auth|key|sig|signature|sas|client[_-]?secret)\s{0,20}[=:]\s{0,20})([^\s&;,'"`]+)/gi;
/** The user name beside the password in a JDBC URL's parameters. */
const JDBC_USER =
  /([?;&,(]\s{0,20}(?:user(?:[ _]?(?:name|id))?|uid)\s{0,20}=\s{0,20})([^\s&;,)'"`]+)/gi;

function entropyLooksSecret(text: string): boolean {
  if (text.length < 24 || /\s/.test(text)) return false;
  if (!/^[A-Za-z0-9+/=_-]+$/.test(text)) return false;
  const classes =
    Number(/[a-z]/.test(text)) + Number(/[A-Z]/.test(text)) + Number(/[0-9]/.test(text));
  return classes >= 2 && !/^[0-9a-f]{8}-[0-9a-f]{4}-/i.test(text);
}

export interface Masked {
  text: string;
  masked: number;
}

/** One piece the mask word stands for: its place in the masked text and what was there. */
interface Cut {
  at: number;
  length: number;
  raw: string;
}

/**
 * A text while it is masked, with what every replaced piece was: so that the mask can be
 * taken back line by line on the gateway (restoreMaskedText). Never leaves this file.
 */
class Tracked {
  cuts: Cut[] = [];
  masked = 0;
  constructor(
    public text: string,
    readonly mask: string,
  ) {}

  /**
   * Puts `with` (the mask word unless given) at each span. A span that already holds only
   * the mask word is left; one that touches an earlier piece takes it in whole.
   */
  put(spans: readonly (Span & { with?: string })[]): void {
    if (spans.length === 0) return;
    const cuts: Cut[] = [];
    let out = '';
    let at = 0;
    let next = 0;
    const keepCutsBefore = (end: number): void => {
      for (; next < this.cuts.length; next++) {
        const cut = this.cuts[next] as Cut;
        if (cut.at >= end) return;
        cuts.push({ ...cut, at: out.length + cut.at - at });
      }
    };
    for (const span of spans) {
      let { from, to } = span;
      if (from < at || this.text.slice(from, to) === this.mask) continue;
      for (const cut of this.#touching(from, to, next)) {
        from = Math.min(from, cut.at);
        to = Math.max(to, cut.at + cut.length);
      }
      if (from < at) continue;
      keepCutsBefore(from);
      out += this.text.slice(at, from);
      let raw = '';
      let seen = from;
      for (; next < this.cuts.length && (this.cuts[next] as Cut).at < to; next++) {
        const cut = this.cuts[next] as Cut;
        raw += this.text.slice(seen, cut.at) + cut.raw;
        seen = cut.at + cut.length;
      }
      raw += this.text.slice(seen, to);
      const word = span.with ?? this.mask;
      cuts.push({ at: out.length, length: word.length, raw });
      out += word;
      at = to;
      this.masked++;
    }
    keepCutsBefore(this.text.length + 1);
    this.text = out + this.text.slice(at);
    this.cuts = cuts;
  }

  *#touching(from: number, to: number, start: number): Generator<Cut> {
    for (let i = start; i < this.cuts.length; i++) {
      const cut = this.cuts[i] as Cut;
      if (cut.at >= to) return;
      if (cut.at + cut.length > from) yield cut;
    }
  }
}

/** The spans of group `group` of every match (all groups together must be the whole match). */
function groupSpans(text: string, pattern: RegExp, group: number): Span[] {
  const spans: Span[] = [];
  for (const found of text.matchAll(pattern)) {
    let from = found.index;
    for (let i = 1; i < group; i++) from += (found[i] ?? '').length;
    spans.push({ from, to: from + (found[group] ?? '').length });
  }
  return spans;
}

const loginStep = (t: Tracked): void =>
  t.put(
    loginSpans(t.text).secrets.map((span) => ({
      from: span.from,
      to: span.to,
      ...(span.quoted ? {} : { with: `'${t.mask}'` }),
    })),
  );

/** Credential-shaped pieces anywhere in a text (M10), each step over the last one's text. */
function shapeSteps(t: Tracked): void {
  t.put(pemSpans(t.text));
  t.put(jwtSpans(t.text));
  t.put(groupSpans(t.text, AUTH_SCHEME, 3));
  t.put(groupSpans(t.text, URL_USER, 2));
  t.put(inlineUserSpans(t.text).map(({ from, to }) => ({ from: from + 1, to: to - 1 })));
  t.put(groupSpans(t.text, PAIR, 2));
  if (/jdbc:/i.test(t.text)) {
    t.put(
      literalAndLineSpans(t.text)
        .filter((span) => /jdbc:/i.test(t.text.slice(span.from, span.to)))
        .flatMap((span) =>
          groupSpans(t.text.slice(span.from, span.to), JDBC_USER, 2).map((inner) => ({
            from: span.from + inner.from,
            to: span.from + inner.to,
          })),
        ),
    );
  }
}

/** Each literal of a text, or the whole text when it holds none (a property, not code). */
const literalAndLineSpans = (text: string): Span[] => {
  const spans = literalSpans(text);
  return spans.length === 0 ? [{ from: 0, to: text.length }] : spans;
};

/** What a JavaScript literal's text stands for. */
function decoded(body: string): string {
  if (!body.includes('\\')) return body;
  return body.replace(
    /\\(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|([\s\S]))/g,
    (_all, u: string | undefined, x: string | undefined, c: string | undefined) =>
      u !== undefined || x !== undefined
        ? String.fromCharCode(parseInt((u ?? x) as string, 16))
        : ({ n: '\n', r: '\r', t: '\t', b: '\b', f: '\f', v: '\v', '0': '\0' }[c ?? ''] ?? c ?? ''),
  );
}

/** A value of at least this many characters is masked also inside a longer text. */
const CONTAINED_CHARS = 6;

/** The forms a password takes inside a script, an XML or a URL. */
const formsOf = (value: string): string[] => [
  ...new Set([
    value,
    JSON.stringify(value).slice(1, -1),
    value.replace(/\\/g, '\\\\').replace(/'/g, "\\'"),
    value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'),
    value
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;'),
    // A lone surrogate has no URL form.
    /[\ud800-\udfff]/.test(value) ? value : encodeURIComponent(value),
  ]),
];

/**
 * M38 C0a: the passwords of the same channel's connectors, wherever a text repeats one. A
 * literal that is one, or holds one of 6 or more characters, is masked whole; outside a
 * literal the value itself is.
 */
function valueStep(t: Tracked, values: readonly string[]): void {
  if (values.length === 0 || t.text === '') return;
  const long = values.filter((value) => value.length >= CONTAINED_CHARS);
  if (values.includes(t.text)) {
    t.put([{ from: 0, to: t.text.length }]);
    return;
  }
  t.put(
    literalSpans(t.text).filter((span) => {
      const body = decoded(t.text.slice(span.from, span.to));
      return values.includes(body) || long.some((value) => body.includes(value));
    }),
  );
  for (const form of new Set(long.flatMap(formsOf))) {
    const spans: Span[] = [];
    for (let at = t.text.indexOf(form); at >= 0; at = t.text.indexOf(form, at + form.length)) {
      spans.push({ from: at, to: at + form.length });
    }
    t.put(spans);
  }
}

/** Every literal after a secret-sounding name on its line, and every literal shaped as one. */
function nameStep(t: Tracked): void {
  const spans: Span[] = [];
  let lineTo = -1;
  let nameAt = -1;
  for (const span of literalSpans(t.text)) {
    if (span.from > lineTo) {
      const lineFrom = t.text.lastIndexOf('\n', span.from - 1) + 1;
      const end = t.text.indexOf('\n', span.from);
      lineTo = end < 0 ? t.text.length : end;
      const name = t.text.slice(lineFrom, lineTo).search(SECRET_NAME);
      nameAt = name < 0 ? -1 : lineFrom + name;
    }
    if (span.to === span.from) continue;
    const afterName = nameAt >= 0 && span.from - 1 > nameAt;
    if (afterName || entropyLooksSecret(t.text.slice(span.from, span.to))) spans.push(span);
  }
  t.put(spans);
}

function trackedText(input: string, mask: string, values: readonly string[]): Tracked {
  const t = new Tracked(input, mask);
  loginStep(t);
  valueStep(t, values);
  shapeSteps(t);
  return t;
}

function trackedCode(input: string, mask: string, values: readonly string[]): Tracked {
  const t = new Tracked(input, mask);
  loginStep(t);
  valueStep(t, values);
  nameStep(t);
  shapeSteps(t);
  return t;
}

/**
 * Masks credential-shaped pieces anywhere in a text, and the login of every login call in it.
 * `mask` is the word put in place (MASK unless a caller names its own); `values` the passwords
 * of the channel the text belongs to (channelSecretValues), when the caller holds it.
 */
export function maskText(
  input: string,
  mask: string = MASK,
  values: readonly string[] = [],
): Masked {
  const { text, masked } = trackedText(input, mask, values);
  return { text, masked };
}

/**
 * Masks script or template code: the login of every login call (mask-spans.ts), every literal
 * after a secret-sounding name on its line, every credential-shaped literal, then what
 * `maskText` finds.
 */
export function maskCode(
  input: string,
  mask: string = MASK,
  values: readonly string[] = [],
): Masked {
  const { text, masked } = trackedCode(input, mask, values);
  return { text, masked };
}

// ---------------------------------------------------------------------------------------
// M38 C0a: a masked piece put back, on a line left as the read showed it
// ---------------------------------------------------------------------------------------

/** Lines of the shown text that stand or fall together: `[from, to]`, both included. */
interface Unit {
  from: number;
  to: number;
  shown: string;
  raw: string;
}

const lineStarts = (text: string): number[] => {
  const starts = [0];
  for (let at = text.indexOf('\n'); at >= 0; at = text.indexOf('\n', at + 1)) starts.push(at + 1);
  return starts;
};

/** The line a place stands on (binary search). */
function lineOf(starts: readonly number[], at: number): number {
  let low = 0;
  let high = starts.length - 1;
  while (low < high) {
    const mid = (low + high + 1) >> 1;
    if ((starts[mid] as number) <= at) low = mid;
    else high = mid - 1;
  }
  return low;
}

/**
 * The units of a masked text: each line with a mask word, and all lines of a login call, or of
 * an assignment that gives one its login, that holds one. The address in such a call is then
 * as fixed as the login itself.
 */
function unitsOf(t: Tracked): Unit[] {
  const starts = lineStarts(t.text);
  const ranges: Span[] = [];
  const add = (from: number, to: number): void => {
    ranges.push({ from: lineOf(starts, from), to: lineOf(starts, Math.max(from, to - 1)) });
  };
  for (let at = t.text.indexOf(t.mask); at >= 0; at = t.text.indexOf(t.mask, at + t.mask.length))
    add(at, at + t.mask.length);
  for (const call of loginSpans(t.text).calls) {
    if (t.text.slice(call.from, call.to).includes(t.mask)) add(call.from, call.to);
  }
  ranges.sort((a, b) => a.from - b.from || a.to - b.to);
  const merged: Span[] = [];
  for (const range of ranges) {
    const last = merged[merged.length - 1];
    if (last !== undefined && range.from <= last.to) last.to = Math.max(last.to, range.to);
    else merged.push({ ...range });
  }
  let next = 0;
  return merged.map(({ from, to }) => {
    const start = starts[from] as number;
    const end = to + 1 < starts.length ? (starts[to + 1] as number) - 1 : t.text.length;
    let raw = '';
    let at = start;
    while (next < t.cuts.length && (t.cuts[next] as Cut).at < start) next++;
    for (; next < t.cuts.length && (t.cuts[next] as Cut).at < end; next++) {
      const cut = t.cuts[next] as Cut;
      raw += t.text.slice(at, cut.at) + cut.raw;
      at = cut.at + cut.length;
    }
    return { from, to, shown: t.text.slice(start, end), raw: raw + t.text.slice(at, end) };
  });
}

/**
 * An edited text with every masked piece put back, or undefined when one has no certain
 * source (nothing may be written then). `t` is the engine's text as the read masked it.
 *
 * A masked line, or a login call with its lines, is put back only where the edited text holds
 * exactly the lines the read showed, and at most as often as the read showed them. Lines that
 * read the same but hide different secrets are put back only where nothing before them, or
 * nothing after them, was edited: otherwise which is which is not known.
 */
function restoreTracked(edited: string, t: Tracked, known: boolean): string | undefined {
  if (!edited.includes(t.mask)) return edited;
  const units = unitsOf(t);
  // The units that read the same: whether they hide the same, and each by its first line.
  const byText = new Map<string, { first: Unit; same: boolean; at: Map<number, Unit> }>();
  for (const unit of units) {
    const twins = byText.get(unit.shown);
    if (twins === undefined)
      byText.set(unit.shown, { first: unit, same: known, at: new Map([[unit.from, unit]]) });
    else {
      twins.same &&= unit.raw === twins.first.raw;
      twins.at.set(unit.from, unit);
    }
  }
  const byFirstLine = new Map<string, { text: string; lines: string[] }[]>();
  for (const text of byText.keys()) {
    const lines = text.split('\n');
    const first = lines[0] as string;
    const list = byFirstLine.get(first);
    if (list === undefined) byFirstLine.set(first, [{ text, lines }]);
    else list.push({ text, lines });
  }
  const shownLines = t.text.split('\n');
  const lines = edited.split('\n');
  let prefix = 0;
  while (
    prefix < lines.length &&
    prefix < shownLines.length &&
    lines[prefix] === shownLines[prefix]
  )
    prefix++;
  let suffix = 0;
  while (
    suffix < lines.length &&
    suffix < shownLines.length &&
    lines[lines.length - 1 - suffix] === shownLines[shownLines.length - 1 - suffix]
  )
    suffix++;

  const out: string[] = [];
  const used = new Map<string, number>();
  /** The lines of the edited text that are a unit, in order. */
  const kept: Span[] = [];
  for (let i = 0; i < lines.length;) {
    // The longest unit that stands here whole.
    const match = (byFirstLine.get(lines[i] as string) ?? [])
      .filter((unit) => unit.lines.every((line, at) => lines[i + at] === line))
      .sort((a, b) => b.lines.length - a.lines.length)[0];
    if (match === undefined) {
      if ((lines[i] as string).includes(t.mask)) return undefined;
      out.push(lines[i] as string);
      i++;
      continue;
    }
    const twins = byText.get(match.text) as { first: Unit; same: boolean; at: Map<number, Unit> };
    const count = (used.get(match.text) ?? 0) + 1;
    if (count > twins.at.size) return undefined;
    used.set(match.text, count);
    let source: Unit | undefined = twins.first;
    if (twins.at.size > 1 && !twins.same) {
      const last = i + match.lines.length - 1;
      const at =
        last < prefix
          ? i
          : i >= lines.length - suffix
            ? shownLines.length - (lines.length - i)
            : -1;
      source = twins.at.get(at);
    }
    if (source === undefined) return undefined;
    out.push(source.raw);
    kept.push({ from: i, to: i + match.lines.length - 1 });
    i += match.lines.length;
  }
  const restored = out.join('\n');
  // An edit may have opened a new login call around the lines: then the call is not the one
  // the read showed, and its login would go where the edit says.
  if (!sameCalls(edited, t.mask, kept)) return undefined;
  // M38 C0a2: with the login in a variable the call holds no mask word. The call, any other use
  // of the variable and what gives the call its address must be what the read showed.
  if (!sameLoginRoutes(edited, t.text)) return undefined;
  return restored;
}

/** Every login call of the edited text that holds a mask word lies inside one known unit. */
function sameCalls(edited: string, mask: string, kept: readonly Span[]): boolean {
  const starts = lineStarts(edited);
  const firsts = kept.map(({ from }) => from);
  return loginSpans(edited).calls.every((call) => {
    if (!edited.slice(call.from, call.to).includes(mask)) return true;
    // The unit may be wider than the call (another masked line beside it).
    const first = lineOf(starts, call.from);
    const unit = kept[lineOf(firsts, first)];
    return (
      unit !== undefined &&
      unit.from <= first &&
      lineOf(starts, Math.max(call.from, call.to - 1)) <= unit.to
    );
  });
}

/**
 * A script with its masked pieces put back from the engine's own (`current`), masked again
 * here exactly as the read masks it. Undefined: a masked line was changed, copied or moved so
 * that its source is not certain, and nothing may be written.
 */
export function restoreMaskedCode(
  edited: string,
  current: string,
  mask: string = MASK,
  values: readonly string[] = [],
): string | undefined {
  if (!edited.includes(mask)) return edited;
  const restored = restoreTracked(edited, trackedCode(current, mask, values), true);
  return restored === undefined || restored.includes(mask) ? undefined : restored;
}

/**
 * The same for a value of a definition, whose masked form is known but not how it was made
 * (as code or as text): the form that gives `masked` is used; neither: only the whole value.
 */
export function restoreMaskedValue(
  edited: string,
  masked: string,
  current: string,
  mask: string,
  values: readonly string[],
): string | undefined {
  if (!edited.includes(mask)) return edited;
  if (edited === masked) return current;
  if (masked === current) return maskedLinesKept(edited, masked, mask) ? edited : undefined;
  const t = [trackedCode(current, mask, values), trackedText(current, mask, values)].find(
    (made) => made.text === masked,
  );
  return t === undefined ? undefined : restoreTracked(edited, t, true);
}

/**
 * Whether every masked piece of an edited text stands where the read showed it: the check of
 * restoreMaskedCode for a caller that has only the masked text (Fivo's api).
 */
export function maskedLinesKept(edited: string, shown: string, mask: string = MASK): boolean {
  return edited === shown || restoreTracked(edited, new Tracked(shown, mask), false) !== undefined;
}

/** Cuts text to `max` characters. */
export function cut(text: string, max: number): { text: string; truncated: boolean } {
  return text.length <= max
    ? { text, truncated: false }
    : { text: text.slice(0, max), truncated: true };
}

/** Code for a result: masked, then cut. */
export function codeField(
  code: unknown,
  max: number,
  values: readonly string[] = [],
): {
  code: string;
  masked: number;
  truncated: boolean;
} {
  const { text, masked } = maskCode(typeof code === 'string' ? code : '', MASK, values);
  const { text: cutText, truncated } = cut(text, max);
  return { code: cutText, masked, truncated };
}

/** Free text for a result (a description, a comment, a log line): masked, then cut. */
export function textField(
  value: unknown,
  max: number,
  values: readonly string[] = [],
): { text: string; masked: number } {
  if (typeof value !== 'string') return { text: '', masked: 0 };
  const { text, masked } = maskText(value, MASK, values);
  return { text: cut(text, max).text, masked };
}
