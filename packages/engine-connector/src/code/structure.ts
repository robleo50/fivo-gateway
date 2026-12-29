import { ROOTS } from './names';
import { TOKEN_LIMITS, isIdPart, isIdStart, lex } from './tokens';
import type { Tok } from './tokens';

// The structure of one script (M35 O2): its tokens with `name['member']` read as `name.member`
// and `this.` dropped, each bracket's partner, its functions, and where each name gets a value.
// It is not a parser: channel code holds E4X.

/** Thrown when the work on one script goes over its limit. It says nothing about the script. */
export class StepLimit extends Error {
  constructor() {
    super('step limit');
  }
}

export class Budget {
  private left: number;
  private piece: number;
  /** `atOnce`: the steps between two turns of the event loop. More without one: the limit. */
  constructor(
    private readonly steps: number,
    private readonly atOnce = Number.POSITIVE_INFINITY,
  ) {
    this.left = steps;
    this.piece = atOnce;
  }
  get used(): number {
    return this.steps - this.left;
  }
  spend(count = 1): void {
    this.left -= count;
    this.piece -= count;
    if (this.left < 0 || this.piece < 0) throw new StepLimit();
  }
  /** Whether it is time to give the event loop back. */
  get isLong(): boolean {
    return this.piece < this.atOnce / 2;
  }
  /** The event loop had its turn. */
  rested(): void {
    this.piece = this.atOnce;
  }
}

export type Range = [from: number, to: number];

export interface Func {
  /** Its number in `Script.funcs`. */
  id: number;
  names: string[];
  /** Held by an object: called as `thing.name(`. */
  method: boolean;
  params: string[];
  /** The body, without its braces. */
  from: number;
  to: number;
  /** Where the whole function starts and ends, for the walk that steps over it. */
  start: number;
  end: number;
  /** `x => value`: the body is what it returns. */
  expression: boolean;
  /** The function around it, or -1. */
  parent: number;
}

export interface Assign {
  /** `name`, or `name.member`. */
  name: string;
  at: number;
  /** `set` gives the value of the range, `add` appends it; `other`: a value nobody can tell. */
  op: 'set' | 'add' | 'other';
  /**
   * What the value is, for the question what kind of thing a name holds. `each`: one of what the
   * range holds; `call`: `name.append(range)`, which gives the name nothing new.
   */
  how: 'value' | 'plain' | 'each' | 'error' | 'call' | 'unknown';
  from: number;
  to: number;
  func: number;
}

const OPEN: Readonly<Record<string, string>> = { '(': ')', '[': ']', '{': '}' };
const CONDITIONAL = new Set(['if', 'for', 'while', 'switch', 'catch', 'with']);
/** Two names side by side are code only after one of these; otherwise it is an E4X tag. */
const BEFORE_NAME = new Set(['var', 'let', 'const', 'else', 'do', 'each', 'in', 'of', 'return']);

/** The tokens the reader works on; a template literal becomes literals joined with `+`. */
function tokensOf(
  code: string,
  base: number,
  depth: number,
  lookahead: number,
): { toks: Tok[]; bad: boolean } {
  const lexed = lex(code, { breaks: true, strict: true, maxLookahead: lookahead });
  let bad = lexed.bad;
  const out: Tok[] = [];
  const p = (v: string, at: number, nl = false): void => {
    out.push({ t: 'p', v, nl, at });
  };
  for (const tok of lexed.toks) {
    if (tok.added === true) continue;
    const at = (tok.at ?? 0) + base;
    if (tok.holes === undefined) {
      out.push(base === 0 ? tok : { ...tok, at });
      continue;
    }
    p('(', at, tok.nl);
    let done = 0;
    for (const hole of tok.holes) {
      out.push({ t: 'str', v: tok.v.slice(done, hole.at), nl: false, at });
      done = hole.at;
      const inner = code.slice(hole.from, hole.to);
      // A brace or a template inside the hole: the token reader cannot tell where it ends.
      if (depth > 0 || inner.includes('{') || inner.includes('`')) bad = true;
      else {
        const part = tokensOf(inner, base + hole.from, depth + 1, lookahead);
        if (part.bad || part.toks.length === 0) bad = true;
        p('+', at);
        p('(', at);
        for (const one of part.toks) out.push(one);
        p(')', at);
        p('+', at);
      }
    }
    out.push({ t: 'str', v: tok.v.slice(done), nl: false, at });
    p(')', at);
  }
  return { toks: out, bad };
}

function normalized(toks: readonly Tok[]): Tok[] {
  // name['member'] is name.member: a member reached by a literal is that member.
  const named: Tok[] = [];
  for (let i = 0; i < toks.length; i += 1) {
    const tok = toks[i] as Tok;
    const inner = toks[i + 1];
    const close = toks[i + 2];
    const prev = named.at(-1);
    if (
      tok.t === 'p' &&
      tok.v === '[' &&
      inner?.t === 'str' &&
      close?.t === 'p' &&
      close.v === ']' &&
      inner.v !== '' &&
      inner.v.length <= 64 &&
      isIdStart(inner.v.charCodeAt(0)) &&
      [...inner.v].every((ch) => isIdPart(ch.charCodeAt(0))) &&
      prev !== undefined &&
      (prev.t === 'id' || (prev.t === 'p' && (prev.v === ')' || prev.v === ']')))
    ) {
      const at = tok.at ?? 0;
      named.push({ t: 'p', v: '.', nl: false, at }, { t: 'id', v: inner.v, nl: false, at });
      i += 2;
    } else named.push(tok);
  }
  // this.name and globalThis.name are the name: the script's own scope.
  const out: Tok[] = [];
  for (let i = 0; i < named.length; i += 1) {
    const tok = named[i] as Tok;
    const dot = named[i + 1];
    const last = out.at(-1);
    if (
      tok.t === 'id' &&
      (tok.v === 'this' || tok.v === 'globalThis') &&
      !(last?.t === 'p' && last.v === '.') &&
      dot?.t === 'p' &&
      dot.v === '.' &&
      named[i + 2]?.t === 'id'
    ) {
      out.push({ ...(named[i + 2] as Tok), nl: tok.nl });
      i += 2;
    } else out.push(tok);
  }
  return out;
}

export class Script {
  toks: Tok[] = [];
  n = 0;
  /** Why it could not be read; undefined when it was. */
  bad: 'too_large' | 'not_readable' | undefined;
  match: Int32Array;
  readonly funcs: Func[] = [];
  funcOf: Int32Array;
  /** Behind the function with a name that starts at a token, or 0. */
  skip: Int32Array;
  /** The functions of each name. */
  readonly byName = new Map<string, Func[]>();
  /** Names something is stored in under a key that is worked out: `name[key] = value`. */
  readonly computedStores = new Set<string>();
  /** The last names of the members that get a value: `thing.member = value`. */
  readonly memberStores = new Set<string>();
  /**
   * Every member a script stores under a name that is written out, with where the stored value
   * begins: `a.name = v`, `a['name'] = v`, `{ name: v }`, `{ name }`. -1: nobody can tell the value.
   */
  readonly namedStores = new Map<string, number[]>();
  /** Where the values begin that are stored under a name that is worked out: `a[key] = v`. */
  readonly computedValues: number[] = [];
  private store(name: string, value: number): void {
    const list = this.namedStores.get(name) ?? [];
    if (list.length < 64) list.push(value);
    else list[0] = -1;
    this.namedStores.set(name, list);
  }
  /** The innermost part that may not run (`if`, `for`, `catch`, ...) of each token, or -1. */
  regionOf: Int32Array;
  readonly regions: { from: number; to: number; loop: boolean }[] = [];
  readonly assigns = new Map<string, Assign[]>();
  /** The names each function declares itself. */
  private readonly declared = new Map<number, Set<string>>();
  private readonly lineStarts: number[] = [0];

  constructor(code: string, budget: Budget, inSteps = false) {
    const none = new Int32Array(0);
    this.skip = none;
    this.match = none;
    this.funcOf = none;
    this.regionOf = none;
    if (inSteps) return;
    const steps = this.read(code, budget);
    while (steps.next().done !== true) budget.rested();
  }

  /** Reads the script; between two steps the caller can give the event loop back. */
  *read(code: string, budget: Budget): Generator<void, void> {
    if (code.length > TOKEN_LIMITS.maxScriptChars) {
      this.bad = 'too_large';
      return;
    }
    budget.spend(code.length >> 1);
    const lexed = tokensOf(code, 0, 0, 2_000_000);
    if (lexed.toks.length >= TOKEN_LIMITS.maxTokens) {
      this.bad = 'too_large';
      return;
    }
    yield;
    this.toks = normalized(lexed.toks);
    const n = this.toks.length;
    this.n = n;
    this.match = new Int32Array(n).fill(-1);
    this.funcOf = new Int32Array(n + 1).fill(-1);
    this.regionOf = new Int32Array(n + 1).fill(-1);
    for (let i = code.indexOf('\n'); i >= 0; i = code.indexOf('\n', i + 1)) {
      this.lineStarts.push(i + 1);
    }
    let bad = lexed.bad;
    const stack: number[] = [];
    for (let i = 0; i < n; i += 1) {
      const tok = this.toks[i] as Tok;
      if (tok.t !== 'p') continue;
      if (Object.hasOwn(OPEN, tok.v)) stack.push(i);
      else if (tok.v === ')' || tok.v === ']' || tok.v === '}') {
        const open = stack.pop();
        if (open === undefined || OPEN[(this.toks[open] as Tok).v] !== tok.v) bad = true;
        else {
          this.match[open] = i;
          this.match[i] = open;
        }
      }
    }
    // `http://` outside a literal is text of an E4X element: the rest of its line was taken for
    // a comment, and code may stand there.
    for (let i = 0; i + 1 < n; i += 1) {
      const at = this.toks[i + 1]?.at ?? 0;
      if (this.is(i + 1, ':') && this.toks[i]?.t === 'id' && code.startsWith('//', at + 1)) {
        bad = true;
      }
    }
    if (bad || stack.length > 0) {
      this.bad = 'not_readable';
      return;
    }
    yield;
    this.findFunctions(budget);
    yield;
    this.findRegions(budget);
    yield;
    yield* this.findAssigns(budget);
  }

  is(i: number, v: string): boolean {
    const tok = this.toks[i];
    return tok !== undefined && tok.t === 'p' && tok.v === v;
  }

  id(i: number): string | undefined {
    const tok = this.toks[i];
    return tok !== undefined && tok.t === 'id' ? tok.v : undefined;
  }

  /** The line of a token, from 1. */
  line(i: number): number {
    const at = this.toks[i]?.at ?? 0;
    let low = 0;
    let high = this.lineStarts.length - 1;
    while (low < high) {
      const mid = (low + high + 1) >> 1;
      if ((this.lineStarts[mid] as number) <= at) low = mid;
      else high = mid - 1;
    }
    return low + 1;
  }

  /** The arguments of the call that opens at `open`. */
  args(open: number, budget: Budget): Range[] {
    const close = this.match[open] ?? -1;
    if (close < open) return [];
    return close === open + 1 ? [] : this.split(open + 1, close, ',', budget);
  }

  /** The parts of a range between the separators that stand in no bracket. */
  split(from: number, to: number, separator: string, budget: Budget): Range[] {
    const parts: Range[] = [];
    let start = from;
    for (let i = from; i < to; i += 1) {
      budget.spend();
      const partner = this.match[i] ?? -1;
      if (partner > i) i = partner;
      else if (this.is(i, separator)) {
        parts.push([start, i]);
        start = i + 1;
      }
    }
    parts.push([start, to]);
    return parts;
  }

  /** The end of the expression that starts at `from`. */
  endOf(from: number, budget: Budget): number {
    for (let i = from; i < this.n; i += 1) {
      budget.spend();
      const tok = this.toks[i] as Tok;
      if (i > from && tok.nl && tok.t !== 'p') {
        const prev = this.toks[i - 1] as Tok;
        const open = prev.t === 'p' && prev.v !== ')' && prev.v !== ']' && prev.v !== '}';
        if (!open && !(prev.t === 'id' && (prev.v === 'new' || prev.v === 'typeof'))) return i;
      }
      if (tok.t !== 'p') continue;
      if (tok.v === ';' || tok.v === ',' || tok.v === ')' || tok.v === ']' || tok.v === '}') {
        return i;
      }
      const partner = this.match[i] ?? -1;
      if (partner > i) i = partner;
    }
    return this.n;
  }

  /** The first token of `a.b(c).d` when its last token is `last`. */
  chainStart(last: number, budget: Budget): number {
    let i = last;
    for (;;) {
      budget.spend();
      if (this.is(i, ')') || this.is(i, ']')) {
        const open = this.match[i] ?? -1;
        if (open < 0) return i;
        i = open;
        const before = this.toks[i - 1];
        if (
          before !== undefined &&
          (before.t === 'id'
            ? this.is(i - 2, '.') || !BEFORE_NAME.has(before.v)
            : before.v === ')' || before.v === ']')
        ) {
          i -= 1;
          continue;
        }
      }
      if (this.is(i - 1, '.')) {
        i -= 2;
        continue;
      }
      return this.id(i - 1) === 'new' ? i - 1 : i;
    }
  }

  /** `a.b.c` as its names, when the range is only that. */
  path(from: number, to: number): string[] | undefined {
    if (to <= from || (to - from) % 2 === 0 || to - from > 41) return undefined;
    const names: string[] = [];
    for (let i = from; i < to; i += 1) {
      if ((i - from) % 2 === 1) {
        if (!this.is(i, '.')) return undefined;
      } else {
        const name = this.id(i);
        if (name === undefined) return undefined;
        names.push(name);
      }
    }
    return names;
  }

  /** The function whose own name a name at `at` is, or -1: the script's. */
  scopeOf(name: string, at: number, budget: Budget): number {
    let func = this.funcOf[at] ?? -1;
    while (func >= 0) {
      budget.spend();
      if (this.declared.get(func)?.has(name) === true) return func;
      func = (this.funcs[func] as Func).parent;
    }
    return -1;
  }

  /** Whether what stands at `a` has run whenever `b`, later in the same function, runs. */
  always(a: number, b: number): boolean {
    const region = this.regions[this.regionOf[a] ?? -1];
    return region === undefined || (region.from <= b && b < region.to);
  }

  /** The end of the outermost loop around `at` inside the function, or `at`. */
  loopEnd(at: number, budget: Budget): number {
    let end = at;
    budget.spend(this.loops.length >> 3);
    for (const region of this.loops) if (region.from <= at && at < region.to) end = region.to;
    return end;
  }

  private readonly loops: { from: number; to: number }[] = [];

  /** True when the script itself gives the name a value or declares it. */
  defines(name: string): boolean {
    return this.assigns.has(name) || this.allDeclared.has(name);
  }

  private readonly allDeclared = new Set<string>();

  private declare(func: number, name: string): void {
    this.allDeclared.add(name);
    const names = this.declared.get(func) ?? new Set<string>();
    names.add(name);
    this.declared.set(func, names);
  }

  private findFunctions(budget: Budget): void {
    const add = (
      at: number,
      own: string | undefined,
      params: Range[],
      body: number,
      expression: boolean,
    ): void => {
      const braced = this.is(body, '{');
      if (!braced && !expression) return;
      const end = braced ? (this.match[body] ?? -1) : this.endOf(body, budget);
      const names = own === undefined ? [] : [own];
      let method = false;
      const eq = this.is(at - 1, '=') || this.is(at - 1, ':');
      const held = eq ? this.id(at - 2) : undefined;
      if (held !== undefined) {
        names.push(held);
        method = this.is(at - 1, ':') || this.is(at - 3, '.');
      }
      this.funcs.push({
        id: this.funcs.length,
        names,
        method,
        params: params.map(([from]) => this.id(from) ?? ''),
        from: braced ? body + 1 : body,
        to: end,
        start: at,
        end: braced ? end + 1 : end,
        expression: !braced,
        parent: -1,
      });
    };
    for (let i = 0; i < this.n; i += 1) {
      if (this.id(i) === 'function' && !this.is(i - 1, '.')) {
        const own = this.id(i + 1);
        const open = own === undefined ? i + 1 : i + 2;
        const close = this.is(open, '(') ? (this.match[open] ?? -1) : -1;
        if (close > 0) add(i, own, this.args(open, budget), close + 1, !this.is(close + 1, '{'));
      } else if (this.is(i, '=>')) {
        const paren = this.is(i - 1, ')');
        const open = paren ? (this.match[i - 1] ?? -1) : i - 1;
        if (open < 0) continue;
        add(
          open,
          undefined,
          paren ? this.args(open, budget) : [[open, open + 1]],
          i + 1,
          !this.is(i + 1, '{'),
        );
      }
    }
    // Which function each token stands in: one sweep, the functions by where they start.
    const byStart = new Map<number, Func[]>();
    for (const func of this.funcs) {
      const list = byStart.get(func.from) ?? [];
      list.push(func);
      byStart.set(func.from, list);
    }
    const open: Func[] = [];
    for (let i = 0; i <= this.n; i += 1) {
      while (open.length > 0 && (open.at(-1) as Func).to <= i) open.pop();
      for (const func of byStart.get(i) ?? []) {
        if (func.to <= i) {
          func.parent = open.at(-1)?.id ?? -1;
          continue;
        }
        func.parent = open.at(-1)?.id ?? -1;
        open.push(func);
      }
      this.funcOf[i] = open.at(-1)?.id ?? -1;
    }
    this.skip = new Int32Array(this.n + 1);
    for (const func of this.funcs) {
      for (const param of func.params) this.declare(func.id, param);
      // function ({ a, b }) {}: names whose values nobody can tell.
      if (func.params.includes('')) {
        for (let i = func.start; i < func.from; i += 1) {
          budget.spend();
          const name = this.id(i);
          if (name === undefined || name === 'function' || this.id(i - 1) === 'function') continue;
          this.declare(func.id, name);
          this.push(name, func.from, 'other', func.from, func.from, 'unknown');
        }
      }
      if (func.names.length > 0) this.skip[func.start] = func.end;
      for (const name of new Set(func.names)) {
        const list = this.byName.get(name);
        if (list === undefined) this.byName.set(name, [func]);
        else list.push(func);
      }
    }
  }

  private findRegions(budget: Budget): void {
    const found: { from: number; to: number; loop: boolean }[] = [];
    const add = (from: number, to: number, loop: boolean): void => {
      if (to <= from) return;
      found.push({ from, to, loop });
      if (loop) this.loops.push({ from, to });
    };
    const body = (at: number, loop: boolean): void => {
      if (this.is(at, '{')) add(at + 1, this.match[at] ?? -1, loop);
      else add(at, this.endOf(at, budget), loop);
    };
    for (let i = 0; i < this.n; i += 1) {
      const word = this.id(i);
      if (word === undefined || this.is(i - 1, '.')) continue;
      if (CONDITIONAL.has(word)) {
        const open = word === 'for' && this.id(i + 1) === 'each' ? i + 2 : i + 1;
        const close = this.is(open, '(') ? (this.match[open] ?? -1) : -1;
        if (close > 0 && !this.is(close + 1, ';')) {
          body(close + 1, word === 'for' || word === 'while');
        }
      } else if (word === 'else' && this.id(i + 1) !== 'if') body(i + 1, false);
      else if (word === 'do' && this.is(i + 1, '{')) {
        this.loops.push({ from: i + 1, to: this.match[i + 1] ?? i + 1 });
      } else if (word === 'case' || word === 'default') {
        // From one `case` to the next: neither runs because the other did.
        let end = i + 1;
        while (end < this.n && !this.is(end, '}')) {
          budget.spend();
          if (this.id(end) === 'case' || this.id(end) === 'default') break;
          const partner = this.match[end] ?? -1;
          end = partner > end ? partner + 1 : end + 1;
        }
        add(i, end, false);
      }
    }
    // An inner one starts later, or at the same place and ends sooner.
    found.sort((a, b) => a.from - b.from || b.to - a.to);
    const open: number[] = [];
    let next = 0;
    for (let i = 0; i <= this.n; i += 1) {
      while (open.length > 0 && (this.regions[open.at(-1) as number]?.to ?? 0) <= i) open.pop();
      while (next < found.length && found[next]?.from === i) {
        open.push(this.regions.length);
        this.regions.push(found[next] as { from: number; to: number; loop: boolean });
        next += 1;
      }
      this.regionOf[i] = open.at(-1) ?? -1;
    }
  }

  private push(
    name: string,
    at: number,
    op: Assign['op'],
    from: number,
    to: number,
    how: Assign['how'],
  ): void {
    const list = this.assigns.get(name) ?? [];
    list.push({ name, at, op, how, from, to, func: this.funcOf[at] ?? -1 });
    this.assigns.set(name, list);
  }

  /** `for (name in range)`, `for each (var name in range)`, `for (name of range)`. */
  private loopOf(i: number): Range | undefined {
    let open = i - 1;
    while (open >= 0 && open > i - 8 && !this.is(open, '(')) open -= 1;
    const word = this.id(open - 1);
    const close = this.match[open] ?? -1;
    return close > i && (word === 'for' || word === 'each') ? [i + 1, close] : undefined;
  }

  /** What a loop at `in` or `of` takes one by one; not the names of `for (key in thing)`. */
  eachIn(i: number): Range | undefined {
    const range = this.loopOf(i);
    if (range === undefined) return undefined;
    const isEach = this.id(i) === 'of' || this.id((this.match[range[1]] ?? 0) - 1) === 'each';
    return isEach ? range : undefined;
  }

  /** `[a, b] = value`, `var {a} = value`: each name gets something nobody can tell. */
  private taken(close: number, budget: Budget): void {
    const open = this.match[close] ?? -1;
    if (open < 0) return;
    budget.spend(close - open);
    for (let i = open + 1; i < close; i += 1) {
      const name = this.id(i);
      if (name !== undefined) this.push(name, i, 'other', i, i, 'unknown');
      // [thing.member] = value, [thing[key]] = value
      if (name !== undefined && this.is(i - 1, '.')) this.store(name, -1);
      const before = this.toks[i - 1];
      if (this.is(i, '[') && (before?.t === 'id' || this.is(i - 1, ']') || this.is(i - 1, ')'))) {
        this.computedValues.push(-1);
      }
    }
  }

  private *findAssigns(budget: Budget): Generator<void, void> {
    /** The brackets that are open, innermost last. */
    const open: string[] = [];
    for (let i = 0; i < this.n; i += 1) {
      budget.spend();
      if (budget.isLong) yield;
      const tok = this.toks[i] as Tok;
      if (tok.t === 'p' && ['{', '(', '['].includes(tok.v)) open.push(tok.v);
      else if (tok.t === 'p' && ['}', ')', ']'].includes(tok.v)) open.pop();
      // { name: value }, { 'name': value }, { name }
      if ((tok.t === 'id' || tok.t === 'str') && (this.is(i - 1, '{') || this.is(i - 1, ','))) {
        if (this.is(i + 1, ':')) this.store(tok.v, i + 2);
        else if (
          tok.t === 'id' &&
          open.at(-1) === '{' &&
          (this.is(i + 1, ',') || this.is(i + 1, '}'))
        )
          this.store(tok.v, i);
      }
      if (tok.t === 'p' && tok.v.endsWith('=') && !['==', '!=', '<=', '>='].includes(tok.v)) {
        const sets = tok.v === '=';
        if (this.is(i - 1, ']') || this.is(i - 1, '}')) {
          const root = this.chainStart(i - 1, budget);
          const from = this.match[i - 1] ?? -1;
          // var { a } = value: the names, and what stands there counts as stored too.
          if (root === from || this.is(i - 1, '}')) this.taken(i - 1, budget);
          if (root !== from) {
            this.computedStores.add(this.id(root) ?? '');
            const key = from === i - 3 ? this.toks[i - 2] : undefined;
            if (key?.t === 'str') this.store(key.v, sets ? i + 1 : -1);
            else if (key?.t !== 'num') this.computedValues.push(sets ? i + 1 : -1);
          }
        }
        if (this.id(i - 1) === undefined) continue;
        if (this.is(i - 2, '.')) {
          this.memberStores.add(this.id(i - 1) as string);
          this.store(this.id(i - 1) as string, sets ? i + 1 : -1);
        }
        let start = i - 1;
        while (this.is(start - 1, '.') && this.id(start - 2) !== undefined) start -= 2;
        if (this.is(start - 1, '.') || this.is(start - 1, '@')) continue;
        // `<tag name="x">`: an attribute of an E4X literal gives no name a value.
        const before = this.toks[start - 1];
        const own = this.toks[start] as Tok;
        if (before !== undefined && !own.nl) {
          if (before.t === 'str' || before.t === 'num') continue;
          if (before.t === 'id' && !BEFORE_NAME.has(before.v)) continue;
        }
        if (before?.t === 'id' && this.is(start - 2, '<')) continue;
        const name = this.path(start, i)?.join('.');
        if (name === undefined) continue;
        const op = tok.v === '=' ? 'set' : tok.v === '+=' ? 'add' : 'other';
        const how = tok.v === '=' ? 'value' : 'plain';
        this.push(name, i, op, i + 1, this.endOf(i + 1, budget), how);
      } else if (tok.t === 'p' && (tok.v === '++' || tok.v === '--')) {
        const name = this.id(i - 1) ?? this.id(i + 1);
        if (name !== undefined) this.push(name, i, 'other', i, i, 'plain');
      } else if (tok.t !== 'id') continue;
      else if ((tok.v === 'var' || tok.v === 'let' || tok.v === 'const') && !this.is(i - 1, '.')) {
        // var a = 1, b, c = 2: each name of the list.
        let at = i + 1;
        while (this.id(at) !== undefined) {
          this.declare(this.funcOf[i] ?? -1, this.id(at) as string);
          const end = this.is(at + 1, '=') ? this.endOf(at + 2, budget) : at + 1;
          if (!this.is(end, ',')) break;
          at = end + 1;
        }
      } else if ((tok.v === 'in' || tok.v === 'of') && this.is(i - 1, ']')) {
        if (this.loopOf(i) !== undefined) this.taken(i - 1, budget);
      } else if ((tok.v === 'in' || tok.v === 'of') && this.id(i - 1) !== undefined) {
        const range = this.loopOf(i);
        const isEach =
          tok.v === 'of' || (range && this.id((this.match[range[1]] ?? 0) - 1) === 'each');
        const [from, to] = range ?? [i, i];
        // for (key in thing): the name of a member.
        const how = isEach ? 'each' : 'plain';
        this.push(this.id(i - 1) as string, i, 'other', from, to, how);
      } else if (tok.v === 'catch' && this.is(i + 1, '(') && this.id(i + 2) !== undefined) {
        this.push(this.id(i + 2) as string, i + 2, 'other', i, i, 'error');
      } else if (tok.v === 'append' && this.is(i - 1, '.') && this.is(i + 1, '(')) {
        // text.append(a).append(b): each adds to what the first name holds.
        const start = this.chainStart(i, budget);
        const name = this.id(start);
        const args = this.args(i + 1, budget);
        if (name !== undefined && name !== 'new' && args.length === 1) {
          const [from, to] = args[0] as Range;
          this.push(name, i, 'add', from, to, 'call');
        }
      }
    }
  }

  /** An XML literal, wherever in the range it stands: nobody can tell its text. */
  holdsXml(from: number, to: number): boolean {
    let at = from;
    while (at < to && this.is(at, '(')) at += 1;
    return this.toks[at]?.xml === true;
  }

  /** The value ranges a function gives back. */
  returns(func: Func, budget: Budget): Range[] {
    if (func.expression) return [[func.from, func.to]];
    const found: Range[] = [];
    for (let i = func.from; i < func.to; i += 1) {
      budget.spend();
      if (this.id(i) !== 'return' || this.is(i - 1, '.') || this.funcOf[i] !== func.id) continue;
      const end = this.endOf(i + 1, budget);
      if (end > i + 1 && !(this.toks[i + 1] as Tok).nl) found.push([i + 1, end]);
    }
    return found;
  }

  /** A computed member of a package or of the script's scope: it can name any class. */
  computedRoot(i: number): boolean {
    const word = this.id(i);
    if (word === undefined || !ROOTS.has(word) || this.is(i - 1, '.')) return false;
    let j = i + 1;
    while (this.is(j, '.') && this.id(j + 1) !== undefined) j += 2;
    return this.is(j, '[') && !this.defines(word);
  }
}
