import { MESSAGE_NAMES, MESSAGE_OBJECT, namesLogin } from './names';
import { hasList } from './methods';
import { PART, holeChar, holeIndex } from './shapes';
import type { ShapeReader } from './shapes';
import type { SqlProduct } from './sql';
import type { AddressParts, NotKnownReason, ScriptPlace } from './result';
import type { Assign, Budget, Func, Range, Script } from './structure';

// Following a value back to where it is written (M35 O2, task 1.4): through the script, the
// earlier steps of the same connector, the maps the channel fills, its code templates, the
// global scripts and, for a part of an address only, the configuration map, one key at a time.
//
// Nothing is followed before someone needs it: a value is a list of pieces, each a literal or
// a place in a script that has not been looked at. The shape of the address says which pieces
// it needs (shapes.ts), and the pieces of a user name, a password or a parameter are never
// among them.

/** One script, or one expression of a step that is no script. */
export interface Unit {
  /** Its place in the order the engine runs the channel; templates come after all. */
  rank: number;
  place: ScriptPlace;
  on: boolean;
  script: Script;
  /** The template's name; the unit is then the template's code. */
  template?: string;
  /** Whether the template is there for a script of this kind. */
  linked?: (kind: ScriptPlace['kind']) => boolean;
  /** The scripts that share its names: the rules or the steps of one connector. */
  group: Unit[];
}

/** One call of a function: who called it, with what. */
export interface Env {
  id: number;
  unit: Unit;
  func: Func | null;
  binds: Map<string, Range>;
  /** The call the function runs for. */
  caller: { env: Env; at: number } | null;
  /** The channel's script the work is done for. */
  root: Unit;
  depth: number;
}

/** What was followed to get here: ends a loop, and names what the value is held in. */
interface Trail {
  key: string;
  name: string | undefined;
  up: Trail | null;
  depth: number;
}

export interface Ref {
  k: 'ref';
  env: Env;
  from: number;
  to: number;
  props: readonly string[];
  trail: Trail | null;
}
interface Var {
  k: 'var';
  env: Env;
  name: string;
  at: number;
  props: readonly string[];
  trail: Trail | null;
}
interface MapRead {
  k: 'map';
  env: Env;
  /** Which map; undefined: `$('key')`, any of them. */
  map: MapName | undefined;
  key: string;
  at: number;
  trail: Trail | null;
}
interface Cfg {
  k: 'cfg';
  key: string;
}
interface Unknown {
  k: 'unk';
  reason: NotKnownReason;
  name: string | undefined;
  /** It was in a map or a name nobody here gives a value: a thing of any kind. */
  any?: true;
}
/** The call that made a connection, a client or a file. */
export interface Made {
  k: 'made';
  env: Env;
  open: number;
  /** The class, or the method that made it. */
  what: string;
}
/**
 * What is looked for: a part of an address, a text of SQL, the call that made a thing, or what
 * kind of thing something is at all.
 */
type Mode = 'address' | 'text' | 'thing' | 'origin';
export type Seg = string | Ref | Var | MapRead | Cfg | Unknown | Made;
interface Alternative {
  segs: Seg[];
  /** Some of it is written in another place than the call. */
  away: boolean;
  /** The values in it that the configuration map gave. */
  mapped?: readonly string[];
}

export interface Solution {
  parts: AddressParts;
  sure: 'found' | 'likely' | 'not_known';
  oneOf: boolean;
  reason?: NotKnownReason;
  variable?: string;
  /** For the SQL of this connection; they are in no result. */
  intoTable?: boolean;
  product?: SqlProduct;
}

export type MapName =
  'channel' | 'connector' | 'response' | 'source' | 'global' | 'globalChannel' | 'configuration';
export const MAP_OBJECTS: Readonly<Record<string, MapName>> = {
  channelMap: 'channel',
  connectorMap: 'connector',
  responseMap: 'response',
  sourceMap: 'source',
  globalMap: 'global',
  globalChannelMap: 'globalChannel',
  configurationMap: 'configuration',
};
export const MAP_CALLS: Readonly<Record<string, MapName>> = {
  $c: 'channel',
  $co: 'connector',
  $r: 'response',
  $s: 'source',
  $g: 'global',
  $gc: 'globalChannel',
  $cfg: 'configuration',
};
const own = <T>(table: Readonly<Record<string, T>>, name: string | undefined): T | undefined =>
  name !== undefined && Object.hasOwn(table, name) ? table[name] : undefined;

export interface MapWrite {
  map: MapName;
  key: string;
  unit: Unit;
  at: number;
  from: number;
  to: number;
  /** An earlier value of the key is gone after it. */
  final: boolean;
}

export const RESOLVE_LIMITS = {
  /** The values one address can have; the rest is counted. */
  maxValues: 16,
  /** How often a value is followed from one name to the next. */
  maxDepth: 200,
  maxAddressChars: 2_048,
  /** Calls inside calls. */
  maxCalls: 12,
} as const;

/** Methods that give the same value back. */
const SAME_VALUE = new Set([
  ...['toString', 'trim', 'valueOf', 'toURL', 'toURI', 'toPath', 'toFile', 'getPath'],
  ...['getAbsolutePath', 'getCanonicalPath', 'intValue', 'intern', 'toExternalForm'],
]);
const SAME_VALUE_CALLS = new Set(['String', 'Number', 'parseInt', 'parseFloat', 'encodeURI']);
/** `Class.method(value)` that gives the value. */
const SAME_VALUE_STATIC = new Set([
  ...['String.valueOf', 'URI.create', 'InetAddress.getByName', 'Integer.parseInt'],
  ...['Integer.valueOf', 'Integer.toString'],
]);
const SAME_VALUE_CLASSES = new Set([
  ...['String', 'URI', 'Integer', 'StringBuilder', 'StringBuffer', 'File', 'URL', 'SmbFile'],
]);
/** Methods whose result still stands for the thing they are called on. */
const SAME_THING = new Set([
  ...['createStatement', 'prepareStatement', 'prepareCall', 'unwrap', 'openConnection'],
  ...['openChannel', 'getConnection', 'build', 'toFile', 'toPath'],
]);
const MAKES = new Set(['createDatabaseConnection', 'getSession', 'getTransport', 'createSocket']);

const unknown = (reason: NotKnownReason, name?: string, trail?: Trail | null): Alternative[] => {
  let named = name;
  for (let t = trail; named === undefined && t !== undefined && t !== null; t = t.up)
    named = t.name;
  return [{ segs: [{ k: 'unk', reason, name: named }], away: false }];
};

export class Resolver {
  budget: Budget;
  /** Further values that were left out because there were too many. */
  dropped = 0;
  private readonly envs = new Map<string, Env>();
  private nextEnv = 0;
  private readonly asked = new Map<string, string | undefined>();

  constructor(
    budget: Budget,
    private readonly templates: readonly Unit[],
    private readonly writes: ReadonlyMap<string, readonly MapWrite[]>,
    private readonly lookup: ((key: string) => string | undefined) | undefined,
  ) {
    this.budget = budget;
  }

  // --- Calls ---------------------------------------------------------------------------

  private env(key: string, make: () => Omit<Env, 'id'>): Env {
    const known = this.envs.get(key);
    if (known !== undefined) return known;
    const env = { id: (this.nextEnv += 1), ...make() };
    this.envs.set(key, env);
    return env;
  }

  rootEnv(unit: Unit): Env {
    return this.env(`u${unit.rank}`, () => ({
      unit,
      func: null,
      binds: new Map(),
      caller: null,
      root: unit,
      depth: 0,
    }));
  }

  /** The code of a template outside its functions, as it runs with one script. */
  templateEnv(unit: Unit, root: Unit): Env {
    return this.env(`t${unit.rank}:${root.rank}`, () => ({
      unit,
      func: null,
      binds: new Map(),
      caller: null,
      root,
      depth: 0,
    }));
  }

  /** A function of a script nobody calls: its parameters have no value. */
  uncalledEnv(unit: Unit, func: Func): Env {
    return this.env(`u${unit.rank}:${func.id}`, () => ({
      unit,
      func,
      binds: new Map(),
      caller: null,
      root: unit,
      depth: 1,
    }));
  }

  /** A function of a template that a script names without a call: somebody else calls it. */
  givenEnv(env: Env, unit: Unit, func: Func): Env {
    return this.env(`g${unit.rank}:${func.id}:${env.root.rank}`, () => ({
      unit,
      func,
      binds: new Map(),
      caller: null,
      root: env.root,
      depth: env.depth + 1,
    }));
  }

  /** The function as one call runs it, or undefined when it is already running. */
  callEnv(env: Env, open: number, unit: Unit, func: Func): Env | undefined {
    for (let e: Env | undefined = env; e !== undefined; e = e.caller?.env) {
      if (e.unit === unit && e.func === func) return undefined;
    }
    return this.env(`${env.id}:${open}:${unit.rank}:${func.id}`, () => {
      const args = env.unit.script.args(open, this.budget);
      const binds = new Map<string, Range>();
      func.params.forEach((param, i) => {
        const arg = args[i];
        if (arg !== undefined) binds.set(param, arg);
      });
      return {
        unit,
        func,
        binds,
        caller: { env, at: open },
        root: unit.template === undefined ? unit : env.root,
        depth: env.depth + 1,
      };
    });
  }

  /** The functions a name stands for: the script's own, else those of the templates. */
  functions(env: Env, name: string, method: boolean): { unit: Unit; func: Func }[] {
    const inUnit = (unit: Unit): { unit: Unit; func: Func }[] => {
      const named = unit.script.byName.get(name) ?? [];
      this.budget.spend(1 + named.length);
      return named.filter((func) => func.method === method).map((func) => ({ unit, func }));
    };
    if (env.unit.template === undefined) {
      const mine = inUnit(env.unit);
      if (mine.length > 0) return mine;
      for (const unit of env.unit.group.toReversed()) {
        if (unit === env.unit || !unit.on) continue;
        const theirs = inUnit(unit);
        if (theirs.length > 0) return theirs;
      }
    }
    const kind = env.root.place.kind;
    return this.templates
      .filter((unit) => unit.linked === undefined || unit.linked(kind))
      .flatMap(inUnit);
  }

  // --- Values --------------------------------------------------------------------------

  ref(env: Env, range: Range, trail: Trail | null = null): Ref {
    return { k: 'ref', env, from: range[0], to: range[1], props: [], trail };
  }

  /** One step back: what the piece is made of. */
  private expand(seg: Seg, mode: Mode): Alternative[] {
    this.budget.spend(20);
    if (typeof seg === 'string') return [{ segs: [seg], away: false }];
    // What the name calls a login, a key or a session is not looked at, for no part of it.
    if (mode === 'address' && (seg.k === 'map' || seg.k === 'cfg') && namesLogin(seg.key)) {
      return unknown('not_shown', seg.key);
    }
    switch (seg.k) {
      case 'ref':
        return this.expression(seg, mode);
      case 'var':
        return this.variable(seg.env, seg.name, seg.at, seg.props, seg.trail, mode);
      case 'map':
        return this.mapValue(seg);
      case 'cfg': {
        // Only a host, a port, a folder, a web address or a database's name is asked for.
        if (mode !== 'address') return unknown('not_read', seg.key);
        const value = this.configured(seg.key);
        return value === undefined
          ? unknown('variable_not_found', seg.key)
          : [{ segs: [value], away: true }];
      }
      default:
        return [{ segs: [seg], away: false }];
    }
  }

  private configured(key: string): string | undefined {
    if (!this.asked.has(key)) {
      let value: string | undefined;
      try {
        value = this.lookup?.(key);
      } catch {
        // What the lookup says about its fault may hold a value: it is not passed on.
        value = undefined;
      }
      this.asked.set(key, typeof value === 'string' ? value : undefined);
    }
    return this.asked.get(key);
  }

  private follow(trail: Trail | null, key: string, name: string | undefined): Trail | undefined {
    const depth = (trail?.depth ?? 0) + 1;
    if (depth > RESOLVE_LIMITS.maxDepth) return undefined;
    this.budget.spend(depth >> 1);
    for (let t = trail; t !== null; t = t.up) if (t.key === key) return undefined;
    return { key, name, up: trail, depth };
  }

  private expression(ref: Ref, mode: Mode): Alternative[] {
    const { env, props, trail } = ref;
    const s = env.unit.script;
    let { from, to } = ref;
    while (s.is(from, '(') && s.match[from] === to - 1) {
      this.budget.spend();
      from += 1;
      to -= 1;
    }
    const made = (what: string): Alternative[] => [
      { segs: [{ k: 'made', env, open: from, what }], away: false },
    ];
    if (mode === 'origin' && to > from) {
      if (s.holdsXml(from, to)) return made('XML');
      if (s.is(from, '[') && s.match[from] === to - 1) return made('Array');
      if (s.toks[from]?.t === 'mark') return made('RegExp');
    }
    if (to <= from || s.holdsXml(from, to)) return unknown('built_at_run_time', undefined, trail);
    const part = (a: number, b: number): Ref => ({ k: 'ref', env, from: a, to: b, props, trail });
    const one = (...segs: Seg[]): Alternative[] => [{ segs, away: false }];
    if (s.id(from) === 'function' || s.is(from + 1, '=>')) {
      return unknown('built_at_run_time', undefined, trail);
    }

    // The operator that is worked out last.
    let set = -1;
    let ask = -1;
    let or = -1;
    let and = -1;
    let other = false;
    const plus: number[] = [];
    for (let i = from; i < to; i += 1) {
      this.budget.spend();
      const partner = s.match[i] ?? -1;
      if (partner > i) {
        i = partner;
        continue;
      }
      const tok = s.toks[i];
      if (tok === undefined) break;
      if (tok.t === 'id') {
        if (i > from && !s.is(i - 1, '.') && ['instanceof', 'in'].includes(tok.v)) other = true;
        if (tok.v === 'typeof') other = true;
      }
      if (tok.t !== 'p' || tok.v === '.') continue;
      if (tok.v === '=' && set < 0) set = i;
      else if (tok.v === '?' && ask < 0) ask = i;
      else if (tok.v === '||') or = i;
      else if (tok.v === '&&') and = i;
      else if (tok.v === '+') plus.push(i);
      else if (!'()[]{}:'.includes(tok.v)) other = true;
    }
    if (set > from) return one(part(set + 1, to));
    if (ask > from) {
      let nested = 0;
      for (let i = ask + 1; i < to; i += 1) {
        const partner = s.match[i] ?? -1;
        if (partner > i) i = partner;
        else if (s.is(i, '?')) nested += 1;
        else if (s.is(i, ':')) {
          if (nested === 0) {
            return this.either([one(part(ask + 1, i)), one(part(i + 1, to))]);
          }
          nested -= 1;
        }
      }
      return unknown('built_at_run_time', undefined, trail);
    }
    if (or > from) return this.either([one(part(from, or)), one(part(or + 1, to))]);
    if (and > from) return one(part(and + 1, to));
    if (other) return unknown('built_at_run_time', undefined, trail);
    if (plus.length > 0) {
      const segs: Seg[] = [];
      let start = from;
      let numbers = true;
      for (const at of [...plus, to]) {
        const tok = s.toks[start];
        if (at === start + 1 && tok?.t === 'str') {
          segs.push(tok.v);
          numbers = false;
        } else if (at > start) {
          if (!(at === start + 1 && tok?.t === 'num')) numbers = false;
          segs.push(part(start, at));
        }
        start = at + 1;
      }
      return numbers && segs.length > 1
        ? unknown('built_at_run_time', undefined, trail)
        : one(...segs);
    }
    return this.primary(env, from, to, props, trail, mode);
  }

  private either(lists: Alternative[][]): Alternative[] {
    return lists.flat();
  }

  private primary(
    env: Env,
    from: number,
    to: number,
    props: readonly string[],
    trail: Trail | null,
    mode: Mode,
  ): Alternative[] {
    const s = env.unit.script;
    const one = (...segs: Seg[]): Alternative[] => [{ segs, away: false }];
    const arg = (range: Range | undefined): Seg =>
      range === undefined
        ? { k: 'unk', reason: 'built_at_run_time', name: undefined }
        : { k: 'ref', env, from: range[0], to: range[1], props: [], trail };
    const lost = (): Alternative[] => {
      const first = s.id(from) === 'new' ? undefined : s.id(from);
      if (mode === 'origin' && isMessage(first) && !s.defines(first ?? '')) {
        return one({ k: 'made', env, open: from, what: 'XML' });
      }
      const named = first !== undefined && !isMessage(first) && s.defines(first);
      return unknown('built_at_run_time', named ? first : undefined, trail);
    };
    const first = s.toks[from];
    if (to === from + 1) {
      if (first?.t === 'str' || first?.t === 'num') return props.length > 0 ? lost() : one(first.v);
      if (first?.t !== 'id') return lost();
      if (first.v === 'null' || first.v === 'undefined') return one('');
      return this.variable(env, first.v, from, props, trail, mode);
    }
    if (s.is(from, '{') && s.match[from] === to - 1) {
      const wanted = props[0];
      if (wanted === undefined) return lost();
      for (const [a, b] of s.split(from + 1, to - 1, ',', this.budget)) {
        const key = s.toks[a];
        if ((key?.t === 'id' || key?.t === 'str') && key.v === wanted && s.is(a + 1, ':')) {
          return one({ k: 'ref', env, from: a + 2, to: b, props: props.slice(1), trail });
        }
      }
      return unknown('variable_not_found', wanted, trail);
    }
    if (s.is(to - 1, ')')) {
      const open = s.match[to - 1] ?? -1;
      const name = s.id(open - 1);
      if (open <= from || name === undefined) return lost();
      const args = s.args(open, this.budget);
      const made = (what: string): Alternative[] => one({ k: 'made', env, open, what });
      if (s.id(from) === 'new' && s.path(from + 1, open) !== undefined) {
        const cls = this.className(env, from + 1, open) ?? name;
        if (mode === 'thing' || mode === 'origin') return made(cls);
        if (cls === 'StringBuilder' || cls === 'StringBuffer') {
          // new StringBuilder(80): a size, not a text.
          const [range] = args;
          const size = range !== undefined && s.toks[range[0]]?.t === 'num';
          return range === undefined || size ? one('') : one(arg(range));
        }
        if (cls === 'InetSocketAddress' && args.length === 2) {
          return one(arg(args[0]), PART, arg(args[1]));
        }
        // new SmbFile(address, login): the login is not looked at. (folder, name) is another form.
        const [folder] = args;
        const inFolder =
          cls === 'File' ||
          (cls === 'SmbFile' &&
            folder !== undefined &&
            this.things(this.ref(env, folder, trail)).made.some((m) => m.what === 'SmbFile'));
        if (inFolder && args.length === 2) return one(arg(args[0]), '/', arg(args[1]));
        if (cls === 'URL' && args.length > 1) return one(...urlOf(args.map(arg)));
        if (SAME_VALUE_CLASSES.has(cls) && args.length > 0) return one(arg(args[0]));
        return lost();
      }
      if (open - 1 === from) {
        const map = own(MAP_CALLS, name);
        if ((map !== undefined || name === '$') && !s.defines(name)) {
          return args.length === 1 ? this.mapRead(env, map, args[0], open, trail) : lost();
        }
        if (mode === 'address' && namesLogin(name)) return unknown('not_shown', name);
        const found = this.functions(env, name, false);
        if (found.length > 0) return this.given(env, open, found, props, trail, name);
        if (SAME_VALUE_CALLS.has(name) && args.length > 0) return one(arg(args[0]));
        return lost();
      }
      if (!s.is(open - 2, '.')) return lost();
      const receiver: Range = [from, open - 2];
      const holder = s.path(...receiver);
      const map = holder?.length === 1 ? own(MAP_OBJECTS, holder[0]) : undefined;
      if (map !== undefined && !s.defines(holder?.[0] ?? '')) {
        return name === 'get' && args.length > 0
          ? this.mapRead(env, map, args[0], open, trail)
          : lost();
      }
      const cls = holder === undefined ? undefined : this.className(env, ...receiver);
      if (mode === 'thing' && cls === 'URI' && name === 'create') return made('URI');
      if (SAME_VALUE_STATIC.has(`${cls}.${name}`)) return one(arg(args[0]));
      const isPath = (cls === 'Paths' && name === 'get') || (cls === 'Path' && name === 'of');
      if (isPath && mode !== 'origin') {
        return one(...args.flatMap((range, i) => (i === 0 ? [arg(range)] : ['/', arg(range)])));
      }
      if (mode === 'thing' || mode === 'origin') {
        if (cls === 'DriverManager' && name === 'getConnection') return made('DriverManager');
        if (cls === 'SocketChannel' && name === 'open') return made('Socket');
        if (MAKES.has(name) && (name !== 'getSession' || this.isSsh(env, receiver, trail))) {
          return made(name);
        }
        if (SAME_THING.has(name)) return one({ k: 'ref', env, from, to: open - 2, props, trail });
      }
      const methods = this.functions(env, name, true);
      if (mode === 'address' && namesLogin(name)) return unknown('not_shown', name);
      if (methods.length > 0) return this.given(env, open, methods, props, trail, name);
      if (SAME_VALUE.has(name) && args.length === 0) {
        return one({ k: 'ref', env, from, to: open - 2, props, trail });
      }
      if (name === 'concat' && args.length === 1) {
        return one({ k: 'ref', env, from, to: open - 2, props: [], trail }, arg(args[0]));
      }
      if (mode === 'origin') {
        // What a method of a known class gives, and what a method of a known thing gives.
        const names = s.path(...receiver) ?? [];
        const type = cls !== undefined && /^[A-Z]/.test(cls) ? cls : names.find(isType);
        if (type !== undefined && !s.defines(names[0] ?? '')) return made(type);
        return one({ k: 'ref', env, from, to: open - 2, props: [], trail });
      }
      if (cls !== undefined && mode === 'thing' && hasList(cls)) return made(cls);
      if (name === 'join' && s.is(from, '[') && s.match[from] === open - 3) {
        const [range] = args;
        const between = range === undefined ? ',' : s.toks[range[0]];
        const text = typeof between === 'string' ? between : between?.t === 'str' ? between.v : ' ';
        return one(
          ...s
            .split(from + 1, open - 3, ',', this.budget)
            .flatMap((item, i) => (i === 0 ? [arg(item)] : [text, arg(item)])),
        );
      }
      return lost();
    }
    const last = s.id(to - 1);
    if (last !== undefined && s.is(to - 2, '.')) {
      const root = s.id(from);
      if (isMessage(root) && !(mode === 'origin' && s.defines(root ?? ''))) return lost();
      const names = s.path(from, to);
      if (names !== undefined && s.assigns.has(names.join('.'))) {
        return this.variable(env, names.join('.'), from, props, trail, mode);
      }
      return one({ k: 'ref', env, from, to: to - 2, props: [last, ...props], trail });
    }
    return lost();
  }

  /** `jsch.getSession(user, host, port)`: of another class the second may be a password. */
  isSsh(env: Env, receiver: Range, trail: Trail | null = null): boolean {
    return this.things(this.ref(env, receiver, trail)).made.some((one) => one.what === 'JSch');
  }

  /** The last name of a class, through a short name the script gave it. */
  className(env: Env, from: number, to: number): string | undefined {
    let s = env.unit.script;
    let names = s.path(from, to);
    let unit = env.unit;
    for (let guard = 0; guard < 4 && names?.length === 1; guard += 1) {
      const name = names[0] as string;
      let given: Assign | undefined;
      for (const other of [unit, ...unit.group, ...(guard === 0 ? this.templates : [])]) {
        const list = other.script.assigns.get(name);
        if (list === undefined) continue;
        if (list.length > 1) return undefined;
        given = list[0];
        s = other.script;
        unit = other;
        break;
      }
      if (given === undefined) {
        // A function or a variable of the script under the name of a class is not that class.
        return s.defines(name) || s.funcs.some((func) => !func.method && func.names.includes(name))
          ? undefined
          : name;
      }
      names = s.path(given.from, given.to);
    }
    return names?.at(-1);
  }

  /** What a function gives back. */
  private given(
    env: Env,
    open: number,
    found: { unit: Unit; func: Func }[],
    props: readonly string[],
    trail: Trail | null,
    name: string,
  ): Alternative[] {
    const out: Alternative[] = [];
    for (const { unit, func } of found) {
      const inside = this.callEnv(env, open, unit, func);
      const next =
        inside === undefined || inside.depth > RESOLVE_LIMITS.maxCalls
          ? undefined
          : this.follow(trail, `f${inside.id}`, undefined);
      if (inside === undefined || next === undefined) {
        out.push(...unknown('built_at_run_time', undefined, trail));
        continue;
      }
      for (const [from, to] of unit.script.returns(func, this.budget)) {
        out.push({
          segs: [{ k: 'ref', env: inside, from, to, props, trail: next }],
          away: unit.template !== undefined,
        });
      }
    }
    return out.length > 0 ? out : unknown('built_at_run_time', name, trail);
  }

  private variable(
    env: Env,
    name: string,
    at: number,
    props: readonly string[],
    trail: Trail | null,
    mode: Mode,
  ): Alternative[] {
    const s = env.unit.script;
    if (mode === 'address' && namesLogin([name, ...props].join('.'))) {
      return unknown('not_shown', [name, ...props].join('.'));
    }
    const base = name.split('.', 1)[0] as string;
    const scope = s.scopeOf(base, at, this.budget);
    // Where the call stands in the function the name belongs to.
    let position: number | undefined;
    for (let e: Env | undefined = env, p = at; e !== undefined;) {
      if (e.unit === env.unit && s.funcOf[p] === scope) {
        position = p;
        break;
      }
      if (e.caller === null) break;
      p = e.caller.at;
      e = e.caller.env;
    }
    const all = (s.assigns.get(name) ?? []).filter((a) => {
      this.budget.spend();
      return s.scopeOf(base, a.at, this.budget) === scope;
    });
    const { found, final } = this.values(env, name, all, scope, position, props, trail, mode);
    if (final) return found;

    const func = scope >= 0 ? s.funcs[scope] : undefined;
    if (func?.params.includes(base) === true && name === base) {
      // The argument the function was called with.
      let e: Env | undefined = env;
      while (e !== undefined && !(e.unit === env.unit && e.func === func)) e = e.caller?.env;
      const bound = e?.binds.get(name);
      const next = this.follow(trail, `p${e?.id}:${name}`, undefined);
      if (
        e?.caller !== null &&
        e?.caller !== undefined &&
        bound !== undefined &&
        next !== undefined
      ) {
        const [from, to] = bound;
        found.push({
          segs: [{ k: 'ref', env: e.caller.env, from, to, props, trail: next }],
          away: false,
        });
      } else if (found.length === 0) return unknown('variable_not_found', name);
      return found;
    }
    if (found.length > 0) return found;
    if (scope >= 0 || (s.defines(name) && all.length > 0))
      return unknown('variable_not_found', name);

    // The steps before it in the same script of the engine, then the templates.
    const places =
      env.unit.template === undefined
        ? env.unit.group.slice(0, env.unit.group.indexOf(env.unit)).filter((unit) => unit.on)
        : [];
    const elsewhere: Alternative[] = [];
    for (const unit of [...places.toReversed(), ...this.templates]) {
      const list = (unit.script.assigns.get(name) ?? []).filter(
        (a) => unit.script.scopeOf(base, a.at, this.budget) === -1,
      );
      if (list.length === 0 || unit === env.unit) continue;
      const there = this.rootEnv(unit);
      const n = unit.script.n;
      const more = this.values(there, name, list, -1, n, props, trail, mode);
      elsewhere.push(...more.found.map((a) => ({ ...a, away: true })));
      if (more.final) break;
    }
    if (elsewhere.length > 0) return elsewhere;
    if (mode === 'origin' && isMessage(base)) {
      return [{ segs: [{ k: 'made', env, open: at, what: 'XML' }], away: false }];
    }
    if (isMessage(base) || ENGINE_NAMES.has(base)) {
      return unknown('built_at_run_time', undefined, trail);
    }
    return anything(unknown('variable_not_found', name));
  }

  /** The values the assignments give a name at one place, the latest first. */
  private values(
    env: Env,
    name: string,
    all: readonly Assign[],
    scope: number,
    position: number | undefined,
    props: readonly string[],
    trail: Trail | null,
    mode: Mode,
  ): { found: Alternative[]; final: boolean } {
    const s = env.unit.script;
    const found: Alternative[] = [];
    const empty: Alternative[] = [];
    const inLoop = position === undefined ? 0 : s.loopEnd(position, this.budget);
    let final = false;
    for (let i = all.length - 1; i >= 0 && !final; i -= 1) {
      const a = all[i] as Assign;
      this.budget.spend(2);
      const before = position === undefined || a.at < position;
      if (!before && a.at >= inLoop) continue;
      // name = name || 'x': the value it is making.
      if (position !== undefined && a.from <= position && position < a.to) continue;
      const always =
        before &&
        position !== undefined &&
        (s.funcOf[a.at] ?? -1) === scope &&
        s.always(a.at, position);
      const next = this.follow(trail, `a${env.id}:${a.at}`, name);
      if (next === undefined || a.op === 'other') {
        const far = next === undefined && (trail?.depth ?? 0) >= RESOLVE_LIMITS.maxDepth;
        found.push(...unknown(far ? 'not_read' : 'built_at_run_time', name));
      } else if (a.op === 'add') {
        const sofar: Var = { k: 'var', env, name, at: a.at, props, trail: next };
        found.push({ segs: [sofar, { ...this.ref(env, [a.from, a.to], next) }], away: false });
        // In a text of SQL a part that is added in some cases is read as if it always were:
        // the tables without it are among those with it.
        if (mode === 'text' && before) final = true;
      } else {
        const alone = a.to === a.from + 1 ? s.toks[a.from] : undefined;
        const nothing =
          (alone?.t === 'str' && alone.v === '') ||
          (alone?.t === 'id' && (alone.v === 'null' || alone.v === 'undefined'));
        (nothing ? empty : found).push({
          segs: [{ ...this.ref(env, [a.from, a.to], next), props }],
          away: false,
        });
      }
      if (always) final = true;
    }
    // var host = ''; if (...) host = 'a': the empty text is no address.
    return {
      found: found.length > 0 ? found : empty,
      final: final || (found.length === 0 && empty.length > 0),
    };
  }

  // --- Maps ----------------------------------------------------------------------------

  private mapRead(
    env: Env,
    map: MapName | undefined,
    range: Range | undefined,
    at: number,
    trail: Trail | null,
  ): Alternative[] {
    const key = range === undefined ? undefined : env.unit.script.toks[range[0]];
    if (range === undefined || range[1] !== range[0] + 1 || key?.t !== 'str') {
      return unknown('built_at_run_time', undefined, trail);
    }
    return [{ segs: [{ k: 'map', env, map, key: key.v, at, trail }], away: false }];
  }

  /** `${key}` in a field of a connector. */
  field(env: Env, key: string): Seg {
    return { k: 'map', env, map: undefined, key, at: 0, trail: null };
  }

  private mapValue(read: MapRead): Alternative[] {
    const { env, map, key, at, trail } = read;
    const reader = env.root;
    const here = env.unit;
    const found: Alternative[] = [];
    const writes = (this.writes.get(key) ?? []).filter((w) => {
      this.budget.spend();
      if (map !== undefined && w.map !== map) return false;
      if (w.map === 'connector' && w.unit.place.connector !== reader.place.connector) return false;
      if (w.unit === here) return true;
      if (!w.unit.on) return false;
      const lasting = w.map === 'global' || w.map === 'globalChannel';
      return lasting || w.unit.template !== undefined || w.unit.rank < reader.rank;
    });
    for (const w of writes.toReversed()) {
      const s = w.unit.script;
      const same = w.unit === here && s.funcOf[w.at] === s.funcOf[at];
      if (same && w.at >= at) continue;
      const next = this.follow(trail, `m${w.unit.rank}:${w.at}:${w.from}`, key);
      if (next === undefined) {
        if ((trail?.depth ?? 0) < RESOLVE_LIMITS.maxDepth) continue;
        return unknown('not_read', key);
      }
      found.push({
        segs: [this.ref(this.rootEnv(w.unit), [w.from, w.to], next)],
        away: w.unit !== here,
      });
      const lasting = w.map === 'global' || w.map === 'globalChannel';
      const connector = w.unit.place.connector;
      if (!w.final) continue;
      if (same ? s.always(w.at, at) : !lasting && w.unit !== here && s.regionOf[w.at] === -1) {
        // Another destination may run beside this one: its value does not replace the source's.
        const orderly = !connector || connector === reader.place.connector;
        if (same || (orderly && w.unit.template === undefined && s.funcOf[w.at] === -1)) break;
      }
    }
    if (found.length > 0) return found;
    if (map === undefined || map === 'configuration') {
      return [{ segs: [{ k: 'cfg', key }], away: false }];
    }
    return anything(unknown(map === 'source' ? 'built_at_run_time' : 'variable_not_found', key));
  }

  // --- What the calls ask for ----------------------------------------------------------

  /** The addresses a value can be, each read by the shape. */
  solve(segs: readonly Seg[], shape: ShapeReader): Solution[] {
    const waiting: Alternative[] = [{ segs: [...segs], away: false }];
    const done = new Map<string, Solution & { away: boolean; empty: boolean }>();
    let taken = 0;
    let more = false;
    while (waiting.length > 0) {
      const item = waiting.shift() as Alternative;
      const holes: number[] = [];
      let text = '';
      item.segs.forEach((seg, i) => {
        if (typeof seg === 'string') text += seg.replace(/[\ue000-\uf8ff]/g, '\ufffd');
        else {
          text += holeChar(holes.length);
          holes.push(i);
        }
      });
      this.budget.spend(1 + (text.length >> 2) + item.segs.length);
      const at = (hole: string): number => holes[holeIndex(hole)] ?? 0;
      const read =
        text.length > RESOLVE_LIMITS.maxAddressChars
          ? { parts: {}, miss: { reason: 'not_read' as const } }
          : shape(
              text,
              (hole, script) => {
                const seg = item.segs[at(hole)];
                if (seg === undefined || typeof seg === 'string') return false;
                if (seg.k === 'cfg') return !script;
                return seg.k === 'ref' || seg.k === 'var' || seg.k === 'map';
              },
              item.mapped,
            );
      if ('need' in read) {
        const index = at(read.need);
        const asked = item.segs[index] as Seg;
        const values = this.expand(asked, 'address');
        const isMapped = typeof asked === 'object' && asked.k === 'cfg';
        for (const value of values) {
          if (taken + waiting.length >= RESOLVE_LIMITS.maxValues) {
            more = true;
            this.dropped += 1;
            continue;
          }
          waiting.push({
            segs: joined([
              ...item.segs.slice(0, index),
              ...value.segs,
              ...item.segs.slice(index + 1),
            ]),
            away: item.away || value.away,
            mapped: [
              ...(item.mapped ?? []),
              ...(isMapped ? value.segs.filter((seg) => typeof seg === 'string') : []),
            ],
          });
        }
        continue;
      }
      taken += 1;
      let reason: NotKnownReason | undefined;
      let variable: string | undefined;
      if (read.miss !== undefined) {
        if ('reason' in read.miss) reason = read.miss.reason;
        else {
          const seg = item.segs[at(read.miss.hole)];
          if (typeof seg === 'object' && seg.k === 'unk') {
            reason = seg.reason;
            variable = seg.name;
          } else {
            reason = 'not_read';
            if (typeof seg === 'object' && seg.k === 'cfg') variable = seg.key;
          }
        }
      }
      const key = JSON.stringify([Object.entries(read.parts).sort(), reason, variable]);
      const known = done.get(key);
      if (known !== undefined) {
        known.away &&= item.away;
        continue;
      }
      done.set(key, {
        parts: read.parts,
        sure: 'found',
        oneOf: false,
        ...(reason === undefined ? {} : { reason }),
        ...(variable === undefined ? {} : { variable }),
        ...('intoTable' in read ? { intoTable: true } : {}),
        ...('product' in read ? { product: read.product } : {}),
        away: item.away,
        empty: text === '',
      });
    }
    let all = [...done.values()];
    if (all.length > 1) all = all.filter((one) => !one.empty);
    // More values than were looked at: what is left out can be another one.
    const several = more || all.length > 1;
    return all.map(({ away, empty, ...one }) => ({
      ...one,
      sure: one.reason !== undefined ? 'not_known' : away || several || empty ? 'likely' : 'found',
      oneOf: several,
    }));
  }

  /** The texts a SQL argument can be. A value inside quotes is not looked at. */
  texts(ref: Ref): { texts: string[]; more: boolean } {
    interface State {
      rest: Seg[];
      out: string[];
      mode: '' | "'" | '"' | '--' | '/*';
    }
    const waiting: State[] = [{ rest: [ref], out: [], mode: '' }];
    const done: string[] = [];
    let left = false;
    while (waiting.length > 0) {
      const state = waiting.pop() as State;
      for (let seg = state.rest.pop(); seg !== undefined; seg = state.rest.pop()) {
        if (typeof seg === 'string') {
          this.budget.spend(1 + (seg.length >> 2));
          state.out.push(seg.replace(/[\ue000-\uf8ff]/g, '\ufffd'));
          state.mode = quoteAfter(seg, state.mode);
          continue;
        }
        if (state.mode !== '' || seg.k === 'unk' || seg.k === 'made') {
          state.out.push(holeChar(0));
          continue;
        }
        // A whole statement may be called loginSql; a piece of one that is a key stays out.
        const called = seg.k === 'var' ? seg.name : seg.k === 'ref' ? nameIn(seg) : seg.key;
        if (state.out.length > 0 && called !== undefined && namesLogin(called)) {
          state.out.push(holeChar(0));
          continue;
        }
        const [first, ...more] = this.expand(seg, 'text');
        for (const value of more) {
          if (done.length + waiting.length + 1 >= RESOLVE_LIMITS.maxValues) {
            left = true;
            this.dropped += 1;
            continue;
          }
          this.budget.spend(state.rest.length + state.out.length);
          waiting.push({
            rest: [...state.rest, ...value.segs.toReversed()],
            out: [...state.out],
            mode: state.mode,
          });
        }
        if (first !== undefined) state.rest.push(...first.segs.toReversed());
      }
      done.push(state.out.join(''));
    }
    return { texts: done, more: left };
  }

  /**
   * The kinds of thing a value can be: classes, or the calls that made it. `undefined`: it can
   * be something nobody here knows. A text and a number are no thing.
   */
  origin(ref: Ref): Set<string> | undefined {
    const waiting: Seg[] = [ref];
    const kinds = new Set<string>();
    for (let guard = 0; waiting.length > 0; guard += 1) {
      const seg = waiting.pop() as Seg;
      if (typeof seg === 'string') continue;
      if (seg.k === 'made') kinds.add(seg.what);
      else if (seg.k === 'unk' || seg.k === 'cfg' || guard > 64) return undefined;
      else {
        for (const value of this.expand(seg, 'origin')) {
          // Pieces that are joined make a text.
          if (value.segs.length === 1) waiting.push(value.segs[0] as Seg);
        }
      }
    }
    return kinds;
  }

  /** The calls that made the thing a value is, and the name when nothing tells. */
  things(ref: Ref): { made: Made[]; lost: Unknown | undefined; away: boolean } {
    const waiting: Alternative[] = [{ segs: [ref], away: false }];
    const made = new Map<string, Made>();
    let lost: Unknown | undefined;
    let away = false;
    for (let guard = 0; waiting.length > 0 && guard < 256; guard += 1) {
      const { segs, away: far } = waiting.pop() as Alternative;
      const [seg] = segs;
      if (segs.length !== 1 || seg === undefined || typeof seg === 'string') continue;
      if (seg.k === 'made') {
        made.set(`${seg.env.id}:${seg.open}`, seg);
        away ||= far;
      } else if (seg.k === 'unk') lost ??= seg;
      else if (seg.k === 'cfg') {
        lost ??= { k: 'unk', reason: 'variable_not_found', name: seg.key, any: true };
      } else {
        for (const value of this.expand(seg, 'thing')) {
          waiting.push({ segs: value.segs, away: far || value.away });
        }
      }
    }
    // Not all of it was looked at.
    if (waiting.length > 0) lost ??= { k: 'unk', reason: 'not_read', name: undefined };
    return { made: [...made.values()], lost, away };
  }
}

/** Names the engine gives a script; their value is only known there. */
const ENGINE_NAMES = new Set([
  ...['channelId', 'channelName', 'destinationSet', 'responseStatus', 'responseStatusMessage'],
  ...['responseErrorMessage', 'phase', 'template', 'arguments', 'resultMap', 'logger', 'console'],
  ...['alerts', 'router', 'replacer', 'channelMap', 'connectorMap', 'responseMap', 'sourceMap'],
  ...['globalMap', 'globalChannelMap', 'configurationMap', 'version', 'messageLog', 'Packages'],
  ...['contextFactory', 'JSON', 'Math'],
]);
const anything = (list: Alternative[]): Alternative[] =>
  list.map((one) => ({
    ...one,
    segs: one.segs.map((seg) =>
      typeof seg === 'object' && seg.k === 'unk' ? { ...seg, any: true as const } : seg,
    ),
  }));
const isType = (name: string): boolean => /^[A-Z]/.test(name) && name !== 'Packages';
const isMessage = (name: string | undefined): boolean =>
  name !== undefined && (MESSAGE_NAMES.has(name) || name === MESSAGE_OBJECT);

function urlOf(args: Seg[]): Seg[] {
  const [a, b, c, d] = args as [Seg, Seg, Seg?, Seg?];
  if (d !== undefined && c !== undefined) return [a, '://', b, ':', c, d];
  if (c !== undefined) return [a, '://', b, c];
  // new URL(base, relative): how the two are joined is not worked out.
  return [a, '/', { k: 'unk', reason: 'not_read', name: undefined }];
}

/** The name or the key a piece of a script is, when it is only that. */
function nameIn({ env, from, to }: Ref): string | undefined {
  const s = env.unit.script;
  if (to === from + 1) return s.id(from);
  if (s.is(to - 1, ')')) {
    const key = s.toks[to - 2];
    const name = s.id((s.match[to - 1] ?? 0) - 1);
    return key?.t === 'str' && key.v !== '' ? key.v : name;
  }
  return s.is(to - 2, '.') ? s.path(from, to)?.join('.') : undefined;
}

function joined(segs: Seg[]): Seg[] {
  const out: Seg[] = [];
  for (const seg of segs) {
    const last = out.at(-1);
    if (typeof seg === 'string' && typeof last === 'string') out[out.length - 1] = last + seg;
    else out.push(seg);
  }
  return out;
}

/** Inside which quote or comment of SQL the text ends. */
function quoteAfter(
  text: string,
  mode: '' | "'" | '"' | '--' | '/*',
): '' | "'" | '"' | '--' | '/*' {
  let now = mode;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (now === '') {
      if (ch === "'" || ch === '"') now = ch;
      else if (ch === '-' && text[i + 1] === '-') now = '--';
      else if (ch === '/' && text[i + 1] === '*') {
        now = '/*';
        i += 1;
      }
    } else if (now === '--') {
      if (ch === '\n') now = '';
    } else if (now === '/*') {
      if (ch === '*' && text[i + 1] === '/') {
        now = '';
        i += 1;
      }
    } else if (ch === now) now = '';
  }
  return now;
}
