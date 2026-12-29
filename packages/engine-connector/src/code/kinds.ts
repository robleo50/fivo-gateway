import {
  CONTAINER_CLASSES,
  PLAIN_CLASSES,
  PLAIN_RESULTS,
  SOURCE_MAP_KEYS,
  isKnownClass,
} from './classes';
import { JS_ERRORS, JS_PLAIN, givenBy } from './methods';
import { MAP_CALLS, MAP_OBJECTS, RESOLVE_LIMITS } from './resolve';
import type { Env, MapName, MapWrite, Resolver, Unit } from './resolve';
import type { Assign, Budget, Func, Range } from './structure';

// What kind of thing a value of a script is (M35, gate B). The question is asked before a call
// counts as one that touches nothing outside: `c.put(x)` does nothing on a list and sends on a
// client. The answer is closed: a set of kinds only when every value that can stand there was
// followed to where it is made, and otherwise "not known". It never says what the value is.

/**
 * `mixed`: a list or an object written out with something in it that is not plain. `plain`: text, numbers, dates, XML, and what JSON.parse gives: whatever is taken out of it is
 * plain too. `text` and `given` are plain as well, and say who can put a member into it. `text`: text,
 * a number or a boolean of JavaScript or Java, a date of Java: nobody, only a prototype changes
 * its methods. `given`: what JavaScript has of its own (JSON, Math, a new Date) and `given:msg`,
 * `given:tmp`: the message, which can be JSON; only a script that stores into that very thing. The
 * keys that were walked stand behind it: `given:msg|PID|PID.3`, `*` for a key that is not known
 * and `#` for a number. XML is `text`: a function that is stored into it becomes a text. Of `plain` alone (out of JSON.parse) nobody
 * can say it. `object`, `list`: made by the script; what it holds is looked at. `map:...`: a map
 * of the engine. `engine:...`: an object of the engine. `func`: a function of the script.
 * `own`: made by a function of the script. Anything else is the name of a class.
 */
export type Kind = string;
type Kinds = ReadonlySet<Kind> | undefined;

const PLAIN: ReadonlySet<Kind> = new Set(['plain']);
const TEXT: ReadonlySet<Kind> = new Set(['text']);
const THINGS_GIVEN: ReadonlySet<Kind> = new Set(['given']);
const isGiven = (kind: Kind): boolean => kind.startsWith('given');
const isPlainKind = (kind: Kind): boolean => kind === 'plain' || kind === 'text' || isGiven(kind);
/** A part of a thing: the way to it, each key once. */
function partOf(kind: Kind, key: string): Kind {
  const way = kind.split('|');
  const step = key.includes('|') || key.length > 64 ? '*' : key;
  if (way.length > 12) return 'plain';
  return way.includes(step, 1) ? kind : `${kind}|${step}`;
}
const NONE: ReadonlySet<Kind> = new Set();
const has = (table: object, name: string): boolean => Object.hasOwn(table, name);

/** What the engine's own functions give. */
const PLAIN_CALLS = new Set([
  ...['String', 'Number', 'Boolean', 'Date', 'XML', 'XMLList', 'QName', 'Namespace', 'RegExp'],
  ...['parseInt', 'parseFloat', 'isNaN', 'isFinite', 'encodeURIComponent', 'decodeURIComponent'],
  ...['encodeURI', 'decodeURI', 'escape', 'unescape', 'createSegment', 'createSegmentAfter'],
  ...['getArrayOrXmlLength', 'getAttachments', 'getAttachment', 'getAttachmentIds', 'isXMLName'],
  ...['addAttachment', 'updateAttachment', 'newStringOrUndefined', 'newBooleanOrUndefined'],
  ...['newNumberOrUndefined', 'validate', 'Symbol', 'Error', 'TypeError'],
]);
/** Of these: the ones that give a text, a number or a boolean, and the ones that give XML. */
const TEXT_CALLS = new Set([
  ...['String', 'Number', 'Boolean', 'Date', 'parseInt', 'parseFloat', 'isNaN', 'isFinite'],
  ...['encodeURIComponent', 'decodeURIComponent', 'encodeURI', 'decodeURI', 'escape', 'unescape'],
  ...['getArrayOrXmlLength', 'isXMLName'],
]);
const XML_CALLS = new Set(['XML', 'XMLList', 'createSegment', 'createSegmentAfter']);
/** Methods of a text, a number, a date or XML that give a text, a number or a boolean. */
const TEXT_METHODS = new Set([
  ...['toString', 'trim', 'trimStart', 'trimEnd', 'trimLeft', 'trimRight', 'strip', 'join'],
  ...['replace', 'replaceAll', 'replaceFirst', 'substring', 'substr', 'indexOf', 'lastIndexOf'],
  ...['charAt', 'charCodeAt', 'codePointAt', 'search', 'test', 'toUpperCase', 'toLowerCase'],
  ...['toLocaleUpperCase', 'toLocaleLowerCase', 'startsWith', 'endsWith', 'includes', 'contains'],
  ...['padStart', 'padEnd', 'repeat', 'equals', 'equalsIgnoreCase', 'isEmpty', 'isBlank'],
  ...['compareTo', 'compareToIgnoreCase', 'localeCompare', 'format', 'toFixed', 'toPrecision'],
  ...['toExponential', 'intValue', 'longValue', 'doubleValue', 'floatValue', 'booleanValue'],
  ...['shortValue', 'hashCode', 'fromCharCode', 'normalize', 'length', 'intern', 'isNaN'],
  ...['isFinite', 'isInteger', 'parseInt', 'parseFloat', 'parseLong', 'parseDouble'],
  ...['parseBoolean', 'toHexString', 'toBinaryString', 'isDigit', 'isLetter', 'isWhitespace'],
  ...['isLetterOrDigit', 'getNumericValue', 'abs', 'ceil', 'floor', 'round', 'max', 'min', 'pow'],
  ...['sqrt', 'random', 'trunc', 'sign', 'log', 'log10', 'exp', 'stringify', 'now', 'UTC'],
  ...['getTime', 'getFullYear', 'getMonth', 'getDate', 'getDay', 'getHours', 'getMinutes'],
  ...['getSeconds', 'getMilliseconds', 'getTimezoneOffset', 'getYear', 'getUTCDate'],
  ...['getUTCFullYear', 'getUTCMonth', 'getUTCHours', 'getUTCMinutes', 'getUTCSeconds'],
  ...['getUTCDay', 'toISOString', 'toLocaleString', 'toLocaleDateString', 'toLocaleTimeString'],
  ...['toDateString', 'toTimeString', 'toUTCString', 'toGMTString', 'before', 'after', 'isArray'],
  ...['hasOwnProperty', 'toXMLString', 'hasSimpleContent', 'hasComplexContent', 'nodeKind'],
  ...['childIndex', 'localName', 'toPlainString', 'signum'],
]);
/** Methods only XML has, or a number of Java: they give one again. */
const XML_METHODS = new Set([
  ...['child', 'children', 'elements', 'attribute', 'attributes', 'descendants', 'parent', 'text'],
  ...['appendChild', 'prependChild', 'copy', 'comments', 'insertChildAfter', 'insertChildBefore'],
  ...['setScale', 'add', 'subtract', 'multiply', 'divide', 'remainder', 'negate', 'scale'],
  ...['stripTrailingZeros', 'toBigInteger'],
]);
/** Methods that give a new thing of JavaScript, nobody else's, when a text is asked. */
const NEW_THINGS = new Set(['slice', 'concat', 'name', 'namespace']);
/** Of `JS_PLAIN`: the names that are classes of Java also when no package stands before them. */
const JAVA_PLAIN = new Set([
  ...['Integer', 'Long', 'Double', 'Float', 'Short', 'Byte', 'Character', 'BigDecimal'],
  ...['BigInteger'],
]);
/** Things of JavaScript: a script can put any member into one. `new Map()` can be one of them. */
const OPEN_KINDS = new Set([
  ...['plain', 'object', 'list', 'mixed', 'own', 'func', 'caught', 'Map', 'Set', 'Iterator'],
]);
/** Words a script needs to change what every text does, or to put a member in without `=`. */
const PROTOTYPE_WORDS = new Set([
  ...['prototype', '__proto__', '__parent__', 'constructor', 'defineProperty'],
  ...['defineProperties', 'setPrototypeOf', 'getPrototypeOf', '__defineGetter__'],
  ...['__defineSetter__'],
]);
const JS_CLASSES = new Set([
  ...['String', 'Number', 'Boolean', 'Object', 'Function', 'Array', 'Date', 'RegExp', 'Error'],
]);
/** Methods that put what they are given into a list of JavaScript. */
const PUSHES = new Set(['push', 'unshift', 'splice', 'fill']);
/** The engine's own functions that give an object of the engine. */
const CALL_GIVES: Readonly<Record<string, Kind>> = {
  addAttachment: 'Attachment',
  updateAttachment: 'Attachment',
  getAttachment: 'Attachment',
  getAttachments: 'ArrayList',
  getAttachmentIds: 'ArrayList',
};
/** Names the engine gives a script. */
const GIVEN: Readonly<Record<string, Kind>> = {
  ...{
    msg: 'given:msg',
    tmp: 'given:tmp',
    template: 'given:template',
    channelId: 'text',
    channelName: 'text',
  },
  ...{ responseStatus: 'plain', responseStatusMessage: 'plain', responseErrorMessage: 'plain' },
  ...{ phase: 'plain', version: 'plain', Math: 'given', JSON: 'given', NaN: 'text' },
  ...{ Infinity: 'text', undefined: 'text', null: 'text', true: 'text', false: 'text' },
  ...{ message: 'message', response: 'message', connectorMessage: 'message' },
  ...{ messageObject: 'message', reader: 'BufferedReader', logger: 'engine:logger' },
  ...{ alerts: 'engine:alerts', destinationSet: 'engine:destinationSet' },
  ...{ replacer: 'engine:replacer', console: 'engine:logger', router: 'engine:router' },
};
const ROOTS = new Set(['Packages', 'java', 'javax', 'org', 'com', 'net']);
/** Methods that give one of what the thing holds to the function they are given. */
const EACH = new Set([
  ...['forEach', 'map', 'filter', 'some', 'every', 'find', 'findIndex', 'flatMap', 'sort'],
]);
/** Methods that put what they are given into a thing. */
const STORES = new Set([
  ...['push', 'unshift', 'splice', 'add', 'addAll', 'addElement', 'put', 'putAll', 'putIfAbsent'],
  ...['set', 'insert', 'fill', 'offer', 'concat', 'addFirst', 'addLast', 'replace', 'assign'],
  ...['setElementAt', 'insertElementAt', 'of', 'asList', 'list', 'from', 'singletonList'],
  ...['singleton', 'singletonMap', 'nCopies', 'requireNonNull', 'ofNullable', 'merge', 'compute'],
  ...['orElse', 'getOrDefault', 'entry', 'map', 'reduce', 'collect', 'toArray'],
]);

/** Something that is not plain is stored; `joins`: a part of one given thing into another. */
interface StoreInto {
  into: ReadonlySet<string> | undefined;
  key: string;
  joins: boolean;
}
interface Trail {
  key: string;
  up: Trail | null;
  depth: number;
}

export class KindReader {
  /** The value was in a map, or in a name nobody here gives a value. */
  private strange = false;
  /** An object of the message is not plain now: `isData`. */
  private onlyData = false;
  private readonly storing = new Map<Unit, boolean>();
  private readonly storingData = new Map<Unit, boolean>();
  private readonly stored = new Map<Unit, Map<string, boolean>>();
  private readonly reaching = new Map<Unit, readonly StoreInto[]>();
  private readonly changing = new Map<Unit, { prototypes: boolean; names: boolean }>();

  constructor(
    private readonly resolver: Resolver,
    private readonly templates: readonly Unit[],
    private readonly writes: ReadonlyMap<string, readonly MapWrite[]>,
    /** Some script writes a map under a key that is worked out. */
    private readonly hasOpenWrites: () => boolean,
  ) {}

  private get budget(): Budget {
    return this.resolver.budget;
  }

  /** The kinds a value can be; undefined: something nobody here knows. */
  of(env: Env, range: Range): Kinds {
    this.strange = false;
    return this.value(env, range[0], range[1], null);
  }

  /**
   * Whether a value nobody knows comes from a map or from a name nobody gives a value: to read a
   * member of it can be a call as well (`client.data` is `client.getData()`).
   */
  isStrange(env: Env, range: Range): boolean {
    return this.of(env, range) === undefined && this.strange;
  }

  /** The value, or everything in it, is text, a number or the like. */
  isPlain(env: Env, range: Range): boolean {
    return this.plain(env, range[0], range[1], null);
  }

  /**
   * Plain, and no object of the engine in it either: every member of it can be read. The getters
   * of a message give its maps, and those hold anything.
   */
  isData(env: Env, range: Range): boolean {
    this.onlyData = true;
    try {
      return this.plain(env, range[0], range[1], null);
    } finally {
      this.onlyData = false;
    }
  }

  private lost(strange = false): undefined {
    this.strange ||= strange;
    return undefined;
  }

  private either(...all: Kinds[]): Kinds {
    const out = new Set<Kind>();
    for (const one of all) {
      if (one === undefined) return undefined;
      for (const kind of one) out.add(kind);
    }
    return out;
  }

  private follow(trail: Trail | null, key: string): Trail | 'again' | undefined {
    const depth = (trail?.depth ?? 0) + 1;
    this.budget.spend(1 + depth);
    if (depth > 60) return undefined;
    for (let t = trail; t !== null; t = t.up) if (t.key === key) return 'again';
    return { key, up: trail, depth };
  }

  /** Everything the value holds is plain: `[a, 'b']`, `{ a: 1 }`. */
  private plain(env: Env, from: number, to: number, trail: Trail | null): boolean {
    const s = env.unit.script;
    this.budget.spend(5);
    const next = this.follow(trail, `h${env.id}:${from}:${to}`);
    if (next === 'again') return true;
    if (next === undefined) return false;
    if ((s.is(from, '[') || s.is(from, '{')) && s.match[from] === to - 1) {
      if (to === from + 2) return true;
      const isObject = s.is(from, '{');
      return s.split(from + 1, to - 1, ',', this.budget).every(([a, b]) => {
        if (!isObject) return this.plain(env, a, b, next);
        return b <= a || (s.is(a + 1, ':') && this.plain(env, a + 2, b, next));
      });
    }
    const kinds = this.value(env, from, to, next);
    if (kinds === undefined) return false;
    for (const kind of kinds) {
      if (kind === 'message' && this.onlyData) return false;
      if (isPlainKind(kind) || kind === 'message' || PLAIN_CLASSES.has(kind)) continue;
      const holds = kind === 'list' || kind === 'object' || CONTAINER_CLASSES.has(kind);
      if (!holds || this.holdsStrange(env)) return false;
    }
    return true;
  }

  private value(env: Env, start: number, end: number, trail: Trail | null): Kinds {
    const s = env.unit.script;
    let from = start;
    let to = end;
    this.budget.spend(5);
    while (s.is(from, '(') && s.match[from] === to - 1) {
      this.budget.spend();
      if (s.toks[from + 1]?.xml === true) return TEXT;
      from += 1;
      to -= 1;
    }
    if (to <= from) return PLAIN;
    const next = this.follow(trail, `v${env.id}:${from}:${to}`);
    if (next === 'again') return NONE;
    if (next === undefined) return this.lost();
    const part = (a: number, b: number): Kinds => this.value(env, a, b, next);

    let set = -1;
    let ask = -1;
    let colon = -1;
    let or = -1;
    let and = -1;
    let comma = -1;
    let worked = false;
    for (let i = from; i < to; i += 1) {
      this.budget.spend();
      const tok = s.toks[i];
      if (tok === undefined) break;
      if (s.is(i, '=>')) return new Set(['func']);
      if (s.id(i) === 'function' && !s.is(i - 1, '.')) {
        const func = s.funcs.find((one) => one.start === i);
        if (i === from && func?.end === to) return new Set(['func']);
        return this.lost();
      }
      const partner = s.match[i] ?? -1;
      if (partner > i) {
        i = partner;
        continue;
      }
      if (tok.t === 'id' && !s.is(i - 1, '.')) {
        if (i > from && ['instanceof', 'in'].includes(tok.v)) worked = true;
        if (['typeof', 'void', 'delete'].includes(tok.v)) worked = true;
      }
      if (tok.t !== 'p' || tok.v === '.' || tok.v === '@') continue;
      if (tok.v === ',') comma = i;
      else if (tok.v === '=' && set < 0) set = i;
      else if (tok.v === '?' && ask < 0) ask = i;
      else if (tok.v === ':' && colon < 0) colon = i;
      else if (tok.v === '||') or = i;
      else if (tok.v === '&&') and = i;
      else if (ARITHMETIC.has(tok.v)) worked = true;
      else if (!'()[]{}:?=*'.includes(tok.v)) return this.lost();
      else if (tok.v === '*' && !s.is(i - 1, '.')) worked = true;
    }
    if (comma >= 0) return part(comma + 1, to);
    if (set > from) return part(set + 1, to);
    if (ask > from) {
      let nested = 0;
      for (let i = ask + 1; i < to; i += 1) {
        const partner = s.match[i] ?? -1;
        if (partner > i) i = partner;
        else if (s.is(i, '?')) nested += 1;
        else if (s.is(i, ':')) {
          if (nested === 0) return this.either(part(ask + 1, i), part(i + 1, to));
          nested -= 1;
        }
      }
      return this.lost();
    }
    if (or > from) return this.either(part(from, or), part(or + 1, to));
    // What stands before `&&` is the value only when it is nothing.
    if (and > from) return part(and + 1, to);
    if (worked) return TEXT;
    if (colon >= 0) return this.lost();
    return this.chain(env, from, to, next);
  }

  /** `a.b(c)[d].e`, from its first name on. */
  private chain(env: Env, from: number, to: number, trail: Trail): Kinds {
    const s = env.unit.script;
    const first = s.toks[from];
    let i = from + 1;
    let now: Kinds;
    let path: string | undefined;
    if (first === undefined) return this.lost();
    if (first.regex === true) now = THINGS_GIVEN;
    else if (first.t === 'str' || first.t === 'num') now = TEXT;
    else if (first.t === 'mark') now = THINGS_GIVEN;
    else if (s.is(from, '(')) {
      const close = s.match[from] ?? -1;
      if (close < from) return this.lost();
      if (s.is(close + 1, '(')) return this.lost();
      now = this.value(env, from, close + 1, trail);
      i = close + 1;
    } else if (s.is(from, '[')) {
      i = (s.match[from] ?? from) + 1;
      now = new Set([this.plain(env, from, i, trail) ? 'list' : 'mixed']);
    } else if (s.is(from, '{')) {
      const close = s.match[from] ?? from;
      i = close + 1;
      now = new Set([this.plain(env, from, i, trail) ? 'object' : 'mixed']);
      const name = s.is(i, '.') ? s.id(i + 1) : undefined;
      if (name !== undefined && !s.is(i + 2, '(')) {
        now = this.member(env, from, close, name, trail);
        i += 2;
      }
    } else if (first.t !== 'id') return this.lost();
    else if (first.v === 'new') {
      let open = from + 1;
      while (s.id(open) !== undefined && s.is(open + 1, '.')) open += 2;
      if (s.path(from + 1, open + 1) === undefined) return this.lost();
      const cls = this.resolver.className(env, from + 1, open + 1);
      const isCall = s.is(open + 1, '(');
      i = isCall ? (s.match[open + 1] ?? open + 1) + 1 : open + 1;
      if (cls === undefined) {
        const made = this.resolver.functions(env, s.id(open) ?? '', false).length > 0;
        if (!made) return this.lost();
        now = new Set(['own']);
      } else now = this.made(cls, ROOTS.has(s.id(from + 1) ?? ''));
    } else {
      const isClass = /^[A-Z]/.test(first.v) || ROOTS.has(first.v);
      if (isClass && !s.defines(first.v) && !has(GIVEN, first.v) && !s.is(i, '(')) {
        // java.util.Collections, Packages.java.util.Map.Entry, StringUtils
        let at = from;
        while (!/^[A-Z]/.test(at === from && ROOTS.has(first.v) ? '' : (s.id(at) ?? ''))) {
          if (!s.is(at + 1, '.') || s.id(at + 2) === undefined || at + 2 >= to) break;
          at += 2;
        }
        const name = s.id(at) ?? '';
        i = at + 1;
        if (!/^[A-Z]/.test(name)) return this.lost();
        // SENT, QUEUED
        if (/^[A-Z0-9_]+$/.test(name) && at === from && !isKnownClass(name)) now = PLAIN;
        else if (this.isOwn(env, name)) now = this.variable(env, name, from, trail);
        // java.lang.String(value)
        else if (s.is(i, '(')) {
          now = this.made(name, at > from);
          i = (s.match[i] ?? i) + 1;
        } else now = this.made(name, at > from);
      } else if (s.is(i, '(')) {
        now = this.call(env, first.v, i, trail);
        i = (s.match[i] ?? i) + 1;
      } else {
        path = first.v;
        // thing.a.b, when the script gives thing.a or thing.a.b a value.
        now = this.variable(env, first.v, from, trail);
      }
    }
    while (i < to) {
      this.budget.spend(2);
      if (s.is(i, '[') && (s.match[i] ?? -1) > i) {
        now = this.element(env, now, this.keyOf(env, i));
        path = undefined;
        i = (s.match[i] as number) + 1;
        continue;
      }
      if (!s.is(i, '.')) return this.lost();
      // msg..OBX, msg.@id, msg.*, msg.(a == b)
      if (s.is(i + 1, '.') || s.is(i + 1, '@') || s.is(i + 1, '*') || s.is(i + 1, '(')) {
        if (now === undefined || ![...now].every(isPlainKind)) return this.lost();
        const close = s.is(i + 1, '(') ? (s.match[i + 1] ?? i + 1) : i + 1;
        // Only XML can be asked so.
        now = TEXT;
        i = close + (s.id(close + 1) === undefined ? 1 : 2);
        if (s.is(i - 1, '@')) i += 1;
        path = undefined;
        continue;
      }
      const name = s.id(i + 1);
      if (name === undefined) return this.lost();
      if (s.is(i + 2, '(')) {
        now = this.method(env, now, name, i + 2, trail);
        i = (s.match[i + 2] ?? i + 2) + 1;
        path = undefined;
        continue;
      }
      const whole: string | undefined = path === undefined ? undefined : `${path}.${name}`;
      if (whole !== undefined && s.assigns.has(whole)) {
        const own = this.variable(env, whole, i, trail);
        now = now === undefined ? undefined : own;
      } else now = this.property(env, now, name, path, from, trail);
      path = whole;
      i += 2;
    }
    return now;
  }

  /** An instance of a class, or the class itself. `ofJava`: its package stands before it. */
  private made(cls: string, ofJava: boolean): Kinds {
    const isXml = cls === 'XML' || cls === 'XMLList';
    if (JS_PLAIN.has(cls)) return ofJava || isXml || JAVA_PLAIN.has(cls) ? TEXT : THINGS_GIVEN;
    if (cls === 'Object') return new Set(['object']);
    if (cls === 'Array') return new Set(['list']);
    return !isKnownClass(cls) ? this.lost() : new Set([cls]);
  }

  private isOwn(env: Env, name: string): boolean {
    return [env.unit, ...env.unit.group, ...env.root.group, ...this.templates].some((unit) =>
      unit.script.defines(name),
    );
  }

  /** What the script's code holds in its lists and objects is not all plain. */
  private holdsStrange(env: Env): boolean {
    return [...new Set([...env.unit.group, ...env.root.group, ...this.templates])].some((unit) =>
      this.storesStrange(unit),
    );
  }
  private storesStrange(unit: Unit): boolean {
    const storing = this.onlyData ? this.storingData : this.storing;
    const known = storing.get(unit);
    if (known !== undefined) return known;
    // While it is looked at, what comes out of a list is not known. For `isData` a list in a list
    // does not count by itself: what cannot be data without it is found where it is stored.
    storing.set(unit, !this.onlyData);
    const s = unit.script;
    const before = this.strange;
    let found = s.bad !== undefined;
    const env = this.resolver.rootEnv(unit);
    /** The function a place stands in, as if nobody told what it is called with. */
    const inside = (i: number): Env => {
      const func = s.funcs[s.funcOf[i] ?? -1];
      return func === undefined ? env : this.resolver.uncalledEnv(unit, func);
    };
    for (let i = 0; i < s.n && !found; i += 1) {
      this.budget.spend();
      if (s.is(i, '(')) {
        const name = s.id(i - 1);
        if (name === undefined) continue;
        const isNew = this.isNewOf(unit, i - 1);
        if (!isNew && !(STORES.has(name) && s.is(i - 2, '.'))) continue;
        // map.put('key', value) of a map of the engine is followed by its key.
        if (has(MAP_OBJECTS, s.id(i - 3) ?? '') && !s.is(i - 4, '.')) continue;
        for (const [a, b] of s.args(i, this.budget)) {
          if (s.id(a) === 'function' || s.is(a + 1, '=>')) continue;
          if (!this.plain(inside(i), a, b, null)) found = true;
        }
      } else if (s.is(i, '=') && s.is(i - 1, ']')) {
        const end = s.endOf(i + 1, this.budget);
        if (!this.plain(inside(i), i + 1, end, null)) found = true;
      }
    }
    if (!found) {
      for (const [name, list] of s.assigns) {
        if (!name.includes('.')) continue;
        for (const one of list) {
          if (one.how === 'plain' || one.how === 'call') continue;
          if (!this.plain(inside(one.at), one.from, one.to, null)) found = true;
        }
        if (found) break;
      }
    }
    this.strange = before;
    storing.set(unit, found);
    if (found && this.onlyData) this.stored.clear();
    return found;
  }
  private isNewOf(unit: Unit, last: number): boolean {
    const s = unit.script;
    let i = last;
    while (s.is(i - 1, '.') && s.id(i - 2) !== undefined) i -= 2;
    return s.id(i - 1) === 'new' && CONTAINER_CLASSES.has(s.id(last) ?? '');
  }

  /** The key between the bracket at `open` and its partner: a text, `#` for a number, `*`. */
  private keyOf(env: Env, open: number): string {
    const s = env.unit.script;
    const tok = s.match[open] === open + 2 ? s.toks[open + 1] : undefined;
    if (tok?.t === 'str') return tok.dyn === true ? '*' : tok.v;
    if (tok?.t === 'num') return '#';
    if (tok?.t !== 'id' || !s.defines(tok.v)) return '*';
    // for (var i = 0; ...; i++): a number, when it is given nothing else anywhere.
    for (const unit of this.inReach(env)) {
      const other = unit.script;
      if (other.funcs.some((func) => func.params.includes(tok.v))) return '*';
      for (const one of other.assigns.get(tok.v) ?? []) {
        this.budget.spend();
        const isCount = other.is(one.at, '++') || other.is(one.at, '--');
        const isNumber = one.how === 'value' && one.to === one.from + 1;
        if (!isCount && !(isNumber && other.toks[one.from]?.t === 'num')) return '*';
      }
    }
    return '#';
  }

  /** `thing[key]`, or one of what a thing holds. */
  private element(env: Env, kinds: Kinds, key = '*'): Kinds {
    if (kinds === undefined) return undefined;
    const out = new Set<Kind>();
    for (const kind of kinds) {
      if (kind === 'plain' || kind === 'message') out.add(kind);
      else if (kind === 'text') out.add('text');
      else if (isGiven(kind)) out.add(partOf(kind, key));
      else if (kind === 'list' || kind === 'object' || CONTAINER_CLASSES.has(kind)) {
        if (this.holdsStrange(env)) return this.lost();
        out.add('plain').add('list').add('object');
      } else if (kind.startsWith('map:')) return this.lost(true);
      else return this.lost();
    }
    return out;
  }

  private property(
    env: Env,
    kinds: Kinds,
    name: string,
    path: string | undefined,
    from: number,
    trail: Trail,
  ): Kinds {
    if (kinds === undefined) return undefined;
    const s = env.unit.script;
    const out: Kinds[] = [];
    for (const kind of kinds) {
      if ((kind === 'object' || kind === 'mixed') && path !== undefined && !path.includes('.')) {
        // The literals the name is given; what is stored under another key can be this one.
        const isOpen = s.computedStores.has(path) || s.memberStores.has(name);
        const literals = isOpen ? undefined : this.literals(env, path, from);
        if (literals === undefined) out.push(this.element(env, new Set([kind])));
        else for (const [a, b] of literals) out.push(this.member(env, a, b, name, trail));
      } else if (isPlainKind(kind) && path !== undefined && this.isStored(env, kind, path, name)) {
        return this.lost();
      } else if (name === 'length') out.push(kind === 'text' ? TEXT : PLAIN);
      else if (kind.startsWith('map:') || kind.startsWith('engine:') || kind === 'own') {
        return this.lost();
      } else if (CONTAINER_CLASSES.has(kind) || isPlainKind(kind) || kind === 'list') {
        out.push(this.element(env, new Set([kind]), name));
      } else if (kind === 'object') {
        out.push(this.element(env, new Set([kind])));
      } else out.push(new Set([kind]));
    }
    return this.either(...out);
  }

  /** Something that is not plain can have been put there after JSON.parse gave the thing. */
  private isStored(env: Env, kind: Kind, path: string, name: string): boolean {
    const s = env.unit.script;
    const base = path.split('.', 1)[0] as string;
    // A function that is stored into XML or a text becomes a text, or nothing.
    if (kind === 'text' || !(s.computedStores.has(base) || s.memberStores.has(name))) return false;
    if (!this.holdsStrange(env)) return false;
    return !isGiven(kind) || this.isPutInto(env, kind, (key) => key === '*' || key === name);
  }

  /** The object literals a name is given, when it is given nothing else. */
  private literals(env: Env, name: string, at: number): Range[] | undefined {
    const s = env.unit.script;
    const scope = s.scopeOf(name, at, this.budget);
    const out: Range[] = [];
    for (const one of s.assigns.get(name) ?? []) {
      this.budget.spend();
      if (s.scopeOf(name, one.at, this.budget) !== scope) continue;
      if (one.how !== 'value' || !s.is(one.from, '{') || s.match[one.from] !== one.to - 1) {
        return undefined;
      }
      out.push([one.from, one.to - 1]);
    }
    return out.length > 0 ? out : undefined;
  }
  /** The value of `name` in the object literal between two brackets. */
  private member(env: Env, open: number, close: number, name: string, trail: Trail): Kinds {
    const s = env.unit.script;
    if (close === open + 1) return PLAIN;
    let found: Kinds = PLAIN;
    for (const [a, b] of s.split(open + 1, close, ',', this.budget)) {
      if (b <= a) continue;
      const key = s.toks[a];
      // { name }, { get name() {} }, { ...other }
      if (!s.is(a + 1, ':') || key === undefined || key.t === 'p') return this.lost();
      if (key.v === name) found = this.value(env, a + 2, b, trail);
    }
    return found;
  }

  /**
   * What a method gives. The script's own function of that name first, then a member of that name
   * that some script in reach stores: that one is what is called, and nobody knows what it gives.
   * Only then the list of the thing's class (`methods.ts`); a method that is not on it gives
   * something nobody knows.
   */
  private method(env: Env, kinds: Kinds, name: string, open: number, trail: Trail): Kinds {
    const own = this.resolver.functions(env, name, true);
    if (own.length > 0) return this.given(env, open, own, trail);
    if (this.isReplaced(env, kinds, name)) return this.lost();
    // Of a thing nobody knows: text, a number or a list of texts, by the name of the method.
    if (kinds === undefined) {
      if (name === 'getClass') return new Set(['Class']);
      return PLAIN_RESULTS.has(name) ? PLAIN : undefined;
    }
    // Array.prototype.slice.call(arguments): `uses.ts` reads what is called.
    const isOfJs = [...kinds].every(
      (kind) => isPlainKind(kind) || kind === 'list' || kind === 'object',
    );
    if ((name === 'call' || name === 'apply') && isOfJs) return new Set(['list', 'plain']);
    const args = env.unit.script.args(open, this.budget).length;
    const out: Kinds[] = [];
    for (const kind of kinds) {
      const map =
        kind === 'message' ? /^get(Channel|Connector|Source|Response)Map$/.exec(name) : null;
      if (map !== null) {
        out.push(new Set([`map:${(map[1] as string).toLowerCase()}`]));
        continue;
      }
      if (kind.startsWith('map:') && name === 'get') {
        out.push(this.storedIn(env, kind.slice(4) as MapName, open, trail));
        continue;
      }
      const gives = givenBy(kind, name, args);
      if (gives === undefined || gives === '?') return this.lost(kind.startsWith('map:'));
      if (gives === 'plain') out.push(this.plainBy(kind, name));
      else if (gives === 'same') out.push(new Set([kind]));
      else if (gives === 'el') {
        // A part of it, itself, or a view of it.
        const isSame = SAME_CONTAINER.has(name);
        out.push(new Set([kind]), isSame ? NONE : this.element(env, new Set([kind])));
      } else out.push(new Set([gives]));
    }
    return this.either(...out);
  }

  /** What a method gives that its list calls plain: what can be put into it, besides. */
  private plainBy(kind: Kind, name: string): Kinds {
    // A method of Java gives a text, a number or a thing of Java.
    if (!isPlainKind(kind) || TEXT_METHODS.has(name)) return TEXT;
    if (XML_METHODS.has(name)) return TEXT;
    return kind === 'text' && NEW_THINGS.has(name) ? THINGS_GIVEN : PLAIN;
  }

  /**
   * What is called can be a member that a script in reach stored (`storesMember`), and not the
   * method of the thing. It cannot for an object of Java or of the engine: no script puts a member
   * into one. For a text only a prototype can; for the message, XML and JavaScript's own things
   * only a store into that very thing. For every other thing of JavaScript, and for one nobody
   * knows, any store counts.
   */
  isReplaced(env: Env, kinds: Kinds, name: string): boolean {
    if (!this.storesMember(env, name)) return false;
    if (kinds === undefined || kinds.size === 0) return true;
    for (const kind of kinds) {
      if (OPEN_KINDS.has(kind) || JS_ERRORS.has(kind)) return true;
    }
    const units = this.inReach(env);
    if (units.some((unit) => this.changes(unit).names)) return true;
    if (![...kinds].some(isPlainKind)) return false;
    if (units.some((unit) => this.changes(unit).prototypes)) return true;
    return [...kinds].filter(isGiven).some((kind) => {
      const way = kind.split('|').slice(1);
      const isMet = (key: string): boolean =>
        key === '*' || key === name || way.some((step) => step === key || step === '*');
      return this.isPutInto(env, kind, isMet);
    });
  }
  /** Something that is not plain is stored into this given thing, under a key that counts. */
  private isPutInto(env: Env, kind: Kind, counts: (key: string) => boolean): boolean {
    const [thing = ''] = kind.split('|', 1);
    const stores = this.inReach(env).flatMap((unit) => this.storesIntoGiven(unit));
    // tmp['PID'] = msg['PID']: of JSON it is one thing under two names.
    const isOne = stores.some((store) => store.joins);
    return stores.some(({ into, key, joins }) => {
      this.budget.spend();
      return !joins && (isOne || into === undefined || into.has(thing)) && counts(key);
    });
  }
  private inReach(env: Env): Unit[] {
    return [...new Set([env.unit, ...env.unit.group, ...env.root.group, ...this.templates])];
  }

  /**
   * `prototypes`: the script names something it could change every text by. A function written out
   * (`String.prototype.pad = function`) and `Array.prototype.slice.call(..)` change nothing here.
   * `names`: it holds `this`, and could give any name another value (`self[key] = thing`).
   */
  private changes(unit: Unit): { prototypes: boolean; names: boolean } {
    const known = this.changing.get(unit);
    if (known !== undefined) return known;
    const s = unit.script;
    const out = { prototypes: s.bad !== undefined, names: s.bad !== undefined };
    for (let i = 0; i < s.n; i += 1) {
      this.budget.spend();
      const tok = s.toks[i];
      if (tok === undefined) break;
      if (tok.t === 'id' || tok.t === 'str') {
        if (tok.t === 'id' && tok.v === 'this') {
          // '0' + this; this[key] = thing is `computedRoot`.
          const beside = [s.toks[i - 1], s.toks[i + 1]];
          const isAdded = beside.some((one) => one?.t === 'p' && ARITHMETIC.has(one.v));
          if (!s.is(i + 1, '.') && !s.is(i + 1, '[') && !isAdded) out.names = true;
        }
        if (PROTOTYPE_WORDS.has(tok.v)) {
          const isOne = tok.t === 'id' && tok.v === 'prototype' && s.is(i - 1, '.');
          const member = isOne && s.is(i + 1, '.') && s.id(i + 2) !== undefined;
          const called =
            s.is(i + 3, '.') && ['call', 'apply'].includes(s.id(i + 4) ?? '') && s.is(i + 5, '(');
          const written = s.is(i + 3, '=') && s.id(i + 4) === 'function';
          if (!member || !(called || written)) out.prototypes = true;
        } else if (tok.t === 'id' && JS_CLASSES.has(tok.v) && !s.is(i - 1, '.')) {
          // var S = String; String[key]
          const isUsed = s.is(i + 1, '.') || s.is(i + 1, '(') || s.is(i + 1, ':');
          if (!isUsed && !['new', 'instanceof'].includes(s.id(i - 1) ?? '')) out.prototypes = true;
        }
      } else if (s.is(i, '=') && s.is(i - 1, ']')) {
        // thing[a][b][c] = value: a and b can name the prototype.
        let steps = 0;
        for (let at = (s.match[i - 1] ?? 0) - 1; at > 0; at -= 1) {
          this.budget.spend();
          if (s.is(at, ']')) {
            const open = s.match[at] ?? at;
            const key = open === at - 2 ? s.toks[at - 1]?.t : undefined;
            if (key !== 'str' && key !== 'num') steps += 1;
            at = open;
          } else if (s.id(at) === undefined || !s.is(at - 1, '.')) break;
          else at -= 1;
        }
        if (steps >= 2) out.prototypes = true;
      }
    }
    this.changing.set(unit, out);
    return out;
  }

  /**
   * Where the script stores something that is not plain into a thing that can be the message or
   * one JavaScript has of its own: which of them (undefined: any), and under which key. What the
   * script made itself (`var o = {}`) is none of them.
   */
  private storesIntoGiven(unit: Unit): readonly StoreInto[] {
    const known = this.reaching.get(unit);
    if (known !== undefined) return known;
    // While it is looked at it does not count, as in `storesIn`.
    this.reaching.set(unit, []);
    const s = unit.script;
    const was = this.strange;
    const wasData = this.onlyData;
    this.onlyData = false;
    const root = this.resolver.rootEnv(unit);
    const inside = (i: number): Env => {
      const func = s.funcs[s.funcOf[i] ?? -1];
      return func === undefined ? root : this.resolver.uncalledEnv(unit, func);
    };
    /** A name nobody gives a value holds nothing to store into. */
    const isNothing = (from: number, to: number): boolean => {
      const name = to === from + 1 ? s.id(from) : undefined;
      if (name === undefined || name === 'this' || name === 'arguments') return false;
      if (has(GIVEN, name) || has(MAP_OBJECTS, name) || JS_PLAIN.has(name)) return false;
      // A template is part of many scripts: any of them can give the name a value.
      if (unit.template !== undefined) return false;
      return ![unit, ...unit.group, ...this.templates].some(
        ({ script }) => script.defines(name) || script.funcs.some((f) => f.params.includes(name)),
      );
    };
    /** The things the range can be; undefined: any of them. */
    const thingsAt = (from: number, to: number): ReadonlySet<string> | undefined => {
      const kinds = this.value(inside(from), from, to, null);
      if (kinds === undefined) return isNothing(from, to) ? NONE : undefined;
      if (kinds.has('plain')) return undefined;
      return new Set([...kinds].filter(isGiven).map((kind) => kind.split('|', 1)[0] as string));
    };
    const out: StoreInto[] = [];
    const add = (base: Range, key: string, values: readonly Range[]): void => {
      let isPut = false;
      const put = new Set<string>();
      for (const [a, b] of values) {
        if (s.id(a) === 'function') isPut = true;
        else if (!this.plain(inside(a), a, b, null)) isPut = true;
        else for (const one of thingsAt(a, b) ?? []) put.add(one);
      }
      if (!isPut && put.size === 0) return;
      const into = thingsAt(...base);
      if (into?.size === 0) return;
      if (isPut) out.push({ into, key, joins: false });
      if (into === undefined || [...put].some((one) => !into.has(one) || into.size > 1)) {
        if (put.size > 0) out.push({ into, key, joins: true });
      }
    };
    if (s.bad !== undefined) out.push({ into: undefined, key: '*', joins: false });
    for (let i = 1; i < s.n && out.length < 200; i += 1) {
      this.budget.spend();
      if (s.is(i, '=')) {
        const isMember = s.id(i - 1) !== undefined && s.is(i - 2, '.');
        if (!isMember && !s.is(i - 1, ']') && !s.is(i - 1, '}')) continue;
        const start = s.chainStart(i - 1, this.budget);
        const end = isMember ? i - 2 : (s.match[i - 1] ?? i - 1);
        if (start < end) {
          const key = isMember ? (s.id(i - 1) as string) : this.keyOf(inside(end), end);
          add([start, end], key, [[i + 1, s.endOf(i + 1, this.budget)]]);
          continue;
        }
        // [a, thing.member] = value: into anything.
        for (let at = end + 1; at < i - 1; at += 1) {
          if (!s.is(at, '.') && !s.is(at, '[')) continue;
          out.push({ into: undefined, key: '*', joins: false });
          break;
        }
      } else if (s.is(i, '(') && s.is(i - 2, '.')) {
        const name = s.id(i - 1) ?? '';
        const args = s.args(i, this.budget);
        const [first] = args;
        if (name === 'assign' && first !== undefined) add(first, '*', args.slice(1));
        else if (PUSHES.has(name)) add([s.chainStart(i - 1, this.budget), i - 2], '#', args);
      }
    }
    // Too many to look at one by one.
    if (out.length >= 200) out.push({ into: undefined, key: '*', joins: false });
    this.strange = was;
    this.onlyData = wasData;
    this.reaching.set(unit, out);
    // What was worked out meanwhile took it that nothing is stored there.
    if (out.length > 0)
      for (const one of [this.stored, this.storing, this.storingData]) one.clear();
    return out;
  }

  /**
   * Some script or template in reach stores a member of this name whose value nobody knows, so
   * it can be a function that was not read: `o.trim = $g('fn')`, `{ trim: thing }`,
   * `o['trim'] = thing`, and `o[key] = thing` for every name. A function that is written out is
   * read where it stands; a text, a number or a list cannot be called.
   */
  private storesMember(env: Env, name: string): boolean {
    for (const unit of this.inReach(env)) {
      if (this.storesIn(unit, name) || this.storesIn(unit, '')) return true;
    }
    return false;
  }
  /** `name` empty: under a name that is worked out. */
  private storesIn(unit: Unit, name: string): boolean {
    const s = unit.script;
    const values = name === '' ? s.computedValues : s.namedStores.get(name);
    if (values === undefined || values.length === 0) return false;
    const known = this.stored.get(unit) ?? new Map<string, boolean>();
    this.stored.set(unit, known);
    const before = known.get(name);
    if (before !== undefined) return before;
    // While it is looked at it does not count: what cannot be called without it is not stored.
    known.set(name, false);
    const was = this.strange;
    const wasData = this.onlyData;
    this.onlyData = false;
    const root = this.resolver.rootEnv(unit);
    let found = false;
    for (const from of values) {
      this.budget.spend(5);
      if (from < 0) found = true;
      else {
        const func = s.funcs[s.funcOf[from] ?? -1];
        const inside = func === undefined ? root : this.resolver.uncalledEnv(unit, func);
        found = this.value(inside, from, s.endOf(from, this.budget), null) === undefined;
      }
      if (found) break;
    }
    this.strange = was;
    this.onlyData = wasData;
    known.set(name, found);
    return found;
  }

  /** What a function of the script gives back. */
  private given(
    env: Env,
    open: number,
    found: readonly { unit: Unit; func: Func }[],
    trail: Trail,
  ): Kinds {
    const out: Kinds[] = [];
    for (const { unit, func } of found) {
      const inside = this.resolver.callEnv(env, open, unit, func);
      // It is running already: what it gives then is among the rest.
      if (inside === undefined) continue;
      if (inside.depth > RESOLVE_LIMITS.maxCalls) return this.lost();
      for (const [from, to] of unit.script.returns(func, this.budget)) {
        out.push(this.value(inside, from, to, trail));
      }
    }
    return this.either(...out);
  }

  private call(env: Env, name: string, open: number, trail: Trail): Kinds {
    const s = env.unit.script;
    const own = this.resolver.functions(env, name, false);
    if (own.length > 0) return this.given(env, open, own, trail);
    if (s.defines(name)) return this.lost();
    if (has(MAP_CALLS, name)) return this.storedIn(env, MAP_CALLS[name], open, trail);
    if (name === '$') return this.storedIn(env, undefined, open, trail);
    if (has(CALL_GIVES, name)) return new Set([CALL_GIVES[name] as Kind]);
    if (name === 'Array') return new Set(['list']);
    if (name === 'Object') return this.lost();
    if (XML_CALLS.has(name) || TEXT_CALLS.has(name)) return TEXT;
    return PLAIN_CALLS.has(name) ? PLAIN : this.lost();
  }

  /** A value of a map of the engine. `map` undefined: `$('key')`, any of them. */
  private storedIn(env: Env, map: MapName | undefined, open: number, trail: Trail): Kinds {
    const s = env.unit.script;
    const [range] = s.args(open, this.budget);
    const key = range === undefined ? undefined : s.toks[range[0]];
    // The configuration map holds texts.
    if (map === 'configuration') return PLAIN;
    if (range === undefined || range[1] !== range[0] + 1 || key?.t !== 'str')
      return this.lost(true);
    if (map === 'source' && SOURCE_MAP_KEYS.has(key.v)) {
      if (key.v === 'headers') return new Set(['MessageHeaders']);
      return key.v === 'parameters' ? new Set(['MessageParameters']) : PLAIN;
    }
    // Another channel can have put it there.
    if (map === 'global' || map === 'globalChannel' || this.hasOpenWrites()) return this.lost(true);
    const out: Kinds[] = [];
    for (const write of this.writes.get(key.v) ?? []) {
      this.budget.spend();
      if (map !== undefined && write.map !== map) continue;
      if (map === undefined && (write.map === 'global' || write.map === 'globalChannel')) {
        return this.lost(true);
      }
      const func = write.unit.script.funcs[write.unit.script.funcOf[write.at] ?? -1];
      const there =
        func === undefined
          ? this.resolver.rootEnv(write.unit)
          : this.resolver.uncalledEnv(write.unit, func);
      // In a function the value can be an argument: the call here is the one that is known.
      const at = write.unit === env.unit && env.func === func && func ? env : there;
      out.push(this.value(at, write.from, write.to, trail));
    }
    if (out.length > 0) return this.either(...out);
    // The engine puts the answers of the destinations there.
    return map === 'response' ? new Set(['message']) : this.lost(true);
  }

  // --- Names -----------------------------------------------------------------------------

  private variable(env: Env, name: string, at: number, trail: Trail): Kinds {
    const s = env.unit.script;
    const base = name.split('.', 1)[0] as string;
    const isMember = name !== base;
    const scope = s.scopeOf(base, at, this.budget);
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
    const out: Kinds[] = [];
    const { found, final } = this.assigned(env, name, scope, position);
    for (const one of found) {
      const value = this.assign(env, one, trail);
      if (value === undefined) return undefined;
      out.push(value);
    }
    if (isMember) return out.length > 0 ? this.either(...out) : this.lost();
    const func = scope >= 0 ? s.funcs[scope] : undefined;
    if (func !== undefined) {
      if (!final && func.params.includes(base)) out.push(this.parameter(env, func, base, trail));
      // Declared and given nothing: undefined.
      return this.either(...out);
    }
    // The other steps of the script and the templates share the name. Behind a value that is
    // certain only their functions can have given it another one.
    let isGiven = s.defines(base);
    for (const unit of new Set([...env.unit.group, ...env.root.group, ...this.templates])) {
      if (unit === env.unit) continue;
      const other = unit.script;
      this.budget.spend();
      if (!other.defines(base)) continue;
      for (const one of other.assigns.get(base) ?? []) {
        if (one.how === 'call' || other.scopeOf(base, one.at, this.budget) !== -1) continue;
        const inFunc = other.funcs[other.funcOf[one.at] ?? -1];
        if (final && inFunc === undefined) continue;
        isGiven = true;
        const there =
          inFunc === undefined
            ? this.resolver.rootEnv(unit)
            : this.resolver.uncalledEnv(unit, inFunc);
        const value = this.assign(there, one, trail);
        if (value === undefined) return undefined;
        out.push(value);
      }
    }
    if (final) return this.either(...out);
    if (has(MAP_OBJECTS, base)) out.push(new Set([`map:${MAP_OBJECTS[base]}`]));
    else if (has(GIVEN, base)) out.push(new Set([GIVEN[base] as Kind]));
    else if (this.resolver.functions(env, base, false).length > 0) out.push(new Set(['func']));
    else if (!isGiven) return this.lost(true);
    return this.either(...out);
  }

  /** The assignments a name can have its value from at one place. */
  private assigned(
    env: Env,
    name: string,
    scope: number,
    position: number | undefined,
  ): { found: Assign[]; final: boolean } {
    const s = env.unit.script;
    const base = name.split('.', 1)[0] as string;
    const found: Assign[] = [];
    let final = false;
    const inLoop = position === undefined ? 0 : s.loopEnd(position, this.budget);
    for (const one of (s.assigns.get(name) ?? []).toReversed()) {
      this.budget.spend(2);
      if (one.how === 'call' || s.scopeOf(base, one.at, this.budget) !== scope) continue;
      const isHere = (s.funcOf[one.at] ?? -1) === scope;
      // In another function: nobody tells when it runs.
      if (!isHere || position === undefined) {
        found.push(one);
        continue;
      }
      if (final || (one.at > position && one.at >= inLoop)) continue;
      if (one.how === 'value' && one.from <= position && position < one.to) continue;
      found.push(one);
      if (one.at < position && one.op === 'set' && s.always(one.at, position)) final = true;
    }
    return { found, final };
  }

  private assign(env: Env, one: Assign, trail: Trail): Kinds {
    // What another function gives the name: with that function's own names.
    const s = env.unit.script;
    const func = s.funcs[s.funcOf[one.at] ?? -1];
    let there: Env | undefined = env;
    while (there !== undefined && (there.unit !== env.unit || (there.func ?? undefined) !== func)) {
      there = there.caller?.env;
    }
    there ??= func ? this.resolver.uncalledEnv(env.unit, func) : this.resolver.rootEnv(env.unit);
    switch (one.how) {
      case 'value':
        return this.value(there, one.from, one.to, trail);
      case 'plain':
        return TEXT;
      case 'error':
        return new Set(['caught']);
      case 'each':
        return this.element(there, this.value(there, one.from, one.to, trail));
      default:
        return this.lost();
    }
  }

  private parameter(env: Env, func: Func, name: string, trail: Trail): Kinds {
    let e: Env | undefined = env;
    while (e !== undefined && !(e.unit === env.unit && e.func === func)) e = e.caller?.env;
    const caller = e?.caller;
    if (e !== undefined && caller) {
      const bound = e.binds.get(name);
      // Called without it.
      if (bound === undefined) return PLAIN;
      return this.value(caller.env, bound[0], bound[1], trail);
    }
    // list.forEach(function (one) {...}): one of what the list holds.
    const s = env.unit.script;
    const open = func.start - 1;
    const method = s.is(open, '(') && s.is(open - 2, '.') ? s.id(open - 1) : undefined;
    if (method === undefined || !EACH.has(method)) return this.lost();
    if (func.params.indexOf(name) > 0 && method !== 'sort') return this.lost();
    const outer = func.parent >= 0 ? s.funcs[func.parent] : undefined;
    let around: Env | undefined = env;
    while (
      around !== undefined &&
      (around.unit !== env.unit || (around.func ?? undefined) !== outer)
    ) {
      around = around.caller?.env;
    }
    around ??= outer ? this.resolver.uncalledEnv(env.unit, outer) : this.resolver.rootEnv(env.unit);
    const start = s.chainStart(open - 1, this.budget);
    return this.element(around, this.value(around, start, open - 2, trail));
  }
}

const ARITHMETIC = new Set([
  ...['+', '-', '/', '%', '==', '!=', '<', '>', '<=', '>=', '!', '~', '&', '|', '^', '++', '--'],
  ...['+=', '-=', '*=', '/='],
]);
/** Of a list or a map: the same one, a copy, or a part of it as one. */
const SAME_CONTAINER = new Set([
  ...['slice', 'splice', 'filter', 'concat', 'sort', 'reverse', 'iterator', 'listIterator'],
  ...['entrySet', 'keySet', 'values', 'keys', 'entries', 'subList', 'stream', 'flat'],
]);
