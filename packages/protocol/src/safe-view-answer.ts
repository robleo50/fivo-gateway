/**
 * M30 L1: the agent data filter over a whole answer (a read's result on the gateway, a tool's
 * answer on the api). Every string of the answer is looked up by its path:
 *
 *   - the inventory (safe-view-inventory.ts) names the kind of each field whose text comes
 *     from an engine or a person, and of each field Fivo makes that its schema leaves open;
 *   - a string the schema itself pins to a fixed set (an enum, a constant, a UUID, a time) is
 *     shown as it is;
 *   - a string at any other path is hidden (`[[hidden:unchecked]]`): a field nobody listed is
 *     never shown.
 *
 * Paths: `a.b` a field, `a[]` every item of a list, `a.{}` every value of a map with free
 * keys and `a.{key}` its keys.
 */
import { HIDDEN_PREFIX, MASK_WORDS, hiddenMark, safeText } from './safe-view';
import type { SafeKind } from './safe-view';
import type { CodeView } from './code-view';

/** `node`: a declared field that is not a string (a number, a flag, an object, a list). */
export type Leaf = 'fixed' | 'free' | 'node';

const FIXED_FORMATS = new Set(['uuid', 'date-time', 'date', 'time', 'duration']);

/**
 * Every declared field of a JSON Schema by path. A string is `fixed` when the schema pins it,
 * else `free`; anything else is a `node`.
 */
export function stringLeaves(
  schema: unknown,
  /** Filled with the most characters the schema allows at each path. */
  limits?: Map<string, number>,
): Map<string, Leaf> {
  const leaves = new Map<string, Leaf>();
  const root = schema as Record<string, unknown>;
  const defs = { ...(root.definitions as object), ...(root.$defs as object) } as Record<
    string,
    unknown
  >;
  const put = (path: string, leaf: Leaf): void => {
    if (leaves.get(path) !== 'free') leaves.set(path, leaf);
  };
  const walk = (node: unknown, path: string, seen: readonly string[]): void => {
    if (typeof node !== 'object' || node === null) return;
    const at = node as Record<string, unknown>;
    if (typeof at.$ref === 'string') {
      const name = at.$ref.split('/').pop() ?? '';
      if (at.$ref === '#') {
        if (!seen.includes('#')) walk(root, path, [...seen, '#']);
      } else if (!seen.includes(name)) walk(defs[name], path, [...seen, name]);
      return;
    }
    for (const key of ['anyOf', 'oneOf', 'allOf'] as const) {
      const options = at[key];
      if (Array.isArray(options)) for (const option of options) walk(option, path, seen);
    }
    const types = Array.isArray(at.type) ? at.type : [at.type];
    if (Array.isArray(at.enum)) {
      if (at.enum.some((value) => typeof value === 'string')) put(path, 'fixed');
    } else if (typeof at.const === 'string') put(path, 'fixed');
    else if (types.includes('string')) {
      if (typeof at.maxLength === 'number')
        limits?.set(path, Math.min(at.maxLength, limits.get(path) ?? Infinity));
      put(path, typeof at.format === 'string' && FIXED_FORMATS.has(at.format) ? 'fixed' : 'free');
    } else if (at.type === undefined && Object.keys(at).length === 0) {
      // No schema at all: anything may stand here.
      put(path, 'free');
    }
    if (typeof at.properties === 'object' && at.properties !== null) {
      for (const [key, value] of Object.entries(at.properties)) {
        const named = path === '' ? key : `${path}.${key}`;
        if (!leaves.has(named)) leaves.set(named, 'node');
        walk(value, named, seen);
      }
    }
    if (typeof at.additionalProperties === 'object' && at.additionalProperties !== null) {
      const names = at.propertyNames as Record<string, unknown> | undefined;
      put(`${path}.{key}`, Array.isArray(names?.enum) ? 'fixed' : 'free');
      walk(at.additionalProperties, `${path}.{}`, seen);
    }
    if (typeof at.items === 'object' && at.items !== null) walk(at.items, `${path}[]`, seen);
    if (Array.isArray(at.prefixItems))
      for (const item of at.prefixItems) walk(item, `${path}[]`, seen);
  };
  walk(schema, '', []);
  return leaves;
}

/** The kind of each path of one answer: the inventory first, then what the schema pins. */
export interface SafeScope {
  kindOf: (path: string) => SafeKind | undefined;
  /** Whether a path, or anything below it, is known. */
  known: (path: string) => boolean;
  /** The most characters the schema allows at a path. */
  maxOf: (path: string) => number | undefined;
  /** M38 C1b: whether an open code view opens the field at a path. */
  opens: (path: string) => boolean;
  /** Whether a value of a map with free keys is, whole, a fixed word of Fivo's own at its key. */
  fixedWord: (mapPath: string, key: string, value: string) => boolean;
}

/** Fixed words of Fivo's own in a map with free keys: key -> every value it can have. */
export type FixedWords = ReadonlyMap<string, readonly string[]>;

export function safeScope(
  listed: Readonly<Record<string, SafeKind>> | undefined,
  leaves: ReadonlyMap<string, Leaf>,
  limits: ReadonlyMap<string, number> = new Map(),
  opened: readonly string[] = [],
  /** The path of a map with free keys -> its fixed words. */
  words: ReadonlyMap<string, FixedWords> = new Map(),
): SafeScope {
  const prefixes = new Set<string>();
  for (const path of [...Object.keys(listed ?? {}), ...leaves.keys()]) {
    for (let i = 1; i < path.length; i++) {
      const c = path.charAt(i);
      if (c === '.' || c === '[') prefixes.add(path.slice(0, i));
    }
    prefixes.add(path);
  }
  // `a.**`: everything below `a`, keys and values, is of one kind (Fivo's own JSON).
  const whole = Object.entries(listed ?? {})
    .filter(([path]) => path.endsWith('.**'))
    .map(([path, kind]) => [path.slice(0, -3), kind] as const);
  const wholeKind = (path: string): SafeKind | undefined =>
    whole.find(
      ([prefix]) =>
        path === prefix || path.startsWith(`${prefix}.`) || path.startsWith(`${prefix}[`),
    )?.[1];
  return {
    kindOf: (path) =>
      listed?.[path] ?? wholeKind(path) ?? (leaves.get(path) === 'fixed' ? 'fixed' : undefined),
    known: (path) => prefixes.has(path) || wholeKind(path) !== undefined,
    maxOf: (path) => limits.get(path),
    opens: (path) => opened.includes(path),
    fixedWord: (mapPath, key, value) => words.get(mapPath)?.get(key)?.includes(value) ?? false,
  };
}

export interface SafeAnswer<T> {
  value: T;
  /** Markers put in. */
  hidden: number;
  /** Paths of strings that are in no list: each was hidden. */
  unlisted: string[];
  /** Paths of strings the markers made longer than the schema allows: each was cut. */
  cut: string[];
}

/**
 * M38 C0a: a marker is longer than most of what it hides, so a filtered text can outgrow the
 * length its schema allows, and the whole answer would be refused. It is cut there, never in the
 * middle of a marker (M38 C0b: nor of a mask word).
 */
function cutTo(text: string, max: number): string {
  for (const word of MASK_WORDS) {
    for (let size = 1; size < word.length; size++) {
      if (text.startsWith(word, max - size)) return text.slice(0, max - size);
    }
  }
  const cut = text.slice(0, max);
  const open = cut.lastIndexOf(HIDDEN_PREFIX);
  if (open >= 0 && !cut.includes(']]', open)) return cut.slice(0, open);
  // The start of a marker's own start.
  for (let size = HIDDEN_PREFIX.length - 1; size > 1; size--) {
    if (cut.endsWith(HIDDEN_PREFIX.slice(0, size))) return cut.slice(0, -size);
  }
  return cut;
}

/**
 * A copy of `value` with every string as an agent may see it. Never throws. `view` is the
 * agent's code view: it counts for the fields the scope opens and for no other.
 */
export function safeAnswer<T>(
  value: T,
  scope: SafeScope,
  now: () => number = Date.now,
  view: CodeView = 'closed',
): SafeAnswer<T> {
  let hidden = 0;
  const unlisted = new Set<string>();
  const cut = new Set<string>();
  let cuts = 0;
  const text = (input: string, path: string, fallback?: SafeKind): string => {
    const kind = scope.kindOf(path) ?? fallback;
    if (kind === undefined) {
      if (input === '') return input;
      unlisted.add(path);
      hidden++;
      return hiddenMark('unchecked');
    }
    const safe = safeText(input, kind, now, scope.opens(path) ? view : 'closed');
    hidden += safe.hidden;
    const max = scope.maxOf(path);
    if (max === undefined || safe.text.length <= max) return safe.text;
    cut.add(path);
    cuts++;
    return cutTo(safe.text, max);
  };
  const walk = (node: unknown, path: string): unknown => {
    if (typeof node === 'string') return text(node, path);
    if (Array.isArray(node)) return node.map((item) => walk(item, `${path}[]`));
    if (typeof node !== 'object' || node === null) return node;
    const out: Record<string, unknown> = {};
    const before = cuts;
    for (const [key, child] of Object.entries(node)) {
      const named = path === '' ? key : `${path}.${key}`;
      if (scope.known(named)) {
        out[key] = walk(child, named);
        continue;
      }
      // A map with free keys, or a key no schema names: the key is text too.
      let shown = text(key, `${path}.{key}`, 'text');
      for (let n = 2; shown in out; n++) shown = `${text(key, `${path}.{key}`, 'text')} (${n})`;
      // The whole value is a word of the fixed list of its key: shown. Else by the map's kind.
      out[shown] =
        typeof child === 'string' && scope.fixedWord(path, key, child)
          ? child
          : walk(child, `${path}.{}`);
    }
    // What holds a cut text says so, as when the read itself cut it.
    if (typeof out.truncated === 'boolean' && cuts > before) out.truncated = true;
    // M38 C0b: how many markers it holds, so that its reader knows the text is not whole. A
    // count of what is there, so a second pass gives the same number.
    if (typeof out.hidden_markers === 'number')
      out.hidden_markers = JSON.stringify(out).split(HIDDEN_PREFIX).length - 1;
    return out;
  };
  try {
    return { value: walk(value, '') as T, hidden, unlisted: [...unlisted], cut: [...cut] };
  } catch {
    return { value: hiddenMark('unchecked') as T, hidden: 1, unlisted: ['*'], cut: [] };
  }
}
