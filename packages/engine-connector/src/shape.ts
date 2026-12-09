/**
 * Turns a response into its shape: field names and types, with every value replaced by a
 * fixed fake of the same type. No value that came from the engine survives.
 */
export type Shape = null | boolean | number | string | Shape[] | { [key: string]: Shape };

export const FAKE_STRING = 'string';
export const FAKE_INTEGER = 0;
export const FAKE_FRACTION = 0.5;
export const FAKE_BOOLEAN = false;
/** Stands in for a field name that could be data rather than a schema name. */
export const HIDDEN_KEY = '<key>';

/** Field names as Mirth writes them: identifiers, class names and `@attribute` names. */
const SCHEMA_KEY = /^@?[A-Za-z_][A-Za-z0-9_.$-]{0,119}$/;
const UUID_LIKE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;

function collectStrings(value: unknown, into: Set<string>): void {
  if (typeof value === 'string') into.add(value);
  else if (Array.isArray(value)) for (const item of value) collectStrings(item, into);
  else if (typeof value === 'object' && value !== null) {
    for (const item of Object.values(value)) collectStrings(item, into);
  }
}

function build(value: unknown, values: ReadonlySet<string>): Shape {
  if (value === null || value === undefined) return null;
  if (typeof value === 'boolean') return FAKE_BOOLEAN;
  if (typeof value === 'number') return Number.isInteger(value) ? FAKE_INTEGER : FAKE_FRACTION;
  if (typeof value === 'string') return FAKE_STRING;
  if (Array.isArray(value)) {
    // One entry per distinct element shape, so the length of a list is not recorded either.
    const distinct = new Map<string, Shape>();
    for (const item of value) {
      const shape = build(item, values);
      distinct.set(JSON.stringify(shape), shape);
    }
    return [...distinct.keys()].sort().map((key) => distinct.get(key) as Shape);
  }
  if (typeof value === 'object') {
    const out: { [key: string]: Shape } = {};
    for (const [key, item] of Object.entries(value)) {
      // A key is kept only when it looks like a schema name and is not also a value somewhere
      // in the same response (a map keyed by a channel name would repeat that name as a value).
      const safe = SCHEMA_KEY.test(key) && !UUID_LIKE.test(key) && !values.has(key);
      const name = safe ? key : HIDDEN_KEY;
      const shape = build(item, values);
      out[name] = name in out && JSON.stringify(out[name]) !== JSON.stringify(shape) ? [] : shape;
    }
    return out;
  }
  return FAKE_STRING;
}

export function toShape(value: unknown): Shape {
  const values = new Set<string>();
  collectStrings(value, values);
  return build(value, values);
}
