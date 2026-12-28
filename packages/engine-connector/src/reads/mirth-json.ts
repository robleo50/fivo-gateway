/**
 * Small readers for Mirth's XStream-style JSON (M10 AC2a). They never throw on a shape they
 * do not know: a missing or odd field reads as null, so a newer Mirth gives fewer fields,
 * not an error. Nothing here copies a value it was not asked for by name.
 */
import { normalizeMirthList } from '../contract';

export type Json = unknown;
export type Obj = Record<string, unknown>;

export const isObj = (value: unknown): value is Obj =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

export const obj = (value: unknown): Obj => (isObj(value) ? value : {});

/** A Mirth list in any of its forms (null, bare item, array). */
export const list = (value: unknown): unknown[] => normalizeMirthList(value as unknown);

/** The items of a wrapped list: `{ list: { <key>: ... } }` or `{ <key>: ... }` or an array. */
export function items(body: unknown, key?: string): unknown[] {
  if (Array.isArray(body)) return body;
  const outer = obj(body);
  const wrapper = ['list', 'set', 'linked-list', 'linked-hash-set'].find((name) =>
    isObj(outer[name]),
  );
  const inner = wrapper === undefined ? outer : (outer[wrapper] as Obj);
  if (key !== undefined && key in inner) return list(inner[key]);
  // One element name we did not expect (an alias): take it, whatever it is called.
  const keys = Object.keys(inner).filter((name) => !name.startsWith('@'));
  return keys.length === 1 ? list(inner[keys[0] as string]) : [];
}

export const str = (value: unknown, max = 255): string | null =>
  typeof value === 'string'
    ? value.slice(0, max)
    : typeof value === 'number'
      ? String(value)
      : null;

export const num = (value: unknown): number | null => {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string' && /^-?\d+(?:\.\d+)?$/.test(value.trim())) return Number(value);
  return null;
};

export const int = (value: unknown): number | null => {
  const n = num(value);
  // Beyond a double's whole numbers nothing is known of it, and no field list takes it.
  return n === null || !Number.isSafeInteger(Math.trunc(n)) ? null : Math.trunc(n);
};

export const count = (value: unknown): number => Math.max(0, int(value) ?? 0);

export const bool = (value: unknown): boolean | null => {
  if (typeof value === 'boolean') return value;
  if (value === 'true') return true;
  if (value === 'false') return false;
  return null;
};

/** A Mirth time: a calendar `{ time, timezone }`, epoch ms, or ISO text. Epoch ms or null. */
export function time(value: unknown): number | null {
  if (isObj(value)) return time(value.time);
  if (typeof value === 'number' && Number.isFinite(value) && value >= 0) return Math.trunc(value);
  if (typeof value === 'string') {
    if (/^\d{10,15}$/.test(value)) return Number(value);
    const parsed = Date.parse(value);
    return Number.isNaN(parsed) || parsed < 0 ? null : parsed;
  }
  return null;
}

/**
 * The entries of a Java map as Mirth writes it: `{ map: { entry: [...] } }`, or a plain JSON
 * object. Each entry gives its key and its value. Forms: `{ string: [key, value] }`,
 * `{ string: key, <type>: value }`.
 */
export function mapEntries(body: unknown): { key: string; value: unknown }[] {
  const outer = obj(body);
  const map = isObj(outer.map)
    ? outer.map
    : isObj(outer['linked-hash-map'])
      ? outer['linked-hash-map']
      : undefined;
  if (map === undefined) {
    // An empty map is written as the wrapper alone, `{"map":null}` (seen on Mirth 4.5.2 and OIE
    // 4.7.0 without a channel): no entry, never one entry named "map".
    const names = Object.keys(outer);
    if (
      names.length === 1 &&
      (names[0] === 'map' || names[0] === 'linked-hash-map') &&
      (outer[names[0]] === null || outer[names[0]] === '')
    ) {
      return [];
    }
    return Object.entries(outer).map(([key, value]) => ({ key, value }));
  }
  const result: { key: string; value: unknown }[] = [];
  for (const raw of list(map.entry)) {
    const entry = obj(raw);
    const strings = entry.string;
    if (Array.isArray(strings) && strings.length >= 2 && typeof strings[0] === 'string') {
      result.push({ key: strings[0], value: strings[1] });
      continue;
    }
    const keys = Object.keys(entry);
    // The key is the first field. A JSON object has no promised order, so when the first
    // field holds an object (the value written before its key) the key is the entry's
    // scalar field instead: such an entry is not dropped.
    const scalar = (name: string): boolean =>
      typeof entry[name] === 'string' || typeof entry[name] === 'number';
    const keyField =
      keys[0] !== undefined && isObj(entry[keys[0]]) ? (keys.find(scalar) ?? keys[0]) : keys[0];
    if (keyField === undefined) continue;
    const keyValue = entry[keyField];
    const key = Array.isArray(keyValue) ? keyValue[0] : keyValue;
    if (typeof key !== 'string' && typeof key !== 'number') continue;
    const valueField = keys.find((name) => name !== keyField);
    const value =
      valueField !== undefined ? entry[valueField] : Array.isArray(keyValue) ? keyValue[1] : null;
    result.push({ key: String(key), value });
  }
  return result;
}

/** Unwraps `{ "<java.class>": {...} }` or `{ serverSettings: {...} }` to the inner object. */
export function unwrap(body: unknown): Obj {
  const outer = obj(body);
  const keys = Object.keys(outer);
  if (keys.length === 1 && isObj(outer[keys[0] as string])) return outer[keys[0] as string] as Obj;
  return outer;
}

/** The last segment of a Java class name, as a lower-case word: `JavaScriptStep` -> `javascript_step`. */
export function classWord(value: unknown): string {
  if (typeof value !== 'string') return 'unknown';
  const last = value.split('.').pop() ?? value;
  return (
    last
      .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
      .replace(/[^A-Za-z0-9_]/g, '')
      .toLowerCase()
      .slice(0, 64) || 'unknown'
  );
}
