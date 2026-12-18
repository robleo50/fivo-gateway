/**
 * The certificate stores WITH their key material (M15, openspec/changes/
 * m15-self-signed-cert-renewal, design.md "Prepare"). The one reader of the plugin's stores
 * that keeps a PEM body and a private key; the metadata reader (reads/certificates.ts) drops
 * both and is not touched.
 *
 * What this returns lives in the gateway's memory only, for the renewal runner. Nothing of
 * it may reach a result, a log line or an error: every error thrown here is a KeyedStoreError
 * carrying one fixed code and no text from the engine.
 *
 * The reader is strict. The plugin's real answers are recorded later (task 1.3), so a store
 * in any form this file does not know is refused (`store_shape_unknown`), never guessed at:
 * a store that is misread here would later be rewritten wrongly.
 */
import { ReadError } from './errors';

export type KeyedStoreErrorCode =
  'plugin_missing' | 'store_shape_unknown' | 'answer_too_large' | 'engine_error';

export class KeyedStoreError extends Error {
  constructor(readonly code: KeyedStoreErrorCode) {
    super(code);
    this.name = 'KeyedStoreError';
  }
}

/** One entry of a store, as read. `key` is PEM text and never leaves the gateway. */
export interface KeyedStoreEntry {
  alias: string;
  /** PEM text: one certificate, or whatever the entry holds (the caller checks). */
  certificate: string;
  /** PEM text of the private key; undefined when the entry has none (trusted entries). */
  key: string | undefined;
  /** Channel names, as the plugin gives them. */
  channelNames: string[];
}

export interface KeyedStores {
  local: KeyedStoreEntry[];
  trusted: KeyedStoreEntry[];
}

/** The most entries a store may hold here. A larger one is refused, not cut. */
export const KEYED_STORE_MAX_ENTRIES = 2000;

const ELEMENT = { local: 'localCertificate', trusted: 'trustedCertificate' } as const;
const ENTRY_KEYS = new Set(['alias', 'certificate', 'key', 'channelsInUse']);

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const unknown = (): never => {
  throw new KeyedStoreError('store_shape_unknown');
};

function channelNames(value: unknown): string[] {
  // No channel: the field is missing, null or an empty string (an empty XStream element).
  if (value === undefined || value === null || value === '') return [];
  if (!isObject(value)) return unknown();
  const keys = Object.keys(value);
  if (keys.length === 0) return [];
  if (keys.length !== 1 || keys[0] !== 'string') return unknown();
  const names = value.string;
  // One name comes as a bare string, several as an array.
  const list = typeof names === 'string' ? [names] : Array.isArray(names) ? names : unknown();
  for (const name of list) if (typeof name !== 'string' || name === '') return unknown();
  return list as string[];
}

function entry(store: 'local' | 'trusted', value: unknown): KeyedStoreEntry {
  if (!isObject(value)) return unknown();
  for (const key of Object.keys(value)) if (!ENTRY_KEYS.has(key)) return unknown();
  const { alias, certificate, key } = value;
  if (typeof alias !== 'string' || alias === '') return unknown();
  if (typeof certificate !== 'string' || certificate === '') return unknown();
  // A key is text or absent. A trusted entry never has one.
  const hasKey = key !== undefined && key !== null && key !== '';
  if (hasKey && (typeof key !== 'string' || store === 'trusted')) return unknown();
  return {
    alias,
    certificate,
    key: hasKey ? (key as string) : undefined,
    channelNames: channelNames(value.channelsInUse),
  };
}

/**
 * One store answer, strictly: `{ list: null | "" | { <element>: entry | entry[] } }`, where
 * `<element>` is `localCertificate` or `trustedCertificate`. One entry comes as an object,
 * several as an array. Throws KeyedStoreError('store_shape_unknown') for anything else.
 */
export function parseKeyedStore(store: 'local' | 'trusted', body: unknown): KeyedStoreEntry[] {
  if (!isObject(body)) return unknown();
  const outer = Object.keys(body);
  if (outer.length !== 1 || outer[0] !== 'list') return unknown();
  const list = body.list;
  if (list === null || list === '') return [];
  if (!isObject(list)) return unknown();
  const inner = Object.keys(list);
  if (inner.length === 0) return [];
  if (inner.length !== 1 || inner[0] !== ELEMENT[store]) return unknown();
  const value = list[ELEMENT[store]];
  const entries = Array.isArray(value) ? value : [value];
  if (entries.length > KEYED_STORE_MAX_ENTRIES) throw new KeyedStoreError('answer_too_large');
  return entries.map((one) => entry(store, one));
}

/**
 * Turns what the raw read gives into the two stores. `read` is `rawPluginStores` of
 * reads/run.ts, bound to a session: the two GETs of the plugin and nothing else.
 */
export async function readKeyedStores(
  read: () => Promise<{ local: unknown; trusted: unknown }>,
): Promise<KeyedStores> {
  let raw: { local: unknown; trusted: unknown };
  try {
    raw = await read();
  } catch (error) {
    // A fixed code only: the engine's answer is in none of them.
    if (error instanceof ReadError) {
      if (error.code === 'not_found') throw new KeyedStoreError('plugin_missing');
      if (error.code === 'answer_too_large') throw new KeyedStoreError('answer_too_large');
      if (error.code === 'bad_answer') throw new KeyedStoreError('store_shape_unknown');
    }
    throw new KeyedStoreError('engine_error');
  }
  return {
    local: parseKeyedStore('local', raw.local),
    trusted: parseKeyedStore('trusted', raw.trusted),
  };
}
