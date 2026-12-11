/**
 * The secret and code filter of the inventory sync (M11 IS1). It runs on the gateway, before
 * anything is put into a facts frame: one function for every transport-specific connector
 * property, and one for every text the facts carry.
 *
 * A property is dropped when
 * - its name (any part of its path) sounds like a secret or like code or content: the two
 *   deny lists below, matched without regard to case or separators, anywhere in the name.
 *   The lists are wide on purpose: `pass` also drops `passive`, `user` also drops
 *   `useRandom...`, `content` also drops `contentType`. A fact lost is cheaper than a secret
 *   kept. The one exception is the authentication type;
 * - its value is not a scalar (lists, and objects deeper than MAX_DEPTH);
 * - its value is longer than MAX_VALUE characters;
 * - the mask (mask.ts) still finds something credential-shaped in the value.
 * A URL-shaped value loses its user part, its query and its fragment first.
 */
import { maskText } from './mask';
import { isObj } from './mirth-json';
import type { Obj } from './mirth-json';

/** Names that sound like a secret. */
export const SECRET_NAME_PARTS = [
  'password',
  'passwd',
  'pass',
  'pwd',
  'secret',
  'token',
  'key',
  'credential',
  'auth',
  'username',
  'user',
  'login',
  'privatekey',
  'keystore',
  'truststore',
  'passphrase',
  'certificate',
  'cert',
] as const;

/** Names that hold code or content. */
export const CODE_NAME_PARTS = [
  'script',
  'query',
  'sql',
  'template',
  'body',
  'content',
  'message',
  'header',
  'parameter',
  'map',
  'entry',
  'attachment',
] as const;

/** The exception to `auth`: which kind of authentication, never its values. */
export const AUTH_TYPE_NAMES = ['authtype', 'authenticationtype'] as const;

/** Parts of a connector's properties that are stored as columns or are never facts. */
const SKIPPED = new Set([
  'sourceConnectorProperties',
  'destinationConnectorProperties',
  'pluginProperties',
  'purgedProperties',
]);

export const MAX_VALUE = 1024;
const MAX_NAME = 255;
const MAX_DEPTH = 3;
const MAX_PROPERTIES = 512;

const normal = (name: string): string => name.toLowerCase().replace(/[^a-z0-9]/g, '');

/** True when a property of this name is never kept. */
export function deniedName(name: string): boolean {
  const word = normal(name);
  if (word === '') return true;
  if ((AUTH_TYPE_NAMES as readonly string[]).includes(word)) return false;
  return (
    SECRET_NAME_PARTS.some((part) => word.includes(part)) ||
    CODE_NAME_PARTS.some((part) => word.includes(part))
  );
}

const URL_HEAD = /^([a-z][a-z0-9+.:-]{0,40}:\/\/)(?:[^/?#@\s]*@)?/i;

/** A URL-shaped text without its user part, query and fragment; other text unchanged. */
export function stripUrl(text: string): string {
  if (!URL_HEAD.test(text)) return text;
  const bare = text.replace(URL_HEAD, '$1');
  const from = bare.indexOf('://') + 3;
  const cut = bare.slice(from).search(/[?#;]/);
  return cut < 0 ? bare : bare.slice(0, from + cut);
}

/**
 * A text that may be stored: URL user parts and queries removed, anything credential-shaped
 * masked, cut to `max`. Null for anything that is not text.
 */
export function safeText(value: unknown, max: number): string | null {
  if (typeof value === 'number' && Number.isFinite(value)) return String(value).slice(0, max);
  if (typeof value !== 'string') return null;
  return maskText(stripUrl(value)).text.slice(0, max);
}

/** The sanitized URL when the text is URL-shaped and short enough, else null. */
export function safeUrl(value: unknown): string | null {
  if (typeof value !== 'string' || !URL_HEAD.test(value) || value.includes('${')) return null;
  const bare = stripUrl(value);
  if (bare.length > MAX_VALUE || maskText(bare).masked > 0) return null;
  return bare;
}

export interface FilteredProperty {
  name: string;
  value: string;
}

/**
 * The transport-specific properties of a connector that may be stored, as name and value
 * rows. Nested objects give dotted names (`listenerConnectorProperties.port`).
 */
export function filterProperties(properties: Obj): { kept: FilteredProperty[]; dropped: number } {
  const kept: FilteredProperty[] = [];
  let dropped = 0;
  const walk = (node: Obj, prefix: string, depth: number): void => {
    for (const [name, value] of Object.entries(node)) {
      if (name.startsWith('@') || SKIPPED.has(name)) continue;
      if (value === null || value === undefined) continue;
      const path = `${prefix}${name}`;
      if (deniedName(name) || path.length > MAX_NAME) {
        dropped++;
        continue;
      }
      if (isObj(value)) {
        if (depth >= MAX_DEPTH) dropped++;
        else walk(value, `${path}.`, depth + 1);
        continue;
      }
      if (typeof value !== 'string' && typeof value !== 'number' && typeof value !== 'boolean') {
        dropped++;
        continue;
      }
      const text = typeof value === 'string' ? stripUrl(value) : String(value);
      if (
        (typeof value === 'string' && value.length > MAX_VALUE) ||
        text.length > MAX_VALUE ||
        maskText(text).masked > 0 ||
        kept.length >= MAX_PROPERTIES
      ) {
        dropped++;
        continue;
      }
      kept.push({ name: path, value: text });
    }
  };
  walk(properties, '', 1);
  return { kept, dropped };
}
