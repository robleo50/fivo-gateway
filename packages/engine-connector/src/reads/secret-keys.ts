/**
 * The keys of a channel definition whose value is a secret by name, and the passwords a
 * channel's own connectors hold (M20 U3a; M38 C0a).
 */
import { DEFINITION_MASK, MASK } from './mask';
import { isObj, list, obj } from './mirth-json';

export const normal = (name: string): string => name.toLowerCase().replace(/[^a-z0-9]/g, '');

/** Key names (lower case, no separators) whose value is a secret wherever they appear. */
export const DEFINITION_SECRET_KEYS = [
  'password',
  'passwd',
  'pwd',
  'passphrase',
  'passcode',
  'keystorepassword',
  'keystorepw',
  'keypassword',
  'keypw',
  'truststorepassword',
  'truststorepw',
  'privatekey',
  'secretkey',
  'secret',
  'clientsecret',
  'accesstoken',
  'refreshtoken',
  'token',
  'apikey',
  'accesskey',
  'sharedsecret',
] as const;

/** A key that ends in one of these is a secret too (`proxyPassword`, `smtpPassword`). */
export const DEFINITION_SECRET_SUFFIXES = [
  'password',
  'passwd',
  'passphrase',
  'passcode',
  'secret',
  'secretkey',
  'privatekey',
  'accesskey',
  'apikey',
  'token',
  'storepw',
  'keypw',
] as const;

/** Every value under these keys is masked (credential maps). */
export const DEFINITION_SECRET_SUBTREES = ['credentialsmap', 'credentials'] as const;

export function secretKey(name: string): boolean {
  const word = normal(name);
  if (word === '') return false;
  return (
    (DEFINITION_SECRET_KEYS as readonly string[]).includes(word) ||
    DEFINITION_SECRET_SUFFIXES.some((suffix) => word.endsWith(suffix))
  );
}

export const inList = (list: readonly string[], name: string): boolean =>
  list.includes(normal(name));

/**
 * True for a key whose whole value the read masks by its name alone: a secret key, or a
 * credential map (M20 U5a: the save's route rule asks, to tell a typed secret from an address).
 */
export const isDefinitionSecretKey = (name: string): boolean =>
  !name.startsWith('@') && (secretKey(name) || inList(DEFINITION_SECRET_SUBTREES, name));

/** Mirth's own default of a File connector's user name and password: no secret. */
export const DEFAULT_LOGIN_WORD = 'anonymous';
const MIN_VALUE_CHARS = 4;
const MAX_VALUES = 200;

/**
 * M38 C0a: every password the connectors of a channel hold in a property, for the mask by
 * value. `channel` is the channel object. Left out: Mirth's default word, a value of fewer than
 * 4 characters, a variable (`${...}`) and a mask word. The values are used in memory by the
 * mask only: never returned to a caller outside this package, logged, stored or digested.
 */
export function channelSecretValues(channel: unknown): string[] {
  const found = new Set<string>();
  const take = (value: unknown): void => {
    const text = typeof value === 'number' ? String(value) : value;
    if (typeof text !== 'string' || text.length < MIN_VALUE_CHARS) return;
    if (text === DEFAULT_LOGIN_WORD || text.includes(MASK) || text.includes(DEFINITION_MASK))
      return;
    if (/^\s*\$\{[^}]*\}\s*$/.test(text)) return;
    if (found.size < MAX_VALUES) found.add(text);
  };
  const under = (value: unknown): void => {
    if (Array.isArray(value)) value.forEach(under);
    else if (isObj(value)) {
      for (const [key, item] of Object.entries(value)) if (!key.startsWith('@')) under(item);
    } else take(value);
  };
  const credentials = (value: unknown): void => {
    // A map of user names to passwords: `{ entry: { string: [name, password] } }`.
    for (const entry of list(obj(value).entry)) {
      for (const item of Object.values(obj(entry))) {
        if (Array.isArray(item)) item.slice(1).forEach(under);
      }
    }
  };
  const walk = (value: unknown): void => {
    if (Array.isArray(value)) value.forEach(walk);
    if (!isObj(value)) return;
    for (const [key, item] of Object.entries(value)) {
      if (key.startsWith('@')) continue;
      if (secretKey(key)) under(item);
      else if (inList(DEFINITION_SECRET_SUBTREES, key)) credentials(item);
      else walk(item);
    }
  };
  const root = obj(channel);
  walk(obj(root.sourceConnector).properties);
  const wrapped = root.destinationConnectors;
  const destinations = isObj(wrapped) && 'connector' in wrapped ? wrapped.connector : wrapped;
  for (const connector of list(destinations)) walk(obj(connector).properties);
  return [...found];
}
