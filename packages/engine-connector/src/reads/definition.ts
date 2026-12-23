/**
 * M20 U3a: `read.channel_definition`, the whole definition of one channel with every secret
 * masked on the gateway (openspec/changes/m20-channel-definition-read).
 *
 * The definition is fetched with the backup's own call (`runBackup`, `GET /api/channels/{id}`
 * through the session and so the allow-list): the allow-list gains no path, and the answer is
 * the same form a backup keeps and `channel.update` writes (Mirth's JSON form of its stored
 * channel XML). It is parsed, every secret value is replaced in place by DEFINITION_MASK (the
 * key is kept, so a later save can tell "unchanged" from "cleared"), and it is serialized
 * again. The unmasked text never leaves this function: it is not returned, thrown or logged.
 *
 * What is masked (DEFINITION_MASKING; the per-connector paths it covers are
 * DEFINITION_MASKED_PATHS, each with a test):
 * 1. the value of a key whose name is a secret (DEFINITION_SECRET_KEYS, or ends in one of
 *    DEFINITION_SECRET_SUFFIXES), whatever its type: a string or number becomes the mask, and
 *    every string or number under an object or list becomes the mask;
 * 2. everything under a key that holds credentials as a map (DEFINITION_SECRET_SUBTREES: the
 *    `credentials` of a listener's Basic and Digest authentication, names and passwords; and
 *    `credentialsMap`, a name no engine class has, kept because an engine answers an entry
 *    it could not read exactly as it was given);
 * 2b. every value of a free map that may hold a secret under any name (the `properties` of a
 *    listener's Custom Java Class authentication, DEFINITION_VALUE_MAPS): the names stay;
 * 3. in a map entry (`{"entry": ...}` items) whose key sounds like a secret (a header
 *    `X-Api-Key`, a property `password`), every other value of that entry;
 * 4. sample messages (DEFINITION_CONTENT_KEYS: a transformer's inbound and outbound
 *    template): they are message content, and are replaced whole;
 * 5. in a script (a key ending in `script`): every literal after a secret-sounding name and
 *    every credential-shaped literal, as `read.channel_code` masks it (mask.ts `maskCode`);
 * 6. in every other text: credential-shaped pieces (URL user parts, `password=x` pairs,
 *    `Bearer x`, JWTs, PEM blocks), as mask.ts `maskText` finds them.
 * Empty strings are left empty: "no password" stays visible.
 */
import { runBackup } from './backup';
import { ReadError } from './errors';
import { maskCode, maskText } from './mask';
import { isObj } from './mirth-json';
import type { ReadTransport } from './run';

/**
 * The word put in place of a secret. The same as @fivo/protocol DEFINITION_MASK (this package
 * does not depend on the protocol; a gateway test checks the two are equal).
 */
export const DEFINITION_MASK = '__FIVO_MASKED__';

const normal = (name: string): string => name.toLowerCase().replace(/[^a-z0-9]/g, '');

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

/**
 * Free maps whose every value is masked and whose names are kept: the key of the map, by the
 * end of the class name (lower case, no separators) of the object that holds it.
 */
export const DEFINITION_VALUE_MAPS: Readonly<Record<string, string>> = {
  customhttpauthproperties: 'properties',
};

/** Sample messages: replaced whole. */
export const DEFINITION_CONTENT_KEYS = ['inboundtemplate', 'outboundtemplate'] as const;

/** A map entry's key that sounds like a secret (the same words mask.ts uses for code). */
const SECRET_ENTRY_KEY =
  /(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|apikey|auth(?:orization)?|credential|private[_-]?key|access[_-]?key|cookie|signature)/i;

export const DEFINITION_MASKING = {
  secretKeys: DEFINITION_SECRET_KEYS,
  secretSuffixes: DEFINITION_SECRET_SUFFIXES,
  secretSubtrees: DEFINITION_SECRET_SUBTREES,
  contentKeys: DEFINITION_CONTENT_KEYS,
  valueMaps: DEFINITION_VALUE_MAPS,
} as const;

/**
 * A listener's authentication entry (`pluginProperties`, by the class of the type). The
 * recorded channel holds Basic and Digest, so the list below names their `credentials`. The
 * other types are recorded in fixtures/channel-definition-4.5.2/listener-auth.json and each
 * has its own test: Custom Java Class `properties` (every value, names kept: rule 2b),
 * JavaScript `script` (rule 5) and OAuth 2.0 `verificationURL` (rule 6).
 */
const LISTENER_AUTH_PATHS = ['pluginProperties.*.credentials'] as const;

/**
 * The masked paths per connector type, as Mirth 4.x names the connector's properties class
 * (`@class`). Paths are under the connector's `properties`; `*` is any key. Each entry is
 * covered by a test (definition.test.ts) with a planted fake secret at every path. The list
 * names the secrets Mirth's own connectors hold; rule 1 to 6 above also catch the same names
 * in a plugin's properties.
 */
export const DEFINITION_MASKED_PATHS: Readonly<Record<string, readonly string[]>> = {
  'com.mirth.connect.connectors.tcp.TcpReceiverProperties': [],
  'com.mirth.connect.connectors.tcp.TcpDispatcherProperties': [],
  'com.mirth.connect.connectors.http.HttpReceiverProperties': LISTENER_AUTH_PATHS,
  'com.mirth.connect.connectors.http.HttpDispatcherProperties': [
    'password',
    'host (URL user part, query secrets)',
    'headers (secret-named entries)',
    'proxyPassword',
  ],
  'com.mirth.connect.connectors.jdbc.DatabaseReceiverProperties': ['password', 'url (secrets)'],
  'com.mirth.connect.connectors.jdbc.DatabaseDispatcherProperties': ['password', 'url (secrets)'],
  'com.mirth.connect.connectors.file.FileReceiverProperties': [
    'password',
    'schemeProperties.passPhrase',
  ],
  'com.mirth.connect.connectors.file.FileDispatcherProperties': [
    'password',
    'schemeProperties.passPhrase',
  ],
  'com.mirth.connect.connectors.smtp.SmtpDispatcherProperties': ['password'],
  'com.mirth.connect.connectors.ws.WebServiceDispatcherProperties': ['password'],
  'com.mirth.connect.connectors.ws.WebServiceReceiverProperties': LISTENER_AUTH_PATHS,
  'com.mirth.connect.connectors.dimse.DICOMReceiverProperties': [
    'keyStorePW',
    'keyPW',
    'trustStorePW',
  ],
  'com.mirth.connect.connectors.dimse.DICOMDispatcherProperties': [
    'passcode',
    'keyStorePW',
    'keyPW',
    'trustStorePW',
  ],
  'com.mirth.connect.connectors.doc.DocumentDispatcherProperties': ['password'],
  'com.mirth.connect.connectors.jms.JmsReceiverProperties': ['password'],
  'com.mirth.connect.connectors.jms.JmsDispatcherProperties': ['password'],
  'com.mirth.connect.connectors.js.JavaScriptReceiverProperties': ['script (secret literals)'],
  'com.mirth.connect.connectors.js.JavaScriptDispatcherProperties': ['script (secret literals)'],
  'com.mirth.connect.connectors.vm.VmReceiverProperties': [],
  'com.mirth.connect.connectors.vm.VmDispatcherProperties': [],
};

function secretKey(name: string): boolean {
  const word = normal(name);
  if (word === '') return false;
  return (
    (DEFINITION_SECRET_KEYS as readonly string[]).includes(word) ||
    DEFINITION_SECRET_SUFFIXES.some((suffix) => word.endsWith(suffix))
  );
}

const inList = (list: readonly string[], name: string): boolean => list.includes(normal(name));

/**
 * True for a key whose whole value the read masks by its name alone: a secret key, or a
 * credential map (M20 U5a: the save's route rule asks, to tell a typed secret from an address).
 */
export const isDefinitionSecretKey = (name: string): boolean =>
  !name.startsWith('@') && (secretKey(name) || inList(DEFINITION_SECRET_SUBTREES, name));

/** The masking walk. Counts every value it replaces or masks a piece of. */
class Masker {
  masked = 0;

  /** Every string or number under `value` becomes the mask; empty strings stay empty. */
  all(value: unknown): unknown {
    if (typeof value === 'string') {
      if (value === '') return value;
      this.masked++;
      return DEFINITION_MASK;
    }
    if (typeof value === 'number') {
      this.masked++;
      return DEFINITION_MASK;
    }
    if (Array.isArray(value)) return value.map((item) => this.all(item));
    if (isObj(value)) {
      const out: Record<string, unknown> = {};
      for (const [key, item] of Object.entries(value)) {
        out[key] = key.startsWith('@') ? item : this.all(item);
      }
      return out;
    }
    return value;
  }

  text(value: string, code: boolean): string {
    const found = code ? maskCode(value, DEFINITION_MASK) : maskText(value, DEFINITION_MASK);
    this.masked += found.masked;
    return found.text;
  }

  /** A free map (DEFINITION_VALUE_MAPS): every value becomes the mask, every name is kept. */
  mapValues(value: unknown): unknown {
    if (!isObj(value)) return this.all(value);
    const one = (item: unknown): unknown =>
      isObj(item) ? (this.entry(item, true) ?? this.all(item)) : this.all(item);
    const out: Record<string, unknown> = {};
    for (const [name, item] of Object.entries(value)) {
      if (name.startsWith('@')) out[name] = item;
      else if (normal(name) === 'entry')
        out[name] = Array.isArray(item) ? item.map(one) : one(item);
      else out[name] = this.all(item);
    }
    return out;
  }

  /**
   * A map entry (`{"string": ["key", "value"]}` and the like) with a secret-sounding key, or
   * with any key when `any` is set.
   */
  entry(value: Record<string, unknown>, any = false): Record<string, unknown> | undefined {
    const strings: string[] = [];
    for (const item of Object.values(value)) {
      if (typeof item === 'string') strings.push(item);
      if (Array.isArray(item) && typeof item[0] === 'string') strings.push(item[0]);
    }
    const key = strings[0];
    if (key === undefined || (!any && !SECRET_ENTRY_KEY.test(key))) return undefined;
    const out: Record<string, unknown> = {};
    let keyKept = false;
    for (const [name, item] of Object.entries(value)) {
      if (!keyKept && item === key) {
        out[name] = item;
        keyKept = true;
      } else if (!keyKept && Array.isArray(item) && item[0] === key) {
        out[name] = [item[0], ...item.slice(1).map((rest: unknown) => this.all(rest))];
        keyKept = true;
      } else {
        out[name] = name.startsWith('@') ? item : this.all(item);
      }
    }
    return out;
  }

  walk(value: unknown, key: string, inEntry: boolean): unknown {
    if (key !== '' && !key.startsWith('@')) {
      if (inList(DEFINITION_SECRET_SUBTREES, key) || secretKey(key)) return this.all(value);
      if (inList(DEFINITION_CONTENT_KEYS, key)) return this.all(value);
    }
    if (typeof value === 'string') {
      if (key.startsWith('@')) return value;
      return this.text(value, normal(key).endsWith('script'));
    }
    if (Array.isArray(value)) return value.map((item) => this.walk(item, key, inEntry));
    if (isObj(value)) {
      if (inEntry) {
        const masked = this.entry(value);
        if (masked !== undefined) return masked;
      }
      const holder = normal(key);
      const valueMap = Object.entries(DEFINITION_VALUE_MAPS).find(([cls]) => holder.endsWith(cls));
      const out: Record<string, unknown> = {};
      for (const [name, item] of Object.entries(value)) {
        out[name] =
          valueMap !== undefined && name === valueMap[1]
            ? this.mapValues(item)
            : this.walk(item, name, normal(name) === 'entry');
      }
      return out;
    }
    return value;
  }
}

export interface MaskedDefinition {
  definition: string;
  maskedFields: number;
}

/** Masks a parsed channel definition and serializes it. The input is not changed. */
export function maskChannelDefinition(parsed: unknown): MaskedDefinition {
  const masker = new Masker();
  const out = masker.walk(parsed, '', false);
  return { definition: JSON.stringify(out), maskedFields: masker.masked };
}

export interface DefinitionReadLimits {
  maxDefinitionBytes: number;
}

export interface DefinitionReadAnswer {
  definition: string;
  revision: number;
  engineVersion: string;
  maskedFields: number;
  sizeBytes: number;
}

/**
 * The read. `channelId` must already be a checked UUID; `engineVersion` is read by the
 * caller (`GET /api/server/version`). Throws ReadError: definition_too_large (the engine's
 * answer or the masked text is over the limit), not_found, bad_answer, engine_error.
 */
export async function runChannelDefinitionRead(
  transport: ReadTransport,
  channelId: string,
  engineVersion: string,
  limits: DefinitionReadLimits,
): Promise<DefinitionReadAnswer> {
  let answer;
  try {
    answer = await runBackup(transport, 'backup.channel', { channel_id: channelId }, limits);
  } catch (error) {
    if (error instanceof ReadError && error.code === 'answer_too_large') {
      throw new ReadError('definition_too_large');
    }
    throw error;
  }
  if (answer.revision === null) throw new ReadError('bad_answer');
  // runBackup has parsed this already; parsing again keeps runBackup unchanged.
  const { definition, maskedFields } = maskChannelDefinition(JSON.parse(answer.definition));
  const sizeBytes = Buffer.byteLength(definition, 'utf8');
  if (sizeBytes > limits.maxDefinitionBytes) throw new ReadError('definition_too_large');
  return { definition, revision: answer.revision, engineVersion, maskedFields, sizeBytes };
}
