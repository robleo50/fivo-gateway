/**
 * M20 U5a: a person's save of one channel from the editor (docs/design/
 * m20-engine-administrator.md, U5; D-172, D-174).
 *
 * The editor works on the answer of `read.channel_definition`: the whole definition with
 * every secret replaced by DEFINITION_MASK on the gateway. What it sends back is that text
 * with the person's changes, so a secret the person did not touch is still the mask word.
 * The save, on the gateway:
 *
 * 1. `GET /api/channels/{id}` (the backup's read): the engine's current definition and
 *    revision. Another revision than the one the person edited ends `updated: false`
 *    (`revision_moved`); nothing is sent.
 * 2. The current definition is masked exactly as the read masks it, and every value of the
 *    edited definition that still holds the mask word is put back from the current
 *    definition (restoreMaskedDefinition). A mask word with no source ends
 *    `mask_without_source`, before any write. The real values never leave this function
 *    but in the one PUT to the engine: they are not returned, thrown or logged.
 * 3. `PUT /api/channels/{id}` as XML in UTF-8 through `sendDefinition` (M20: a JSON body is
 *    stored with every character outside ASCII as `?` on a windows-1252 JVM), with the
 *    one query `startEdit` (writes/channel-guard.ts; never `override`), once, never retried;
 *    then one more GET, as XML, compared with what
 *    was sent (`storedDiffers`): another definition ends `stored_differs`, a read that fails
 *    `save_unverified`. Neither is ever answered as saved, and nothing is written again.
 *
 * How a mask word finds its source (restoreMaskedDefinition):
 * - through objects by key;
 * - a connector (an object with `metaDataId`) by its `metaDataId`, and only while its `name`
 *   and `transportName` are what the engine has: a removed, renamed or retyped connector has
 *   no source, whatever its position in the list;
 * - any other list item (a step, a rule, a map entry) only as a whole: the item must be
 *   exactly what the read showed for one item of the same list (its `sequenceNumber` may
 *   differ, so steps can be moved or others removed), and it is taken whole from the engine.
 *   Items that read the same are told apart by their order, and only while none of them
 *   was added or removed (otherwise there is no source);
 * - a text that holds the mask word (a URL with a masked password, a script with a masked
 *   literal) line by line (M38 C0a): a masked piece is put back where its whole line is exactly
 *   the line the read showed and has one certain source, and in a login call only while every
 *   line of the call is (reads/mask.ts restoreMaskedValue). A login is so never sent to another
 *   address by an edit beside it in the call;
 * - a filter rule or transformer step whose script was edited: from the one step of the same
 *   list that differs in nothing but its script, name and switch, that no other item of the
 *   edited list is, and whose masked lines are all still there.
 *
 * A masked secret never follows a connector to another destination (the route rule, decided
 * 21 Dec): when a connector keeps a masked value anywhere in it and anything in its
 * `properties` changed that is not on the short list SECRET_ROUTE_HARMLESS_KEYS (and is not
 * itself a secret typed again), nothing is restored for it: the save ends
 * `secret_destination_changed` before any write, with the connector's `metaDataId`. The rule
 * fails closed: a property the code does not know counts as one that decides where, or how
 * safely, the secrets travel. An address is compared as text, so a changed Velocity variable
 * is a change whatever it resolves to. Two cases are not a change of destination (M38 C0a):
 * the user name and password of a File connector that stays on the local file system (nothing
 * is sent anywhere), and an edit of a JavaScript connector's own script while no other property
 * of it holds a masked value (the line rule above holds the script's logins to their calls).
 */
import {
  DEFINITION_CONTENT_KEYS,
  DEFINITION_MASK,
  isDefinitionSecretKey,
  maskChannelDefinition,
} from './reads/definition';
import { runBackup } from './reads/backup';
import type { BackupLimits } from './reads/backup';
import { channelOf } from './reads/channel';
import { restoreMaskedValue } from './reads/mask';
import { channelSecretValues } from './reads/secret-keys';
import { isObj, str } from './reads/mirth-json';
import { ReadError } from './reads/run';
import type { ReadTransport } from './reads/run';
import { guardedRead, nothingWritten } from './writes/channel-guard';
import type { ChannelNotTaken } from './writes/channel-guard';
import {
  DefinitionWriteError,
  definitionWriteXml,
  engineClock,
  sendDefinition,
  storedDiffers,
} from './writes/definition-write';
import type { DefinitionWriteErrorCode } from './writes/definition-write';
import { numbersKept, xmlNumbersKept } from './numbers';

export { numbersKept, xmlNumbersKept };

export type ChannelSaveErrorCode =
  | 'mask_without_source'
  | 'secret_destination_changed'
  | 'number_not_kept'
  | 'bad_definition'
  /** A character XML 1.0 does not allow (a control character): nothing was sent. */
  | 'forbidden_character'
  /** The engine took the save and holds something other than what was sent. */
  | 'stored_differs'
  /** The engine took the save; the read after it failed, so it could not be checked. */
  | 'save_unverified'
  | 'definition_too_large'
  | 'not_found'
  | 'answer_too_large'
  | 'bad_answer'
  | 'engine_error';

/** A save that could not be sent or whose answer is not understood. A fixed code only. */
export class ChannelSaveError extends Error {
  constructor(
    readonly code: ChannelSaveErrorCode,
    /** `secret_destination_changed`: the connectors whose secrets must be typed again. */
    readonly connectors: readonly number[] = [],
  ) {
    super(`channel save: ${code}`);
    this.name = 'ChannelSaveError';
  }
}

/**
 * A connector that keeps a masked value while its route changed. Places only: the
 * connector's `metaDataId` and the keys of the changed properties, never a value.
 */
export interface SecretRoutePlace {
  /** 0 is the source connector. */
  metaDataId: number;
  /** The changed properties that refuse the restore, as key paths under `properties`. */
  changed: string[];
}

/** Thrown by restoreMaskedDefinition. Carries places, nothing of the definition's values. */
export class SecretRouteChangedError extends Error {
  constructor(readonly places: readonly SecretRoutePlace[]) {
    super('secret_destination_changed');
    this.name = 'SecretRouteChangedError';
  }
}

const normalKey = (name: string): string => name.toLowerCase().replace(/[^a-z0-9]/g, '');

/**
 * Properties known to decide where, or how safely, a connector's secrets travel, by key name
 * (lower case, no separators), from Mirth 4.0.1 and 4.5.2's own connectors. The rule does not
 * need this list (anything not harmless refuses); it records what is known, and a test holds
 * that no name is on both lists and that every property of the made-up definitions is on one.
 */
export const SECRET_ROUTE_KEYS = [
  // The transport itself.
  'class',
  'version',
  // TCP, DICOM, listeners: host and port.
  'remoteaddress',
  'remoteport',
  'overridelocalbinding',
  'localaddress',
  'localport',
  'host',
  'port',
  'contextpath',
  'listenerconnectorproperties',
  // HTTP sender: the URL, the method, the proxy, the authentication, headers and parameters.
  'method',
  'useproxyserver',
  'proxyaddress',
  'proxyport',
  'useauthentication',
  'authenticationtype',
  'usepreemptiveauthentication',
  'username',
  'headers',
  'parameters',
  'entry',
  'string',
  'list',
  'useheadersvariable',
  'headersvariable',
  'useparametersvariable',
  'parametersvariable',
  // Database: the JDBC URL and driver, and the statement or script.
  'url',
  'driver',
  'query',
  'select',
  'usescript',
  // Receivers: the published service, polling and batching.
  'servicename',
  'pollconnectorproperties',
  'canbatch',
  // File (FTP, SFTP, SMB, S3, WebDAV): the scheme, the host and path, the checks.
  'scheme',
  'schemeproperties',
  'hostkeychecking',
  'knownhostsfile',
  'keyfile',
  'keyauth',
  'passwordauth',
  'anonymous',
  'secure',
  'passive',
  'outputpattern',
  'region',
  // SMTP.
  'smtphost',
  'smtpport',
  'encryption',
  'authentication',
  'to',
  'cc',
  'bcc',
  'from',
  'replyto',
  // Web Service sender.
  'wsdlurl',
  'locationuri',
  'service',
  'soapaction',
  // DICOM: TLS and its stores.
  'tls',
  'keystore',
  'truststore',
  'noclientauth',
  'nossl2',
  // Document writer.
  'documenttype',
  'encrypt',
  // JMS.
  'usejndi',
  'jndiproviderurl',
  'jndiinitialcontextfactory',
  'jndiconnectionfactoryname',
  'connectionfactoryclass',
  'connectionproperties',
  'destinationname',
  // The property that names another connection or channel, and a script.
  'channelid',
  'script',
  // The source's response settings.
  'responsevariable',
  // Authentication plugins of a listener.
  'pluginproperties',
  'authtype',
  'realm',
  'isusecredentialsvariable',
  'credentialsvariable',
  // Library resources (code the connector loads).
  'resourceids',
] as const;

/**
 * The only changes that never refuse a restore: timeouts, queue and retry settings, and
 * templates that hold no destination. By key name (lower case, no separators), and only
 * directly under `properties` or its `destinationConnectorProperties`,
 * `sourceConnectorProperties` or `pollConnectorProperties`: the same name deeper (a plugin's,
 * a scheme's) is not known and refuses.
 */
export const SECRET_ROUTE_HARMLESS_KEYS = [
  // Timeouts and sizes.
  'timeout',
  'sockettimeout',
  'sendtimeout',
  'responsetimeout',
  'receivetimeout',
  'buffersize',
  'reconnectinterval',
  'reconnectintervalmillis',
  'keepconnectionopen',
  // Queue and retry (destinationConnectorProperties).
  'queueenabled',
  'sendfirst',
  'retrycount',
  'retryintervalmillis',
  'regeneratetemplate',
  'rotate',
  'includefiltertransformer',
  'threadcount',
  'threadassignmentvariable',
  'validateresponse',
  'reattachattachments',
  // The source's queue (sourceConnectorProperties).
  'queuebuffersize',
  'processbatch',
  'firstresponse',
  'processingthreads',
  'respondafterprocessing',
  // How often a polling source looks (pollConnectorProperties).
  'pollingfrequency',
  // What is sent, with no destination in it.
  'template',
  'content',
  'body',
  'subject',
  'envelope',
  'channeltemplate',
  'charset',
  'charsetencoding',
  'contenttype',
] as const;

const HARMLESS_PARENTS = [
  'destinationconnectorproperties',
  'sourceconnectorproperties',
  'pollconnectorproperties',
];
const MAX_ROUTE_PLACES = 50;
const MAX_ROUTE_CHANGES = 20;
const MAX_ROUTE_PATH_CHARS = 120;

/** A changed leaf that never refuses: a harmless name at a known depth, or a secret itself. */
function harmlessChange(path: readonly string[], masked: unknown): boolean {
  // The place was wholly a secret on the engine: a change there is a secret typed or cleared.
  if (masked === DEFINITION_MASK) return true;
  // Under a key the read masks by its name (a password, a credential map): the same.
  if (path.some((key) => !key.startsWith('[') && isDefinitionSecretKey(key))) return true;
  const last = path[path.length - 1];
  if (last === undefined || last.startsWith('[') || last.startsWith('@')) return false;
  if (!(SECRET_ROUTE_HARMLESS_KEYS as readonly string[]).includes(normalKey(last))) return false;
  if (path.length === 1) return true;
  return path.length === 2 && HARMLESS_PARENTS.includes(normalKey(path[0] as string));
}

/** A transformer's sample messages: masked as message content, not as a credential. */
export const isSampleTemplateKey = (key: string): boolean =>
  (DEFINITION_CONTENT_KEYS as readonly string[]).includes(normalKey(key));

/**
 * True when a connector keeps a masked secret: the mask word anywhere in it but in a sample
 * message (those are message content; the messages go where the connector sends anyway).
 */
const holdsSecretMask = (value: unknown, key = ''): boolean => {
  if (isSampleTemplateKey(key)) return false;
  if (typeof value === 'string') return value.includes(DEFINITION_MASK);
  if (Array.isArray(value)) return value.some((item) => holdsSecretMask(item, key));
  if (isObj(value))
    return Object.entries(value).some(([name, item]) => holdsSecretMask(item, name));
  return false;
};

/** What one restore found: the connectors whose restore the route rule refuses. */
interface RestoreContext {
  refused: SecretRoutePlace[];
  /** The passwords of the engine's own channel (the read masked their repeats too). */
  values: readonly string[];
  /** Where the walk is: keys and list positions, and a connector as its `metaDataId`. */
  path: string[];
}

const newContext = (current: unknown): RestoreContext => ({
  refused: [],
  values: channelSecretValues(channelOf(current)),
  path: [],
});

const SCRIPT_WORDS: Readonly<Record<string, string>> = {
  deployscript: 'the deploy script',
  undeployscript: 'the undeploy script',
  preprocessingscript: 'the preprocessor script',
  postprocessingscript: 'the postprocessor script',
};

/** A place in words a person can find it by: fixed words, ids and positions, never a value. */
function placeWords(path: readonly string[]): string {
  const channelScript =
    SCRIPT_WORDS[normalKey(path.find((key) => normalKey(key) !== 'channel') ?? '')];
  if (channelScript !== undefined) return channelScript;
  const connector = path.find((key) => key.startsWith('#'));
  const where =
    connector === undefined
      ? 'the channel'
      : connector === '#0'
        ? 'the source connector'
        : // The id comes from the edited definition: named only when it is a number.
          /^#\d{1,9}$/.test(connector)
          ? `the destination with id ${connector.slice(1)}`
          : 'a connector';
  const part = path
    .map(normalKey)
    .find((key) => key === 'filter' || key === 'transformer' || key === 'responsetransformer');
  if (part === undefined) {
    return normalKey(path[path.length - 1] ?? '') === 'script'
      ? `the script of ${where}`
      : `a setting of ${where}`;
  }
  const at = [...path].reverse().find((key) => /^\[\d+\]$/.test(key));
  const word =
    part === 'filter'
      ? 'filter rule'
      : part === 'transformer'
        ? 'transformer step'
        : 'response transformer step';
  return `${word}${at === undefined ? '' : ` ${Number(at.slice(1, -1)) + 1}`} of ${where}`;
}

/** Thrown by restoreMaskedDefinition. Carries the place in fixed words, nothing else. */
export class MaskWithoutSourceError extends Error {
  constructor(readonly place: string = 'the channel') {
    super('mask_without_source');
    this.name = 'MaskWithoutSourceError';
  }
}

/** Mirth's File connectors, by the end of their properties' class. */
const FILE_CONNECTOR = /\.file\.File(?:Receiver|Dispatcher)Properties$/;

/** A File connector on the local file system: its user name and password are sent nowhere. */
const isLocalFile = (connector: Record<string, unknown>): boolean => {
  const properties = connector.properties;
  return (
    isObj(properties) &&
    typeof properties['@class'] === 'string' &&
    FILE_CONNECTOR.test(properties['@class']) &&
    properties.scheme === 'FILE'
  );
};

/**
 * True when a connector keeps a masked secret the route rule is about. A File connector that
 * was local and stays local has none in its user name and password (Mirth fills both with its
 * default word): only another masked value of it counts. A change of the scheme counts all.
 */
function keepsRoutedSecret(
  edited: Record<string, unknown>,
  masked: Record<string, unknown>,
): boolean {
  if (!isLocalFile(edited) || !isLocalFile(masked)) return holdsSecretMask(edited);
  const properties = Object.fromEntries(
    Object.entries(edited.properties as Record<string, unknown>).filter(
      ([key]) => key !== 'username' && key !== 'password',
    ),
  );
  return holdsSecretMask({ ...edited, properties });
}

/** No property of the connector but its script holds a masked value (a JavaScript connector). */
const onlyScriptHoldsMask = (connector: Record<string, unknown>): boolean =>
  isObj(connector.properties) &&
  Object.entries(connector.properties).every(([key, item]) => key === 'script' || !holdsMask(item));

const holdsMask = (value: unknown): boolean => {
  if (typeof value === 'string') return value.includes(DEFINITION_MASK);
  if (Array.isArray(value)) return value.some(holdsMask);
  if (isObj(value)) return Object.values(value).some(holdsMask);
  return false;
};

function same(a: unknown, b: unknown, top = false): boolean {
  if (a === b) return true;
  if (Array.isArray(a) || Array.isArray(b)) {
    return (
      Array.isArray(a) &&
      Array.isArray(b) &&
      a.length === b.length &&
      a.every((item, index) => same(item, b[index]))
    );
  }
  if (isObj(a) && isObj(b)) {
    // A step's position is not part of what it is: steps may be moved.
    const keys = (o: Record<string, unknown>): string[] =>
      Object.keys(o).filter((key) => !(top && key === 'sequenceNumber'));
    const left = keys(a);
    return left.length === keys(b).length && left.every((key) => key in b && same(a[key], b[key]));
  }
  return false;
}

const isConnector = (value: unknown): value is Record<string, unknown> =>
  isObj(value) && typeof value.metaDataId === 'number';

/** The same connector: its id, its name and its transport are what the engine has. */
const sameConnector = (a: Record<string, unknown>, b: unknown): boolean =>
  isConnector(b) &&
  a.metaDataId === b.metaDataId &&
  a.name === b.name &&
  a.transportName === b.transportName;

const listOf = (value: unknown): unknown[] =>
  value === undefined ? [] : Array.isArray(value) ? value : [value];

const isEntryKey = (key: string): boolean => key.toLowerCase() === 'entry';

/** The changed places of a connector's `properties` that refuse a restore. Keys only. */
function routeChanges(edited: unknown, masked: unknown): string[] {
  const found: string[] = [];
  const note = (path: readonly string[]): void => {
    const text = path.join('.').replace(/\.\[/g, '[');
    const place =
      text.length > MAX_ROUTE_PATH_CHARS ? `${text.slice(0, MAX_ROUTE_PATH_CHARS)}...` : text;
    if (found.length < MAX_ROUTE_CHANGES && !found.includes(place)) found.push(place);
  };
  const walk = (e: unknown, m: unknown, path: readonly string[]): void => {
    if (same(e, m)) return;
    if (isObj(e) && isObj(m)) {
      for (const key of new Set([...Object.keys(e), ...Object.keys(m)])) {
        walk(e[key], m[key], [...path, key]);
      }
      return;
    }
    if (Array.isArray(e) || Array.isArray(m)) {
      // Mirth's JSON writes a list of one as the item itself: both forms are one list.
      const [el, ml] = [listOf(e), listOf(m)];
      // The same items in another order (headers moved): nothing was added or changed.
      const left = [...ml];
      const moved =
        el.length === ml.length &&
        el.every((item) => {
          const at = left.findIndex((candidate) => same(item, candidate));
          if (at === -1) return false;
          left.splice(at, 1);
          return true;
        });
      if (moved) return;
      for (let index = 0; index < Math.max(el.length, ml.length); index++) {
        walk(el[index], ml[index], [...path, `[${index}]`]);
      }
      return;
    }
    if (!harmlessChange(path, m)) note(path.length === 0 ? ['properties'] : path);
  };
  walk(edited, masked, []);
  return found;
}

/**
 * One list. `masked` and `raw` are the same list of the engine's definition, as the read
 * showed it and as the engine holds it: the same length, item for item.
 */
function restoreList(
  edited: unknown[],
  masked: unknown[],
  raw: unknown[],
  context: RestoreContext,
): unknown[] {
  return edited.map((item, index) => {
    if (isConnector(item)) {
      const at = masked.reduce<number[]>(
        (found, candidate, position) =>
          isConnector(candidate) && candidate.metaDataId === item.metaDataId
            ? [...found, position]
            : found,
        [],
      );
      const position = at.length === 1 ? (at[0] as number) : -1;
      return restoreValue(item, masked[position], raw[position], '', context);
    }
    if (!holdsMask(item)) return item;
    context.path.push(`[${index}]`);
    // Not a connector: the item is kept only whole, exactly as the read showed it.
    const candidates = masked.reduce<number[]>(
      (found, candidate, position) => (same(item, candidate, true) ? [...found, position] : found),
      [],
    );
    // Items that read the same (two credentials, both masked whole) are told apart by their
    // order, and only while none was added or removed: with one gone, which one is not
    // known, and the wrong secret would be kept. Then there is no source.
    const twins = edited.reduce<number[]>(
      (found, other, at) => (same(other, item, true) ? [...found, at] : found),
      [],
    );
    const position = twins.length === candidates.length ? candidates[twins.indexOf(index)] : -1;
    if (candidates.length === 0) {
      const step = restoreEditedStep(item, edited, masked, raw, context);
      context.path.pop();
      return step;
    }
    if (position === undefined || position === -1 || position >= raw.length) {
      throw new MaskWithoutSourceError(placeWords(context.path));
    }
    const source: unknown = structuredClone(raw[position]);
    if (isObj(source) && isObj(item) && 'sequenceNumber' in item) {
      source.sequenceNumber = item.sequenceNumber;
    }
    context.path.pop();
    return source;
  });
}

/** What an edit of a step may change while a masked line of its script is put back. */
const STEP_EDITS = ['sequenceNumber', 'name', 'enabled', 'script'];

const isStep = (value: unknown): value is Record<string, unknown> =>
  isObj(value) && 'sequenceNumber' in value && typeof value.script === 'string';

/** The same rule or step but for its script, name, switch and position. */
const sameStep = (a: Record<string, unknown>, b: unknown): boolean => {
  if (!isStep(b)) return false;
  const rest = (step: Record<string, unknown>): Record<string, unknown> =>
    Object.fromEntries(Object.entries(step).filter(([key]) => !STEP_EDITS.includes(key)));
  return same(rest(a), rest(b));
};

/**
 * M38 C0a: a rule or step whose script was edited and still holds a mask word. Its source is
 * the one engine step that is not in the edited list as it was and whose masked lines this
 * script still holds; no other edited step may have the same source (a copy).
 */
function restoreEditedStep(
  item: unknown,
  edited: readonly unknown[],
  masked: readonly unknown[],
  raw: readonly unknown[],
  context: RestoreContext,
): unknown {
  const fail = (): never => {
    throw new MaskWithoutSourceError(placeWords(context.path));
  };
  if (!isStep(item) || raw.length !== masked.length) return fail();
  const sourcesOf = (step: Record<string, unknown>): { at: number; script: string }[] =>
    masked.flatMap((candidate, at) => {
      const engine = raw[at];
      if (!sameStep(step, candidate) || !isStep(candidate) || !isStep(engine)) return [];
      if (edited.some((other) => same(other, candidate, true))) return [];
      const script = restoreMaskedValue(
        step.script as string,
        candidate.script as string,
        engine.script as string,
        DEFINITION_MASK,
        context.values,
      );
      return script === undefined ? [] : [{ at, script }];
    });
  const sources = sourcesOf(item);
  const source = sources[0];
  if (source === undefined || sources.length > 1) return fail();
  const copied = edited.some(
    (other) =>
      other !== item &&
      isStep(other) &&
      !masked.some((candidate) => same(other, candidate, true)) &&
      holdsMask(other.script) &&
      sourcesOf(other).some(({ at }) => at === source.at),
  );
  if (copied) return fail();
  // Everything but the script is as edited: sameStep holds what may differ to a fixed list,
  // so a mask word elsewhere in the step is where the engine has it too.
  const engine = structuredClone(raw[source.at]) as Record<string, unknown>;
  for (const key of STEP_EDITS) if (key in item) engine[key] = item[key];
  engine.script = source.script;
  return engine;
}

function restoreValue(
  edited: unknown,
  masked: unknown,
  raw: unknown,
  key: string,
  context: RestoreContext,
): unknown {
  if (typeof edited === 'string') {
    if (!edited.includes(DEFINITION_MASK)) return edited;
    // What the read showed there, and the engine has a value for it.
    if (typeof masked === 'string' && masked === edited) {
      if (typeof raw === 'string' || typeof raw === 'number') return raw;
    } else if (typeof masked === 'string' && typeof raw === 'string') {
      const restored = restoreMaskedValue(edited, masked, raw, DEFINITION_MASK, context.values);
      if (restored !== undefined) return restored;
    }
    throw new MaskWithoutSourceError(placeWords(context.path));
  }
  // Mirth's JSON writes a list of one as the item itself: both forms are one list.
  if (Array.isArray(edited) || (isEntryKey(key) && edited !== null && edited !== undefined)) {
    const maskedList = listOf(masked);
    const rawList = listOf(raw);
    const out = restoreList(
      listOf(edited),
      maskedList,
      // Not the same shape (never so for a definition the read just masked): no source.
      rawList.length === maskedList.length ? rawList : [],
      context,
    );
    return Array.isArray(edited) ? out : out[0];
  }
  if (isObj(edited)) {
    if (Array.isArray(masked)) {
      // The engine holds a list where the editor sent one item.
      return restoreList(
        [edited],
        masked,
        listOf(raw).length === masked.length ? listOf(raw) : [],
        context,
      )[0];
    }
    let from = isObj(masked) && isObj(raw) ? { masked, raw } : undefined;
    // A connector on either side: the same one on both, or no source. (An edited connector
    // with its `metaDataId` taken out is not the engine's connector either.)
    if (
      from !== undefined &&
      (isConnector(edited) || isConnector(from.masked)) &&
      !(isConnector(edited) && sameConnector(edited, from.masked))
    ) {
      from = undefined;
    }
    // The route rule: a connector that keeps a masked value while a property that may decide
    // where its secrets travel changed. Noted here, refused as a whole once the walk is done.
    if (from !== undefined && isConnector(edited) && keepsRoutedSecret(edited, from.masked)) {
      const changed = routeChanges(edited.properties, from.masked.properties).filter(
        (place) => !(place === 'script' && onlyScriptHoldsMask(edited)),
      );
      if (changed.length > 0 && context.refused.length < MAX_ROUTE_PLACES) {
        context.refused.push({ metaDataId: edited.metaDataId as number, changed });
      }
    }
    const out: Record<string, unknown> = {};
    const own = isConnector(edited) ? [`#${edited.metaDataId as number}`] : [];
    context.path.push(...own);
    for (const [name, item] of Object.entries(edited)) {
      context.path.push(name);
      out[name] = restoreValue(item, from?.masked[name], from?.raw[name], name, context);
      context.path.pop();
    }
    if (own.length > 0) context.path.pop();
    return out;
  }
  return edited;
}

/**
 * Puts every value that still holds the mask word back from the engine's definition.
 * `masked` must be `current` as maskChannelDefinition masks it. Returns a new tree; the
 * inputs are not changed. Throws MaskWithoutSourceError, and SecretRouteChangedError when a
 * connector keeps a masked value while its route changed (nothing is returned then: no
 * restored value leaves this function).
 */
export function restoreMaskedDefinition(
  edited: unknown,
  masked: unknown,
  current: unknown,
): unknown {
  const context = newContext(current);
  const restored = restoreValue(edited, masked, current, '', context);
  if (context.refused.length > 0) throw new SecretRouteChangedError(context.refused);
  return restored;
}

/**
 * The connectors of an edited definition whose masked values must be typed again (the route
 * rule), for Fivo's api, which has only the masked definition. Places, never a value. Throws
 * MaskWithoutSourceError.
 */
export function secretRouteChanges(edited: unknown, masked: unknown): SecretRoutePlace[] {
  const context = newContext(masked);
  restoreValue(edited, masked, masked, '', context);
  return context.refused;
}

/**
 * Where an edited definition holds a mask word the engine's definition has no source for: the
 * first such place in words, when the save would be refused `mask_without_source`. For Fivo's
 * api, which has only the masked definition: no real value is needed to answer.
 */
export function maskWithoutSourcePlace(edited: unknown, masked: unknown): string | undefined {
  try {
    restoreValue(edited, masked, masked, '', newContext(masked));
    return undefined;
  } catch (error) {
    if (error instanceof MaskWithoutSourceError) return error.place;
    throw error;
  }
}

/** Whether a save would be refused `mask_without_source` (maskWithoutSourcePlace). */
export const hasMaskWithoutSource = (edited: unknown, masked: unknown): boolean =>
  maskWithoutSourcePlace(edited, masked) !== undefined;

export interface ChannelSaveAnswer {
  /** False: the engine is at another revision, or it did not take the definition. */
  updated: boolean;
  /** The engine's revision before the write. */
  revision: number;
  /** The engine's revision after the write; null when it could not be read. */
  revisionAfter: number | null;
  /** How many values were put back from the engine's definition. */
  restored: number;
  /** As `RollbackAnswer.notTaken` (rollback.ts): nothing was written, and the true reason. */
  notTaken?: ChannelNotTaken;
}

/** Mirth answers the update with a boolean: `{"boolean":true}` as JSON, or bare. */
function updatedOf(body: string): boolean | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(body.trim());
  } catch {
    return undefined;
  }
  if (typeof parsed === 'boolean') return parsed;
  if (isObj(parsed)) {
    const keys = Object.keys(parsed);
    if (keys.length === 1 && typeof parsed.boolean === 'boolean') return parsed.boolean;
  }
  return undefined;
}

const countMask = (text: string): number => text.split(DEFINITION_MASK).length - 1;

/**
 * Saves an edited, masked definition over one channel. `channelId` must already be a checked
 * UUID. Throws ChannelSaveError; resolves `updated: false` when the revision moved.
 */
export async function runChannelSave(
  engine: ReadTransport,
  channelId: string,
  definition: string,
  limits: BackupLimits,
  expectedRevision: number,
): Promise<ChannelSaveAnswer> {
  const transport = engineClock(engine);
  const id = channelId.toLowerCase();
  let edited: unknown;
  try {
    edited = JSON.parse(definition);
  } catch {
    throw new ChannelSaveError('bad_definition');
  }
  if (!isObj(edited)) throw new ChannelSaveError('bad_definition');
  const editedChannel = channelOf(edited);
  // A definition of another channel is never written over this one.
  if (str(editedChannel.id, 64)?.toLowerCase() !== id || !isObj(editedChannel.sourceConnector)) {
    throw new ChannelSaveError('bad_definition');
  }
  // Before any call: an edited text that cannot be written as XML (a character XML 1.0 does
  // not allow, too large once written) reads nothing and sends nothing.
  try {
    definitionWriteXml('update-channel', definition, { maxBytes: limits.maxDefinitionBytes });
  } catch (error) {
    if (error instanceof DefinitionWriteError) throw new ChannelSaveError(writeCode(error.code));
    throw error;
  }

  // The engine's own XML of the last read, held here only for xmlNumbersKept: never kept,
  // returned or logged.
  let engineXml = '';
  const reading: ReadTransport = {
    call: async (spec) => {
      const answer = await transport.call(spec);
      if (spec.method === 'GET') engineXml = answer.body;
      return answer;
    },
  };
  const read = async (): Promise<{ revision: number | null; definition: string }> => {
    try {
      return await runBackup(reading, 'backup.channel', { channel_id: id }, limits);
    } catch (error) {
      if (error instanceof ReadError) {
        throw new ChannelSaveError(
          error.code === 'not_found' ||
            error.code === 'answer_too_large' ||
            error.code === 'bad_answer'
            ? error.code
            : 'engine_error',
        );
      }
      throw error;
    }
  };
  const { current, guard } = await guardedRead(transport, read, expectedRevision);
  if (current.revision === null) throw new ChannelSaveError('bad_answer');
  const revision = current.revision;
  // Edited on the engine since the person read it: nothing is overwritten.
  if (revision !== expectedRevision) {
    return { updated: false, revision, revisionAfter: null, restored: 0 };
  }
  // The definition is written back from parsed JSON. A number the engine wrote in a form
  // JavaScript does not give back (`1.0`, `1E3`, more digits than a double holds) would
  // change in a place nobody edited: such a channel is not saved from the editor. Still so
  // with XML (M20): the read turns an element's text that looks like a number into a JSON
  // number as the engine's own JSON does (`<x>1.50</x>` reads as `1.50`), and the merge
  // works on parsed values, so `1.50` would be written back as `1.5`.
  if (!numbersKept(current.definition) || !xmlNumbersKept(engineXml)) {
    throw new ChannelSaveError('number_not_kept');
  }

  const raw: unknown = JSON.parse(current.definition);
  const masked: unknown = JSON.parse(maskChannelDefinition(raw).definition);
  let restored: unknown;
  try {
    // The wrapper (`{"channel": ...}`) is the engine's; both sides are walked from the top.
    restored = restoreMaskedDefinition(
      isObj(edited.channel) ? edited : { channel: edited },
      isObj(masked) && isObj(masked.channel) ? masked : { channel: masked },
      isObj(raw) && isObj(raw.channel) ? raw : { channel: raw },
    );
  } catch (error) {
    if (error instanceof MaskWithoutSourceError) throw new ChannelSaveError('mask_without_source');
    if (error instanceof SecretRouteChangedError) {
      throw new ChannelSaveError(
        'secret_destination_changed',
        error.places.map((place) => place.metaDataId),
      );
    }
    throw error;
  }
  const text = JSON.stringify(restored);
  // The mask word is never written into an engine: a restore that left one is refused.
  if (text.includes(DEFINITION_MASK)) throw new ChannelSaveError('mask_without_source');
  if (Buffer.byteLength(text, 'utf8') > limits.maxDefinitionBytes) {
    throw new ChannelSaveError('definition_too_large');
  }

  // M20: as XML in UTF-8 through the one write helper (writes/definition-write.ts), with the
  // revision just read. The one query, `startEdit`, names the time of the last change that was
  // read (writes/channel-guard.ts); `override` is never sent. Once, never retried. What cannot
  // be written as XML is refused here, before anything is sent.
  const response = await sendDefinition(transport, { call: 'update-channel', id }, text, {
    maxBytes: limits.maxDefinitionBytes,
    revision,
    modifiedAt: transport.now(),
    startEdit: guard.startEdit,
  }).catch((error: unknown) => {
    if (error instanceof DefinitionWriteError) throw new ChannelSaveError(writeCode(error.code));
    // Sent, and no answer came: the engine may have taken it. Never sent again.
    throw new ChannelSaveError('save_unverified');
  });
  const restoredCount = countMask(definition);
  if (response.status === 409) {
    return { updated: false, revision, revisionAfter: null, restored: restoredCount };
  }
  if (response.status === 404) throw new ChannelSaveError('not_found');
  const refused = {
    updated: false,
    revision,
    revisionAfter: null,
    restored: restoredCount,
    ...(guard.refusal === undefined ? {} : { notTaken: guard.refusal }),
  };
  if (response.status >= 500) {
    if (await nothingWritten(guard, current, read)) return refused;
    throw new ChannelSaveError('save_unverified');
  }
  if (response.status !== 200) throw new ChannelSaveError('engine_error');
  const updated = updatedOf(response.body);
  // An answer that is not understood says nothing about what the engine did.
  if (updated === undefined) throw new ChannelSaveError('save_unverified');
  if (!updated) return refused;
  // M20: the engine took it; what it holds now must be what was sent (a windows-1252 JVM, a
  // definition the engine rewrites). Read once, never written again. Never "saved" unless
  // the read shows exactly what was sent.
  let after: { revision: number | null; definition: string };
  try {
    after = await read();
  } catch {
    throw new ChannelSaveError('save_unverified');
  }
  if (storedDiffers('channel', response.sent, after.definition)) {
    throw new ChannelSaveError('stored_differs');
  }
  return { updated: true, revision, revisionAfter: after.revision, restored: restoredCount };
}

/** The write helper's refusals, each as the save's own code. Nothing was sent. */
function writeCode(code: DefinitionWriteErrorCode): ChannelSaveErrorCode {
  if (code === 'too_large') return 'definition_too_large';
  return code;
}
