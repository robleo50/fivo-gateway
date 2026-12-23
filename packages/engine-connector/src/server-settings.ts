/**
 * M20 U8c: the engine's named server settings (openspec change
 * m20-engine-alerts-and-settings-writes, design.md sections 1, 4, 6 and 7).
 *
 * Six fields are read, backed up and written, and no other. The engine saves a settings PUT
 * field by field and only the fields it is sent (design.md S3; ServerSettings.java:93-148), so
 * a write here holds only the fields whose value differs from what was just read. Every other
 * field, the whole mail block among them, is never sent and so stays as the engine holds it.
 * The engine writes a mail password it is sent into its own event log in clear (S8): no body
 * built here can hold a mail element, and the allow-list checks every body again.
 *
 * Read and written as XML in UTF-8: the engine's JSON form loses characters outside ASCII on a
 * JVM whose default charset is windows-1252 (S7). The XML is read here by its own small
 * reader, because the definition converter turns a text like `007` or `true` into a number or
 * a boolean, and a name must come back with its exact characters.
 *
 * The mail host, user name and password are kept in memory for one comparison: after a write
 * they must be what they were before it. They are in no answer, digest, backup, log line or
 * error. Nothing here logs, and no error carries any part of a value or of the engine's
 * answer: a fixed code only.
 */
import { createHash } from 'node:crypto';
import { SaxesParser } from 'saxes';
import { ReadError } from './reads/errors';
import type { ReadTransport } from './reads/run';

export const SERVER_SETTINGS_PATH = '/api/server/settings';
/** The allow-list id of the one call that writes the named server settings. */
export const UPDATE_SERVER_SETTINGS_CALL = 'update-server-settings';
export const SERVER_SETTINGS_BODY_KIND = 'server-settings-xml';

const TEXT_FIELDS = ['environmentName', 'serverName', 'loginNotificationMessage'] as const;
const BOOLEAN_FIELDS = ['clearGlobalMap', 'loginNotificationEnabled'] as const;
/** The six fields, by the engine's element names, in the one order every digest uses. */
export const SERVER_SETTINGS_ELEMENTS = [
  'environmentName',
  'serverName',
  'clearGlobalMap',
  'queueBufferSize',
  'loginNotificationEnabled',
  'loginNotificationMessage',
] as const;
export type ServerSettingsElement = (typeof SERVER_SETTINGS_ELEMENTS)[number];
const SECRET_ELEMENTS = ['smtpHost', 'smtpUsername', 'smtpPassword'] as const;
type SecretElement = (typeof SECRET_ELEMENTS)[number];

/** The six fields as the engine holds them. Null: the engine has no value (absent). */
export interface ServerSettingsState {
  environmentName: string | null;
  serverName: string | null;
  clearGlobalMap: boolean | null;
  queueBufferSize: number | null;
  loginNotificationEnabled: boolean | null;
  loginNotificationMessage: string | null;
}
/** What a write names: any of the six, each optional. */
export type ServerSettingsValues = { [K in ServerSettingsElement]?: ServerSettingsState[K] };

export interface ServerSettingsFlags {
  smtp_host_set: boolean;
  smtp_user_set: boolean;
  smtp_password_set: boolean;
}

export type ServerSettingsErrorCode =
  | 'bad_definition'
  | 'bad_answer'
  | 'answer_too_large'
  | 'not_found'
  | 'engine_error'
  /** A text holds a character XML 1.0 forbids. Nothing was sent. */
  | 'forbidden_character'
  /** The engine took the write, and the read after it shows something else. */
  | 'stored_differs'
  /** The write was sent and what the engine holds now could not be checked. */
  | 'save_unverified';

/** A fixed code, and for `stored_differs` the names of the fields. Never a value. */
export class ServerSettingsError extends Error {
  constructor(
    readonly code: ServerSettingsErrorCode,
    readonly fields: readonly string[] = [],
  ) {
    super(`server settings: ${code}`);
    this.name = 'ServerSettingsError';
  }
}

const sha256 = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex');
const ordered = (state: ServerSettingsState): unknown[] =>
  SERVER_SETTINGS_ELEMENTS.map((field) => [field, state[field]]);

/** The full digest: the six fields and nothing else. Never over a secret. */
export const serverSettingsSha256 = (state: ServerSettingsState): string =>
  sha256(`fivo:server-settings:v1\n${JSON.stringify(ordered(state))}`);

/** The view digest: the six fields and the three "set" flags, exactly what the read shows. */
export const serverSettingsViewSha256 = (
  state: ServerSettingsState,
  flags: ServerSettingsFlags,
): string =>
  sha256(
    `fivo:server-settings-view:v1\n${JSON.stringify([
      ordered(state),
      flags.smtp_host_set,
      flags.smtp_user_set,
      flags.smtp_password_set,
    ])}`,
  );

/** A backup's text: the six fields as the engine held them, in the fixed order. No secret. */
export const serverSettingsBackupText = (state: ServerSettingsState): string =>
  JSON.stringify({
    serverSettings: Object.fromEntries(SERVER_SETTINGS_ELEMENTS.map((f) => [f, state[f]])),
  });

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** The six fields of a backup's text. Throws `bad_definition` for anything else. */
export function parseServerSettingsBackup(text: string): ServerSettingsState {
  const bad = (): never => {
    throw new ServerSettingsError('bad_definition');
  };
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return bad();
  }
  if (!isRecord(parsed) || Object.keys(parsed).join() !== 'serverSettings') return bad();
  const inner = parsed.serverSettings;
  if (!isRecord(inner) || Object.keys(inner).join() !== SERVER_SETTINGS_ELEMENTS.join()) {
    return bad();
  }
  for (const field of SERVER_SETTINGS_ELEMENTS) {
    const value = inner[field];
    const fits =
      value === null ||
      ((TEXT_FIELDS as readonly string[]).includes(field)
        ? typeof value === 'string'
        : (BOOLEAN_FIELDS as readonly string[]).includes(field)
          ? typeof value === 'boolean'
          : Number.isSafeInteger(value));
    if (!fits) return bad();
  }
  return inner as unknown as ServerSettingsState;
}

/** What one read of the engine holds: the six fields, and the mail secrets for one comparison. */
interface Held {
  state: ServerSettingsState;
  /** In memory only: never returned to a caller outside this file. */
  secrets: Record<SecretElement, string | null>;
}

const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

/**
 * Reads `<serverSettings>`: the text of each child element, exactly. Elements this file does
 * not name are skipped unread. Throws `bad_answer` for anything that is not that document.
 */
function parseSettingsXml(xml: string): Held {
  const bad = (): never => {
    throw new ServerSettingsError('bad_answer');
  };
  let text = xml;
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  if (/<!(?:DOCTYPE|ENTITY|ELEMENT|ATTLIST|NOTATION)/i.test(text)) bad();
  const wanted: readonly string[] = [...SERVER_SETTINGS_ELEMENTS, ...SECRET_ELEMENTS];
  const found = new Map<string, string>();
  let depth = 0;
  let rooted = false;
  /** The wanted element being read, and its text so far. */
  let open: { name: string; text: string } | undefined;
  const parser = new SaxesParser({ xmlns: false, position: false });
  parser.on('error', bad);
  parser.on('doctype', bad);
  parser.on('processinginstruction', bad);
  parser.on('opentagstart', (tag) => {
    depth += 1;
    if (depth === 1) {
      if (tag.name !== 'serverSettings' || rooted) bad();
      rooted = true;
    } else if (depth === 2) {
      if (wanted.includes(tag.name)) {
        if (found.has(tag.name)) bad();
        open = { name: tag.name, text: '' };
      }
    } else if (open !== undefined) {
      // A named field with an element inside it is not a value this file knows.
      bad();
    }
  });
  const data = (value: string): void => {
    if (open !== undefined && depth === 2) open.text += value;
  };
  parser.on('text', data);
  parser.on('cdata', data);
  parser.on('closetag', () => {
    if (depth === 2 && open !== undefined) {
      found.set(open.name, open.text);
      open = undefined;
    }
    depth -= 1;
  });
  try {
    parser.write(text);
    parser.close();
  } catch {
    // Whatever the parser or a handler threw: nothing of it leaves this function.
    return bad();
  }
  if (!rooted || depth !== 0) return bad();
  const string = (name: string): string | null => found.get(name) ?? null;
  const boolean = (name: string): boolean | null => {
    const value = found.get(name);
    if (value === undefined) return null;
    if (value !== 'true' && value !== 'false') return bad();
    return value === 'true';
  };
  const size = found.get('queueBufferSize');
  if (size !== undefined && !/^-?[0-9]{1,9}$/.test(size)) bad();
  return {
    state: {
      environmentName: string('environmentName'),
      serverName: string('serverName'),
      clearGlobalMap: boolean('clearGlobalMap'),
      queueBufferSize: size === undefined ? null : Number(size),
      loginNotificationEnabled: boolean('loginNotificationEnabled'),
      loginNotificationMessage: string('loginNotificationMessage'),
    },
    secrets: {
      smtpHost: string('smtpHost'),
      smtpUsername: string('smtpUsername'),
      smtpPassword: string('smtpPassword'),
    },
  };
}

export interface ServerSettingsLimits {
  maxAnswerBytes: number;
}

/** One GET of the settings as XML. Throws ServerSettingsError. */
async function readHeld(transport: ReadTransport, limits: ServerSettingsLimits): Promise<Held> {
  // `accept` picks the XML entry of the allow-list: the same path also has a JSON reader.
  const response = await transport.call({
    method: 'GET',
    path: SERVER_SETTINGS_PATH,
    accept: 'application/xml',
  });
  if (response.status === 404) throw new ServerSettingsError('not_found');
  if (response.status !== 200) throw new ServerSettingsError('engine_error');
  // Bytes that were not UTF-8: the client kept none of them (client.ts).
  if (response.malformedText === true) throw new ServerSettingsError('bad_answer');
  if (Buffer.byteLength(response.body, 'utf8') > limits.maxAnswerBytes) {
    throw new ServerSettingsError('answer_too_large');
  }
  return parseSettingsXml(response.body);
}

const flagsOf = (held: Held): ServerSettingsFlags => ({
  smtp_host_set: (held.secrets.smtpHost ?? '') !== '',
  smtp_user_set: (held.secrets.smtpUsername ?? '') !== '',
  smtp_password_set: (held.secrets.smtpPassword ?? '') !== '',
});

/** A parser for tests and for bytes: the six fields and the flags of one XML answer. */
export function serverSettingsOfXml(xml: string | Uint8Array): {
  fields: ServerSettingsState;
  flags: ServerSettingsFlags;
} {
  let text: string;
  try {
    text = typeof xml === 'string' ? xml : utf8.decode(xml);
  } catch {
    throw new ServerSettingsError('bad_answer');
  }
  const held = parseSettingsXml(text);
  return { fields: held.state, flags: flagsOf(held) };
}

const asReadError = (error: unknown): never => {
  if (error instanceof ServerSettingsError) {
    throw new ReadError(
      error.code === 'not_found' ||
        error.code === 'answer_too_large' ||
        error.code === 'engine_error'
        ? error.code
        : 'bad_answer',
    );
  }
  throw error;
};

/** `read.server_settings`: the six fields, three flags and the view digest. Throws ReadError. */
export async function runServerSettingsRead(
  transport: ReadTransport,
  limits: ServerSettingsLimits,
): Promise<Record<string, unknown>> {
  const held = await readHeld(transport, limits).catch(asReadError);
  const flags = flagsOf(held);
  return { fields: held.state, ...flags, digest: serverSettingsViewSha256(held.state, flags) };
}

/** `backup.server_settings`: the six fields as the engine holds them. Throws ReadError. */
export async function runServerSettingsBackup(
  transport: ReadTransport,
  limits: ServerSettingsLimits,
): Promise<string> {
  const held = await readHeld(transport, limits).catch(asReadError);
  return serverSettingsBackupText(held.state);
}

// XML 1.0 allows #x9, #xA, #xD, #x20-#xD7FF, #xE000-#xFFFD and the planes above.
// eslint-disable-next-line no-control-regex
const FORBIDDEN = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\uFFFE\uFFFF]/;
/** A half of a pair on its own. */
const LONE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

const escaped = (value: string): string =>
  value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    // A bare carriage return is turned into a line feed by every XML reader.
    .replace(/\r/g, '&#13;');

/**
 * The body of a write: `<serverSettings>` with the given fields only, in the fixed order.
 * Throws `bad_definition` (no field, an empty text, a value of another type) and
 * `forbidden_character`. A text cannot be cleared: what an empty element does is not proven.
 */
export function serverSettingsXml(values: ServerSettingsValues): string {
  const bad = (): never => {
    throw new ServerSettingsError('bad_definition');
  };
  const known: readonly string[] = SERVER_SETTINGS_ELEMENTS;
  if (Object.keys(values).some((key) => !known.includes(key))) bad();
  let inner = '';
  for (const field of SERVER_SETTINGS_ELEMENTS) {
    const value = values[field];
    if (value === undefined) continue;
    let text: string;
    if ((TEXT_FIELDS as readonly string[]).includes(field)) {
      if (typeof value !== 'string' || value === '') return bad();
      if (FORBIDDEN.test(value) || LONE.test(value)) {
        throw new ServerSettingsError('forbidden_character');
      }
      text = escaped(value);
    } else if ((BOOLEAN_FIELDS as readonly string[]).includes(field)) {
      if (typeof value !== 'boolean') return bad();
      text = String(value);
    } else {
      if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 1) return bad();
      text = String(value);
    }
    inner += `<${field}>${text}</${field}>`;
  }
  if (inner === '') bad();
  return `<serverSettings>${inner}</serverSettings>`;
}

const ONE_ELEMENT = /<([A-Za-z]+)>[^<]*<\/([A-Za-z]+)>/y;

/**
 * What the gate accepts as a `server-settings-xml` body: the root, then one to six elements,
 * each one of the six names, each at most once, each holding text only. Any other element
 * (every mail element among them), an attribute, a comment or a nested element is refused.
 */
export function serverSettingsBodyFits(text: string): boolean {
  const open = '<serverSettings>';
  const close = '</serverSettings>';
  if (!text.startsWith(open) || !text.endsWith(close)) return false;
  const inner = text.slice(open.length, text.length - close.length);
  const known: readonly string[] = SERVER_SETTINGS_ELEMENTS;
  const seen = new Set<string>();
  let at = 0;
  while (at < inner.length) {
    ONE_ELEMENT.lastIndex = at;
    const match = ONE_ELEMENT.exec(inner);
    if (match === null) return false;
    const name = match[1] as string;
    if (name !== match[2] || !known.includes(name) || seen.has(name)) return false;
    seen.add(name);
    at = ONE_ELEMENT.lastIndex;
  }
  return seen.size > 0;
}

/** One PUT, never retried. Any answer that is not success ends here with its fixed code. */
async function put(transport: ReadTransport, xml: string): Promise<void> {
  const response = await transport
    .call({
      method: 'PUT',
      path: SERVER_SETTINGS_PATH,
      body: { kind: SERVER_SETTINGS_BODY_KIND, text: xml },
    })
    .catch((error: unknown): never => {
      // Refused before any network activity: nothing was sent.
      if (error instanceof Error && error.name === 'RuntimeAllowListError') {
        throw new ServerSettingsError('bad_definition');
      }
      // Sent, and no answer came: the engine may have taken it. Never sent again.
      throw new ServerSettingsError('save_unverified');
    });
  // The engine saves field by field with no transaction: after a 5xx it is not known.
  if (response.status >= 500) throw new ServerSettingsError('save_unverified');
  if (response.status !== 204 && response.status !== 200) {
    throw new ServerSettingsError('engine_error');
  }
}

/**
 * The read after a write. Every sent field must hold what was sent, every other one of the
 * six must be as before, and the three mail secrets must be what they were (compared here, in
 * memory). Any difference: `stored_differs` with the names of the fields.
 */
async function readBack(
  transport: ReadTransport,
  before: Held,
  sent: ServerSettingsValues,
  limits: ServerSettingsLimits,
): Promise<string> {
  const after = await readHeld(transport, limits).catch((): never => {
    throw new ServerSettingsError('save_unverified');
  });
  const differs: string[] = [];
  for (const field of SERVER_SETTINGS_ELEMENTS) {
    const meant = sent[field] === undefined ? before.state[field] : sent[field];
    if (after.state[field] !== meant) differs.push(field);
  }
  for (const secret of SECRET_ELEMENTS) {
    if (after.secrets[secret] !== before.secrets[secret]) differs.push(secret);
  }
  if (differs.length > 0) throw new ServerSettingsError('stored_differs', differs);
  return serverSettingsViewSha256(after.state, flagsOf(after));
}

export interface ServerSettingsWriteAnswer {
  /** False: a digest differed; nothing was sent. */
  updated: boolean;
  /** The view digest read after the write (what the next read shows). */
  viewSha256?: string;
  /** A rollback only: fields the backup had no value for; they stay as they are. */
  notRestored?: string[];
}

export interface ServerSettingsWriteHooks {
  /** Called with the exact body, just before the one PUT. For tests. */
  onBody?: (xml: string) => void;
}

/**
 * A person's save. Reads the engine, compares the full digest with `expected.sha256` (the
 * backup made just before) and the view digest with `expected.viewSha256` (the read the person
 * edited from): either differs, nothing is sent. Then only the fields whose value differs from
 * what was just read go out, in one PUT, and the engine is read again.
 */
export async function runServerSettingsUpdate(
  transport: ReadTransport,
  fields: ServerSettingsValues,
  expected: { sha256: string; viewSha256: string },
  limits: ServerSettingsLimits,
  hooks: ServerSettingsWriteHooks = {},
): Promise<ServerSettingsWriteAnswer> {
  // Before any call: fields that cannot be written read nothing and send nothing.
  serverSettingsXml(fields);
  const before = await readHeld(transport, limits);
  if (
    serverSettingsSha256(before.state) !== expected.sha256 ||
    serverSettingsViewSha256(before.state, flagsOf(before)) !== expected.viewSha256
  ) {
    return { updated: false };
  }
  const changed: ServerSettingsValues = Object.fromEntries(
    SERVER_SETTINGS_ELEMENTS.flatMap((field) =>
      fields[field] === undefined || fields[field] === before.state[field]
        ? []
        : [[field, fields[field]]],
    ),
  );
  if (Object.keys(changed).length === 0) {
    return { updated: true, viewSha256: serverSettingsViewSha256(before.state, flagsOf(before)) };
  }
  const xml = serverSettingsXml(changed);
  hooks.onBody?.(xml);
  await put(transport, xml);
  return { updated: true, viewSha256: await readBack(transport, before, changed, limits) };
}

/**
 * A person's rollback: the six fields of a stored backup go back as a named-field PUT, only
 * when the engine's full digest is `expectedSha256` (the person's own backup made just
 * before). A field the backup had no value for cannot be put back to "not set": it is left as
 * it is and named in `notRestored`.
 */
export async function runServerSettingsRollback(
  transport: ReadTransport,
  definition: string,
  expectedSha256: string,
  limits: ServerSettingsLimits,
  hooks: ServerSettingsWriteHooks = {},
): Promise<ServerSettingsWriteAnswer> {
  const backup = parseServerSettingsBackup(definition);
  const before = await readHeld(transport, limits);
  if (serverSettingsSha256(before.state) !== expectedSha256) return { updated: false };
  const notRestored: string[] = [];
  const back: Record<string, unknown> = {};
  for (const field of SERVER_SETTINGS_ELEMENTS) {
    const value = backup[field];
    if (value === before.state[field]) continue;
    // An empty text is no more writable than an absent one.
    if (value === null || value === '') notRestored.push(field);
    else back[field] = value;
  }
  const flags = flagsOf(before);
  if (Object.keys(back).length === 0) {
    return {
      updated: true,
      viewSha256: serverSettingsViewSha256(before.state, flags),
      notRestored,
    };
  }
  const xml = serverSettingsXml(back as ServerSettingsValues);
  hooks.onBody?.(xml);
  await put(transport, xml);
  const viewSha256 = await readBack(transport, before, back as ServerSettingsValues, limits);
  return { updated: true, viewSha256, notRestored };
}
