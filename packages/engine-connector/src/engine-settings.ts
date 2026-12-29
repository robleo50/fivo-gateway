/**
 * M20 U8a: an engine's global scripts and configuration map (openspec change
 * m20-script-and-map-writes). Shared by the gateway (reads, writes, rollbacks) and the hub
 * (the full digest of a backup at dispatch), so both compute the same digests.
 *
 *   view digest   SHA-256 over what the read tools show: scripts masked with maskCode,
 *                 comments masked with maskText, and for a value only whether one is set.
 *                 Given to agents; it holds nothing an agent has not seen.
 *   full digest   SHA-256 over everything, values included. Travels only inside the signed
 *                 hub -> gateway frame (as `expected_sha256`), never to an agent, a log or an
 *                 audit row.
 *
 * Engine calls, all on the runtime allow-list: the backup catalogue's GETs
 * (`/api/server/globalScripts`, `/api/server/configurationMap`) and one PUT each with no
 * query. Mirth has no revision for either, so a write is compare-before-write: read, compare
 * both digests, restore placeholders, PUT once (never retried), read again.
 *
 * M20: both are read as XML and converted (reads/definition-read.ts), and written as XML
 * (writes/definition-write.ts); the text kept as a backup is still the engine's JSON form. The
 * read after a write must give the full digest of what was sent, or the write ends
 * `stored_differs`; nothing is written again.
 *
 * Nothing here logs, and no error carries any part of a script, a value or the engine's
 * answer: a fixed code only.
 */
import { createHash } from 'node:crypto';
import { HIDDEN_PREFIX, MASK, maskCode, maskText, restoreMaskedCode } from './reads/mask';
import type { HiddenText } from './reads/mask';
import { fetchDefinition } from './reads/definition-read';
import { ReadError } from './reads/errors';
import { isObj, mapEntries, obj } from './reads/mirth-json';
import type { ReadTransport } from './reads/run';
import {
  DefinitionWriteError,
  definitionWriteXml,
  sendDefinition,
} from './writes/definition-write';
import type { DefinitionWriteCall } from './writes/definition-write';

export type SettingsKind = 'global_scripts' | 'configuration_map';

export const GLOBAL_SCRIPT_KEYS = {
  deploy: 'Deploy',
  undeploy: 'Undeploy',
  preprocessor: 'Preprocessor',
  postprocessor: 'Postprocessor',
} as const;
export type ScriptName = keyof typeof GLOBAL_SCRIPT_KEYS;
const NAMES = Object.keys(GLOBAL_SCRIPT_KEYS) as ScriptName[];
export type ScriptSet = Record<ScriptName, string>;

export interface MapEntry {
  key: string;
  value: string;
  comment: string;
}

export const SETTINGS_PATHS: Record<SettingsKind, string> = {
  global_scripts: '/api/server/globalScripts',
  configuration_map: '/api/server/configurationMap',
};

export type SettingsErrorCode =
  | 'bad_definition'
  | 'bad_answer'
  | 'answer_too_large'
  | 'not_found'
  | 'engine_error'
  | 'placeholder_unknown'
  /** M30 L1: a hidden-text marker that cannot be put back. Nothing was sent. */
  | 'hidden_text_changed'
  /** M20: a script, a value or a comment holds a character XML 1.0 forbids. Nothing was sent. */
  | 'forbidden_character'
  /** M20: the engine took the write, and the read after it shows something else. */
  | 'stored_differs'
  /** M20 U8b: the write was sent and what the engine holds now could not be checked. */
  | 'save_unverified';

/** A fixed code only: never engine text, never a script or a value. */
export class SettingsError extends Error {
  constructor(readonly code: SettingsErrorCode) {
    super(`settings: ${code}`);
    this.name = 'SettingsError';
  }
}

const sha256 = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex');
const text = (value: unknown): string => (typeof value === 'string' ? value : '');

/** The four scripts from the engine's JSON (or its text). A script it lacks is empty. */
export function parseGlobalScripts(body: unknown): ScriptSet {
  const found = new Map(mapEntries(body).map((entry) => [entry.key, entry.value]));
  return Object.fromEntries(
    NAMES.map((name) => [name, text(found.get(GLOBAL_SCRIPT_KEYS[name]))]),
  ) as ScriptSet;
}

/** The configuration map from the engine's JSON: key, value, comment. First key wins. */
export function parseConfigurationMap(body: unknown): MapEntry[] {
  const seen = new Set<string>();
  const entries: MapEntry[] = [];
  for (const entry of mapEntries(body)) {
    if (seen.has(entry.key)) continue;
    seen.add(entry.key);
    const property = obj(entry.value);
    entries.push({ key: entry.key, value: text(property.value), comment: text(property.comment) });
  }
  return entries;
}

const byKey = (a: MapEntry, b: MapEntry): number => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0);

export const globalScriptsSha256 = (scripts: ScriptSet): string =>
  sha256(JSON.stringify(NAMES.map((name) => [name, scripts[name]])));
export const globalScriptsViewSha256 = (scripts: ScriptSet): string =>
  sha256(JSON.stringify(NAMES.map((name) => [name, maskCode(scripts[name]).text])));
export const configurationMapSha256 = (entries: readonly MapEntry[]): string =>
  sha256(JSON.stringify([...entries].sort(byKey).map((e) => [e.key, e.value, e.comment])));
export const configurationMapViewSha256 = (entries: readonly MapEntry[]): string =>
  sha256(
    JSON.stringify(
      [...entries].sort(byKey).map((e) => [e.key, maskText(e.comment).text, e.value !== '']),
    ),
  );

function parseJson(definition: string, code: SettingsErrorCode): unknown {
  let parsed: unknown;
  try {
    parsed = JSON.parse(definition);
  } catch {
    throw new SettingsError(code);
  }
  if (!isObj(parsed)) throw new SettingsError(code);
  return parsed;
}

/** The full digest of a stored or read text of a kind. Throws `bad_definition`. */
export function settingsSha256(kind: SettingsKind, definition: string): string {
  const parsed = parseJson(definition, 'bad_definition');
  return kind === 'global_scripts'
    ? globalScriptsSha256(parseGlobalScripts(parsed))
    : configurationMapSha256(parseConfigurationMap(parsed));
}

/**
 * The edited scripts with each placeholder restored: a masked secret is put back on a line that
 * is exactly as the read showed it, and in a login call only while every line of the call is
 * (M38 C0a, reads/mask.ts restoreMaskedCode). Anything else: `placeholder_unknown`.
 */
export function restoreGlobalScripts(
  next: ScriptSet,
  current: ScriptSet,
  hidden?: HiddenText,
): ScriptSet {
  return Object.fromEntries(
    NAMES.map((name) => {
      // M30 L1: first the hidden-text markers, from the view the read filtered (the masked
      // code). One that cannot be put back refuses the whole write.
      const code = unhide(next[name], maskCode(current[name]).text, 'code', hidden);
      const whole = restoreMaskedCode(code, current[name]);
      if (whole === undefined) throw new SettingsError('placeholder_unknown');
      return [name, whole];
    }),
  ) as ScriptSet;
}

/**
 * The agent's entries with each placeholder restored from the engine's current map. A value
 * that is exactly the placeholder keeps the engine's value of the same key; a key the engine
 * does not have (new, or renamed) or has no value for refuses the whole write. A value with
 * the placeholder inside it is never written. A comment that holds the mask word is kept
 * only when it is exactly what the read showed of the engine's comment of that key.
 */
export function restoreConfigurationMap(
  next: readonly MapEntry[],
  current: readonly MapEntry[],
  hidden?: HiddenText,
): MapEntry[] {
  const known = new Map(current.map((entry) => [entry.key, entry]));
  return next.map((entry) => {
    // M30 L1: a key the read showed with a marker is the one engine key that shows so; a
    // value never holds a marker (a value is never read out); a comment is put back from the
    // view the read filtered.
    let key = entry.key;
    if (key.includes(HIDDEN_PREFIX)) {
      const same = current.filter((other) => hidden?.show(other.key, 'label') === key);
      if (same.length !== 1 || same[0] === undefined)
        throw new SettingsError('hidden_text_changed');
      key = same[0].key;
    }
    if (entry.value.includes(HIDDEN_PREFIX)) throw new SettingsError('hidden_text_changed');
    const was = known.get(key);
    let value = entry.value;
    let comment = unhide(entry.comment, maskText(was?.comment ?? '').text, 'text', hidden);
    if (value === MASK) {
      if (was === undefined || was.value === '') throw new SettingsError('placeholder_unknown');
      value = was.value;
    } else if (value.includes(MASK)) {
      throw new SettingsError('placeholder_unknown');
    }
    if (comment.includes(MASK)) {
      if (was === undefined || maskText(was.comment).text !== comment) {
        throw new SettingsError('placeholder_unknown');
      }
      comment = was.comment;
    }
    return { key, value, comment };
  });
}

/** M30 L1: `text` with every hidden-text marker put back from `view`, or the refusal. */
function unhide(
  text: string,
  view: string,
  kind: 'code' | 'text',
  hidden: HiddenText | undefined,
): string {
  if (!text.includes(HIDDEN_PREFIX)) return text;
  const restored = hidden?.restore(text, view, kind);
  if (restored === undefined || restored.includes(HIDDEN_PREFIX)) {
    throw new SettingsError('hidden_text_changed');
  }
  return restored;
}

/** The PUT body of the four scripts, in the shape the engine's GET answers. */
export const globalScriptsBody = (scripts: ScriptSet): string =>
  JSON.stringify({
    map: { entry: NAMES.map((name) => ({ string: [GLOBAL_SCRIPT_KEYS[name], scripts[name]] })) },
  });

/** The PUT body of a configuration map, in the shape the engine's GET answers. */
export const configurationMapBody = (entries: readonly MapEntry[]): string =>
  JSON.stringify({
    map: {
      entry: entries.map((entry) => ({
        string: entry.key,
        'com.mirth.connect.util.ConfigurationProperty': {
          value: entry.value,
          comment: entry.comment,
        },
      })),
    },
  });

export interface SettingsLimits {
  maxDefinitionBytes: number;
}

/** One GET of a kind, whole. Throws SettingsError. */
export async function readSettings(
  transport: ReadTransport,
  kind: SettingsKind,
  limits: SettingsLimits,
): Promise<string> {
  // M20: read as XML and converted; the text is the engine's own JSON form of it.
  let read;
  try {
    read = await fetchDefinition(
      transport,
      kind === 'global_scripts' ? 'globalScripts' : 'configurationMap',
      {},
      limits.maxDefinitionBytes,
    );
  } catch (error) {
    if (error instanceof ReadError) {
      throw new SettingsError(
        error.code === 'answer_too_large'
          ? 'answer_too_large'
          : error.code === 'engine_error'
            ? 'engine_error'
            : 'bad_answer',
      );
    }
    throw error;
  }
  if (read.kind === 'not_found') throw new SettingsError('not_found');
  if (read.kind !== 'ok' || !isObj(read.value)) throw new SettingsError('bad_answer');
  return read.json;
}

const WRITE_CALLS: Record<SettingsKind, DefinitionWriteCall> = {
  global_scripts: 'update-global-scripts',
  configuration_map: 'update-configuration-map',
};

const refused = (error: unknown): never => {
  if (error instanceof DefinitionWriteError) {
    throw new SettingsError(error.code === 'too_large' ? 'bad_definition' : error.code);
  }
  throw error;
};

/** Throws when `body` cannot be written as XML. Called before any request of a write. */
function checkWritable(kind: SettingsKind, body: string, limits: SettingsLimits): void {
  try {
    definitionWriteXml(WRITE_CALLS[kind], body, { maxBytes: limits.maxDefinitionBytes });
  } catch (error) {
    refused(error);
  }
}

async function put(
  transport: ReadTransport,
  kind: SettingsKind,
  body: string,
  limits: SettingsLimits,
): Promise<string> {
  // No query: nothing but the body is sent, as XML. Sent once, never retried.
  const response = await sendDefinition(transport, { call: WRITE_CALLS[kind] }, body, {
    maxBytes: limits.maxDefinitionBytes,
  }).catch((error: unknown) => {
    if (error instanceof DefinitionWriteError) return refused(error);
    // Sent, and no answer came: the engine may have taken it. Never sent again.
    throw new SettingsError('save_unverified');
  });
  if (response.status === 404) throw new SettingsError('not_found');
  if (response.status >= 500) throw new SettingsError('save_unverified');
  if (response.status !== 204 && response.status !== 200) throw new SettingsError('engine_error');
  // What was sent, as a read gives it back (the same converter as the read after the write).
  return response.sent;
}

/**
 * M20: the read after a write. Its full digest must be the digest of what was sent, or the
 * engine stored something else: `stored_differs`. Answers the new view digest.
 */
async function readBack(
  transport: ReadTransport,
  kind: SettingsKind,
  sent: string,
  limits: SettingsLimits,
): Promise<string> {
  const after = await readSettings(transport, kind, limits).catch((): never => {
    throw new SettingsError('save_unverified');
  });
  if (settingsDigest(kind, after) !== settingsDigest(kind, sent)) {
    throw new SettingsError('stored_differs');
  }
  return viewOf(kind, after);
}

/** The full digest of a text that is known to be the kind's JSON. */
const settingsDigest = (kind: SettingsKind, definition: string): string => {
  const parsed = parseJson(definition, 'bad_answer');
  return kind === 'global_scripts'
    ? globalScriptsSha256(parseGlobalScripts(parsed))
    : configurationMapSha256(parseConfigurationMap(parsed));
};

const viewOf = (kind: SettingsKind, definition: string): string => {
  const parsed = parseJson(definition, 'bad_answer');
  return kind === 'global_scripts'
    ? globalScriptsViewSha256(parseGlobalScripts(parsed))
    : configurationMapViewSha256(parseConfigurationMap(parsed));
};

export interface SettingsWriteAnswer {
  /** False: a digest differed; nothing was sent. */
  updated: boolean;
  /** The view digest read after the write (what the next read shows). */
  viewSha256?: string;
}

export type SettingsUpdate =
  | { kind: 'global_scripts'; scripts: ScriptSet }
  | { kind: 'configuration_map'; entries: MapEntry[] };

/**
 * An agent's write. Reads the engine, compares the full digest with `expectedSha256` (the
 * backup made just before) and the view digest with `expectedViewSha256` (the read the agent
 * worked from): either differs, nothing is sent. Then placeholders are restored from what was
 * just read, the PUT goes once, and the engine is read again for the new view digest.
 */
export async function runSettingsUpdate(
  transport: ReadTransport,
  update: SettingsUpdate,
  /** `given` (M38 C1b): the form in which the reader got the view digest. Left out: as it is. */
  expected: { sha256: string; viewSha256: string; given?: (viewSha256: string) => string },
  limits: SettingsLimits,
  /** M30 L1: the agent data filter; without it a text that holds a marker is refused. */
  hidden?: HiddenText,
): Promise<SettingsWriteAnswer> {
  const kind = update.kind;
  const before = await readSettings(transport, kind, limits);
  const parsed = parseJson(before, 'bad_answer');
  const given = expected.given ?? ((viewSha256: string): string => viewSha256);
  let body: string;
  if (kind === 'global_scripts') {
    const current = parseGlobalScripts(parsed);
    if (
      globalScriptsSha256(current) !== expected.sha256 ||
      given(globalScriptsViewSha256(current)) !== expected.viewSha256
    ) {
      return { updated: false };
    }
    body = globalScriptsBody(restoreGlobalScripts(update.scripts, current, hidden));
  } else {
    const current = parseConfigurationMap(parsed);
    if (
      configurationMapSha256(current) !== expected.sha256 ||
      given(configurationMapViewSha256(current)) !== expected.viewSha256
    ) {
      return { updated: false };
    }
    body = configurationMapBody(restoreConfigurationMap(update.entries, current, hidden));
  }
  const sent = await put(transport, kind, body, limits);
  return { updated: true, viewSha256: await readBack(transport, kind, sent, limits) };
}

/**
 * A person's rollback: the stored text goes back exactly as the engine gave it, once, only
 * when the engine's current full digest is `expectedSha256` (the person's backup made just
 * before). The stored text must parse as the kind; it is never changed.
 */
export async function runSettingsRollback(
  transport: ReadTransport,
  kind: SettingsKind,
  definition: string,
  expectedSha256: string,
  limits: SettingsLimits,
): Promise<SettingsWriteAnswer> {
  settingsSha256(kind, definition);
  // Before any call: a text that cannot be written as XML reads nothing and sends nothing.
  checkWritable(kind, definition, limits);
  const before = await readSettings(transport, kind, limits);
  if (settingsSha256(kind, before) !== expectedSha256) return { updated: false };
  const sent = await put(transport, kind, definition, limits);
  return { updated: true, viewSha256: await readBack(transport, kind, sent, limits) };
}
