/**
 * M20: the one write of a definition to an engine, and the read back after it.
 *
 * Every request in which the gateway sends text a person or an agent authored goes through
 * `sendDefinition`: the channel update (a rollback, an agent's update, a save), the channel
 * create (an import), the code template update, the global scripts and the configuration map.
 * The definition comes in as the JSON Fivo stores and edits, and goes out as XML
 * (definition-json-xml.ts). Mirth's JSON body reader turns a JSON body into XML through the
 * JVM's default charset (JsonXmlUtil.conversionJsontoXml, lines 133 and 146 at tag 4.5.2): on
 * a windows-1252 JVM every character outside ASCII is stored as `?` and the engine answers
 * success. Its XML body reader decodes the request as UTF-8 whatever the default charset is.
 *
 * Nothing but the body's form changes: the same five paths and verbs, sent once and never
 * retried. No query but the channel update's `startEdit` (channel-guard.ts); never `override`. The caller keeps every check it had (the backup before a change, the expected
 * revision or digest, the 404 before a create, the mask word).
 *
 * After a write the caller reads the definition again through the XML read helper and hands
 * both texts to `storedDiffers`. A difference is reported with one fixed code and nothing is
 * written again. Nothing here logs, and no error carries any part of a definition.
 */
import type { BodyKind, Method } from '../allowlist';
import { DefinitionXmlError, definitionXmlToJson } from '../reads/definition-xml';
import type { ReadTransport } from '../reads/run';
import { DefinitionJsonError, definitionJsonToXml } from './definition-json-xml';

/** The five calls that write a definition, by their allow-list id (runtime-allowlist.ts). */
export const DEFINITION_WRITE_CALLS = {
  'update-channel': {
    method: 'PUT',
    path: '/api/channels/{id}',
    kind: 'channel-xml',
    roots: ['channel'],
    bare: true,
  },
  'create-channel': {
    method: 'POST',
    path: '/api/channels',
    kind: 'channel-xml',
    roots: ['channel'],
    bare: true,
  },
  'update-code-template': {
    method: 'PUT',
    path: '/api/codeTemplates/{id}',
    kind: 'code-template-xml',
    roots: ['codeTemplate'],
    bare: true,
  },
  'update-global-scripts': {
    method: 'PUT',
    path: '/api/server/globalScripts',
    kind: 'global-scripts-xml',
    roots: ['map', 'linked-hash-map'],
    bare: false,
  },
  'update-configuration-map': {
    method: 'PUT',
    path: '/api/server/configurationMap',
    kind: 'configuration-map-xml',
    roots: ['map', 'linked-hash-map'],
    bare: false,
  },
} as const satisfies Record<
  string,
  {
    method: Method;
    path: string;
    kind: Exclude<BodyKind, 'none'>;
    /** The root elements the definition may have. */
    roots: readonly string[];
    /** True: the root's content given bare is written under the first root name. */
    bare: boolean;
  }
>;
export type DefinitionWriteCall = keyof typeof DEFINITION_WRITE_CALLS;

/** The body kinds of the five calls: all XML. */
export const DEFINITION_WRITE_KINDS: readonly string[] = [
  ...new Set(Object.values(DEFINITION_WRITE_CALLS).map((call) => call.kind)),
];

export type DefinitionWriteErrorCode = 'bad_definition' | 'forbidden_character' | 'too_large';

/** A definition that was not sent. A fixed code only, never any of its text. */
export class DefinitionWriteError extends Error {
  constructor(readonly code: DefinitionWriteErrorCode) {
    super(`definition write: ${code}`);
    this.name = 'DefinitionWriteError';
  }
}

export interface DefinitionWriteTarget {
  call: DefinitionWriteCall;
  /** The engine's id in the path (a checked UUID), for the two calls that have one. */
  id?: string;
}

export interface DefinitionWriteOptions {
  /** Bounds the JSON text and the XML sent. */
  maxBytes: number;
  /** Written as the definition's `revision` in place of the one the text holds. */
  revision?: number;
  /** A channel's last modified time: `EngineClock.now()`. Undefined: left as it is. */
  modifiedAt?: number | undefined;
  /**
   * The channel update only, and always there: the time the engine compares with the channel's
   * stored one (channel-guard.ts). The allow-list refuses a channel update without it.
   */
  startEdit?: string;
}

/** A transport that remembers the engine's own time, from the `Date` of its last answer. */
export interface EngineClock extends ReadTransport {
  now(): number | undefined;
}

/**
 * Mirth and OIE never set a channel's last modified time: they store the one the client sends,
 * as their own administrator does (DefaultChannelController.updateChannel, 4.5.2 and OIE
 * 4.7.0). A channel without one is refused at nearly every save (channel-guard.ts); and one
 * whose time does not move with a save hides that save from a person who has the channel open
 * in another administrator, from Fivo's own next write, and from the inventory sync (D-108).
 * So every channel write carries the time.
 *
 * It is the engine's time, not the gateway's: a stored time ahead of the engine's clock would
 * hide the changes made until that clock has passed it.
 * The `Date` header is cut to the second, so it is never ahead.
 */
export function engineClock(transport: ReadTransport): EngineClock {
  let now: number | undefined;
  return {
    call: async (spec) => {
      const answer = await transport.call(spec);
      const time = Date.parse(answer.headers?.date ?? '');
      if (Number.isFinite(time) && time > 0) now = time;
      return answer;
    },
    now: () => now,
  };
}

export interface DefinitionWriteAnswer {
  status: number;
  /** The engine's answer, as the transport gave it. */
  body: string;
  /**
   * What was sent, as the JSON text a read gives back when the engine stored exactly that:
   * the XML sent, put through the read side's converter. For `storedDiffers`.
   */
  sent: string;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The XML of a definition for one of the five calls. Throws DefinitionWriteError. */
export function definitionWriteXml(
  call: DefinitionWriteCall,
  json: string,
  options: DefinitionWriteOptions,
): string {
  const spec = DEFINITION_WRITE_CALLS[call];
  try {
    return definitionJsonToXml(json, options.maxBytes, {
      roots: spec.roots,
      bare: spec.bare,
      ...(options.revision === undefined ? {} : { revision: options.revision }),
      ...(options.modifiedAt === undefined ? {} : { modifiedAt: options.modifiedAt }),
    });
  } catch (error) {
    throw new DefinitionWriteError(
      error instanceof DefinitionJsonError ? error.code : 'bad_definition',
    );
  }
}

/**
 * Sends one definition, given as JSON text, to the engine as XML. One request, never retried.
 * Throws DefinitionWriteError before anything is sent; what the transport throws passes through.
 */
export async function sendDefinition(
  transport: ReadTransport,
  target: DefinitionWriteTarget,
  json: string,
  options: DefinitionWriteOptions,
): Promise<DefinitionWriteAnswer> {
  const spec = DEFINITION_WRITE_CALLS[target.call];
  const needsId = spec.path.includes('{id}');
  if (needsId !== (target.id !== undefined) || (needsId && !UUID.test(target.id ?? ''))) {
    throw new DefinitionWriteError('bad_definition');
  }
  const xml = definitionWriteXml(target.call, json, options);
  let sent: string;
  try {
    sent = definitionXmlToJson(xml, Number.MAX_SAFE_INTEGER);
  } catch (error) {
    // What the read side could not read back is never sent.
    throw new DefinitionWriteError(
      error instanceof DefinitionXmlError && error.code === 'too_large'
        ? 'too_large'
        : 'bad_definition',
    );
  }
  // `override` is never sent. `startEdit`: the channel update's, never another call's.
  const { startEdit } = options;
  const response = await transport.call({
    method: spec.method,
    path: spec.path.replace('{id}', (target.id ?? '').toLowerCase()),
    ...(target.call === 'update-channel' && startEdit !== undefined
      ? { query: { startEdit } }
      : {}),
    body: { kind: spec.kind, text: xml },
  });
  return { status: response.status, body: response.body, sent };
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** The inner object of a definition: under its one root key, or the object itself. */
function inner(value: unknown): unknown {
  if (!isRecord(value)) return value;
  const keys = Object.keys(value);
  const only = keys.length === 1 ? value[keys[0] as string] : undefined;
  return isRecord(only) ? only : value;
}

/**
 * What the engine itself sets or keeps apart from the definition, per kind of definition:
 * never compared. A channel: its revision, and its export data (the last modified time and
 * the user, and the tags, dependencies and libraries the engine keeps elsewhere). A code
 * template: its revision and last modified time.
 */
const ENGINE_OWNED: Readonly<Record<'channel' | 'code_template', readonly string[]>> = {
  channel: ['revision', 'exportData'],
  code_template: ['revision', 'lastModified'],
};

/** Equal as JSON values; the order of an object's keys is not compared. */
function same(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (Array.isArray(a) || Array.isArray(b)) {
    return (
      Array.isArray(a) &&
      Array.isArray(b) &&
      a.length === b.length &&
      a.every((item, at) => same(item, b[at]))
    );
  }
  if (!isRecord(a) || !isRecord(b)) return false;
  const keys = Object.keys(a);
  return (
    keys.length === Object.keys(b).length &&
    keys.every((key) => Object.hasOwn(b, key) && same(a[key], b[key]))
  );
}

/**
 * True when the definition the engine holds after a write is not the one that was sent.
 * `sent` is `DefinitionWriteAnswer.sent`; `stored` is the JSON text of the read after the
 * write (definition-read.ts). Both went through the same converter, so they are compared as
 * JSON values, without what the engine itself sets. A text that is not JSON differs.
 */
export function storedDiffers(
  kind: 'channel' | 'code_template',
  sent: string,
  stored: string,
): boolean {
  let a: unknown;
  let b: unknown;
  try {
    a = inner(JSON.parse(sent));
    b = inner(JSON.parse(stored));
  } catch {
    return true;
  }
  if (!isRecord(a) || !isRecord(b)) return true;
  const strip = (value: Record<string, unknown>): Record<string, unknown> =>
    Object.fromEntries(Object.entries(value).filter(([key]) => !ENGINE_OWNED[kind].includes(key)));
  return !same(strip(a), strip(b));
}

/**
 * The two codes M20's XML writes add are not in the wire protocol's failure lists yet
 * (packages/protocol): until they are, a result carries the nearest code that is. The
 * gateway logs the exact code beside it.
 *
 *   forbidden_character  ->  bad_definition  (the definition cannot be written; nothing sent)
 *   stored_differs       ->  bad_answer      (the engine's state after the write is not what
 *                                             was expected)
 *   save_unverified      ->  engine_error    (M20 U8b: what the engine holds is not known)
 *
 * An agent's results only. A person's save and rollback of an engine tab (M20 U8b) carry the
 * exact code: the screen says "not saved" only when nothing was written.
 */
export function wireFailureCode<T extends string>(
  code: T,
):
  | Exclude<T, 'forbidden_character' | 'stored_differs' | 'save_unverified'>
  | 'bad_definition'
  | 'bad_answer'
  | 'engine_error' {
  if (code === 'forbidden_character') return 'bad_definition';
  if (code === 'stored_differs') return 'bad_answer';
  if (code === 'save_unverified') return 'engine_error';
  return code as Exclude<T, 'forbidden_character' | 'stored_differs' | 'save_unverified'>;
}
