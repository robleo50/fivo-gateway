/**
 * M20: the one read of a definition: a channel (`GET /api/channels/{id}`), a code template, the
 * code template list, the code template libraries, the global scripts and the configuration map.
 *
 * The allow-list asks the engine for XML for each of these (read-calls.ts), and this helper
 * turns the answer into the engine's own JSON form (definition-xml.ts). The engine's JSON form
 * of every one of them comes from the same serializer and fails the same way on a JVM whose
 * default charset is windows-1252. Every reader of a definition goes through here: the facts
 * pass, `read.channel_details`, `read.channel_code`, `read.analyze_channel`,
 * `read.channel_definition`, `read.code_templates`, `read.code_template`, `read.global_scripts`,
 * `read.configuration_map`, the four backups, the rollback's revision read, the read before and
 * after a settings write, the read back after a definition write and the deploy record's
 * revision read. Nothing else parses the answer of these calls, so no reader is left on the
 * engine's JSON form (test/definition-read.test.ts).
 *
 * The size limit is measured twice: on what the engine sent, and on the converted JSON text.
 * Errors carry a fixed code, never engine text.
 */
import { READ_CALLS } from '../read-calls';
import type { ReadCallKey } from '../read-calls';
import { DefinitionXmlError, definitionXmlToJson, definitionTreeInPieces } from './definition-xml';
import type { XmlNode } from './definition-xml';
import { ReadError } from './errors';
import type { ReadTransport } from './run';

/** The read calls whose answer is a definition's XML. Each has `accept: application/xml`. */
export const DEFINITION_READ_KEYS = [
  'channel',
  'codeTemplate',
  'codeTemplates',
  'codeTemplateLibraries',
  'globalScripts',
  'configurationMap',
] as const satisfies readonly ReadCallKey[];
export type DefinitionReadKey = (typeof DEFINITION_READ_KEYS)[number];
export const isDefinitionReadKey = (key: string): key is DefinitionReadKey =>
  (DEFINITION_READ_KEYS as readonly string[]).includes(key);

export type DefinitionRead =
  /** The engine answered 404: it has no such definition. */
  | { kind: 'not_found' }
  /** The engine answered 200 with nothing in it. */
  | { kind: 'empty' }
  /** `json` is the definition as JSON text; `value` is that text parsed. */
  | { kind: 'ok'; json: string; value: unknown };
export type ChannelDefinitionRead = DefinitionRead;

/** The engine's XML answer of one definition, checked for its status and its size. */
async function fetchXml(
  transport: ReadTransport,
  key: DefinitionReadKey,
  params: Readonly<Record<string, string>>,
  maxBytes: number,
): Promise<{ kind: 'not_found' } | { kind: 'empty' } | { kind: 'xml'; body: string }> {
  const call = READ_CALLS[key];
  const path = call.path.replace(/\{(\w+)\}/g, (_all, name: string) => {
    const value = params[name];
    if (value === undefined) throw new ReadError('engine_error');
    return value;
  });
  // Fixed query values come from the catalogue, never from the caller.
  const query: Record<string, string> = {};
  for (const [name, rule] of Object.entries(call.query)) {
    if ('fixed' in rule) query[name] = rule.fixed;
  }
  const response = await transport.call({
    method: 'GET',
    path,
    ...(Object.keys(query).length === 0 ? {} : { query }),
  });
  if (response.status === 404) return { kind: 'not_found' };
  if (response.status !== 200) throw new ReadError('engine_error');
  // Bytes that were not UTF-8: the client kept none of them (client.ts).
  if (response.malformedText === true) throw new ReadError('bad_answer');
  if (Buffer.byteLength(response.body, 'utf8') > maxBytes) throw new ReadError('answer_too_large');
  if (response.body.trim() === '') return { kind: 'empty' };
  return { kind: 'xml', body: response.body };
}

const readError = (error: unknown): ReadError =>
  new ReadError(
    error instanceof DefinitionXmlError && error.code === 'too_large'
      ? 'answer_too_large'
      : 'bad_answer',
  );

/**
 * Reads one definition. Path values must already be checked (a UUID). Throws ReadError:
 * engine_error (any status but 200 and 404), answer_too_large (the engine's answer or the
 * converted text is over `maxBytes`), bad_answer (not UTF-8, or not a definition's XML).
 */
export async function fetchDefinition(
  transport: ReadTransport,
  key: DefinitionReadKey,
  params: Readonly<Record<string, string>>,
  maxBytes: number,
): Promise<DefinitionRead> {
  const answer = await fetchXml(transport, key, params, maxBytes);
  if (answer.kind !== 'xml') return answer;
  let json: string;
  try {
    json = definitionXmlToJson(answer.body, maxBytes);
  } catch (error) {
    throw readError(error);
  }
  let value: unknown;
  try {
    value = JSON.parse(json);
  } catch {
    throw new ReadError('bad_answer');
  }
  return { kind: 'ok', json, value };
}

/**
 * Reads one definition as a tree in the order of the document, unmasked (M35 O2: the pass that
 * reads what channel code uses). Undefined when the engine has none. Throws as above.
 */
export async function fetchDefinitionTree(
  transport: ReadTransport,
  key: DefinitionReadKey,
  params: Readonly<Record<string, string>>,
  maxBytes: number,
  /** Called between the pieces of the work, to give the event loop back. */
  pause?: () => Promise<unknown>,
): Promise<XmlNode | undefined> {
  const answer = await fetchXml(transport, key, params, maxBytes);
  if (answer.kind !== 'xml') return undefined;
  try {
    const work = definitionTreeInPieces(answer.body, maxBytes);
    for (;;) {
      const step = work.next();
      if (step.done === true) return step.value;
      await pause?.();
    }
  } catch (error) {
    throw readError(error);
  }
}

/** Reads one channel definition. `channelId` must already be a checked UUID. */
export function fetchChannelDefinition(
  transport: ReadTransport,
  channelId: string,
  maxBytes: number,
): Promise<DefinitionRead> {
  return fetchDefinition(transport, 'channel', { channelId }, maxBytes);
}
