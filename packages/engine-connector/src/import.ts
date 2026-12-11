/**
 * M10 AC6b2b: an agent's import of a new channel (D-81, D-86).
 *
 * Two calls, both on the runtime allow-list: `GET /api/channels/{id}` (the backup's read) and
 * `POST /api/channels` with no query and the definition as JSON, as the engine's OpenAPI
 * document (Mirth 4.5.2, `createChannel`) describes it: no parameter at all, the Channel as
 * the body, a boolean as the answer. The GET must answer 404: the engine has no channel with
 * that id. Any other answer ends `channel_exists` and nothing is posted, so an import can
 * never overwrite a channel. The POST is sent once and never retried. Nothing here deploys
 * or starts the channel.
 *
 * Nothing here logs, and no error carries any part of a definition or of the engine's answer:
 * a fixed code only.
 */
import { BACKUP_CATALOGUE, READ_CALLS } from './read-calls';
import { channelCodePieces, channelOf } from './reads/channel';
import type { CodePiece } from './reads/channel';
import { MASK } from './reads/mask';
import { isObj, str } from './reads/mirth-json';
import type { ReadTransport } from './reads/run';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** What a text must be to be imported as a channel. Fixed codes, in the order checked. */
export type ChannelDefinitionProblem =
  'not_json' | 'not_a_channel' | 'channel_id_missing' | 'channel_name_missing';

export interface ChannelDefinitionFacts {
  /** The first thing that is wrong, or undefined. */
  problem?: ChannelDefinitionProblem;
  /** The definition's own id, lower case, when it is a UUID. */
  id?: string;
  /** Every script it holds, addressed as `read.channel_code` addresses code. */
  pieces: CodePiece[];
}

/**
 * Reads a whole channel definition (JSON text) the way the read side does (channelOf,
 * connectorsOf): it must be an object with a source connector, a UUID `id` and a `name`.
 * Never throws; nothing of the text is in the answer but the id and the scripts.
 */
export function readChannelDefinition(text: string): ChannelDefinitionFacts {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { problem: 'not_json', pieces: [] };
  }
  if (!isObj(parsed)) return { problem: 'not_json', pieces: [] };
  const channel = channelOf(parsed);
  if (!isObj(channel.sourceConnector)) return { problem: 'not_a_channel', pieces: [] };
  const pieces = channelCodePieces(channel);
  const id = typeof channel.id === 'string' && UUID.test(channel.id) ? channel.id : undefined;
  if (id === undefined) return { problem: 'channel_id_missing', pieces };
  const name = str(channel.name, 255);
  if (name === null || name.trim() === '') {
    return { problem: 'channel_name_missing', id: id.toLowerCase(), pieces };
  }
  return { id: id.toLowerCase(), pieces };
}

export type ImportErrorCode = 'channel_exists' | 'bad_definition' | 'engine_error' | 'bad_answer';

/** An import that could not be sent or whose answer is not understood. A fixed code only. */
export class ImportError extends Error {
  constructor(readonly code: ImportErrorCode) {
    super(`import: ${code}`);
    this.name = 'ImportError';
  }
}

/** Mirth answers the create with a boolean: `{"boolean":true}` as JSON (M1 probe), or bare. */
function createdOf(body: string): boolean | undefined {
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

/**
 * Creates one new channel from a whole definition. `channelId` must already be a checked
 * UUID and must be the definition's own id. Resolves `created: false` when the engine
 * answered the POST with `false`. Throws ImportError.
 */
export async function runChannelImport(
  transport: ReadTransport,
  channelId: string,
  definition: string,
): Promise<{ created: boolean }> {
  const id = channelId.toLowerCase();
  const facts = readChannelDefinition(definition);
  // A definition for another id, one that is not a channel, or one that holds the mask word
  // (a masked read sent back) is never posted.
  if (facts.problem !== undefined || facts.id !== id || definition.includes(MASK)) {
    throw new ImportError('bad_definition');
  }
  // New only: the engine must say it has no channel with this id. Anything but a 404 (a
  // channel, an error, an answer that is not understood) posts nothing.
  const [key] = BACKUP_CATALOGUE['backup.channel'];
  const read = await transport.call({
    method: 'GET',
    path: READ_CALLS[key].path.replace('{channelId}', id),
  });
  if (read.status !== 404) throw new ImportError('channel_exists');

  // No query: the engine's document offers none for this call. Sent once.
  const response = await transport.call({
    method: 'POST',
    path: '/api/channels',
    body: { kind: 'channel-json', text: definition },
  });
  if (response.status !== 200) throw new ImportError('engine_error');
  const created = createdOf(response.body);
  if (created === undefined) throw new ImportError('bad_answer');
  return { created };
}
