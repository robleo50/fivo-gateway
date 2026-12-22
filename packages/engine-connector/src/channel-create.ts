/**
 * M20 U5c: a person's create of a channel: new, a clone or an import. The call that creates is
 * the import's (import.ts, `POST /api/channels`, once, no query, never retried); what is added
 * is what a person's create needs:
 *
 * - the engine is asked for its channels' ids and names first: a name or an id it has is
 *   refused, so nothing is ever overwritten and no two channels share a name;
 * - the definition must be prepared: this id and name, disabled, initial state STOPPED;
 * - a clone's masked values are filled from the source channel on the same engine, by the
 *   save's own rules (channel-save.ts restoreMaskedDefinition): the source must be at the
 *   revision that was read, a mask word with nothing to be filled from is refused, and a
 *   masked secret never goes with a changed address. The mask word is never written;
 * - after the POST only what the engine shows is believed. Whatever the answer was, the new
 *   id is read once: a channel that is there and is what was sent is created; one that is not
 *   there after a clear refusal was not taken; anything else is `create_unverified`.
 *
 * Nothing here deploys or starts a channel, logs, or puts any part of a definition or of the
 * engine's answer in an error: a fixed code only.
 */
import {
  MaskWithoutSourceError,
  SecretRouteChangedError,
  restoreMaskedDefinition,
} from './channel-save';
import { createdOf, noSuchChannel, readChannelDefinition } from './import';
import { numbersKept, xmlNumbersKept } from './numbers';
import { BACKUP_CATALOGUE, READ_CALLS } from './read-calls';
import type { BackupLimits } from './reads/backup';
import { runBackup } from './reads/backup';
import { channelOf } from './reads/channel';
import { DEFINITION_MASK, maskChannelDefinition } from './reads/definition';
import { fetchChannelDefinition } from './reads/definition-read';
import { MASK } from './reads/mask';
import { isObj, mapEntries } from './reads/mirth-json';
import { ReadError } from './reads/run';
import type { ReadTransport } from './reads/run';
import {
  DefinitionWriteError,
  definitionWriteXml,
  engineClock,
  sendDefinition,
  storedDiffers,
} from './writes/definition-write';
import type { DefinitionWriteAnswer } from './writes/definition-write';

export type ChannelCreateErrorCode =
  // Nothing was sent.
  | 'bad_definition'
  | 'definition_too_large'
  | 'forbidden_character'
  | 'name_exists'
  | 'channel_exists'
  | 'mask_without_source'
  | 'secret_destination_changed'
  | 'source_moved'
  | 'number_not_kept'
  | 'not_found'
  | 'answer_too_large'
  | 'bad_answer'
  | 'engine_error'
  // Sent, and the engine did not take it.
  | 'import_not_taken'
  // Sent: the engine has the channel, or it is not known whether it has.
  | 'stored_differs'
  | 'create_unverified';

/** A create that did not end as asked. A fixed code, and the connectors of the route rule. */
export class ChannelCreateError extends Error {
  constructor(
    readonly code: ChannelCreateErrorCode,
    readonly connectors: number[] = [],
  ) {
    super(`channel create: ${code}`);
    this.name = 'ChannelCreateError';
  }
}

export interface ChannelCreateInput {
  /** The new channel's id: a checked UUID the engine does not have. */
  channelId: string;
  name: string;
  definition: string;
  /** A clone: the source channel on this engine, at the revision that was read. */
  restoreFrom?: { channelId: string; expectedRevision: number } | undefined;
}

export interface ChannelCreateAnswer {
  /** What the engine shows after the create; null when its answer does not tell. */
  enabled: boolean | null;
  /** How many masked values were filled from the source channel. */
  filled: number;
}

const enabledOf = (channel: Record<string, unknown>): boolean | null => {
  const exported = isObj(channel.exportData) ? channel.exportData : {};
  const metadata = isObj(exported.metadata) ? exported.metadata : {};
  return typeof metadata.enabled === 'boolean' ? metadata.enabled : null;
};
const refusedWrite = (error: DefinitionWriteError): ChannelCreateError =>
  new ChannelCreateError(error.code === 'too_large' ? 'definition_too_large' : error.code);

/** Creates one channel. Throws ChannelCreateError; resolves only when the engine shows it. */
export async function runChannelCreate(
  engine: ReadTransport,
  input: ChannelCreateInput,
  limits: BackupLimits,
): Promise<ChannelCreateAnswer> {
  const transport = engineClock(engine);
  const id = input.channelId.toLowerCase();
  const maxBytes = limits.maxDefinitionBytes;
  const facts = readChannelDefinition(input.definition);
  if (facts.problem !== undefined || facts.id !== id)
    throw new ChannelCreateError('bad_definition');
  const parsed = JSON.parse(input.definition) as Record<string, unknown>;
  const channel = channelOf(parsed) as Record<string, unknown>;
  // Prepared, or refused: the name that was confirmed, disabled, and stopped if ever deployed.
  const properties = isObj(channel.properties) ? channel.properties : {};
  if (
    channel.name !== input.name ||
    properties.initialState !== 'STOPPED' ||
    enabledOf(channel) !== false ||
    // The mask word of the other reads: there is never a source for it.
    input.definition.includes(MASK)
  ) {
    throw new ChannelCreateError('bad_definition');
  }
  if (input.restoreFrom === undefined && input.definition.includes(DEFINITION_MASK)) {
    throw new ChannelCreateError('mask_without_source');
  }
  // Before any call: a text that cannot be written as XML reads nothing and sends nothing.
  try {
    definitionWriteXml('create-channel', input.definition, { maxBytes });
  } catch (error) {
    if (error instanceof DefinitionWriteError) throw refusedWrite(error);
    throw error;
  }

  // The engine's own list: the id and the name must both be free.
  const listed = await transport.call({ method: 'GET', path: READ_CALLS.idsAndNames.path });
  if (listed.status !== 200) throw new ChannelCreateError('engine_error');
  let names: { key: string; value: unknown }[];
  try {
    names = mapEntries(JSON.parse(listed.body));
  } catch {
    throw new ChannelCreateError('bad_answer');
  }
  if (names.some((entry) => entry.key.toLowerCase() === id)) {
    throw new ChannelCreateError('channel_exists');
  }
  const wanted = input.name.toLowerCase();
  if (names.some((entry) => String(entry.value ?? '').toLowerCase() === wanted)) {
    throw new ChannelCreateError('name_exists');
  }

  // A clone: every mask word filled from the source, here and nowhere else.
  let definition = input.definition;
  const filled = definition.split(DEFINITION_MASK).length - 1;
  if (input.restoreFrom !== undefined) {
    definition = await fillFromSource(transport, parsed, input.restoreFrom, limits);
  }

  const [key] = BACKUP_CATALOGUE['backup.channel'];
  const path = READ_CALLS[key].path.replace('{channelId}', id);
  if (!noSuchChannel(await transport.call({ method: 'GET', path }))) {
    throw new ChannelCreateError('channel_exists');
  }

  let answer: DefinitionWriteAnswer | undefined;
  try {
    answer = await sendDefinition(transport, { call: 'create-channel' }, definition, {
      maxBytes,
      modifiedAt: transport.now(),
    });
  } catch (error) {
    if (error instanceof DefinitionWriteError) throw refusedWrite(error);
    // Sent, and the answer was lost: the engine may still be working on it.
    throw new ChannelCreateError('create_unverified');
  }
  // From here on nothing is ever written again, and "nothing was created" is said only when
  // the engine answered and then shows no such channel.
  if (answer.status === 200 && createdOf(answer.body) === false) {
    throw new ChannelCreateError('import_not_taken');
  }
  let stored;
  try {
    const after = await transport.call({ method: 'GET', path });
    if (noSuchChannel(after)) throw new ChannelCreateError('import_not_taken');
    stored = await fetchChannelDefinition({ call: () => Promise.resolve(after) }, id, maxBytes);
  } catch (error) {
    if (error instanceof ChannelCreateError) throw error;
    throw new ChannelCreateError('create_unverified');
  }
  if (stored.kind !== 'ok') throw new ChannelCreateError('create_unverified');
  if (storedDiffers('channel', answer.sent, stored.json)) {
    throw new ChannelCreateError('stored_differs');
  }
  const made = isObj(stored.value) ? channelOf(stored.value) : undefined;
  return { enabled: isObj(made) ? enabledOf(made) : null, filled };
}

async function fillFromSource(
  transport: ReadTransport,
  edited: Record<string, unknown>,
  source: { channelId: string; expectedRevision: number },
  limits: BackupLimits,
): Promise<string> {
  // The engine's own XML of the source, only for xmlNumbersKept: never kept or returned.
  let engineXml = '';
  const reading: ReadTransport = {
    call: async (spec) => {
      const answer = await transport.call(spec);
      engineXml = answer.body;
      return answer;
    },
  };
  let current;
  try {
    current = await runBackup(
      reading,
      'backup.channel',
      { channel_id: source.channelId.toLowerCase() },
      limits,
    );
  } catch (error) {
    if (!(error instanceof ReadError)) throw error;
    throw new ChannelCreateError(
      error.code === 'not_found' || error.code === 'answer_too_large' || error.code === 'bad_answer'
        ? error.code
        : 'engine_error',
    );
  }
  if (current.revision !== source.expectedRevision) throw new ChannelCreateError('source_moved');
  if (!numbersKept(current.definition) || !xmlNumbersKept(engineXml)) {
    throw new ChannelCreateError('number_not_kept');
  }
  const raw: unknown = JSON.parse(current.definition);
  const masked: unknown = JSON.parse(maskChannelDefinition(raw).definition);
  const wrap = (value: unknown): unknown =>
    isObj(value) && isObj(value.channel) ? value : { channel: value };
  let restored: unknown;
  try {
    restored = restoreMaskedDefinition(wrap(edited), wrap(masked), wrap(raw));
  } catch (error) {
    if (error instanceof MaskWithoutSourceError) {
      throw new ChannelCreateError('mask_without_source');
    }
    if (error instanceof SecretRouteChangedError) {
      throw new ChannelCreateError(
        'secret_destination_changed',
        error.places.map((place) => place.metaDataId),
      );
    }
    throw error;
  }
  const text = JSON.stringify(restored);
  // The mask word is never written into an engine.
  if (text.includes(DEFINITION_MASK)) throw new ChannelCreateError('mask_without_source');
  if (Buffer.byteLength(text, 'utf8') > limits.maxDefinitionBytes) {
    throw new ChannelCreateError('definition_too_large');
  }
  return text;
}
