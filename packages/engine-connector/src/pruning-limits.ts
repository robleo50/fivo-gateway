/**
 * M40 slice 4 (openspec/changes/m40-pruning-limit, design.md 1 and 2): the pruning limits of one
 * channel, changed in the definition the gateway has just read.
 *
 * Mirth and OIE keep the limits beside the definition, in the channel's metadata, with whether it is
 * enabled and the archive settings (the tags are beside the metadata, in `exportData` too). A PUT
 * whose definition equals the stored one is answered `true` BEFORE the engine compares any time
 * (writes/channel-guard.ts); it stores the metadata that was sent, and the revision stays. So for
 * this save neither the engine's guard nor the revision holds, and the answer `true` proves
 * nothing. What holds instead:
 *
 *   - the limits on the engine must be the ones the person saw, not the revision alone; and so must
 *     "prune errored messages", which decides how many messages a limit deletes;
 *   - what is sent is what was read milliseconds before, with two numbers changed. An older
 *     definition is never written: it would enable a channel that was disabled meanwhile;
 *   - the read after it is compared with the read before, metadata included. Only when nothing but
 *     the limits differs may Fivo write once more, to put the old ones back.
 *
 * Nothing here logs. No definition and no part of one is returned or thrown.
 */
import { runBackup } from './reads/backup';
import type { BackupLimits } from './reads/backup';
import { ReadError } from './reads/errors';
import { channelOf } from './reads/channel';
import { bool, isObj } from './reads/mirth-json';
import type { Obj } from './reads/mirth-json';
import type { ReadTransport } from './reads/run';
import { numbersKept, xmlNumbersKept } from './numbers';
import { updatedOf } from './rollback';
import { guardedRead, nothingWritten } from './writes/channel-guard';
import type { ChannelGuard, ChannelNotTaken } from './writes/channel-guard';
import { DefinitionWriteError, engineClock, sendDefinition } from './writes/definition-write';

/** Days; null: not set. */
export interface ChannelPruningLimits {
  messageDays: number | null;
  contentDays: number | null;
}

export type PruningLimitsErrorCode =
  /**
   * Another revision, other limits or another "prune errored messages" than the person saw. Nothing
   * was sent, or it was not taken.
   */
  | 'limits_moved'
  /** The engine did not hold the asked limits; the old ones stand. */
  | 'limits_put_back'
  | 'limits_put_back_failed'
  /** Something else changed too: somebody was at the channel. Nothing more is written. */
  | 'stored_differs'
  /** Sent, and what the engine holds is not known. */
  | 'save_unverified'
  | 'bad_definition'
  | 'number_not_kept'
  | 'forbidden_character'
  | 'definition_too_large'
  | 'not_found'
  | 'answer_too_large'
  | 'bad_answer'
  | 'engine_error'
  | ChannelNotTaken;

/** Fixed codes only, never any text of a definition. */
export class PruningLimitsError extends Error {
  constructor(readonly code: PruningLimitsErrorCode) {
    super(`pruning limits: ${code}`);
    this.name = 'PruningLimitsError';
  }
}

export interface PruningLimitsAnswer {
  /** Null: the engine holds the asked limits, read after the save, and nothing else changed. */
  failed: PruningLimitsErrorCode | null;
  /** The limits of the last read; null: not read, or not known after a write. */
  held: ChannelPruningLimits | null;
  revisionBefore: number | null;
  revisionAfter: number | null;
}

const FIELDS = ['pruneMetaDataDays', 'pruneContentDays', 'archiveEnabled', 'pruneErroredMessages'];

const unknown = (): never => {
  throw new PruningLimitsError('bad_definition');
};

const parse = (definition: string): Obj => {
  let parsed: unknown;
  try {
    parsed = JSON.parse(definition);
  } catch {
    return unknown();
  }
  return isObj(parsed) ? parsed : unknown();
};

const metadataOf = (channel: Obj): Obj => {
  const exported = channel.exportData;
  if (!isObj(exported) || !isObj(exported.metadata)) return unknown();
  return exported.metadata;
};

const daysOf = (value: unknown): number | null =>
  value === undefined || value === null || value === ''
    ? null
    : typeof value === 'number' && Number.isInteger(value) && value >= 0
      ? value
      : unknown();

/**
 * The pruning settings of a channel, checked. None at all is a channel nobody set one for: the
 * engine's own editor then starts from "archive" on and "prune errored messages" off, and so does
 * this. An object is known only with the four fields of Mirth 4.5.2 and OIE 4.7.0; `archiveEnabled`
 * is always written by both.
 */
function settingsOf(metadata: Obj): {
  limits: ChannelPruningLimits;
  rest: { archiveEnabled: boolean; pruneErroredMessages: boolean };
} {
  const raw = metadata.pruningSettings;
  if (raw === undefined || raw === null || raw === '' || (isObj(raw) && !Object.keys(raw).length)) {
    return {
      limits: { messageDays: null, contentDays: null },
      rest: { archiveEnabled: true, pruneErroredMessages: false },
    };
  }
  if (!isObj(raw) || Object.keys(raw).some((key) => !FIELDS.includes(key))) return unknown();
  const archive = bool(raw.archiveEnabled);
  // Before 4.x had it, the field was not there: then errored messages are not pruned.
  const errored = raw.pruneErroredMessages === undefined ? false : bool(raw.pruneErroredMessages);
  if (archive === null || errored === null) return unknown();
  return {
    limits: {
      messageDays: daysOf(raw.pruneMetaDataDays),
      contentDays: daysOf(raw.pruneContentDays),
    },
    rest: { archiveEnabled: archive, pruneErroredMessages: errored },
  };
}

/**
 * The limits a definition holds, and whether its pruner takes messages with an error too. Throws
 * `bad_definition` for a shape that is not known.
 */
export function readPruningSettings(definition: string): {
  limits: ChannelPruningLimits;
  pruneErrored: boolean;
} {
  const { limits, rest } = settingsOf(metadataOf(channelOf(parse(definition))));
  return { limits, pruneErrored: rest.pruneErroredMessages };
}

export const readPruningLimits = (definition: string): ChannelPruningLimits =>
  readPruningSettings(definition).limits;

/**
 * The same definition with the two limits changed and nothing else. Null leaves the key out, as the
 * engine writes it. The caller has checked that every number of the text is written back as it
 * stands (`numbersKept`).
 */
export function applyPruningLimits(definition: string, set: ChannelPruningLimits): string {
  const stored = parse(definition);
  const metadata = metadataOf(channelOf(stored));
  const { rest } = settingsOf(metadata);
  metadata.pruningSettings = {
    ...(set.messageDays === null ? {} : { pruneMetaDataDays: set.messageDays }),
    ...(set.contentDays === null ? {} : { pruneContentDays: set.contentDays }),
    ...rest,
  };
  return JSON.stringify(stored);
}

/** One text for equal values: keys sorted; with `sets`, lists sorted too. */
function canonical(value: unknown, sets = false): string {
  if (Array.isArray(value)) {
    const items = value.map((item) => canonical(item, sets));
    return `[${(sets ? items.sort() : items).join(',')}]`;
  }
  if (isObj(value)) {
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonical(value[key], sets)}`)
      .join(',')}}`;
  }
  return JSON.stringify(value ?? null);
}

/**
 * Everything of a channel but what this save changes: the two limits, and the revision, the time and
 * the user of the last change, which the engine or every save sets. The metadata is in it. What
 * stands beside the metadata (tags, dependencies) comes out of sets of the engine: its order says
 * nothing.
 */
function besideLimits(definition: string): string {
  const channel = channelOf(parse(definition));
  const exported = channel.exportData as Obj;
  const metadata = metadataOf(channel);
  const { rest } = settingsOf(metadata);
  const without = (value: Obj, keys: readonly string[]): Obj =>
    Object.fromEntries(Object.entries(value).filter(([key]) => !keys.includes(key)));
  return [
    canonical(without(channel, ['revision', 'exportData'])),
    canonical(without(metadata, ['lastModified', 'userId', 'pruningSettings'])),
    canonical(rest),
    canonical(without(exported, ['metadata']), true),
  ].join('\n');
}

const sameLimits = (a: ChannelPruningLimits, b: ChannelPruningLimits): boolean =>
  a.messageDays === b.messageDays && a.contentDays === b.contentDays;

interface Held {
  revision: number | null;
  definition: string;
}

/**
 * Changes the limits of one channel. `channelId` must already be a checked UUID and `set` within the
 * bounds. Never throws for a known end: every one is a fixed code beside what was read.
 */
export async function runPruningLimits(
  engine: ReadTransport,
  channelId: string,
  change: {
    expectedRevision: number;
    was: ChannelPruningLimits;
    /** "Prune errored messages" as the person's numbers were made with it; null: they had none. */
    pruneErrored: boolean | null;
    set: ChannelPruningLimits;
  },
  limits: BackupLimits,
): Promise<PruningLimitsAnswer> {
  const transport = engineClock(engine);
  const id = channelId.toLowerCase();
  const answer: PruningLimitsAnswer = {
    failed: null,
    held: null,
    revisionBefore: null,
    revisionAfter: null,
  };
  const end = (failed: PruningLimitsErrorCode | null): PruningLimitsAnswer => ({
    ...answer,
    failed,
  });

  let xml = '';
  const reading: ReadTransport = {
    call: async (spec) => {
      const response = await transport.call(spec);
      xml = response.body;
      return response;
    },
  };
  const read = async (): Promise<Held> => {
    try {
      return await runBackup(reading, 'backup.channel', { channel_id: id }, limits);
    } catch (error) {
      const code = error instanceof ReadError ? error.code : 'engine_error';
      throw new PruningLimitsError(
        code === 'not_found' || code === 'answer_too_large' || code === 'bad_answer'
          ? code
          : 'engine_error',
      );
    }
  };
  const send = (definition: string, revision: number, guard: ChannelGuard) =>
    sendDefinition(transport, { call: 'update-channel', id }, definition, {
      maxBytes: limits.maxDefinitionBytes,
      revision,
      modifiedAt: transport.now(),
      startEdit: guard.startEdit,
    });

  // 1. What the engine holds now, and whether it is what the person saw.
  let before: Held;
  let guard: ChannelGuard;
  let others: string;
  let edited: string;
  try {
    ({ current: before, guard } = await guardedRead(transport, read, change.expectedRevision));
    if (before.revision === null) return end('bad_answer');
    answer.revisionBefore = before.revision;
    answer.revisionAfter = before.revision;
    const held = readPruningSettings(before.definition);
    answer.held = held.limits;
    if (
      before.revision !== change.expectedRevision ||
      !sameLimits(held.limits, change.was) ||
      (change.pruneErrored !== null && held.pruneErrored !== change.pruneErrored)
    ) {
      return end('limits_moved');
    }
    // 2. Two numbers in what was read. Written back from parsed JSON: every other number must stay.
    if (!numbersKept(before.definition) || !xmlNumbersKept(xml)) return end('number_not_kept');
    others = besideLimits(before.definition);
    edited = applyPruningLimits(before.definition, change.set);
  } catch (error) {
    if (error instanceof PruningLimitsError) return end(error.code);
    throw error;
  }

  // 3. Once, never `override`, never again.
  let response;
  try {
    response = await send(edited, before.revision, guard);
  } catch (error) {
    if (error instanceof DefinitionWriteError) {
      return end(error.code === 'too_large' ? 'definition_too_large' : error.code);
    }
    answer.held = null;
    answer.revisionAfter = null;
    return end('save_unverified');
  }
  const notTaken = guard.refusal ?? 'limits_moved';
  const updated = response.status === 200 ? updatedOf(response.body) : undefined;
  if (response.status === 409 || updated === false) {
    // Not taken, so another definition stands there now: what was read is no longer the newest.
    if (guard.refusal === undefined) answer.held = answer.revisionAfter = null;
    return end(notTaken);
  }
  if (response.status >= 400 && response.status < 500) {
    return end(response.status === 404 ? 'not_found' : 'engine_error');
  }
  if (updated === undefined) {
    if (response.status >= 500 && (await nothingWritten(guard, before, read))) return end(notTaken);
    answer.held = null;
    answer.revisionAfter = null;
    return end('save_unverified');
  }

  // 4. What the engine holds now, against the read before the save.
  const look = async (
    again: () => Promise<Held>,
  ): Promise<{ now: Held; alone: boolean } | null> => {
    answer.held = null;
    answer.revisionAfter = null;
    let now: Held;
    try {
      now = await again();
    } catch {
      return null;
    }
    answer.revisionAfter = now.revision;
    try {
      answer.held = readPruningLimits(now.definition);
      return { now, alone: besideLimits(now.definition) === others };
    } catch {
      // Settings of another shape than before: not this save's doing.
      return { now, alone: false };
    }
  };
  const holds = (asked: ChannelPruningLimits): boolean =>
    answer.held !== null && sameLimits(answer.held, asked);

  const after = await look(read);
  if (after === null) return end('save_unverified');
  if (!after.alone) return end('stored_differs');
  if (holds(change.set)) return end(null);
  // The save changed nothing: the old limits stand without a second write.
  if (holds(change.was)) return end('limits_put_back');

  // 5. Put back, once: read again (its time is the guard of this write), and only while nothing but
  // the limits differs from the first read.
  let back: ChannelGuard | undefined;
  const again = await look(async () => {
    const latest = await guardedRead(transport, read, after.now.revision ?? -1);
    back = latest.guard;
    return latest.current;
  });
  if (again === null || back === undefined) return end('limits_put_back_failed');
  if (!again.alone) return end('stored_differs');
  if (holds(change.set)) return end(null);
  if (holds(change.was)) return end('limits_put_back');
  // Whatever it answers, the read after it decides.
  await send(before.definition, again.now.revision ?? before.revision, back).catch(() => undefined);
  await look(read);
  return end(holds(change.was) ? 'limits_put_back' : 'limits_put_back_failed');
}
