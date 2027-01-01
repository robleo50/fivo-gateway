/**
 * M10 AC6a: a person's rollback of one channel from a stored backup (D-81, D-86).
 *
 * Two calls, both on the runtime allow-list: `GET /api/channels/{id}` (the backup's read, for
 * the engine's current revision and its time of the last change) and `PUT /api/channels/{id}`
 * with the stored definition as XML (M20, writes/definition-write.ts), its `revision` set to the
 * one just read. The revision just read must be the one of the backup made just before the
 * rollback (`expectedRevision`, M10 AC6b1): if the channel was edited after that backup, nothing
 * is sent. The engine compares no revision, only times: the PUT's one query, `startEdit`, names
 * the time that was read (writes/channel-guard.ts), so a channel that changed in between is
 * refused by the engine (it answers `false`), not overwritten. Fivo never sets Mirth's
 * `override`. The PUT is sent once and never retried.
 *
 * M20: after a PUT the engine took, the definition is read once more (the backup's GET again)
 * and compared with what was sent, without what the engine itself sets. A difference ends
 * `stored_differs`; nothing is written again.
 *
 * Nothing here logs, and no error carries any part of a definition or of the engine's answer:
 * a fixed code only.
 */
import { runBackup } from './reads/backup';
import type { BackupLimits } from './reads/backup';
import { channelOf } from './reads/channel';
import { str, unwrap } from './reads/mirth-json';
import { ReadError } from './reads/run';
import type { ReadTransport } from './reads/run';
import { guardedRead, nothingWritten } from './writes/channel-guard';
import type { ChannelGuard, ChannelNotTaken } from './writes/channel-guard';
import {
  DefinitionWriteError,
  definitionWriteXml,
  engineClock,
  sendDefinition,
  storedDiffers,
} from './writes/definition-write';
import type { DefinitionWriteCall } from './writes/definition-write';

export type RollbackErrorCode =
  | 'not_found'
  | 'answer_too_large'
  | 'bad_answer'
  | 'engine_error'
  | 'bad_definition'
  /** M20: the definition holds a character XML 1.0 forbids. Nothing was sent. */
  | 'forbidden_character'
  /** M20: the engine took the write, and the read after it shows another definition. */
  | 'stored_differs'
  /** M20 U8b: the write was sent and what the engine holds now could not be checked. */
  | 'save_unverified';

/** A rollback that could not be sent or whose answer is not understood. A fixed code only. */
export class RollbackError extends Error {
  constructor(readonly code: RollbackErrorCode) {
    super(`rollback: ${code}`);
    this.name = 'RollbackError';
  }
}

export interface RollbackAnswer {
  /** False: the engine did not take the definition (its revision moved, or a conflict). */
  updated: boolean;
  /** The engine's revision that was written into the definition. */
  revision: number;
  /**
   * M35: with `updated: false` only, when the revision was the expected one: why the engine
   * cannot tell a change of its own from none. Nothing was written. Not there: it changed.
   */
  notTaken?: ChannelNotTaken;
}

/** Mirth answers the update with a boolean: `{"boolean":true}` as JSON (M1 probe), or bare. */
export function updatedOf(body: string): boolean | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(body.trim());
  } catch {
    return undefined;
  }
  if (typeof parsed === 'boolean') return parsed;
  if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
    const keys = Object.keys(parsed);
    const value = (parsed as Record<string, unknown>).boolean;
    if (keys.length === 1 && typeof value === 'boolean') return value;
  }
  return undefined;
}

/**
 * Puts a stored channel definition back. `channelId` must already be a checked UUID.
 * Throws RollbackError; resolves `updated: false` when the engine refused the revision.
 */
export function runChannelRollback(
  transport: ReadTransport,
  channelId: string,
  definition: string,
  limits: BackupLimits,
  /**
   * The revision of the backup made just before the rollback (M10 AC6b1). When the engine's
   * current revision is another one, the channel was edited after that backup: nothing is
   * sent and the answer is `updated: false`.
   */
  expectedRevision: number,
): Promise<RollbackAnswer> {
  return runDefinitionUpdate(
    transport,
    { kind: 'channel', id: channelId },
    definition,
    limits,
    expectedRevision,
  );
}

/** What a definition is put back over: one channel, or one code template (M10 AC6b2a). */
export interface UpdateTarget {
  kind: 'channel' | 'code_template';
  /** The engine's id of it; must already be a checked UUID. */
  id: string;
}

/**
 * The one runner of every definition write: a person's rollback and an agent's update of a
 * channel (`PUT /api/channels/{id}`), and an agent's update of a code template
 * (`PUT /api/codeTemplates/{id}`, M10 AC6b2a; the only query it offers is `override`, which
 * is never sent: for a template the engine does compare the revision in the body). The current
 * revision is read first with the backup's GET; another revision than `expectedRevision`
 * sends nothing. The PUT is sent once, as XML, and never retried; then the backup's GET
 * again, to see that the engine stored what was sent.
 */
export async function runDefinitionUpdate(
  engine: ReadTransport,
  target: UpdateTarget,
  definition: string,
  limits: BackupLimits,
  expectedRevision: number,
): Promise<RollbackAnswer> {
  const transport = engineClock(engine);
  const id = target.id.toLowerCase();
  const isChannel = target.kind === 'channel';
  let stored: unknown;
  try {
    stored = JSON.parse(definition);
  } catch {
    throw new RollbackError('bad_definition');
  }
  if (typeof stored !== 'object' || stored === null || Array.isArray(stored)) {
    throw new RollbackError('bad_definition');
  }
  // The same object inside `stored`: writing its revision changes what is sent.
  const channel = isChannel ? channelOf(stored) : unwrap(stored);
  // A backup of another channel (or template) is never written over this one.
  if (str(channel.id, 64)?.toLowerCase() !== id) throw new RollbackError('bad_definition');
  const call: DefinitionWriteCall = isChannel ? 'update-channel' : 'update-code-template';
  const maxBytes = limits.maxDefinitionBytes;
  const refused = (error: unknown): never => {
    if (error instanceof DefinitionWriteError) {
      throw new RollbackError(error.code === 'too_large' ? 'bad_definition' : error.code);
    }
    throw error;
  };
  // Before any call: a definition that cannot be written as XML reads nothing and sends nothing.
  try {
    definitionWriteXml(call, definition, { maxBytes, revision: expectedRevision });
  } catch (error) {
    refused(error);
  }

  const read = async (): Promise<{ revision: number | null; definition: string }> => {
    try {
      return isChannel
        ? await runBackup(transport, 'backup.channel', { channel_id: id }, limits)
        : await runBackup(transport, 'backup.code_template', { code_template_id: id }, limits);
    } catch (error) {
      if (error instanceof ReadError) {
        // runBackup never throws definition_too_large (only the definition read does), nor
        // content_too_large (only the content reads do).
        throw new RollbackError(
          error.code === 'not_installed'
            ? 'engine_error'
            : error.code === 'definition_too_large' || error.code === 'content_too_large'
              ? 'answer_too_large'
              : error.code,
        );
      }
      throw error;
    }
  };
  const { current, guard } = isChannel
    ? await guardedRead(transport, read, expectedRevision)
    : { current: await read(), guard: undefined as ChannelGuard | undefined };
  const { revision } = current;
  if (revision === null) throw new RollbackError('bad_answer');
  // Edited since the pre-change backup: that edit has no backup, so it is not overwritten.
  if (revision !== expectedRevision) return { updated: false, revision };

  // The stored text itself, with the revision just read: it is not parsed and written again,
  // so a number keeps its text. A channel's PUT names the time that was read (`startEdit`), a
  // template's has no query; `override` is never sent.
  const response = await sendDefinition(transport, { call, id }, definition, {
    maxBytes,
    revision,
    ...(guard === undefined ? {} : { modifiedAt: transport.now(), startEdit: guard.startEdit }),
  }).catch((error: unknown) => {
    if (error instanceof DefinitionWriteError) return refused(error);
    // Sent, and no answer came: the engine may have taken it. Never sent again.
    throw new RollbackError('save_unverified');
  });
  if (response.status === 409) return { updated: false, revision };
  if (response.status === 404) throw new RollbackError('not_found');
  const notTaken = guard?.refusal === undefined ? {} : { notTaken: guard.refusal };
  if (response.status >= 500) {
    if (guard !== undefined && (await nothingWritten(guard, current, read))) {
      return { updated: false, revision, ...notTaken };
    }
    throw new RollbackError('save_unverified');
  }
  if (response.status !== 200) throw new RollbackError('engine_error');
  const updated = updatedOf(response.body);
  // An answer that is not understood says nothing about what the engine did.
  if (updated === undefined) throw new RollbackError('save_unverified');
  if (!updated) return { updated, revision, ...notTaken };
  // M20: what the engine holds now must be what was sent. Never written again.
  const after = await read().catch((): never => {
    throw new RollbackError('save_unverified');
  });
  if (storedDiffers(isChannel ? 'channel' : 'code_template', response.sent, after.definition)) {
    throw new RollbackError('stored_differs');
  }
  return { updated, revision };
}
