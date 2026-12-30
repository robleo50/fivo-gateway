/**
 * The backup commands of M10 AC5 (`backup.channel`, `backup.code_template`; D-86).
 *
 * Checks, after the runner's first four (signature, addressee, deadline, replay): for an
 * agent's backup (the signed body says `issued_by: agent`) the same as a read, the engine's
 * agent control level from the signed config above `off`; for a person's backup (M10 AC6a: no
 * marker) the engine's channel controls on, whatever the agent level, since a person needs no
 * agent level. The inventory sync's backup of a new revision (M11 IS1b, `issued_by: system`,
 * `backup.channel` only) is checked like an agent's: the agent control level above `off`; or,
 * at any level, the signed config's `keep_versions` for the engine (M17 F1: keeping versions is
 * Fivo's own record, the level governs what agents may do). Then the arguments must match the
 * command's strict schema.
 *
 * The answer is the whole definition, unmasked, as `result.data`: it goes to the hub only,
 * which encrypts it before it is stored. The gateway never logs it (only the command id, the
 * command and a fixed code) and never writes it to its disk queue (gateway.ts #sendResult).
 */
import { EngineCallError, ReadError, runBackup } from '@fivo/engine-connector';
import type { EngineSession } from '@fivo/engine-connector';
import {
  BACKUP_LIMITS,
  BACKUP_NOT_DELIVERED,
  backupArgsSchemas,
  backupResultSchema,
  makeEnvelope,
} from '@fivo/protocol';
import type {
  BackupCommand,
  BackupFailureCode,
  CommandIssuer,
  EngineConfig,
  Envelope,
  Payload,
  ReadRefusalReason,
  RefusalReason,
} from '@fivo/protocol';
import type { Logger } from './log';
import { agentControlLevel } from './reads';

type Outcome = Omit<Payload<'result'>, 'command_id' | 'at'>;

/**
 * What may wait on the disk queue for a result: the result itself, or, for one that carries a
 * whole definition (a backup), a failure with no data in its place. The definition never
 * touches the gateway's disk.
 */
/** What the disk queue keeps in place of an export's answer. */
export const EXPORT_NOT_DELIVERED = 'export_not_delivered';

/** M20 U7a: what the disk queue keeps in place of a content read's answer. */
export const CONTENT_NOT_DELIVERED = 'content_not_delivered';

/**
 * M20 U7a: true for the answer of `read.message_content` (its connector messages and
 * attachment list) or `read.message_attachment` (its bytes). Message content is relayed and
 * never written anywhere on the gateway (D-170), the disk queue included.
 */
export function holdsContent(data: Record<string, unknown> | undefined): boolean {
  if (data === undefined) return false;
  return (
    typeof data.content_base64 === 'string' ||
    (Array.isArray(data.connectors) && Array.isArray(data.attachments))
  );
}

export function diskCopyOf(envelope: Envelope<'result'>): Envelope<'result'> {
  const data = envelope.payload.data;
  // M15: an export's answer (the new public certificate) is for a person waiting now. It
  // never waits on disk either, and is never sent later.
  const exported = typeof data?.certificate_pem === 'string';
  // M20 U7a: nor does message content: the person who asked waits for it now.
  // M30 L6: nor does an answer about a supporting database: names, rules and code words of the
  // customer's database are for the one who asked, and are kept nowhere.
  const content = holdsContent(data) || typeof data?.database_id === 'string';
  if (typeof data?.definition !== 'string' && !exported && !content) return envelope;
  return makeEnvelope(
    'result',
    {
      command_id: envelope.payload.command_id,
      status: 'failed',
      reason: content
        ? CONTENT_NOT_DELIVERED
        : exported
          ? EXPORT_NOT_DELIVERED
          : BACKUP_NOT_DELIVERED,
      at: envelope.payload.at,
    },
    envelope.ts,
  );
}

export interface BackupRunnerDeps {
  session: (engineId: string) => EngineSession | undefined;
  log: Logger;
}

export class BackupRunner {
  readonly #deps: BackupRunnerDeps;

  constructor(deps: BackupRunnerDeps) {
    this.#deps = deps;
  }

  /** Undefined when the backup may run. */
  check(
    engine: EngineConfig,
    command: BackupCommand,
    args: Record<string, unknown>,
    issuedBy?: CommandIssuer,
  ): RefusalReason | ReadRefusalReason | undefined {
    // M20 U8c: the named server settings are backed up for a person only, never for an
    // agent or the system, whatever the engine's level.
    if (
      (command === 'backup.server_settings' || command === 'backup.engine_alert') &&
      issuedBy !== undefined
    ) {
      return 'tool_not_allowed';
    }
    // The inventory sync's backup (M11 IS1b, `system`) passes the same gate as an agent's.
    if (issuedBy === 'agent' || issuedBy === 'system') {
      // M17 F1: only the sync's copy of a channel, and only where the signed config keeps versions.
      const kept =
        issuedBy === 'system' && command === 'backup.channel' && engine.keep_versions === true;
      if (!kept && agentControlLevel(engine) === 'off') return 'agent_control_off';
    } else if (!engine.controls_enabled) {
      // A person's backup: controls on and the person's scope (checked in Fivo), no agent level.
      return 'controls_disabled';
    }
    if (!backupArgsSchemas[command].safeParse(args).success) return 'bad_args';
    return undefined;
  }

  async run(
    engineId: string,
    command: BackupCommand,
    args: Record<string, unknown>,
  ): Promise<Outcome> {
    const session = this.#deps.session(engineId);
    if (session === undefined) return this.#failed(command, 'engine_not_ready');
    const parsed = backupArgsSchemas[command].safeParse(args);
    if (!parsed.success) return { status: 'refused', reason: 'bad_args' };
    let data: Record<string, unknown>;
    try {
      const answer = await runBackup(session, command, parsed.data as Record<string, unknown>, {
        maxDefinitionBytes: BACKUP_LIMITS.maxDefinitionBytes,
      });
      // M20 U8a: an engine's kinds name no id of their own; the engine is the target.
      data = { ...answer, ...(answer.id === '' ? { id: engineId.toLowerCase() } : {}) };
    } catch (error) {
      if (error instanceof ReadError) {
        const code =
          error.code === 'not_installed'
            ? 'engine_error'
            : error.code === 'definition_too_large' || error.code === 'content_too_large'
              ? 'answer_too_large'
              : error.code;
        return this.#failed(command, code);
      }
      if (error instanceof EngineCallError) {
        return this.#failed(command, error.code === 'bad_answer' ? 'bad_answer' : 'engine_error');
      }
      return this.#failed(command, 'engine_error');
    }
    if (!backupResultSchema.safeParse(data).success) return this.#failed(command, 'bad_answer');
    if (Buffer.byteLength(JSON.stringify(data), 'utf8') > BACKUP_LIMITS.maxResultBytes) {
      return this.#failed(command, 'result_too_large');
    }
    return { status: 'ok', data };
  }

  #failed(command: BackupCommand, code: BackupFailureCode): Outcome {
    this.#deps.log.warn('backup.failed', { backup: command, code });
    return { status: 'failed', reason: code };
  }
}
