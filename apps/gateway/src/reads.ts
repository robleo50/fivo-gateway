/**
 * The live read commands of M10 AC2a (`read.*`, docs/design/m10-agent-control.md section 5).
 *
 * Checks, after the runner's first four (signature, addressee, deadline, replay):
 * 1. the engine's agent control level is above `off` (the level travels in the signed config;
 *    until the config carries one, every read is refused);
 * 2. a sensitive read (server log, message content) is listed in the engine's
 *    `sensitive_reads`; the allow-list checks this again on every call;
 * 3. the arguments match the read's strict schema.
 *
 * The answer is built on the gateway from named fields with secrets masked
 * (@fivo/engine-connector reads), then checked against the strict result schema and the size
 * limit. Only the command id, the read, the status and a fixed code are logged: never an
 * answer, never an argument value. One exception (M20 U3a): a `read.channel_definition` that
 * succeeded logs the channel id, the revision, the size and the masked-field count.
 */
import { EngineCallError, ReadError, runRead } from '@fivo/engine-connector';
import type { EngineSession } from '@fivo/engine-connector';
import {
  AGENT_CONTROL_LEVELS,
  CONTENT_LIMITS,
  CONTENT_READS,
  PERSON_VIEW_READS,
  DEFINITION_READ_LIMITS,
  hasContentSearch,
  READ_LIMITS,
  readArgsSchemas,
  readEntry,
  readResultLimit,
  readResultSchemas,
  safeReadResult,
} from '@fivo/protocol';
import type {
  EngineConfig,
  Payload,
  ReadCommand,
  ReadFailureCode,
  ReadRefusalReason,
  RefusalReason,
} from '@fivo/protocol';
import type { Logger } from './log';

type Outcome = Omit<Payload<'result'>, 'command_id' | 'at'>;

export interface ReadRunnerDeps {
  session: (engineId: string) => EngineSession | undefined;
  log: Logger;
  now?: () => number;
}

/** M20 U7a: a read whose answer is message content (relayed, never logged or kept on disk). */
export const isContentRead = (command: string): boolean =>
  (CONTENT_READS as readonly string[]).includes(command);

/** The engine's agent control level, as its signed config gives it; `off` when absent. */
export function agentControlLevel(engine: EngineConfig): string {
  const level = (engine as Record<string, unknown>).agent_control_level;
  return typeof level === 'string' && (AGENT_CONTROL_LEVELS as readonly string[]).includes(level)
    ? level
    : 'off';
}

export class ReadRunner {
  readonly #deps: ReadRunnerDeps;

  constructor(deps: ReadRunnerDeps) {
    this.#deps = deps;
  }

  /** Undefined when the read may run. */
  check(
    engine: EngineConfig,
    command: ReadCommand,
    args: Record<string, unknown>,
    /** M20 U7a: who the signed command says asked (`agent`, `system` or a person: absent). */
    issuedBy?: string,
  ): RefusalReason | ReadRefusalReason | undefined {
    if (agentControlLevel(engine) === 'off') return 'agent_control_off';
    // M20 U8c: a read with no MCP tool (the named server settings) is a person's only.
    if (issuedBy !== undefined && PERSON_VIEW_READS.includes(command)) return 'read_not_enabled';
    const { sensitive } = readEntry(command);
    if (sensitive !== undefined && !(engine.sensitive_reads ?? []).includes(sensitive)) {
      return 'read_not_enabled';
    }
    // M20 U7a: content (a content read, or a list with a content search) is for a named
    // person only (D-155): never sent for an agent or the system, whatever the config says.
    if (
      issuedBy !== undefined &&
      (isContentRead(command) || (command === 'read.message_list' && hasContentSearch(args)))
    ) {
      return 'read_not_enabled';
    }
    // A list with a content search needs content turned on for the engine, as a content read.
    if (
      command === 'read.message_list' &&
      hasContentSearch(args) &&
      !(engine.sensitive_reads ?? []).includes('message_content')
    ) {
      return 'read_not_enabled';
    }
    if (!readArgsSchemas[command].safeParse(args).success) return 'bad_args';
    return undefined;
  }

  async run(
    engineId: string,
    command: ReadCommand,
    args: Record<string, unknown>,
    /**
     * M30 L1: who the signed command says asked. Absent is a person. Anything else (`agent`,
     * `system`, a word this release does not know) is treated as an agent: the answer goes
     * through the agent data filter before it leaves this gateway.
     */
    issuedBy?: string,
  ): Promise<Outcome> {
    const session = this.#deps.session(engineId);
    if (session === undefined) return this.#failed(command, 'engine_not_ready');
    const parsed = readArgsSchemas[command].safeParse(args);
    if (!parsed.success) return { status: 'refused', reason: 'bad_args' };
    let built: Record<string, unknown>;
    try {
      built = await runRead(
        session,
        command,
        parsed.data as Record<string, unknown>,
        {
          ...READ_LIMITS,
          maxDefinitionReadBytes: DEFINITION_READ_LIMITS.maxDefinitionBytes,
          maxContentAnswerBytes: CONTENT_LIMITS.maxAnswerBytes,
        },
        this.#deps.now ?? Date.now,
      );
    } catch (error) {
      if (error instanceof ReadError) return this.#failed(command, error.code);
      if (error instanceof EngineCallError) {
        return this.#failed(command, error.code === 'bad_answer' ? 'bad_answer' : 'engine_error');
      }
      return this.#failed(command, 'engine_error');
    }
    // The fixed field list: a strict schema, so a field not named cannot pass.
    const content = isContentRead(command);
    // M20 U7a: a content answer is checked for size first: a part over the reply limit is
    // `content_too_large`, never a schema failure, and nothing is cut.
    if (content && Buffer.byteLength(JSON.stringify(built), 'utf8') > readResultLimit(command)) {
      return this.#failed(command, 'content_too_large');
    }
    const checked = readResultSchemas[command].safeParse(built);
    if (!checked.success) return this.#failed(command, 'bad_answer');
    let data = checked.data as Record<string, unknown>;
    if (issuedBy !== undefined) {
      // M30 L1: the filter. It never throws; a field it cannot check is hidden whole. The log
      // line holds counts only, never a path's value.
      const safe = safeReadResult(command, data);
      data = safe.value;
      if (safe.unlisted.length > 0) {
        this.#deps.log.warn('read.unlisted_fields', {
          read: command,
          fields: safe.unlisted.length,
        });
      }
    }
    if (Buffer.byteLength(JSON.stringify(data), 'utf8') > readResultLimit(command)) {
      return this.#failed(command, content ? 'content_too_large' : 'result_too_large');
    }
    if (content) {
      // M20 U7a: the read, the engine, the channel id and the message id only. Never the
      // content, never an attachment id or type, never a count of what was there.
      const ids = parsed.data as { channel_id?: unknown; message_id?: unknown };
      this.#deps.log.info(command, {
        engine_id: engineId,
        channel_id: String(ids.channel_id),
        message_id: Number(ids.message_id),
      });
    }
    if (command === 'read.channel_definition') {
      // M20 U3a: the channel id, revision, size and count only; never the definition.
      this.#deps.log.info('read.channel_definition', {
        channel_id: String((parsed.data as { channel_id?: unknown }).channel_id),
        revision: Number(data.revision),
        size_bytes: Number(data.sizeBytes),
        masked_fields: Number(data.maskedFields),
      });
    }
    return { status: 'ok', data };
  }

  #failed(command: ReadCommand, code: ReadFailureCode | string): Outcome {
    this.#deps.log.warn('read.failed', { read: command, code });
    return { status: 'failed', reason: code };
  }
}
