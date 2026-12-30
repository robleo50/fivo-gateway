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
  codeViewOf,
  PERSON_VIEW_READS,
  DEFINITION_READ_LIMITS,
  ENGINE_DATABASE_READ,
  hasContentSearch,
  READ_LIMITS,
  SUPPORTING_DATABASES_NOT_RELEASED,
  SUPPORTING_DATABASES_RELEASED,
  SUPPORTING_DATABASE_COMMANDS,
  readArgsSchemas,
  mismatchWords,
  readEntry,
  readMismatches,
  readResultLimit,
  readResultSchemas,
  safeReadResult,
} from '@fivo/protocol';
import type {
  EngineConfig,
  LineageRefusalReason,
  OpenCodeView,
  Payload,
  ReadCommand,
  ReadFailureCode,
  ReadMismatch,
  ReadRefusalReason,
  RefusalReason,
  SupportingDatabaseCommand,
} from '@fivo/protocol';
import { randomBytes } from 'node:crypto';
import { agentDigest } from './agent-digests';
import type { Logger } from './log';
import { messageTraceRead, messageViewRead } from './safe-view-reads';
import type { SafeViewTable, ViewGrant } from './safe-view-reads';

type Outcome = Omit<Payload<'result'>, 'command_id' | 'at'>;

/** M30 L3: what the database read answers (EngineDatabaseSync.read, engine-database-pass.ts). */
export type DatabaseRead = (
  engineId: string,
  args: Record<string, unknown>,
  issuedBy?: string,
) => Promise<Outcome>;

/** M30 L6: a read of a supporting database (SupportingDatabases.read, supporting-databases.ts). */
export type SupportingDatabaseRead = (
  engineId: string,
  command: SupportingDatabaseCommand,
  args: Record<string, unknown>,
  issuedBy?: string,
) => Promise<Outcome>;

const isSupporting = (command: ReadCommand): command is SupportingDatabaseCommand =>
  (SUPPORTING_DATABASE_COMMANDS as readonly string[]).includes(command);

/** M30 L6 is not released (supporting-databases-release.ts): its reads are refused. */
const isWithheld = (command: ReadCommand): boolean =>
  !SUPPORTING_DATABASES_RELEASED && isSupporting(command);

export interface ReadRunnerDeps {
  /**
   * M30 L3: `read.engine_database`. It opens the engine's own database, never the engine's
   * web service, so it needs no engine session. Absent: the read is refused.
   */
  database?: DatabaseRead;
  /**
   * M30 L6: the four `read.database_*`. They open a database beside the engine and need no
   * engine session either. Absent: the reads are refused.
   */
  supporting?: SupportingDatabaseRead;
  session: (engineId: string) => EngineSession | undefined;
  log: Logger;
  now?: () => number;
  /**
   * M32 R1: what the plugin pass knows of the engine's Fivo plugin: `on`, or the fixed reason
   * `read.message_lineage` is refused with. Asked before any call; absent means no plugin.
   */
  lineage?: (engineId: string) => 'on' | LineageRefusalReason;
  /**
   * M30 L4a: the stand-in table of this gateway. Without one the two Safe view reads are
   * refused: a view is never built with stand-ins that cannot be kept.
   */
  standIns?: SafeViewTable;
  /** M30 L4a: opens the engine's content calls while a Safe view read runs, and only then. */
  viewGrant?: ViewGrant;
  /** M38 C1b: the key of an agent's digests (agent-digests.ts). Without one it lives here. */
  digestKey?: () => Buffer;
  /** Tests only (safe-view-reads.ts). */
  contentSeen?: (content: object) => void;
}

/** M30 L4a: the reads this gateway builds itself from another read's answer. */
const SAFE_VIEW_READS: readonly string[] = ['read.message_view', 'read.message_trace'];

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
  #digestKey: Buffer | undefined;

  constructor(deps: ReadRunnerDeps) {
    this.#deps = deps;
  }

  /** The digest of a read as an agent gets it, for the read and for the write that names it. */
  agentDigest(
    command: ReadCommand,
    engineId: string,
    args: Record<string, unknown>,
    digest: string,
  ): string {
    this.#digestKey ??= this.#deps.digestKey?.() ?? randomBytes(32);
    const place = [args.channel_id ?? '', args.meta_data_id ?? ''].map(String);
    return agentDigest(this.#digestKey, [command, engineId, ...place], digest);
  }

  /** Undefined when the read may run. */
  check(
    engine: EngineConfig,
    command: ReadCommand,
    args: Record<string, unknown>,
    /** M20 U7a: who the signed command says asked (`agent`, `system` or a person: absent). */
    issuedBy?: string,
  ): RefusalReason | ReadRefusalReason | undefined {
    // M30 L6 is not released: refused whatever the config, the issuer and the arguments say.
    if (isWithheld(command)) return SUPPORTING_DATABASES_NOT_RELEASED;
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
    if (SAFE_VIEW_READS.includes(command) && this.#deps.standIns === undefined) {
      return 'read_not_enabled';
    }
    if (!readArgsSchemas[command].safeParse(args).success) return 'bad_args';
    // M32 R1: lineage comes from the engine's Fivo plugin. An engine without it, or whose
    // lineage is off or held by another plugin, is refused here: no call reaches the engine.
    if (command === 'read.message_lineage') {
      const lineage = this.#deps.lineage?.(engine.engine_id) ?? 'plugin_absent';
      if (lineage !== 'on') return lineage;
    }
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
    /** M38 C1b: the agent's code view as the signed command names it. Absent: closed. */
    codeView?: OpenCodeView,
  ): Promise<Outcome> {
    // M30 L3: the one read that does not go to the engine's web service. The agent control
    // level, the strict arguments, the self-test, the strict answer and the agent data
    // filter are in EngineDatabaseSync.read; no session of the engine is taken.
    if (command === ENGINE_DATABASE_READ) {
      if (this.#deps.database === undefined)
        return { status: 'refused', reason: 'read_not_enabled' };
      return this.#deps.database(engineId, args, issuedBy);
    }
    // M30 L6: the agent control level, who asked, the admin mark, the database's own switch, the
    // strict answer and the agent data filter are in SupportingDatabases.read.
    if (isSupporting(command)) {
      if (isWithheld(command)) {
        return { status: 'refused', reason: SUPPORTING_DATABASES_NOT_RELEASED };
      }
      if (this.#deps.supporting === undefined) {
        return { status: 'refused', reason: 'read_not_enabled' };
      }
      return this.#deps.supporting(engineId, command, args, issuedBy);
    }
    const session = this.#deps.session(engineId);
    if (session === undefined) return this.#failed(command, 'engine_not_ready');
    const parsed = readArgsSchemas[command].safeParse(args);
    if (!parsed.success) return { status: 'refused', reason: 'bad_args' };
    let built: Record<string, unknown>;
    try {
      const limits = {
        ...READ_LIMITS,
        maxDefinitionReadBytes: DEFINITION_READ_LIMITS.maxDefinitionBytes,
        maxContentAnswerBytes: CONTENT_LIMITS.maxAnswerBytes,
      };
      const now = this.#deps.now ?? Date.now;
      const table = this.#deps.standIns;
      if (SAFE_VIEW_READS.includes(command)) {
        // M30 L4a: built here from the content, which never leaves that function.
        if (table === undefined) return { status: 'refused', reason: 'read_not_enabled' };
        const view = { session, table, limits, now, contentSeen: this.#deps.contentSeen };
        const data = parsed.data as Record<string, unknown>;
        const run = (): Promise<Record<string, unknown>> =>
          command === 'read.message_view'
            ? messageViewRead(view, data)
            : messageTraceRead(view, data);
        const grant = this.#deps.viewGrant;
        built = grant === undefined ? await run() : await grant.during(engineId, run);
      } else {
        built = await runRead(
          session,
          command,
          parsed.data as Record<string, unknown>,
          limits,
          now,
        );
      }
    } catch (error) {
      if (error instanceof ReadError) {
        // M38 C0a: which of the engine's answers could not be read.
        return this.#failed(
          command,
          error.code,
          error.code === 'bad_answer' && error.call !== undefined
            ? [{ path: error.call, kind: 'engine_answer_not_readable' }]
            : undefined,
        );
      }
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
    if (!checked.success) {
      return this.#failed(command, 'bad_answer', readMismatches(command, checked.error));
    }
    let data = checked.data as Record<string, unknown>;
    if (issuedBy !== undefined) {
      // M30 L1: the filter. It never throws; a field it cannot check is hidden whole. The log
      // line holds counts only, never a path's value.
      const view = issuedBy === 'agent' ? codeViewOf(codeView) : 'closed';
      const safe = safeReadResult(command, data, undefined, view);
      data = safe.value;
      if (typeof data.digest === 'string') {
        const digest = this.agentDigest(command, engineId, parsed.data, data.digest);
        data = { ...data, digest };
      }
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
    if (command === 'read.message_view') {
      // M30 L4a: the ids only. Never a value, a stand-in, a finding or a count of them.
      const ids = parsed.data as { channel_id?: unknown; message_id?: unknown };
      this.#deps.log.info(command, {
        engine_id: engineId,
        channel_id: String(ids.channel_id),
        message_id: Number(ids.message_id),
      });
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

  /** `mismatch`: where the answer did not match, as field names and fixed words; never a value. */
  #failed(
    command: ReadCommand,
    code: ReadFailureCode | string,
    mismatch?: ReadMismatch[],
  ): Outcome {
    if (mismatch === undefined || mismatch.length === 0) {
      this.#deps.log.warn('read.failed', { read: command, code });
      return { status: 'failed', reason: code };
    }
    this.#deps.log.warn('read.failed', { read: command, code, at: mismatchWords(mismatch) });
    return { status: 'failed', reason: code, data: { mismatch } };
  }
}
