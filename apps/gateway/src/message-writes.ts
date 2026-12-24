/**
 * M20 U7b: the message writes of OIE's message browser (`messages.*`), for people only.
 *
 * Checks, after the runner's first four (signature, addressee, deadline, replay) and after
 * "no certificate install is running":
 * 1. the command carries no issuer marker: a person's. An agent's or the system's is refused,
 *    whatever the config says;
 * 2. channel controls are on for the engine, as for every channel control;
 * 3. message content is on for the engine (`sensitive_reads` lists `message_content`): the
 *    hub lists it for any engine whose content switch is on. It does not keep writes to test
 *    engines: the api does (`checkMessageWrite` and the read broker);
 * 4. the arguments match the command's strict schema.
 *
 * Each write is sent to the engine once and never retried. A bulk write counts the filter
 * again first and is refused `count_moved` when the count is not the one the person
 * confirmed, and `over_limit` above the cap. Only the command id, the command, the channel
 * id, a message id, a count and a fixed code are logged: never a text, never a filter value.
 * The text of a send lives in this call's arguments only: it is not written to the state
 * folder, the journal, the result or a log line.
 *
 * M20 U7c: `messages.import` is one message of a person's confirmed import, with the same
 * checks. Its XML is checked again here, where the bytes are made (no DOCTYPE, no entity
 * declaration, one well-formed `<message>`, nothing the engine would change), then relayed
 * once to the engine's `_import`. The gateway never reads a file and never asks the engine to
 * read one: there is no call for an import from a path.
 */
import {
  EngineCallError,
  channelDestinations,
  countMessages,
  importMessage,
  importXmlProblem,
  removeAll,
  removeFiltered,
  removeOne,
  reprocessFiltered,
  reprocessOne,
  sendMessage,
} from '@fivo/engine-connector';
import type { EngineSession } from '@fivo/engine-connector';
import {
  MESSAGE_WRITE_LIMITS,
  isSendableText,
  messageImportProblem,
  messageWriteArgsSchemas,
  messageWriteResultSchemas,
} from '@fivo/protocol';
import type { EngineConfig, MessageWriteCommand, Payload, RefusalReason } from '@fivo/protocol';
import type { Logger } from './log';

type Outcome = Omit<Payload<'result'>, 'command_id' | 'at'>;

export interface MessageWriteRunnerDeps {
  session: (engineId: string) => EngineSession | undefined;
  log: Logger;
  /** Called after a write so the poller reports the channel's new numbers. */
  afterWrite?: (engineId: string) => void;
}

export class MessageWriteRunner {
  readonly #deps: MessageWriteRunnerDeps;

  constructor(deps: MessageWriteRunnerDeps) {
    this.#deps = deps;
  }

  /** Undefined when the write may run. */
  check(
    engine: EngineConfig,
    command: MessageWriteCommand,
    args: Record<string, unknown>,
    issuedBy?: string,
  ): RefusalReason | 'read_not_enabled' | undefined {
    if (issuedBy !== undefined) return 'tool_not_allowed';
    if (!engine.controls_enabled) return 'controls_disabled';
    if (!(engine.sensitive_reads ?? []).includes('message_content')) return 'read_not_enabled';
    if (!messageWriteArgsSchemas[command].safeParse(args).success) return 'bad_args';
    return undefined;
  }

  async run(
    engineId: string,
    command: MessageWriteCommand,
    raw: Record<string, unknown>,
    commandId: string,
  ): Promise<Outcome> {
    const session = this.#deps.session(engineId);
    if (session === undefined) return this.#failed(commandId, command, 'engine_not_ready');
    // True from the moment the write itself goes to the engine: a failure after that is
    // "not known whether it was done", a failure before it is "nothing was sent".
    const stage = { writing: false };
    try {
      const outcome = await this.#run(session, command, raw, stage);
      const data = outcome.data ?? {};
      if (outcome.status === 'ok') {
        if (!messageWriteResultSchemas[command].safeParse(data).success) {
          return this.#failed(commandId, command, 'bad_answer');
        }
        const ids = raw as { channel_id?: unknown; message_id?: unknown };
        this.#deps.log.info(command, {
          command_id: commandId,
          engine_id: engineId,
          channel_id: String(ids.channel_id),
          ...(typeof ids.message_id === 'number' ? { message_id: ids.message_id } : {}),
          ...(typeof data.count === 'number' ? { count: data.count } : {}),
        });
      } else {
        this.#deps.log.warn('message_write.not_done', {
          command_id: commandId,
          command,
          code: outcome.reason,
        });
      }
      return outcome;
    } catch (error) {
      // A fixed code only: an engine's error could quote a message.
      const code = stage.writing
        ? 'outcome_unknown'
        : error instanceof EngineCallError && error.code === 'bad_answer'
          ? 'bad_answer'
          : 'engine_error';
      return this.#failed(commandId, command, code);
    } finally {
      if (command !== 'messages.plan') this.#deps.afterWrite?.(engineId);
    }
  }

  async #run(
    session: EngineSession,
    command: MessageWriteCommand,
    raw: Record<string, unknown>,
    stage: { writing: boolean },
  ): Promise<Outcome> {
    const refused = (reason: string): Outcome => ({ status: 'refused', reason });
    switch (command) {
      case 'messages.plan': {
        const args = messageWriteArgsSchemas[command].safeParse(raw);
        if (!args.success) return refused('bad_args');
        const channelId = args.data.channel_id.toLowerCase();
        const destinations = await channelDestinations(session, channelId);
        const count = args.data.count
          ? await countMessages(session, channelId, args.data.filter ?? {})
          : null;
        return {
          status: 'ok',
          data: { count, deployed: destinations !== undefined, destinations: destinations ?? [] },
        };
      }
      case 'messages.reprocess': {
        const args = messageWriteArgsSchemas[command].safeParse(raw);
        if (!args.success) return refused('bad_args');
        const channelId = args.data.channel_id.toLowerCase();
        const { replace, destinations: chosen } = args.data;
        // Reprocess goes through a deployed channel, and only through destinations it has.
        const known = await channelDestinations(session, channelId);
        if (known === undefined) return refused('not_deployed');
        if (chosen?.some((id) => !known.some((one) => one.meta_data_id === id))) {
          return refused('unknown_destination');
        }
        if (args.data.message_id !== undefined) {
          stage.writing = true;
          await reprocessOne(session, channelId, args.data.message_id, replace, chosen);
          return { status: 'ok', data: { count: 1 } };
        }
        const filter = args.data.filter ?? {};
        const moved = await this.#moved(session, channelId, filter, args.data.expected_count);
        if (moved !== undefined) return refused(moved);
        stage.writing = true;
        await reprocessFiltered(session, channelId, filter, replace, chosen);
        return { status: 'ok', data: { count: args.data.expected_count ?? 0 } };
      }
      case 'messages.remove': {
        const args = messageWriteArgsSchemas[command].safeParse(raw);
        if (!args.success) return refused('bad_args');
        const channelId = args.data.channel_id.toLowerCase();
        if (args.data.message_id !== undefined) {
          stage.writing = true;
          await removeOne(session, channelId, args.data.message_id);
          return { status: 'ok', data: { count: 1 } };
        }
        const filter = args.data.filter ?? {};
        const moved = await this.#moved(session, channelId, filter, args.data.expected_count);
        if (moved !== undefined) return refused(moved);
        stage.writing = true;
        await removeFiltered(session, channelId, filter);
        return { status: 'ok', data: { count: args.data.expected_count ?? 0 } };
      }
      case 'messages.remove_all': {
        const args = messageWriteArgsSchemas[command].safeParse(raw);
        if (!args.success) return refused('bad_args');
        const channelId = args.data.channel_id.toLowerCase();
        stage.writing = true;
        await removeAll(session, channelId, args.data.restart_running, args.data.clear_statistics);
        // The engine answers 204 also when it skipped a channel that is not stopped: what is
        // left says so. A count that cannot be read is null, never a guess.
        const remaining = await countMessages(session, channelId).catch(() => null);
        return { status: 'ok', data: { remaining } };
      }
      case 'messages.send': {
        const args = messageWriteArgsSchemas[command].safeParse(raw);
        if (!args.success) return refused('bad_args');
        const channelId = args.data.channel_id.toLowerCase();
        const { text, destinations: chosen } = args.data;
        // Refused rather than damaged: checked again where the bytes are made.
        if (
          !isSendableText(text) ||
          Buffer.from(text, 'utf8').toString('utf8') !== text ||
          Buffer.byteLength(text, 'utf8') > MESSAGE_WRITE_LIMITS.maxSendBytes
        ) {
          return refused('text_not_sendable');
        }
        const known = await channelDestinations(session, channelId);
        if (known === undefined) return refused('not_deployed');
        if (chosen?.some((id) => !known.some((one) => one.meta_data_id === id))) {
          return refused('unknown_destination');
        }
        // Mirth reads a send that names no destination as "through none": the message is stored
        // and no destination gets it. So all of them are named, one by one.
        const through = chosen ?? known.map((one) => one.meta_data_id);
        stage.writing = true;
        const messageId = await sendMessage(
          session,
          channelId,
          text,
          through.length === 0 ? undefined : through,
        );
        return { status: 'ok', data: { message_id: messageId } };
      }
      case 'messages.import': {
        const args = messageWriteArgsSchemas[command].safeParse(raw);
        if (!args.success) return refused('bad_args');
        const channelId = args.data.channel_id.toLowerCase();
        // Refused rather than damaged, and never handed to the engine's XML reader unchecked.
        const problem = messageImportProblem(args.data.xml) ?? importXmlProblem(args.data.xml);
        if (problem !== null) return refused(problem);
        // The engine keeps messages only for a channel it has deployed.
        if ((await channelDestinations(session, channelId)) === undefined) {
          return refused('not_deployed');
        }
        stage.writing = true;
        await importMessage(session, channelId, args.data.xml);
        return { status: 'ok', data: {} };
      }
    }
  }

  /** The refusal of a bulk write whose filter does not match what was confirmed. */
  async #moved(
    session: EngineSession,
    channelId: string,
    filter: Parameters<typeof countMessages>[2],
    expected: number | undefined,
  ): Promise<string | undefined> {
    const now = await countMessages(session, channelId, filter);
    if (now > MESSAGE_WRITE_LIMITS.maxBulk) return 'over_limit';
    if (expected === undefined || now !== expected) return 'count_moved';
    return undefined;
  }

  #failed(commandId: string, command: MessageWriteCommand, code: string): Outcome {
    this.#deps.log.warn('message_write.failed', { command_id: commandId, command, code });
    return { status: 'failed', reason: code };
  }
}
