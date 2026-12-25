/**
 * M32 R1 (openspec change engine-plugin-watch, design.md "The contract"): the gateway's
 * `plugin` pass, for an engine whose signed config says `engine_plugin`. Without the switch
 * there is no pass and no call. Only the gateway talks to the plugin, with the engine's
 * existing session and through its allow-list.
 *
 *   - Finding it: the engine's plugin list (the call `read.extensions` already makes), read
 *     at the first turn, once an hour and when the engine came back. An engine without the
 *     plugin gets that one read and no call to the plugin at all.
 *   - A turn every 10 seconds per engine with the plugin, never two at once: the status,
 *     then the records above the cursor, at most 500 a call and four calls a turn, so a long
 *     backlog is caught up over several turns. After an error the turns thin out, up to five
 *     minutes.
 *   - The chain is checked on the exact text of each line (@fivo/protocol
 *     checkPluginRecords). A fault goes to the hub as a fixed code with numbers, and the pass
 *     goes on from the point the fault states. A line of an unknown kind, or with an unknown
 *     field, travels as its number and hash, never as its text.
 *   - The cursor (`plugin.json` in the state folder: chain, number and hash per engine) moves
 *     only when the hub says it stored the turn (`plugin_ack` with the turn's id). That the
 *     link took a frame says nothing: a hub that restarts after the socket took it has not
 *     stored it. So one turn per engine is out at a time (stop and wait): while it waits for
 *     its answer no new turn starts and nothing is read from the engine. The turn is read and
 *     sent again from the cursor, under a new id, when the link comes up again, when the hub
 *     refuses it (`plugin_rejected` with its id) or when no answer came in 60 seconds (longer
 *     on repeats, up to five minutes). An answer that names another turn is ignored. No copy
 *     of a turn is kept: the records, the faults and the state are read again; a rule set's
 *     answer, which cannot be read again, is kept in memory until a turn that carries it is
 *     acknowledged. The hub keeps a record once by engine, chain and number.
 *   - A rule set comes from the hub as a frame of its own (`plugin_rules`), not in the signed
 *     config: a set can be 2 MB, and the config is opened and checked again at every start.
 *     The gateway checks the signature over the exact text with the key it pinned at
 *     enrollment, keeps the set (`plugin-rules.json`), and posts it while the plugin's status
 *     shows a lower version: once per set and per start of the engine. It never reads the
 *     text. What the plugin answered goes to the hub as a fixed code.
 *
 * Logged: ids, codes and counts. Never a line of a record, a user, or an engine's answer.
 */
import { randomUUID } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { parsePluginRecordLine } from '@fivo/protocol';
import {
  findEnginePlugin,
  pluginReader,
  pluginRulesRequest,
  readPluginRecords,
  readPluginStatus,
  ReadError,
} from '@fivo/engine-connector';
import type { ReadTransport } from '@fivo/engine-connector';
import {
  PLUGIN_LIMITS,
  READ_LIMITS,
  pluginCursorSchema,
  pluginRecordsAnswerSchema,
  pluginRulesAnswerSchema,
  pluginRulesReasonOf,
  pluginStatusSchema,
  splitPluginRecords,
} from '@fivo/protocol';
import type {
  EngineConfig,
  LineageRefusalReason,
  Payload,
  PluginCursor,
  PluginErrorCode,
  PluginRulesPayload,
  PluginStatus,
} from '@fivo/protocol';
import { checkPluginHead, checkPluginRecords, verifyRulesText } from '@fivo/protocol/signing';
import type { Logger } from './log';
import { failureCode } from './poller';

type Frame = Payload<'plugin'>;
/** A part before it is put into a turn. */
type Part = Frame extends infer F
  ? F extends unknown
    ? Omit<F, 'turn' | 'turn_end'>
    : never
  : never;
type RulesPart = Extract<Part, { part: 'rules' }>;

/** Where the cursors are kept between runs: engine id -> chain, number and hash. */
export interface PluginCursorStore {
  read(): Record<string, unknown>;
  write(cursors: Record<string, PluginCursor>): void;
}

/** A rule set as it arrived: never parsed here. */
export interface StoredRules {
  version: number;
  text: string;
  sig: string;
}
export interface PluginRulesStore {
  read(): Record<string, StoredRules>;
  write(sets: Record<string, StoredRules>): void;
}

export interface PluginDeps {
  /** The engine's session: every call goes through its allow-list. */
  session: (engineId: string) => ReadTransport | undefined;
  send: (payload: Frame) => Promise<boolean>;
  /** Tells the hub a rule set was not taken: a fixed code. */
  refuse: (code: string, engineId: string) => void;
  /** The hub's clock, for `taken_at`. */
  now: () => number;
  /** This machine's clock, for the timers. */
  clock?: () => number;
  log: Logger;
  /** The hub's command signing key, pinned at enrollment. */
  commandKey: KeyObject;
  cursors: PluginCursorStore;
  rules: PluginRulesStore;
  intervalMs?: number;
  detectIntervalMs?: number;
  /**
   * The channels of the save records a turn read (2026-12-25). The inventory reads them again
   * at its next pass, whatever their "last modified" time says: a save over the engine's API
   * can keep the old time, and the hub judges a rule hit by the address the inventory stored.
   */
  saved?: (engineId: string, channelIds: readonly string[]) => void;
}

interface Memory {
  timer: NodeJS.Timeout | undefined;
  running: Promise<void> | undefined;
  /** Whether the engine's plugin list holds the plugin; undefined until it was read. */
  found: boolean | undefined;
  detectAt: number;
  /** The engine came back: the list is read again and a refused rule set is tried again. */
  restarted: boolean;
  failures: number;
  nextAt: number;
  /**
   * The turn that is out: sent (or tried) and not answered yet. `cursor` is where the engine's
   * cursor goes when the hub acknowledges it; `rules` is the rule set answer it carries.
   */
  out:
    | {
        turn: string;
        cursor: PluginCursor | undefined;
        since: number;
        rules: RulesPart | undefined;
      }
    | undefined;
  /** Turns in a row that got no answer in time: the wait grows with it. */
  unanswered: number;
  /** Turns in a row the hub refused: the second one and later wait before they go again. */
  refusals: number;
  /** A rule set's answer of a turn that was given up: it goes with the next turn. */
  owedRules: RulesPart | undefined;
  /** What the last `state` frame said, to send one only when it changes. */
  stateKey: string | undefined;
  status: PluginStatus | undefined;
  /** The rule set the plugin answered last, and the engine start it answered in. */
  tried: { version: number; startedAt: number } | undefined;
}

export class PluginSync {
  readonly #deps: PluginDeps;
  readonly #engines = new Map<string, Memory>();

  constructor(deps: PluginDeps) {
    this.#deps = deps;
  }

  #clock(): number {
    return (this.#deps.clock ?? Date.now)();
  }

  /** Makes the passes match the config: only engines with the switch have one. */
  configure(engines: readonly EngineConfig[]): void {
    const wanted = new Set(engines.filter((e) => e.engine_plugin === true).map((e) => e.engine_id));
    for (const [id, memory] of [...this.#engines]) {
      clearInterval(memory.timer);
      if (!wanted.has(id)) this.#engines.delete(id);
    }
    for (const id of wanted) {
      const memory: Memory = this.#engines.get(id) ?? {
        timer: undefined,
        running: undefined,
        found: undefined,
        detectAt: 0,
        restarted: false,
        failures: 0,
        nextAt: 0,
        out: undefined,
        unanswered: 0,
        refusals: 0,
        owedRules: undefined,
        stateKey: undefined,
        status: undefined,
        tried: undefined,
      };
      memory.timer = setInterval(
        () => void this.tick(id),
        this.#deps.intervalMs ?? PLUGIN_LIMITS.intervalMs,
      );
      memory.timer.unref();
      this.#engines.set(id, memory);
    }
  }

  stop(): void {
    for (const memory of this.#engines.values()) clearInterval(memory.timer);
  }

  /** The timer's turn: none while one runs, waits for its answer, or the engine is backed off. */
  tick(engineId: string): Promise<void> {
    const memory = this.#engines.get(engineId);
    if (memory === undefined || memory.running !== undefined) return Promise.resolve();
    if (memory.out !== undefined) {
      if (!this.#overdue(memory)) return Promise.resolve();
      this.#giveUp(engineId, memory, 'no_ack');
    } else if (this.#clock() < memory.nextAt) return Promise.resolve();
    return this.#start(engineId, memory);
  }

  /**
   * One turn now, after the one in hand. Turns of one engine never overlap, and none starts
   * while a turn waits for the hub's answer (unless that answer is overdue).
   */
  async run(engineId: string): Promise<void> {
    const memory = this.#engines.get(engineId);
    if (memory === undefined) return;
    while (memory.running !== undefined) await memory.running;
    if (memory.out !== undefined) {
      if (!this.#overdue(memory)) return;
      this.#giveUp(engineId, memory, 'no_ack');
    }
    await this.#start(engineId, memory);
  }

  /** The turn that is out got no answer for 60 seconds, doubled per repeat, at most five minutes. */
  #overdue(memory: Memory): boolean {
    if (memory.out === undefined) return false;
    const wait = Math.min(
      PLUGIN_LIMITS.maxBackoffMs,
      PLUGIN_LIMITS.ackWaitMs * 2 ** memory.unanswered,
    );
    return this.#clock() - memory.out.since >= wait;
  }

  /**
   * Gives the turn that is out up: the cursor stays, so the next turn reads the same records
   * and faults again; the state is owed again, and so is a rule set answer it carried.
   */
  #giveUp(engineId: string, memory: Memory, code: 'no_ack' | 'rejected' | 'link_up'): void {
    const out = memory.out;
    if (out === undefined) return;
    memory.out = undefined;
    memory.owedRules = out.rules ?? memory.owedRules;
    memory.stateKey = undefined;
    if (code === 'no_ack') memory.unanswered = Math.min(memory.unanswered + 1, 16);
    this.#deps.log.warn('plugin.resend', { engine_id: engineId, code });
  }

  #start(engineId: string, memory: Memory): Promise<void> {
    const turn = this.#turn(engineId, memory)
      .catch(() => this.#deps.log.warn('plugin.failed', { engine_id: engineId, step: 'turn' }))
      .finally(() => {
        memory.running = undefined;
      });
    memory.running = turn;
    return turn;
  }

  /**
   * A new link: what the old one took may never have been stored. A turn that is out is given
   * up and read again, and the state is sent again.
   */
  runAll(): Promise<void> {
    for (const [id, memory] of this.#engines) {
      this.#giveUp(id, memory, 'link_up');
      memory.stateKey = undefined;
    }
    return Promise.all([...this.#engines.keys()].map((id) => this.run(id))).then(() => undefined);
  }

  /** The engine came back or changed version: look for the plugin again, now. */
  restarted(engineId: string): Promise<void> {
    const memory = this.#engines.get(engineId);
    if (memory === undefined) return Promise.resolve();
    memory.restarted = true;
    memory.nextAt = 0;
    return this.run(engineId);
  }

  /**
   * The hub stored every part of a turn. Only the turn that is out counts: an answer to an
   * older turn moves nothing. Now, and only now, the cursor moves.
   */
  acked(engineId: string, turn: string): void {
    const memory = this.#engines.get(engineId);
    const out = memory?.out;
    if (memory === undefined || out === undefined || out.turn !== turn) return;
    if (out.cursor !== undefined) this.#setCursor(engineId, out.cursor);
    memory.out = undefined;
    memory.unanswered = 0;
    memory.refusals = 0;
  }

  /**
   * The hub did not store a turn: it is read again, the first time now, and after each
   * further refusal in a row later, up to five minutes: a hub that cannot store a turn at
   * all must not make the gateway read the engine without a pause. Only the turn that is out counts; a
   * refusal that names no turn or an older one is ignored (the 60 seconds cover a lost one).
   */
  rejected(engineId: string | undefined, turn: string | undefined): Promise<void> {
    const memory = engineId === undefined ? undefined : this.#engines.get(engineId);
    if (engineId === undefined || memory?.out === undefined || memory.out.turn !== turn) {
      return Promise.resolve();
    }
    this.#giveUp(engineId, memory, 'rejected');
    memory.refusals = Math.min(memory.refusals + 1, 16);
    if (memory.refusals === 1) return this.run(engineId);
    const interval = this.#deps.intervalMs ?? PLUGIN_LIMITS.intervalMs;
    memory.nextAt =
      this.#clock() + Math.min(PLUGIN_LIMITS.maxBackoffMs, interval * 2 ** (memory.refusals - 1));
    return Promise.resolve();
  }

  /** For `read.message_lineage`: `on`, or why the read is refused. No call is made. */
  lineage(engineId: string): 'on' | LineageRefusalReason {
    const memory = this.#engines.get(engineId);
    if (memory?.found !== true || memory.status === undefined) return 'plugin_absent';
    if (memory.status.lineage === 'on') return 'on';
    return memory.status.lineage === 'taken' ? 'lineage_taken' : 'lineage_off';
  }

  /**
   * A rule set from the hub. Kept only with a signature of the pinned key over its exact
   * text, within the size, for an engine with the switch and not below the set already kept.
   */
  async rules(payload: PluginRulesPayload): Promise<void> {
    const { log, refuse } = this.#deps;
    const id = payload.engine_id;
    const refused = (code: string): void => {
      log.warn('plugin.rules_refused', { engine_id: id, version: payload.version, code });
      refuse(code, id);
    };
    const memory = this.#engines.get(id);
    if (memory === undefined) return refused('rules_unknown_engine');
    const bytes = Buffer.byteLength(payload.text, 'utf8');
    if (bytes > PLUGIN_LIMITS.maxRulesBytes) return refused('rules_too_large');
    if (!verifyRulesText(payload.text, payload.sig, this.#deps.commandKey)) {
      return refused('rules_bad_signature');
    }
    const sets = this.#deps.rules.read();
    const kept = sets[id];
    if (kept !== undefined && payload.version < kept.version) return refused('rules_rollback');
    if (kept?.version === payload.version && kept.sig === payload.sig) return;
    this.#deps.rules.write({
      ...sets,
      [id]: { version: payload.version, text: payload.text, sig: payload.sig },
    });
    memory.tried = undefined;
    log.info('plugin.rules_kept', { engine_id: id, version: payload.version, bytes });
    await this.run(id);
  }

  #cursor(engineId: string): PluginCursor | undefined {
    const parsed = pluginCursorSchema.safeParse(this.#deps.cursors.read()[engineId]);
    return parsed.success ? parsed.data : undefined;
  }

  #setCursor(engineId: string, cursor: PluginCursor | undefined): void {
    const all: Record<string, PluginCursor> = {};
    for (const [id, raw] of Object.entries(this.#deps.cursors.read())) {
      const parsed = pluginCursorSchema.safeParse(raw);
      if (parsed.success && id !== engineId) all[id] = parsed.data;
    }
    if (cursor !== undefined) all[engineId] = cursor;
    this.#deps.cursors.write(all);
  }

  #fail(engineId: string, memory: Memory, step: string, caught: unknown): void {
    memory.failures = Math.min(memory.failures + 1, 16);
    const interval = this.#deps.intervalMs ?? PLUGIN_LIMITS.intervalMs;
    memory.nextAt =
      this.#clock() + Math.min(PLUGIN_LIMITS.maxBackoffMs, interval * 2 ** memory.failures);
    const code =
      typeof caught === 'string'
        ? caught
        : caught instanceof ReadError
          ? caught.code
          : failureCode(caught);
    this.#deps.log.warn('plugin.failed', { engine_id: engineId, step, code });
  }

  async #turn(engineId: string, memory: Memory): Promise<void> {
    const { log } = this.#deps;
    const session = this.#deps.session(engineId);
    if (session === undefined) return;
    const reader = pluginReader(session, READ_LIMITS);
    const takenAt = this.#deps.now();
    const frames: Part[] = [];
    // The answer to a rule set that a turn given up carried: it cannot be read again.
    if (memory.owedRules !== undefined) frames.push(memory.owedRules);
    /** Where the cursor goes once the hub stored this turn. */
    let moveTo: PluginCursor | undefined;
    let failed = false;
    let hourly = false;
    const state = (
      plugin: 'absent' | 'present' | 'unreadable',
      code: PluginErrorCode | null,
      status: PluginStatus | null,
    ): void => {
      // The end of the record moves with every record and travels with the records.
      const key = JSON.stringify([
        plugin,
        code,
        status === null
          ? null
          : { ...status, record: { ...status.record, last: 0, last_hash: '' } },
      ]);
      if (key === memory.stateKey && !hourly) return;
      memory.stateKey = key;
      frames.push({ part: 'state', engine_id: engineId, taken_at: takenAt, plugin, code, status });
    };
    /** Sends the turn. It stays out until the hub answers it; the cursor does not move here. */
    const finish = async (): Promise<boolean> => {
      if (!failed) {
        memory.failures = 0;
        memory.nextAt = 0;
      }
      if (frames.length === 0) return true;
      const out = {
        turn: randomUUID(),
        cursor: moveTo,
        since: this.#clock(),
        rules: frames.findLast((frame): frame is RulesPart => frame.part === 'rules'),
      };
      memory.out = out;
      memory.owedRules = undefined;
      for (const [index, frame] of frames.entries()) {
        // Given up meanwhile (a new link): the rest of the turn must not go out on the new link,
        // where the hub never saw its first parts. The turn is read again whole.
        if (memory.out !== out) return false;
        const sent = await this.#deps.send({
          ...frame,
          turn: out.turn,
          turn_end: index === frames.length - 1,
        } as Frame);
        // The link did not take it: the turn stays out and is read again later.
        if (!sent) return false;
      }
      return true;
    };

    // 1. Is the plugin there? The engine's plugin list, at most once an hour.
    const interval = this.#deps.detectIntervalMs ?? PLUGIN_LIMITS.detectIntervalMs;
    if (
      memory.found === undefined ||
      memory.restarted ||
      this.#clock() - memory.detectAt >= interval
    ) {
      try {
        memory.found = await findEnginePlugin(reader);
      } catch (caught) {
        failed = true;
        this.#fail(engineId, memory, 'list', caught);
        // What was known stays; an engine never seen with the plugin gets no call to it.
        if (memory.found !== true) {
          state('unreadable', 'list_failed', null);
          await finish();
          return;
        }
      }
      if (!failed) {
        hourly = true;
        memory.detectAt = this.#clock();
        if (memory.restarted) memory.tried = undefined;
        memory.restarted = false;
      }
    }
    if (memory.found !== true) {
      memory.status = undefined;
      state('absent', null, null);
      await finish();
      return;
    }

    // 2. The plugin's status.
    let status: PluginStatus;
    try {
      status = pluginStatusSchema.parse(await readPluginStatus(reader));
    } catch (caught) {
      failed = true;
      memory.status = undefined;
      this.#fail(engineId, memory, 'status', caught instanceof ReadError ? caught : 'bad_answer');
      // The plugin's own path is not there (404) though the list named it: it was removed, and
      // the engine came back between two polls, so nothing said "restarted". The list is read
      // again at the next turn, not in an hour, and the hub then hears "absent".
      if (caught instanceof ReadError && caught.code === 'not_found') memory.restarted = true;
      state('unreadable', 'status_failed', null);
      await finish();
      return;
    }
    memory.status = status;

    // 3. A rule set the plugin does not have yet.
    const delivered = await this.#deliver(engineId, memory, session, status, takenAt);
    if (delivered === 'failed') failed = true;
    else if (delivered !== undefined) frames.push(delivered);

    // 4. The records above the cursor, checked on their exact text.
    const stored = this.#cursor(engineId);
    const head = checkPluginHead(stored, status.record);
    let cursor = head.cursor;
    const fault = (found: NonNullable<typeof head.fault>): void => {
      frames.push({ part: 'fault', engine_id: engineId, taken_at: takenAt, ...found });
    };
    if (head.fault !== undefined) fault(head.fault);
    let last = status.record.last;
    let records = 0;
    let unknown = 0;
    let faults = head.fault === undefined ? 0 : 1;
    let error: PluginErrorCode | null = null;
    const saved = new Set<string>();
    for (let call = 0; call < PLUGIN_LIMITS.maxCallsPerTurn && cursor.n < last; call++) {
      let answer;
      try {
        answer = pluginRecordsAnswerSchema.parse(
          await readPluginRecords(reader, cursor.n, PLUGIN_LIMITS.page),
        );
      } catch (caught) {
        failed = true;
        error = 'records_failed';
        this.#fail(
          engineId,
          memory,
          'records',
          caught instanceof ReadError ? caught : 'bad_answer',
        );
        break;
      }
      // Another chain, or an end below the cursor: the next turn's status says which.
      if (answer.chain_id !== cursor.chain_id || answer.last < cursor.n) break;
      last = answer.last;
      if (answer.records.length === 0) break;
      const before = cursor.n;
      const checked = checkPluginRecords(cursor, answer.records);
      cursor = checked.cursor;
      for (const step of checked.steps) {
        if (step.kind === 'fault') {
          faults++;
          fault(step.fault);
          continue;
        }
        for (const item of step.records) {
          if (!('line' in item)) continue;
          const record = parsePluginRecordLine(item.line).record;
          if (record?.k === 'save') saved.add(record.channel);
        }
        for (const frame of splitPluginRecords(step)) {
          records += frame.records.length;
          unknown += frame.records.filter((item) => 'unknown' in item).length;
          frames.push({ part: 'records', engine_id: engineId, taken_at: takenAt, last, ...frame });
        }
      }
      // An answer that brought nothing above the cursor: no second call in this turn.
      if (cursor.n === before) break;
    }
    if (saved.size > 0) {
      try {
        this.#deps.saved?.(engineId, [...saved]);
      } catch {
        // the inventory's memory is its own: the turn goes on
      }
    }
    state('present', error, status);
    const moved =
      stored === undefined ||
      stored.chain_id !== cursor.chain_id ||
      stored.n !== cursor.n ||
      stored.hash !== cursor.hash;
    if (moved) moveTo = cursor;
    const worthALine = frames.length > 0 || failed;
    const sent = await finish();
    if (worthALine) {
      log.info('plugin.done', {
        engine_id: engineId,
        records,
        unknown,
        faults,
        cursor: cursor.n,
        last,
        behind: cursor.n < last,
        code: error,
        sent,
      });
    }
  }

  /**
   * Posts the kept rule set when the plugin's status shows a lower version. Once per set and
   * per start of the engine: a refusal is not repeated every ten seconds. Returns the frame
   * with the plugin's answer, `failed` when the call gave none, or undefined.
   */
  async #deliver(
    engineId: string,
    memory: Memory,
    session: ReadTransport,
    status: PluginStatus,
    takenAt: number,
  ): Promise<RulesPart | 'failed' | undefined> {
    const set = this.#deps.rules.read()[engineId];
    if (set === undefined || (status.rules?.version ?? 0) >= set.version) return undefined;
    if (memory.tried?.version === set.version && memory.tried.startedAt === status.started_at) {
      return undefined;
    }
    let answer;
    try {
      const response = await session.call(pluginRulesRequest(set.text, set.sig));
      if (response.status !== 200 && response.status !== 400) throw new ReadError('engine_error');
      const parsed = pluginRulesAnswerSchema.safeParse(JSON.parse(response.body));
      if (!parsed.success) throw new ReadError('bad_answer');
      answer = parsed.data;
      if (answer.accepted !== (response.status === 200)) throw new ReadError('bad_answer');
      if (answer.accepted && answer.version !== set.version) throw new ReadError('bad_answer');
    } catch (caught) {
      this.#fail(engineId, memory, 'rules', caught instanceof SyntaxError ? 'bad_answer' : caught);
      return 'failed';
    }
    memory.tried = { version: set.version, startedAt: status.started_at };
    const reason = answer.accepted ? null : pluginRulesReasonOf(answer.reason);
    this.#deps.log.info('plugin.rules_delivered', {
      engine_id: engineId,
      version: set.version,
      accepted: answer.accepted,
      code: reason,
    });
    return {
      part: 'rules',
      engine_id: engineId,
      taken_at: takenAt,
      version: set.version,
      accepted: answer.accepted,
      reason,
    };
  }
}
