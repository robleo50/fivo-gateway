/**
 * M13 CC4 (docs/design/m13-compliance-evidence.md, "CC4 engine access audit (0063)"): the
 * gateway's `access` pass, every five minutes per engine. Read-only, on the allow-list.
 *
 *   - Users: six named fields of each (never an e-mail address, a phone number or anything
 *     of a password). The account this gateway signs in with is marked.
 *   - Events: upwards from the cursor, a window of 500 event ids at a time. Who, what, when
 *     and outcome only: the attributes map of an event is never read into the pass, and the
 *     event's name is mapped to a fixed action code and dropped.
 *   - The gateway's own events (its reads would bury everything else) are not sent one by
 *     one: they are counted per UTC day and action.
 *   - The data pruner's four settings, once an hour.
 *
 * The cursor lives in the state folder (`access.json`) and moves only once the link took
 * the frames of a pass, so a restart reads on from where the hub's rows end. Each pass says
 * where it started and where it ended; the hub sees a gap from that.
 */
import {
  accessReader,
  readEngineUsers,
  readEventHead,
  readEventWindow,
  readPrunerSettings,
  ReadError,
} from '@fivo/engine-connector';
import type { EngineEventRead, ReadTransport } from '@fivo/engine-connector';
import {
  ACCESS_FIRST_BACKLOG,
  ACCESS_INTERVAL_MS,
  ACCESS_MAX_WINDOWS,
  ACCESS_PAGE,
  ACCESS_USERS_MAX,
  READ_LIMITS,
  accessActionOf,
  splitAccess,
} from '@fivo/protocol';
import type {
  AccessErrorCode,
  AccessEvent,
  AccessOwnCount,
  AccessPass,
  AccessPruner,
  AccessUser,
  EngineConfig,
  Payload,
} from '@fivo/protocol';
import type { Logger } from './log';
import { failureCode } from './poller';

/** Where the cursors are kept between runs. */
export interface CursorStore {
  read(): Record<string, number>;
  write(cursors: Record<string, number>): void;
}

export interface AccessDeps {
  /** The engine's session: every call goes through its allow-list. */
  session: (engineId: string) => ReadTransport | undefined;
  send: (payload: Payload<'access'>) => Promise<boolean>;
  now: () => number;
  log: Logger;
  /**
   * The user name this gateway signs in to the engine with, from its sealed credentials.
   * Used in memory to mark the account; undefined when there are no credentials.
   */
  ownUsername: (engineId: string) => Promise<string | undefined>;
  cursors: CursorStore;
  intervalMs?: number;
  prunerIntervalMs?: number;
}

interface Memory {
  timer: NodeJS.Timeout | undefined;
  busy: Promise<void>;
  pass: number;
  /** Frames the link did not take, and the cursor they reach: sent again, never read again. */
  pending: Payload<'access'>[];
  pendingCursor: number | undefined;
  /** Where the last pass that was sent started: the cursor goes back there if the hub refuses it. */
  sentFrom: number | undefined;
  /** The engine's id of the gateway's own account, from the last user list that held it. */
  ownId: number | undefined;
  pruner: AccessPruner | null;
  prunerAt: number;
}

const PRUNER_INTERVAL_MS = 60 * 60 * 1000;
const day = (at: number): string => new Date(at).toISOString().slice(0, 10);

/** What leaves the gateway of one event: the name becomes a code, nothing else is added. */
export function accessEventOf(event: EngineEventRead): AccessEvent {
  return {
    id: event.id,
    at: event.at,
    level: event.level,
    action: accessActionOf(event.name, event.outcome),
    outcome: event.outcome,
    user_id: event.user_id,
    ip_address: event.ip_address,
    channel_id: event.channel_id,
  };
}

export class AccessSync {
  readonly #deps: AccessDeps;
  readonly #engines = new Map<string, Memory>();

  constructor(deps: AccessDeps) {
    this.#deps = deps;
  }

  /** Makes the passes match the config. What is remembered about engines that stay is kept. */
  configure(engines: readonly EngineConfig[]): void {
    for (const [id, memory] of [...this.#engines]) {
      clearInterval(memory.timer);
      if (!engines.some((engine) => engine.engine_id === id)) this.#engines.delete(id);
    }
    for (const { engine_id: id } of engines) {
      const memory: Memory = this.#engines.get(id) ?? {
        timer: undefined,
        busy: Promise.resolve(),
        pass: 0,
        pending: [],
        pendingCursor: undefined,
        sentFrom: undefined,
        ownId: undefined,
        pruner: null,
        prunerAt: 0,
      };
      memory.timer = setInterval(
        () => void this.run(id),
        this.#deps.intervalMs ?? ACCESS_INTERVAL_MS,
      );
      memory.timer.unref();
      this.#engines.set(id, memory);
    }
  }

  stop(): void {
    for (const memory of this.#engines.values()) clearInterval(memory.timer);
  }

  runAll(): Promise<void> {
    return Promise.all([...this.#engines.keys()].map((id) => this.run(id))).then(() => undefined);
  }

  /** One pass of one engine. Passes of the same engine run one after the other. */
  run(engineId: string): Promise<void> {
    const memory = this.#engines.get(engineId);
    if (memory === undefined) return Promise.resolve();
    memory.busy = memory.busy.then(() => this.#run(engineId, memory)).catch(() => undefined);
    return memory.busy;
  }

  /** The hub did not store the last pass: its events are read again. */
  rejected(engineId: string | undefined): void {
    for (const [id, memory] of this.#engines) {
      if (engineId !== undefined && engineId !== id) continue;
      if (memory.sentFrom === undefined) continue;
      this.#setCursor(id, memory.sentFrom);
      memory.sentFrom = undefined;
    }
  }

  #cursor(engineId: string): number | undefined {
    const value = this.#deps.cursors.read()[engineId];
    return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
      ? value
      : undefined;
  }

  #setCursor(engineId: string, cursor: number): void {
    this.#deps.cursors.write({ ...this.#deps.cursors.read(), [engineId]: cursor });
  }

  /** Sends the frames that wait; once the link took them the cursor moves. */
  async #flush(engineId: string, memory: Memory): Promise<boolean> {
    for (const frame of memory.pending) {
      if (!(await this.#deps.send(frame))) return false;
    }
    memory.pending = [];
    if (memory.pendingCursor !== undefined) {
      memory.sentFrom = this.#cursor(engineId) ?? memory.pendingCursor;
      this.#setCursor(engineId, memory.pendingCursor);
      memory.pendingCursor = undefined;
    }
    return true;
  }

  async #run(engineId: string, memory: Memory): Promise<void> {
    const { log, now } = this.#deps;
    if (memory.pending.length > 0 && !(await this.#flush(engineId, memory))) return;
    const session = this.#deps.session(engineId);
    if (session === undefined) return;
    const reader = accessReader(session, READ_LIMITS);
    const startedAt = now();
    let error: AccessErrorCode | null = null;

    // Users. Without the id of the gateway's own account its events cannot be told from a
    // person's, so no event is read until a user list held it.
    let users: AccessUser[] | null = null;
    try {
      const own = (await this.#deps.ownUsername(engineId))?.trim().toLowerCase();
      const read = (await readEngineUsers(reader)).slice(0, ACCESS_USERS_MAX);
      users = read.map((user) => ({
        ...user,
        is_gateway_account: own !== undefined && user.username.toLowerCase() === own,
      }));
      memory.ownId = users.find((user) => user.is_gateway_account)?.mirth_user_id ?? memory.ownId;
    } catch (caught) {
      error = 'users_failed';
      log.warn('access.failed', { engine_id: engineId, step: 'users', code: codeOf(caught) });
    }

    // Events, upwards from the cursor.
    let head = 0;
    let sent = this.#cursor(engineId) ?? 0;
    let reached = sent;
    const events: AccessEvent[] = [];
    const own = new Map<string, AccessOwnCount>();
    let skipped = 0;
    if (memory.ownId === undefined) {
      error ??= 'users_failed';
    } else {
      try {
        head = await readEventHead(reader);
        const stored = this.#cursor(engineId);
        // A first pass starts a little below the newest event; an engine whose events were
        // cleared starts again at its newest.
        sent = stored === undefined ? Math.max(0, head - ACCESS_FIRST_BACKLOG) : stored;
        if (sent > head) sent = head;
        reached = sent;
        const window = async (min: number, max: number): Promise<EngineEventRead[]> => {
          try {
            return await readEventWindow(reader, min, max);
          } catch (caught) {
            // An answer over the size limit (attributes can be large): two halves, and an
            // event that is too large alone is left out and counted.
            if (!(caught instanceof ReadError) || caught.code !== 'answer_too_large') throw caught;
            if (min === max) {
              skipped++;
              return [];
            }
            const mid = Math.floor((min + max) / 2);
            return [...(await window(min, mid)), ...(await window(mid + 1, max))];
          }
        };
        for (let n = 0; n < ACCESS_MAX_WINDOWS && reached < head; n++) {
          const max = Math.min(reached + ACCESS_PAGE, head);
          for (const event of await window(reached + 1, max)) {
            const out = accessEventOf(event);
            if (event.user_id !== memory.ownId) {
              events.push(out);
              continue;
            }
            const key = `${day(event.at)}|${out.action}`;
            const count = own.get(key) ?? {
              day: day(event.at),
              action: out.action,
              events: 0,
              failures: 0,
            };
            count.events++;
            if (out.outcome === 'failure') count.failures++;
            own.set(key, count);
          }
          reached = max;
        }
        if (reached < head) error ??= 'behind';
      } catch (caught) {
        error ??= 'events_failed';
        log.warn('access.failed', { engine_id: engineId, step: 'events', code: codeOf(caught) });
      }
    }

    // The pruner's settings, once an hour. Unreadable: null, and the check says "unknown".
    if (startedAt - memory.prunerAt >= (this.#deps.prunerIntervalMs ?? PRUNER_INTERVAL_MS)) {
      try {
        memory.pruner = await readPrunerSettings(reader);
        memory.prunerAt = startedAt;
      } catch (caught) {
        memory.pruner = null;
        log.warn('access.failed', { engine_id: engineId, step: 'pruner', code: codeOf(caught) });
      }
    }

    const pass: AccessPass = {
      engine_id: engineId,
      taken_at: startedAt,
      complete: error === null,
      error_code: error,
      users,
      events,
      own_counts: [...own.values()],
      pruner: memory.pruner,
      cursor_sent: sent,
      cursor_reached: reached,
      head: Math.max(head, reached),
    };
    try {
      memory.pending = splitAccess(pass, ++memory.pass);
      memory.pendingCursor = reached;
    } catch {
      memory.pending = [];
      memory.pendingCursor = undefined;
      return log.warn('access.failed', { engine_id: engineId, step: 'frame', code: 'bad_pass' });
    }
    // The stored cursor is what `sentFrom` falls back to in #flush: write the start first
    // so that a first pass that the hub refuses starts again from the same place.
    if (this.#cursor(engineId) === undefined) this.#setCursor(engineId, sent);
    const taken = await this.#flush(engineId, memory);
    log.info('access.done', {
      engine_id: engineId,
      users: users?.length ?? null,
      events: events.length,
      own_events: [...own.values()].reduce((sum, count) => sum + count.events, 0),
      skipped,
      cursor_sent: sent,
      cursor_reached: reached,
      complete: error === null,
      code: error,
      sent: taken,
    });
  }
}

function codeOf(error: unknown): string {
  return error instanceof ReadError ? error.code : failureCode(error);
}
