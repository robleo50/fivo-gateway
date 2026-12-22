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
 * M20 engine lifecycle (openspec change m20-engine-lifecycle), only while the signed config
 * has `lifecycle_events` for the engine; without it the pass is byte for byte what it was:
 *   - The engine's own "Server shutdown", "Server startup" and "Server startup complete"
 *     events also go out as `lifecycle` items: a kind, the event id and the event time.
 *   - The first pass reads those names back from what the event log still holds, 30 days at
 *     most, once (a mark in the cursor file).
 *   - `request` runs one pass now (the poller asks when the engine came back, changed
 *     version or showed every channel deployed again), never more than one waiting.
 *   - When every channel was deployed again and neither a start event nor a deploy by a
 *     user was read since the poll before, the pass says `possible_restart`, once.
 *
 * The cursor lives in the state folder (`access.json`) and moves only once the link took
 * the frames of a pass, so a restart reads on from where the hub's rows end. Each pass says
 * where it started and where it ended; the hub sees a gap from that.
 */
import {
  accessReader,
  readEngineUsers,
  readLifecycleBacklog,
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
  LIFECYCLE_BACKLOG_DAYS,
  LIFECYCLE_BACKLOG_PAGES,
  LIFECYCLE_MAX,
  LIFECYCLE_NAME_FILTERS,
  READ_LIMITS,
  accessActionOf,
  lifecycleKindOf,
  splitAccess,
} from '@fivo/protocol';
import type {
  AccessErrorCode,
  AccessEvent,
  AccessLifecycle,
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
  /** M20: the signed config has `lifecycle_events` for this engine. */
  lifecycle: boolean;
  /** The pass `request` asked for that has not started yet, when there is one. */
  requested?: Promise<void> | undefined;
  /**
   * Every channel showed a new deployed date at a poll; `since` is the poll before it. Kept
   * until a pass read the events up to the engine's newest one.
   */
  possible?: { since: number } | undefined;
  /** What the pass that was sent last decided, to put back if the hub refuses it. */
  sentPossible?: { since: number } | undefined;
  /** The pass that waits or was sent last read the backlog: marked once the link took it. */
  backlogRead: boolean;
  /** When a pass last read a start event, and a deploy by a user (this gateway's clock). */
  startSeenAt: number;
  deploySeenAt: number;
}

/** The key of the "backlog was read" mark of an engine in the cursor file. */
const backlogKey = (engineId: string): string => `lifecycle:${engineId}`;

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
    for (const { engine_id: id, lifecycle_events: lifecycle } of engines) {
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
        lifecycle: false,
        backlogRead: false,
        startSeenAt: 0,
        deploySeenAt: 0,
      };
      memory.lifecycle = lifecycle === true;
      if (!memory.lifecycle) memory.possible = undefined;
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

  /**
   * M20: asks for one pass of one engine, soon: it runs after the pass in hand. While a pass
   * asked for this way has not started, asking again adds none (the rule of
   * InventorySync.request). `allRedeployedSince`: every deployed channel showed a new
   * deployed date, and this is when the poll before it ran. Nothing without the switch.
   */
  request(engineId: string, allRedeployedSince?: number): Promise<void> {
    const memory = this.#engines.get(engineId);
    if (memory === undefined || !memory.lifecycle) return Promise.resolve();
    if (allRedeployedSince !== undefined) {
      memory.possible = {
        since: Math.min(allRedeployedSince, memory.possible?.since ?? allRedeployedSince),
      };
    }
    if (memory.requested !== undefined) return memory.requested;
    const pass = memory.busy
      .then(() => {
        memory.requested = undefined;
        return this.#run(engineId, memory);
      })
      .catch(() => undefined);
    memory.requested = pass;
    memory.busy = pass;
    return pass;
  }

  /** The hub did not store the last pass: its events are read again. */
  rejected(engineId: string | undefined): void {
    for (const [id, memory] of this.#engines) {
      if (engineId !== undefined && engineId !== id) continue;
      if (memory.sentFrom === undefined) continue;
      this.#setCursor(id, memory.sentFrom);
      memory.sentFrom = undefined;
      // M20: what that pass carried beyond the cursor is owed again.
      if (memory.sentPossible !== undefined) memory.possible ??= memory.sentPossible;
      memory.sentPossible = undefined;
      const cursors = this.#deps.cursors.read();
      if (Object.hasOwn(cursors, backlogKey(id))) {
        const rest = { ...cursors };
        delete rest[backlogKey(id)];
        this.#deps.cursors.write(rest);
      }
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
    if (memory.backlogRead) {
      memory.backlogRead = false;
      this.#setCursor(backlogKey(engineId), 1);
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
    // M20: the engine's own stop and start events of this pass, by kind, id and time.
    const lifecycle = new Map<string, AccessLifecycle>();
    const note = (event: EngineEventRead): boolean => {
      const kind = lifecycleKindOf(event.name);
      if (kind === undefined) return false;
      lifecycle.set(`${kind}|${event.id}|${event.at}`, { kind, event_id: event.id, at: event.at });
      return kind !== 'stopping';
    };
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
            if (memory.lifecycle) {
              if (note(event)) memory.startSeenAt = startedAt;
              if (out.action === 'channel_deployed') memory.deploySeenAt = startedAt;
            }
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

    let possible: { since: number } | undefined;
    if (memory.lifecycle) {
      // Once: what the event log still holds of the three names. A failed read is tried
      // again at the next pass and is not an error of the pass.
      if (this.#cursor(backlogKey(engineId)) === undefined && !memory.backlogRead) {
        try {
          const since = startedAt - LIFECYCLE_BACKLOG_DAYS * 24 * 60 * 60 * 1000;
          for (const name of LIFECYCLE_NAME_FILTERS) {
            const found = await readLifecycleBacklog(reader, name, since, LIFECYCLE_BACKLOG_PAGES);
            for (const event of found) note(event);
          }
          memory.backlogRead = true;
        } catch (caught) {
          log.warn('access.failed', {
            engine_id: engineId,
            step: 'lifecycle_backlog',
            code: codeOf(caught),
          });
        }
      }
      // Every channel was deployed again. Only a pass that read every event up to the
      // engine's newest one may say that no start event explains it; until then it waits.
      if (memory.possible !== undefined && error === null) {
        possible = memory.possible;
        memory.possible = undefined;
        if (memory.startSeenAt < possible.since && memory.deploySeenAt < possible.since) {
          lifecycle.set('possible_restart', { kind: 'possible_restart' });
        }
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
      // Only with the switch: without it the pass has no such key at all.
      ...(memory.lifecycle ? { lifecycle: [...lifecycle.values()].slice(0, LIFECYCLE_MAX) } : {}),
    };
    try {
      memory.pending = splitAccess(pass, ++memory.pass);
      memory.pendingCursor = reached;
      memory.sentPossible = possible;
    } catch {
      memory.backlogRead = false;
      if (possible !== undefined) memory.possible ??= possible;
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
      ...(memory.lifecycle ? { lifecycle: lifecycle.size } : {}),
    });
  }
}

function codeOf(error: unknown): string {
  return error instanceof ReadError ? error.code : failureCode(error);
}
