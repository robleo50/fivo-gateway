/**
 * The poller: per engine, every poll interval, the two bulk calls (statuses and statistics),
 * never one call per channel. It compares with what it last reported and sends a `delta` with
 * only the changed channels and, on every poll, the engine's health (2026-12-15: a poll that
 * found nothing changed still sends its health, so the hub's check time is renewed). A full
 * `snapshot` goes out on every connect and on request. While the link is down the channel
 * changes wait in the disk queue, coalesced per channel; a health-only delta never waits.
 */
import { EngineBackoffError, EngineCallError, PinMismatchError } from '@fivo/engine-connector';
import type { ChannelStatistics, DashboardStatus, EngineSession } from '@fivo/engine-connector';
import { SealError } from '@fivo/protocol';
import type {
  ChannelState,
  EngineConfig,
  EngineHealth,
  MessageType,
  Payload,
} from '@fivo/protocol';
import type { Logger } from './log';
import type { DiskQueue } from './queue';

export class NoCredentialsError extends Error {}

interface EngineState {
  config: EngineConfig;
  /** Channel id -> what was last reported, and its JSON for comparing. */
  reported: Map<string, { state: ChannelState; json: string }>;
  health: EngineHealth;
  /** False until the engine has answered once. */
  known: boolean;
  version: string | null;
  seq: number;
  timer: NodeJS.Timeout | undefined;
  busy: Promise<void>;
  /** M17 F1: the statuses of the last poll (undefined: it failed) and how long it took. */
  last?: { statuses: DashboardStatus[] | undefined; tookMs: number; snapshot: boolean } | undefined;
}

export interface PollerDeps {
  session: (engineId: string) => EngineSession | undefined;
  send: <T extends MessageType>(type: T, payload: Payload<T>) => Promise<boolean>;
  queue: DiskQueue;
  now: () => number;
  log: Logger;
  /**
   * M17 F1: called after each poll, once its own frames went out, with the statuses it read
   * (undefined when the poll failed) and how long the engine took to answer.
   */
  afterPoll?: (
    engineId: string,
    statuses: readonly DashboardStatus[] | undefined,
    tookMs: number,
    snapshot: boolean,
  ) => Promise<void>;
}

export function failureCode(error: unknown): string {
  if (error instanceof EngineBackoffError) return 'login_backoff';
  if (error instanceof EngineCallError) return error.code;
  if (error instanceof PinMismatchError) return 'pin_mismatch';
  if (error instanceof SealError) return 'credentials_unreadable';
  if (error instanceof NoCredentialsError) return 'no_credentials';
  return 'unreachable';
}

export function toChannelState(status: DashboardStatus, stats?: ChannelStatistics): ChannelState {
  return {
    channel_id: status.channelId,
    name: status.name,
    state: status.state,
    queued: status.queued,
    received: stats?.received ?? null,
    sent: stats?.sent ?? null,
    error: stats?.error ?? null,
    filtered: stats?.filtered ?? null,
    connectors: status.connectors.map((connector) => ({
      meta_data_id: connector.metaDataId,
      name: connector.name,
      state: connector.state,
      queued: connector.queued,
    })),
  };
}

export class Poller {
  readonly #deps: PollerDeps;
  readonly #engines = new Map<string, EngineState>();

  constructor(deps: PollerDeps) {
    this.#deps = deps;
  }

  /** Makes the poller match the config. What is known about engines that stay is kept. */
  configure(engines: readonly EngineConfig[]): void {
    for (const [id, state] of [...this.#engines]) {
      clearInterval(state.timer);
      if (!engines.some((engine) => engine.engine_id === id)) this.#engines.delete(id);
    }
    for (const config of engines) {
      const id = config.engine_id;
      const state: EngineState = this.#engines.get(id) ?? {
        config,
        reported: new Map(),
        health: { reachable: false, code: 'not_polled', version: null, checked_at: 0 },
        known: false,
        version: null,
        seq: 0,
        timer: undefined,
        busy: Promise.resolve(),
      };
      state.config = config;
      state.timer = setInterval(() => void this.poll(id), config.poll_interval_s * 1000);
      state.timer.unref();
      this.#engines.set(id, state);
    }
  }

  stop(): void {
    for (const state of this.#engines.values()) clearInterval(state.timer);
  }

  health(): {
    engine_id: string;
    controls_enabled: boolean;
    channels: number;
    health: EngineHealth;
  }[] {
    return [...this.#engines].map(([engine_id, state]) => ({
      engine_id,
      controls_enabled: state.config.controls_enabled,
      channels: state.reported.size,
      health: state.health,
    }));
  }

  /** Polls every engine and sends a full snapshot of each. */
  async snapshotAll(): Promise<void> {
    await Promise.all([...this.#engines.keys()].map((id) => this.poll(id, true)));
  }

  /** One poll of one engine. Polls of the same engine run one after the other. */
  poll(engineId: string, snapshot = false): Promise<void> {
    const state = this.#engines.get(engineId);
    if (state === undefined) return Promise.resolve();
    state.busy = state.busy
      .then(() => this.#poll(engineId, state, snapshot))
      .then(() => this.#after(engineId, state))
      .catch(() => undefined);
    return state.busy;
  }

  /** M17 F1: hands the poll that just ended to `afterPoll`, when there is one. */
  async #after(engineId: string, state: EngineState): Promise<void> {
    const last = state.last;
    state.last = undefined;
    if (last === undefined || this.#deps.afterPoll === undefined) return;
    await this.#deps.afterPoll(engineId, last.statuses, last.tookMs, last.snapshot);
  }

  async #poll(engineId: string, state: EngineState, snapshot: boolean): Promise<void> {
    const { send, queue, now, log } = this.#deps;
    const session = this.#deps.session(engineId);
    let current: Map<string, ChannelState> | undefined;
    let code = 'ok';
    const began = Date.now();
    state.last = { statuses: undefined, tookMs: 0, snapshot };
    try {
      if (session === undefined) throw new Error('no session');
      const statuses = await session.channelStatuses();
      const statistics = await session.channelStatistics();
      state.version ??= await session.version();
      const byId = new Map(statistics.map((row) => [row.channelId, row]));
      current = new Map(
        statuses.map((status) => [
          status.channelId,
          toChannelState(status, byId.get(status.channelId)),
        ]),
      );
      state.last.statuses = statuses;
    } catch (error) {
      code = failureCode(error);
    }
    state.last.tookMs = Date.now() - began;
    const health: EngineHealth = {
      reachable: current !== undefined,
      code,
      version: state.version,
      checked_at: now(),
    };
    const healthChanged = health.reachable !== state.health.reachable || code !== state.health.code;
    if (healthChanged)
      log.info('engine.health', { engine_id: engineId, reachable: health.reachable, code });
    state.health = health;

    const changed: ChannelState[] = [];
    const removed: string[] = [];
    if (current !== undefined) {
      state.known = true;
      for (const [id, channel] of current) {
        const json = JSON.stringify(channel);
        if (state.reported.get(id)?.json !== json) {
          changed.push(channel);
          state.reported.set(id, { state: channel, json });
        }
      }
      for (const id of [...state.reported.keys()]) {
        if (!current.has(id)) {
          removed.push(id);
          state.reported.delete(id);
        }
      }
    }
    if (snapshot) {
      const sent = await send('snapshot', {
        engine_id: engineId,
        seq: ++state.seq,
        taken_at: now(),
        engine: health,
        channels: state.known ? [...state.reported.values()].map((entry) => entry.state) : null,
      });
      // A snapshot that went out covers everything that was waiting for this engine.
      if (sent) return queue.clearChannels(engineId);
    }
    // Every completed poll reports the engine's health (2026-12-15), so the hub knows the
    // engine was checked even when nothing changed. A failed poll reports it too: the check
    // time stays honest while the state says down.
    const quiet = changed.length === 0 && removed.length === 0 && !healthChanged;
    const seq = ++state.seq;
    const sent = await send('delta', {
      engine_id: engineId,
      seq,
      taken_at: now(),
      engine: health,
      changed,
      removed,
    });
    if (quiet) {
      // A quiet frame says only "checked just now": it is never queued and never logged.
      // One that did not go out gives its number back, so the next delta or the drain of
      // the queue follows the last one the hub took (no gap, no snapshot asked for).
      if (!sent && state.seq === seq) state.seq = seq - 1;
      return;
    }
    if (sent) {
      log.info('poll.delta', {
        engine_id: engineId,
        changed: changed.length,
        removed: removed.length,
      });
    } else if (changed.length > 0 || removed.length > 0) {
      queue.putChannels(engineId, changed, removed, now());
    }
  }

  /** Sends what waited in the queue as one delta per engine. */
  async drain(): Promise<void> {
    const { send, queue, now } = this.#deps;
    for (const waiting of queue.channels()) {
      const state = this.#engines.get(waiting.engineId);
      const sent =
        state === undefined ||
        (await send('delta', {
          engine_id: waiting.engineId,
          seq: ++state.seq,
          taken_at: Math.min(waiting.at, now()),
          changed: waiting.changed,
          removed: waiting.removed,
        }));
      if (!sent) return;
      queue.clearChannels(waiting.engineId);
    }
  }
}
