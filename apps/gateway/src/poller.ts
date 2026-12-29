/**
 * The poller: per engine, every poll interval, the two bulk calls (statuses and statistics),
 * never one call per channel. It compares with what it last reported and sends a `delta` with
 * only the changed channels and, on every poll, the engine's health (2026-12-15: a poll that
 * found nothing changed still sends its health, so the hub's check time is renewed). A full
 * `snapshot` goes out on every connect and on request. While the link is down the channel
 * changes wait in the disk queue, coalesced per channel; a health-only delta never waits.
 *
 * The engine's version is read again on every poll that reached the engine (2026-12-21): an
 * engine upgraded while the gateway runs is reported with its new version on the next poll.
 * When an engine comes back after a failed poll, or its version changed, one facts pass of
 * that engine is asked for at once (`requestFacts`), instead of waiting for its timer.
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
  /** True when the poll that just ran found a reason to ask for a facts pass. */
  wantFacts: boolean;
  /**
   * M20: the poll that just ran found a reason to ask for an access pass; `since` is set
   * when every deployed channel showed a new deployed date (the time of the poll before).
   */
  wantAccess?: { since: number | undefined } | undefined;
  /** M20: the deployed date of each deployed channel at the last poll that answered, and when. */
  deployed?: { dates: Map<string, number>; at: number } | undefined;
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
  /**
   * Asks for one facts (inventory) pass of the engine, at most once per poll: when the engine
   * answered again after a failed poll, or its version changed between two polls. Never on
   * the first poll after a start. Called after the poll's own frames went out and not waited
   * for; a failure is logged with the engine id only.
   */
  requestFacts?: (engineId: string) => Promise<void>;
  /**
   * M20 engine lifecycle, only for an engine whose signed config has `lifecycle_events`:
   * asks for one access pass of the engine, at most once per poll, when the engine answered
   * again after a failed poll, its version changed, or every deployed channel (two at
   * least) shows another deployed date than at the poll before. In that last case
   * `allRedeployedSince` is when the poll before ran. Never on the first poll after a
   * start; called after the poll's own frames went out and not waited for.
   */
  requestAccess?: (engineId: string, allRedeployedSince: number | undefined) => Promise<void>;
}

/**
 * M20: true when every channel that is deployed now (two at least) was deployed at the poll
 * before as well and shows another deployed date. One channel or some channels deployed
 * again, a new channel, or an engine that had fewer than two deployed never count.
 */
export function allRedeployed(
  before: ReadonlyMap<string, number> | undefined,
  now: ReadonlyMap<string, number>,
): boolean {
  if (before === undefined || now.size < 2) return false;
  for (const [id, date] of now) {
    const was = before.get(id);
    if (was === undefined || was === date) return false;
  }
  return true;
}

/** The longest version text kept, sent and logged (the health schema's limit). */
const VERSION_MAX = 64;

export function failureCode(error: unknown): string {
  if (error instanceof EngineBackoffError) return 'login_backoff';
  if (error instanceof EngineCallError) return error.code;
  if (error instanceof PinMismatchError) return 'pin_mismatch';
  if (error instanceof SealError) return 'credentials_unreadable';
  if (error instanceof NoCredentialsError) return 'no_credentials';
  return 'unreachable';
}

/**
 * M27: the engine's lifetime counters, from the status answer the poll already read (no call
 * of its own). A status the engine gave no count for is null.
 */
function lifetimeOf(status: Pick<DashboardStatus, 'lifetimeStatistics'>) {
  return {
    lifetime_received: countIn(status.lifetimeStatistics, 'RECEIVED'),
    lifetime_sent: countIn(status.lifetimeStatistics, 'SENT'),
    lifetime_error: countIn(status.lifetimeStatistics, 'ERROR'),
    lifetime_filtered: countIn(status.lifetimeStatistics, 'FILTERED'),
  };
}

const countIn = (map: DashboardStatus['statistics'], name: string): number | null =>
  map.find((entry) => entry.status === name)?.count ?? null;

/** M35 F3a: what the engine counted for one connector, from the same answer. */
function countsOfConnector(connector: DashboardStatus['connectors'][number]) {
  return {
    received: countIn(connector.statistics, 'RECEIVED'),
    sent: countIn(connector.statistics, 'SENT'),
    error: countIn(connector.statistics, 'ERROR'),
    filtered: countIn(connector.statistics, 'FILTERED'),
    ...lifetimeOf(connector),
  };
}

/**
 * `lifetime`: only for an engine whose signed config says `lifetime_counters`. Without it the
 * state is what it was before M27, key for key. `perConnector`: the same for the counts of each
 * connector and the switch `connector_counters` (M35 F3a).
 */
export function toChannelState(
  status: DashboardStatus,
  stats?: ChannelStatistics,
  lifetime = false,
  perConnector = false,
): ChannelState {
  return {
    channel_id: status.channelId,
    name: status.name,
    state: status.state,
    queued: status.queued,
    received: stats?.received ?? null,
    sent: stats?.sent ?? null,
    error: stats?.error ?? null,
    filtered: stats?.filtered ?? null,
    ...(lifetime ? lifetimeOf(status) : {}),
    connectors: status.connectors.map((connector) => ({
      meta_data_id: connector.metaDataId,
      name: connector.name,
      state: connector.state,
      queued: connector.queued,
      ...(perConnector ? countsOfConnector(connector) : {}),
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
        wantFacts: false,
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
      .then(() => this.#askFacts(engineId, state))
      .then(() => this.#askAccess(engineId, state))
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

  /** Asks for the facts pass the poll that just ended wanted. Never waited for. */
  #askFacts(engineId: string, state: EngineState): void {
    if (!state.wantFacts) return;
    state.wantFacts = false;
    const { requestFacts, log } = this.#deps;
    if (requestFacts === undefined) return;
    const failed = (): void => log.warn('facts.request_failed', { engine_id: engineId });
    try {
      void requestFacts(engineId).catch(failed);
    } catch {
      failed();
    }
  }

  /** M20: asks for the access pass the poll that just ended wanted. Never waited for. */
  #askAccess(engineId: string, state: EngineState): void {
    const want = state.wantAccess;
    state.wantAccess = undefined;
    const { requestAccess, log } = this.#deps;
    if (want === undefined || requestAccess === undefined) return;
    const failed = (): void => log.warn('access.request_failed', { engine_id: engineId });
    try {
      void requestAccess(engineId, want.since).catch(failed);
    } catch {
      failed();
    }
  }

  /**
   * Reads the engine's version after a poll that reached the engine. A read that fails or
   * answers blank changes nothing: the last known version stays and the engine stays up.
   * True when the version is not the one the poll before knew.
   */
  async #readVersion(engineId: string, state: EngineState, session: EngineSession) {
    let read: string;
    try {
      read = (await session.version()).trim().slice(0, VERSION_MAX);
    } catch {
      return false;
    }
    const from = state.version;
    if (read === '' || read === from) return false;
    state.version = read;
    // The first version this gateway reads is not a change.
    if (from === null) return false;
    this.#deps.log.info('engine.version_changed', { engine_id: engineId, from, to: read });
    return true;
  }

  async #poll(engineId: string, state: EngineState, snapshot: boolean): Promise<void> {
    const { send, queue, now, log } = this.#deps;
    const session = this.#deps.session(engineId);
    let current: Map<string, ChannelState> | undefined;
    let code = 'ok';
    const began = Date.now();
    state.last = { statuses: undefined, tookMs: 0, snapshot };
    state.wantFacts = false;
    state.wantAccess = undefined;
    let versionChanged = false;
    let redeployedSince: number | undefined;
    try {
      if (session === undefined) throw new Error('no session');
      const statuses = await session.channelStatuses();
      const statistics = await session.channelStatistics();
      versionChanged = await this.#readVersion(engineId, state, session);
      const byId = new Map(statistics.map((row) => [row.channelId, row]));
      current = new Map(
        statuses.map((status) => [
          status.channelId,
          toChannelState(
            status,
            byId.get(status.channelId),
            state.config.lifetime_counters === true,
            state.config.connector_counters === true,
          ),
        ]),
      );
      state.last.statuses = statuses;
      if (state.config.lifecycle_events === true) {
        const dates = new Map<string, number>();
        for (const status of statuses) {
          const time = status.deployedDate?.time;
          if (typeof time === 'number') dates.set(status.channelId, time);
        }
        if (allRedeployed(state.deployed?.dates, dates)) redeployedSince = state.deployed?.at;
        state.deployed = { dates, at: now() };
      } else {
        state.deployed = undefined;
      }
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
    // Back after a failed poll (only an engine that had answered before), or another version:
    // what the engine holds may have changed, so its facts are asked for now.
    const recovered = health.reachable && state.known && !state.health.reachable;
    state.wantFacts = recovered || versionChanged;
    if (
      state.config.lifecycle_events === true &&
      (recovered || versionChanged || redeployedSince !== undefined)
    ) {
      state.wantAccess = { since: redeployedSince };
    }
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
