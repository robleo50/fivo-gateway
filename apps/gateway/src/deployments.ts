/**
 * The deployment tracker (M17 F1, gateway half; openspec/changes/gateway-deployment-facts).
 *
 * Off for an engine unless its signed config says so. With neither switch the tracker makes
 * no engine call, sends no frame, writes no file and logs nothing.
 *
 * `deployment_facts`: after each status check of the poller, with the statuses that check
 * read, it works out what changed (a new deployment time, an end, a changed number of saves or
 * template flag) and sends the changed deployments in a `deployments` frame. What cannot go
 * out waits on disk, one entry per deployment, so two deployments during an outage both
 * arrive, in order. After every connect it sends every present deployment, the last frame
 * marked complete.
 *
 * The deployed revision is never guessed. For a deployment whose revision is unknown: read
 * the channel's status, then the saved revision from its definition, then the status again.
 * Only when both statuses show this deployment's time and the same number of saves did the
 * saved revision not move in between, and the deployed revision is saved minus saves. Any
 * other outcome is a failed try; after ten the revision stays unknown. At most 20 channels
 * per status check, one after the other, outside the poller's own queue so the next check is
 * never held back, and none while the engine answers slowly.
 *
 * `keep_versions`: after the statuses it reads every channel's last-modified time in one
 * light call. When one differs from what the last facts pass read, it asks for a facts pass
 * now, at most once every 30 s per engine.
 *
 * Reads only. Only ids, counts and fixed codes are logged: never a name, never a part of a
 * definition (a definition is parsed for its revision number inside the connector).
 */
import type { DashboardStatus, EngineSession } from '@fivo/engine-connector';
import {
  DEPLOYMENTS_MAX_ITEMS,
  DEPLOYMENTS_MAX_WAITING,
  DEPLOYMENTS_RESOLVE_PER_CHECK,
  DEPLOYMENTS_RESOLVE_TRIES,
  DEPLOYMENTS_SLOW_ENGINE_MS,
  READ_LIMITS,
  SAVE_NOTICE_MIN_INTERVAL_MS,
  splitDeployments,
} from '@fivo/protocol';
import type { DeploymentItem, EngineConfig, Payload } from '@fivo/protocol';
import { DeploymentStore } from './deployment-store';
import type { Logger } from './log';
import type { StateDir } from './state';

const INT_MAX = 2_147_483_647;

/** One present deployment, as the tracker holds it in memory. */
interface Present {
  channel_id: string;
  deployed_at: number;
  revision: number | null;
  /** Ten tries failed: not asked again. */
  gaveUp: boolean;
  tries: number;
  delta: number;
  templatesChanged: boolean;
  seen_at: number;
  /** The last status check that found it. */
  still_at: number;
}

interface Tracked {
  config: EngineConfig;
  present: Map<string, Present>;
  /** False until a status check of this engine answered while the switch was on. */
  known: boolean;
  /** True from a connect (or the switch coming on) until the complete list went out. */
  listDue: boolean;
  /** A snapshot poll of this engine ran since the list became due: the list may follow it. */
  afterSnapshot: boolean;
  /** Frames of one engine go out one after the other. */
  out: Promise<unknown>;
  round: Promise<void> | undefined;
  /** `keep_versions`: when a facts pass was last asked for (the local clock). */
  askedAt: number | undefined;
  asking: boolean;
  /** Channel id -> the last-modified time a pass was already asked for. */
  askedFor: Map<string, number | null>;
}

export interface DeploymentFactsDeps {
  state: StateDir;
  session: (engineId: string) => EngineSession | undefined;
  send: (payload: Payload<'deployments'>) => Promise<boolean>;
  /** The clock of every frame (`taken_at`, `seen_at`). */
  now: () => number;
  log: Logger;
  /** Channel id -> last-modified time, as the last facts pass of the engine read them. */
  lastRead: (engineId: string) => ReadonlyMap<string, number | null> | undefined;
  /** Asks for a facts pass of the engine now. */
  requestPass: (engineId: string) => Promise<void>;
  /** The local clock for intervals and call times. Date.now when left out. */
  clock?: () => number;
  limits?: Partial<DeploymentLimits>;
}

export interface DeploymentLimits {
  maxWaiting: number;
  perCheck: number;
  tries: number;
  slowMs: number;
  passIntervalMs: number;
}

const itemOf = (entry: Present, ended: DeploymentItem['ended'] = null): DeploymentItem => ({
  channel_id: entry.channel_id,
  deployed_at: entry.deployed_at,
  revision: entry.revision,
  revision_delta: entry.delta,
  code_templates_changed: entry.templatesChanged,
  seen_at: entry.seen_at,
  ended,
});

/** The engine's deployment time of a status, or undefined for a channel that is not deployed. */
function deployedAt(status: DashboardStatus): number | undefined {
  const time = status.deployedDate?.time;
  return typeof time === 'number' && Number.isSafeInteger(time) && time >= 0 ? time : undefined;
}

const clampDelta = (delta: number): number => Math.max(-INT_MAX, Math.min(INT_MAX, delta));

export class DeploymentFacts {
  readonly store: DeploymentStore;
  readonly #deps: DeploymentFactsDeps;
  readonly #limits: DeploymentLimits;
  readonly #clock: () => number;
  readonly #engines = new Map<string, Tracked>();
  #stopped = false;

  constructor(deps: DeploymentFactsDeps) {
    this.#deps = deps;
    this.#clock = deps.clock ?? Date.now;
    this.#limits = {
      maxWaiting: DEPLOYMENTS_MAX_WAITING,
      perCheck: DEPLOYMENTS_RESOLVE_PER_CHECK,
      tries: DEPLOYMENTS_RESOLVE_TRIES,
      slowMs: DEPLOYMENTS_SLOW_ENGINE_MS,
      passIntervalMs: SAVE_NOTICE_MIN_INTERVAL_MS,
      ...deps.limits,
    };
    this.store = new DeploymentStore(deps.state, deps.log, this.#limits.maxWaiting);
  }

  /** Makes the tracker match the config. What is known about engines that stay is kept. */
  configure(engines: readonly EngineConfig[]): void {
    for (const id of [...this.#engines.keys()]) {
      if (!engines.some((engine) => engine.engine_id === id)) this.#engines.delete(id);
    }
    for (const config of engines) {
      const tracked: Tracked = this.#engines.get(config.engine_id) ?? {
        config,
        present: new Map(),
        known: false,
        listDue: false,
        afterSnapshot: false,
        out: Promise.resolve(),
        round: undefined,
        askedAt: undefined,
        asking: false,
        askedFor: new Map(),
      };
      const was = tracked.config.deployment_facts === true && this.#engines.has(config.engine_id);
      tracked.config = config;
      if (config.deployment_facts !== true) {
        tracked.present.clear();
        tracked.known = false;
        tracked.listDue = false;
      } else if (!was) {
        // The switch came on: the hub gets the complete list after the next snapshot.
        tracked.listDue = true;
        tracked.afterSnapshot = false;
      }
      if (config.keep_versions !== true) tracked.askedFor.clear();
      this.#engines.set(config.engine_id, tracked);
    }
    // Nothing is kept for an engine that left the config or whose switch is off. With no
    // switch on anywhere and no file, this touches nothing.
    for (const id of this.store.engines()) {
      if (this.#engines.get(id)?.config.deployment_facts !== true) this.store.forgetEngine(id);
    }
  }

  /** Ends the reads in flight; nothing new is started. */
  async stop(): Promise<void> {
    this.#stopped = true;
    await Promise.all([...this.#engines.values()].map((tracked) => tracked.round));
  }

  /** Resolves when nothing of the tracker is in flight (tests). */
  async idle(): Promise<void> {
    for (;;) {
      const busy = [...this.#engines.values()].flatMap((tracked) =>
        tracked.round === undefined ? [] : [tracked.round],
      );
      await Promise.all([...this.#engines.values()].map((tracked) => tracked.out));
      if (busy.length === 0) return;
      await Promise.all(busy);
    }
  }

  /** Present deployments of an engine, as items (status and tests). */
  present(engineId: string): DeploymentItem[] {
    return [...(this.#engines.get(engineId)?.present.values() ?? [])].map((entry) => itemOf(entry));
  }

  /**
   * After a status check of the poller, once its own frames went out. `statuses` is
   * undefined when the check failed: then nothing is concluded.
   */
  async observe(
    engineId: string,
    statuses: readonly DashboardStatus[] | undefined,
    tookMs: number,
    snapshot = false,
  ): Promise<void> {
    const tracked = this.#engines.get(engineId);
    if (tracked === undefined || this.#stopped) return;
    const facts = tracked.config.deployment_facts === true;
    const versions = tracked.config.keep_versions === true;
    if (!facts && !versions) return;
    if (snapshot) tracked.afterSnapshot = true;
    if (statuses === undefined) return;
    if (facts) {
      this.store.put(engineId, this.#changes(engineId, tracked, statuses));
      tracked.known = true;
      // The complete list follows a snapshot of this connection, never comes before it.
      await (tracked.listDue && tracked.afterSnapshot
        ? this.#list(engineId, tracked)
        : this.#flush(engineId, tracked));
      this.#startRound(engineId, tracked, tookMs);
    }
    if (versions) await this.#noticeSaves(engineId, tracked);
  }

  /**
   * A new connection, before its snapshots are asked for. After the snapshot of an engine,
   * and once the engine has answered a check: what waited goes first, in order, then every
   * present deployment, the last frame marked complete.
   */
  linkUp(): void {
    for (const tracked of this.#engines.values()) {
      if (tracked.config.deployment_facts !== true) continue;
      tracked.listDue = true;
      tracked.afterSnapshot = false;
    }
  }

  /** What changed since the last check, as items in the order they are to arrive. */
  #changes(
    engineId: string,
    tracked: Tracked,
    statuses: readonly DashboardStatus[],
  ): DeploymentItem[] {
    const at = this.#deps.now();
    const items: DeploymentItem[] = [];
    const found = new Set<string>();
    for (const status of statuses) {
      const id = status.channelId;
      const date = deployedAt(status);
      if (date === undefined || id.length < 1 || id.length > 128 || found.has(id)) continue;
      found.add(id);
      const delta = clampDelta(status.deployedRevisionDelta);
      const templatesChanged = status.codeTemplatesChanged === true;
      let entry = tracked.present.get(id);
      if (entry !== undefined && entry.deployed_at !== date) {
        // Deployed again: the one before ended between its last check and this one.
        items.push(itemOf(entry, { seen_at: at, still_at: entry.still_at }));
        entry = undefined;
      }
      if (entry === undefined) {
        const kept = this.store.resolved(engineId, id);
        const proved = kept?.deployed_at === date ? kept : undefined;
        entry = {
          channel_id: id,
          deployed_at: date,
          revision: proved?.revision ?? null,
          gaveUp: proved !== undefined && proved.revision === null,
          tries: 0,
          delta,
          templatesChanged,
          seen_at: at,
          still_at: at,
        };
        tracked.present.set(id, entry);
        items.push(itemOf(entry));
        continue;
      }
      if (entry.delta !== delta || entry.templatesChanged !== templatesChanged) {
        entry.delta = delta;
        entry.templatesChanged = templatesChanged;
        items.push(itemOf(entry));
      }
      entry.still_at = at;
    }
    for (const [id, entry] of [...tracked.present]) {
      if (found.has(id)) continue;
      items.push(itemOf(entry, { seen_at: at, still_at: entry.still_at }));
      tracked.present.delete(id);
    }
    const pruned = this.store.keepResolved(
      engineId,
      (id, date) => tracked.present.get(id)?.deployed_at === date,
    );
    // `put` writes the file when there are items; a prune alone is written here.
    if (pruned && items.length === 0) this.store.save();
    return items;
  }

  /** Runs one sending step of an engine after the ones before it. */
  #queue<T>(tracked: Tracked, step: () => Promise<T>): Promise<T> {
    const next = tracked.out.then(step, step);
    tracked.out = next.catch(() => undefined);
    return next;
  }

  /** Sends what waits for this engine, oldest first. False when the link did not take it. */
  #flush(engineId: string, tracked: Tracked): Promise<boolean> {
    return this.#queue(tracked, () => this.#sendWaiting(engineId));
  }

  async #sendWaiting(engineId: string): Promise<boolean> {
    const { send, now, log } = this.#deps;
    for (;;) {
      const dropped = this.store.dropped(engineId);
      const items = this.store.waiting(engineId).slice(0, DEPLOYMENTS_MAX_ITEMS);
      if (items.length === 0 && dropped === 0) return true;
      const sent = await send({
        engine_id: engineId,
        taken_at: now(),
        complete: false,
        items,
        ...(dropped > 0 ? { dropped } : {}),
      });
      if (!sent) return false;
      this.store.sent(engineId, items, dropped);
      log.info('deployments.sent', {
        engine_id: engineId,
        items: items.length,
        ended: items.filter((item) => item.ended !== null).length,
        dropped,
      });
    }
  }

  /** The complete list of one engine, after what waited. */
  #list(engineId: string, tracked: Tracked): Promise<void> {
    return this.#queue(tracked, async () => {
      const { send, now, log } = this.#deps;
      if (!(await this.#sendWaiting(engineId))) return;
      const items = [...tracked.present.values()].map((entry) => itemOf(entry));
      const frames = splitDeployments(engineId, now(), items, true);
      for (const frame of frames) {
        // The link went down: the list is sent again after the next connect.
        if (!(await send(frame))) return;
      }
      tracked.listDue = false;
      log.info('deployments.listed', {
        engine_id: engineId,
        items: items.length,
        parts: frames.length,
      });
    });
  }

  /** Starts the revision reads of this check, unless a round still runs or the engine is slow. */
  #startRound(engineId: string, tracked: Tracked, tookMs: number): void {
    if (tracked.round !== undefined || tookMs > this.#limits.slowMs) return;
    const todo = [...tracked.present.values()]
      .filter((entry) => entry.revision === null && !entry.gaveUp)
      .slice(0, this.#limits.perCheck);
    if (todo.length === 0) return;
    // Not waited for by the poller: the next status check is never held back by these reads.
    tracked.round = this.#resolve(engineId, tracked, todo)
      .catch(() => undefined)
      .finally(() => (tracked.round = undefined));
  }

  async #resolve(engineId: string, tracked: Tracked, todo: readonly Present[]): Promise<void> {
    const session = this.#deps.session(engineId);
    if (session === undefined) return;
    let slow = false;
    const timed = async <T>(call: () => Promise<T>): Promise<T> => {
      const from = this.#clock();
      try {
        return await call();
      } finally {
        if (this.#clock() - from > this.#limits.slowMs) slow = true;
      }
    };
    const proved: Present[] = [];
    let failed = 0;
    let gaveUp = 0;
    for (const entry of todo) {
      if (this.#stopped) break;
      // Ended or deployed again since the round began: nothing to ask.
      if (tracked.present.get(entry.channel_id) !== entry) continue;
      let revision: number | undefined;
      let broken = false;
      try {
        revision = await this.#deployedRevision(session, entry, timed);
      } catch {
        // The engine did not answer a read: a failed try, and the round ends here.
        broken = true;
      }
      if (tracked.present.get(entry.channel_id) === entry) {
        if (revision !== undefined) {
          entry.revision = revision;
          this.store.setResolved(engineId, entry.channel_id, {
            deployed_at: entry.deployed_at,
            revision,
          });
          proved.push(entry);
        } else {
          failed++;
          if (++entry.tries >= this.#limits.tries) {
            entry.gaveUp = true;
            gaveUp++;
            this.store.setResolved(engineId, entry.channel_id, {
              deployed_at: entry.deployed_at,
              revision: null,
            });
          }
        }
      }
      if (broken || slow) break;
    }
    if (proved.length === 0 && failed === 0) return;
    this.#deps.log.info('deployments.resolved', {
      engine_id: engineId,
      resolved: proved.length,
      failed,
      given_up: gaveUp,
    });
    if (proved.length > 0) {
      // `put` writes the proved revisions and the items in one write.
      this.store.put(
        engineId,
        proved.map((entry) => itemOf(entry)),
      );
      await this.#flush(engineId, tracked);
    } else if (gaveUp > 0) {
      this.store.save();
    }
  }

  /**
   * The deployed revision of one deployment, or undefined when this try proved nothing.
   * Status, saved revision, status: the number is believed only when both statuses show this
   * deployment's time and the same number of saves, so the saved revision did not move in
   * between; and only when it is 1 or more.
   */
  async #deployedRevision(
    session: EngineSession,
    entry: Present,
    timed: <T>(call: () => Promise<T>) => Promise<T>,
  ): Promise<number | undefined> {
    const before = await timed(() => session.channelStatus(entry.channel_id));
    if (before === undefined || deployedAt(before) !== entry.deployed_at) return undefined;
    const saved = await timed(() =>
      session.channelRevision(entry.channel_id, READ_LIMITS.maxDefinitionBytes),
    );
    if (saved === undefined) return undefined;
    const after = await timed(() => session.channelStatus(entry.channel_id));
    if (after === undefined || deployedAt(after) !== entry.deployed_at) return undefined;
    if (before.deployedRevisionDelta !== after.deployedRevisionDelta) return undefined;
    const revision = saved - before.deployedRevisionDelta;
    return Number.isSafeInteger(revision) && revision >= 1 && revision <= INT_MAX
      ? revision
      : undefined;
  }

  /**
   * `keep_versions`: one light read of every channel's last-modified time. A channel whose
   * time differs from what the last facts pass read starts a facts pass now: at most one
   * every 30 s per engine, never while an asked one still runs, and once per saved time of a
   * channel. A failed read changes nothing: the regular pass still runs.
   */
  async #noticeSaves(engineId: string, tracked: Tracked): Promise<void> {
    const last = this.#deps.lastRead(engineId);
    const session = this.#deps.session(engineId);
    // No pass has read the list yet: the first one is already on its way.
    if (last === undefined || session === undefined) return;
    let times: Map<string, number | null>;
    try {
      times = await session.channelModifiedTimes();
    } catch {
      return;
    }
    const saved = [...times].filter(
      ([id, time]) =>
        (!last.has(id) || last.get(id) !== time) &&
        !(tracked.askedFor.has(id) && tracked.askedFor.get(id) === time),
    );
    if (saved.length === 0 || tracked.asking || this.#stopped) return;
    const at = this.#clock();
    if (tracked.askedAt !== undefined && at - tracked.askedAt < this.#limits.passIntervalMs) return;
    tracked.askedAt = at;
    tracked.asking = true;
    for (const id of [...tracked.askedFor.keys()]) if (!times.has(id)) tracked.askedFor.delete(id);
    for (const [id, time] of saved) tracked.askedFor.set(id, time);
    this.#deps.log.info('versions.pass_asked', { engine_id: engineId, channels: saved.length });
    void this.#deps
      .requestPass(engineId)
      .catch(() => undefined)
      .finally(() => (tracked.asking = false));
  }
}
