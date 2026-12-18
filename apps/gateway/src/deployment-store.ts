/**
 * What the deployment tracker keeps in the state folder (M17 F1, deployments.ts), in one
 * file, `deployments.json`, mode 0600 like the queue:
 * - the revision it proved for each present deployment (channel id, the engine's deployment
 *   time, the number; null when it gave up), so a restart of the gateway asks nothing again;
 * - the items that wait for the hub while the link is down, per engine in the order they were
 *   seen. One entry per deployment (channel and deployment time): a later item of the same
 *   deployment replaces the earlier one, two deployments of one channel stay two. Bounded:
 *   beyond the limit the oldest ended ones go first, and the loss is counted per engine until
 *   a frame has said it.
 *
 * Ids, times and numbers only. A file that cannot be read, or that another version wrote, is
 * treated as empty; a write that fails is logged once and never stops the gateway.
 */
import { z } from 'zod';
import { DEPLOYMENTS_MAX_WAITING, deploymentItemSchema } from '@fivo/protocol';
import type { DeploymentItem } from '@fivo/protocol';
import type { Logger } from './log';
import type { StateDir } from './state';

export const DEPLOYMENTS_FILE = 'deployments.json';
const FILE_VERSION = 1;

export interface ResolvedRevision {
  deployed_at: number;
  /** null: ten tries failed, the revision of this deployment is not asked for again. */
  revision: number | null;
}

const fileSchema = z.strictObject({
  v: z.literal(FILE_VERSION),
  resolved: z.record(
    z.string(),
    z.record(
      z.string(),
      z.strictObject({
        deployed_at: z.number().int().nonnegative(),
        revision: z.number().int().min(1).nullable(),
      }),
    ),
  ),
  waiting: z.record(z.string(), z.array(deploymentItemSchema)),
  dropped: z.record(z.string(), z.number().int().nonnegative()),
});
type StoreFile = z.infer<typeof fileSchema>;

const sameDeployment = (a: DeploymentItem, b: DeploymentItem): boolean =>
  a.channel_id === b.channel_id && a.deployed_at === b.deployed_at;

export class DeploymentStore {
  #data: StoreFile;
  readonly #state: StateDir;
  readonly #log: Logger;
  readonly #maxWaiting: number;
  #writeFailed = false;

  constructor(state: StateDir, log: Logger, maxWaiting = DEPLOYMENTS_MAX_WAITING) {
    this.#state = state;
    this.#log = log;
    this.#maxWaiting = maxWaiting;
    const stored = fileSchema.safeParse(state.readJson<unknown>(DEPLOYMENTS_FILE));
    this.#data = stored.success
      ? stored.data
      : { v: FILE_VERSION, resolved: {}, waiting: {}, dropped: {} };
  }

  save(): void {
    try {
      this.#state.write(DEPLOYMENTS_FILE, JSON.stringify(this.#data), 0o600);
      this.#writeFailed = false;
    } catch {
      // A full disk must not stop the gateway: what is in memory still goes out.
      if (!this.#writeFailed) this.#log.warn('deployments.state_not_written');
      this.#writeFailed = true;
    }
  }

  // ---- proved revisions ---------------------------------------------------------------------

  resolved(engineId: string, channelId: string): ResolvedRevision | undefined {
    return this.#data.resolved[engineId]?.[channelId];
  }

  /** Not written until `save`. */
  setResolved(engineId: string, channelId: string, resolved: ResolvedRevision): void {
    (this.#data.resolved[engineId] ??= {})[channelId] = resolved;
  }

  /** Drops what is kept for deployments that are no longer present. True when one was dropped. */
  keepResolved(engineId: string, present: (channelId: string, deployedAt: number) => boolean) {
    const kept = this.#data.resolved[engineId];
    if (kept === undefined) return false;
    let changed = false;
    for (const [channelId, entry] of Object.entries(kept)) {
      if (present(channelId, entry.deployed_at)) continue;
      delete kept[channelId];
      changed = true;
    }
    return changed;
  }

  // ---- items waiting for the hub ------------------------------------------------------------

  /** Items waiting, over all engines. */
  get size(): number {
    return Object.values(this.#data.waiting).reduce((sum, items) => sum + items.length, 0);
  }

  waiting(engineId: string): DeploymentItem[] {
    return [...(this.#data.waiting[engineId] ?? [])];
  }

  dropped(engineId: string): number {
    return this.#data.dropped[engineId] ?? 0;
  }

  /** Adds items in the order given; an item of a deployment that already waits replaces it. */
  put(engineId: string, items: readonly DeploymentItem[]): void {
    if (items.length === 0) return;
    const waiting = (this.#data.waiting[engineId] ??= []);
    for (const item of items) {
      const at = waiting.findIndex((held) => sameDeployment(held, item));
      if (at === -1) waiting.push(item);
      else waiting[at] = item;
    }
    this.#bound();
    this.save();
  }

  /** After a frame went out: removes what it carried, unless a newer item replaced it since. */
  sent(engineId: string, items: readonly DeploymentItem[], droppedSaid: number): void {
    const waiting = this.#data.waiting[engineId] ?? [];
    const gone = new Set(items.map((item) => JSON.stringify(item)));
    const left = waiting.filter((held) => !gone.has(JSON.stringify(held)));
    if (left.length === 0) delete this.#data.waiting[engineId];
    else this.#data.waiting[engineId] = left;
    const dropped = this.dropped(engineId) - droppedSaid;
    if (dropped > 0) this.#data.dropped[engineId] = dropped;
    else delete this.#data.dropped[engineId];
    this.save();
  }

  /** Everything kept for one engine: it left the config, or its switch was turned off. */
  forgetEngine(engineId: string): void {
    const held =
      this.#data.resolved[engineId] !== undefined ||
      this.#data.waiting[engineId] !== undefined ||
      this.#data.dropped[engineId] !== undefined;
    if (!held) return;
    delete this.#data.resolved[engineId];
    delete this.#data.waiting[engineId];
    delete this.#data.dropped[engineId];
    this.save();
  }

  engines(): string[] {
    return [
      ...new Set([
        ...Object.keys(this.#data.resolved),
        ...Object.keys(this.#data.waiting),
        ...Object.keys(this.#data.dropped),
      ]),
    ];
  }

  /** The oldest ended items go first; if none has ended, the oldest of all. Each is counted. */
  #bound(): void {
    let over = this.size - this.#maxWaiting;
    if (over <= 0) return;
    const all = Object.entries(this.#data.waiting).flatMap(([engineId, items]) =>
      items.map((item) => ({ engineId, item })),
    );
    const ended = all
      .filter(({ item }) => item.ended !== null)
      .sort((a, b) => (a.item.ended?.seen_at ?? 0) - (b.item.ended?.seen_at ?? 0));
    const present = all
      .filter(({ item }) => item.ended === null)
      .sort((a, b) => a.item.seen_at - b.item.seen_at);
    const lost = new Set<DeploymentItem>();
    for (const { engineId, item } of [...ended, ...present]) {
      if (over-- <= 0) break;
      lost.add(item);
      this.#data.dropped[engineId] = this.dropped(engineId) + 1;
    }
    for (const [engineId, items] of Object.entries(this.#data.waiting)) {
      const left = items.filter((item) => !lost.has(item));
      if (left.length === 0) delete this.#data.waiting[engineId];
      else this.#data.waiting[engineId] = left;
    }
  }
}
