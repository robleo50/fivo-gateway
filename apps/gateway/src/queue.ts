/**
 * What waits on disk while the link is down. Bounded on purpose:
 * - channel state is coalesced to the latest per channel, so a long outage does not grow it;
 * - command results are kept until they have been sent (the oldest go first if the limit is
 *   ever reached, and the loss is counted).
 * Progress messages are not queued: they describe a moment that has passed.
 */
import type { ChannelState, Envelope } from '@fivo/protocol';
import { FILES } from './state';
import type { StateDir } from './state';

interface QueuedChannel {
  /** null: the channel is gone from the engine. */
  state: ChannelState | null;
  at: number;
}

interface QueueFile {
  channels: Record<string, Record<string, QueuedChannel>>;
  results: Envelope<'result'>[];
  dropped: number;
}

export interface QueueLimits {
  maxResults: number;
  maxChannels: number;
}

export class DiskQueue {
  #data: QueueFile;
  readonly #state: StateDir;
  readonly #limits: QueueLimits;

  constructor(state: StateDir, limits: Partial<QueueLimits> = {}) {
    this.#state = state;
    this.#limits = { maxResults: 1000, maxChannels: 20_000, ...limits };
    const stored = state.readJson<Partial<QueueFile>>(FILES.queue);
    this.#data = {
      channels: stored?.channels ?? {},
      results: stored?.results ?? [],
      dropped: stored?.dropped ?? 0,
    };
  }

  #save(): void {
    this.#state.write(FILES.queue, JSON.stringify(this.#data), 0o600);
  }

  get size(): number {
    return this.#data.results.length + this.#channelCount();
  }

  /** Messages lost to the limits since the queue was made. */
  get dropped(): number {
    return this.#data.dropped;
  }

  #channelCount(): number {
    return Object.values(this.#data.channels).reduce((sum, e) => sum + Object.keys(e).length, 0);
  }

  putResult(envelope: Envelope<'result'>): void {
    this.#data.results.push(envelope);
    while (this.#data.results.length > this.#limits.maxResults) {
      this.#data.results.shift();
      this.#data.dropped++;
    }
    this.#save();
  }

  results(): Envelope<'result'>[] {
    return [...this.#data.results];
  }

  removeResult(id: string): void {
    this.#data.results = this.#data.results.filter((envelope) => envelope.id !== id);
    this.#save();
  }

  /** Keeps only the latest state of each channel. */
  putChannels(engineId: string, changed: ChannelState[], removed: string[], at: number): void {
    const engine = (this.#data.channels[engineId] ??= {});
    for (const state of changed) engine[state.channel_id] = { state, at };
    for (const id of removed) engine[id] = { state: null, at };
    let over = this.#channelCount() - this.#limits.maxChannels;
    if (over > 0) {
      const all = Object.entries(this.#data.channels).flatMap(([owner, entries]) =>
        Object.entries(entries).map(([id, entry]) => ({ owner, id, at: entry.at })),
      );
      for (const entry of all.sort((a, b) => a.at - b.at)) {
        if (over-- <= 0) break;
        delete this.#data.channels[entry.owner]?.[entry.id];
        this.#data.dropped++;
      }
    }
    this.#save();
  }

  /** The coalesced changes of each engine, ready to go out as one delta per engine. */
  channels(): { engineId: string; changed: ChannelState[]; removed: string[]; at: number }[] {
    return Object.entries(this.#data.channels)
      .filter(([, entries]) => Object.keys(entries).length > 0)
      .map(([engineId, entries]) => ({
        engineId,
        changed: Object.values(entries).flatMap((entry) => (entry.state ? [entry.state] : [])),
        removed: Object.entries(entries).flatMap(([id, entry]) => (entry.state ? [] : [id])),
        at: Math.max(...Object.values(entries).map((entry) => entry.at)),
      }));
  }

  clearChannels(engineId: string): void {
    if (this.#data.channels[engineId] === undefined) return;
    delete this.#data.channels[engineId];
    this.#save();
  }
}
