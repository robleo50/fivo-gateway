import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { ChannelStatistics, DashboardStatus, EngineSession } from '@fivo/engine-connector';
import type { EngineConfig, MessageType, Payload } from '@fivo/protocol';
import type { LogFields } from '../src/log';
import { Poller } from '../src/poller';
import { DiskQueue } from '../src/queue';
import { StateDir } from '../src/state';

// The poller on its own: a made-up engine session, a link that is up or down, the real
// disk queue. Every completed poll reports the engine's health (2026-12-15), so the hub's
// check time is renewed on a quiet engine. Every name is made up.

const ENGINE = '11111111-1111-4111-8111-111111111111';
const CHANNEL_A = 'aaaaaaaa-2222-4333-8444-555555555555';
const CHANNEL_B = 'bbbbbbbb-2222-4333-8444-555555555555';

const config: EngineConfig = {
  engine_id: ENGINE,
  kind: 'mirth',
  base_url: 'https://engine.example.invalid:8443',
  fingerprint: Array.from({ length: 32 }, () => 'AB').join(':'),
  server_id: 'made-up-server',
  poll_interval_s: 3600,
  controls_enabled: false,
  agent_control_level: 'off',
  credentials: null,
};

const status = (channelId: string, state: string): DashboardStatus =>
  ({
    channelId,
    name: `Made-up ${channelId.slice(0, 2)}`,
    state,
    queued: 0,
    connectors: [],
  }) as unknown as DashboardStatus;

interface Sent {
  type: MessageType;
  payload: Payload<'delta'> | Payload<'snapshot'>;
}

function bench() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-poller-test-'));
  const queue = new DiskQueue(new StateDir(dir));
  const engine = {
    reachable: true,
    statuses: [status(CHANNEL_A, 'STARTED'), status(CHANNEL_B, 'STARTED')],
  };
  const link = { up: true };
  const sent: Sent[] = [];
  const logged: { event: string; fields?: LogFields }[] = [];
  let clock = 1_000_000;
  const session = {
    channelStatuses: async () => {
      if (!engine.reachable) throw new Error('made-up connection refused');
      return engine.statuses;
    },
    channelStatistics: async (): Promise<ChannelStatistics[]> => [],
    version: async () => '4.5.2',
  } as unknown as EngineSession;
  const note = (event: string, fields?: LogFields): void =>
    void logged.push(fields === undefined ? { event } : { event, fields });
  const poller = new Poller({
    session: () => session,
    send: async (type, payload) => {
      if (!link.up) return false;
      sent.push({ type, payload: payload as Sent['payload'] });
      return true;
    },
    queue,
    now: () => (clock += 1000),
    log: { info: note, warn: note, error: note },
  });
  poller.configure([config]);
  // The tests poll by hand: the interval timer is not used.
  poller.stop();
  return { poller, queue, engine, link, sent, logged, dir };
}

describe('the poller reports the engine’s health on every poll', () => {
  const dirs: string[] = [];
  const make = () => {
    const made = bench();
    dirs.push(made.dir);
    return made;
  };
  afterEach(() => {
    for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
  });

  it('a quiet, healthy engine sends its health on each poll: no channels, numbers in a row, no log line', async () => {
    const { poller, queue, sent, logged } = make();
    await poller.poll(ENGINE, true);
    expect(sent.map((m) => m.type)).toEqual(['snapshot']);
    const logsAfterSnapshot = logged.length;
    for (let i = 0; i < 4; i += 1) await poller.poll(ENGINE);
    const deltas = sent.slice(1);
    expect(deltas.map((m) => m.type)).toEqual(['delta', 'delta', 'delta', 'delta']);
    for (const delta of deltas) {
      expect(delta.payload).toMatchObject({
        engine_id: ENGINE,
        engine: { reachable: true, code: 'ok', version: '4.5.2' },
        changed: [],
        removed: [],
      });
    }
    expect(sent.map((m) => m.payload.seq)).toEqual([1, 2, 3, 4, 5]);
    // Each poll carries its own check time.
    const checked = deltas.map((m) => m.payload.engine?.checked_at ?? 0);
    expect([...checked].sort((a, b) => a - b)).toEqual(checked);
    expect(new Set(checked).size).toBe(4);
    // No new log noise: a quiet frame writes no line at all.
    expect(logged.slice(logsAfterSnapshot)).toEqual([]);
    expect(queue.size).toBe(0);
  });

  it('a changed channel and the health go in one delta', async () => {
    const { poller, engine, sent, logged } = make();
    await poller.poll(ENGINE, true);
    engine.statuses = [status(CHANNEL_A, 'STARTED'), status(CHANNEL_B, 'STOPPED')];
    await poller.poll(ENGINE);
    expect(sent).toHaveLength(2);
    const delta = sent[1]!.payload as Payload<'delta'>;
    expect(delta.engine).toMatchObject({ reachable: true, code: 'ok' });
    expect(delta.changed.map((c) => [c.channel_id, c.state])).toEqual([[CHANNEL_B, 'STOPPED']]);
    expect(delta.removed).toEqual([]);
    expect(logged.filter((l) => l.event === 'poll.delta')).toEqual([
      { event: 'poll.delta', fields: { engine_id: ENGINE, changed: 1, removed: 0 } },
    ]);
    // A removed channel travels with the health too.
    engine.statuses = [status(CHANNEL_A, 'STARTED')];
    await poller.poll(ENGINE);
    expect(sent[2]!.payload).toMatchObject({
      engine: { reachable: true },
      changed: [],
      removed: [CHANNEL_B],
    });
  });

  it('an unreachable engine keeps sending its health, with a fresh check time each poll', async () => {
    const { poller, engine, sent, logged } = make();
    await poller.poll(ENGINE, true);
    logged.length = 0;
    engine.reachable = false;
    for (let i = 0; i < 3; i += 1) await poller.poll(ENGINE);
    const deltas = sent.slice(1).map((m) => m.payload as Payload<'delta'>);
    expect(deltas).toHaveLength(3);
    for (const delta of deltas) {
      expect(delta).toMatchObject({
        engine: { reachable: false, code: 'unreachable' },
        changed: [],
        removed: [],
      });
    }
    expect(new Set(deltas.map((d) => d.engine?.checked_at)).size).toBe(3);
    // The change of health is logged once; the polls that repeat it are quiet.
    expect(logged.filter((l) => l.event === 'engine.health')).toHaveLength(1);
    expect(logged.filter((l) => l.event === 'poll.delta')).toHaveLength(1);
  });

  it('link down: a quiet poll queues nothing and uses no number; channel changes still wait in the queue', async () => {
    const { poller, engine, queue, link, sent } = make();
    await poller.poll(ENGINE, true);
    await poller.poll(ENGINE);
    expect(sent.map((m) => m.payload.seq)).toEqual([1, 2]);
    link.up = false;
    for (let i = 0; i < 5; i += 1) await poller.poll(ENGINE);
    expect(queue.size).toBe(0);
    expect(queue.channels()).toEqual([]);
    link.up = true;
    // The frames that were not sent left no gap: the next one follows the last one taken.
    await poller.poll(ENGINE);
    expect(sent.map((m) => m.payload.seq)).toEqual([1, 2, 3]);

    // A channel change while the link is down waits in the queue, as before; the quiet
    // polls after it add nothing to the queue.
    link.up = false;
    engine.statuses = [status(CHANNEL_A, 'STARTED'), status(CHANNEL_B, 'STOPPED')];
    await poller.poll(ENGINE);
    for (let i = 0; i < 3; i += 1) await poller.poll(ENGINE);
    expect(queue.size).toBe(1);
    expect(queue.channels()[0]?.changed.map((c) => c.state)).toEqual(['STOPPED']);
    link.up = true;
    await poller.drain();
    const drained = sent.at(-1)!.payload as Payload<'delta'>;
    // The queued delta carries no health: it must never renew the hub's check time.
    expect(drained.engine).toBeUndefined();
    expect(drained.changed.map((c) => c.state)).toEqual(['STOPPED']);
    expect(queue.size).toBe(0);
  });
});
