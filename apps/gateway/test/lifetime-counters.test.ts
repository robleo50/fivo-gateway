import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { DashboardStatus, EngineSession } from '@fivo/engine-connector';
import { channelStateSchema } from '@fivo/protocol';
import type { EngineConfig, Payload } from '@fivo/protocol';
import { Poller, toChannelState } from '../src/poller';
import { DiskQueue } from '../src/queue';
import { StateDir } from '../src/state';

// M27 (m27-deploy-facts): the lifetime counters of a channel state. Sent only for an engine
// whose signed config says `lifetime_counters`, from the status answer the poll already
// read: the engine is asked nothing more. A made-up engine session; every name is made up.

const ENGINE = '11111111-1111-4111-8111-111111111111';
const CHANNEL_A = 'aaaaaaaa-2222-4333-8444-555555555555';
const CHANNEL_B = 'bbbbbbbb-2222-4333-8444-555555555555';

const base: EngineConfig = {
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

const status = (
  channelId: string,
  lifetime: { status: string; count: number }[],
): DashboardStatus =>
  ({
    channelId,
    name: `Made-up ${channelId.slice(0, 2)}`,
    state: 'STARTED',
    queued: 0,
    statistics: [],
    lifetimeStatistics: lifetime,
    connectors: [],
  }) as unknown as DashboardStatus;

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

function bench(config: EngineConfig) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-lifetime-test-'));
  dirs.push(dir);
  const statuses = [
    status(CHANNEL_A, [
      { status: 'RECEIVED', count: 5000 },
      { status: 'FILTERED', count: 20 },
      { status: 'SENT', count: 4900 },
      { status: 'ERROR', count: 80 },
      { status: 'QUEUED', count: 3 },
    ]),
    // The engine gave no count for two of the four.
    status(CHANNEL_B, [
      { status: 'RECEIVED', count: 7 },
      { status: 'SENT', count: 7 },
    ]),
  ];
  /** Every call of the engine session, by method name, in order. */
  const calls: string[] = [];
  const answers: Record<string, () => unknown> = {
    channelStatuses: () => statuses,
    channelStatistics: () => [
      { channelId: CHANNEL_A, received: 12, sent: 11, error: 1, filtered: 0 },
      { channelId: CHANNEL_B, received: 0, sent: 0, error: 0, filtered: 0 },
    ],
    version: () => '4.5.2',
  };
  const session = new Proxy(
    {},
    {
      get: (_target, name) => async () => {
        calls.push(String(name));
        const answer = answers[String(name)];
        if (answer === undefined) throw new Error(`made-up session has no ${String(name)}`);
        return answer();
      },
    },
  ) as unknown as EngineSession;
  const sent: (Payload<'delta'> | Payload<'snapshot'>)[] = [];
  let clock = 1_000_000;
  const note = (): void => undefined;
  const poller = new Poller({
    session: () => session,
    send: async (_type, payload) => {
      sent.push(payload as Payload<'snapshot'>);
      return true;
    },
    queue: new DiskQueue(new StateDir(dir)),
    now: () => (clock += 1000),
    log: { info: note, warn: note, error: note },
    requestFacts: async () => undefined,
  });
  poller.configure([config]);
  poller.stop();
  return { poller, sent, calls, statuses };
}

const channelsOf = (frame: Payload<'delta'> | Payload<'snapshot'> | undefined) =>
  frame === undefined ? [] : 'channels' in frame ? (frame.channels ?? []) : frame.changed;

describe('lifetime counters (M27)', () => {
  it('without the switch a channel state is what it was, key for key', async () => {
    const off = bench(base);
    await off.poller.poll(ENGINE, true);
    const states = channelsOf(off.sent[0]);
    expect(states).toHaveLength(2);
    for (const state of states) {
      expect(Object.keys(state)).toEqual([
        'channel_id',
        'name',
        'state',
        'queued',
        'received',
        'sent',
        'error',
        'filtered',
        'connectors',
      ]);
    }
    // deployment_facts alone does not turn the counters on either.
    const facts = bench({ ...base, deployment_facts: true });
    await facts.poller.poll(ENGINE, true);
    expect(JSON.stringify(channelsOf(facts.sent[0]))).toBe(JSON.stringify(states));
  });

  it('with the switch each state carries the four counters, and the poll makes the same engine calls', async () => {
    const off = bench(base);
    await off.poller.poll(ENGINE, true);
    await off.poller.poll(ENGINE, false);
    const on = bench({ ...base, lifetime_counters: true });
    await on.poller.poll(ENGINE, true);
    await on.poller.poll(ENGINE, false);

    // No additional engine call: the same calls, in the same order, one status read a poll.
    expect(on.calls).toEqual(off.calls);
    expect(on.calls.filter((call) => call === 'channelStatuses')).toHaveLength(2);
    expect(on.calls).toEqual([
      'channelStatuses',
      'channelStatistics',
      'version',
      'channelStatuses',
      'channelStatistics',
      'version',
    ]);

    const [a, b] = channelsOf(on.sent[0]);
    expect(a).toMatchObject({
      channel_id: CHANNEL_A,
      received: 12,
      sent: 11,
      error: 1,
      filtered: 0,
      lifetime_received: 5000,
      lifetime_filtered: 20,
      lifetime_sent: 4900,
      lifetime_error: 80,
    });
    // A count the engine did not give is null, never 0.
    expect(b).toMatchObject({
      channel_id: CHANNEL_B,
      lifetime_received: 7,
      lifetime_sent: 7,
      lifetime_error: null,
      lifetime_filtered: null,
    });
    for (const state of [a, b]) expect(channelStateSchema.safeParse(state).success).toBe(true);
    // A quiet second poll sends no channel again: the counters did not move.
    expect(channelsOf(on.sent[1])).toEqual([]);
  });

  it('a moved lifetime counter is a changed channel; the switch going off drops the fields', async () => {
    const on = bench({ ...base, lifetime_counters: true });
    await on.poller.poll(ENGINE, true);
    (
      on.statuses[0] as unknown as { lifetimeStatistics: { status: string; count: number }[] }
    ).lifetimeStatistics[0] = { status: 'RECEIVED', count: 5001 };
    await on.poller.poll(ENGINE, false);
    expect(channelsOf(on.sent[1]).map((state) => state.lifetime_received)).toEqual([5001]);
    on.poller.configure([base]);
    on.poller.stop();
    await on.poller.poll(ENGINE, false);
    const after = channelsOf(on.sent[2]);
    expect(after).toHaveLength(2);
    for (const state of after) expect(Object.keys(state)).not.toContain('lifetime_received');
  });

  it('toChannelState adds nothing unless asked', () => {
    const one = bench(base).statuses[0] as DashboardStatus;
    expect(Object.keys(toChannelState(one))).not.toContain('lifetime_received');
    expect(toChannelState(one, undefined, true)).toMatchObject({ lifetime_received: 5000 });
  });
});
