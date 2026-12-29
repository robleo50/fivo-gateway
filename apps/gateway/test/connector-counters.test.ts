import { describe, expect, it } from 'vitest';
import { channelStatusesResponseSchema } from '@fivo/engine-connector';
import type { DashboardStatus, EngineSession } from '@fivo/engine-connector';
import { channelStateSchema } from '@fivo/protocol';
import type { EngineConfig, Payload } from '@fivo/protocol';
import { Poller, toChannelState } from '../src/poller';
import type { DiskQueue } from '../src/queue';

// M35 F3a, task 2.7: the counts of each connector of a channel state. Sent only for an engine
// whose signed config says `connector_counters`, from the status answer the poll already read. The
// answers go through the engine contract, in the form recorded on Mirth 4.5.2. Made-up data.

const ENGINE = '11111111-1111-4111-8111-111111111111';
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
const STATUS = 'com.mirth.connect.donkey.model.message.Status';
const map = (counts: Record<string, number>) => ({
  '@class': 'linked-hash-map',
  entry: Object.entries(counts).map(([name, long]) => ({ [STATUS]: name, long })),
});
const all = { RECEIVED: 12, FILTERED: 1, SENT: 9, ERROR: 2 };
const status = (more: Record<string, unknown>) => ({
  channelId: 'aaaaaaaa-2222-4333-8444-555555555555',
  name: 'Made-up',
  state: 'STARTED',
  statistics: map(all),
  lifetimeStatistics: map({ RECEIVED: 500, FILTERED: 20, SENT: 400, ERROR: 80 }),
  childStatuses: null,
  queueEnabled: false,
  queued: 0,
  waitForPrevious: false,
  statusType: 'CHANNEL',
  ...more,
});
const answer = (connectors: Record<string, unknown>[]): DashboardStatus[] =>
  channelStatusesResponseSchema.parse({
    list: {
      dashboardStatus: status({
        deployedRevisionDelta: 0,
        childStatuses: {
          dashboardStatus: connectors.map((one, at) => status({ metaDataId: at, ...one })),
        },
      }),
    },
  });

function bench(config: EngineConfig, statuses: DashboardStatus[]) {
  const calls: string[] = [];
  const answers: Record<string, unknown> = {
    channelStatuses: statuses,
    channelStatistics: [],
    version: '4.5.2',
  };
  const session = new Proxy(
    {},
    {
      get: (_target, name) => async () => {
        calls.push(String(name));
        return answers[String(name)];
      },
    },
  ) as unknown as EngineSession;
  const sent: Payload<'snapshot'>[] = [];
  const note = (): void => undefined;
  const poller = new Poller({
    session: () => session,
    send: async (_type, payload) => {
      sent.push(payload as Payload<'snapshot'>);
      return true;
    },
    queue: { clearChannels: note } as unknown as DiskQueue,
    now: () => 1_000_000,
    log: { info: note, warn: note, error: note },
  });
  poller.configure([config]);
  poller.stop();
  return { poller, sent, calls };
}

describe('counts per connector (M35 F3a)', () => {
  it('without the switch a connector is what it was, key for key; with it the poll makes the same engine calls', async () => {
    const statuses = answer([{}, { queued: 4 }]);
    const off = bench({ ...base, lifetime_counters: true }, statuses);
    await off.poller.poll(ENGINE, true);
    expect(off.sent[0]?.channels?.[0]?.connectors).toEqual([
      { meta_data_id: 0, name: 'Made-up', state: 'STARTED', queued: 0 },
      { meta_data_id: 1, name: 'Made-up', state: 'STARTED', queued: 4 },
    ]);
    const on = bench({ ...base, connector_counters: true }, statuses);
    await on.poller.poll(ENGINE, true);
    expect(on.calls).toEqual(off.calls);
    const state = on.sent[0]?.channels?.[0];
    expect(state?.connectors[1]).toEqual({
      meta_data_id: 1,
      name: 'Made-up',
      state: 'STARTED',
      queued: 4,
      received: 12,
      sent: 9,
      error: 2,
      filtered: 1,
      lifetime_received: 500,
      lifetime_sent: 400,
      lifetime_error: 80,
      lifetime_filtered: 20,
    });
    expect(Object.keys(state ?? {})).not.toContain('lifetime_received');
    expect(channelStateSchema.safeParse(state).success).toBe(true);
  });

  it('a number the engine did not give, and counts in a form that was not recorded, are null and never 0', () => {
    const [one] = answer([
      { statistics: map({ RECEIVED: 7, SENT: 0 }) },
      // The form of the OIE type definitions, an empty one, and none at all.
      { statistics: { RECEIVED: 7, SENT: 7 }, lifetimeStatistics: null },
      { statistics: map({ RECEIVED: 1.5 }) },
      { statistics: undefined },
    ]);
    const connectors = toChannelState(one as DashboardStatus, undefined, false, true).connectors;
    expect(connectors[0]).toMatchObject({ received: 7, sent: 0, error: null, filtered: null });
    const none = { received: null, sent: null, error: null, filtered: null };
    expect(connectors[1]).toMatchObject({ ...none, lifetime_error: null, lifetime_sent: null });
    expect(connectors[2]).toMatchObject({ ...none, lifetime_error: 80 });
    expect(connectors[3]).toMatchObject(none);
  });
});
