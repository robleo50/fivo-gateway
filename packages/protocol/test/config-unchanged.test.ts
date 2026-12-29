import { describe, expect, it } from 'vitest';
import { canonicalJson, channelStateSchema, configBodySchema } from '../src/index';

// M17 F1 (gateway-deployment-facts, task 1.1): a config without `deployment_facts` and
// `keep_versions` stays byte for byte what it was. This file uses nothing the change added,
// so it also runs against the protocol as it was before the change: the frozen text below was
// checked there. Made-up values.

const FINGERPRINT = Array.from({ length: 32 }, () => 'AB').join(':');
const body = {
  org_id: 'org-1',
  gateway_id: 'gw-1',
  seq: 7,
  issued_at: 1_765_000_000_000,
  engines: [
    {
      engine_id: 'eng-1',
      base_url: 'https://engine.example.invalid:8443',
      fingerprint: FINGERPRINT,
      server_id: 'made-up-server',
    },
    {
      engine_id: 'eng-2',
      base_url: 'https://engine-2.example.invalid:8443',
      fingerprint: FINGERPRINT,
      server_id: 'made-up-server-2',
      poll_interval_s: 30,
      controls_enabled: true,
      sensitive_reads: ['server_log'],
      agent_control_level: 'operate',
      credentials: { enc: 'ZW5j', ct: 'Y3Q' },
    },
  ],
  probe_partner_endpoints: true,
};

const FROZEN =
  '{"engines":[{"agent_control_level":"off","base_url":"https://engine.example.invalid:8443","controls_enabled":false,"credentials":null,"engine_id":"eng-1","fingerprint":"' +
  FINGERPRINT +
  '","kind":"mirth","poll_interval_s":60,"server_id":"made-up-server"},{"agent_control_level":"operate","base_url":"https://engine-2.example.invalid:8443","controls_enabled":true,"credentials":{"ct":"Y3Q","enc":"ZW5j"},"engine_id":"eng-2","fingerprint":"' +
  FINGERPRINT +
  '","kind":"mirth","poll_interval_s":30,"sensitive_reads":["server_log"],"server_id":"made-up-server-2"}],"gateway_id":"gw-1","heartbeat_interval_s":15,"issued_at":1765000000000,"org_id":"org-1","probe_partner_endpoints":true,"seq":7}';

describe('a config without the M17 F1 switches', () => {
  it('parses to exactly what it parsed to before the change, key for key', () => {
    const parsed = configBodySchema.parse(body);
    expect(canonicalJson(parsed)).toBe(FROZEN);
    for (const engine of parsed.engines) {
      expect(Object.keys(engine)).not.toContain('deployment_facts');
      expect(Object.keys(engine)).not.toContain('keep_versions');
      // M27: nor the lifetime switch.
      expect(Object.keys(engine)).not.toContain('lifetime_counters');
      // M35 F3a: nor the switch for the counts of each connector.
      expect(Object.keys(engine)).not.toContain('connector_counters');
    }
  });

  it('M35 F3a: a connector without counts is key for key what it was; with them each is a number or null, and nothing else', () => {
    const on = configBodySchema.parse({
      ...body,
      engines: [{ ...body.engines[0], connector_counters: true }],
    });
    expect(on.engines[0]).toMatchObject({ connector_counters: true });
    const connector = { meta_data_id: 1, name: 'Made-up destination', state: 'STARTED', queued: 0 };
    const state = (more: object) => ({
      channel_id: 'made-up-channel',
      name: 'Made-up channel',
      state: 'STARTED',
      queued: 0,
      received: 5,
      sent: 4,
      error: 1,
      filtered: 0,
      connectors: [{ ...connector, ...more }],
    });
    expect(canonicalJson(channelStateSchema.parse(state({})).connectors)).toBe(
      '[{"meta_data_id":1,"name":"Made-up destination","queued":0,"state":"STARTED"}]',
    );
    const counts = { received: 5, sent: null, error: 0, filtered: 0, lifetime_error: 7 };
    expect(channelStateSchema.parse(state(counts)).connectors[0]).toEqual({
      ...connector,
      ...counts,
    });
    for (const wrong of [{ sent: '4' }, { error: 1.5 }, { made_up: 1 }]) {
      expect(channelStateSchema.safeParse(state(wrong)).success).toBe(false);
    }
  });

  it('M27: the lifetime switch parses when given; a channel state without lifetime fields is key for key what it was', () => {
    const on = configBodySchema.parse({
      ...body,
      engines: [{ ...body.engines[0], deployment_facts: true, lifetime_counters: true }],
    });
    expect(on.engines[0]).toMatchObject({ deployment_facts: true, lifetime_counters: true });
    const state = {
      channel_id: 'made-up-channel',
      name: 'Made-up channel',
      state: 'STARTED',
      queued: 0,
      received: 5,
      sent: 4,
      error: 1,
      filtered: 0,
      connectors: [],
    };
    expect(canonicalJson(channelStateSchema.parse(state))).toBe(
      '{"channel_id":"made-up-channel","connectors":[],"error":1,"filtered":0,"name":"Made-up channel","queued":0,"received":5,"sent":4,"state":"STARTED"}',
    );
    const withLifetime = {
      ...state,
      lifetime_received: 50,
      lifetime_sent: 40,
      lifetime_error: null,
      lifetime_filtered: 0,
    };
    expect(channelStateSchema.parse(withLifetime)).toEqual(withLifetime);
    expect(channelStateSchema.safeParse({ ...state, lifetime_queued: 1 }).success).toBe(false);
    expect(channelStateSchema.safeParse({ ...state, lifetime_received: 1.5 }).success).toBe(false);
  });
});
