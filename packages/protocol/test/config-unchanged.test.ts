import { describe, expect, it } from 'vitest';
import { canonicalJson, configBodySchema } from '../src/index';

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
    }
  });
});
