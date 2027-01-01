import { describe, expect, it } from 'vitest';
import {
  AgentToolInputSchemas,
  AgentToolOutputSchemas,
  ENROLLMENT_MAX_TTL_HOURS,
  EnrollGatewayRequestSchema,
  CERT_RENEWAL_GATEWAY_MINIMUM,
  GATEWAY_FEATURES_NOT_RELEASED,
  GATEWAY_FEATURE_MINIMUMS,
  GATEWAY_LABEL_MINIMUMS,
  GATEWAY_LABEL_CODES,
  GATEWAY_LABEL_TITLES,
  GatewayLabelSchema,
  SYSTEM_ISSUER_MIN_GATEWAY_VERSION,
  gatewayFeatureMinimum,
  gatewayVersionAtLeast,
  highestGatewayMinimum,
} from '../src/index';

// M12 A1: the feature minimums, the label codes and the contracts that carry the labels.

const ID = '00000000-0000-7000-8000-000000000001';
const T = '2026-12-11T12:00:00.000Z';

describe('gateway feature minimums', () => {
  it('one ordered list, starting with the system issuer at 0.1.6', () => {
    expect(GATEWAY_FEATURE_MINIMUMS[0]).toEqual({ feature: 'system_issuer', version: '0.1.6' });
    // M12 C: the goodbye release, the next patch after the newest public tag (gateway-v0.1.6).
    expect(GATEWAY_FEATURE_MINIMUMS[1]).toEqual({ feature: 'goodbye', version: '0.1.7' });
    expect(gatewayFeatureMinimum('goodbye')).toBe('0.1.7');
    // M12 D: recovery ships in the same release as goodbye.
    expect(GATEWAY_FEATURE_MINIMUMS[2]).toEqual({ feature: 'recover', version: '0.1.8' });
    expect(gatewayFeatureMinimum('recover')).toBe('0.1.8');
    // M13 CC3: the next tag after gateway-v0.1.9 (tagged by M12 gate 3, without CC3).
    expect(GATEWAY_FEATURE_MINIMUMS[3]).toEqual({ feature: 'certificates', version: '0.1.10' });
    expect(gatewayFeatureMinimum('certificates')).toBe('0.1.10');
    // M13 CC2: the probe ships in the release the M13 gate publishes, with CC3.
    expect(GATEWAY_FEATURE_MINIMUMS[4]).toEqual({ feature: 'tls_probe', version: '0.1.10' });
    expect(gatewayFeatureMinimum('tls_probe')).toBe('0.1.10');
    // M13 CC4: the access pass ships in the same release.
    expect(GATEWAY_FEATURE_MINIMUMS[5]).toEqual({ feature: 'access', version: '0.1.10' });
    expect(gatewayFeatureMinimum('access')).toBe('0.1.10');
    for (const { version } of GATEWAY_LABEL_MINIMUMS) {
      expect(version).toMatch(/^\d+\.\d+\.\d+$/);
      expect(gatewayVersionAtLeast(highestGatewayMinimum(), version)).toBe(true);
    }
  });

  it('cert_renewal (M15, tasks 3.5 and 6.8) is in the list at the release of the M15 gate, and in the label', () => {
    expect(GATEWAY_FEATURE_MINIMUMS[6]).toEqual({ feature: 'cert_renewal', version: '0.1.18' });
    expect(gatewayFeatureMinimum('cert_renewal')).toBe('0.1.18');
    expect(CERT_RENEWAL_GATEWAY_MINIMUM).toBe(gatewayFeatureMinimum('cert_renewal'));
    // Task 6.8: it is released, so it is in the label and a linked gateway below 0.1.18 is
    // labelled `below_minimum`.
    expect(GATEWAY_LABEL_MINIMUMS.map((entry) => entry.feature)).toContain('cert_renewal');
    expect(gatewayVersionAtLeast('0.1.17', highestGatewayMinimum())).toBe(false);
    expect(gatewayVersionAtLeast('0.1.18', gatewayFeatureMinimum('cert_renewal'))).toBe(true);
  });

  it('message_list (M20 U6) and channel_definition (M20 U3a) are gateway-v0.1.21, released at M20 gate 1 and in the label', () => {
    expect(GATEWAY_FEATURE_MINIMUMS[7]).toEqual({ feature: 'message_list', version: '0.1.21' });
    expect(gatewayFeatureMinimum('message_list')).toBe('0.1.21');
    // M20 U3a: channel_definition ships in the same next release.
    expect(GATEWAY_FEATURE_MINIMUMS[8]).toEqual({
      feature: 'channel_definition',
      version: '0.1.21',
    });
    expect(gatewayFeatureMinimum('channel_definition')).toBe('0.1.21');
    expect(GATEWAY_FEATURE_MINIMUMS).toHaveLength(39);
    expect(GATEWAY_FEATURE_MINIMUMS[15]).toEqual({ feature: 'sealed_address', version: '0.1.28' });
    // Task 4.1 of m20-channel-definition-read: released, so both are in the label and a
    // linked gateway below 0.1.21 is labelled `below_minimum`. So is every feature since,
    // up to the last M20 gate.
    // The M27 gate of U6 gave the last placeholder, `lifetime_counters`, its number.
    // The M29 gate of C2 and C3a gave `cert_create` its number.
    // The M29 gate of C3c and C4 gave the last two placeholders, `cert_alias_facts` and
    // `cert_by_hand`, their number (gateway-v0.1.44; the M31 gate published 0.1.43 without
    // them). The M30 gate of L3, L4a and the change check gave `engine_database` and
    // `safe_view` theirs (gateway-v0.1.45). The M34 gate of T2 to T4 gave the last
    // placeholder, `connection_security_facts`, its number (gateway-v0.1.52; gateway-v0.1.51
    // was published without it).
    // The sync of M38 with gate B gave its two features their number (gateway-v0.1.57).
    for (const [at, feature] of [
      [33, 'ai_channel_changes'],
      [34, 'agent_code_view'],
    ] as const) {
      expect(GATEWAY_FEATURE_MINIMUMS[at]).toEqual({ feature, version: '0.1.57' });
      expect(GATEWAY_LABEL_MINIMUMS.map((entry) => entry.feature)).toContain(feature);
      expect(gatewayVersionAtLeast('0.1.56', gatewayFeatureMinimum(feature))).toBe(false);
      expect(gatewayVersionAtLeast('gateway-v0.1.57', gatewayFeatureMinimum(feature))).toBe(true);
    }
    // The M38 gate of C0 gave `connector_settings` its number (gateway-v0.1.55).
    // D-279: the script reader is not released, so no gateway is asked, neither 0.1.56 nor 0.1.57.
    expect(GATEWAY_FEATURES_NOT_RELEASED).toEqual(['code_uses', 'supporting_databases']);
    // The M40 gate gave its three features their number (gateway-v0.1.65). gateway-v0.1.64, the
    // release of D-292, holds none of them.
    for (const [at, feature] of [
      [36, 'engine_database_read_all'],
      [37, 'engine_database_disk'],
      [38, 'pruning_limit'],
    ] as const) {
      expect(GATEWAY_FEATURE_MINIMUMS[at]).toEqual({ feature, version: '0.1.65' });
      expect(GATEWAY_LABEL_MINIMUMS.map((entry) => entry.feature)).toContain(feature);
      expect(gatewayVersionAtLeast('0.1.64', gatewayFeatureMinimum(feature))).toBe(false);
      expect(gatewayVersionAtLeast('gateway-v0.1.65', gatewayFeatureMinimum(feature))).toBe(true);
    }
    expect(GATEWAY_FEATURE_MINIMUMS[32]).toEqual({ feature: 'code_uses', version: '999.0.0' });
    for (const version of ['0.1.56', '0.1.57']) {
      expect(gatewayVersionAtLeast(version, gatewayFeatureMinimum('code_uses'))).toBe(false);
    }
    // M30 L6 is switched off (supporting-databases-release.ts): no gateway is asked, 0.1.58,
    // which carries the code, neither.
    expect(GATEWAY_FEATURE_MINIMUMS[35]).toEqual({
      feature: 'supporting_databases',
      version: '999.0.0',
    });
    for (const version of ['0.1.57', '0.1.58']) {
      expect(gatewayVersionAtLeast(version, gatewayFeatureMinimum('supporting_databases'))).toBe(
        false,
      );
    }
    expect(highestGatewayMinimum()).toBe('0.1.65');
    expect(GATEWAY_FEATURE_MINIMUMS[29]).toEqual({
      feature: 'connector_settings',
      version: '0.1.55',
    });
    expect(gatewayVersionAtLeast('0.1.54', gatewayFeatureMinimum('connector_settings'))).toBe(
      false,
    );
    expect(
      gatewayVersionAtLeast('gateway-v0.1.55', gatewayFeatureMinimum('connector_settings')),
    ).toBe(true);
    // Gate B of M35 gave two of its features their number (gateway-v0.1.56).
    for (const [at, feature] of [
      [30, 'cert_public_export'],
      [31, 'connector_counters'],
    ] as const) {
      expect(GATEWAY_FEATURE_MINIMUMS[at]).toEqual({ feature, version: '0.1.56' });
      expect(gatewayVersionAtLeast('0.1.55', gatewayFeatureMinimum(feature))).toBe(false);
      expect(gatewayVersionAtLeast('gateway-v0.1.56', gatewayFeatureMinimum(feature))).toBe(true);
    }
    expect(GATEWAY_FEATURE_MINIMUMS[28]).toEqual({
      feature: 'connection_security_facts',
      version: '0.1.52',
    });
    expect(
      gatewayVersionAtLeast('gateway-v0.1.51', gatewayFeatureMinimum('connection_security_facts')),
    ).toBe(false);
    expect(
      gatewayVersionAtLeast('gateway-v0.1.52', gatewayFeatureMinimum('connection_security_facts')),
    ).toBe(true);
    expect(GATEWAY_FEATURE_MINIMUMS[23]).toEqual({
      feature: 'cert_alias_facts',
      version: '0.1.44',
    });
    expect(GATEWAY_FEATURE_MINIMUMS[24]).toEqual({ feature: 'cert_by_hand', version: '0.1.44' });
    for (const feature of ['cert_alias_facts', 'cert_by_hand'] as const) {
      expect(gatewayVersionAtLeast('0.1.43', gatewayFeatureMinimum(feature))).toBe(false);
      expect(gatewayVersionAtLeast('gateway-v0.1.44', gatewayFeatureMinimum(feature))).toBe(true);
    }
    expect(GATEWAY_FEATURE_MINIMUMS[25]).toEqual({
      feature: 'engine_database',
      version: '0.1.45',
    });
    expect(GATEWAY_FEATURE_MINIMUMS[26]).toEqual({ feature: 'safe_view', version: '0.1.45' });
    for (const feature of ['engine_database', 'safe_view'] as const) {
      expect(gatewayVersionAtLeast('0.1.44', gatewayFeatureMinimum(feature))).toBe(false);
      expect(gatewayVersionAtLeast('gateway-v0.1.45', gatewayFeatureMinimum(feature))).toBe(true);
    }
    // The M32 gate gave `engine_plugin` its number (gateway-v0.1.47).
    expect(GATEWAY_FEATURE_MINIMUMS[27]).toEqual({ feature: 'engine_plugin', version: '0.1.47' });
    // gateway-v0.1.46 is the M33 gate's release and holds no plugin code.
    expect(gatewayVersionAtLeast('0.1.46', gatewayFeatureMinimum('engine_plugin'))).toBe(false);
    expect(gatewayVersionAtLeast('gateway-v0.1.47', gatewayFeatureMinimum('engine_plugin'))).toBe(
      true,
    );
    // The M30 gate of L1 gave `agent_data_filter` its number.
    // Every feature but the two that are not released: no gateway gets a label for those.
    expect(GATEWAY_LABEL_MINIMUMS).toEqual(
      GATEWAY_FEATURE_MINIMUMS.filter(
        ({ feature }) => feature !== 'code_uses' && feature !== 'supporting_databases',
      ),
    );
    expect(highestGatewayMinimum()).toBe('0.1.65');
    expect(GATEWAY_FEATURE_MINIMUMS[21]).toEqual({
      feature: 'agent_data_filter',
      version: '0.1.41',
    });
    expect(gatewayVersionAtLeast('0.1.40', gatewayFeatureMinimum('agent_data_filter'))).toBe(false);
    expect(gatewayVersionAtLeast('0.1.41', gatewayFeatureMinimum('agent_data_filter'))).toBe(true);
    // The M29 gate of C3b gave the last placeholder, `cert_assign`, its number: it is in the label.
    expect(GATEWAY_FEATURE_MINIMUMS[22]).toEqual({ feature: 'cert_assign', version: '0.1.42' });
    expect(GATEWAY_LABEL_MINIMUMS.map((entry) => entry.feature)).toContain('cert_assign');
    expect(gatewayVersionAtLeast('0.1.41', gatewayFeatureMinimum('cert_assign'))).toBe(false);
    expect(gatewayVersionAtLeast('gateway-v0.1.42', gatewayFeatureMinimum('cert_assign'))).toBe(
      true,
    );
    expect(GATEWAY_FEATURE_MINIMUMS[20]).toEqual({ feature: 'cert_create', version: '0.1.40' });
    expect(gatewayVersionAtLeast('0.1.39', gatewayFeatureMinimum('cert_create'))).toBe(false);
    expect(gatewayVersionAtLeast('gateway-v0.1.40', gatewayFeatureMinimum('cert_create'))).toBe(
      true,
    );
    for (const placeholder of ['999.0.0', '99999.0.0']) {
      expect(GATEWAY_LABEL_MINIMUMS.map((entry): string => entry.version)).not.toContain(
        placeholder,
      );
    }
    expect(gatewayVersionAtLeast('0.1.20', gatewayFeatureMinimum('message_list'))).toBe(false);
    expect(gatewayVersionAtLeast('0.1.21', gatewayFeatureMinimum('message_list'))).toBe(true);
  });

  it('M27: deployment_facts is gateway-v0.1.18 and in the label; lifetime_counters is gateway-v0.1.34', () => {
    // Proved from the public release tags: gateway-v0.1.17 lacks the config key and the
    // tracker, gateway-v0.1.18 has both.
    expect(GATEWAY_FEATURE_MINIMUMS[18]).toEqual({
      feature: 'deployment_facts',
      version: '0.1.18',
    });
    expect(GATEWAY_LABEL_MINIMUMS.map((entry) => entry.feature)).toContain('deployment_facts');
    for (const version of ['0.1.6', '0.1.17', 'test-1', undefined]) {
      expect(gatewayVersionAtLeast(version, gatewayFeatureMinimum('deployment_facts'))).toBe(false);
    }
    for (const version of ['0.1.18', 'gateway-v0.1.18', '0.1.33']) {
      expect(gatewayVersionAtLeast(version, gatewayFeatureMinimum('deployment_facts'))).toBe(true);
    }
    // Proved from the public release tags: gateway-v0.1.33 lacks the key, gateway-v0.1.34 has it.
    expect(GATEWAY_FEATURE_MINIMUMS[19]).toEqual({
      feature: 'lifetime_counters',
      version: '0.1.34',
    });
    expect(GATEWAY_LABEL_MINIMUMS.map((entry) => entry.feature)).toContain('lifetime_counters');
    for (const version of ['0.1.18', '0.1.33', 'test-1', undefined]) {
      expect(gatewayVersionAtLeast(version, gatewayFeatureMinimum('lifetime_counters'))).toBe(
        false,
      );
    }
    for (const version of ['0.1.34', 'gateway-v0.1.34', '0.2.0']) {
      expect(gatewayVersionAtLeast(version, gatewayFeatureMinimum('lifetime_counters'))).toBe(true);
    }
    // The label's cut-off moves with it: since M30 L1 one below 0.1.41 is `below_minimum`, and
    // since M29 C3b one below 0.1.42, since M29 C3c and C4 one below 0.1.44, since M30 L3 and
    // L4a one below 0.1.45, since the M32 gate of the engine plugin one below 0.1.47, and since
    // the M34 gate of T2 to T4 one below 0.1.52.
    expect(highestGatewayMinimum()).toBe('0.1.65');
  });

  it('lifecycle_events (M20) is gateway-v0.1.23, released at M20 gate 2', () => {
    expect(GATEWAY_FEATURE_MINIMUMS[10]).toEqual({
      feature: 'lifecycle_events',
      version: '0.1.23',
    });
    // Task 7.1 of m20-engine-lifecycle: released, so a linked gateway below 0.1.23 is
    // labelled `below_minimum`, and the hub sends the switch to none of them.
    expect(GATEWAY_FEATURES_NOT_RELEASED).not.toContain('lifecycle_events');
    expect(GATEWAY_LABEL_MINIMUMS.map((entry) => entry.feature)).toContain('lifecycle_events');
    for (const version of ['0.1.21', '0.1.22', 'test-1', undefined]) {
      expect(gatewayVersionAtLeast(version, gatewayFeatureMinimum('lifecycle_events'))).toBe(false);
    }
    for (const version of ['0.1.23', 'gateway-v0.1.23', '0.2.0']) {
      expect(gatewayVersionAtLeast(version, gatewayFeatureMinimum('lifecycle_events'))).toBe(true);
    }
  });

  it.each([
    'message_content',
    'channel_save',
    'message_writes',
    'engine_tab_save',
    'channel_create',
  ] as const)('%s is gateway-v0.1.27, released at M20 gate 3 and in the label', (feature) => {
    expect(gatewayFeatureMinimum(feature)).toBe('0.1.27');
    expect(GATEWAY_LABEL_MINIMUMS.map((entry) => entry.feature)).toContain(feature);
    // 0.1.26 is released without them: a save sent there would not restore masked passwords.
    for (const version of ['0.1.21', '0.1.25', '0.1.26', 'test-1', undefined]) {
      expect(gatewayVersionAtLeast(version, gatewayFeatureMinimum(feature))).toBe(false);
    }
    for (const version of ['0.1.27', 'gateway-v0.1.27', '0.2.0']) {
      expect(gatewayVersionAtLeast(version, gatewayFeatureMinimum(feature))).toBe(true);
    }
  });

  it.each(['message_import', 'engine_alert_settings_save'] as const)(
    '%s is gateway-v0.1.31, released at the last M20 gate and in the label',
    (feature) => {
      expect(gatewayFeatureMinimum(feature)).toBe('0.1.31');
      expect(GATEWAY_LABEL_MINIMUMS.map((entry) => entry.feature)).toContain(feature);
      // 0.1.30 is the M25 release, without them: it does not know their commands.
      for (const version of [
        '0.1.27',
        '0.1.29',
        '0.1.30',
        'gateway-v0.1.30',
        'test-1',
        undefined,
      ]) {
        expect(gatewayVersionAtLeast(version, gatewayFeatureMinimum(feature))).toBe(false);
      }
      for (const version of ['0.1.31', 'gateway-v0.1.31', '0.2.0']) {
        expect(gatewayVersionAtLeast(version, gatewayFeatureMinimum(feature))).toBe(true);
      }
    },
  );

  it('sealed_address (M23) is gateway-v0.1.28, released at the M23 gate and in the label', () => {
    expect(GATEWAY_LABEL_MINIMUMS.map((entry) => entry.feature)).toContain('sealed_address');
    // 0.1.27 is released without it and would ignore the address inside a sealed login.
    for (const version of ['0.1.21', '0.1.27', 'gateway-v0.1.27', 'test-1', undefined]) {
      expect(gatewayVersionAtLeast(version, gatewayFeatureMinimum('sealed_address'))).toBe(false);
    }
    for (const version of ['0.1.28', 'gateway-v0.1.28', '0.2.0']) {
      expect(gatewayVersionAtLeast(version, gatewayFeatureMinimum('sealed_address'))).toBe(true);
    }
  });

  it('SYSTEM_ISSUER_MIN_GATEWAY_VERSION is read from the list', () => {
    expect(SYSTEM_ISSUER_MIN_GATEWAY_VERSION).toBe('0.1.6');
    expect(SYSTEM_ISSUER_MIN_GATEWAY_VERSION).toBe(gatewayFeatureMinimum('system_issuer'));
  });

  it('the highest minimum is by version, not by position', () => {
    expect(highestGatewayMinimum()).toBe('0.1.65');
    const of = (...versions: string[]) =>
      highestGatewayMinimum(versions.map((version, n) => ({ feature: `made_up_${n}`, version })));
    expect(of('0.1.6', '0.2.0', '0.1.10')).toBe('0.2.0');
    expect(of('0.1.9', '0.1.10')).toBe('0.1.10');
    expect(of('1.0.0', '0.9.9')).toBe('1.0.0');
    expect(() => highestGatewayMinimum([])).toThrow();
    expect(() => of('made-up')).toThrow();
  });
});

describe('gateway labels on the wire', () => {
  it('nine codes in the order of the label table, a title for each', () => {
    expect(GATEWAY_LABEL_CODES).toEqual([
      'enrollment_unused',
      'no_host_facts',
      'removed_from_host',
      'down_long',
      'cert_renewal_overdue',
      'cert_expired',
      'cert_recovered',
      'below_minimum',
      'auto_update_stopped',
    ]);
    expect(Object.keys(GATEWAY_LABEL_TITLES)).toEqual([...GATEWAY_LABEL_CODES]);
  });

  it('a label is strict: a code of the list, a time, a next step, safe to revoke', () => {
    const label = { code: 'down_long', since: T, nextStep: 'Made-up step.', safeToRevoke: false };
    expect(GatewayLabelSchema.safeParse(label).success).toBe(true);
    expect(GatewayLabelSchema.safeParse({ ...label, code: 'made_up' }).success).toBe(false);
    expect(GatewayLabelSchema.safeParse({ ...label, nextStep: '' }).success).toBe(false);
    expect(GatewayLabelSchema.safeParse({ ...label, extra: 1 }).success).toBe(false);
  });

  it('the longest enrollment code is one week, in one constant', () => {
    expect(ENROLLMENT_MAX_TTL_HOURS).toBe(168);
    const request = { facilityId: ID, name: 'Made-up gateway' };
    expect(EnrollGatewayRequestSchema.safeParse({ ...request, ttlHours: 168 }).success).toBe(true);
    expect(EnrollGatewayRequestSchema.safeParse({ ...request, ttlHours: 169 }).success).toBe(false);
  });

  it('fivo_list_gateways: facilityId and needsAttention; no field for a secret', () => {
    const input = AgentToolInputSchemas.fivo_list_gateways;
    expect(input.parse({})).toEqual({ limit: 50 });
    expect(input.safeParse({ facilityId: ID, needsAttention: true }).success).toBe(true);
    expect(input.safeParse({ needsAttention: 'yes' }).success).toBe(false);
    expect(input.safeParse({ gatewayId: ID }).success).toBe(false);
    const gateway = {
      id: ID,
      name: 'Made-up gateway',
      facilityId: ID,
      status: 'active',
      linkState: 'down',
      linkChangedAt: T,
      reportedVersion: '0.1.6',
      lastSeenAt: T,
      hostname: 'MADE-UP-HOST',
      addresses: ['192.0.2.1'],
      os: 'Made-up OS',
      seenFrom: '203.0.113.1',
      engineCount: 0,
      certExpiresAt: T,
      createdAt: T,
      labels: [],
    };
    const output = AgentToolOutputSchemas.fivo_list_gateways;
    const answer = {
      asOf: T,
      gateways: [gateway],
      autoUpdate: {
        enabled: false,
        targetVersion: null,
        stage: 'off',
        stoppedBecauseGatewayId: null,
      },
      nextCursor: null,
    };
    expect(output.safeParse(answer).success).toBe(true);
    for (const secret of ['certPem', 'certFingerprint', 'sealingPublicKey', 'tokenHash', 'notes']) {
      expect(
        output.safeParse({ ...answer, gateways: [{ ...gateway, [secret]: 'made-up' }] }).success,
        secret,
      ).toBe(false);
    }
  });
});

// M12 A2: the cut-off is the one number of the gateway_attention alert rule.
describe('the gateway_attention rule params', () => {
  it('is a kind, with downLongDays in whole days from 1 to 90, 7 when left out', async () => {
    const { ALERT_KINDS, AlertRuleParamsSchemas, GATEWAY_DOWN_LONG_DAYS } =
      await import('../src/index');
    expect(ALERT_KINDS).toContain('gateway_attention');
    const schema = AlertRuleParamsSchemas.gateway_attention;
    expect(GATEWAY_DOWN_LONG_DAYS).toBe(7);
    expect(schema.parse({})).toEqual({ downLongDays: 7 });
    for (const days of [1, 7, 90])
      expect(schema.parse({ downLongDays: days })).toEqual({ downLongDays: days });
    for (const bad of [0, 91, -1, 2.5, '7', null]) {
      expect(schema.safeParse({ downLongDays: bad }).success, String(bad)).toBe(false);
    }
    // Strict: no other key, so nothing but the number is ever stored.
    expect(schema.safeParse({ downLongDays: 7, forSeconds: 0 }).success).toBe(false);
  });
});
