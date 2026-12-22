import { describe, expect, it } from 'vitest';
import {
  accessActionOf,
  accessPassSchema,
  canonicalJson,
  configBodySchema,
  joinAccess,
  lifecycleKindOf,
  LIFECYCLE_NAME_FILTERS,
  splitAccess,
} from '../src/index';
import type { AccessPass } from '../src/index';

// M20 engine lifecycle (openspec change m20-engine-lifecycle): the three event names, the
// `lifecycle` list of the access pass and the config switch. Made-up values.

const pass: AccessPass = {
  engine_id: 'eng-1',
  taken_at: 1_766_000_000_000,
  complete: true,
  error_code: null,
  users: null,
  events: [],
  own_counts: [],
  pruner: null,
  cursor_sent: 10,
  cursor_reached: 20,
  head: 20,
};

describe('lifecycle event names', () => {
  it('maps the three names, in any case, and no other name', () => {
    expect(lifecycleKindOf('Server shutdown')).toBe('stopping');
    expect(lifecycleKindOf('Server startup')).toBe('starting');
    expect(lifecycleKindOf('Server startup complete')).toBe('started');
    expect(lifecycleKindOf(' SERVER STARTUP ')).toBe('starting');
    for (const name of ['Server', 'Server startup completed', 'Login', '', 'constructor']) {
      expect(lifecycleKindOf(name), name).toBeUndefined();
    }
  });

  it('leaves the access action of the three names as it was: other', () => {
    for (const name of ['Server shutdown', 'Server startup', 'Server startup complete']) {
      expect(accessActionOf(name, 'success')).toBe('other');
    }
  });

  it('the name filters are the two fixed values', () => {
    expect(LIFECYCLE_NAME_FILTERS).toEqual(['Server startup', 'Server shutdown']);
  });
});

describe('the lifecycle list of an access pass', () => {
  it('a pass without it is byte for byte what it was', () => {
    const parsed = accessPassSchema.parse(pass);
    expect(Object.keys(parsed)).not.toContain('lifecycle');
    expect(JSON.stringify(parsed)).toBe(JSON.stringify(pass));
    expect(joinAccess(splitAccess(pass, 1).map((frame) => frame.data))).toEqual(pass);
  });

  it('takes a kind, an event id and a time, also below the cursor, and one possible_restart', () => {
    const lifecycle: AccessPass['lifecycle'] = [
      { kind: 'stopping', event_id: 3, at: 1_765_000_000_000 },
      { kind: 'starting', event_id: 15, at: 1_765_999_000_000 },
      { kind: 'started', event_id: 16, at: 1_765_999_030_000 },
      { kind: 'possible_restart' },
    ];
    const full = { ...pass, lifecycle };
    expect(joinAccess(splitAccess(full, 2).map((frame) => frame.data))).toEqual(full);
  });

  it('refuses a name, an attribute, a user, an address, another kind or a second possible_restart', () => {
    const item = { kind: 'starting', event_id: 15, at: 1_765_999_000_000 };
    for (const bad of [
      { ...item, name: 'Server startup' },
      { ...item, attributes: {} },
      { ...item, user_id: 0 },
      { ...item, ip_address: '192.0.2.1' },
      { ...item, kind: 'version_changed' },
      { ...item, kind: 'restarted' },
      { ...item, event_id: 0 },
      { kind: 'starting', at: 1 },
      { kind: 'possible_restart', at: 1 },
      { kind: 'possible_restart', event_id: 4 },
    ]) {
      expect(
        accessPassSchema.safeParse({ ...pass, lifecycle: [bad] }).success,
        JSON.stringify(bad),
      ).toBe(false);
    }
    expect(
      accessPassSchema.safeParse({
        ...pass,
        lifecycle: [{ kind: 'possible_restart' }, { kind: 'possible_restart' }],
      }).success,
    ).toBe(false);
  });
});

describe('the config switch lifecycle_events', () => {
  const FINGERPRINT = Array.from({ length: 32 }, () => 'AB').join(':');
  const engine = {
    engine_id: 'eng-1',
    base_url: 'https://engine.example.invalid:8443',
    fingerprint: FINGERPRINT,
    server_id: 'made-up-server',
  };
  const body = (engines: unknown[]) => ({
    org_id: 'org-1',
    gateway_id: 'gw-1',
    seq: 7,
    issued_at: 1_765_000_000_000,
    engines,
  });

  it('is absent unless sent, so a config without it is what it was', () => {
    const parsed = configBodySchema.parse(body([engine]));
    expect(Object.keys(parsed.engines[0] ?? {})).not.toContain('lifecycle_events');
    expect(canonicalJson(parsed)).not.toContain('lifecycle');
  });

  it('is a boolean per engine', () => {
    const parsed = configBodySchema.parse(body([{ ...engine, lifecycle_events: true }]));
    expect(parsed.engines[0]?.lifecycle_events).toBe(true);
    expect(configBodySchema.safeParse(body([{ ...engine, lifecycle_events: 'yes' }])).success).toBe(
      false,
    );
  });
});
