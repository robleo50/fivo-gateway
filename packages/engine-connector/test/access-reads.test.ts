import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  accessReader,
  matchReadCall,
  readEngineUsers,
  readEventHead,
  readEventWindow,
  readPrunerSettings,
} from '../src/index';
import type { ReadLimits } from '../src/index';

// Made-up fixtures in the shape Mirth Connect 4.5.2 answers. The planted values must never
// come out of a read.
const PLANTED = ['planted@example.test', '555-0100-PLANTED', 'PLANTED-HASH', 'PLANTED-ATTRIBUTE'];
const USERS = {
  list: {
    user: [
      {
        id: 1,
        username: 'admin',
        email: 'planted@example.test',
        firstName: 'Ada',
        lastName: 'Min',
        organization: 'Made Up Lab',
        description: 'PLANTED-ATTRIBUTE',
        phoneNumber: '555-0100-PLANTED',
        industry: 'PLANTED-ATTRIBUTE',
        lastLogin: { time: 1_800_000_000_000, timezone: 'UTC' },
        passwordHash: 'PLANTED-HASH',
        strikeCount: 0,
      },
      { id: 2, username: 'svc.fivo', role: 'R'.repeat(80), lastLogin: null },
      { username: 'no id' },
    ],
  },
};
const event = (id: number, over: Record<string, unknown> = {}) => ({
  id,
  eventTime: { time: 1_800_000_000_000 + id, timezone: 'UTC' },
  level: 'INFORMATION',
  name: 'Login',
  attributes: { '@class': 'linked-hash-map', entry: [{ string: ['filter', 'PLANTED-ATTRIBUTE'] }] },
  outcome: 'SUCCESS',
  userId: 2,
  ipAddress: '203.0.113.5',
  serverId: 'srv',
  patientId: 'PLANTED-ATTRIBUTE',
  channelName: 'PLANTED-ATTRIBUTE',
  ...over,
});
const LIMITS = { maxAnswerBytes: 1_000_000, maxDefinitionBytes: 1_000_000 } as ReadLimits;

function transport(answers: (path: string, query: Record<string, string>) => unknown) {
  const calls: { path: string; query: Record<string, string> }[] = [];
  return {
    calls,
    call: (spec: { path: string; query?: Record<string, string> }) => {
      calls.push({ path: spec.path, query: spec.query ?? {} });
      const body = answers(spec.path, spec.query ?? {});
      return Promise.resolve(
        body === undefined
          ? { status: 404, body: '' }
          : { status: 200, body: JSON.stringify(body) },
      );
    },
  };
}

describe('access reads (M13 CC4)', () => {
  it('keeps six fields of a user and drops e-mail, phone and password data', async () => {
    const t = transport(() => USERS);
    const users = await readEngineUsers(accessReader(t, LIMITS));
    expect(users).toEqual([
      {
        mirth_user_id: 1,
        username: 'admin',
        first_name: 'Ada',
        last_name: 'Min',
        role_text: 'Made Up Lab',
        last_login_at: 1_800_000_000_000,
      },
      {
        mirth_user_id: 2,
        username: 'svc.fivo',
        first_name: null,
        last_name: null,
        role_text: 'R'.repeat(64),
        last_login_at: null,
      },
    ]);
    for (const planted of PLANTED) expect(JSON.stringify(users)).not.toContain(planted);
    expect(t.calls).toEqual([{ path: '/api/users', query: {} }]);
  });

  it('reads an id window of events without their attributes', async () => {
    const t = transport((_path, query) => ({
      list: {
        event: [
          event(12, {
            name: 'Get message content',
            channelId: 'AAAAAAAA-0000-4000-8000-000000000001',
          }),
          event(11, { outcome: 'FAILURE', userId: 0, ipAddress: 'not an ip' }),
          event(99),
        ].slice(0, Number(query.limit)),
      },
    }));
    const r = accessReader(t, LIMITS);
    const events = await readEventWindow(r, 11, 20);
    expect(events).toEqual([
      {
        id: 11,
        at: 1_800_000_000_011,
        level: 'information',
        name: 'Login',
        outcome: 'failure',
        user_id: 0,
        ip_address: null,
        channel_id: null,
      },
      {
        id: 12,
        at: 1_800_000_000_012,
        level: 'information',
        name: 'Get message content',
        outcome: 'success',
        user_id: 2,
        ip_address: '203.0.113.5',
        channel_id: 'aaaaaaaa-0000-4000-8000-000000000001',
      },
    ]);
    for (const planted of PLANTED) expect(JSON.stringify(events)).not.toContain(planted);
    expect(t.calls[0]).toEqual({
      path: '/api/events',
      query: { minEventId: '11', maxEventId: '20', limit: '10', offset: '0' },
    });
    expect(await readEventHead(r)).toBe(12);
    await expect(readEventWindow(r, 1, 501)).rejects.toThrow();
  });

  it('reads four pruner settings, one key per call, or null', async () => {
    const values: Record<string, string> = {
      enabled: 'true',
      pruneEvents: 'true',
      maxEventAge: '30',
      archiveEnabled: 'false',
    };
    const t = transport((_path, query) => ({
      properties: {
        property: [{ '@name': query.propertyKeys, $: values[query.propertyKeys as string] }],
      },
    }));
    expect(await readPrunerSettings(accessReader(t, LIMITS))).toEqual({
      enabled: true,
      prune_events: true,
      max_event_age_days: 30,
      archive_enabled: false,
    });
    expect(t.calls.map((c) => c.path)).toEqual(
      Array(4).fill('/api/extensions/Data%20Pruner/properties'),
    );
    expect(t.calls.map((c) => c.query.propertyKeys).sort()).toEqual(Object.keys(values).sort());
    expect(
      await readPrunerSettings(
        accessReader(
          transport(() => undefined),
          LIMITS,
        ),
      ),
    ).toBeNull();
  });
});

describe('the pruner settings in the shapes a 4.5.2 engine answers (M13 fix slice)', () => {
  const fixture = JSON.parse(
    readFileSync(new URL('./fixtures/reads-4.5.2/pruner-settings.json', import.meta.url), 'utf8'),
  ) as Record<string, Record<string, unknown>>;
  const read = (name: string) => {
    const t = transport((_path, query) => fixture[name]?.[query.propertyKeys as string]);
    return readPrunerSettings(accessReader(t, LIMITS));
  };

  it('reads a bare property whose value is a JSON boolean, and an empty setting as null', async () => {
    expect(await read('live')).toEqual({
      enabled: true,
      prune_events: false,
      max_event_age_days: null,
      archive_enabled: false,
    });
  });

  it('reads a number and booleans', async () => {
    expect(await read('pruning')).toEqual({
      enabled: true,
      prune_events: true,
      max_event_age_days: 30,
      archive_enabled: true,
    });
  });

  it('is null when the engine names no such setting', async () => {
    expect(await read('absent')).toBeNull();
  });

  it('keeps the settings when "enabled" is there with no value', async () => {
    const t = transport((_path, query) => ({
      properties: { property: { '@name': query.propertyKeys } },
    }));
    expect(await readPrunerSettings(accessReader(t, LIMITS))).toEqual({
      enabled: null,
      prune_events: null,
      max_event_age_days: null,
      archive_enabled: null,
    });
  });

  it('never returns a property it was not asked for', async () => {
    const t = transport(() => ({
      properties: {
        property: [
          { '@name': 'archiverOptions', $: 'PLANTED-ATTRIBUTE' },
          { '@name': 'enabled', $: 'true' },
        ],
      },
    }));
    const settings = await readPrunerSettings(accessReader(t, LIMITS));
    expect(settings?.enabled).toBe(true);
    expect(JSON.stringify(settings)).not.toContain('PLANTED');
  });
});

describe('access calls on the allow-list (M13 CC4)', () => {
  const get = (path: string, query?: Record<string, string>) =>
    matchReadCall({ method: 'GET', path, ...(query ? { query } : {}) })?.id;
  it('allows the three reads and nothing next to them', () => {
    expect(get('/api/users')).toBe('read-users');
    expect(get('/api/users/1')).toBeUndefined();
    expect(get('/api/users', { includePassword: 'true' })).toBeUndefined();
    expect(matchReadCall({ method: 'POST', path: '/api/users' })).toBeUndefined();
    expect(
      get('/api/events', { minEventId: '5', maxEventId: '504', offset: '0', limit: '500' }),
    ).toBe('read-events');
    expect(get('/api/events', { minEventId: '5', offset: '0', limit: '501' })).toBeUndefined();
    expect(get('/api/events', { attributeSearch: 'x', offset: '0', limit: '5' })).toBeUndefined();
    const pruner = '/api/extensions/Data%20Pruner/properties';
    expect(get(pruner, { propertyKeys: 'maxEventAge' })).toBe('read-pruner-settings');
    expect(get(pruner)).toBeUndefined();
    expect(get(pruner, { propertyKeys: 'archiverOptions' })).toBeUndefined();
    expect(get('/api/extensions/Other/properties', { propertyKeys: 'enabled' })).toBeUndefined();
  });
});
