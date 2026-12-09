import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  AllowList,
  AllowListError,
  ForeignChannelError,
  MirthClient,
  allowedCalls,
  probeChannelXml,
} from '../src';
import type { RequestSpec } from '../src';
import { FakeMirth } from './helpers/fake-mirth';

const PROBE = '11111111-2222-4333-8444-555555555555';
const FOREIGN = '99999999-8888-4777-8666-555555555555';
const text = (value: string) => ({ kind: 'message-text', text: value }) as const;

describe('phase A allow-list', () => {
  const list = new AllowList('a');

  it('allows only GET, apart from login and logout', () => {
    const others = allowedCalls('a').filter((call) => call.method !== 'GET');
    expect(others.map((call) => call.id).sort()).toEqual(['login', 'logout']);
  });

  it('allows the listed reads', () => {
    for (const path of ['/api/server/version', '/api/server/about', '/api/system/info']) {
      expect(list.check({ method: 'GET', path }).path).toBe(path);
    }
    const statuses = { method: 'GET', path: '/api/channels/statuses' } as const;
    expect(list.check({ ...statuses, query: { includeUndeployed: 'true' } }).id).toBe(
      'channel-statuses',
    );
  });

  it.each<RequestSpec>([
    { method: 'POST', path: '/api/channels', body: { kind: 'channel-xml', text: '<channel/>' } },
    { method: 'POST', path: '/api/channels/_redeployAll' },
    { method: 'POST', path: '/api/channels/_deploy' },
    { method: 'DELETE', path: '/api/channels' },
    { method: 'PUT', path: '/api/server/configuration' },
    { method: 'POST', path: '/api/server/version' },
    { method: 'GET', path: '/api/channels' },
    { method: 'GET', path: '/api/channels/idsAndNames' },
    { method: 'GET', path: '/api/users' },
    { method: 'GET', path: '/api/server/configuration' },
    { method: 'GET', path: '/api/server/version/' },
    { method: 'GET', path: '/api/server/../users' },
    { method: 'GET', path: '/api/server/version', query: { extra: '1' } },
    { method: 'GET', path: '/api/channels/statuses' },
    { method: 'GET', path: '/api/server/version', body: text('x') },
  ])('refuses $method $path', (request) => {
    expect(() => list.check(request)).toThrow(AllowListError);
  });

  it('refuses any request that names a channel id', () => {
    expect(() => list.check({ method: 'GET', path: `/api/channels/${PROBE}/status` })).toThrow(
      ForeignChannelError,
    );
    expect(() =>
      list.check({
        method: 'GET',
        path: '/api/channels/statuses',
        query: { includeUndeployed: 'true', channelId: PROBE },
      }),
    ).toThrow(ForeignChannelError);
  });

  it('has no probe channel', () => {
    expect(() => new AllowList('a').bindProbeChannel(PROBE)).toThrow();
  });
});

describe('phase B allow-list', () => {
  const list = new AllowList('b');
  list.bindProbeChannel(PROBE);
  const channel = `/api/channels/${PROBE}`;

  it('allows the control calls on the probe channel', () => {
    for (const action of ['_deploy', '_pause', '_resume', '_stop', '_start', '_undeploy']) {
      const request = { method: 'POST', path: `${channel}/${action}` } as const;
      expect(list.check({ ...request, query: { returnErrors: 'true' } }).method).toBe('POST');
    }
    expect(list.check({ method: 'GET', path: `${channel}/status` }).id).toBe('channel-status');
    expect(list.check({ method: 'DELETE', path: channel }).id).toBe('delete-channel');
    expect(
      list.check({
        method: 'POST',
        path: '/api/channels',
        body: { kind: 'channel-xml', text: probeChannelXml(PROBE) },
      }).id,
    ).toBe('create-channel');
  });

  it.each<RequestSpec>([
    { method: 'GET', path: `/api/channels/${FOREIGN}/status` },
    { method: 'DELETE', path: `/api/channels/${FOREIGN}` },
    { method: 'POST', path: `/api/channels/${FOREIGN}/_stop`, query: { returnErrors: 'true' } },
    { method: 'POST', path: `/api/channels/${FOREIGN}/messages`, body: text('made up') },
    { method: 'GET', path: `/api/channels/${FOREIGN.toUpperCase()}/messages` },
    { method: 'DELETE', path: '/api/channels', query: { channelId: FOREIGN } },
    { method: 'DELETE', path: channel, query: { channelId: FOREIGN } },
    { method: 'POST', path: `${channel}/messages`, body: text(`made up ${FOREIGN}`) },
    {
      method: 'POST',
      path: '/api/channels',
      body: { kind: 'channel-xml', text: probeChannelXml(FOREIGN) },
    },
  ])('refuses a request naming a foreign channel id: $method $path', (request) => {
    expect(() => list.check(request)).toThrow(ForeignChannelError);
  });

  it.each<RequestSpec>([
    { method: 'POST', path: '/api/channels/_redeployAll' },
    { method: 'POST', path: '/api/channels/_undeploy' },
    { method: 'POST', path: '/api/channels/_removeChannels' },
    { method: 'DELETE', path: '/api/channels' },
    { method: 'DELETE', path: '/api/channels/_removeAllMessages' },
    { method: 'DELETE', path: `${channel}/messages` },
    { method: 'PUT', path: channel },
    { method: 'GET', path: channel },
    { method: 'GET', path: '/api/channels' },
    { method: 'POST', path: `${channel}/_halt` },
    { method: 'POST', path: `${channel}/_deploy` },
    { method: 'POST', path: `${channel}/messages/_search` },
    { method: 'GET', path: `${channel}/messages` },
    {
      method: 'GET',
      path: `${channel}/messages`,
      query: { includeContent: 'true', offset: '0', limit: '20' },
    },
    { method: 'GET', path: '/api/server/about' },
    { method: 'GET', path: '/api/users' },
  ])('refuses $method $path', (request) => {
    expect(() => list.check(request)).toThrow(AllowListError);
  });

  it('refuses every channel call until the probe channel is set, and sets it only once', () => {
    const unbound = new AllowList('b');
    expect(() => unbound.check({ method: 'GET', path: `${channel}/status` })).toThrow(
      ForeignChannelError,
    );
    expect(() => unbound.check({ method: 'DELETE', path: '/api/channels/{channelId}' })).toThrow(
      AllowListError,
    );
    unbound.bindProbeChannel(PROBE);
    expect(() => unbound.bindProbeChannel(FOREIGN)).toThrow();
    expect(() => new AllowList('b').bindProbeChannel('not-a-uuid')).toThrow();
  });
});

describe('the client checks the allow-list before it connects', () => {
  let fake: FakeMirth;
  beforeAll(async () => {
    fake = await FakeMirth.start({ channels: { [FOREIGN]: 'made-up existing channel' } });
  });
  afterAll(() => fake.close());

  it('sends nothing for a refused request, in either phase', async () => {
    const phaseA = new MirthClient({
      target: fake.url,
      fingerprint: fake.fingerprint,
      allowList: new AllowList('a'),
    });
    const listB = new AllowList('b');
    listB.bindProbeChannel(PROBE);
    const phaseB = new MirthClient({
      target: fake.url,
      fingerprint: fake.fingerprint,
      allowList: listB,
    });
    await expect(
      phaseA.request({ method: 'POST', path: '/api/channels/_redeployAll' }),
    ).rejects.toBeInstanceOf(AllowListError);
    await expect(
      phaseB.request({ method: 'DELETE', path: `/api/channels/${FOREIGN}` }),
    ).rejects.toBeInstanceOf(ForeignChannelError);
    await expect(
      phaseB.request({ method: 'GET', path: '/api/server/about' }),
    ).rejects.toBeInstanceOf(AllowListError);
    expect(fake.tlsConnections).toBe(0);
    expect(fake.requests).toHaveLength(0);
    expect(fake.channels.has(FOREIGN)).toBe(true);
  });
});
