import { afterEach, describe, expect, it } from 'vitest';
import {
  EngineCallError,
  EngineSession,
  channelModifiedTimesOf,
  channelRevisionOf,
  channelStatusResponseSchema,
  channelStatusesResponseSchema,
} from '../src/index';
import { FakeEngine } from './helpers/fake-engine';

// M17 F1 (gateway-deployment-facts, task 1.2): `codeTemplatesChanged` read from the status,
// and the two session calls of the gateway's deployment tracker. Made-up data only.

const CHANNEL = '11111111-2222-4333-8444-555555555555';
const OTHER = '99999999-2222-4333-8444-555555555555';
const PLANTED = 'FAKE-m17f1-connector-secret';

const stats = {
  entry: [{ 'com.mirth.connect.donkey.model.message.Status': 'RECEIVED', long: 3 }],
};
const status = (extra: Record<string, unknown>) => ({
  channelId: CHANNEL,
  name: 'Made-up feed',
  state: 'STARTED',
  statistics: stats,
  lifetimeStatistics: stats,
  queueEnabled: false,
  queued: 0,
  waitForPrevious: false,
  statusType: 'CHANNEL',
  deployedRevisionDelta: 2,
  deployedDate: { time: 1_765_800_000_000, timezone: 'America/New_York' },
  childStatuses: null,
  ...extra,
});

describe('the channel status', () => {
  it('reads codeTemplatesChanged as an optional boolean, with the date and the delta', () => {
    const one = (extra: Record<string, unknown>) =>
      channelStatusResponseSchema.parse({ dashboardStatus: status(extra) });
    expect(one({ codeTemplatesChanged: true })).toMatchObject({
      codeTemplatesChanged: true,
      deployedRevisionDelta: 2,
      deployedDate: { time: 1_765_800_000_000 },
    });
    expect(one({ codeTemplatesChanged: false }).codeTemplatesChanged).toBe(false);
    // Absent: an engine that does not send it. The status still parses.
    expect(one({}).codeTemplatesChanged).toBeUndefined();
    expect(Object.keys(one({}))).not.toContain('codeTemplatesChanged');
  });

  it('never refuses a status over that field: anything that is not a boolean reads as absent', () => {
    for (const odd of ['true', 1, null, { boolean: true }]) {
      const parsed = channelStatusesResponseSchema.parse({
        list: { dashboardStatus: [status({ codeTemplatesChanged: odd }), status({})] },
      });
      expect(parsed).toHaveLength(2);
      expect(parsed[0]?.codeTemplatesChanged).toBeUndefined();
    }
  });
});

describe('the parsers', () => {
  it('channelRevisionOf gives the saved revision and nothing else', () => {
    expect(channelRevisionOf({ channel: { id: CHANNEL, revision: 7, name: PLANTED } })).toBe(7);
    expect(channelRevisionOf({ id: CHANNEL, revision: '12' })).toBe(12);
    expect(channelRevisionOf({ channel: { id: CHANNEL } })).toBeUndefined();
    expect(channelRevisionOf({ channel: { revision: -1 } })).toBeUndefined();
    expect(channelRevisionOf(null)).toBeUndefined();
  });

  it('channelModifiedTimesOf gives ids and times only', () => {
    const body = {
      map: {
        entry: [
          {
            string: CHANNEL,
            channelMetadata: { enabled: true, lastModified: { time: 5, timezone: 'Made/Up' } },
          },
          { channelMetadata: { lastModified: { time: 9, timezone: 'Made/Up' } }, string: OTHER },
          { string: 'not-a-channel-id', channelMetadata: { lastModified: { time: 1 } } },
        ],
      },
    };
    expect([...channelModifiedTimesOf(body)]).toEqual([
      [CHANNEL, 5],
      [OTHER, 9],
    ]);
    expect(
      channelModifiedTimesOf({ map: { entry: { string: CHANNEL, channelMetadata: {} } } }),
    ).toEqual(new Map([[CHANNEL, null]]));
    expect(channelModifiedTimesOf(null).size).toBe(0);
  });
});

describe('the session calls of the deployment tracker', () => {
  let engine: FakeEngine;
  afterEach(async () => {
    await (engine as FakeEngine | undefined)?.close();
  });
  const session = (): EngineSession =>
    new EngineSession({
      baseUrl: engine.url,
      fingerprint: engine.fingerprint,
      serverId: engine.serverId,
      credentials: () => Promise.resolve({ username: engine.user, password: engine.password }),
    });

  it('channelRevision: one GET of the definition through the allow-list, the number and nothing else', async () => {
    engine = await FakeEngine.start({ [CHANNEL]: 'Made-up feed' });
    engine.definitions.set(CHANNEL, {
      revision: 7,
      body: { name: 'Made-up feed', sourceConnector: { properties: { password: PLANTED } } },
    });
    const s = session();
    const from = engine.requests.length;
    expect(await s.channelRevision(CHANNEL, 1_000_000)).toBe(7);
    expect(engine.requests.slice(from).filter((r) => r.path !== '/api/server/id')).toEqual([
      { method: 'POST', path: '/api/users/_login' },
      { method: 'GET', path: `/api/channels/${CHANNEL}` },
    ]);
    // A channel the engine does not have: undefined, not an error.
    expect(await s.channelRevision(OTHER, 1_000_000)).toBeUndefined();
    // An answer above the limit, an engine in trouble: fixed codes, never engine text.
    await expect(s.channelRevision(CHANNEL, 10)).rejects.toMatchObject({ code: 'bad_answer' });
    engine.getStatus = 500;
    const failed = await s.channelRevision(CHANNEL, 1_000_000).catch((error: unknown) => error);
    expect(failed).toBeInstanceOf(EngineCallError);
    expect((failed as EngineCallError).code).toBe('unexpected_status');
    expect(String((failed as Error).message)).not.toContain(PLANTED);
    await s.logout();
  });

  it('channelModifiedTimes: one light GET, a map of ids to times; a failure is a fixed code', async () => {
    engine = await FakeEngine.start({ [CHANNEL]: 'Made-up feed' });
    engine.extensionGets.set('/api/server/channelMetadata', {
      map: {
        entry: {
          string: CHANNEL,
          channelMetadata: { lastModified: { time: 1_765_800_000_000, timezone: 'Made/Up' } },
        },
      },
    });
    const s = session();
    const from = engine.requests.length;
    expect([...(await s.channelModifiedTimes())]).toEqual([[CHANNEL, 1_765_800_000_000]]);
    expect(
      engine.requests.slice(from).filter((r) => r.method === 'GET' && r.path !== '/api/server/id'),
    ).toEqual([{ method: 'GET', path: '/api/server/channelMetadata' }]);
    engine.extensionGets.delete('/api/server/channelMetadata');
    await expect(s.channelModifiedTimes()).rejects.toMatchObject({ code: 'unexpected_status' });
    await s.logout();
  });
});
