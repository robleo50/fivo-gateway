/**
 * Connector contract tests. They run on the shapes recorded from the test Mirth 4.5.2
 * (test/fixtures/mirth-4.5.2), never on a live engine.
 */
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import {
  CHANNEL_STATES_SEEN,
  CONNECTOR_STATUSES_SEEN,
  channelStatisticsResponseSchema,
  channelStatusResponseSchema,
  channelStatusesResponseSchema,
  messageSearchResponseSchema,
  mirthList,
  normalizeMirthList,
  serverIdSchema,
  serverVersionSchema,
  systemStatsResponseSchema,
} from '../src';

const FIXTURES = path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures');
const LIVE = path.join(FIXTURES, 'mirth-4.5.2');
const DEV = path.join(FIXTURES, 'mirth-4.5.2-dev');

/** What the probe's recorder writes for every call. */
const recordSchema = z.strictObject({
  call: z.string(),
  allowListEntry: z.string(),
  method: z.enum(['GET', 'POST', 'DELETE']),
  path: z.string().startsWith('/api/'),
  query: z.record(z.string(), z.string()),
  status: z.number().int(),
  headers: z.record(z.string(), z.string()),
  timing: z.strictObject({ connectMs: z.number(), responseMs: z.number() }),
  bodyKind: z.enum(['json', 'text', 'empty']),
  shape: z.unknown(),
});
type FixtureRecord = z.infer<typeof recordSchema>;

function load(root: string, file: string): FixtureRecord {
  return recordSchema.parse(JSON.parse(readFileSync(path.join(root, file), 'utf8')));
}

function jsonFiles(root: string): string[] {
  return ['phase-a', 'phase-b'].flatMap((phase) =>
    readdirSync(path.join(root, phase))
      .filter((name) => name.endsWith('.json'))
      .sort()
      .map((name) => `${phase}/${name}`),
  );
}

function summary(phase: 'phase-a' | 'phase-b'): string {
  return readFileSync(path.join(LIVE, phase, 'summary.md'), 'utf8');
}

/** The answers Fivo relies on: fixture file -> the schema that must parse its shape. */
const CONTRACT: Record<string, z.ZodType> = {
  'phase-a/a02-server-id.json': serverIdSchema,
  'phase-a/a03-server-version.json': serverVersionSchema,
  'phase-a/a06-system-stats.json': systemStatsResponseSchema,
  'phase-a/a07-channel-statuses.json': channelStatusesResponseSchema,
  'phase-a/a08-channel-statistics.json': channelStatisticsResponseSchema,
  'phase-b/b02-server-id.json': serverIdSchema,
  'phase-b/b06-status-after-deploy.json': channelStatusResponseSchema,
  'phase-b/b08-status-after-pause.json': channelStatusResponseSchema,
  'phase-b/b10-status-after-resume.json': channelStatusResponseSchema,
  'phase-b/b12-status-after-stop.json': channelStatusResponseSchema,
  'phase-b/b14-status-after-start.json': channelStatusResponseSchema,
  'phase-b/b16-status-after-redeploy.json': channelStatusResponseSchema,
  'phase-b/b20-message-search.json': messageSearchResponseSchema,
};

/** Recorded, but Fivo does not parse the body: file -> the expected status and body kind. */
const RECORD_ONLY: Record<string, [status: number, bodyKind: FixtureRecord['bodyKind']]> = {
  'phase-a/a01-login.json': [200, 'json'],
  'phase-a/a04-server-about.json': [200, 'json'],
  'phase-a/a05-system-info.json': [200, 'json'],
  'phase-a/a09-logout.json': [204, 'empty'],
  'phase-b/b01-login.json': [200, 'json'],
  'phase-b/b03-channel-ids-before.json': [200, 'json'],
  'phase-b/b04-create-channel.json': [200, 'json'],
  'phase-b/b05-deploy.json': [204, 'empty'],
  'phase-b/b07-pause.json': [204, 'empty'],
  'phase-b/b09-resume.json': [204, 'empty'],
  'phase-b/b11-stop.json': [204, 'empty'],
  'phase-b/b13-start.json': [204, 'empty'],
  'phase-b/b15-redeploy.json': [204, 'empty'],
  'phase-b/b17-send-message-1.json': [201, 'json'],
  'phase-b/b18-send-message-2.json': [201, 'json'],
  'phase-b/b19-send-message-3.json': [201, 'json'],
  'phase-b/b21-undeploy.json': [204, 'empty'],
  'phase-b/b22-status-after-undeploy.json': [404, 'json'],
  'phase-b/b23-delete-channel.json': [204, 'empty'],
  'phase-b/b24-channel-ids-after.json': [200, 'json'],
  'phase-b/b25-logout.json': [204, 'empty'],
};

const FAKES: readonly unknown[] = ['string', 0, 0.5, false, null];

function realValues(value: unknown): unknown[] {
  if (Array.isArray(value)) return value.flatMap(realValues);
  if (typeof value === 'object' && value !== null) return Object.values(value).flatMap(realValues);
  return FAKES.includes(value) ? [] : [value];
}

describe('normalizeMirthList', () => {
  it('turns null and undefined into an empty array', () => {
    expect(normalizeMirthList(null)).toEqual([]);
    expect(normalizeMirthList(undefined)).toEqual([]);
  });

  it('wraps a bare item', () => {
    expect(normalizeMirthList({ id: 1 })).toEqual([{ id: 1 }]);
    expect(normalizeMirthList('one')).toEqual(['one']);
  });

  it('keeps an array, as a copy', () => {
    const input = [1, 2];
    const output = normalizeMirthList(input);
    expect(output).toEqual([1, 2]);
    expect(output).not.toBe(input);
    expect(normalizeMirthList([])).toEqual([]);
  });

  it('mirthList parses all three forms and still checks the items', () => {
    const list = mirthList(z.object({ id: z.number() }));
    expect(list.parse(null)).toEqual([]);
    expect(list.parse({ id: 1 })).toEqual([{ id: 1 }]);
    expect(list.parse([{ id: 1 }, { id: 2 }])).toEqual([{ id: 1 }, { id: 2 }]);
    expect(list.safeParse({ id: 'one' }).success).toBe(false);
    expect(list.safeParse([{ id: 1 }, { nope: true }]).success).toBe(false);
  });
});

describe('live fixtures from the test Mirth 4.5.2', () => {
  const files = jsonFiles(LIVE);

  it('every fixture is either under contract or listed as record-only', () => {
    expect(files).toHaveLength(34);
    expect([...Object.keys(CONTRACT), ...Object.keys(RECORD_ONLY)].sort()).toEqual(files);
  });

  it.each(files)('%s is a well-formed record that holds fake values only', (file) => {
    const record = load(LIVE, file);
    expect(`${file.split('/')[0]}/${record.call}.json`).toBe(file);
    expect(realValues(record.shape)).toEqual([]);
    expect(record.path).not.toMatch(/[0-9a-f]{8}-[0-9a-f]{4}-/i);
  });

  it.each(Object.entries(CONTRACT))('%s parses through its contract schema', (file, schema) => {
    const record = load(LIVE, file);
    expect(record.status).toBe(200);
    const parsed = schema.safeParse(record.shape);
    expect(parsed.error?.issues ?? []).toEqual([]);
  });

  it.each(Object.entries(RECORD_ONLY))('%s has the recorded status', (file, [status, kind]) => {
    const record = load(LIVE, file);
    expect(record.status).toBe(status);
    expect(record.bodyKind).toBe(kind);
    expect(record.shape === null).toBe(kind === 'empty');
  });

  it('server id and version are plain text, not JSON', () => {
    for (const file of ['phase-a/a02-server-id.json', 'phase-a/a03-server-version.json']) {
      const record = load(LIVE, file);
      expect(record.bodyKind).toBe('text');
      expect(record.headers['content-type']).toBe('text/plain');
    }
    expect(summary('phase-a')).toContain('- server version: 4.5.2');
  });

  it('quirk: a one-item list is the bare item (channel statuses and statistics)', () => {
    const statuses = load(LIVE, 'phase-a/a07-channel-statuses.json').shape as {
      list: { dashboardStatus: unknown };
    };
    const statistics = load(LIVE, 'phase-a/a08-channel-statistics.json').shape as {
      list: { channelStatistics: unknown };
    };
    expect(Array.isArray(statuses.list.dashboardStatus)).toBe(false);
    expect(Array.isArray(statistics.list.channelStatistics)).toBe(false);
    expect(channelStatusesResponseSchema.parse(statuses)).toHaveLength(1);
    expect(channelStatisticsResponseSchema.parse(statistics)).toHaveLength(1);
    expect(summary('phase-a')).toContain('- channel statuses returned: 1');
    expect(summary('phase-a')).toContain('- channel statistics returned: 1');
  });

  it('a channel status carries its state, statistics and connectors', () => {
    const [channel] = channelStatusesResponseSchema.parse(
      load(LIVE, 'phase-a/a07-channel-statuses.json').shape,
    );
    expect(channel).toBeDefined();
    expect(typeof channel?.state).toBe('string');
    expect(channel?.statistics[0]).toEqual({ status: 'string', count: 0 });
    expect(channel?.connectors.length).toBeGreaterThan(0);
    expect(typeof channel?.connectors[0]?.metaDataId).toBe('number');
    // The single-channel answer is the same object without the list wrapper.
    const single = channelStatusResponseSchema.parse(
      load(LIVE, 'phase-b/b06-status-after-deploy.json').shape,
    );
    expect(Object.keys(single).sort()).toEqual(Object.keys(channel ?? {}).sort());
  });

  it('quirk: an undeployed channel in the statuses list has no deployedDate', () => {
    // The poller asks with includeUndeployed=true. Mirth then lists an undeployed channel
    // with state UNDEPLOYED and no deployedDate; one such channel must not fail the poll.
    const deployed = (
      load(LIVE, 'phase-a/a07-channel-statuses.json').shape as {
        list: { dashboardStatus: Record<string, unknown> };
      }
    ).list.dashboardStatus;
    const undeployed: Record<string, unknown> = { ...deployed, state: 'UNDEPLOYED' };
    delete undeployed.deployedDate;
    const channels = channelStatusesResponseSchema.parse({
      list: { dashboardStatus: [deployed, undeployed] },
    });
    expect(channels.map((channel) => channel.state)).toEqual(['string', 'UNDEPLOYED']);
    expect(channels[1]?.deployedDate).toBeUndefined();
    expect(channels[0]?.deployedDate).toEqual({ time: 0, timezone: 'string' });
  });

  it('the states after each control step are the ones the run reported', () => {
    const text = summary('phase-b');
    const states = ['deploy', 'pause', 'resume', 'stop', 'start', 'redeploy'].map(
      (step) => new RegExp(`^- state after ${step}: ([A-Z]+) `, 'm').exec(text)?.[1],
    );
    expect(states).toEqual(['STARTED', 'PAUSED', 'STARTED', 'STOPPED', 'STARTED', 'STARTED']);
    expect([...new Set(states)].sort()).toEqual([...CHANNEL_STATES_SEEN].sort());
  });

  it('control calls answer 204 with no body', () => {
    const controls = ['b05-deploy', 'b07-pause', 'b09-resume', 'b11-stop', 'b13-start'];
    for (const call of [...controls, 'b15-redeploy', 'b21-undeploy']) {
      const record = load(LIVE, `phase-b/${call}.json`);
      expect(record.query).toEqual({ returnErrors: 'true' });
      expect([record.status, record.bodyKind, record.shape]).toEqual([204, 'empty', null]);
    }
  });

  it('quirk: pause, stop, redeploy and undeploy take hundreds of milliseconds', () => {
    const ms = (call: string): number => load(LIVE, `phase-b/${call}.json`).timing.responseMs;
    for (const call of ['b07-pause', 'b11-stop', 'b15-redeploy', 'b21-undeploy']) {
      expect(ms(call)).toBeGreaterThanOrEqual(300);
      expect(ms(call)).toBeLessThanOrEqual(650);
    }
    // Resume and start are quick, and so is every status read.
    expect(ms('b09-resume')).toBeLessThan(50);
    expect(ms('b13-start')).toBeLessThan(50);
  });

  it('quirk: the status of an undeployed channel is 404 with an error body', () => {
    const record = load(LIVE, 'phase-b/b22-status-after-undeploy.json');
    expect(record.status).toBe(404);
    expect(channelStatusResponseSchema.safeParse(record.shape).success).toBe(false);
    expect(Object.keys(record.shape as object).sort()).toEqual([
      'message',
      'servlet',
      'status',
      'url',
    ]);
  });

  describe('message search with content excluded', () => {
    const record = load(LIVE, 'phase-b/b20-message-search.json');
    const messages = messageSearchResponseSchema.parse(record.shape);
    const connectorMessages = messages.flatMap((message) => message.connectorMessages);
    const raw = JSON.stringify(record.shape);

    it('was asked without content', () => {
      expect(record.query).toEqual({ includeContent: 'false', offset: '0', limit: '20' });
    });

    it('quirk: a message sent without destinationMetaDataId stops at the source', () => {
      expect(load(LIVE, 'phase-b/b17-send-message-1.json').query).toEqual({});
      expect(load(LIVE, 'phase-b/b18-send-message-2.json').query).toEqual({
        destinationMetaDataId: '1',
      });
      // The recorder keeps one entry per distinct shape: one message with a single connector
      // message (source only, written as a bare item) and one with source and destination.
      expect(messages.map((message) => message.connectorMessages.length).sort()).toEqual([1, 2]);
      expect(summary('phase-b')).toContain(
        '- connector messages per message, newest first: 2, 2, 1',
      );
    });

    it('every connector message carries a status', () => {
      expect(connectorMessages).toHaveLength(3);
      for (const connectorMessage of connectorMessages) {
        expect(typeof connectorMessage.status).toBe('string');
      }
      expect(summary('phase-b')).toContain(
        `- connector statuses present: yes (5 of 5 connector messages; values seen: ${CONNECTOR_STATUSES_SEEN.join(', ')})`,
      );
    });

    it('the metadata map field is present and null every time', () => {
      expect(raw.match(/"metaDataMap":null/g)).toHaveLength(3);
      expect(raw.match(/"metaDataMap"/g)).toHaveLength(3);
      for (const connectorMessage of connectorMessages) {
        expect('metaDataMap' in connectorMessage).toBe(true);
        expect(connectorMessage.metaDataMap).toBeNull();
      }
      expect(summary('phase-b')).toContain(
        '- metadata map present: field in 5 of 5 connector messages, filled (not null) in 0',
      );
    });

    it('no message content came back', () => {
      for (const field of ['raw', 'transformed', 'encoded', 'sent', 'response', 'processedRaw']) {
        expect(raw).not.toContain(`"${field}":`);
      }
      expect(summary('phase-b')).toContain('- message content present although excluded: no');
    });

    it('only the destination connector message has a send date', () => {
      expect(connectorMessages.filter((cm) => cm.sendDate !== undefined)).toHaveLength(1);
    });
  });

  it('the probe channel was removed at the end', () => {
    expect(load(LIVE, 'phase-b/b23-delete-channel.json').status).toBe(204);
    expect(summary('phase-b')).toContain('- probe channel removed: its id is no longer listed');
  });
});

describe('local factory container fixtures (empty engine)', () => {
  it('quirk: an empty list is null, and parses to an empty array', () => {
    const statuses = load(DEV, 'phase-a/a07-channel-statuses.json').shape;
    const statistics = load(DEV, 'phase-a/a08-channel-statistics.json').shape;
    expect(statuses).toEqual({ list: null });
    expect(statistics).toEqual({ list: null });
    expect(channelStatusesResponseSchema.parse(statuses)).toEqual([]);
    expect(channelStatisticsResponseSchema.parse(statistics)).toEqual([]);
  });

  it('answers the same shapes as the test Mirth apart from the channel lists and cpu type', () => {
    const differing = jsonFiles(LIVE).filter(
      (file) =>
        JSON.stringify({ ...load(LIVE, file), timing: null }) !==
        JSON.stringify({ ...load(DEV, file), timing: null }),
    );
    expect(differing).toEqual([
      'phase-a/a06-system-stats.json',
      'phase-a/a07-channel-statuses.json',
      'phase-a/a08-channel-statistics.json',
      'phase-b/b03-channel-ids-before.json',
      'phase-b/b24-channel-ids-after.json',
    ]);
    expect(
      systemStatsResponseSchema.safeParse(load(DEV, 'phase-a/a06-system-stats.json').shape).success,
    ).toBe(true);
  });
});
