import { describe, expect, it } from 'vitest';
import { ChannelCreateError, RuntimeAllowList, runChannelCreate } from '../src/index';
import type { RequestSpec } from '../src/index';
import { channelAnswer } from './helpers/definition-xml';

// M20 U5c: a person's create of a channel. Every name, id and secret here is made up.

const NEW = '0a000000-0000-4000-8000-0000000000c1';
const SOURCE = '0a000000-0000-4000-8000-0000000000c2';
const MASK = '__FIVO_MASKED__';
const SECRET = 'Fake-Source-Pw-9917';
const LIMITS = { maxDefinitionBytes: 1_000_000 };
type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

const channel = (
  over: Json = {},
  password = 'Fake-Typed-Pw-1',
  host = 'https://a.example.test',
) => ({
  id: NEW,
  name: 'Made-up created',
  revision: 0,
  sourceConnector: {
    metaDataId: 0,
    name: 'Source',
    transportName: 'Channel Reader',
    properties: {},
  },
  destinationConnectors: {
    connector: [
      {
        metaDataId: 1,
        name: 'Out',
        transportName: 'HTTP Sender',
        properties: { host, password },
      },
    ],
  },
  properties: { initialState: 'STOPPED' },
  exportData: { metadata: { enabled: false } },
  ...over,
});
const text = (value: Json) => JSON.stringify({ channel: value });

function fake(
  over: {
    names?: [string, string][];
    source?: Json;
    unknown?: { status: number; body: string };
    post?: { status: number; body: string } | 'lost';
    stored?: string | 'none';
  } = {},
) {
  const calls: RequestSpec[] = [];
  return {
    calls,
    call: (request: RequestSpec) => {
      new RuntimeAllowList().check(request);
      const posted = calls.some((c) => c.method === 'POST');
      calls.push(request);
      if (request.path === '/api/channels/idsAndNames') {
        const entry = (over.names ?? []).map((pair) => ({ string: pair }));
        return Promise.resolve({ status: 200, body: JSON.stringify({ map: { entry } }) });
      }
      if (request.method === 'POST') {
        if (over.post === 'lost') return Promise.reject(new Error('made-up cut'));
        return Promise.resolve(over.post ?? { status: 200, body: '{"boolean":true}' });
      }
      if (request.path.endsWith(SOURCE)) {
        return Promise.resolve({ status: 200, body: channelAnswer(text(over.source ?? {})) });
      }
      if (posted && over.stored !== 'none') {
        const sent = calls.find((c) => c.method === 'POST')?.body?.text ?? '';
        return Promise.resolve({ status: 200, body: over.stored ?? sent });
      }
      return Promise.resolve(over.unknown ?? { status: 404, body: '' });
    },
  };
}
const run = (
  t: ReturnType<typeof fake>,
  definition: string,
  restoreFrom?: { channelId: string; expectedRevision: number },
) =>
  runChannelCreate(
    t as never,
    { channelId: NEW, name: 'Made-up created', definition, restoreFrom },
    LIMITS,
  );
const codeOf = async (promise: Promise<unknown>): Promise<string> => {
  const error = await promise.catch((e: unknown) => e);
  expect(error).toBeInstanceOf(ChannelCreateError);
  expect((error as Error).message).not.toContain(SECRET);
  return (error as ChannelCreateError).code;
};
const posts = (t: ReturnType<typeof fake>) => t.calls.filter((c) => c.method === 'POST');

describe('runChannelCreate', () => {
  it('asks for the names, then the new id, posts once and reads back; nothing is deployed', async () => {
    for (const unknown of [
      { status: 404, body: '' },
      // A real 4.5.2.
      { status: 204, body: '' },
    ]) {
      const t = fake({ names: [[SOURCE, 'Another channel']], unknown });
      await expect(run(t, text(channel()))).resolves.toEqual({ enabled: false, filled: 0 });
      expect(t.calls.map((c) => `${c.method} ${c.path}`)).toEqual([
        'GET /api/channels/idsAndNames',
        `GET /api/channels/${NEW}`,
        'POST /api/channels',
        `GET /api/channels/${NEW}`,
      ]);
      expect(posts(t)[0]?.query).toBeUndefined();
      expect(posts(t)[0]?.body?.kind).toBe('channel-xml');
    }
  });

  it('refuses a name (any case) or an id the engine has, and posts nothing', async () => {
    const name = fake({ names: [[SOURCE, 'MADE-UP CREATED']] });
    expect(await codeOf(run(name, text(channel())))).toBe('name_exists');
    const id = fake({ names: [[NEW.toUpperCase(), 'Another']] });
    expect(await codeOf(run(id, text(channel())))).toBe('channel_exists');
    const there = fake({ unknown: { status: 500, body: '' } });
    expect(await codeOf(run(there, text(channel())))).toBe('channel_exists');
    for (const t of [name, id, there]) expect(posts(t)).toEqual([]);
  });

  it('makes no call for a definition that is not disabled and stopped, of another id or name, or masked', async () => {
    for (const [value, code] of [
      [channel({ properties: { initialState: 'STARTED' } }), 'bad_definition'],
      [channel({ exportData: { metadata: { enabled: true } } }), 'bad_definition'],
      [channel({ exportData: undefined }), 'bad_definition'],
      [channel({ id: SOURCE }), 'bad_definition'],
      [channel({ name: 'Another name' }), 'bad_definition'],
      [channel({}, MASK), 'mask_without_source'],
    ] as const) {
      const t = fake();
      expect(await codeOf(run(t, text(value)))).toBe(code);
      expect(t.calls).toEqual([]);
    }
  });

  const from = { channelId: SOURCE, expectedRevision: 4 };
  const source = (host?: string) =>
    channel({ id: SOURCE, name: 'Made-up source', revision: 4 }, SECRET, host);

  it('fills a clone’s masked values from the source and never writes the mask word', async () => {
    const t = fake({ source: source() });
    await expect(run(t, text(channel({}, MASK)), from)).resolves.toEqual({
      enabled: false,
      filled: 1,
    });
    const sent = posts(t)[0]?.body?.text ?? '';
    expect(sent).toContain(SECRET);
    expect(sent).not.toContain(MASK);
    expect(sent).toContain(NEW);
  });

  it('refuses a clone of a source that moved, a mask with no source field, and a changed address', async () => {
    for (const [definition, restore, code] of [
      [channel({}, MASK), { ...from, expectedRevision: 3 }, 'source_moved'],
      [channel({ description: MASK }, 'x'), from, 'mask_without_source'],
      [channel({}, MASK, 'https://b.example.test'), from, 'secret_destination_changed'],
    ] as const) {
      const t = fake({ source: source() });
      expect(await codeOf(run(t, text(definition), restore))).toBe(code);
      expect(posts(t)).toEqual([]);
    }
  });

  it('after the POST: not taken, lost, or different, and never a second POST', async () => {
    for (const [over, code] of [
      [{ post: { status: 200, body: '{"boolean":false}' } }, 'import_not_taken'],
      [{ post: { status: 500, body: 'made-up' }, stored: 'none' }, 'import_not_taken'],
      [{ post: 'lost' }, 'create_unverified'],
      [{ stored: channelAnswer(text(channel({ description: 'other' }))) }, 'stored_differs'],
    ] as const) {
      const t = fake(over as never);
      expect(await codeOf(run(t, text(channel())))).toBe(code);
      expect(posts(t)).toHaveLength(1);
    }
  });
});
