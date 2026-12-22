import { describe, expect, it } from 'vitest';
import {
  ImportError,
  RuntimeAllowList,
  RuntimeAllowListError,
  readChannelDefinition,
  runChannelImport,
} from '../src/index';
import type { RequestSpec } from '../src/index';
import { noSuchChannel } from '../src/import';
import { definitionXmlToJson } from '../src/reads/definition-xml';
import { channelAnswer } from './helpers/definition-xml';

// M10 AC6b2b: an agent's import of a new channel. Every name, id and script here is made up.

const ID = '0a000000-0000-4000-8000-0000000000a1';
const OTHER = '0a000000-0000-4000-8000-0000000000a2';
const MARKER = 'PLANTED_MARKER_7c1e';

const channel = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  id: ID,
  name: 'Made-up import',
  revision: 0,
  deployScript: `return '${MARKER}';`,
  preprocessingScript: 'return message;',
  sourceConnector: {
    metaDataId: 0,
    name: 'Source',
    properties: { script: 'var a = 1;' },
    filter: { elements: [{ sequenceNumber: 0, name: 'rule', script: 'return true;' }] },
    transformer: {
      elements: [
        { sequenceNumber: 0, name: 'mapper', variable: 'x', mapping: 'msg' },
        { sequenceNumber: 1, name: 'step', script: 'var b = 2;' },
      ],
    },
  },
  destinationConnectors: {
    connector: [
      {
        metaDataId: 1,
        name: 'Out',
        properties: {},
        transformer: { elements: [{ sequenceNumber: 0, name: 'd', script: 'var c = 3;' }] },
      },
    ],
  },
  ...over,
});
const text = (over: Record<string, unknown> = {}): string =>
  JSON.stringify({ channel: channel(over) });

describe('readChannelDefinition', () => {
  it('reads the id and every script, addressed as read.channel_code addresses code', () => {
    const facts = readChannelDefinition(text());
    expect(facts.problem).toBeUndefined();
    expect(facts.id).toBe(ID);
    expect(facts.pieces.map((p) => `${p.script}:${p.metaDataId ?? ''}:${p.step ?? ''}`)).toEqual([
      'deploy::',
      'preprocessor::',
      'connector_script:0:',
      'filter_rule:0:0',
      // The mapper-style step at 0 holds no script of its own.
      'transformer_step:0:1',
      'transformer_step:1:0',
    ]);
    // The bare channel object (no wrapper) reads the same.
    expect(readChannelDefinition(JSON.stringify(channel())).id).toBe(ID);
  });

  it('names the first problem with a fixed code and never throws', () => {
    expect(readChannelDefinition('{nope').problem).toBe('not_json');
    expect(readChannelDefinition('[1]').problem).toBe('not_json');
    expect(readChannelDefinition('{"list":{}}').problem).toBe('not_a_channel');
    expect(readChannelDefinition(text({ id: 'abc' })).problem).toBe('channel_id_missing');
    expect(readChannelDefinition(text({ id: undefined })).problem).toBe('channel_id_missing');
    expect(readChannelDefinition(text({ name: '  ' })).problem).toBe('channel_name_missing');
  });
});

describe('runChannelImport', () => {
  function transport(get: number, post: { status: number; body: string }) {
    const calls: RequestSpec[] = [];
    return {
      calls,
      call: (request: RequestSpec) => {
        // Every call is one the gateway's gate allows.
        new RuntimeAllowList().check(request);
        // M20: after the POST the channel is read back, as XML: the engine has it now.
        const posted = calls.some((c) => c.method === 'POST');
        calls.push(request);
        if (request.method !== 'GET') return Promise.resolve(post);
        return Promise.resolve(
          posted
            ? { status: 200, body: channelAnswer(text()) }
            : { status: get, body: get === 200 ? channelAnswer(text()) : '' },
        );
      },
    };
  }
  const yes = { status: 200, body: '{"boolean":true}' };

  it('reads the id first and, on a 404, posts the definition once, unchanged, with no query', async () => {
    const t = transport(404, yes);
    await expect(runChannelImport(t as never, ID.toUpperCase(), text())).resolves.toEqual({
      created: true,
    });
    // M20: the POST is XML, and the channel is read once after it.
    expect(t.calls.map((c) => `${c.method} ${c.path}`)).toEqual([
      `GET /api/channels/${ID}`,
      'POST /api/channels',
      `GET /api/channels/${ID}`,
    ]);
    expect(t.calls[1]?.query).toBeUndefined();
    expect(t.calls[1]?.body?.kind).toBe('channel-xml');
    // The definition, unchanged: the XML sent reads back as the engine's own XML of the text
    // that was given reads back.
    expect(definitionXmlToJson(t.calls[1]?.body?.text ?? '', 1e6)).toBe(
      definitionXmlToJson(channelAnswer(text()), 1e6),
    );
  });

  // Carried from #319: Mirth 4.5.2 answers 204 with no body for an id it does not have, and the
  // guard took only a 404, so every import on a real 4.5.2 ended `channel_exists`.
  it('takes Mirth 4.5.2’s empty 204 for an unknown id as "no such channel" and posts once', async () => {
    const t = transport(204, yes);
    await expect(runChannelImport(t as never, ID, text())).resolves.toEqual({ created: true });
    expect(t.calls.map((c) => c.method)).toEqual(['GET', 'POST', 'GET']);
    // A 204 that carries anything is not that answer.
    expect(noSuchChannel({ status: 204, body: '' })).toBe(true);
    expect(noSuchChannel({ status: 404, body: 'x' })).toBe(true);
    expect(noSuchChannel({ status: 204, body: '<channel/>' })).toBe(false);
    expect(noSuchChannel({ status: 200, body: '' })).toBe(false);
  });

  it('posts nothing when the engine answers anything else for the id', async () => {
    for (const status of [200, 401, 500]) {
      const t = transport(status, yes);
      const error = await runChannelImport(t as never, ID, text()).catch((e: unknown) => e);
      expect(error, String(status)).toBeInstanceOf(ImportError);
      expect((error as ImportError).code).toBe('channel_exists');
      expect(t.calls.filter((c) => c.method !== 'GET')).toEqual([]);
    }
  });

  it('answers created false when the engine did not take it, and fixed codes for the rest', async () => {
    await expect(
      runChannelImport(transport(404, { status: 200, body: 'false' }) as never, ID, text()),
    ).resolves.toEqual({ created: false });
    for (const [post, code] of [
      [{ status: 500, body: `engine text ${MARKER}` }, 'engine_error'],
      [{ status: 204, body: '' }, 'engine_error'],
      [{ status: 200, body: `{"x":"${MARKER}"}` }, 'bad_answer'],
    ] as const) {
      const t = transport(404, post);
      const error = (await runChannelImport(t as never, ID, text()).catch(
        (e: unknown) => e,
      )) as ImportError;
      expect(error).toBeInstanceOf(ImportError);
      expect(error.code).toBe(code);
      expect(error.message).not.toContain(MARKER);
      // Once, never retried.
      expect(t.calls.filter((c) => c.method === 'POST')).toHaveLength(1);
    }
  });

  it('makes no call at all for a definition of another id, not a channel, or with the mask word', async () => {
    for (const definition of [
      text({ id: OTHER }),
      '{"list":{}}',
      'not json',
      text({ deployScript: 'var p = "***masked***";' }),
    ]) {
      const t = transport(404, yes);
      await expect(runChannelImport(t as never, ID, definition)).rejects.toThrow(/bad_definition/);
      expect(t.calls).toEqual([]);
    }
  });
});

describe('the runtime allow-list entry of the import', () => {
  const gate = new RuntimeAllowList();
  const body = { kind: 'channel-xml' as const, text: '<channel/>' };
  it('allows the POST with no query and refuses every other form', () => {
    expect(gate.check({ method: 'POST', path: '/api/channels', body })).toMatchObject({
      id: 'create-channel',
      query: {},
    });
    const refused: RequestSpec[] = [
      { method: 'POST', path: '/api/channels', body, query: { override: 'true' } },
      { method: 'POST', path: '/api/channels', body, query: { override: 'false' } },
      { method: 'POST', path: '/api/channels' },
      // M20: never as JSON.
      {
        method: 'POST',
        path: '/api/channels',
        body: { kind: 'channel-json' as unknown as 'channel-xml', text: '{}' },
      },
      { method: 'POST', path: '/api/channels/', body },
      { method: 'POST', path: `/api/channels/${ID}`, body },
      { method: 'PUT', path: '/api/channels', body },
      { method: 'DELETE', path: `/api/channels/${ID}` },
      { method: 'POST', path: '/api/channels/_removeChannels', body },
    ];
    for (const request of refused) {
      expect(() => gate.check(request), JSON.stringify(request)).toThrow(RuntimeAllowListError);
    }
  });
});
