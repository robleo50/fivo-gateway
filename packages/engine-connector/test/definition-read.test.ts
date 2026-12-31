import { readFileSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  EngineCallError,
  EngineSession,
  READ_CALLS,
  ReadError,
  RollbackError,
  RuntimeAllowList,
  definitionXmlToJson,
  fetchChannelDefinition,
  inventoryReader,
  readCalls,
  readChannelFacts,
  runBackup,
  runChannelDefinitionRead,
  runDefinitionUpdate,
  runRead,
  runtimeCalls,
} from '../src/index';
import type { ReadLimits, RequestSpec } from '../src/index';
import { definitionXmlOf } from './helpers/definition-xml';
import { FakeEngine } from './helpers/fake-engine';

// M20: every read of a channel definition asks for XML and goes through one helper. No reader
// is left on the engine's JSON form. Made-up data only.

const CHANNEL = '11111111-2222-4333-8444-555555555555';
const PLANTED = 'FAKE-m20-definition-secret-44';
const PATH = `/api/channels/${CHANNEL}`;
const LIMITS: ReadLimits = {
  maxPage: 100,
  maxItems: 2000,
  maxCodeChars: 65536,
  maxTextChars: 500,
  maxContentChars: 32768,
  maxAnswerBytes: 4 * 1024 * 1024,
  maxDefinitionBytes: 16 * 1024 * 1024,
  maxDefinitionReadBytes: 3 * 1024 * 1024,
};
const DEFINITION = {
  channel: {
    '@version': '4.5.2',
    id: CHANNEL,
    name: 'Made-up feed',
    revision: 4,
    sourceConnector: {
      metaDataId: 0,
      name: 'sourceConnector',
      properties: { '@class': 'com.mirth.connect.connectors.vm.VmReceiverProperties' },
      transformer: { elements: null },
      filter: { elements: null },
      transportName: 'Channel Reader',
      mode: 'SOURCE',
      enabled: true,
    },
    destinationConnectors: null,
    preprocessingScript: `// ${PLANTED}`,
    properties: { initialState: 'STARTED' },
  },
};
const XML = definitionXmlOf(DEFINITION);
const JSON_FORM = JSON.stringify(DEFINITION);

function transport(body: string, status = 200, extra: { malformedText?: boolean } = {}) {
  const calls: RequestSpec[] = [];
  return {
    calls,
    call: (spec: RequestSpec) => {
      calls.push(spec);
      return Promise.resolve(
        spec.method === 'GET' && spec.path === PATH
          ? { status, body, ...extra }
          : { status: 404, body: '' },
      );
    },
  };
}

/** Every reader of a channel definition: its name and how it ends for an answer. */
const READERS: [string, (t: ReturnType<typeof transport>) => Promise<unknown>][] = [
  ['the helper', (t) => fetchChannelDefinition(t, CHANNEL, LIMITS.maxDefinitionBytes)],
  ['the facts pass', (t) => readChannelFacts(inventoryReader(t, LIMITS, true), CHANNEL)],
  [
    'read.channel_details',
    (t) => runRead(t, 'read.channel_details', { channel_id: CHANNEL }, LIMITS),
  ],
  [
    'read.channel_code',
    (t) => runRead(t, 'read.channel_code', { channel_id: CHANNEL, script: 'preprocessor' }, LIMITS),
  ],
  [
    'read.analyze_channel',
    (t) => runRead(t, 'read.analyze_channel', { channel_id: CHANNEL }, LIMITS),
  ],
  [
    'read.channel_definition',
    (t) => runChannelDefinitionRead(t, CHANNEL, '4.5.2', { maxDefinitionBytes: 3_000_000 }),
  ],
  [
    'backup.channel',
    (t) =>
      runBackup(t, 'backup.channel', { channel_id: CHANNEL }, { maxDefinitionBytes: 3_000_000 }),
  ],
  [
    'the rollback’s revision read',
    (t) =>
      runDefinitionUpdate(
        t,
        { kind: 'channel', id: CHANNEL },
        JSON_FORM,
        { maxDefinitionBytes: 3_000_000 },
        // Another revision than the engine's: the read happens, nothing is written.
        3,
      ),
  ],
];
const codeOf = async (run: Promise<unknown>): Promise<string> => {
  try {
    await run;
    return 'ok';
  } catch (error) {
    expect(String((error as Error).message)).not.toContain(PLANTED);
    if (error instanceof ReadError || error instanceof RollbackError) return error.code;
    throw error;
  }
};

describe('the allow-list: a channel definition is asked for as XML', () => {
  it('the channel read’s Accept is application/xml, as is every other definition read', () => {
    expect(READ_CALLS.channel).toMatchObject({
      id: 'read-channel',
      method: 'GET',
      path: '/api/channels/{channelId}',
      query: {},
      accept: 'application/xml',
      body: 'none',
    });
    const xml = [...readCalls(), ...runtimeCalls()].filter(
      (call) => call.accept !== 'application/json' && call.accept !== 'text/plain',
    );
    // The reads of a definition, the two map viewer reads (M22 O1: the engine answers them as
    // XML only), and nothing else (writes still ask for a JSON answer).
    expect(xml.map((call) => call.id).sort()).toEqual([
      // M20 U8c: one engine alert and the list of them, read as XML (engine-alerts.ts).
      'read-alert-xml',
      'read-alerts-xml',
      'read-channel',
      'read-channel-map',
      'read-code-template',
      'read-code-template-libraries',
      'read-code-templates',
      'read-configuration-map',
      'read-global-map',
      'read-global-scripts',
      // M20 U8c: the named server settings, read as XML by their own reader.
      'read-server-settings-xml',
    ]);
    // No other GET of that path exists on either list.
    const sameCall = [...readCalls(), ...runtimeCalls()].filter(
      (call) => call.method === 'GET' && call.path === '/api/channels/{channelId}',
    );
    expect(sameCall.map((call) => call.id)).toEqual(['read-channel']);
  });

  it('the gate answers that entry for the request, with no query and no body allowed', () => {
    const gate = new RuntimeAllowList();
    expect(gate.check({ method: 'GET', path: PATH })).toMatchObject({
      id: 'read-channel',
      accept: 'application/xml',
    });
    expect(() =>
      gate.check({ method: 'GET', path: PATH, query: { includeCodeTemplateLibraries: 'true' } }),
    ).toThrow();
    expect(() => gate.check({ method: 'GET', path: `${PATH}/` })).toThrow();
    // The writes: XML bodies (m20-xml-definition-writes), JSON answers.
    expect(
      gate.check({
        method: 'PUT',
        path: PATH,
        query: { startEdit: '2026-12-10T08:00:00-0000' },
        body: { kind: 'channel-xml', text: '<channel/>' },
      }),
    ).toMatchObject({
      id: 'update-channel',
      accept: 'application/json',
    });
    expect(
      gate.check({
        method: 'POST',
        path: '/api/channels',
        body: { kind: 'channel-xml', text: '<channel/>' },
      }),
    ).toMatchObject({ id: 'create-channel', accept: 'application/json' });
  });
});

describe('every reader goes through the one helper', () => {
  it.each(READERS)('%s: reads the XML answer', async (name, run) => {
    const t = transport(XML);
    const code = await codeOf(run(t));
    // The analysis goes on to reads this transport does not have; it got past the definition.
    expect(code).toBe(name === 'read.analyze_channel' ? 'not_found' : 'ok');
    expect(t.calls[0]).toEqual({ method: 'GET', path: PATH });
  });

  it.each(READERS)('%s: the engine’s JSON form is a bad_answer', async (_name, run) => {
    const t = transport(JSON_FORM);
    expect(await codeOf(run(t))).toBe('bad_answer');
    // Nothing is written after an answer that was not understood.
    expect(t.calls.filter((spec) => spec.method !== 'GET')).toEqual([]);
  });

  it.each(READERS)('%s: bytes that were not UTF-8 are a bad_answer', async (_name, run) => {
    expect(await codeOf(run(transport('', 200, { malformedText: true })))).toBe('bad_answer');
  });

  it('the rollback writes the definition as XML, with the revision read from the XML', async () => {
    const t = transport(XML);
    const calls = t.calls;
    const answering = {
      call: (spec: RequestSpec) =>
        spec.method === 'PUT'
          ? (calls.push(spec), Promise.resolve({ status: 200, body: '{"boolean":true}' }))
          : t.call(spec),
    };
    const answer = await runDefinitionUpdate(
      answering,
      { kind: 'channel', id: CHANNEL },
      JSON_FORM,
      { maxDefinitionBytes: 3_000_000 },
      4,
    );
    expect(answer).toEqual({ updated: true, revision: 4 });
    expect(
      calls.map((spec) => `${spec.method} ${spec.path} ${spec.body?.kind ?? ''}`.trim()),
    ).toEqual([`GET ${PATH}`, `PUT ${PATH} channel-xml`, `GET ${PATH}`]);
    expect(definitionXmlToJson(calls[1]?.body?.text ?? '', 3_000_000)).toBe(JSON_FORM);
  });

  it('the helper: 404, an empty answer, an engine error and both size limits', async () => {
    const max = LIMITS.maxDefinitionBytes;
    expect(await fetchChannelDefinition(transport('', 404), CHANNEL, max)).toEqual({
      kind: 'not_found',
    });
    expect(await fetchChannelDefinition(transport('  \n'), CHANNEL, max)).toEqual({
      kind: 'empty',
    });
    expect(await codeOf(fetchChannelDefinition(transport(PLANTED, 500), CHANNEL, max))).toBe(
      'engine_error',
    );
    // The bytes the engine sent.
    expect(
      await codeOf(fetchChannelDefinition(transport(XML), CHANNEL, Buffer.byteLength(XML) - 1)),
    ).toBe('answer_too_large');
    // The converted JSON text: here it is longer than its XML.
    const grows = `<channel>${'<a/>'.repeat(500)}</channel>`;
    expect(
      await codeOf(fetchChannelDefinition(transport(grows), CHANNEL, Buffer.byteLength(grows))),
    ).toBe('answer_too_large');
    const read = await fetchChannelDefinition(transport(XML), CHANNEL, max);
    expect(read).toEqual({ kind: 'ok', json: JSON_FORM, value: DEFINITION });
  });

  it('no source file reads a channel definition but the helper', () => {
    const root = path.join(import.meta.dirname, '..', '..', '..');
    const files: string[] = [];
    const walk = (dir: string): void => {
      for (const name of readdirSync(dir)) {
        const full = path.join(dir, name);
        if (statSync(full).isDirectory()) walk(full);
        else if (name.endsWith('.ts')) files.push(full);
      }
    };
    walk(path.join(root, 'packages', 'engine-connector', 'src'));
    walk(path.join(root, 'apps', 'gateway', 'src'));
    const relative = (file: string): string => path.relative(root, file).split(path.sep).join('/');
    // Who fills the channel id into the read's path, or reaches for the read call itself.
    const builders = files
      .filter((file) =>
        /replace\(\s*'\{channelId\}'|READ_CALLS\.channel\b|\[\s*'channel'\s*\]/.test(
          readFileSync(file, 'utf8'),
        ),
      )
      .map(relative)
      .sort();
    expect(builders).toEqual([
      // The M1 probe's gate: it fills its own channel id into its patterns, and has no such GET.
      'packages/engine-connector/src/allowlist.ts',
      // M20 U5c: a person's create: whether the new id is free, and the read back (the helper).
      'packages/engine-connector/src/channel-create.ts',
      // The import's check that the engine has no such channel: the status only, 404 or not.
      'packages/engine-connector/src/import.ts',
      // M20 U7b: the message write gate's patterns. No request is built there and none is a GET.
      'packages/engine-connector/src/message-write-calls.ts',
      // The helper itself (reads/definition-read.ts) takes the call by its key now, with the
      // other definition reads, so it has no channel path of its own to find here.
      'packages/engine-connector/src/read-calls.ts',
      // The facts pass names the call for its reader; the reader hands it to the helper.
      'packages/engine-connector/src/reads/inventory.ts',
      // The gate's patterns: no request is built there.
      'packages/engine-connector/src/runtime-allowlist.ts',
      // The revision read: the helper's call id, for its error.
      'packages/engine-connector/src/session.ts',
      // The write helper: the root element a channel is written under, no read.
      'packages/engine-connector/src/writes/definition-write.ts',
    ]);
    // A literal path of a channel: the M1 probe (its own gate has no GET of it; it deletes its
    // probe channel). The rollback's PUT is the write helper's now (writes/definition-write.ts).
    const literal = files
      .filter((file) => /`\/api\/channels\/\$\{[^}]+\}`/.test(readFileSync(file, 'utf8')))
      .map(relative)
      .sort();
    expect(literal).toEqual(['packages/engine-connector/src/probe.ts']);
    // The import reads nothing of the answer but whether it says "no such channel".
    const importSource = readFileSync(
      path.join(root, 'packages', 'engine-connector', 'src', 'import.ts'),
      'utf8',
    );
    expect(importSource).toMatch(
      /if \(!noSuchChannel\(read\)\) throw new ImportError\('channel_exists'\)/,
    );
    expect(importSource).not.toMatch(/read\.body/);
    // The session's revision read is the helper's.
    const sessionSource = readFileSync(
      path.join(root, 'packages', 'engine-connector', 'src', 'session.ts'),
      'utf8',
    );
    expect(sessionSource).toMatch(/fetchChannelDefinition\(/);
    expect(sessionSource).not.toMatch(/channelRevisionOf\(JSON\.parse/);
  });
});

describe('over the wire: the Accept header and the bytes', () => {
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

  it('sends Accept: application/xml for the definition and reads the revision from the XML', async () => {
    engine = await FakeEngine.start({ [CHANNEL]: 'Made-up feed' });
    engine.definitions.set(CHANNEL, { revision: 9, body: { name: 'Made-up feed' } });
    const s = session();
    expect(await s.channelRevision(CHANNEL, 1_000_000)).toBe(9);
    expect(engine.definitionAccepts).toEqual(['application/xml']);
    await s.logout();
  });

  it('the revision read refuses the JSON form and bytes that are not UTF-8', async () => {
    engine = await FakeEngine.start({ [CHANNEL]: 'Made-up feed' });
    const s = session();
    engine.definitionBytes.set(CHANNEL, Buffer.from(JSON_FORM));
    const json = await s.channelRevision(CHANNEL, 1_000_000).catch((error: unknown) => error);
    expect(json).toBeInstanceOf(EngineCallError);
    expect(json).toMatchObject({ code: 'bad_answer', call: 'read-channel', status: 200 });
    expect(String((json as Error).message)).not.toContain(PLANTED);

    const bytes = Buffer.concat([
      Buffer.from(`<channel><id>${CHANNEL}</id><revision>2</revision><name>${PLANTED}`),
      Buffer.from([0xe2, 0x80]),
      Buffer.from('</name></channel>'),
    ]);
    engine.definitionBytes.set(CHANNEL, bytes);
    const answer = await s.call({ method: 'GET', path: PATH });
    // Nothing of an answer that cannot be read is kept, not even with replacement characters.
    expect(answer).toMatchObject({ status: 200, body: '', malformedText: true });
    await expect(s.channelRevision(CHANNEL, 1_000_000)).rejects.toMatchObject({
      code: 'bad_answer',
    });

    // Valid UTF-8 with the characters the JSON form fails on: read as they are.
    engine.definitionBytes.set(
      CHANNEL,
      Buffer.from(
        `<channel><id>${CHANNEL}</id><revision>6</revision><name>“x” \u{1F44D}</name></channel>`,
      ),
    );
    const good = await s.call({ method: 'GET', path: PATH });
    expect(good.malformedText).toBeUndefined();
    expect(good.body).toContain('“x” \u{1F44D}');
    expect(await s.channelRevision(CHANNEL, 1_000_000)).toBe(6);
    await s.logout();
  });
});
