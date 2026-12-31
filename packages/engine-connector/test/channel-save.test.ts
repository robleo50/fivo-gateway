import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  ChannelSaveError,
  DEFINITION_MASK,
  hasMaskWithoutSource,
  maskChannelDefinition,
  runChannelSave,
} from '../src/index';
import type { RequestSpec } from '../src/index';
import { putJson, readForm, xmlOfText } from './helpers/save-engine';

// M20 U5a: a person's save of a channel. The editor's text is the read's (every secret the
// mask word); the gateway puts each one back from the engine's own definition. The fixtures
// are the made-up definitions of U3a for Mirth 4.0.1 and 4.5.2: every `fake-pass-N` is a
// planted fake secret. No engine is called.

const FIXTURES = join(__dirname, 'fixtures');
const CHANNEL_ID = '11111111-2222-4333-8444-555555555555';
const PLANTED = /fake-pass-\d+/g;
const LIMITS = { maxDefinitionBytes: 16 * 1024 * 1024 };

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- test reads nested fields freely
type Json = Record<string, any>;
// M20: in the form the engine's XML read gives (helpers/save-engine.ts readForm).
const load = (version: string): Json =>
  readForm(
    JSON.parse(
      readFileSync(join(FIXTURES, `channel-definition-${version}`, 'channel.json'), 'utf8'),
    ),
  );
const planted = (text: string): string[] => [...new Set(text.match(PLANTED) ?? [])].sort();

/** A fake engine holding one definition: GET answers it, PUT is recorded and taken. */
function engine(held: Json) {
  const calls: RequestSpec[] = [];
  const puts: Json[] = [];
  let current = structuredClone(held);
  return {
    calls,
    puts,
    async call(spec: RequestSpec) {
      calls.push(spec);
      if (spec.path !== `/api/channels/${CHANNEL_ID}`) return { status: 404, body: '' };
      if (spec.method === 'GET') return { status: 200, body: xmlOfText(JSON.stringify(current)) };
      const sent = JSON.parse(putJson(spec)) as Json;
      puts.push(sent);
      if (sent.channel.revision !== current.channel.revision) {
        return { status: 200, body: '{"boolean":false}' };
      }
      current = structuredClone(sent);
      current.channel.revision += 1;
      return { status: 200, body: '{"boolean":true}' };
    },
  };
}

/** What the editor holds: the read's answer, parsed. */
const read = (raw: Json): Json => JSON.parse(maskChannelDefinition(raw).definition) as Json;
const connectors = (channel: Json): Json[] => [
  channel.channel.sourceConnector,
  ...channel.channel.destinationConnectors.connector,
];
const byId = (channel: Json, metaDataId: number): Json =>
  connectors(channel).find((c) => c.metaDataId === metaDataId) as Json;

async function refused(raw: Json, edited: Json): Promise<string> {
  const fake = engine(raw);
  const error = await runChannelSave(
    fake,
    CHANNEL_ID,
    JSON.stringify(edited),
    LIMITS,
    raw.channel.revision,
  ).catch((e: unknown) => e);
  expect(error).toBeInstanceOf(ChannelSaveError);
  // Refused before any write.
  expect(fake.puts).toHaveLength(0);
  // The error carries a code and nothing of a definition.
  expect(planted(String((error as Error).message) + String((error as Error).stack))).toEqual([]);
  return (error as ChannelSaveError).code;
}

describe.each(['4.0.1', '4.5.2'])('channel save on the gateway, Mirth %s', (version) => {
  const raw = load(version);
  const revision = raw.channel.revision as number;

  it('the fixture holds planted secrets and the read masks every one', () => {
    expect(planted(JSON.stringify(raw)).length).toBeGreaterThan(10);
    expect(planted(JSON.stringify(read(raw)))).toEqual([]);
  });

  it('an unchanged masked definition is written exactly as the engine had it', async () => {
    const fake = engine(raw);
    const answer = await runChannelSave(
      fake,
      CHANNEL_ID,
      JSON.stringify(read(raw)),
      LIMITS,
      revision,
    );
    expect(answer).toMatchObject({ updated: true, revision, revisionAfter: revision + 1 });
    expect(answer.restored).toBeGreaterThan(10);
    expect(fake.puts).toHaveLength(1);
    // Every unchanged masked value equals the original in the written definition.
    expect(fake.puts[0]).toEqual(raw);
    expect(JSON.stringify(fake.puts[0])).not.toContain(DEFINITION_MASK);
    // GET, one PUT with the time of the change that was read, GET (the new revision).
    expect(fake.calls.map((c) => c.method)).toEqual(['GET', 'PUT', 'GET']);
    expect(Object.keys(fake.calls[1]?.query ?? {})).toEqual(['startEdit']);
    process.stdout.write(
      `\nMask restore, Mirth ${version}: ${answer.restored} masked values restored; the written ` +
        `definition equals the engine's own (${planted(JSON.stringify(fake.puts[0])).length} planted ` +
        `fake secrets back in place, 0 mask words written)\n`,
    );
  });

  it('an edit beside masked values keeps every one of them', async () => {
    const edited = read(raw);
    edited.channel.description = 'Made-up edit of the description';
    byId(edited, 1).enabled = false;
    const fake = engine(raw);
    await runChannelSave(fake, CHANNEL_ID, JSON.stringify(edited), LIMITS, revision);
    const expected = structuredClone(raw);
    expected.channel.description = 'Made-up edit of the description';
    byId(expected, 1).enabled = false;
    expect(fake.puts[0]).toEqual(expected);
  });

  it('a password typed again replaces that one only', async () => {
    const edited = read(raw);
    byId(edited, 2).properties.password = 'made-up-new-password';
    const fake = engine(raw);
    await runChannelSave(fake, CHANNEL_ID, JSON.stringify(edited), LIMITS, revision);
    const expected = structuredClone(raw);
    byId(expected, 2).properties.password = 'made-up-new-password';
    expect(fake.puts[0]).toEqual(expected);
  });

  it('a removed connector shifts the list: each one left keeps its own secrets, by metaDataId', async () => {
    const edited = read(raw);
    edited.channel.destinationConnectors.connector = (
      edited.channel.destinationConnectors.connector as Json[]
    ).filter((c) => c.metaDataId !== 2);
    const fake = engine(raw);
    await runChannelSave(fake, CHANNEL_ID, JSON.stringify(edited), LIMITS, revision);
    const written = fake.puts[0] as Json;
    const left = written.channel.destinationConnectors.connector as Json[];
    expect(left.map((c) => c.metaDataId)).not.toContain(2);
    for (const connector of left) expect(connector).toEqual(byId(raw, connector.metaDataId));
    // The removed connector's secrets are gone, not moved to a neighbour.
    const gone = planted(JSON.stringify(byId(raw, 2)));
    expect(gone.length).toBeGreaterThan(2);
    expect(planted(JSON.stringify(written)).filter((secret) => gone.includes(secret))).toEqual([]);
  });

  it('map entries: one removed, the masked one left is kept whole from the engine', async () => {
    const edited = read(raw);
    const headers = byId(edited, 2).properties.headers;
    // Put the plain entry first and drop nothing: the masked entry moves from 0 to 1.
    headers.entry = [headers.entry[1], headers.entry[0]];
    const fake = engine(raw);
    await runChannelSave(fake, CHANNEL_ID, JSON.stringify(edited), LIMITS, revision);
    const rawEntries = byId(raw, 2).properties.headers.entry as Json[];
    expect(byId(fake.puts[0] as Json, 2).properties.headers.entry).toEqual([
      rawEntries[1],
      rawEntries[0],
    ]);
    // A masked entry whose key was changed has no source.
    const renamed = read(raw);
    renamed.channel.destinationConnectors.connector[1].properties.headers.entry[0].string =
      'X-Other-Key';
    expect(await refused(raw, renamed)).toBe('mask_without_source');
  });

  it('refuses mask_without_source before any write: renamed, retyped, new and removed-source places', async () => {
    // A renamed connector.
    const renamed = read(raw);
    byId(renamed, 2).name = 'Made-up new name';
    expect(await refused(raw, renamed)).toBe('mask_without_source');
    // Another transport under the same metaDataId.
    const retyped = read(raw);
    byId(retyped, 2).transportName = 'Database Writer';
    expect(await refused(raw, retyped)).toBe('mask_without_source');
    // A connector the engine does not have, with a masked value copied into it.
    const added = read(raw);
    const copy = structuredClone(byId(added, 2));
    copy.metaDataId = 99;
    added.channel.destinationConnectors.connector.push(copy);
    expect(await refused(raw, added)).toBe('mask_without_source');
    // The mask word in a field that had no secret.
    const planted2 = read(raw);
    planted2.channel.description = DEFINITION_MASK;
    expect(await refused(raw, planted2)).toBe('mask_without_source');
    // A text around a masked piece was changed (the host of a URL with a masked password).
    const moved = read(raw);
    const host = byId(moved, 2).properties.host as string;
    expect(host).toContain(DEFINITION_MASK);
    byId(moved, 2).properties.host = host.replace('partner.example.test', 'other.example.test');
    expect(await refused(raw, moved)).toBe('mask_without_source');
    // The api's check on the masked text alone says the same, with no real value.
    expect(hasMaskWithoutSource(moved, read(raw))).toBe(true);
    expect(hasMaskWithoutSource(read(raw), read(raw))).toBe(false);
  });

  it('the same connector moved in the list is not a new one', async () => {
    const edited = read(raw);
    (edited.channel.destinationConnectors.connector as Json[]).reverse();
    const fake = engine(raw);
    await runChannelSave(fake, CHANNEL_ID, JSON.stringify(edited), LIMITS, revision);
    const written = (fake.puts[0] as Json).channel.destinationConnectors.connector as Json[];
    for (const connector of written) expect(connector).toEqual(byId(raw, connector.metaDataId));
  });

  it('another revision on the engine: nothing is sent', async () => {
    const fake = engine(raw);
    const answer = await runChannelSave(
      fake,
      CHANNEL_ID,
      JSON.stringify(read(raw)),
      LIMITS,
      revision - 1,
    );
    expect(answer).toMatchObject({ updated: false, revision });
    expect(fake.puts).toHaveLength(0);
    expect(fake.calls.map((c) => c.method)).toEqual(['GET']);
  });

  it('a definition of another channel, or no channel, is never written', async () => {
    const other = read(raw);
    other.channel.id = '99999999-2222-4333-8444-555555555555';
    expect(await refused(raw, other)).toBe('bad_definition');
    const fake = engine(raw);
    await expect(
      runChannelSave(fake, CHANNEL_ID, 'not json', LIMITS, revision),
    ).rejects.toMatchObject({
      code: 'bad_definition',
    });
    expect(fake.calls).toHaveLength(0);
  });

  it('a definition sent without the channel wrapper is restored the same way', async () => {
    const fake = engine(raw);
    await runChannelSave(fake, CHANNEL_ID, JSON.stringify(read(raw).channel), LIMITS, revision);
    expect(fake.puts[0]).toEqual(raw);
  });
});

describe('channel save: steps and single-item lists', () => {
  const step = (sequenceNumber: number, name: string, script: string): Json => ({
    name,
    sequenceNumber,
    enabled: true,
    script,
  });
  const make = (steps: Json[] | Json): Json => ({
    channel: {
      id: CHANNEL_ID,
      name: 'Made-up steps channel',
      revision: 7,
      sourceConnector: {
        metaDataId: 0,
        name: 'sourceConnector',
        transportName: 'Channel Reader',
        properties: {},
        transformer: {
          elements: { 'com.mirth.connect.plugins.javascriptstep.JavaScriptStep': steps },
        },
      },
      destinationConnectors: {
        // One destination: Mirth's JSON writes the list of one as the item itself.
        connector: {
          metaDataId: 1,
          name: 'Made-up out',
          transportName: 'SMTP Sender',
          properties: { password: 'fake-pass-901' },
        },
      },
    },
  });
  const KEY = 'com.mirth.connect.plugins.javascriptstep.JavaScriptStep';
  // M20: as the engine's XML read gives it (an empty `properties` reads as nothing).
  const raw = readForm(
    make([
      step(0, 'Plain', 'var a = 1;'),
      step(1, 'Login A', "var password = 'fake-pass-902';"),
      step(2, 'Login B', "var password = 'fake-pass-903';"),
    ]),
  );

  it('a step removed before masked steps: each keeps its own literal; the position follows', async () => {
    const edited = read(raw);
    const steps = edited.channel.sourceConnector.transformer.elements[KEY] as Json[];
    expect(JSON.stringify(steps)).not.toMatch(PLANTED);
    steps.shift();
    steps.forEach((s, index) => (s.sequenceNumber = index));
    const fake = engine(raw);
    await runChannelSave(fake, CHANNEL_ID, JSON.stringify(edited), LIMITS, 7);
    const written = (fake.puts[0] as Json).channel;
    expect(written.sourceConnector.transformer.elements[KEY]).toEqual([
      step(0, 'Login A', "var password = 'fake-pass-902';"),
      step(1, 'Login B', "var password = 'fake-pass-903';"),
    ]);
    // The single destination (an object, not a list) keeps its password.
    expect(written.destinationConnectors.connector.properties.password).toBe('fake-pass-901');
  });

  it('a masked step whose code was edited has no source', async () => {
    const edited = read(raw);
    const steps = edited.channel.sourceConnector.transformer.elements[KEY] as Json[];
    steps[1]!.script = `${String(steps[1]!.script)} // edited`;
    const fake = engine(raw);
    await expect(
      runChannelSave(fake, CHANNEL_ID, JSON.stringify(edited), LIMITS, 7),
    ).rejects.toMatchObject({ code: 'mask_without_source' });
    expect(fake.puts).toHaveLength(0);
  });

  it('a second destination added beside the single one: the first keeps its password', async () => {
    const edited = read(raw);
    edited.channel.destinationConnectors.connector = [
      edited.channel.destinationConnectors.connector,
      { metaDataId: 2, name: 'Made-up second', transportName: 'Channel Writer', properties: {} },
    ];
    const fake = engine(raw);
    await runChannelSave(fake, CHANNEL_ID, JSON.stringify(edited), LIMITS, 7);
    const written = (fake.puts[0] as Json).channel.destinationConnectors.connector as Json[];
    expect(written[0]!.properties.password).toBe('fake-pass-901');
    expect(written).toHaveLength(2);
  });
});
