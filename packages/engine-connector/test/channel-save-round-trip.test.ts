import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { ChannelSaveError, maskChannelDefinition, numbersKept, runChannelSave } from '../src/index';
import type { RequestSpec } from '../src/index';
import { putJson, readForm, xmlOfText } from './helpers/save-engine';

// M20 U5a: a save never changes a place nobody edited. The definition goes engine -> read
// (parsed, masked, serialized) -> editor -> gateway (parsed, restored, serialized) -> engine.
// What must come back exactly: integers, empty lists and strings, nulls, and Mirth's two
// forms of a list (an array, or the item itself for a list of one). And when the engine's
// text holds a number JavaScript would write another way, the save is refused, before any
// write. Fixtures: the made-up definitions of Mirth 4.0.1 and 4.5.2. No PHI.

const FIXTURES = join(__dirname, 'fixtures');
const CHANNEL_ID = '11111111-2222-4333-8444-555555555555';
const LIMITS = { maxDefinitionBytes: 16 * 1024 * 1024 };

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- test reads nested fields freely
type Json = Record<string, any>;
const text = (version: string): string =>
  readFileSync(join(FIXTURES, `channel-definition-${version}`, 'channel.json'), 'utf8');

/**
 * A fake engine that holds one text and answers it as its XML twin (every number as the text
 * writes it), and records what is put as the JSON a read gives back (M20: reads and writes are
 * XML). After a PUT it holds what was put, so the read after the save finds it.
 */
function engine(held: string) {
  const puts: string[] = [];
  let current = held;
  return {
    puts,
    async call(spec: RequestSpec) {
      if (spec.method === 'GET') return { status: 200, body: xmlOfText(current) };
      const sent = putJson(spec);
      puts.push(sent);
      current = sent;
      return { status: 200, body: '{"boolean":true}' };
    },
  };
}

/** A JSON text as the engine's read gives it back (through its XML). */
const asRead = (json: string): string =>
  putJson({ method: 'PUT', path: '/', body: { kind: 'channel-xml', text: xmlOfText(json) } });

/** The editor: the read's answer with one edit, sent back as text. */
const edit = (held: string, change: (channel: Json) => void): string => {
  const shown = JSON.parse(maskChannelDefinition(JSON.parse(held)).definition) as Json;
  change(shown.channel);
  return JSON.stringify(shown);
};

describe.each(['4.0.1', '4.5.2'])('the JSON round trip of a save, Mirth %s', (version) => {
  // M20: in the form the engine's XML read gives (helpers/save-engine.ts readForm).
  const fixture = readForm(JSON.parse(text(version)));

  /** The fixture with the shapes that must survive, planted in places nobody edits. */
  const shaped = (): Json => {
    const held = structuredClone(fixture);
    const channel = held.channel as Json;
    const tcp = channel.destinationConnectors.connector[0] as Json;
    Object.assign(tcp.properties, {
      remotePort: 6661,
      madeUpZero: 0,
      madeUpNegative: -1,
      madeUpLargest: 2147483647,
      madeUpMillis: 1700000000000,
      madeUpSafeLimit: 9007199254740991,
      madeUpFraction: 0.5,
      madeUpDigitsAsText: '00123',
      madeUpEmptyText: '',
      madeUpNothing: null,
      madeUpEmptyList: [],
      madeUpListOfOne: ['only'],
      madeUpItemItself: { string: 'only' },
      madeUpFlags: [true, false],
    });
    // Mirth's list of one: the entry itself, not an array.
    const http = channel.destinationConnectors.connector[1] as Json;
    http.properties.headers.entry = http.properties.headers.entry[0];
    channel.exportData = { metadata: { enabled: true, pruningSettings: { archiveEnabled: [] } } };
    // Through XML, as the engine would hold it: a list of one is the item, an empty list is
    // gone. (A text `1.0` is the number 1.0 in XML: refused below, number_not_kept.)
    return readForm(held);
  };

  it('an edit elsewhere writes every other place back exactly, text for text', async () => {
    const held = JSON.stringify(shaped());
    const fake = engine(held);
    const answer = await runChannelSave(
      fake,
      CHANNEL_ID,
      edit(held, (channel) => (channel.description = 'Made-up new description')),
      LIMITS,
      fixture.channel.revision,
    );
    expect(answer.updated).toBe(true);
    const expected = shaped();
    expected.channel.description = 'Made-up new description';
    // The same text: every number, empty list, null and list form as the engine had it.
    expect(fake.puts).toEqual([asRead(JSON.stringify(expected))]);
  });

  it('one destination (the item itself, not a list) and no destination stay as they are', async () => {
    for (const connector of [fixture.channel.destinationConnectors.connector[2], []]) {
      const single = structuredClone(fixture);
      single.channel.destinationConnectors.connector = connector;
      const held = JSON.stringify(single);
      const fake = engine(held);
      await runChannelSave(
        fake,
        CHANNEL_ID,
        edit(held, (channel) => (channel.name = 'Made-up renamed channel')),
        LIMITS,
        fixture.channel.revision,
      );
      single.channel.name = 'Made-up renamed channel';
      expect(fake.puts).toEqual([asRead(JSON.stringify(single))]);
    }
  });

  it('masked items that read the same: kept in order; one removed or added has no source', async () => {
    // Two listener credentials: the read masks user and password of both, so they read the same.
    const two = structuredClone(fixture);
    const plugin = Object.values(
      two.channel.sourceConnector.properties.pluginProperties,
    )[0] as Json;
    plugin.credentials.entry = [
      { string: ['fake-user-a', 'fake-pass-801'] },
      { string: ['fake-user-b', 'fake-pass-802'] },
    ];
    const held = JSON.stringify(two);
    const entries = (channel: Json): Json =>
      (Object.values(channel.sourceConnector.properties.pluginProperties)[0] as Json).credentials;
    const save = async (change: (channel: Json) => void) => {
      const fake = engine(held);
      const outcome = await runChannelSave(
        fake,
        CHANNEL_ID,
        edit(held, change),
        LIMITS,
        fixture.channel.revision,
      ).then(
        () => 'saved',
        (e: unknown) => (e as ChannelSaveError).code,
      );
      return { outcome, puts: fake.puts };
    };

    // Both left in place: each keeps its own.
    const kept = await save((channel) => (channel.description = 'Made-up new description'));
    expect(kept.outcome).toBe('saved');
    expect(entries((JSON.parse(kept.puts[0] as string) as Json).channel).entry).toEqual(
      plugin.credentials.entry,
    );
    // The first one removed: which one is left cannot be told, so nothing is written (before
    // this rule the other user's credentials were kept, silently).
    const removed = await save((channel) => entries(channel).entry.shift());
    expect(removed).toEqual({ outcome: 'mask_without_source', puts: [] });
    // One copied: a masked value is not restored twice.
    const copied = await save((channel) =>
      entries(channel).entry.push(structuredClone(entries(channel).entry[0])),
    );
    expect(copied).toEqual({ outcome: 'mask_without_source', puts: [] });
    // One removed and the other typed again: nothing is restored, so it is taken.
    const typed = await save((channel) => {
      entries(channel).entry = [{ string: ['fake-user-b', 'made-up-typed-pw-9'] }];
    });
    expect(typed.outcome).toBe('saved');
    // Read back through XML: a list of one is the item itself.
    expect(entries((JSON.parse(typed.puts[0] as string) as Json).channel).entry).toEqual({
      string: ['fake-user-b', 'made-up-typed-pw-9'],
    });
  });

  it('the engine’s own text, spaces and all, holds only numbers that are kept', () => {
    expect(numbersKept(text(version))).toBe(true);
  });

  it.each([
    ['a decimal with a trailing zero', '"madeUpVersion":1.0'],
    ['an exponent', '"madeUpSize":1E3'],
    ['more digits than a double holds', '"madeUpSerial":12345678901234567890'],
    ['a negative zero', '"madeUpZero":-0'],
  ])('refuses before any write when the engine wrote %s', async (_name, member) => {
    // Planted in the engine's text itself: JSON.stringify could not write these forms.
    const held = JSON.stringify(fixture).replace('"nextMetaDataId"', `${member},"nextMetaDataId"`);
    expect(held).toContain(member);
    const fake = engine(held);
    const error = await runChannelSave(
      fake,
      CHANNEL_ID,
      edit(held, (channel) => (channel.description = 'Made-up new description')),
      LIMITS,
      fixture.channel.revision,
    ).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ChannelSaveError);
    expect((error as ChannelSaveError).code).toBe('number_not_kept');
    expect(fake.puts).toHaveLength(0);
  });

  it('digits inside a text are a text: kept, never refused', () => {
    expect(numbersKept('{"a":"1.0","b":"say \\"1E3\\" 007","c":[1,-2,0.5,100]}')).toBe(true);
    expect(numbersKept('{"a":[1,2.50]}')).toBe(false);
  });

  it.each([
    // Refused: nothing was saved. A 5xx after the definition was sent says nothing of the kind.
    [400, 'engine_error'],
    [500, 'save_unverified'],
  ])(
    'an engine’s error answer %i that quotes the definition reaches no error',
    async (status, code) => {
      // With a stored time: a 5xx then leaves it open what the engine did (channel-guard.ts).
      const held = JSON.stringify({
        channel: {
          ...fixture.channel,
          exportData: { metadata: { enabled: true, lastModified: { time: 1, timezone: 'UTC' } } },
        },
      });
      const error = await runChannelSave(
        {
          async call(spec: RequestSpec) {
            if (spec.method === 'GET') return { status: 200, body: xmlOfText(held) };
            // A made-up rejection that quotes what was sent, secrets and all.
            return { status, body: `rejected: ${(spec.body as { text: string }).text}` };
          },
        },
        CHANNEL_ID,
        edit(held, (channel) => (channel.description = 'Made-up new description')),
        LIMITS,
        fixture.channel.revision,
      ).catch((e: unknown) => e);
      expect(error).toBeInstanceOf(ChannelSaveError);
      expect((error as ChannelSaveError).code).toBe(code);
      const shown = `${(error as Error).message}${String((error as Error).stack)}${JSON.stringify(error)}`;
      expect(shown).not.toMatch(/fake-pass-\d+/);
      expect(shown).not.toContain('rejected');
    },
  );
});
