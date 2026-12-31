import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import {
  ChannelSaveError,
  DEFINITION_MASK,
  definitionXmlToJson,
  maskChannelDefinition,
  runChannelSave,
  xmlNumbersKept,
} from '../src/index';
import type { RequestSpec } from '../src/index';
import { readForm, xmlOfText } from './helpers/save-engine';

// M20 U5a on M20's XML writes: the save goes to the engine as XML in UTF-8 through
// `sendDefinition` and is read back. What the review of the save established still holds with
// XML reads and writes: a masked secret is restored only here, on the gateway, and never
// follows a connector whose address, sign-in or TLS changed; number_not_kept; the read comes
// before the write; another revision on the engine refuses the save. Fixtures are the made-up
// definitions of U3a; every `fake-pass-N` is a planted fake secret. No engine is called.

const FIXTURES = join(__dirname, 'fixtures');
const CHANNEL_ID = '11111111-2222-4333-8444-555555555555';
const LIMITS = { maxDefinitionBytes: 16 * 1024 * 1024 };
const BIG = 64 * 1024 * 1024;
const PLANTED = /fake-pass-\d+/;

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- test reads nested fields freely
type Json = Record<string, any>;
const load = (version: string): Json =>
  readForm(
    JSON.parse(
      readFileSync(join(FIXTURES, `channel-definition-${version}`, 'channel.json'), 'utf8'),
    ),
  );
const read = (raw: Json): Json => JSON.parse(maskChannelDefinition(raw).definition) as Json;
const dest = (definition: Json, metaDataId: number): Json =>
  (definition.channel.destinationConnectors.connector as Json[]).find(
    (c) => c.metaDataId === metaDataId,
  ) as Json;

/**
 * A fake engine that keeps the XML it is sent byte for byte and answers it again, as an engine
 * that stores exactly what it got. `store` may change what it keeps (a windows-1252 JVM).
 */
function xmlEngine(held: Json, options: { store?: (xml: string) => string; after?: number } = {}) {
  const calls: RequestSpec[] = [];
  let xml = xmlOfText(JSON.stringify(held));
  let revision = held.channel.revision as number;
  let gets = 0;
  return {
    calls,
    get xml() {
      return xml;
    },
    async call(spec: RequestSpec) {
      calls.push(spec);
      if (spec.path !== `/api/channels/${CHANNEL_ID}`) return { status: 404, body: '' };
      if (spec.method === 'GET') {
        gets += 1;
        if (options.after !== undefined && gets > 1) return { status: options.after, body: '' };
        return { status: 200, body: xml };
      }
      expect(spec.body?.kind).toBe('channel-xml');
      const text = spec.body?.text ?? '';
      const sent = JSON.parse(definitionXmlToJson(text, BIG)) as Json;
      if (sent.channel.revision !== revision) return { status: 200, body: '{"boolean":false}' };
      revision += 1;
      // The engine sets the revision itself; everything else is kept as it came.
      xml = (options.store ?? ((x) => x))(text).replace(
        /<revision>\d+<\/revision>/,
        `<revision>${revision}</revision>`,
      );
      return { status: 200, body: '{"boolean":true}' };
    },
  };
}

const codeOf = async (promise: Promise<unknown>): Promise<string> =>
  promise.then(
    () => 'saved',
    (error: unknown) => (error instanceof ChannelSaveError ? error.code : String(error)),
  );

describe.each(['4.0.1', '4.5.2'])('a save as XML, Mirth %s', (version) => {
  const raw = load(version);
  const revision = raw.channel.revision as number;

  it('reads, writes once as XML with only startEdit, reads back; never a JSON body', async () => {
    const edited = read(raw);
    edited.channel.description = 'Made-up description';
    const fake = xmlEngine(raw);
    const answer = await runChannelSave(fake, CHANNEL_ID, JSON.stringify(edited), LIMITS, revision);
    expect(answer).toMatchObject({ updated: true, revision, revisionAfter: revision + 1 });
    expect(fake.calls.map((c) => `${c.method} ${c.body?.kind ?? ''}`.trim())).toEqual([
      'GET',
      'PUT channel-xml',
      'GET',
    ]);
    expect(Object.keys(fake.calls[1]?.query ?? {})).toEqual(['startEdit']);
    expect(fake.calls[1]?.body?.text.startsWith('<channel')).toBe(true);
    expect(fake.xml).not.toContain(DEFINITION_MASK);
  });

  // Point 4 of the fix round: curly quotes, an en dash, an accented letter and an emoji in a
  // channel name, a script and a template, beside a masked secret.
  it('characters outside ASCII are stored exactly as sent; the masked secret beside them is restored', async () => {
    const text = '“Made-up” – café \u{1F600}';
    const edited = read(raw);
    edited.channel.name = `${text} channel`;
    edited.channel.preprocessingScript = `// ${text}\nreturn message;`;
    const http = dest(edited, 2).properties as Json;
    expect(http.password).toBe(DEFINITION_MASK);
    http.content = `<note>${text}</note>`;
    const fake = xmlEngine(raw);
    await runChannelSave(fake, CHANNEL_ID, JSON.stringify(edited), LIMITS, revision);
    const stored = JSON.parse(definitionXmlToJson(fake.xml, BIG)) as Json;
    expect(stored.channel.name).toBe(`${text} channel`);
    expect(stored.channel.preprocessingScript).toBe(`// ${text}\nreturn message;`);
    expect(dest(stored, 2).properties.content).toBe(`<note>${text}</note>`);
    // The masked password: the engine's own value, put back on the gateway.
    expect(dest(stored, 2).properties.password).toBe(dest(raw, 2).properties.password);
    expect(String(dest(stored, 2).properties.password)).toMatch(PLANTED);
    // In UTF-8 as itself: no `?`, no numeric reference.
    expect(fake.calls[1]?.body?.text).toContain(text);
    expect(fake.calls[1]?.body?.text).not.toContain('&#x1F600;');
    process.stdout.write(
      `\nXML save, Mirth ${version}: name, script and template with U+201C U+201D U+2013 ` +
        `U+00E9 U+1F600 stored exactly; the masked HTTP password restored from the engine\n`,
    );
  });

  it('an engine that stores something else (a windows-1252 JVM) ends stored_differs, never saved', async () => {
    const edited = read(raw);
    edited.channel.name = '“Made-up” – café';
    const fake = xmlEngine(raw, { store: (xml) => xml.replace(/[^\p{ASCII}]/gu, '?') });
    expect(
      await codeOf(runChannelSave(fake, CHANNEL_ID, JSON.stringify(edited), LIMITS, revision)),
    ).toBe('stored_differs');
    // Written once, never again.
    expect(fake.calls.filter((c) => c.method === 'PUT')).toHaveLength(1);
  });

  it('a read after the write that fails ends save_unverified, never saved', async () => {
    const edited = read(raw);
    edited.channel.description = 'Made-up description';
    const fake = xmlEngine(raw, { after: 500 });
    expect(
      await codeOf(runChannelSave(fake, CHANNEL_ID, JSON.stringify(edited), LIMITS, revision)),
    ).toBe('save_unverified');
  });

  it('a control character in the edited text ends forbidden_character before any call', async () => {
    const edited = read(raw);
    edited.channel.description = 'Made-up \u0001 description';
    const fake = xmlEngine(raw);
    expect(
      await codeOf(runChannelSave(fake, CHANNEL_ID, JSON.stringify(edited), LIMITS, revision)),
    ).toBe('forbidden_character');
    expect(fake.calls).toEqual([]);
  });

  it('another revision on the engine refuses the save; nothing is written', async () => {
    const edited = read(raw);
    edited.channel.description = 'Made-up description';
    const fake = xmlEngine(raw);
    const answer = await runChannelSave(
      fake,
      CHANNEL_ID,
      JSON.stringify(edited),
      LIMITS,
      revision - 1,
    );
    expect(answer).toMatchObject({ updated: false, revision });
    expect(fake.calls.map((c) => c.method)).toEqual(['GET']);
  });

  it.each([
    ['the address', (p: Json): void => void (p.host = 'https://other.example.test/api'), 2],
    ['the sign-in', (p: Json): void => void (p.username = 'made-up-other-user'), 2],
    [
      'the TLS setting',
      (p: Json): void => void (p.tls = String(p.tls) === 'true' ? 'false' : 'true'),
      7,
    ],
  ] as const)(
    'a masked secret never follows a connector whose %s changed: secret_destination_changed',
    async (_name, change, metaDataId) => {
      const edited = read(raw);
      change(dest(edited, metaDataId).properties as Json);
      const fake = xmlEngine(raw);
      const error = await runChannelSave(
        fake,
        CHANNEL_ID,
        JSON.stringify(edited),
        LIMITS,
        revision,
      ).catch((e: unknown) => e);
      expect((error as ChannelSaveError).code).toBe('secret_destination_changed');
      expect((error as ChannelSaveError).connectors).toEqual([metaDataId]);
      expect(fake.calls.map((c) => c.method)).toEqual(['GET']);
      expect(String((error as Error).stack)).not.toMatch(PLANTED);
    },
  );
});

// number_not_kept with XML. XML does not make it unnecessary: the read turns an element's text
// that looks like a number into a JSON number (as the engine's own JSON does), and the save
// merges parsed values, so `1.50` would go back as `1.5`. Some forms the read itself already
// rewrites (`-0` reads as `0`, `5E0` as `5`): only the engine's XML still shows them.
describe('number_not_kept with XML reads', () => {
  const raw = load('4.5.2');
  const revision = raw.channel.revision as number;
  const planted = (member: string): Json => {
    const fake = xmlEngine(raw);
    const xml = fake.xml.replace('<nextMetaDataId>', `${member}<nextMetaDataId>`);
    expect(xml).toContain(member);
    return {
      calls: fake.calls,
      async call(spec: RequestSpec) {
        fake.calls.push(spec);
        return spec.method === 'GET' ? { status: 200, body: xml } : { status: 500, body: '' };
      },
    };
  };

  it.each([
    ['a decimal with a trailing zero', '<madeUpVersion>1.50</madeUpVersion>'],
    ['an exponent', '<madeUpSize>1E3</madeUpSize>'],
    ['more digits than a double holds', '<madeUpSerial>12345678901234567890</madeUpSerial>'],
    ['a negative zero (the read gives 0)', '<madeUpZero>-0</madeUpZero>'],
    ['an exponent of zero (the read gives 5)', '<madeUpCount>5E0</madeUpCount>'],
    ['the same in a CDATA section', '<madeUpZero><![CDATA[-0]]></madeUpZero>'],
  ])('refuses before any write when the engine’s XML holds %s', async (_name, member) => {
    const fake = planted(member);
    const edited = read(raw);
    edited.channel.description = 'Made-up description';
    expect(
      await codeOf(
        runChannelSave(fake as never, CHANNEL_ID, JSON.stringify(edited), LIMITS, revision),
      ),
    ).toBe('number_not_kept');
    expect((fake.calls as RequestSpec[]).map((c) => c.method)).toEqual(['GET']);
  });

  it('xmlNumbersKept: texts that only look like numbers inside a script, and plain numbers, are kept', () => {
    expect(
      xmlNumbersKept('<a><b>1</b><c>0.5</c><d>-2</d><e>00123</e><f>var v = "1.0";</f></a>'),
    ).toBe(true);
    expect(xmlNumbersKept('<a k="1.0"/>')).toBe(false);
    expect(xmlNumbersKept('<a><b>&#45;0</b></a>')).toBe(false);
  });

  it('the made-up fixtures and the recorded channels of Mirth 4.5.2 are not refused', () => {
    expect(xmlNumbersKept(xmlOfText(JSON.stringify(load('4.0.1'))))).toBe(true);
    expect(xmlNumbersKept(xmlOfText(JSON.stringify(load('4.5.2'))))).toBe(true);
    // The engine's own XML of PR #311's recorded channels (made-up data), as it answered.
    const folder = join(FIXTURES, 'definition-xml-4.5.2');
    const refused = readdirSync(folder)
      .filter((name) => name.endsWith('.xml.gz'))
      .filter(
        (name) => !xmlNumbersKept(gunzipSync(readFileSync(join(folder, name))).toString('utf8')),
      );
    // Only the recording made to hold number forms (`1.50`, `1e5`, `-0`, `1E400`, ...) is
    // refused; the other recordings are not.
    expect(refused).toEqual(['text-cases.xml.gz']);
  });
});
