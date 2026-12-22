import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { gunzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import {
  DEFINITION_XML_MAX_DEPTH,
  DefinitionXmlError,
  compareChannelDefinitions,
  definitionXmlToJson,
  runBackup,
} from '../src/index';
import { definitionXmlOf } from './helpers/definition-xml';

// M20: a channel definition is read as XML and converted on the gateway to the engine's own
// JSON text. The recordings are made-up channels on two local Mirth Connect 4.5.2 containers
// (fixtures/definition-xml-4.5.2/README.md): the engine's XML and JSON answers of each.

const FIXTURES = path.join(import.meta.dirname, 'fixtures');
const RECORDED = path.join(FIXTURES, 'definition-xml-4.5.2');
const MAX = 16 * 1024 * 1024;

interface Answer {
  xml_sha256: string;
  json_status: number;
  json_sha256: string | null;
}
interface Recorded {
  name: string;
  utf8: Answer;
  cp1252: Answer;
}
const recording = JSON.parse(readFileSync(path.join(RECORDED, 'recording.json'), 'utf8')) as {
  channels: Recorded[];
};
const sha256 = (bytes: Buffer | string): string => createHash('sha256').update(bytes).digest('hex');
const xmlOf = (name: string): Buffer =>
  gunzipSync(readFileSync(path.join(RECORDED, `${name}.xml.gz`)));
const jsonOf = (name: string): Buffer =>
  gunzipSync(readFileSync(path.join(RECORDED, `${name}.json.gz`)));
const convert = (xml: string): string => definitionXmlToJson(xml, MAX);

describe('parity with the engine: recorded XML against recorded JSON (Mirth 4.5.2)', () => {
  const answered = recording.channels.filter((channel) => channel.utf8.json_status === 200);

  it('covers the recording: 28 channels, the same XML from both engines', () => {
    expect(recording.channels).toHaveLength(28);
    expect(answered).toHaveLength(27);
    for (const channel of recording.channels) {
      expect(channel.cp1252.xml_sha256, channel.name).toBe(channel.utf8.xml_sha256);
      expect(sha256(xmlOf(channel.name)), channel.name).toBe(channel.utf8.xml_sha256);
    }
  });

  it.each(answered.map((channel) => [channel.name, channel] as const))(
    '%s: the converted XML is the engine’s JSON, byte for byte',
    (name, channel) => {
      const json = jsonOf(name);
      expect(sha256(json)).toBe(channel.utf8.json_sha256);
      const converted = definitionXmlToJson(xmlOf(name), MAX);
      expect(Buffer.from(converted, 'utf8').equals(json)).toBe(true);
      expect(JSON.parse(converted)).toEqual(JSON.parse(json.toString('utf8')));
      // Where the windows-1252 engine answered its JSON form at all, it is the same text.
      if (channel.cp1252.json_status === 200) {
        expect(channel.cp1252.json_sha256).toBe(channel.utf8.json_sha256);
      }
    },
  );

  it('the windows-1252 engine: its JSON form fails with 500 where the XML gives the right characters', () => {
    const failed = recording.channels
      .filter((channel) => channel.cp1252.json_status !== 200 && channel.utf8.json_status === 200)
      .map((channel) => channel.name);
    expect(failed).toEqual([
      'text-cases',
      'charset-u-201d',
      'charset-u-1f44d',
      'charset-u-1f34f',
      'charset-u-0141',
    ]);
    // The same XML came from that engine (checked above), so this is what it now reads.
    const expected: Record<string, string> = {
      'charset-u-201d': 'var s = "“quoted”";',
      'charset-u-1f44d': '// thumbs \u{1F44D}',
      'charset-u-1f34f': '// apple \u{1F34F}',
      'charset-u-0141': '// Łódź',
    };
    for (const [name, script] of Object.entries(expected)) {
      const value = JSON.parse(definitionXmlToJson(xmlOf(name), MAX)) as {
        channel: { deployScript: string; description: string };
      };
      expect(value.channel.deployScript).toBe(script);
      expect(value.channel.description).toBe(`Made up ${script}`);
    }
    // Characters whose UTF-8 form has none of the bytes 81, 8D, 8F, 90, 9D still answer.
    for (const name of ['charset-u-2013', 'charset-u-00e9', 'charset-u-1f600']) {
      expect(recording.channels.find((channel) => channel.name === name)?.cp1252.json_status).toBe(
        200,
      );
    }
  });

  it('a control character: the engine cannot answer it as JSON, and the XML is refused too', () => {
    const channel = recording.channels.find((one) => one.name === 'control-character');
    expect(channel?.utf8.json_status).toBe(500);
    expect(channel?.cp1252.json_status).toBe(500);
    expect(existsSync(path.join(RECORDED, 'control-character.json.gz'))).toBe(false);
    // The engine writes `&#x1;`, which XML 1.0 forbids: bad_answer before and after M20.
    expect(() => definitionXmlToJson(xmlOf('control-character'), MAX)).toThrow(DefinitionXmlError);
  });

  it('the text cases hold what was planted: spaces, tabs, CR LF, markup, words and numbers', () => {
    const value = JSON.parse(convert(xmlOf('text-cases').toString('utf8'))) as {
      channel: Record<string, unknown> & {
        sourceConnector: {
          transformer: {
            elements: Record<string, { name: string; script: unknown }[]>;
          };
        };
      };
    };
    const steps = new Map(
      (
        value.channel.sourceConnector.transformer.elements[
          'com.mirth.connect.plugins.javascriptstep.JavaScriptStep'
        ] ?? []
      ).map((step) => [step.name, step.script]),
    );
    expect(Object.fromEntries(steps)).toMatchObject({
      'leading and trailing spaces': '   var a = 1;   ',
      tabs: '\tif (a) {\n\t\treturn\ttrue;\n\t}',
      'cr lf': 'line one\r\nline two\r\n',
      'lone cr': 'a\rb',
      'less than and ampersand': 'if (a < b && c > d) { x = "<tag attr=\'v\'>&amp;</tag>"; }',
      'cdata like': 'var x = "<![CDATA[ not a section ]]>"; // ]]> and <!-- not a comment -->',
      'doctype like': 'var d = "<!DOCTYPE html>"; var e = "&unknown; &#65; &#x41;";',
      'word true': true,
      'word false': false,
      'word null': null,
      'word True': 'True',
      integer: 42,
      'negative integer': -7,
      decimal: 1.5,
      exponent: 100000,
      'leading zero': '007',
      'plus sign': '+5',
      'number with space': ' 42',
      'number with newline': '42\n',
      'only spaces': '   ',
      'only newline': '\n',
      'only tab': '\t',
      empty: null,
      'right double quote U+201D': 'var s = "“quoted”";',
      'en dash U+2013': '// a – b',
      emoji: '// \u{1F600} \u{1F44D} \u{1F34F} \u{1F468}‍\u{1F469}‍\u{1F467}',
    });
    expect(value.channel.description).toBe(
      '  Leading spaces, a tab\there, "quotes", <angle> & ampersand.\r\nSecond line.  ',
    );
    expect(value.channel.deployScript).toBe(true);
    expect(value.channel.undeployScript).toBeNull();
  });

  it('a 1 MB script converts whole', () => {
    const value = JSON.parse(definitionXmlToJson(xmlOf('one-megabyte-script'), MAX)) as {
      channel: { preprocessingScript: string };
    };
    expect(Buffer.byteLength(value.channel.preprocessingScript, 'utf8')).toBeGreaterThan(1_048_576);
  });
});

describe('the stored backup of an unchanged channel', () => {
  it.each(
    recording.channels
      .filter((channel) => channel.utf8.json_status === 200)
      .map((channel) => [channel.name, channel] as const),
  )('%s: the backup read from XML has the hash of the JSON backup', async (name, channel) => {
    const xml = xmlOf(name).toString('utf8');
    const id = /<id>([0-9a-f-]{36})<\/id>/.exec(xml)?.[1] ?? '';
    const answer = await runBackup(
      { call: () => Promise.resolve({ status: 200, body: xml }) },
      'backup.channel',
      { channel_id: id },
      { maxDefinitionBytes: MAX },
    );
    // packages/domain stores sha256(definition) as the backup's hash.
    expect(sha256(answer.definition)).toBe(channel.utf8.json_sha256);
    expect(answer.revision).toBe(1);
    // And the change history's compare of the old (JSON) and new (XML) backup finds nothing.
    const compared = compareChannelDefinitions(jsonOf(name).toString('utf8'), answer.definition);
    expect(compared.details).toEqual([]);
    expect(compared.code).toEqual([]);
  });
});

describe('the engine’s rules, one at a time', () => {
  const cases: [string, string, string][] = [
    ['an empty element is null', '<a><b/><c></c></a>', '{"a":{"b":null,"c":null}}'],
    ['text only', '<a>x</a>', '{"a":"x"}'],
    [
      'attributes first, as text',
      '<a n="1" t="true"><b>2</b></a>',
      '{"a":{"@n":"1","@t":"true","b":2}}',
    ],
    ['attributes and text', '<a k="v">x</a>', '{"a":{"@k":"v","$":"x"}}'],
    ['attributes only', '<a k="v"/>', '{"a":{"@k":"v"}}'],
    [
      'one child is an object, two are an array',
      '<a><b>1</b><c>1</c><c>2</c></a>',
      '{"a":{"b":1,"c":[1,2]}}',
    ],
    [
      'same-named children are grouped at the first one’s place',
      '<a><b>1</b><c/><b>2</b></a>',
      '{"a":{"b":[1,2],"c":null}}',
    ],
    ['whitespace between elements is dropped', '<a>\n  <b>x</b>\n</a>', '{"a":{"b":"x"}}'],
    [
      'whitespace-only text of a leaf is kept',
      '<a><b>  </b><c k="v"> </c></a>',
      '{"a":{"b":"  ","c":{"@k":"v","$":" "}}}',
    ],
    ['text is never trimmed', '<a> x </a>', '{"a":" x "}'],
    [
      'words',
      '<a><b>true</b><b>false</b><b>null</b><b>TRUE</b></a>',
      '{"a":{"b":[true,false,null,"TRUE"]}}',
    ],
    ['a comment is ignored', '<a><!-- c --><b>1</b><!-- d --></a>', '{"a":{"b":1}}'],
    ['a CDATA section is text', '<a><![CDATA[<x> & ]]>y</a>', '{"a":"<x> & y"}'],
    [
      'the five entities and character references',
      '<a>&lt;&gt;&amp;&quot;&apos;&#65;&#x42;&#xd;</a>',
      '{"a":"<>&\\"\'AB\\r"}',
    ],
    ['escapes', '<a>q" b\\ t\t n\n s/ u </a>', '{"a":"q\\" b\\\\ t\\t n\\n s/ u "}'],
    ['a literal CR LF is one line feed (XML 1.0)', '<a>x\r\ny</a>', '{"a":"x\\ny"}'],
    ['an XML declaration is accepted', '<?xml version="1.0" encoding="UTF-8"?><a/>', '{"a":null}'],
    ['a byte order mark is dropped', '﻿<a/>', '{"a":null}'],
  ];
  it.each(cases)('%s', (_name, xml, json) => {
    expect(convert(xml)).toBe(json);
    expect(() => JSON.parse(json) as unknown).not.toThrow();
  });

  it('a long text of characters outside the basic plane comes back whole, wherever a piece ends', () => {
    const thumbs = String.fromCodePoint(0x1f44d);
    for (const lead of ['', 'x', 'xx', 'xxx']) {
      const text = lead + thumbs.repeat(70_000);
      expect(JSON.parse(convert(`<a>${text}</a>`)), `lead ${lead.length}`).toEqual({ a: text });
    }
  });

  it('numbers are written as java.math.BigDecimal.toString writes them', () => {
    const numbers: [string, string][] = [
      ['0', '0'],
      ['-0', '0'],
      ['-0.00', '0.00'],
      ['42', '42'],
      ['-7', '-7'],
      ['1.50', '1.50'],
      ['0.0000001', '1E-7'],
      ['0.00000012', '1.2E-7'],
      ['0.000001', '0.000001'],
      ['1e5', '1E+5'],
      ['12E+2', '1.2E+3'],
      ['2.5E-3', '0.0025'],
      ['100e-2', '1.00'],
      ['1E400', '1E+400'],
      ['0e5', '0E+5'],
      ['123456789012345678901234567890', '123456789012345678901234567890'],
      ['3.141592653589793238462643383279', '3.141592653589793238462643383279'],
    ];
    for (const [text, written] of numbers)
      expect(convert(`<a>${text}</a>`), text).toBe(`{"a":${written}}`);
    // Not numbers for the engine: they stay text.
    for (const text of [
      '007',
      '+5',
      '1.',
      '.5',
      '1e',
      '0x10',
      ' 1',
      '1 ',
      'NaN',
      '1e99999999999',
    ]) {
      expect(convert(`<a>${text}</a>`), text).toBe(`{"a":"${text}"}`);
    }
  });
});

describe('the made-up JSON fixtures and their XML twins', () => {
  const load = (file: string): unknown =>
    JSON.parse(readFileSync(path.join(FIXTURES, file), 'utf8'));
  const synthetic = load('reads-4.5.2/synthetic.json') as {
    calls: Record<string, { body: unknown }>;
  };
  const fixtures: [string, unknown][] = [
    ['channel-definition-4.5.2/channel.json', load('channel-definition-4.5.2/channel.json')],
    ['channel-definition-4.0.1/channel.json', load('channel-definition-4.0.1/channel.json')],
    ['reads-4.5.2/synthetic.json read-channel', synthetic.calls['read-channel']?.body],
  ];
  /** What the engine's JSON form never holds, though a hand-written fixture may. */
  const asTheEngine = (value: unknown): unknown => {
    if (Array.isArray(value)) {
      return value.length === 1 ? asTheEngine(value[0]) : value.map(asTheEngine);
    }
    if (typeof value === 'object' && value !== null) {
      return Object.fromEntries(Object.entries(value).map(([key, one]) => [key, asTheEngine(one)]));
    }
    if (value === '') return null;
    if (typeof value === 'string' && /^-?(0|[1-9][0-9]*)$/.test(value)) return Number(value);
    return value;
  };
  it.each(fixtures)('%s: twin, convert, and the same definition comes back', (_name, fixture) => {
    const converted = JSON.parse(convert(definitionXmlOf(fixture))) as unknown;
    // Three differences, all where the fixture is not what an engine sends: an empty text is
    // null, a list of one is the one, and a text of digits is a number.
    expect(converted).toEqual(asTheEngine(fixture));
    // A second trip changes nothing.
    expect(JSON.parse(convert(definitionXmlOf(converted)))).toEqual(converted);
  });
});

describe('hostile and broken XML: the one fixed code, and none of the text', () => {
  const PLANTED = 'FAKE-planted-xml-secret-91';
  const refused: [string, string | Uint8Array][] = [
    ['a DOCTYPE', `<!DOCTYPE channel><channel>${PLANTED}</channel>`],
    ['a DOCTYPE in lower case', `<!doctype channel><channel>${PLANTED}</channel>`],
    [
      'billion laughs',
      `<!DOCTYPE a [<!ENTITY l "${PLANTED}"><!ENTITY l2 "&l;&l;&l;&l;&l;&l;&l;&l;"><!ENTITY l3 "&l2;&l2;&l2;&l2;&l2;&l2;&l2;&l2;">]><a>&l3;</a>`,
    ],
    [
      'an external entity',
      `<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;${PLANTED}</a>`,
    ],
    ['an external DTD', `<!DOCTYPE a SYSTEM "http://127.0.0.1/${PLANTED}.dtd"><a/>`],
    [
      'a parameter entity',
      `<!DOCTYPE a [<!ENTITY % p SYSTEM "http://127.0.0.1/${PLANTED}">%p;]><a/>`,
    ],
    ['an entity that is not one of the five', `<a>&nbsp;${PLANTED}</a>`],
    ['an unclosed tag', `<channel><name>${PLANTED}</name>`],
    ['a wrong closing tag', `<a><b>${PLANTED}</c></a>`],
    ['two roots', `<a>${PLANTED}</a><b/>`],
    ['text outside the root', `<a/>${PLANTED}`],
    ['no element at all', PLANTED],
    ['the engine’s JSON form', `{"channel":{"name":"${PLANTED}"}}`],
    ['an empty text', ''],
    ['a processing instruction', `<a><?xml-multiple b?><b>${PLANTED}</b></a>`],
    ['a namespace prefix', `<x:a xmlns:x="urn:made-up">${PLANTED}</x:a>`],
    ['a default namespace', `<a xmlns="urn:made-up">${PLANTED}</a>`],
    ['text beside an element', `<a>${PLANTED}<b/></a>`],
    ['text after an element', `<a><b/>${PLANTED}</a>`],
    ['a character XML 1.0 forbids', `<a>${PLANTED}&#x1;</a>`],
    ['an unquoted attribute', `<a k=${PLANTED}/>`],
    ['a duplicate attribute', `<a k="1" k="${PLANTED}"/>`],
    [
      'another encoding in the declaration',
      `<?xml version="1.0" encoding="ISO-8859-1"?><a>${PLANTED}</a>`,
    ],
    [
      'bytes that are not UTF-8',
      Buffer.concat([Buffer.from(`<a>${PLANTED}`), Buffer.from([0xe2, 0x80]), Buffer.from('</a>')]),
    ],
    [
      'a lone continuation byte',
      Buffer.concat([Buffer.from('<a>'), Buffer.from([0x9d]), Buffer.from('</a>')]),
    ],
    [
      'a depth bomb',
      `${'<a>'.repeat(DEFINITION_XML_MAX_DEPTH + 1)}${PLANTED}${'</a>'.repeat(DEFINITION_XML_MAX_DEPTH + 1)}`,
    ],
    ['a deeper depth bomb', `${'<a>'.repeat(200_000)}`],
  ];
  it.each(refused)('%s is bad_xml', (_name, xml) => {
    let thrown: unknown;
    try {
      definitionXmlToJson(xml, MAX);
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBeInstanceOf(DefinitionXmlError);
    const error = thrown as DefinitionXmlError;
    expect(error.code).toBe('bad_xml');
    expect(error.message).toBe('definition xml: bad_xml');
    expect(`${error.message} ${error.stack ?? ''} ${JSON.stringify(error)}`).not.toContain(PLANTED);
    expect((error as { cause?: unknown }).cause).toBeUndefined();
  });

  it('the deepest nesting accepted is the limit itself', () => {
    const n = DEFINITION_XML_MAX_DEPTH;
    expect(() => convert(`${'<a>'.repeat(n)}x${'</a>'.repeat(n)}`)).not.toThrow();
  });

  it('oversize: the XML over the limit, and a JSON text that grows over it, are too_large', () => {
    const big = `<a>${PLANTED.repeat(100)}</a>`;
    const code = (run: () => unknown): string => {
      try {
        run();
      } catch (error) {
        expect(String((error as Error).message)).not.toContain(PLANTED);
        return (error as DefinitionXmlError).code;
      }
      return 'none';
    };
    expect(code(() => definitionXmlToJson(big, 100))).toBe('too_large');
    expect(code(() => definitionXmlToJson(Buffer.from(big), 100))).toBe('too_large');
    // `<a><b/>…</a>`: 4 bytes of XML per element become 5 bytes of JSON.
    const grows = `<a>${'<b/>'.repeat(1000)}</a>`;
    expect(Buffer.byteLength(grows)).toBeLessThanOrEqual(4100);
    expect(code(() => definitionXmlToJson(grows, 4100))).toBe('too_large');
    expect(code(() => definitionXmlToJson(grows, 6000))).toBe('none');
    // Measured in bytes, not characters.
    const wide = `<a>${'\u{1F44D}'.repeat(100)}</a>`;
    expect(code(() => definitionXmlToJson(wide, 200))).toBe('too_large');
    expect(code(() => definitionXmlToJson(wide, 500))).toBe('none');
  });
});
