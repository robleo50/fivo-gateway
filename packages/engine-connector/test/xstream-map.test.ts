/**
 * M22 O1: the map viewer's XML answer (Mirth 4.5.2 and OIE 4.7.0 answer XML only). Made-up
 * maps in the XStream form; planted values are spelled with FAKE and must appear in no
 * answer. An answer that cannot be read is an error, never an empty map.
 */
import { describe, expect, it } from 'vitest';
import { DEFINITION_READ_KEYS, READ_CALLS, ReadError, parseXStreamMap } from '../src/index';

const PLANTED = /FAKE/;

const entry = (key: string, value: string) => `<entry><string>${key}</string>${value}</entry>`;

describe('parseXStreamMap', () => {
  it('reads keys with the kind and length of several value types, values never kept', () => {
    const body =
      '<?xml version="1.0" encoding="UTF-8"?>\n<map>\n' +
      [
        entry('text', '<string>FAKE-MAP-TEXT</string>'),
        entry('count', '<string>42</string>'),
        entry('flag', '<string>true</string>'),
        entry('asJson', '<string>{"a":"FAKE-JSON"}</string>'),
        entry('asXml', '<string>&lt;a&gt;FAKE-XML&lt;/a&gt;</string>'),
        entry('blank', '<string></string>'),
        entry('none', '<null/>'),
        entry('long', '<long>1765400000000</long>'),
        entry('bool', '<boolean>false</boolean>'),
        entry(
          'nested',
          '<linked-hash-map><entry><string>inner</string><string>FAKE-NESTED</string></entry></linked-hash-map>',
        ),
        entry(
          'object',
          '<com.example.MadeUp class="x"><field>FAKE-OBJECT</field></com.example.MadeUp>',
        ),
      ].join('\n  ') +
      '\n</map>';
    const pairs = parseXStreamMap(body);
    expect(pairs.map((p) => [p.key, p.valueType])).toEqual([
      ['text', 'text'],
      ['count', 'number'],
      ['flag', 'boolean'],
      ['asJson', 'json'],
      ['asXml', 'xml'],
      ['blank', 'empty'],
      ['none', 'empty'],
      ['long', 'number'],
      ['bool', 'boolean'],
      ['nested', 'xml'],
      ['object', 'xml'],
    ]);
    expect(pairs[0]?.length).toBe('FAKE-MAP-TEXT'.length);
    // An entity counts as the character it stands for.
    expect(pairs[4]?.length).toBe('<a>FAKE-XML</a>'.length);
    expect(pairs[9]?.length).toBeGreaterThan(0);
    expect(JSON.stringify(pairs)).not.toMatch(PLANTED);
  });

  it('an empty map is an empty list, in both forms', () => {
    expect(parseXStreamMap('<map/>')).toEqual([]);
    expect(parseXStreamMap('<map>\n</map>')).toEqual([]);
    expect(parseXStreamMap('<linked-hash-map></linked-hash-map>')).toEqual([]);
  });

  it('anything that is not such a map is bad_answer, never an empty map', () => {
    for (const body of [
      '',
      '   ',
      'FAKE plain text',
      '{"map":{"entry":[]}}',
      '<html>FAKE</html>',
      '<map><entry><string>k</string></entry></map>',
      '<map><entry><string>k</string><string>a</string><string>b</string></entry></map>',
      '<map><item><string>k</string><string>v</string></item></map>',
      '<map><entry><string>k</string><string>v</string></entry>',
      '<map><entry><string>k</string><string>v</string></entry></map><map/>',
      '<map>FAKE<entry><string>k</string><string>v</string></entry></map>',
      '<map><!-- FAKE --></map>',
      '<map><entry><string>k</string><string><![CDATA[FAKE]]></string></entry></map>',
      '<map><entry><string>k</string><string>v</strin></entry></map>',
    ]) {
      let thrown: unknown;
      try {
        parseXStreamMap(body);
      } catch (error) {
        thrown = error;
      }
      expect(thrown, body).toBeInstanceOf(ReadError);
      expect((thrown as ReadError).code, body).toBe('bad_answer');
      expect((thrown as ReadError).message).not.toMatch(PLANTED);
    }
  });

  it('a control character written as a reference is read, not refused', () => {
    // XStream writes one this way (a map value can hold a frame byte). The definition reader's
    // parser refuses it, which is why the maps keep a reader of their own.
    const [pair] = parseXStreamMap(
      `<map>${entry('frame', '<string>&#xb;FAKE&#x1c;</string>')}</map>`,
    );
    expect(pair).toEqual({ key: 'frame', valueType: 'text', length: 6 });
  });

  it('a map nested deeper than the limit is refused', () => {
    const deep = '<list>'.repeat(80) + '</list>'.repeat(80);
    expect(() => parseXStreamMap(`<map>${entry('k', deep)}</map>`)).toThrow(ReadError);
  });

  it('both map reads ask for application/xml, one accept type each', () => {
    expect(READ_CALLS.globalMap.accept).toBe('application/xml');
    expect(READ_CALLS.channelMap.accept).toBe('application/xml');
    // M20: the reads of a definition ask for XML too; definition-read.test.ts pins the list.
    // M20 U8c: and the XML reader of the named server settings (server-settings.ts).
    const xml: readonly string[] = [
      'globalMap',
      'channelMap',
      'serverSettingsXml',
      // M20 U8c: one engine alert and the list of them (engine-alerts.ts).
      'alertXml',
      'alertsXml',
      ...DEFINITION_READ_KEYS,
    ];
    expect(xml).toHaveLength(11);
    const others = Object.entries(READ_CALLS).filter(([key]) => !xml.includes(key));
    for (const [key, call] of others) expect(call.accept, key).not.toBe('application/xml');
  });
});
