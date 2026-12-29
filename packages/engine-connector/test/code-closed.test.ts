import { describe, expect, it } from 'vitest';
import type { CodeUsesInput } from '../src/code';
import { readCodeUses } from '../src/code';
import {
  channel,
  connector,
  scriptState,
  stateOf,
  step,
  usesOf,
  writer,
} from './code-uses.helpers';

// M35, gate B, C5: "no use" is said only of a script that was understood to its end. What the
// engine's Rhino does with each form below was run with its own jar (1.7.13, the same file in
// Mirth 4.5.2 and OIE 4.7.0), in a container, not on an engine. All made up.

const SOCKET = "new java.net.Socket('192.0.2.1', 1);";
const FOUND = ['network send 192.0.2.1:1 found'];
const found = (text: string): string[] => usesOf(text).map((line) => line.replace(/ @\d+$/, ''));
const template = (text: string, name = 'Made up'): Partial<CodeUsesInput> => ({
  templates: [{ name, type: 'function', text, contexts: [] }],
});

describe('where a line and a comment end, as Rhino has it', () => {
  it.each([
    ['CR', `a = 1; // x\r${SOCKET}`],
    ['LINE SEPARATOR', `a = 1; // x\u2028${SOCKET}`],
    ['PARAGRAPH SEPARATOR', `a = 1; // x\u2029${SOCKET}`],
    ['between <!-- and -->', `<!--\n${SOCKET}\n-->`],
    ['<!-- and a CR', `<!-- x\r${SOCKET}`],
    ['<!-- where a value is wanted', `var a = <!-- x -->\n 5; ${SOCKET}`],
    ['--> first on its line', `a = 1\n --> x\n${SOCKET}`],
    ['--> that is no comment', `while (n --> 0) { ${SOCKET} }`],
    ['a regular expression behind a condition', `if (a) /"/.test(b); ${SOCKET} c = "";`],
    ['a member called in', `var a = b.in / 2; ${SOCKET} c = 1 / 2;`],
    ['spaces of Unicode', `var\u2003a\u3000= 1;\u00a0${SOCKET}`],
    ['a text that goes on in the next line', `a = 'x\\\r\ny'; ${SOCKET}`],
  ])('%s: the use is found', (_, code) => {
    expect(found(code)).toEqual(FOUND);
  });
  it.each([
    ['a comment that ends early', `/* a *\u200d/ ${SOCKET} /* */`],
    ['a comment that starts with a dropped character', `/\u200d/ x\n${SOCKET}`],
    ['a name with a dropped character', `ev\u200dal(a);`],
    ['a / behind }', `var a = {}/c.send()/1;`],
    ['a tagged text', 'send`a`;'],
    ['a / behind of', 'var of = 4; a = of / c.send() / 2;'],
  ])('%s: not read', (_, code) => {
    expect(scriptState(code)).toMatch(/^not_read/);
  });
  it('a word of a comment is still no use', () => {
    for (const code of [
      `// ${SOCKET}`,
      `<!-- ${SOCKET}`,
      `/* ${SOCKET} */`,
      `a = 1\n--> ${SOCKET}`,
    ])
      expect(scriptState(code)).toBe('no_use');
  });
  it('escapes of a text are worked out as the engine does', () => {
    expect(found("new java.net.Socket('\\61\\71\\62.0.2.1', 1);")).toEqual(FOUND);
    expect(found("new java.net.Socket('192.0.\\\n2.1', 1);")).toEqual(FOUND);
  });
});

const NOT_UNDERSTOOD: [name: string, code: string, more?: Partial<CodeUsesInput>][] = [
  // As the gate reported them
  ['a client of a map, put', "var c = globalMap.get('client'); c.put('a', msg);"],
  ['a client of a map, append', "var c = globalMap.get('client'); c.append('a');"],
  ['a thread', 'new java.lang.Thread(x).start();'],
  ['replace with a method of a client', "var c = $g('client'); $('a').replace(/a/g, c.send);"],
  [
    'a method handed to a function',
    "var c = $g('client'); function call(l, f) { l.forEach(f); } call(['a'], c.send);",
  ],
  // Receivers
  ['without a name', "globalMap.get('client').put('a', 1);"],
  ['$gc', "$gc('client').add(msg);"],
  ['$', "$('client').remove('a');"],
  ['through the message', "connectorMessage.getChannelMap().get('client').put('a', 1);"],
  ['through another name of the map', "var m = globalMap; m.get('client').put('a', 1);"],
  ['through a second name', "var c = $g('client'); var d = c; d.put('a', 1);"],
  ['through a condition', "var c = a ? new java.util.HashMap() : $g('client'); c.put('a', 1);"],
  ['through ||', "var c = $g('client') || {}; c.put('a', 1);"],
  ['through a comma', "var c = (0, $g('client')); c.put('a', 1);"],
  ['through an assignment', "var c; (c = $g('client')).put('a', 1);"],
  ['through a parameter', "function f(c) { c.put('a', 1); } f($g('client'));"],
  ['a parameter nobody gives', "var f = function (c) { c.put('a', 1); };"],
  ['through a function', "function get() { return $g('client'); } get().put('a', 1);"],
  ['through an object', "var o = { c: $g('client') }; o.c.put('a', 1);"],
  ['through a member', "var o = {}; o.c = $g('client'); o.c.put('a', 1);"],
  [
    'through a member under a second name',
    "var o = {}; var p = o; p.c = $g('client'); o.c.put('a', 1);",
  ],
  ['through a key', "var o = {}; o[k] = $g('client'); o.c.put('a', 1);"],
  [
    'through a key of what JSON gave',
    "var o = JSON.parse(a); o[k] = $g('client'); o.c.put('a', 1);",
  ],
  ['through a list', "var l = []; l.push($g('client')); l[0].put('a', 1);"],
  ['through a list written out', "[$g('client')][0].put('a', 1);"],
  [
    'through a list of Java',
    "var l = new java.util.ArrayList(); l.add($g('client')); l.get(0).put('a', 1);",
  ],
  ['through Arrays', "java.util.Arrays.asList($g('client')).get(0).put('a', 1);"],
  ['through Objects', "java.util.Objects.requireNonNull($g('client')).put('a', 1);"],
  ['through Optional', "java.util.Optional.of($g('client')).get().put('a', 1);"],
  ['through a loop', "for each (var c in [$g('client')]) { c.put('a', 1); }"],
  ['through a destructuring', "var c = ''; [c] = [$g('client')]; c.put('a', 1);"],
  ['through forEach', "[$g('client')].forEach(function (c) { c.put('a', 1); });"],
  ['through a map of the channel', "$c('c', $g('client')); $c('c').put('a', 1);"],
  ['through a map and a key', "$c('c', 'x'); $c(k, $g('client')); $c('c').put('a', 1);"],
  [
    'a name another function changes',
    "var c = {}; init(); c.put('a', 1); function init() { c = $g('client'); }",
  ],
  [
    'a name that is given only sometimes',
    "if (a) var c = 'x'; c.put('a', 1);",
    template("c = $g('client');"),
  ],
  ['behind catch', "try { throw $g('client'); } catch (e) { e.put('a', 1); }"],
  ['a member with the name of a class', "var c = $g('client'); c.String.put('a', 1);"],
  ['a name of the engine that was changed', "var globalMap = $g('client'); globalMap.put('a', 1);"],
  ['a method with a name of its own', "var o = { put: function () {} }; $g('client').put('a', 1);"],
  // Members, functions, globals
  ['a member that is a call', "var a = $g('client').data;"],
  ['a global nobody knows', 'var a = client.data;'],
  ['a method that is stored', "var o = {}; o.go = $g('client').send; o.go('a');"],
  ['a loop over a thing of a map', "for each (var a in $g('files')) { b = 1; }"],
  ['sort with a function nobody knows', "['b'].sort($g('client').compare);"],
  ['forEach with a parameter', "function f(g) { ['a'].forEach(g); }"],
  ['JSON.stringify with one', 'function f(g) { JSON.stringify({}, g); }'],
  [
    'a function of a template that is handed on',
    "['a'].forEach(tell);",
    template("function tell(a) { $g('client').put(a, 1); }"),
  ],
  ['a template that is linked and not read', "$c('a', 1);", template('/*')],
  // Classes that can do more
  ['System.load', "java.lang.System.load('/x');"],
  ['a timer', 'new java.util.Timer().schedule(x, 1);'],
  ['new without brackets', 'var c = new Packages.com.acme.Client; '],
  ['the logger, taken apart', 'logger.getLoggerContext().reconfigure();'],
  ['a thing read from bytes', 'new java.io.ObjectInputStream(a).readObject().put(1, 2);'],
];

describe('what is not understood is not "no use"', () => {
  it.each(NOT_UNDERSTOOD)('%s', (_, code, more = {}) => {
    expect(scriptState(code, more)).toMatch(/^not_read/);
  });
  it('with a use in it: the use is listed, and the script is not read to its end', () => {
    const result = readCodeUses(writer(`${SOCKET} $g('client').put('a', 1);`));
    expect(stateOf(result)).toBe('not_read:unknown_class');
    expect(result.uses).toHaveLength(1);
  });
  it('a function of a template that is handed on: its use is found', () => {
    const more = template(`function tell(a) { ${SOCKET} }`);
    expect(usesOf("['a'].forEach(tell);", more)).toEqual([
      'network send 192.0.2.1:1 found in Made up @1',
    ]);
  });
});

describe('a stream or a function out of a map, inside something harmless', () => {
  it.each([
    "new java.io.BufferedReader($g('r')).readLine();",
    "var r = new java.io.InputStreamReader($g('in'), 'UTF-8'); r.read();",
    "new java.io.DataOutputStream($g('out')).writeBytes('x');",
    "var g = new java.util.zip.GZIPOutputStream($g('out')); g.write(1);",
    "var out = $g('out'); new java.io.BufferedOutputStream(out).write(1);",
    "new java.util.Scanner($g('in')).nextLine();",
    "new org.dom4j.io.XMLWriter($g('out')).write(a);",
    "new java.io.ByteArrayOutputStream().writeTo($g('out'));",
    "new java.util.Properties().load($g('in'));",
    "org.apache.commons.io.IOUtils.toString($g('in'));",
    "org.apache.commons.io.IOUtils.write('a', $g('out'));",
    "new com.fasterxml.jackson.databind.ObjectMapper().writeValue($g('out'), 'a');",
    "var o = { toString: $g('fn') }; '' + o;",
    "java.lang.Class.forName('com.example.Sender').newInstance();",
    "java.lang.Class.forName('com.example.Sender');",
    "var o = {}; o.valueOf = $g('fn'); o + 1;",
    "String.prototype.trim = $g('fn'); 'a'.trim();",
    "var o = {}; o.__proto__ = $g('client');",
  ])('%s', (code) => {
    expect(scriptState(code)).toMatch(/^not_read/);
  });
  it.each([
    "String.prototype.pad = function () { return '0' + this; }; $c('a', 'x'.pad());",
    "var o = { toString: function () { return 'a'; } }; $c('a', '' + o);",
    "new java.io.BufferedReader(new java.io.StringReader($('x'))).readLine();",
    'var b = new java.io.ByteArrayOutputStream(); new java.util.zip.GZIPOutputStream(b).write(1);',
    'new java.util.Scanner(msg.toString()).nextLine();',
  ])('no use: %s', (code) => {
    expect(scriptState(code)).toBe('no_use');
  });
});

describe('ordinary code that looks like it', () => {
  it.each([
    "var m = new java.util.HashMap(); m.put('a', 1); $c('m', m); $c('m').put('b', 2);",
    "var o = { a: [] }; o.a.push(msg['PID']['PID.3'].toString()); $c('o', JSON.stringify(o));",
    "var rows = JSON.parse($('body')); for each (var r in rows.items) { r.codes.push('x'); }",
    "var list = msg['OBX'].toString().split('|'); list.map(function (a) { return a.trim(); }).sort();",
    "var x = $('a'); x = x.toString().replace(/a/g, 'b'); x = x.replace('b', function (m) { return m; });",
    "var h = $s('headers').getHeader('Content-Type'); $c('h', h);",
    "function pad(n) { return ('0' + n).slice(-2); } $c('d', pad(new Date().getMonth()));",
    "var sb = new java.lang.StringBuilder(); sb.append('a').append('b'); $c('s', sb.reverse().toString());",
    "var r = responseMap.get('Results'); if (r.getStatus() == SENT) { $c('m', r.getMessage()); }",
    "for (var i = 0; i < msg['OBX'].length(); i++) { var s = msg['OBX'][i]; s.appendChild(<a/>); }",
    "var seen = {}; for each (var o in msg..OBR) { var k = o['OBR.4'].toString(); seen[k] = true; }",
    'java.lang.Thread.sleep(10); var t = java.lang.System.currentTimeMillis();',
  ])('no use: %s', (code) => {
    expect(scriptState(code)).toBe('no_use');
  });
});

describe('a style sheet', () => {
  const state = (body: string, head = ''): string =>
    stateOf(
      readCodeUses(
        channel({
          connectors: [
            connector(0, {
              steps: [
                step(0, '', {
                  type: 'xslt',
                  expressions: ['msg'],
                  stylesheet: `<xsl:stylesheet version="2.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"${head}><xsl:template match="/">${body}</xsl:template></xsl:stylesheet>`,
                }),
              ],
            }),
          ],
        }),
      ),
    );
  it.each([
    `<xsl:copy-of select="doc('https://a.example.invalid')"/>`,
    `<xsl:copy-of select="doc ('a')"/>`,
    `<xsl:copy-of select="fn:doc('a')"/>`,
    `<xsl:copy-of select="d&#111;c('a')"/>`,
    `<xsl:copy-of select="doc(: x :)('a')"/>`,
    `<xsl:copy-of select="document('a')"/>`,
    `<xsl:value-of select="json-doc('a')"/>`,
    `<xsl:value-of select="unparsed-text('a')"/>`,
    `<xsl:value-of select="ext:send(.)"/>`,
    `<xsl:value-of select='uri-collection("a")'/>`,
    `<xsl:evaluate xpath="$a"/>`,
    `<a b="{doc('a')}"/>`,
  ])('not read: %s', (body) => {
    expect(state(body)).toBe('not_read:outside_file');
  });
  it('what works on the message only is no use', () => {
    expect(
      state(
        `<xsl:for-each select="//a[position() &gt; 1 and not(@b)]"><xsl:value-of select="concat(substring(@c, 1, 2), ancestor::node()[1], format-number(sum(d), '0.0'))"/>&#10;Results (final)</xsl:for-each>`,
      ),
    ).toBe('no_use');
  });
});

describe('a fault nobody foresaw', () => {
  it('every place is said, those inside an iterator and the statement after a row too', () => {
    const input = channel({
      scripts: [{ kind: 'deploy', text: 'a' }],
      connectors: [
        connector(0, {
          steps: [{ number: 3, type: 'iterator', on: true, steps: [step(0, 'a'), step(1, 'b')] }],
          scripts: [{ kind: 'after_script', text: 'a', on: false }],
          database: { url: '', statement: 'a', afterStatement: 'b' },
        }),
      ],
      configuration: () => undefined,
    });
    const expected = readCodeUses(input).scripts.map((one) => JSON.stringify([one.place, one.on]));
    // The global scripts are looked at first: a fault there comes before anything was read.
    const broken = Object.defineProperty({ ...input }, 'globalScripts', {
      get: () => {
        throw new Error('MK1');
      },
    });
    const result = readCodeUses(broken);
    expect(result.scripts.map((one) => JSON.stringify([one.place, one.on]))).toEqual(
      expect.arrayContaining(expected),
    );
    expect(result.scripts.every((one) => one.state === 'not_read')).toBe(true);
    expect(JSON.stringify(result)).not.toContain('MK1');
  });
});
