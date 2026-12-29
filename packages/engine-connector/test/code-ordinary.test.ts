import { describe, expect, it } from 'vitest';
import { readCodeUses } from '../src/code';
import { stateOf, writer } from './code-uses.helpers';

// M35 O2, finding 3 of the review: a script is "no use" only when the reader knows every class and
// every method in it. Ordinary filter and transformer code must still be read. All made up.

const ORDINARY: [name: string, code: string][] = [
  [
    'a filter on a field',
    "return msg['PID']['PID.3']['PID.3.1'].toString() != '' && msg['PV1']['PV1.2']['PV1.2.1'].toString() == 'O';",
  ],
  [
    'segments in a loop',
    "for each (var obx in msg..OBX) { if (obx['OBX.3']['OBX.3.1'].toString().indexOf('GLU') >= 0) { obx['OBX.5']['OBX.5.1'] = obx['OBX.5']['OBX.5.1'].toString().trim(); } }",
  ],
  [
    'segments by index',
    "for (var i = 0; i < msg['OBX'].length(); i++) { var seg = msg['OBX'][i]; if (seg['OBX.2']['OBX.2.1'].toString() == 'TX') { delete msg['OBX'][i]; i--; } }",
  ],
  [
    'a new segment',
    "var nte = createSegment('NTE', msg, 0); nte['NTE.1']['NTE.1.1'] = '1'; msg.appendChild(<ZZZ><ZZZ.1>{$('id')}</ZZZ.1></ZZZ>);",
  ],
  [
    'dates of Java',
    "var f = new java.text.SimpleDateFormat('yyyyMMdd'); f.setLenient(false); var d = f.parse(msg['PID']['PID.7']['PID.7.1'].toString()); var c = java.util.Calendar.getInstance(); c.setTime(d); c.add(java.util.Calendar.DAY_OF_MONTH, 1); $c('next', f.format(c.getTime()));",
  ],
  [
    'dates of the engine',
    "$c('at', DateUtil.convertDate('yyyyMMdd', 'MM/dd/yyyy', $('day'))); $c('now', DateUtil.getCurrentDate('yyyyMMddHHmmss'));",
  ],
  [
    'dates of java.time',
    "var t = java.time.LocalDate.parse('2024-01-02').plusDays(3); var p = java.time.format.DateTimeFormatter.ofPattern('yyyy'); $c('y', t.format(p));",
  ],
  [
    'dates of JavaScript',
    "var d = new Date(); var y = d.getFullYear() + '-' + ('0' + (d.getMonth() + 1)).slice(-2); tmp['at'] = y;",
  ],
  [
    'JSON to JSON',
    "var body = JSON.parse(connectorMessage.getRawData()); var out = { items: body.items.map(function (one) { return one.code.toUpperCase(); }).filter(function (code) { return code.length > 0; }) }; channelMap.put('out', JSON.stringify(out));",
  ],
  [
    'lists and maps',
    "var list = new java.util.ArrayList(); list.add('a'); java.util.Collections.sort(list); var it = list.iterator(); while (it.hasNext()) { logger.debug(it.next()); } var m = Maps.map().add('a', 1); var l = Lists.list('a');",
  ],
  [
    'XML parsed from a text',
    "var f = javax.xml.parsers.DocumentBuilderFactory.newInstance(); f.setNamespaceAware(true); var b = f.newDocumentBuilder(); var doc = b.parse(new org.xml.sax.InputSource(new java.io.StringReader($('xml')))); var n = doc.getElementsByTagName('a').item(0).getTextContent(); $c('n', n);",
  ],
  [
    'E4X from a text',
    "var x = new XML($('xml').replace(/<\\?xml.*?\\?>/, '')); default xml namespace = 'urn:a'; for each (var a in x.children()) { a.@id = 1; } $c('x', x.toXMLString());",
  ],
  [
    'an HL7 message made from XML',
    "var s = SerializerFactory.getSerializer('HL7V2'); var x = new XML(s.toXML($('raw'))); $c('text', s.fromXML(x));",
  ],
  [
    'an answer',
    "var ack = ACKGenerator.generateAckResponse(connectorMessage.getRawData(), 'AA', 'ok'); responseMap.put('ack', ResponseFactory.getSentResponse(ack)); return new Response(SENT, 'ok');",
  ],
  [
    'an attachment',
    "var id = addAttachment(FileUtil.decode($('pdf')), 'application/pdf').getId(); var all = getAttachments(); $c('n', all.size());",
  ],
  [
    'base 64 and a digest',
    "var bytes = new java.lang.String($('text')).getBytes('UTF-8'); var hash = java.security.MessageDigest.getInstance('SHA-256').digest(bytes); $c('h', java.util.Base64.getEncoder().encodeToString(hash)); $c('x', org.apache.commons.codec.binary.Hex.encodeHexString(hash));",
  ],
  [
    'destinations and errors',
    "try { if ($('kind') == 'A') destinationSet.removeAllExcept('Archive'); } catch (e) { if (e instanceof java.lang.Exception) logger.error(e.getMessage()); throw new java.lang.RuntimeException('no kind'); }",
  ],
  [
    'an alert and a code map',
    "var codes = { a: '1', b: '2' }; var c = codes[$('code')]; if (c === undefined) { alerts.sendAlert('no code'); c = '0'; } tmp['code'] = c;",
  ],
  [
    'text of commons-lang',
    "importPackage(org.apache.commons.lang3); $c('n', StringUtils.leftPad($('n'), 8, '0')); $c('u', java.util.UUID.randomUUID().toString()); $c('g', UUIDGenerator.getUUID());",
  ],
  [
    'functions of its own',
    "function clean(v) { return validate(v, '', new Array()).trim(); } var fix = function (v) { return clean(v).toUpperCase(); }; tmp['a'] = fix(msg['a']); ['b', 'c'].forEach(function (k) { tmp[k] = clean(msg[k]); });",
  ],
  [
    'a text from a builder',
    "var sb = new java.lang.StringBuilder(); for (var i = 0; i < 3; i++) sb.append(i).append('\\r\\n'); $c('t', sb.toString()); var n = parseInt($('n'), 10).toFixed(2); var ok = /^\\d+$/.test(n);",
  ],
  [
    'numbers of Java',
    "var a = new java.math.BigDecimal($('a')).setScale(2, java.math.RoundingMode.HALF_UP); var b = Math.round(a.doubleValue() * 100) / 100; $c('b', java.lang.Integer.valueOf(b).toString());",
  ],
  // Read, and said not to be: each holds something that can reach out, or nobody can follow.
  // The thing in the map can be a client of any kind: nobody put it there in code that was read.
  [
    'rows another script read',
    "var rows = $('rows'); while (rows.next()) { list.push(rows.getString('code')); } rows.close();",
  ],
  [
    'a library of its own',
    'var c = new Packages.com.example.lab.Converter(); $c("x", c.convert(msg));',
  ],
  ['a class of a PDF library', "var d = PDDocument.load(FileUtil.decode($('pdf')));"],
  ['a thing from a map', "$gc('service').translate($('code'));"],
];

describe('ordinary code', () => {
  const states = ORDINARY.map(([name, code]): [string, string] => [
    name,
    stateOf(readCodeUses(writer(code))),
  ]);
  it.each(states.slice(0, -4))('%s: read, no use', (_, state) => {
    expect(state).toBe('no_use');
  });
  it('what stays not read, and why', () => {
    expect(states.slice(-4)).toEqual([
      ['rows another script read', 'not_read:unknown_class'],
      ['a library of its own', 'not_read:unknown_library'],
      ['a class of a PDF library', 'not_read:unknown_class'],
      ['a thing from a map', 'not_read:unknown_class'],
    ]);
    const read = states.filter(([, state]) => state === 'no_use').length;
    process.stdout.write(
      `SCRIPT READER, ordinary code: ${read} of ${states.length} read, ${states.length - read} not read\n`,
    );
  });
});
