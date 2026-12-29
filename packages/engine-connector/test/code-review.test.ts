import { describe, expect, it } from 'vitest';
import { readCodeUses } from '../src/code';
import type { CodeUsesInput, TemplateInput } from '../src/code';
import {
  channel,
  connector,
  lines,
  scriptState,
  stateOf,
  step,
  usesOf,
  writer,
} from './code-uses.helpers';

// M35 O2, task 1.7: what the independent review of the script reader found, one block for each
// finding. Every key, host, table and name is made up.

/** A configuration map that writes down what it is asked for. */
const asking = (value = 'secretvalue'): { asked: string[]; more: Partial<CodeUsesInput> } => {
  const asked: string[] = [];
  const configuration = (key: string): string => {
    asked.push(key);
    return value;
  };
  return { asked, more: { configuration } };
};
const template = (more: Partial<TemplateInput>): TemplateInput => ({
  name: 'Shared code',
  type: 'function',
  contexts: [],
  text: '',
  ...more,
});

describe('finding 1: a key in the path of a web address', () => {
  it.each([
    ['a UUID', '3f2b8c1e-9a4d-4e6f-8b7a-1c2d3e4f5a6b'],
    ['letters only', 'qzXvKpWnRtLbGhJd'],
    ['small letters only', 'xkqvjzwpbtgh'],
    ['two digits', 'aGh4kLmPq7RsTuVw'],
    ['short words', 'ab-cd-ef-gh-jk-lm'],
    ['short words with digits', 'a1-b2-c3-d4'],
    ['a person and a date', 'doe-jane-1980-02-03'],
    ['a person and a short date', 'doe_jane_02_03'],
    ['a long number', '4417123456789113'],
    ['base 64', 'QWxhZGRpbjpvcGVu'],
    ['many capitals', 'KXMQPLRTVBWZ'],
  ])('%s ends the path, and the host stays', (_, key) => {
    for (const code of [
      `new HttpGet('https://api.example.invalid/hooks/${key}/orders');`,
      `var part = '${key}'; new HttpGet('https://api.example.invalid/hooks/' + part + '/orders');`,
    ]) {
      const result = readCodeUses(writer(code));
      expect(JSON.stringify(result)).not.toContain(key);
      expect(result.uses.map((use) => use.address)).toEqual([
        { scheme: 'https', host: 'api.example.invalid', path: '/hooks', cut: true },
      ]);
    }
  });
  it.each([
    '/v1/orders',
    '/api/v2.1/lab-results',
    '/fhir/R4/Patient',
    '/services/LabOrderService',
    '/rest/patientOrders/search',
    '/in/ORU_R01',
    '/index.php',
    '/hl7/incoming',
    '/webhooks/results',
  ])('an everyday path stays: %s', (path) => {
    const [use] = readCodeUses(writer(`new HttpGet('https://api.example.invalid${path}');`)).uses;
    expect(use?.address).toEqual({ scheme: 'https', host: 'api.example.invalid', path });
    expect(use?.sure).toBe('found');
  });

  const NAMES = [
    ...['key', 'auth', 'accessKey', 'webhookKey', 'sig', 'db_pw', 'session', 'jwt', 'apikey'],
    ...['userName', 'dbUser', 'pwd', 'authCode', 'bearer', 'clientSecret', 'pin', 'hookToken'],
  ];
  it.each(NAMES)('%s is not followed into a path, a folder, a database or a host', (name) => {
    for (const code of [
      `new HttpGet('https://api.example.invalid/hooks/' + X);`,
      `new HttpGet('https://api.example.invalid/' + X + '/orders');`,
      `FileUtil.write('/data/' + X + '/a.txt', false, 'x');`,
      `c = DatabaseConnectionFactory.createDatabaseConnection('d', 'jdbc:postgresql://192.0.2.1/' + X, a, b);`,
      `new java.net.Socket(X, 1);`,
      `new java.net.Socket(X + '.example.invalid', 1);`,
      `router.routeMessage(X, 'm');`,
    ]) {
      const { asked, more } = asking();
      const read = (value: string, before = ''): string =>
        JSON.stringify(readCodeUses(writer(before + code.replace('X', value), more)));
      expect(read(name, `var ${name} = 'plainword'; `)).not.toContain('plainword');
      expect(read(`$('${name}')`, `$c('${name}', 'plainword'); `)).not.toContain('plainword');
      expect(read(`$cfg('${name}')`)).toContain('not_shown');
      expect(read(`configurationMap.get('${name}')`)).not.toContain('secretvalue');
      expect(asked).toEqual([]);
    }
  });
  it('the configuration map is not asked for a piece of a path, whatever its name', () => {
    const { asked, more } = asking();
    expect(usesOf(`new HttpGet('https://192.0.2.1/a/' + $cfg('part') + '/b');`, more)).toEqual([
      'web read https://192.0.2.1/a not_known not_read (part) @1',
    ]);
    expect(usesOf(`FileUtil.write('/data/' + $cfg('part') + '/b', false, 'x');`, more)).toEqual([
      'file write /data not_known not_read (part) @1',
    ]);
    expect(asked).toEqual([]);
  });
  it('a key given as a folder, a database, a table, a host label or a channel stays', () => {
    const letters = 'xkqvjzwpbtghRtLb';
    // A key of letters only passes as a folder, a database or a table: the accepted limit.
    const mixed = 'x4kqvj7zwpb9tghRt2Lb';
    for (const [secret, code] of [
      [mixed, `FileUtil.write('/data/${mixed}/a.txt', false, 'x');`],
      [
        mixed,
        `DatabaseConnectionFactory.createDatabaseConnection('d', 'jdbc:postgresql://192.0.2.1/${mixed}', a, b);`,
      ],
      [letters, `new java.net.Socket('${letters}.example.invalid', 1);`],
      [letters, `router.routeMessage('${letters}', 'm');`],
      [mixed, `c.executeUpdate('delete from ${mixed}');`],
      [letters, `var ${letters} = $('x'); new java.net.Socket(${letters}, 1);`],
    ] as const) {
      const out = JSON.stringify(readCodeUses(writer(code))).toLowerCase();
      expect(out).not.toContain(secret.toLowerCase());
    }
  });
});

describe('finding 2: SQL given to a statement from a map', () => {
  it.each([
    [
      "$('st').execute('delete from work_queue');",
      'database delete [work_queue] not_known variable_not_found (st) @1',
    ],
    [
      "$gc('st').addBatch('insert into work_queue (a) values (1)');",
      'database write [work_queue] not_known variable_not_found (st) @1',
    ],
    [
      "var st = globalMap.get('conn').createStatement(); st.execute(\"update site set a = 'b'\");",
      'database write [site] not_known variable_not_found (conn) @1',
    ],
    [
      "$('jdbc').queryForList('select a from site');",
      'database read [site] not_known variable_not_found (jdbc) @1',
    ],
    [
      "$('jdbc').update('update site set a = 1');",
      'database write [site] not_known variable_not_found (jdbc) @1',
    ],
  ])('%s', (code, expected) => {
    expect(usesOf(code)).toEqual([expected]);
  });
  it('a digest that is given a text is no database', () => {
    const code =
      "var d = java.security.MessageDigest.getInstance('MD5'); d.update('text of a line');";
    expect(scriptState(code)).toBe('no_use');
  });
});

describe('finding 3: a class nobody knows is never "no use"', () => {
  it.each([
    [
      "org.jsoup.Jsoup.connect('https://api.example.invalid/v1').post();",
      'web send https://api.example.invalid/v1 found @1',
    ],
    [
      "Request.Post('https://api.example.invalid/v1').execute();",
      'web send https://api.example.invalid/v1 found @1',
    ],
    [
      "var c = new org.apache.commons.net.smtp.SMTPClient(); c.connect('192.0.2.5', 25);",
      'mail send 192.0.2.5:25 found @1',
    ],
    [
      "var c = new org.apache.commons.net.telnet.TelnetClient(); c.connect('192.0.2.5', 23);",
      'network send 192.0.2.5:23 found @1',
    ],
    [
      "var s = new java.util.Scanner(new java.io.File('/data/in/orders.txt'));",
      'file read /data/in found @1',
    ],
    ["var r = new java.io.FileReader('/data/in/orders.txt');", 'file read /data/in found @1'],
    [
      "IOUtils.toString(java.net.URI.create('https://api.example.invalid/v1'), 'UTF-8');",
      'web read https://api.example.invalid/v1 found @1',
    ],
    [
      "IOUtils.toString(new java.net.URL('https://api.example.invalid/v1'));",
      'web read https://api.example.invalid/v1 found @1',
    ],
    [
      "java.nio.channels.SocketChannel.open(new java.net.InetSocketAddress('192.0.2.5', 6661));",
      'network send 192.0.2.5:6661 found @1',
    ],
    [
      "var c = java.nio.channels.SocketChannel.open(); c.connect(new java.net.InetSocketAddress('192.0.2.5', 6661));",
      'network send 192.0.2.5:6661 found @1',
    ],
    [
      "var d = javax.xml.parsers.DocumentBuilderFactory.newInstance().newDocumentBuilder().parse('http://192.0.2.5/a');",
      'web read http://192.0.2.5/a found @1',
    ],
    [
      "new javax.xml.transform.stream.StreamSource('http://192.0.2.5/a');",
      'web read http://192.0.2.5/a found @1',
    ],
  ])('%s', (code, expected) => {
    expect(usesOf(code)).toContain(expected);
    expect(scriptState(code)).toBe('uses');
  });
  it.each([
    [
      "var c = new ca.uhn.hl7v2.app.ConnectionHub(); c.attach('192.0.2.5', 1, p, k);",
      'unknown_class',
    ],
    ["new javax.naming.InitialContext().lookup('java:comp/env/jdbc/lab');", 'unknown_library'],
    ['new javax.naming.directory.InitialDirContext(env);', 'unknown_library'],
    ["org.apache.commons.vfs2.VFS.getManager().resolveFile('ftp://192.0.2.5/a');", 'unknown_class'],
    ['var a = new SomeClient();', 'unknown_class'],
    ['var a = new SomeClient;', 'unknown_class'],
    ['SomeHelper.sendIt(msg);', 'unknown_class'],
    ['var a = java.util.prefs.Preferences;', 'unknown_class'],
    ["$('client').transmit(msg);", 'unknown_class'],
    ['client.transmit(msg);', 'unknown_class'],
  ])('%s', (code, reason) => {
    expect(scriptState(code)).toBe(`not_read:${reason}`);
    expect(JSON.stringify(readCodeUses(writer(code)))).not.toMatch(/Some|Hub|VFS|Prefer/);
  });
});

describe('finding 4: only {...} inside an XML literal is code', () => {
  it.each([
    [
      "var a = <t>patient's</t>; new java.net.Socket('192.0.2.5', 1); var b = <t>doctor's</t>;",
      ['network send 192.0.2.5:1 found @1'],
    ],
    ["var a = <t>new java.net.Socket('192.0.2.5', 1);</t>;", []],
    ["var a = <t><!-- new java.net.Socket('192.0.2.5', 1); --></t>;", []],
    ["var a = <t><![CDATA[ new java.net.Socket('192.0.2.5', 1); ]]></t>;", []],
    [
      "var a = <t b={new java.net.Socket('192.0.2.5', 1)}>don't</t>;",
      ['network send 192.0.2.5:1 found @1'],
    ],
    [
      "var a = <t>{new java.net.Socket('192.0.2.5', 1)} isn't</t>;",
      ['network send 192.0.2.5:1 found @1'],
    ],
    [
      "var a = <t>http://example.invalid // no comment</t>; new java.net.Socket('192.0.2.5', 1);",
      ['network send 192.0.2.5:1 found @1'],
    ],
    ["if (a < b) { new java.net.Socket('192.0.2.5', 1); }", ['network send 192.0.2.5:1 found @1']],
  ])('%s', (code, expected) => {
    expect(usesOf(code)).toEqual(expected);
    expect(scriptState(code)).toBe(expected.length > 0 ? 'uses' : 'no_use');
  });
});

describe('finding 5: code of a template outside a function', () => {
  const text = "function a() {}\nnew java.net.Socket('192.0.2.5', 1);";
  it.each(['function', 'compiled'] as const)('%s: runs with every linked script', (type) => {
    const result = readCodeUses(writer('var x = 1;', { templates: [template({ type, text })] }));
    expect(lines(result)).toEqual(['network send 192.0.2.5:1 found in Shared code @2']);
    expect(stateOf(result)).toBe('uses');
  });
  it('text that is dragged into a script is no code of its own, and gives no function', () => {
    const templates = [template({ type: 'drag_and_drop', text })];
    expect(scriptState('var x = 1;', { templates })).toBe('no_use');
    expect(scriptState('a();', { templates })).toBe('not_read:function_not_found');
  });
  it('not linked to this kind of script: it does not run there', () => {
    const templates = [template({ text, contexts: ['CHANNEL_DEPLOY'] })];
    expect(scriptState('var x = 1;', { templates })).toBe('no_use');
  });
  it('a template that cannot be read: the scripts it is part of are not read', () => {
    const templates = [template({ text: "var a = 'no end;" })];
    expect(scriptState('var x = 1;', { templates })).toBe('not_read:not_readable');
  });
  it('the steps of a connector are one script: the use is there once', () => {
    const result = readCodeUses(
      channel({
        connectors: [connector(0, { steps: [step(0, 'var a = 1;'), step(1, 'var b = 1;')] })],
        templates: [template({ text })],
      }),
    );
    expect(lines(result)).toHaveLength(1);
  });
});

describe('finding 6: a sink that is called another way', () => {
  it.each([
    "FileUtil.write.call(null, '/data/a.txt', false, 'x');",
    "FileUtil.write.apply(FileUtil, ['/data/a.txt', false, 'x']);",
    "FileUtil[name]('/data/a.txt', false, 'x');",
    "$('c')[how]('delete from work_queue');",
    "var w = FileUtil.write; w('/data/a.txt', false, 'x');",
    "var run = c.executeUpdate; run('delete from work_queue');",
    "pick()('/data/a.txt');",
  ])('%s', (code) => {
    expect(scriptState(code)).not.toBe('no_use');
  });
  it('everyday uses of call and apply stay read', () => {
    expect(
      scriptState('var a = Array.prototype.slice.call(arguments); (function () { a.sort(); })();'),
    ).toBe('no_use');
  });
});

describe('finding 7: a login that holds ?name= before the @', () => {
  it.each([
    'jdbc:postgresql://usr:pw?name=x@192.0.2.5/lab',
    'jdbc:postgresql://usr:pw/a?name=x@192.0.2.5/lab',
    'jdbc:mysql://usr:pw?name=x@192.0.2.5:3306/lab',
    'jdbc:sqlserver://usr;password=x@192.0.2.5;databaseName=lab',
    'jdbc:db2://usr:pw/a:user=x@192.0.2.5:50000/lab',
    'https://usr:pw?name=x@api.example.invalid/v1',
    'https://usr/pw?name=x@api.example.invalid/v1',
    'ftp://usr/pw?name=x@192.0.2.5/a',
  ])('%s: nothing of it leaves', (address) => {
    const code = address.startsWith('jdbc')
      ? `java.sql.DriverManager.getConnection('${address}');`
      : `new java.net.URL('${address}').openStream();`;
    const result = readCodeUses(writer(code));
    expect(result.uses.map((use) => [use.address, use.sure])).toEqual([[{}, 'not_known']]);
    expect(JSON.stringify(result)).not.toMatch(/usr|pw/);
  });
});

describe('finding 8: more values than are looked at', () => {
  it('the first ones equal is not "found"', () => {
    const same = "if (a) h = '192.0.2.5';\n".repeat(20);
    const result = readCodeUses(writer(`var h = '192.0.2.6';\n${same}new java.net.Socket(h, 1);`));
    expect(result.uses.length).toBeGreaterThan(0);
    for (const use of result.uses) {
      expect(use.sure).not.toBe('found');
      expect(use.oneOf).toBe(true);
    }
  });
  it('a statement with more texts than are looked at says that tables are missing', () => {
    const texts = Array.from({ length: 20 }, (_, i) => `if (a) q = 'select a from t${i}';`);
    const result = readCodeUses(
      writer(`var q = 'delete from last';\n${texts.join('\n')}\n$('c').executeQuery(q);`),
    );
    expect(result.uses.some((use) => use.tablesNotKnown > 0)).toBe(true);
  });
});

describe('finding 9: INTO a variable is no table', () => {
  const on = (url: string, sql: string): string[] =>
    usesOf(
      `var c = DatabaseConnectionFactory.createDatabaseConnection('d', '${url}', a, b); c.executeUpdate("${sql}");`,
    );
  it('RETURNING ... INTO', () => {
    expect(
      on('jdbc:postgresql://192.0.2.5/lab', 'insert into site (a) values (1) returning id into x'),
    ).toEqual(['database write 192.0.2.5/lab [site] found @1']);
  });
  it.each([
    ['jdbc:sqlserver://192.0.2.5;databaseName=lab', true],
    ['jdbc:jtds:sqlserver://192.0.2.5/lab', true],
    ['jdbc:postgresql://192.0.2.5/lab', true],
    ['jdbc:oracle:thin:@//192.0.2.5/lab', false],
    ['jdbc:mysql://192.0.2.5/lab', false],
  ])('SELECT ... INTO on %s', (url, isTable) => {
    const found = on(url, 'select a into copy_table from site').join();
    expect(found).toContain('[site]');
    expect(found.includes('copy_table')).toBe(isTable);
  });
  it('without a known database it is not reported', () => {
    expect(usesOf("$('c').executeQuery('select a into copy_table from site');").join()).toBe(
      'database read [site] not_known variable_not_found (c) @1',
    );
  });
});

it("finding 11: new java.net.URL('file:///...') is a file", () => {
  expect(usesOf("new java.net.URL('file:///data/in/orders.txt').openStream();")).toEqual([
    'file read /data/in found @1',
  ]);
});

describe("the review's notes", () => {
  const xslt = (expressions: string[], stylesheet = ''): CodeUsesInput =>
    channel({
      connectors: [
        connector(0, { steps: [{ number: 0, type: 'xslt', on: true, expressions, stylesheet }] }),
      ],
    });
  it('the source of an XSLT step is an expression', () => {
    const result = readCodeUses(xslt(["FileUtil.read('/data/in/orders.xml')"]));
    expect(lines(result)).toEqual(['file read /data/in found @1']);
  });
  it('a style sheet that reads another file is not read', () => {
    expect(stateOf(readCodeUses(xslt(['msg'], '<xsl:stylesheet/>')))).toBe('no_use');
    expect(stateOf(readCodeUses(xslt(['msg'], '<xsl:include href="a"/>')))).toBe(
      'not_read:outside_file',
    );
  });
  it('an after statement and an after script that never run are off', () => {
    const result = readCodeUses(
      channel({
        connectors: [
          connector(0, {
            database: {
              url: 'jdbc:mysql://192.0.2.5/lab',
              statement: 'select a from site',
              afterStatement: 'update site set a = 1',
              afterStatementOn: false,
            },
            scripts: [
              { kind: 'after_script', text: "new java.net.Socket('192.0.2.5', 1);", on: false },
            ],
          }),
        ],
      }),
    );
    expect(lines(result)).toEqual([
      'network send 192.0.2.5:1 found off @1',
      'database read 192.0.2.5/lab [site] found @1',
      'database write 192.0.2.5/lab [site] found off @1',
    ]);
  });
});

describe("the author's last look: what else could come out as no use", () => {
  it.each([
    [
      "java.nio.file.Paths.get('/data/in/a.txt').toFile().delete();",
      'file delete /data/in found @1',
    ],
    ["java.nio.file.Path.of('/data/in').toFile().listFiles();", 'file read /data/in found @1'],
    [
      "new java.util.Scanner(java.nio.file.Paths.get('/data/in/a.txt'));",
      'file read /data/in found @1',
    ],
    [
      "var rs = $('c').executeQuery('select a from site'); rs.deleteRow();",
      'database delete [?1] not_known not_read @1',
    ],
    [
      "java.net.InetAddress.getByName('192.0.2.5').isReachable(5);",
      'network read 192.0.2.5 found @1',
    ],
  ])('%s', (code, expected) => {
    expect(usesOf(code)).toContain(expected);
  });
  it.each([
    "$('client').get('https://api.example.invalid/v1');",
    "$('directory').search('ou=a', f, k);",
    'list.forEach(client.transmit);',
    "var tmp = $('client'); tmp.transmit(1);",
    'var j = java; new j.sample.Client(1);',
    'function go(client) { client.transmit(1); }',
    "Packages.com.mirth.connect.server.userutil.ChannelUtil.startChannel('a');",
    'new (Packages.com.example.Client)();',
    "Packages['java.net.Socket']('192.0.2.5', 1);",
  ])('not read: %s', (code) => {
    expect(scriptState(code)).toMatch(/^not_read:/);
  });
});
