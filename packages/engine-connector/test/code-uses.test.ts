import { describe, expect, it } from 'vitest';
import { readCodeUses } from '../src/code';
import type { CodeUsesInput } from '../src/code';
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

// M35 O2, tasks 1.2 and 1.4: what channel code uses. Written from the scenarios of
// openspec/changes/topology-script-reader/specs/channel-code-uses/spec.md, then row by row from
// the design's table. Made-up code, hosts and names only.
//
// Carried to session 2 (they need the gateway, the hub or a page): "A template changes",
// "An older gateway", "Page and tool", "Another organization", "A destination in code goes
// away", and of "Planted markers" the frame, the database, the log and the agent's answer.

const PG = "'jdbc:postgresql://192.0.2.10:5432/results'";
const OPEN = `var c = DatabaseConnectionFactory.createDatabaseConnection('org.postgresql.Driver', ${PG}, 'u', 'p');`;

describe('the scenarios of channel-code-uses', () => {
  it('A database write in a JavaScript Writer', () => {
    const result = readCodeUses(
      writer(
        `${OPEN}\ntry {\n  c.executeUpdate('insert into queue (id) values (1)');\n} finally {\n  c.close();\n}`,
      ),
    );
    expect(result).toEqual({
      scripts: [{ place: { kind: 'connector_script', connector: 2 }, on: true, state: 'uses' }],
      uses: [
        {
          place: { kind: 'connector_script', connector: 2 },
          line: 3,
          on: true,
          kind: 'database',
          operation: 'write',
          address: { host: '192.0.2.10', port: 5432, database: 'results' },
          tables: ['queue'],
          tablesNotKnown: 0,
          sure: 'found',
          oneOf: false,
        },
      ],
      dropped: { values: 0, uses: 0, tables: 0, alternatives: 0 },
    });
  });

  it('A read and a write in one script', () => {
    expect(
      usesOf(
        `${OPEN}\nvar r = c.executeCachedQuery('select id from patient');\nc.executeUpdate('update patient set a = 1');`,
      ),
    ).toEqual([
      'database read 192.0.2.10:5432/results [patient] found @2',
      'database write 192.0.2.10:5432/results [patient] found @3',
    ]);
  });

  it('An API', () => {
    const result = readCodeUses(
      channel({
        connectors: [
          connector(0, {
            steps: [
              step(
                3,
                `var post = new HttpPost('https://api.example.invalid/v1/orders?key=abc');\nclient.execute(post);`,
              ),
            ],
          }),
        ],
      }),
    );
    expect(lines(result)).toEqual(['web send https://api.example.invalid/v1/orders found @1']);
    expect(result.uses[0]?.place).toEqual({ kind: 'transformer', connector: 0, step: [3] });
    expect(JSON.stringify(result)).not.toContain('abc');
  });

  it('Through a code template', () => {
    const templates = [
      {
        name: 'Queue tools',
        type: 'function' as const,
        contexts: [],
        text: `/** Adds a row. */\nfunction addRow(id) {\n  ${OPEN}\n  c.executeUpdate('insert into queue values (?)', [id]);\n}`,
      },
    ];
    expect(usesOf('addRow(1);', { templates })).toEqual([
      'database write 192.0.2.10:5432/results [queue] found in Queue tools @4',
    ]);
    expect(usesOf('var a = 1;', { templates })).toEqual([]);
  });

  it('A login in the connection string', () => {
    const result = readCodeUses(
      writer(
        `var c = java.sql.DriverManager.getConnection('jdbc:postgresql://usr:secret@192.0.2.10:5432/results?user=usr2&password=secret2');`,
      ),
    );
    expect(result.uses[0]?.address).toEqual({
      host: '192.0.2.10',
      port: 5432,
      database: 'results',
    });
    expect(JSON.stringify(result)).not.toMatch(/usr|secret/);
  });

  it('The database name is in a variable', () => {
    const script = `var c = DatabaseConnectionFactory.createDatabaseConnection(d, 'jdbc:postgresql://192.0.2.10:5432/' + $('db'), u, p);\nc.executeUpdate('delete from queue');`;
    expect(
      lines(
        readCodeUses(
          channel({
            connectors: [
              connector(0, { steps: [step(0, "channelMap.put('db', 'results');")] }),
              connector(1, { scripts: [{ kind: 'connector_script', text: script }] }),
            ],
          }),
        ),
      ),
    ).toEqual(['database delete 192.0.2.10:5432/results [queue] likely @2']);
  });

  it('Nobody sets the variable', () => {
    expect(
      usesOf(
        `var c = DatabaseConnectionFactory.createDatabaseConnection(d, 'jdbc:sqlserver://192.0.2.10:1433;databaseName=' + db + ';user=' + u, u, p);`,
      ),
    ).toEqual(['database not_known 192.0.2.10:1433 [] not_known variable_not_found (db) @1']);
  });

  it('A script that only sets a value', () => {
    const result = readCodeUses(writer("channelMap.put('a', msg['PID']['PID.3'].toString());"));
    expect(stateOf(result)).toBe('no_use');
    expect(result.uses).toEqual([]);
  });
});

describe('what is found, each kind of the design', () => {
  it.each<[string, string[]]>([
    // database
    [
      `var c = DatabaseConnectionFactory.createDatabaseConnection(d, ${PG});`,
      ['database not_known 192.0.2.10:5432/results [] found @1'],
    ],
    [
      `var c = Packages.com.mirth.connect.server.userutil.DatabaseConnectionFactory.createDatabaseConnection(d, ${PG}, u, p); c.executeCachedQuery('select a from t1');`,
      ['database read 192.0.2.10:5432/results [t1] found @1'],
    ],
    [
      `var c = java.sql.DriverManager.getConnection(${PG}, u, p); var s = c.createStatement(); s.executeQuery('select a from t1');`,
      ['database read 192.0.2.10:5432/results [t1] found @1'],
    ],
    [
      `var c = java.sql.DriverManager.getConnection(${PG}, props); var s = c.prepareStatement('insert into t1 values (?)'); s.setString(1, x); s.executeUpdate();`,
      ['database write 192.0.2.10:5432/results [t1] found @1'],
    ],
    [
      `var c = java.sql.DriverManager.getConnection(${PG}); var s = c.prepareCall('{call add_row(?)}'); s.execute();`,
      ['database call 192.0.2.10:5432/results [add_row] found @1'],
    ],
    [
      `var ds = new Packages.org.apache.commons.dbcp2.BasicDataSource(); ds.setUrl(${PG}); ds.setPassword('p'); var c = ds.getConnection(); c.createStatement().executeUpdate('delete from t1');`,
      ['database delete 192.0.2.10:5432/results [t1] found @1'],
    ],
    [
      "var ds = new Packages.com.microsoft.sqlserver.jdbc.SQLServerDataSource(); ds.setServerName('192.0.2.7'); ds.setPortNumber(1433); ds.setDatabaseName('results'); ds.setUser('u'); var c = ds.getConnection(); c.createStatement().executeQuery('select 1 from t1');",
      ['database read 192.0.2.7:1433/results [t1] found @1'],
    ],
    [
      "conn.executeUpdate('update t1 set a = 1');",
      ['database write [t1] not_known variable_not_found (conn) @1'],
    ],
    // web
    [
      "var c = new java.net.URL('http://192.0.2.5:8080/a/b?x=1#y').openConnection();",
      ['web read http://192.0.2.5:8080/a/b found @1'],
    ],
    [
      "var c = new java.net.URL('http://192.0.2.5/a').openConnection();\nc.setRequestMethod('POST');\nc.setDoOutput(true);",
      ['web send http://192.0.2.5/a found @1'],
    ],
    [
      "var c = new java.net.URL('http://192.0.2.5/a').openConnection(); c.setRequestMethod('DELETE');",
      ['web delete http://192.0.2.5/a found @1'],
    ],
    [
      "var g = new Packages.org.apache.http.client.methods.HttpGet('https://api.example.invalid/x'); var h = Packages.org.apache.http.impl.client.HttpClients.createDefault(); h.execute(g);",
      ['web read https://api.example.invalid/x found @1'],
    ],
    [
      "var g = new HttpPut(); g.setURI(new java.net.URI('https://api.example.invalid/x'));",
      ['web send https://api.example.invalid/x found @1'],
    ],
    [
      "var r = java.net.http.HttpRequest.newBuilder().uri(java.net.URI.create('https://api.example.invalid/x')).header('a', 'b').POST(body).build();",
      ['web send https://api.example.invalid/x found @1'],
    ],
    [
      "var h = Packages.org.apache.http.impl.client.HttpClients.createDefault(); h.execute($g('request'));",
      ['web not_known not_known not_read @1'],
    ],
    [
      "var c = new java.net.URL('ftp://u:p@192.0.2.5/in/a.txt').openStream();",
      ['file read ftp://192.0.2.5/in found @1'],
    ],
    // file
    ["FileUtil.write('/data/out/a.txt', false, msg);", ['file write /data/out found @1']],
    ["var t = FileUtil.read('C:\\\\data\\\\in\\\\a.txt');", ['file read C:/data/in found @1']],
    [
      "var w = new java.io.FileWriter('/data/out/' + id + '.txt', true);",
      ['file write /data/out found @1'],
    ],
    [
      "var w = new java.io.PrintWriter(new java.io.BufferedWriter(new java.io.FileWriter('/data/out/a.txt')));",
      ['file write /data/out found @1'],
    ],
    ["var w = new java.io.PrintWriter('/data/out/a.txt');", ['file write /data/out found @1']],
    [
      "var o = new java.io.FileOutputStream(new java.io.File('/data/out', name));",
      ['file write /data/out found @1'],
    ],
    [
      "java.nio.file.Files.write(java.nio.file.Paths.get('/data/out', 'a.txt'), bytes);",
      ['file write /data/out found @1'],
    ],
    [
      "Packages.org.apache.commons.io.FileUtils.copyFile(new java.io.File('/data/in/a'), new java.io.File('/data/done/a'));",
      ['file read /data/in found @1', 'file write /data/done found @1'],
    ],
    ["var list = new java.io.File('/data/in').listFiles();", ['file read /data/in found @1']],
    [
      "var f = new java.io.File('/data/in/a.txt'); f['delete']();",
      ['file delete /data/in found @1'],
    ],
    [
      "var f = new Packages.jcifs.smb.SmbFile('smb://dom;u:p@files.example.invalid/share/out/a.txt', auth); var o = new Packages.jcifs.smb.SmbFileOutputStream(f);",
      ['file write smb://files.example.invalid/share/out found @1'],
    ],
    [
      "FileUtil.write('\\\\\\\\files.example.invalid\\\\share\\\\out\\\\a.txt', false, msg);",
      ['file write smb://files.example.invalid/share/out found @1'],
    ],
    [
      "var f = new FTPClient(); f.connect('192.0.2.3'); f.login('u', 'p'); f.retrieveFile('/in/a.txt', out);",
      ['file read ftp://192.0.2.3/in found @1'],
    ],
    [
      "var j = new JSch(); var s = j.getSession('u', '192.0.2.4', 22); var ch = s.openChannel('sftp'); ch.cd('/drop'); ch.put(stream, 'a.txt'); ch.ls('/other');",
      [
        'file write sftp://192.0.2.4:22/drop found @1',
        'file read sftp://192.0.2.4:22/other found @1',
      ],
    ],
    // mail
    [
      "var m = SMTPConnectionFactory.createSMTPConnection('mail.example.invalid', '25', true, 'TLS', 'u', 'p', 'from'); m.send('a', 'b', 'c', 'd');",
      ['mail send mail.example.invalid:25 found @1'],
    ],
    ['var m = SMTPConnectionFactory.createSMTPConnection();', ['mail send not_known not_read @1']],
    [
      "var p = new java.util.Properties(); p.put('mail.smtp.host', 'mail.example.invalid'); p.put('mail.smtp.user', 'u'); Packages.javax.mail.Transport.send(m);",
      ['mail send mail.example.invalid found @1'],
    ],
    [
      "var t = session.getTransport('smtp'); t.connect('mail.example.invalid', 587, 'u', 'p');",
      ['mail send mail.example.invalid:587 found @1'],
    ],
    [
      "var e = new HtmlEmail(); e.setHostName('mail.example.invalid'); e.setSmtpPort(25); e.setAuthentication('u', 'p'); e.send();",
      ['mail send mail.example.invalid:25 found @1'],
    ],
    // network
    ["var s = new java.net.Socket('192.0.2.9', 6661);", ['network send 192.0.2.9:6661 found @1']],
    [
      "var s = new java.net.Socket(); s.connect(new java.net.InetSocketAddress('192.0.2.9', 6661), 5000);",
      ['network send 192.0.2.9:6661 found @1'],
    ],
    [
      "var s = Packages.javax.net.ssl.SSLSocketFactory.getDefault().createSocket('192.0.2.9', 6661);",
      ['network send 192.0.2.9:6661 found @1'],
    ],
    // channel
    ["router.routeMessage('ADT Out', msg);", ['channel send ADT Out found @1']],
    [
      "router.routeMessageByChannelId('0a0a0a0a-1111-4222-8333-444444444444', msg);",
      ['channel send 0a0a0a0a-1111-4222-8333-444444444444 found @1'],
    ],
    [
      "var r = new Packages.com.mirth.connect.server.userutil.VMRouter(); r.routeMessage('ADT Out', msg);",
      ['channel send ADT Out found @1'],
    ],
    // a class under a short name
    [
      "var S = java.net.Socket; var s = new S('192.0.2.9', 6661);",
      ['network send 192.0.2.9:6661 found @1'],
    ],
    [
      "var F = Packages.com.mirth.connect.server.userutil.DatabaseConnectionFactory; var c = F.createDatabaseConnection(d, 'jdbc:mysql://192.0.2.10/results', u, p);",
      ['database not_known 192.0.2.10/results [] found @1'],
    ],
  ])('%s', (code, expected) => {
    expect(usesOf(code)).toEqual(expected);
  });
});

describe('what only looks like a use', () => {
  const calls = [
    "DatabaseConnectionFactory.createDatabaseConnection(d, 'jdbc:postgresql://192.0.2.10/results')",
    "java.sql.DriverManager.getConnection('jdbc:postgresql://192.0.2.10/results')",
    "new java.net.URL('http://192.0.2.5/a').openConnection()",
    "new HttpPost('http://192.0.2.5/a')",
    "FileUtil.write('/data/out/a.txt', false, 'x')",
    "new java.io.FileWriter('/data/out/a.txt')",
    "SMTPConnectionFactory.createSMTPConnection('mail.example.invalid', '25')",
    "new java.net.Socket('192.0.2.9', 6661)",
    "router.routeMessage('ADT Out', msg)",
  ];
  it.each(calls)('in a comment: %s', (call) => {
    expect(scriptState(`// ${call};\n/* ${call};\n ${call}; */\nvar a = 1;`)).toBe('no_use');
  });
  it.each(calls)('in a string: %s', (call) => {
    expect(scriptState(`logger.info("${call}");`)).toBe('no_use');
  });
  it.each(calls)('in a regular expression: %s', (call) => {
    const inside = call.replace(/[/()[\]]/g, '\\$&');
    expect(scriptState(`var ok = /${inside}/.test(text);`)).toBe('no_use');
  });
  it.each(calls)('in a step that is switched off it is still said, as off: %s', (call) => {
    const result = readCodeUses(
      channel({ connectors: [connector(0, { steps: [step(0, `${call};`, { on: false })] })] }),
    );
    expect(result.uses.length).toBeGreaterThan(0);
    expect(result.uses.every((use) => !use.on)).toBe(true);
    expect(result.scripts[0]?.on).toBe(false);
  });
  it.each([
    'function createDatabaseConnection(a, b) { return a; }\ncreateDatabaseConnection(1, 2);',
    "var tools = { createDatabaseConnection: function (a, b) { return a; } };\ntools.createDatabaseConnection('d', 'jdbc:postgresql://192.0.2.10/results');",
    "var router2 = { routeMessage: function (a) { return a; } };\nrouter2.routeMessage('ADT Out');",
    "function Socket(a, b) { this.a = a; }\nvar s = new Socket('192.0.2.9', 6661);",
    "var FileUtil = { write: function (a) { return a; } };\nFileUtil.write('/data/out/a.txt');",
    "var store = { executeUpdate: function (a) { return a; } };\nstore.executeUpdate('delete from queue');",
    "var URL = 'http://192.0.2.5/a';\nlogger.info(URL);",
    "var a = msg['URL'].toString(); var b = msg.Transport.Socket.toString();",
    '<a><URL>1</URL></a>;',
  ])("the script's own name, or a field of the message: %s", (code) => {
    expect(scriptState(code)).toBe('no_use');
  });
});

describe('switched off', () => {
  const socket = "new java.net.Socket('192.0.2.9', 6661);";
  it('a destination, a rule, a step, and a step inside an iterator that is off', () => {
    const result = readCodeUses(
      channel({
        connectors: [
          connector(0, {
            rules: [step(0, socket, { on: false })],
            steps: [
              step(0, socket),
              {
                number: 1,
                type: 'iterator',
                on: false,
                steps: [
                  step(0, socket),
                  { number: 1, type: 'iterator', on: true, steps: [step(0, socket)] },
                ],
              },
              {
                number: 2,
                type: 'iterator',
                on: true,
                steps: [step(0, socket), step(1, socket, { on: false })],
              },
            ],
          }),
          connector(1, {
            on: false,
            steps: [step(0, socket)],
            scripts: [{ kind: 'connector_script', text: socket }],
          }),
        ],
      }),
    );
    expect(
      result.uses.map((use) => [
        use.place.kind,
        use.place.connector,
        use.place.step?.join('-'),
        use.on,
      ]),
    ).toEqual([
      ['filter', 0, '0', false],
      ['transformer', 0, '0', true],
      ['transformer', 0, '1-0', false],
      ['transformer', 0, '1-1-0', false],
      ['transformer', 0, '2-0', true],
      ['transformer', 0, '2-1', false],
      ['transformer', 1, '0', false],
      ['connector_script', 1, undefined, false],
    ]);
  });

  it('a value set in a step that is off is no value', () => {
    expect(
      lines(
        readCodeUses(
          channel({
            connectors: [
              connector(0, {
                steps: [
                  step(0, "$c('h', '192.0.2.1');", { on: false }),
                  step(1, "new java.net.Socket($('h'), 1);"),
                ],
              }),
            ],
          }),
        ),
      ),
    ).toEqual(['network send :1 not_known variable_not_found (h) @1']);
  });
});

describe('a value followed back', () => {
  const to = (text: string, more: Partial<CodeUsesInput> = {}): string[] =>
    usesOf(text, more).map((line) => line.replace(/^network send /, ''));
  it.each<[string, string, string[]]>([
    ['a variable', "var h = '192.0.2.1'; new java.net.Socket(h, 1);", ['192.0.2.1:1 found @1']],
    [
      'joined with +',
      "var a = '192.0'; var h = a + '.2' + '.1'; var p = 6661; new java.net.Socket(h, p);",
      ['192.0.2.1:6661 found @1'],
    ],
    [
      'a template literal',
      "var a = '192.0.2'; new java.net.Socket(`${a}.1`, 1);",
      ['192.0.2.1:1 found @1'],
    ],
    [
      'the value it has at that line',
      "var h = '192.0.2.1'; new java.net.Socket(h, 1);\nh = '192.0.2.2'; new java.net.Socket(h, 1);",
      ['192.0.2.1:1 found @1', '192.0.2.2:1 found @2'],
    ],
    [
      'either of two',
      "var h = '192.0.2.1'; if (test) h = '192.0.2.2'; new java.net.Socket(h, 1);",
      ['192.0.2.2:1 likely one_of @1', '192.0.2.1:1 likely one_of @1'],
    ],
    [
      'a ? b : c',
      "new java.net.Socket(test ? '192.0.2.1' : '192.0.2.2', 1);",
      ['192.0.2.1:1 likely one_of @1', '192.0.2.2:1 likely one_of @1'],
    ],
    [
      'a default',
      "var h = $('h') || '192.0.2.1'; new java.net.Socket(h, 1);",
      ['192.0.2.1:1 likely one_of @1', ':1 not_known one_of variable_not_found (h) @1'],
    ],
    [
      'an empty start is no value',
      "var h = ''; if (a) { h = '192.0.2.1'; } new java.net.Socket(h, 1);",
      ['192.0.2.1:1 found @1'],
    ],
    [
      'a case of a switch',
      "var h; switch (a) { case 1: h = '192.0.2.1'; break; case 2: h = '192.0.2.2'; break; } new java.net.Socket(h, 1);",
      ['192.0.2.2:1 likely one_of @1', '192.0.2.1:1 likely one_of @1'],
    ],
    [
      'an object',
      "var cfg = { host: '192.0.2.1', 'port': 7 }; new java.net.Socket(cfg.host, cfg.port);",
      ['192.0.2.1:7 found @1'],
    ],
    [
      'a member',
      "var cfg = {}; cfg.host = '192.0.2.1'; new java.net.Socket(cfg['host'], 1);",
      ['192.0.2.1:1 found @1'],
    ],
    [
      'a function of the script',
      "function open(h) { return new java.net.Socket(h, 1); }\nopen('192.0.2.1');\nopen('192.0.2.2');",
      ['192.0.2.1:1 found @1', '192.0.2.2:1 found @1'],
    ],
    [
      'what a function gives back',
      "function host() { return '192.0.2.1'; } new java.net.Socket(host(), 1);",
      ['192.0.2.1:1 found @1'],
    ],
    [
      'an arrow function',
      "var host = () => '192.0.2.1'; new java.net.Socket(host(), 1);",
      ['192.0.2.1:1 found @1'],
    ],
    [
      'String(), toString() and trim()',
      "var h = String(' 192.0.2.1 ').trim(); new java.net.Socket(h.toString(), 1);",
      ['192.0.2.1:1 found @1'],
    ],
    [
      'from the message',
      "var h = msg['ZAA']['ZAA.1'].toString(); new java.net.Socket(h, 1);",
      [':1 not_known built_at_run_time (h) @1'],
    ],
    [
      'partly from the message',
      "var h = 'a' + msg['ZAA'] + '.example.invalid'; new java.net.Socket(h, 1);",
      [':1 not_known built_at_run_time (h) @1'],
    ],
    [
      'a loop variable',
      'for each (var h in hosts) new java.net.Socket(h, 1);',
      [':1 not_known built_at_run_time (h) @1'],
    ],
    ['nobody sets it', 'new java.net.Socket(h, 1);', [':1 not_known variable_not_found (h) @1']],
    [
      'through another name',
      'var a = b; new java.net.Socket(a, 1);',
      [':1 not_known variable_not_found (b) @1'],
    ],
    [
      'the port only',
      "new java.net.Socket('192.0.2.1', port);",
      ['192.0.2.1 not_known variable_not_found (port) @1'],
    ],
    [
      'an attribute of E4X is no value',
      '<a h="192.0.2.1"/>;\nnew java.net.Socket(h, 1);',
      [':1 not_known variable_not_found (h) @2'],
    ],
  ])('%s', (_name, code, expected) => {
    expect(to(code)).toEqual(expected);
  });

  const read = (
    more: Partial<CodeUsesInput>,
    reader = "new java.net.Socket($('h'), 1);",
  ): string[] =>
    lines(
      readCodeUses(
        channel({
          connectors: [
            connector(0),
            connector(1, { scripts: [{ kind: 'connector_script', text: reader }] }),
          ],
          ...more,
        }),
      ),
    ).map((line) => line.replace(/^network send /, ''));

  it('an earlier step of the same connector, by its variable', () => {
    const steps = (a: string, b: string) =>
      lines(
        readCodeUses(channel({ connectors: [connector(0, { steps: [step(0, a), step(1, b)] })] })),
      );
    expect(steps("var h = '192.0.2.1';", 'new java.net.Socket(h, 1);')).toEqual([
      'network send 192.0.2.1:1 likely @1',
    ]);
    expect(steps('new java.net.Socket(h, 1);', "var h = '192.0.2.1';")).toEqual([
      'network send :1 not_known variable_not_found (h) @1',
    ]);
  });
  it('the last step that sets a key wins; a later one does not count', () => {
    const at = (h: string) => `channelMap.put('h', '192.0.2.${h}');`;
    expect(
      read({
        scripts: [
          { kind: 'preprocessor', text: at('1') },
          { kind: 'postprocessor', text: at('9') },
        ],
        connectors: [
          connector(0, { steps: [step(0, at('2')), step(1, at('3'))] }),
          connector(1, {
            scripts: [{ kind: 'connector_script', text: "new java.net.Socket($c('h'), 1);" }],
          }),
          connector(2, { steps: [step(0, at('8'))] }),
        ],
      }),
    ).toEqual(['192.0.2.3:1 likely @1']);
  });
  it('a mapper step, with its default', () => {
    const mapper = (expressions: string[]) => ({
      connectors: [
        connector(0, {
          steps: [
            {
              number: 0,
              type: 'mapper' as const,
              on: true,
              variable: 'h',
              scope: 'channel' as const,
              expressions,
            },
          ],
        }),
        connector(1, {
          scripts: [{ kind: 'connector_script' as const, text: "new java.net.Socket($('h'), 1);" }],
        }),
      ],
    });
    expect(read(mapper(["'192.0.2.1'"]))).toEqual(['192.0.2.1:1 likely @1']);
    expect(read(mapper(["msg['ZAA'].toString()", "'192.0.2.1'"]))).toEqual([
      '192.0.2.1:1 likely one_of @1',
      ':1 not_known one_of built_at_run_time (h) @1',
    ]);
  });
  it('the deploy script, a global script and a template', () => {
    const text = "globalMap.put('h', '192.0.2.1');";
    expect(read({ scripts: [{ kind: 'deploy', text }] })).toEqual(['192.0.2.1:1 likely @1']);
    expect(read({ globalScripts: [{ kind: 'global_deploy', text }] })).toEqual([
      '192.0.2.1:1 likely @1',
    ]);
    const templates = [
      {
        name: 'Hosts',
        type: 'function' as const,
        contexts: [],
        text: "var LAB = '192.0.2.1';\nfunction labHost() { return LAB; }",
      },
    ];
    expect(read({ templates }, 'new java.net.Socket(LAB, 1);')).toEqual(['192.0.2.1:1 likely @1']);
    expect(read({ templates }, 'new java.net.Socket(labHost(), 1);')).toEqual([
      '192.0.2.1:1 likely @1',
    ]);
  });
  it('a map of another connector is not read', () => {
    expect(
      read({
        connectors: [
          connector(0, { steps: [step(0, "$co('h', '192.0.2.1');")] }),
          connector(1, {
            scripts: [{ kind: 'connector_script', text: "new java.net.Socket($co('h'), 1);" }],
          }),
        ],
      }),
    ).toEqual([':1 not_known variable_not_found (h) @1']);
  });

  describe('the configuration map', () => {
    const asking = (values: Record<string, string>) => {
      const asked: string[] = [];
      return {
        asked,
        configuration: (key: string): string | undefined => {
          asked.push(key);
          return values[key];
        },
      };
    };
    it('is asked for a host and a port, one key at a time, and not for a login', () => {
      const map = asking({
        dbHost: '192.0.2.10',
        dbPort: '5432',
        dbName: 'results',
        dbUser: 'usr',
        dbPass: 'pw',
      });
      expect(
        usesOf(
          `var user = $('dbUser'); var pass = configurationMap.get('dbPass');
var c = DatabaseConnectionFactory.createDatabaseConnection($('driver'), 'jdbc:postgresql://' + $cfg('dbHost') + ':' + $('dbPort') + '/' + $('dbName') + '?user=' + user + '&password=' + pass, user, pass);
c.executeUpdate("insert into queue values ('" + $('note') + "')");`,
          { configuration: map.configuration },
        ),
      ).toEqual(['database write 192.0.2.10:5432/results [queue] likely @3']);
      expect(map.asked.sort()).toEqual(['dbHost', 'dbName', 'dbPort']);
    });
    it.each([
      "DatabaseConnectionFactory.createDatabaseConnection(d, 'jdbc:mysql://192.0.2.10/results', $('second'), $('second'));",
      "java.sql.DriverManager.getConnection('jdbc:mysql://192.0.2.10/results', $('second'), $('second'));",
      "java.sql.DriverManager.getConnection('jdbc:mysql://' + $('second') + ':' + $('second') + '@192.0.2.10/results');",
      "java.sql.DriverManager.getConnection('jdbc:oracle:thin:' + $('second') + '/' + $('second') + '@192.0.2.10:1521:lab');",
      "java.sql.DriverManager.getConnection('jdbc:sqlserver://192.0.2.10;databaseName=results;user=' + $('second') + ';password=' + $('second'));",
      "java.sql.DriverManager.getConnection('jdbc:sqlserver://192.0.2.10;databaseName=results;' + $('second'));",
      "java.sql.DriverManager.getConnection('jdbc:sqlserver://192.0.2.10;' + $('second'));",
      "java.sql.DriverManager.getConnection('jdbc:somedb://192.0.2.10/results;pwd=' + $('second'));",
      "var p = new java.util.Properties(); p.put('password', $('second')); p.setProperty('user', $('second')); java.sql.DriverManager.getConnection('jdbc:mysql://192.0.2.10/results', p);",
      "var ds = new BasicDataSource(); ds.setUrl('jdbc:mysql://192.0.2.10/results'); ds.setUsername($('second')); ds.setPassword($('second')); ds.getConnection();",
      "var g = new HttpGet('https://' + $('second') + ':' + $('second') + '@api.example.invalid/a?key=' + $('second')); g.setHeader('Authorization', 'Basic ' + $('second'));",
      "var f = new FTPClient(); f.connect('192.0.2.3', 21); f.login($('second'), $('second')); f.storeFile('/in/' + $('second'), s);",
      "var j = new JSch(); var s = j.getSession($('second'), '192.0.2.4', 22); s.setPassword($('second')); s.connect();",
      "var f = new SmbFile('smb://' + $('second') + ':' + $('second') + '@files.example.invalid/share/a.txt', new NtlmPasswordAuthentication('d', $('second'), $('second')));",
      "SMTPConnectionFactory.createSMTPConnection('mail.example.invalid', '25', true, 'TLS', $('second'), $('second'), $('second'));",
      "var t = s.getTransport('smtp'); t.connect('mail.example.invalid', $('second'), $('second'));",
      "var t = s.getTransport('smtp'); t.connect($('second'), $('second'));",
      "var e = new HtmlEmail(); e.setHostName('mail.example.invalid'); e.setAuthentication($('second'), $('second'));",
    ])('is never asked for what is given as a login: %s', (code) => {
      const map = asking({ second: 'secret' });
      const result = readCodeUses(writer(code, { configuration: map.configuration }));
      expect(map.asked).toEqual([]);
      expect(result.uses.length).toBeGreaterThan(0);
    });
    it('a key in the path of a web address is not looked up, nor followed in the script', () => {
      const map = asking({ hookToken: 'abcdef', tokenUrl: 'https://api.example.invalid/t' });
      const more = { configuration: map.configuration };
      expect(
        usesOf("new HttpGet('https://api.example.invalid/hook/' + $cfg('hookToken'));", more),
      ).toEqual(['web read https://api.example.invalid/hook not_known not_shown (hookToken) @1']);
      expect(
        usesOf(
          "var apiKey = 'abcdef'; new HttpGet('https://api.example.invalid/hook/' + apiKey);",
          more,
        ),
      ).toEqual(['web read https://api.example.invalid/hook not_known not_shown (apiKey) @1']);
      expect(usesOf("new HttpGet($cfg('tokenUrl'));", more)).toEqual([
        'web read not_known not_shown (tokenUrl) @1',
      ]);
      expect(
        usesOf(
          "var cfg = { apiKey: 'abcdef' }; new HttpGet('https://api.example.invalid/hook/' + cfg.apiKey);",
          more,
        ),
      ).toEqual(['web read https://api.example.invalid/hook not_known not_shown (cfg.apiKey) @1']);
      expect(map.asked).toEqual([]);
    });
    it('getSession of another class: its second argument may be a password', () => {
      const code =
        "var j = new JSch(); var s = login.getSession('usr', 'secret'); s.connect(); s.put('a', '/b/c');";
      expect(usesOf(code)).toEqual(['file not_known not_known not_read @1']);
    });
    it('a fault of the lookup says nothing', () => {
      const result = readCodeUses(
        writer("new java.net.Socket($('h'), 1);", {
          configuration: () => {
            throw new Error('MARKER');
          },
        }),
      );
      expect(lines(result)).toEqual(['network send :1 not_known variable_not_found (h) @1']);
    });
  });

  it('two databases in one script are kept apart', () => {
    expect(
      usesOf(`var a = DatabaseConnectionFactory.createDatabaseConnection(d, 'jdbc:postgresql://192.0.2.10/one', u, p);
var b = DatabaseConnectionFactory.createDatabaseConnection(d, 'jdbc:postgresql://192.0.2.11/two', u, p);
var r = a.executeCachedQuery('select id from t1');
while (r.next()) { b.executeUpdate('insert into t2 values (?)', [r.getString(1)]); }`),
    ).toEqual([
      'database read 192.0.2.10/one [t1] found @3',
      'database write 192.0.2.11/two [t2] found @4',
    ]);
  });

  it('a connection the deploy script opened is used in a destination', () => {
    expect(
      read(
        { scripts: [{ kind: 'deploy', text: `${OPEN}\nglobalChannelMap.put('conn', c);` }] },
        "$gc('conn').executeUpdate('delete from queue');",
      ).filter((line) => line.includes('delete')),
    ).toEqual(['database delete 192.0.2.10:5432/results [queue] likely @1']);
  });

  it('SQL built in several lines, with a value inside', () => {
    expect(
      usesOf(`${OPEN}
var sql = "select p.id, p.name ";
sql += "from patient p ";
sql += "join visit v on v.pid = p.id ";
if (day) sql += "join day d on d.id = v.day ";
sql += "where p.mrn = '" + msg['PID']['PID.3'] + "' and p.name = '" + msg['PID']['PID.5'] + "'";
c.executeCachedQuery(sql);
c.executeCachedQuery(["select a", "from t3"].join("\\n"));
var b = new java.lang.StringBuilder(); b.append('select a ').append('from t4'); c.executeCachedQuery(b.toString());
c.executeCachedQuery('select a from t_' + year);`),
    ).toEqual([
      'database read 192.0.2.10:5432/results [patient,visit,day] found @7',
      'database read 192.0.2.10:5432/results [t3] found @8',
      'database read 192.0.2.10:5432/results [t4] found @9',
      'database read 192.0.2.10:5432/results [?1] found @10',
    ]);
  });
});

describe('code templates', () => {
  const socket = (h: string) => `new java.net.Socket('192.0.2.${h}', 1);`;
  it('through another template; one that nobody calls adds nothing', () => {
    const templates = [
      {
        name: 'A',
        type: 'function' as const,
        contexts: [],
        text: 'function first() { second(); }',
      },
      {
        name: 'B',
        type: 'function' as const,
        contexts: [],
        text: `function second() { ${socket('1')} }\nfunction third() { ${socket('3')} }`,
      },
    ];
    expect(usesOf('first();', { templates })).toEqual(['network send 192.0.2.1:1 found in B @1']);
  });
  it("the channel's own function of that name wins", () => {
    const templates = [
      {
        name: 'A',
        type: 'function' as const,
        contexts: [],
        text: `function open() { ${socket('1')} }`,
      },
    ];
    expect(usesOf(`function open() { ${socket('2')} }\nopen();`, { templates })).toEqual([
      'network send 192.0.2.2:1 found @1',
    ]);
  });
  it('a template that opens the connection, with what each caller gives it', () => {
    const templates = [
      {
        name: 'Db',
        type: 'function' as const,
        contexts: [],
        text: `function openDb(name) {\n  return DatabaseConnectionFactory.createDatabaseConnection('d', 'jdbc:sqlserver://192.0.2.10:1433;databaseName=' + name + ';', user, pass);\n}`,
      },
    ];
    expect(
      usesOf(
        "var a = openDb('one'); a.executeUpdate('delete from t1');\nvar b = openDb($('x')); b.executeUpdate('delete from t2');",
        { templates },
      ),
    ).toEqual([
      'database delete 192.0.2.10:1433/one [t1] found @1',
      'database delete 192.0.2.10:1433 [t2] not_known variable_not_found (x) @2',
    ]);
  });
  it('one that is not linked to this kind of script is not there', () => {
    const templates = [
      {
        name: 'A',
        type: 'function' as const,
        contexts: ['CHANNEL_DEPLOY'],
        text: `function open() { ${socket('1')} }`,
      },
    ];
    expect(usesOf('open();', { templates })).toEqual([]);
    expect(scriptState('open();', { templates })).toBe('not_read:function_not_found');
    const linked = [
      { ...templates[0]!, type: 'function' as const, contexts: ['DESTINATION_DISPATCHER'] },
    ];
    expect(usesOf('open();', { templates: linked })).toHaveLength(1);
  });
});

describe('not read is never "uses nothing"', () => {
  it.each([
    ["eval('x');", 'code_at_run_time'],
    ["var f = new Function('a', 'b'); f();", 'code_at_run_time'],
    ["java.lang.Class.forName('a.B').getMethod('c').invoke(null);", 'code_at_run_time'],
    ['var c = java.lang.Class.forName(name).newInstance();', 'code_at_run_time'],
    ["var s = new Packages['java' + '.net'].Socket('192.0.2.1', 1);", 'code_at_run_time'],
    ['with (new JavaImporter(java.net)) { a(); }', 'code_at_run_time'],
    ['sendIt(msg);', 'function_not_found'],
    ['var a = new Packages.com.acme.Client();', 'unknown_library'],
    ['importPackage(Packages.com.acme.tools);', 'unknown_library'],
    ["java.lang.Runtime.getRuntime().exec('curl');", 'starts_a_program'],
    ["var s = 'no end;\nvar a = 1;", 'not_readable'],
    ['function a() { if (b) { }', 'not_readable'],
    ['/* no end', 'not_readable'],
    ["\\u0065val('x');", 'not_readable'],
    [`var a = '${'x'.repeat(300_001)}';`, 'too_large'],
  ])('%.60s', (code, reason) => {
    expect(scriptState(code)).toBe(`not_read:${reason}`);
  });
  it('a script that makes code as it runs keeps the uses that were found', () => {
    const result = readCodeUses(writer("new java.net.Socket('192.0.2.1', 1); eval(x);"));
    expect(stateOf(result)).toBe('not_read:code_at_run_time');
    expect(lines(result)).toEqual(['network send 192.0.2.1:1 found @1']);
  });
  it.each([
    "java.lang.Class.forName('org.postgresql.Driver');",
    "java.lang.Class.forName('org.postgresql.Driver').newInstance();",
    'var f = Packages.javax.xml.parsers.DocumentBuilderFactory.newInstance();',
    'logger.info(x.getClass().getName());',
    "var d = DateUtil.getCurrentDate('yyyyMMdd'); $c('d', d);",
    "for each (var seg in msg..OBX) { tmp['a'] += <b>{seg['OBX.5'].toString()}</b>; }",
    '',
  ])('everyday code stays read: %s', (code) => {
    expect(scriptState(code)).toBe('no_use');
  });
  it('a step from a file and a step nobody knows', () => {
    const result = readCodeUses(
      channel({
        connectors: [
          connector(0, {
            steps: [
              { number: 0, type: 'external_script', on: true },
              { number: 1, type: 'unknown', on: true },
              { number: 2, type: 'no_code', on: true },
              { number: 3, type: 'script', on: true },
            ],
          }),
        ],
      }),
    );
    expect(stateOf(result)).toBe(
      'not_read:outside_file,not_read:unknown_step,no_use,not_read:unknown_step',
    );
  });
});

describe('the fields of a database connector', () => {
  it("the reader's statement gives its tables, and the one after it", () => {
    const result = readCodeUses(
      channel({
        connectors: [
          connector(0, {
            database: {
              url: 'jdbc:sqlserver://192.0.2.10:1433;databaseName=${db};user=usr;password=pw',
              statement: "select id, body from queue q where state = 'new' and id > ${last}",
              afterStatement: 'update queue set state = 1 where id = ${id}',
            },
          }),
        ],
        scripts: [{ kind: 'deploy', text: "$gc('db', 'results');" }],
      }),
    );
    expect(lines(result)).toEqual([
      'database read 192.0.2.10:1433/results [queue] likely @1',
      'database write 192.0.2.10:1433/results [queue] likely @1',
    ]);
    expect(result.uses.map((use) => use.place.kind)).toEqual(['statement', 'after_statement']);
  });
  it('the configuration map is asked for the server, not for the password', () => {
    const asked: string[] = [];
    readCodeUses(
      channel({
        connectors: [
          connector(0, {
            database: {
              url: 'jdbc:mysql://${host}/${db}?user=${user}&password=${pass}',
              statement: 'select 1 from t',
            },
          }),
        ],
        configuration: (key) => {
          asked.push(key);
          return 'lab';
        },
      }),
    );
    expect(asked).toEqual(['host', 'db']);
  });
});
