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

// M35 O2, task 1.6 and the limits: made-up code in the shapes that script destinations of real
// engines have. No name, host or table here is anyone's.

describe('the shapes of real script destinations', () => {
  it('the server in the script, the database in a map, the login in variables', () => {
    const script = `var driver = 'com.microsoft.sqlserver.jdbc.SQLServerDriver';
var address = 'jdbc:sqlserver://192.0.2.10:1433;databaseName=' + $('labDatabase');
var username = $('dbUser');
var password = $('dbPassword');
var dbConn;
try {
    dbConn = DatabaseConnectionFactory.createDatabaseConnection(driver, address, username, password);
    var params = new java.util.ArrayList();
    params.add($('orderNumber'));
    var expression = "INSERT INTO dbo.OrderQueue (order_number, state) " +
        "VALUES (?, 'new')";
    dbConn.executeUpdate(expression, params);
} catch (e) {
    logger.error('insert failed: ' + e.message);
    return new Response(QUEUED, e.message);
} finally {
    if (dbConn) {
        dbConn.close();
    }
}
return SENT;`;
    expect(usesOf(script)).toEqual([
      'database write 192.0.2.10:1433 [dbo.orderqueue] not_known variable_not_found (labDatabase) @12',
    ]);
    expect(
      usesOf(script, { configuration: (key) => (key === 'labDatabase' ? 'labdb' : 'no') }),
    ).toEqual(['database write 192.0.2.10:1433/labdb [dbo.orderqueue] likely @12']);
    expect(scriptState(script)).toBe('uses');
  });

  it('E4X, for each and two databases in one script', () => {
    const script = `var source = DatabaseConnectionFactory.createDatabaseConnection('d', 'jdbc:mysql://192.0.2.20:3306/orders', $g('u1'), $g('p1'));
var target = DatabaseConnectionFactory.createDatabaseConnection('d', 'jdbc:mysql://192.0.2.21:3306/archive', $g('u2'), $g('p2'));
default xml namespace = '';
var doc = <order id="1"><line>{msg['ORC']['ORC.2']['ORC.2.1'].toString()}</line></order>;
var rows = source.executeCachedQuery("select o.id, l.code from orders o inner join order_lines l on l.order_id = o.id where o.state = 'open'");
while (rows.next()) {
  doc.line += <line>{rows.getString(2)}</line>;
}
for each (var line in doc..line) {
  if (line.toString().length > 0) {
    target.executeUpdate("insert into archive_lines (code) values ('" + line.toString().replace(/'/g, "''") + "')");
  }
}
for each (obx in msg..OBX) { count++; }
source.close(); target.close();`;
    expect(usesOf(script)).toEqual([
      'database read 192.0.2.20:3306/orders [orders,order_lines] found @5',
      'database write 192.0.2.21:3306/archive [archive_lines] found @11',
    ]);
    expect(scriptState(script)).toBe('uses');
  });

  it('a template that opens its own connection and adds a row to a queue table', () => {
    const input: CodeUsesInput = channel({
      templates: [
        {
          name: 'Queue functions',
          type: 'function',
          contexts: ['DESTINATION_DISPATCHER', 'DESTINATION_FILTER_TRANSFORMER'],
          text: `/**
 * Adds a row.
 * @param {String} kind
 */
function addToQueue(kind, id) {
  var conn = null;
  try {
    conn = getQueueConnection();
    conn.executeUpdate("insert into work_queue (kind, ref) values ('" + kind + "', '" + id + "')");
  } finally {
    if (conn != null) conn.close();
  }
}`,
        },
        {
          name: 'Connections',
          type: 'function',
          contexts: [],
          text: `function getQueueConnection() {
  var url = 'jdbc:postgresql://' + configurationMap.get('queueHost') + '/' + 'work';
  return DatabaseConnectionFactory.createDatabaseConnection('org.postgresql.Driver', url, configurationMap.get('queueUser'), configurationMap.get('queuePassword'));
}`,
        },
      ],
      connectors: [
        connector(0),
        connector(4, {
          scripts: [{ kind: 'connector_script', text: "addToQueue('ORU', $('id'));" }],
        }),
      ],
      configuration: (key) => (key === 'queueHost' ? '192.0.2.30' : 'login'),
    });
    const result = readCodeUses(input);
    expect(lines(result)).toEqual([
      'database write 192.0.2.30/work [work_queue] likely in Queue functions @9',
    ]);
    expect(result.uses[0]?.place).toEqual({
      kind: 'connector_script',
      connector: 4,
      template: 'Queue functions',
    });
  });

  it('a script with no call: a value, a log line and a response', () => {
    expect(
      scriptState(`var id = msg['MSH']['MSH.10']['MSH.10.1'].toString();
channelMap.put('id', id);
var body = JSON.stringify({ id: id, at: DateUtil.getCurrentDate('yyyyMMddHHmmss') });
logger.debug('from patient; https://api.example.invalid/x');
responseMap.put('ack', ResponseFactory.getSentResponse(body));
if (destinationSet.remove('Archive')) return;`),
    ).toBe('no_use');
  });

  it('an API with a token from another call', () => {
    expect(
      usesOf(
        `var base = $cfg('apiBase');
function call(method, path, body) {
  var conn = new java.net.URL(base + path).openConnection();
  conn.setRequestMethod(method);
  conn.setRequestProperty('Authorization', 'Bearer ' + $gc('token'));
  if (body) { conn.setDoOutput(true); conn.getOutputStream().write(body); }
  return conn.getResponseCode();
}
call('GET', '/v1/orders/' + $('id'), null);
call('POST', '/v1/results?dry=0', text);`,
        {
          configuration: (key) => (key === 'apiBase' ? 'https://api.example.invalid' : undefined),
        },
      ),
    ).toEqual([
      'web read https://api.example.invalid/v1/orders not_known not_read (id) @3',
      'web send https://api.example.invalid/v1/results likely @3',
    ]);
  });
});

describe('hostile code ends', () => {
  const cases: [string, () => CodeUsesInput][] = [
    ['300,000 characters of everyday code', () => writer("var a = $('b') + 'c';\n".repeat(13_600))],
    ['300,000 characters of calls', () => writer("c.executeUpdate('x' + a);\n".repeat(11_500))],
    ['deep brackets', () => writer(`${'('.repeat(149_000)}1${')'.repeat(149_000)}`)],
    ['XML elements that do not end', () => writer(`var a = ${'<a>'.repeat(99_000)}`)],
    ['code in XML in code', () => writer(`var a = ${'<a>{'.repeat(74_000)}`)],
    ['XML that starts again and again', () => writer("a = <a b='".repeat(29_000))],
    ['twenty thousand XML literals', () => writer("a = <a>it's</a>;\n".repeat(17_000))],
    ['a call on a call', () => writer(`a${'.b()'.repeat(74_000)};`)],
    ['deep functions', () => writer(`${'function(){'.repeat(12_000)}${'}'.repeat(12_000)}`)],
    ['deep conditions', () => writer(`${'if(a)'.repeat(59_000)}b=1;`)],
    ['brackets that do not close', () => writer('(['.repeat(70_000))],
    ['a very long literal', () => writer(`new java.net.Socket('${'x'.repeat(299_000)}', 1);`)],
    [
      'a very long SQL text',
      () => writer(`c.executeUpdate('select a from ${'t,'.repeat(149_000)}t');`),
    ],
    ['a very long line', () => writer(`var a=1;${'a=a+1;'.repeat(49_000)}`)],
    ['a slash that starts nothing', () => writer('(/['.repeat(100_000))],
    ['the start of hidden text', () => writer('[[hidden:'.repeat(33_000))],
    [
      'a chain of a thousand names',
      () =>
        writer(
          `var a0 = '192.0.2.1';\n${Array.from({ length: 1_000 }, (_, i) => `var a${i + 1} = a${i};`).join('\n')}\nnew java.net.Socket(a1000, 1);`,
        ),
    ],
    [
      'ten thousand additions',
      () =>
        writer(
          `var s = 'select a from t';\n${"s += ' and b = 1';\n".repeat(10_000)}c.executeQuery(s);`,
        ),
    ],
    [
      'forty conditions',
      () => writer(`var h = 'a';\n${"if (x) h += 'b';\n".repeat(40)}new java.net.Socket(h, 1);`),
    ],
    [
      'two names that are each other',
      () => writer('a = b; b = a; while (x) { a = b; b = a; new java.net.Socket(a, 1); }'),
    ],
    [
      'a function that calls itself',
      () => writer('function f(a) { return f(a + 1); } new java.net.Socket(f(1), 1); f(2);'),
    ],
    [
      'functions that each call the next ten times',
      () =>
        writer(
          `${Array.from({ length: 11 }, (_, i) => `function f${i}(a) { ${`f${i + 1}(a);`.repeat(10)} }`).join('\n')}\nfunction f11(a) { new java.net.Socket(a, 1); }\nf0('192.0.2.1');`,
        ),
    ],
    [
      'maps that hold each other',
      () => writer("$g('a', $g('b')); $g('b', $g('a')); new java.net.Socket($g('a'), 1);"),
    ],
    [
      'a thousand steps',
      () =>
        channel({
          connectors: [
            connector(0, {
              steps: Array.from({ length: 1_000 }, (_, i) =>
                step(
                  i,
                  `var v${i} = $('k${i}'); $c('k${i + 1}', v${i}); new java.net.Socket(v${i}, 1);`,
                ),
              ),
            }),
          ],
        }),
    ],
  ];
  const times: [string, number][] = [];
  it.each(cases)('%s', (name, make) => {
    const input = make();
    const start = performance.now();
    const result = readCodeUses(input);
    times.push([name, performance.now() - start]);
    expect(result.scripts.length).toBeGreaterThan(0);
    // Read to its end, or said not to be: never thrown, never silent.
    expect(['uses', 'no_use', 'not_read']).toContain(result.scripts[0]?.state);
    expect(performance.now() - start).toBeLessThan(10_000);
  });
  it('the longest time', () => {
    times.sort((a, b) => b[1] - a[1]);
    process.stdout.write(
      `SCRIPT READER, longest: ${times
        .slice(0, 5)
        .map(([name, ms]) => `${name} ${Math.round(ms)} ms`)
        .join('; ')}\n`,
    );
    expect(times).toHaveLength(cases.length);
  });

  it('two hundred steps that each use up their limit: the channel has one of its own', () => {
    const calls = Array.from(
      { length: 11 },
      (_, i) => `function f${i}(a) { ${`f${i + 1}(a);`.repeat(10)} }`,
    ).join('\n');
    const text = `${calls}\nfunction f11(a) { new java.net.Socket(a, 1); }\nf0('192.0.2.1');`;
    const start = performance.now();
    const result = readCodeUses(
      channel({
        connectors: [connector(0, { steps: Array.from({ length: 200 }, (_, i) => step(i, text)) })],
      }),
    );
    expect(performance.now() - start).toBeLessThan(20_000);
    expect(result.scripts.every((one) => one.reason === 'too_large')).toBe(true);
  });

  it('large but everyday code is read to its end', () => {
    const by = (name: string) => readCodeUses(cases.find(([n]) => n === name)![1]());
    expect(stateOf(by('300,000 characters of everyday code'))).toBe('no_use');
    expect(by('a thousand steps').scripts.filter((one) => one.state !== 'uses')).toEqual([]);
  });

  it('a chain of 200 names is the limit; a loop is not a value; too much is said', () => {
    const chain = (n: number): string =>
      `var a0 = '192.0.2.1';\n${Array.from({ length: n }, (_, i) => `var a${i + 1} = a${i};`).join('\n')}\nnew java.net.Socket(a${n}, 1);`;
    expect(usesOf(chain(150))).toEqual(['network send 192.0.2.1:1 found @152']);
    const by = (name: string) => readCodeUses(cases.find(([n]) => n === name)![1]());
    expect(lines(by('a chain of a thousand names'))).toEqual([
      'network send :1 not_known not_read (a800) @1002',
    ]);
    expect(lines(by('a function that calls itself'))).toEqual([
      'network send :1 not_known built_at_run_time @1',
    ]);
    expect(
      lines(by('two names that are each other')).every((line) => line.includes('not_known')),
    ).toBe(true);
    expect(stateOf(by('functions that each call the next ten times'))).toBe('not_read:too_large');
    expect(stateOf(by('brackets that do not close'))).toBe('not_read:not_readable');
    const many = by('forty conditions');
    expect(many.uses.length).toBeLessThanOrEqual(16);
    expect(many.dropped.alternatives).toBeGreaterThan(0);
  });
});
