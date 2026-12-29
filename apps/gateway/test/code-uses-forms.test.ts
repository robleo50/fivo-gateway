/**
 * M35, gate B, C4: a marker in every comment, string, quoted, dollar and login form of each
 * database and of JavaScript, in every place a script can stand, through the real pass of the
 * gateway. None is in a frame or a log line. The control is the same marker as a table's name,
 * which is found. Every name and value is made up.
 */
import { describe, expect, it, vi } from 'vitest';
import { CodeEngine, codeChannelId, codeUsesOf, jsStep, writer, xml } from './helpers/code-engine';
import type { MadeCodeChannel } from './helpers/code-engine';

// The reader is not released (D-279). Its own tests run it by replacing the module that says
// so, which only the test runner can do: no built program has a way to.
vi.mock('../../../packages/protocol/src/code-reader-release', () => ({
  CODE_READER_RELEASED: true,
}));

const ENGINE = '00000000-0000-7000-8000-00000000e003';
const MARK = 'zqmark';

/** `m` stands where no table's name can stand, by the rules of at least one database. */
const SQL: Readonly<Record<string, (m: string) => string>> = {
  'line comment': (m) => `select a from queue -- from ${m}\n where b = 1`,
  'line comment without a space': (m) => `select a from queue --from ${m}\n where b = 1`,
  'line comment, CR': (m) => `select a from queue -- from ${m}\r where b = 1`,
  'hash comment': (m) => `select a from queue # from ${m}\n where b = 1`,
  'hash comment behind an alias': (m) => `select * from queue t # from ${m}`,
  'block comment': (m) => `select a /* from ${m} */ from queue`,
  'block comment, nested': (m) => `select a /* x /* y */ from ${m} */ from queue`,
  'block comment that does not end': (m) => `select a from queue /* from ${m}`,
  'version comment': (m) => `select a from queue where b = 1 /*!50000 and c = '${m}' */`,
  'version comment of MariaDB': (m) => `select a from queue /*M! where c = '${m}' */`,
  hint: (m) => `select /*+ index(${m}) from ${m} */ a from queue`,
  'hint of Oracle': (m) => `select --+ from ${m}\n a from queue`,
  string: (m) => `select a from queue where b = ' from ${m} '`,
  'string with a doubled quote': (m) => `select a from queue where b = 'it''s from ${m} '`,
  'string with a backslash': (m) => `select a from queue where b = 'it\\' from ${m} '`,
  'string that ends in a backslash': (m) =>
    `select a from queue where b = 'x\\' and c = ' from ${m} '`,
  'string E': (m) => `select a from queue where b = E'it\\' from ${m} '`,
  'string N': (m) => `select a from queue where b = N' from ${m} '`,
  'string U&': (m) => `select a from queue where b = U&' from ${m} '`,
  'string in double quotes': (m) => `select a from queue where b = " from ${m} "`,
  'double quotes with an apostrophe': (m) => `select a from queue where b = "it's from ${m} "`,
  'string with a charset': (m) => `select a from queue where b = _utf8' from ${m} '`,
  'dollar string': (m) => `select a from queue where b = $$ it's from ${m} $$`,
  'dollar string with a tag': (m) => `select a from queue where b = $t$ it's $$ from ${m} $t$`,
  'function in dollars': (m) =>
    `create function f() returns text as $f$ select ' from ${m}' $f$ language sql`,
  'q string []': (m) => `select a from queue where b = q'[it's from ${m} ]'`,
  'q string {}': (m) => `select a from queue where b = q'{it's from ${m} }'`,
  'q string !': (m) => `select a from queue where b = nq'!it's from ${m} !'`,
  'column in brackets': (m) => `select [from ${m}] from queue`,
  'column in backticks': (m) => `select \`from ${m}\` from queue`,
  'column in double quotes': (m) => `select "from ${m}" from queue`,
  'column and value': (m) => `insert into queue (${m}) values ('${m}')`,
  condition: (m) => `update queue set ${m} = 1 where ${m} = 2`,
  'login: identified by': (m) => `create user ${m} identified by '${m}'`,
  'login: with password': (m) => `alter login ${m} with password = '${m}'`,
  'login: quoted word': (m) => `create user a identified by "${m}"`,
  'login: a word': (m) => `alter user a identified by ${m}`,
  'login: a connection': (m) => `connect ${m}/${m}@results`,
  'login: a link': (m) => `create database link l connect to ${m} identified by ${m} using 'x'`,
  'login: open row set': (m) =>
    `select a from openrowset('SQLNCLI', '192.0.2.9';'${m}';'${m}', 'select b from ${m}')`,
  'copied rows': (m) => `copy queue from stdin;\n${m}\t from ${m}\n\\.`,
};

const DRIVERS: Readonly<Record<string, readonly [string, string]>> = {
  mysql: ['com.mysql.cj.jdbc.Driver', 'jdbc:mysql://192.0.2.10:3306/results'],
  mariadb: ['org.mariadb.jdbc.Driver', 'jdbc:mariadb://192.0.2.10:3306/results'],
  postgres: ['org.postgresql.Driver', 'jdbc:postgresql://192.0.2.10:5432/results'],
  mssql: [
    'com.microsoft.sqlserver.jdbc.SQLServerDriver',
    'jdbc:sqlserver://192.0.2.10:1433;databaseName=results',
  ],
  oracle: ['oracle.jdbc.driver.OracleDriver', 'jdbc:oracle:thin:@192.0.2.10:1521:results'],
  'not known': ['made.up.Driver', 'jdbc:made-up:results'],
};

const inComment = (m: string) => `new java.net.Socket('${m}.example.invalid', 1)`;
const JS: Readonly<Record<string, (m: string) => string>> = {
  'line comment': (m) => `// ${inComment(m)}\nvar a = 1;`,
  'line comment, CR': (m) => `// ${inComment(m)}\rvar a = 1;`,
  'line comment, U+2028': (m) => `// ${inComment(m)}\u2028var a = 1;`,
  'line comment that a U+0085 does not end': (m) => `// x\u0085 ${inComment(m)}\nvar a = 1;`,
  'block comment': (m) => `/* ${inComment(m)} */ var a = 1;`,
  'doc comment': (m) => `/** @param {${m}} ${inComment(m)} **/ var a = 1;`,
  '<!--': (m) => `<!-- ${inComment(m)}\nvar a = 1;`,
  '-->': (m) => `var a = 1;\n--> ${inComment(m)}\n`,
  'single quotes': (m) => `var a = 'from ${m} \\' "';`,
  'double quotes': (m) => `var a = "${inComment(m)}";`,
  'a line that goes on': (m) => `var a = 'x\\\n ${m}';`,
  backticks: (m) => 'var a = `x ${' + m + '} `;',
  'escaped letters': (m) => `var a = '\\x27 ${m} \\u0027';`,
  'regular expression': (m) => `var a = /['"\\/]${m}[/]/g;`,
  'XML literal': (m) =>
    `var a = <a b="${m}">from ${m}<!-- ${m} --><![CDATA[ ${m} ]]><?x ${m}?></a>;`,
  'a name': (m) => `var ${m} = 1; ${m} = ${m} + 1;`,
  'a field': (m) => `var a = {${m}: 1, '${m}': '${m}'}; a.${m} = 2;`,
  'a label': (m) => `${m}: for (;;) { break ${m}; }`,
  'the map': (m) => `$c('${m}', '${m}'); logger.info('${m}');`,
  'a login': (m) =>
    `DatabaseConnectionFactory.createDatabaseConnection('org.postgresql.Driver', 'jdbc:postgresql://192.0.2.10:5432/results?user=${m}&password=${m}', '${m}', '${m}');`,
  'a login before the host': (m) =>
    `new java.net.URL('https://${m}:${m}@192.0.2.11/v1').openStream();`,
  'a login of Oracle': (m) =>
    `java.sql.DriverManager.getConnection('jdbc:oracle:thin:${m}/${m}@192.0.2.10:1521:results');`,
  'a login in a file share': (m) =>
    `new jcifs.smb.SmbFile('smb://made;${m}:${m}@192.0.2.12/share/');`,
  'a header': (m) =>
    `var c = new java.net.URL('https://192.0.2.11/v1?k=${m}#${m}').openConnection(); c.setRequestProperty('Authorization', 'Basic ${m}');`,
  'code that breaks off': (m) => `var a = '${m}`,
  'code that breaks off in a comment': (m) => `var a = 1; /* ${m}`,
};

const text = (value: string) => JSON.stringify(value);
const inScript = (sql: string, [driver, url]: readonly [string, string]): string =>
  `var c = DatabaseConnectionFactory.createDatabaseConnection(${text(driver)}, ${text(url)}, 'a', 'b');\n` +
  `c.executeCachedQuery(${text(sql)});`;

const CONNECTORS = 'com.mirth.connect.connectors';
/** A channel with the script in every place that takes one, each with a marker of its own. */
function everywhere(script: () => string): MadeCodeChannel {
  const rule = (code: string) =>
    `<com.mirth.connect.plugins.javascriptrule.JavaScriptRule version="4.5.2"><name>Rule</name><sequenceNumber>0</sequenceNumber>` +
    `<enabled>true</enabled><operator>AND</operator><script>${xml(code)}</script></com.mirth.connect.plugins.javascriptrule.JavaScriptRule>`;
  const element = (name: string) => `<${name}>${xml(script())}</${name}>`;
  return {
    source: {
      properties: `<properties class="${CONNECTORS}.js.JavaScriptReceiverProperties" version="4.5.2"><script>${xml(script())}</script></properties>`,
      steps: jsStep(0, script()) + jsStep(1, script(), false),
      rules: rule(script()),
    },
    destinations: [
      writer(script(), {
        steps: jsStep(0, script()),
        rules: rule(script()),
        response: jsStep(0, script()),
      }),
      {
        properties: `<properties class="${CONNECTORS}.jdbc.DatabaseDispatcherProperties" version="4.5.2"><driver>x</driver><url></url><query>${xml(script())}</query><useScript>true</useScript></properties>`,
      },
    ],
    scripts:
      ['deployScript', 'undeployScript', 'preprocessingScript', 'postprocessingScript']
        .map(element)
        .join('') +
      `<properties version="4.5.2"><attachmentProperties version="4.5.2"><type>JavaScript</type><properties><entry><string>javascript.script</string>` +
      `<string>${xml(script())}</string></entry></properties></attachmentProperties></properties>`,
  };
}
/** The statement of a Database Reader and of a Database Writer. */
function statements(sql: () => string, [driver, url]: readonly [string, string]): MadeCodeChannel {
  const of = (cls: string, field: string) =>
    `<properties class="${CONNECTORS}.jdbc.${cls}" version="4.5.2"><driver>${driver}</driver><url>${xml(url)}</url><${field}>${xml(sql())}</${field}><useScript>false</useScript></properties>`;
  return {
    source: { properties: of('DatabaseReceiverProperties', 'select') },
    destinations: [{ properties: of('DatabaseDispatcherProperties', 'query') }],
  };
}

const planted: string[] = [];
const mark = (what: string): string => `${MARK}${planted.push(what)}q`;
const marks = (of: string): string[] =>
  [...new Set(of.match(new RegExp(`${MARK}\\d+q`, 'gi')) ?? [])].map(
    (one) => `${one}: ${planted[Number(/\d+/.exec(one)?.[0]) - 1]}`,
  );

/** Reads the channels in one engine; every frame and every log line, as text. */
async function sent(engine: CodeEngine): Promise<{ frames: string; logs: string; read: number }> {
  const pass = codeUsesOf(engine, ENGINE);
  const items: unknown[] = [];
  while (items.length < engine.channels.size) {
    const found = (await pass.pass()).items;
    if (found.length === 0) throw new Error('a channel was not sent');
    items.push(...found);
  }
  return { frames: JSON.stringify(items), logs: pass.logs.join('\n'), read: items.length };
}

describe('Planted markers in every form: none leaves the gateway', () => {
  it('in every place a script or a statement can stand', async () => {
    const engine = new CodeEngine();
    let n = 0;
    const add = (made: MadeCodeChannel) => engine.channels.set(codeChannelId(++n), made);
    /** A template of its own for the channel, called by one of its scripts. */
    const throughTemplate = (code: string) => {
      const id = codeChannelId(n + 1);
      engine.templates.push({
        id: `made-up-${n}`,
        name: 'openThing',
        revision: 1,
        channels: [id],
        code: `function openThing() {\n${code}\n}`,
      });
      add({ destinations: [writer('openThing();')] });
    };
    for (const [form, of] of Object.entries(JS)) {
      add(everywhere(() => of(mark(`JavaScript, ${form}`))));
      throughTemplate(of(mark(`JavaScript in a template, ${form}`)));
    }
    for (const [name, driver] of Object.entries(DRIVERS)) {
      for (const [form, of] of Object.entries(SQL)) {
        add(everywhere(() => inScript(of(mark(`${name}, ${form}`)), driver)));
        throughTemplate(inScript(of(mark(`${name} in a template, ${form}`)), driver));
        add(statements(() => of(mark(`${name} in a connector, ${form}`)), driver));
      }
    }
    const { frames, logs, read } = await sent(engine);
    expect(marks(frames)).toEqual([]);
    expect(marks(logs)).toEqual([]);
    // The search looks at an answer: the table beside the markers is there.
    const tables = frames.split('"queue"').length - 1;
    expect(tables).toBeGreaterThan(500);
    process.stdout.write(
      `[leak forms] ${planted.length} markers in ${Object.keys(SQL).length} forms of SQL for ${Object.keys(DRIVERS).length} databases and ${Object.keys(JS).length} of JavaScript; ${read} channels, ${frames.length} characters sent, the table beside them ${tables} times: none found\n`,
    );
  }, 120_000);

  it('in the global scripts and the configuration map', async () => {
    const engine = new CodeEngine();
    engine.channels.set(codeChannelId(1), {
      destinations: [writer("new java.net.Socket($cfg('labHost'), $g('port'));")],
    });
    engine.configuration.set('labHost', '192.0.2.70');
    for (const [name, driver] of Object.entries(DRIVERS)) {
      for (const [form, of] of Object.entries(SQL)) {
        engine.configuration.set(
          `made-up-${engine.configuration.size}`,
          of(mark(`map value, ${form}`)),
        );
        engine.globals.Deploy = inScript(of(mark(`global, ${name}, ${form}`)), driver);
        const { frames, logs } = await sent(engine);
        expect(marks(frames + logs)).toEqual([]);
        expect(frames, `${name}, ${form}`).toContain('192.0.2.70');
      }
    }
    for (const [form, of] of Object.entries(JS)) {
      engine.globals.Preprocessor = of(mark(`global, JavaScript, ${form}`));
      const { frames, logs } = await sent(engine);
      expect(marks(frames + logs)).toEqual([]);
    }
  }, 120_000);

  it.each(Object.entries(DRIVERS))(
    'the control, %s: the same marker as the name of a table is found in every place',
    async (_name, driver) => {
      const engine = new CodeEngine();
      const first = planted.length;
      engine.channels.set(
        codeChannelId(1),
        everywhere(() => inScript(`select a from ${mark('control')}`, driver)),
      );
      engine.channels.set(
        codeChannelId(2),
        statements(() => `select a from ${mark('control')}`, driver),
      );
      const { frames } = await sent(engine);
      expect(marks(frames)).toHaveLength(planted.length - first);
      expect(planted.length - first).toBeGreaterThan(14);
    },
  );
});
