import { describe, expect, it, vi } from 'vitest';
import {
  NOT_KNOWN_REASONS,
  NOT_READ_REASONS,
  OPERATIONS,
  SCRIPT_KINDS,
  USE_KINDS,
  lex,
  readCodeUses,
} from '../src/code';
import type { CodeUsesInput } from '../src/code';
import { channel, connector, step, writer } from './code-uses.helpers';

// M35 O2, task 1.5: the leak test, the reader's part of the scenario "Planted markers". Every
// literal, comment, SQL value, column, user, password, parameter, query, file name, map value
// and header of these made-up channels holds a marker of its own (MK and a number). The strings
// a result may hold are written out per fixture: a new string fails the test, marker or not.

const MARK = /MK\d+|planted/i;

/** The words the result type itself has. */
const FIXED = new Set<string>([
  ...SCRIPT_KINDS,
  ...USE_KINDS,
  ...OPERATIONS,
  ...NOT_KNOWN_REASONS,
  ...NOT_READ_REASONS,
  ...['found', 'likely', 'not_known', 'uses', 'no_use', 'not_read'],
]);

/** Every string anywhere in a value, the names of its fields apart. */
function strings(value: unknown, into: Set<string> = new Set()): Set<string> {
  if (typeof value === 'string') into.add(value);
  else if (Array.isArray(value)) for (const one of value) strings(one, into);
  else if (typeof value === 'object' && value !== null) {
    for (const one of Object.values(value)) strings(one, into);
  }
  return into;
}
const FIELDS = new Set([
  ...['scripts', 'uses', 'dropped', 'values', 'tables', 'alternatives', 'place', 'kind'],
  ...['connector', 'step', 'template', 'line', 'on', 'state', 'reason', 'operation', 'address'],
  ...['tablesNotKnown', 'sure', 'oneOf', 'variable', 'scheme', 'host', 'port', 'instance'],
  ...['database', 'path', 'folder', 'cut', 'channel', 'channelId'],
]);
function fields(value: unknown, into: Set<string> = new Set()): Set<string> {
  if (Array.isArray(value)) for (const one of value) fields(one, into);
  else if (typeof value === 'object' && value !== null) {
    for (const [name, one] of Object.entries(value)) {
      into.add(name);
      fields(one, into);
    }
  }
  return into;
}

interface Fixture {
  name: string;
  input: CodeUsesInput;
  /** Every string the result may hold beside the fixed words. */
  allowed: string[];
  /** Literals without a marker: addresses, keys the engine gives a meaning to. */
  plain: string[];
}

const fixtures: Fixture[] = [
  {
    name: 'databases',
    input: writer(
      `// MK100 a comment with new java.net.Socket('MK101', 1)
/* MK102 */
var user = 'MK103'; var pass = 'MK104';
var c = DatabaseConnectionFactory.createDatabaseConnection('MK105.Driver', 'jdbc:postgresql://MK106:MK107@192.0.2.10:5432/results?user=MK108&password=MK109&MK110=MK111', 'MK112', 'MK113');
c.executeCachedQuery("select MK114, p.MK115 as MK116 from patient p join visit MK117 on MK117.MK118 = p.MK119 where p.MK120 = 'MK121' /* MK122 */ and p.MK123 like '%MK124%' order by MK125 -- MK126");
c.executeUpdate("insert into queue (MK127, MK128) values ('MK129', \\"MK130\\", " + 'MK131' + ", '" + msg['MK132'] + "')", ['MK133']);
c.executeUpdate("update patient set MK134 = 'MK135' where MK136 = " + $('MK137'));
var d = java.sql.DriverManager.getConnection('jdbc:sqlserver://192.0.2.11:1433;databaseName=lab;user=MK138;password={MK139;databaseName=MK140};MK141=MK142', 'MK143', 'MK144');
d.createStatement().executeQuery('select MK145 from site');
var e = java.sql.DriverManager.getConnection('jdbc:oracle:thin:MK146/MK147@192.0.2.12:1521:orcl', user, pass);
var f = java.sql.DriverManager.getConnection('jdbc:MK148://MK149.example.invalid/MK150');
var g = java.sql.DriverManager.getConnection('jdbc:mysql://MK151:5/MK152@192.0.2.13/MK153');
logger.error('MK154' + pass);`,
    ),
    allowed: [
      '192.0.2.10',
      'results',
      '192.0.2.11',
      'lab',
      '192.0.2.12',
      'orcl',
      'patient',
      'visit',
      'queue',
      'site',
    ],
    plain: [],
  },
  {
    name: 'web, mail and network',
    input: writer(
      `var post = new HttpPost('https://MK200:MK201@api.example.invalid:8443/v1/orders;MK202=MK203?key=MK204&MK205=MK206#MK207');
post.setHeader('Authorization', 'Basic MK208'); post.setHeader('MK209', 'MK210');
post.setEntity(new StringEntity('{"MK211": "MK212"}', 'MK213'));
var con = new java.net.URL('http://192.0.2.20/in/' + msg['MK214'].toString() + '/MK215?a=MK216').openConnection();
con.setRequestProperty('MK217', 'MK218'); con.setRequestMethod('MK219');
con.getOutputStream().write('MK220');
var get = new HttpGet('http://192.0.2.21/patients/123456789/MK221');
var smtp = SMTPConnectionFactory.createSMTPConnection('mail.example.invalid', '25', true, 'MK222', 'MK223', 'MK224', 'MK225');
smtp.send('MK226', 'MK227', 'MK228', 'MK229 <b>MK230</b>');
var s = new java.net.Socket('192.0.2.22', 6661); s.getOutputStream().write('MK231');
router.routeMessage('ADT Out', 'MK232');
router.routeMessage('MK233 <not a name>', 'MK234');`,
    ),
    allowed: [
      'https',
      'http',
      'api.example.invalid',
      '/v1/orders',
      '192.0.2.20',
      '/in',
      '192.0.2.21',
      '/patients',
      'mail.example.invalid',
      '192.0.2.22',
      'ADT Out',
    ],
    plain: ['mail.example.invalid', '25', '192.0.2.22', 'ADT Out', 'Authorization'],
  },
  {
    name: 'files',
    input: writer(
      `FileUtil.write('/data/out/MK300_' + msg['MK301'] + '.MK302', false, 'MK303');
var w = new java.io.FileWriter('C:\\\\lab\\\\in\\\\MK304.txt'); w.write('MK305');
var ftp = new FTPClient(); ftp.connect('192.0.2.30', 21); ftp.login('MK306', 'MK307');
ftp.changeWorkingDirectory('/drop'); ftp.storeFile('MK308.txt', stream);
var j = new JSch(); j.addIdentity('MK309', 'MK310'); var s = j.getSession('MK311', '192.0.2.31', 22); s.setPassword('MK312'); s.setConfig('MK313', 'MK314');
var ch = s.openChannel('sftp'); ch.put('MK315', '/up/load/MK316.txt');
var smb = new SmbFile('smb://MK317;MK318:MK319@files.example.invalid/share/MK320.txt', new NtlmPasswordAuthentication('MK321', 'MK322', 'MK323'));
new SmbFileOutputStream(smb).write('MK324');
FileUtil.write('/data/1980-01-02/MK325', false, 'MK326');
FileUtil.write('MK327', false, 'MK328');
FileUtil.write('/data/{MK329}/x', false, 'MK330');`,
    ),
    allowed: [
      '/data/out',
      'C:/lab/in',
      'ftp',
      '192.0.2.30',
      '/drop',
      'sftp',
      '192.0.2.31',
      '/up/load',
      'smb',
      'files.example.invalid',
      '/share',
      '/data',
    ],
    plain: ['192.0.2.30', '/drop', '192.0.2.31', 'sftp'],
  },
  {
    name: 'steps, maps, templates, global scripts and connector fields',
    input: channel({
      scripts: [
        {
          kind: 'deploy',
          text: "globalMap.put('db', 'results'); globalMap.put('MK400', 'MK401'); // MK402",
        },
        { kind: 'preprocessor', text: "return message.replace('MK403', 'MK404');" },
      ],
      globalScripts: [{ kind: 'global_deploy', text: "$g('port', '5432'); $g('MK405', 'MK406');" }],
      templates: [
        {
          name: 'Db tools',
          type: 'function',
          contexts: [],
          text: `/** MK407 */\nfunction openDb(name, MK408) {\n  // MK409\n  return DatabaseConnectionFactory.createDatabaseConnection('MK410', 'jdbc:postgresql://192.0.2.40:' + $('port') + '/' + name, 'MK411', 'MK412');\n}\nfunction MK413() { new java.net.Socket('MK414', 1); }`,
        },
      ],
      connectors: [
        connector(0, {
          name: 'MK415',
          rules: [step(0, "return msg['MK416'].toString() != 'MK417';")],
          steps: [
            {
              number: 0,
              type: 'mapper',
              on: true,
              variable: 'MK418',
              expressions: ["msg['MK419']", "'MK420'"],
            },
            step(
              1,
              "var x = <MK421 a=\"MK422\">MK423</MK421>; tmp['MK424'] = 'MK425'; $c('MK426', 'MK427');",
            ),
          ],
          database: {
            url: 'jdbc:mysql://192.0.2.41/${name}?user=MK428&password=MK429',
            statement: "select MK430 from source_rows where MK431 = 'MK432' and x = ${MK433}",
            afterStatement: "update source_rows set MK434 = 'MK435'",
          },
        }),
        connector(1, {
          scripts: [
            {
              kind: 'connector_script',
              text: "var c = openDb($('db'), 'MK436'); c.executeUpdate(\"delete from queue where MK437 = 'MK438'\"); return new Response('MK439', 'MK440');",
            },
          ],
        }),
      ],
      configuration: (key) => (key === 'name' ? 'lab' : `MK441${key}`),
    }),
    allowed: ['192.0.2.40', 'results', 'queue', '192.0.2.41', 'lab', 'source_rows'],
    plain: ['results', 'db', 'port', '5432'],
  },
  {
    name: 'code that is not read',
    input: channel({
      scripts: [
        {
          kind: 'deploy',
          text: "var a = 'MK500;\nnew java.net.Socket('MK501.example.invalid', 1);",
        },
        { kind: 'undeploy', text: "eval('MK502'); /* MK503" },
        { kind: 'postprocessor', text: `var a = 'MK504${'x'.repeat(300_000)}';` },
        { kind: 'attachment', text: "MK505('MK506'); eval('MK507');" },
      ],
    }),
    allowed: [],
    plain: [],
  },
  {
    name: 'a configuration map whose values are no address',
    input: writer(
      `new java.net.Socket($cfg('host'), $cfg('port'));
FileUtil.write($cfg('dir') + '/MK600.txt', false, 'MK601');
var c = DatabaseConnectionFactory.createDatabaseConnection('MK602', $cfg('url'), 'MK603', 'MK604'); c.executeUpdate('delete from ' + $cfg('table'));`,
      {
        configuration: (key) =>
          key === 'url'
            ? 'jdbc:postgresql://MK605:MK606@192.0.2.60/lab?password=MK607'
            : `MK608 {${key}}`,
      },
    ),
    allowed: ['192.0.2.60', 'lab'],
    plain: ['host', 'port', 'dir', 'url', 'table'],
  },
];

/** Every script of an input. */
function texts(input: CodeUsesInput): string[] {
  return [
    ...input.scripts.map((one) => one.text),
    ...input.globalScripts.map((one) => one.text),
    ...input.templates.map((one) => one.text),
    ...input.connectors.flatMap((one) => [
      ...one.scripts.map((script) => script.text),
      ...[...one.rules, ...one.steps].flatMap((s) => [s.text ?? '', ...(s.expressions ?? [])]),
    ]),
  ];
}

describe('Planted markers: none leaves the reader', () => {
  for (const { name, input, allowed, plain } of fixtures) {
    describe(name, () => {
      it('every literal holds a marker, or is an address or a key written in the list', () => {
        const known = new Set([...allowed, ...plain]);
        const bare: string[] = [];
        let markers = 0;
        for (const text of texts(input)) {
          for (const tok of lex(text).toks) {
            if (tok.t !== 'str') continue;
            if (MARK.test(tok.v)) markers += 1;
            else if (/[A-Za-z0-9]{3}/.test(tok.v) && !known.has(tok.v)) bare.push(tok.v);
          }
        }
        expect(markers).toBeGreaterThan(0);
        // What is left is a piece of a literal joined with a marker: it names no value.
        expect(bare.filter((v) => !BARE.has(v))).toEqual([]);
      });
      it('the result holds only the strings of the list', () => {
        const log = vi.spyOn(console, 'log');
        const error = vi.spyOn(console, 'error');
        const result = readCodeUses(input);
        const found = [...strings(result)].filter((one) => !FIXED.has(one));
        // The names of variables and map keys are in the list too.
        expect(found.sort()).toEqual([...allowed].sort());
        expect(JSON.stringify(result)).not.toMatch(MARK);
        expect([...fields(result)].filter((one) => !FIELDS.has(one))).toEqual([]);
        expect(log).not.toHaveBeenCalled();
        expect(error).not.toHaveBeenCalled();
      });
    });
  }

  it('generated channels: only the strings of the list leave', () => {
    // One seed, so that a fault can be made again.
    let seed = 20_261_227;
    const random = (n: number): number => {
      // mulberry32: whole numbers of 32 bits, so that it does not repeat itself.
      seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return Math.floor((((t ^ (t >>> 14)) >>> 0) / 4_294_967_296) * n);
    };
    const one = <T>(list: readonly T[]): T => list[random(list.length)] as T;
    const draw = (from: string, n: number): string =>
      Array.from({ length: n }, () => one([...from])).join('');
    const small = 'abcdefghijklmnopqrstuvwxyz';
    const letters = small + small.toUpperCase();
    const hex = '0123456789abcdef';
    let planted: string[] = [];
    const shapes: (() => string)[] = [
      () => `MK${random(100_000)}`,
      () => draw(letters, 24 + random(16)),
      () => draw(small, 24 + random(16)),
      () => [8, 4, 4, 4, 12].map((n) => draw(hex, n)).join('-'),
      () => `${draw(letters, 9)}4${draw(letters, 9)}7${draw(letters, 4)}`,
      () => `${one(['Doe', 'Roe', 'Poe'])}_${one(['Jane', 'John'])}_19${10 + random(90)}-02-03`,
      () => Array.from({ length: 6 }, () => draw(small, 2)).join('-'),
    ];
    const mark = (from = shapes): string => {
      const marker = one(from)();
      planted.push(marker);
      return marker;
    };
    // Where a name belongs, MK1 is a name like any other: only the keys are planted there.
    const drawn = (): string => mark(shapes.slice(1));
    // The accepted limit: tables, databases and folders have no word test, so a key of letters only
    // would leave there. It is never planted there; the shapes with digits are.
    const held = (): string => mark([shapes[3], shapes[4], shapes[5]] as (() => string)[]);
    // What a login can hold, in a connection string or in front of a host.
    const login = (): string =>
      `${mark()}${one([':', '/', ';', '?', '&', '#', '?name=', ';password=', '@', '='])}${mark()}`;
    const plain = {
      host: ['192.0.2.10', '192.0.2.11', 'lab.example.invalid'],
      name: ['results', 'orders', 'archive'],
      part: ['v1', 'incoming', 'hooks'],
      table: ['work_queue', 'site'],
      channel: ['ADT Out'],
    };
    const code: (() => string)[] = [
      () =>
        `c = DatabaseConnectionFactory.createDatabaseConnection('${mark()}', 'jdbc:${one(['postgresql', 'mysql', 'mariadb'])}://${one(['', `${login()}@`])}${one(plain.host)}:5432/${one([...plain.name, held()])}?${mark()}=${mark()}&password=${mark()}', '${mark()}', '${mark()}');`,
      () =>
        `c = java.sql.DriverManager.getConnection('jdbc:sqlserver://${one(['', `${login()}@`])}${one(plain.host)};databaseName=${one(plain.name)};user=${mark()};password=${one([mark(), login(), `{${login()}}`])}', '${mark()}', '${mark()}');`,
      () =>
        `c = java.sql.DriverManager.getConnection('jdbc:oracle:thin:${login()}@${one(plain.host)}:1521:${one(plain.name)}');`,
      () =>
        `c.executeUpdate("update ${one(plain.table)} set ${mark().replaceAll('-', '_')} = '${mark()}' where a = '" + '${mark()}' + "'"); // ${mark()}`,
      () => `c.executeQuery("select '${mark()}' from ${one(plain.table)} /* ${mark()} */");`,
      () =>
        `var h = new HttpPost('https://${one(['', `${login()}@`])}${one(plain.host)}/${one(plain.part)}/${one([mark(), `${one(plain.part)}/${mark()}`])}/${one(plain.part)}?${mark()}=${mark()}#${mark()}'); h.setHeader('${mark()}', '${mark()}');`,
      () =>
        `var key = '${mark()}'; var p = '${mark()}'; new HttpGet('http://${one(plain.host)}/${one(plain.part)}/' + ${one(['key', 'p', "$('hookKey')", "$cfg('k')"])}); $c('hookKey', '${mark()}');`,
      () =>
        `FileUtil.write('/data/${one(plain.part)}/${held()}/${mark()}.txt', false, '${mark()}'); FileUtil.read('/data/' + '${mark()}');`,
      () =>
        `var f = new FTPClient(); f.connect('${one(plain.host)}', 21); f.login('${mark()}', '${mark()}'); f.storeFile('/data/${held()}/${mark()}', s);`,
      () =>
        `new SmbFile('smb://${mark()};${login()}@${one(plain.host)}/data/${held()}/', '${mark()}').listFiles();`,
      () => `c.executeUpdate('delete from [${held()}]');`,
      () =>
        `SMTPConnectionFactory.createSMTPConnection('${one(plain.host)}', '25', true, '${mark()}', '${mark()}', '${mark()}').send('${mark()}', '${mark()}');`,
      () => `router.routeMessage('${one([...plain.channel, drawn()])}', '${mark()}');`,
      () => `new java.net.Socket('${drawn()}.example.invalid', 1); logger.info('${mark()}');`,
      () =>
        `var x = <a b="${mark()}">${mark()} isn't {'${mark()}'}</a>; /* ${mark()} */ $c('k', '${mark()}');`,
      () => `eval('${mark()}'); unknown('${mark()}'); new Some${random(9)}('${mark()}');`,
    ];
    const may = new Set([
      ...FIXED,
      ...['192.0.2.10', '192.0.2.11', 'lab.example.invalid', 'results', 'orders', 'archive'],
      ...['work_queue', 'site', 'ADT Out', 'http', 'https', 'ftp', 'smb', '/data', '/v1'],
      ...['/incoming', '/hooks', '/data/v1', '/data/incoming', '/data/hooks'],
      ...['v1', 'incoming', 'hooks'].flatMap((a) =>
        ['v1', 'incoming', 'hooks'].map((b) => `/${a}/${b}`),
      ),
      // The names of variables and of keys of a map.
      ...['key', 'hookKey', 'k', 'p', 'c'],
    ]);
    const start = performance.now();
    let channels = 0;
    let uses = 0;
    let markers = 0;
    while (channels < 3_000 && performance.now() - start < 8_000) {
      planted = [];
      const text = Array.from({ length: 1 + random(5) }, () => one(code)()).join('\n');
      const asked: string[] = [];
      const result = readCodeUses(
        writer(text, {
          configuration: (name) => {
            asked.push(name);
            return mark();
          },
        }),
      );
      const out = JSON.stringify(result).toLowerCase();
      expect(planted.filter((marker) => out.includes(marker.toLowerCase()))).toEqual([]);
      expect([...strings(result)].filter((text) => !may.has(text))).toEqual([]);
      expect(asked).toEqual([]);
      channels += 1;
      uses += result.uses.length;
      markers += planted.length;
    }
    process.stdout.write(
      `SCRIPT READER, leak test: ${channels} channels, ${markers} markers, ${uses} uses, none left\n`,
    );
    expect(channels).toBeGreaterThan(200);
    expect(uses).toBeGreaterThan(channels);
  }, 20_000);

  it('a fault nobody foresaw: nothing is thrown, and the answer says "not read"', () => {
    const broken = {
      number: 0,
      type: 'script' as const,
      on: true,
      get text(): string {
        throw new Error('MK700 in the text of an error');
      },
    };
    const result = readCodeUses(channel({ connectors: [connector(0, { steps: [broken] })] }));
    expect(JSON.stringify(result)).not.toMatch(MARK);
    expect(result.scripts).toEqual([
      {
        place: { kind: 'transformer', connector: 0, step: [0] },
        on: true,
        state: 'not_read',
        reason: 'not_readable',
      },
    ]);
  });

  it('the positive control: a marker in an address or a name does come out, and is found', () => {
    const at = (code: string): string => JSON.stringify(readCodeUses(writer(code)));
    expect(at("new java.net.Socket('MK800.example.invalid', 1);")).toMatch(/MK800/);
    expect(at("FileUtil.write('/data/planted/a.txt', false, 'x');")).toMatch(/planted/);
    expect(at("new HttpGet('http://192.0.2.1/planted?x');")).toMatch(/planted/);
    expect(at("conn.executeUpdate('delete from MK803');")).toMatch(/mk803/);
    expect(at('new java.net.Socket(MK804, 1);')).toMatch(/MK804/);
    expect(MARK.test('mk803')).toBe(true);
  });
});

/** Literals that hold no value: words of the languages around the marker. */
const BARE = new Set([
  ' where ',
  'select ',
  'delete from ',
  'http://192.0.2.20/in/',
  'jdbc:postgresql://192.0.2.40:',
]);
