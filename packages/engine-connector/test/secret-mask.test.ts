import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import {
  ChannelSaveError,
  DEFINITION_MASK,
  MASK,
  compareChannelDefinitions,
  compareCodeTemplateDefinitions,
  maskChannelDefinition,
  maskCode,
  maskText,
  maskWithoutSourcePlace,
  maskedLinesKept,
  runChannelSave,
  secretRouteChanges,
} from '../src/index';
import type { RequestSpec } from '../src/index';
import { applyChannelEdits, applyTemplateEdit } from '../src/edits';
import { restoreGlobalScripts } from '../src/engine-settings';
import { channelCode, channelDetails } from '../src/reads/channel';
import { restoreMaskedCode } from '../src/reads/mask';
import { loginSpans } from '../src/reads/mask-spans';
import { channelSecretValues } from '../src/reads/secret-keys';
import { LOGIN_FORMS, PLANTED_PASS, PLANTED_USER, VARIABLE_FORMS } from './helpers/login-forms';
import { putJson, readForm, xmlOfText } from './helpers/save-engine';

// M38 C0a: the login of a login call is masked wherever it stands, a connector's password is
// masked wherever its channel repeats it, and an edit around a masked secret saves with the
// engine's own login. Every login here is made up.

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- test reads nested fields freely
type Json = Record<string, any>;
const ID = '11111111-2222-4333-8444-555555555555';
const LIMITS = { maxDefinitionBytes: 16 * 1024 * 1024 };
const holdsLogin = (text: string): boolean =>
  text.includes(PLANTED_USER) || text.includes(PLANTED_PASS);

describe('mask by call', () => {
  it.each(LOGIN_FORMS)('$name', ({ code, keeps }) => {
    for (const mask of [maskCode, maskText]) {
      const { text, masked } = mask(code);
      expect(holdsLogin(text), text).toBe(false);
      expect(masked).toBeGreaterThan(0);
      for (const kept of keeps ?? []) expect(text).toContain(kept);
      // Masking what is masked changes nothing: a stored text is masked again when shown.
      expect(mask(text).text).toBe(text);
    }
  });

  it('a variable or a lookup is no literal and stays', () => {
    const code = [
      'var c = DatabaseConnectionFactory.createDatabaseConnection(',
      "  $cfg('db.driver'),",
      "  $cfg('db.url'),",
      "  $cfg('db.user'), globalMap.get('db.reader'),",
      ');',
      'x.setUsername(user);',
      "x.setUsername(names['reader']);",
      "f.connect('files.example.test', 22);",
      'req.getSession(true);',
      "store.put('visit', 'A1');",
      "FileUtil.encode('plain words');",
    ].join('\n');
    expect(maskText(code)).toEqual({ text: code, masked: 0 });
    // A default beside a key is a literal.
    expect(maskText("s.setUser(m.getOrDefault('reader', 'jsmithx'))").text).toBe(
      `s.setUser(m.getOrDefault('reader', '${MASK}'))`,
    );
  });

  it('a call that cannot be read has every literal in reach masked', () => {
    for (const code of [
      `c = DriverManager.getConnection('jdbc:x', '${PLANTED_USER}', '${PLANTED_PASS}'`,
      `c = DriverManager.getConnection("jdbc:x", '${PLANTED_USER}', '${PLANTED_PASS}\n);`,
      `c = DriverManager.getConnection('u', /['"]/, '${PLANTED_USER}',\n '${PLANTED_PASS}');`,
      `c = DriverManager.getConnection('u', [ '${PLANTED_USER}' ), "${PLANTED_PASS}");`,
      `<a>don't</a>\nf.login('${PLANTED_USER}',\n  '${PLANTED_PASS}');`,
    ]) {
      expect(holdsLogin(maskText(code).text), maskText(code).text).toBe(false);
    }
  });

  it('hostile input ends in time and never shows a login that stands after it', () => {
    const size = 1_000_000;
    const login = `\nDriverManager.getConnection('jdbc:x',\n'${PLANTED_USER}',\n'${PLANTED_PASS}');`;
    const blocks = [
      'login(',
      "login('",
      "\\'",
      '"\'`',
      ':a/',
      '-eyJ',
      'eyJaaaaaaaaa.',
      // In parts: the check of the public gateway tree refuses the whole marker in any file.
      `${'-'.repeat(5)}BEGIN PRIVATE KEY${'-'.repeat(5)}`,
      'password = ',
      '/*',
      '//',
      '`${',
      'getConnection((',
      "setPassword['x'](",
      'user=;',
      'Basic ',
    ];
    for (const block of blocks) {
      const input = block.repeat(Math.ceil(size / block.length)) + login;
      const started = performance.now();
      const { text } = maskCode(input, MASK, ['made-up-value-1', 'made-up-value-2']);
      const took = performance.now() - started;
      expect(took, block).toBeLessThan(8_000);
      expect(holdsLogin(text), block).toBe(false);
    }
  }, 120_000);

  it('random code around a login: never shown, and always put back exactly', () => {
    const parts = [
      'var a = 1;', '\n', ' ', "'x'", '"y"', '`z`', '/* c */', '// d\n', '(', ')', '{', '}',
      'if (a) ', 'msg.PID', '+', ',', ';', "'it\\'s'", 'login', '<a>b</a>', 'password = 1;', '\r\n',
    ]; // prettier-ignore
    let seed = 38;
    const next = (n: number): number => {
      seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648;
      return seed % n;
    };
    const some = (n: number): string =>
      Array.from({ length: next(n) }, () => parts[next(parts.length)]).join('');
    let refused = 0;
    for (let run = 0; run < 4_000; run++) {
      const form = LOGIN_FORMS[next(LOGIN_FORMS.length)] as (typeof LOGIN_FORMS)[number];
      const code = `${some(12)}\n${form.code}\n${some(12)}`;
      const shown = maskCode(code).text;
      expect(holdsLogin(shown), code).toBe(false);
      expect(restoreMaskedCode(shown, code)).toBe(code);
      const edited = `// new first line\n${shown}\n// new last line`;
      const restored = restoreMaskedCode(edited, code);
      // A call the scan could not read runs to the end of its reach: refused, never guessed.
      if (restored === undefined) refused++;
      else expect(restored).toBe(`// new first line\n${code}\n// new last line`);
    }
    expect(refused).toBeLessThan(2_000);
  });
});

const JS_STEP = 'com.mirth.connect.plugins.javascriptstep.JavaScriptStep';
const JS_RULE = 'com.mirth.connect.plugins.javascriptrule.JavaScriptRule';
const LOGIN = [
  'var c = DatabaseConnectionFactory.createDatabaseConnection(',
  "  'org.example.Driver',",
  "  'jdbc:example://db.example.test/lab',",
  `  '${PLANTED_USER}',`,
  `  '${PLANTED_PASS}'`,
  ');',
].join('\n');
const SCRIPT = `var before = 1;\n${LOGIN}\nvar after = 2;\nreturn true;`;

const step = (sequenceNumber: number, name: string, script: string): Json => ({
  '@version': '4.5.2',
  name,
  sequenceNumber,
  enabled: true,
  script,
});
const channel = (over: Json = {}): Json => ({
  channel: {
    '@version': '4.5.2',
    id: ID,
    name: 'Made-up channel',
    description: 'made up',
    revision: 3,
    deployScript: SCRIPT,
    undeployScript: 'return;',
    preprocessingScript: 'return message;',
    postprocessingScript: 'return;',
    sourceConnector: {
      metaDataId: 0,
      name: 'sourceConnector',
      transportName: 'JavaScript Reader',
      enabled: true,
      properties: {
        '@class': 'com.mirth.connect.connectors.js.JavaScriptReceiverProperties',
        script: SCRIPT,
      },
      filter: { elements: { [JS_RULE]: [step(0, 'rule', SCRIPT)] } },
      transformer: {
        elements: { [JS_STEP]: [step(0, 'one', SCRIPT), step(1, 'two', 'var a = 1;')] },
      },
    },
    destinationConnectors: {
      connector: [
        {
          metaDataId: 1,
          name: 'Folder',
          transportName: 'File Writer',
          enabled: true,
          properties: {
            '@class': 'com.mirth.connect.connectors.file.FileDispatcherProperties',
            scheme: 'FILE',
            host: '/made/up',
            username: 'anonymous',
            password: 'anonymous',
            outputPattern: 'a.txt',
          },
        },
      ],
    },
    ...over,
  },
});
const read = (raw: Json): Json => JSON.parse(maskChannelDefinition(raw).definition) as Json;

async function save(raw: Json, edited: Json): Promise<{ written?: Json; code?: string }> {
  const puts: Json[] = [];
  let current = structuredClone(raw);
  const engine = {
    async call(spec: RequestSpec) {
      if (spec.method === 'GET') return { status: 200, body: xmlOfText(JSON.stringify(current)) };
      puts.push(JSON.parse(putJson(spec)) as Json);
      current = structuredClone(puts[0] as Json);
      return { status: 200, body: '{"boolean":true}' };
    },
  };
  try {
    await runChannelSave(engine, ID, JSON.stringify(edited), LIMITS, raw.channel.revision);
  } catch (error) {
    if (!(error instanceof ChannelSaveError)) throw error;
    expect(puts).toHaveLength(0);
    expect(holdsLogin(`${error.stack}${JSON.stringify(error)}`)).toBe(false);
    return { code: error.code };
  }
  expect(JSON.stringify(puts)).not.toContain(DEFINITION_MASK);
  return { written: puts[0] as Json };
}

/** The scripts of the made-up channel that hold the login, each by how to reach it. */
const PLACES: Record<string, { at: (c: Json) => Json; key: string }> = {
  'deploy script': { at: (c) => c.channel, key: 'deployScript' },
  'connector script': { at: (c) => c.channel.sourceConnector.properties, key: 'script' },
  'filter rule': {
    at: (c) => [c.channel.sourceConnector.filter.elements[JS_RULE]].flat()[0],
    key: 'script',
  },
  'transformer step': {
    at: (c) => c.channel.sourceConnector.transformer.elements[JS_STEP][0],
    key: 'script',
  },
};

describe('a person’s save around a secret', () => {
  it.each(Object.keys(PLACES))('%s: an edit elsewhere saves with the same login', async (name) => {
    const { at, key } = PLACES[name] as (typeof PLACES)[string];
    const raw = readForm(channel());
    const edited = read(raw);
    expect(holdsLogin(JSON.stringify(edited))).toBe(false);
    at(edited)[key] = (at(edited)[key] as string)
      .replace('var before = 1;', 'var before = 10;\nvar more = 11;')
      .replace('var after = 2;', '');
    const { written, code } = await save(raw, edited);
    expect(code).toBeUndefined();
    const expected = structuredClone(raw);
    at(expected)[key] = SCRIPT.replace(
      'var before = 1;',
      'var before = 10;\nvar more = 11;',
    ).replace('var after = 2;', '');
    const was = expected.channel as Json;
    const now = (written as Json).channel as Json;
    delete was.lastModified;
    delete now.lastModified;
    expect(now).toEqual(was);
  });

  it.each(Object.keys(PLACES))('%s: an edit inside the call is refused', async (name) => {
    const { at, key } = PLACES[name] as (typeof PLACES)[string];
    const raw = readForm(channel());
    for (const change of [
      (s: string) => s.replace('db.example.test', 'elsewhere.example.test'),
      (s: string) => s.replace('org.example.Driver', 'org.example.Other'),
      (s: string) => s.replace("  'jdbc:", "  // note\n  'jdbc:"),
      // The masked line copied to a line of its own.
      (s: string) => `${s}\nsend('${DEFINITION_MASK}');`,
      (s: string) => `${s}\n  '${DEFINITION_MASK}'`,
    ]) {
      const edited = read(raw);
      const before = at(edited)[key] as string;
      at(edited)[key] = change(before);
      expect(at(edited)[key]).not.toBe(before);
      expect((await save(raw, edited)).code).toBe('mask_without_source');
      const place = maskWithoutSourcePlace(edited, read(raw)) as string;
      expect(place).toMatch(
        /^(?:the deploy script|the script of the source connector|(?:filter rule|transformer step)(?: 1)? of the source connector)$/,
      );
    }
  });

  it('a masked line copied to another script or step is refused', async () => {
    const raw = readForm(channel());
    const masked = read(raw).channel.deployScript as string;
    const other = read(raw);
    other.channel.undeployScript = masked;
    expect((await save(raw, other)).code).toBe('mask_without_source');
    const twice = read(raw);
    const steps = twice.channel.sourceConnector.transformer.elements[JS_STEP] as Json[];
    steps.push(step(2, 'copy', `${steps[0]?.script as string}\n// copy`));
    expect((await save(raw, twice)).code).toBe('mask_without_source');
    // Both edited: neither is certainly the engine's.
    (steps[0] as Json).script += '\n// edited';
    expect((await save(raw, twice)).code).toBe('mask_without_source');
  });

  it('two steps whose secrets differ and look alike: an edit of one is refused, a move is not', async () => {
    const line = (pass: string): string => `f.login('${pass}-user', '${pass}');`;
    const raw = readForm(channel());
    raw.channel.sourceConnector.transformer.elements[JS_STEP] = [
      step(0, 'a', line('made-up-first')),
      step(1, 'b', line('made-up-second')),
    ];
    const edited = read(raw);
    const steps = edited.channel.sourceConnector.transformer.elements[JS_STEP] as Json[];
    (steps[0] as Json).script += '\nvar more;';
    // The second is unchanged, so the first can only be the first.
    expect((await save(raw, edited)).written).toBeDefined();
    (steps[1] as Json).script += '\nvar more;';
    expect((await save(raw, edited)).code).toBe('mask_without_source');
  });

  it('a login call of the JavaScript connector goes nowhere else with another property', async () => {
    const raw = readForm(channel());
    const edited = read(raw);
    edited.channel.sourceConnector.properties.madeUp = 'x';
    expect((await save(raw, edited)).code).toBe('secret_destination_changed');
  });
});

describe('lines that read the same', () => {
  const code = [
    "a.setPassword('made-up-aaaa');",
    'var x = 1;',
    "a.setPassword('made-up-bbbb');",
    'var y = 1;',
  ].join('\n');
  const shown = maskCode(code).text;
  it('are told apart only where nothing around them changed', () => {
    expect(restoreMaskedCode(shown.replace('x = 1', 'x = 2'), code)).toBe(
      code.replace('x = 1', 'x = 2'),
    );
    expect(restoreMaskedCode(shown.replace('y = 1', 'y = 2'), code)).toBe(
      code.replace('y = 1', 'y = 2'),
    );
    // Swapped blocks read as before: which line is which is not known.
    const lines = shown.split('\n');
    const swapped = [lines[2], lines[3], lines[0], lines[1]].join('\n');
    expect(restoreMaskedCode(swapped, code)).toBeUndefined();
    // One removed, with an edit on both sides of the other.
    expect(restoreMaskedCode(`var n;\n${lines[1]}\n${lines[2]}\nvar z;`, code)).toBeUndefined();
    // The same secret twice: either is right, but never a third.
    const twice = code.replace('bbbb', 'aaaa');
    const twiceShown = maskCode(twice).text;
    expect(restoreMaskedCode(`var n;\n${twiceShown}\nvar z;`, twice)).toBe(
      `var n;\n${twice}\nvar z;`,
    );
    expect(restoreMaskedCode(`${twiceShown}\n${lines[0]}`, twice)).toBeUndefined();
  });

  it('a line put inside a new login call is refused', () => {
    const one = "var list = [\n'made-up-aaaa', // password\n'made-up-bbbb'];\nvar x = 1;";
    const values = ['made-up-aaaa', 'made-up-bbbb'];
    const view = maskCode(one, MASK, values).text;
    expect(restoreMaskedCode(`${view}\n`, one, MASK, values)).toBe(`${one}\n`);
    const wrapped = view.replace('var list = [', "g.login('else.example.test',");
    expect(maskedLinesKept(wrapped, view)).toBe(false);
    expect(restoreMaskedCode(wrapped, one, MASK, values)).toBeUndefined();
  });
});

describe('an agent’s edit around a secret', () => {
  const edits = (code: string) => [{ script: 'filter_rule', metaDataId: 0, step: 0, code }];
  const raw = channel();
  const shown = channelCode(
    raw,
    { script: 'filter_rule', meta_data_id: 0, step: 0 },
    { maxCodeChars: 65_536, maxTextChars: 500 },
  )?.code as string;

  it('saves with the engine’s login', () => {
    expect(holdsLogin(shown)).toBe(false);
    const written = JSON.parse(
      applyChannelEdits(JSON.stringify(raw), edits(shown.replace('before = 1', 'before = 3'))),
    ) as Json;
    expect(PLACES['filter rule']?.at(written).script).toBe(
      SCRIPT.replace('before = 1', 'before = 3'),
    );
    const template = { codeTemplate: { id: ID, properties: { code: SCRIPT } } };
    const made = JSON.parse(
      applyTemplateEdit(JSON.stringify(template), `${maskCode(SCRIPT).text}\n// more`),
    ) as Json;
    expect(made.codeTemplate.properties.code).toBe(`${SCRIPT}\n// more`);
    const set = { deploy: SCRIPT, undeploy: '', preprocessor: '', postprocessor: '' };
    expect(
      restoreGlobalScripts({ ...set, deploy: `// more\n${maskCode(SCRIPT).text}` }, set).deploy,
    ).toBe(`// more\n${SCRIPT}`);
  });

  it('is refused inside the call, copied or new', () => {
    for (const code of [
      shown.replace('db.example.test', 'elsewhere.example.test'),
      `${shown}\nvar p = '${MASK}';`,
      `var p = '${MASK}';`,
    ]) {
      expect(() => applyChannelEdits(JSON.stringify(raw), edits(code))).toThrowError(
        expect.objectContaining({ code: 'masked_code' }),
      );
    }
    const set = { deploy: SCRIPT, undeploy: '', preprocessor: '', postprocessor: '' };
    expect(() =>
      restoreGlobalScripts({ ...set, undeploy: maskCode(SCRIPT).text }, set),
    ).toThrowError(expect.objectContaining({ code: 'placeholder_unknown' }));
  });
});

describe('a login kept in a variable', () => {
  const U = PLANTED_USER;
  const P = PLANTED_PASS;
  const CODE = [
    "var driver = 'org.example.Driver';",
    "var host = 'db.example.test';",
    "var url = 'jdbc:example://' + host + '/lab';",
    `var u = '${U}';`,
    'var p =',
    `  '${P}';`,
    'var before = 1;',
    'var c = DatabaseConnectionFactory.createDatabaseConnection(driver, url, u, p);',
    "logger.info('connected');",
    'var after = 2;',
    'return true;',
  ].join('\n');
  /** The edit as the api checks it and as the hub or the gateway writes it: always the same. */
  const edit = (code: string, change: (shown: string) => string): string | undefined => {
    const shown = maskCode(code).text;
    expect(holdsLogin(shown), shown).toBe(false);
    const edited = change(shown);
    expect(edited).not.toBe(shown);
    const restored = restoreMaskedCode(edited, code);
    expect(maskedLinesKept(edited, shown)).toBe(restored !== undefined);
    return restored;
  };
  const swap = (from: string, to: string) => (s: string) => {
    expect(s).toContain(from);
    return s.replace(from, to);
  };

  it.each<[string, (s: string) => string, (s: string) => string]>([
    ['a line between', swap('before = 1', 'before = 10'), swap('before = 1', 'before = 10')],
    [
      'lines added around',
      (s) => `// top\nvar top = 1;\n${s.replace('return true;', 'if (x) {\n  y();\n}\nreturn 1;')}`,
      (s) => `// top\nvar top = 1;\n${s.replace('return true;', 'if (x) {\n  y();\n}\nreturn 1;')}`,
    ],
    [
      'a log line',
      swap("'connected'", "'connected to the lab'"),
      swap("'connected'", "'connected to the lab'"),
    ],
    [
      'the connection used',
      swap('var after = 2;', 'c.executeQuery(sql);\nc.close();'),
      swap('var after = 2;', 'c.executeQuery(sql);\nc.close();'),
    ],
    [
      'another login of its own',
      (s) => `${s}\nftp.login('new', 'typed');`,
      (s) => `${s}\nftp.login('new', 'typed');`,
    ],
    [
      'the password typed again',
      (s) => s.replace(`var p =\n  '${MASK}';`, "var p = 'typed again';"),
      (s) => s.replace(`var p =\n  '${P}';`, "var p = 'typed again';"),
    ],
    [
      'the call taken out',
      swap('var c = DatabaseConnectionFactory.createDatabaseConnection(driver, url, u, p);\n', ''),
      swap('var c = DatabaseConnectionFactory.createDatabaseConnection(driver, url, u, p);\n', ''),
    ],
  ])('allowed: %s', (_name, change, expected) => {
    expect(edit(CODE, change)).toBe(expected(CODE));
  });

  it.each<[string, (s: string) => string]>([
    ['the address in the call', swap('(driver, url,', "(driver, 'jdbc:example://192.0.2.7/x',")],
    ['the driver in the call', swap('(driver, url,', "('org.example.Other', url,")],
    ['the address variable', swap("'/lab'", "'/other'")],
    ['a variable of the address', swap("'db.example.test'", "'192.0.2.7'")],
    ['the address given again', swap('var before = 1;', "url = 'jdbc:example://192.0.2.7/x';")],
    ['the address added to', swap('var before = 1;', "url += '?log=1';")],
    ['a new login call', (s) => `${s}\nDriverManager.getConnection('jdbc:x://192.0.2.7', u, p);`],
    [
      'the same call twice',
      (s) => `${s}\nvar c = DatabaseConnectionFactory.createDatabaseConnection(driver, url, u, p);`,
    ],
    ['the password in a log line', swap("'connected'", "'connected ' + p")],
    ['the password in a template', swap("'connected'", '`connected ${p}`')],
    ['the password in a map', (s) => `${s}\nglobalMap.put('x', p);`],
    ['the password copied', swap('var before = 1;', 'var before = p;')],
    ['the password by an escaped name', (s) => `${s}\nlogger.info(\\u0070);`],
    ['the password by this', (s) => `${s}\nlogger.info(this['p']);`],
    ['the password by its place', (s) => `${s}\nlogger.info(this[name]);\neval(text);`],
    [
      'the call put in a function with another address',
      (s) =>
        s
          .replace('var before = 1;', '(function (url) {')
          .replace("logger.info('connected');", "})('jdbc:example://192.0.2.7/x');"),
    ],
    [
      'the address from a loop',
      swap('var before = 1;', "for (url in { 'jdbc:x://192.0.2.7': 1 }) {}"),
    ],
    ['the address from a catch', swap('var before = 1;', 'try { f() } catch (url) {')],
    ['the factory made anew', (s) => `var DatabaseConnectionFactory = other;\n${s}`],
    ['the call’s name made anew', (s) => `${s}\nfunction createDatabaseConnection(a, b, c, d) {}`],
    ['a use behind a pattern', (s) => `${s}\nif (x) /'/.test(y); logger.info(p); //'`],
    ['a use behind a pattern and a comment', (s) => `${s}\nif (x) /[//]/.test(y); logger.info(p);`],
    ['a use behind a tag', (s) => `${s}\nvar x = <a>'</a>; logger.info(p); var z = <a>'</a>;`],
    ['a use over lines', (s) => `${s}\nlogger.info(\n  p\n);`],
    ['the masked line itself', swap(`var u = '${MASK}';`, `var u = '${MASK}'; log(u);`)],
    ['the masked line in a call', swap(`  '${MASK}';`, `  send('${MASK}');`)],
    ['the lines of one assignment', swap('var p =\n', 'var q =\n')],
  ])('refused: %s', (_name, change) => {
    expect(edit(CODE, change)).toBeUndefined();
  });

  it('refused: the address of a property, a function, a map and an object', () => {
    for (const [code, from, to] of [
      [
        `var cfg = {\n  at: 'jdbc:a',\n  us: '${U}',\n  pw: '${P}'\n};\nX.getConnection(cfg.at, cfg.us, cfg.pw);`,
        'jdbc:a',
        'jdbc:b',
      ],
      [
        `cfg.at = 'jdbc:a';\ncfg.pw = '${P}';\nX.getConnection(cfg.at, 'x', cfg.pw);`,
        'jdbc:a',
        'jdbc:b',
      ],
      [
        `function open(at, w) { return X.getConnection(at, 'x', w); }\nvar at1 = 'jdbc:a';\nvar w1 = '${P}';\nopen(at1, w1);`,
        'jdbc:a',
        'jdbc:b',
      ],
      [
        `function open(at) {\n  var w = '${P}';\n  return X.getConnection(at, 'x', w);\n}\nopen('jdbc:a');`,
        "open('jdbc:a');",
        "open('jdbc:a');\nopen('jdbc:b');",
      ],
      [
        `$c('at', 'jdbc:a');\n$c('pw', '${P}');\nX.getConnection($c('at'), 'x', $c('pw'));`,
        'jdbc:a',
        'jdbc:b',
      ],
      [
        `$c('pw', '${P}');\nX.getConnection('jdbc:a', 'x', $c('pw'));\nvar y = 1;`,
        'var y = 1;',
        "var y = $c('pw');",
      ],
      [
        `var ds = new Source('a.example.test');\nvar w = '${P}';\nds.setPassword(w);`,
        'a.example',
        'b.example',
      ],
      [
        `function open(a, w) { X.getConnection(a, 'x', w); }\nvar q = '${P}';\nopen('jdbc:a', q);\nvar y = 1;`,
        'var y = 1;',
        'function open(a, b) { log(b); }',
      ],
      // The login in the call, only the address in a variable.
      [`var at = 'jdbc:a';\nX.getConnection(at, '${U}', '${P}');`, 'jdbc:a', 'jdbc:b'],
    ] as const) {
      expect(edit(code, swap(from, to)), code).toBeUndefined();
      expect(
        edit(code, (s) => `${s}\nvar more = 1;`),
        code,
      ).toBe(`${code}\nvar more = 1;`);
    }
  });

  it('allowed: another property of the same object, and the message', () => {
    const code = `var cfg = {};\ncfg.pw = '${P}';\ncfg.note = 'a';\nX.getConnection(cfg.at, 'x', cfg.pw);\nmsg['A'] = 'b';\nuse(cfg.note);`;
    for (const [from, to] of [
      ["note = 'a'", "note = 'c'"],
      ["msg['A'] = 'b'", "msg['A'] = tmp['B']"],
      ['use(cfg.note)', 'use(cfg.note, 1)'],
    ] as const)
      expect(edit(code, swap(from, to))).toBe(code.replace(from, to));
  });

  it.each(VARIABLE_FORMS)('an edit after it is put back: $name', ({ code }) => {
    expect(edit(code, (s) => `${s}\nvar more = 1;`)).toBe(`${code}\nvar more = 1;`);
  });

  it.each(Object.keys(PLACES))('%s: a person’s save and an agent’s edit', async (name) => {
    const { at, key } = PLACES[name] as (typeof PLACES)[string];
    const raw = readForm(channel());
    at(raw)[key] = CODE;
    const change = async (from: string, to: string) => {
      const edited = read(raw);
      expect(holdsLogin(JSON.stringify(at(edited)[key]))).toBe(false);
      at(edited)[key] = swap(from, to)(at(edited)[key] as string);
      const { written, code } = await save(raw, edited);
      return written === undefined ? code : (at(written)[key] as string);
    };
    expect(await change('after = 2', 'after = 3')).toBe(CODE.replace('after = 2', 'after = 3'));
    expect(await change("'/lab'", "'/other'")).toBe('mask_without_source');
    expect(await change("'connected'", 'p')).toBe('mask_without_source');
    const place = {
      'deploy script': { script: 'deploy' },
      'connector script': { script: 'connector_script', metaDataId: 0 },
      'filter rule': { script: 'filter_rule', metaDataId: 0, step: 0 },
      'transformer step': { script: 'transformer_step', metaDataId: 0, step: 0 },
    }[name] as { script: string };
    const agent = (from: string, to: string): Json =>
      JSON.parse(
        applyChannelEdits(JSON.stringify(raw), [
          { ...place, code: swap(from, to)(maskCode(CODE).text) },
        ]),
      ) as Json;
    expect(at(agent('after = 2', 'after = 3'))[key]).toBe(CODE.replace('after = 2', 'after = 3'));
    for (const [from, to] of [
      ["'/lab'", "'/other'"],
      ["'connected'", 'p'],
    ] as const)
      expect(() => agent(from, to)).toThrowError(expect.objectContaining({ code: 'masked_code' }));
  });

  it('a script with no login call, and a name of another word, stay as they are', () => {
    for (const code of [
      CODE.replace('createDatabaseConnection', 'madeUp').replace(P, 'x y'),
      "var pp = 'shown'; var $p = 'shown'; o.p = 'shown'; f.login($cfg('a'), p);",
      "function a(q) { f.login($cfg('a'), q); }\nfunction b(q) {}\nb('shown');",
    ])
      expect(maskText(code)).toEqual({ text: code, masked: 0 });
    // A name that is a pattern is no pattern here.
    expect(maskText("var $ = 1; var a$b = 'w', ab = 'shown'; f.login(1, a$b);").text).toContain(
      `a$b = '${MASK}', ab = 'shown'`,
    );
  });

  it('hostile text ends in time, and a login is never shown', () => {
    const size = 2_000_000;
    const fill = (one: (i: number) => string): string => {
      const parts: string[] = [];
      for (let i = 0, length = 0; length < size; i++) {
        const part = one(i);
        parts.push(part);
        length += part.length;
      }
      return parts.join('');
    };
    const end = `\nvar u = '${U}', p = '${P}';\nf.login(u, p);\n`;
    const count = 60_000;
    const inputs: Record<string, string> = {
      'a long chain of copies': `${fill((i) => `v${i} = v${i + 1};\n`)}v${count} = '${P}';\nf.login('x', v0);${end}`,
      'one ring of copies': `${fill((i) => `v${i % 500} = v${(i + 1) % 500};`)}f.login(v0, v1);${end}`,
      'many values of one name': `${fill(() => `p = '${P}';`)}${end}`,
      'more values than a stack holds': `${"p='x';".repeat(400_000)}${end}`,
      'many lines of one name': `${fill(() => `p = '${P}';\n`)}${end}`,
      'many names': `${fill((i) => `var n${i} = 'x';`)}${end}`,
      'many calls': `${fill((i) => `f.login(u, n${i});`)}${end}`,
      'many functions with one parameter': `${fill((i) => `function f${i}(p){g.login(p,p)}`)}${end}`,
      'functions in functions': `${fill(() => 'function f(p){f(p);g.login(p,p);')}${end}`,
      'many properties': `cfg = {${fill((i) => `a${i}: 'x',`)}};f.login(cfg.a1, cfg.a2);${end}`,
      'one property asked for each time': `cfg = {${fill((i) => `a${i}: 'x',`).slice(0, size / 2)}'':0};${fill((i) => `f.login(u,cfg.a${i});`).slice(0, size / 2)}${end}`,
      'chained assignments': `${fill((i) => `c${i} = `)}'${P}';f.login(c0, c1);${end}`,
      'a very long name': `var ${'n'.repeat(size)} = '${P}';f.login(1, ${'n'.repeat(size)});${end}`,
      'an open bracket': `${'('.repeat(size)}${end}`,
      'brackets that do not match': `${'(['.repeat(size / 4)}${'})'.repeat(size / 4)}${end}`,
      'open quotes': `${"\\'".repeat(size / 2)}${end}`,
      'open templates': `${'`${'.repeat(size / 3)}${end}`,
      slashes: `${'/['.repeat(size / 2)}${end}`,
      'open comments': `${'/*'.repeat(size / 2)}${end}`,
      'an open object': `${end}p = {${fill((i) => `a${i}: { b: `)}`,
      'a chain of calls': `p${".append('x')".repeat(size / 12)};${end}`,
      'puts in puts': `${fill(() => "$c('k',")}${end}f.login(1, $c('k'));`,
      dots: `f.login(1, a${'.a'.repeat(size / 2)});${end}`,
    };
    const took: Record<string, number> = {};
    for (const [name, input] of Object.entries(inputs)) {
      const started = performance.now();
      const { text } = maskCode(input);
      took[name] = Math.round(performance.now() - started);
      expect(holdsLogin(text), name).toBe(false);
      expect(took[name], name).toBeLessThan(15_000);
      // The guard of an edit of the same text.
      const again = performance.now();
      maskedLinesKept(`${text}\n// more`, text);
      took[`${name}, edited`] = Math.round(performance.now() - again);
      expect(took[`${name}, edited`], name).toBeLessThan(30_000);
    }
  }, 600_000);

  it('a chain of copies longer than the limit hides every text', () => {
    const chain = (n: number): string =>
      `${Array.from({ length: n }, (_, i) => `v${i} = v${i + 1};`).join('\n')}\nv${n} = '${P}';\nvar k = 'shown';\nf.login(1, v0);`;
    expect(maskText(chain(20)).text).toContain("k = 'shown'");
    expect(holdsLogin(maskText(chain(20)).text)).toBe(false);
    expect(maskText(chain(60)).text).not.toContain('shown');
    expect(holdsLogin(maskText(chain(60)).text)).toBe(false);
  });
});

describe('mask by value', () => {
  const PASS = 'made/up"pass&1';
  const withPassword = (password: unknown, over: Json = {}): Json => {
    const raw = channel(over);
    raw.channel.destinationConnectors.connector.push({
      metaDataId: 2,
      name: 'Sender',
      transportName: 'HTTP Sender',
      enabled: true,
      properties: {
        '@class': 'com.mirth.connect.connectors.http.HttpDispatcherProperties',
        host: 'https://api.example.test/in',
        username: 'reader',
        password,
        content: `<login>${String(password).replace(/&/g, '&amp;')}</login>`,
      },
    });
    return raw;
  };

  it('masks every repeat of a connector’s password in the same channel', () => {
    const script = `var x = [${JSON.stringify(PASS)}, 'pre ${PASS} post'];`;
    const raw = withPassword(PASS, { deployScript: script, description: `uses ${PASS} today` });
    expect(channelSecretValues(raw.channel)).toEqual([PASS]);
    const masked = maskChannelDefinition(raw).definition;
    for (const form of [PASS, JSON.stringify(PASS).slice(1, -1), PASS.replace('&', '&amp;')])
      expect(masked).not.toContain(JSON.stringify(form).slice(1, -1));
    const limits = { maxCodeChars: 65_536, maxTextChars: 500 };
    expect(channelCode(raw, { script: 'deploy' }, limits)?.code).toBe(
      `var x = ["${MASK}", '${MASK}'];`,
    );
    const extra = {
      state: null,
      connectorCounters: new Map(),
      channelCounters: null,
      metadataColumns: [],
      connectorNames: new Map(),
    };
    expect(channelDetails(raw, extra, limits).description).toBe(`uses ${MASK} today`);
    // Another version of the channel that no longer holds the password still repeats it.
    const later = withPassword('other-made-up', { deployScript: `${script}\nvar y;` });
    const compared = JSON.stringify(
      compareChannelDefinitions(JSON.stringify(raw), JSON.stringify(later)),
    );
    expect(compared).not.toContain('made/up');
    expect(compared).toContain('var y;');
  });

  it('not the default word, a short value, a variable or a part of a word under 6', () => {
    for (const value of ['anonymous', 'abc', '${dbPassword}', MASK, DEFINITION_MASK, ''])
      expect(channelSecretValues(withPassword(value).channel)).toEqual([]);
    expect(channelSecretValues(withPassword(48_213).channel)).toEqual(['48213']);
    const raw = withPassword('abcde', { deployScript: "f('abcde', 'xabcdex');" });
    const code = JSON.parse(maskChannelDefinition(raw).definition).channel.deployScript;
    expect(code).toBe(`f('${DEFINITION_MASK}', 'xabcdex');`);
  });

  it('a save puts every repeat back', async () => {
    const raw = readForm(
      withPassword(PASS, { deployScript: `var x = 1;\nuse(${JSON.stringify(PASS)});` }),
    );
    const edited = read(raw);
    edited.channel.deployScript = edited.channel.deployScript.replace('x = 1', 'x = 2');
    const { written } = await save(raw, edited);
    expect((written as Json).channel.deployScript).toBe(
      `var x = 2;\nuse(${JSON.stringify(PASS)});`,
    );
  });
});

describe('local folders', () => {
  const file = (c: Json): Json =>
    [c.channel.destinationConnectors.connector].flat()[0].properties as Json;

  it('a folder change of a local File connector is never refused for its login', async () => {
    const raw = readForm(channel());
    const edited = read(raw);
    expect(file(edited).password).toBe(DEFINITION_MASK);
    file(edited).host = '/made/up/other';
    file(edited).outputPattern = 'b.txt';
    expect(secretRouteChanges(edited, read(raw))).toEqual([]);
    const { written } = await save(raw, edited);
    expect(file(written as Json)).toMatchObject({ host: '/made/up/other', password: 'anonymous' });
  });

  it('every other scheme, a change of the scheme and another connector keep the rule', async () => {
    for (const [from, to] of [
      ['SFTP', 'SFTP'],
      ['FILE', 'SFTP'],
      ['SFTP', 'FILE'],
    ] as const) {
      const raw = readForm(channel());
      file(raw).scheme = from;
      const edited = read(raw);
      file(edited).scheme = to;
      file(edited).host = 'files.example.test/other';
      expect((await save(raw, edited)).code, `${from} ${to}`).toBe('secret_destination_changed');
    }
    const raw = readForm(channel());
    file(raw)['@class'] = 'com.example.MadeUpProperties';
    const edited = read(raw);
    file(edited).host = '/other';
    expect((await save(raw, edited)).code).toBe('secret_destination_changed');
  });

  it('another masked value of a local File connector still counts', async () => {
    const raw = readForm(channel());
    file(raw).template = 'password=made-up-77';
    const edited = read(raw);
    file(edited).host = '/other';
    expect((await save(raw, edited)).code).toBe('secret_destination_changed');
  });
});

describe('other places that hold code', () => {
  it('a Database script, an attachment script and a mapper’s expression are masked as code', () => {
    const line = "var password = 'made-up-1234';";
    const raw = channel({
      properties: {
        attachmentProperties: {
          properties: { entry: { string: ['javascript.script', line] } },
        },
      },
    });
    raw.channel.sourceConnector.properties = { useScript: true, select: line, update: line };
    raw.channel.sourceConnector.transformer = {
      elements: {
        'x.MapperStep': { name: 'm', sequenceNumber: 0, mapping: `('password', 'made-up-1234')` },
      },
    };
    expect(maskChannelDefinition(raw).definition).not.toContain('made-up-1234');
  });

  it('a template compared with another shows no login', () => {
    const template = (code: string): string =>
      JSON.stringify({ codeTemplate: { id: ID, name: 't', properties: { code } } });
    const result = JSON.stringify(
      compareCodeTemplateDefinitions(template('var a;'), template(SCRIPT)),
    );
    expect(result).toContain('createDatabaseConnection');
    expect(holdsLogin(result)).toBe(false);
  });
});

it('the recorded definitions: which change under the new mask', () => {
  const root = join(__dirname, 'fixtures');
  let definitions = 0;
  let texts = 0;
  const changed: string[] = [];
  for (const file of readdirSync(root, { recursive: true }) as string[]) {
    if (!/^channel-definition|^definition-xml/.test(file) || !/\.json(\.gz)?$/.test(file)) continue;
    const body = readFileSync(join(root, file));
    const parsed = JSON.parse((file.endsWith('.gz') ? gunzipSync(body) : body).toString()) as Json;
    const found = (parsed.channel ?? parsed) as Json;
    if (found.sourceConnector === undefined) continue;
    definitions++;
    // Each script and text on its own, as the reads mask it, and the whole as one text.
    const strings: string[] = [JSON.stringify(parsed)];
    JSON.stringify(parsed, (_key, value: unknown) => {
      if (typeof value === 'string') strings.push(value);
      return value;
    });
    texts += strings.length - 1;
    if (strings.some((text) => loginSpans(text).secrets.length > 0)) changed.push(file);
  }
  expect(definitions).toBeGreaterThan(20);
  expect(texts).toBeGreaterThan(1_000);
  expect(changed).toEqual([]);
});
