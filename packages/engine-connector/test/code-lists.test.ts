import { describe, expect, it } from 'vitest';
import { CLASSES, READ_CLASSES } from '../src/code/classes';
import { CLASS_METHODS, JS_PLAIN, KIND_METHODS, listed } from '../src/code/methods';
import type { CodeUsesInput } from '../src/code';
import { scriptState } from './code-uses.helpers';

// M35, gate B, second run, CRITICAL 1: the unit of trust is (class, method), never a class.
// Generated over every class the reader knows: a method nobody listed is never "no use". All
// made up; `reachOut` is no method of anything.

/** Every class the reader has a name for: with a list, reported when named, or read by a call. */
const KNOWN = [
  ...new Set([
    ...CLASS_METHODS.keys(),
    ...JS_PLAIN,
    ...['Object', 'Array', 'IOException', 'TypeError'],
    ...Object.keys(CLASSES),
    ...READ_CLASSES,
  ]),
].sort();
/** A thing of each kind that is no class of Java, as a script writes it. */
const THINGS: Readonly<Record<string, string>> = {
  plain: "JSON.parse('{}')",
  text: "'text'",
  given: 'msg',
  list: '[1, 2]',
  object: '({ a: 1 })',
  mixed: '[$g("x")]',
  message: 'connectorMessage',
  caught: 'e',
  'engine:logger': 'logger',
  'engine:alerts': 'alerts',
  'engine:destinationSet': 'destinationSet',
  'engine:replacer': 'replacer',
  'engine:router': 'router',
  'map:channel': 'channelMap',
};
const inCatch = (code: string): string => `try { a = 1; } catch (e) { ${code} }`;
const callOf = (name: string): string => {
  const [method = '', count = '0'] = name.split('/');
  return `${method}(${Array.from({ length: Number(count) }, (_, i) => i + 1).join(', ')})`;
};

describe('a method nobody listed is never "no use"', () => {
  it(`reachOut on an instance, on the class and on what a listed method gives: ${KNOWN.length} classes`, () => {
    const wrong: string[] = [];
    let count = 0;
    const check = (code: string): void => {
      count += 1;
      if (scriptState(code) === 'no_use') wrong.push(code);
    };
    for (const cls of KNOWN) {
      check(`var x = new ${cls}(); x.reachOut();`);
      check(`var x = new ${cls}('a'); x.reachOut(1);`);
      check(`${cls}.reachOut();`);
      check(`java.made.up.${cls}.reachOut(1);`);
      for (const name of CLASS_METHODS.get(cls)?.keys() ?? []) {
        if (name.startsWith('new')) continue;
        check(`${cls}.${callOf(name)}.reachOut();`);
        check(`var x = ${cls}.${callOf(name)}; x.reachOut();`);
      }
    }
    for (const [kind, methods] of Object.entries(KIND_METHODS)) {
      const thing = THINGS[kind] as string;
      expect(thing, kind).toBeDefined();
      check(inCatch(`${thing}.reachOut();`));
      for (const name of methods.keys()) {
        if (!name.startsWith('new')) check(inCatch(`${thing}.${callOf(name)}.reachOut();`));
      }
    }
    process.stdout.write(
      `METHOD LISTS: reachOut, ${count} scripts, ${wrong.length} read as "no use"\n`,
    );
    expect(wrong).toEqual([]);
  });

  // Methods that reach out on some class. On the list of a class on purpose only, each with why.
  const REACHING = [
    ...['connect', 'open', 'openStream', 'openConnection', 'getContent', 'load', 'store', 'save'],
    ...['saveFile', 'write', 'writeTo', 'send', 'execute', 'start', 'run', 'submit', 'invoke'],
    ...['exec', 'read', 'transferTo', 'toURL', 'createTempFile', 'delete', 'mkdirs', 'renameTo'],
    ...['addAppender', 'setHandler', 'getStore', 'lookup'],
  ];
  const JS = 'text, numbers and dates of JavaScript and Java (one list)';
  const ON_PURPOSE: Readonly<Record<string, string>> = {
    [`${JS}.exec`]: 'RegExp.exec matches a text',
    'message.getContent': 'the text of a message the engine holds',
    'Attachment.getContent': 'the bytes of an attachment in the engine’s own store',
    'HttpEntity.getContent': 'the stream of an answer whose request is reported where it is made',
    'StringWriter.write': 'into memory',
    'ByteArrayOutputStream.write': 'into memory',
    'GZIPOutputStream.write':
      'into the stream it was made around: memory, or a file that is reported',
    'OutputStream.write': 'only a reported connection gives one',
    'PrintWriter.write':
      'its file is reported where it is made; around a stream out of a map the script is not read',
    'PrintStream.write': 'as PrintWriter',
    'BufferedWriter.write': 'as PrintWriter',
    'OutputStreamWriter.write': 'as PrintWriter',
    'FileWriter.write': 'the file is reported where the writer is made',
    'FileOutputStream.write': 'the file is reported where the stream is made',
    'StringReader.read': 'out of memory',
    'ByteArrayInputStream.read': 'out of memory',
    'BufferedReader.read':
      'out of the reader it was made around; one out of a map makes the script not read',
    'GZIPInputStream.read': 'as BufferedReader',
    'InputStream.read': 'only a reported connection gives one',
    'FileReader.read': 'the file is reported where the reader is made',
    'FileInputStream.read': 'the file is reported where the stream is made',
    'HttpURLConnection.connect': 'URL.openConnection made it, which is reported',
    'HttpsURLConnection.connect': 'as HttpURLConnection',
    'URLConnection.connect': 'as HttpURLConnection',
    'SshSession.connect': 'JSch.getSession made it, which is reported',
    'ChannelSftp.connect': 'the session it belongs to is reported',
    'CloseableHttpClient.execute':
      'the request is reported where it is made, and the client where it is named',
    'HttpClient.execute': 'as CloseableHttpClient',
    'DefaultHttpClient.execute': 'as CloseableHttpClient',
    'PreparedStatement.execute':
      'without an argument: the statement was reported at prepareStatement',
    'CallableStatement.execute': 'as PreparedStatement',
    'JsoupConnection.execute': 'Jsoup.connect made it, which is reported',
    'FluentRequest.execute': 'Request.Get and the like made it, which is reported',
    'SMTPConnection.send': 'createSMTPConnection made it, which is reported',
    'HtmlEmail.send': 'the mail server is reported where the mail is made',
    'SimpleEmail.send': 'as HtmlEmail',
    'MultiPartEmail.send': 'as HtmlEmail',
  };
  const isListed = (kind: string, name: string): boolean =>
    [0, 1, 2, 3].some((args) => listed(kind, name, args) !== undefined);
  const keyOf = (kind: string, name: string): string =>
    `${JS_PLAIN.has(kind) || ['plain', 'text', 'given'].includes(kind) ? JS : kind}.${name}`;

  it(`${REACHING.length} methods that reach out somewhere, on every class`, () => {
    const wrong: string[] = [];
    const kept = new Set<string>();
    let count = 0;
    const check = (kind: string, name: string, code: string): void => {
      count += 1;
      if (isListed(kind, name)) kept.add(keyOf(kind, name));
      else if (scriptState(code) === 'no_use') wrong.push(code);
    };
    for (const cls of KNOWN) {
      for (const name of REACHING) {
        check(cls, name, `${cls}.${name}();`);
        check(cls, name, `${cls}.${name}('a', $('b'));`);
        check(cls, name, `var x = new ${cls}(); x.${name}('a');`);
      }
    }
    for (const kind of Object.keys(KIND_METHODS)) {
      for (const name of REACHING) check(kind, name, inCatch(`${THINGS[kind]}.${name}('a');`));
    }
    const rows = [...kept]
      .sort()
      .map((key) => `| ${key} | ${ON_PURPOSE[key] ?? 'NO REASON GIVEN'} |`);
    process.stdout.write(
      `METHOD LISTS: ${count} scripts, ${wrong.length} read as "no use". Left on a list on purpose:\n| class.method | why it reaches nothing new |\n${rows.join('\n')}\n`,
    );
    expect(wrong).toEqual([]);
    // Whoever adds one of these names to a list says why, here.
    expect([...kept].sort()).toEqual(Object.keys(ON_PURPOSE).sort());
  });

  it('a pattern of names holds for no class: a setter nobody listed', () => {
    for (const cls of KNOWN) {
      if (listed(cls, 'setHandlerOfMine', 1) !== undefined) continue;
      expect(scriptState(`${cls}.setHandlerOfMine($g('a'));`), cls).not.toBe('no_use');
    }
  });
});

describe('a member the script stored is what is called', () => {
  const NAMES = [
    'trim',
    'split',
    'toString',
    'get',
    'put',
    'add',
    'append',
    'format',
    'size',
    'info',
  ];
  const VALUES = ["$g('fn')", "$('fn')", "globalMap.get('fn')", 'thingOfNobody', 'pick()'];
  const STORES: [string, (name: string, value: string) => string][] = [
    ['{ name: value }', (n, v) => `var o = { ${n}: ${v} };`],
    ["{ 'name': value }", (n, v) => `var o = { '${n}': ${v} };`],
    ['o.name = value', (n, v) => `var o = {}; o.${n} = ${v};`],
    ["o['name'] = value", (n, v) => `var o = {}; o['${n}'] = ${v};`],
    ['o[key] = value', (_, v) => `var o = {}; o[key] = ${v};`],
    ['{ name }', (n, v) => `var ${n} = ${v}; var o = { a: 1, ${n} };`],
    ['a.b.name = value', (n, v) => `var o = { b: {} }; o.b.${n} = ${v};`],
  ];
  /** Things a script can put a member into, and things nobody knows. */
  const OPEN: [string, string][] = [
    ['the object itself', 'o'],
    ['an object written out', '({ a: 1 })'],
    ['a list written out', '[1, 2]'],
    ['a list with a thing in it', "[$g('x')]"],
    ['a new list of JavaScript', 'new Array()'],
    ['a new Map of JavaScript', 'new Map()'],
    ['a list out of a text', "'a b'.split(' ')"],
    ['out of JSON.parse', "JSON.parse($('a'))"],
    ['a part of what JSON.parse gave', "JSON.parse($('a')).b"],
    ['an error of JavaScript', "new Error('a')"],
    ['a value of a map', "$('a')"],
    ['a name nobody gives a value', 'nobody'],
    ['a logger that can be another thing', "(a ? logger : $g('c'))"],
    ['a text that can be an object', "(a ? 'x' : o)"],
  ];
  const openCases = NAMES.length * VALUES.length * STORES.length * OPEN.length;
  it(`${openCases} scripts, a thing of JavaScript or one nobody knows: never "no use"`, () => {
    const wrong: string[] = [];
    for (const name of NAMES)
      for (const value of VALUES)
        for (const [, store] of STORES)
          for (const [, thing] of OPEN) {
            const code = `${store(name, value)} ${thing}.${name}(msg);`;
            if (scriptState(code) === 'no_use') wrong.push(code);
          }
    process.stdout.write(
      `STORED MEMBERS: things of JavaScript, ${openCases} scripts, ${wrong.length} "no use"\n`,
    );
    expect(wrong).toEqual([]);
  });

  /** Things no script can put a member into, each with methods on its list. */
  const JAVA: [string, string[]][] = [
    ['logger', ['info', 'error', 'debug']],
    ['alerts', ['sendAlert']],
    ['destinationSet', ['removeAllExcept', 'remove']],
    ['channelMap', ['put', 'get', 'size', 'toString']],
    ['globalMap', ['put', 'containsKey']],
    ['connectorMessage', ['getRawData', 'toString']],
    ["responseMap.get('d1')", ['getMessage', 'getStatus']],
    ['new java.lang.StringBuilder()', ['append', 'toString', 'length']],
    ['new java.util.ArrayList()', ['add', 'get', 'size']],
    ['new java.util.HashMap()', ['put', 'get', 'size']],
    ["new java.text.SimpleDateFormat('yyyy')", ['format', 'parse']],
    ['new java.util.Date()', ['getTime', 'toString']],
    ['java.util.UUID.randomUUID()', ['toString']],
    ['StringUtils', ['trim', 'split']],
    ["new org.json.JSONObject('{}')", ['getString', 'toString']],
    ["new java.lang.Exception('a')", ['getMessage', 'toString']],
  ];
  /** Texts and numbers: only a prototype changes their methods. The message: a store into it. */
  const TEXTS: [string, string[]][] = [
    ["'text'", ['trim', 'split', 'toString']],
    ["('a' + b)", ['trim', 'split']],
    ['(1 + 2)', ['toFixed', 'toString']],
    ["'text'.trim()", ['split', 'toUpperCase']],
    ['String(a)', ['trim', 'split']],
    ["new java.lang.String('a')", ['trim', 'getBytes']],
    ["msg['a'].toString()", ['trim', 'split']],
    ['connectorMessage.getRawData()', ['trim', 'split']],
    ["StringUtils.trim('a')", ['split', 'toString']],
  ];
  const GIVEN: [string, string[]][] = [
    ['msg', ['toString', 'children']],
    ["msg['PID']['PID.3']", ['toString', 'length']],
    ['tmp', ['toString', 'appendChild']],
    ["new XML('<a/>')", ['toString', 'children']],
    ['Math', ['round', 'max']],
    ['JSON', ['stringify', 'parse']],
    ['new Date()', ['getTime', 'toString']],
    ['/a/', ['test', 'exec']],
  ];
  // `pick()` is a function nobody finds: that script is not read whatever is called.
  const KNOWN_VALUES = VALUES.filter((value) => value !== 'pick()');
  it('a thing of Java or the engine, a text, the message: a store into another thing does not matter', () => {
    const wrong: string[] = [];
    let count = 0;
    for (const [thing, names] of [...JAVA, ...TEXTS, ...GIVEN])
      for (const name of names)
        for (const value of KNOWN_VALUES)
          for (const [, store] of STORES) {
            // A member called toString is called by '' + o as well: `changesAll`.
            if (name === 'toString' && store(name, value).includes('toString')) continue;
            count += 1;
            const code = `${store(name, value)} ${thing}.${name}('a');`;
            if (scriptState(code) !== 'no_use') wrong.push(code);
          }
    process.stdout.write(
      `STORED MEMBERS: Java, engine, texts, message, ${count} scripts, ${wrong.length} not "no use"\n`,
    );
    expect(wrong).toEqual([]);
  });
  const PROTOTYPES: [string, (name: string, value: string) => string][] = [
    ['X.prototype.name = value', (n, v) => `String.prototype.${n} = ${v};`],
    ["X.prototype['name'] = value", (n, v) => `String.prototype['${n}'] = ${v};`],
    ['X.prototype[key] = value', (_, v) => `Object.prototype[key] = ${v};`],
    ['held in a name', (n, v) => `var p = String.prototype; p.${n} = ${v};`],
    ['held in a name, by key', (_, v) => `var p = Number.prototype; p[key] = ${v};`],
    ['the class held in a name', (_, v) => `var S = String; S[a][key] = ${v};`],
    ['by keys only', (_, v) => `var o = {}; o[a][b][key] = ${v};`],
    ['of the constructor', (n, v) => `'a'.constructor.prototype.${n} = ${v};`],
    ['__proto__', (n, v) => `'a'.__proto__.${n} = ${v};`],
    [
      'defineProperty',
      (n, v) => `Object.defineProperty(String.prototype, '${n}', { value: ${v}, ${n}: ${v} });`,
    ],
    ['setPrototypeOf', (n, v) => `Object.setPrototypeOf(String.prototype, { ${n}: ${v} });`],
    ['assign', (n, v) => `Object.assign(String.prototype, { ${n}: ${v} });`],
  ];
  it('a store into a prototype wins for texts and for the message too', () => {
    const wrong: string[] = [];
    let count = 0;
    for (const [thing, names] of [...TEXTS, ...GIVEN])
      for (const name of names)
        for (const value of VALUES)
          for (const [, store] of PROTOTYPES) {
            count += 1;
            const code = `${store(name, value)} ${thing}.${name}('a');`;
            if (scriptState(code) === 'no_use') wrong.push(code);
          }
    process.stdout.write(
      `STORED MEMBERS: prototypes, ${count} scripts, ${wrong.length} "no use"\n`,
    );
    expect(wrong).toEqual([]);
  });
  it('the same in a template: the script it is linked to calls the text', () => {
    const text = "function setUp() { var p = String.prototype; p[key] = $g('fn'); }";
    const templates = [{ name: 'Made up', type: 'function' as const, text, contexts: [] }];
    expect(scriptState("'a'.trim();", { templates })).not.toBe('no_use');
    expect(scriptState("logger.info('a');", { templates })).toBe('no_use');
  });
  it.each([
    'msg[key] = V; msg.trim(msg);',
    "msg['a'][key] = V; msg['a'].trim(msg);",
    'msg.trim = V; msg.trim(msg);',
    "msg['a'] = { trim: V }; msg['a'].trim(msg);",
    'var m = msg; m[key] = V; msg.trim(msg);',
    'var o = { m: msg }; o.m[key] = V; msg.trim(msg);',
    'var o = a ? {} : msg; o[key] = V; msg.trim(msg);',
    'function put(t) { t[key] = V; } put(msg); msg.trim(msg);',
    'for each (var s in msg.a) { s[key] = V; } msg.a.trim(msg);',
    'Object.assign(msg, { trim: V }); msg.trim(msg);',
    'msg.items.push({ trim: V }); msg.items[0].trim(msg);',
    '[msg.trim] = [V]; msg.trim(msg);',
    '[msg[key]] = [V]; msg.trim(msg);',
    "$c('m', msg); $c('m')[key] = V; msg.trim(msg);",
    'JSON[key] = V; JSON.parse(msg);',
    'var J = JSON; J.parse = V; JSON.parse(msg);',
    "tmp['a'] = msg['a']; tmp['a'][key] = V; msg['a'].trim(msg);",
    'msg[0] = { trim: V }; for (var i = 0; i < 3; i++) { msg[i].trim(msg); }',
    "msg['a'] = { trim: V }; for each (var s in msg) { s.trim(msg); }",
    "var i = 0; i = 'a'; msg['a'] = { trim: V }; msg[i].trim(msg);",
    'Math.max = V; Math.max(msg);',
    'var d = new Date(); d[key] = V; d.getTime(msg);',
  ])('the message can be JSON: a store into that very thing wins: %s', (code) => {
    for (const value of VALUES) {
      expect(scriptState(code.replace('V', value)), value).not.toBe('no_use');
    }
  });
  it.each([
    "var o = {}; o[k] = $g('f'); o.trim(msg);",
    "var o = {}; o[k] = $g('f'); o[k](msg);",
    "var l = logger; l = $g('c'); l.info('x');",
    "var l = logger; if (a) l = $g('c'); l.info('x');",
    "var o = {}; o[k] = $g('f'); try { a(); } catch (e) { e.getMessage(msg); }",
    "var self = this; self[k] = $g('c'); logger.info('x');",
    "var o = {}; [o.trim] = [$g('f')]; o.trim(msg);",
    "var r = /a/; r[k] = $g('f'); r.test(msg);",
    "var s = new String('a'); s[k] = $g('f'); s.trim(msg);",
    "var a = 'a,b'.split(',').slice(1); a[k] = $g('f'); a.join(msg);",
    "var { logger } = $g('c'); logger.info('x');",
    "var { a: logger } = $g('c'); logger.info('x');",
    "var [logger] = $g('c'); logger.info('x');",
    "function f({ logger }) { logger.info(msg); } f($g('c'));",
    "function f([logger]) { logger.info(msg); } f($g('c'));",
    "function f(logger) { logger.info(msg); } f($g('c'));",
    "function f(channelMap) { channelMap.put('a', msg); } f($g('c'));",
  ])('never "no use": %s', (code) => {
    expect(scriptState(code)).not.toBe('no_use');
  });
  it.each([
    "var o = {}; o[k] = $c('v'); logger.info('a');",
    "var o = {}; for (var k in m) o[k] = m[k]; logger.info('a'.trim());",
    "o[msg['a'].toString()] = $('x'); 'a'.trim();",
    // A look-up filled from the message, and logged.
    "var o = {}; for each (var s in msg..OBX) { o[s['OBX.3']['OBX.3.1'].toString()] = s['OBX.5']['OBX.5.1'].toString().trim(); } logger.info('codes: ' + JSON.stringify(o));",
    // A look-up of values out of a map, read back by its key.
    "var o = {}; o[msg['a'].toString()] = $c('v'); o['b'] = $c('w'); var one = o[msg['b'].toString().trim()]; if (one) { logger.info('found ' + one); tmp['x'] = one; }",
    "tmp['PID']['PID.8'] = codes[msg['PID']['PID.8'].toString().trim()]; var codes = {}; codes[k] = $c('v');",
    "var c = {}; c[k] = $c('v'); for (var i = 0; i < msg['OBX'].length(); i++) { msg['OBX'][i]['OBX.5'] = c[msg['OBX'][i]['OBX.3'].toString()]; }",
    "tmp['PID'] = msg['PID']; var c = {}; c[k] = $c('v'); msg['PID']['PID.3'].toString().trim();",
    "String.prototype.pad = function () { return '0' + this; }; var o = {}; o[k] = $c('v'); 'a'.trim();",
  ])('a look-up is ordinary code: %s', (code) => {
    expect(scriptState(code)).toBe('no_use');
  });
  it('the same when a template stores it', () => {
    const more: Partial<CodeUsesInput> = {
      templates: [
        {
          name: 'Made up',
          type: 'function',
          text: "var shared = { trim: $g('fn') };",
          contexts: [],
        },
      ],
    };
    expect(scriptState('shared.trim(msg);', more)).not.toBe('no_use');
    expect(scriptState("$('a').trim();", more)).not.toBe('no_use');
    // Nobody can put a member into a text.
    expect(scriptState("var a = msg['a'].toString().trim();", more)).toBe('no_use');
  });
  it.each([
    [
      'a text is stored under the name: it cannot be called',
      "var o = { trim: 'x', size: 3 }; var a = msg['a'].toString().trim();",
    ],
    [
      'a function that is written out is read where it stands',
      "var o = { trim: function (v) { return v + ''; } }; var a = o.trim(msg['a']);",
    ],
    [
      'a field of the message is given a text',
      "tmp['PID']['PID.5']['PID.5.1'] = msg['PID']['PID.5']['PID.5.1'].toString().trim();",
    ],
    [
      'a list is filled by a number',
      "var a = []; for (var i = 0; i < 3; i++) { a[i] = i * 2; } $c('n', a.join(','));",
    ],
  ])('the control: %s', (_, code) => {
    expect(scriptState(code)).toBe('no_use');
  });
});

describe('the inputs of the first and the second gate run', () => {
  it.each([
    "javax.mail.Session.getInstance(p).getStore('imaps').connect('imap.example.invalid','bob','pw')",
    "java.net.URI.create('https://api.example.invalid/v1').toURL().getContent()",
    "new java.io.File('/data/in/x').toURI().toURL().getContent()",
    "new javax.mail.internet.MimeBodyPart().saveFile('/data/out/x.pdf')",
    "java.io.File.createTempFile('a','b')",
    "Logger.getRootLogger().addAppender($g('a'))",
    "org.apache.log4j.Logger.getRootLogger().addAppender($g('a'))",
    "var o = {trim: $g('fn')}; o.trim(msg);",
    "var o = {split: $g('fn')}; o.split(msg);",
    "var o = {}; o.trim = $g('fn'); o.trim(msg);",
    "var o = {}; o.split = $g('fn'); o.split(msg);",
    'channelMap.reachOut(1)',
    'msg.reachOut()',
    'connectorMessage.reachOut()',
  ])('%s: never "no use"', (code) => {
    expect(scriptState(code)).not.toBe('no_use');
  });
  it('making a folder is a use of the file system', () => {
    expect(scriptState("var f = new java.io.File('/data/in'); f.mkdirs();")).toBe('uses');
  });
});

describe('an error that is made and thrown', () => {
  const CLASSES_OF_ERRORS = [
    ...['Error', 'TypeError', 'RangeError', 'java.lang.Exception', 'java.lang.Error'],
    ...['java.lang.RuntimeException', 'Packages.java.lang.IllegalStateException'],
    ...['java.io.IOException'],
  ];
  it.each(CLASSES_OF_ERRORS)('%s with a text: no use', (cls) => {
    for (const text of ["'x'", "'bad ' + msg['MSH']['MSH.10'].toString()", "$('reason')", '']) {
      expect(scriptState(`throw new ${cls}(${text});`), text).toBe('no_use');
      expect(scriptState(`new ${cls}(${text});`), text).toBe('no_use');
      expect(scriptState(`var e = new ${cls}(${text}); throw e;`), text).toBe('no_use');
    }
  });
  it('without new', () => {
    expect(scriptState("throw Error('x');")).toBe('no_use');
  });
  it.each([
    "throw new Error(new java.net.URL('https://a.example.invalid').getContent());",
    "throw new java.lang.Exception($g('c').send(msg));",
    "new Error('x').reachOut();",
    "new java.lang.Exception('x').reachOut();",
    "Error.prepareStackTrace = $g('f'); throw new Error('x');",
  ])('what stands in it is judged like any other: %s', (code) => {
    expect(scriptState(code)).not.toBe('no_use');
  });
});

describe('a call that reads every member of what it is given', () => {
  const J = 'org.json.';
  const CALLS: [string, (thing: string) => string][] = [
    ['new JSONObject(x)', (x) => `new Packages.${J}JSONObject(${x});`],
    ['new JSONArray(x)', (x) => `new Packages.${J}JSONArray(${x});`],
    ['JSONObject.put', (x) => `var j = new ${J}JSONObject(); j.put('a', ${x});`],
    ['JSONObject.put, in a chain', (x) => `new ${J}JSONObject().put('b', 1).put('a', ${x});`],
    ['JSONArray.put', (x) => `var j = new ${J}JSONArray(); j.put(${x});`],
    ['JSON.stringify', (x) => `$c('t', JSON.stringify(${x}));`],
    ['JSON.stringify, laid out', (x) => `$c('t', JSON.stringify(${x}, null, 2));`],
  ];
  const STRANGE = [
    ...["$g('c')", "$('c')", 'nobody', "{ a: $g('c') }", "[$g('c')]", 'connectorMessage'],
    ...['{ m: connectorMessage }', "new java.net.URL('https://a.example.invalid')", 'e'],
    ...["(a ? 'x' : $g('c'))"],
  ];
  const DATA = [
    ...["'{}'", '1', 'null', "msg['a'].toString()", "{ a: 1, b: msg['a'].toString() }", "['a', 1]"],
    ...["JSON.parse($('body'))", 'new java.util.HashMap()'],
    ...["'' + $g('c')", "$('c').toString()"],
  ];
  it.each(CALLS)('%s', (_, call) => {
    for (const thing of STRANGE)
      expect(scriptState(inCatch(call(thing))), thing).not.toBe('no_use');
    for (const thing of DATA) expect(scriptState(call(thing)), thing).toBe('no_use');
  });
  it.each([
    "Object.values($g('c'));",
    "Object.entries($g('c'));",
    "Object.assign({}, $g('c'));",
    "org.json.JSONObject.wrap($g('c'));",
    "org.json.JSONObject.valueToString($g('c'));",
    "var m = new java.util.HashMap(); m.put('a', $g('c')); new org.json.JSONObject(m);",
    "var o = {}; o[k] = $g('c'); JSON.stringify(o);",
    'var o = {}; o.m = connectorMessage; JSON.stringify(o);',
    "replacer.replaceValues('${a.send()}', connectorMessage);",
    "replacer.replaceValues($('t'), connectorMessage);",
    'replacer.replaceValuesInMap(channelMap);',
    "org.apache.http.util.EntityUtils.toString($g('entity'));",
    "javax.xml.transform.TransformerFactory.newInstance().newTransformer().transform($g('a'), $g('b'));",
    "javax.xml.xpath.XPathFactory.newInstance().newXPath().evaluate('/a', $g('source'));",
  ])('never "no use": %s', (code) => {
    expect(scriptState(code)).not.toBe('no_use');
  });
  it.each([
    "var j = new org.json.JSONObject(); j.put('id', msg['PID']['PID.3']['PID.3.1'].toString()); j.put('n', 3); $c('json', j.toString());",
    "logger.info($g('c')); var t = 'a' + $g('c'); $c('t', java.lang.String.format('%s', $g('c')));",
    "replacer.replaceValues('${id}.txt', connectorMessage);",
    "var out = { items: [] }; for each (var s in msg..OBX) { var item = { code: s['OBX.3'].toString() }; item.value = s['OBX.5'].toString(); out.items.push(item); } $c('json', JSON.stringify(out));",
    "var list = new org.json.JSONArray(); for each (var s in msg..OBX) { var one = new org.json.JSONObject(); one.put('code', s['OBX.3'].toString()); list.put(one); } $c('json', list.toString());",
  ])('no use: %s', (code) => {
    expect(scriptState(code)).toBe('no_use');
  });
});
