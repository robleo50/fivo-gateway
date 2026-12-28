/** Made-up logins in every form of a login call (M38 C0a). No real host, name or password. */
export const PLANTED_USER = 'plantedreader';
export const PLANTED_PASS = 'planted hunter word';

export interface LoginForm {
  name: string;
  code: string;
  /** What must still be shown. */
  keeps?: string[] | undefined;
}

const U = PLANTED_USER;
const P = PLANTED_PASS;
const URL = 'jdbc:example://db.example.test/lab';
const DRIVER = 'org.example.Driver';

/** The arguments on one line, and each on a line of its own with comments between them. */
const both = (name: string, before: string, args: string[], after = ');', keeps?: string[]) => [
  { name: `${name}, one line`, code: `${before}(${args.join(', ')}${after}`, keeps },
  {
    name: `${name}, many lines`,
    code: `${before}(\n  ${args.join(', // a note\n  /* another */ ')}\n${after}`,
    keeps,
  },
];
const q = (text: string): string => `'${text}'`;

const LITERAL_FORMS: LoginForm[] = [
  ...both(
    'createDatabaseConnection',
    'var c = DatabaseConnectionFactory.createDatabaseConnection',
    [q(DRIVER), q(URL), q(U), q(P)],
    ');',
    [DRIVER, URL],
  ),
  ...both(
    'createDatabaseConnection, three arguments',
    'var c = DatabaseConnectionFactory.createDatabaseConnection',
    [q(DRIVER), q(URL), `{ user: '${U}', word: "${P}" }`],
    ');',
    [DRIVER, URL],
  ),
  ...both(
    'createConnection',
    'var c = com.mirth.connect.server.userutil.DatabaseConnectionFactory.createConnection',
    [q(DRIVER), q(URL), q(U), q(P)],
    ');',
    [DRIVER, URL],
  ),
  ...both('JMS createConnection', 'var c = factory.createConnection', [q(U), q(P)]),
  ...both(
    'DriverManager',
    'var c = java.sql.DriverManager.getConnection',
    [q(URL), `"${U}"`, `"${P}"`],
    ');',
    [URL],
  ),
  ...both('DataSource', 'var c = source.getConnection', [q(U), q(P)]),
  ...both('literals joined', 'java.sql.DriverManager.getConnection', [
    q(URL),
    `'${U.slice(0, 7)}' + '' + "${U}"`,
    `('x' + "${P}")`,
  ]),
  ...both('a template literal', 'java.sql.DriverManager.getConnection', [
    q(URL),
    `\`${U}\``,
    `\`\${prefix + '${P}'}${P}\``,
  ]),
  ...both('a String object', 'x.setPassword', [`new java.lang.String('${P}').toCharArray()`]),
  { name: 'setPassword', code: `ds.setUser('${U}');\nds.setPassword(\n'${P}'\n);` },
  { name: 'setUsername', code: `mail.setUsername("${U}"); mail.setPassword("${P}");` },
  ...both('PasswordAuthentication', 'return new PasswordAuthentication', [q(U), q(P)]),
  ...both('UsernamePasswordCredentials', 'x = new UsernamePasswordCredentials', [q(U), q(P)]),
  ...both('NtlmPasswordAuthentication', 'x = new NtlmPasswordAuthentication', ['null', q(U), q(P)]),
  ...both(
    'SMTPConnection',
    'x = new SMTPConnection',
    [q('mail.example.test'), q('25'), 'true', q('TLS'), q(U), q(P), q('from@example.test')],
    ');',
    ['mail.example.test', 'from@example.test'],
  ),
  {
    name: 'JSch',
    code: `var s = jsch.getSession('${U}', 'files.example.test', 22);\ns.setPassword('${P}');`,
    keeps: ['files.example.test', '22'],
  },
  ...both('JSch addIdentity', 'jsch.addIdentity', [q('/keys/made-up'), q(P)], ');', [
    '/keys/made-up',
  ]),
  ...both('FTP login', 'ftp.login', [q(U), q(P)]),
  ...both('mail connect', 'transport.connect', [q('mail.example.test'), q(U), q(P)], ');', [
    'mail.example.test',
  ]),
  ...both('basic auth, encoded', 'h = FileUtil.encode', [
    `new java.lang.String('${U}:${P}').getBytes()`,
  ]),
  ...both('basic auth, Base64', 'h = Base64.encodeBase64String', [
    `('${U}' + ':' + '${P}').getBytes()`,
  ]),
  ...both('Credentials.basic', 'h = Credentials.basic', [q(U), q(P)]),
  ...both('a named property', 'props.setProperty', [q('user'), q(U)]),
  ...both('a named header', 'con.setRequestProperty', [q('X-Api-Key'), q(P)]),
  { name: 'by brackets', code: `f['login'](\n'${U}',\n'${P}');` },
  { name: 'white space and comments', code: `f . login /* x */ (\n'${U}'\n,\n'${P}'\n)` },
  {
    name: 'commented out',
    code: `// c = DriverManager.getConnection(\n//   '${URL}',\n//   '${U}',\n//   '${P}');\nvar kept = 'kept';`,
    keeps: ['kept'],
  },
  {
    name: 'an old login in a comment between the arguments',
    code: `f.login(user, /* '${U}', */\n // '${P}'\n word);`,
  },
  {
    name: 'JDBC URL parameters',
    code: `c = DriverManager.getConnection("jdbc:sqlserver://db.example.test;user=${U};password=plantedx");`,
    keeps: ['db.example.test'],
  },
];

/** The login call of the forms below: the user name and the password are variables. */
const CALL = `var c = DatabaseConnectionFactory.createDatabaseConnection(driver, url, u, p);`;
const ADDRESS = `var driver = '${DRIVER}';\nvar url = '${URL}';\n`;
/** A script that gives `u` and `p` their values, then logs in. The address stays shown. */
const kept = (name: string, given: string, call = CALL): LoginForm => ({
  name: `in a variable: ${name}`,
  code: `${ADDRESS}${given}\n${call}`,
  keeps: [DRIVER, URL],
});
const call = (user: string, word: string): string =>
  `var c = DriverManager.getConnection(url, ${user}, ${word});`;

/** M38 C0a2: the login stands in a variable, a property, a map or a parameter. */
export const VARIABLE_FORMS: LoginForm[] = [
  kept('var', `var u = '${U}';\nvar p = '${P}';`),
  kept('let and const', `let u = "${U}";\nconst p = \`${P}\`;`),
  kept('several in one statement', `var a = 1, u = '${U}', p = '${P}', z;`),
  kept('no semicolons', `var u = '${U}'\nvar p = '${P}'\nvar shown = 'shown'`),
  kept('no declaration', `u = '${U}'; p = '${P}';`),
  kept('the text on the next line', `var u =\n  '${U}';\nvar p =\n  // the word\n  "${P}";`),
  kept('an old one in a comment', `// var p = '${P}';\nvar u = /* '${U}' */ $cfg('db.user'), p;`),
  kept('joined', `var u = '${U.slice(0, 5)}' + '${U}';\nvar p = '' + ('${P}');`),
  kept('added', `var u = ''; u += '${U}';\nvar p = 'x';\np += '${P}';`),
  kept('String', `var u = String('${U}');\nvar p = new java.lang.String('${P}').trim();`),
  kept('or a default', `var u = $cfg('db.user') || '${U}';\nvar p = given || '${P}';`),
  kept('a conditional', `var u = live ? '${U}' : 'other';\nvar p = live\n  ? 'x'\n  : '${P}';`),
  kept('given after the call', '', `${CALL}\nu = '${U}';\np = '${P}';`),
  kept('given in a branch', `var u, p;\nif (live) { u = '${U}'; p = '${P}'; } else { p = null }`),
  kept('a harmless name', `var dbU = '${U}';\nvar dbPw = '${P}';`, call('dbU', 'dbPw')),
  kept('joined in the call', `var u = '${U}', p = '${P}';`, call(`'x' + u`, 'String(p).trim()')),
  kept('a template', `var u = '${U}', q = '${P}'; var p = \`\${q}\`;`, call('`${u}`', 'p')),
  kept('a property', `cfg.us = '${U}';\ncfg['pw'] = '${P}';`, call(`cfg['us']`, 'cfg.pw')),
  kept(
    'an object',
    `var cfg = {\n  at: 'db.example.test',\n  us: '${U}',\n  'pw': '${P}'\n};`,
    call('cfg.us', `cfg['pw']`),
  ),
  kept(
    'an object in an object',
    `var cfg = { lab: { us: '${U}', pw: '${P}' }, note: 'shown' };`,
    call('cfg.lab.us', 'cfg.lab.pw'),
  ),
  kept('an object passed whole', `var o = { a: '${U}', b: '${P}' };`, 'connectTo.login(1, o);'),
  kept('an unknown property', `var o = { a: '${U}', b: '${P}' };`, call('o[i]', 'o[j]')),
  kept('a list', `var l = ['shown', '${U}', '${P}'];`, call('l[1]', 'l[2]')),
  kept('an element', `l[0] = '${U}';\nl[1] = '${P}';`, call('l[0]', 'l[1]')),
  kept('added to a list', `var l = [];\nl.push('${U}');\nl.push('${P}');`, call('l[0]', 'l[1]')),
  kept(
    'a text builder',
    `var b = new java.lang.StringBuilder();\nb.append('x').append('${P}');\nvar u = '${U}';`,
    call('u', 'b.toString()'),
  ),
  kept(
    'a map object',
    `var m = new java.util.HashMap();\nm.put('a', '${P}');`,
    `x.login('${U}', m.get('a'));`,
  ),
  kept(
    'a method of an object',
    `var o = { w: function () { return '${P}'; } };`,
    `x.login('${U}', o.w());`,
  ),
  kept('taken apart', `var [a, b] = ['${U}', '${P}'];`, call('a', 'b')),
  kept('a pair cut in two', `var l = '${U}:${P}'.split(':');`, call('l[0]', 'l[1]')),
  kept('a copy', `var a = '${U}', b = '${P}';\nvar u = a;\nvar x = b;\nvar y = x;\nvar p = y;`),
  kept('copies in a ring', `var u = p; var p = q; var q = u;\nq = '${P}'; u = '${U}';`),
  kept('this', `this.u = '${U}';\nthis.p = '${P}';`, call('this.u', 'p')),
  kept(
    'a default of a parameter',
    `function open(url, u = '${U}', p = '${P}') {\n  ${CALL}\n}`,
    'open(url);',
  ),
  kept(
    'a function of the script',
    `function open(url, a, b) {\n  return DriverManager.getConnection(url, a, b);\n}`,
    `var c = open('${URL}', '${U}', '${P}');`,
  ),
  kept(
    'a function kept in a variable',
    `var open = function (a, b) {\n  ftp.login(a, b);\n};\nvar w = '${P}';`,
    `open(\n  '${U}',\n  w\n);`,
  ),
  kept('an arrow function', `var open = (a, b) => ftp.login(a, b);`, `open('${U}', '${P}');`),
  kept('what a function gives back', `function w() { return '${P}'; }`, `x.login('${U}', w());`),
  kept('Mirth map calls', `$c('us', '${U}');\n$gc('pw', '${P}');`, call(`$c('us')`, `$('pw')`)),
  kept(
    'maps',
    `channelMap.put('us', '${U}');\nglobalChannelMap.put('pw',\n  '${P}');`,
    call(`channelMap.get('us')`, `globalChannelMap.get('pw')`),
  ),
  kept(
    'a map copied to a variable',
    `globalMap.put('pw', '${P}');\nvar p = globalMap.get('pw');\nvar u = '${U}';`,
  ),
  kept('a setter', `var a = '${U}', b = '${P}';`, 'ds.setUser(a);\nds.setPassword(b);'),
  kept('basic auth', `var a = '${U}', b = '${P}';`, `h = FileUtil.encode(a + ':' + b);`),
  kept(
    'a header',
    `var a = 'Token ${P}';`,
    `con.setRequestProperty('Authorization', a); x.login('${U}', a);`,
  ),
  kept('Windows line ends', `var u =\r\n  '${U}';\r\nvar p = '${P}';\r\n`),
];

export const LOGIN_FORMS: LoginForm[] = [...LITERAL_FORMS, ...VARIABLE_FORMS];
