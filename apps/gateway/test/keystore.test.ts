/**
 * M13 CC3b: the keystore readers and the host scan of the gateway, on keystores generated in
 * the test (and by keytool, where a JDK or JRE is on this machine). Certificates are listed,
 * private-key entries are counted and never opened, and a planted fake password, private key
 * and PEM never reach a frame, a log line or a result.
 */
import { spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { EngineSession } from '@fivo/engine-connector';
import { certificatePassSchema, joinCertificates } from '@fivo/protocol';
import type { Payload } from '@fivo/protocol';
import { CertificateSync } from '../src/certificates';
import { readStore, sniffStore } from '../src/keystore';
import type { ScanFiles } from '../src/keystore-scan';
import type { HostScan } from '../src/certificates';
import {
  defaultMirthHomes,
  isThisHost,
  MIRTH_HOMES_MAX,
  noPropertiesLog,
  parseProperties,
  portOf,
  readScanSettings,
  placeOfEngine,
  scanKeystores,
  SETTINGS_FILE,
} from '../src/keystore-scan';
import type { Logger } from '../src/log';
import { StateDir } from '../src/state';
import { makeCert } from './helpers/make-cert';
import type { MadeCert } from './helpers/make-cert';
import { makeJavaStore, makePkcs12 } from './helpers/make-keystore';
import type { JavaEntry } from './helpers/make-keystore';

const PASSWORD = 'FAKE-cc3b-storepass-7f3a';
const sha256 = (der: Buffer) => createHash('sha256').update(der).digest('hex');

let root: string;
let ca: MadeCert;
let leaf: MadeCert;
let partner: MadeCert;
/** The planted private key: the bytes a private-key entry carries in these stores. */
let plantedKey: Buffer;
let entries: JavaEntry[];

beforeAll(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-keystore-'));
  ca = makeCert({ cn: 'Fivo Test Root', ca: true });
  leaf = makeCert({ cn: 'engine.example.test', issuer: ca });
  partner = makeCert({ cn: 'partner.example.test' });
  plantedKey = Buffer.from(leaf.keyPem, 'utf8');
  entries = [
    { kind: 'trusted', alias: 'partner', der: partner.der },
    { kind: 'key', alias: 'mirthconnect', protectedKey: plantedKey, chain: [leaf.der, ca.der] },
    { kind: 'trusted', alias: 'root', der: ca.der },
  ];
});
afterAll(() => fs.rmSync(root, { recursive: true, force: true }));

const listed = (read: ReturnType<typeof readStore>) =>
  read.ok ? read.entries.map((e) => [e.alias, sha256(e.der), e.hasPrivateKey]) : read.code;

describe('the JKS and JCEKS reader', () => {
  it.each(['jks', 'jceks'] as const)(
    '%s: lists certificates and counts the private-key entry without opening it',
    (format) => {
      const all: JavaEntry[] =
        format === 'jceks'
          ? [{ kind: 'secret', alias: 'encryption' }, ...entries, { kind: 'secret', alias: 's2' }]
          : entries;
      const bytes = makeJavaStore(format, PASSWORD, all);
      expect(sniffStore(bytes)).toBe(format);
      const read = readStore(bytes, PASSWORD);
      expect(listed(read)).toEqual([
        ['partner', sha256(partner.der), false],
        ['mirthconnect', sha256(leaf.der), true],
        ['mirthconnect', sha256(ca.der), false],
        ['root', sha256(ca.der), false],
      ]);
      expect(read.ok && read.privateKeyEntries).toBe(1);
      // Nothing of the key entry's bytes is in the result.
      const text = JSON.stringify(read, (_key, value: unknown) =>
        Buffer.isBuffer(value) ? value.toString('latin1') : value,
      );
      expect(text).not.toContain('PRIVATE KEY');
      expect(text).not.toContain(PASSWORD);
      // Without a password the certificates still list: they are stored in clear.
      expect(listed(readStore(bytes, undefined))).toHaveLength(4);
    },
  );

  it('a wrong password fails the integrity check with a fixed code', () => {
    for (const format of ['jks', 'jceks'] as const) {
      const bytes = makeJavaStore(format, PASSWORD, entries);
      const read = readStore(bytes, 'FAKE-wrong-password');
      expect(read).toEqual({ ok: false, code: 'integrity_check_failed' });
      expect(JSON.stringify(read)).not.toContain('FAKE-wrong-password');
      // One changed byte of the store fails it too, with the right password.
      const changed = Buffer.from(bytes);
      changed[40] = (changed[40] as number) ^ 0xff;
      expect(readStore(changed, PASSWORD).ok).toBe(false);
    }
  });

  it('a cut, padded or foreign file is a format failure, never a throw', () => {
    const bytes = makeJavaStore('jceks', PASSWORD, [{ kind: 'secret', alias: 's' }, ...entries]);
    for (const cut of [0, 3, 11, 40, bytes.length - 21, bytes.length - 1]) {
      expect(readStore(bytes.subarray(0, cut), PASSWORD)).toEqual({
        ok: false,
        code: 'keystore_format',
      });
    }
    expect(readStore(Buffer.concat([bytes, Buffer.alloc(4)]), PASSWORD).ok).toBe(false);
    expect(readStore(randomBytes(512), PASSWORD).ok).toBe(false);
    expect(readStore(Buffer.from('not a keystore'), undefined)).toEqual({
      ok: false,
      code: 'keystore_format',
    });
    // A secret-key entry is JCEKS only.
    const asJks = Buffer.from(bytes);
    asJks.writeUInt32BE(0xfeedfeed, 0);
    expect(readStore(asJks, undefined)).toEqual({ ok: false, code: 'keystore_format' });
  });
});

describe('the PKCS#12 reader', () => {
  it.each(['3des', 'aes256'] as const)(
    '%s: lists the certificate bags and counts the key bag',
    (algorithm) => {
      const bytes = makePkcs12(PASSWORD, leaf.keyPem, [leaf.pem, ca.pem], 'engine', algorithm);
      expect(sniffStore(bytes)).toBe('pkcs12');
      const read = readStore(bytes, PASSWORD);
      expect(listed(read)).toEqual([
        ['engine', sha256(leaf.der), true],
        ['', sha256(ca.der), false],
      ]);
      expect(read.ok && read.privateKeyEntries).toBe(1);
      expect(readStore(bytes, 'FAKE-wrong-password')).toEqual({
        ok: false,
        code: 'integrity_check_failed',
      });
      expect(readStore(bytes.subarray(0, 200), PASSWORD)).toEqual({
        ok: false,
        code: 'keystore_format',
      });
    },
  );
});

/** keytool of a JDK or JRE on this machine, when there is one. */
function findKeytool(): string | undefined {
  const exe = process.platform === 'win32' ? 'keytool.exe' : 'keytool';
  const candidates = [exe];
  if (process.env.JAVA_HOME) candidates.unshift(path.join(process.env.JAVA_HOME, 'bin', exe));
  if (process.platform === 'win32') {
    const java = path.join(process.env.ProgramFiles ?? 'C:\\Program Files', 'Java');
    try {
      for (const dir of fs.readdirSync(java)) candidates.push(path.join(java, dir, 'bin', exe));
    } catch {
      // No Java folder.
    }
  }
  return candidates.find((candidate) => {
    try {
      return spawnSync(candidate, ['-help'], { timeout: 20_000 }).error === undefined;
    } catch {
      return false;
    }
  });
}
const keytool = findKeytool();

describe.skipIf(keytool === undefined)('against stores written by keytool', () => {
  const run = (file: string, type: string, ...args: string[]) => {
    const done = spawnSync(
      keytool as string,
      [...args, '-keystore', file, '-storetype', type, '-storepass', PASSWORD],
      { timeout: 60_000, encoding: 'utf8' },
    );
    if (done.status !== 0) throw new Error(`keytool ${args[0] ?? ''} failed`);
  };
  it.each(['JKS', 'JCEKS', 'PKCS12'])(
    '%s: the same aliases and fingerprints, the key entry counted',
    (type) => {
      const file = path.join(root, `keytool-${type}.store`);
      const exported = path.join(root, `keytool-${type}.crt`);
      const key = ['-keypass', PASSWORD];
      run(
        file,
        type,
        '-genkeypair',
        '-alias',
        'engine',
        '-keyalg',
        'RSA',
        '-keysize',
        '2048',
        '-dname',
        'CN=engine.example.test,O=Fivo Test',
        '-validity',
        '30',
        ...(type === 'PKCS12' ? [] : key),
      );
      if (type === 'JCEKS') {
        run(
          file,
          type,
          '-genseckey',
          '-alias',
          'secret',
          '-keyalg',
          'AES',
          '-keysize',
          '128',
          ...key,
        );
      }
      fs.writeFileSync(exported, partner.der);
      run(file, type, '-importcert', '-noprompt', '-alias', 'partner', '-file', exported);
      const bytes = fs.readFileSync(file);
      const read = readStore(bytes, PASSWORD);
      expect(read.ok).toBe(true);
      if (!read.ok) return;
      expect(read.privateKeyEntries).toBe(1);
      const rows = read.entries.map((e) => [e.alias, e.hasPrivateKey]).sort();
      expect(rows).toEqual([
        ['engine', true],
        ['partner', false],
      ]);
      expect(read.entries.find((e) => e.alias === 'partner')?.der.equals(partner.der)).toBe(true);
      expect(readStore(bytes, 'FAKE-wrong-password')).toEqual({
        ok: false,
        code: 'integrity_check_failed',
      });
    },
    120_000,
  );
});

describe('mirth.properties', () => {
  it('reads keys, separators, comments, escapes and continuation', () => {
    const properties = parseProperties(
      [
        '# keystore',
        '! also a comment',
        'dir.appdata = appdata',
        'keystore.path = ${dir.appdata}/keystore.jks',
        'keystore.storepass=a\\=b\\\\c',
        'keystore.type:JCEKS',
        'long = one\\',
        '    two',
        'win = C\\:\\\\Program Files\\\\Mirth Connect',
        'empty',
      ].join('\r\n'),
    );
    expect(Object.fromEntries(properties)).toEqual({
      'dir.appdata': 'appdata',
      'keystore.path': '${dir.appdata}/keystore.jks',
      'keystore.storepass': 'a=b\\c',
      'keystore.type': 'JCEKS',
      long: 'onetwo',
      win: 'C:\\Program Files\\Mirth Connect',
      empty: '',
    });
  });
});

describe('the host scan', () => {
  let n = 0;
  /** A made-up engine home: conf/mirth.properties and whatever files the test adds. */
  const home = (properties: string | undefined, files: Record<string, Buffer> = {}) => {
    const dir = path.join(root, `home-${++n}`);
    fs.mkdirSync(path.join(dir, 'conf'), { recursive: true });
    if (properties !== undefined) {
      fs.writeFileSync(path.join(dir, 'conf', 'mirth.properties'), properties);
    }
    for (const [name, bytes] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
      fs.writeFileSync(path.join(dir, name), bytes);
    }
    return dir;
  };
  const PROPERTIES = [
    'dir.appdata = appdata',
    'keystore.path = ${dir.appdata}/keystore.jks',
    `keystore.storepass = ${PASSWORD}`,
    'keystore.keypass = FAKE-cc3b-keypass',
    'keystore.type = JCEKS',
  ].join('\n');
  const keystore = () =>
    makeJavaStore('jceks', PASSWORD, [{ kind: 'secret', alias: 'encryption' }, ...entries]);
  const cacerts = () =>
    makeJavaStore('jks', 'changeit', [{ kind: 'trusted', alias: 'publicca', der: ca.der }]);

  it('a relative keystore.path resolves against the home; the bundled JRE gives the trust store', () => {
    const dir = home(PROPERTIES, {
      'appdata/keystore.jks': keystore(),
      'jre/lib/security/cacerts': cacerts(),
    });
    const scan = scanKeystores({ enabled: true, homes: [path.join(root, 'missing'), dir] });
    expect(scan.keystore).toMatchObject({ state: 'ok', code: null, privateKeyEntries: 1 });
    // One row per certificate: the root is in the chain and on its own.
    expect(scan.keystore.certificates.map((c) => [c.alias, c.hasPrivateKey])).toEqual([
      ['partner', false],
      ['mirthconnect', true],
      ['mirthconnect', false],
    ]);
    expect(scan.keystore.certificates[1]?.fields).toMatchObject({
      fingerprint_sha256: sha256(leaf.der),
      subject: 'CN=engine.example.test,O=Fivo Test',
    });
    expect(scan.truststore).toMatchObject({ state: 'ok', code: null, privateKeyEntries: 0 });
    expect(scan.truststore.certificates.map((c) => c.alias)).toEqual(['publicca']);
    const text = JSON.stringify(scan);
    for (const planted of [PASSWORD, 'FAKE-cc3b-keypass', 'PRIVATE KEY', 'BEGIN']) {
      expect(text).not.toContain(planted);
    }
  });

  it('an absolute path and a PKCS12 store read too; the type defaults to JCEKS', () => {
    const file = path.join(root, 'absolute.p12');
    fs.writeFileSync(file, makePkcs12(PASSWORD, leaf.keyPem, [leaf.pem], 'engine'));
    const dir = home(
      `keystore.path = ${file.replaceAll('\\', '/')}\nkeystore.storepass = ${PASSWORD}\nkeystore.type = PKCS12\n`,
    );
    const scan = scanKeystores({ enabled: true, homes: [dir] });
    expect(scan.keystore).toMatchObject({ state: 'ok', privateKeyEntries: 1 });
    expect(scan.keystore.certificates.map((c) => [c.alias, c.hasPrivateKey])).toEqual([
      ['engine', true],
    ]);
    const untyped = home(`keystore.path = k\nkeystore.storepass = ${PASSWORD}\n`, {
      k: keystore(),
    });
    expect(scanKeystores({ enabled: true, homes: [untyped] }).keystore.state).toBe('ok');
  });

  it('no mirth.properties is unavailable; the switch off is off and reads nothing', () => {
    const empty = home(undefined, { 'appdata/keystore.jks': keystore() });
    for (const homes of [[], [empty], [path.join(root, 'nowhere')]]) {
      expect(scanKeystores({ enabled: true, homes, javaHome: empty })).toEqual({
        keystore: {
          state: 'unavailable',
          code: 'no_properties',
          certificates: [],
          privateKeyEntries: 0,
          unparsed: 0,
        },
        truststore: {
          state: 'unavailable',
          code: 'no_properties',
          certificates: [],
          privateKeyEntries: 0,
          unparsed: 0,
        },
      });
    }
    const dir = home(PROPERTIES, { 'appdata/keystore.jks': keystore() });
    const off = scanKeystores({ enabled: false, homes: [dir] });
    expect(
      [off.keystore, off.truststore].map((s) => [s.state, s.code, s.certificates.length]),
    ).toEqual([
      ['off', null, 0],
      ['off', null, 0],
    ]);
  });

  it('each failure is a state and a fixed code', () => {
    const scanOf = (properties: string, files: Record<string, Buffer> = {}, max?: number) => {
      const scan = scanKeystores({
        enabled: true,
        homes: [home(properties, files)],
        ...(max === undefined ? {} : { maxBytes: max }),
      });
      expect(JSON.stringify(scan)).not.toContain('FAKE');
      return [scan.keystore.state, scan.keystore.code];
    };
    const store = { 'appdata/keystore.jks': keystore() };
    expect(scanOf(PROPERTIES.replace(PASSWORD, 'FAKE-wrong-password'), store)).toEqual([
      'failed',
      'integrity_check_failed',
    ]);
    expect(scanOf(PROPERTIES, store, 64)).toEqual(['failed', 'keystore_too_large']);
    expect(scanOf(PROPERTIES, { 'appdata/keystore.jks': Buffer.from('FAKE-not-a-store') })).toEqual(
      ['failed', 'keystore_format'],
    );
    expect(scanOf(PROPERTIES.replace('JCEKS', 'BCFKS'), store)).toEqual([
      'failed',
      'keystore_type_unsupported',
    ]);
    expect(scanOf(PROPERTIES)).toEqual(['unavailable', 'keystore_unreadable']);
    expect(scanOf('keystore.storepass = FAKE-x\n')).toEqual(['unavailable', 'no_keystore_path']);
    expect(scanOf('keystore.path = ${dir.unknown}/k\n')).toEqual([
      'unavailable',
      'no_keystore_path',
    ]);
  });

  it('the trust store: JAVA_HOME when the engine has no JRE folder, both layouts, fixed codes', () => {
    const dir = home(PROPERTIES, { 'appdata/keystore.jks': keystore() });
    const truststore = (javaHome?: string) => {
      const { state, code, certificates } = scanKeystores({
        enabled: true,
        homes: [dir],
        javaHome,
      }).truststore;
      return [state, code, certificates.length];
    };
    expect(truststore()).toEqual(['unavailable', 'no_java_home', 0]);
    expect(truststore(home(undefined))).toEqual(['unavailable', 'truststore_unreadable', 0]);
    expect(truststore(home(undefined, { 'lib/security/cacerts': cacerts() }))).toEqual([
      'ok',
      null,
      1,
    ]);
    expect(truststore(home(undefined, { 'jre/lib/security/cacerts': cacerts() }))).toEqual([
      'ok',
      null,
      1,
    ]);
    // A trust store whose password is not the default does not check.
    const changed = makeJavaStore('jks', 'FAKE-other', [
      { kind: 'trusted', alias: 'a', der: ca.der },
    ]);
    expect(truststore(home(undefined, { 'lib/security/cacerts': changed }))).toEqual([
      'failed',
      'integrity_check_failed',
      0,
    ]);
  });

  it('settings: on by default, off by the file or the environment, off when the file is not valid', () => {
    const state = new StateDir(path.join(root, `state-${++n}`));
    expect(readScanSettings(state, {})).toEqual({
      keystoreScan: true,
      tlsProbe: true,
      mirthHomes: new Map(),
      invalid: false,
    });
    expect(readScanSettings(state, { FIVO_GATEWAY_KEYSTORE_SCAN: '0' }).keystoreScan).toBe(false);
    // M13 CC2: the TLS probe has its own switch, in the environment and in the file.
    expect(readScanSettings(state, { FIVO_GATEWAY_TLS_PROBE: '0' })).toMatchObject({
      keystoreScan: true,
      tlsProbe: false,
    });
    state.write(SETTINGS_FILE, JSON.stringify({ tlsProbe: false }));
    expect(readScanSettings(state, {})).toMatchObject({ keystoreScan: true, tlsProbe: false });
    state.write(SETTINGS_FILE, 'not json');
    expect(readScanSettings(state, {}).tlsProbe).toBe(false);
    state.write(
      SETTINGS_FILE,
      JSON.stringify({ engines: { 'engine-1': { mirthHome: '/srv/mirth' } } }),
    );
    const set = readScanSettings(state, {});
    expect(set.keystoreScan).toBe(true);
    expect([...set.mirthHomes]).toEqual([['engine-1', '/srv/mirth']]);
    state.write(SETTINGS_FILE, JSON.stringify({ keystoreScan: false }));
    expect(readScanSettings(state, {}).keystoreScan).toBe(false);
    for (const bad of ['{ "keystoreScan": "no" }', '{ "keystorescan": false }', 'not json']) {
      state.write(SETTINGS_FILE, bad);
      expect(readScanSettings(state, {})).toMatchObject({ keystoreScan: false, invalid: true });
    }
  });

  it('the default folders belong to an engine on this machine only', () => {
    const none = () => [];
    expect(defaultMirthHomes('win32', { ProgramFiles: 'D:\\Programs' }, none)).toEqual([
      'D:\\Programs\\Mirth Connect',
      'C:\\Mirth Connect',
    ]);
    expect(defaultMirthHomes('linux', {})).toEqual([
      '/opt/mirthconnect',
      '/usr/local/mirthconnect',
      '/opt/connect',
    ]);
    expect(isThisHost('https://127.0.0.1:8443')).toBe(true);
    expect(isThisHost('https://localhost:8443')).toBe(true);
    expect(isThisHost(`https://${os.hostname()}:8443`)).toBe(true);
    expect(isThisHost('https://engine.example.test:8443')).toBe(false);
    expect(isThisHost('https://192.0.2.10')).toBe(false);
  });

  it('Windows: every program folder, the drive root and the folders beside them', () => {
    const env = {
      ProgramFiles: 'C:\\Program Files',
      ProgramW6432: 'C:\\Program Files',
      'ProgramFiles(x86)': 'C:\\Program Files (x86)',
      SystemDrive: 'C:',
    };
    const listed: string[] = [];
    const list = (folder: string): string[] => {
      listed.push(folder);
      return folder === 'C:\\Program Files'
        ? ['Mirth Connect', 'mirth connect 4.5.2', 'Mirth Connect Administrator Launcher', 'Other']
        : folder === 'C:\\'
          ? ['Mirth Connect Old', 'Users']
          : [];
    };
    expect(defaultMirthHomes('win32', env, list)).toEqual([
      'C:\\Program Files\\Mirth Connect',
      'C:\\Program Files (x86)\\Mirth Connect',
      'C:\\Mirth Connect',
      'C:\\Program Files\\Mirth Connect Administrator Launcher',
      'C:\\Program Files\\mirth connect 4.5.2',
      'C:\\Mirth Connect Old',
    ]);
    expect(listed).toEqual(['C:\\Program Files', 'C:\\Program Files (x86)', 'C:\\']);
    // No environment at all (a service with a bare one): the 64-bit default and the root.
    expect(defaultMirthHomes('win32', {}, () => [])).toEqual([
      'C:\\Program Files\\Mirth Connect',
      'C:\\Mirth Connect',
    ]);
    // The list is capped, whatever the disk holds.
    const many = Array.from(
      { length: 40 },
      (_, i) => `Mirth Connect ${String(i).padStart(2, '0')}`,
    );
    expect(defaultMirthHomes('win32', env, () => many)).toHaveLength(MIRTH_HOMES_MAX);
    // A folder that cannot be listed gives its fixed names only.
    expect(defaultMirthHomes('win32', { ProgramFiles: path.join(root, 'no-such') })).toContain(
      path.win32.join(path.join(root, 'no-such'), 'Mirth Connect'),
    );
  });

  it('an engine named by another name of this machine is on this machine', async () => {
    const own = Object.values(os.networkInterfaces())
      .flat()
      .map((entry) => entry?.address)
      .find((address): address is string => typeof address === 'string');
    const asked: string[] = [];
    const lookup = (addresses: string[]) => (host: string) => {
      asked.push(host);
      return Promise.resolve(addresses.map((address) => ({ address })));
    };
    const url = 'https://engine.example.test:8443';
    // The full name of this machine, an alias, a hosts-file entry: the name resolves here.
    expect(await placeOfEngine(url, lookup(['127.0.0.1']))).toBe('this_machine');
    expect(await placeOfEngine(url, lookup(['::ffff:127.0.0.1']))).toBe('this_machine');
    if (own !== undefined) {
      expect(await placeOfEngine('https://ENGINE.example.test:8443', lookup([own]))).toBe(
        'this_machine',
      );
      // One address here and one elsewhere: not this machine's alone, and not known elsewhere.
      expect(await placeOfEngine(url, lookup([own, '192.0.2.10']))).toBe('unknown');
    }
    expect(asked.every((host) => host === 'engine.example.test')).toBe(true);
    // What isThisHost knows needs no lookup.
    const never = () => Promise.reject(new Error('no lookup expected'));
    expect(await placeOfEngine('https://127.0.0.1:8443', never)).toBe('this_machine');
    expect(await placeOfEngine('https://[::ffff:127.0.0.1]:8443', never)).toBe('this_machine');
    expect(portOf('https://engine.example.test:8444')).toBe('8444');
    expect(portOf('https://engine.example.test')).toBe('443');
    expect(portOf('not a url')).toBeUndefined();
  });

  it('another machine only when it is known: a foreign address, or a name that gives one', async () => {
    const lookup = (addresses: string[]) => () =>
      Promise.resolve(addresses.map((address) => ({ address })));
    const url = 'https://engine.example.test';
    expect(await placeOfEngine(url, lookup(['192.0.2.10']))).toBe('another_machine');
    expect(await placeOfEngine('https://192.0.2.10:8443', lookup(['127.0.0.1']))).toBe(
      'another_machine',
    );
    // Not resolved, no address, too late, no address at all: not known to be elsewhere.
    for (const answer of [
      () => Promise.reject(new Error('ENOTFOUND')),
      lookup([]),
      lookup(['0.0.0.0']),
      () => new Promise<never>(() => undefined),
    ]) {
      expect(await placeOfEngine(url, answer, 20)).toBe('unknown');
    }
    expect(await placeOfEngine('not a url', lookup(['192.0.2.10']))).toBe('unknown');
  });

  it('a home that refuses the look is properties_unreadable, a missing file is not', () => {
    const refusing = (code: string, which: (file: string) => boolean): ScanFiles => ({
      size: (file) => {
        if (which(file)) throw Object.assign(new Error(`${code}: ${file}`), { code });
        return fs.statSync(file).size;
      },
      read: (file) => fs.readFileSync(file),
    });
    const mine = home(`${PROPERTIES}\nhttps.port = 8444`, { 'appdata/keystore.jks': keystore() });
    const locked = home(PROPERTIES, {});
    const missing = path.join(root, 'missing');
    const misses: [number, number][] = [];
    const scan = (homes: string[], files: ScanFiles, httpsPort: string | undefined = '8444') =>
      scanKeystores({
        enabled: true,
        homes,
        httpsPort,
        files,
        onNoProperties: (found, refused) => misses.push([found, refused]),
      });
    const codes = ({ keystore: k, truststore: t }: HostScan) =>
      `${k.state} ${k.code}, ${t.state} ${t.code}`;
    const refused = 'unavailable properties_unreadable, unavailable properties_unreadable';
    const isLocked = (file: string) => file.startsWith(locked);
    for (const code of ['EACCES', 'EPERM']) {
      expect(codes(scan([missing, locked], refusing(code, isLocked)))).toEqual(refused);
    }
    // The file can be looked at and not opened.
    expect(
      codes(
        scan([locked], {
          size: () => 10,
          read: () => {
            throw Object.assign(new Error('EACCES'), { code: 'EACCES' });
          },
        }),
      ),
    ).toEqual(refused);
    // A home of settings.json (no port) that refuses, and one that only has no file.
    expect(codes(scan([locked], refusing('EACCES', isLocked), undefined))).toEqual(refused);
    expect(misses.splice(0)).toEqual([
      [0, 1],
      [0, 1],
      [0, 1],
      [0, 1],
    ]);
    const nothing = 'unavailable no_properties, unavailable no_properties';
    expect(codes(scan([missing], refusing('EACCES', isLocked), undefined))).toEqual(nothing);
    // Another fault of the read is no refusal.
    expect(codes(scan([locked], refusing('EBUSY', isLocked)))).toEqual(nothing);
    expect(misses.splice(0)).toEqual([
      [0, 0],
      [0, 0],
    ]);
    // A readable home on the engine's port wins over a refused one, whatever the order.
    for (const homes of [
      [locked, mine],
      [mine, locked],
    ]) {
      expect(scan(homes, refusing('EACCES', isLocked)).keystore).toMatchObject({
        state: 'ok',
        code: null,
      });
    }
    expect(misses).toEqual([]);
    // A readable home on another port is another engine's: the refused one may be this one's.
    expect(codes(scan([mine, locked], refusing('EACCES', isLocked), '9443'))).toEqual(refused);
  });

  it('an engine known to be on another machine has a code of its own, for both stores', () => {
    const scan = scanKeystores({ enabled: true, homes: [], anotherMachine: true });
    expect(`${scan.keystore.code}, ${scan.truststore.code}`).toBe(
      'engine_on_another_machine, engine_on_another_machine',
    );
    expect([scan.keystore.state, scan.truststore.state]).toEqual(['unavailable', 'unavailable']);
    expect(scanKeystores({ enabled: true, homes: [], anotherMachine: false }).keystore.code).toBe(
      'no_properties',
    );
    expect(
      scanKeystores({ enabled: false, homes: [], anotherMachine: true }).keystore,
    ).toMatchObject({ state: 'off', code: null });
  });

  it('the log line of a miss names the folders tried and why, and nothing else', () => {
    const homes = ['C:\\Program Files\\Mirth Connect', 'C:\\Mirth Connect'];
    const line = (over: Partial<Parameters<typeof noPropertiesLog>[0]>) =>
      noPropertiesLog({
        homeSetting: false,
        engineKnown: true,
        place: 'this_machine',
        homes,
        found: 0,
        refused: 0,
        ...over,
      });
    expect(line({})).toEqual({
      reason: 'no_default_home_has_properties',
      home_from: 'defaults',
      tried_count: 2,
      tried: 'C:\\Program Files\\Mirth Connect | C:\\Mirth Connect',
      with_properties: 0,
      refused: 0,
    });
    // The file is there and may not be read: said as that, not as a folder without the file.
    expect(line({ refused: 1 })).toMatchObject({ reason: 'properties_not_readable', refused: 1 });
    expect(line({ refused: 1, homeSetting: true }).reason).toBe('properties_not_readable');
    expect(line({ place: 'unknown', homes: [] }).reason).toBe('engine_address_not_resolved');
    expect(line({ found: 2 }).reason).toBe('no_home_on_the_engine_port');
    expect(line({ found: 1 }).reason).toBe('no_home_on_the_engine_port');
    expect(line({ place: 'another_machine', homes: [] })).toMatchObject({
      reason: 'engine_not_on_this_host',
      tried_count: 0,
      tried: '',
    });
    expect(line({ engineKnown: false, place: 'unknown', homes: [] }).reason).toBe('engine_unknown');
    expect(line({ homeSetting: true, homes: ['D:\\Engine'] })).toMatchObject({
      reason: 'home_setting_has_no_properties',
      home_from: 'settings',
      tried: 'D:\\Engine',
    });
    const long = line({ homes: Array<string>(40).fill(`C:\\${'x'.repeat(200)}`) });
    expect(String(long.tried)).toHaveLength(2000);
  });

  it('two engines on one host: the home on the engine port is taken, and none on a guess', () => {
    const second = makeCert({ cn: 'second.example.test' });
    const other = makeJavaStore('jceks', PASSWORD, [
      { kind: 'trusted', alias: 'second', der: second.der },
    ]);
    const old = home(`${PROPERTIES}\nhttps.port = 8443`, { 'appdata/keystore.jks': other });
    const mine = home(`${PROPERTIES}\nport.base = 84\nhttps.port = \${port.base}44`, {
      'appdata/keystore.jks': keystore(),
    });
    const misses: number[] = [];
    const scan = (httpsPort: string | undefined, homes: string[]) =>
      scanKeystores({
        enabled: true,
        homes,
        httpsPort,
        onNoProperties: (found) => misses.push(found),
      });
    const aliases = (result: HostScan) => result.keystore.certificates.map((c) => c.alias);
    expect(aliases(scan('8444', [old, mine]))).not.toContain('second');
    expect(scan('8444', [old, mine]).keystore.state).toBe('ok');
    expect(aliases(scan('8443', [old, mine]))).toEqual(['second']);
    // No https.port in the file is the engine's default, 8443.
    const plain = home(PROPERTIES, { 'appdata/keystore.jks': other });
    expect(aliases(scan('8443', [mine, plain]))).toEqual(['second']);
    expect(misses).toEqual([]);
    // Neither is on the engine's port: no keystore is read, and the miss says two were found.
    expect(scan('9443', [old, mine]).keystore).toMatchObject({
      state: 'unavailable',
      code: 'no_properties',
    });
    expect(misses).toEqual([2]);
    // One home found, on another port: it is another engine's, and is not read either.
    expect(scan('9443', [path.join(root, 'missing'), old]).keystore.code).toBe('no_properties');
    expect(misses).toEqual([2, 1]);
    // With no port (a home from the settings file) the first home found is taken.
    expect(aliases(scan(undefined, [old, mine]))).toEqual(['second']);
    // Nothing found: the miss says so.
    expect(scan('8443', [path.join(root, 'missing')]).keystore.code).toBe('no_properties');
    expect(misses).toEqual([2, 1, 0]);
  });

  it('the pass sends keystore metadata only: no password, key or PEM in a frame or a log line', async () => {
    const dir = home(PROPERTIES, {
      'appdata/keystore.jks': keystore(),
      'jre/lib/security/cacerts': cacerts(),
    });
    const frames: Payload<'certificates'>[] = [];
    const logs: string[] = [];
    const write = (event: string, fields?: unknown) => logs.push(JSON.stringify({ event, fields }));
    const run = async (enabled: boolean, homes: string[]) => {
      frames.length = 0;
      const sync = new CertificateSync({
        send: async (frame) => {
          frames.push(frame);
          return true;
        },
        now: () => 1_000_000,
        log: { info: write, warn: write, error: write } as unknown as Logger,
        scan: async () => scanKeystores({ enabled, homes }),
      });
      const session = { call: async () => ({ status: 404, body: '' }) } as unknown as EngineSession;
      await sync.run('engine-1', session, []);
      const text = frames.map((frame) => frame.data).join('');
      // The strict schema is what the hub stores from: only its named fields exist.
      expect(certificatePassSchema.safeParse(JSON.parse(text)).success).toBe(true);
      return joinCertificates(frames.map((frame) => frame.data));
    };

    const pass = await run(true, [dir]);
    expect(pass).toMatchObject({
      complete: true,
      plugin: 'not_installed',
      keystore_scan: 'ok',
      keystore_scan_code: null,
      truststore_scan: 'ok',
      truststore_scan_code: null,
      private_key_entries: 1,
      unparsed: 0,
    });
    expect(
      pass?.certificates.map((c) => [c.source, c.ownership, c.alias, c.has_private_key]),
    ).toEqual([
      ['engine_keystore', 'own', 'partner', false],
      ['engine_keystore', 'own', 'mirthconnect', true],
      ['engine_keystore', 'own', 'mirthconnect', false],
      ['java_truststore', 'partner', 'publicca', false],
    ]);

    const wrong = home(PROPERTIES.replace(PASSWORD, 'FAKE-wrong-password'), {
      'appdata/keystore.jks': keystore(),
    });
    expect(await run(true, [wrong])).toMatchObject({
      complete: false,
      keystore_scan: 'failed',
      keystore_scan_code: 'integrity_check_failed',
      certificates: [],
    });
    expect(await run(false, [dir])).toMatchObject({
      complete: true,
      keystore_scan: 'off',
      truststore_scan: 'off',
      certificates: [],
    });
    expect(await run(true, [])).toMatchObject({
      complete: true,
      keystore_scan: 'unavailable',
      keystore_scan_code: 'no_properties',
    });

    const everything = JSON.stringify(frames) + logs.join('\n');
    expect(logs.length).toBeGreaterThan(0);
    for (const planted of [
      PASSWORD,
      'FAKE-wrong-password',
      'FAKE-cc3b-keypass',
      'PRIVATE KEY',
      'BEGIN CERTIFICATE',
      leaf.pem.split('\n')[1] as string,
      leaf.keyPem.split('\n')[1] as string,
      plantedKey.toString('base64').slice(0, 40),
      dir,
    ]) {
      expect(everything).not.toContain(planted);
    }
  });
});
