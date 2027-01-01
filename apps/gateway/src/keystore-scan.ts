/**
 * The keystore scan of the engine's host (M13 CC3b, docs/design/m13-compliance-evidence.md):
 * local file reads, no engine call. It finds `conf/mirth.properties` in the engine's home
 * folder, reads the keystore the file names and the trust store of the JRE the engine runs
 * on, and gives back certificate metadata and counts.
 *
 * Property names are those of Mirth Connect 4.5.2 (`server/conf/mirth.properties` and
 * `DefaultConfigurationController`): `keystore.path`, `keystore.storepass`, `keystore.type`
 * (JCEKS when absent). `keystore.keypass` is never read: no key is opened.
 *
 * The store password lives in local variables of one scan. Nothing here logs, and every
 * outcome is a state and a fixed code: never a path, a property value or an error text.
 * (The gateway writes one line to its own local log when no `mirth.properties` was found,
 * naming the folders tried: folder names only, never a file's content.)
 */
import dns from 'node:dns';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { certificateFields } from '@fivo/engine-connector';
import type { KeystoreScanCode } from '@fivo/protocol';
import { z } from 'zod';
import { noScan } from './certificates';
import type { HostScan, StoreScan } from './certificates';
import { readStore } from './keystore';
import type { LogFields } from './log';
import type { StateDir } from './state';

/** The largest keystore or trust store read; a larger one is `keystore_too_large`. */
export const KEYSTORE_MAX_BYTES = 8 * 1024 * 1024;
const PROPERTIES_MAX_BYTES = 1024 * 1024;
/** The password every JRE ships its trust store with. Public, not a secret. */
const TRUSTSTORE_DEFAULT_PASSWORD = 'changeit';
const SUPPORTED_TYPES = new Set(['JKS', 'JCEKS', 'PKCS12']);

/** The gateway's own settings file in the state folder. Local: Fivo never sends or reads it. */
export const SETTINGS_FILE = 'settings.json';
const settingsSchema = z.strictObject({
  /** Off: no keystore or trust store is read; both stores report `off`. */
  keystoreScan: z.boolean().optional(),
  /** Off: no TLS handshake probe is made (M13 CC2). */
  tlsProbe: z.boolean().optional(),
  engines: z
    .record(
      z.string().max(128),
      z.strictObject({ mirthHome: z.string().min(1).max(1024).optional() }),
    )
    .optional(),
});
export interface ScanSettings {
  keystoreScan: boolean;
  /** M13 CC2: the TLS handshake probe. On by default, off like the keystore scan. */
  tlsProbe: boolean;
  /** Engine id to the home folder of that engine on this host. */
  mirthHomes: ReadonlyMap<string, string>;
  /** The settings file is there but is not valid: the scan stays off. */
  invalid: boolean;
}

/**
 * Read at every scan, so a change needs no restart. The switch is on by default;
 * `FIVO_GATEWAY_KEYSTORE_SCAN=0` or `"keystoreScan": false` turns it off. A settings file
 * that does not check turns it off too: a mistyped "off" must not read a keystore. The TLS
 * probe has the same kind of switch: `FIVO_GATEWAY_TLS_PROBE=0` or `"tlsProbe": false`.
 */
export function readScanSettings(
  state: StateDir,
  env: Record<string, string | undefined> = process.env,
): ScanSettings {
  const envOff = ['0', 'false', 'off'].includes((env.FIVO_GATEWAY_KEYSTORE_SCAN ?? '').trim());
  const probeOff = ['0', 'false', 'off'].includes((env.FIVO_GATEWAY_TLS_PROBE ?? '').trim());
  const text = state.read(SETTINGS_FILE);
  if (text === undefined) {
    return { keystoreScan: !envOff, tlsProbe: !probeOff, mirthHomes: new Map(), invalid: false };
  }
  let body: unknown;
  try {
    body = JSON.parse(text.replace(/^\uFEFF/, ''));
  } catch {
    body = undefined;
  }
  const parsed = settingsSchema.safeParse(body);
  if (!parsed.success) {
    return { keystoreScan: false, tlsProbe: false, mirthHomes: new Map(), invalid: true };
  }
  const homes = new Map<string, string>();
  for (const [id, engine] of Object.entries(parsed.data.engines ?? {})) {
    if (engine.mirthHome !== undefined) homes.set(id, engine.mirthHome);
  }
  return {
    keystoreScan: !envOff && parsed.data.keystoreScan !== false,
    tlsProbe: !probeOff && parsed.data.tlsProbe !== false,
    mirthHomes: homes,
    invalid: false,
  };
}

/** The most install folders tried on one host: a folder list is short, whatever a disk holds. */
export const MIRTH_HOMES_MAX = 16;
const WINDOWS_HOME = 'Mirth Connect';

const folderNames = (folder: string): string[] => {
  try {
    return fs
      .readdirSync(folder, { withFileTypes: true })
      .filter((entry) => entry.isDirectory())
      .map((entry) => entry.name);
  } catch {
    return [];
  }
};

/**
 * Where the installers and the container image put the engine. On Windows: `Mirth Connect`
 * under each program folder the machine has (`%ProgramFiles%`, `%ProgramW6432%` and
 * `%ProgramFiles(x86)%`: a 32-bit engine, or a gateway that runs as a 32-bit process, has
 * another one than the 64-bit default) and at the root of the system drive, then every
 * folder beside those whose name starts with `Mirth Connect` (a second engine installed
 * side by side, such as `Mirth Connect 4.5.2`). Folder names are read; no file is opened.
 */
export function defaultMirthHomes(
  platform: NodeJS.Platform = process.platform,
  env: Record<string, string | undefined> = process.env,
  list: (folder: string) => string[] = folderNames,
): string[] {
  if (platform !== 'win32') return ['/opt/mirthconnect', '/usr/local/mirthconnect', '/opt/connect'];
  const set = (value: string | undefined): string | undefined =>
    value !== undefined && value.trim() !== '' ? value.trim() : undefined;
  const drive = /^[A-Za-z]:$/.test(set(env.SystemDrive) ?? '')
    ? (env.SystemDrive as string).trim()
    : 'C:';
  const roots = [
    set(env.ProgramFiles) ?? `${drive}\\Program Files`,
    set(env.ProgramW6432),
    set(env['ProgramFiles(x86)']),
    `${drive}\\`,
  ];
  const homes: string[] = [];
  const seen = new Set<string>();
  const add = (root: string, name: string): void => {
    const home = path.win32.join(root, name);
    if (seen.has(home.toLowerCase()) || homes.length >= MIRTH_HOMES_MAX) return;
    seen.add(home.toLowerCase());
    homes.push(home);
  };
  const used = roots.filter(
    (root, at): root is string =>
      root !== undefined &&
      roots.findIndex((other) => other?.toLowerCase() === root.toLowerCase()) === at,
  );
  for (const root of used) add(root, WINDOWS_HOME);
  for (const root of used) {
    const beside = list(root)
      .filter((name) => name.toLowerCase().startsWith(WINDOWS_HOME.toLowerCase()))
      .sort();
    for (const name of beside) add(root, name);
  }
  return homes;
}

const hostOf = (baseUrl: string): string | undefined => {
  try {
    return new URL(baseUrl).hostname.toLowerCase().replace(/^\[|\]$/g, '');
  } catch {
    return undefined;
  }
};
const isLoopback = (address: string): boolean =>
  address === '::1' || /^127(\.\d{1,3}){3}$/.test(address);
const ownAddresses = (): Set<string> => {
  const own = new Set<string>();
  for (const addresses of Object.values(os.networkInterfaces())) {
    for (const entry of addresses ?? []) own.add(entry.address.toLowerCase());
  }
  return own;
};

/** Whether an engine's address is this machine: only then are the default folders its own. */
export function isThisHost(baseUrl: string): boolean {
  const host = hostOf(baseUrl);
  if (host === undefined) return false;
  if (host === 'localhost' || isLoopback(host)) return true;
  if (host === os.hostname().toLowerCase()) return true;
  return ownAddresses().has(host);
}

/**
 * Where an engine runs, as far as its address says. `unknown`: no address, or a name that did
 * not resolve (in time), or one that gives both an address of this machine and another.
 */
export type EnginePlace = 'this_machine' | 'another_machine' | 'unknown';

export type HostLookup = (host: string) => Promise<readonly { address: string }[]>;
const systemLookup: HostLookup = (host) => dns.promises.lookup(host, { all: true });
const LOOKUP_TIMEOUT_MS = 3000;

/**
 * An address in the form `os.networkInterfaces` gives: no zone, and an IPv4 address that is
 * written as IPv6 (`::ffff:7f00:1`) as IPv4.
 */
const plainAddress = (address: string): string => {
  const text = address.toLowerCase().replace(/%.*$/, '');
  const dotted = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(text);
  if (dotted) return dotted[1] as string;
  const hex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(text);
  if (!hex) return text;
  const [high, low] = [
    Number.parseInt(hex[1] as string, 16),
    Number.parseInt(hex[2] as string, 16),
  ];
  return [high >> 8, high & 255, low >> 8, low & 255].join('.');
};

/** Where addresses are: all here, all elsewhere, or not to be told. */
function placeOf(addresses: readonly string[]): EnginePlace {
  const own = ownAddresses();
  // `0.0.0.0` and `::` name no machine.
  const plain = addresses.map(plainAddress);
  if (plain.length === 0 || plain.some((a) => a === '0.0.0.0' || a === '::')) return 'unknown';
  const here = plain.filter((address) => isLoopback(address) || own.has(address)).length;
  return here === plain.length ? 'this_machine' : here === 0 ? 'another_machine' : 'unknown';
}

/**
 * `isThisHost`, and for a name it does not know: where the name resolves to, as this machine
 * resolves it (DNS and the hosts file). Every address a loopback address or one of this
 * machine's interfaces is this machine: that covers the full name of a machine whose own name
 * is the short one, an alias and a hosts-file entry. No address of this machine is another
 * machine. A name that does not resolve, or not in time, is `unknown`: it is not known to be
 * elsewhere. Only an address is compared; nothing is connected to.
 */
export async function placeOfEngine(
  baseUrl: string,
  lookup: HostLookup = systemLookup,
  timeoutMs = LOOKUP_TIMEOUT_MS,
): Promise<EnginePlace> {
  if (isThisHost(baseUrl)) return 'this_machine';
  const host = hostOf(baseUrl);
  if (host === undefined || host === '') return 'unknown';
  // An address: there is no name to look up.
  if (net.isIP(host) !== 0) return placeOf([host]);
  let timer: NodeJS.Timeout | undefined;
  try {
    const found = await Promise.race([
      lookup(host),
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => reject(new Error('timeout')), timeoutMs);
      }),
    ]);
    return placeOf(found.map(({ address }) => address));
  } catch {
    return 'unknown';
  } finally {
    clearTimeout(timer);
  }
}

/** The port of an engine's address as text (`443` when the address names none). */
export function portOf(baseUrl: string): string | undefined {
  try {
    const url = new URL(baseUrl);
    return url.port !== '' ? url.port : url.protocol === 'https:' ? '443' : undefined;
  } catch {
    return undefined;
  }
}

/**
 * A Java properties file as a map: comments, `=`, `:` or blank as the separator, line
 * continuation and backslash escapes.
 */
export function parseProperties(text: string): Map<string, string> {
  const out = new Map<string, string>();
  const lines = text.split(/\r\n|\r|\n/);
  for (let i = 0; i < lines.length; i++) {
    let line = (lines[i] as string).replace(/^[ \t\f]+/, '');
    if (line === '' || line.startsWith('#') || line.startsWith('!')) continue;
    while (/(?:^|[^\\])(?:\\\\)*\\$/.test(line) && i + 1 < lines.length) {
      line = line.slice(0, -1) + (lines[++i] as string).replace(/^[ \t\f]+/, '');
    }
    let at = 0;
    while (at < line.length && !/[=: \t\f]/.test(line[at] as string)) {
      at += line[at] === '\\' ? 2 : 1;
    }
    const key = unescapeProperty(line.slice(0, at));
    const rest = line.slice(at).replace(/^[ \t\f]*[=:]?[ \t\f]*/, '');
    out.set(key, unescapeProperty(rest));
  }
  return out;
}
const ESCAPES: Record<string, string> = { t: '\t', n: '\n', r: '\r', f: '\f' };
const unescapeProperty = (text: string): string =>
  text.replace(/\\(u[0-9a-fA-F]{4}|[\s\S])/g, (_match, escaped: string) =>
    escaped.length === 5
      ? String.fromCharCode(Number.parseInt(escaped.slice(1), 16))
      : (ESCAPES[escaped] ?? escaped),
  );

/** `${name}` from the same file, as the engine's configuration library does. */
function interpolate(value: string, properties: ReadonlyMap<string, string>): string | undefined {
  let text = value;
  for (let depth = 0; depth < 8 && text.includes('${'); depth++) {
    let missing = false;
    text = text.replace(/\$\{([^${}]+)\}/g, (_match, name: string) => {
      const found = properties.get(name);
      if (found === undefined) missing = true;
      return found ?? '';
    });
    if (missing) return undefined;
  }
  return text.includes('${') ? undefined : text;
}

/** The two file calls of a scan. A seam for tests: root and Windows refuse no read by mode. */
export interface ScanFiles {
  size: (file: string) => number;
  read: (file: string) => Buffer;
}
const localFiles: ScanFiles = {
  size: (file) => fs.statSync(file).size,
  read: (file) => fs.readFileSync(file),
};
type FileRead = { bytes: Buffer } | { code: 'missing' | 'refused' | 'too_large' };
function readCapped(file: string, max: number, files: ScanFiles): FileRead {
  try {
    if (files.size(file) > max) return { code: 'too_large' };
    const bytes = files.read(file);
    return bytes.length > max ? { code: 'too_large' } : { bytes };
  } catch (error) {
    // Only the system's own word for "you may not" counts as refused; the error goes nowhere.
    const code = (error as NodeJS.ErrnoException | undefined)?.code;
    return { code: code === 'EACCES' || code === 'EPERM' ? 'refused' : 'missing' };
  }
}

/** One store file as metadata. The password is used for the integrity check and dropped. */
function scanStore(
  file: string,
  password: string | undefined,
  unreadable: KeystoreScanCode,
  maxBytes: number,
): StoreScan {
  const read = readCapped(file, maxBytes, localFiles);
  if ('code' in read) {
    return read.code === 'too_large'
      ? noScan('failed', 'keystore_too_large')
      : noScan('unavailable', unreadable);
  }
  const store = readStore(read.bytes, password);
  if (!store.ok) return noScan('failed', store.code);
  const scan: StoreScan = { ...noScan('ok'), privateKeyEntries: store.privateKeyEntries };
  const seen = new Map<string, StoreScan['certificates'][number]>();
  for (const entry of store.entries) {
    const fields = certificateFields(entry.der);
    if (fields === undefined) {
      scan.unparsed++;
      continue;
    }
    // One row per certificate: the same one under two aliases keeps the first alias.
    const known = seen.get(fields.fingerprint_sha256);
    if (known !== undefined) {
      known.hasPrivateKey ||= entry.hasPrivateKey;
      continue;
    }
    const row = { alias: entry.alias.slice(0, 255), fields, hasPrivateKey: entry.hasPrivateKey };
    seen.set(fields.fingerprint_sha256, row);
    scan.certificates.push(row);
  }
  return scan;
}

export interface KeystoreScanOptions {
  /** The `keystoreScan` switch. Off: nothing is read. */
  enabled: boolean;
  /** Folders tried in order for `conf/mirth.properties`: the engine's setting, or the defaults. */
  homes: readonly string[];
  /** `JAVA_HOME`, for an engine with no JRE folder of its own. */
  javaHome?: string | undefined;
  maxBytes?: number;
  /**
   * The port of the engine's address, given when `homes` are the default folders. The home
   * whose `mirth.properties` has this `https.port` is the engine's; when none has, no home
   * is taken: a host can hold two engines, and a guess could give one engine the other
   * engine's keystore. Left out (a home from the settings file): the first home found.
   */
  httpsPort?: string | undefined;
  /** The engine's address is known to be another machine: why no home is tried. */
  anotherMachine?: boolean;
  /**
   * Called when no home was the engine's, with how many of `homes` held a readable file and
   * how many refused the look.
   */
  onNoProperties?: (found: number, refused: number) => void;
  /** Test seam of the reads of `conf/mirth.properties`. */
  files?: ScanFiles;
}

/**
 * The fields of the gateway's local log line when no home was the engine's: why, and which
 * folders were tried. Folder names and counts only: no file content, no address, no value.
 */
export function noPropertiesLog(input: {
  /** The settings file names a home for this engine. */
  homeSetting: boolean;
  engineKnown: boolean;
  place: EnginePlace;
  homes: readonly string[];
  /** How many of the homes held a readable `mirth.properties`. */
  found: number;
  /** How many of the homes refused the look for it. */
  refused: number;
}): LogFields {
  const reason =
    input.refused > 0
      ? 'properties_not_readable'
      : input.homeSetting
        ? 'home_setting_has_no_properties'
        : !input.engineKnown
          ? 'engine_unknown'
          : input.place === 'another_machine'
            ? 'engine_not_on_this_host'
            : input.place === 'unknown'
              ? 'engine_address_not_resolved'
              : input.found > 0
                ? 'no_home_on_the_engine_port'
                : 'no_default_home_has_properties';
  return {
    reason,
    home_from: input.homeSetting ? 'settings' : 'defaults',
    tried_count: input.homes.length,
    tried: input.homes.join(' | ').slice(0, 2000),
    with_properties: input.found,
    refused: input.refused,
  };
}

/** The port Mirth listens on for its API when `https.port` is not set (4.5.2 default). */
const HTTPS_PORT_DEFAULT = '8443';

/** The scan of one engine's host. Never throws; reads files only. */
export function scanKeystores(options: KeystoreScanOptions): HostScan {
  if (!options.enabled) return { keystore: noScan('off'), truststore: noScan('off') };
  const maxBytes = options.maxBytes ?? KEYSTORE_MAX_BYTES;
  const found: { home: string; properties: Map<string, string> }[] = [];
  let refused = 0;
  for (const candidate of options.homes) {
    const read = readCapped(
      path.join(candidate, 'conf', 'mirth.properties'),
      PROPERTIES_MAX_BYTES,
      options.files ?? localFiles,
    );
    if ('code' in read) {
      if (read.code === 'refused') refused++;
      continue;
    }
    found.push({ home: candidate, properties: parseProperties(read.bytes.toString('utf8')) });
    // The file holds the store password: its bytes are not kept past the parse.
    read.bytes.fill(0);
    // With no port to tell two engines apart, the first home found is the one, as before.
    if (options.httpsPort === undefined) break;
  }
  const portOfHome = (properties: ReadonlyMap<string, string>): string =>
    (interpolate(properties.get('https.port') ?? '', properties) ?? '').trim() ||
    HTTPS_PORT_DEFAULT;
  const taken =
    options.httpsPort === undefined
      ? found[0]
      : found.find((entry) => portOfHome(entry.properties) === options.httpsPort);
  const home = taken?.home;
  const properties = taken?.properties;
  // The other homes' properties (each holds a store password) are dropped here.
  const count = found.length;
  found.length = 0;
  if (home === undefined || properties === undefined) {
    options.onNoProperties?.(count, refused);
    // What is known, and nothing more: a missing file and a name that does not resolve are
    // neither a refused read nor another machine.
    const code: KeystoreScanCode =
      refused > 0
        ? 'properties_unreadable'
        : options.anotherMachine === true
          ? 'engine_on_another_machine'
          : 'no_properties';
    return { keystore: noScan('unavailable', code), truststore: noScan('unavailable', code) };
  }
  return {
    keystore: scanEngineKeystore(home, properties, maxBytes),
    truststore: scanTruststore(home, options.javaHome, maxBytes),
  };
}

function scanEngineKeystore(
  home: string,
  properties: ReadonlyMap<string, string>,
  maxBytes: number,
): StoreScan {
  const type = (properties.get('keystore.type') ?? 'JCEKS').trim().toUpperCase();
  if (!SUPPORTED_TYPES.has(type)) return noScan('failed', 'keystore_type_unsupported');
  const named = interpolate(properties.get('keystore.path') ?? '', properties)?.trim();
  if (named === undefined || named === '') return noScan('unavailable', 'no_keystore_path');
  // A relative path is relative to the engine's home, the folder the engine starts in.
  const file = path.resolve(home, named);
  const raw = properties.get('keystore.storepass');
  const password = raw === undefined ? undefined : (interpolate(raw, properties) ?? raw);
  return scanStore(file, password, 'keystore_unreadable', maxBytes);
}

function scanTruststore(home: string, javaHome: string | undefined, maxBytes: number): StoreScan {
  // The JRE the installer puts beside the engine, else the machine's JAVA_HOME.
  const bundled = path.join(home, 'jre');
  let jre: string | undefined;
  try {
    if (fs.statSync(bundled).isDirectory()) jre = bundled;
  } catch {
    jre = undefined;
  }
  jre ??= javaHome !== undefined && javaHome.trim() !== '' ? javaHome.trim() : undefined;
  if (jre === undefined) return noScan('unavailable', 'no_java_home');
  // Java 9 and later, then the layout of a Java 8 JDK.
  for (const parts of [
    ['lib', 'security', 'cacerts'],
    ['jre', 'lib', 'security', 'cacerts'],
  ]) {
    const file = path.join(jre, ...parts);
    if (fs.existsSync(file)) {
      return scanStore(file, TRUSTSTORE_DEFAULT_PASSWORD, 'truststore_unreadable', maxBytes);
    }
  }
  return noScan('unavailable', 'truststore_unreadable');
}
