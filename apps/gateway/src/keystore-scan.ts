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
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { certificateFields } from '@fivo/engine-connector';
import type { KeystoreScanCode } from '@fivo/protocol';
import { z } from 'zod';
import { noScan } from './certificates';
import type { HostScan, StoreScan } from './certificates';
import { readStore } from './keystore';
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

/** Where the installers and the container image put the engine. */
export function defaultMirthHomes(
  platform: NodeJS.Platform = process.platform,
  env: Record<string, string | undefined> = process.env,
): string[] {
  if (platform === 'win32') {
    return [path.win32.join(env.ProgramFiles ?? 'C:\\Program Files', 'Mirth Connect')];
  }
  return ['/opt/mirthconnect', '/usr/local/mirthconnect', '/opt/connect'];
}

/** Whether an engine's address is this machine: only then are the default folders its own. */
export function isThisHost(baseUrl: string): boolean {
  let host: string;
  try {
    host = new URL(baseUrl).hostname.toLowerCase().replace(/^\[|\]$/g, '');
  } catch {
    return false;
  }
  if (host === 'localhost' || host === '::1' || /^127(\.\d{1,3}){3}$/.test(host)) return true;
  if (host === os.hostname().toLowerCase()) return true;
  for (const addresses of Object.values(os.networkInterfaces())) {
    for (const entry of addresses ?? []) {
      if (entry.address.toLowerCase() === host) return true;
    }
  }
  return false;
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

type FileRead = { bytes: Buffer } | { code: 'missing' | 'too_large' };
function readCapped(file: string, max: number): FileRead {
  try {
    if (fs.statSync(file).size > max) return { code: 'too_large' };
    const bytes = fs.readFileSync(file);
    return bytes.length > max ? { code: 'too_large' } : { bytes };
  } catch {
    return { code: 'missing' };
  }
}

/** One store file as metadata. The password is used for the integrity check and dropped. */
function scanStore(
  file: string,
  password: string | undefined,
  unreadable: KeystoreScanCode,
  maxBytes: number,
): StoreScan {
  const read = readCapped(file, maxBytes);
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
}

/** The scan of one engine's host. Never throws; reads files only. */
export function scanKeystores(options: KeystoreScanOptions): HostScan {
  if (!options.enabled) return { keystore: noScan('off'), truststore: noScan('off') };
  const maxBytes = options.maxBytes ?? KEYSTORE_MAX_BYTES;
  let home: string | undefined;
  let properties: Map<string, string> | undefined;
  for (const candidate of options.homes) {
    const read = readCapped(path.join(candidate, 'conf', 'mirth.properties'), PROPERTIES_MAX_BYTES);
    if ('code' in read) continue;
    home = candidate;
    properties = parseProperties(read.bytes.toString('utf8'));
    // The file holds the store password: its bytes are not kept past the parse.
    read.bytes.fill(0);
    break;
  }
  if (home === undefined || properties === undefined) {
    return {
      keystore: noScan('unavailable', 'no_properties'),
      truststore: noScan('unavailable', 'no_properties'),
    };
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
