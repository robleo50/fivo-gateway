/**
 * M16: one connector's TLS settings of the certificate plugin (NovaMap TLS Manager 1.0.0), read
 * from and written into a stored channel definition. Used by the hub on the backup made just
 * before (M16), and by the gateway's `certificate.assign` on the definition it has just read
 * (M29 C3b). It makes no call to an engine itself.
 *
 * This file is the one place that knows the plugin's class name, its property names, their
 * kinds and how Mirth writes them as JSON. Everything outside speaks the engine-neutral words
 * of TlsSettings and TlsAssignment.
 *
 * The JSON shape is recorded from Mirth 4.5.2 (test/fixtures/novamap-1.0.0/tls-settings.json);
 * `empty-set` and a set that is absent, null or empty text come from Mirth's XML-to-JSON rules
 * and were not seen there. The reader accepts only the variants listed here and refuses every
 * other shape with `tls_settings_unknown`: an unknown block is never rewritten.
 *
 *   properties.pluginProperties      absent, null or an empty text (no plugin settings), or an
 *                                    object keyed by class name; other plugins' entries are
 *                                    carried over untouched
 *   the block                        exactly the fields of FIELDS, plus `@version`
 *   a set                            absent, null, an empty text, or an object with `@class`
 *                                    (`linked-hash-set`, `empty-set` or none) and its members
 *                                    under `string`: one as a plain string, several as an array
 *   a boolean                        true or false, or the same as text
 *
 * A write touches only the named fields and the enabled flag; every other field of the block
 * and every other value of the definition is carried over as it is. Nothing here logs, and no
 * error carries any part of a definition: a fixed code only.
 */
import { createHash } from 'node:crypto';
import { EditError } from './edits';
import { channelOf, connectorOf } from './reads/channel';
import { bool, isObj } from './reads/mirth-json';
import type { Obj } from './reads/mirth-json';

/** The plugin's settings class: the key of its block in `pluginProperties`. */
const BLOCK_CLASS = 'org.openintegrationengine.tlsmanager.shared.properties.TLSConnectorProperties';

const CHECK_MODES = ['DISABLED', 'SOFT_FAIL', 'HARD_FAIL'] as const;

/** The block's fields, in the plugin's own order, each with its kind. */
const FIELDS = {
  isTlsManagerEnabled: 'boolean',
  trustSystemTruststore: 'boolean',
  trustedServerCertificates: 'set',
  crlMode: CHECK_MODES,
  ocspMode: CHECK_MODES,
  subjectDnValidationMode: ['NONE', 'PARTIAL', 'EXACT'],
  subjectDnValidationFilter: 'text',
  isUseServerDefaultProtocols: 'boolean',
  usedProtocols: 'set',
  isUseServerDefaultCiphers: 'boolean',
  usedCiphers: 'set',
  serverCertificateAlias: 'text',
  clientAuthMode: ['NONE', 'REQUESTED', 'REQUIRED'],
  isHostnameVerificationEnabled: 'boolean',
  clientCertificateAlias: 'text',
} as const satisfies Record<string, 'boolean' | 'set' | 'text' | readonly string[]>;
type Field = keyof typeof FIELDS;

/** Fields the serializer always writes: a block without one is not one this version knows. */
const REQUIRED: readonly Field[] = [
  'isTlsManagerEnabled',
  'trustSystemTruststore',
  'crlMode',
  'ocspMode',
  'isHostnameVerificationEnabled',
];

/** A new block: the plugin's own defaults. A null field is left out, as its serializer does. */
const newBlock = (version: string): Obj => ({
  '@version': version,
  isTlsManagerEnabled: false,
  trustSystemTruststore: true,
  trustedServerCertificates: { '@class': 'linked-hash-set' },
  crlMode: 'HARD_FAIL',
  ocspMode: 'HARD_FAIL',
  subjectDnValidationMode: 'NONE',
  isUseServerDefaultProtocols: true,
  usedProtocols: { '@class': 'linked-hash-set' },
  isUseServerDefaultCiphers: true,
  usedCiphers: { '@class': 'linked-hash-set' },
  clientAuthMode: 'NONE',
  isHostnameVerificationEnabled: true,
});

/** The six connectors the plugin supports, by the class of their properties and by name. */
const TYPES = {
  http_listener: ['com.mirth.connect.connectors.http.HttpReceiverProperties', 'HTTP Listener'],
  http_sender: ['com.mirth.connect.connectors.http.HttpDispatcherProperties', 'HTTP Sender'],
  tcp_listener: ['com.mirth.connect.connectors.tcp.TcpReceiverProperties', 'TCP Listener'],
  tcp_sender: ['com.mirth.connect.connectors.tcp.TcpDispatcherProperties', 'TCP Sender'],
  web_service_listener: [
    'com.mirth.connect.connectors.ws.WebServiceReceiverProperties',
    'Web Service Listener',
  ],
  web_service_sender: [
    'com.mirth.connect.connectors.ws.WebServiceDispatcherProperties',
    'Web Service Sender',
  ],
} as const;

export type TlsConnectorType = keyof typeof TYPES;
export type TlsSide = 'server' | 'client';
export type TlsCheckMode = 'off' | 'soft_fail' | 'hard_fail';

/** One connector's TLS settings in engine-neutral words: aliases and switches only. */
export interface TlsSettings {
  /** False: the connector has no block of the plugin at all (the values are its defaults). */
  configured: boolean;
  enabled: boolean;
  serverCertificate: string | null;
  clientCertificate: string | null;
  trustedCertificates: string[];
  trustSystemCertificates: boolean;
  crlCheck: TlsCheckMode;
  ocspCheck: TlsCheckMode;
  hostnameCheck: boolean;
}

export interface ConnectorTls {
  metaDataId: number;
  type: TlsConnectorType;
  /** Server or client. A TCP connector's own mode decides, whatever its type. */
  side: TlsSide;
  /**
   * A sender's address, as far as it can be read: plainly `http`, plainly `https`, or
   * `unreadable` (built from a variable, or empty). Null: the connector has no URL.
   */
  address: 'http' | 'https' | 'unreadable' | null;
  settings: TlsSettings;
  /**
   * SHA-256 of the canonical text of the type, the side, the address kind and the block as
   * stored: what an approval binds to beside the channel's revision.
   */
  digest: string;
}

/** What to write. Aliases only; a field left out is not touched. */
export interface TlsAssignment {
  metaDataId: number;
  serverCertificate?: string | undefined;
  clientCertificate?: string | undefined;
  /** Replaces the whole list. */
  trustedCertificates?: readonly string[] | undefined;
  trustSystemCertificates?: boolean | undefined;
  /** CRL and OCSP both off. */
  revocationChecksOff?: true | undefined;
  hostnameCheckOff?: true | undefined;
}

/**
 * Why a block that is switched off cannot simply be switched on: an earlier setting in it that
 * the assignment does not name would come to life with it. Fixed words, never a value.
 */
export type DormantSetting =
  | 'client_certificate'
  | 'trusted_certificates'
  | 'revocation_checks'
  | 'hostname_check'
  | 'nothing_trusted'
  | 'client_authentication'
  | 'subject_check'
  | 'own_protocols'
  | 'own_ciphers';

const unknown = (): never => {
  throw new EditError('tls_settings_unknown');
};

function parse(definition: string): Obj {
  let stored: unknown;
  try {
    stored = JSON.parse(definition);
  } catch {
    throw new EditError('bad_definition');
  }
  if (!isObj(stored)) throw new EditError('bad_definition');
  return stored;
}

/** The members of a set in any of the known variants; anything else is unknown. */
function setMembers(value: unknown): string[] {
  if (value === undefined || value === null || value === '') return [];
  if (!isObj(value)) return unknown();
  const kind = value['@class'];
  if (kind !== undefined && kind !== 'linked-hash-set' && kind !== 'empty-set') return unknown();
  if (Object.keys(value).some((key) => key !== '@class' && key !== 'string')) return unknown();
  const members = value.string;
  const found =
    members === undefined || members === null
      ? []
      : typeof members === 'string'
        ? [members]
        : Array.isArray(members) && members.every((m): m is string => typeof m === 'string')
          ? members
          : unknown();
  if (found.some((member) => member === '')) return unknown();
  if (kind === 'empty-set' && found.length > 0) return unknown();
  return found;
}

/** A set to write: an existing set keeps its class unless that is `empty-set`. */
function setOf(members: readonly string[], existing: unknown): Obj {
  const kind = isObj(existing) ? existing['@class'] : 'linked-hash-set';
  return {
    ...(kind === undefined ? {} : { '@class': kind === 'empty-set' ? 'linked-hash-set' : kind }),
    string: members.length === 1 ? members[0] : [...members],
  };
}

/** Refuses a block this version does not know: another field, a missing one, another kind. */
function checkBlock(block: Obj): void {
  for (const [key, value] of Object.entries(block)) {
    if (key === '@version') {
      if (typeof value !== 'string') unknown();
      continue;
    }
    if (!Object.hasOwn(FIELDS, key)) unknown();
    const kind = FIELDS[key as Field];
    if (kind === 'boolean') {
      if (bool(value) === null) unknown();
    } else if (kind === 'set') {
      setMembers(value);
    } else if (kind === 'text') {
      if (value !== null && typeof value !== 'string') unknown();
    } else if (typeof value !== 'string' || !(kind as readonly string[]).includes(value)) {
      unknown();
    }
  }
  if (REQUIRED.some((field) => !Object.hasOwn(block, field))) unknown();
}

const modeOf = (value: unknown): TlsCheckMode =>
  value === 'DISABLED' ? 'off' : value === 'SOFT_FAIL' ? 'soft_fail' : 'hard_fail';
const textOf = (value: unknown): string | null =>
  typeof value === 'string' && value !== '' ? value : null;

/** A checked block in engine-neutral words. */
function settingsOf(block: Obj, configured: boolean): TlsSettings {
  return {
    configured,
    enabled: bool(block.isTlsManagerEnabled) === true,
    serverCertificate: textOf(block.serverCertificateAlias),
    clientCertificate: textOf(block.clientCertificateAlias),
    trustedCertificates: setMembers(block.trustedServerCertificates),
    trustSystemCertificates: bool(block.trustSystemTruststore) === true,
    crlCheck: modeOf(block.crlMode),
    ocspCheck: modeOf(block.ocspMode),
    hostnameCheck: bool(block.isHostnameVerificationEnabled) === true,
  };
}

function typeOf(connector: Obj, properties: Obj): TlsConnectorType {
  const find = (index: 0 | 1, value: unknown): TlsConnectorType | null | undefined => {
    if (value === undefined || value === null) return undefined;
    const found = (Object.keys(TYPES) as TlsConnectorType[]).find(
      (type) => TYPES[type][index] === value,
    );
    return found ?? null;
  };
  const byClass = find(0, properties['@class']);
  const byName = find(1, connector.transportName);
  const type = byClass ?? byName;
  // Neither says what it is, one names a connector the plugin does not support, or the two
  // disagree: not supported.
  if (
    type === undefined ||
    type === null ||
    byClass === null ||
    byName === null ||
    (byClass !== undefined && byName !== undefined && byClass !== byName)
  ) {
    throw new EditError('connector_not_supported');
  }
  return type;
}

function sideOf(type: TlsConnectorType, properties: Obj): TlsSide {
  const listener = type.endsWith('_listener');
  if (type === 'tcp_listener' || type === 'tcp_sender') {
    // A TCP connector is a server or a client by its own mode; left out, its type's default.
    const mode = properties.serverMode;
    if (mode === undefined || mode === null) return listener ? 'server' : 'client';
    const server = bool(mode);
    if (server === null) throw new EditError('connector_not_supported');
    return server ? 'server' : 'client';
  }
  return listener ? 'server' : 'client';
}

function addressOf(type: TlsConnectorType, properties: Obj): ConnectorTls['address'] {
  const addresses =
    type === 'http_sender'
      ? [properties.host]
      : type === 'web_service_sender'
        ? [properties.wsdlUrl, properties.locationURI]
        : null;
  if (addresses === null) return null;
  const kinds = addresses.map((address) =>
    typeof address !== 'string'
      ? 'unreadable'
      : /^\s*http:\/\//i.test(address)
        ? 'http'
        : /^\s*https:\/\//i.test(address)
          ? 'https'
          : 'unreadable',
  );
  if (kinds.includes('http')) return 'http';
  return kinds.includes('https') ? 'https' : 'unreadable';
}

function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (isObj(value)) {
    const keys = Object.keys(value).sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
  }
  return JSON.stringify(value ?? null);
}

interface Located {
  channel: Obj;
  connector: Obj;
  properties: Obj;
  /** The plugin entries by class; null when the connector has none (absent, null, empty text). */
  plugins: Obj | null;
  /** The plugin's block as stored, checked; null when there is none. */
  block: Obj | null;
  type: TlsConnectorType;
  side: TlsSide;
}

function locate(stored: Obj, metaDataId: number): Located {
  const channel = channelOf(stored);
  const connector = connectorOf(channel, metaDataId);
  if (connector === undefined) throw new EditError('connector_not_found');
  if (!isObj(connector.properties)) throw new EditError('connector_not_supported');
  const properties = connector.properties;
  const type = typeOf(connector, properties);
  const side = sideOf(type, properties);
  return { channel, connector, properties, ...blockOf(properties), type, side };
}

/** The plugin entries of a connector's properties and the plugin's own block, checked. */
function blockOf(properties: Obj): Pick<Located, 'plugins' | 'block'> {
  const raw = properties.pluginProperties;
  let plugins: Obj | null = null;
  if (raw !== undefined && raw !== null && raw !== '') {
    if (!isObj(raw)) return unknown();
    plugins = raw;
  }
  let block: Obj | null = null;
  if (plugins !== null && Object.hasOwn(plugins, BLOCK_CLASS)) {
    const found = plugins[BLOCK_CLASS];
    if (!isObj(found)) return unknown();
    checkBlock(found);
    block = found;
  }
  return { plugins, block };
}

/**
 * M29 C3c: the alias of the certificate assigned to a listener, from one connector of a
 * channel that was read (the inventory sync). `null`: a listener of the plugin with no
 * certificate assigned (no block, the plugin's TLS switched off, or no alias). `undefined`:
 * not known, so nothing is reported: not one of the plugin's six connectors, not the server
 * side, a block this version does not know, or an alias longer than 255 characters. The
 * alias is all that is returned: no other field of the block is read out.
 */
export function assignedServerCertificate(connector: unknown): string | null | undefined {
  try {
    if (!isObj(connector) || !isObj(connector.properties)) return undefined;
    const properties = connector.properties;
    if (sideOf(typeOf(connector, properties), properties) !== 'server') return undefined;
    const { block } = blockOf(properties);
    if (block === null) return null;
    const settings = settingsOf(block, true);
    if (!settings.enabled || settings.serverCertificate === null) return null;
    return settings.serverCertificate.length > 255 ? undefined : settings.serverCertificate;
  } catch {
    return undefined;
  }
}

/**
 * M34 T2 (openspec/changes/connection-security-facts, D-271): what one connector's settings
 * say about encryption, in Fivo's own words. A setting, never proof that a connection was
 * encrypted: the handshake probe is the proof, and wins where there is one.
 */
export type ConnectorEncryptionSetting = 'on' | 'off' | 'not_known' | 'not_applicable';
export type ClientCertificateAsked = 'none' | 'requested' | 'required';

export interface ConnectorSecurity {
  encryption: ConnectorEncryptionSetting;
  /** The alias of the certificate the connector presents; null: none, or not said. */
  ownCertificate: string | null;
  /** The aliases it trusts, at most CONNECTOR_SECURITY_TRUSTED_MAX of them. */
  trustedCertificates: string[];
  /** True when the list above was cut. */
  trustedCut: boolean;
  /** Whether the system trust store counts; null: the settings do not say. */
  trustSystemCertificates: boolean | null;
  /** Whether a listener asks for a client certificate; null: not a listener, or not said. */
  clientCertificate: ClientCertificateAsked | null;
}

export const CONNECTOR_SECURITY_TRUSTED_MAX = 64;
export const CONNECTOR_SECURITY_ALIAS_MAX = 255;

/**
 * Plugins whose block in `pluginProperties` is known and encrypts nothing: the HTTP
 * authentication types of Mirth 4.5.2 (recorded: test/fixtures/channel-definition-4.5.2/
 * listener-auth.json). Every other block that is not the certificate plugin's own may be an
 * encryption plugin Fivo does not know: its connector is `not_known`, never `off`.
 */
const NOT_ENCRYPTION: readonly string[] = [
  'com.mirth.connect.plugins.httpauth.NoneHttpAuthProperties',
  'com.mirth.connect.plugins.httpauth.basic.BasicHttpAuthProperties',
  'com.mirth.connect.plugins.httpauth.digest.DigestHttpAuthProperties',
  'com.mirth.connect.plugins.httpauth.javascript.JavaScriptHttpAuthProperties',
  'com.mirth.connect.plugins.httpauth.custom.CustomHttpAuthProperties',
  'com.mirth.connect.plugins.httpauth.oauth2.OAuth2HttpAuthProperties',
];

const plain = (encryption: ConnectorEncryptionSetting): ConnectorSecurity => ({
  encryption,
  ownCertificate: null,
  trustedCertificates: [],
  trustedCut: false,
  trustSystemCertificates: null,
  clientCertificate: null,
});

type OtherRule = (properties: Obj) => ConnectorEncryptionSetting;
const word = (value: unknown): string | null =>
  typeof value === 'string' ? value.trim().toLowerCase() : null;
const NOT_KNOWN: OtherRule = () => 'not_known';
const NOT_APPLICABLE: OtherRule = () => 'not_applicable';
/** A file connector: its scheme says, and for FTP and WebDAV its secure switch. */
const fileRule: OtherRule = (properties) => {
  const scheme = word(properties.scheme);
  if (scheme === 'file') return 'not_applicable';
  if (scheme === 'sftp') return 'on';
  if (scheme === 'ftp' || scheme === 'webdav') {
    const secure = bool(properties.secure);
    return secure === null ? 'not_known' : secure ? 'on' : 'off';
  }
  return 'not_known';
};
const smtpRule: OtherRule = (properties) => {
  const encryption = word(properties.encryption);
  if (encryption === 'tls' || encryption === 'ssl') return 'on';
  return encryption === 'none' ? 'off' : 'not_known';
};
const dicomRule: OtherRule = (properties) => {
  const tls = word(properties.tls);
  if (tls === 'aes' || tls === '3des') return 'on';
  return tls === 'notls' ? 'off' : 'not_known';
};

/**
 * The connectors the certificate plugin does not support, by the class of their properties
 * and by name (both must agree, as for the six above). A database connection is encrypted or
 * not by its driver and its URL, which are never read; a JavaScript connector connects where
 * its code says; a JMS connection by its provider: all not known. A Channel Reader, a Channel
 * Writer and a Document Writer make no network connection.
 */
const OTHERS: readonly (readonly [string, string, OtherRule])[] = [
  ['com.mirth.connect.connectors.file.FileReceiverProperties', 'File Reader', fileRule],
  ['com.mirth.connect.connectors.file.FileDispatcherProperties', 'File Writer', fileRule],
  ['com.mirth.connect.connectors.jdbc.DatabaseReceiverProperties', 'Database Reader', NOT_KNOWN],
  ['com.mirth.connect.connectors.jdbc.DatabaseDispatcherProperties', 'Database Writer', NOT_KNOWN],
  ['com.mirth.connect.connectors.vm.VmReceiverProperties', 'Channel Reader', NOT_APPLICABLE],
  ['com.mirth.connect.connectors.vm.VmDispatcherProperties', 'Channel Writer', NOT_APPLICABLE],
  [
    'com.mirth.connect.connectors.doc.DocumentDispatcherProperties',
    'Document Writer',
    NOT_APPLICABLE,
  ],
  ['com.mirth.connect.connectors.smtp.SmtpDispatcherProperties', 'SMTP Sender', smtpRule],
  ['com.mirth.connect.connectors.dimse.DICOMReceiverProperties', 'DICOM Listener', dicomRule],
  ['com.mirth.connect.connectors.dimse.DICOMDispatcherProperties', 'DICOM Sender', dicomRule],
];

/** Plainly `http`, plainly `https`, or neither (a variable, empty, another scheme). */
const urlKind = (address: unknown): 'http' | 'https' | 'unreadable' =>
  typeof address !== 'string' || address.includes('$')
    ? 'unreadable'
    : /^\s*http:\/\//i.test(address)
      ? 'http'
      : /^\s*https:\/\//i.test(address)
        ? 'https'
        : 'unreadable';

/**
 * Where a sender with a URL connects: an HTTP Sender's address; a Web Service Sender's
 * service address, and not known when its WSDL address is readable and says otherwise.
 */
function senderUrl(type: TlsConnectorType, properties: Obj): 'http' | 'https' | 'unreadable' {
  if (type === 'http_sender') return urlKind(properties.host);
  const service = urlKind(properties.locationURI);
  const wsdl = urlKind(properties.wsdlUrl);
  if (service === 'unreadable') return 'unreadable';
  return wsdl !== 'unreadable' && wsdl !== service ? 'unreadable' : service;
}

/**
 * M34 T2: the security settings of one connector of a channel that was read (the inventory
 * sync). Read-only, and it never throws: whatever cannot be read for sure is `not_known`.
 *
 *   on              the certificate plugin's block is switched on (TCP, HTTP Listener, Web
 *                   Service Listener); a sender's address is plainly https; SFTP; FTP or
 *                   WebDAV with the secure switch; SMTP with TLS or SSL; DICOM with a cipher
 *   off             the same connector types with a readable setting that says plain. For the
 *                   plugin's connectors that needs the connector's settings whole (an object
 *                   whose class and name agree) and no block of any other plugin but the HTTP
 *                   authentication types: no block at all, or the plugin's own block, known
 *                   in every field and switched off
 *   not_applicable  no network connection: Channel Reader, Channel Writer, Document Writer,
 *                   a file connector on the engine's own disk
 *   not_known       everything else: an unknown connector, a block of another plugin, a block
 *                   of the plugin with a field or a value this version does not know, an
 *                   address in a variable, an alias longer than 255 characters
 *
 * Only aliases, modes and switches are returned: no other field of a block, and nothing of a
 * block that is not known.
 */
export function connectorSecurity(connector: unknown): ConnectorSecurity {
  try {
    if (!isObj(connector) || !isObj(connector.properties)) return plain('not_known');
    const properties = connector.properties;
    const raw = properties.pluginProperties;
    if (raw !== undefined && raw !== null && raw !== '') {
      if (!isObj(raw)) return plain('not_known');
      const other = Object.keys(raw).some(
        (name) => name !== BLOCK_CLASS && !NOT_ENCRYPTION.includes(name),
      );
      if (other) return plain('not_known');
    }
    const found = OTHERS.find(
      (entry) => entry[0] === properties['@class'] || entry[1] === connector.transportName,
    );
    if (found !== undefined) {
      const agree =
        found[0] === properties['@class'] &&
        (connector.transportName === undefined ||
          connector.transportName === null ||
          connector.transportName === found[1]);
      // The certificate plugin has no block on these connectors: one that is there is not known.
      if (!agree || (isObj(raw) && Object.hasOwn(raw, BLOCK_CLASS))) return plain('not_known');
      return plain(found[2](properties));
    }
    // One of the plugin's six, or `connector_not_supported` (caught: not known).
    const type = typeOf(connector, properties);
    const side = sideOf(type, properties);
    const { block } = blockOf(properties);
    const settings = block === null ? null : settingsOf(block, true);
    const enabled = settings?.enabled === true;
    let encryption: ConnectorEncryptionSetting;
    if (type === 'http_sender' || type === 'web_service_sender') {
      const url = senderUrl(type, properties);
      encryption = url === 'https' ? 'on' : url === 'http' ? 'off' : 'not_known';
    } else {
      encryption = enabled ? 'on' : 'off';
    }
    if (encryption !== 'on' || settings === null || block === null || !enabled) {
      return plain(encryption);
    }
    const own = side === 'server' ? settings.serverCertificate : settings.clientCertificate;
    if (own !== null && own.length > CONNECTOR_SECURITY_ALIAS_MAX) return plain('not_known');
    const fitting = settings.trustedCertificates.filter(
      (alias) => alias.length <= CONNECTOR_SECURITY_ALIAS_MAX,
    );
    const asked = block.clientAuthMode;
    return {
      encryption,
      ownCertificate: own,
      trustedCertificates: fitting.slice(0, CONNECTOR_SECURITY_TRUSTED_MAX),
      trustedCut:
        fitting.length < settings.trustedCertificates.length ||
        fitting.length > CONNECTOR_SECURITY_TRUSTED_MAX,
      trustSystemCertificates: settings.trustSystemCertificates,
      clientCertificate:
        side !== 'server' || typeof asked !== 'string'
          ? null
          : (asked.toLowerCase() as ClientCertificateAsked),
    };
  } catch {
    return plain('not_known');
  }
}

function readOf(found: Located, metaDataId: number): ConnectorTls {
  const address = addressOf(found.type, found.properties);
  return {
    metaDataId,
    type: found.type,
    side: found.side,
    address,
    settings:
      found.block === null ? settingsOf(newBlock(''), false) : settingsOf(found.block, true),
    digest: createHash('sha256')
      .update(
        canonical({ type: found.type, side: found.side, address, block: found.block }),
        'utf8',
      )
      .digest('hex'),
  };
}

/** The engine's version for a new block: the connector's own, else the channel's. */
function versionOf(found: Located): string {
  const version = [found.properties, found.connector, found.channel]
    .map((part) => part['@version'])
    .find((value): value is string => typeof value === 'string' && value !== '');
  return version ?? unknown();
}

/** The block with the assignment written: a new object, the stored one is not changed. */
function assigned(found: Located, assignment: TlsAssignment): Obj {
  const clientFields =
    assignment.clientCertificate !== undefined ||
    assignment.trustedCertificates !== undefined ||
    assignment.trustSystemCertificates !== undefined ||
    assignment.revocationChecksOff !== undefined ||
    assignment.hostnameCheckOff !== undefined;
  if (
    (found.side === 'server' && clientFields) ||
    (found.side === 'client' && assignment.serverCertificate !== undefined)
  ) {
    throw new EditError('wrong_side');
  }
  const block: Obj = found.block === null ? newBlock(versionOf(found)) : { ...found.block };
  // A boolean keeps the kind it was stored as (true, or the text "true").
  const flag = (field: Field, value: boolean): void => {
    block[field] = typeof block[field] === 'string' ? String(value) : value;
  };
  flag('isTlsManagerEnabled', true);
  if (assignment.serverCertificate !== undefined) {
    block.serverCertificateAlias = assignment.serverCertificate;
  }
  if (assignment.clientCertificate !== undefined) {
    block.clientCertificateAlias = assignment.clientCertificate;
  }
  if (assignment.trustedCertificates !== undefined) {
    if (assignment.trustedCertificates.length === 0) return unknown();
    block.trustedServerCertificates = setOf(
      assignment.trustedCertificates,
      block.trustedServerCertificates,
    );
    // A new block whose caller named what to trust does not trust the system truststore.
    if (found.block === null && assignment.trustSystemCertificates === undefined) {
      flag('trustSystemTruststore', false);
    }
  }
  if (assignment.trustSystemCertificates !== undefined) {
    flag('trustSystemTruststore', assignment.trustSystemCertificates);
  }
  if (assignment.revocationChecksOff === true) {
    block.crlMode = 'DISABLED';
    block.ocspMode = 'DISABLED';
  }
  if (assignment.hostnameCheckOff === true) flag('isHostnameVerificationEnabled', false);
  return block;
}

/**
 * The earlier settings of a block that is switched off which the assignment would bring to
 * life without naming them. Empty for a connector without a block, for a block that is on
 * (it behaves as it is) and for a block that is off and holds only the plugin's defaults.
 * `after` is the block with the assignment written. Fields of the other side are not looked
 * at; the protocol and cipher lists do not matter while the engine's defaults are used.
 */
function dormantOf(found: Located, after: Obj, assignment: TlsAssignment): DormantSetting[] {
  if (found.block === null || bool(found.block.isTlsManagerEnabled) === true) return [];
  const off = (field: Field): boolean =>
    Object.hasOwn(after, field) && bool(after[field]) === false;
  const not = (field: Field, value: string): boolean =>
    Object.hasOwn(after, field) && after[field] !== value;
  const reasons: DormantSetting[] = [];
  if (found.side === 'client') {
    const trusted = setMembers(after.trustedServerCertificates);
    if (
      assignment.clientCertificate === undefined &&
      textOf(after.clientCertificateAlias) !== null
    ) {
      reasons.push('client_certificate');
    }
    if (assignment.trustedCertificates === undefined && trusted.length > 0) {
      reasons.push('trusted_certificates');
    }
    if (
      assignment.revocationChecksOff !== true &&
      (after.crlMode !== 'HARD_FAIL' || after.ocspMode !== 'HARD_FAIL')
    ) {
      reasons.push('revocation_checks');
    }
    if (assignment.hostnameCheckOff !== true && off('isHostnameVerificationEnabled')) {
      reasons.push('hostname_check');
    }
    if (trusted.length === 0 && off('trustSystemTruststore')) reasons.push('nothing_trusted');
  } else if (not('clientAuthMode', 'NONE')) {
    reasons.push('client_authentication');
  }
  if (not('subjectDnValidationMode', 'NONE')) reasons.push('subject_check');
  if (off('isUseServerDefaultProtocols')) reasons.push('own_protocols');
  if (off('isUseServerDefaultCiphers')) reasons.push('own_ciphers');
  return reasons;
}

/**
 * One connector's TLS settings, read from a stored definition. Throws EditError:
 * `bad_definition`, `connector_not_found`, `connector_not_supported` (not one of the six
 * connectors of the plugin), `tls_settings_unknown`. Only the block is read: no other part of
 * the definition is returned.
 */
export function readConnectorTls(definition: string, metaDataId: number): ConnectorTls {
  return readOf(locate(parse(definition), metaDataId), metaDataId);
}

/**
 * What an assignment would make of a connector's settings, without writing: the settings now,
 * the settings after, whether anything changes, and `dormant`: the earlier settings of a block
 * that is switched off which the assignment would bring to life without naming them (fixed
 * words; empty when there are none). Throws EditError as readConnectorTls, and `wrong_side`
 * when the fields do not fit the connector's side.
 */
export function planTlsAssignment(
  definition: string,
  assignment: TlsAssignment,
): { current: ConnectorTls; after: TlsSettings; changes: boolean; dormant: DormantSetting[] } {
  const found = locate(parse(definition), assignment.metaDataId);
  const block = assigned(found, assignment);
  return {
    current: readOf(found, assignment.metaDataId),
    after: settingsOf(block, true),
    changes: found.block === null || canonical(block) !== canonical(found.block),
    dormant: dormantOf(found, block, assignment),
  };
}

/**
 * The definition with the assignment written into the connector's block: only the named
 * fields and the enabled flag. A connector without a block gets a whole one with the plugin's
 * defaults. Throws EditError as planTlsAssignment; nothing is returned then.
 */
export function applyTlsAssignment(definition: string, assignment: TlsAssignment): string {
  const stored = parse(definition);
  const found = locate(stored, assignment.metaDataId);
  const block = assigned(found, assignment);
  if (found.plugins === null) found.properties.pluginProperties = { [BLOCK_CLASS]: block };
  else found.plugins[BLOCK_CLASS] = block;
  return JSON.stringify(stored);
}

/** Why an assignment that fits the connector is still not made. M16's rules, fixed words. */
export type TlsAssignmentRefusal =
  | 'address_not_https'
  | 'checks_needed'
  | 'self_signed_needs_checks_off'
  | 'dormant_settings'
  | 'nothing_to_change';

/** What the engine's certificate stores say about the certificates a connector trusts. */
export interface TlsTrustFacts {
  /**
   * For each certificate the assignment names as trusted, in its order: whether it is
   * self-signed. Empty when the assignment names none.
   */
  namedSelfSigned: readonly boolean[];
  /** True when the trusted store holds a self-signed certificate under that alias. */
  trustedSelfSigned: (alias: string) => boolean;
}

/**
 * The rules of M16 on a plan, in their order; the first that refuses is answered. The one
 * place they are decided: the hub's agent tool and the gateway's `certificate.assign` both
 * call this (M29 C3b).
 *  - a sender whose address is plain http would never use TLS;
 *  - a check (revocation, host name) is off only when the connector is pinned: every
 *    certificate trusted after the change is a self-signed one of the trusted store, there is
 *    at least one, and the public authorities are not trusted. A call that changes what is
 *    trusted must not leave a check off without the pin either;
 *  - a self-signed certificate has no revocation address: at hard fail nothing connects;
 *  - earlier settings of a block that is switched off are not brought to life unnamed;
 *  - an assignment that changes nothing is not made.
 */
export function tlsAssignmentRule(
  plan: {
    current: ConnectorTls;
    after: TlsSettings;
    changes: boolean;
    dormant: readonly string[];
  },
  assignment: TlsAssignment,
  trust: TlsTrustFacts,
): TlsAssignmentRefusal | undefined {
  const { current, after } = plan;
  if (current.address === 'http') return 'address_not_https';
  if (current.side === 'client') {
    const named = assignment.trustedCertificates !== undefined;
    const everySelfSigned = named
      ? trust.namedSelfSigned.every((one) => one)
      : after.trustedCertificates.every((alias) => trust.trustedSelfSigned(alias));
    const pinned =
      after.trustedCertificates.length > 0 && everySelfSigned && !after.trustSystemCertificates;
    const asksOff = assignment.revocationChecksOff === true || assignment.hostnameCheckOff === true;
    const changesTrust = named || assignment.trustSystemCertificates !== undefined;
    const offAfter = after.crlCheck === 'off' || after.ocspCheck === 'off' || !after.hostnameCheck;
    if (!pinned && (asksOff || (changesTrust && offAfter))) return 'checks_needed';
    const revocationHard = after.crlCheck === 'hard_fail' || after.ocspCheck === 'hard_fail';
    if (named && revocationHard && trust.namedSelfSigned.some((one) => one)) {
      return 'self_signed_needs_checks_off';
    }
  }
  if (plan.dormant.length > 0) return 'dormant_settings';
  if (!plan.changes) return 'nothing_to_change';
  return undefined;
}

/**
 * True when two stored definitions differ in nothing but the plugin's block of one connector
 * (and the engine's own revision of the channel): the proof, before a write, that an
 * assignment touched no other connector, script or setting. A text that cannot be read, or
 * a connector that cannot be found in both, is not a proof: false.
 */
export function onlyTlsChanged(before: string, after: string, metaDataId: number): boolean {
  const without = (definition: string): string => {
    const stored = parse(definition);
    const found = locate(stored, metaDataId);
    const rest = { ...(found.plugins ?? {}) };
    delete rest[BLOCK_CLASS];
    // No plugin entry left: absent, null, an empty text and an empty object mean the same.
    found.properties.pluginProperties = Object.keys(rest).length === 0 ? null : rest;
    delete found.channel.revision;
    return canonical(stored);
  };
  try {
    return without(before) === without(after);
  } catch {
    return false;
  }
}
