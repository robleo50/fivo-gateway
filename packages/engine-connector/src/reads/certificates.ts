/**
 * Certificate metadata (M13 CC3, docs/design/m13-compliance-evidence.md).
 *
 * A certificate is parsed on the gateway with Node's `crypto.X509Certificate` and only the
 * fields named here leave this file: never a PEM body, never a private key. The NovaMap TLS
 * Manager adapter takes the PEM out of each item first and builds a new object; the item
 * itself (with its `certificate` and `key`) is not passed on to anything.
 */
import { X509Certificate } from 'node:crypto';
import { items, list, obj, str } from './mirth-json';

export const CERT_SAN_MAX = 50;
export const CERT_CHANNELS_MAX = 500;
export const CERT_TEXT_MAX = 1024;

/** What is kept of one certificate. Times are epoch milliseconds. */
export interface CertificateFields {
  fingerprint_sha256: string;
  subject: string | null;
  issuer: string | null;
  san_dns: string[];
  not_before: number | null;
  not_after: number | null;
  key_algorithm: string | null;
  key_size: number | null;
  signature_algorithm: string | null;
  self_signed: boolean;
  is_ca: boolean;
}

const SIGNATURE_ALGORITHMS: Record<string, string> = {
  '1.2.840.113549.1.1.4': 'MD5withRSA',
  '1.2.840.113549.1.1.5': 'SHA1withRSA',
  '1.2.840.113549.1.1.10': 'RSASSA-PSS',
  '1.2.840.113549.1.1.11': 'SHA256withRSA',
  '1.2.840.113549.1.1.12': 'SHA384withRSA',
  '1.2.840.113549.1.1.13': 'SHA512withRSA',
  '1.2.840.113549.1.1.14': 'SHA224withRSA',
  '1.2.840.10040.4.3': 'SHA1withDSA',
  '2.16.840.1.101.3.4.3.2': 'SHA256withDSA',
  '1.2.840.10045.4.1': 'SHA1withECDSA',
  '1.2.840.10045.4.3.1': 'SHA224withECDSA',
  '1.2.840.10045.4.3.2': 'SHA256withECDSA',
  '1.2.840.10045.4.3.3': 'SHA384withECDSA',
  '1.2.840.10045.4.3.4': 'SHA512withECDSA',
  '1.3.101.112': 'Ed25519',
  '1.3.101.113': 'Ed448',
};

const CURVE_BITS: Record<string, number> = {
  prime256v1: 256,
  secp256k1: 256,
  secp384r1: 384,
  secp521r1: 521,
};

/** One DER element at `at`: its tag, and where its content starts and ends. */
function der(bytes: Buffer, at: number): { tag: number; start: number; end: number } | undefined {
  if (at + 2 > bytes.length) return undefined;
  const tag = bytes[at] as number;
  const first = bytes[at + 1] as number;
  let length = first;
  let start = at + 2;
  if (first >= 0x80) {
    const count = first & 0x7f;
    if (count === 0 || count > 4 || start + count > bytes.length) return undefined;
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + (bytes[start + i] as number);
    start += count;
  }
  const end = start + length;
  return end > bytes.length ? undefined : { tag, start, end };
}

/** The certificate's signature algorithm: the object id after the to-be-signed part. */
function signatureAlgorithm(raw: Buffer): string | null {
  const cert = der(raw, 0);
  const tbs = cert && der(raw, cert.start);
  const algorithm = tbs && der(raw, tbs.end);
  const oid = algorithm && der(raw, algorithm.start);
  if (!oid || oid.tag !== 0x06 || oid.end - oid.start < 1 || oid.end - oid.start > 32) return null;
  const body = raw.subarray(oid.start, oid.end);
  const first = body[0] as number;
  const parts = [
    Math.min(2, Math.floor(first / 40)),
    first - 40 * Math.min(2, Math.floor(first / 40)),
  ];
  let value = 0;
  for (const byte of body.subarray(1)) {
    value = value * 128 + (byte & 0x7f);
    if ((byte & 0x80) === 0) {
      parts.push(value);
      value = 0;
    }
  }
  const dotted = parts.join('.');
  return (SIGNATURE_ALGORITHMS[dotted] ?? dotted).slice(0, 64);
}

/** Node prints one relative name per line, in certificate order; RFC 4514 reads last first. */
const distinguishedName = (text: string | undefined): string | null => {
  if (typeof text !== 'string' || text === '') return null;
  return text
    .split('\n')
    .filter((line) => line !== '')
    .reverse()
    .join(',')
    .slice(0, CERT_TEXT_MAX);
};

const epoch = (text: string): number | null => {
  const at = Date.parse(text);
  return Number.isFinite(at) ? at : null;
};

/**
 * The metadata of one certificate, from its PEM text or its DER bytes; undefined when it is
 * not a certificate. Never throws and never returns any of the input.
 */
export function certificateFields(input: string | Buffer): CertificateFields | undefined {
  let cert: X509Certificate;
  try {
    cert = new X509Certificate(input);
  } catch {
    return undefined;
  }
  try {
    const subject = distinguishedName(cert.subject);
    const issuer = distinguishedName(cert.issuer);
    let keyAlgorithm: string | null = null;
    let keySize: number | null = null;
    try {
      const key = cert.publicKey;
      keyAlgorithm = (key.asymmetricKeyType ?? null)?.slice(0, 64) ?? null;
      const details = key.asymmetricKeyDetails;
      if (typeof details?.modulusLength === 'number') keySize = details.modulusLength;
      else if (typeof details?.namedCurve === 'string') {
        keySize = CURVE_BITS[details.namedCurve] ?? null;
      } else if (keyAlgorithm === 'ed25519' || keyAlgorithm === 'x25519') keySize = 256;
    } catch {
      // A key type this Node cannot read: the certificate is still listed.
    }
    let selfSigned = false;
    if (subject !== null && subject === issuer) {
      try {
        selfSigned = cert.verify(cert.publicKey);
      } catch {
        selfSigned = false;
      }
    }
    const names = (cert.subjectAltName ?? '')
      .split(', ')
      .filter((entry) => entry.startsWith('DNS:'))
      .map((entry) => entry.slice(4).slice(0, 255))
      .filter((entry) => entry !== '')
      .slice(0, CERT_SAN_MAX);
    return {
      fingerprint_sha256: cert.fingerprint256.replaceAll(':', '').toLowerCase(),
      subject,
      issuer,
      san_dns: names,
      not_before: epoch(cert.validFrom),
      not_after: epoch(cert.validTo),
      key_algorithm: keyAlgorithm,
      key_size: keySize,
      signature_algorithm: signatureAlgorithm(cert.raw),
      self_signed: selfSigned,
      is_ca: cert.ca,
    };
  } catch {
    return undefined;
  }
}

/** One certificate of a NovaMap TLS Manager store, as metadata. */
export interface NovamapCertificate extends CertificateFields {
  store: 'local' | 'trusted';
  alias: string;
  has_private_key: boolean;
  channel_ids: string[];
}

export interface NovamapStore {
  certificates: NovamapCertificate[];
  /** Items whose `certificate` was not a certificate this gateway could parse. */
  unparsed: number;
  /** Channel names in `channelsInUse` that match no channel of the engine. */
  unmatched_channels: number;
}

/**
 * One NovaMap TLS Manager answer (`/tlsmanager/localCertificates` or
 * `/tlsmanager/trustedCertificates`) as metadata. Each item carries `alias`, a PEM
 * `certificate`, a PEM `key` on local items and `channelsInUse` as channel names
 * (`{ string: [...] }`; one name may come as a bare string).
 */
export function novamapStore(
  store: 'local' | 'trusted',
  body: unknown,
  channelIdByName: ReadonlyMap<string, string>,
  max: number,
): NovamapStore {
  const out: NovamapStore = { certificates: [], unparsed: 0, unmatched_channels: 0 };
  for (const item of items(body).slice(0, max)) {
    // The PEM and the key are read here and nowhere else; `item` is not passed on.
    const { alias, certificate, key, channelsInUse } = obj(item);
    const fields = typeof certificate === 'string' ? certificateFields(certificate) : undefined;
    if (fields === undefined) {
      out.unparsed++;
      continue;
    }
    const ids = new Set<string>();
    for (const entry of list(obj(channelsInUse).string ?? channelsInUse)) {
      const id = typeof entry === 'string' ? channelIdByName.get(entry) : undefined;
      if (id === undefined) out.unmatched_channels++;
      else if (ids.size < CERT_CHANNELS_MAX) ids.add(id);
    }
    out.certificates.push({
      store,
      alias: str(alias) ?? '',
      ...fields,
      has_private_key: store === 'local' && typeof key === 'string' && key !== '',
      channel_ids: [...ids],
    });
  }
  return out;
}
