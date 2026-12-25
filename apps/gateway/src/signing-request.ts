/**
 * The maker of a signing request and the check of what a CA made of it (M29 C4,
 * openspec/changes/m29-ca-signed-by-hand, design.md "The request" and "The upload"). Runs on
 * the gateway only: the key is made here, is kept sealed by RequestKeys, and leaves this
 * process only inside the engine's own store PUT once its signed certificate is installed.
 *
 * Every refusal is one fixed code; no error text of a parser or a library is passed on. What
 * is returned besides `keyPem` itself holds no part of a key.
 */
import 'reflect-metadata';
import {
  X509Certificate,
  createHash,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  sign,
  verify,
  webcrypto,
} from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import * as x509 from '@peculiar/x509';
import {
  CERT_HAND_ISSUER_MAX,
  CERT_HAND_UPLOAD_MAX_CERTIFICATES,
  certCreateSanNames,
} from '@fivo/protocol';
import type { CertHandAnswerCode, CertRequestFields } from '@fivo/protocol';
import { fingerprintOf } from './renewal-key';
import { toPem } from './state';

const crypto = webcrypto as unknown as Crypto;

const KEYS = {
  rsa_2048: { algorithm: 'rsa', size: 2048 },
  rsa_4096: { algorithm: 'rsa', size: 4096 },
  ec_p256: { algorithm: 'ec', size: 256 },
} as const;

export class SigningRequestError extends Error {
  constructor(readonly code: CertHandAnswerCode) {
    super(code);
    this.name = 'SigningRequestError';
  }
}

/** A new request. `keyPem` is the new private key (PKCS#8): it goes to RequestKeys only. */
export interface MadeRequest {
  csrPem: string;
  keyPem: string;
  /** The SHA-256 of the public key's SubjectPublicKeyInfo, hex. */
  publicKeySha256: string;
  keyAlgorithm: 'rsa' | 'ec';
  keySize: number;
}

const spkiOf = (key: KeyObject): Buffer =>
  (key.type === 'private' ? createPublicKey(key) : key).export({ type: 'spki', format: 'der' });
const digest = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');

/** The SHA-256 of the public half of a private key, as a request and an upload name it. */
export function publicKeySha256Of(keyPem: string): string {
  return digest(spkiOf(createPrivateKey(keyPem)));
}

/**
 * A PKCS#10 request: subject CN, and O when given; a subject alternative name with the DNS
 * names (the common name among them when it is one); signed with the new key, SHA-256.
 * Checked again after it was built: its signature, and that its public key is the key's.
 */
export async function makeSigningRequest(
  fields: Omit<CertRequestFields, 'alias'>,
): Promise<MadeRequest> {
  const kind = KEYS[fields.key_kind];
  try {
    const rsa = kind.algorithm === 'rsa';
    const algorithm = rsa
      ? {
          name: 'RSASSA-PKCS1-v1_5',
          modulusLength: kind.size,
          publicExponent: new Uint8Array([1, 0, 1]),
          hash: 'SHA-256',
        }
      : { name: 'ECDSA', namedCurve: 'P-256' };
    const keys = (await crypto.subtle.generateKey(algorithm, true, [
      'sign',
      'verify',
    ])) as webcrypto.CryptoKeyPair;
    const names = certCreateSanNames({ ...fields });
    const made = await x509.Pkcs10CertificateRequestGenerator.create(
      {
        // The JSON form of a name: no text of ours is parsed as a distinguished name.
        name: [
          ...(fields.organization_name === null ? [] : [{ O: [fields.organization_name] }]),
          { CN: [fields.common_name] },
        ],
        keys: keys as unknown as Parameters<
          typeof x509.Pkcs10CertificateRequestGenerator.create
        >[0]['keys'],
        signingAlgorithm: rsa
          ? { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }
          : { name: 'ECDSA', hash: 'SHA-256' },
        extensions:
          names.length === 0
            ? []
            : [
                new x509.SubjectAlternativeNameExtension(
                  names.map((value) => ({ type: 'dns' as const, value })),
                  false,
                ),
              ],
      },
      crypto,
    );
    const pkcs8 = Buffer.from(await crypto.subtle.exportKey('pkcs8', keys.privateKey));
    const privateKey = createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
    pkcs8.fill(0);
    const spki = spkiOf(privateKey);
    const proof = randomBytes(32);
    const sound =
      (await made.verify(crypto)) &&
      Buffer.from(made.publicKey.rawData).equals(spki) &&
      verify('sha256', proof, createPublicKey(privateKey), sign('sha256', proof, privateKey));
    if (!sound) throw new SigningRequestError('generation_failed');
    return {
      csrPem: toPem('CERTIFICATE REQUEST', new Uint8Array(made.rawData)),
      keyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
      publicKeySha256: digest(spki),
      keyAlgorithm: kind.algorithm,
      keySize: kind.size,
    };
  } catch {
    // A fixed code only: a library error could describe what it was given.
    throw new SigningRequestError('generation_failed');
  }
}

const CERTIFICATE = /-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----/g;

/** What an upload proved to be. `certificatePem` is the first certificate alone, re-encoded. */
export interface CheckedUpload {
  certificatePem: string;
  fingerprint: string;
  notBefore: number;
  notAfter: number;
  keyAlgorithm: 'rsa' | 'ec';
  keySize: number;
  /** The certificates after the first: each was checked, none is stored. */
  chainLength: number;
  /** Who issued the first certificate, as it names them, and whether that is itself. */
  issuerName: string | null;
  selfIssued: boolean;
}

/** The issuer as a person reads it: its common name, else the whole name. Public data. */
export function issuerNameOf(certificate: X509Certificate): string | null {
  const lines = certificate.issuer.split('\n').map((line) => line.trim());
  const common = lines.find((line) => line.startsWith('CN='));
  const name = (common === undefined ? lines.join(', ') : common.slice(3))
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .trim()
    .slice(0, CERT_HAND_ISSUER_MAX);
  return name === '' ? null : name;
}

/** What a certificate without a key proved to be. */
export interface CheckedTrusted {
  certificatePem: string;
  fingerprint: string;
  notBefore: number;
  notAfter: number;
  issuerName: string | null;
  selfIssued: boolean;
}

/**
 * One certificate that is to be trusted: it parses, alone, and is valid now. Throws
 * SigningRequestError with `upload_unreadable`, `certificate_not_yet_valid` or
 * `certificate_expired`: a fixed code, never a parser's words.
 */
export function checkTrusted(text: string, now: number): CheckedTrusted {
  const blocks = text.match(CERTIFICATE) ?? [];
  if (blocks.length !== 1) throw new SigningRequestError('upload_unreadable');
  let certificate: X509Certificate;
  try {
    certificate = new X509Certificate(blocks[0] as string);
  } catch {
    throw new SigningRequestError('upload_unreadable');
  }
  const from = Date.parse(certificate.validFrom);
  const to = Date.parse(certificate.validTo);
  if (!Number.isFinite(from) || now < from) {
    throw new SigningRequestError('certificate_not_yet_valid');
  }
  if (!Number.isFinite(to) || now > to) throw new SigningRequestError('certificate_expired');
  return {
    certificatePem: toPem('CERTIFICATE', certificate.raw),
    fingerprint: fingerprintOf(certificate),
    notBefore: from,
    notAfter: to,
    issuerName: issuerNameOf(certificate),
    selfIssued: certificate.issuer === certificate.subject,
  };
}

/**
 * The upload against the kept key, the clock and itself. Throws SigningRequestError:
 *
 *   upload_unreadable           not one to eight certificates that parse, or one twice
 *   key_mismatch                the first certificate's public key is not the kept key's
 *   certificate_not_yet_valid   the first certificate is not valid yet
 *   certificate_expired         or no longer
 *   chain_broken                a certificate is not issued and signed by the one after it,
 *                               or that one is no CA or is not valid now
 *
 * Bounded work: at most eight certificates of at most 48 000 characters together (the
 * command's schema), one signature check each.
 */
export function checkSigned(text: string, keyPem: string, now: number): CheckedUpload {
  const blocks = text.match(CERTIFICATE) ?? [];
  if (blocks.length === 0 || blocks.length > CERT_HAND_UPLOAD_MAX_CERTIFICATES) {
    throw new SigningRequestError('upload_unreadable');
  }
  let certificates: X509Certificate[];
  try {
    certificates = blocks.map((block) => new X509Certificate(block));
  } catch {
    throw new SigningRequestError('upload_unreadable');
  }
  const prints = certificates.map(fingerprintOf);
  if (new Set(prints).size !== prints.length) throw new SigningRequestError('upload_unreadable');
  const leaf = certificates[0] as X509Certificate;

  let key: KeyObject;
  try {
    key = createPrivateKey(keyPem);
  } catch {
    throw new SigningRequestError('request_unreadable');
  }
  let own: boolean;
  try {
    // The same public key, and a signature of the kept key that the certificate's key checks.
    const proof = randomBytes(32);
    own =
      spkiOf(leaf.publicKey).equals(spkiOf(key)) &&
      leaf.checkPrivateKey(key) &&
      verify('sha256', proof, leaf.publicKey, sign('sha256', proof, key));
  } catch {
    own = false;
  }
  if (!own) throw new SigningRequestError('key_mismatch');

  const from = Date.parse(leaf.validFrom);
  const to = Date.parse(leaf.validTo);
  if (!Number.isFinite(from) || now < from) {
    throw new SigningRequestError('certificate_not_yet_valid');
  }
  if (!Number.isFinite(to) || now > to) throw new SigningRequestError('certificate_expired');

  for (let index = 0; index + 1 < certificates.length; index += 1) {
    const one = certificates[index] as X509Certificate;
    const issuer = certificates[index + 1] as X509Certificate;
    let sound: boolean;
    try {
      sound =
        issuer.ca &&
        one.checkIssued(issuer) &&
        one.verify(issuer.publicKey) &&
        now >= Date.parse(issuer.validFrom) &&
        now <= Date.parse(issuer.validTo);
    } catch {
      sound = false;
    }
    if (!sound) throw new SigningRequestError('chain_broken');
  }

  const type = key.asymmetricKeyType;
  const details = key.asymmetricKeyDetails;
  return {
    certificatePem: toPem('CERTIFICATE', leaf.raw),
    fingerprint: prints[0] as string,
    notBefore: from,
    notAfter: to,
    keyAlgorithm: type === 'rsa' ? 'rsa' : 'ec',
    keySize: type === 'rsa' ? (details?.modulusLength ?? 0) : 256,
    chainLength: certificates.length - 1,
    issuerName: issuerNameOf(leaf),
    selfIssued: leaf.issuer === leaf.subject,
  };
}
