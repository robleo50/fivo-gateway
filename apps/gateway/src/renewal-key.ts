/**
 * The key maker of a certificate renewal (M15, openspec/changes/m15-self-signed-cert-renewal,
 * design.md "Prepare"). Runs on the gateway only: the old key is read here to check that it
 * is the certificate's and to learn its form, the new key is made here, and neither leaves
 * this process except sealed into the state folder (renewal-store.ts).
 *
 * Every refusal is a RenewalKeyError with one fixed code. No error, and nothing this file
 * returns besides `certificatePem` and `keyPem` themselves, holds any part of a key or a PEM.
 *
 * The X.509 building is @peculiar/x509 (the one library of task 3.1); the checks of what it
 * built are made again with node:crypto and a DER walk of our own, so the library is not
 * the only witness of its work.
 */
import 'reflect-metadata';
import {
  X509Certificate,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  sign,
  verify,
  webcrypto,
} from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import * as x509 from '@peculiar/x509';
import { certRenewalValidityDays } from '@fivo/protocol';
import type { CertPrepareFailureCode } from '@fivo/protocol';
import { toPem } from './state';

export type RenewalKeyErrorCode = CertPrepareFailureCode | 'generation_failed';

export class RenewalKeyError extends Error {
  constructor(readonly code: RenewalKeyErrorCode) {
    super(code);
    this.name = 'RenewalKeyError';
  }
}

const fail = (code: RenewalKeyErrorCode): never => {
  throw new RenewalKeyError(code);
};

/** Start of validity is set back this long, for clocks that differ. Counted in the length. */
export const RENEWAL_BACKDATE_MS = 5 * 60_000;
const DAY_MS = 86_400_000;
export const RSA_MIN_BITS = 2048;
export const RSA_MAX_BITS = 4096;

const CURVES: Record<string, { web: 'P-256' | 'P-384' | 'P-521'; bits: number }> = {
  prime256v1: { web: 'P-256', bits: 256 },
  secp384r1: { web: 'P-384', bits: 384 },
  secp521r1: { web: 'P-521', bits: 521 },
};

/** The extensions carried over as they are, byte for byte, with their criticality. */
const COPIED = new Set([
  '2.5.29.17', // subject alternative name
  '2.5.29.15', // key usage
  '2.5.29.37', // extended key usage
  '2.5.29.19', // basic constraints
]);
const SUBJECT_KEY_ID = '2.5.29.14';
const AUTHORITY_KEY_ID = '2.5.29.35';

type KeyForm = 'pkcs8' | 'pkcs1' | 'sec1';
const KEY_FORMS: Record<string, KeyForm> = {
  'PRIVATE KEY': 'pkcs8',
  'RSA PRIVATE KEY': 'pkcs1',
  'EC PRIVATE KEY': 'sec1',
};

const BLOCK = /-----BEGIN ([A-Z0-9 ]+)-----[\s\S]*?-----END \1-----/g;

/** SHA-256 of a certificate, lower-case hex: the form Fivo stores. */
export const fingerprintOf = (certificate: X509Certificate): string =>
  certificate.fingerprint256.replaceAll(':', '').toLowerCase();

/** One DER element at `at`: where it starts, where its content starts, where it ends. */
function element(bytes: Buffer, at: number): { tag: number; content: number; end: number } {
  if (at + 2 > bytes.length) return fail('generation_failed');
  const tag = bytes[at] as number;
  const first = bytes[at + 1] as number;
  let length = first;
  let content = at + 2;
  if (first >= 0x80) {
    const count = first & 0x7f;
    if (count === 0 || count > 4 || content + count > bytes.length)
      return fail('generation_failed');
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + (bytes[content + i] as number);
    content += count;
  }
  const end = content + length;
  if (end > bytes.length) return fail('generation_failed');
  return { tag, content, end };
}

/**
 * The issuer and the subject of a certificate as their DER bytes, read from the certificate
 * itself: certificate > tbsCertificate > [version], serial, signature, issuer, validity,
 * subject.
 */
export function namesOf(raw: Buffer): { issuer: Buffer; subject: Buffer } {
  const tbs = element(raw, element(raw, 0).content);
  let at = tbs.content;
  if ((raw[at] as number) === 0xa0) at = element(raw, at).end; // version
  at = element(raw, at).end; // serial
  at = element(raw, at).end; // signature algorithm
  const issuer = element(raw, at);
  const validity = element(raw, issuer.end);
  const subject = element(raw, validity.end);
  if (issuer.tag !== 0x30 || subject.tag !== 0x30) return fail('generation_failed');
  return { issuer: raw.subarray(at, issuer.end), subject: raw.subarray(validity.end, subject.end) };
}

/** The first certificate of an entry's text and how many it holds. Undefined: none readable. */
export function firstCertificate(
  text: string,
): { certificate: X509Certificate; count: number } | undefined {
  const blocks = text.match(BLOCK) ?? [];
  const certificates = blocks.filter((block) => block.startsWith('-----BEGIN CERTIFICATE-----'));
  // Anything else in the field (a key, a request) is not a certificate entry we know.
  if (certificates.length === 0 || certificates.length !== blocks.length) return undefined;
  try {
    return {
      certificate: new X509Certificate(certificates[0] as string),
      count: certificates.length,
    };
  } catch {
    return undefined;
  }
}

/** What was learned of the old pair. Holds no key: the old key is checked and dropped. */
export interface OldCertificate {
  certificate: X509Certificate;
  fingerprint: string;
  keyAlgorithm: 'rsa' | 'ec';
  /** RSA: the modulus length. EC: the curve's bits. */
  keySize: number;
  curve: string | undefined;
  keyForm: KeyForm;
  /** The old certificate's own length of validity, held between 365 and 825 days. */
  validityDays: number;
}

/**
 * Checks the old certificate and its key, from the store itself: one certificate and not a
 * chain, an unencrypted key of a type we renew that is the certificate's, self-signed by
 * its own key. The fingerprint and the alias are the caller's to check first.
 */
export function inspectOld(certificateText: string, keyText: string | undefined): OldCertificate {
  const first = firstCertificate(certificateText);
  if (first === undefined) return fail('certificate_unreadable');
  if (first.count > 1) return fail('certificate_chain');
  const { certificate } = first;

  if (keyText === undefined || keyText.trim() === '') return fail('no_private_key');
  // Both encrypted forms: PKCS#8 ("ENCRYPTED PRIVATE KEY") and the old "Proc-Type" header.
  if (/ENCRYPTED/.test(keyText)) return fail('key_encrypted');
  const labels = [...keyText.matchAll(/-----BEGIN ([A-Z0-9 ]+)-----/g)].map((m) => m[1] ?? '');
  const keyForm = labels.length === 1 ? KEY_FORMS[labels[0] as string] : undefined;
  if (keyForm === undefined) return fail('key_unreadable');
  let key: KeyObject;
  try {
    key = createPrivateKey(keyText);
  } catch {
    return fail('key_unreadable');
  }

  let keyAlgorithm: 'rsa' | 'ec';
  let keySize: number;
  let curve: string | undefined;
  if (key.asymmetricKeyType === 'rsa') {
    const bits = key.asymmetricKeyDetails?.modulusLength;
    if (typeof bits !== 'number') return fail('key_type_unsupported');
    keyAlgorithm = 'rsa';
    keySize = bits;
  } else if (key.asymmetricKeyType === 'ec') {
    curve = key.asymmetricKeyDetails?.namedCurve;
    const known = curve === undefined ? undefined : CURVES[curve];
    if (known === undefined) return fail('key_type_unsupported');
    keyAlgorithm = 'ec';
    keySize = known.bits;
  } else {
    return fail('key_type_unsupported');
  }
  if (
    (keyForm === 'pkcs1' && keyAlgorithm !== 'rsa') ||
    (keyForm === 'sec1' && keyAlgorithm !== 'ec')
  ) {
    return fail('key_unreadable');
  }

  // The key is the certificate's: the same public key, compared as SubjectPublicKeyInfo.
  const ofKey = createPublicKey(key).export({ type: 'spki', format: 'der' });
  const ofCertificate = certificate.publicKey.export({ type: 'spki', format: 'der' });
  if (!ofKey.equals(ofCertificate)) return fail('key_mismatch');

  // Self-signed by its own key: the issuer is the subject, byte for byte, and the
  // signature verifies under the certificate's own key.
  let names: { issuer: Buffer; subject: Buffer };
  try {
    names = namesOf(certificate.raw);
  } catch {
    return fail('certificate_unreadable');
  }
  let own: boolean;
  try {
    own = names.issuer.equals(names.subject) && certificate.verify(certificate.publicKey);
  } catch {
    own = false;
  }
  if (!own) return fail('not_self_signed');

  const from = Date.parse(certificate.validFrom);
  const to = Date.parse(certificate.validTo);
  if (!Number.isFinite(from) || !Number.isFinite(to)) return fail('certificate_unreadable');
  return {
    certificate,
    fingerprint: fingerprintOf(certificate),
    keyAlgorithm,
    keySize,
    curve,
    keyForm,
    validityDays: certRenewalValidityDays(new Date(from), new Date(to)),
  };
}

/** The new pair. `keyPem` is the new private key: sealed at once by the caller. */
export interface NewPair {
  certificatePem: string;
  keyPem: string;
  fingerprint: string;
  /** Epoch milliseconds. */
  notBefore: number;
  notAfter: number;
  keyAlgorithm: 'rsa' | 'ec';
  keySize: number;
  /** Non-critical extensions of the old certificate that are not carried over. */
  droppedExtensions: number;
}

const crypto = webcrypto as unknown as Crypto;

/**
 * Makes the new key and the new self-signed certificate.
 *
 * Key: the old one's type; RSA of the old size held between 2048 and 4096 bits, EC on the
 * same curve. Copied from the old certificate: the subject byte for byte (also as the
 * issuer), and the subject alternative names, key usage, extended key usage and basic
 * constraints extensions as they are. New: a random serial, the key identifiers, a SHA-256
 * signature. Another critical extension is refused (`extension_unsupported`); another
 * non-critical one is not carried over and is counted.
 *
 * Validity: `validityDays` days in all, starting five minutes before `now`.
 */
export async function makeRenewalPair(
  old: OldCertificate,
  options: { validityDays: number; now: number },
): Promise<NewPair> {
  // The extensions first: a refusal must come before any key is made.
  let parsed: x509.X509Certificate;
  try {
    parsed = new x509.X509Certificate(old.certificate.raw);
  } catch {
    return fail('certificate_unreadable');
  }
  const copied: x509.Extension[] = [];
  let hadAuthorityKeyId = false;
  let dropped = 0;
  const seen = new Set<string>();
  for (const extension of parsed.extensions) {
    // The same extension twice is not a certificate we can copy faithfully.
    if (seen.has(extension.type)) return fail('extension_unsupported');
    seen.add(extension.type);
    if (COPIED.has(extension.type)) copied.push(new x509.Extension(extension.rawData));
    else if (extension.type === SUBJECT_KEY_ID) continue;
    else if (extension.type === AUTHORITY_KEY_ID) hadAuthorityKeyId = true;
    else if (extension.critical) return fail('extension_unsupported');
    else dropped += 1;
  }

  const keySize =
    old.keyAlgorithm === 'rsa'
      ? Math.min(RSA_MAX_BITS, Math.max(RSA_MIN_BITS, old.keySize))
      : old.keySize;
  const curve = old.curve === undefined ? undefined : CURVES[old.curve];
  if (old.keyAlgorithm === 'ec' && curve === undefined) return fail('key_type_unsupported');

  try {
    const keys = (await (old.keyAlgorithm === 'rsa'
      ? crypto.subtle.generateKey(
          {
            name: 'RSASSA-PKCS1-v1_5',
            modulusLength: keySize,
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: 'SHA-256',
          },
          true,
          ['sign', 'verify'],
        )
      : crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: curve?.web ?? '' }, true, [
          'sign',
          'verify',
        ]))) as webcrypto.CryptoKeyPair;

    const { subject } = namesOf(old.certificate.raw);
    const name = new x509.Name(new Uint8Array(subject));
    const notBefore = Math.floor(options.now / 1000) * 1000 - RENEWAL_BACKDATE_MS;
    const notAfter = notBefore + options.validityDays * DAY_MS;
    // A positive serial of 16 random bytes, never with a leading zero byte.
    const serial = randomBytes(16);
    serial[0] = ((serial[0] as number) & 0x7f) | 0x40;

    const extensions = [
      ...copied,
      await x509.SubjectKeyIdentifierExtension.create(keys.publicKey, false, crypto),
      ...(hadAuthorityKeyId
        ? [await x509.AuthorityKeyIdentifierExtension.create(keys.publicKey, false, crypto)]
        : []),
    ];
    const made = await x509.X509CertificateGenerator.create(
      {
        subject: name,
        issuer: name,
        publicKey: keys.publicKey,
        signingKey: keys.privateKey,
        serialNumber: serial.toString('hex'),
        notBefore: new Date(notBefore),
        notAfter: new Date(notAfter),
        extensions,
        signingAlgorithm:
          old.keyAlgorithm === 'rsa'
            ? { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }
            : { name: 'ECDSA', hash: 'SHA-256' },
      },
      crypto,
    );

    // The private key, in the PEM form the old one had.
    const pkcs8 = Buffer.from(await crypto.subtle.exportKey('pkcs8', keys.privateKey));
    const privateKey = createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
    pkcs8.fill(0);
    const keyPem = privateKey.export({ type: old.keyForm, format: 'pem' }).toString();

    // What was built, checked again without the library.
    const der = Buffer.from(made.rawData);
    const certificate = new X509Certificate(der);
    const names = namesOf(der);
    const oldNames = namesOf(old.certificate.raw);
    const proof = randomBytes(32);
    const sound =
      names.subject.equals(oldNames.subject) &&
      names.issuer.equals(names.subject) &&
      certificate.verify(certificate.publicKey) &&
      // The pair matches: what the new key signs, the new certificate's key verifies.
      verify('sha256', proof, certificate.publicKey, sign('sha256', proof, privateKey)) &&
      createPublicKey(privateKey)
        .export({ type: 'spki', format: 'der' })
        .equals(certificate.publicKey.export({ type: 'spki', format: 'der' })) &&
      Date.parse(certificate.validFrom) === notBefore &&
      Date.parse(certificate.validTo) === notAfter &&
      fingerprintOf(certificate) !== old.fingerprint;
    if (!sound) return fail('generation_failed');

    return {
      certificatePem: toPem('CERTIFICATE', der),
      keyPem,
      fingerprint: fingerprintOf(certificate),
      notBefore,
      notAfter,
      keyAlgorithm: old.keyAlgorithm,
      keySize,
      droppedExtensions: dropped,
    };
  } catch (error) {
    if (error instanceof RenewalKeyError) throw error;
    // A fixed code only: a library error could describe what it was given.
    return fail('generation_failed');
  }
}
