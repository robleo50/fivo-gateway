/**
 * The maker of a NEW self-signed certificate and its key (M29 C3a, openspec/changes/
 * m29-create-certificate, design.md "The certificate"). Runs on the gateway only: the key is
 * made here and leaves this process only inside the engine's own store PUT and, sealed, in
 * the store backup.
 *
 * A renewal copies the subject and the extensions of the certificate it replaces
 * (renewal-key.ts). A certificate without a predecessor has nothing to copy, so both are
 * built from the command's arguments. What is shared with the renewal's maker: the
 * back-dating, the serial rule, the fingerprint form, and the check of what was built with
 * node:crypto and the DER walk, so the library is not the only witness of its work.
 *
 * Every refusal is a RenewalKeyError with one fixed code; nothing returned besides
 * `certificatePem` and `keyPem` themselves holds any part of a key or a PEM.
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
import * as x509 from '@peculiar/x509';
import { certCreateSanNames } from '@fivo/protocol';
import type { CertCreateFields } from '@fivo/protocol';
import { RENEWAL_BACKDATE_MS, RenewalKeyError, fingerprintOf, namesOf } from './renewal-key';
import { toPem } from './state';

const DAY_MS = 86_400_000;
const crypto = webcrypto as unknown as Crypto;

const KEYS = {
  rsa_2048: { algorithm: 'rsa', size: 2048 },
  rsa_4096: { algorithm: 'rsa', size: 4096 },
  ec_p256: { algorithm: 'ec', size: 256 },
} as const;

/** The new pair. `keyPem` is the new private key (PKCS#8): it goes to the store PUT only. */
export interface CreatedPair {
  certificatePem: string;
  keyPem: string;
  fingerprint: string;
  /** Epoch milliseconds. */
  notBefore: number;
  notAfter: number;
  keyAlgorithm: 'rsa' | 'ec';
  keySize: number;
}

/**
 * Subject and issuer: CN, and O when given. basicConstraints critical, not a CA; key usage
 * critical; extended key usage for a TLS server and client; the subject key identifier; a
 * subject alternative name with the DNS names (the common name among them when it is one).
 * A random positive serial, a SHA-256 signature, `validity_days` days starting five minutes
 * before `now`.
 */
export async function makeNewPair(
  fields: Omit<CertCreateFields, 'alias'>,
  options: { now: number },
): Promise<CreatedPair> {
  const kind = KEYS[fields.key_kind];
  try {
    const rsa = kind.algorithm === 'rsa';
    const keys = (await (rsa
      ? crypto.subtle.generateKey(
          {
            name: 'RSASSA-PKCS1-v1_5',
            modulusLength: kind.size,
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: 'SHA-256',
          },
          true,
          ['sign', 'verify'],
        )
      : crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
          'sign',
          'verify',
        ]))) as webcrypto.CryptoKeyPair;

    // The JSON form of a name: no text of ours is parsed as a distinguished name.
    const name = new x509.Name([
      ...(fields.organization_name === null ? [] : [{ O: [fields.organization_name] }]),
      { CN: [fields.common_name] },
    ]);
    const notBefore = Math.floor(options.now / 1000) * 1000 - RENEWAL_BACKDATE_MS;
    const notAfter = notBefore + fields.validity_days * DAY_MS;
    // A positive serial of 16 random bytes, never with a leading zero byte.
    const serial = randomBytes(16);
    serial[0] = ((serial[0] as number) & 0x7f) | 0x40;
    const names = certCreateSanNames(fields);

    const made = await x509.X509CertificateGenerator.create(
      {
        subject: name,
        issuer: name,
        publicKey: keys.publicKey,
        signingKey: keys.privateKey,
        serialNumber: serial.toString('hex'),
        notBefore: new Date(notBefore),
        notAfter: new Date(notAfter),
        extensions: [
          new x509.BasicConstraintsExtension(false, undefined, true),
          new x509.KeyUsagesExtension(
            rsa
              ? x509.KeyUsageFlags.digitalSignature | x509.KeyUsageFlags.keyEncipherment
              : x509.KeyUsageFlags.digitalSignature,
            true,
          ),
          new x509.ExtendedKeyUsageExtension(
            [x509.ExtendedKeyUsage.serverAuth, x509.ExtendedKeyUsage.clientAuth],
            false,
          ),
          ...(names.length === 0
            ? []
            : [
                new x509.SubjectAlternativeNameExtension(
                  names.map((value) => ({ type: 'dns' as const, value })),
                  false,
                ),
              ]),
          await x509.SubjectKeyIdentifierExtension.create(keys.publicKey, false, crypto),
        ],
        signingAlgorithm: rsa
          ? { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }
          : { name: 'ECDSA', hash: 'SHA-256' },
      },
      crypto,
    );

    const pkcs8 = Buffer.from(await crypto.subtle.exportKey('pkcs8', keys.privateKey));
    const privateKey = createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
    pkcs8.fill(0);
    const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();

    // What was built, checked again without the library.
    const der = Buffer.from(made.rawData);
    const certificate = new X509Certificate(der);
    const read = namesOf(der);
    const proof = randomBytes(32);
    const sound =
      read.issuer.equals(read.subject) &&
      certificate.verify(certificate.publicKey) &&
      !certificate.ca &&
      verify('sha256', proof, certificate.publicKey, sign('sha256', proof, privateKey)) &&
      createPublicKey(privateKey)
        .export({ type: 'spki', format: 'der' })
        .equals(certificate.publicKey.export({ type: 'spki', format: 'der' })) &&
      Date.parse(certificate.validFrom) === notBefore &&
      Date.parse(certificate.validTo) === notAfter;
    if (!sound) throw new RenewalKeyError('generation_failed');

    return {
      certificatePem: toPem('CERTIFICATE', der),
      keyPem,
      fingerprint: fingerprintOf(certificate),
      notBefore,
      notAfter,
      keyAlgorithm: kind.algorithm,
      keySize: kind.size,
    };
  } catch {
    // A fixed code only: a library error could describe what it was given.
    throw new RenewalKeyError('generation_failed');
  }
}
