/**
 * Made-up "old" certificates for the renewal tests (M15), generated in the test run and
 * never written to the repo. Built with the same library the gateway uses to build the new
 * one; what the gateway makes of them is checked with node:crypto and openssl.
 */
import 'reflect-metadata';
import { createPrivateKey, webcrypto } from 'node:crypto';
import * as x509 from '@peculiar/x509';

const crypto = webcrypto as unknown as Crypto;
const DAY = 86_400_000;
type Signing = NonNullable<
  Parameters<typeof x509.X509CertificateGenerator.create>[0]['signingAlgorithm']
>;

export interface OldOptions {
  key?:
    | { type: 'rsa'; bits: number }
    | { type: 'ec'; curve: 'P-256' | 'P-384' | 'P-521' }
    | { type: 'ed25519' };
  /** Length of validity in days (default 365), ending `endsInDays` from now (default 10). */
  days?: number;
  endsInDays?: number;
  subject?: string;
  dns?: string[];
  /** Key usage, extended key usage and basic constraints, as a real server certificate has. */
  usages?: boolean;
  /** An extension the gateway does not carry over. */
  extra?: { oid: string; critical: boolean };
  authorityKeyId?: boolean;
  keyForm?: 'pkcs8' | 'pkcs1' | 'sec1';
  /** Encrypt the key PEM with a made-up passphrase. */
  encrypted?: boolean;
  /** Signed by another key under another name: not self-signed. */
  issuedByOther?: boolean;
}

export interface OldPair {
  certificatePem: string;
  keyPem: string;
  der: Buffer;
  notBefore: number;
  notAfter: number;
}

async function generate(key: NonNullable<OldOptions['key']>): Promise<{
  keys: webcrypto.CryptoKeyPair;
  signing: Signing;
}> {
  if (key.type === 'rsa') {
    const algorithm = {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: key.bits,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    };
    return {
      keys: (await crypto.subtle.generateKey(algorithm, true, [
        'sign',
        'verify',
      ])) as unknown as webcrypto.CryptoKeyPair,
      signing: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' } as Signing,
    };
  }
  if (key.type === 'ec') {
    return {
      keys: (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: key.curve }, true, [
        'sign',
        'verify',
      ])) as unknown as webcrypto.CryptoKeyPair,
      signing: { name: 'ECDSA', hash: 'SHA-256' },
    };
  }
  return {
    keys: (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, [
      'sign',
      'verify',
    ])) as unknown as webcrypto.CryptoKeyPair,
    signing: { name: 'Ed25519' },
  };
}

export async function makeOld(options: OldOptions = {}): Promise<OldPair> {
  const key = options.key ?? { type: 'rsa', bits: 2048 };
  const { keys, signing } = await generate(key);
  const notAfter = Math.floor(Date.now() / 1000) * 1000 + (options.endsInDays ?? 10) * DAY;
  const notBefore = notAfter - (options.days ?? 365) * DAY;
  const name = options.subject ?? 'CN=renewal.test.example, O=Made Up Clinic, C=US';
  const extensions: x509.Extension[] = [];
  if (options.dns !== undefined) {
    extensions.push(
      new x509.SubjectAlternativeNameExtension(
        options.dns.map((value) => ({ type: 'dns' as const, value })),
      ),
    );
  }
  if (options.usages === true) {
    extensions.push(
      new x509.KeyUsagesExtension(
        x509.KeyUsageFlags.digitalSignature |
          (key.type === 'rsa' ? x509.KeyUsageFlags.keyEncipherment : 0),
        true,
      ),
      new x509.ExtendedKeyUsageExtension(
        [x509.ExtendedKeyUsage.serverAuth, x509.ExtendedKeyUsage.clientAuth],
        false,
      ),
      new x509.BasicConstraintsExtension(false, undefined, true),
    );
  }
  if (options.extra !== undefined) {
    extensions.push(
      new x509.Extension(options.extra.oid, options.extra.critical, new Uint8Array([5, 0])),
    );
  }
  extensions.push(await x509.SubjectKeyIdentifierExtension.create(keys.publicKey, false, crypto));
  if (options.authorityKeyId === true) {
    extensions.push(
      await x509.AuthorityKeyIdentifierExtension.create(keys.publicKey, false, crypto),
    );
  }
  let signer = keys.privateKey;
  let issuer = name;
  if (options.issuedByOther === true) {
    signer = (await generate(key)).keys.privateKey;
    issuer = 'CN=Made Up Issuing CA, O=Made Up Clinic, C=US';
  }
  const made = await x509.X509CertificateGenerator.create(
    {
      subject: name,
      issuer,
      publicKey: keys.publicKey,
      signingKey: signer,
      notBefore: new Date(notBefore),
      notAfter: new Date(notAfter),
      extensions,
      signingAlgorithm: signing,
    },
    crypto,
  );
  const pkcs8 = Buffer.from(await crypto.subtle.exportKey('pkcs8', keys.privateKey));
  const object = createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
  const form = options.keyForm ?? 'pkcs8';
  const keyPem = (
    object.export({
      type: form,
      format: 'pem',
      ...(options.encrypted === true
        ? { cipher: 'aes-256-cbc', passphrase: 'made-up passphrase' }
        : {}),
    } as never) as unknown as string | Buffer
  ).toString();
  const der = Buffer.from(made.rawData);
  return { certificatePem: made.toString('pem') + '\n', keyPem, der, notBefore, notAfter };
}

/** The base64 body of a PEM text, without its markers and line breaks. */
export const bodyOf = (pem: string): string =>
  pem
    .replace(/-----[A-Z0-9 ]+-----/g, '')
    .replace(/\s+/g, '')
    .trim();

/** The store answer of the plugin for these entries, in its XStream form. */
export function storeBody(
  element: 'localCertificate' | 'trustedCertificate',
  entries: Record<string, unknown>[],
): string {
  return JSON.stringify({
    list: entries.length === 0 ? null : { [element]: entries.length === 1 ? entries[0] : entries },
  });
}
