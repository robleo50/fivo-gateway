import 'reflect-metadata';
import { spawnSync } from 'node:child_process';
import { X509Certificate, createPrivateKey } from 'node:crypto';
import fs from 'node:fs';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import * as x509 from '@peculiar/x509';
import { describe, expect, it } from 'vitest';
import {
  RENEWAL_BACKDATE_MS,
  RenewalKeyError,
  inspectOld,
  makeRenewalPair,
  namesOf,
} from '../src/renewal-key';
import type { NewPair } from '../src/renewal-key';
import { makeOld } from './helpers/old-cert';
import type { OldOptions, OldPair } from './helpers/old-cert';

// M15 R2 (tasks 3.3, 3.7, 3.8): the key maker. Every key and certificate here is made in
// this run and never written to the repo; no test prints a key or a PEM body.

const DAY = 86_400_000;
const NOW = Math.floor(Date.now() / 1000) * 1000;

async function renew(options: OldOptions): Promise<{ old: OldPair; made: NewPair }> {
  const old = await makeOld(options);
  const inspected = inspectOld(old.certificatePem, old.keyPem);
  return {
    old,
    made: await makeRenewalPair(inspected, { validityDays: inspected.validityDays, now: NOW }),
  };
}

async function codeOf(run: () => unknown): Promise<string> {
  try {
    await run();
  } catch (error) {
    expect(error).toBeInstanceOf(RenewalKeyError);
    // The error says its code and nothing else.
    expect((error as Error).message).toBe((error as RenewalKeyError).code);
    return (error as RenewalKeyError).code;
  }
  return 'no error';
}

const KEY_USAGES: [number, string][] = [
  [x509.KeyUsageFlags.digitalSignature, 'digitalSignature'],
  [x509.KeyUsageFlags.nonRepudiation, 'nonRepudiation'],
  [x509.KeyUsageFlags.keyEncipherment, 'keyEncipherment'],
  [x509.KeyUsageFlags.dataEncipherment, 'dataEncipherment'],
  [x509.KeyUsageFlags.keyAgreement, 'keyAgreement'],
  [x509.KeyUsageFlags.keyCertSign, 'keyCertSign'],
  [x509.KeyUsageFlags.cRLSign, 'cRLSign'],
];

/** A parsed dump of one certificate: fields only, never a PEM body. */
function dump(der: Buffer): Record<string, unknown> {
  const node = new X509Certificate(der);
  const parsed = new x509.X509Certificate(der);
  const usage = parsed.getExtension(x509.KeyUsagesExtension);
  const extended = parsed.getExtension(x509.ExtendedKeyUsageExtension);
  const basic = parsed.getExtension(x509.BasicConstraintsExtension);
  const details = node.publicKey.asymmetricKeyDetails;
  const signature = parsed.signatureAlgorithm as unknown as {
    name: string;
    hash?: { name: string };
  };
  return {
    subject: node.subject.split('\n').reverse().join(','),
    issuer: node.issuer.split('\n').reverse().join(','),
    sans: node.subjectAltName ?? null,
    key_usages:
      usage === null
        ? null
        : `${KEY_USAGES.filter(([flag]) => (usage.usages & flag) !== 0)
            .map(([, name]) => name)
            .join(',')}${usage.critical ? ' (critical)' : ''}`,
    extended_key_usage:
      extended === null
        ? null
        : `${extended.usages.join(',')}${extended.critical ? ' (critical)' : ''}`,
    basic_constraints:
      basic === null ? null : `CA:${String(basic.ca)}${basic.critical ? ' (critical)' : ''}`,
    not_before: new Date(node.validFrom).toISOString(),
    not_after: new Date(node.validTo).toISOString(),
    days: Math.round((Date.parse(node.validTo) - Date.parse(node.validFrom)) / DAY),
    key: `${String(node.publicKey.asymmetricKeyType)} ${String(details?.modulusLength ?? details?.namedCurve)}`,
    signature_algorithm: [signature.name, signature.hash?.name].filter(Boolean).join(' '),
    serial_bytes: node.serialNumber.length / 2,
    extensions: parsed.extensions.map((e) => `${e.type}${e.critical ? '!' : ''}`).join(' '),
  };
}

const rawExtension = (der: Buffer, oid: string): string | null => {
  const found = new x509.X509Certificate(der).extensions.find((e) => e.type === oid);
  return found === undefined ? null : Buffer.from(found.rawData).toString('hex');
};

const haveOpenssl = spawnSync('openssl', ['version']).status === 0;

// The first line of a key file in the old form, built from parts: no file of the public
// tree holds a private-key marker (tools/gateway-mirror/check-tree.sh, gitleaks).
const keyMarker = (label: string): string => ['-----BEGIN', label, 'PRIVATE', 'KEY-----'].join(' ');

describe('the renewal key maker', () => {
  it('RSA 2048 with SANs: subject, SANs, usages and constraints are copied; serial, key and identifiers are new', async () => {
    const { old, made } = await renew({
      key: { type: 'rsa', bits: 2048 },
      dns: ['renewal.test.example', 'alt.test.example'],
      usages: true,
      days: 730,
      authorityKeyId: true,
    });
    const der = new X509Certificate(made.certificatePem).raw;
    const before = dump(old.der);
    const after = dump(der);
    process.stdout.write(
      `\nRSA 2048 with SANs, old: ${JSON.stringify(before)}\nRSA 2048 with SANs, new: ${JSON.stringify(after)}\n`,
    );
    // Byte for byte: the subject (also the issuer) and the four copied extensions.
    expect(namesOf(der).subject.equals(namesOf(old.der).subject)).toBe(true);
    expect(namesOf(der).issuer.equals(namesOf(der).subject)).toBe(true);
    for (const oid of ['2.5.29.17', '2.5.29.15', '2.5.29.37', '2.5.29.19']) {
      expect(rawExtension(der, oid), oid).not.toBeNull();
      expect(rawExtension(der, oid), oid).toBe(rawExtension(old.der, oid));
    }
    for (const field of [
      'subject',
      'issuer',
      'sans',
      'key_usages',
      'extended_key_usage',
      'basic_constraints',
      'key',
    ]) {
      expect(after[field], field).toEqual(before[field]);
    }
    // New: the key, the serial, the key identifiers, a SHA-256 signature.
    const [oldNode, newNode] = [new X509Certificate(old.der), new X509Certificate(der)];
    expect(newNode.serialNumber).not.toBe(oldNode.serialNumber);
    expect(newNode.publicKey.export({ type: 'spki', format: 'der' })).not.toEqual(
      oldNode.publicKey.export({ type: 'spki', format: 'der' }),
    );
    expect(rawExtension(der, '2.5.29.14')).not.toBe(rawExtension(old.der, '2.5.29.14'));
    expect(rawExtension(der, '2.5.29.35')).not.toBeNull();
    expect(after.signature_algorithm).toBe('RSASSA-PKCS1-v1_5 SHA-256');
    expect(made).toMatchObject({ keyAlgorithm: 'rsa', keySize: 2048, droppedExtensions: 0 });
    expect(made.fingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(newNode.verify(newNode.publicKey)).toBe(true);
  }, 60_000);

  it('EC P-256: the curve is kept and the rest is copied', async () => {
    const { old, made } = await renew({
      key: { type: 'ec', curve: 'P-256' },
      dns: ['renewal.test.example'],
      usages: true,
      keyForm: 'sec1',
    });
    const der = new X509Certificate(made.certificatePem).raw;
    const before = dump(old.der);
    const after = dump(der);
    process.stdout.write(
      `\nEC P-256, old: ${JSON.stringify(before)}\nEC P-256, new: ${JSON.stringify(after)}\n`,
    );
    for (const field of ['subject', 'sans', 'key_usages', 'extended_key_usage', 'key']) {
      expect(after[field], field).toEqual(before[field]);
    }
    expect(after.key).toBe('ec prime256v1');
    expect(after.signature_algorithm).toBe('ECDSA SHA-256');
    expect(made).toMatchObject({ keyAlgorithm: 'ec', keySize: 256 });
    // The key comes back in the PEM form the old one had.
    expect(made.keyPem.startsWith(keyMarker('EC'))).toBe(true);
  }, 60_000);

  it('task 3.7: RSA 1024 gives 2048; RSA 3072, EC P-256 and P-384 keep theirs', async () => {
    const sizes: [OldOptions['key'], 'rsa' | 'ec', number][] = [
      [{ type: 'rsa', bits: 1024 }, 'rsa', 2048],
      [{ type: 'rsa', bits: 3072 }, 'rsa', 3072],
      [{ type: 'ec', curve: 'P-256' }, 'ec', 256],
      [{ type: 'ec', curve: 'P-384' }, 'ec', 384],
    ];
    for (const [key, algorithm, size] of sizes) {
      const { made } = await renew({ ...(key === undefined ? {} : { key }) });
      expect(made, JSON.stringify(key)).toMatchObject({ keyAlgorithm: algorithm, keySize: size });
      const details = new X509Certificate(made.certificatePem).publicKey.asymmetricKeyDetails;
      expect(
        details?.modulusLength ?? { secp384r1: 384, prime256v1: 256 }[details?.namedCurve ?? ''],
      ).toBe(size);
      // The new key is the new certificate's.
      expect(createPrivateKey(made.keyPem).asymmetricKeyType).toBe(algorithm);
    }
    // The PEM form of an RSA key is carried over too.
    const { made } = await renew({ key: { type: 'rsa', bits: 2048 }, keyForm: 'pkcs1' });
    expect(made.keyPem.startsWith(keyMarker('RSA'))).toBe(true);
  }, 120_000);

  it('task 3.7: an encrypted key, a chain, an unsupported key type and an unknown critical extension are refused with their codes', async () => {
    const plain = await makeOld({});
    const inspect = (options: OldOptions) => async () => {
      const old = await makeOld(options);
      return inspectOld(old.certificatePem, old.keyPem);
    };
    expect(await codeOf(inspect({ encrypted: true }))).toBe('key_encrypted');
    expect(await codeOf(inspect({ encrypted: true, keyForm: 'pkcs1' }))).toBe('key_encrypted');
    expect(
      await codeOf(() => inspectOld(plain.certificatePem + plain.certificatePem, plain.keyPem)),
    ).toBe('certificate_chain');
    expect(await codeOf(inspect({ key: { type: 'ed25519' } }))).toBe('key_type_unsupported');
    expect(await codeOf(inspect({ issuedByOther: true }))).toBe('not_self_signed');
    expect(await codeOf(() => inspectOld(plain.certificatePem, undefined))).toBe('no_private_key');
    expect(await codeOf(() => inspectOld(plain.certificatePem, 'not a key'))).toBe(
      'key_unreadable',
    );
    expect(await codeOf(() => inspectOld('not a certificate', plain.keyPem))).toBe(
      'certificate_unreadable',
    );
    const other = await makeOld({});
    expect(await codeOf(() => inspectOld(plain.certificatePem, other.keyPem))).toBe('key_mismatch');
    // A critical extension that is not carried over: refused before any key is made.
    expect(
      await codeOf(() => renew({ extra: { oid: '1.3.6.1.4.1.99999.1', critical: true } })),
    ).toBe('extension_unsupported');
    // The same extension, not critical: not carried over, and counted.
    const { made } = await renew({ extra: { oid: '1.3.6.1.4.1.99999.1', critical: false } });
    expect(made.droppedExtensions).toBe(1);
    expect(rawExtension(new X509Certificate(made.certificatePem).raw, '1.3.6.1.4.1.99999.1')).toBe(
      null,
    );
  }, 120_000);

  it('task 3.8: a 90-day, a 730-day and a 3650-day certificate give 365, 730 and 825 days, start set back five minutes', async () => {
    for (const [days, expected] of [
      [90, 365],
      [730, 730],
      [3650, 825],
    ] as const) {
      const { made } = await renew({ key: { type: 'ec', curve: 'P-256' }, days });
      expect(made.notBefore, String(days)).toBe(NOW - RENEWAL_BACKDATE_MS);
      expect(made.notAfter - made.notBefore, String(days)).toBe(expected * DAY);
      const node = new X509Certificate(made.certificatePem);
      expect(Date.parse(node.validFrom)).toBe(made.notBefore);
      expect(Date.parse(node.validTo)).toBe(made.notAfter);
    }
  }, 60_000);

  it.skipIf(!haveOpenssl)(
    'openssl reads the new certificate and verifies it against itself',
    async () => {
      for (const key of [
        { type: 'rsa', bits: 2048 },
        { type: 'ec', curve: 'P-256' },
      ] as const) {
        const { made } = await renew({ key, dns: ['renewal.test.example'], usages: true });
        const text = spawnSync('openssl', ['x509', '-noout', '-text'], {
          input: made.certificatePem,
        });
        expect(text.status).toBe(0);
        const printed = text.stdout.toString();
        expect(printed).toContain('DNS:renewal.test.example');
        expect(printed).toMatch(/Signature Algorithm: (sha256WithRSAEncryption|ecdsa-with-SHA256)/);
        expect(printed).toContain('CA:FALSE');
        // The public certificate only, in a folder removed at once. Never the key.
        const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-renewal-openssl-'));
        try {
          const file = path.join(dir, 'new.pem');
          fs.writeFileSync(file, made.certificatePem);
          const verified = spawnSync('openssl', ['verify', '-CAfile', file, file]);
          process.stdout.write(
            `\nopenssl x509 -noout -text (${key.type}): exit ${String(text.status)}; ` +
              `openssl verify -CAfile self self: exit ${String(verified.status)} "${verified.stdout.toString().trim().replace(file, 'new.pem')}"\n`,
          );
          expect(verified.status).toBe(0);
          expect(verified.stdout.toString()).toContain('OK');
        } finally {
          fs.rmSync(dir, { recursive: true, force: true });
        }
      }
    },
    60_000,
  );

  it('a TLS client that trusts only the new certificate connects to a server using the new pair', async () => {
    for (const key of [
      { type: 'rsa', bits: 2048 },
      { type: 'ec', curve: 'P-256' },
    ] as const) {
      const { old, made } = await renew({ key, dns: ['renewal.test.example'], usages: true });
      const server = tls.createServer({ key: made.keyPem, cert: made.certificatePem }, (socket) =>
        socket.end(),
      );
      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
      const port = (server.address() as AddressInfo).port;
      const connect = (ca: string) =>
        new Promise<{ authorized: boolean; fingerprint: string | null }>((resolve) => {
          const socket = tls.connect(
            { host: '127.0.0.1', port, servername: 'renewal.test.example', ca: [ca] },
            () => {
              const fingerprint = socket.getPeerX509Certificate()?.fingerprint256 ?? null;
              resolve({ authorized: socket.authorized, fingerprint });
              socket.destroy();
            },
          );
          socket.on('error', () => resolve({ authorized: false, fingerprint: null }));
        });
      try {
        const trusted = await connect(made.certificatePem);
        expect(trusted.authorized, key.type).toBe(true);
        expect(trusted.fingerprint?.replaceAll(':', '').toLowerCase()).toBe(made.fingerprint);
        // A client that trusts only the old certificate does not.
        expect((await connect(old.certificatePem)).authorized).toBe(false);
        process.stdout.write(
          `\nTLS handshake (${key.type}): client trusting only the new certificate -> authorized, presented fingerprint equals the prepared one; client trusting only the old one -> refused\n`,
        );
      } finally {
        await new Promise((resolve) => server.close(resolve));
      }
    }
  }, 60_000);
});
