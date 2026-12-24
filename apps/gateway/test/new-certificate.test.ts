import 'reflect-metadata';
import { X509Certificate, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import * as x509 from '@peculiar/x509';
import { describe, expect, it } from 'vitest';
import { makeNewPair } from '../src/new-certificate';

// M29 C3a (task 1.2): the certificate a creation makes, parsed and checked field by field
// and verified against its own key. Names are made up.

const NOW = Date.parse('2026-12-24T15:00:30.500Z');
const DAY = 86_400_000;

describe('a new self-signed certificate', () => {
  it('RSA 2048: subject, issuer, dates, serial, extensions and names are as asked, and it verifies under its own key', async () => {
    const pair = await makeNewPair(
      {
        common_name: 'Made-Up.Example.Test',
        dns_names: ['second.example.test', '*.wild.example.test'],
        organization_name: 'Made-Up Clinic (Test), North',
        validity_days: 825,
        key_kind: 'rsa_2048',
      },
      { now: NOW },
    );
    const certificate = new X509Certificate(pair.certificatePem);
    expect(pair.certificatePem.match(/BEGIN CERTIFICATE/g)).toHaveLength(1);
    // Subject and issuer: O then CN, the same bytes.
    expect(certificate.subject).toBe('O=Made-Up Clinic (Test)\\, North\nCN=Made-Up.Example.Test');
    expect(certificate.issuer).toBe(certificate.subject);
    // Self-signed, SHA-256, by its own key.
    expect(certificate.verify(certificate.publicKey)).toBe(true);
    const parsed = new x509.X509Certificate(pair.certificatePem);
    expect(parsed.signatureAlgorithm).toMatchObject({
      name: 'RSASSA-PKCS1-v1_5',
      hash: { name: 'SHA-256' },
    });
    // Dates: five minutes before the hub's second, for exactly the days asked.
    const start = Date.parse('2026-12-24T14:55:30.000Z');
    expect(Date.parse(certificate.validFrom)).toBe(start);
    expect(Date.parse(certificate.validTo)).toBe(start + 825 * DAY);
    expect(pair.notBefore).toBe(start);
    expect(pair.notAfter).toBe(start + 825 * DAY);
    // A positive 16-byte serial with no leading zero.
    expect(certificate.serialNumber).toMatch(/^[4-7][0-9A-F]{31}$/);
    // The key.
    expect(certificate.publicKey.asymmetricKeyType).toBe('rsa');
    expect(certificate.publicKey.asymmetricKeyDetails?.modulusLength).toBe(2048);
    expect(pair).toMatchObject({ keyAlgorithm: 'rsa', keySize: 2048 });
    // Extensions: exactly these five.
    expect(parsed.extensions.map((one) => one.type).sort()).toEqual(
      ['2.5.29.14', '2.5.29.15', '2.5.29.17', '2.5.29.19', '2.5.29.37'].sort(),
    );
    const basic = parsed.getExtension(x509.BasicConstraintsExtension);
    expect(basic?.critical).toBe(true);
    expect(basic?.ca).toBe(false);
    expect(certificate.ca).toBe(false);
    const usage = parsed.getExtension(x509.KeyUsagesExtension);
    expect(usage?.critical).toBe(true);
    expect(usage?.usages).toBe(
      x509.KeyUsageFlags.digitalSignature | x509.KeyUsageFlags.keyEncipherment,
    );
    const extended = parsed.getExtension(x509.ExtendedKeyUsageExtension);
    expect(extended?.critical).toBe(false);
    expect(extended?.usages).toEqual([
      x509.ExtendedKeyUsage.serverAuth,
      x509.ExtendedKeyUsage.clientAuth,
    ]);
    // The names: the common name first (as a DNS name, lower case), then those asked.
    expect(certificate.subjectAltName).toBe(
      'DNS:made-up.example.test, DNS:second.example.test, DNS:*.wild.example.test',
    );
    // The pair: what the key signs, the certificate's key verifies.
    const key = createPrivateKey(pair.keyPem);
    // PKCS#8, unencrypted. (Written as a pattern: the public mirror's check refuses any file
    // that holds the header of a key block as plain text.)
    expect(pair.keyPem).toMatch(/^-{5}BEGIN PRIVATE KEY-{5}\n/);
    const proof = Buffer.from('made-up proof');
    expect(verify('sha256', proof, certificate.publicKey, sign('sha256', proof, key))).toBe(true);
    expect(
      createPublicKey(key)
        .export({ type: 'spki', format: 'der' })
        .equals(certificate.publicKey.export({ type: 'spki', format: 'der' })),
    ).toBe(true);
    expect(pair.fingerprint).toBe(certificate.fingerprint256.replaceAll(':', '').toLowerCase());
  });

  it('a common name that is not a DNS name and no names asked: no subject alternative name; no organization: CN alone', async () => {
    const pair = await makeNewPair(
      {
        common_name: 'Made-up interface 7',
        dns_names: [],
        organization_name: null,
        validity_days: 365,
        key_kind: 'ec_p256',
      },
      { now: NOW },
    );
    const certificate = new X509Certificate(pair.certificatePem);
    expect(certificate.subject).toBe('CN=Made-up interface 7');
    expect(certificate.subjectAltName).toBeUndefined();
    expect(certificate.publicKey.asymmetricKeyDetails?.namedCurve).toBe('prime256v1');
    expect(certificate.verify(certificate.publicKey)).toBe(true);
    expect(Date.parse(certificate.validTo) - Date.parse(certificate.validFrom)).toBe(365 * DAY);
    const parsed = new x509.X509Certificate(pair.certificatePem);
    expect(parsed.getExtension(x509.KeyUsagesExtension)?.usages).toBe(
      x509.KeyUsageFlags.digitalSignature,
    );
    expect(pair).toMatchObject({ keyAlgorithm: 'ec', keySize: 256 });
  });

  it('RSA 4096, and two creations never share a key or a serial', async () => {
    const fields = {
      common_name: 'made-up.example.test',
      dns_names: ['made-up.example.test'],
      organization_name: null,
      validity_days: 400,
      key_kind: 'rsa_4096' as const,
    };
    const a = await makeNewPair(fields, { now: NOW });
    const b = await makeNewPair({ ...fields, key_kind: 'rsa_2048' }, { now: NOW });
    const first = new X509Certificate(a.certificatePem);
    expect(first.publicKey.asymmetricKeyDetails?.modulusLength).toBe(4096);
    // Already among the names: not named twice.
    expect(first.subjectAltName).toBe('DNS:made-up.example.test');
    expect(a.fingerprint).not.toBe(b.fingerprint);
    expect(first.serialNumber).not.toBe(new X509Certificate(b.certificatePem).serialNumber);
  }, 60_000);
});
