import { describe, expect, it } from 'vitest';
import {
  CERT_HAND_KINDS,
  CERT_HAND_KINDS_BUILT,
  CertImportKeyedArgsSchema,
  ImportKeyedCertificateSchema,
  KeyedImportPayloadSchema,
  holdsClearKey,
  isCertHandTool,
} from '../src';

// M29 C4, task 6.1: the contract of the import of a certificate with its private key. No
// key exists here: the marker of one is built from its parts.

const ID = '0d700000-0000-4000-8000-000000000001';
const DASHES = '-'.repeat(5);
const sealed = { enc: 'A'.repeat(43), ct: 'B'.repeat(200) };

describe('the import of a certificate with its private key: the contract', () => {
  it('every kind of the record runs, and the tool is a command by hand', () => {
    expect([...CERT_HAND_KINDS_BUILT].sort()).toEqual([...CERT_HAND_KINDS].sort());
    expect(isCertHandTool('certificate.import_keyed')).toBe(true);
  });

  it('the route’s body and the command’s arguments have no field for a key, a file or a password', () => {
    const body = { actionId: ID, alias: 'made-up', format: 'pem', sealed };
    expect(ImportKeyedCertificateSchema.safeParse(body).success).toBe(true);
    const args = { action_id: ID, alias: 'made-up', format: 'pkcs12', sealed };
    expect(CertImportKeyedArgsSchema.safeParse(args).success).toBe(true);
    for (const extra of ['key_pem', 'keyPem', 'password', 'file_b64', 'certificate_pem']) {
      expect(ImportKeyedCertificateSchema.safeParse({ ...body, [extra]: 'x' }).success).toBe(false);
      expect(CertImportKeyedArgsSchema.safeParse({ ...args, [extra]: 'x' }).success).toBe(false);
    }
    // Sealed text only: base64url, bounded.
    for (const bad of [
      { enc: sealed.enc, ct: 'not base64url!' },
      { enc: sealed.enc, ct: 'C'.repeat(200_001) },
      { enc: 'A'.repeat(65), ct: sealed.ct },
      { enc: sealed.enc },
    ]) {
      expect(ImportKeyedCertificateSchema.safeParse({ ...body, sealed: bad }).success).toBe(false);
    }
  });

  it('a body with the marker of a private key, or a field named as a key, a file or a password, is seen at any depth', () => {
    const marker = (kind: string) => `${DASHES}BEGIN ${kind}PRIVATE KEY${DASHES}`;
    for (const kind of ['', 'RSA ', 'EC ', 'ENCRYPTED ', 'OPENSSH ']) {
      expect(holdsClearKey({ alias: `x ${marker(kind)} y` }), kind).toBe(true);
      expect(holdsClearKey([{ a: { b: [marker(kind)] } }]), kind).toBe(true);
    }
    for (const name of [
      'key',
      'keyPem',
      'key_pem',
      'privateKey',
      'Password',
      'passphrase',
      'pfx',
      'file',
      'file_b64',
    ]) {
      expect(holdsClearKey({ sealed: { [name]: 'x' } }), name).toBe(true);
    }
    // Deeper than any body of these routes: refused, not passed unread.
    let deep: unknown = 'x';
    for (let i = 0; i < 12; i += 1) deep = { a: deep };
    expect(holdsClearKey(deep)).toBe(true);
    // What the browser really sends, and a certificate (public), are not a key.
    expect(holdsClearKey({ actionId: ID, alias: 'made-up', format: 'pem', sealed })).toBe(false);
    expect(holdsClearKey({ certificatePem: `${DASHES}BEGIN CERTIFICATE${DASHES}` })).toBe(false);
    expect(holdsClearKey(null)).toBe(false);
  });

  it('what is sealed is one of two strict forms', () => {
    const pem = { v: 1, format: 'pem', certificate_pem: 'c', key_pem: 'k', password: null };
    const file = { v: 1, format: 'pkcs12', file_b64: 'MIIB', password: '' };
    expect(KeyedImportPayloadSchema.safeParse(pem).success).toBe(true);
    expect(KeyedImportPayloadSchema.safeParse(file).success).toBe(true);
    expect(KeyedImportPayloadSchema.safeParse({ ...pem, file_b64: 'MIIB' }).success).toBe(false);
    expect(KeyedImportPayloadSchema.safeParse({ ...file, password: null }).success).toBe(false);
    expect(KeyedImportPayloadSchema.safeParse({ ...file, file_b64: 'not base64!' }).success).toBe(
      false,
    );
    expect(KeyedImportPayloadSchema.safeParse({ ...pem, v: 2 }).success).toBe(false);
  });
});
