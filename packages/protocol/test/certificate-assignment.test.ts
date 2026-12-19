import { describe, expect, it } from 'vitest';
import {
  assignCertificateInputSchema,
  canonicalChannelEdits,
  canonicalTlsAssignment,
  isPlainAlias,
  tlsAssignmentOf,
  updatePayloadSchemas,
} from '../src/index';

// M16: the two forms of the sealed payload of `channel.update`, and the tool's input. Every
// alias, id and script here is made up.

const ID = '11111111-2222-4333-8444-555555555555';
const PRINT = 'ab'.repeat(32);
const payload = updatePayloadSchemas['channel.update'];

describe('the sealed payload of channel.update', () => {
  it('a payload sealed before M16 still parses, as the edits it was', () => {
    // Exactly what fivo_update_channel has always sealed: canonicalChannelEdits.
    const edits = [
      { script: 'transformer_step' as const, metaDataId: 0, step: 1, code: '// made-up step' },
      { script: 'deploy' as const, code: '// made-up deploy' },
    ];
    const sealed = canonicalChannelEdits(edits);
    const parsed = payload.parse(JSON.parse(sealed));
    expect('edits' in parsed && parsed.edits).toEqual([edits[1], edits[0]]);
    expect(JSON.stringify(parsed)).toBe(sealed);
  });

  it('the tls form parses, and its canonical text is what is sealed', () => {
    const tls = tlsAssignmentOf({
      metaDataId: 1,
      clientCertificate: { alias: 'made-up-client', fingerprint: PRINT },
      trustedCertificates: [
        { alias: 'made-up-b', fingerprint: PRINT },
        { alias: 'made-up-a', fingerprint: PRINT.replace('a', 'c') },
      ],
      trustSystemCertificates: false,
      selfSignedChecksOff: true,
      hostnameCheckOff: true,
    });
    const text = canonicalTlsAssignment(tls);
    expect(text).toBe(
      '{"tls":{"metaDataId":1,"clientCertificate":"made-up-client","trustedCertificates":' +
        '["made-up-b","made-up-a"],"trustSystemCertificates":false,"revocationChecksOff":true,' +
        '"hostnameCheckOff":true}}',
    );
    const parsed = payload.parse(JSON.parse(text));
    expect('tls' in parsed && parsed.tls).toEqual(tls);
    // Aliases and switches only: no fingerprint, no key, no certificate body.
    expect(text).not.toContain(PRINT);
  });

  it('strict: never both forms, never another field, never an empty one', () => {
    const edits = [{ script: 'deploy', code: '// made-up' }];
    const tls = { metaDataId: 0, serverCertificate: 'made-up-server' };
    for (const bad of [
      { edits, tls },
      { tls, other: 1 },
      { edits, other: 1 },
      { tls: { ...tls, clientAuthMode: 'REQUIRED' } },
      { tls: { ...tls, revocationChecksOff: false } },
      { tls: { ...tls, trustedCertificates: [] } },
      { tls: { serverCertificate: 'made-up-server' } },
      { tls: null },
      {},
    ]) {
      expect(payload.safeParse(bad).success, JSON.stringify(bad)).toBe(false);
    }
    expect(payload.safeParse({ tls }).success).toBe(true);
    expect(payload.safeParse({ edits }).success).toBe(true);
  });
});

describe('the input of fivo_assign_certificate', () => {
  const base = { engineId: ID, channelRowId: ID, metaDataId: 0, reason: 'made-up reason' };
  it('takes the fields of the design and no other', () => {
    const ref = { alias: 'made-up-server', fingerprint: PRINT.toUpperCase() };
    expect(
      assignCertificateInputSchema.safeParse({ ...base, serverCertificate: ref }).success,
    ).toBe(true);
    for (const bad of [
      { ...base, serverCertificate: { alias: 'made-up-server' } },
      { ...base, serverCertificate: { ...ref, fingerprint: 'ab:cd' } },
      { ...base, serverCertificate: { ...ref, pem: 'made-up' } },
      { ...base, selfSignedChecksOff: false },
      { ...base, hostnameCheckOff: false },
      { ...base, trustedCertificates: [] },
      { ...base, trustedCertificates: Array.from({ length: 11 }, () => ref) },
      { ...base, clientAuthMode: 'REQUIRED' },
      { ...base, enabled: false },
      { ...base, metaDataId: -1 },
      { engineId: ID, channelRowId: ID, metaDataId: 0, serverCertificate: ref },
    ]) {
      expect(assignCertificateInputSchema.safeParse(bad).success, JSON.stringify(bad)).toBe(false);
    }
  });

  it('a plain alias: what a person can be shown', () => {
    for (const alias of [
      'made-up-server',
      'Partner CA #2',
      'wild*card.example.invalid',
      'a',
      'CN=made-up',
    ]) {
      expect(isPlainAlias(alias), alias).toBe(true);
    }
    for (const alias of [
      '',
      ' leading',
      'trailing ',
      'semi;colon',
      'com,ma',
      'quo"te',
      'co:lon',
      'line\nbreak',
      'x'.repeat(101),
      'ünïcode',
    ]) {
      expect(isPlainAlias(alias), alias).toBe(false);
    }
    expect(isPlainAlias('x'.repeat(100))).toBe(true);
  });
});
