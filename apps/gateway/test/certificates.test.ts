/**
 * M13 CC3: the certificate parser of the gateway (packages/engine-connector reads/certificates)
 * on generated certificates: fields, fingerprint, channel names to ids, and that the PEM and
 * the private key never reach the result.
 */
import { X509Certificate, createHash } from 'node:crypto';
import { beforeAll, describe, expect, it } from 'vitest';
import { certificateFields, novamapStore } from '@fivo/engine-connector';
import type { EngineSession } from '@fivo/engine-connector';
import { KEYSTORE_SCAN_CODES, KEYSTORE_SCAN_CODE_BEFORE } from '@fivo/protocol';
import { joinCertificates } from '@fivo/protocol';
import type { Payload } from '@fivo/protocol';
import { CertificateSync, noScan } from '../src/certificates';
import type { CertificateDeps } from '../src/certificates';
import type { Logger } from '../src/log';
import { makeCert } from './helpers/make-cert';
import type { MadeCert } from './helpers/make-cert';

const CH_A = '11111111-2222-4333-8444-555555555555';
const CH_B = '66666666-7777-4888-9999-aaaaaaaaaaaa';
const NAMES = new Map([
  ['Lab feed in', CH_A],
  ['Results out', CH_B],
]);
const DAY = 86_400_000;

let ca: MadeCert;
let leaf: MadeCert;
let self: MadeCert;
let ec: MadeCert;
const notAfter = Math.floor(Date.now() / 1000) * 1000 + 20 * DAY;

beforeAll(() => {
  ca = makeCert({ cn: 'Fivo Test Root', ca: true });
  leaf = makeCert({
    cn: 'engine.example.test',
    issuer: ca,
    notAfter,
    dns: ['engine.example.test', 'alt.example.test'],
  });
  self = makeCert({ cn: 'self.example.test' });
  ec = makeCert({ cn: 'ec.example.test', ec: true, issuer: ca });
});

describe('certificateFields', () => {
  it('reads a CA-signed certificate: names, dates, key, algorithm, fingerprint', () => {
    const fields = certificateFields(leaf.pem);
    expect(fields).toEqual({
      fingerprint_sha256: createHash('sha256').update(leaf.der).digest('hex'),
      subject: 'CN=engine.example.test,O=Fivo Test',
      issuer: 'CN=Fivo Test Root,O=Fivo Test',
      san_dns: ['engine.example.test', 'alt.example.test'],
      not_before: expect.any(Number),
      not_after: notAfter,
      key_algorithm: 'rsa',
      key_size: 2048,
      signature_algorithm: 'SHA256withRSA',
      self_signed: false,
      is_ca: false,
    });
    // The same from DER bytes (the keystore readers hand over DER).
    expect(certificateFields(leaf.der)).toEqual(fields);
  });

  it('knows a self-signed certificate, a CA and an EC key', () => {
    expect(certificateFields(self.pem)).toMatchObject({ self_signed: true, is_ca: false });
    expect(certificateFields(ca.pem)).toMatchObject({ self_signed: true, is_ca: true });
    expect(certificateFields(ec.pem)).toMatchObject({
      key_algorithm: 'ec',
      key_size: 256,
      self_signed: false,
    });
  });

  it('caps the DNS names at 50', () => {
    const many = makeCert({
      cn: 'many.example.test',
      dns: Array.from({ length: 60 }, (_, i) => `n${i}.example.test`),
    });
    expect(certificateFields(many.pem)?.san_dns).toHaveLength(50);
  });

  it('answers undefined for anything that is not a certificate, and never throws', () => {
    for (const bad of ['', 'FAKE-PEM-CERT-BODY', leaf.keyPem, Buffer.from([0x30, 0x03, 1, 2, 3])]) {
      expect(certificateFields(bad)).toBeUndefined();
    }
  });
});

describe('the NovaMap TLS Manager adapter', () => {
  const body = () => ({
    list: {
      localCertificate: [
        {
          alias: 'engine',
          certificate: leaf.pem,
          key: leaf.keyPem,
          channelsInUse: { string: ['Lab feed in', 'Results out', 'No such channel'] },
        },
        // One name comes as a bare string, not an array.
        {
          alias: 'self',
          certificate: self.pem,
          key: self.keyPem,
          channelsInUse: { string: 'Results out' },
        },
        { alias: 'broken', certificate: 'FAKE-PEM-CERT-BODY', key: 'FAKE-PEM-PRIVATE-BODY' },
      ],
    },
  });

  it('maps channel names to ids, counts what it drops, and keeps no PEM and no key', () => {
    const store = novamapStore('local', body(), NAMES, 100);
    expect(store.unparsed).toBe(1);
    expect(store.unmatched_channels).toBe(1);
    expect(store.certificates.map((c) => [c.alias, c.has_private_key, c.channel_ids])).toEqual([
      ['engine', true, [CH_A, CH_B]],
      ['self', true, [CH_B]],
    ]);
    expect(store.certificates[0]?.fingerprint_sha256).toBe(
      new X509Certificate(leaf.pem).fingerprint256.replaceAll(':', '').toLowerCase(),
    );
    const text = JSON.stringify(store);
    for (const planted of [
      'BEGIN',
      'PRIVATE',
      'FAKE-PEM',
      leaf.pem.split('\n')[1],
      leaf.keyPem.split('\n')[1],
    ]) {
      expect(text).not.toContain(planted);
    }
    expect(Object.keys(store.certificates[0] ?? {}).sort()).toEqual(
      [
        'alias',
        'channel_ids',
        'fingerprint_sha256',
        'has_private_key',
        'is_ca',
        'issuer',
        'key_algorithm',
        'key_size',
        'not_after',
        'not_before',
        'san_dns',
        'self_signed',
        'signature_algorithm',
        'store',
        'subject',
      ].sort(),
    );
  });

  it('a trusted item never reports a key; a single item and an empty set both read', () => {
    const one = novamapStore(
      'trusted',
      {
        list: {
          trustedCertificate: { alias: 'root', certificate: ca.pem, key: 'x', channelsInUse: '' },
        },
      },
      NAMES,
      100,
    );
    expect(one.certificates).toHaveLength(1);
    expect(one.certificates[0]).toMatchObject({
      alias: 'root',
      has_private_key: false,
      channel_ids: [],
    });
    expect(novamapStore('trusted', { list: null }, NAMES, 100).certificates).toEqual([]);
  });
});

describe('the certificate pass', () => {
  const session = (answers: Record<string, { status: number; body: string }>) => {
    const calls: string[] = [];
    return {
      calls,
      session: {
        call: async (spec: { path: string }) => {
          calls.push(spec.path);
          return answers[spec.path] ?? { status: 404, body: '' };
        },
      } as unknown as EngineSession,
    };
  };
  const harness = (scan?: CertificateDeps['scan']) => {
    const frames: Payload<'certificates'>[] = [];
    const logs: string[] = [];
    const write = (event: string, fields?: unknown) => logs.push(JSON.stringify({ event, fields }));
    const clock = { now: 1_000_000 };
    const sync = new CertificateSync({
      send: async (frame) => {
        frames.push(frame);
        return true;
      },
      now: () => clock.now,
      log: { info: write, warn: write, error: write } as unknown as Logger,
      ...(scan ? { scan } : {}),
    });
    return { sync, frames, logs, clock };
  };
  const CHANNELS = [
    { channel_id: CH_A, name: 'Lab feed in' },
    { channel_id: CH_B, name: 'Results out' },
  ];
  const plugin = () => ({
    '/api/tlsmanager/localCertificates': {
      status: 200,
      body: JSON.stringify({
        list: {
          localCertificate: {
            alias: 'engine',
            certificate: leaf.pem,
            key: leaf.keyPem,
            channelsInUse: { string: ['Lab feed in', 'Unknown'] },
          },
        },
      }),
    },
    '/api/tlsmanager/trustedCertificates': {
      status: 200,
      body: JSON.stringify({
        list: { trustedCertificate: { alias: 'root', certificate: ca.pem } },
      }),
    },
  });

  it('sends metadata only, at most every six hours; the PEM and the key stay on the gateway', async () => {
    const { sync, frames, logs, clock } = harness();
    const engine = session(plugin());
    await sync.run('engine-1', engine.session, CHANNELS);
    expect(engine.calls.sort()).toEqual([
      '/api/tlsmanager/localCertificates',
      '/api/tlsmanager/trustedCertificates',
    ]);
    expect(frames).toHaveLength(1);
    expect(frames[0]).toMatchObject({
      engine_id: 'engine-1',
      pass: 1,
      complete: true,
      part: 1,
      parts: 1,
    });
    const pass = joinCertificates(frames.map((frame) => frame.data));
    expect(pass).toMatchObject({
      complete: true,
      plugin: 'ok',
      keystore_scan: 'off',
      truststore_scan: 'off',
      unmatched_channels: 1,
      unparsed: 0,
    });
    expect(
      pass?.certificates.map((c) => [
        c.source,
        c.ownership,
        c.alias,
        c.has_private_key,
        c.channel_ids,
      ]),
    ).toEqual([
      ['novamap_local', 'own', 'engine', true, [CH_A]],
      ['novamap_trusted', 'partner', 'root', false, []],
    ]);
    const everything = JSON.stringify([frames, logs]);
    for (const planted of [
      'BEGIN',
      'PRIVATE KEY',
      leaf.pem.split('\n')[1],
      leaf.keyPem.split('\n')[1],
    ]) {
      expect(everything).not.toContain(planted);
    }
    // Only ids, counts and fixed words are logged: no alias, no subject.
    expect(logs.join('\n')).not.toContain('example.test');
    expect(logs.join('\n')).toContain('certificates.sent');

    clock.now += 6 * 3_600_000 - 1;
    await sync.run('engine-1', engine.session, CHANNELS);
    expect(frames).toHaveLength(1);
    clock.now += 1;
    await sync.run('engine-1', engine.session, CHANNELS);
    expect(frames).toHaveLength(2);
    expect(frames[1]?.pass).toBe(2);
    // The hub refused a pass: the next sync sends again.
    sync.forget('engine-1');
    await sync.run('engine-1', engine.session, CHANNELS);
    expect(frames).toHaveLength(3);
  });

  it('no plugin: a complete pass with nothing; a failing plugin: not complete', async () => {
    const none = harness();
    await none.sync.run('engine-1', session({}).session, CHANNELS);
    expect(joinCertificates(none.frames.map((f) => f.data))).toMatchObject({
      complete: true,
      plugin: 'not_installed',
      certificates: [],
    });
    const failing = harness();
    await failing.sync.run(
      'engine-1',
      session({
        '/api/tlsmanager/localCertificates': { status: 500, body: 'FAKE-ENGINE-STACK-TRACE' },
      }).session,
      CHANNELS,
    );
    expect(failing.frames[0]?.complete).toBe(false);
    expect(joinCertificates(failing.frames.map((f) => f.data))).toMatchObject({
      complete: false,
      plugin: 'failed',
    });
    expect(JSON.stringify([failing.frames, failing.logs])).not.toContain('FAKE-ENGINE');
  });

  it('a keystore scan that is unavailable is reported and the pass carries on; one that throws is failed', async () => {
    const unavailable = harness(async () => ({
      keystore: noScan('unavailable', 'no_properties'),
      truststore: noScan('unavailable', 'no_java_home'),
    }));
    await unavailable.sync.run('engine-1', session(plugin()).session, CHANNELS);
    const pass = joinCertificates(unavailable.frames.map((f) => f.data));
    expect(pass).toMatchObject({
      complete: true,
      keystore_scan: 'unavailable',
      keystore_scan_code: 'no_properties',
      truststore_scan: 'unavailable',
      truststore_scan_code: 'no_java_home',
    });
    expect(pass?.certificates).toHaveLength(2);
    const throwing = harness(async () => {
      throw new Error('FAKE-cc3-storepass in a message');
    });
    await throwing.sync.run('engine-1', session(plugin()).session, CHANNELS);
    expect(joinCertificates(throwing.frames.map((f) => f.data))).toMatchObject({
      complete: false,
      keystore_scan: 'failed',
      truststore_scan: 'failed',
    });
    expect(JSON.stringify([throwing.frames, throwing.logs])).not.toContain('FAKE-cc3');
  });

  describe('a hub that does not know the newer scan codes', () => {
    /** The link of a hub: an older one refuses a whole pass for one code it does not know. */
    const world = (knows: { newer: boolean; stores?: boolean }) => {
      const stored: (string | null)[][] = [];
      const answers: string[] = [];
      const logs: string[] = [];
      let at = 1_000_000;
      const write = (event: string) => logs.push(event);
      const sync: CertificateSync = new CertificateSync({
        send: async (frame) => {
          const pass = joinCertificates([frame.data]);
          const codes = [pass?.keystore_scan_code ?? null, pass?.truststore_scan_code ?? null];
          const unknown = codes.some(
            (code) => code === 'engine_on_another_machine' || code === 'properties_unreadable',
          );
          if (knows.stores === false || (unknown && !knows.newer)) {
            answers.push('refused');
            // The answer comes on the link, after the send.
            setTimeout(() => void sync.rejected(frame.engine_id), 0);
          } else {
            answers.push('stored');
            stored.push([...codes, String(pass?.certificates.length)]);
          }
          return true;
        },
        now: () => at,
        log: { info: write, warn: write, error: write } as unknown as Logger,
        scan: async () => ({
          keystore: noScan('unavailable', 'engine_on_another_machine'),
          truststore: noScan('unavailable', 'engine_on_another_machine'),
        }),
      });
      const run = async () => {
        at += 60_000;
        await sync.run('engine-1', session(plugin()).session, CHANNELS);
        await new Promise((resolve) => setTimeout(resolve, 20));
      };
      return { sync, run, stored, answers, logs, knows, later: (ms: number) => (at += ms) };
    };
    const NEWER = ['engine_on_another_machine', 'engine_on_another_machine', '2'];
    const OLDER = ['no_properties', 'no_properties', '2'];

    it('gets the refused pass again at once in the older words, with its certificates', async () => {
      const w = world({ newer: false });
      await w.run();
      expect(w.answers).toEqual(['refused', 'stored']);
      expect(w.stored).toEqual([OLDER]);
      expect(w.logs).toContain('certificates.older_words');
      // Stored: nothing more is due for six hours, and then no new code is tried on this link.
      await w.run();
      expect(w.answers).toHaveLength(2);
      w.later(7 * 60 * 60 * 1000);
      await w.run();
      expect(w.answers).toEqual(['refused', 'stored', 'stored']);
      expect(w.stored).toEqual([OLDER, OLDER]);
    });

    it('a new link tries the codes again: a newer hub stores them, an older one refuses once', async () => {
      const w = world({ newer: false });
      await w.run();
      w.sync.linkUp();
      await w.run();
      expect(w.answers).toEqual(['refused', 'stored', 'refused', 'stored']);
      w.knows.newer = true;
      w.sync.linkUp();
      await w.run();
      expect(w.stored).toEqual([OLDER, OLDER, NEWER]);
      // A hub that knows the codes is not asked again at each link.
      w.sync.linkUp();
      await w.run();
      expect(w.answers).toHaveLength(5);
    });

    it('a pass refused for another cause is refused in both words, then waits for the next sync', async () => {
      const w = world({ newer: true, stores: false });
      await w.run();
      expect(w.answers).toEqual(['refused', 'refused']);
      // As before this change: one try at each inventory sync, and the cause is not hidden.
      await w.run();
      await w.run();
      expect(w.answers).toEqual(['refused', 'refused', 'refused', 'refused']);
      expect(w.logs.filter((event) => event === 'certificates.older_words')).toHaveLength(1);
      w.knows.stores = true;
      await w.run();
      expect(w.stored).toEqual([OLDER]);
      w.sync.linkUp();
      await w.run();
      expect(w.stored).toEqual([OLDER, NEWER]);
    });

    it('every code a hub of before 2027 does not know has an older word it knows', () => {
      const before = [
        'no_properties',
        'no_keystore_path',
        'keystore_unreadable',
        'keystore_too_large',
        'keystore_format',
        'keystore_type_unsupported',
        'integrity_check_failed',
        'no_java_home',
        'truststore_unreadable',
      ];
      for (const code of KEYSTORE_SCAN_CODES) {
        expect(before, code).toContain(KEYSTORE_SCAN_CODE_BEFORE[code] ?? code);
      }
    });
  });
});
