import { describe, expect, it } from 'vitest';
import {
  KEYSTORE_SCAN_CODES,
  NO_CERTIFICATE_PASS,
  certificateStoreReasons,
  evidenceStoreReasons,
} from '../src/index';
import type { CertificateStoresPass, EvidencePackContent } from '../src/index';

// Change certificate-store-reasons: the words for a certificate store that is not read. One
// source for the finding, the two certificate views and the evidence pack. Made-up data only.

const pass = (over: Partial<CertificateStoresPass> = {}): CertificateStoresPass => ({
  plugin: 'ok',
  keystoreScan: 'ok',
  keystoreScanCode: null,
  truststoreScan: 'ok',
  truststoreScanCode: null,
  ...over,
});
const both = (code: string | null, over: Partial<CertificateStoresPass> = {}) =>
  pass({
    keystoreScan: 'unavailable',
    keystoreScanCode: code,
    truststoreScan: 'unavailable',
    truststoreScanCode: code,
    ...over,
  });
const none = { plugin: 0, handshake: 0, engineKeystore: 0, javaTruststore: 0 };
const textOf = (reasons: ReturnType<typeof certificateStoreReasons>): string =>
  reasons.map((r) => [r.what, r.why, r.known, r.next].join(' ')).join(' ');

describe('words for a certificate store that is not read', () => {
  const cases: [string, CertificateStoresPass][] = [
    ...KEYSTORE_SCAN_CODES.map((code): [string, CertificateStoresPass] => [code, both(code)]),
    ['off', both(null, { keystoreScan: 'off', truststoreScan: 'off' })],
    ['failed, no code', both(null, { keystoreScan: 'failed', truststoreScan: 'failed' })],
    ['plugin failed', pass({ plugin: 'failed' })],
    ['a code of a later version', both('made_up_later_code')],
  ];

  it.each(cases)('%s: store, reason, what is known, next step, and no promise', (_name, one) => {
    for (const plugin of ['ok', 'not_installed', 'failed']) {
      for (const counts of [undefined, none, { ...none, plugin: 3, handshake: 2 }]) {
        const reasons = certificateStoreReasons({ ...one, plugin: plugin }, counts);
        if (_name === 'plugin failed' && plugin !== 'failed') continue;
        expect(reasons.length).toBeGreaterThan(0);
        for (const reason of reasons) {
          expect(reason.what).toMatch(/not read/);
          for (const words of [reason.why, reason.known, reason.next]) {
            expect(words).toMatch(/^[A-Z].{15,}\.$/s);
          }
          expect(reason.known).toContain('Not known: ');
        }
        const text = textOf(reasons);
        // No verdict, and never the way a keystore and its password would cross the network.
        expect(text).not.toMatch(/\b(compliant|safe|complete|fine|certified|secure)\b/i);
        expect(text).not.toMatch(/\bshared?\b|\bmount|\\\\/i);
      }
    }
  });

  it('every code has words of its own', () => {
    const why = KEYSTORE_SCAN_CODES.map((code) => certificateStoreReasons(both(code))[0]!.why);
    expect(new Set(why).size).toBe(KEYSTORE_SCAN_CODES.length);
    expect(why.join(' ')).not.toContain('no words for');
    expect(certificateStoreReasons(both('made_up_later_code'))[0]!.why).toContain(
      'no words for: made_up_later_code',
    );
    // A word of JavaScript's own is no code.
    expect(certificateStoreReasons(both('constructor'))[0]!.why).toContain('no words for');
  });

  it('another machine: by design, optional, and the finding stays open with the plugin', () => {
    const [reason, ...more] = certificateStoreReasons(
      both('engine_on_another_machine', { plugin: 'not_installed' }),
      { ...none, handshake: 2 },
    );
    expect(more).toEqual([]);
    expect(reason!.stores).toEqual(['engine_keystore', 'java_truststore']);
    expect(reason!.why).toContain('another machine than the gateway’s');
    expect(reason!.why).toContain('by design, not a fault');
    expect(reason!.known).toContain('2 certificates that the gateway saw at TLS handshakes');
    expect(reason!.known).toContain('The TLS Manager plugin is not on the engine.');
    expect(reason!.next).toMatch(/^Optional: install the TLS Manager plugin/);
    expect(reason!.next).toContain('these two stores are still not read');
    expect(reason!.next).toContain('the compliance finding stays open');
    expect(reason!.next).toContain('accept an exception');
    expect(reason!.next).toContain('Windows 10 version 1607 or Windows Server 2016');
    // An engine that has the plugin is not told to install it.
    const has = certificateStoreReasons(both('engine_on_another_machine'), none)[0]!;
    expect(has.next).not.toContain('install the TLS Manager');
    expect(has.next).toContain('stays open');
  });

  it('a file the gateway may not read: read access, with its trade named', () => {
    const [reason] = certificateStoreReasons(both('properties_unreadable'));
    expect(reason!.why).toContain('refused access');
    expect(reason!.next).toContain('read access');
    expect(reason!.next).toContain('keystore password');
  });

  it('says only what is stored', () => {
    const known = certificateStoreReasons(both('no_properties'), none)[0]!.known;
    expect(known).toContain('no certificate from a TLS handshake');
    expect(known).toContain('0 certificates from the stores of the TLS Manager plugin');
    expect(
      certificateStoreReasons(both('no_properties'), { ...none, engineKeystore: 1 })[0]!.known,
    ).toContain('1 certificate from an earlier read');
  });

  it('two reasons are two entries, and a store that was read is not named', () => {
    const reasons = certificateStoreReasons(
      both('keystore_unreadable', { truststoreScanCode: 'no_java_home' }),
    );
    expect(reasons.map((r) => r.stores)).toEqual([['engine_keystore'], ['java_truststore']]);
    const one = certificateStoreReasons(
      pass({ truststoreScan: 'unavailable', truststoreScanCode: 'no_java_home' }),
    );
    expect(one).toHaveLength(1);
    expect(textOf(one)).not.toContain('engine keystore');
    expect(certificateStoreReasons(pass())).toEqual([]);
    // No plugin is no store that is not read.
    expect(certificateStoreReasons(pass({ plugin: 'not_installed' }))).toEqual([]);
  });
});

describe('the same words in an evidence pack', () => {
  const content = (passes: unknown[]): EvidencePackContent =>
    ({
      sections: {
        inventory: { engines: { rows: [{ id: 'e1', name: 'made-up-one' }] } },
        certificates: { passes },
      },
    }) as unknown as EvidencePackContent;
  const stored = { engineId: 'e1', code: 'ok', ...both(null) };

  it('a pack without the codes says nothing of them', () => {
    const old: Record<string, unknown> = { ...stored };
    delete old.keystoreScanCode;
    delete old.truststoreScanCode;
    expect(evidenceStoreReasons(content([old]))).toBeUndefined();
  });

  it('names the engine, the stores and the reason; an engine with no pass is not left out', () => {
    const said = evidenceStoreReasons(
      content([
        { ...stored, ...both('engine_on_another_machine') },
        { ...stored, ...pass(), engineId: 'e2' },
        { engineId: 'e3', code: 'not_collected', ...both(null), keystoreScan: null },
      ]),
    );
    expect(said?.map((e) => [e.engineId, e.engineName])).toEqual([
      ['e1', 'made-up-one'],
      ['e3', 'An engine'],
    ]);
    expect(said?.[0]?.reasons[0]?.why).toContain('another machine');
    expect(said?.[1]?.reasons[0]?.why).toBe(NO_CERTIFICATE_PASS);
  });
});
