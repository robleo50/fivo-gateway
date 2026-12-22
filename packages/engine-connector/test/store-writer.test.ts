import { generateKeyPairSync } from 'node:crypto';
import fs from 'node:fs';
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import {
  EngineSession,
  RuntimeAllowList,
  RuntimeAllowListError,
  STORE_WRITE_CALLS,
  storeBodyFits,
} from '../src/index';
import type { CertificateStoreWriter } from '../src/index';
import type { RequestSpec } from '../src/allowlist';
import { FakePluginEngine, STACK_MARKER } from './helpers/fake-plugin-engine';
import { makeSelfSignedCertificate } from './helpers/self-signed';
import type { TestCertificate } from './helpers/self-signed';

// M15 task 4.1 and 4.7: the two certificate store PUTs pass the allow-list only for the
// session's store writer, and the fake plugin behaves as the plugin was recorded. Keys and
// certificates are made in this run; names are made up.

const LOCAL = '/api/tlsmanager/localCertificates';
const TRUSTED = '/api/tlsmanager/trustedCertificates';

/** A certificate whose base64 ends with padding, or does not: the plugin tells them apart. */
function certificateWithPadding(padded: boolean, name: string): TestCertificate {
  for (let extra = 0; extra < 6; extra++) {
    const made = makeSelfSignedCertificate(name + 'x'.repeat(extra));
    if (made.cert.includes('=\n-----END') === padded) return made;
  }
  throw new Error('no such certificate made');
}

let a: TestCertificate;
let b: TestCertificate;
let bPadded: TestCertificate;
let t1: TestCertificate;
let t2: TestCertificate;
let ec: { cert: string; pkcs8: string; sec1: string };
beforeAll(() => {
  a = makeSelfSignedCertificate('made-up-a');
  b = certificateWithPadding(false, 'made-up-b');
  bPadded = certificateWithPadding(true, 'made-up-b');
  t1 = makeSelfSignedCertificate('made-up-t1');
  t2 = makeSelfSignedCertificate('made-up-t2');
  const pair = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  ec = {
    // What the plugin does with a key that is not the certificate's was not recorded, and
    // nothing here rests on it: the fake does not compare them.
    cert: makeSelfSignedCertificate('made-up-ec').cert,
    pkcs8: pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    sec1: pair.privateKey.export({ type: 'sec1', format: 'pem' }).toString(),
  };
});

let engine: FakePluginEngine | undefined;
afterEach(async () => {
  await engine?.close();
  engine = undefined;
});

const localBody = (entries: unknown[]) => JSON.stringify({ list: { localCertificate: entries } });
const put = (path: string, text: string, query?: Record<string, string>): RequestSpec => ({
  method: 'PUT',
  path,
  ...(query === undefined ? {} : { query }),
  body: { kind: 'tls-store-json', text },
});

describe('the allow-list and the two certificate store PUTs', () => {
  const entry = { alias: 'made-up', certificate: 'c', key: 'k' };

  it('lets them pass only with its own grant, with no query and a body in the one known form', () => {
    const list = new RuntimeAllowList();
    const grant = list.takeStoreWriteGrant();
    const good = put(LOCAL, localBody([entry]));
    expect(list.check(good, grant).id).toBe(STORE_WRITE_CALLS.local);
    const trusted = JSON.stringify({
      list: { trustedCertificate: [{ alias: 'x', certificate: 'c' }] },
    });
    expect(list.check(put(TRUSTED, trusted), grant).id).toBe(STORE_WRITE_CALLS.trusted);

    const refused: [string, RequestSpec, object | undefined][] = [
      ['no grant', good, undefined],
      ['a made-up grant', good, {}],
      ['the grant of another allow-list', good, new RuntimeAllowList().takeStoreWriteGrant()],
      ['a query', put(LOCAL, localBody([entry]), { override: 'true' }), grant],
      [
        'another case of the path',
        put('/api/TLSManager/localCertificates', localBody([entry])),
        grant,
      ],
      ['a longer path', put(`${LOCAL}/x`, localBody([entry])), grant],
      ['no body', { method: 'PUT', path: LOCAL }, grant],
      [
        'another body kind',
        {
          ...good,
          body: { kind: 'channel-json' as unknown as 'channel-xml', text: localBody([entry]) },
        },
        grant,
      ],
      ['the body kind on another call', { ...good, method: 'POST' }, grant],
      ['the trusted element in the local store', put(LOCAL, trusted), grant],
      ['channelsInUse', put(LOCAL, localBody([{ ...entry, channelsInUse: null }])), grant],
      ['an unknown field', put(LOCAL, localBody([{ ...entry, madeUp: 'x' }])), grant],
      ['an entry without a key', put(LOCAL, localBody([{ alias: 'x', certificate: 'c' }])), grant],
      ['an empty field', put(LOCAL, localBody([{ ...entry, certificate: '' }])), grant],
      [
        'one entry as an object',
        put(LOCAL, JSON.stringify({ list: { localCertificate: entry } })),
        grant,
      ],
      ['an empty store', put(LOCAL, localBody([])), grant],
      [
        'a key in the trusted store',
        put(TRUSTED, JSON.stringify({ list: { trustedCertificate: [entry] } })),
        grant,
      ],
      ['text that is not JSON', put(LOCAL, 'x'), grant],
    ];
    for (const [name, spec, with_] of refused) {
      expect(() => list.check(spec, with_), name).toThrow(RuntimeAllowListError);
    }
  });

  it('gives the grant out once', () => {
    const list = new RuntimeAllowList();
    list.takeStoreWriteGrant();
    expect(() => list.takeStoreWriteGrant()).toThrow(RuntimeAllowListError);
    expect(storeBodyFits('local', localBody([entry]))).toBe(true);
  });
});

async function session(withWriter = true) {
  engine = await FakePluginEngine.start();
  const fake = engine;
  let writer: CertificateStoreWriter | undefined;
  let handed = 0;
  const made = new EngineSession({
    baseUrl: fake.url,
    fingerprint: fake.fingerprint,
    serverId: fake.serverId,
    credentials: () => Promise.resolve({ username: fake.user, password: fake.password }),
    timeoutMs: 2000,
    ...(withWriter
      ? {
          storeWriter: (one: CertificateStoreWriter) => {
            writer = one;
            handed++;
          },
        }
      : {}),
  });
  return { fake, made, writer: writer as CertificateStoreWriter, handed: () => handed };
}

describe('the certificate store writer of a session', () => {
  it('another caller of EngineSession.call with the same request is refused before any network activity', async () => {
    const { fake, made, writer, handed } = await session();
    expect(handed()).toBe(1);
    const entries = [{ alias: 'made-up-a', certificate: a.cert, key: a.key }];
    const same = put(LOCAL, localBody(entries));
    await expect(made.call(same)).rejects.toBeInstanceOf(RuntimeAllowListError);
    await expect(made.call(put(TRUSTED, '{}'))).rejects.toBeInstanceOf(RuntimeAllowListError);
    // Not even a login: nothing was opened.
    expect(made.logins).toBe(0);
    expect(fake.requests).toEqual([]);
    // The writer sends exactly that request.
    expect(await writer.put('local', entries)).toBe('written');
    expect(fake.puts).toEqual([{ store: 'local', body: same.body?.text, status: 204 }]);
    expect(fake.stores.local.map((one) => one.alias)).toEqual(['made-up-a']);
  });

  it('a session made without the option hands the writer to nobody', async () => {
    const { made, writer } = await session(false);
    expect(writer).toBeUndefined();
    await expect(
      made.call(put(LOCAL, localBody([{ alias: 'x', certificate: 'c', key: 'k' }]))),
    ).rejects.toBeInstanceOf(RuntimeAllowListError);
  });

  it('sends each PUT once and says what is known: written, not sent, or uncertain', async () => {
    const { fake, made, writer } = await session();
    const one = [{ alias: 'made-up-a', certificate: a.cert, key: a.key }];
    const two = [...one, { alias: 'made-up-b', certificate: b.cert, key: b.key }];
    const puts = () => fake.count('PUT', (path) => path === LOCAL);

    // Refused by the gate (an empty field): nothing is sent, not even a login.
    expect(await writer.put('local', [{ alias: 'x', certificate: '', key: 'k' }])).toBe('not_sent');
    expect(made.logins).toBe(0);

    expect(await writer.put('local', one)).toBe('written');
    // A 500 with the plugin's stack trace: rejected, and the store is as it was.
    expect(
      await writer.put('local', [{ alias: 'x', certificate: 'no certificate', key: a.key }]),
    ).toBe('rejected');
    expect(fake.stores.local).toHaveLength(1);
    // No answer, and the engine did not do it.
    fake.fault = (method) => (method === 'PUT' ? 'drop_before' : undefined);
    expect(await writer.put('local', two)).toBe('uncertain');
    expect(fake.stores.local).toHaveLength(1);
    // No answer, but the engine did it.
    fake.fault = (method) => (method === 'PUT' ? 'drop_after' : undefined);
    expect(await writer.put('local', two)).toBe('uncertain');
    expect(fake.stores.local).toHaveLength(2);
    fake.fault = undefined;
    // Four PUTs reached the engine for four that could be sent: none was sent twice.
    expect(puts()).toBe(4);

    // The engine dropped the session: the 401 says the PUT did not run, so it is sent again.
    fake.dropSessions();
    expect(await writer.put('local', one)).toBe('written');
    expect(puts()).toBe(5);
    expect(made.logins).toBe(2);
    // The trusted store.
    expect(await writer.put('trusted', [{ alias: 'Made-Up-T', certificate: t1.cert }])).toBe(
      'written',
    );
    expect(fake.stores.trusted.map((entry) => entry.alias)).toEqual(['made-up-t']);
  });

  it('takes a 500 as rejected, and a 502, 503 or 504 as uncertain: a proxy may answer so while the engine still runs the PUT', async () => {
    const { fake, writer } = await session();
    const one = [{ alias: 'made-up-a', certificate: a.cert, key: a.key }];
    const puts = () => fake.count('PUT', (path) => path === LOCAL);
    const answered = async (status: number) => {
      fake.fault = (method) => (method === 'PUT' ? status : undefined);
      try {
        return await writer.put('local', one);
      } finally {
        fake.fault = undefined;
      }
    };
    expect(await answered(500)).toBe('rejected');
    expect(await answered(502)).toBe('uncertain');
    expect(await answered(503)).toBe('uncertain');
    expect(await answered(504)).toBe('uncertain');
    // Each was sent once: an uncertain PUT is never sent again.
    expect(puts()).toBe(4);
    // Other statuses stay as they were.
    expect(await answered(501)).toBe('rejected');
    expect(await answered(505)).toBe('rejected');
    expect(await writer.put('local', one)).toBe('written');
    expect(puts()).toBe(7);
  });
});

// --- the recording, replayed against the fake ---------------------------------------------

interface Step {
  step: string;
  local?: unknown;
  trusted?: unknown;
  put?: { path: string; body: unknown; status: number } | number;
  get?: { status: number; body: unknown };
  sentBack?: number;
}

describe('the fake plugin against the recording of 17 Dec 2026', () => {
  const material = (name: string, step: string): string => {
    const texts: Record<string, string> = {
      'certificate:a': a.cert,
      // The recording has two runs of "two certificates in one entry": the first certificate
      // with base64 padding (500) and without (204, the second one silently gone).
      'certificate:b': step === 'two certificates in one entry' ? bPadded.cert : b.cert,
      'certificate:ec': ec.cert,
      'certificate:t1': t1.cert,
      'certificate:t2': t2.cert,
      'key:a': a.key,
      'key:b': b.key,
      'key:ec': ec.pkcs8,
      'key:ec, SEC1': ec.sec1,
      'key:ec, as the engine writes it': ec.pkcs8,
    };
    const text = texts[name];
    if (text === undefined) throw new Error(`no material for ${name}`);
    return text.trimEnd();
  };
  const fill = (value: unknown, step: string): unknown => {
    if (typeof value === 'string') {
      return value.replace(/\{\{([^}]+)\}\}/g, (_all, name: string) => material(name, step));
    }
    if (Array.isArray(value)) return value.map((one) => fill(one, step));
    if (typeof value === 'object' && value !== null) {
      return Object.fromEntries(Object.entries(value).map(([key, one]) => [key, fill(one, step)]));
    }
    return value;
  };

  it('answers every recorded step as the engine did', async () => {
    engine = await FakePluginEngine.start();
    const fake = engine;
    const recording = JSON.parse(
      fs.readFileSync(new URL('./fixtures/novamap-1.0.0/stores.json', import.meta.url), 'utf8'),
    ) as { steps: Step[] };
    const pathOf = { local: LOCAL, trusted: TRUSTED };
    let replayed = 0;
    for (const step of recording.steps) {
      const name = step.step;
      if (name === 'empty stores') {
        expect(fake.act('GET', LOCAL).body).toEqual(step.local);
        expect(fake.act('GET', TRUSTED).body).toEqual(step.trusted);
      } else if (typeof step.put === 'number') {
        // "EC as SEC1, then the read body sent back": the summary of a longer run.
        const entries = [
          { alias: 'fivo-test-m15-a', certificate: a.cert, key: a.key },
          { alias: 'fivo-test-m15-ec', certificate: ec.cert, key: ec.sec1 },
        ];
        expect(fake.act('PUT', LOCAL, localBody(entries)).status).toBe(step.put);
        const read = fake.act('GET', LOCAL).body as {
          list: { localCertificate: { key: string }[] };
        };
        // Another text, the same key.
        expect(read.list.localCertificate[1]?.key.trimEnd()).toBe(ec.pkcs8.trimEnd());
        expect(fake.act('PUT', LOCAL, JSON.stringify(read)).status).toBe(step.sentBack);
      } else {
        if (name === 'in use, local') {
          const alias = (letter: string) => `fivo-test-m15-${letter}`;
          fake.addChannel(1, 'FIVO-TEST M15 listener', [alias('a')], { deployed: false });
          fake.addChannel(2, 'FIVO-TEST M15 sender none trusted', [alias('a')], {
            deployed: false,
          });
          fake.addChannel(3, 'FIVO-TEST M15 sender trusts local a', [alias('a')], {
            deployed: false,
          });
          fake.addChannel(4, 'FIVO-TEST M15 listener switched off', [alias('b')], {
            deployed: false,
          });
          fake.addChannel(5, 'FIVO-TEST M15 sender two trusted', [alias('t1'), alias('t2')], {
            deployed: false,
          });
          fake.addChannel(6, 'FIVO-TEST M15 sender one trusted', [alias('t1')], {
            deployed: false,
          });
          // A channel that names the alias in another case is not listed (recorded).
          fake.addChannel(7, 'FIVO-TEST M15 other case', ['FIVO-Test-M15-A'], { deployed: false });
        }
        const path = step.put?.path ?? pathOf[name === 'in use, trusted' ? 'trusted' : 'local'];
        if (step.put !== undefined) {
          const answer = fake.act('PUT', path, JSON.stringify(fill(step.put.body, name)));
          expect(answer.status, name).toBe(step.put.status);
          // Whatever a 500 carries, it is no PEM (the stack trace, when there is one).
          expect(JSON.stringify(answer.body ?? '')).not.toContain('-----BEGIN');
        }
        const got = fake.act('GET', path);
        expect(got.status, name).toBe(step.get?.status);
        // What is read is what was stored before: never the padded stand-in of the failed PUT.
        expect(got.body, name).toEqual(fill(step.get?.body, ''));
        if (name === 'in use, trusted') fake.channels.length = 0;
      }
      replayed++;
    }
    expect(replayed).toBe(recording.steps.length);
    expect(replayed).toBeGreaterThanOrEqual(19);
  });

  it('carried, not recorded: EC as PKCS#8 is taken from 1.0.7 on, and SEC1 fails where Java refuses it', async () => {
    engine = await FakePluginEngine.start();
    const fake = engine;
    const pkcs8 = localBody([{ alias: 'made-up-ec', certificate: ec.cert, key: ec.pkcs8 }]);
    const sec1 = localBody([{ alias: 'made-up-ec', certificate: ec.cert, key: ec.sec1 }]);
    expect(fake.act('PUT', LOCAL, pkcs8).status).toBe(500);
    fake.sec1Accepted = false;
    expect(fake.act('PUT', LOCAL, sec1).status).toBe(500);
    expect(fake.stores.local).toEqual([]);
    fake.pluginVersion = '1.0.7';
    expect(fake.act('PUT', LOCAL, pkcs8).status).toBe(204);
    // A stack trace is marked, so a test can search for it.
    const loud = fake.act('PUT', LOCAL, localBody([{ alias: 'x', certificate: a.cert }]));
    expect(String(loud.body)).toContain(STACK_MARKER);
  });
});
