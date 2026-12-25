import 'reflect-metadata';
import {
  X509Certificate,
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomUUID,
  webcrypto,
} from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as x509 from '@peculiar/x509';
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import { EngineSession } from '@fivo/engine-connector';
import type { CertificateStoreWriter } from '@fivo/engine-connector';
import { CERT_HAND_TOOLS, CertHandAnswerSchema, fromBase64Url } from '@fivo/protocol';
import type { CertRequestArgs, EngineConfig } from '@fivo/protocol';
import { FakePluginEngine } from '../../../packages/engine-connector/test/helpers/fake-plugin-engine';
import type { Fault } from '../../../packages/engine-connector/test/helpers/fake-plugin-engine';
import { makeSelfSignedCertificate } from '../../../packages/engine-connector/test/helpers/self-signed';
import type { TestCertificate } from '../../../packages/engine-connector/test/helpers/self-signed';
import { CertInstaller } from '../src/cert-install';
import { InstallJournals } from '../src/install-journal';
import type { LogFields } from '../src/log';
import { RenewalRunner } from '../src/renewals';
import { RenewalStore } from '../src/renewal-store';
import { RequestKeys } from '../src/request-keys';
import { StateDir } from '../src/state';
import { StoreBackups } from '../src/store-backups';

// M29 C4 (openspec/changes/m29-ca-signed-by-hand, tasks 2.x): a signing request, its
// cancelling and the install of its signed certificate, against the fake plugin, through
// the real session and the runner's checks. Keys, certificates and the CA are made in this
// run; every name is made up.

const ORG = '11111111-1111-4111-8111-111111111111';
const GATEWAY = '22222222-2222-4222-8222-222222222222';
const ENGINE = '33333333-3333-4333-8333-333333333333';
const OTHER_ENGINE = '44444444-4444-4444-8444-444444444444';
const ALIAS = 'Made-Up-Signed';
const LOCAL = '/api/tlsmanager/localCertificates';
const TRUSTED = '/api/tlsmanager/trustedCertificates';
const MINUTE = 60_000;
const DAY = 86_400_000;
const crypto = webcrypto as unknown as Crypto;

const printOf = (pem: string): string =>
  createHash('sha256').update(new X509Certificate(pem).raw).digest('hex');
const keyDigest = (pem: string | undefined): string | null =>
  pem === undefined
    ? null
    : createHash('sha256')
        .update(createPrivateKey(pem).export({ type: 'pkcs8', format: 'der' }))
        .digest('hex');

// --- a made-up CA: a root and an intermediate, made in this run ------------------------------

const RSA = {
  name: 'RSASSA-PKCS1-v1_5',
  modulusLength: 2048,
  publicExponent: new Uint8Array([1, 0, 1]),
  hash: 'SHA-256',
};
interface Authority {
  keys: webcrypto.CryptoKeyPair;
  certificate: x509.X509Certificate;
}
async function authority(name: string, issuer?: Authority): Promise<Authority> {
  const keys = (await crypto.subtle.generateKey(RSA, true, [
    'sign',
    'verify',
  ])) as webcrypto.CryptoKeyPair;
  const certificate = await x509.X509CertificateGenerator.create(
    {
      subject: `CN=${name}`,
      issuer: issuer?.certificate.subject ?? `CN=${name}`,
      publicKey: keys.publicKey,
      signingKey: issuer?.keys.privateKey ?? keys.privateKey,
      serialNumber: randomUUID().replace(/-/g, '').slice(0, 16),
      notBefore: new Date(Date.now() - DAY),
      notAfter: new Date(Date.now() + 30 * DAY),
      extensions: [
        new x509.BasicConstraintsExtension(true, undefined, true),
        new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign, true),
      ],
      signingAlgorithm: RSA,
    },
    crypto,
  );
  return { keys, certificate };
}
/** Signs a request as a CA would: the request's subject and public key, the CA's name. */
async function signRequest(
  csrPem: string,
  by: Authority,
  over: { notBefore?: Date; notAfter?: Date } = {},
): Promise<string> {
  const request = new x509.Pkcs10CertificateRequest(csrPem);
  expect(await request.verify(crypto)).toBe(true);
  const made = await x509.X509CertificateGenerator.create(
    {
      subject: request.subject,
      issuer: by.certificate.subject,
      publicKey: request.publicKey,
      signingKey: by.keys.privateKey,
      serialNumber: randomUUID().replace(/-/g, '').slice(0, 16),
      notBefore: over.notBefore ?? new Date(Date.now() - MINUTE),
      notAfter: over.notAfter ?? new Date(Date.now() + 10 * DAY),
      extensions: [new x509.BasicConstraintsExtension(false, undefined, true)],
      signingAlgorithm: RSA,
    },
    crypto,
  );
  return made.toString('pem');
}

let o1: TestCertificate;
let o2: TestCertificate;
let third: TestCertificate;
let root: Authority;
let intermediate: Authority;
let stranger: Authority;
beforeAll(async () => {
  [o1, o2, third] = ['other-1', 'other-2', 'third'].map((name) =>
    makeSelfSignedCertificate(`made-up-${name}`),
  ) as [TestCertificate, TestCertificate, TestCertificate];
  root = await authority('Made-Up Test Root');
  intermediate = await authority('Made-Up Test Intermediate', root);
  stranger = await authority('Made-Up Other Root');
});

const open: { fake: FakePluginEngine; dir: string }[] = [];
afterEach(async () => {
  for (const one of open.splice(0)) {
    await one.fake.close();
    fs.rmSync(one.dir, { recursive: true, force: true });
  }
});

async function harness() {
  const fake = await FakePluginEngine.start();
  fake.lateMs = 15;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-cert-signed-'));
  open.push({ fake, dir });
  const pair = generateKeyPairSync('x25519');
  const files = {
    state: new StateDir(dir),
    orgId: ORG,
    gatewayId: GATEWAY,
    sealingPublicKey: pair.publicKey.export({ format: 'jwk' }).x ?? '',
    sealingPrivateKey: () => fromBase64Url(pair.privateKey.export({ format: 'jwk' }).d ?? ''),
  };
  const clock = { now: () => Date.now() };
  const pending = new RenewalStore({ ...files, now: () => clock.now() });
  const requestKeys = new RequestKeys({ ...files, now: () => clock.now() });
  const backups = new StoreBackups(files);
  const journals = new InstallJournals(files);
  let writer: CertificateStoreWriter | undefined;
  const session = new EngineSession({
    baseUrl: fake.url,
    fingerprint: fake.fingerprint,
    serverId: fake.serverId,
    credentials: () => Promise.resolve({ username: fake.user, password: fake.password }),
    timeoutMs: 1500,
    storeWriter: (one) => (writer = one),
  });
  const logs: { event: string; fields: LogFields | undefined }[] = [];
  const keep = (event: string, fields?: LogFields) => void logs.push({ event, fields });
  const log = { info: keep, warn: keep, error: keep };
  fake.seed('local', [
    { alias: 'other-a', certificate: o1.cert.trimEnd(), key: o1.key.trimEnd() },
    { alias: 'other-b', certificate: o2.cert.trimEnd(), key: o2.key.trimEnd() },
  ]);
  fake.seed('trusted', [{ alias: 'partner', certificate: third.cert.trimEnd(), key: undefined }]);
  fake.addChannel(1, 'Made-up listener', ['other-a']);
  const installer = new CertInstaller({
    session: () => session,
    writer: () => writer,
    pending,
    backups,
    journals,
    requestKeys,
    channelFacts: () => Promise.reject(new Error('an install by hand reads no channel')),
    pluginVersion: () => Promise.resolve(fake.pluginVersion ?? null),
    probe: () => Promise.reject(new Error('an install by hand probes nothing')),
    probeEnabled: () => true,
    now: () => clock.now(),
    sleep: () => new Promise((resolve) => setTimeout(resolve, 1)),
    timing: {
      transitionMs: 40,
      controlMs: 150,
      listenerMs: 60,
      watchMs: 40,
      pollMs: 2,
      settleMs: 60,
      patienceMs: 400,
    },
    log,
  });
  const flags = { controls: true, update: false };
  const runner = new RenewalRunner({
    session: () => session,
    store: pending,
    now: () => clock.now(),
    log,
    installer,
    requestKeys,
    updateOpen: () => flags.update,
  });
  const engine = (): EngineConfig =>
    ({
      engine_id: ENGINE,
      controls_enabled: flags.controls,
      agent_control_level: 'full',
    }) as unknown as EngineConfig;
  const outcomes: unknown[] = [];
  /** A command as the gateway takes it: the header's checks, then the run, then settled. */
  const send = async (
    tool: string,
    args: Record<string, unknown>,
    mark?: 'system' | 'agent',
    engineId = ENGINE,
  ) => {
    const refused = runner.check(tool, args, mark, engine());
    const command = { id: randomUUID(), deadline: clock.now() + 30 * MINUTE };
    const outcome =
      refused !== undefined
        ? { status: 'refused' as const, reason: refused }
        : await runner.run(engineId, tool, args, command);
    outcomes.push(outcome);
    runner.settled(engineId, command.id);
    return outcome;
  };
  const requestArgs = (over: Partial<CertRequestArgs> = {}): CertRequestArgs => ({
    action_id: randomUUID(),
    alias: ALIAS,
    common_name: 'made-up.example.test',
    dns_names: ['second.example.test'],
    organization_name: 'Made-Up Clinic',
    key_kind: 'rsa_2048',
    keep_until: new Date(clock.now() + 30 * DAY).toISOString(),
    ...over,
  });
  /** Makes a request and returns its id, its text and its public key's digest. */
  const request = async (over: Partial<CertRequestArgs> = {}) => {
    const args = requestArgs(over);
    const outcome = await send(CERT_HAND_TOOLS.request, args);
    expect(outcome.status).toBe('ok');
    const data = CertHandAnswerSchema.parse((outcome as { data: unknown }).data);
    if (data.request === null) throw new Error('no request in the answer');
    return { id: args.action_id, alias: args.alias, ...data.request };
  };
  const install = (
    made: { id: string; alias: string; public_key_sha256: string },
    certificatePem: string,
  ) =>
    send(CERT_HAND_TOOLS.installSigned, {
      action_id: randomUUID(),
      request_id: made.id,
      alias: made.alias,
      public_key_sha256: made.public_key_sha256,
      certificate_pem: certificatePem,
    });
  const store = () => ({
    local: fake.stores.local
      .map((one) => `${one.alias} ${printOf(one.certificate)} ${keyDigest(one.key)}`)
      .sort(),
    trusted: fake.stores.trusted.map((one) => `${one.alias} ${printOf(one.certificate)}`).sort(),
  });
  const puts = () => fake.requests.filter((one) => one.method === 'PUT').length;
  const at = (method: string, nth: number, fault: Fault, then?: () => void, path?: string) => {
    let seen = 0;
    fake.fault = (m, p) => {
      if (m !== method || !p.startsWith(path ?? LOCAL) || ++seen !== nth) return undefined;
      then?.();
      return fault;
    };
  };
  const keyFiles = () => fs.readdirSync(dir).filter((name) => name.startsWith('request-key-'));
  return {
    fake,
    dir,
    clock,
    flags,
    logs,
    outcomes,
    runner,
    requestKeys,
    send,
    request,
    requestArgs,
    install,
    store,
    puts,
    at,
    keyFiles,
    engine,
    installer,
    journals,
    backups,
  };
}

const answerOf = (outcome: { status: string; reason?: string | undefined; data?: unknown }) => {
  const data = CertHandAnswerSchema.parse(outcome.data);
  if (outcome.status === 'ok') expect(data.reason_code).toBeNull();
  else expect(outcome.reason).toBe(data.reason_code);
  return data;
};
const stepsOf = (data: { steps: { code: string; outcome: string }[] }) =>
  data.steps.map((one) => `${one.code}:${one.outcome}`);
const chainOf = (...pems: string[]): string => pems.join('\n');
const pemOf = (one: Authority): string => one.certificate.toString('pem');

describe('a signing request', () => {
  it('makes the key on the gateway, keeps it sealed, and answers only the request and the public key’s fingerprint', async () => {
    const h = await harness();
    const before = h.store();
    const made = await h.request();
    // The request: a PKCS#10 the CA can verify, with the names asked for.
    const parsed = new x509.Pkcs10CertificateRequest(made.csr_pem);
    expect(await parsed.verify(crypto)).toBe(true);
    expect(parsed.subject).toBe('O=Made-Up Clinic, CN=made-up.example.test');
    const spki = Buffer.from(parsed.publicKey.rawData);
    expect(createHash('sha256').update(spki).digest('hex')).toBe(made.public_key_sha256);
    expect(made).toMatchObject({ key_algorithm: 'rsa', key_size: 2048 });
    // Nothing was read from or written to the engine.
    expect(h.fake.requests.filter((one) => one.method === 'PUT')).toHaveLength(0);
    expect(h.store()).toEqual(before);
    // The key: one sealed file, which holds no PEM text.
    expect(h.keyFiles()).toEqual([`request-key-${made.id}.sealed`]);
    const file = fs.readFileSync(path.join(h.dir, h.keyFiles()[0] as string), 'utf8');
    expect(file).not.toMatch(/BEGIN|PRIVATE/);
    const kept = await h.requestKeys.get(ENGINE, made.id);
    if (kept === 'missing' || kept === 'unreadable') throw new Error('the key was not kept');
    // Positive control: the kept key is a real private key, and it is the request's.
    expect(kept.key_pem).toMatch(/PRIVATE KEY/);
    expect(
      createPublicKey(createPrivateKey(kept.key_pem))
        .export({ type: 'spki', format: 'der' })
        .equals(spki),
    ).toBe(true);
    // Another engine's id does not open it.
    expect(await h.requestKeys.get(OTHER_ENGINE, made.id)).toBe('unreadable');
  });

  it('asked again answers the same request and makes no second key; an EC key works too', async () => {
    const h = await harness();
    const args = h.requestArgs({ key_kind: 'ec_p256' });
    const first = answerOf(await h.send(CERT_HAND_TOOLS.request, args));
    const again = answerOf(await h.send(CERT_HAND_TOOLS.request, args));
    expect(again.request).toEqual(first.request);
    expect(first.request).toMatchObject({ key_algorithm: 'ec', key_size: 256 });
    expect(h.keyFiles()).toHaveLength(1);
    // The same id under another alias is not answered with the kept request.
    const other = await h.send(CERT_HAND_TOOLS.request, { ...args, alias: 'Another-Alias' });
    expect(answerOf(other).reason_code).toBe('request_exists');
  });

  it('is a person’s only, with strict arguments and controls on', async () => {
    const h = await harness();
    const good = h.requestArgs() as unknown as Record<string, unknown>;
    expect((await h.send(CERT_HAND_TOOLS.request, good, 'system')).reason).toBe('tool_not_allowed');
    expect((await h.send(CERT_HAND_TOOLS.request, good, 'agent')).reason).toBe('tool_not_allowed');
    for (const bad of [
      { ...good, key_pem: 'x' },
      { ...good, alias: 'with space' },
      { ...good, key_kind: 'rsa_1024' },
      { ...good, keep_until: 'tomorrow' },
    ]) {
      expect((await h.send(CERT_HAND_TOOLS.request, bad)).reason).toBe('bad_args');
    }
    h.flags.controls = false;
    expect((await h.send(CERT_HAND_TOOLS.request, good)).reason).toBe('controls_disabled');
    expect(h.keyFiles()).toHaveLength(0);
    // Positive control: the same arguments are taken once controls are on.
    h.flags.controls = true;
    expect((await h.send(CERT_HAND_TOOLS.request, good)).status).toBe('ok');
    // A runner without the key store runs none of them.
    const bare = new RenewalRunner({
      session: () => undefined,
      store: { sweep: () => [] } as unknown as RenewalStore,
      now: () => Date.now(),
      log: { info: () => undefined, warn: () => undefined, error: () => undefined },
    });
    expect(bare.check(CERT_HAND_TOOLS.request, good, undefined, h.engine())).toBe(
      'tool_not_allowed',
    );
  });

  it('is cancelled by deleting the key, and ends by itself when its time comes', async () => {
    const h = await harness();
    const made = await h.request();
    const cancel = await h.send(CERT_HAND_TOOLS.cancelRequest, {
      action_id: randomUUID(),
      request_id: made.id,
      alias: made.alias,
    });
    expect(answerOf(cancel).status).toBe('done');
    expect(h.keyFiles()).toHaveLength(0);
    // A signed certificate for a cancelled request installs nothing.
    const signed = await signRequest(made.csr_pem, root);
    const late = answerOf(await h.install(made, signed));
    expect(late).toMatchObject({ status: 'failed', reason_code: 'request_missing' });
    expect(h.puts()).toBe(0);

    // Its time: a request kept for one day is gone a day later, with no command at all.
    const short = await h.request({
      alias: 'Short-Lived',
      keep_until: new Date(Date.now() + DAY).toISOString(),
    });
    expect(h.keyFiles()).toHaveLength(1);
    h.clock.now = () => Date.now() + DAY + MINUTE;
    h.runner.sweep();
    expect(h.keyFiles()).toHaveLength(0);
    expect(h.logs.some((one) => one.event === 'certificate.request_key_deleted')).toBe(true);
    expect(await h.requestKeys.get(ENGINE, short.id)).toBe('missing');
  });
});

describe('the upload of the signed certificate', () => {
  it('installs a request signed by a made-up test CA: one new entry with the kept key, every other entry as it was, and the kept key is deleted', async () => {
    const h = await harness();
    const before = h.store();
    const made = await h.request();
    const kept = await h.requestKeys.get(ENGINE, made.id);
    if (kept === 'missing' || kept === 'unreadable') throw new Error('the key was not kept');
    const keptDigest = keyDigest(kept.key_pem);
    const signed = await signRequest(made.csr_pem, intermediate);
    const outcome = await h.install(made, chainOf(signed, pemOf(intermediate), pemOf(root)));
    expect(outcome.status).toBe('ok');
    const data = answerOf(outcome);
    expect(stepsOf(data)).toEqual([
      'precheck:ok',
      'check_upload:ok',
      'backup:ok',
      'reread:ok',
      'build:ok',
      'write:ok',
      'readback:ok',
    ]);
    expect(data.certificate).toMatchObject({
      fingerprint_sha256: printOf(signed),
      chain_length: 2,
    });
    const after = h.store();
    expect(after.trusted).toEqual(before.trusted);
    expect(after.local).toHaveLength(before.local.length + 1);
    // Every other entry: the same alias, certificate and key.
    for (const line of before.local) expect(after.local).toContain(line);
    const entry = h.fake.stores.local.find((one) => one.alias === ALIAS.toLowerCase());
    // The first certificate alone, with the key that was kept for the request.
    expect(entry?.certificate.match(/BEGIN CERTIFICATE/g)).toHaveLength(1);
    expect(printOf(entry?.certificate ?? '')).toBe(printOf(signed));
    expect(keyDigest(entry?.key)).toBe(keptDigest);
    expect(h.puts()).toBe(1);
    // The gateway keeps no second copy of the key.
    expect(h.keyFiles()).toHaveLength(0);
  });

  it('refuses a certificate for another key, an expired one, one not yet valid, a broken chain and a file that is no certificate, each with a fixed code and nothing written', async () => {
    const h = await harness();
    const before = h.store();
    const made = await h.request();
    const other = await h.request({ alias: 'Another-Request' });
    const good = await signRequest(made.csr_pem, intermediate);
    const forOther = await signRequest(other.csr_pem, intermediate);
    const cases: [string, string][] = [
      // Signed by the same CA, for the key of another request.
      ['key_mismatch', chainOf(forOther, pemOf(intermediate))],
      [
        'certificate_expired',
        await signRequest(made.csr_pem, root, {
          notBefore: new Date(Date.now() - 2 * DAY),
          notAfter: new Date(Date.now() - DAY),
        }),
      ],
      [
        'certificate_not_yet_valid',
        await signRequest(made.csr_pem, root, { notBefore: new Date(Date.now() + DAY) }),
      ],
      // The chain names a CA that did not sign it; and one in the wrong order.
      ['chain_broken', chainOf(good, pemOf(stranger))],
      ['chain_broken', chainOf(good, pemOf(root), pemOf(intermediate))],
      // The same certificate twice.
      ['upload_unreadable', chainOf(good, good)],
    ];
    for (const [code, upload] of cases) {
      const data = answerOf(await h.install(made, upload));
      expect(data, code).toMatchObject({ status: 'failed', reason_code: code });
      expect(stepsOf(data)).toEqual(['precheck:ok', 'check_upload:failed']);
    }
    // A damaged block, and a block that is no certificate: refused before anything runs.
    const damaged = good.replace(/[A-Za-z0-9+/]{40}/, 'A'.repeat(40));
    const broken = answerOf(await h.install(made, damaged));
    expect(broken.reason_code).toBe('upload_unreadable');
    const key = generateKeyPairSync('rsa', { modulusLength: 2048 })
      .privateKey.export({ type: 'pkcs8', format: 'pem' })
      .toString();
    expect((await h.install(made, chainOf(good, key))).reason).toBe('bad_args');
    // The digest the command names is not the kept key's.
    const lying = await h.install({ ...made, public_key_sha256: 'a'.repeat(64) }, good);
    expect(answerOf(lying).reason_code).toBe('key_mismatch');
    expect(h.puts()).toBe(0);
    expect(h.store()).toEqual(before);
    // No answer and no log line carries what a parser said.
    const refusals = h.outcomes.filter((one) => (one as { status: string }).status !== 'ok');
    expect(refusals.length).toBeGreaterThan(8);
    expect(JSON.stringify([refusals, h.logs])).not.toMatch(/asn1|error:|openssl|routines|BEGIN/i);
    // Positive control: the good certificate of the same request installs afterwards.
    expect((await h.install(made, chainOf(good, pemOf(intermediate)))).status).toBe('ok');
    expect(h.puts()).toBe(1);
  });

  it('never overwrites an alias that exists, in either store', async () => {
    const h = await harness();
    const before = h.store();
    for (const alias of ['OTHER-A', 'Partner']) {
      const made = await h.request({ alias });
      const data = answerOf(await h.install(made, await signRequest(made.csr_pem, root)));
      expect(data).toMatchObject({ status: 'failed', reason_code: 'alias_exists' });
    }
    expect(h.puts()).toBe(0);
    expect(h.store()).toEqual(before);
  });

  it('a forced failure after the write puts the store back as it was and keeps the key for another try', async () => {
    const h = await harness();
    const before = h.store();
    const made = await h.request();
    const signed = await signRequest(made.csr_pem, root);
    // The read back after the PUT finds another entry changed: the store is put back.
    h.at('GET', 3, undefined, () => {
      const entry = h.fake.stores.local.find((one) => one.alias === 'other-b');
      if (entry !== undefined) {
        entry.certificate = third.cert.trimEnd();
        entry.key = third.key.trimEnd();
      }
    });
    const failed = answerOf(await h.install(made, signed));
    expect(failed.status).toBe('rolled_back');
    expect(failed.reason_code).toBe('other_entry_changed');
    expect(stepsOf(failed)).toContain('rollback:ok');
    expect(h.store()).toEqual(before);
    expect(h.keyFiles()).toHaveLength(1);
    // Positive control: the same upload installs once nothing interferes.
    h.fake.fault = undefined;
    expect((await h.install(made, signed)).status).toBe('ok');
    expect(h.store().local).toHaveLength(before.local.length + 1);
  });

  it('a PUT the plugin refuses writes nothing and answers a fixed code', async () => {
    const h = await harness();
    const before = h.store();
    const made = await h.request();
    h.at('PUT', 1, 500);
    const data = answerOf(await h.install(made, await signRequest(made.csr_pem, root)));
    expect(['failed', 'rolled_back']).toContain(data.status);
    expect(data.reason_code).toBe('write_failed');
    expect(h.store()).toEqual(before);
    expect(h.keyFiles()).toHaveLength(1);
  });
});

describe('a trusted certificate without a key', () => {
  const trust = (h: Awaited<ReturnType<typeof harness>>, alias: string, pem: string) =>
    h.send(CERT_HAND_TOOLS.importTrusted, {
      action_id: randomUUID(),
      alias,
      certificate_pem: pem,
    });

  it('is added as one new entry of the trusted store, and every other entry of both stores stays', async () => {
    const h = await harness();
    const before = h.store();
    const outcome = await trust(h, 'Made-Up-Root', pemOf(root));
    expect(outcome.status).toBe('ok');
    const data = answerOf(outcome);
    expect(stepsOf(data)).toEqual([
      'precheck:ok',
      'backup:ok',
      'reread:ok',
      'build:ok',
      'write:ok',
      'readback:ok',
    ]);
    expect(data.certificate).toMatchObject({
      fingerprint_sha256: printOf(pemOf(root)),
      chain_length: 0,
      issuer_name: 'Made-Up Test Root',
      self_issued: true,
    });
    const after = h.store();
    expect(after.local).toEqual(before.local);
    expect(after.trusted).toHaveLength(before.trusted.length + 1);
    for (const line of before.trusted) expect(after.trusted).toContain(line);
    const entry = h.fake.stores.trusted.find((one) => one.alias.toLowerCase() === 'made-up-root');
    expect(printOf(entry?.certificate ?? '')).toBe(printOf(pemOf(root)));
    expect(entry?.key).toBeUndefined();
    // One PUT, of the trusted store only.
    expect(h.fake.requests.filter((one) => one.method === 'PUT').map((one) => one.path)).toEqual([
      TRUSTED,
    ]);
  });

  it('is refused with a fixed code and nothing written: an alias that exists in either store, an expired certificate, a file that is none, a key', async () => {
    const h = await harness();
    const before = h.store();
    for (const alias of ['OTHER-A', 'Partner']) {
      expect(answerOf(await trust(h, alias, pemOf(root))).reason_code).toBe('alias_exists');
    }
    const made = await h.request();
    const expired = await signRequest(made.csr_pem, root, {
      notBefore: new Date(Date.now() - 2 * DAY),
      notAfter: new Date(Date.now() - DAY),
    });
    expect(answerOf(await trust(h, 'Old-One', expired)).reason_code).toBe('certificate_expired');
    const damaged = pemOf(root).replace(/[A-Za-z0-9+/]{40}/, 'A'.repeat(40));
    expect(answerOf(await trust(h, 'Damaged', damaged)).reason_code).toBe('upload_unreadable');
    // Two certificates, or a key beside one: the command's own schema refuses it.
    const key = generateKeyPairSync('rsa', { modulusLength: 2048 })
      .privateKey.export({ type: 'pkcs8', format: 'pem' })
      .toString();
    for (const text of [chainOf(pemOf(root), pemOf(intermediate)), chainOf(pemOf(root), key)]) {
      expect((await trust(h, 'Two', text)).reason).toBe('bad_args');
    }
    expect(h.puts()).toBe(0);
    expect(h.store()).toEqual(before);
    // Positive control: a good one is taken afterwards.
    expect((await trust(h, 'Good-One', pemOf(root))).status).toBe('ok');
  });

  it('a forced failure after the write puts both stores back as they were', async () => {
    const h = await harness();
    const before = h.store();
    // The read back after the PUT finds another trusted entry changed.
    h.at(
      'GET',
      3,
      undefined,
      () => {
        const entry = h.fake.stores.trusted.find((one) => one.alias === 'partner');
        if (entry !== undefined) entry.certificate = o1.cert.trimEnd();
      },
      TRUSTED,
    );
    const failed = answerOf(await trust(h, 'Made-Up-Root', pemOf(root)));
    expect(failed).toMatchObject({ status: 'rolled_back', reason_code: 'other_entry_changed' });
    expect(stepsOf(failed)).toContain('rollback:ok');
    expect(h.store()).toEqual(before);
    // Positive control: the same import works once nothing interferes.
    h.fake.fault = undefined;
    expect((await trust(h, 'Made-Up-Root', pemOf(root))).status).toBe('ok');
  });
});

describe('a removal and its undo', () => {
  type H = Awaited<ReturnType<typeof harness>>;
  const args = (h: H, alias: string, store: 'local' | 'trusted') => {
    const entry = h.fake.stores[store].find((one) => one.alias === alias);
    return {
      action_id: randomUUID(),
      alias,
      store,
      fingerprint_sha256: entry === undefined ? 'f'.repeat(64) : printOf(entry.certificate),
    };
  };
  const remove = (h: H, sent: ReturnType<typeof args>) => h.send(CERT_HAND_TOOLS.remove, sent);
  /** A second trusted entry, so that one can go without emptying the store. */
  const seedTrusted = (h: H) =>
    h.fake.seed('trusted', [
      { alias: 'partner', certificate: third.cert.trimEnd(), key: undefined },
      { alias: 'old-partner', certificate: o2.cert.trimEnd(), key: undefined },
    ]);

  it('takes out exactly one entry no channel uses, from either store, and the undo puts it back with its key', async () => {
    const h = await harness();
    seedTrusted(h);
    const before = h.store();
    const local = args(h, 'other-b', 'local');
    const gone = answerOf(await remove(h, local));
    expect(gone.status).toBe('done');
    expect(gone.certificate?.fingerprint_sha256).toBe(local.fingerprint_sha256);
    expect(h.store().local).toEqual(before.local.filter((line) => !line.startsWith('other-b ')));
    expect(h.store().trusted).toEqual(before.trusted);
    const trusted = args(h, 'old-partner', 'trusted');
    expect(answerOf(await remove(h, trusted)).status).toBe('done');
    expect(h.store().trusted).toEqual(
      before.trusted.filter((line) => !line.startsWith('old-partner ')),
    );
    expect(h.puts()).toBe(2);
    // The undo of each, from the removal's own sealed backup: the stores are as at the start.
    for (const one of [local, trusted]) {
      const undone = await h.send(CERT_HAND_TOOLS.undoRemove, {
        ...one,
        action_id: randomUUID(),
        remove_id: one.action_id,
      });
      expect(answerOf(undone).status).toBe('done');
    }
    expect(h.store()).toEqual(before);
  });

  it('is refused while the LIVE engine names a channel that uses it, also one that came between the first look and the write, and when the engine does not say', async () => {
    const h = await harness();
    const before = h.store();
    // other-a: a channel uses it (the fake names it as the plugin does).
    const used = answerOf(await remove(h, args(h, 'other-a', 'local')));
    expect(used).toMatchObject({ status: 'failed', reason_code: 'in_use' });
    expect(stepsOf(used)).toEqual(['precheck:failed']);
    // other-b: free at the first look; a channel takes it before the re-read.
    h.at('GET', 2, undefined, () => h.fake.addChannel(2, 'Made-up late sender', ['other-b']));
    const late = answerOf(await remove(h, args(h, 'other-b', 'local')));
    expect(late).toMatchObject({ status: 'failed', reason_code: 'in_use' });
    expect(stepsOf(late)).toEqual(['precheck:ok', 'backup:ok', 'reread:failed']);
    h.fake.fault = undefined;
    h.fake.channels.splice(1);
    // The plugin's answer says nothing about use: not taken for "not used".
    h.fake.useHidden = true;
    const unknown = answerOf(await remove(h, args(h, 'other-b', 'local')));
    expect(unknown).toMatchObject({ status: 'failed', reason_code: 'in_use_unknown' });
    // The engine does not answer at all.
    h.fake.useHidden = false;
    h.fake.fault = (method) => (method === 'GET' ? 'drop_before' : undefined);
    expect(answerOf(await remove(h, args(h, 'other-b', 'local'))).status).toBe('failed');
    h.fake.fault = undefined;
    expect(h.puts()).toBe(0);
    expect(h.store()).toEqual(before);
    // Positive control: the same entry goes once the engine says no channel uses it.
    expect(answerOf(await remove(h, args(h, 'other-b', 'local'))).status).toBe('done');
    expect(h.puts()).toBe(1);
  });

  it('is refused for another certificate under the alias, an alias that is not there and the last entry of a store', async () => {
    const h = await harness();
    const before = h.store();
    const wrong = { ...args(h, 'other-b', 'local'), fingerprint_sha256: 'a'.repeat(64) };
    expect(answerOf(await remove(h, wrong)).reason_code).toBe('alias_changed');
    expect(answerOf(await remove(h, args(h, 'nobody', 'local'))).reason_code).toBe('alias_missing');
    // An alias of the other store is not this store's entry.
    expect(answerOf(await remove(h, args(h, 'partner', 'local'))).reason_code).toBe(
      'alias_missing',
    );
    expect(answerOf(await remove(h, args(h, 'partner', 'trusted'))).reason_code).toBe(
      'store_empty',
    );
    expect(h.puts()).toBe(0);
    expect(h.store()).toEqual(before);
  });

  it('a forced failure after the write puts the removed entry back, with its key', async () => {
    const h = await harness();
    const before = h.store();
    h.at('GET', 3, undefined, () => {
      const entry = h.fake.stores.local.find((one) => one.alias === 'other-a');
      if (entry !== undefined) {
        entry.certificate = third.cert.trimEnd();
        entry.key = third.key.trimEnd();
      }
    });
    const failed = answerOf(await remove(h, args(h, 'other-b', 'local')));
    expect(failed).toMatchObject({ status: 'rolled_back', reason_code: 'other_entry_changed' });
    expect(h.store()).toEqual(before);
    // The plugin refuses the PUT: nothing changed.
    h.fake.fault = undefined;
    h.at('PUT', 1, 500);
    const refused = answerOf(await remove(h, args(h, 'other-b', 'local')));
    expect(refused.reason_code).toBe('write_failed');
    expect(h.store()).toEqual(before);
  });

  it('an undo is refused when the store has something at that alias now, or the backup is not there', async () => {
    const h = await harness();
    const sent = args(h, 'other-b', 'local');
    expect(answerOf(await remove(h, sent)).status).toBe('done');
    // Somebody put another certificate at the alias since.
    h.fake.stores.local.push({
      alias: 'other-b',
      certificate: third.cert.trimEnd(),
      key: third.key.trimEnd(),
    });
    const now = h.store();
    const puts = h.puts();
    const undo = { ...sent, action_id: randomUUID(), remove_id: sent.action_id };
    expect(answerOf(await h.send(CERT_HAND_TOOLS.undoRemove, undo)).reason_code).toBe(
      'alias_exists',
    );
    const lost = { ...undo, action_id: randomUUID(), remove_id: randomUUID() };
    expect(answerOf(await h.send(CERT_HAND_TOOLS.undoRemove, lost)).reason_code).toBe(
      'backup_missing',
    );
    expect(h.puts()).toBe(puts);
    expect(h.store()).toEqual(now);
    // Positive control: with the alias free again the same undo puts the old entry back.
    h.fake.stores.local.splice(-1);
    const again = { ...undo, action_id: randomUUID() };
    expect(answerOf(await h.send(CERT_HAND_TOOLS.undoRemove, again)).status).toBe('done');
    const entry = h.fake.stores.local.find((one) => one.alias === 'other-b');
    expect(printOf(entry?.certificate ?? '')).toBe(sent.fingerprint_sha256);
    expect(keyDigest(entry?.key)).toBe(keyDigest(o2.key));
  });

  it('a removal that was cut off after its write is put back at the next start', async () => {
    const h = await harness();
    const before = h.store();
    const sent = args(h, 'other-b', 'local');
    const commandId = randomUUID();
    // As a stopped gateway leaves it: the backup, the journal at the PUT, the entry gone.
    await h.backups.put({
      renewal_id: sent.action_id,
      engine_id: ENGINE,
      alias: sent.alias,
      old_fingerprint: sent.fingerprint_sha256,
      new_fingerprint: sent.fingerprint_sha256,
      made_at: Date.now(),
      local: h.fake.stores.local.map((one) => ({ ...one, key: one.key as string })),
      trusted: h.fake.stores.trusted.map((one) => ({
        alias: one.alias,
        certificate: one.certificate,
      })),
    });
    await h.journals.write({
      engine_id: ENGINE,
      renewal_id: sent.action_id,
      command_id: commandId,
      kind: 'hand',
      alias: sent.alias,
      old_fingerprint: sent.fingerprint_sha256,
      new_fingerprint: sent.fingerprint_sha256,
      step: 'local_put',
      trusted_changed: false,
      channels: [],
      started_at: Date.now() - 10 * MINUTE,
      step_at: Date.now() - 10 * MINUTE,
    });
    h.fake.stores.local.splice(
      h.fake.stores.local.findIndex((one) => one.alias === 'other-b'),
      1,
    );
    expect(h.store()).not.toEqual(before);
    const recovered = await h.installer.recover(ENGINE);
    if (recovered === undefined || typeof recovered === 'string') throw new Error('not recovered');
    expect(recovered.commandId).toBe(commandId);
    expect(answerOf(recovered.outcome)).toMatchObject({
      status: 'rolled_back',
      reason_code: 'interrupted',
    });
    expect(h.store()).toEqual(before);
  });
});

describe('no key material leaves the gateway', () => {
  it('no answer, log line or file of the state folder holds a private key, after a request, an install, a refusal and a roll back', async () => {
    const h = await harness();
    const made = await h.request();
    const kept = await h.requestKeys.get(ENGINE, made.id);
    if (kept === 'missing' || kept === 'unreadable') throw new Error('the key was not kept');
    // What to look for: the key's own base64 lines, and its PKCS#8 bytes.
    const lines = kept.key_pem.split('\n').filter((line) => line.length === 64);
    const der = createPrivateKey(kept.key_pem).export({ type: 'pkcs8', format: 'der' });
    const needles = [
      lines[1] as string,
      lines[5] as string,
      der.subarray(40, 72).toString('base64'),
    ];
    const signed = await signRequest(made.csr_pem, root);
    await h.install(made, chainOf(signed, pemOf(stranger)));
    h.at('PUT', 1, 'drop_after');
    await h.install(made, signed);
    h.fake.fault = undefined;
    await h.install(made, signed);
    const said = JSON.stringify([h.outcomes, h.logs]);
    const files = fs
      .readdirSync(h.dir)
      .map((name) => fs.readFileSync(path.join(h.dir, name), 'utf8'))
      .join('\n');
    for (const needle of needles) {
      expect(said).not.toContain(needle);
      expect(files).not.toContain(needle);
    }
    expect(said).not.toMatch(/PRIVATE KEY/);
    expect(files).not.toMatch(/PRIVATE KEY/);
    // Positive control: the same search finds the key where it must be, in the engine's
    // own store, and finds the certificate (public) in the answers.
    const entry = h.fake.stores.local.find((one) => one.alias === ALIAS.toLowerCase());
    expect(entry?.key).toContain(needles[0]);
    expect(said).toContain(printOf(signed));
  });

  it('a removal, its backup, its undo and a trusted import put no private key in an answer, a log line or a file of the state folder', async () => {
    const h = await harness();
    // The key of the entry that is removed: planted in the engine's store by the harness.
    const lines = o2.key.split('\n').filter((line) => line.length === 64);
    const der = createPrivateKey(o2.key).export({ type: 'pkcs8', format: 'der' });
    const needles = [
      lines[1] as string,
      lines[5] as string,
      der.subarray(40, 72).toString('base64'),
    ];
    const entry = h.fake.stores.local.find((one) => one.alias === 'other-b');
    const sent = {
      action_id: randomUUID(),
      alias: 'other-b',
      store: 'local',
      fingerprint_sha256: printOf(entry?.certificate ?? ''),
    };
    expect((await h.send(CERT_HAND_TOOLS.remove, sent)).status).toBe('ok');
    // The backup of the removal holds that key, sealed: it is on disk now.
    expect(fs.readdirSync(h.dir).length).toBeGreaterThan(0);
    const undo = { ...sent, action_id: randomUUID(), remove_id: sent.action_id };
    expect((await h.send(CERT_HAND_TOOLS.undoRemove, undo)).status).toBe('ok');
    await h.send(CERT_HAND_TOOLS.importTrusted, {
      action_id: randomUUID(),
      alias: 'Made-Up-Root',
      certificate_pem: pemOf(root),
    });
    // A failure that rolls back, too.
    h.at('PUT', 1, 'drop_after');
    await h.send(CERT_HAND_TOOLS.remove, { ...sent, action_id: randomUUID() });
    h.fake.fault = undefined;
    const said = JSON.stringify([h.outcomes, h.logs]);
    const files = fs
      .readdirSync(h.dir)
      .map((name) => fs.readFileSync(path.join(h.dir, name), 'utf8'))
      .join('\n');
    for (const needle of needles) {
      expect(said).not.toContain(needle);
      expect(files).not.toContain(needle);
    }
    expect(said).not.toMatch(/PRIVATE KEY/);
    expect(files).not.toMatch(/PRIVATE KEY/);
    // Positive control: the same search finds the key where it must be, in the engine's own
    // store after the undo, and finds the certificate's fingerprint (public) in the answers.
    const back = h.fake.stores.local.find((one) => one.alias === 'other-b');
    expect(back?.key).toContain(needles[0]);
    expect(said).toContain(sent.fingerprint_sha256);
  });
});
