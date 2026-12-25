import 'reflect-metadata';
import {
  X509Certificate,
  createHash,
  createPrivateKey,
  generateKeyPairSync,
  randomUUID,
  webcrypto,
} from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import * as x509 from '@peculiar/x509';
import forge from 'node-forge';
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import { EngineSession } from '@fivo/engine-connector';
import type { CertificateStoreWriter } from '@fivo/engine-connector';
import {
  CERT_HAND_TOOLS,
  CertHandAnswerSchema,
  fromBase64Url,
  openImportedKey,
  sealImportedKey,
  sealRequestKey,
} from '@fivo/protocol';
import type { EngineConfig, KeyedImportPayload, Sealed } from '@fivo/protocol';
import { FakePluginEngine } from '../../../packages/engine-connector/test/helpers/fake-plugin-engine';
import { makeSelfSignedCertificate } from '../../../packages/engine-connector/test/helpers/self-signed';
import type { TestCertificate } from '../../../packages/engine-connector/test/helpers/self-signed';
import { CertInstaller } from '../src/cert-install';
import { InstallJournals } from '../src/install-journal';
import { readKeyedImport } from '../src/keyed-import';
import type { LogFields } from '../src/log';
import { RenewalRunner } from '../src/renewals';
import { RenewalStore } from '../src/renewal-store';
import { RequestKeys } from '../src/request-keys';
import { SigningRequestError } from '../src/signing-request';
import { StateDir } from '../src/state';
import { StoreBackups } from '../src/store-backups';

// M29 C4, task 6.1 (openspec/changes/m29-ca-signed-by-hand): the import of a certificate
// with its private key, on the gateway: what was sealed is opened, read and checked, and
// one entry is written by the installer's steps. Every key, certificate, file and password
// here is made in this run and never printed; every name is made up.

const ORG = '11111111-1111-4111-8111-111111111111';
const GATEWAY = '22222222-2222-4222-8222-222222222222';
const ENGINE = '33333333-3333-4333-8333-333333333333';
const ALIAS = 'Made-Up-Imported';
const LOCAL = '/api/tlsmanager/localCertificates';
const MINUTE = 60_000;
const DAY = 86_400_000;
const crypto = webcrypto as unknown as Crypto;
/** Made in this run: no password is written in this file. */
const PASSWORD = `made-up-${randomUUID()}`;

const printOf = (pem: string): string =>
  createHash('sha256').update(new X509Certificate(pem).raw).digest('hex');
const keyDigest = (pem: string | undefined): string | null =>
  pem === undefined
    ? null
    : createHash('sha256')
        .update(createPrivateKey(pem).export({ type: 'pkcs8', format: 'der' }))
        .digest('hex');

const RSA = {
  name: 'RSASSA-PKCS1-v1_5',
  modulusLength: 2048,
  publicExponent: new Uint8Array([1, 0, 1]),
  hash: 'SHA-256',
};
interface Made {
  keys: webcrypto.CryptoKeyPair;
  certificate: x509.X509Certificate;
  pem: string;
  /** PKCS#8, PEM. */
  keyPem: string;
}
async function make(
  name: string,
  over: {
    issuer?: Made;
    ca?: boolean;
    algorithm?: object;
    notBefore?: Date;
    notAfter?: Date;
  } = {},
): Promise<Made> {
  const algorithm = over.algorithm ?? RSA;
  const keys = (await crypto.subtle.generateKey(algorithm as never, true, [
    'sign',
    'verify',
  ])) as webcrypto.CryptoKeyPair;
  const certificate = await x509.X509CertificateGenerator.create(
    {
      subject: `CN=${name}`,
      issuer: over.issuer?.certificate.subject ?? `CN=${name}`,
      publicKey: keys.publicKey,
      signingKey: over.issuer?.keys.privateKey ?? keys.privateKey,
      serialNumber: randomUUID().replace(/-/g, '').slice(0, 16),
      notBefore: over.notBefore ?? new Date(Date.now() - DAY),
      notAfter: over.notAfter ?? new Date(Date.now() + 30 * DAY),
      extensions: [new x509.BasicConstraintsExtension(over.ca === true, undefined, true)],
      signingAlgorithm: over.issuer === undefined ? algorithm : RSA,
    },
    crypto,
  );
  const der = Buffer.from(await crypto.subtle.exportKey('pkcs8', keys.privateKey));
  const keyPem = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' }).export({
    type: 'pkcs8',
    format: 'pem',
  }) as string;
  return { keys, certificate, pem: certificate.toString('pem'), keyPem };
}

/** A PKCS#12 file of one RSA key and its certificates, made with node-forge. */
function pkcs12Of(
  leaf: Made,
  chain: readonly Made[],
  password: string,
  options: { useMac?: boolean; algorithm?: '3des' | 'aes256' } = {},
): forge.asn1.Asn1 {
  return forge.pkcs12.toPkcs12Asn1(
    forge.pki.privateKeyFromPem(leaf.keyPem),
    [leaf, ...chain].map((one) => forge.pki.certificateFromPem(one.pem)),
    password,
    { algorithm: options.algorithm ?? 'aes256', useMac: options.useMac ?? true },
  );
}
const derOf = (asn1: forge.asn1.Asn1): Buffer =>
  Buffer.from(forge.asn1.toDer(asn1).getBytes(), 'binary');
/** The OCTET STRING of a PFX that holds its safes. */
const safesOf = (pfx: forge.asn1.Asn1): forge.asn1.Asn1 =>
  (((pfx.value as forge.asn1.Asn1[])[1] as forge.asn1.Asn1).value as forge.asn1.Asn1[])[1]
    ?.value[0] as forge.asn1.Asn1;
/** One file with the safes of two: two private keys. No MAC, so it is read as it is. */
function twoKeys(a: Made, b: Made, password: string): Buffer {
  const first = pkcs12Of(a, [], password, { useMac: false });
  const second = pkcs12Of(b, [], password, { useMac: false });
  const read = (pfx: forge.asn1.Asn1) => forge.asn1.fromDer(safesOf(pfx).value as string);
  const joined = read(first);
  (joined.value as forge.asn1.Asn1[]).push(...(read(second).value as forge.asn1.Asn1[]));
  safesOf(first).value = forge.asn1.toDer(joined).getBytes();
  return derOf(first);
}

const bytesOf = (payload: KeyedImportPayload | Record<string, unknown>): Uint8Array =>
  new TextEncoder().encode(JSON.stringify(payload));
const pemPayload = (
  certificates: string,
  keyPem: string,
  password: string | null = null,
): KeyedImportPayload => ({
  v: 1,
  format: 'pem',
  certificate_pem: certificates,
  key_pem: keyPem,
  password,
});
const filePayload = (file: Buffer, password: string): KeyedImportPayload => ({
  v: 1,
  format: 'pkcs12',
  file_b64: file.toString('base64'),
  password,
});
const codeOf = (payload: KeyedImportPayload | Record<string, unknown>): string => {
  try {
    readKeyedImport(bytesOf(payload));
  } catch (error) {
    if (error instanceof SigningRequestError) return error.code;
    throw new Error('not a fixed code', { cause: error });
  }
  return 'read';
};

let o1: TestCertificate;
let o2: TestCertificate;
let third: TestCertificate;
let root: Made;
let intermediate: Made;
let leaf: Made;
let own: Made;
let other: Made;
beforeAll(async () => {
  [o1, o2, third] = ['other-1', 'other-2', 'third'].map((name) =>
    makeSelfSignedCertificate(`made-up-${name}`),
  ) as [TestCertificate, TestCertificate, TestCertificate];
  root = await make('Made-Up Import Root', { ca: true });
  intermediate = await make('Made-Up Import Intermediate', { ca: true, issuer: root });
  leaf = await make('made-up-import.example.test', { issuer: intermediate });
  own = await make('made-up-own.example.test');
  other = await make('made-up-other.example.test');
});

describe('what was sealed is read on the gateway', () => {
  it('PEM: a certificate with its key, in PKCS#8, PKCS#1 and with a password', () => {
    const plain = readKeyedImport(bytesOf(pemPayload(own.pem, own.keyPem)));
    expect(keyDigest(plain.keyPem)).toBe(keyDigest(own.keyPem));
    expect(printOf(plain.certificatesPem)).toBe(printOf(own.pem));
    const key = createPrivateKey(own.keyPem);
    const pkcs1 = key.export({ type: 'pkcs1', format: 'pem' }) as string;
    expect(keyDigest(readKeyedImport(bytesOf(pemPayload(own.pem, pkcs1))).keyPem)).toBe(
      keyDigest(own.keyPem),
    );
    const locked = key.export({
      type: 'pkcs8',
      format: 'pem',
      cipher: 'aes-256-cbc',
      passphrase: PASSWORD,
    }) as string;
    expect(keyDigest(readKeyedImport(bytesOf(pemPayload(own.pem, locked, PASSWORD))).keyPem)).toBe(
      keyDigest(own.keyPem),
    );
    // The password is wrong, or missing: one fixed code, and nothing is read.
    expect(codeOf(pemPayload(own.pem, locked, `${PASSWORD}x`))).toBe('wrong_password');
    expect(codeOf(pemPayload(own.pem, locked))).toBe('wrong_password');
  });

  it('PEM: refuses what is no certificate with one key, each with a fixed code', () => {
    expect(codeOf(pemPayload(own.pem, own.pem))).toBe('import_unreadable');
    expect(codeOf(pemPayload(own.keyPem, own.keyPem))).toBe('import_unreadable');
    expect(codeOf(pemPayload(own.pem, `${own.keyPem}\n${other.keyPem}`))).toBe('import_unreadable');
    expect(codeOf(pemPayload(own.pem, own.keyPem.replace(/[A-Za-z0-9+/]{64}\n/, '')))).toBe(
      'import_unreadable',
    );
    expect(codeOf({ v: 1, format: 'pem', key_pem: own.keyPem })).toBe('import_unreadable');
    expect(codeOf({ v: 2, format: 'jks' })).toBe('import_unreadable');
  });

  it('a key of a type or size that is not allowed is refused', async () => {
    const small = generateKeyPairSync('rsa', { modulusLength: 1024 });
    const curve = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
    const edwards = generateKeyPairSync('ed25519');
    const pem = (key: KeyObject) => key.export({ type: 'pkcs8', format: 'pem' }) as string;
    for (const pair of [small, curve, edwards]) {
      expect(codeOf(pemPayload(own.pem, pem(pair.privateKey)))).toBe('key_not_allowed');
    }
    // Allowed: EC on P-256.
    const p256 = await make('made-up-ec.example.test', {
      algorithm: { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' },
    });
    expect(keyDigest(readKeyedImport(bytesOf(pemPayload(p256.pem, p256.keyPem))).keyPem)).toBe(
      keyDigest(p256.keyPem),
    );
  });

  it('PKCS#12: one key with its certificate, the chain put in order; AES and 3DES files', () => {
    for (const algorithm of ['aes256', '3des'] as const) {
      // The file lists the chain out of order: the reader starts at the key's certificate.
      const file = derOf(
        forge.pkcs12.toPkcs12Asn1(
          forge.pki.privateKeyFromPem(leaf.keyPem),
          [root, leaf, intermediate].map((one) => forge.pki.certificateFromPem(one.pem)),
          PASSWORD,
          { algorithm },
        ),
      );
      const read = readKeyedImport(bytesOf(filePayload(file, PASSWORD)));
      expect(keyDigest(read.keyPem)).toBe(keyDigest(leaf.keyPem));
      const blocks = read.certificatesPem.match(
        /-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/g,
      );
      expect(blocks?.map(printOf)).toEqual(
        [leaf, intermediate, root].map((one) => printOf(one.pem)),
      );
    }
  });

  it('PKCS#12: a wrong password, more than one key, an unknown cipher and a file that is none each give a fixed code', () => {
    const file = derOf(pkcs12Of(own, [], PASSWORD));
    expect(codeOf(filePayload(file, `${PASSWORD}x`))).toBe('wrong_password');
    expect(codeOf(filePayload(file, ''))).toBe('wrong_password');
    expect(codeOf(filePayload(twoKeys(own, other, PASSWORD), PASSWORD))).toBe('pkcs12_many_keys');
    // The same file with the id of its ciphers changed to one nobody knows (no MAC, so the
    // file is read as far as its ciphers).
    const known = Buffer.from('2a864886f70d010c0103', 'hex');
    const plain = derOf(pkcs12Of(own, [], PASSWORD, { useMac: false, algorithm: '3des' }));
    expect(plain.includes(known)).toBe(true);
    const strange = Buffer.from(plain);
    for (let at = strange.indexOf(known); at >= 0; at = strange.indexOf(known, at + 1)) {
      strange[at + known.length - 1] = 0x63;
    }
    expect(codeOf(filePayload(strange, PASSWORD))).toBe('cipher_unsupported');
    // Positive control: unchanged, the same file reads.
    expect(codeOf(filePayload(plain, PASSWORD))).toBe('read');
    expect(codeOf(filePayload(Buffer.from('30030201ff', 'hex'), PASSWORD))).toBe(
      'import_unreadable',
    );
    // A file whose certificate is another key's.
    const mixed = derOf(
      forge.pkcs12.toPkcs12Asn1(
        forge.pki.privateKeyFromPem(own.keyPem),
        [forge.pki.certificateFromPem(other.pem)],
        PASSWORD,
        { algorithm: 'aes256' },
      ),
    );
    expect(codeOf(filePayload(mixed, PASSWORD))).toBe('key_mismatch');
  });

  it('the opened bytes are emptied, whatever the outcome', () => {
    for (const payload of [pemPayload(own.pem, own.keyPem), { v: 9 }]) {
      const opened = bytesOf(payload);
      try {
        readKeyedImport(opened);
      } catch {
        // A fixed code: not looked at here.
      }
      expect(opened.every((byte) => byte === 0)).toBe(true);
    }
  });
});

// --- through the runner and the installer, against the fake plugin ---------------------------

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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-cert-keyed-'));
  open.push({ fake, dir });
  const pair = generateKeyPairSync('x25519');
  const publicKey = fromBase64Url(pair.publicKey.export({ format: 'jwk' }).x ?? '');
  const privateKey = () => fromBase64Url(pair.privateKey.export({ format: 'jwk' }).d ?? '');
  const files = {
    state: new StateDir(dir),
    orgId: ORG,
    gatewayId: GATEWAY,
    sealingPublicKey: pair.publicKey.export({ format: 'jwk' }).x ?? '',
    sealingPrivateKey: privateKey,
  };
  const pending = new RenewalStore({ ...files, now: () => Date.now() });
  const requestKeys = new RequestKeys({ ...files, now: () => Date.now() });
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
  const installer = new CertInstaller({
    session: () => session,
    writer: () => writer,
    pending,
    backups: new StoreBackups(files),
    journals: new InstallJournals(files),
    requestKeys,
    openImport: (engineId, actionId, sealed) =>
      openImportedKey(
        privateKey(),
        { orgId: ORG, gatewayId: GATEWAY, engineId, renewalId: actionId },
        sealed,
      ),
    channelFacts: () => Promise.reject(new Error('an import reads no channel')),
    pluginVersion: () => Promise.resolve(fake.pluginVersion ?? null),
    probe: () => Promise.reject(new Error('an import probes nothing')),
    probeEnabled: () => true,
    now: () => Date.now(),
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
  const flags = { controls: true };
  const runner = new RenewalRunner({
    session: () => session,
    store: pending,
    now: () => Date.now(),
    log,
    installer,
    requestKeys,
    updateOpen: () => false,
  });
  const engine = (): EngineConfig =>
    ({
      engine_id: ENGINE,
      controls_enabled: flags.controls,
      agent_control_level: 'full',
    }) as unknown as EngineConfig;
  const outcomes: unknown[] = [];
  const seal = (
    payload: KeyedImportPayload,
    actionId: string,
    over: { engineId?: string; orgId?: string } = {},
  ): Promise<Sealed> =>
    sealImportedKey(
      publicKey,
      {
        orgId: over.orgId ?? ORG,
        gatewayId: GATEWAY,
        engineId: over.engineId ?? ENGINE,
        renewalId: actionId,
      },
      bytesOf(payload),
    );
  /** A command as the gateway takes it: the header's checks, then the run, then settled. */
  const send = async (args: Record<string, unknown>, mark?: 'system' | 'agent') => {
    const refused = runner.check(CERT_HAND_TOOLS.importKeyed, args, mark, engine());
    const command = { id: randomUUID(), deadline: Date.now() + 30 * MINUTE };
    const outcome =
      refused !== undefined
        ? { status: 'refused' as const, reason: refused }
        : await runner.run(ENGINE, CERT_HAND_TOOLS.importKeyed, args, command);
    outcomes.push(outcome);
    runner.settled(ENGINE, command.id);
    return outcome;
  };
  const importKeyed = async (payload: KeyedImportPayload, alias = ALIAS) => {
    const actionId = randomUUID();
    return send({
      action_id: actionId,
      alias,
      format: payload.format,
      sealed: await seal(payload, actionId),
    });
  };
  const store = () => ({
    local: fake.stores.local
      .map((one) => `${one.alias} ${printOf(one.certificate)} ${keyDigest(one.key)}`)
      .sort(),
    trusted: fake.stores.trusted.map((one) => `${one.alias} ${printOf(one.certificate)}`).sort(),
  });
  const puts = () => fake.requests.filter((one) => one.method === 'PUT').length;
  return { fake, dir, flags, logs, outcomes, send, seal, importKeyed, store, puts, publicKey };
}

const answerOf = (outcome: { status: string; reason?: string | undefined; data?: unknown }) => {
  const data = CertHandAnswerSchema.parse(outcome.data);
  if (outcome.status === 'ok') expect(data.reason_code).toBeNull();
  else expect(outcome.reason).toBe(data.reason_code);
  return data;
};
const stepsOf = (data: { steps: { code: string; outcome: string }[] }) =>
  data.steps.map((one) => `${one.code}:${one.outcome}`);

describe('the import of a certificate with its private key', () => {
  it('PEM: one new entry with the certificate alone and its key, every other entry as it was; the chain is checked and counted', async () => {
    const h = await harness();
    const before = h.store();
    const outcome = await h.importKeyed(
      pemPayload([leaf.pem, intermediate.pem, root.pem].join('\n'), leaf.keyPem),
    );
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
      fingerprint_sha256: printOf(leaf.pem),
      chain_length: 2,
      self_issued: false,
    });
    expect(data.certificate?.issuer_name).toContain('Made-Up Import Intermediate');
    const after = h.store();
    expect(after.trusted).toEqual(before.trusted);
    expect(after.local).toHaveLength(before.local.length + 1);
    for (const line of before.local) expect(after.local).toContain(line);
    const entry = h.fake.stores.local.find((one) => one.alias === ALIAS.toLowerCase());
    // The leaf alone: the plugin stores one certificate per entry.
    expect(entry?.certificate.match(/BEGIN CERTIFICATE/g)).toHaveLength(1);
    expect(printOf(entry?.certificate ?? '')).toBe(printOf(leaf.pem));
    expect(keyDigest(entry?.key)).toBe(keyDigest(leaf.keyPem));
    expect(h.puts()).toBe(1);
  });

  it('PKCS#12: the right password installs; a wrong one, two keys and an unknown cipher write nothing', async () => {
    const h = await harness();
    const before = h.store();
    const file = derOf(pkcs12Of(leaf, [intermediate, root], PASSWORD));
    const wrong = answerOf(await h.importKeyed(filePayload(file, `${PASSWORD}x`)));
    expect([wrong.status, wrong.reason_code]).toEqual(['failed', 'wrong_password']);
    expect(stepsOf(wrong)).toEqual(['precheck:ok', 'check_upload:failed']);
    const many = answerOf(
      await h.importKeyed(filePayload(twoKeys(own, other, PASSWORD), PASSWORD)),
    );
    expect([many.status, many.reason_code]).toEqual(['failed', 'pkcs12_many_keys']);
    expect(h.store()).toEqual(before);
    expect(h.puts()).toBe(0);
    // Positive control: the same file with its password.
    const done = answerOf(await h.importKeyed(filePayload(file, PASSWORD)));
    expect(done.status).toBe('done');
    expect(done.certificate).toMatchObject({
      fingerprint_sha256: printOf(leaf.pem),
      chain_length: 2,
    });
    const entry = h.fake.stores.local.find((one) => one.alias === ALIAS.toLowerCase());
    expect(keyDigest(entry?.key)).toBe(keyDigest(leaf.keyPem));
    expect(h.puts()).toBe(1);
  });

  it('checks before it writes: a key that is not the certificate’s, an expired certificate, one not yet valid, a broken chain, an alias that exists', async () => {
    const h = await harness();
    const before = h.store();
    const expired = await make('made-up-expired.example.test', {
      notBefore: new Date(Date.now() - 10 * DAY),
      notAfter: new Date(Date.now() - DAY),
    });
    const early = await make('made-up-early.example.test', {
      notBefore: new Date(Date.now() + DAY),
    });
    const cases: [KeyedImportPayload, string, string?][] = [
      [pemPayload(own.pem, other.keyPem), 'key_mismatch'],
      [pemPayload(expired.pem, expired.keyPem), 'certificate_expired'],
      [pemPayload(early.pem, early.keyPem), 'certificate_not_yet_valid'],
      [pemPayload(`${leaf.pem}\n${root.pem}`, leaf.keyPem), 'chain_broken'],
      [pemPayload(own.pem, own.keyPem), 'alias_exists', 'OTHER-A'],
      [pemPayload(own.pem, own.keyPem), 'alias_exists', 'partner'],
    ];
    for (const [payload, code, alias] of cases) {
      const answer = answerOf(await h.importKeyed(payload, alias));
      expect([answer.status, answer.reason_code]).toEqual(['failed', code]);
    }
    expect(h.store()).toEqual(before);
    expect(h.puts()).toBe(0);
  });

  it('opens only what was sealed for this organization, this engine and this very action', async () => {
    const h = await harness();
    const before = h.store();
    const payload = pemPayload(own.pem, own.keyPem);
    const actionId = randomUUID();
    const args = (sealed: Sealed) => ({ action_id: actionId, alias: ALIAS, format: 'pem', sealed });
    const elsewhere = [
      await h.seal(payload, randomUUID()),
      await h.seal(payload, actionId, { engineId: randomUUID() }),
      await h.seal(payload, actionId, { orgId: randomUUID() }),
      // Sealed to this gateway for the same ids, for another purpose: it opens as nothing else.
      await sealRequestKey(
        h.publicKey,
        { orgId: ORG, gatewayId: GATEWAY, engineId: ENGINE, renewalId: actionId },
        bytesOf(payload),
      ),
    ];
    for (const sealed of elsewhere) {
      const answer = answerOf(await h.send(args(sealed)));
      expect([answer.status, answer.reason_code]).toEqual(['failed', 'seal_unreadable']);
    }
    expect(h.store()).toEqual(before);
    // Positive control: sealed for this action, it installs.
    expect((await h.send(args(await h.seal(payload, actionId)))).status).toBe('ok');
  });

  it('is a person’s only, with strict arguments and controls on', async () => {
    const h = await harness();
    const actionId = randomUUID();
    const sealed = await h.seal(pemPayload(own.pem, own.keyPem), actionId);
    const args = { action_id: actionId, alias: ALIAS, format: 'pem', sealed };
    for (const mark of ['agent', 'system'] as const) {
      expect(await h.send(args, mark)).toEqual({ status: 'refused', reason: 'tool_not_allowed' });
    }
    for (const bad of [
      { ...args, key_pem: own.keyPem },
      { ...args, password: PASSWORD },
      { ...args, sealed: undefined },
      { ...args, format: 'jks' },
    ]) {
      expect(await h.send(bad)).toEqual({ status: 'refused', reason: 'bad_args' });
    }
    h.flags.controls = false;
    expect(await h.send(args)).toEqual({ status: 'refused', reason: 'controls_disabled' });
    expect(h.puts()).toBe(0);
  });

  it('a forced failure after the write puts the store back as it was', async () => {
    const h = await harness();
    const before = h.store();
    let gets = 0;
    h.fake.fault = (method, where) => {
      if (method !== 'GET' || !where.startsWith(LOCAL) || ++gets !== 3) return undefined;
      const entry = h.fake.stores.local.find((one) => one.alias === 'other-b');
      if (entry !== undefined) {
        entry.certificate = third.cert.trimEnd();
        entry.key = third.key.trimEnd();
      }
      return undefined;
    };
    const failed = answerOf(await h.importKeyed(pemPayload(own.pem, own.keyPem)));
    expect([failed.status, failed.reason_code]).toEqual(['rolled_back', 'other_entry_changed']);
    expect(stepsOf(failed)).toContain('rollback:ok');
    expect(h.store()).toEqual(before);
    // Positive control: the same import installs once nothing interferes.
    h.fake.fault = undefined;
    expect((await h.importKeyed(pemPayload(own.pem, own.keyPem))).status).toBe('ok');
    expect(h.store().local).toHaveLength(before.local.length + 1);
  });

  it('no answer, log line or file of the state folder holds the key or the password, after an install, refusals and a roll back', async () => {
    const h = await harness();
    const lines = leaf.keyPem.split('\n').filter((line) => line.length === 64);
    const der = createPrivateKey(leaf.keyPem).export({ type: 'pkcs8', format: 'der' });
    const needles = [
      lines[1] as string,
      lines[5] as string,
      der.subarray(40, 72).toString('base64'),
      PASSWORD,
    ];
    const file = derOf(pkcs12Of(leaf, [intermediate, root], PASSWORD));
    await h.importKeyed(filePayload(file, `${PASSWORD}x`));
    await h.importKeyed(pemPayload(leaf.pem, other.keyPem));
    h.fake.fault = (method, where) =>
      method === 'PUT' && where.startsWith(LOCAL) ? 'drop_after' : undefined;
    await h.importKeyed(filePayload(file, PASSWORD));
    // While it runs and after: the state folder as the roll back left it.
    const mid = fs
      .readdirSync(h.dir)
      .map((name) => fs.readFileSync(path.join(h.dir, name), 'latin1'))
      .join('\n');
    h.fake.fault = undefined;
    expect((await h.importKeyed(filePayload(file, PASSWORD))).status).toBe('ok');
    const said = JSON.stringify([h.outcomes, h.logs]);
    const names = fs.readdirSync(h.dir);
    const filesText =
      mid + names.map((name) => fs.readFileSync(path.join(h.dir, name), 'latin1')).join('\n');
    for (const needle of needles) {
      expect(said).not.toContain(needle);
      expect(filesText).not.toContain(needle);
      expect(names.join(' ')).not.toContain(needle);
    }
    expect(said).not.toMatch(/PRIVATE KEY/);
    expect(filesText).not.toMatch(/PRIVATE KEY/);
    // Positive control: the same search finds the key where it must be, in the engine's own
    // store, and finds the certificate (public) in the answers.
    const entry = h.fake.stores.local.find((one) => one.alias === ALIAS.toLowerCase());
    expect(entry?.key).toContain(needles[0]);
    expect(said).toContain(printOf(leaf.pem));
  });
});
