import { generateKeyPairSync, randomUUID, X509Certificate } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { EngineSession } from '@fivo/engine-connector';
import {
  CertExportResultSchema,
  CertPrepareResultSchema,
  fromBase64Url,
  sealCredentials,
  sealRenewalPair,
} from '@fivo/protocol';
import type { LogFields } from '../src/log';
import { fingerprintOf } from '../src/renewal-key';
import { RenewalStore } from '../src/renewal-store';
import { RenewalRunner } from '../src/renewals';
import { StateDir } from '../src/state';
import { bodyOf, makeOld, storeBody } from './helpers/old-cert';
import type { OldPair } from './helpers/old-cert';

// M15 R2 (tasks 3.2 to 3.4): prepare, export and discard on the gateway, with a made-up
// store answered by a stub session. Keys and certificates are made in this run.

const ORG = '11111111-1111-4111-8111-111111111111';
const GATEWAY = '22222222-2222-4222-8222-222222222222';
const ENGINE = '33333333-3333-4333-8333-333333333333';
const DAY = 86_400_000;
const PREPARE = 'certificate.prepare_renewal';
const EXPORT = 'certificate.export_public';
const DISCARD = 'certificate.discard_renewal';

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

function sealingKeys() {
  const pair = generateKeyPairSync('x25519');
  return {
    publicKey: pair.publicKey.export({ format: 'jwk' }).x ?? '',
    privateKey: () => fromBase64Url(pair.privateKey.export({ format: 'jwk' }).d ?? ''),
  };
}

function harness(options: { dir?: string; keys?: ReturnType<typeof sealingKeys> } = {}) {
  const dir = options.dir ?? fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-renewals-'));
  if (options.dir === undefined) dirs.push(dir);
  const keys = options.keys ?? sealingKeys();
  const clock = { now: Date.now() };
  const logs: { event: string; fields: LogFields | undefined }[] = [];
  const log = {
    info: (event: string, fields?: LogFields) => void logs.push({ event, fields }),
    warn: (event: string, fields?: LogFields) => void logs.push({ event, fields }),
    error: (event: string, fields?: LogFields) => void logs.push({ event, fields }),
  };
  const answers = new Map<string, { status: number; body: string }>();
  const calls: string[] = [];
  const session = {
    call: (spec: { method: string; path: string }) => {
      calls.push(`${spec.method} ${spec.path}`);
      return Promise.resolve(answers.get(spec.path) ?? { status: 404, body: '' });
    },
  } as unknown as EngineSession;
  const state = new StateDir(dir);
  const store = new RenewalStore({
    state,
    orgId: ORG,
    gatewayId: GATEWAY,
    sealingPublicKey: keys.publicKey,
    sealingPrivateKey: keys.privateKey,
    now: () => clock.now,
  });
  const runner = new RenewalRunner({
    session: (id) => (id === ENGINE ? session : undefined),
    store,
    now: () => clock.now,
    log,
  });
  const setStore = (local: Record<string, unknown>[], trusted: Record<string, unknown>[] = []) => {
    answers.set('/api/tlsmanager/localCertificates', {
      status: 200,
      body: storeBody('localCertificate', local),
    });
    answers.set('/api/tlsmanager/trustedCertificates', {
      status: 200,
      body: storeBody('trustedCertificate', trusted),
    });
  };
  const files = () => fs.readdirSync(dir).filter((name) => name.startsWith('renewal-'));
  return { dir, keys, clock, logs, answers, calls, state, store, runner, setStore, files };
}

const fingerprint = (old: OldPair) => fingerprintOf(new X509Certificate(old.der));
const prepareArgs = (old: OldPair, extra: Record<string, unknown> = {}) => ({
  renewal_id: randomUUID(),
  alias: 'test-alias',
  old_fingerprint: fingerprint(old),
  validity_days: 365,
  keep_until: new Date(Math.floor(Date.now() / 1000) * 1000 + 90 * DAY).toISOString(),
  ...extra,
});
const entryOf = (old: OldPair, alias = 'test-alias') => ({
  alias,
  certificate: old.certificatePem,
  key: old.keyPem,
  channelsInUse: { string: 'Made-up Inbound' },
});

describe('the gateway’s checks of a certificate command', () => {
  it('runs them in order: the tool, the issuer mark, the arguments', async () => {
    const { runner } = harness();
    const old = await makeOld({ key: { type: 'ec', curve: 'P-256' } });
    const args = prepareArgs(old);
    // 1. A tool this gateway runs: install and rollback are not (R3), nor a made-up name.
    for (const tool of [
      'certificate.install_renewal',
      'certificate.rollback_renewal',
      'certificate.made_up',
    ]) {
      expect(runner.check(tool, args, 'system'), tool).toBe('tool_not_allowed');
    }
    // 2. The issuer mark, before the arguments: wrong mark and wrong arguments is still the mark.
    for (const mark of [undefined, 'agent'] as const) {
      expect(runner.check(PREPARE, args, mark)).toBe('tool_not_allowed');
      expect(runner.check(PREPARE, { made: 'up' }, mark)).toBe('tool_not_allowed');
      expect(runner.check(DISCARD, { renewal_id: args.renewal_id }, mark)).toBe('tool_not_allowed');
    }
    const exportArgs = { renewal_id: args.renewal_id, new_fingerprint: 'a'.repeat(64) };
    for (const mark of ['system', 'agent'] as const) {
      expect(runner.check(EXPORT, exportArgs, mark)).toBe('tool_not_allowed');
    }
    // 3. The arguments, strictly: a PEM, a path or any other key is refused.
    expect(runner.check(PREPARE, { ...args, pem: 'x' }, 'system')).toBe('bad_args');
    expect(runner.check(PREPARE, { ...args, validity_days: 30 }, 'system')).toBe('bad_args');
    expect(runner.check(EXPORT, { ...exportArgs, path: '/tmp/x' }, undefined)).toBe('bad_args');
    expect(runner.check(DISCARD, {}, 'system')).toBe('bad_args');
    // Accepted.
    expect(runner.check(PREPARE, args, 'system')).toBeUndefined();
    expect(runner.check(EXPORT, exportArgs, undefined)).toBeUndefined();
    expect(runner.check(DISCARD, { renewal_id: args.renewal_id }, 'system')).toBeUndefined();
  });
});

describe('prepare, export and discard', () => {
  it('prepare seals the pair; the answer, the log and the file hold no PEM and no key; export gives one certificate', async () => {
    const h = harness();
    const old = await makeOld({ dns: ['renewal.test.example'], usages: true });
    h.setStore([entryOf(old), entryOf(await makeOld({}), 'other-alias')]);
    const args = prepareArgs(old);
    const prepared = await h.runner.run(ENGINE, PREPARE, args);
    expect(prepared.status).toBe('ok');
    const data = CertPrepareResultSchema.parse(prepared.data);
    expect(data).toMatchObject({ key_algorithm: 'rsa', key_size: 2048 });
    expect(Date.parse(data.not_after) - Date.parse(data.not_before)).toBe(365 * DAY);
    // Two GETs and nothing else: a prepare changes nothing on the engine.
    expect(h.calls.sort()).toEqual([
      'GET /api/tlsmanager/localCertificates',
      'GET /api/tlsmanager/trustedCertificates',
    ]);
    // One sealed file, closed to others, with no PEM marker and nothing of the old key.
    expect(h.files()).toEqual([`renewal-${args.renewal_id}.sealed`]);
    const file = path.join(h.dir, h.files()[0] as string);
    if (process.platform !== 'win32') expect(fs.statSync(file).mode & 0o777).toBe(0o600);
    const everything = [
      fs.readFileSync(file, 'latin1'),
      JSON.stringify(prepared),
      JSON.stringify(h.logs),
    ].join('\n');
    expect(everything).not.toMatch(/-----BEGIN|PRIVATE KEY/);
    for (const secret of [bodyOf(old.keyPem), bodyOf(old.certificatePem)]) {
      expect(everything.includes(secret.slice(0, 64))).toBe(false);
    }

    // Export: the public certificate, exactly one, with the prepared fingerprint.
    const exported = await h.runner.run(ENGINE, EXPORT, {
      renewal_id: args.renewal_id,
      new_fingerprint: data.new_fingerprint,
    });
    expect(exported.status).toBe('ok');
    const pem = CertExportResultSchema.parse(exported.data).certificate_pem;
    expect(pem.match(/-----BEGIN CERTIFICATE-----/g)).toHaveLength(1);
    expect(pem).not.toContain('PRIVATE KEY');
    expect(fingerprintOf(new X509Certificate(pem))).toBe(data.new_fingerprint);
    // Another fingerprint than the pending one: refused with a fixed code.
    expect(
      await h.runner.run(ENGINE, EXPORT, {
        renewal_id: args.renewal_id,
        new_fingerprint: 'b'.repeat(64),
      }),
    ).toEqual({ status: 'failed', reason: 'fingerprint_mismatch' });

    // Discard: the file is gone, and so is the export.
    expect(await h.runner.run(ENGINE, DISCARD, { renewal_id: args.renewal_id })).toEqual({
      status: 'ok',
      data: { deleted: true },
    });
    expect(h.files()).toEqual([]);
    expect(
      await h.runner.run(ENGINE, EXPORT, {
        renewal_id: args.renewal_id,
        new_fingerprint: data.new_fingerprint,
      }),
    ).toEqual({ status: 'failed', reason: 'pending_missing' });
    // A second discard is not an error.
    expect(await h.runner.run(ENGINE, DISCARD, { renewal_id: args.renewal_id })).toEqual({
      status: 'ok',
      data: { deleted: false },
    });
  }, 60_000);

  it('a restart keeps the pending pair; a second prepare of the same renewal makes no second key; a new renewal of the alias replaces the old pair', async () => {
    const h = harness();
    const old = await makeOld({ key: { type: 'ec', curve: 'P-256' } });
    h.setStore([entryOf(old)]);
    const args = prepareArgs(old);
    const first = CertPrepareResultSchema.parse((await h.runner.run(ENGINE, PREPARE, args)).data);

    // A new process on the same state folder.
    const again = harness({ dir: h.dir, keys: h.keys });
    again.setStore([entryOf(old)]);
    const exported = await again.runner.run(ENGINE, EXPORT, {
      renewal_id: args.renewal_id,
      new_fingerprint: first.new_fingerprint,
    });
    expect(exported.status).toBe('ok');

    // The same renewal prepared again (its answer was lost): the same pair, one file, and
    // the store is not even read.
    const repeated = await again.runner.run(ENGINE, PREPARE, args);
    expect(CertPrepareResultSchema.parse(repeated.data)).toEqual(first);
    expect(again.files()).toHaveLength(1);
    expect(again.calls).toEqual([]);

    // Another renewal of the same alias: the earlier pair goes, one key is left.
    const next = prepareArgs(old);
    const second = CertPrepareResultSchema.parse(
      (await again.runner.run(ENGINE, PREPARE, next)).data,
    );
    expect(second.new_fingerprint).not.toBe(first.new_fingerprint);
    expect(again.files()).toEqual([`renewal-${next.renewal_id}.sealed`]);
  }, 60_000);

  it('the pair is deleted at keep_until with no link and no command', async () => {
    const h = harness();
    const old = await makeOld({ key: { type: 'ec', curve: 'P-256' } });
    h.setStore([entryOf(old)]);
    const args = prepareArgs(old);
    expect((await h.runner.run(ENGINE, PREPARE, args)).status).toBe('ok');
    // A day before: kept.
    h.clock.now += 89 * DAY;
    h.runner.sweep();
    expect(h.files()).toHaveLength(1);
    // The time has come: the gateway's own sweep deletes it. Nothing was received.
    h.clock.now += 2 * DAY;
    h.runner.sweep();
    expect(h.files()).toEqual([]);
    expect(h.logs.at(-1)).toEqual({
      event: 'renewal.pending_deleted',
      fields: { renewal_id: args.renewal_id, code: 'keep_until' },
    });
  }, 60_000);

  it('a corrupted, a foreign and a wrong-purpose sealed file give a fixed code and no crash', async () => {
    const h = harness();
    const old = await makeOld({ key: { type: 'ec', curve: 'P-256' } });
    h.setStore([entryOf(old)]);
    const args = prepareArgs(old);
    const made = CertPrepareResultSchema.parse((await h.runner.run(ENGINE, PREPARE, args)).data);
    const file = path.join(h.dir, `renewal-${args.renewal_id}.sealed`);
    const good = fs.readFileSync(file, 'utf8');
    const ask = () =>
      h.runner.run(ENGINE, EXPORT, {
        renewal_id: args.renewal_id,
        new_fingerprint: made.new_fingerprint,
      });
    const unreadable = { status: 'failed', reason: 'pending_unreadable' };

    // Cut short, and one byte of the sealed text changed.
    fs.writeFileSync(file, good.slice(0, good.length / 2));
    expect(await ask()).toEqual(unreadable);
    const header = JSON.parse(good) as { ct: string };
    fs.writeFileSync(
      file,
      JSON.stringify({
        ...header,
        ct: `${header.ct.slice(0, -2)}${header.ct.endsWith('AA') ? 'BB' : 'AA'}`,
      }),
    );
    expect(await ask()).toEqual(unreadable);

    // Foreign: sealed for another gateway's key; for this key under another gateway id;
    // and the pair of another renewal copied under this renewal's name.
    const other = harness();
    other.setStore([entryOf(old)]);
    const theirs = prepareArgs(old, { renewal_id: args.renewal_id });
    expect((await other.runner.run(ENGINE, PREPARE, theirs)).status).toBe('ok');
    fs.copyFileSync(path.join(other.dir, `renewal-${args.renewal_id}.sealed`), file);
    expect(await ask()).toEqual(unreadable);
    const elsewhere = await sealRenewalPair(
      fromBase64Url(h.keys.publicKey),
      { orgId: ORG, gatewayId: randomUUID(), engineId: ENGINE, renewalId: args.renewal_id },
      new TextEncoder().encode('{}'),
    );
    fs.writeFileSync(file, JSON.stringify({ ...header, ...elsewhere }));
    expect(await ask()).toEqual(unreadable);

    // The engine credentials' purpose never opens as a renewal pair.
    const credentials = await sealCredentials(
      fromBase64Url(h.keys.publicKey),
      { orgId: ORG, gatewayId: GATEWAY, engineId: ENGINE },
      { username: 'made-up', password: 'made-up' },
    );
    fs.writeFileSync(file, JSON.stringify({ ...header, ...credentials }));
    expect(await ask()).toEqual(unreadable);

    // A prepare of that renewal replaces the unreadable file with a good pair.
    fs.writeFileSync(file, 'not json');
    expect(await ask()).toEqual(unreadable);
    expect((await h.runner.run(ENGINE, PREPARE, args)).status).toBe('ok');
    expect(h.files()).toHaveLength(1);
    // A file with no readable header has no time of its own: it goes by its age, 91 days.
    fs.writeFileSync(file, 'not json');
    h.runner.sweep();
    expect(h.files()).toHaveLength(1);
    const longAgo = new Date(Date.now() - 92 * DAY);
    fs.utimesSync(file, longAgo, longAgo);
    h.runner.sweep();
    expect(h.files()).toEqual([]);
  }, 60_000);

  it('checks the store itself: alias, fingerprint, shared alias, validity, shape, plugin', async () => {
    const h = harness();
    const old = await makeOld({ key: { type: 'ec', curve: 'P-256' } });
    const other = await makeOld({ key: { type: 'ec', curve: 'P-256' } });
    const run = (args = prepareArgs(old)) => h.runner.run(ENGINE, PREPARE, args);
    const failed = (reason: string) => ({ status: 'failed', reason });

    // No plugin on the engine (404).
    expect(await run()).toEqual(failed('plugin_missing'));
    h.setStore([entryOf(other, 'other-alias')]);
    expect(await run()).toEqual(failed('alias_not_found'));
    // Task 3.7: an ambiguous alias.
    h.setStore([entryOf(old), entryOf(other)]);
    expect(await run()).toEqual(failed('alias_ambiguous'));
    // The store changed since the last pass: another certificate under the alias.
    h.setStore([entryOf(other)]);
    expect(await run()).toEqual(failed('fingerprint_mismatch'));
    // One certificate under two aliases.
    h.setStore([entryOf(old), entryOf(old, 'second-alias')]);
    expect(await run()).toEqual(failed('alias_shared'));
    // The length of validity is the certificate's own.
    h.setStore([entryOf(old)]);
    expect(await run(prepareArgs(old, { validity_days: 500 }))).toEqual(
      failed('validity_mismatch'),
    );
    // A chain, an entry without a key.
    h.setStore([{ ...entryOf(old), certificate: old.certificatePem + other.certificatePem }]);
    expect(await run()).toEqual(failed('certificate_chain'));
    h.setStore([{ alias: 'test-alias', certificate: old.certificatePem }]);
    expect(await run()).toEqual(failed('no_private_key'));
    // A store in a form this gateway does not know is refused, not guessed at.
    h.setStore([{ ...entryOf(old), madeUpField: 'x' }]);
    expect(await run()).toEqual(failed('store_shape_unknown'));
    h.answers.set('/api/tlsmanager/localCertificates', {
      status: 200,
      body: JSON.stringify({ list: { somethingElse: entryOf(old) } }),
    });
    expect(await run()).toEqual(failed('store_shape_unknown'));
    h.answers.set('/api/tlsmanager/localCertificates', { status: 500, body: 'FAKE-STACK-TRACE' });
    expect(await run()).toEqual(failed('engine_error'));
    // An engine that is not ready.
    h.setStore([entryOf(old)]);
    expect(await h.runner.run(randomUUID(), PREPARE, prepareArgs(old))).toEqual(
      failed('engine_not_ready'),
    );
    // No refusal left a file, and no log line holds anything of the store.
    expect(h.files()).toEqual([]);
    const logged = JSON.stringify(h.logs);
    expect(logged).not.toMatch(/-----BEGIN|FAKE-STACK|test-alias/);
    expect(logged.includes(bodyOf(old.keyPem).slice(0, 48))).toBe(false);
  }, 60_000);
});
