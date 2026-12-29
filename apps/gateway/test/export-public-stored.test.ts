import { generateKeyPairSync, randomUUID, X509Certificate } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { EngineSession } from '@fivo/engine-connector';
import { CertExportPublicArgsSchema, CertExportResultSchema, fromBase64Url } from '@fivo/protocol';
import type { LogFields } from '../src/log';
import { fingerprintOf } from '../src/renewal-key';
import { RenewalStore } from '../src/renewal-store';
import { RenewalRunner } from '../src/renewals';
import { StateDir } from '../src/state';
import { bodyOf, makeOld, storeBody } from './helpers/old-cert';
import type { OldPair } from './helpers/old-cert';

// M35 F2a (openspec/changes/topology-secure-connection, tasks 2.1 and 2.2): the public part
// of a certificate the engine's local store holds, by alias and fingerprint. A made-up
// store answered by a stub session; keys and certificates are made in this run.

const ORG = '11111111-1111-4111-8111-111111111111';
const GATEWAY = '22222222-2222-4222-8222-222222222222';
const ENGINE = '33333333-3333-4333-8333-333333333333';
const EXPORT = 'certificate.export_public';

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

function harness() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-export-stored-'));
  dirs.push(dir);
  const pair = generateKeyPairSync('x25519');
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
  const store = new RenewalStore({
    state: new StateDir(dir),
    orgId: ORG,
    gatewayId: GATEWAY,
    sealingPublicKey: pair.publicKey.export({ format: 'jwk' }).x ?? '',
    sealingPrivateKey: () => fromBase64Url(pair.privateKey.export({ format: 'jwk' }).d ?? ''),
    now: () => Date.now(),
  });
  const runner = new RenewalRunner({
    session: (id) => (id === ENGINE ? session : undefined),
    store,
    now: () => Date.now(),
    log,
  });
  const setStore = (local: Record<string, unknown>[]) => {
    answers.set('/api/tlsmanager/localCertificates', {
      status: 200,
      body: storeBody('localCertificate', local),
    });
    answers.set('/api/tlsmanager/trustedCertificates', {
      status: 200,
      body: storeBody('trustedCertificate', []),
    });
  };
  return { logs, calls, runner, setStore, dir };
}

const fingerprint = (old: OldPair) => fingerprintOf(new X509Certificate(old.der));
const entryOf = (old: OldPair, alias: string) => ({
  alias,
  certificate: old.certificatePem,
  key: old.keyPem,
  channelsInUse: { string: 'Made-up Inbound' },
});

describe('certificate.export_public for a stored certificate', () => {
  it('answers the certificate under the alias, exactly one, and no key', async () => {
    const h = harness();
    const mine = await makeOld({});
    const other = await makeOld({});
    h.setStore([entryOf(mine, 'made-up-receiver'), entryOf(other, 'made-up-other')]);
    const args = { alias: 'made-up-receiver', fingerprint: fingerprint(mine) };
    // A person's command only, with strict arguments.
    expect(h.runner.check(EXPORT, args, undefined)).toBeUndefined();
    expect(h.runner.check(EXPORT, args, 'system')).toBe('tool_not_allowed');
    expect(h.runner.check(EXPORT, { ...args, renewal_id: randomUUID() }, undefined)).toBe(
      'bad_args',
    );
    expect(h.runner.check(EXPORT, { ...args, path: '/tmp/x' }, undefined)).toBe('bad_args');
    expect(h.runner.check(EXPORT, { alias: 'made-up-receiver' }, undefined)).toBe('bad_args');

    const exported = await h.runner.run(ENGINE, EXPORT, args);
    expect(exported.status).toBe('ok');
    // The answer is the strict result of the command: one field, one certificate.
    const pem = CertExportResultSchema.parse(exported.data).certificate_pem;
    expect(Object.keys(exported.data as object)).toEqual(['certificate_pem']);
    expect(pem.match(/-----BEGIN CERTIFICATE-----/g)).toHaveLength(1);
    expect(fingerprintOf(new X509Certificate(pem))).toBe(fingerprint(mine));
    // The key the store answered beside it is in the store's answer (the positive control)
    // and in nothing the command answered or logged.
    const everything = JSON.stringify(exported) + JSON.stringify(h.logs);
    const key = bodyOf(mine.keyPem).slice(0, 64);
    expect(JSON.stringify(entryOf(mine, 'x')).replace(/\\n/g, '')).toContain(key);
    expect(everything.replace(/\\n/g, '')).not.toContain(key);
    expect(everything).not.toContain('PRIVATE KEY');
    // The engine was read and not written.
    expect(h.calls.every((call) => call.startsWith('GET '))).toBe(true);
    expect(h.calls.length).toBeGreaterThan(0);
    // Nothing was kept on the gateway's disk.
    expect(fs.readdirSync(h.dir).filter((name) => name.startsWith('renewal-'))).toEqual([]);
  });

  it('refuses another fingerprint under the alias, an unknown alias and an engine that is not ready', async () => {
    const h = harness();
    const mine = await makeOld({});
    const other = await makeOld({});
    h.setStore([entryOf(mine, 'made-up-receiver'), entryOf(other, 'made-up-other')]);
    // The alias holds another certificate than the one asked for: nothing is answered.
    const wrong = await h.runner.run(ENGINE, EXPORT, {
      alias: 'made-up-receiver',
      fingerprint: fingerprint(other),
    });
    expect(wrong).toEqual({ status: 'failed', reason: 'fingerprint_mismatch' });
    expect(
      await h.runner.run(ENGINE, EXPORT, {
        alias: 'made-up-absent',
        fingerprint: fingerprint(mine),
      }),
    ).toEqual({ status: 'failed', reason: 'alias_not_found' });
    expect(
      await h.runner.run(randomUUID(), EXPORT, {
        alias: 'made-up-receiver',
        fingerprint: fingerprint(mine),
      }),
    ).toEqual({ status: 'failed', reason: 'engine_not_ready' });
    // The same call with the alias's own fingerprint.
    expect(
      (
        await h.runner.run(ENGINE, EXPORT, {
          alias: 'made-up-receiver',
          fingerprint: fingerprint(mine),
        })
      ).status,
    ).toBe('ok');
  });

  it('still takes the arguments of an older hub: a prepared renewal by its id', async () => {
    const h = harness();
    const old = { renewal_id: randomUUID(), new_fingerprint: 'a'.repeat(64) };
    expect(CertExportPublicArgsSchema.safeParse(old).success).toBe(true);
    expect(h.runner.check(EXPORT, old, undefined)).toBeUndefined();
    // It takes the old path: the pending pair is looked up, and the engine is not read.
    expect(await h.runner.run(ENGINE, EXPORT, old)).toEqual({
      status: 'failed',
      reason: 'pending_missing',
    });
    expect(h.calls).toEqual([]);
  });
});
