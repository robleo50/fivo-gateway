import {
  X509Certificate,
  createHash,
  createPrivateKey,
  generateKeyPairSync,
  randomUUID,
} from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import { EngineSession } from '@fivo/engine-connector';
import type { CertificateStoreWriter } from '@fivo/engine-connector';
import { CERT_CREATE_TOOL, CertCreateAnswerSchema, fromBase64Url } from '@fivo/protocol';
import type { CertCreateArgs, EngineConfig } from '@fivo/protocol';
import { FakePluginEngine } from '../../../packages/engine-connector/test/helpers/fake-plugin-engine';
import type {
  Fault,
  StoredEntry,
} from '../../../packages/engine-connector/test/helpers/fake-plugin-engine';
import { makeSelfSignedCertificate } from '../../../packages/engine-connector/test/helpers/self-signed';
import type { TestCertificate } from '../../../packages/engine-connector/test/helpers/self-signed';
import { CertInstaller } from '../src/cert-install';
import { InstallJournals } from '../src/install-journal';
import type { LogFields } from '../src/log';
import { RenewalRunner } from '../src/renewals';
import { RenewalStore } from '../src/renewal-store';
import { StateDir } from '../src/state';
import { StoreBackups } from '../src/store-backups';

// M29 C3a (tasks 1.3 to 1.5): `certificate.create` against the fake plugin, through the real
// session, pin and allow-list. Keys and certificates are made in this run; names are made up.

const ORG = '11111111-1111-4111-8111-111111111111';
const GATEWAY = '22222222-2222-4222-8222-222222222222';
const ENGINE = '33333333-3333-4333-8333-333333333333';
const ALIAS = 'Made-Up-New';
const LOCAL = '/api/tlsmanager/localCertificates';
const MINUTE = 60_000;

const printOf = (pem: string): string =>
  createHash('sha256').update(new X509Certificate(pem).raw).digest('hex');
const keyDigest = (pem: string | undefined): string | null =>
  pem === undefined
    ? null
    : createHash('sha256')
        .update(createPrivateKey(pem).export({ type: 'pkcs8', format: 'der' }))
        .digest('hex');

let o1: TestCertificate;
let o2: TestCertificate;
let third: TestCertificate;
let ecKey: string;
beforeAll(() => {
  [o1, o2, third] = ['other-1', 'other-2', 'third'].map((name) =>
    makeSelfSignedCertificate(`made-up-${name}`),
  ) as [TestCertificate, TestCertificate, TestCertificate];
  ecKey = generateKeyPairSync('ec', { namedCurve: 'P-256' })
    .privateKey.export({ type: 'pkcs8', format: 'pem' })
    .toString();
});

const open: { fake: FakePluginEngine; dir: string }[] = [];
afterEach(async () => {
  for (const one of open.splice(0)) {
    await one.fake.close();
    fs.rmSync(one.dir, { recursive: true, force: true });
  }
});

async function harness(options: { local?: StoredEntry[] } = {}) {
  const fake = await FakePluginEngine.start();
  fake.lateMs = 15;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-cert-create-'));
  open.push({ fake, dir });
  const pair = generateKeyPairSync('x25519');
  const files = {
    state: new StateDir(dir),
    orgId: ORG,
    gatewayId: GATEWAY,
    sealingPublicKey: pair.publicKey.export({ format: 'jwk' }).x ?? '',
    sealingPrivateKey: () => fromBase64Url(pair.privateKey.export({ format: 'jwk' }).d ?? ''),
  };
  const pending = new RenewalStore({ ...files, now: () => Date.now() });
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
  fake.seed(
    'local',
    options.local ?? [
      { alias: 'other-a', certificate: o1.cert.trimEnd(), key: o1.key.trimEnd() },
      { alias: 'other-b', certificate: o2.cert.trimEnd(), key: o2.key.trimEnd() },
    ],
  );
  fake.seed('trusted', [{ alias: 'partner', certificate: third.cert.trimEnd(), key: undefined }]);
  // A channel that uses another alias: a creation must never touch it.
  fake.addChannel(1, 'Made-up listener', ['other-a']);

  const installer = (wrap?: (real: InstallJournals) => InstallJournals, versionFails = false) =>
    new CertInstaller({
      session: () => session,
      writer: () => writer,
      pending,
      backups,
      journals: wrap?.(journals) ?? journals,
      channelFacts: () => Promise.reject(new Error('a creation reads no channel')),
      pluginVersion: () =>
        versionFails
          ? Promise.reject(new Error('made-up'))
          : Promise.resolve(fake.pluginVersion ?? null),
      probe: () => Promise.reject(new Error('a creation probes nothing')),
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
  const args = (over: Partial<CertCreateArgs> = {}): CertCreateArgs => ({
    creation_id: randomUUID(),
    alias: ALIAS,
    common_name: 'made-up.example.test',
    dns_names: ['second.example.test'],
    organization_name: 'Made-Up Clinic',
    validity_days: 825,
    key_kind: 'rsa_2048',
    ...over,
  });
  const command = (leftMs = 30 * MINUTE) => ({ id: randomUUID(), deadline: Date.now() + leftMs });
  const store = () => ({
    local: fake.stores.local
      .map((one) => `${one.alias} ${printOf(one.certificate)} ${keyDigest(one.key)}`)
      .sort(),
    trusted: fake.stores.trusted.map((one) => `${one.alias} ${printOf(one.certificate)}`).sort(),
  });
  const count = (method: string) => fake.requests.filter((one) => one.method === method).length;
  /** `fault` at the nth request that matches; `then` runs there too, before the engine acts. */
  const at = (method: string, nth: number, fault: Fault, then?: () => void) => {
    let seen = 0;
    fake.fault = (m, p) => {
      if (m !== method || !p.startsWith(LOCAL) || ++seen !== nth) return undefined;
      then?.();
      return fault;
    };
  };
  const controls = () =>
    fake.requests.filter(
      (one) => one.method === 'POST' && /_deploy|_start|_stop|_pause/.test(one.path),
    ).length;
  return {
    fake,
    dir,
    backups,
    journals,
    logs,
    installer,
    args,
    command,
    store,
    count,
    at,
    controls,
  };
}

const answerOf = (outcome: { status: string; reason?: string | undefined; data?: unknown }) => {
  const data = CertCreateAnswerSchema.parse(outcome.data);
  if (outcome.status === 'ok') expect(data.reason_code).toBeNull();
  else expect(outcome.reason).toBe(data.reason_code);
  return data;
};
const stepsOf = (data: { steps: { code: string; outcome: string }[] }) =>
  data.steps.map((one) => `${one.code}:${one.outcome}`);

describe('a creation that works', () => {
  it('writes the store as read plus one entry, in one PUT of the local store, and touches no channel', async () => {
    const h = await harness();
    const before = h.store();
    const installer = h.installer();
    const args = h.args();
    const command = h.command();
    const outcome = await installer.create(ENGINE, command, args);
    expect(outcome.status).toBe('ok');
    const data = answerOf(outcome);
    expect(data.status).toBe('created');
    expect(stepsOf(data)).toEqual([
      'precheck:ok',
      'generate:ok',
      'backup:ok',
      'reread:ok',
      'build:ok',
      'write:ok',
      'readback:ok',
    ]);
    // The store: every old entry exactly as it was, and one more.
    const after = h.store();
    expect(after.trusted).toEqual(before.trusted);
    expect(after.local).toHaveLength(before.local.length + 1);
    for (const line of before.local) expect(after.local).toContain(line);
    const made = h.fake.stores.local.find((one) => one.alias === ALIAS.toLowerCase());
    expect(made?.key).toBeDefined();
    expect(printOf(made?.certificate ?? '')).toBe(data.certificate?.fingerprint_sha256);
    const certificate = new X509Certificate(made?.certificate ?? '');
    expect(certificate.subject).toBe('O=Made-Up Clinic\nCN=made-up.example.test');
    expect(certificate.subjectAltName).toBe('DNS:made-up.example.test, DNS:second.example.test');
    expect(data.certificate).toMatchObject({
      not_before: new Date(certificate.validFrom).toISOString(),
      not_after: new Date(certificate.validTo).toISOString(),
      key_algorithm: 'rsa',
      key_size: 2048,
    });
    // One PUT, of the local store; nothing sent to a channel.
    const puts = h.fake.requests.filter((one) => one.method === 'PUT');
    expect(puts.map((one) => one.path.split('?')[0])).toEqual([LOCAL]);
    expect(h.controls()).toBe(0);
    // Until the result is queued the engine stays held; then the journal goes.
    expect(installer.busy(ENGINE)).toBe('running');
    expect(await h.journals.read(ENGINE)).toMatchObject({ kind: 'create', old_fingerprint: null });
    expect(installer.settle(ENGINE, command.id)).toBe(true);
    expect(installer.busy(ENGINE)).toBeUndefined();
    expect(await h.journals.read(ENGINE)).toBe('missing');
    // The sealed backup of the stores as they were is kept, without the new entry.
    const backup = await h.backups.get(ENGINE, args.creation_id);
    expect(backup).toMatchObject({ old_fingerprint: null });
    expect((backup as { local: unknown[] }).local).toHaveLength(2);
  });
});

describe('a creation refused before anything is written', () => {
  const refusedWith = async (
    h: Awaited<ReturnType<typeof harness>>,
    code: string,
    over: Partial<CertCreateArgs> = {},
  ) => {
    const before = h.store();
    const outcome = await h.installer().create(ENGINE, h.command(), h.args(over));
    const data = answerOf(outcome);
    expect([outcome.status, data.status, data.reason_code]).toEqual(['failed', 'failed', code]);
    expect(data.certificate).toBeNull();
    expect(h.count('PUT')).toBe(0);
    expect(h.store()).toEqual(before);
    expect(await h.journals.read(ENGINE)).toBe('missing');
    return data;
  };

  it('the alias is in the local store in another case', async () => {
    const h = await harness();
    await refusedWith(h, 'alias_exists', { alias: 'OTHER-A' });
  });

  it('the alias is in the trusted store in another case', async () => {
    const h = await harness();
    await refusedWith(h, 'alias_exists', { alias: 'Partner' });
  });

  it('the alias appears between the read and the re-read', async () => {
    const h = await harness();
    // The second read of the local store: by then somebody trusted a certificate under it.
    h.at('GET', 2, undefined, () =>
      h.fake.stores.trusted.push({
        alias: ALIAS.toLowerCase(),
        certificate: o2.cert.trimEnd(),
        key: undefined,
      }),
    );
    const before = h.store();
    const outcome = await h.installer().create(ENGINE, h.command(), h.args());
    const data = answerOf(outcome);
    expect([data.status, data.reason_code]).toEqual(['failed', 'alias_exists']);
    expect(stepsOf(data)).toContain('reread:failed');
    expect(h.count('PUT')).toBe(0);
    expect(h.store().local).toEqual(before.local);
  });

  it('another entry changes between the read and the re-read', async () => {
    const h = await harness();
    h.at('GET', 2, undefined, () => {
      (h.fake.stores.local[0] as StoredEntry).certificate = third.cert.trimEnd();
      (h.fake.stores.local[0] as StoredEntry).key = third.key.trimEnd();
    });
    const outcome = await h.installer().create(ENGINE, h.command(), h.args());
    expect(answerOf(outcome)).toMatchObject({ status: 'failed', reason_code: 'store_changed' });
    expect(h.count('PUT')).toBe(0);
  });

  it('an entry of the local store holds a chain', async () => {
    const h = await harness({
      local: [
        {
          alias: 'chained',
          certificate: `${o1.cert.trimEnd()}\n${o2.cert.trimEnd()}`,
          key: o1.key.trimEnd(),
        },
      ],
    });
    await refusedWith(h, 'certificate_chain');
  });

  it('an EC entry below plugin 1.0.7, or with a version that cannot be read', async () => {
    const ecCert = makeSelfSignedCertificate('made-up-ec-holder');
    for (const version of ['1.0.6', undefined]) {
      const h = await harness({
        local: [{ alias: 'ec-entry', certificate: ecCert.cert.trimEnd(), key: ecKey.trimEnd() }],
      });
      if (version !== undefined) h.fake.pluginVersion = version;
      const before = h.store();
      const outcome = await h
        .installer(undefined, version === undefined)
        .create(ENGINE, h.command(), h.args());
      expect(answerOf(outcome)).toMatchObject({
        status: 'failed',
        reason_code: 'key_type_unsupported',
      });
      expect(h.count('PUT')).toBe(0);
      expect(h.store()).toEqual(before);
    }
  });

  it('an EC key asked for below plugin 1.0.7; taken from 1.0.7 on', async () => {
    const h = await harness();
    h.fake.pluginVersion = '1.0.6';
    await refusedWith(h, 'key_type_unsupported', { key_kind: 'ec_p256' });
    h.fake.pluginVersion = '1.0.7';
    const outcome = await h
      .installer()
      .create(ENGINE, h.command(), h.args({ key_kind: 'ec_p256' }));
    expect(answerOf(outcome)).toMatchObject({
      status: 'created',
      certificate: { key_algorithm: 'ec', key_size: 256 },
    });
  });

  it('under 15 minutes to the deadline', async () => {
    const h = await harness();
    const outcome = await h.installer().create(ENGINE, h.command(14 * MINUTE), h.args());
    expect(answerOf(outcome)).toMatchObject({ status: 'failed', reason_code: 'time_short' });
    expect(h.count('GET')).toBe(0);
  });

  it('a PUT the plugin answers with an error: nothing was written, and the roll back finds the store as it was', async () => {
    const h = await harness();
    const before = h.store();
    h.at('PUT', 1, 500);
    const outcome = await h.installer().create(ENGINE, h.command(), h.args());
    const data = answerOf(outcome);
    expect([data.status, data.reason_code]).toEqual(['rolled_back', 'write_failed']);
    expect(h.store()).toEqual(before);
    expect(h.count('PUT')).toBe(1);
  });
});

describe('a creation that cannot be confirmed is rolled back', () => {
  it('the PUT gets no answer and lands a moment later: the new entry is removed once the store has settled', async () => {
    const h = await harness();
    const before = h.store();
    h.at('PUT', 1, 'drop_late');
    const outcome = await h.installer().create(ENGINE, h.command(), h.args());
    const data = answerOf(outcome);
    expect([outcome.status, data.status, data.reason_code]).toEqual([
      'failed',
      'rolled_back',
      'write_failed',
    ]);
    expect(stepsOf(data)).toEqual(expect.arrayContaining(['write:failed', 'rollback:ok']));
    expect(data.certificate).toBeNull();
    expect(h.store()).toEqual(before);
    // The creation's PUT and the roll back's.
    expect(h.count('PUT')).toBe(2);
    expect(h.controls()).toBe(0);
  });

  it('the PUT gets no answer and never lands: the store is as it was and no second PUT is sent', async () => {
    const h = await harness();
    const before = h.store();
    h.at('PUT', 1, 'drop_before');
    const outcome = await h.installer().create(ENGINE, h.command(), h.args());
    const data = answerOf(outcome);
    expect([data.status, data.reason_code]).toEqual(['rolled_back', 'write_failed']);
    expect(h.store()).toEqual(before);
    expect(h.count('PUT')).toBe(1);
  });

  it('the read back does not show the new entry: rolled back, the store as it was', async () => {
    const h = await harness();
    const before = h.store();
    // The first read of the local store after the PUT: the entry is not there.
    h.at('GET', 3, undefined, () => {
      h.fake.stores.local = h.fake.stores.local.filter((one) => one.alias !== ALIAS.toLowerCase());
    });
    const outcome = await h.installer().create(ENGINE, h.command(), h.args());
    const data = answerOf(outcome);
    expect([data.status, data.reason_code]).toEqual(['rolled_back', 'readback_failed']);
    expect(stepsOf(data)).toEqual(expect.arrayContaining(['write:ok', 'readback:failed']));
    expect(h.store()).toEqual(before);
  });

  it('the read back shows another certificate under the alias: that entry is not ours and stays', async () => {
    const h = await harness();
    h.at('GET', 3, undefined, () => {
      const entry = h.fake.stores.local.find((one) => one.alias === ALIAS.toLowerCase());
      if (entry !== undefined) {
        entry.certificate = third.cert.trimEnd();
        entry.key = third.key.trimEnd();
      }
    });
    const outcome = await h.installer().create(ENGINE, h.command(), h.args());
    const data = answerOf(outcome);
    expect([data.status, data.reason_code]).toEqual(['rolled_back', 'readback_failed']);
    // Not removed: somebody else's certificate is never deleted by a roll back.
    expect(h.store().local).toContain(
      `${ALIAS.toLowerCase()} ${printOf(third.cert)} ${keyDigest(third.key)}`,
    );
    expect(h.count('PUT')).toBe(1);
  });

  it('the read back shows the new entry and a damaged old one: the new entry is removed', async () => {
    const h = await harness();
    h.at('GET', 3, undefined, () => {
      const entry = h.fake.stores.local.find((one) => one.alias === 'other-a') as StoredEntry;
      entry.certificate = third.cert.trimEnd();
      entry.key = third.key.trimEnd();
    });
    const outcome = await h.installer().create(ENGINE, h.command(), h.args());
    const data = answerOf(outcome);
    expect([data.status, data.reason_code]).toEqual(['rolled_back', 'readback_failed']);
    expect(h.fake.stores.local.some((one) => one.alias === ALIAS.toLowerCase())).toBe(false);
  });

  it('an empty local store: refused before anything is written (a roll back could not empty it again)', async () => {
    const h = await harness({ local: [] });
    const data = answerOf(await h.installer().create(ENGINE, h.command(), h.args()));
    expect([data.status, data.reason_code]).toEqual(['failed', 'store_empty']);
    expect(h.count('PUT')).toBe(0);
    expect(h.store().local).toEqual([]);
  });

  it('the roll back cannot be confirmed: `rollback_failed`, the backup is held', async () => {
    const h = await harness();
    h.at('PUT', 1, 'drop_late');
    // The roll back's own PUT is refused by the plugin.
    let puts = 0;
    const first = h.fake.fault;
    h.fake.fault = (m, p, n) => {
      if (m === 'PUT' && ++puts === 2) return 500;
      return m === 'PUT' && puts > 2 ? undefined : first?.(m, p, n);
    };
    const args = h.args();
    const outcome = await h.installer().create(ENGINE, h.command(), args);
    const data = answerOf(outcome);
    expect([data.status, data.reason_code]).toEqual(['rollback_failed', 'rollback_failed']);
    // Public facts of what may be on the engine, so a person can find it.
    expect(data.certificate?.fingerprint_sha256).toMatch(/^[0-9a-f]{64}$/);
    h.backups.prune(ENGINE, new Set());
    expect(await h.backups.get(ENGINE, args.creation_id)).not.toBe('missing');
  });

  it('the gateway restarts after the PUT: the next start removes the new entry and answers for the command', async () => {
    const h = await harness();
    const before = h.store();
    const command = h.command();
    const args = h.args();
    // The first process stops for good while it journals the read back: the PUT is done.
    let stopped: (() => void) | undefined;
    const reached = new Promise<void>((resolve) => (stopped = resolve));
    const dying = h.installer(
      (real) =>
        ({
          list: () => real.list(),
          read: (id: string) => real.read(id),
          remove: (id: string) => real.remove(id),
          write: (journal: Parameters<InstallJournals['write']>[0]) => {
            if (journal.step !== 'readback') return real.write(journal);
            stopped?.();
            return new Promise<void>(() => undefined);
          },
        }) as unknown as InstallJournals,
    );
    void dying.create(ENGINE, command, args);
    await reached;
    expect(h.store().local).toHaveLength(before.local.length + 1);
    // A new process: it finds the journal before it takes any command for the engine.
    const next = h.installer();
    expect(next.busy(ENGINE)).toBe('unfinished');
    expect((await next.create(ENGINE, h.command(), h.args({ alias: 'another' }))).status).toBe(
      'refused',
    );
    let found = await next.recover(ENGINE);
    // The PUT is young: the store is watched until it has settled.
    for (let tries = 0; found === 'retry' && tries < 50; tries += 1)
      found = await next.recover(ENGINE);
    if (found === undefined || found === 'blocked' || found === 'retry')
      throw new Error('no answer');
    expect(found.commandId).toBe(command.id);
    const data = answerOf(found.outcome);
    expect([data.status, data.reason_code]).toEqual(['rolled_back', 'interrupted']);
    expect(h.store()).toEqual(before);
    expect(next.settle(ENGINE, command.id)).toBe(true);
    expect(await h.journals.read(ENGINE)).toBe('missing');
    expect(next.busy(ENGINE)).toBeUndefined();
  });
});

describe('one certificate write at a time, and only a person’s', () => {
  it('a second creation while one runs or is unfinished is refused', async () => {
    const h = await harness();
    const installer = h.installer();
    const first = h.command();
    expect((await installer.create(ENGINE, first, h.args())).status).toBe('ok');
    // Not settled yet: the engine is held.
    const second = await installer.create(ENGINE, h.command(), h.args({ alias: 'another' }));
    expect(second).toEqual({ status: 'refused', reason: 'renewal_running' });
    expect(h.count('PUT')).toBe(1);
  });

  it('the checks run in order: the issuer mark, the arguments, controls, what is running, an update', () => {
    const flags = { controls: false, busy: 'running' as string | undefined, update: true };
    const installer = { busy: () => flags.busy } as unknown as CertInstaller;
    const keep = () => undefined;
    const runner = new RenewalRunner({
      session: () => undefined,
      store: { sweep: () => [] } as unknown as RenewalStore,
      now: () => Date.now(),
      log: { info: keep, warn: keep, error: keep },
      installer,
      updateOpen: () => flags.update,
    });
    const engine = (): EngineConfig =>
      ({
        engine_id: ENGINE,
        controls_enabled: flags.controls,
        agent_control_level: 'full',
      }) as unknown as EngineConfig;
    const good: Record<string, unknown> = {
      creation_id: randomUUID(),
      alias: ALIAS,
      common_name: 'made-up.example.test',
      dns_names: [],
      organization_name: null,
      validity_days: 825,
      key_kind: 'rsa_2048',
    };
    const check = (args: Record<string, unknown>, mark?: 'system' | 'agent') =>
      runner.check(CERT_CREATE_TOOL, args, mark, engine());
    // 1. Never the system's and never an agent's, whatever else is true.
    expect(check(good, 'system')).toBe('tool_not_allowed');
    expect(check(good, 'agent')).toBe('tool_not_allowed');
    // 2. The arguments, strictly.
    for (const bad of [
      { ...good, key_pem: 'x' },
      { ...good, alias: 'with space' },
      { ...good, alias: 'x'.repeat(65) },
      { ...good, validity_days: 364 },
      { ...good, validity_days: 826 },
      { ...good, key_kind: 'rsa_1024' },
      { ...good, dns_names: ['UPPER.example.test'] },
      { ...good, dns_names: ['a.example.test', 'a.example.test'] },
      { ...good, dns_names: Array.from({ length: 21 }, (_, i) => `n${i}.example.test`) },
      { ...good, common_name: 'line\nbreak' },
      { ...good, common_name: 'CN=x,O=y' },
      { ...good, organization_name: '' },
      { ...good, creation_id: 'not-an-id' },
    ]) {
      expect(check(bad)).toBe('bad_args');
    }
    // 3. Controls, 4. what is running, 5. an update.
    expect(check(good)).toBe('controls_disabled');
    flags.controls = true;
    expect(check(good)).toBe('renewal_running');
    flags.busy = 'unfinished';
    expect(check(good)).toBe('renewal_running');
    flags.busy = undefined;
    expect(check(good)).toBe('update_running');
    flags.update = false;
    expect(check(good)).toBeUndefined();
    // A gateway without the installer runs no creation at all.
    const bare = new RenewalRunner({
      session: () => undefined,
      store: { sweep: () => [] } as unknown as RenewalStore,
      now: () => Date.now(),
      log: { info: keep, warn: keep, error: keep },
    });
    expect(bare.check(CERT_CREATE_TOOL, good, undefined, engine())).toBe('tool_not_allowed');
  });
});

describe('no key material leaves the gateway', () => {
  it('no log line, result or file of the state folder holds a PEM header or the key’s bytes, after a creation and after a roll back', async () => {
    const h = await harness();
    const installer = h.installer();
    const first = h.command();
    const outcomes = [await installer.create(ENGINE, first, h.args())];
    const made = h.fake.stores.local.find((one) => one.alias === ALIAS.toLowerCase());
    const body = (pem: string) => pem.replace(/-----[A-Z ]+-----/g, '').replace(/\s+/g, '');
    const secrets = [body(made?.key ?? ''), body(made?.certificate ?? '')];
    expect(secrets[0]?.length).toBeGreaterThan(1000);
    // The journal as it is on disk while the answer waits.
    const journal = fs.readFileSync(path.join(h.dir, `install-journal-${ENGINE}.sealed`), 'utf8');
    installer.settle(ENGINE, first.id);
    h.at('PUT', 1, 'drop_late');
    outcomes.push(await installer.create(ENGINE, h.command(), h.args({ alias: 'rolled-back' })));
    expect(answerOf(outcomes[1] as (typeof outcomes)[number]).status).toBe('rolled_back');
    const files = fs
      .readdirSync(h.dir)
      .map((name) => fs.readFileSync(path.join(h.dir, name), 'utf8'));
    expect(files.length).toBeGreaterThanOrEqual(2);
    const texts = [JSON.stringify(h.logs), JSON.stringify(outcomes), journal, ...files];
    for (const text of texts) {
      expect(text).not.toContain('-----BEGIN');
      expect(text).not.toContain('PRIVATE KEY');
      for (const secret of secrets) {
        // Any 48 characters of the key or the certificate body.
        for (let i = 0; i + 48 <= secret.length; i += 211) {
          expect(text).not.toContain(secret.slice(i, i + 48));
        }
      }
    }
    // What the log does say: ids and fixed codes.
    expect(h.logs.map((one) => one.event)).toEqual(
      expect.arrayContaining(['certificate.created', 'certificate.create_failed']),
    );
  });
});
