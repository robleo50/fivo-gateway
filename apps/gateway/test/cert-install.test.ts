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
import { CertInstallAnswerSchema, fromBase64Url } from '@fivo/protocol';
import type { CertInstallAnswer } from '@fivo/protocol';
import {
  FakePluginEngine,
  STACK_MARKER,
  pluginChannelId,
} from '../../../packages/engine-connector/test/helpers/fake-plugin-engine';
import type {
  Fault,
  StoredEntry,
} from '../../../packages/engine-connector/test/helpers/fake-plugin-engine';
import { makeSelfSignedCertificate } from '../../../packages/engine-connector/test/helpers/self-signed';
import type { TestCertificate } from '../../../packages/engine-connector/test/helpers/self-signed';
import { CertInstaller } from '../src/cert-install';
import type { InstallChannelFacts, InstallTiming } from '../src/cert-install';
import { InstallJournals } from '../src/install-journal';
import type { InstallJournal } from '../src/install-journal';
import type { LogFields } from '../src/log';
import { RenewalStore } from '../src/renewal-store';
import { StateDir } from '../src/state';
import { StoreBackups } from '../src/store-backups';
import { WATCH_CASES, watchTraffic } from './helpers/watch-traffic';

// M15 R3 (tasks 4.2 to 4.4, 4.8 to 4.12): the install and the roll back against the fake
// plugin, through the real session, pin and allow-list. Keys and certificates are made in
// this run; names are made up.

const ORG = '11111111-1111-4111-8111-111111111111';
const GATEWAY = '22222222-2222-4222-8222-222222222222';
const ENGINE = '33333333-3333-4333-8333-333333333333';
const ALIAS = 'made-up-alias';
const LOCAL = '/api/tlsmanager/localCertificates';
const TRUSTED = '/api/tlsmanager/trustedCertificates';
const MINUTE = 60_000;

const printOf = (pem: string): string =>
  createHash('sha256').update(new X509Certificate(pem).raw).digest('hex');
const keyDigest = (pem: string | undefined): string | null =>
  pem === undefined
    ? null
    : createHash('sha256')
        .update(createPrivateKey(pem).export({ type: 'pkcs8', format: 'der' }))
        .digest('hex');

let old: TestCertificate;
let fresh: TestCertificate;
let o1: TestCertificate;
let o2: TestCertificate;
let third: TestCertificate;
let ecKey: string;
beforeAll(() => {
  [old, fresh, o1, o2, third] = ['old', 'new', 'other-1', 'other-2', 'third'].map((name) =>
    makeSelfSignedCertificate(`made-up-${name}`),
  ) as [TestCertificate, TestCertificate, TestCertificate, TestCertificate, TestCertificate];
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

/** The report of the PR: written only when a folder is named. */
function report(name: string, text: string): void {
  const dir = process.env.FIVO_M15_REPORT_DIR;
  if (dir !== undefined && dir !== '') fs.writeFileSync(path.join(dir, name), text);
}

async function harness(options: { local?: StoredEntry[]; channels?: boolean } = {}) {
  const fake = await FakePluginEngine.start();
  fake.lateMs = 15;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-cert-install-'));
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

  // The store: two other entries around the alias; a partner and a twin in the trusted store.
  fake.seed(
    'local',
    options.local ?? [
      { alias: 'other-a', certificate: o1.cert.trimEnd(), key: o1.key.trimEnd() },
      { alias: ALIAS, certificate: old.cert.trimEnd(), key: old.key.trimEnd() },
      { alias: 'other-b', certificate: o2.cert.trimEnd(), key: o2.key.trimEnd() },
    ],
  );
  const facts = new Map<string, InstallChannelFacts>();
  /** What each listener presents: the alias's certificate at its last deploy. */
  const presented = new Map<string, string>();
  const flags = { stuck: false, probe: true, skew: 0 };
  if (options.channels !== false) {
    fake.seed('trusted', [
      { alias: 'partner', certificate: o1.cert.trimEnd(), key: undefined },
      { alias: 'twin', certificate: old.cert.trimEnd(), key: undefined },
    ]);
    // A listener that uses the alias; a paused sender that trusts the twin; an undeployed one.
    fake.addChannel(1, 'Made-up listener', [ALIAS]);
    fake.addChannel(2, 'Made-up sender', ['twin'], { state: 'PAUSED', initialState: 'PAUSED' });
    fake.addChannel(3, 'Made-up idle', [ALIAS], { deployed: false });
    facts.set(pluginChannelId(1), {
      initialState: 'STARTED',
      connectors: [
        { metaDataId: 0, kind: 'listener', host: '127.0.0.1', port: 1 },
        { metaDataId: 1, kind: 'other', host: null, port: null },
      ],
    });
    facts.set(pluginChannelId(2), {
      initialState: 'PAUSED',
      connectors: [
        { metaDataId: 0, kind: 'other', host: null, port: null },
        { metaDataId: 1, kind: 'sender', host: null, port: null },
      ],
    });
    presented.set(pluginChannelId(1), printOf(old.cert));
  }
  fake.onDeploy = (channel) => {
    const entry = fake.stores.local.find((one) => channel.aliases.includes(one.alias));
    if (entry !== undefined && !flags.stuck) presented.set(channel.id, printOf(entry.certificate));
  };

  const renewalId = randomUUID();
  const args = {
    renewal_id: renewalId,
    alias: ALIAS,
    old_fingerprint: printOf(old.cert),
    new_fingerprint: printOf(fresh.cert),
    trigger: 'manual' as const,
  };
  await pending.put({
    renewal_id: renewalId,
    engine_id: ENGINE,
    alias: ALIAS,
    old_fingerprint: args.old_fingerprint,
    new_fingerprint: args.new_fingerprint,
    certificate_pem: fresh.cert,
    key_pem: fresh.key,
    not_before: 1,
    not_after: 2,
    key_algorithm: 'rsa',
    key_size: 2048,
    keep_until: Date.now() + 86_400_000,
    made_at: Date.now(),
  });

  const installer = (
    wrap?: (real: InstallJournals) => InstallJournals,
    timing: Partial<InstallTiming> = {},
    wrapBackups?: (real: StoreBackups) => StoreBackups,
  ) =>
    new CertInstaller({
      session: () => session,
      writer: () => writer,
      pending,
      backups: wrapBackups?.(backups) ?? backups,
      journals: wrap?.(journals) ?? journals,
      channelFacts: (_session, id) =>
        Promise.resolve(facts.get(id) ?? { initialState: 'STARTED', connectors: [] }),
      pluginVersion: () => Promise.resolve(fake.pluginVersion ?? null),
      // A channel that is not deployed has no listener.
      probe: (_host, port) =>
        Promise.resolve(
          fake.channels.find((one) => one.id === pluginChannelId(port))?.deployed === true
            ? (presented.get(pluginChannelId(port)) ?? null)
            : null,
        ),
      probeEnabled: () => flags.probe,
      now: () => Date.now() + flags.skew,
      sleep: () => new Promise((resolve) => setTimeout(resolve, 1)),
      timing: {
        transitionMs: 40,
        controlMs: 150,
        listenerMs: 60,
        watchMs: 40,
        pollMs: 2,
        settleMs: 60,
        patienceMs: 400,
        ...timing,
      },
      log,
    });
  const command = (leftMs = 30 * MINUTE) => ({ id: randomUUID(), deadline: Date.now() + leftMs });
  const store = () => ({
    local: fake.stores.local.map(
      (one) => `${one.alias} ${printOf(one.certificate)} ${keyDigest(one.key)}`,
    ),
    trusted: fake.stores.trusted.map((one) => `${one.alias} ${printOf(one.certificate)}`),
  });
  const states = () =>
    fake.channels.map((one) => (one.deployed ? one.state : 'UNDEPLOYED')).join(' ');
  const puts = () => fake.requests.filter((one) => one.method === 'PUT').length;
  /** `fault` at the nth request that matches; nothing before or after it. */
  const faultAt = (method: string, match: (path: string) => boolean, nth: number, fault: Fault) => {
    let seen = 0;
    fake.fault = (m, p) => (m === method && match(p) && ++seen === nth ? fault : undefined);
  };
  return {
    fake,
    dir,
    pending,
    backups,
    journals,
    logs,
    facts,
    presented,
    flags,
    args,
    renewalId,
    installer,
    command,
    store,
    states,
    puts,
    faultAt,
  };
}

const answerOf = (outcome: { status: string; reason?: string | undefined; data?: unknown }) => {
  const data = CertInstallAnswerSchema.parse(outcome.data);
  // The rules of the hub's reader: `ok` only with what was asked for, else the same code.
  if (outcome.status === 'ok') expect(data.reason_code).toBeNull();
  else expect(outcome.reason).toBe(data.reason_code);
  return data;
};
const stepsOf = (data: CertInstallAnswer) => data.steps.map((one) => `${one.code}:${one.outcome}`);

describe('an install that works', () => {
  it('replaces the alias and its trusted twin, redeploys their channels with the state kept, and deletes the pending pair', async () => {
    const h = await harness();
    const before = { store: h.store(), states: h.states() };
    const installer = h.installer();
    const command = h.command();
    const outcome = await installer.install(ENGINE, command, h.args);
    const data = answerOf(outcome);
    expect(outcome.status).toBe('ok');
    expect(data.status).toBe('installed');
    // No traffic on the sender in the watch: not claimed as verified.
    expect(stepsOf(data)).toEqual([
      'precheck:ok',
      'backup:ok',
      'reread:ok',
      'build:ok',
      'write:ok',
      'readback:ok',
      'redeploy:ok',
      'verify:verified_idle',
    ]);
    const after = h.store();
    const oldPrint = h.args.old_fingerprint;
    const swap = (line: string) =>
      line.startsWith(`${ALIAS} `)
        ? `${ALIAS} ${h.args.new_fingerprint} ${keyDigest(fresh.key)}`
        : line.replace(`twin ${oldPrint}`, `twin ${h.args.new_fingerprint}`);
    expect(after.local).toEqual(before.store.local.map(swap));
    expect(after.trusted).toEqual(before.store.trusted.map(swap));
    // STARTED stays started, PAUSED is paused again, the undeployed channel stays undeployed.
    expect(before.states).toBe('STARTED PAUSED UNDEPLOYED');
    expect(h.states()).toBe(before.states);
    expect(h.presented.get(pluginChannelId(1))).toBe(h.args.new_fingerprint);
    expect(await h.pending.get(ENGINE, h.renewalId)).toBe('missing');
    expect(await h.backups.get(ENGINE, h.renewalId)).not.toBe('missing');

    // The calls, in order (repeated status reads folded).
    const calls = h.fake.requests
      .map((one) => `${one.method} ${one.path}`)
      .filter((call, index, all) => call !== all[index - 1]);
    report('calls.txt', calls.join('\n'));
    const at = (call: string) => calls.indexOf(call);
    expect(calls.filter((call) => call.startsWith('PUT '))).toEqual([
      `PUT ${LOCAL}`,
      `PUT ${TRUSTED}`,
    ]);
    expect(at(`PUT ${LOCAL}`)).toBeGreaterThan(calls.indexOf(`GET ${LOCAL}`, 2));
    const deploys = calls.filter((call) => call.endsWith('/_deploy'));
    expect(deploys).toEqual([1, 2].map((n) => `POST /api/channels/${pluginChannelId(n)}/_deploy`));
    expect(at(deploys[0] as string)).toBeGreaterThan(calls.lastIndexOf(`GET ${TRUSTED}`) - 1);
    // The paused sender deploys paused (its initial state): no control is needed for it.
    expect(calls.filter((call) => /_(pause|start|resume|stop)$/.test(call))).toEqual([]);

    // The journal stays until the result is in the queue; then the engine is free.
    expect(installer.busy(ENGINE)).toBe('running');
    installer.settle(ENGINE, randomUUID());
    expect(installer.busy(ENGINE)).toBe('running');
    installer.settle(ENGINE, command.id);
    expect(installer.busy(ENGINE)).toBeUndefined();
    expect(h.journals.list()).toEqual([]);
  });

  it('with traffic on the sender the verify is ok; with the tlsProbe switch off the listener is watched too', async () => {
    const h = await harness();
    h.flags.probe = false;
    const sender = h.fake.channels[1];
    h.fake.fault = (_method, path) => {
      if (path === '/api/channels/statuses') {
        for (const channel of h.fake.channels) for (const one of channel.connectors) one.sent++;
      }
      return undefined;
    };
    const data = answerOf(await h.installer().install(ENGINE, h.command(), h.args));
    expect(data.status).toBe('installed');
    expect(stepsOf(data).at(-1)).toBe('verify:ok');
    expect(sender?.state).toBe('PAUSED');
  });

  it.each([1, 2, 50])('leaves every other entry as it was, with %i entries', async (size) => {
    const others: StoredEntry[] = Array.from({ length: size - 1 }, (_one, n) => ({
      alias: `other-${n}`,
      certificate: (n % 2 === 0 ? o1 : o2).cert.trimEnd(),
      key: (n % 2 === 0 ? o1 : o2).key.trimEnd(),
    }));
    const mine = { alias: ALIAS, certificate: old.cert.trimEnd(), key: old.key.trimEnd() };
    const local = [...others.slice(0, size >> 1), mine, ...others.slice(size >> 1)];
    const h = await harness({ local, channels: false });
    const before = h.store();
    const data = answerOf(await h.installer().install(ENGINE, h.command(), h.args));
    expect(data.status).toBe('installed');
    expect(stepsOf(data).slice(-2)).toEqual(['redeploy:skipped', 'verify:skipped']);
    const after = h.store();
    expect(after.local).toHaveLength(size);
    expect(after.local.filter((line, index) => line !== before.local[index])).toEqual([
      `${ALIAS} ${h.args.new_fingerprint} ${keyDigest(fresh.key)}`,
    ]);
    // No trusted entry holds the old certificate: the trusted store is not written.
    expect(h.puts()).toBe(1);
  });
});

describe('refused before any write', () => {
  type H = Awaited<ReturnType<typeof harness>>;
  const cases: [string, string, (h: H) => void | Promise<void>, number?][] = [
    [
      'a chain in another entry',
      'certificate_chain',
      (h) => {
        (h.fake.stores.local[2] as StoredEntry).certificate = `${o2.cert}${o1.cert}`.trimEnd();
      },
    ],
    [
      'a chain in a trusted entry that would be rewritten',
      'certificate_chain',
      (h) => {
        (h.fake.stores.trusted[0] as StoredEntry).certificate = `${o1.cert}${o2.cert}`.trimEnd();
      },
    ],
    [
      'an EC key in another entry on plugin 1.0.0',
      'key_type_unsupported',
      (h) => {
        (h.fake.stores.local[0] as StoredEntry).key = ecKey.trimEnd();
      },
    ],
    [
      'an EC key when the plugin version cannot be read',
      'key_type_unsupported',
      (h) => {
        (h.fake.stores.local[0] as StoredEntry).key = ecKey.trimEnd();
        h.fake.pluginVersion = 'made-up';
      },
    ],
    [
      'a saved channel change that is not deployed',
      'changes_not_deployed',
      (h) => {
        (h.fake.channels[0] as { delta: number }).delta = 1;
      },
    ],
    [
      'a saved code template change that is not deployed',
      'changes_not_deployed',
      (h) => {
        (h.fake.channels[1] as { templatesChanged: boolean }).templatesChanged = true;
      },
    ],
    [
      'a stopped channel that a deploy would start',
      'channel_would_start',
      (h) => {
        h.fake.control('stop', h.fake.channels[0] as never);
      },
    ],
    [
      'a paused channel whose initial state is STARTED',
      'channel_would_start',
      (h) => {
        (h.facts.get(pluginChannelId(2)) as InstallChannelFacts).initialState = 'STARTED';
      },
    ],
    [
      'a paused channel whose initial state is STOPPED',
      'channel_would_start',
      (h) => {
        (h.facts.get(pluginChannelId(2)) as InstallChannelFacts).initialState = 'STOPPED';
      },
    ],
    [
      'a stopped channel whose initial state is PAUSED',
      'channel_would_start',
      (h) => {
        h.fake.control('stop', h.fake.channels[0] as never);
        (h.facts.get(pluginChannelId(1)) as InstallChannelFacts).initialState = 'PAUSED';
      },
    ],
    [
      'a connector of a started channel stopped on its own',
      'channel_would_start',
      (h) => {
        (h.fake.channels[0]?.connectors[1] as { state: string }).state = 'STOPPED';
      },
    ],
    [
      'a channel between two states for too long',
      'channel_would_start',
      (h) => {
        (h.fake.channels[0] as { state: string }).state = 'STARTING';
      },
    ],
    [
      'two channels with the name the plugin gives',
      'channel_unknown',
      (h) => {
        h.fake.addChannel(9, 'Made-up listener', []);
      },
    ],
    [
      'the store changed between the backup and the write',
      'store_changed',
      (h) => {
        // The second read of the local store is the re-read.
        let reads = 0;
        h.fake.fault = (method, path) => {
          if (method === 'GET' && path === LOCAL && ++reads === 2) {
            h.fake.stores.local.push({
              alias: 'added',
              certificate: third.cert.trimEnd(),
              key: third.key.trimEnd(),
            });
          }
          return undefined;
        };
      },
    ],
    ['under 15 minutes to the deadline', 'time_short', () => undefined, 14 * MINUTE],
    ['the pending pair is gone', 'pending_missing', (h) => void h.pending.delete(h.renewalId)],
    [
      'another fingerprint than the approved one',
      'fingerprint_mismatch',
      (h) => {
        h.args.new_fingerprint = 'a'.repeat(64);
      },
    ],
    ['the alias is gone', 'alias_not_found', (h) => void h.fake.stores.local.splice(1, 1)],
    [
      'the alias holds another certificate',
      'fingerprint_mismatch',
      (h) => {
        (h.fake.stores.local[1] as StoredEntry).certificate = third.cert.trimEnd();
      },
    ],
    ['no certificate plugin', 'plugin_missing', (h) => void (h.fake.pluginVersion = undefined)],
  ];

  it.each(cases)('%s: %s, no PUT', async (_name, code, arrange, leftMs) => {
    const h = await harness();
    await arrange(h);
    const before = { states: h.states() };
    const outcome = await h.installer().install(ENGINE, h.command(leftMs), h.args);
    const data = answerOf(outcome);
    expect(outcome.status).toBe('failed');
    expect(data.status).toBe('failed');
    expect(data.reason_code).toBe(code);
    expect(h.puts()).toBe(0);
    expect(h.fake.requests.filter((one) => one.method === 'POST')).toEqual([]);
    expect(h.states()).toBe(before.states);
    expect(h.journals.list()).toEqual([]);
    expect(await h.pending.get(ENGINE, h.renewalId)).not.toBe('unreadable');
  });

  it('an EC key is taken from plugin 1.0.7 on', async () => {
    const h = await harness();
    (h.fake.stores.local[0] as StoredEntry).key = ecKey.trimEnd();
    h.fake.pluginVersion = '1.0.7';
    expect(answerOf(await h.installer().install(ENGINE, h.command(), h.args)).status).toBe(
      'installed',
    );
  });

  it('a second install on the engine while one runs, or while a journal is unfinished, is refused', async () => {
    const h = await harness();
    const installer = h.installer();
    const first = h.command();
    const running = installer.install(ENGINE, first, h.args);
    expect(await installer.install(ENGINE, h.command(), h.args)).toEqual({
      status: 'refused',
      reason: 'renewal_running',
    });
    expect(installer.anyBusy()).toBe(true);
    expect(answerOf(await running).status).toBe('installed');
    // Not settled yet: the journal is still there, also for another process.
    expect(h.installer().busy(ENGINE)).toBe('unfinished');
    expect(await h.installer().rollback(ENGINE, h.command(), h.args)).toMatchObject({
      status: 'refused',
    });
    installer.settle(ENGINE, first.id);
    expect(h.installer().anyBusy()).toBe(false);
  });
});

describe('the watch, with counters as a real engine moves them', () => {
  it.each(WATCH_CASES)('$name', async (one) => {
    const h = await harness();
    // The connector under test is the only one that is watched.
    const listener = one.side === 'listener';
    if (listener) {
      h.flags.probe = false;
      h.facts.set(pluginChannelId(2), { initialState: 'PAUSED', connectors: [] });
    }
    const before = { store: h.store(), states: h.states() };
    const traffic = watchTraffic(h.fake, listener ? [0, 0] : [1, 1], one);
    const installer = h.installer(traffic.wrap, { watchMs: one.watchMs });
    const data = answerOf(await installer.install(ENGINE, h.command(), h.args));
    expect(stepsOf(data)).toContain(`verify:${one.verify}`);
    expect([data.status, data.reason_code]).toEqual(
      one.verify === 'failed' ? ['rolled_back', 'verify_failed'] : ['installed', null],
    );
    if (one.verify === 'failed') expect(h.store()).toEqual(before.store);
    expect(h.states()).toBe(before.states);
    if (one.readings !== undefined) expect(traffic.readings()).toBe(one.readings);
    else expect(traffic.readings()).toBeGreaterThan(2);
  });
});

describe('a fault after the first write', () => {
  type H = Awaited<ReturnType<typeof harness>>;
  const isPut = (target: string) => (p: string) => p === target;
  const deploy = (p: string) => p.endsWith('/_deploy');
  // name, the fault, status, reason code, PUTs sent, store equal to the backup.
  // The states after it, when they are not the ones before.
  const cases: [string, (h: H) => void, string, string | null, number, boolean, string?][] = [
    [
      'local PUT answers 500',
      (h) => h.faultAt('PUT', isPut(LOCAL), 1, 500),
      'rolled_back',
      'write_failed',
      1,
      true,
    ],
    [
      'local PUT: no answer, and the engine did not do it',
      (h) => h.faultAt('PUT', isPut(LOCAL), 1, 'drop_before'),
      'rolled_back',
      'write_failed',
      1,
      true,
    ],
    [
      'local PUT: no answer, but the engine did it',
      (h) => h.faultAt('PUT', isPut(LOCAL), 1, 'drop_after'),
      'rolled_back',
      'write_failed',
      2,
      true,
    ],
    [
      'trusted PUT answers 500',
      (h) => h.faultAt('PUT', isPut(TRUSTED), 1, 500),
      'rolled_back',
      'write_failed',
      3,
      true,
    ],
    [
      'trusted PUT: no answer, and the engine did not do it',
      (h) => h.faultAt('PUT', isPut(TRUSTED), 1, 'drop_before'),
      'rolled_back',
      'write_failed',
      3,
      true,
    ],
    [
      'trusted PUT: no answer, but the engine did it',
      (h) => h.faultAt('PUT', isPut(TRUSTED), 1, 'drop_after'),
      'rolled_back',
      'write_failed',
      4,
      true,
    ],
    [
      'read back answers 500',
      (h) => h.faultAt('GET', isPut(LOCAL), 3, 500),
      'rolled_back',
      'readback_failed',
      4,
      true,
    ],
    [
      'read back: no answer',
      (h) => h.faultAt('GET', isPut(LOCAL), 3, 'drop_before'),
      'rolled_back',
      'readback_failed',
      4,
      true,
    ],
    [
      'redeploy answers 500 and leaves the channel undeployed',
      (h) => h.faultAt('POST', deploy, 1, 500),
      'rolled_back',
      'redeploy_failed',
      4,
      true,
    ],
    [
      'redeploy: no answer, and the engine did not do it',
      (h) => h.faultAt('POST', deploy, 1, 'drop_before'),
      'rolled_back',
      'redeploy_failed',
      4,
      true,
    ],
    [
      'redeploy: no answer, but the engine did it',
      (h) => h.faultAt('POST', deploy, 1, 'drop_after'),
      'installed',
      null,
      2,
      false,
    ],
    [
      'second redeploy answers 500',
      (h) => h.faultAt('POST', deploy, 2, 500),
      'rolled_back',
      'redeploy_failed',
      4,
      true,
    ],
    [
      'a started channel deploys paused, and its resume answers 500',
      (h) => {
        (h.fake.channels[0] as { initialState: string }).initialState = 'PAUSED';
        h.faultAt('POST', (p) => p.endsWith('/_resume'), 1, 500);
      },
      'rolled_back',
      'redeploy_failed',
      4,
      true,
    ],
    [
      'verify: the listener still presents the old certificate',
      (h) => void (h.flags.stuck = true),
      'rolled_back',
      'verify_failed',
      4,
      true,
    ],
    [
      'verify: the sender queue grows and nothing is sent',
      (h) => {
        h.fake.fault = (_m, p) => {
          const sender = h.fake.channels[1]?.connectors[1];
          if (p === '/api/channels/statuses' && sender !== undefined && h.puts() === 2) {
            // As a real engine counts: a message that joins the queue was received first.
            sender.received++;
            sender.queued++;
          }
          return undefined;
        };
      },
      'rolled_back',
      'verify_failed',
      4,
      true,
    ],
    [
      'verify: the sender error count rises',
      (h) => {
        h.fake.fault = (_m, p) => {
          const sender = h.fake.channels[1]?.connectors[1];
          if (p === '/api/channels/statuses' && sender !== undefined && h.puts() === 2)
            sender.error++;
          return undefined;
        };
      },
      'rolled_back',
      'verify_failed',
      4,
      true,
    ],
    [
      'verify fails, then the roll back PUT answers 500',
      (h) => {
        h.flags.stuck = true;
        h.faultAt('PUT', isPut(LOCAL), 2, 500);
      },
      'rollback_failed',
      'rollback_failed',
      4,
      false,
    ],
    [
      'verify fails, then the redeploy of the roll back answers 500',
      (h) => {
        h.flags.stuck = true;
        h.faultAt('POST', deploy, 3, 500);
      },
      'rollback_failed',
      'rollback_failed',
      4,
      true,
      'UNDEPLOYED PAUSED UNDEPLOYED',
    ],
    // Fix round 1.
    [
      'local PUT: no answer, and the engine does it a little later',
      (h) => h.faultAt('PUT', isPut(LOCAL), 1, 'drop_late'),
      'rolled_back',
      'write_failed',
      2,
      true,
    ],
    [
      'trusted PUT: no answer, and the engine does it a little later',
      (h) => h.faultAt('PUT', isPut(TRUSTED), 1, 'drop_late'),
      'rolled_back',
      'write_failed',
      4,
      true,
    ],
    [
      'redeploy: no answer, and the engine deploys a little later',
      (h) => h.faultAt('POST', deploy, 1, 'drop_late'),
      'installed',
      null,
      2,
      false,
    ],
    [
      'a change is saved on the second channel before its redeploy',
      (h) => {
        h.fake.fault = (method, p) => {
          if (method === 'POST' && deploy(p)) (h.fake.channels[1] as { delta: number }).delta = 1;
          return undefined;
        };
      },
      'rolled_back',
      'changes_not_deployed',
      4,
      true,
    ],
    [
      'verify fails, then the first store read of the roll back gets no answer',
      (h) => {
        h.flags.stuck = true;
        h.faultAt('GET', isPut(LOCAL), 4, 'drop_before');
      },
      'rolled_back',
      'verify_failed',
      4,
      true,
    ],
    [
      'verify fails, then a channel has a saved change at the roll back',
      (h) => {
        h.flags.stuck = true;
        h.fake.fault = (method) => {
          if (method === 'PUT' && h.puts() === 3)
            (h.fake.channels[0] as { delta: number }).delta = 1;
          return undefined;
        };
      },
      'rollback_failed',
      'rollback_failed',
      4,
      true,
    ],
  ];
  const rows: string[] = [];

  it.each(cases)('%s', async (name, arrange, status, code, puts, equal, states) => {
    const h = await harness();
    const before = { store: h.store(), states: h.states() };
    arrange(h);
    const outcome = await h.installer().install(ENGINE, h.command(), h.args);
    h.fake.fault = undefined;
    const data = answerOf(outcome);
    const same = JSON.stringify(h.store()) === JSON.stringify(before.store);
    rows.push(
      `| ${name} | ${outcome.status} | ${data.status} | ${data.reason_code ?? 'none'} | ${h.puts()} | ${same ? 'yes' : 'no'} | ${before.states} | ${h.states()} |`,
    );
    report(
      'fault-table.md',
      [
        '| fault | frame | status | reason_code | PUTs sent | store equal to the backup | channel states before | after |',
        '| --- | --- | --- | --- | --- | --- | --- | --- |',
        ...rows,
      ].join('\n'),
    );
    expect([data.status, data.reason_code, h.puts(), same]).toEqual([status, code, puts, equal]);
    expect(h.states()).toBe(states ?? before.states);
    expect(data.steps.at(-1)?.code).toBe(status === 'installed' ? 'verify' : 'rollback');
    // Pair and backup stay after anything but `installed`; a failed roll back holds the backup.
    const pair = await h.pending.get(ENGINE, h.renewalId);
    expect(pair === 'missing').toBe(status === 'installed');
    const kept = h.backups.list().find((one) => one.renewalId === h.renewalId);
    expect(kept?.hold).toBe(status === 'rollback_failed');
    if (status !== 'installed')
      expect(h.presented.get(pluginChannelId(1))).toBe(h.args.old_fingerprint);
  });

  it('an entry someone added after the write survives the roll back', async () => {
    const h = await harness();
    const before = h.store();
    let reads = 0;
    h.fake.fault = (method, p) => {
      // The third read of the local store is the read back.
      if (method === 'GET' && p === LOCAL && ++reads === 3) {
        h.fake.stores.local.push({
          alias: 'added',
          certificate: third.cert.trimEnd(),
          key: third.key.trimEnd(),
        });
      }
      return undefined;
    };
    const data = answerOf(await h.installer().install(ENGINE, h.command(), h.args));
    expect([data.status, data.reason_code]).toEqual(['rolled_back', 'readback_failed']);
    const after = h.store();
    expect(after.local).toEqual([
      ...before.local,
      `added ${printOf(third.cert)} ${keyDigest(third.key)}`,
    ]);
    expect(after.trusted).toEqual(before.trusted);
  });

  it('the forward part stops 10 minutes before the deadline and rolls back', async () => {
    const h = await harness();
    const before = h.store();
    // 15 minutes and a little: the write may start. Each PUT then takes six minutes of hub
    // time, so the redeploy would begin with under 10 minutes left.
    const command = h.command(15 * MINUTE + 5000);
    h.fake.fault = (method) => {
      if (method === 'PUT' && h.puts() <= 2) h.flags.skew += 6 * MINUTE;
      return undefined;
    };
    const data = answerOf(await h.installer().install(ENGINE, command, h.args));
    expect([data.status, data.reason_code]).toEqual(['rolled_back', 'redeploy_failed']);
    expect(h.fake.requests.filter((one) => one.path.endsWith('/_deploy'))).toEqual([]);
    expect(h.store()).toEqual(before);
  });
});

describe('a person’s roll back', () => {
  it('puts the old certificate back, redeploys, and answers rolled_back with no code', async () => {
    const h = await harness();
    const before = { store: h.store(), states: h.states() };
    const installer = h.installer();
    const first = h.command();
    expect(answerOf(await installer.install(ENGINE, first, h.args)).status).toBe('installed');
    installer.settle(ENGINE, first.id);
    const command = h.command();
    const outcome = await installer.rollback(ENGINE, command, h.args);
    const data = answerOf(outcome);
    expect([outcome.status, data.status, data.reason_code]).toEqual(['ok', 'rolled_back', null]);
    expect(stepsOf(data)).toEqual(['rollback:ok']);
    expect(h.store()).toEqual(before.store);
    expect(h.states()).toBe(before.states);
    expect(h.presented.get(pluginChannelId(1))).toBe(h.args.old_fingerprint);
    installer.settle(ENGINE, command.id);
    expect(installer.busy(ENGINE)).toBeUndefined();
  });

  it('a third certificate under the alias: alias_changed, nothing written; checks of an install apply', async () => {
    const h = await harness();
    const installer = h.installer();
    const first = h.command();
    await installer.install(ENGINE, first, h.args);
    installer.settle(ENGINE, first.id);
    const puts = h.puts();
    const posts = h.fake.requests.filter((one) => one.method === 'POST').length;
    const run = async (code: string) => {
      const command = h.command();
      const outcome = await installer.rollback(ENGINE, command, h.args);
      installer.settle(ENGINE, command.id);
      const data = answerOf(outcome);
      expect([outcome.status, data.status, data.reason_code]).toEqual(['failed', 'failed', code]);
      expect(h.puts()).toBe(puts);
      expect(h.fake.requests.filter((one) => one.method === 'POST')).toHaveLength(posts);
    };
    // A saved change on a channel that would be redeployed.
    (h.fake.channels[0] as { delta: number }).delta = 2;
    await run('changes_not_deployed');
    (h.fake.channels[0] as { delta: number }).delta = 0;
    // A chain that somebody put into another entry.
    const other = h.fake.stores.local[0] as StoredEntry;
    const kept = other.certificate;
    other.certificate = `${o1.cert}${o2.cert}`.trimEnd();
    await run('certificate_chain');
    other.certificate = kept;
    (h.fake.stores.local[1] as StoredEntry).certificate = third.cert.trimEnd();
    await run('alias_changed');
    // No backup of that renewal.
    const command = h.command();
    const none = await installer.rollback(ENGINE, command, { ...h.args, renewal_id: randomUUID() });
    expect(answerOf(none).reason_code).toBe('backup_missing');
  });
});

describe('a gateway killed in the middle', () => {
  const points: [string, (journal: InstallJournal) => boolean][] = [
    ['before the local PUT', (j) => j.step === 'local_put'],
    ['after the local PUT, before the trusted PUT', (j) => j.step === 'trusted_put'],
    ['after both PUTs', (j) => j.step === 'readback'],
    [
      'before the first redeploy',
      (j) => j.step === 'redeploy' && j.channels.every((c) => !c.redeploy_begun),
    ],
    [
      'after the first redeploy',
      (j) => j.step === 'redeploy' && j.channels.every((c) => c.redeploy_begun),
    ],
    ['during the verify', (j) => j.step === 'verify'],
  ];

  it.each(points)('%s: the next start rolls back and answers once', async (_name, at) => {
    const h = await harness();
    const before = { store: h.store(), states: h.states() };
    const command = h.command();
    let reached: () => void = () => undefined;
    const dead = new Promise<void>((resolve) => (reached = resolve));
    // The process dies right after this journal write: the install never goes on.
    const first = h.installer((real) => {
      const wrapped = Object.create(real) as InstallJournals;
      wrapped.write = async (journal) => {
        await real.write(journal);
        if (at(journal)) {
          reached();
          await new Promise(() => undefined);
        }
      };
      wrapped.list = () => real.list();
      wrapped.remove = (id) => real.remove(id);
      wrapped.read = (id) => real.read(id);
      return wrapped;
    });
    void first.install(ENGINE, command, h.args);
    await dead;

    // The next start: nothing that changes the engine runs before the roll back.
    const next = h.installer();
    expect(next.busy(ENGINE)).toBe('unfinished');
    expect(await next.install(ENGINE, h.command(), h.args)).toMatchObject({ status: 'refused' });
    const recovered = await next.recover(ENGINE);
    if (recovered === undefined || typeof recovered === 'string')
      throw new Error(String(recovered));
    expect(recovered.commandId).toBe(command.id);
    const data = answerOf(recovered.outcome);
    expect([recovered.outcome.status, data.status, data.reason_code]).toEqual([
      'failed',
      'rolled_back',
      'interrupted',
    ]);
    expect(h.store()).toEqual(before.store);
    expect(h.states()).toBe(before.states);
    expect(h.presented.get(pluginChannelId(1))).toBe(h.args.old_fingerprint);
    // Still held until the answer is in the queue; a crash here repeats the same answer.
    expect(next.busy(ENGINE)).toBe('running');
    const again = await h.installer().recover(ENGINE);
    expect(typeof again === 'object' && answerOf(again.outcome).reason_code).toBe('interrupted');
    next.settle(ENGINE, command.id);
    expect(await next.recover(ENGINE)).toBeUndefined();
    expect(next.busy(ENGINE)).toBeUndefined();
  });

  it('an engine that does not answer yet: nothing changes and it is tried again; a journal that cannot be read blocks', async () => {
    const h = await harness();
    const command = h.command();
    let reached: () => void = () => undefined;
    const dead = new Promise<void>((resolve) => (reached = resolve));
    const first = h.installer((real) => {
      const wrapped = Object.create(real) as InstallJournals;
      wrapped.write = async (journal) => {
        await real.write(journal);
        if (journal.step === 'readback') {
          reached();
          await new Promise(() => undefined);
        }
      };
      wrapped.list = () => real.list();
      return wrapped;
    });
    void first.install(ENGINE, command, h.args);
    await dead;
    const next = h.installer();
    h.fake.fault = () => 'drop_before';
    expect(await next.recover(ENGINE)).toBe('retry');
    expect(next.busy(ENGINE)).toBe('unfinished');
    h.fake.fault = undefined;
    // The journal is damaged: it stays, installs stay refused, a fixed code is logged.
    const file = path.join(h.dir, `install-journal-${ENGINE}.sealed`);
    const text = fs.readFileSync(file, 'utf8');
    fs.writeFileSync(file, 'damaged');
    expect(await next.recover(ENGINE)).toBe('blocked');
    expect(fs.existsSync(file)).toBe(true);
    expect(next.busy(ENGINE)).toBe('unreadable');
    expect(h.logs.some((one) => one.event === 'renewal.journal_unreadable')).toBe(true);
    fs.writeFileSync(file, text);
    const recovered = await next.recover(ENGINE);
    expect(typeof recovered === 'object' && answerOf(recovered.outcome).status).toBe('rolled_back');
  });
});

describe('fix round 1', () => {
  type H = Awaited<ReturnType<typeof harness>>;
  const deploysOf = (h: H, n: number): number =>
    h.fake.count('POST', (p) => p === `/api/channels/${pluginChannelId(n)}/_deploy`);
  const sorted = (store: { local: string[]; trusted: string[] }) => ({
    local: [...store.local].sort(),
    trusted: [...store.trusted].sort(),
  });
  /** An installer whose process "dies" right after the journal write that `at` picks. */
  const dying = async (h: H, at: (journal: InstallJournal) => boolean) => {
    let reached: () => void = () => undefined;
    const dead = new Promise<void>((resolve) => (reached = resolve));
    const installer = h.installer((real) => {
      const wrapped = Object.create(real) as InstallJournals;
      wrapped.write = async (journal) => {
        await real.write(journal);
        if (at(journal)) {
          reached();
          await new Promise(() => undefined);
        }
      };
      wrapped.list = () => real.list();
      wrapped.remove = (id) => real.remove(id);
      wrapped.read = (id) => real.read(id);
      return wrapped;
    });
    return { installer, dead };
  };
  const installed = async (h: H) => {
    const installer = h.installer();
    const first = h.command();
    expect(answerOf(await installer.install(ENGINE, first, h.args)).status).toBe('installed');
    installer.settle(ENGINE, first.id);
    return installer;
  };
  const dropBackup = (h: H): void =>
    fs.rmSync(path.join(h.dir, `store-backup-${h.renewalId}.sealed`), { force: true });

  it('point 1: every outcome of recover, for both kinds, reads right at the hub', async () => {
    const seen: string[] = [];
    for (const kind of ['install', 'rollback'] as const) {
      for (const lost of [false, true]) {
        const h = await harness();
        if (kind === 'install') {
          const { installer, dead } = await dying(h, (j) => j.step === 'verify');
          void installer.install(ENGINE, h.command(), h.args);
          await dead;
        } else {
          await installed(h);
          const { installer, dead } = await dying(h, (j) => j.kind === 'rollback');
          void installer.rollback(ENGINE, h.command(), h.args);
          await dead;
        }
        if (lost) dropBackup(h);
        const found = await h.installer().recover(ENGINE);
        if (found === undefined || typeof found === 'string') throw new Error(String(found));
        const data = answerOf(found.outcome);
        seen.push(
          `${kind} ${lost ? 'no backup' : 'backup'}: ${found.outcome.status} ` +
            `${data.status} ${data.reason_code}`,
        );
      }
    }
    // The hub's reader takes these same four in packages/domain/test/
    // certificate-renewal-recover-answers.test.ts (this tree cannot import that package).
    expect(seen).toEqual([
      'install backup: failed rolled_back interrupted',
      'install no backup: failed rollback_failed rollback_failed',
      // A person's roll back that was finished at start worked: `ok`, no code.
      'rollback backup: ok rolled_back null',
      'rollback no backup: failed rollback_failed rollback_failed',
    ]);
  });

  it('point 2: a person’s roll back repeats a read that gets no answer; at start nothing sent means retry and the journal stays', async () => {
    const h = await harness();
    const before = h.store();
    const installer = await installed(h);
    h.faultAt('GET', (p) => p === LOCAL, 1, 'drop_before');
    const command = h.command();
    const data = answerOf(await installer.rollback(ENGINE, command, h.args));
    expect([data.status, data.reason_code]).toEqual(['rolled_back', null]);
    expect(h.store()).toEqual(before);

    // At start: the engine answers, its plugin not yet.
    const s = await harness();
    const { installer: first, dead } = await dying(s, (j) => j.step === 'readback');
    void first.install(ENGINE, s.command(), s.args);
    await dead;
    const puts = s.puts();
    const next = s.installer();
    s.fake.fault = (method, p) => (method === 'GET' && p === LOCAL ? 503 : undefined);
    expect(await next.recover(ENGINE)).toBe('retry');
    expect(fs.existsSync(path.join(s.dir, `install-journal-${ENGINE}.sealed`))).toBe(true);
    expect([next.busy(ENGINE), s.puts()]).toEqual(['unfinished', puts]);
    s.fake.fault = undefined;
    const found = await next.recover(ENGINE);
    expect(typeof found === 'object' && answerOf(found.outcome).reason_code).toBe('interrupted');
  });

  it('point 3: a journal write or a hold that fails does not stop a roll back or replace its answer', async () => {
    const failing = (real: InstallJournals): InstallJournals => {
      const wrapped = Object.create(real) as InstallJournals;
      wrapped.write = async (journal) => {
        if (journal.step === 'rollback') throw new Error('ENOSPC');
        await real.write(journal);
      };
      wrapped.list = () => real.list();
      wrapped.remove = (id) => real.remove(id);
      wrapped.read = (id) => real.read(id);
      return wrapped;
    };
    // Automatic.
    const h = await harness();
    const before = h.store();
    h.flags.stuck = true;
    const data = answerOf(await h.installer(failing).install(ENGINE, h.command(), h.args));
    expect([data.status, data.reason_code]).toEqual(['rolled_back', 'verify_failed']);
    expect(h.store()).toEqual(before);
    expect(h.logs.some((one) => one.event === 'renewal.journal_write_failed')).toBe(true);
    // At start.
    const s = await harness();
    const start = s.store();
    const { installer: first, dead } = await dying(s, (j) => j.step === 'verify');
    void first.install(ENGINE, s.command(), s.args);
    await dead;
    const found = await s.installer(failing).recover(ENGINE);
    expect(typeof found === 'object' && answerOf(found.outcome).status).toBe('rolled_back');
    expect(s.store()).toEqual(start);
    // The hold: the roll back failed, and that is the answer.
    const f = await harness();
    f.flags.stuck = true;
    f.faultAt('PUT', (p) => p === LOCAL, 2, 500);
    const noHold = (real: StoreBackups): StoreBackups => {
      const wrapped = Object.create(real) as StoreBackups;
      wrapped.put = (backup) => real.put(backup);
      wrapped.get = (engine, renewal) => real.get(engine, renewal);
      wrapped.prune = (engine, keep) => real.prune(engine, keep);
      wrapped.setHold = () => {
        throw new Error('ENOSPC');
      };
      return wrapped;
    };
    const failed = answerOf(
      await f.installer(undefined, {}, noHold).install(ENGINE, f.command(), f.args),
    );
    expect(failed.status).toBe('rollback_failed');
    expect(f.logs.some((one) => one.event === 'renewal.hold_failed')).toBe(true);
  });

  it('point 4: a roll back does not redeploy a channel with a saved change: at start and a person’s', async () => {
    // At start, hours later: the first channel was edited meanwhile.
    const h = await harness();
    const before = h.store();
    const { installer: first, dead } = await dying(h, (j) => j.step === 'verify');
    void first.install(ENGINE, h.command(), h.args);
    await dead;
    (h.fake.channels[0] as { delta: number }).delta = 3;
    const deploys = [deploysOf(h, 1), deploysOf(h, 2)];
    const found = await h.installer().recover(ENGINE);
    if (found === undefined || typeof found === 'string') throw new Error(String(found));
    expect(answerOf(found.outcome).status).toBe('rollback_failed');
    expect(h.store()).toEqual(before);
    expect([deploysOf(h, 1), deploysOf(h, 2)]).toEqual([deploys[0], (deploys[1] as number) + 1]);
    expect(h.logs.find((one) => one.event === 'renewal.rollback_channel_held')?.fields).toEqual(
      expect.objectContaining({ code: 'changes_not_deployed' }),
    );
    expect(h.backups.list().find((one) => one.renewalId === h.renewalId)?.hold).toBe(true);

    // A person's: the change is saved after the checks, while the store is written.
    const p = await harness();
    const start = p.store();
    const installer = await installed(p);
    const puts = p.puts();
    p.fake.fault = (method) => {
      if (method === 'PUT' && p.puts() === puts + 1)
        (p.fake.channels[0] as { delta: number }).delta = 1;
      return undefined;
    };
    const counted = [deploysOf(p, 1), deploysOf(p, 2)];
    const outcome = await installer.rollback(ENGINE, p.command(), p.args);
    expect([outcome.status, answerOf(outcome).status]).toEqual(['failed', 'rollback_failed']);
    expect(p.store()).toEqual(start);
    expect([deploysOf(p, 1), deploysOf(p, 2)]).toEqual([counted[0], (counted[1] as number) + 1]);
  });

  it('point 5: at start, a PUT of the interrupted run that lands a moment later is seen and put back', async () => {
    const h = await harness();
    const before = h.store();
    const { installer: first, dead } = await dying(h, (j) => j.step === 'local_put');
    void first.install(ENGINE, h.command(), h.args);
    await dead;
    // The PUT left before the process died, and the engine writes it 15 ms from now.
    setTimeout(() => {
      const entry = h.fake.stores.local[1] as StoredEntry;
      entry.certificate = fresh.cert.trimEnd();
      entry.key = fresh.key.trimEnd();
    }, 15);
    const found = await h.installer().recover(ENGINE);
    expect(typeof found === 'object' && answerOf(found.outcome).status).toBe('rolled_back');
    await new Promise((resolve) => setTimeout(resolve, 40));
    expect(h.store()).toEqual(before);
    expect(h.puts()).toBe(1);
  });

  it('point 6: an unreadable journal refuses certificate installs only; an update waits only for what runs', async () => {
    const h = await harness();
    const { installer: first, dead } = await dying(h, (j) => j.step === 'readback');
    void first.install(ENGINE, h.command(), h.args);
    await dead;
    const next = h.installer();
    // A readable unfinished journal: commands that change the engine stay refused; a
    // gateway update is not (the journal survives a restart by design).
    expect([next.busy(ENGINE), next.blocksEngine(ENGINE), next.anyBusy()]).toEqual([
      'unfinished',
      true,
      false,
    ]);
    const file = path.join(h.dir, `install-journal-${ENGINE}.sealed`);
    const text = fs.readFileSync(file, 'utf8');
    fs.writeFileSync(file, JSON.stringify({ ...(JSON.parse(text) as object), ct: 'AAAA' }));
    expect(await next.recover(ENGINE)).toBe('blocked');
    expect([next.busy(ENGINE), next.blocksEngine(ENGINE), next.anyBusy()]).toEqual([
      'unreadable',
      false,
      false,
    ]);
    expect(await next.install(ENGINE, h.command(), h.args)).toMatchObject({ status: 'refused' });
    expect(await next.rollback(ENGINE, h.command(), h.args)).toMatchObject({ status: 'refused' });
    // A recovery attempt that runs holds an update back.
    fs.writeFileSync(file, text);
    let during: boolean | undefined;
    h.fake.fault = () => {
      during ??= next.anyBusy();
      return undefined;
    };
    await next.recover(ENGINE);
    expect(during).toBe(true);
  });

  it('point 7: a store that comes back in another order at every read installs and rolls back', async () => {
    const h = await harness();
    const before = sorted(h.store());
    let reads = 0;
    h.fake.reorder = (entries) => {
      const by = reads++ % entries.length;
      return [...entries.slice(by), ...entries.slice(0, by)].reverse();
    };
    const installer = await installed(h);
    const data = answerOf(await installer.rollback(ENGINE, h.command(), h.args));
    expect([data.status, data.reason_code]).toEqual(['rolled_back', null]);
    expect(sorted(h.store())).toEqual(before);
  });

  it('point 8: a chain in the alias’s own entry or in a trusted twin refuses; a roll back does not write a chain that came in', async () => {
    for (const where of ['alias', 'twin'] as const) {
      const h = await harness();
      if (where === 'alias') {
        (h.fake.stores.local[1] as StoredEntry).certificate = `${old.cert}${o1.cert}`.trimEnd();
      } else {
        (h.fake.stores.trusted[1] as StoredEntry).certificate = `${old.cert}${o2.cert}`.trimEnd();
      }
      const data = answerOf(await h.installer().install(ENGINE, h.command(), h.args));
      expect([where, data.status, data.reason_code]).toEqual([
        where,
        'failed',
        'certificate_chain',
      ]);
      expect(h.puts()).toBe(0);
    }
    // The automatic roll back: somebody added an entry with a chain after the write.
    const h = await harness();
    let reads = 0;
    h.fake.fault = (method, p) => {
      if (method === 'GET' && p === LOCAL && ++reads === 3) {
        h.fake.stores.local.push({
          alias: 'added',
          certificate: `${third.cert}${o1.cert}`.trimEnd(),
          key: third.key.trimEnd(),
        });
      }
      return undefined;
    };
    const data = answerOf(await h.installer().install(ENGINE, h.command(), h.args));
    expect(data.status).toBe('rollback_failed');
    expect(h.puts()).toBe(2);
    expect(h.logs.find((one) => one.event === 'renewal.rollback_failed')?.fields).toEqual(
      expect.objectContaining({ code: 'certificate_chain' }),
    );
  });

  it('point 10: after an automatic roll back a listener that presented the old certificate must present it again', async () => {
    const h = await harness();
    // The verify fails on the sender; at its second deploy the listener presents a third one.
    h.fake.fault = (_m, p) => {
      const sender = h.fake.channels[1]?.connectors[1];
      if (p === '/api/channels/statuses' && sender !== undefined && h.puts() === 2) sender.error++;
      return undefined;
    };
    const real = h.fake.onDeploy;
    let deploys = 0;
    h.fake.onDeploy = (channel) => {
      real?.(channel);
      if (channel.id === pluginChannelId(1) && ++deploys === 2)
        h.presented.set(channel.id, printOf(third.cert));
    };
    const data = answerOf(await h.installer().install(ENGINE, h.command(), h.args));
    expect([data.status, data.reason_code]).toEqual(['rollback_failed', 'rollback_failed']);
  });

  it('point 11: a person’s roll back that the engine never answers says engine_unreachable, and nothing was written', async () => {
    const h = await harness();
    const installer = await installed(h);
    const puts = h.puts();
    h.fake.fault = (_m, p) => (p === '/api/channels/statuses' ? 'drop_before' : undefined);
    const outcome = await installer.rollback(ENGINE, h.command(), h.args);
    const data = answerOf(outcome);
    expect([outcome.status, data.status, data.reason_code]).toEqual([
      'failed',
      'failed',
      'engine_unreachable',
    ]);
    expect(h.puts()).toBe(puts);
  });
});

// Seen live on 31 Dec 2026 (Mirth 4.5.2): a deploy that failed left the channel UNDEPLOYED, and
// the roll back passed it over and answered `rolled_back`.
describe('a deploy that fails leaves the channel undeployed', () => {
  type H = Awaited<ReturnType<typeof harness>>;
  const ONE = pluginChannelId(1);
  const TWO = pluginChannelId(2);
  const deploysOf = (h: H, id: string): number =>
    h.fake.count('POST', (p) => p === `/api/channels/${id}/_deploy`);
  const wrapWrite =
    (write: (real: InstallJournals, journal: InstallJournal) => Promise<void>) =>
    (real: InstallJournals): InstallJournals =>
      ({
        list: () => real.list(),
        read: (id: string) => real.read(id),
        remove: (id: string) => real.remove(id),
        write: (journal: InstallJournal) => write(real, journal),
      }) as unknown as InstallJournals;
  /** An older gateway's journal: nothing noted of what was saved. */
  const older = (journal: InstallJournal): InstallJournal => ({
    ...journal,
    channels: journal.channels.map(({ channel_id, state, redeploy_begun }) => ({
      channel_id,
      state,
      redeploy_begun,
    })),
  });
  const run = async (h: H, wrap?: (real: InstallJournals) => InstallJournals) => {
    const command = h.command();
    const installer = h.installer(wrap);
    const data = answerOf(await installer.install(ENGINE, command, h.args));
    installer.settle(ENGINE, command.id);
    return { data, installer };
  };
  /** Runs `what` once, at the first PUT of the roll back. */
  const atRollBack = (h: H, what: () => void) => {
    h.fake.fault = (method) => {
      if (method === 'PUT' && h.puts() === 3) what();
      return undefined;
    };
  };
  const ended = (data: CertInstallAnswer) => [data.status, data.reason_code];
  const FAILED = ['rollback_failed', 'rollback_failed'];

  it('the live case: it fails once, and the roll back deploys the channel again', async () => {
    const h = await harness();
    const before = { store: h.store(), states: h.states() };
    h.fake.failingDeploys.set(ONE, 1);
    const { data } = await run(h);
    expect([...ended(data), h.states()]).toEqual(['rolled_back', 'redeploy_failed', before.states]);
    expect(stepsOf(data).at(-1)).toBe('rollback:ok');
    expect(h.store()).toEqual(before.store);
    expect(h.presented.get(ONE)).toBe(h.args.old_fingerprint);
    // One new try, and the channel the install had not begun with is left alone.
    expect([deploysOf(h, ONE), deploysOf(h, TWO)]).toEqual([2, 0]);
  });

  it('it fails twice: rollback_failed, no third try; a person’s roll back never says all is as before while the channel is off', async () => {
    const h = await harness();
    const before = h.store();
    h.fake.failingDeploys.set(ONE, 2);
    const { data, installer } = await run(h);
    expect(ended(data)).toEqual(FAILED);
    expect(h.store()).toEqual(before);
    expect(h.states()).toBe('UNDEPLOYED PAUSED UNDEPLOYED');
    expect(deploysOf(h, ONE)).toBe(2);
    const again = async () => {
      const command = h.command();
      const answer = answerOf(await installer.rollback(ENGINE, command, h.args));
      installer.settle(ENGINE, command.id);
      return ended(answer);
    };
    // Not deployed when that command began: left alone, and said.
    expect(await again()).toEqual(FAILED);
    expect(deploysOf(h, ONE)).toBe(2);
    expect(h.backups.list().find((one) => one.renewalId === h.renewalId)?.hold).toBe(true);
    // Once a person has deployed it, the roll back works.
    h.fake.control('deploy', h.fake.channels[0] as never);
    expect(await again()).toEqual(['rolled_back', null]);
    expect(h.states()).toBe('STARTED PAUSED UNDEPLOYED');
  });

  it.each(['PAUSED', 'STARTED'] as const)(
    'a channel that was PAUSED and comes up %s is paused again',
    async (initialState) => {
      const h = await harness();
      const before = h.states();
      h.fake.failingDeploys.set(TWO, 1);
      // The install refuses such a channel, so the engine changes how it comes up later.
      atRollBack(h, () => {
        (h.fake.channels[1] as { initialState: string }).initialState = initialState;
      });
      const { data } = await run(h);
      expect(ended(data)).toEqual(['rolled_back', 'redeploy_failed']);
      expect(h.states()).toBe(before);
      expect([deploysOf(h, ONE), deploysOf(h, TWO)]).toEqual([2, 2]);
    },
  );

  it('two channels, the first does not come back: the other is still tried, then rollback_failed', async () => {
    const h = await harness();
    h.fake.failingDeploys.set(TWO, 1);
    atRollBack(h, () => h.fake.failingDeploys.set(ONE, 1));
    const { data } = await run(h);
    expect(ended(data)).toEqual(FAILED);
    expect(h.states()).toBe('UNDEPLOYED PAUSED UNDEPLOYED');
    expect([deploysOf(h, ONE), deploysOf(h, TWO)]).toEqual([2, 2]);
  });

  it.each<[string, (h: H) => void]>([
    ['the channel', (h) => h.fake.revisions.set(ONE, 2)],
    ['a code template it uses', (h) => (h.fake.templateCode = 'made-up edit')],
    ['nobody knows: the templates cannot be read', (h) => (h.fake.templateCode = undefined)],
  ])('somebody saved in between (%s): not deployed, rollback_failed', async (_name, save) => {
    const h = await harness();
    const before = h.store();
    h.fake.failingDeploys.set(ONE, 1);
    atRollBack(h, () => save(h));
    const { data } = await run(h);
    expect(ended(data)).toEqual(FAILED);
    expect(h.store()).toEqual(before);
    expect(h.states()).toBe('UNDEPLOYED PAUSED UNDEPLOYED');
    expect(deploysOf(h, ONE)).toBe(1);
  });

  it.each([
    ['rolled back at the next start', false],
    ['an older gateway’s journal: not deployed, rollback_failed', true],
  ])('the gateway stops after the failed deploy: %s', async (_name, old) => {
    const h = await harness();
    const before = { store: h.store(), states: h.states() };
    h.fake.failingDeploys.set(ONE, 1);
    let reached: () => void = () => undefined;
    const dead = new Promise<void>((resolve) => (reached = resolve));
    const dying = wrapWrite(async (real, journal) => {
      await real.write(old ? older(journal) : journal);
      if (journal.step !== 'rollback') return;
      reached();
      await new Promise(() => undefined);
    });
    void h.installer(dying).install(ENGINE, h.command(), h.args);
    await dead;
    expect(h.states()).toBe('UNDEPLOYED PAUSED UNDEPLOYED');
    const found = await h.installer().recover(ENGINE);
    if (found === undefined || typeof found === 'string') throw new Error(String(found));
    expect(ended(answerOf(found.outcome))).toEqual(old ? FAILED : ['rolled_back', 'interrupted']);
    expect(h.store()).toEqual(before.store);
    expect(h.states()).toBe(old ? 'UNDEPLOYED PAUSED UNDEPLOYED' : before.states);
    expect(deploysOf(h, ONE)).toBe(old ? 1 : 2);
  });

  it.each([
    [1, 'rolled_back', 'STARTED PAUSED UNDEPLOYED'],
    [2, 'rollback_failed', 'UNDEPLOYED PAUSED UNDEPLOYED'],
  ])('a person’s roll back whose deploy fails %i time(s): %s', async (times, status, states) => {
    const h = await harness();
    const { data, installer } = await run(h);
    expect(data.status).toBe('installed');
    h.fake.failingDeploys.set(ONE, times);
    const answer = answerOf(await installer.rollback(ENGINE, h.command(), h.args));
    expect([answer.status, h.states()]).toEqual([status, states]);
    expect(deploysOf(h, ONE)).toBe(3);
  });

  it('a channel somebody undeployed before its redeploy is left alone, and never “as before”', async () => {
    const h = await harness();
    h.fake.fault = (method, p) => {
      if (method === 'POST' && p.endsWith('/_deploy'))
        (h.fake.channels[1] as { deployed: boolean }).deployed = false;
      return undefined;
    };
    const { data } = await run(h);
    expect(ended(data)).toEqual(FAILED);
    expect(h.states()).toBe('STARTED UNDEPLOYED UNDEPLOYED');
    expect([deploysOf(h, ONE), deploysOf(h, TWO)]).toEqual([2, 0]);
  });
});

describe('secrets', () => {
  it('no result, log line, journal or backup file of a full run and of a failed one holds a PEM marker, key text or the engine’s stack trace', async () => {
    const texts: string[] = [];
    for (const failing of [false, true]) {
      const h = await harness();
      if (failing) {
        h.flags.stuck = true;
      }
      const outcome = await h.installer().install(ENGINE, h.command(), h.args);
      expect(answerOf(outcome).status).toBe(failing ? 'rolled_back' : 'installed');
      texts.push(JSON.stringify(outcome), JSON.stringify(h.logs));
      for (const name of fs.readdirSync(h.dir))
        texts.push(fs.readFileSync(path.join(h.dir, name), 'utf8'));
    }
    const all = texts.join('\n');
    expect(all).not.toContain('-----BEGIN');
    expect(all).not.toContain(STACK_MARKER);
    for (const made of [old, fresh, o1, o2]) {
      expect(all).not.toContain(made.key.split('\n')[1]);
      expect(all).not.toContain(made.key.split('\n')[5]);
      expect(all).not.toContain(made.cert.split('\n')[1]);
    }
    expect(all).not.toContain(ALIAS);
  });
});
