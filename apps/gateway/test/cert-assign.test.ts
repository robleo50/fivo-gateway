import { X509Certificate, createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import { EngineSession, readConnectorTls } from '@fivo/engine-connector';
import type { CertificateStoreWriter } from '@fivo/engine-connector';
import {
  CERT_ASSIGN_TOOL,
  CertAssignAnswerSchema,
  FIX_ANSWERS_NO_HANDSHAKE,
  fromBase64Url,
} from '@fivo/protocol';
import type { CertAssignArgs, CertAssignChange, EngineConfig } from '@fivo/protocol';
import {
  FakePluginEngine,
  pluginChannelId,
} from '../../../packages/engine-connector/test/helpers/fake-plugin-engine';
import type {
  DefinitionJson,
  Fault,
  PluginChannel,
} from '../../../packages/engine-connector/test/helpers/fake-plugin-engine';
import { readForm } from '../../../packages/engine-connector/test/helpers/save-engine';
import { makeSelfSignedCertificate } from '../../../packages/engine-connector/test/helpers/self-signed';
import type { TestCertificate } from '../../../packages/engine-connector/test/helpers/self-signed';
import { AssignBackups } from '../src/assign-backups';
import { CertInstaller } from '../src/cert-install';
import type { InstallChannelFacts, InstallTiming } from '../src/cert-install';
import { InstallJournals } from '../src/install-journal';
import type { InstallJournal } from '../src/install-journal';
import type { LogFields } from '../src/log';
import { RenewalRunner } from '../src/renewals';
import { RenewalStore } from '../src/renewal-store';
import { StateDir } from '../src/state';
import { StoreBackups } from '../src/store-backups';
import { WATCH_CASES, watchTraffic } from './helpers/watch-traffic';

// M29 C3b (openspec/changes/m29-assign-certificate-person, tasks 2.1 to 2.5): `certificate.assign`
// against the fake plugin engine, through the real session, pin and allow-list. Keys and
// certificates are made in this run; every name, alias, script and password is made up.

const ORG = '11111111-1111-4111-8111-111111111111';
const GATEWAY = '22222222-2222-4222-8222-222222222222';
const ENGINE = '33333333-3333-4333-8333-333333333333';
const BLOCK = 'org.openintegrationengine.tlsmanager.shared.properties.TLSConnectorProperties';
const PASS_A = 'made-up-planted-source-pass-7710';
const PASS_B = 'made-up-planted-dest-pass-7711';
const SCRIPT = '// made-up planted script 7712';
const DESCRIPTION = 'made-up planted description 7713';
const PLANTED = [PASS_A, PASS_B, SCRIPT, DESCRIPTION, 'BEGIN ', 'PRIVATE KEY'];
const MINUTE = 60_000;
const CH = pluginChannelId(1);
const OTHER = pluginChannelId(2);

type Json = Record<string, unknown>;

const printOf = (pem: string): string =>
  createHash('sha256').update(new X509Certificate(pem).raw).digest('hex');

let old: TestCertificate;
let fresh: TestCertificate;
let o1: TestCertificate;
let o2: TestCertificate;
let third: TestCertificate;
beforeAll(() => {
  [old, fresh, o1, o2, third] = ['old', 'new', 'other-1', 'other-2', 'third'].map((name) =>
    makeSelfSignedCertificate(`made-up-${name}`),
  ) as [TestCertificate, TestCertificate, TestCertificate, TestCertificate, TestCertificate];
});

const open: { fake: FakePluginEngine; dir: string }[] = [];
afterEach(async () => {
  for (const one of open.splice(0)) {
    await one.fake.close();
    fs.rmSync(one.dir, { recursive: true, force: true });
  }
});

/** The plugin's block as its serializer writes it, with the plugin's own defaults. */
const block = (over: Json = {}): Json => ({
  '@version': '4.5.2',
  isTlsManagerEnabled: true,
  trustSystemTruststore: true,
  trustedServerCertificates: { '@class': 'linked-hash-set' },
  crlMode: 'HARD_FAIL',
  ocspMode: 'HARD_FAIL',
  subjectDnValidationMode: 'NONE',
  isUseServerDefaultProtocols: true,
  usedProtocols: { '@class': 'linked-hash-set' },
  isUseServerDefaultCiphers: true,
  usedCiphers: { '@class': 'linked-hash-set' },
  clientAuthMode: 'NONE',
  isHostnameVerificationEnabled: true,
  ...over,
});

/** A made-up channel: an HTTP listener, a TCP sender and a file writer. */
const definition = (n: number, source: Json | null): DefinitionJson =>
  readForm<DefinitionJson>({
    channel: {
      '@version': '4.5.2',
      id: pluginChannelId(n),
      name: `Made-up channel ${n}`,
      description: DESCRIPTION,
      revision: 5,
      sourceConnector: {
        '@version': '4.5.2',
        metaDataId: 0,
        name: 'Source',
        transportName: 'HTTP Listener',
        properties: {
          '@class': 'com.mirth.connect.connectors.http.HttpReceiverProperties',
          '@version': '4.5.2',
          pluginProperties: source === null ? null : { [BLOCK]: source },
          password: PASS_A,
        },
      },
      destinationConnectors: {
        connector: [
          {
            '@version': '4.5.2',
            metaDataId: 1,
            name: 'Dest',
            transportName: 'TCP Sender',
            properties: {
              '@class': 'com.mirth.connect.connectors.tcp.TcpDispatcherProperties',
              '@version': '4.5.2',
              pluginProperties: null,
              remoteAddress: 'partner.example.invalid',
              password: PASS_B,
            },
          },
          {
            '@version': '4.5.2',
            metaDataId: 2,
            name: 'File',
            transportName: 'File Writer',
            properties: {
              '@class': 'com.mirth.connect.connectors.file.FileDispatcherProperties',
              '@version': '4.5.2',
              pluginProperties: null,
            },
          },
        ],
      },
      preprocessingScript: SCRIPT,
      exportData: {
        metadata: { enabled: true, lastModified: { time: 1765800000000, timezone: 'UTC' } },
      },
    },
  });

/** A definition without what the engine itself sets at a save: compared value by value. */
const comparable = (value: DefinitionJson): DefinitionJson => {
  const copy = structuredClone(value);
  delete copy.channel.exportData;
  return copy;
};
/** The connector's own plugin entries, to write an expected definition with. */
const pluginsOf = (value: DefinitionJson, metaDataId: number): Json => {
  const connector =
    metaDataId === 0
      ? value.channel.sourceConnector
      : value.channel.destinationConnectors.connector[metaDataId - 1];
  if (typeof connector.properties.pluginProperties !== 'object') {
    connector.properties.pluginProperties = {};
  }
  connector.properties.pluginProperties ??= {};
  return connector.properties.pluginProperties as Json;
};

interface Options {
  source?: Json | null;
  channel?: Partial<Omit<PluginChannel, 'id' | 'name' | 'aliases'>>;
}

async function harness(options: Options = {}) {
  const fake = await FakePluginEngine.start();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-cert-assign-'));
  open.push({ fake, dir });
  const pair = generateKeyPairSync('x25519');
  const files = {
    state: new StateDir(dir),
    orgId: ORG,
    gatewayId: GATEWAY,
    sealingPublicKey: pair.publicKey.export({ format: 'jwk' }).x ?? '',
    sealingPrivateKey: () => fromBase64Url(pair.privateKey.export({ format: 'jwk' }).d ?? ''),
  };
  const journals = new InstallJournals(files);
  const copies = new AssignBackups(files);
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
  /** Every journal as it was written, open: what a sealed file holds. */
  const journaled: InstallJournal[] = [];

  fake.seed('local', [
    { alias: 'other-a', certificate: o1.cert.trimEnd(), key: o1.key.trimEnd() },
    { alias: 'old-one', certificate: old.cert.trimEnd(), key: old.key.trimEnd() },
    { alias: 'new-one', certificate: fresh.cert.trimEnd(), key: fresh.key.trimEnd() },
  ]);
  fake.seed('trusted', [
    { alias: 'partner', certificate: o1.cert.trimEnd(), key: undefined },
    { alias: 'partner-2', certificate: o2.cert.trimEnd(), key: undefined },
  ]);
  const source =
    options.source === undefined ? block({ serverCertificateAlias: 'old-one' }) : options.source;
  fake.definitions.set(CH, definition(1, source));
  fake.definitions.set(OTHER, definition(2, block({ serverCertificateAlias: 'old-one' })));
  const state = options.channel?.state ?? 'STARTED';
  fake.addChannel(1, 'Made-up channel 1', [], { initialState: state, ...options.channel });
  fake.addChannel(2, 'Made-up channel 2', []);
  const facts = new Map<string, InstallChannelFacts>();
  for (const n of [1, 2]) {
    facts.set(pluginChannelId(n), {
      initialState: n === 1 ? (options.channel?.initialState ?? state) : 'STARTED',
      connectors: [
        { metaDataId: 0, kind: 'listener', host: '127.0.0.1', port: n },
        { metaDataId: 1, kind: 'sender', host: null, port: null },
        { metaDataId: 2, kind: 'other', host: null, port: null },
      ],
    });
  }
  /** What each listener presents: its assigned certificate at its last deploy. */
  const presented = new Map<string, string>();
  const flags = { stuck: false, probe: true, probeThrows: false };
  const handshakes: { outcome: 'ok' | 'no_tls' | 'refused'; leaf: string | null }[] = [];
  const present = (channel: PluginChannel) => {
    if (flags.stuck) return;
    const held = fake.definitions.get(channel.id);
    const plugins = held?.channel.sourceConnector.properties.pluginProperties as Json | null;
    const settings = plugins?.[BLOCK] as Json | undefined;
    const entry = fake.stores.local.find((one) => one.alias === settings?.serverCertificateAlias);
    if (entry === undefined || String(settings?.isTlsManagerEnabled) !== 'true') {
      presented.delete(channel.id);
    } else presented.set(channel.id, printOf(entry.certificate));
  };
  for (const channel of fake.channels) if (channel.state === 'STARTED') present(channel);
  fake.onDeploy = present;

  const installer = (
    wrap?: (real: InstallJournals) => InstallJournals,
    timing: Partial<InstallTiming> = {},
  ) => {
    const recording = {
      list: () => journals.list(),
      read: (id: string) => journals.read(id),
      remove: (id: string) => journals.remove(id),
      write: (journal: InstallJournal) => {
        journaled.push(structuredClone(journal));
        return journals.write(journal);
      },
    } as unknown as InstallJournals;
    return new CertInstaller({
      session: () => session,
      writer: () => writer,
      pending: new RenewalStore({ ...files, now: () => Date.now() }),
      backups: new StoreBackups(files),
      assignBackups: copies,
      journals: wrap?.(recording) ?? recording,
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
      // M35 F2a: one handshake with its outcome. A test may queue what the next ones find.
      handshake: (_host, port) => {
        if (flags.probeThrows) return Promise.reject(new Error('made-up fault'));
        const print = presented.get(pluginChannelId(port)) ?? null;
        return Promise.resolve(
          handshakes.shift() ?? { outcome: print === null ? 'no_tls' : 'ok', leaf: print },
        );
      },
      probeEnabled: () => flags.probe,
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
        ...timing,
      },
      log,
    });
  };
  /** A wrapper that stops the process for good at the first journal write that matches. */
  const dyingAt = (match: (journal: InstallJournal) => boolean) => {
    let stopped: (() => void) | undefined;
    const reached = new Promise<void>((resolve) => (stopped = resolve));
    const wrap = (real: InstallJournals) =>
      ({
        list: () => real.list(),
        read: (id: string) => real.read(id),
        remove: (id: string) => real.remove(id),
        write: (journal: InstallJournal) => {
          if (!match(journal)) return real.write(journal);
          stopped?.();
          return new Promise<void>(() => undefined);
        },
      }) as unknown as InstallJournals;
    return { wrap, reached };
  };
  const held = (id = CH): DefinitionJson =>
    structuredClone(fake.definitions.get(id) as DefinitionJson);
  const args = (change: CertAssignChange, over: Partial<CertAssignArgs> = {}): CertAssignArgs => {
    const metaDataId = over.meta_data_id ?? 0;
    let digest = 'a'.repeat(64);
    try {
      digest = readConnectorTls(JSON.stringify(held()), metaDataId).digest;
    } catch {
      // A connector the plugin does not support has no digest: the made-up one stands.
    }
    return {
      assignment_id: randomUUID(),
      channel_id: CH,
      meta_data_id: metaDataId,
      change,
      expected_revision: held().channel.revision,
      settings_digest: digest,
      ...over,
    };
  };
  const command = (leftMs = 30 * MINUTE) => ({ id: randomUUID(), deadline: Date.now() + leftMs });
  const definitionPuts = () =>
    fake.requests.filter((one) => one.method === 'PUT' && one.path.startsWith('/api/channels/'));
  const controls = () =>
    fake.requests
      .filter((one) => one.method === 'POST' && /\/_[a-z]+$/.test(one.path))
      .map((one) => one.path.replace('/api/channels/', ''));
  const faultAt = (nth: number, fault: Fault) => {
    let seen = 0;
    fake.fault = (m, p) =>
      m === 'PUT' && p.startsWith('/api/channels/') && ++seen === nth ? fault : undefined;
  };
  const stateOf = (n = 1) => {
    const channel = fake.channels[n - 1] as PluginChannel;
    return channel.deployed ? channel.state : 'UNDEPLOYED';
  };
  const holdOf = (assignmentId: string): boolean | undefined =>
    (
      JSON.parse(
        fs.readFileSync(path.join(dir, `assign-backup-${assignmentId}.sealed`), 'utf8'),
      ) as { hold?: boolean }
    ).hold;
  return {
    fake,
    dir,
    journals,
    journaled,
    copies,
    logs,
    facts,
    presented,
    flags,
    handshakes,
    installer,
    dyingAt,
    held,
    args,
    command,
    definitionPuts,
    controls,
    faultAt,
    stateOf,
    holdOf,
  };
}

const answerOf = (outcome: { status: string; reason?: string | undefined; data?: unknown }) => {
  const data = CertAssignAnswerSchema.parse(outcome.data);
  if (outcome.status === 'ok') expect(data.reason_code).toBeNull();
  else expect(outcome.reason).toBe(data.reason_code);
  return data;
};
const stepsOf = (data: { steps: { code: string; outcome: string }[] }) =>
  data.steps.map((one) => `${one.code}:${one.outcome}`);
const ref = (alias: string, certificate: TestCertificate) => ({
  alias,
  fingerprint: printOf(certificate.cert),
});

/** Nothing a person could read holds a part of a definition, a PEM body or a key. */
function expectNoLeak(h: Awaited<ReturnType<typeof harness>>, answers: unknown[]): void {
  const said = JSON.stringify([h.logs, answers, h.journaled]);
  for (const planted of PLANTED) expect(said).not.toContain(planted);
  const names = fs.readdirSync(h.dir);
  for (const name of names) {
    expect(name).toMatch(/^[a-z-]+(-[0-9a-f]{8}-[0-9a-f-]{27})?(\.[a-z]+)*$/);
    const text = fs.readFileSync(path.join(h.dir, name), 'utf8');
    for (const planted of PLANTED) expect(text).not.toContain(planted);
  }
  expect(names.some((name) => name.startsWith('assign-backup-'))).toBe(true);
}

describe('an assignment that works', () => {
  it('a listener gets another certificate and presents it; nothing else of the definition changes', async () => {
    const h = await harness();
    const before = h.held();
    const other = h.held(OTHER);
    const installer = h.installer();
    const command = h.command();
    const args = h.args({ server_certificate: ref('new-one', fresh) });
    const outcome = await installer.assign(ENGINE, command, args);
    expect(outcome.status).toBe('ok');
    const data = answerOf(outcome);
    expect(data).toMatchObject({
      status: 'assigned',
      channel_state: 'started',
      check: 'presented',
      presented_before: printOf(old.cert),
      presented_after: printOf(fresh.cert),
      revision_after: 6,
    });
    expect(stepsOf(data)).toEqual([
      'precheck:ok',
      'backup:ok',
      'reread:ok',
      'build:ok',
      'write:ok',
      'readback:ok',
      'redeploy:ok',
      'verify:ok',
    ]);
    // The definition, value by value: the one alias and the revision, nothing else.
    const expected = structuredClone(before);
    (pluginsOf(expected, 0)[BLOCK] as Json).serverCertificateAlias = 'new-one';
    expected.channel.revision = 6;
    expect(comparable(h.held())).toEqual(comparable(expected));
    // No other channel, no store, and one deploy of this channel only.
    expect(h.held(OTHER)).toEqual(other);
    expect(h.definitionPuts()).toHaveLength(1);
    expect(h.fake.puts).toHaveLength(0);
    expect(h.controls()).toEqual([`${CH}/_deploy`]);
    expect([h.stateOf(1), h.stateOf(2)]).toEqual(['STARTED', 'STARTED']);
    // The journal names ids, fixed words and fingerprints, and goes once the answer is kept.
    expect(installer.busy(ENGINE)).toBe('running');
    expect(installer.settle(ENGINE, command.id)).toBe(true);
    expect(await h.journals.read(ENGINE)).toBe('missing');
    expect(installer.busy(ENGINE)).toBeUndefined();
    expect(await h.copies.get(ENGINE, args.assignment_id)).not.toBe('missing');
    expectNoLeak(h, [outcome]);
  });

  it('turns TLS on for a listener that had none: the plugin’s defaults plus the certificate', async () => {
    const h = await harness({ source: null });
    const before = h.held();
    const outcome = await h
      .installer()
      .assign(ENGINE, h.command(), h.args({ server_certificate: ref('new-one', fresh) }));
    const data = answerOf(outcome);
    expect(data).toMatchObject({
      status: 'assigned',
      check: 'presented',
      presented_before: 'none',
      presented_after: printOf(fresh.cert),
    });
    const expected = readForm<DefinitionJson>(
      (() => {
        const next = structuredClone(before);
        pluginsOf(next, 0)[BLOCK] = block({ serverCertificateAlias: 'new-one' });
        next.channel.revision = 6;
        return next;
      })(),
    );
    expect(comparable(h.held())).toEqual(comparable(expected));
    expect(h.controls()).toEqual([`${CH}/_deploy`]);
  });

  it('a sender gets its client certificate and the certificates it trusts; it is watched, not probed', async () => {
    const h = await harness();
    const before = h.held();
    const change: CertAssignChange = {
      client_certificate: ref('new-one', fresh),
      trusted_certificates: [ref('partner', o1), ref('partner-2', o2)],
      revocation_checks_off: true,
      hostname_check_off: true,
    };
    const outcome = await h
      .installer()
      .assign(ENGINE, h.command(), h.args(change, { meta_data_id: 1 }));
    const data = answerOf(outcome);
    expect(data).toMatchObject({
      status: 'assigned',
      check: 'not_probed',
      presented_before: 'not_probed',
      presented_after: 'not_probed',
    });
    expect(stepsOf(data).slice(-2)).toEqual(['redeploy:ok', 'verify:verified_idle']);
    const expected = readForm<DefinitionJson>(
      (() => {
        const next = structuredClone(before);
        pluginsOf(next, 1)[BLOCK] = block({
          clientCertificateAlias: 'new-one',
          trustedServerCertificates: {
            '@class': 'linked-hash-set',
            string: ['partner', 'partner-2'],
          },
          trustSystemTruststore: false,
          crlMode: 'DISABLED',
          ocspMode: 'DISABLED',
          isHostnameVerificationEnabled: false,
        });
        next.channel.revision = 6;
        return next;
      })(),
    );
    expect(comparable(h.held())).toEqual(comparable(expected));
    expectNoLeak(h, [outcome]);
  });

  it.each([
    ['STOPPED', 'stopped'],
    ['PAUSED', 'paused'],
  ] as const)('a %s channel is redeployed and keeps its state', async (state, word) => {
    const h = await harness({ channel: { state, initialState: state } });
    const outcome = await h
      .installer()
      .assign(ENGINE, h.command(), h.args({ server_certificate: ref('new-one', fresh) }));
    const data = answerOf(outcome);
    expect(data).toMatchObject({ status: 'assigned', channel_state: word, check: 'not_probed' });
    expect(h.stateOf()).toBe(state);
    // Deployed again, and never started.
    expect(h.controls().filter((one) => /_start|_resume/.test(one))).toEqual([]);
    expect(h.controls()[0]).toBe(`${CH}/_deploy`);
    expect(h.held().channel.revision).toBe(6);
  });

  it('a channel that is not deployed is saved and not deployed, and the answer says so', async () => {
    const h = await harness({ channel: { deployed: false } });
    const outcome = await h
      .installer()
      .assign(ENGINE, h.command(), h.args({ server_certificate: ref('new-one', fresh) }));
    expect(outcome.status).toBe('ok');
    const data = answerOf(outcome);
    expect(data).toMatchObject({
      status: 'saved_not_deployed',
      channel_state: 'not_deployed',
      check: 'not_deployed',
      revision_after: 6,
    });
    expect(stepsOf(data).slice(-2)).toEqual(['redeploy:skipped', 'verify:skipped']);
    expect(h.controls()).toEqual([]);
    expect(h.stateOf()).toBe('UNDEPLOYED');
    const plugins = pluginsOf(h.held(), 0)[BLOCK] as Json;
    expect(plugins.serverCertificateAlias).toBe('new-one');
  });
});

describe('the watch, with counters as a real engine moves them', () => {
  it.each(WATCH_CASES)('$name', async (one) => {
    const h = await harness();
    const before = h.held();
    const listener = one.side === 'listener';
    if (listener) h.flags.probe = false;
    const change: CertAssignChange = listener
      ? { server_certificate: ref('new-one', fresh) }
      : {
          trusted_certificates: [ref('partner-2', o2)],
          revocation_checks_off: true,
          hostname_check_off: true,
        };
    const traffic = watchTraffic(h.fake, listener ? [0, 0] : [0, 1], one);
    const data = answerOf(
      await h
        .installer(traffic.wrap, { watchMs: one.watchMs })
        .assign(ENGINE, h.command(), h.args(change, { meta_data_id: listener ? 0 : 1 })),
    );
    expect(stepsOf(data)).toContain(`verify:${one.verify}`);
    if (one.verify === 'failed') {
      expect([data.status, data.reason_code]).toEqual(['rolled_back', 'verify_failed']);
      // The old settings are back: two saves on, the same content.
      const expected = structuredClone(before);
      expected.channel.revision += 2;
      expect(comparable(h.held())).toEqual(comparable(expected));
    } else {
      expect(data).toMatchObject({ status: 'assigned', reason_code: null, check: 'not_probed' });
      expect(h.held().channel.revision).toBe(before.channel.revision + 1);
    }
    expect(h.stateOf()).toBe('STARTED');
    if (one.readings !== undefined) expect(traffic.readings()).toBe(one.readings);
    else expect(traffic.readings()).toBeGreaterThan(2);
  });
});

describe('an assignment that is put back', () => {
  /** The channel is as it was: the definition (two revisions on), the state, the listener. */
  const expectBack = (
    h: Awaited<ReturnType<typeof harness>>,
    before: DefinitionJson,
    revision = 7,
  ) => {
    const expected = structuredClone(before);
    expected.channel.revision = revision;
    expect(comparable(h.held())).toEqual(comparable(expected));
    expect(h.stateOf()).toBe('STARTED');
    expect(h.presented.get(CH)).toBe(printOf(old.cert));
  };

  it('the listener still presents the old certificate after the redeploy: rolled back, the old one is presented', async () => {
    const h = await harness();
    const before = h.held();
    h.flags.stuck = true;
    const args = h.args({ server_certificate: ref('new-one', fresh) });
    const outcome = await h.installer().assign(ENGINE, h.command(), args);
    expect(outcome.status).toBe('failed');
    const data = answerOf(outcome);
    expect([data.status, data.reason_code]).toEqual(['rolled_back', 'verify_failed']);
    expect(data.presented_after).toBe(printOf(old.cert));
    expect(stepsOf(data).slice(-2)).toEqual(['verify:failed', 'rollback:ok']);
    expectBack(h, before);
    expect(h.definitionPuts()).toHaveLength(2);
    expect(h.controls()).toEqual([`${CH}/_deploy`, `${CH}/_deploy`]);
    expect(h.holdOf(args.assignment_id)).toBe(false);
    expectNoLeak(h, [outcome]);
  });

  it('the channel does not deploy with the new settings: rolled back and deployed again', async () => {
    const h = await harness();
    const before = h.held();
    h.fake.onDefinitionPut = (id, n) => {
      if (n === 1) h.fake.failingControls.add(`deploy:${id}`);
      else h.fake.failingControls.delete(`deploy:${id}`);
    };
    const outcome = await h
      .installer()
      .assign(ENGINE, h.command(), h.args({ server_certificate: ref('new-one', fresh) }));
    const data = answerOf(outcome);
    expect([data.status, data.reason_code]).toEqual(['rolled_back', 'redeploy_failed']);
    expectBack(h, before);
  });

  it('the PUT has no answer and was taken: the old definition is put back', async () => {
    const h = await harness();
    const before = h.held();
    h.faultAt(1, 'drop_after');
    const outcome = await h
      .installer()
      .assign(ENGINE, h.command(), h.args({ server_certificate: ref('new-one', fresh) }));
    const data = answerOf(outcome);
    expect([data.status, data.reason_code]).toEqual(['rolled_back', 'write_failed']);
    expectBack(h, before);
    // Never deployed with the new settings, so nothing is redeployed.
    expect(h.controls()).toEqual([]);
  });

  it('the PUT has no answer and was not taken: nothing is put back, and the answer is the same', async () => {
    const h = await harness();
    const before = h.held();
    h.faultAt(1, 'drop_before');
    const outcome = await h
      .installer()
      .assign(ENGINE, h.command(), h.args({ server_certificate: ref('new-one', fresh) }));
    const data = answerOf(outcome);
    expect([data.status, data.reason_code]).toEqual(['rolled_back', 'write_failed']);
    expectBack(h, before, 5);
    expect(h.definitionPuts()).toHaveLength(1);
    expect(h.controls()).toEqual([]);
  });

  it('the stored time is gone at the roll back: rollback_failed, never “changed by somebody else” (M35)', async () => {
    const h = await harness();
    h.flags.stuck = true;
    h.fake.onDefinitionPut = (id, n) => {
      if (n !== 1) return;
      const held = h.fake.definitions.get(id) as DefinitionJson;
      held.channel.exportData = { metadata: { enabled: true } };
    };
    const args = h.args({ server_certificate: ref('new-one', fresh) });
    const data = answerOf(await h.installer().assign(ENGINE, h.command(), args));
    expect([data.status, data.reason_code]).toEqual(['rollback_failed', 'rollback_failed']);
    expect(h.definitionPuts()).toHaveLength(2);
  });

  it('somebody saves the channel after the PUT: their work is not overwritten, the copy is held', async () => {
    const h = await harness();
    h.fake.onDefinitionPut = (id, n) => {
      if (n !== 1) return;
      const theirs = h.fake.definitions.get(id) as DefinitionJson;
      theirs.channel.description = 'made-up edit of somebody else';
      theirs.channel.revision += 1;
    };
    const args = h.args({ server_certificate: ref('new-one', fresh) });
    const outcome = await h.installer().assign(ENGINE, h.command(), args);
    expect(outcome.status).toBe('failed');
    const data = answerOf(outcome);
    expect([data.status, data.reason_code]).toEqual([
      'rollback_failed',
      'channel_changed_by_other',
    ]);
    expect(h.definitionPuts()).toHaveLength(1);
    expect(h.held().channel.description).toBe('made-up edit of somebody else');
    expect(h.held().channel.revision).toBe(7);
    expect(h.controls()).toEqual([]);
    expect(h.holdOf(args.assignment_id)).toBe(true);
    expect(JSON.stringify([h.logs, outcome])).not.toContain('made-up edit');
  });

  it.each([
    ['after the PUT', (j: InstallJournal) => j.step === 'readback', false],
    [
      'during the redeploy',
      (j: InstallJournal) => j.step === 'redeploy' && j.channels[0]?.redeploy_begun === true,
      false,
    ],
    ['during the roll back', (j: InstallJournal) => j.step === 'rollback', true],
  ] as const)(
    'the gateway restarts %s: the next start puts the old settings back',
    async (_name, match, stuck) => {
      const h = await harness();
      const before = h.held();
      h.flags.stuck = stuck;
      const dying = h.dyingAt(match);
      const command = h.command();
      const args = h.args({ server_certificate: ref('new-one', fresh) });
      void h.installer(dying.wrap).assign(ENGINE, command, args);
      await dying.reached;
      expect(h.held().channel.revision).toBe(6);
      h.flags.stuck = false;
      // A new process: it finds the journal before it takes any command for the engine.
      const next = h.installer();
      expect(next.busy(ENGINE)).toBe('unfinished');
      expect(next.blocksEngine(ENGINE)).toBe(true);
      expect((await next.assign(ENGINE, h.command(), args)).status).toBe('refused');
      let found = await next.recover(ENGINE);
      for (let tries = 0; found === 'retry' && tries < 50; tries += 1)
        found = await next.recover(ENGINE);
      if (found === undefined || found === 'blocked' || found === 'retry')
        throw new Error('no answer');
      expect(found.commandId).toBe(command.id);
      const data = answerOf(found.outcome);
      expect([data.status, data.reason_code]).toEqual(['rolled_back', 'interrupted']);
      expectBack(h, before);
      expect(next.settle(ENGINE, command.id)).toBe(true);
      expect(await h.journals.read(ENGINE)).toBe('missing');
      expectNoLeak(h, [found.outcome]);
    },
  );
});

// Seen live on 31 Dec 2026 with a renewal (Mirth 4.5.2): a deploy that failed left the channel
// UNDEPLOYED, and the roll back passed it over.
describe('a deploy that fails leaves the channel undeployed', () => {
  type H = Awaited<ReturnType<typeof harness>>;
  const deploys = (h: H) => h.controls().filter((one) => one === `${CH}/_deploy`).length;
  const start = (h: H, wrap?: (real: InstallJournals) => InstallJournals) =>
    h
      .installer(wrap)
      .assign(ENGINE, h.command(), h.args({ server_certificate: ref('new-one', fresh) }));
  /** The old settings are held again: the same content, two saves on. */
  const expectOldSettings = (h: H, before: DefinitionJson) => {
    const expected = structuredClone(before);
    expected.channel.revision += 2;
    expect(comparable(h.held())).toEqual(comparable(expected));
  };
  const edit = (h: H) => {
    const theirs = h.fake.definitions.get(CH) as DefinitionJson;
    theirs.channel.description = 'made-up edit of somebody else';
    theirs.channel.revision += 1;
  };
  const older = (journal: InstallJournal): InstallJournal => ({
    ...journal,
    channels: journal.channels.map(({ channel_id, state, redeploy_begun }) => ({
      channel_id,
      state,
      redeploy_begun,
    })),
  });

  it.each([
    [1, 'STARTED', 'rolled_back', 'redeploy_failed', 'STARTED'],
    [1, 'PAUSED', 'rolled_back', 'redeploy_failed', 'PAUSED'],
    [1, 'STOPPED', 'rolled_back', 'redeploy_failed', 'STOPPED'],
    [2, 'STARTED', 'rollback_failed', 'rollback_failed', 'UNDEPLOYED'],
  ] as const)(
    'it fails %i time(s), the channel was %s: %s, %s, and it is %s',
    async (times, state, status, code, after) => {
      const h = await harness({ channel: { state } });
      const before = h.held();
      h.fake.failingDeploys.set(CH, times);
      const data = answerOf(await start(h));
      expect([data.status, data.reason_code, h.stateOf()]).toEqual([status, code, after]);
      expectOldSettings(h, before);
      expect(deploys(h)).toBe(2);
      if (after === 'STARTED') expect(h.presented.get(CH)).toBe(printOf(old.cert));
    },
  );

  it.each<[string, string, (h: H) => void]>([
    [
      'the channel, before the roll back',
      'channel_changed_by_other',
      (h) => {
        h.fake.fault = (_method, p) => {
          if (p === `/api/channels/${CH}/_deploy`) edit(h);
          return undefined;
        };
      },
    ],
    [
      'the channel, right before the new deploy',
      'channel_changed_by_other',
      (h) => {
        let reads = 0;
        // After the PUT of the roll back: its own read back, then the read before the deploy.
        h.fake.onDefinitionGet = () => {
          if (h.definitionPuts().length === 2 && ++reads === 2) edit(h);
        };
      },
    ],
    [
      'a code template it uses',
      'changes_not_deployed',
      (h) => {
        h.fake.onDefinitionPut = (_id, n) => {
          if (n === 2) h.fake.templateCode = 'made-up edit';
        };
      },
    ],
  ])('somebody saved in between (%s): not deployed, %s', async (_name, code, arrange) => {
    const h = await harness();
    h.fake.failingDeploys.set(CH, 1);
    arrange(h);
    const data = answerOf(await start(h));
    expect([data.status, data.reason_code]).toEqual(['rollback_failed', code]);
    expect(h.stateOf()).toBe('UNDEPLOYED');
    expect(deploys(h)).toBe(1);
  });

  it.each([
    ['rolled back at the next start', false],
    ['an older gateway’s journal: not deployed, rollback_failed', true],
  ])('the gateway stops after the failed deploy: %s', async (_name, isOld) => {
    const h = await harness();
    const before = h.held();
    h.fake.failingDeploys.set(CH, 1);
    const dying = h.dyingAt((journal) => journal.step === 'rollback');
    void start(h, (real) =>
      dying.wrap({
        list: () => real.list(),
        read: (id: string) => real.read(id),
        remove: (id: string) => real.remove(id),
        write: (journal: InstallJournal) => real.write(isOld ? older(journal) : journal),
      } as unknown as InstallJournals),
    );
    await dying.reached;
    expect(h.stateOf()).toBe('UNDEPLOYED');
    const found = await h.installer().recover(ENGINE);
    if (found === undefined || typeof found === 'string') throw new Error(String(found));
    const data = answerOf(found.outcome);
    expect([data.status, data.reason_code, h.stateOf()]).toEqual(
      isOld
        ? ['rollback_failed', 'changes_not_deployed', 'UNDEPLOYED']
        : ['rolled_back', 'interrupted', 'STARTED'],
    );
    expectOldSettings(h, before);
    expect(deploys(h)).toBe(isOld ? 1 : 2);
  });

  it('a channel somebody undeployed before its redeploy is left alone, and never “as before”', async () => {
    const h = await harness();
    h.fake.onDefinitionPut = (_id, n) => {
      if (n === 1) (h.fake.channels[0] as PluginChannel).deployed = false;
    };
    const data = answerOf(await start(h));
    expect([data.status, data.reason_code]).toEqual(['rollback_failed', 'rollback_failed']);
    expect([h.stateOf(), deploys(h)]).toEqual(['UNDEPLOYED', 0]);
  });
});

describe('an assignment that is refused before anything is written', () => {
  const refusedWith = async (
    h: Awaited<ReturnType<typeof harness>>,
    args: CertAssignArgs,
    code: string,
  ) => {
    const before = h.held();
    const installer = h.installer();
    const command = h.command();
    const outcome = await installer.assign(ENGINE, command, args);
    expect(outcome.status).toBe('failed');
    const data = answerOf(outcome);
    expect([data.status, data.reason_code]).toEqual(['failed', code]);
    expect(h.definitionPuts()).toHaveLength(0);
    expect(h.controls()).toEqual([]);
    expect(h.held()).toEqual(before);
    expect(await h.journals.read(ENGINE)).toBe('missing');
    expect(installer.settle(ENGINE, command.id)).toBe(true);
    expect(installer.busy(ENGINE)).toBeUndefined();
    return data;
  };

  it('the revision moves before the PUT: nothing is sent', async () => {
    const h = await harness();
    const args = h.args({ server_certificate: ref('new-one', fresh) });
    // The third read is the update's own, right before its PUT.
    h.fake.onDefinitionGet = (id, n) => {
      if (n !== 3) return;
      const theirs = h.fake.definitions.get(id) as DefinitionJson;
      theirs.channel.description = 'made-up edit of somebody else';
      theirs.channel.revision += 1;
    };
    const installer = h.installer();
    const outcome = await installer.assign(ENGINE, h.command(), args);
    const data = answerOf(outcome);
    expect([data.status, data.reason_code]).toEqual(['failed', 'revision_moved']);
    expect(h.definitionPuts()).toHaveLength(0);
    expect(h.held().channel.description).toBe('made-up edit of somebody else');
    expect(await h.journals.read(ENGINE)).toBe('missing');
  });

  it('a save that lands right after the update’s own read is refused by the engine', async () => {
    const h = await harness();
    const args = h.args({ server_certificate: ref('new-one', fresh) });
    let theirs: DefinitionJson | undefined;
    h.fake.onDefinitionGet = (id, n) => {
      if (n !== 3) return;
      // Once this answer is out, before the PUT: a real save, with its time.
      const answered = h.fake.definitions.get(id) as DefinitionJson;
      queueMicrotask(() => {
        theirs = structuredClone(answered);
        theirs.channel.description = 'made-up edit of somebody else';
        theirs.channel.revision += 1;
        theirs.channel.exportData = {
          metadata: { enabled: true, lastModified: { time: Date.now(), timezone: 'UTC' } },
        };
        h.fake.definitions.set(id, theirs);
      });
    };
    const outcome = await h.installer().assign(ENGINE, h.command(), args);
    const data = answerOf(outcome);
    expect([data.status, data.reason_code]).toEqual(['failed', 'revision_moved']);
    expect(h.definitionPuts()).toHaveLength(1);
    expect(theirs).toBeDefined();
    expect(h.held()).toEqual(theirs);
    expect(h.controls()).toEqual([]);
  });

  it('a channel with no stored time: the engine refuses, the reason is the true one (M35)', async () => {
    const h = await harness();
    const channel = h.fake.definitions.get(CH) as DefinitionJson;
    channel.channel.exportData = { metadata: { enabled: true } };
    const before = h.held();
    const args = h.args({ server_certificate: ref('new-one', fresh) });
    const outcome = await h.installer().assign(ENGINE, h.command(), args);
    const data = answerOf(outcome);
    expect([data.status, data.reason_code]).toEqual(['failed', 'change_time_missing']);
    expect(stepsOf(data)).toEqual([
      'precheck:ok',
      'backup:ok',
      'reread:ok',
      'build:ok',
      'write:failed',
    ]);
    expect(h.definitionPuts()).toHaveLength(1);
    expect(h.held()).toEqual(before);
    expect(h.controls()).toEqual([]);
    expect(await h.journals.read(ENGINE)).toBe('missing');
  });

  it('an alias holds another certificate at the second read: nothing is sent', async () => {
    const h = await harness();
    const args = h.args({ server_certificate: ref('new-one', fresh) });
    h.fake.onDefinitionGet = (_id, n) => {
      if (n !== 2) return;
      const entry = h.fake.stores.local.find((one) => one.alias === 'new-one');
      if (entry !== undefined) entry.certificate = third.cert.trimEnd();
    };
    const data = await refusedWith(h, args, 'store_changed');
    expect(stepsOf(data)).toEqual(['precheck:ok', 'backup:ok', 'reread:failed']);
  });

  it('saved changes that are not deployed refuse (D-158)', async () => {
    const h = await harness({ channel: { delta: 1 } });
    await refusedWith(
      h,
      h.args({ server_certificate: ref('new-one', fresh) }),
      'changes_not_deployed',
    );
  });

  it('a channel a redeploy would start refuses (D-139)', async () => {
    const h = await harness({ channel: { state: 'STOPPED', initialState: 'STARTED' } });
    await refusedWith(
      h,
      h.args({ server_certificate: ref('new-one', fresh) }),
      'channel_would_start',
    );
  });

  it('no plugin that answers, and settings of a form this version does not know', async () => {
    const h = await harness();
    h.fake.pluginVersion = undefined;
    await refusedWith(h, h.args({ server_certificate: ref('new-one', fresh) }), 'plugin_missing');
    const older = await harness({
      source: block({ serverCertificateAlias: 'old-one', madeUpOlderField: 'x' }),
    });
    await refusedWith(
      older,
      older.args({ server_certificate: ref('new-one', fresh) }),
      'tls_settings_unknown',
    );
  });

  it('a connector the plugin does not support, one that is not there, and the wrong side', async () => {
    const h = await harness();
    const server = { server_certificate: ref('new-one', fresh) };
    await refusedWith(h, h.args(server, { meta_data_id: 2 }), 'connector_not_supported');
    await refusedWith(h, h.args(server, { meta_data_id: 9 }), 'connector_not_found');
    await refusedWith(h, h.args({ client_certificate: ref('new-one', fresh) }), 'wrong_side');
    await refusedWith(h, h.args(server, { meta_data_id: 1 }), 'wrong_side');
  });

  it('the certificates, the revision and the settings the person saw', async () => {
    const h = await harness();
    const server = { server_certificate: ref('new-one', fresh) };
    await refusedWith(
      h,
      h.args({ server_certificate: ref('absent', fresh) }),
      'certificate_not_found',
    );
    await refusedWith(
      h,
      h.args({ server_certificate: ref('new-one', third) }),
      'fingerprint_mismatch',
    );
    // A trusted certificate has no key: it cannot be presented.
    await refusedWith(
      h,
      h.args({ server_certificate: ref('partner', o1) }),
      'certificate_not_found',
    );
    await refusedWith(h, h.args(server, { expected_revision: 4 }), 'channel_changed');
    await refusedWith(h, h.args(server, { settings_digest: 'b'.repeat(64) }), 'channel_changed');
    await refusedWith(h, h.args({ server_certificate: ref('old-one', old) }), 'nothing_to_change');
    // The rules of the checks are M16's: a self-signed certificate at hard fail, and checks
    // off without the pin.
    const sender = { meta_data_id: 1 };
    await refusedWith(
      h,
      h.args({ trusted_certificates: [ref('partner', o1)] }, sender),
      'self_signed_needs_checks_off',
    );
    await refusedWith(
      h,
      h.args(
        {
          trusted_certificates: [ref('partner', o1)],
          trust_system_certificates: true,
          revocation_checks_off: true,
        },
        sender,
      ),
      'checks_needed',
    );
  });

  it('too little time left, and other certificate work on the engine', async () => {
    const h = await harness();
    const args = h.args({ server_certificate: ref('new-one', fresh) });
    const installer = h.installer();
    const late = h.command(14 * MINUTE);
    const outcome = await installer.assign(ENGINE, late, args);
    expect(answerOf(outcome).reason_code).toBe('time_short');
    expect(h.definitionPuts()).toHaveLength(0);
    // While that command is not settled the engine is taken; so it is by an unfinished
    // install, roll back or creation (their journal).
    expect(await installer.assign(ENGINE, h.command(), args)).toEqual({
      status: 'refused',
      reason: 'renewal_running',
    });
    installer.settle(ENGINE, late.id);
    await h.journals.write({
      engine_id: ENGINE,
      renewal_id: randomUUID(),
      command_id: randomUUID(),
      kind: 'install',
      alias: 'old-one',
      old_fingerprint: printOf(old.cert),
      new_fingerprint: printOf(fresh.cert),
      step: 'started',
      trusted_changed: false,
      channels: [],
      started_at: Date.now(),
    });
    expect(await h.installer().assign(ENGINE, h.command(), args)).toEqual({
      status: 'refused',
      reason: 'renewal_running',
    });
    expect(h.definitionPuts()).toHaveLength(0);
  });
});

describe('the checks of the command, before anything is read', () => {
  it('a person’s only, strict arguments, controls on, nothing else open', async () => {
    const h = await harness();
    const installer = h.installer();
    let updating = false;
    const runner = new RenewalRunner({
      session: () => undefined,
      store: new RenewalStore({
        state: new StateDir(h.dir),
        orgId: ORG,
        gatewayId: GATEWAY,
        sealingPublicKey: '',
        sealingPrivateKey: () => new Uint8Array(),
        now: () => Date.now(),
      }),
      now: () => Date.now(),
      log: { info: () => undefined, warn: () => undefined, error: () => undefined },
      installer,
      updateOpen: () => updating,
    });
    const engine = { engine_id: ENGINE, controls_enabled: true } as EngineConfig;
    const args = h.args({ server_certificate: ref('new-one', fresh) }) as unknown as Record<
      string,
      unknown
    >;
    const check = (over: Record<string, unknown> = {}, issuer?: 'agent' | 'system', at = engine) =>
      runner.check(CERT_ASSIGN_TOOL, { ...args, ...over }, issuer, at);
    expect(check()).toBeUndefined();
    expect(check({}, 'agent')).toBe('tool_not_allowed');
    expect(check({}, 'system')).toBe('tool_not_allowed');
    // Never a definition, a PEM body or a key: the schema has no field for one.
    expect(check({ definition: '{}' })).toBe('bad_args');
    expect(
      check({ change: { server_certificate: { alias: 'a', fingerprint: 'A'.repeat(64) } } }),
    ).toBe('bad_args');
    expect(check({ change: {} })).toBe('bad_args');
    expect(check({ change: { trust_system_certificates: true } })).toBe('bad_args');
    expect(check({}, undefined, { ...engine, controls_enabled: false })).toBe('controls_disabled');
    updating = true;
    expect(check()).toBe('update_running');
    updating = false;
    const running = h.command(14 * MINUTE);
    await installer.assign(ENGINE, running, args as unknown as CertAssignArgs);
    expect(check()).toBe('renewal_running');
    expect(h.fake.requests.filter((one) => one.method !== 'GET')).toEqual([]);
  });
});

// M35 F2a, fix round 1 (b): a fix job that paused a sender's channel itself says so in the
// assignment's arguments. For that command alone a paused channel that deploys started is
// accepted; every other caller is refused as before.
describe('certificate.assign of a channel a fix job paused (paused_by_fix_job)', () => {
  const paused = { state: 'PAUSED', initialState: 'STARTED' } as const;
  const change = (): CertAssignChange => ({
    server_certificate: { alias: 'new-one', fingerprint: printOf(fresh.cert) },
  });
  const run = (h: Awaited<ReturnType<typeof harness>>, over: Partial<CertAssignArgs> = {}) =>
    h.installer().assign(ENGINE, h.command(), h.args(change(), over));

  it('without the argument a paused channel that deploys started is refused as before, and nothing is sent', async () => {
    const h = await harness({ channel: paused });
    const answer = await run(h);
    expect(answer).toMatchObject({ status: 'failed', reason: 'channel_would_start' });
    expect((answer.data as Json)['status']).toBe('failed');
    expect(h.definitionPuts()).toEqual([]);
    expect(h.controls()).toEqual([]);
    expect(h.stateOf()).toBe('PAUSED');
  });

  it('with it the assignment runs; the redeploy starts the channel and it is left running', async () => {
    const h = await harness({ channel: paused });
    const answer = await run(h, { paused_by_fix_job: true });
    expect(answer.status).toBe('ok');
    expect(CertAssignAnswerSchema.parse(answer.data)).toMatchObject({ status: 'assigned' });
    expect((answer.data as Json)['left']).toBeUndefined();
    expect(h.stateOf()).toBe('STARTED');
    expect(h.controls().filter((one) => one.endsWith('_pause'))).toEqual([]);
    expect(h.journaled.some((one) => one.assign?.paused_by_job === true)).toBe(true);
  });

  it('it lifts nothing else: a stopped channel that deploys started, and a paused one that deploys stopped, are refused', async () => {
    for (const channel of [
      { state: 'STOPPED', initialState: 'STARTED' },
      { state: 'PAUSED', initialState: 'STOPPED' },
    ] as const) {
      const h = await harness({ channel });
      const answer = await run(h, { paused_by_fix_job: true });
      expect(answer).toMatchObject({ status: 'failed', reason: 'channel_would_start' });
      expect(h.definitionPuts()).toEqual([]);
      expect(h.controls()).toEqual([]);
    }
  });

  it('a channel that runs is assigned as always, with or without it', async () => {
    const h = await harness();
    const answer = await run(h, { paused_by_fix_job: true });
    expect(CertAssignAnswerSchema.parse(answer.data)).toMatchObject({ status: 'assigned' });
    expect(h.journaled.every((one) => one.assign?.paused_by_job === undefined)).toBe(true);
    expect(h.stateOf()).toBe('STARTED');
  });

  it('a failed check after the redeploy: the definition is put back, the channel is paused and NOT redeployed, and the answer says how it was left', async () => {
    const h = await harness({ channel: paused });
    // Equal apart from the engine's own marks of a save (its revision and save time).
    const plain = (value: DefinitionJson): DefinitionJson => {
      const copy = comparable(value);
      copy.channel.revision = 0;
      return copy;
    };
    const before = plain(h.held());
    const present = h.fake.onDeploy;
    h.fake.onDeploy = (channel) => {
      present?.(channel);
      // The connector reports an error once it runs the new settings.
      // It keeps counting, so the watch sees it whenever it took its first reading.
      timers.push(
        setInterval(() => {
          for (const one of channel.connectors) one.error += 1;
        }, 3),
      );
    };
    const timers: NodeJS.Timeout[] = [];
    const answer = await run(h, { paused_by_fix_job: true }).finally(() =>
      timers.forEach((one) => clearInterval(one)),
    );
    expect(answer.status).toBe('failed');
    expect(CertAssignAnswerSchema.parse(answer.data)).toMatchObject({
      status: 'rolled_back',
      left: 'paused',
    });
    expect(plain(h.held())).toEqual(before);
    expect(h.stateOf()).toBe('PAUSED');
    // One deploy (the forward one) and never a second: the old settings are not live.
    expect(h.controls().filter((one) => one.endsWith('_deploy'))).toHaveLength(1);
    expect(h.controls().at(-1)).toMatch(/_pause$/);
  });
});

// M35 F2a, fix round 1 (d): `certificate.listener_handshake`.
describe('certificate.listener_handshake: one handshake now with one listener', () => {
  it('answers the outcome and the leaf fingerprint, no certificate, and sends the engine nothing but reads', async () => {
    const h = await harness();
    const answer = await h.installer().handshake(ENGINE, { channel_id: CH, meta_data_id: 0 });
    expect(answer.status).toBe('ok');
    expect(answer.data).toEqual({
      outcome: 'ok',
      leaf_fingerprint_sha256: printOf(old.cert),
      attempts: 1,
    });
    expect(JSON.stringify(answer)).not.toContain('BEGIN');
    expect(h.fake.requests.filter((one) => one.method !== 'GET')).toEqual([]);
    expect(h.journaled).toEqual([]);
  });

  it('a listener that is still starting is asked again within the command; a plain one answers no_tls', async () => {
    const h = await harness();
    h.handshakes.push({ outcome: 'refused', leaf: null }, { outcome: 'refused', leaf: null });
    const answer = await h.installer().handshake(ENGINE, { channel_id: CH, meta_data_id: 0 });
    expect(answer.data).toMatchObject({ outcome: 'ok', attempts: 3 });
    const plain = await harness({ source: null });
    const none = await plain.installer().handshake(ENGINE, { channel_id: CH, meta_data_id: 0 });
    expect(none.data).toEqual({ outcome: 'no_tls', leaf_fingerprint_sha256: null, attempts: 1 });
  });

  // Third gate run of M35: the probe itself breaks. Nobody knows what the listener did.
  it('a probe that throws answers a code that does not prove "no handshake was made", and no outcome', async () => {
    const h = await harness();
    h.flags.probeThrows = true;
    const answer = await h.installer().handshake(ENGINE, { channel_id: CH, meta_data_id: 0 });
    expect(answer).toEqual({ status: 'failed', reason: 'probe_failed' });
    expect(FIX_ANSWERS_NO_HANDSHAKE).not.toContain('probe_failed');
    expect(FIX_ANSWERS_NO_HANDSHAKE).toContain('probe_off');
  });

  it('a listener that never takes the connection ends with that outcome; a sender and a switched-off probe are refused with their own code', async () => {
    const h = await harness();
    for (let n = 0; n < 400; n += 1) h.handshakes.push({ outcome: 'refused', leaf: null });
    const answer = await h.installer().handshake(ENGINE, { channel_id: CH, meta_data_id: 0 });
    expect(answer.status).toBe('ok');
    expect((answer.data as Json)['outcome']).toBe('refused');
    expect(
      await h.installer().handshake(ENGINE, { channel_id: CH, meta_data_id: 1 }),
    ).toMatchObject({ status: 'failed', reason: 'not_a_listener' });
    h.flags.probe = false;
    expect(
      await h.installer().handshake(ENGINE, { channel_id: CH, meta_data_id: 0 }),
    ).toMatchObject({ status: 'failed', reason: 'probe_off' });
  });
});
