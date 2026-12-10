import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { fromBase64Url, sealCredentials } from '@fivo/protocol';
import { generateSigningKeyPair } from '@fivo/protocol/signing';
import { FakeEngine } from '../../../packages/engine-connector/test/helpers/fake-engine';
import { runCli, supportBundle } from '../src/cli';
import { Gateway } from '../src/gateway';
import { backoffDelay } from '../src/link';
import { fileLogger } from '../src/log';
import { DiskQueue } from '../src/queue';
import { FILES, StateDir } from '../src/state';
import { FakeHub } from './helpers/fake-hub';

const A = '11111111-2222-4333-8444-555555555555';
const B = '99999999-2222-4333-8444-555555555555';
const NAMES = { [A]: 'Made-up Clinic Alpha Inbound', [B]: 'Made-up Clinic Beta Outbound' };
const timing = { backoffMinMs: 20, backoffMaxMs: 80, heartbeatMs: 150, repollMs: 40 };

let hub: FakeHub;
let engine: FakeEngine;
let gateway: Gateway | undefined;
let state: StateDir;
let out: string[];
const folders: string[] = [];

function tempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-gw-test-'));
  folders.push(dir);
  return dir;
}
const env = (): NodeJS.ProcessEnv => ({
  FIVO_GATEWAY_STATE: state.dir,
  FIVO_GATEWAY_STATUS_PORT: String(gateway?.statusPort ?? 1),
});
const cli = (...args: string[]): Promise<number> =>
  runCli(args, { env: env(), out: (l) => out.push(l) });
const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));
async function until(check: () => boolean, ms = 5000): Promise<void> {
  const end = Date.now() + ms;
  while (!check()) {
    if (Date.now() > end) throw new Error('condition not reached in time');
    await sleep(10);
  }
}

/** Starts the fakes and enrolls a gateway through the CLI. */
async function enrolled(): Promise<void> {
  hub = await FakeHub.start();
  engine = await FakeEngine.start(NAMES);
  state = new StateDir(tempDir());
  out = [];
  const ca = path.join(tempDir(), 'hub-ca.pem');
  fs.writeFileSync(ca, hub.caPem);
  expect(await cli('enroll', 'made-up-enrollment-token-0001', '--url', hub.url, '--ca', ca)).toBe(
    0,
  );
}

async function engineConfig(engineId: string, overrides: Record<string, unknown> = {}) {
  const binding = { orgId: hub.orgId, gatewayId: hub.gatewayId, engineId };
  const login = { username: engine.user, password: engine.password };
  return {
    engine_id: engineId,
    base_url: engine.url,
    fingerprint: engine.fingerprint,
    server_id: engine.serverId,
    credentials: await sealCredentials(fromBase64Url(hub.sealingPublicKey), binding, login),
    ...overrides,
  };
}

function startGateway(): Promise<void> {
  gateway = new Gateway({ state, version: 'test', log: fileLogger(state), statusPort: 0, timing });
  return gateway.start();
}

/** Enrolled, connected, with eng-1 (controls on) and eng-2 (controls off, the default). */
async function running(): Promise<void> {
  await enrolled();
  hub.setConfig([
    await engineConfig('eng-1', { controls_enabled: true }),
    await engineConfig('eng-2'),
  ]);
  await startGateway();
  await hub.waitFor('snapshot', (s) => s.engine_id === 'eng-1' && s.channels !== null);
  await hub.waitFor('snapshot', (s) => s.engine_id === 'eng-2' && s.channels !== null);
}

const controls = (): number =>
  engine.requests.filter((r) => r.method === 'POST' && r.path.startsWith('/api/channels/')).length;

afterEach(async () => {
  await gateway?.stop();
  gateway = undefined;
  await hub.close();
  await engine.close();
  for (const dir of folders.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

describe('enrollment', () => {
  it('enroll: makes its keys, sends only the CSR and public keys, stores certificate and pinned command key', async () => {
    await enrolled();
    const request = JSON.parse(hub.enrollBodies[0] ?? '{}') as Record<string, string>;
    expect(Object.keys(request).sort()).toEqual(['csr', 'sealing_public_key', 'token']);
    expect(request.csr).toContain('BEGIN CERTIFICATE REQUEST');
    expect(hub.enrollBodies.join()).not.toContain('PRIVATE KEY');
    const identity = state.identity();
    expect(identity).toMatchObject({ gateway_id: 'gw-1', org_id: 'org-1', hub_url: hub.url });
    expect(identity?.command_public_key).toHaveLength(43);
    expect(state.read(FILES.tlsKey)).toContain('BEGIN PRIVATE KEY');
    expect(state.read(FILES.sealingKey)).toContain('BEGIN PRIVATE KEY');
    expect(state.certificate()?.subject).toContain('gw-1');
    expect(state.certificate()?.subjectAltName).toContain('urn:fivo:org:org-1:gateway:gw-1');
    if (process.platform !== 'win32') {
      for (const file of [FILES.tlsKey, FILES.sealingKey]) {
        expect(fs.statSync(state.path(file)).mode & 0o777).toBe(0o600);
      }
    }
    // The token is single use, and an enrolled gateway does not enroll again.
    await expect(cli('enroll', 'made-up-enrollment-token-0001', '--url', hub.url)).rejects.toThrow(
      /already/,
    );
    expect(await cli('enroll', '--url', hub.url)).toBe(2);
  });
});

describe('link', () => {
  it('connect and proof: signs the hub nonce with the certificate key, then gets the signed config', async () => {
    await running();
    expect(hub.proofs).toBe(1);
    expect(hub.failedProofs).toBe(0);
    expect(hub.sessionKinds).toEqual(['websocket']);
    expect(gateway?.status()).toMatchObject({
      link: { state: 'up', transport: 'websocket' },
      config_seq: 1,
    });
    expect(JSON.parse(state.read(FILES.config) ?? '{}')).toHaveProperty('sig');
  });

  it('proof fails for a gateway whose key is not the one in its certificate', async () => {
    await enrolled();
    const other = new StateDir(tempDir());
    const { generateKeyPairSync } = await import('node:crypto');
    const key = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey;
    for (const file of Object.values(FILES)) {
      const text = state.read(file);
      if (text !== undefined) other.write(file, text);
    }
    // The real certificate over TLS is not possible without its key, so only the proof is forged:
    const tls = state.tls();
    gateway = new Gateway({ state: other, version: 'test', log: fileLogger(other), timing });
    Object.defineProperty(other, 'tls', {
      value: () => {
        // First call (the TLS handshake) gets the real key, later calls (the proof) the wrong one.
        const real = other.read('calls') === undefined;
        other.write('calls', 'x');
        return real
          ? tls
          : { ...tls, key: key.export({ type: 'pkcs8', format: 'pem' }).toString() };
      },
    });
    await gateway.start();
    await until(() => hub.failedProofs > 0);
    expect(hub.proofs).toBe(0);
  });

  it('snapshot then deltas: a full snapshot on connect, then only the changed channel, two bulk calls per poll', async () => {
    await running();
    const snapshot = await hub.waitFor('snapshot', (s) => s.engine_id === 'eng-1');
    expect(snapshot.channels?.map((c) => c.channel_id).sort()).toEqual([A, B]);
    expect(snapshot.channels?.find((c) => c.channel_id === A)).toMatchObject({
      name: NAMES[A],
      state: 'STARTED',
      received: 0,
    });
    expect(snapshot.engine).toMatchObject({ reachable: true, code: 'ok', version: '4.5.2' });

    const before = engine.requests.length;
    await gateway?.poller.poll('eng-1');
    expect(engine.requests.slice(before).map((r) => r.path)).toEqual([
      '/api/channels/statuses',
      '/api/channels/statistics',
    ]);
    expect(hub.received.filter((e) => e.type === 'delta')).toHaveLength(0);

    const channel = engine.channels.get(B);
    if (channel) channel.received = 7;
    await gateway?.poller.poll('eng-1');
    const delta = await hub.waitFor('delta', (d) => d.engine_id === 'eng-1');
    expect(delta.changed.map((c) => [c.channel_id, c.received])).toEqual([[B, 7]]);
    expect(delta.removed).toEqual([]);
    expect(delta.seq).toBeGreaterThan(snapshot.seq);

    engine.channels.delete(A);
    await gateway?.poller.poll('eng-1');
    expect((await hub.waitFor('delta', (d) => d.removed.length > 0)).removed).toEqual([A]);

    // The hub can ask for a full snapshot again.
    const from = hub.received.length;
    hub.send('error', { code: 'sequence_gap', message: 'resend', engine_id: 'eng-1' });
    expect(
      (await hub.waitFor('snapshot', () => true, from)).channels?.map((c) => c.channel_id),
    ).toEqual([B]);
  });

  it('network drop and reconnect: changes and a command result wait on disk, then the queue is drained', async () => {
    await running();
    hub.setOffline(true);
    await until(() => gateway?.link.state !== 'up');
    const channel = engine.channels.get(A);
    if (channel) channel.received = 1;
    await gateway?.poller.poll('eng-1');
    if (channel) channel.received = 2;
    await gateway?.poller.poll('eng-1');
    gateway?.queue.putResult({
      v: 1,
      type: 'result',
      id: 'made-up-result',
      ts: 1,
      payload: { command_id: 'cmd-kept', status: 'ok', at: 1 },
    });
    // Coalesced: one entry for the channel however often it changed, plus the result.
    expect(gateway?.status().queue.waiting).toBe(2);
    expect(JSON.parse(state.read(FILES.queue) ?? '{}')).toHaveProperty('results');

    const from = hub.received.length;
    hub.setOffline(false);
    const result = await hub.waitFor('result', (r) => r.command_id === 'cmd-kept', from);
    expect(result.status).toBe('ok');
    const delta = await hub.waitFor('delta', (d) => d.engine_id === 'eng-1', from);
    expect(delta.changed.map((c) => [c.channel_id, c.received])).toEqual([[A, 2]]);
    await hub.waitFor('snapshot', (s) => s.engine_id === 'eng-1', from);
    expect(hub.proofs).toBe(2);
    await until(() => gateway?.status().queue.waiting === 0);
    expect(gateway?.status().link.state).toBe('up');
  });

  it('WebSocket blocked: long-poll takes over with the same messages', async () => {
    await enrolled();
    hub.blockWebSocket = true;
    hub.setConfig([await engineConfig('eng-1', { controls_enabled: true })]);
    await startGateway();
    const snapshot = await hub.waitFor('snapshot', (s) => s.channels !== null);
    expect(snapshot.channels).toHaveLength(2);
    expect(hub.sessionKinds).toEqual(['long-poll']);
    expect(gateway?.status().link).toMatchObject({ state: 'up', transport: 'long-poll' });
    const id = hub.command('channel.stop', 'eng-1', { args: { channel_id: A } });
    expect(await hub.waitFor('result', (r) => r.command_id === id)).toMatchObject({
      status: 'ok',
      final_state: 'STOPPED',
    });
    expect(engine.channels.get(A)?.state).toBe('STOPPED');
  });

  it('long-poll: a config that arrives before the proof POST has returned is applied, not dropped, so a control meets controls off', async () => {
    await running();
    expect(gateway?.status().config_seq).toBe(1);
    hub.setOffline(true);
    await until(() => gateway?.status().link.state !== 'up');
    // While the gateway is away: controls go off for eng-1. On disk it still has them on.
    hub.setConfig([await engineConfig('eng-1'), await engineConfig('eng-2')]);
    hub.blockWebSocket = true;
    hub.answerProofAfterNextPoll = true;
    const from = hub.received.length;
    hub.setOffline(false);
    await until(() => gateway?.status().link.state === 'up');
    expect(gateway?.status().link.transport).toBe('long-poll');
    const id = hub.command('channel.stop', 'eng-1', { args: { channel_id: A } });
    expect(await hub.waitFor('result', (r) => r.command_id === id, from)).toMatchObject({
      status: 'refused',
      reason: 'controls_disabled',
    });
    // The config was not lost: nothing else would send it again.
    expect(gateway?.status().config_seq).toBe(2);
    expect(controls()).toBe(0);
    expect(engine.channels.get(A)?.state).toBe('STARTED');
  });

  it('websocket: a config and a command sent back to back right after the proof are handled in that order', async () => {
    await running();
    hub.setOffline(true);
    await until(() => gateway?.status().link.state !== 'up');
    hub.setConfig([await engineConfig('eng-1'), await engineConfig('eng-2')]);
    // While the hub is away the gateway dials the WebSocket and then tries long-poll, over
    // and over. If the hub came back between those two steps the link would come up over
    // long-poll and stay there. This test is about the WebSocket, so long-poll stays shut:
    // whenever the hub comes back, the next link is a WebSocket.
    hub.blockLongPoll = true;
    let id = '';
    hub.afterProof = () => {
      id = hub.command('channel.stop', 'eng-1', { args: { channel_id: A } });
    };
    const from = hub.received.length;
    hub.setOffline(false);
    await until(() => id !== '');
    expect(await hub.waitFor('result', (r) => r.command_id === id, from)).toMatchObject({
      status: 'refused',
      reason: 'controls_disabled',
    });
    expect(hub.sessionKinds.at(-1)).toBe('websocket');
    expect(gateway?.status().config_seq).toBe(2);
    expect(controls()).toBe(0);
  });

  it('refuses an unknown protocol version with a clear log line, and backs off between 1 s and 60 s', async () => {
    await running();
    hub.sendRaw({ v: 2, type: 'heartbeat', id: 'x', ts: 1, payload: {} });
    await until(() => (state.read(FILES.log) ?? '').includes('unsupported_version'));
    expect(state.read(FILES.log)).toContain('protocol version 2 is not supported');
    for (let attempt = 0; attempt < 40; attempt++) {
      for (const random of [0, 0.5, 0.999]) {
        const delay = backoffDelay(attempt, 1000, 60_000, random);
        expect(delay).toBeGreaterThanOrEqual(1000);
        expect(delay).toBeLessThanOrEqual(60_000);
      }
    }
    expect(backoffDelay(10, 1000, 60_000, 0.999)).toBeGreaterThan(59_000);
  });
});

describe('commands', () => {
  it('a control is re-polled until the channel reaches the expected state, with progress messages', async () => {
    await running();
    engine.settleReads = 3;
    const id = hub.command('channel.stop', 'eng-1', { args: { channel_id: A } });
    const result = await hub.waitFor('result', (r) => r.command_id === id);
    expect(result).toMatchObject({ status: 'ok', final_state: 'STOPPED' });
    const progress = hub.received.flatMap((e) =>
      e.type === 'progress' && e.payload.command_id === id ? [e.payload] : [],
    );
    expect(progress.map((p) => p.state)).toEqual(['STARTED', 'STARTED', 'STARTED', 'STOPPED']);
    expect(progress.map((p) => p.attempt)).toEqual([1, 2, 3, 4]);
    expect(controls()).toBe(1);
    // The poller then reports the new state without waiting for the next interval.
    const delta = await hub.waitFor('delta', (d) =>
      d.changed.some((c) => c.channel_id === A && c.state === 'STOPPED'),
    );
    expect(delta.engine_id).toBe('eng-1');
  });

  it('a control that never reaches its state ends as timeout at the deadline and is sent once', async () => {
    await running();
    engine.settleReads = 1000;
    const id = hub.command('channel.pause', 'eng-1', {
      args: { channel_id: A },
      deadline: hub.now() + 300,
    });
    expect(await hub.waitFor('result', (r) => r.command_id === id)).toMatchObject({
      status: 'timeout',
      final_state: 'STARTED',
    });
    expect(controls()).toBe(1);
  });

  it('runs undeploy, redeploy and deploy, and cancel stops the re-poll', async () => {
    await running();
    const run = async (tool: string, extra: Record<string, unknown> = {}) => {
      const id = hub.command(tool, 'eng-1', { args: { channel_id: A }, ...extra });
      return hub.waitFor('result', (r) => r.command_id === id);
    };
    expect(await run('channel.undeploy')).toMatchObject({
      status: 'ok',
      final_state: 'UNDEPLOYED',
    });
    expect(await run('channel.redeploy')).toMatchObject({
      status: 'failed',
      reason: 'not_deployed',
    });
    expect(await run('channel.deploy')).toMatchObject({ status: 'ok', final_state: 'STARTED' });
    expect(await run('channel.redeploy')).toMatchObject({ status: 'ok', final_state: 'STARTED' });
    expect(await run('engine.read_status')).toMatchObject({
      status: 'ok',
      data: { version: '4.5.2' },
    });
    engine.settleReads = 1000;
    const id = hub.command('channel.stop', 'eng-1', {
      args: { channel_id: A },
      deadline: hub.now() + 4000,
    });
    await hub.waitFor('progress', (p) => p.command_id === id);
    hub.send('cancel', { command_id: id });
    expect(await hub.waitFor('result', (r) => r.command_id === id)).toMatchObject({
      status: 'cancelled',
    });
  });

  const stop = { args: { channel_id: A } };
  const refusals: [string, string, (h: FakeHub) => string][] = [
    [
      'bad signature',
      'bad_signature',
      (h) => h.command('channel.stop', 'eng-1', stop, generateSigningKeyPair().privateKey),
    ],
    [
      'another organization',
      'wrong_org',
      (h) => h.command('channel.stop', 'eng-1', { ...stop, org_id: 'org-2' }),
    ],
    [
      'another gateway',
      'wrong_gateway',
      (h) => h.command('channel.stop', 'eng-1', { ...stop, gateway_id: 'gw-2' }),
    ],
    [
      'an engine not in the config',
      'unknown_engine',
      (h) => h.command('channel.stop', 'eng-9', stop),
    ],
    [
      'a passed deadline',
      'deadline_passed',
      (h) => h.command('channel.stop', 'eng-1', { ...stop, deadline: h.now() - 1 }),
    ],
    [
      'a tool not on the allowlist',
      'tool_not_allowed',
      (h) => h.command('channel.delete', 'eng-1', stop),
    ],
    [
      'controls off for that engine',
      'controls_disabled',
      (h) => h.command('channel.stop', 'eng-2', stop),
    ],
    [
      'a channel id that is not a UUID',
      'bad_args',
      (h) => h.command('channel.stop', 'eng-1', { args: { channel_id: '../users' } }),
    ],
  ];
  it.each(refusals)(
    'refuses %s (%s) and sends nothing to the engine',
    async (_name, reason, send) => {
      await running();
      const id = send(hub);
      expect(await hub.waitFor('result', (r) => r.command_id === id)).toMatchObject({
        status: 'refused',
        reason,
      });
      expect(controls()).toBe(0);
      expect(engine.channels.get(A)?.state).toBe('STARTED');
    },
  );

  it('proof carries the host facts, and gateway.update over the link needs no engine and is refused by its own checks', async () => {
    await running();
    const host = hub.lastProof?.host;
    expect(host).toMatchObject({
      hostname: os.hostname(),
      arch: process.arch,
      install_kind: 'manual',
      remote_update: 'allowed',
      runtime: `node ${process.version.slice(1)}`,
    });
    expect(host?.started_at).toBeGreaterThan(0);
    expect(host?.addresses?.length ?? 0).toBeLessThanOrEqual(16);
    const args = { version: 'gateway-v99.0.0', installer: 'install.sh', sha256: 'a'.repeat(64) };
    const id = hub.command('gateway.update', null, { args });
    expect(await hub.waitFor('result', (r) => r.command_id === id)).toMatchObject({
      status: 'refused',
      // This gateway runs as version `test`: a version that cannot be read is never older.
      reason: 'not_newer',
    });
    // A gateway tool that names an engine, and an engine tool that names none: malformed.
    const withEngine = hub.command('gateway.update', 'eng-1', { args });
    expect((await hub.waitFor('result', (r) => r.command_id === withEngine)).reason).toBe(
      'malformed',
    );
    const without = hub.command('channel.stop', null, { args: { channel_id: A } });
    expect((await hub.waitFor('result', (r) => r.command_id === without)).reason).toBe('malformed');
    // A gateway tool that is not on the allowlist.
    const unknown = hub.command('gateway.reboot', null);
    expect((await hub.waitFor('result', (r) => r.command_id === unknown)).reason).toBe(
      'tool_not_allowed',
    );
    expect(controls()).toBe(0);
  });

  it('refuses a replayed id (replayed), also after a restart', async () => {
    await running();
    const id = hub.command('engine.read_status', 'eng-1', {
      id: 'cmd-once',
      deadline: hub.now() + 60_000,
    });
    expect((await hub.waitFor('result', (r) => r.command_id === id)).status).toBe('ok');
    let from = hub.received.length;
    hub.command('engine.read_status', 'eng-1', { id: 'cmd-once', deadline: hub.now() + 60_000 });
    expect(await hub.waitFor('result', (r) => r.command_id === id, from)).toMatchObject({
      status: 'refused',
      reason: 'replayed',
    });
    await gateway?.stop();
    await startGateway();
    await until(() => hub.proofs === 2);
    from = hub.received.length;
    hub.command('engine.read_status', 'eng-1', { id: 'cmd-once', deadline: hub.now() + 60_000 });
    expect(await hub.waitFor('result', (r) => r.command_id === id, from)).toMatchObject({
      status: 'refused',
      reason: 'replayed',
    });
  });

  it('checks the deadline in hub time: a wrong clock at the site cannot run a command late', async () => {
    await enrolled();
    hub.skewMs = 3_600_000;
    hub.setConfig([await engineConfig('eng-1', { controls_enabled: true })]);
    await startGateway();
    await hub.waitFor('snapshot');
    // Still in the future by this machine's clock, already passed by the hub's.
    const late = hub.command('channel.stop', 'eng-1', { ...stop, deadline: Date.now() + 60_000 });
    expect(await hub.waitFor('result', (r) => r.command_id === late)).toMatchObject({
      status: 'refused',
      reason: 'deadline_passed',
    });
    const onTime = hub.command('channel.stop', 'eng-1', stop);
    expect((await hub.waitFor('result', (r) => r.command_id === onTime)).status).toBe('ok');
    expect(controls()).toBe(1);
  });
});

describe('config, queue, status page and CLI', () => {
  it('refuses a config with a bad signature or a lower seq, and uses the stored config while the link is down', async () => {
    await running();
    hub.send('config', {
      body: { org_id: 'org-1', gateway_id: 'gw-1', seq: 9, issued_at: 1, engines: [] },
      sig: 'AAAA',
    });
    expect((await hub.waitFor('error', (e) => e.code === 'bad_config_signature')).code).toBe(
      'bad_config_signature',
    );
    hub.setConfig([], { seq: 0 });
    await hub.waitFor('error', (e) => e.code === 'config_rollback');
    expect(gateway?.status().engines).toHaveLength(2);

    await gateway?.stop();
    hub.setOffline(true);
    const before = engine.count('/api/channels/statuses');
    await startGateway();
    await until(() => engine.count('/api/channels/statuses') >= before + 2);
    await until(() => gateway?.status().engines.every((e) => e.answering) === true);
    expect(gateway?.status()).toMatchObject({ link: { state: 'connecting' }, config_seq: 1 });
    expect(gateway?.status().engines.every((e) => e.answering)).toBe(true);
  });

  it('reports an engine with a wrong pin or sealed credentials of another engine as not answering', async () => {
    await enrolled();
    const wrongPin = engine.fingerprint.replace(
      /^../,
      engine.fingerprint.startsWith('00') ? '11' : '00',
    );
    const other = await engineConfig('eng-other');
    hub.setConfig([
      await engineConfig('eng-1', { fingerprint: wrongPin }),
      await engineConfig('eng-2', { credentials: other.credentials }),
      await engineConfig('eng-3', { credentials: null }),
    ]);
    await startGateway();
    const code = async (id: string) =>
      (await hub.waitFor('snapshot', (s) => s.engine_id === id)).engine.code;
    expect(await code('eng-1')).toBe('pin_mismatch');
    expect(await code('eng-2')).toBe('credentials_unreadable');
    expect(await code('eng-3')).toBe('no_credentials');
    expect((await hub.waitFor('snapshot', (s) => s.engine_id === 'eng-1')).channels).toBeNull();
    expect(engine.loginAttempts).toBe(0);
  });

  it('queue limits: bounded, channel state coalesced to the latest, results kept until sent', () => {
    state = new StateDir(tempDir());
    const queue = new DiskQueue(state, { maxResults: 3, maxChannels: 4 });
    const channel = (id: string, received: number) => ({
      channel_id: id,
      name: 'n',
      state: 'STARTED',
      queued: 0,
      received,
      sent: 0,
      error: 0,
      filtered: 0,
      connectors: [],
    });
    for (let round = 1; round <= 50; round++)
      queue.putChannels('eng-1', [channel('a', round), channel('b', round)], [], round);
    expect(queue.size).toBe(2);
    expect(queue.channels()[0]?.changed.map((c) => c.received)).toEqual([50, 50]);
    queue.putChannels('eng-1', [], ['a'], 51);
    expect(queue.channels()[0]).toMatchObject({ removed: ['a'], at: 51 });
    queue.putChannels(
      'eng-2',
      ['c', 'd', 'e', 'f'].map((id) => channel(id, 1)),
      [],
      60,
    );
    expect(queue.size).toBe(4);
    expect(queue.dropped).toBe(2);
    queue.clearChannels('eng-2');
    for (let n = 1; n <= 5; n++)
      queue.putResult({
        v: 1,
        type: 'result',
        id: `r${n}`,
        ts: n,
        payload: { command_id: `c${n}`, status: 'ok', at: n },
      });
    expect(queue.results().map((r) => r.id)).toEqual(['r3', 'r4', 'r5']);
    expect(queue.dropped).toBe(4);
    // Kept across a restart, until removed.
    const reopened = new DiskQueue(state);
    expect(reopened.results().map((r) => r.id)).toEqual(['r3', 'r4', 'r5']);
    reopened.removeResult('r4');
    expect(new DiskQueue(state).results().map((r) => r.id)).toEqual(['r3', 'r5']);
  });

  it('status page, status, diagnose, rotate-cert and support-bundle: read-only, no secrets, no channel names', async () => {
    await running();
    const get = (url: string, method = 'GET'): Promise<{ status: number; body: string }> =>
      new Promise((resolve, reject) => {
        const request = http.request(
          { host: '127.0.0.1', port: gateway?.statusPort, path: url, method },
          (response) => {
            let body = '';
            response.on('data', (chunk) => (body += String(chunk)));
            response.on('end', () => resolve({ status: response.statusCode ?? 0, body }));
          },
        );
        request.on('error', reject);
        request.end();
      });
    expect(JSON.parse((await get('/healthz')).body)).toEqual({ status: 'ok', build: 'test' });
    const page = await get('/');
    expect(page.body).toContain('Engine eng-1');
    expect((await get('/', 'POST')).status).toBe(405);
    const json = (await get('/status.json')).body;
    expect(JSON.parse(json)).toMatchObject({
      link: { state: 'up' },
      queue: { waiting: 0 },
      engines: [{ engine_id: 'eng-1', answering: true, channels: 2 }, { engine_id: 'eng-2' }],
    });
    expect(JSON.parse(json).certificate.days_left).toBeGreaterThan(27);

    expect(await cli('status')).toBe(0);
    expect(out.join('\n')).toContain('engine eng-1: answering');
    expect(await cli('diagnose')).toBe(0);
    expect(out.join('\n')).toMatch(/engine eng-1: reachable, certificate matches the pin/);

    const oldCertificate = state.read(FILES.certificate);
    expect(await cli('rotate-cert')).toBe(0);
    expect(state.read(FILES.certificate)).not.toBe(oldCertificate);
    gateway?.link.reconnect();
    await until(() => hub.proofs === 2);

    hub.command('channel.stop', 'eng-1', { args: { channel_id: A } });
    await hub.waitFor('result');
    const file = path.join(tempDir(), 'bundle.json');
    expect(await cli('support-bundle', '--out', file)).toBe(0);
    const secrets = [engine.password, engine.user, 'PRIVATE KEY', state.read(FILES.tlsKey) ?? 'x'];
    const everything = [
      fs.readFileSync(file, 'utf8'),
      state.read(FILES.log) ?? '',
      page.body,
      json,
      out.join('\n'),
    ].join('\n');
    for (const hidden of [...Object.values(NAMES), ...secrets])
      expect(everything).not.toContain(hidden);
    expect(everything).toContain(A);
    expect(JSON.stringify(supportBundle(state, null))).toContain('present (sealed, not included)');
    expect(fs.readFileSync(file, 'utf8')).not.toContain(
      JSON.parse(state.read(FILES.config) ?? '{}').body.engines[0].credentials.ct,
    );
  });

  it('logs out of every engine on shutdown', async () => {
    await running();
    await gateway?.stop();
    gateway = undefined;
    expect(engine.count('/api/users/_logout')).toBe(2);
  });
});
