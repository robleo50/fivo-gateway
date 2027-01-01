import { agentDigest, agentDigestKey } from '../src/agent-digests';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  configurationMapSha256,
  configurationMapViewSha256,
  globalScriptsSha256,
  globalScriptsViewSha256,
  parseConfigurationMap,
  parseGlobalScripts,
} from '@fivo/engine-connector';
import { definitionXmlToJson } from '@fivo/engine-connector';
import { definitionXmlOf } from '../../../packages/engine-connector/test/helpers/definition-xml';

/** M20: a definition write is XML. What was sent, as the JSON a read gives back. */
const sentJson = (body: string): unknown => JSON.parse(definitionXmlToJson(body, 16_000_000));
/** A definition in JSON form as a read of the engine's own XML of it gives it back. */
const asRead = (value: unknown): unknown => sentJson(definitionXmlOf(value));
/** M35: what a definition without metadata gets when it is written: a time, by the engine's clock. */
const STAMPED = {
  metadata: {
    enabled: true,
    lastModified: { time: expect.any(Number) as number, timezone: 'UTC' },
  },
};
const stamped = (value: { channel: Record<string, unknown> }) => {
  const { channel } = asRead(value) as { channel: Record<string, unknown> };
  return { channel: { ...channel, exportData: STAMPED } };
};
import {
  AI_CHANNEL_CHANGE_TOOLS,
  fromBase64Url,
  joinCertificates,
  sealCredentials,
} from '@fivo/protocol';
import type { Payload } from '@fivo/protocol';
import { generateSigningKeyPair } from '@fivo/protocol/signing';
import { FakeEngine } from '../../../packages/engine-connector/test/helpers/fake-engine';
import { runCli, supportBundle } from '../src/cli';
import { Gateway } from '../src/gateway';
import type { GatewayOptions } from '../src/gateway';
import { backoffDelay } from '../src/link';
import { fileLogger } from '../src/log';
import { DiskQueue } from '../src/queue';
import { FILES, StateDir } from '../src/state';
import { FakeHub, TEST_HEARTBEAT_MS } from './helpers/fake-hub';

/** The fake engine's stored time of a channel nobody gave one, as the PUT names it. */
const START_EDIT = '?startEdit=2023-11-14T22%3A13%3A20-0000';
const A = '11111111-2222-4333-8444-555555555555';
const B = '99999999-2222-4333-8444-555555555555';
const NAMES = { [A]: 'Made-up Clinic Alpha Inbound', [B]: 'Made-up Clinic Beta Outbound' };
const timing = { backoffMinMs: 20, backoffMaxMs: 80, heartbeatMs: TEST_HEARTBEAT_MS, repollMs: 40 };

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

  it('snapshot then deltas: a full snapshot on connect, then only the changed channel, two bulk calls and the version read per poll', async () => {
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
      // The version is read on every poll (2026-12-21): an upgraded engine shows at once.
      '/api/server/version',
    ]);
    // Nothing changed: the delta carries the engine's health and no channel (2026-12-15).
    const quiet = await hub.waitFor('delta', (d) => d.engine_id === 'eng-1');
    expect(quiet).toMatchObject({ engine: { reachable: true, code: 'ok' }, changed: [] });
    expect(quiet.removed).toEqual([]);
    expect(quiet.seq).toBe(snapshot.seq + 1);

    const channel = engine.channels.get(B);
    if (channel) channel.received = 7;
    await gateway?.poller.poll('eng-1');
    const delta = await hub.waitFor(
      'delta',
      (d) => d.engine_id === 'eng-1' && d.changed.length > 0,
    );
    expect(delta.changed.map((c) => [c.channel_id, c.received])).toEqual([[B, 7]]);
    expect(delta.engine).toMatchObject({ reachable: true, code: 'ok' });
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
      // Well past: the gateway's hub clock is behind by the time a hub message was under way.
      (h) => h.command('channel.stop', 'eng-1', { ...stop, deadline: h.now() - 10_000 }),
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

  it('an agent’s command runs only up to the engine’s agent control level (M10); a person’s is unchanged', async () => {
    await running(); // eng-1: controls on, no agent control level (off)
    const agent = { ...stop, issued_by: 'agent' };
    const atOff = hub.command('channel.stop', 'eng-1', agent);
    expect(await hub.waitFor('result', (r) => r.command_id === atOff)).toMatchObject({
      status: 'refused',
      reason: 'agent_level',
    });
    // M10 AC6a: halt and the connector controls are an agent's tier 1 tools too.
    for (const [tool, args] of [
      ['channel.halt', { channel_id: A }],
      ['connector.stop', { channel_id: A, meta_data_id: 1 }],
      ['connector.start', { channel_id: A, meta_data_id: 0 }],
    ] as const) {
      const refused = hub.command(tool, 'eng-1', { args, issued_by: 'agent' });
      expect(await hub.waitFor('result', (r) => r.command_id === refused), tool).toMatchObject({
        status: 'refused',
        reason: 'agent_level',
      });
    }
    expect(controls()).toBe(0);
    // The same control from a person runs at level off.
    const person = hub.command('channel.stop', 'eng-1', stop);
    expect(await hub.waitFor('result', (r) => r.command_id === person)).toMatchObject({
      status: 'ok',
      final_state: 'STOPPED',
    });
    // Level operate in the signed config: the agent's tier 1 control runs.
    hub.setConfig([
      await engineConfig('eng-1', { controls_enabled: true, agent_control_level: 'operate' }),
      await engineConfig('eng-2'),
    ]);
    const atOperate = hub.command('channel.start', 'eng-1', agent);
    expect(await hub.waitFor('result', (r) => r.command_id === atOperate)).toMatchObject({
      status: 'ok',
      final_state: 'STARTED',
    });
    // M10 AC6a at level operate: one connector, then halt; each is one call to the engine.
    const sent = engine.requests.length;
    const connector = hub.command('connector.stop', 'eng-1', {
      args: { channel_id: A, meta_data_id: 1 },
      issued_by: 'agent',
    });
    expect(await hub.waitFor('result', (r) => r.command_id === connector)).toMatchObject({
      status: 'ok',
      final_state: 'STARTED',
    });
    const halt = hub.command('channel.halt', 'eng-1', agent);
    expect(await hub.waitFor('result', (r) => r.command_id === halt)).toMatchObject({
      status: 'ok',
      final_state: 'STOPPED',
    });
    expect(
      engine.requests
        .slice(sent)
        .filter((r) => r.method === 'POST' && r.path.includes('/channels/'))
        .map((r) => r.path),
    ).toEqual([`/api/channels/${A}/connector/1/_stop`, `/api/channels/${A}/_halt`]);
    // A metaDataId that is not a non-negative integer never reaches the engine.
    const posts = engine.requests.filter((r) => r.method === 'POST').length;
    for (const bad of [-1, 1.5, '1', 2147483648, null, undefined]) {
      const id = hub.command('connector.start', 'eng-1', {
        args: { channel_id: A, ...(bad === undefined ? {} : { meta_data_id: bad }) },
        issued_by: 'agent',
      });
      expect(await hub.waitFor('result', (r) => r.command_id === id), String(bad)).toMatchObject({
        status: 'refused',
        reason: 'bad_args',
      });
    }
    expect(engine.requests.filter((r) => r.method === 'POST')).toHaveLength(posts);
    // An unknown marker is malformed, not a person's command.
    const odd = hub.command('channel.stop', 'eng-1', { ...stop, issued_by: 'robot' });
    expect(await hub.waitFor('result', (r) => r.command_id === odd)).toMatchObject({
      status: 'refused',
      reason: 'malformed',
    });
  });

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

describe('a person’s rollback and backup (M10 AC6a)', () => {
  const PLANTED = 'Fake-Rollback-Pw-4417';
  const stored = (revision: number, description = 'as it was') =>
    JSON.stringify({
      channel: {
        '@version': '4.5.2',
        id: A,
        name: NAMES[A],
        description,
        revision,
        sourceConnector: { properties: { password: PLANTED } },
      },
    });
  /** Everything the gateway wrote to its state folder: log, queue, seen ids. */
  const disk = (): string =>
    fs
      .readdirSync(state.dir, { recursive: true, withFileTypes: true })
      .filter((entry) => entry.isFile())
      .map((entry) => fs.readFileSync(path.join(entry.parentPath, entry.name), 'latin1'))
      .join('\n');
  /** `expected`: the pre-change backup's revision; left out, the engine's revision right now. */
  const rollback = (definition: string, extra: Record<string, unknown> = {}, expected?: number) =>
    hub.command('channel.rollback', 'eng-1', {
      args: {
        channel_id: A,
        definition,
        expected_revision: expected ?? engine.definitions.get(A)?.revision ?? 0,
      },
      ...extra,
    });
  const result = (id: string) => hub.waitFor('result', (r) => r.command_id === id);

  it('the rollback PUT carries the engine’s current revision and the time that was read', async () => {
    await running();
    engine.definitions.set(A, { revision: 12, body: { name: NAMES[A], description: 'edited' } });
    // The stored backup is of revision 3; the engine is at 12 now.
    const id = rollback(stored(3));
    const answer = await result(id);
    expect(answer).toMatchObject({ status: 'ok' });
    expect(answer.data).toBeUndefined();
    expect(engine.puts).toHaveLength(1);
    const put = engine.puts[0]!;
    expect(put.path).toBe(`/api/channels/${A}`);
    expect(put.query).toBe(START_EDIT);
    // M20: the definition goes out as XML.
    expect(put.contentType).toBe('application/xml');
    const sent = sentJson(put.body) as { channel: Record<string, unknown> };
    expect(sent.channel.revision).toBe(12);
    // The rest is the stored definition, untouched but for the time of this write.
    expect(sent).toEqual(stamped({ channel: { ...JSON.parse(stored(3)).channel, revision: 12 } }));
    expect(engine.definitions.get(A)).toMatchObject({
      revision: 13,
      body: { description: 'as it was' },
    });
    // One read of the definition (for the revision), then the one PUT, then (M20) one read to
    // see that the engine stored what was sent.
    expect(
      engine.requests.filter((r) => r.path === `/api/channels/${A}`).map((r) => r.method),
    ).toEqual(['GET', 'PUT', 'GET']);
    // The definition is in the signed frame only: not in the result, a log line or on disk.
    await until(() => disk().includes(id));
    expect(JSON.stringify(answer)).not.toContain(PLANTED);
    expect(disk()).not.toContain(PLANTED);
    expect(disk()).not.toContain('as it was');
  });

  it('a channel without a stored time: nothing written, the true reason, one PUT (M35)', async () => {
    await running();
    const held = { name: NAMES[A], description: 'edited' };
    for (const [time, code] of [
      [null, 'change_time_missing'],
      [Date.now() + 600_000, 'change_time_ahead'],
    ] as const) {
      engine.definitions.set(A, { revision: 5, body: { ...held }, time });
      const from = engine.puts.length;
      const id = rollback(stored(3));
      expect(await result(id)).toMatchObject({ status: 'failed', reason: code });
      expect(engine.puts.slice(from).map((put) => put.query)).toEqual([
        '?startEdit=1970-01-01T00%3A00%3A00-0000',
      ]);
      expect(engine.definitions.get(A)).toMatchObject({
        revision: 5,
        body: { description: 'edited' },
      });
      await until(() => disk().includes(`"code":"${code}"`));
    }
  });

  it('a conflict ends failed with reason revision_conflict and the one sentence', async () => {
    await running();
    engine.definitions.set(A, { revision: 5, body: { name: NAMES[A], description: 'edited' } });
    // Someone saves the channel between the gateway’s read and its PUT.
    engine.editAfterRead = true;
    const id = rollback(stored(3));
    expect(await result(id)).toEqual({
      command_id: id,
      status: 'failed',
      reason: 'revision_conflict',
      at: expect.any(Number),
    });
    // Sent once, with the revision that was read, never retried, never with override.
    expect(engine.puts).toHaveLength(1);
    expect(engine.puts[0]!.query).toBe(START_EDIT);
    expect(
      (sentJson(engine.puts[0]!.body) as { channel: { revision: number } }).channel,
    ).toMatchObject({ revision: 5 });
    // The other person’s edit stands.
    expect(engine.definitions.get(A)).toMatchObject({
      revision: 6,
      body: { description: 'edited' },
    });
    await until(() => disk().includes('rollback.failed'));
    const line = disk()
      .split('\n')
      .find((l) => l.includes('rollback.failed'));
    expect(line).toContain('"code":"revision_conflict"');
    expect(line).toContain('the channel changed while rolling back; try again');
    expect(disk()).not.toContain(PLANTED);
    // A 409 from the engine is the same conflict; another 4xx is engine_error; a 5xx after the
    // definition was sent does not say whether it was taken.
    engine.editAfterRead = false;
    engine.putStatus = 409;
    expect(await result(rollback(stored(3)))).toMatchObject({
      status: 'failed',
      reason: 'revision_conflict',
    });
    for (const [status, reason] of [
      [400, 'engine_error'],
      [500, 'save_unverified'],
    ] as const) {
      engine.putStatus = status;
      expect(await result(rollback(stored(3)))).toMatchObject({ status: 'failed', reason });
    }
    expect(disk()).not.toContain(PLANTED);
  });

  it('M10 AC6b1: a channel edited after the pre-change backup gets no PUT: failed revision_conflict with the one sentence', async () => {
    await running();
    // The person's backup just before the rollback was of revision 5; someone saved the
    // channel after it, so the engine is at 6 and that edit has no backup.
    engine.definitions.set(A, { revision: 6, body: { name: NAMES[A], description: 'late edit' } });
    const id = rollback(stored(3), {}, 5);
    expect(await result(id)).toEqual({
      command_id: id,
      status: 'failed',
      reason: 'revision_conflict',
      at: expect.any(Number),
    });
    // The revision was read once; nothing was sent, and the late edit stands.
    expect(
      engine.requests.filter((r) => r.path === `/api/channels/${A}`).map((r) => r.method),
    ).toEqual(['GET']);
    expect(engine.puts).toHaveLength(0);
    expect(engine.definitions.get(A)).toEqual({
      revision: 6,
      body: { name: NAMES[A], description: 'late edit' },
    });
    await until(() => disk().includes('rollback.failed'));
    const line = disk()
      .split('\n')
      .find((l) => l.includes('rollback.failed'));
    expect(line).toContain('"code":"revision_conflict"');
    expect(line).toContain('the channel changed while rolling back; try again');
    expect(disk()).not.toContain(PLANTED);
    // The control: with the revision the engine is still at, the same rollback is sent.
    expect(await result(rollback(stored(3), {}, 6))).toMatchObject({ status: 'ok' });
    expect(engine.puts).toHaveLength(1);
  });

  it('refuses channel.rollback marked issued_by=agent, at any level (D-81)', async () => {
    await running();
    hub.setConfig([
      await engineConfig('eng-1', {
        controls_enabled: true,
        agent_control_level: 'full',
        ai_channel_changes: 'open',
      }),
      await engineConfig('eng-2'),
    ]);
    engine.definitions.set(A, { revision: 5, body: { name: NAMES[A] } });
    const sent = engine.requests.length;
    const byAgent = rollback(stored(5), { issued_by: 'agent' });
    expect(await result(byAgent)).toMatchObject({ status: 'refused', reason: 'tool_not_allowed' });
    expect(engine.puts).toHaveLength(0);
    expect(engine.requests.slice(sent).filter((r) => r.path === `/api/channels/${A}`)).toEqual([]);
    // The control: the same frame from a person runs.
    expect(await result(rollback(stored(5)))).toMatchObject({ status: 'ok' });
    expect(engine.puts).toHaveLength(1);
    expect(disk()).not.toContain(PLANTED);
  });

  it('M20 U8c: a server settings save or rollback is taken from a person only, with controls on and the six names', async () => {
    await running();
    const digest = 'a'.repeat(64);
    const update = {
      fields: { serverName: 'Made-up name' },
      expected_view_sha256: digest,
      expected_sha256: digest,
    };
    const rollbackArgs = {
      definition: JSON.stringify({ serverSettings: { serverName: 'Made-up name' } }),
      expected_sha256: digest,
    };
    const sent = (): number =>
      engine.requests.filter((r) => r.path === '/api/server/settings' && r.method === 'PUT').length;
    for (const [tool, args] of [
      ['server_settings.update', update],
      ['server_settings.rollback', rollbackArgs],
    ] as const) {
      for (const issued_by of ['agent', 'system']) {
        const marked = hub.command(tool, 'eng-1', { args, issued_by });
        expect(await result(marked), `${tool} ${issued_by}`).toMatchObject({
          status: 'refused',
          reason: 'tool_not_allowed',
        });
      }
      // eng-2 has controls off.
      expect(await result(hub.command(tool, 'eng-2', { args }))).toMatchObject({
        status: 'refused',
        reason: 'controls_disabled',
      });
      // The control: the same frame from a person passes the checks (the fake engine of this
      // suite has no settings document, so the run itself ends failed, never refused).
      const person = await result(hub.command(tool, 'eng-1', { args }));
      expect(person.status, tool).not.toBe('refused');
    }
    for (const fields of [{ smtpPassword: 'made-up word' }, { smtpHost: 'made-up host' }, {}]) {
      const bad = hub.command('server_settings.update', 'eng-1', { args: { ...update, fields } });
      expect(await result(bad)).toMatchObject({ status: 'refused', reason: 'bad_args' });
    }
    const extra = hub.command('server_settings.update', 'eng-1', { args: { ...update, more: 1 } });
    expect(await result(extra)).toMatchObject({ status: 'refused', reason: 'bad_args' });
    expect(sent()).toBe(0);
  });

  it('refuses a rollback where controls are off, with bad arguments, or of another channel’s definition', async () => {
    await running();
    engine.definitions.set(A, { revision: 5, body: { name: NAMES[A] } });
    // eng-2 has controls off.
    const off = hub.command('channel.rollback', 'eng-2', {
      args: { channel_id: A, definition: stored(5), expected_revision: 5 },
    });
    expect(await result(off)).toMatchObject({ status: 'refused', reason: 'controls_disabled' });
    for (const args of [
      { channel_id: A, expected_revision: 5 },
      { channel_id: 'not-a-uuid', definition: stored(5), expected_revision: 5 },
      { channel_id: A, definition: stored(5), expected_revision: 5, override: true },
      { channel_id: A, definition: 5, expected_revision: 5 },
      // M10 AC6b1: no rollback without the pre-change backup's revision.
      { channel_id: A, definition: stored(5) },
      { channel_id: A, definition: stored(5), expected_revision: '5' },
      { channel_id: A, definition: stored(5), expected_revision: -1 },
      { channel_id: A, definition: stored(5), expected_revision: 5.5 },
    ]) {
      const id = hub.command('channel.rollback', 'eng-1', { args });
      expect(await result(id)).toMatchObject({ status: 'refused', reason: 'bad_args' });
    }
    // A definition of channel B is never written over channel A.
    const other = JSON.stringify({ channel: { id: B, name: NAMES[B], revision: 5 } });
    expect(await result(rollback(other))).toMatchObject({
      status: 'failed',
      reason: 'bad_definition',
    });
    expect(await result(rollback('not json'))).toMatchObject({
      status: 'failed',
      reason: 'bad_definition',
    });
    expect(engine.puts).toHaveLength(0);
  });

  it('a person’s backup works at agent level off; an agent’s is refused there', async () => {
    await running();
    // eng-1: controls on, agent control level off (the default).
    engine.definitions.set(A, {
      revision: 7,
      body: { name: NAMES[A], sourceConnector: { properties: { password: PLANTED } } },
    });
    const person = hub.command('backup.channel', 'eng-1', { args: { channel_id: A } });
    const answer = await result(person);
    expect(answer).toMatchObject({ status: 'ok', data: { kind: 'channel', id: A, revision: 7 } });
    expect(String(answer.data?.definition)).toContain(PLANTED);
    const agent = hub.command('backup.channel', 'eng-1', {
      args: { channel_id: A },
      issued_by: 'agent',
    });
    expect(await result(agent)).toMatchObject({ status: 'refused', reason: 'agent_control_off' });
    // A person’s backup still needs controls on (eng-2 has them off).
    const off = hub.command('backup.channel', 'eng-2', { args: { channel_id: A } });
    expect(await result(off)).toMatchObject({ status: 'refused', reason: 'controls_disabled' });
    // The definition went to the hub only: never to the gateway’s log or disk.
    expect(disk()).not.toContain(PLANTED);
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
    // M12 (decision 4): the gateway id is on the status page, in status.json and in `status`.
    expect(page.body).toContain('<th scope="row">Gateway</th><td>gw-1</td>');
    expect((await get('/', 'POST')).status).toBe(405);
    const json = (await get('/status.json')).body;
    expect(JSON.parse(json)).toMatchObject({
      link: { state: 'up' },
      queue: { waiting: 0 },
      engines: [{ engine_id: 'eng-1', answering: true, channels: 2 }, { engine_id: 'eng-2' }],
    });
    expect(JSON.parse(json).certificate.days_left).toBeGreaterThan(27);

    expect(JSON.parse(json).gateway_id).toBe('gw-1');
    expect(await cli('status')).toBe(0);
    expect(out.join('\n')).toMatch(/^version \S+, gateway gw-1$/m);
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

describe('an agent’s tier 3 and tier 4 changes (M10 AC6b1)', () => {
  const BACKUP = '77777777-2222-4333-8444-555555555555';
  /** Each tool: valid arguments, the level one below its tier, the call it makes. */
  const CHANGES = [
    {
      tool: 'channel.set_enabled',
      args: { channel_id: A, backupId: BACKUP, enabled: false },
      below: 'operate',
      path: `/api/channels/${A}/enabled/false`,
    },
    {
      tool: 'channel.set_initial_state',
      args: { channel_id: A, backupId: BACKUP, state: 'STOPPED' },
      below: 'operate',
      path: `/api/channels/${A}/initialState/STOPPED`,
    },
    {
      tool: 'message.reprocess',
      args: { channel_id: A, message_id: 42 },
      below: 'operate',
      path: `/api/channels/${A}/messages/42/_reprocess`,
    },
    {
      tool: 'channel.clear_statistics',
      args: { channel_id: A },
      below: 'change',
      path: '/api/channels/_clearStatistics',
    },
  ] as const;
  const result = (id: string) => hub.waitFor('result', (r) => r.command_id === id);
  const level = async (agent_control_level: string, controls_enabled = true) =>
    hub.setConfig([
      await engineConfig('eng-1', {
        controls_enabled,
        agent_control_level,
        ai_channel_changes: 'open',
      }),
      await engineConfig('eng-2'),
    ]);

  it('refuses each one level below its tier, each not marked issued_by=agent, and each where controls are off', async () => {
    await running();
    for (const { tool, args, below } of CHANGES) {
      // The engine's level in the signed config, one below the tool's tier.
      await level(below);
      const low = hub.command(tool, 'eng-1', { args, issued_by: 'agent' });
      expect(await result(low), `${tool} at ${below}`).toMatchObject({
        status: 'refused',
        reason: 'agent_level',
      });
      // At full, but not marked as an agent's: no person has a path to these tools.
      await level('full');
      const person = hub.command(tool, 'eng-1', { args });
      expect(await result(person), `${tool} unmarked`).toMatchObject({
        status: 'refused',
        reason: 'tool_not_allowed',
      });
      // Marked, at full, controls off.
      await level('full', false);
      const off = hub.command(tool, 'eng-1', { args, issued_by: 'agent' });
      expect(await result(off), `${tool} controls off`).toMatchObject({
        status: 'refused',
        reason: 'controls_disabled',
      });
    }
    // Level off (eng-2 has no level and no controls): refused before anything else.
    expect(engine.changes).toEqual([]);
    expect(
      engine.requests.filter((r) => r.method === 'POST' && r.path.includes('/channels/')),
    ).toEqual([]);
  });

  it('runs each at its level, once: one channel id for clear statistics, no query for reprocess', async () => {
    await running();
    await level('full');
    engine.channels.get(A)!.received = 5;
    engine.channels.get(B)!.received = 9;
    for (const { tool, args, path: sent } of CHANGES) {
      const from = engine.changes.length;
      const id = hub.command(tool, 'eng-1', { args, issued_by: 'agent' });
      const answer = await result(id);
      expect(answer, tool).toMatchObject({ status: 'ok' });
      expect(answer.data, tool).toBeUndefined();
      expect(
        engine.changes.slice(from).map((c) => c.path),
        tool,
      ).toEqual([sent]);
    }
    const [enabled, initial, reprocess, clear] = engine.changes;
    // No query on the three path calls: never returnErrors, replace, filterDestinations.
    for (const call of [enabled, initial, reprocess]) {
      expect(call).toMatchObject({ query: '', body: '', contentType: '' });
    }
    expect(engine.enabled.get(A)).toBe(false);
    expect(engine.initialStates.get(A)).toBe('STOPPED');
    // Clear statistics: the four queries, and a body that names exactly the one channel.
    expect(clear).toEqual({
      path: '/api/channels/_clearStatistics',
      query: '?received=true&filtered=true&sent=true&error=true',
      contentType: 'application/xml',
      body: `<map><entry><string>${A}</string><null/></entry></map>`,
    });
    expect(clear!.body.match(/<string>/g)).toHaveLength(1);
    expect(clear!.body).not.toContain(B);
    expect(engine.channels.get(A)?.received).toBe(0);
    expect(engine.channels.get(B)?.received).toBe(9);
    for (const call of engine.changes) expect(call.query).not.toContain('replace');
    // Tier 3 at level change runs; tier 4 there does not.
    await level('change');
    const atChange = hub.command('channel.set_enabled', 'eng-1', {
      args: { channel_id: A, backupId: BACKUP, enabled: true },
      issued_by: 'agent',
    });
    expect(await result(atChange)).toMatchObject({ status: 'ok' });
    expect(engine.enabled.get(A)).toBe(true);
  });

  it('validates every argument before any call: no backupId, no change; no list of channels; no replace', async () => {
    await running();
    await level('full');
    const bad: [string, Record<string, unknown>][] = [
      // The two definition changes: never without the backup of the channel.
      ['channel.set_enabled', { channel_id: A, enabled: false }],
      ['channel.set_enabled', { channel_id: A, backupId: 'not-a-uuid', enabled: false }],
      ['channel.set_enabled', { channel_id: A, backupId: BACKUP, enabled: 'false' }],
      ['channel.set_enabled', { channel_id: A, backupId: BACKUP }],
      ['channel.set_enabled', { channel_id: 'not-a-uuid', backupId: BACKUP, enabled: true }],
      ['channel.set_initial_state', { channel_id: A, state: 'STOPPED' }],
      ['channel.set_initial_state', { channel_id: A, backupId: BACKUP, state: 'stopped' }],
      ['channel.set_initial_state', { channel_id: A, backupId: BACKUP, state: 'DEPLOYED' }],
      ['channel.set_initial_state', { channel_id: A, backupId: BACKUP, state: 'STOPPED', x: 1 }],
      // Reprocess: one message id, nothing else (never replace, never destinations).
      ['message.reprocess', { channel_id: A }],
      ['message.reprocess', { channel_id: A, message_id: 0 }],
      ['message.reprocess', { channel_id: A, message_id: 1.5 }],
      ['message.reprocess', { channel_id: A, message_id: '7' }],
      ['message.reprocess', { channel_id: A, message_id: 7, replace: true }],
      ['message.reprocess', { channel_id: A, message_id: 7, replace: false }],
      ['message.reprocess', { channel_id: A, message_id: 7, meta_data_ids: [1] }],
      // Clear statistics: one channel id, never a list, never all.
      ['channel.clear_statistics', {}],
      ['channel.clear_statistics', { channel_id: [A, B] }],
      ['channel.clear_statistics', { channel_id: A, channel_ids: [A, B] }],
      ['channel.clear_statistics', { channel_id: A, all: true }],
      ['channel.clear_statistics', { channel_id: `${A},${B}` }],
    ];
    for (const [tool, args] of bad) {
      const id = hub.command(tool, 'eng-1', { args, issued_by: 'agent' });
      expect(await result(id), `${tool} ${JSON.stringify(args)}`).toMatchObject({
        status: 'refused',
        reason: 'bad_args',
      });
    }
    expect(engine.changes).toEqual([]);
  });
});

describe('AI channel changes: the gateway’s own check (M38 C1a)', () => {
  // The hub of this test asks nothing: it signs and sends whatever it is told, so what is
  // refused here is refused by the gateway from its signed configuration alone.
  const result = (id: string) => hub.waitFor('result', (r) => r.command_id === id);
  const configure = async (ai_channel_changes: 'open' | 'off' | 'locked' | undefined) =>
    hub.setConfig([
      await engineConfig('eng-1', {
        controls_enabled: true,
        agent_control_level: 'full',
        ...(ai_channel_changes === undefined ? {} : { ai_channel_changes }),
      }),
    ]);

  it.each([...AI_CHANNEL_CHANGE_TOOLS])(
    '%s of an agent: refused at off, at locked and without the word; checked further at open',
    async (tool) => {
      await running();
      for (const [word, reason] of [
        ['off', 'ai_channel_changes_off'],
        ['locked', 'channel_locked'],
        [undefined, 'channel_locked'],
      ] as const) {
        await configure(word);
        const id = hub.command(tool, 'eng-1', { args: { channel_id: A }, issued_by: 'agent' });
        expect(await result(id), String(word)).toMatchObject({ status: 'refused', reason });
      }
      // At open the next check answers: these arguments are not a whole frame.
      await configure('open');
      const open = hub.command(tool, 'eng-1', { args: {}, issued_by: 'agent' });
      expect(await result(open)).toMatchObject({ status: 'refused', reason: 'bad_args' });
      expect(engine.puts).toEqual([]);
      expect(engine.changes).toEqual([]);
    },
  );

  it('an agent’s start and stop, and a person’s changes, pass this check in every state', async () => {
    await running();
    for (const word of ['off', 'locked', undefined] as const) {
      await configure(word);
      for (const tool of ['channel.stop', 'channel.start']) {
        const id = hub.command(tool, 'eng-1', { args: { channel_id: A }, issued_by: 'agent' });
        expect(await result(id), tool).toMatchObject({ status: 'ok' });
      }
      // A person's command has no marker: it reaches its own strict frame check.
      for (const tool of ['channel.update', 'channel.import', 'global_scripts.update']) {
        const id = hub.command(tool, 'eng-1', { args: {} });
        expect(await result(id), tool).toMatchObject({ status: 'refused', reason: 'bad_args' });
      }
    }
  });
});

describe('an agent\u2019s update of a channel\u2019s code and of a code template (M10 AC6b2a)', () => {
  const TEMPLATE = '33333333-2222-4333-8444-555555555555';
  const PLANTED = 'made-up-planted-pass-6620';
  const result = (id: string) => hub.waitFor('result', (r) => r.command_id === id);
  const level = async (agent_control_level: string, controls_enabled = true) =>
    hub.setConfig([
      await engineConfig('eng-1', {
        controls_enabled,
        agent_control_level,
        ai_channel_changes: 'open',
      }),
      await engineConfig('eng-2'),
    ]);
  const channelFrame = (expected_revision: number) => ({
    channel_id: A,
    definition: JSON.stringify({
      channel: { id: A, revision: 1, name: 'made up', deployScript: '// new', password: PLANTED },
    }),
    expected_revision,
  });
  const templateFrame = (expected_revision: number) => ({
    code_template_id: TEMPLATE,
    definition: JSON.stringify({
      codeTemplate: { id: TEMPLATE, revision: 1, properties: { code: '// new' } },
    }),
    expected_revision,
  });
  const seed = () => {
    engine.definitions.set(A, { revision: 3, body: { name: 'made up', deployScript: '// old' } });
    engine.templates.set(TEMPLATE, { revision: 5, body: { properties: { code: '// old' } } });
  };
  const UPDATES = [
    ['channel.update', () => channelFrame(3), `/api/channels/${A}`],
    ['code_template.update', () => templateFrame(5), `/api/codeTemplates/${TEMPLATE}`],
  ] as const;

  it('refuses them unless an agent\u2019s, with controls on, at level change or full, with a strict frame', async () => {
    await running();
    seed();
    for (const [tool, frame] of UPDATES) {
      await level('full');
      // Since M20 U5a a person's `channel.update` is the editor's save, taken only as its own
      // strict frame (`restore_masks`): the frame of an agent's update, which is written as it
      // is, is never taken from a person. A person's `code_template.update` (M20 U8b) is the
      // agent's own frame: its tests are with the engine tabs' saves below.
      if (tool === 'channel.update') {
        const person = hub.command(tool, 'eng-1', { args: frame() });
        expect(await result(person), tool).toMatchObject({
          status: 'refused',
          reason: 'bad_args',
        });
      }
      // And the save's frame is never taken from an agent.
      if (tool === 'channel.update') {
        const agent = hub.command(tool, 'eng-1', {
          args: { ...frame(), restore_masks: true },
          issued_by: 'agent',
        });
        expect(await result(agent), tool).toMatchObject({ status: 'refused', reason: 'bad_args' });
      }
      for (const args of [
        {},
        { ...frame(), override: true },
        { ...frame(), expected_revision: -1 },
        { ...frame(), definition: '' },
      ]) {
        const bad = hub.command(tool, 'eng-1', { args, issued_by: 'agent' });
        expect(await result(bad), tool).toMatchObject({ status: 'refused', reason: 'bad_args' });
      }
      await level('operate');
      const below = hub.command(tool, 'eng-1', { args: frame(), issued_by: 'agent' });
      expect(await result(below), tool).toMatchObject({
        status: 'refused',
        reason: 'agent_level',
      });
      await level('full', false);
      const off = hub.command(tool, 'eng-1', { args: frame(), issued_by: 'agent' });
      expect(await result(off), tool).toMatchObject({
        status: 'refused',
        reason: 'controls_disabled',
      });
    }
    expect(engine.puts).toEqual([]);
  });

  it('runs each through the rollback\u2019s path: revision read, one PUT', async () => {
    await running();
    seed();
    await level('change');
    for (const [tool, frame, path] of UPDATES) {
      const from = engine.puts.length;
      const id = hub.command(tool, 'eng-1', { args: frame(), issued_by: 'agent' });
      const answer = await result(id);
      expect(answer, tool).toMatchObject({ status: 'ok' });
      expect(answer.data, tool).toBeUndefined();
      const puts = engine.puts.slice(from);
      expect(
        puts.map((p) => p.path),
        tool,
      ).toEqual([path]);
      expect(puts[0], tool).toMatchObject({
        query: tool === 'channel.update' ? START_EDIT : '',
        contentType: 'application/xml',
      });
      expect(JSON.stringify(answer)).not.toContain('// new');
    }
    expect(engine.definitions.get(A)).toMatchObject({ revision: 4 });
    expect(engine.definitions.get(A)?.body).toMatchObject({
      deployScript: '// new',
      password: PLANTED,
    });
    expect(engine.templates.get(TEMPLATE)).toMatchObject({
      revision: 6,
      body: { properties: { code: '// new' } },
    });
  });

  it('sends nothing for a stale revision; the engine\u2019s 409 is a conflict; never retried', async () => {
    await running();
    seed();
    await level('change');
    const stale = [
      ['channel.update', channelFrame(2)],
      ['code_template.update', templateFrame(4)],
    ] as const;
    for (const [tool, args] of stale) {
      const id = hub.command(tool, 'eng-1', { args, issued_by: 'agent' });
      expect(await result(id), tool).toMatchObject({
        status: 'failed',
        reason: 'revision_conflict',
      });
    }
    expect(engine.puts).toEqual([]);
    engine.putStatus = 409;
    for (const [tool, frame] of UPDATES) {
      const from = engine.puts.length;
      const id = hub.command(tool, 'eng-1', { args: frame(), issued_by: 'agent' });
      expect(await result(id), tool).toMatchObject({
        status: 'failed',
        reason: 'revision_conflict',
      });
      expect(engine.puts.length - from, tool).toBe(1);
    }
  });
});

describe('a person’s save of a channel from the editor (M20 U5a)', () => {
  const HELD = 'made-up-engine-held-pass-4471';
  const TYPED = 'made-up-typed-pass-9925';
  const MASK = '__FIVO_MASKED__';
  const result = (id: string) => hub.waitFor('result', (r) => r.command_id === id);
  const controls = async (controls_enabled: boolean, agent_control_level = 'off') =>
    hub.setConfig([
      await engineConfig('eng-1', {
        controls_enabled,
        agent_control_level,
        ai_channel_changes: 'open',
      }),
      await engineConfig('eng-2'),
    ]);
  const connector = (metaDataId: number, name: string, password: string) => ({
    metaDataId,
    name,
    transportName: 'SMTP Sender',
    properties: { password },
  });
  const held = () => ({
    name: 'made up',
    description: 'old',
    sourceConnector: { metaDataId: 0, name: 'sourceConnector', transportName: 'Channel Reader' },
    destinationConnectors: { connector: [connector(1, 'One', HELD), connector(2, 'Two', HELD)] },
  });
  /** The editor's text: masked as the read masks it, with the person's changes. */
  const edited = (change: (channel: ReturnType<typeof held>) => void = () => {}) => {
    const channel = held();
    for (const c of channel.destinationConnectors.connector) c.properties.password = MASK;
    channel.description = 'new';
    change(channel);
    return JSON.stringify({ channel: { ...channel, id: A, revision: 1 } });
  };
  const frame = (definition: string, expected_revision = 3) => ({
    channel_id: A,
    definition,
    expected_revision,
    restore_masks: true,
  });

  it('restores every masked value from the engine, writes once, and answers the revisions only', async () => {
    await running();
    engine.definitions.set(A, { revision: 3, body: held() });
    // No agent level is involved: a person's save needs only channel controls.
    await controls(true, 'off');
    const id = hub.command('channel.update', 'eng-1', {
      args: frame(
        edited((c) => (c.destinationConnectors.connector[1]!.properties.password = TYPED)),
      ),
    });
    const answer = await result(id);
    expect(answer).toMatchObject({
      status: 'ok',
      data: { revision_before: 3, revision_after: 4, restored: 1 },
    });
    expect(JSON.stringify(answer)).not.toContain(HELD);
    expect(engine.puts).toHaveLength(1);
    // M20: as XML, through the one write helper.
    expect(engine.puts[0]).toMatchObject({
      path: `/api/channels/${A}`,
      query: START_EDIT,
      contentType: expect.stringContaining('application/xml'),
    });
    const put = sentJson(engine.puts[0]!.body) as {
      channel: {
        description: string;
        destinationConnectors: { connector: { properties: { password: string } }[] };
      };
    };
    expect(put.channel.description).toBe('new');
    expect(put.channel.destinationConnectors.connector.map((c) => c.properties.password)).toEqual([
      HELD,
      TYPED,
    ]);
    expect(engine.puts[0]!.body).not.toContain(MASK);
  });

  it('refuses: controls off, another revision, a mask word with no source; nothing is written', async () => {
    await running();
    engine.definitions.set(A, { revision: 3, body: held() });
    await controls(false, 'full');
    const off = hub.command('channel.update', 'eng-1', { args: frame(edited()) });
    expect(await result(off)).toMatchObject({ status: 'refused', reason: 'controls_disabled' });
    await controls(true);
    const moved = hub.command('channel.update', 'eng-1', { args: frame(edited(), 2) });
    expect(await result(moved)).toMatchObject({ status: 'failed', reason: 'revision_moved' });
    const renamed = hub.command('channel.update', 'eng-1', {
      args: frame(edited((c) => (c.destinationConnectors.connector[0]!.name = 'Renamed'))),
    });
    expect(await result(renamed)).toMatchObject({
      status: 'failed',
      reason: 'mask_without_source',
    });
    // The route rule: a connector that keeps its masked password while a property that may
    // decide where it travels changed. Refused with the connector's metaDataId, no write.
    const elsewhere = hub.command('channel.update', 'eng-1', {
      args: frame(
        edited((c) =>
          Object.assign(c.destinationConnectors.connector[1]!.properties, {
            smtpHost: 'other.example.test',
          }),
        ),
      ),
    });
    const routed = await result(elsewhere);
    expect(routed).toMatchObject({
      status: 'failed',
      reason: 'secret_destination_changed',
      data: { connectors: [2] },
    });
    expect(JSON.stringify(routed)).not.toContain(HELD);
    expect(JSON.stringify(routed)).not.toContain('other.example.test');
    expect(engine.puts).toHaveLength(0);
    for (const args of [
      {},
      { ...frame(edited()), restore_masks: false },
      { ...frame(edited()), override: true },
    ]) {
      const bad = hub.command('channel.update', 'eng-1', { args });
      expect(await result(bad)).toMatchObject({ status: 'refused', reason: 'bad_args' });
    }
    // The inventory sync has no path to a save either.
    const system = hub.command('channel.update', 'eng-1', {
      args: frame(edited()),
      issued_by: 'system',
    });
    expect((await result(system)).status).toBe('refused');
    expect(engine.puts).toEqual([]);
  });
});

describe('an agent\u2019s import of a new channel (M10 AC6b2b)', () => {
  const NEW = '77777777-2222-4333-8444-555555555555';
  const PLANTED = 'made-up-planted-pass-8830';
  const MARKER = 'made-up-marker-import-5512';
  const result = (id: string) => hub.waitFor('result', (r) => r.command_id === id);
  const level = async (agent_control_level: string, controls_enabled = true) =>
    hub.setConfig([
      await engineConfig('eng-1', {
        controls_enabled,
        agent_control_level,
        ai_channel_changes: 'open',
      }),
      await engineConfig('eng-2'),
    ]);
  const definitionOf = (id: string) =>
    JSON.stringify({
      channel: {
        id,
        name: 'made-up import',
        deployScript: `// ${MARKER}`,
        sourceConnector: { metaDataId: 0, properties: { password: PLANTED } },
      },
    });
  const frame = (id = NEW) => ({ channel_id: id, definition: definitionOf(id) });

  it('refuses it unless an agent\u2019s, with controls on, at level change or full, with a strict frame', async () => {
    await running();
    await level('full');
    // An agent's frame in a person's name is not a person's create (M20 U5c): never taken.
    const person = hub.command('channel.import', 'eng-1', { args: frame() });
    expect(await result(person)).toMatchObject({ status: 'refused', reason: 'bad_args' });
    for (const args of [
      {},
      // A person's create frame from an agent.
      { ...frame(), name: 'made-up import', stopped: true },
      { ...frame(), override: true },
      { ...frame(), expected_revision: 1 },
      { ...frame(), definition: '' },
      { ...frame(), channel_id: 'not-a-uuid' },
      { definition: definitionOf(NEW) },
    ]) {
      const bad = hub.command('channel.import', 'eng-1', { args, issued_by: 'agent' });
      expect(await result(bad)).toMatchObject({ status: 'refused', reason: 'bad_args' });
    }
    await level('operate');
    const below = hub.command('channel.import', 'eng-1', { args: frame(), issued_by: 'agent' });
    expect(await result(below)).toMatchObject({ status: 'refused', reason: 'agent_level' });
    await level('full', false);
    const off = hub.command('channel.import', 'eng-1', { args: frame(), issued_by: 'agent' });
    expect(await result(off)).toMatchObject({ status: 'refused', reason: 'controls_disabled' });
    expect(engine.posts).toEqual([]);
  });

  it('M20 U5c: a person’s create, with controls on at any agent level, stopped and disabled only', async () => {
    await running();
    const made = (over: object = {}) => ({
      ...(JSON.parse(definitionOf(NEW)) as { channel: object }).channel,
      properties: { initialState: 'STOPPED' },
      exportData: { metadata: { enabled: false } },
      ...over,
    });
    const create = (channel: object, over: object = {}) => ({
      channel_id: NEW,
      name: 'made-up import',
      definition: JSON.stringify({ channel }),
      stopped: true,
      ...over,
    });
    await level('off', false);
    const off = hub.command('channel.import', 'eng-1', { args: create(made()) });
    expect(await result(off)).toMatchObject({ status: 'refused', reason: 'controls_disabled' });
    await level('off');
    const loose = hub.command('channel.import', 'eng-1', {
      args: create(made(), { override: true }),
    });
    expect(await result(loose)).toMatchObject({ status: 'refused', reason: 'bad_args' });
    for (const wrong of [
      { properties: { initialState: 'STARTED' } },
      { exportData: { metadata: { enabled: true } } },
      { id: A },
    ]) {
      const bad = hub.command('channel.import', 'eng-1', { args: create(made(wrong)) });
      expect(await result(bad)).toMatchObject({ status: 'failed', reason: 'bad_definition' });
    }
    expect(engine.posts).toEqual([]);
    const from = engine.requests.length;
    // As a real 4.5.2 answers for an id it does not have.
    engine.noChannelStatus = 204;
    const good = hub.command('channel.import', 'eng-1', { args: create(made()) });
    const answer = await result(good);
    expect(answer).toMatchObject({ status: 'ok', data: { enabled: false, filled: 0 } });
    expect(JSON.stringify(answer)).not.toContain(MARKER);
    expect(engine.posts).toHaveLength(1);
    expect(
      engine.requests.slice(from).filter((r) => /\/_(deploy|start|redeploy)/.test(r.path)),
    ).toEqual([]);
    const again = hub.command('channel.import', 'eng-1', { args: create(made()) });
    expect(await result(again)).toMatchObject({ status: 'failed', reason: 'channel_exists' });
    expect(engine.posts).toHaveLength(1);
  });

  it('reads the id, gets a 404, then posts once with no query; nothing is deployed', async () => {
    await running();
    await level('change');
    const from = engine.requests.length;
    const id = hub.command('channel.import', 'eng-1', { args: frame(), issued_by: 'agent' });
    const answer = await result(id);
    expect(answer).toMatchObject({ status: 'ok' });
    expect(answer.data).toBeUndefined();
    expect(JSON.stringify(answer)).not.toContain(MARKER);
    // M20: the definition goes out as XML.
    expect(engine.posts.map((post) => ({ ...post, body: sentJson(post.body) }))).toEqual([
      {
        path: '/api/channels',
        query: '',
        contentType: 'application/xml',
        body: stamped(JSON.parse(definitionOf(NEW))),
      },
    ]);
    const calls = engine.requests
      .slice(from)
      .filter((r) => r.path === `/api/channels/${NEW}` || r.path === '/api/channels')
      .map((r) => `${r.method} ${r.path}`);
    // M20: and one read after the POST, to see that the engine stored what was sent.
    expect(calls).toEqual([
      `GET /api/channels/${NEW}`,
      'POST /api/channels',
      `GET /api/channels/${NEW}`,
    ]);
    // No deploy, no start, nothing else that changes the engine.
    expect(
      engine.requests.slice(from).filter((r) => /\/_(deploy|start|redeploy)/.test(r.path)),
    ).toEqual([]);
    expect(engine.definitions.get(NEW)?.body).toMatchObject({ name: 'made-up import' });
  });

  it('an id the engine has is channel_exists and nothing is posted; so is any answer but "no such channel"', async () => {
    await running();
    await level('change');
    engine.definitions.set(A, { revision: 3, body: { name: 'made up', sourceConnector: {} } });
    const existing = hub.command('channel.import', 'eng-1', {
      args: frame(A),
      issued_by: 'agent',
    });
    expect(await result(existing)).toMatchObject({ status: 'failed', reason: 'channel_exists' });
    engine.getStatus = 500;
    const trouble = hub.command('channel.import', 'eng-1', { args: frame(), issued_by: 'agent' });
    expect(await result(trouble)).toMatchObject({ status: 'failed', reason: 'channel_exists' });
    engine.getStatus = undefined;
    expect(engine.posts).toEqual([]);
    expect(engine.definitions.get(A)).toMatchObject({ revision: 3 });
  });

  it('an engine error is a fixed code, the POST is never retried, and a frame for another id posts nothing', async () => {
    await running();
    await level('change');
    engine.postStatus = 500;
    const failed = hub.command('channel.import', 'eng-1', { args: frame(), issued_by: 'agent' });
    const answer = await result(failed);
    expect(answer).toMatchObject({ status: 'failed', reason: 'engine_error' });
    expect(JSON.stringify(answer)).not.toContain('made-up');
    expect(engine.posts).toHaveLength(1);
    engine.postStatus = undefined;
    const other = hub.command('channel.import', 'eng-1', {
      args: { channel_id: NEW, definition: definitionOf(A) },
      issued_by: 'agent',
    });
    expect(await result(other)).toMatchObject({ status: 'failed', reason: 'bad_definition' });
    expect(engine.posts).toHaveLength(1);
  });
});

describe('M20 U8a: an engine’s global scripts and configuration map', () => {
  const SECRET_A = 'made-up-map-secret-7731';
  const SECRET_B = 'made-up-map-secret-9902';
  const SCRIPT_PW = 'made-up-script-pw-5510';
  const MASK = '***masked***';
  const SCRIPTS = '/api/server/globalScripts';
  const MAP = '/api/server/configurationMap';
  const result = (id: string) => hub.waitFor('result', (r) => r.command_id === id);
  const level = async (agent_control_level: string, controls_enabled = true) =>
    hub.setConfig([
      await engineConfig('eng-1', {
        controls_enabled,
        agent_control_level,
        ai_channel_changes: 'open',
      }),
      await engineConfig('eng-2'),
    ]);
  const disk = (): string =>
    fs
      .readdirSync(state.dir, { recursive: true, withFileTypes: true })
      .filter((entry) => entry.isFile())
      .map((entry) => fs.readFileSync(path.join(entry.parentPath, entry.name), 'latin1'))
      .join('\n');
  const mapBody = (entries: [string, string, string][]) => ({
    map: {
      entry: entries.map(([key, value, comment]) => ({
        string: key,
        'com.mirth.connect.util.ConfigurationProperty': { value, comment },
      })),
    },
  });
  const scriptsBody = (deploy: string) => ({
    map: {
      entry: [
        { string: ['Deploy', deploy] },
        { string: ['Undeploy', '// undeploy'] },
        { string: ['Preprocessor', 'return message;'] },
        { string: ['Postprocessor', 'return;'] },
      ],
    },
  });
  const seed = () => {
    engine.settings.set(
      MAP,
      mapBody([
        ['db.url', SECRET_A, 'made up'],
        ['api.key', SECRET_B, ''],
      ]),
    );
    engine.settings.set(SCRIPTS, scriptsBody(`var password = "${SCRIPT_PW}";`));
  };
  const current = () => {
    const map = parseConfigurationMap(engine.settings.get(MAP));
    const scripts = parseGlobalScripts(engine.settings.get(SCRIPTS));
    // M38 C1b: an agent names the view digest as its read gives it, keyed by this gateway.
    const given = (read: string, digest: string): string =>
      agentDigest(agentDigestKey(state), [read, 'eng-1', '', ''], digest);
    return {
      mapSha: configurationMapSha256(map),
      mapRaw: configurationMapViewSha256(map),
      mapView: given('read.configuration_map', configurationMapViewSha256(map)),
      scriptsSha: globalScriptsSha256(scripts),
      scriptsRaw: globalScriptsViewSha256(scripts),
      scriptsView: given('read.global_scripts', globalScriptsViewSha256(scripts)),
    };
  };

  it('restores masked values from the engine, writes once, and never lets a value reach a log, the disk or a hub frame', async () => {
    await running();
    seed();
    await level('change');
    const now = current();
    const frame = {
      entries: [
        { key: 'db.url', value: MASK, comment: 'made up' },
        { key: 'api.key', value: MASK, comment: 'now with a comment' },
        { key: 'new.key', value: 'made-up-new-value', comment: '' },
      ],
      expected_view_sha256: now.mapView,
      expected_sha256: now.mapSha,
    };
    const id = hub.command('configuration_map.update', 'eng-1', {
      args: frame,
      issued_by: 'agent',
    });
    const answer = await result(id);
    expect(answer).toMatchObject({ status: 'ok' });
    expect(engine.puts.map((p) => [p.path, p.query])).toEqual([[MAP, '']]);
    const written = parseConfigurationMap(engine.settings.get(MAP));
    expect(written).toEqual([
      { key: 'db.url', value: SECRET_A, comment: 'made up' },
      { key: 'api.key', value: SECRET_B, comment: 'now with a comment' },
      { key: 'new.key', value: 'made-up-new-value', comment: '' },
    ]);
    expect(answer.data).toEqual({ digest: current().mapView });
    // The planted values: only in the engine. Never in a frame the hub sent or received,
    // a log line or the gateway's disk.
    for (const secret of [SECRET_A, SECRET_B]) {
      expect(JSON.stringify(frame)).not.toContain(secret);
      expect(JSON.stringify(hub.received)).not.toContain(secret);
      expect(out.join('\n')).not.toContain(secret);
      expect(disk()).not.toContain(secret);
    }
  });

  it('refuses a placeholder on a new or renamed key, and sends nothing', async () => {
    await running();
    seed();
    await level('full');
    const now = current();
    for (const key of ['brand.new', 'db.URL']) {
      const id = hub.command('configuration_map.update', 'eng-1', {
        args: {
          entries: [{ key, value: MASK, comment: '' }],
          expected_view_sha256: now.mapView,
          expected_sha256: now.mapSha,
        },
        issued_by: 'agent',
      });
      expect(await result(id), key).toMatchObject({
        status: 'failed',
        reason: 'placeholder_unknown',
      });
    }
    expect(engine.puts).toEqual([]);
    expect(out.join('\n')).not.toContain(SECRET_A);
  });

  it('refuses with revision_conflict when either digest differs, and sends nothing', async () => {
    await running();
    seed();
    await level('change');
    const now = current();
    const scripts = {
      deploy: '// new deploy',
      undeploy: '// undeploy',
      preprocessor: 'return message;',
      postprocessor: 'return;',
    };
    for (const [expected_view_sha256, expected_sha256] of [
      [now.scriptsView, 'ab'.repeat(32)],
      ['ab'.repeat(32), now.scriptsSha],
      // M38 C1b: the digest without this gateway's key is no digest of an agent's read.
      [now.scriptsRaw, now.scriptsSha],
    ] as const) {
      const id = hub.command('global_scripts.update', 'eng-1', {
        args: { scripts, expected_view_sha256, expected_sha256 },
        issued_by: 'agent',
      });
      expect(await result(id)).toMatchObject({ status: 'failed', reason: 'revision_conflict' });
    }
    expect(engine.puts).toEqual([]);
    // With both digests right: one PUT, the masked script kept as the engine has it.
    const ok = hub.command('global_scripts.update', 'eng-1', {
      args: {
        scripts: { ...scripts, deploy: `var password = "${MASK}";` },
        expected_view_sha256: now.scriptsView,
        expected_sha256: now.scriptsSha,
      },
      issued_by: 'agent',
    });
    expect(await result(ok)).toMatchObject({ status: 'ok' });
    expect(engine.puts.map((p) => p.path)).toEqual([SCRIPTS]);
    expect(parseGlobalScripts(engine.settings.get(SCRIPTS)).deploy).toContain(SCRIPT_PW);
    expect(JSON.stringify(hub.received)).not.toContain(SCRIPT_PW);
    expect(out.join('\n')).not.toContain(SCRIPT_PW);
  });

  // M20 U8b: the same three updates from a person, saved from the engine's own tabs.
  const TEMPLATE = '33333333-2222-4333-8444-555555555555';
  const templateArgs = (code: string, expected_revision = 5) => ({
    code_template_id: TEMPLATE,
    definition: JSON.stringify({ codeTemplate: { id: TEMPLATE, properties: { code } } }),
    expected_revision,
  });
  const seedTemplate = () =>
    engine.templates.set(TEMPLATE, { revision: 5, body: { properties: { code: '// old' } } });
  const mapArgs = (value: string, agent = false) => {
    const now = current();
    return {
      entries: [
        { key: 'db.url', value: MASK, comment: 'made up' },
        { key: 'api.key', value, comment: '' },
      ],
      expected_view_sha256: agent ? now.mapView : now.mapRaw,
      expected_sha256: now.mapSha,
    };
  };
  const scriptsArgs = (deploy: string, agent = false) => {
    const now = current();
    return {
      scripts: {
        deploy,
        undeploy: '// undeploy',
        preprocessor: 'return message;',
        postprocessor: 'return;',
      },
      expected_view_sha256: agent ? now.scriptsView : now.scriptsRaw,
      expected_sha256: now.scriptsSha,
    };
  };

  it('a person’s three updates: with controls on whatever the agent level, one XML PUT each, never the system’s', async () => {
    await running();
    seed();
    seedTemplate();
    const frames = [
      ['code_template.update', () => templateArgs('// new')],
      ['global_scripts.update', () => scriptsArgs('// new deploy')],
      ['configuration_map.update', () => mapArgs('made-up-typed-value')],
    ] as const;
    await level('off');
    for (const [tool, args] of frames) {
      const system = hub.command(tool, 'eng-1', { args: args(), issued_by: 'system' });
      expect(await result(system), tool).toMatchObject({
        status: 'refused',
        reason: 'tool_not_allowed',
      });
      const strict = hub.command(tool, 'eng-1', { args: { ...args(), override: true } });
      expect(await result(strict), tool).toMatchObject({ status: 'refused', reason: 'bad_args' });
    }
    await level('off', false);
    for (const [tool, args] of frames) {
      const off = hub.command(tool, 'eng-1', { args: args() });
      expect(await result(off), tool).toMatchObject({
        status: 'refused',
        reason: 'controls_disabled',
      });
    }
    expect(engine.puts).toEqual([]);
    await level('off');
    for (const [tool, args] of frames) {
      const saved = hub.command(tool, 'eng-1', { args: args() });
      expect(await result(saved), tool).toMatchObject({ status: 'ok' });
    }
    expect(engine.puts.map((put) => [put.path, put.query, put.contentType.split(';')[0]])).toEqual([
      [`/api/codeTemplates/${TEMPLATE}`, '', 'application/xml'],
      [SCRIPTS, '', 'application/xml'],
      [MAP, '', 'application/xml'],
    ]);
    expect(parseConfigurationMap(engine.settings.get(MAP))).toEqual([
      { key: 'db.url', value: SECRET_A, comment: 'made up' },
      { key: 'api.key', value: 'made-up-typed-value', comment: '' },
    ]);
    // The typed value is in the frame and the engine: no log line, no file, no answer.
    expect(out.join('\n')).not.toContain('made-up-typed-value');
    expect(disk()).not.toContain('made-up-typed-value');
    expect(JSON.stringify(hub.received)).not.toContain('made-up-typed-value');
  });

  it('a person reads the exact code of a failed save, an agent the nearest wire code; a lost answer is never "refused"', async () => {
    await running();
    const make = [
      ['code_template.update', () => templateArgs('// new \u2713 \u00e9')],
      ['global_scripts.update', (agent: boolean) => scriptsArgs('// new \u2713 \u00e9', agent)],
      ['configuration_map.update', (agent: boolean) => mapArgs('made-up \u2713 \u00e9', agent)],
    ] as const;
    await level('full');
    const reasons = async (issued_by?: 'agent') => {
      const found: unknown[] = [];
      for (const [tool, args] of make) {
        seed();
        seedTemplate();
        const id = hub.command(tool, 'eng-1', {
          args: args(issued_by === 'agent'),
          ...(issued_by === undefined ? {} : { issued_by }),
        });
        found.push((await result(id)).reason);
      }
      return found;
    };
    // The engine stores `?` for each character outside ASCII and answers success.
    // eslint-disable-next-line no-control-regex
    engine.storeAs = (text) => text.replace(/[^\u0000-\u007f]/gu, '?');
    expect(await reasons()).toEqual(['stored_differs', 'stored_differs', 'stored_differs']);
    expect(await reasons('agent')).toEqual(['bad_answer', 'bad_answer', 'bad_answer']);
    engine.storeAs = undefined;
    // The engine answers 500: it may have stored it.
    engine.putStatus = 500;
    expect(await reasons()).toEqual(['save_unverified', 'save_unverified', 'save_unverified']);
    expect(await reasons('agent')).toEqual(['engine_error', 'engine_error', 'engine_error']);
    // A plain refusal: nothing was stored.
    engine.putStatus = 400;
    expect(await reasons()).toEqual(['engine_error', 'engine_error', 'engine_error']);
  });

  it('a person’s save of a code template that moved sends nothing; the rollback is a person’s only', async () => {
    await running();
    seedTemplate();
    await level('full');
    const moved = hub.command('code_template.update', 'eng-1', { args: templateArgs('// x', 4) });
    expect(await result(moved)).toMatchObject({ status: 'failed', reason: 'revision_conflict' });
    const byAgent = hub.command('code_template.rollback', 'eng-1', {
      args: templateArgs('// back'),
      issued_by: 'agent',
    });
    expect(await result(byAgent)).toMatchObject({ status: 'refused', reason: 'tool_not_allowed' });
    expect(engine.puts).toEqual([]);
    const back = hub.command('code_template.rollback', 'eng-1', { args: templateArgs('// back') });
    expect(await result(back)).toMatchObject({ status: 'ok' });
    expect(engine.templates.get(TEMPLATE)).toMatchObject({
      revision: 6,
      body: { properties: { code: '// back' } },
    });
  });

  it('refuses an update unless an agent’s at change or full with controls on, and a rollback unless a person’s', async () => {
    await running();
    seed();
    const now = current();
    const args = { entries: [], expected_view_sha256: now.mapView, expected_sha256: now.mapSha };
    await level('operate');
    const below = hub.command('configuration_map.update', 'eng-1', { args, issued_by: 'agent' });
    expect(await result(below)).toMatchObject({ status: 'refused', reason: 'agent_level' });
    await level('full', false);
    const off = hub.command('configuration_map.update', 'eng-1', { args, issued_by: 'agent' });
    expect(await result(off)).toMatchObject({ status: 'refused', reason: 'controls_disabled' });
    await level('full');
    const rollbackArgs = { definition: JSON.stringify(mapBody([])), expected_sha256: now.mapSha };
    const byAgent = hub.command('configuration_map.rollback', 'eng-1', {
      args: rollbackArgs,
      issued_by: 'agent',
    });
    expect(await result(byAgent)).toMatchObject({ status: 'refused', reason: 'tool_not_allowed' });
    expect(engine.puts).toEqual([]);
  });

  it('rolls back a person’s backup exactly, only from the expected digest', async () => {
    await running();
    seed();
    await level('off');
    const stored = JSON.stringify(mapBody([['db.url', 'made-up-older-value', 'older']]));
    const stale = hub.command('configuration_map.rollback', 'eng-1', {
      args: { definition: stored, expected_sha256: 'cd'.repeat(32) },
    });
    expect(await result(stale)).toMatchObject({ status: 'failed', reason: 'revision_conflict' });
    expect(engine.puts).toEqual([]);
    const id = hub.command('configuration_map.rollback', 'eng-1', {
      args: { definition: stored, expected_sha256: current().mapSha },
    });
    expect(await result(id)).toMatchObject({ status: 'ok' });
    // M20: the stored text goes out as XML.
    expect(engine.puts.map((p) => [p.path, sentJson(p.body)])).toEqual([
      [MAP, asRead(JSON.parse(stored))],
    ]);
    expect(parseConfigurationMap(engine.settings.get(MAP))).toEqual([
      { key: 'db.url', value: 'made-up-older-value', comment: 'older' },
    ]);
  });
});

describe('M23: the address a stored login was sealed for', () => {
  /** The engine's login, sealed for `engineId` with the given lock inside. */
  const lockedLogin = (engineId: string, lock: { baseUrl?: string; certSha256?: string }) =>
    sealCredentials(
      fromBase64Url(hub.sealingPublicKey),
      { orgId: hub.orgId, gatewayId: hub.gatewayId, engineId },
      { username: engine.user, password: engine.password, ...lock },
    );
  const withheld = (): Record<string, unknown>[] =>
    (state.read(FILES.log) ?? '')
      .split('\n')
      .filter((line) => line.includes('engine.login_withheld'))
      .map((line) => JSON.parse(line) as Record<string, unknown>);

  it('sends nothing while the configured address is not the locked one, and signs in when it matches again', async () => {
    await enrolled();
    // The address the login was sealed for: a second engine that would take the same login.
    const other = await FakeEngine.start(NAMES);
    try {
      hub.setConfig([
        await engineConfig('eng-1', {
          credentials: await lockedLogin('eng-1', { baseUrl: other.url }),
        }),
      ]);
      await startGateway();
      const held = await hub.waitFor('snapshot', (s) => s.engine_id === 'eng-1');
      expect(held.engine).toMatchObject({ reachable: false, code: 'credentials_unreadable' });
      expect(held.channels).toBeNull();
      // Several polls later still nothing was asked of the configured engine, and the other
      // address was never contacted.
      await sleep(300);
      expect(engine.loginAttempts).toBe(0);
      expect(engine.requests).toEqual([]);
      expect(other.connections).toBe(0);
      expect(gateway?.status().engines).toMatchObject([{ engine_id: 'eng-1', answering: false }]);
      // The log says why once, with the engine id and a fixed code: never an address.
      expect(withheld()).toHaveLength(1);
      expect(withheld()[0]).toMatchObject({ engine_id: 'eng-1', code: 'address_mismatch' });
      const logged = state.read(FILES.log) ?? '';
      for (const never of [engine.url, other.url, engine.user, engine.password]) {
        expect(logged).not.toContain(never);
      }

      // The address matches again (the same one, written differently): the next poll signs in.
      const from = hub.received.length;
      const port = new URL(engine.url).port;
      hub.setConfig([
        await engineConfig('eng-1', {
          credentials: await lockedLogin('eng-1', { baseUrl: `HTTPS://127.0.0.1:0${port}/` }),
        }),
      ]);
      const back = await hub.waitFor(
        'snapshot',
        (s) => s.engine_id === 'eng-1' && s.channels !== null,
        from,
      );
      expect(back.engine).toMatchObject({ reachable: true, code: 'ok' });
      expect(engine.loginAttempts).toBe(1);
      expect(engine.logins).toBe(1);
      expect(other.connections).toBe(0);
    } finally {
      await other.close();
    }
  });

  it('a config that moves the engine to another address does not take the locked login with it', async () => {
    await enrolled();
    const other = await FakeEngine.start(NAMES);
    try {
      const credentials = await lockedLogin('eng-1', { baseUrl: engine.url });
      hub.setConfig([await engineConfig('eng-1', { credentials })]);
      await startGateway();
      await hub.waitFor('snapshot', (s) => s.engine_id === 'eng-1' && s.channels !== null);
      expect(engine.logins).toBe(1);

      // The same sealed login beside another address, which has the same server id and
      // would accept the login.
      const from = hub.received.length;
      hub.setConfig([
        await engineConfig('eng-1', {
          credentials,
          base_url: other.url,
          fingerprint: other.fingerprint,
        }),
      ]);
      const moved = await hub.waitFor(
        'snapshot',
        (s) => s.engine_id === 'eng-1' && !s.engine.reachable,
        from,
      );
      expect(moved.engine.code).toBe('credentials_unreadable');
      await sleep(300);
      expect(other.loginAttempts).toBe(0);
      expect(other.requests).toEqual([]);
      expect(engine.loginAttempts).toBe(1);

      // Positive control: a login without a lock goes with the address, as before M23.
      const next = hub.received.length;
      hub.setConfig([
        await engineConfig('eng-1', {
          credentials: await lockedLogin('eng-1', {}),
          base_url: other.url,
          fingerprint: other.fingerprint,
        }),
      ]);
      await hub.waitFor('snapshot', (s) => s.engine_id === 'eng-1' && s.channels !== null, next);
      expect(other.logins).toBe(1);
    } finally {
      await other.close();
    }
  });

  it('after a certificate renewal the stored login still works: its certSha256 is the old one, the pin in the config rules', async () => {
    await enrolled();
    // What a renewal leaves behind: the config pins the certificate the engine has now, and
    // the login sealed at registration still names the one it had then.
    const oldCertificate = engine.fingerprint.replace(
      /^../,
      engine.fingerprint.startsWith('00') ? '11' : '00',
    );
    hub.setConfig([
      await engineConfig('eng-1', {
        credentials: await lockedLogin('eng-1', {
          baseUrl: engine.url,
          certSha256: oldCertificate,
        }),
      }),
      // A login without any lock, as every login before M23.
      await engineConfig('eng-2'),
    ]);
    await startGateway();
    for (const id of ['eng-1', 'eng-2']) {
      const snapshot = await hub.waitFor(
        'snapshot',
        (s) => s.engine_id === id && s.channels !== null,
      );
      expect(snapshot.engine).toMatchObject({ reachable: true, code: 'ok' });
    }
    expect(engine.logins).toBe(2);
    expect(withheld()).toEqual([]);
  });
});

describe('why the certificate stores of an engine are not read', () => {
  const codesOf = (frame: Payload<'certificates'>) => {
    const pass = joinCertificates([frame.data]);
    return [pass?.keystore_scan_code, pass?.truststore_scan_code];
  };
  const start = async (over: Partial<GatewayOptions>) => {
    await enrolled();
    hub.setConfig([await engineConfig('eng-1')]);
    gateway = new Gateway({
      state,
      version: 'test',
      log: fileLogger(state),
      statusPort: 0,
      timing,
      ...over,
    });
    await gateway.start();
    await hub.waitFor('snapshot', (snapshot) => snapshot.channels !== null);
    // The pass alone: the fake engine has none of the facts that an inventory pass reads first.
    await gateway.certificates.run('eng-1', gateway.pool.get('eng-1')!, []);
  };

  it('an engine on another machine: its own code, older words after a refusal, and no host in a frame', async () => {
    await start({ placeOfEngine: async () => 'another_machine' });
    const first = await hub.waitFor('certificates', () => true);
    expect(codesOf(first)).toEqual(['engine_on_another_machine', 'engine_on_another_machine']);
    // The hub of before the code answers as it does for any pass that does not check.
    hub.send('error', {
      code: 'certificates_rejected',
      message: 'the certificates of this pass were not stored',
      engine_id: 'eng-1',
    });
    const second = await hub.waitFor('certificates', (f) => f.pass !== first.pass);
    expect(codesOf(second)).toEqual(['no_properties', 'no_properties']);
    for (const frame of [first, second]) {
      expect(frame.data).not.toContain(new URL(engine.url).host);
      expect(frame.data).not.toContain('127.0.0.1');
    }
    expect(state.read(FILES.log)).toContain('engine_not_on_this_host');
  });

  it('a name that is not known to be elsewhere stays no_properties', async () => {
    await start({ placeOfEngine: async () => 'unknown' });
    const frame = await hub.waitFor('certificates', () => true);
    expect(codesOf(frame)).toEqual(['no_properties', 'no_properties']);
    expect(state.read(FILES.log)).toContain('engine_address_not_resolved');
  });
});
