import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { fromBase64Url, sealCredentials } from '@fivo/protocol';
import type { AnyEnvelope } from '@fivo/protocol';
import { runCli } from '../src/cli';
import { Gateway } from '../src/gateway';
import { fileLogger } from '../src/log';
import { StateDir } from '../src/state';
import { FakeDeployEngine, MARKER, deployChannelId } from './helpers/fake-deploy-engine';
import { FakeHub, TEST_HEARTBEAT_MS } from './helpers/fake-hub';

// M17 F1, gateway half (openspec/changes/gateway-deployment-facts, task 3.1): with both
// switches absent, nothing changes.
//
// One scripted run of the whole gateway against a fake hub and a fake engine: connect, polls,
// a save, a redeploy, an outage with two redeploys and an undeploy, the reconnect, a facts
// pass, and backups at agent control level off (the sync's, an agent's, a person's). Every
// frame the hub received, every engine call and every log line is recorded per step, times
// and random ids replaced. The recording in test/fixtures was made by this same file with
// the gateway, protocol and connector sources as they were before the change (the branch's
// base); the run on this code must give exactly that recording. The same run with the
// switches on must not: that is the control.
//
// This file uses nothing the change added to the sources, so it runs on the base as it is.
// `FIVO_RECORD_BASELINE=1` writes the recording instead of comparing. Every name is made up.

const GOLDEN = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  'fixtures',
  'deployment-facts-off.recording.json',
);
const A = deployChannelId(1);
const B = deployChannelId(2);
const timing = { backoffMinMs: 20, backoffMaxMs: 80, heartbeatMs: TEST_HEARTBEAT_MS, repollMs: 40 };
const TIMES = new Set([
  'taken_at',
  'checked_at',
  'at',
  'seen_at',
  'still_at',
  'sampled_at',
  'server_time',
]);

interface Step {
  name: string;
  /** `type engine` -> the payloads of that kind, in the order they arrived. */
  frames: Record<string, unknown[]>;
  /** `METHOD path` of every engine call of the step, sorted. */
  calls: string[];
  /** Level, event and fields of every log line of the step, sorted. */
  logs: string[];
}
interface Recording {
  steps: Step[];
  /** The files in the state folder at the end. */
  files: string[];
}

function normal(value: unknown, key = ''): unknown {
  if (TIMES.has(key) && typeof value === 'number') return '<time>';
  if (key === 'command_id') return '<id>';
  if (key === 'definition' && typeof value === 'string') return `<definition ${value.length}>`;
  if (key === 'data' && typeof value === 'string') return normal(JSON.parse(value));
  if (Array.isArray(value)) return value.map((item) => normal(item));
  if (typeof value === 'object' && value !== null) {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, normal(v, k)]));
  }
  return value;
}

const folders: string[] = [];
let hub: FakeHub | undefined;
let engine: FakeDeployEngine | undefined;
let gateway: Gateway | undefined;

function tempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-gw-recording-'));
  folders.push(dir);
  return dir;
}
const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

async function closeAll(): Promise<void> {
  await gateway?.stop();
  gateway = undefined;
  await hub?.close();
  hub = undefined;
  await engine?.close();
  engine = undefined;
}
afterEach(async () => {
  await closeAll();
  for (const dir of folders.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

interface Run {
  recording: Recording;
  frames: AnyEnvelope[];
  logText: string;
  diskText: string;
  results: Record<string, { status: string; reason?: string | undefined }>;
  truth: (channelId: string, deployedAt: number) => number | undefined;
}

/** The scripted run. `switches` go into the config of eng-1 only. */
async function run(switches: Record<string, unknown>): Promise<Run> {
  const theHub = (hub = await FakeHub.start());
  const fake = (engine = await FakeDeployEngine.start(2));
  // A is deployed at revision 1 and was saved twice since.
  fake.save(A, 2);
  const state = new StateDir(tempDir());
  const ca = path.join(tempDir(), 'hub-ca.pem');
  fs.writeFileSync(ca, theHub.caPem);
  const enrolled = await runCli(
    ['enroll', 'made-up-enrollment-token-0001', '--url', theHub.url, '--ca', ca],
    { env: { FIVO_GATEWAY_STATE: state.dir }, out: () => undefined },
  );
  expect(enrolled).toBe(0);
  const engineConfig = async (engineId: string, overrides: Record<string, unknown> = {}) => ({
    engine_id: engineId,
    base_url: fake.url,
    fingerprint: fake.fingerprint,
    server_id: fake.serverId,
    credentials: await sealCredentials(
      fromBase64Url(theHub.sealingPublicKey),
      { orgId: theHub.orgId, gatewayId: theHub.gatewayId, engineId },
      { username: fake.user, password: fake.password },
    ),
    ...overrides,
  });
  theHub.setConfig([
    await engineConfig('eng-1', { controls_enabled: true, ...switches }),
    await engineConfig('eng-2'),
  ]);
  const running = (gateway = new Gateway({
    state,
    version: 'test',
    log: fileLogger(state),
    timing,
    // The keystore scan and the handshake probe look at this machine: off, for a run that
    // is the same everywhere.
    env: { FIVO_GATEWAY_KEYSTORE_SCAN: '0', FIVO_GATEWAY_TLS_PROBE: '0' },
  }));

  const steps: Step[] = [];
  const marks = { frames: 0, calls: 0, logs: 0 };
  const logLines = (): string[] => (state.read('gateway.log') ?? '').split('\n').filter(Boolean);
  /** Log lines other than the link's own: its retries go on for as long as an outage lasts. */
  const quietLines = (): number =>
    logLines().filter((line) => !line.includes('"event":"link.')).length;
  /** Waits until neither a frame nor an engine call has come for a while. */
  const settle = async (): Promise<void> => {
    for (let round = 0; ; round++) {
      if (round > 25) {
        throw new Error(
          `the run does not settle: ${JSON.stringify(logLines().slice(-6))} ${JSON.stringify(fake.requests.slice(-6))} ${JSON.stringify(theHub.received.slice(-3).map((e) => e.type))}`,
        );
      }
      const before = [theHub.received.length, fake.requests.length, quietLines()].join();
      await sleep(700);
      // Only on the code after the change: the tracker's reads in flight.
      await (
        running as unknown as { deployments?: { idle?: () => Promise<void> } }
      ).deployments?.idle?.();
      if (before === [theHub.received.length, fake.requests.length, quietLines()].join()) return;
    }
  };
  const mark = async (name: string): Promise<void> => {
    await settle();
    const frames: Record<string, unknown[]> = {};
    for (const envelope of theHub.received.slice(marks.frames)) {
      const payload = envelope.payload as { engine_id?: string };
      (frames[`${envelope.type} ${payload.engine_id ?? '-'}`] ??= []).push(normal(payload));
    }
    const logs = logLines()
      .slice(marks.logs)
      .map((line) => {
        const { level, event, ...fields } = JSON.parse(line) as Record<string, unknown>;
        delete fields.at;
        return `${String(level)} ${String(event)} ${JSON.stringify(normal(fields))}`;
      })
      // How often the link retried during the outage depends on the clock, not on the code.
      .filter((line) => !/^\w+ link\./.test(line));
    steps.push({
      name,
      frames: Object.fromEntries(Object.entries(frames).sort(([a], [b]) => a.localeCompare(b))),
      calls: fake.requests
        .slice(marks.calls)
        .map((request) => `${request.method} ${request.path}`)
        .sort(),
      logs: logs.sort(),
    });
    marks.frames = theHub.received.length;
    marks.calls = fake.requests.length;
    marks.logs = logLines().length;
  };
  const pollBoth = async (): Promise<void> => {
    await running.poller.poll('eng-1');
    await running.poller.poll('eng-2');
  };
  const connected = async (from: number, facts: boolean): Promise<void> => {
    for (const id of ['eng-1', 'eng-2']) {
      await theHub.waitFor('snapshot', (s) => s.engine_id === id && s.channels !== null, from);
      if (facts) await theHub.waitFor('facts', (f) => f.engine_id === id, from);
    }
  };

  await running.start();
  await connected(0, false);
  await mark('connect');

  // A first connect has no config yet when the link comes up: the first facts pass is the
  // timer's. Asked for here, as the timer would.
  await running.inventory.run('eng-1');
  await running.inventory.run('eng-2');
  await mark('the first facts passes');

  await pollBoth();
  await running.poller.poll('eng-1');
  await mark('polls');

  fake.save(A);
  await pollBoth();
  await mark('a save');

  fake.deploy(A);
  await pollBoth();
  await mark('a redeploy');

  theHub.setOffline(true);
  while (running.link.state === 'up') await sleep(10);
  fake.save(B);
  fake.deploy(B);
  await pollBoth();
  fake.deploy(B);
  await pollBoth();
  fake.undeploy(A);
  await pollBoth();
  await mark('an outage');

  const from = theHub.received.length;
  theHub.setOffline(false);
  await connected(from, true);
  await mark('the reconnect');

  fake.save(B);
  await running.inventory.run('eng-1');
  await mark('a facts pass');

  const results: Run['results'] = {};
  const backup = async (name: string, engineId: string, issuedBy?: string): Promise<void> => {
    const id = theHub.command('backup.channel', engineId, {
      args: { channel_id: B },
      ...(issuedBy === undefined ? {} : { issued_by: issuedBy }),
    });
    const answer = await theHub.waitFor('result', (r) => r.command_id === id);
    results[name] = { status: answer.status, reason: answer.reason };
  };
  await backup('system', 'eng-1', 'system');
  await backup('agent', 'eng-1', 'agent');
  await backup('person', 'eng-1');
  await backup('system, other engine', 'eng-2', 'system');
  await backup('person, other engine', 'eng-2');
  await mark('backups at level off');

  await running.stop();
  gateway = undefined;
  const files = fs
    .readdirSync(state.dir, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile());
  const out: Run = {
    recording: { steps, files: files.map((entry) => entry.name).sort() },
    frames: [...theHub.received],
    logText: logLines().join('\n'),
    diskText: files
      .map((entry) => fs.readFileSync(path.join(entry.parentPath, entry.name), 'latin1'))
      .join('\n'),
    results,
    truth: (channelId, deployedAt) => fake.truth(channelId, deployedAt),
  };
  await closeAll();
  return out;
}

describe('with both switches absent, nothing changes (3.1)', () => {
  it('the recorded run equals the recording made before the change: same frames, same engine calls, same refusals, same log lines, same files', async () => {
    const { recording, frames, results } = await run({});
    if (process.env.FIVO_RECORD_BASELINE === '1') {
      fs.mkdirSync(path.dirname(GOLDEN), { recursive: true });
      fs.writeFileSync(GOLDEN, `${JSON.stringify(recording, null, 2)}\n`);
      return;
    }
    const golden = JSON.parse(fs.readFileSync(GOLDEN, 'utf8')) as Recording;
    expect(recording.steps.map((step) => step.name)).toEqual(golden.steps.map((s) => s.name));
    for (const [n, step] of recording.steps.entries()) {
      expect(step, `step "${step.name}"`).toEqual(golden.steps[n]);
    }
    expect(recording).toEqual(golden);
    // What the recording holds, said out loud.
    expect(frames.some((envelope) => (envelope.type as string) === 'deployments')).toBe(false);
    expect(recording.files).not.toContain('deployments.json');
    expect(results).toEqual({
      system: { status: 'refused', reason: 'agent_control_off' },
      agent: { status: 'refused', reason: 'agent_control_off' },
      person: { status: 'ok', reason: undefined },
      'system, other engine': { status: 'refused', reason: 'agent_control_off' },
      'person, other engine': { status: 'refused', reason: 'controls_disabled' },
    });
    const calls = recording.steps.flatMap((step) => step.calls);
    expect(calls.filter((call) => call.endsWith('/status'))).toEqual([]);
    // The recording is not empty: it holds the run.
    expect(calls.length).toBeGreaterThan(40);
    expect(recording.steps.find((s) => s.name === 'the reconnect')?.frames).toHaveProperty(
      'snapshot eng-1',
    );
  }, 120_000);

  it.skipIf(process.env.FIVO_RECORD_BASELINE === '1')(
    'the control: the same run with the switches on for one engine of two differs, for that engine only',
    async () => {
      const golden = JSON.parse(fs.readFileSync(GOLDEN, 'utf8')) as Recording;
      const { recording, frames, logText, diskText, results, truth } = await run({
        deployment_facts: true,
        keep_versions: true,
      });
      expect(recording).not.toEqual(golden);
      expect(recording.files).toContain('deployments.json');
      const names = recording.steps.map((step) => step.name);
      const differing = names.filter(
        (_name, n) => JSON.stringify(recording.steps[n]) !== JSON.stringify(golden.steps[n]),
      );
      // Every step differs but the facts passes asked for by hand: they are the same pass.
      expect(differing).toEqual(names.filter((name) => name !== 'the first facts passes'));

      // One engine of two: deployments of eng-1 are sent and none of eng-2.
      const deployments = frames.flatMap((envelope) =>
        envelope.type === 'deployments' ? [envelope.payload] : [],
      );
      expect(deployments.length).toBeGreaterThan(5);
      expect(new Set(deployments.map((frame) => frame.engine_id))).toEqual(new Set(['eng-1']));
      const items = deployments.flatMap((frame) => frame.items);
      // A number that is sent is the one the engine deployed; A was deployed at 1, saved to 3.
      for (const item of items) {
        if (item.revision !== null)
          expect(item.revision).toBe(truth(item.channel_id, item.deployed_at));
      }
      expect(items.find((item) => item.channel_id === A && item.revision !== null)).toMatchObject({
        revision: 1,
        revision_delta: 2,
      });
      // The outage: both deployments of B arrive after the reconnect, in order, and A's end.
      const reconnect = (
        recording.steps.find((step) => step.name === 'the reconnect')?.frames[
          'deployments eng-1'
        ] as { complete: boolean; items: { channel_id: string; ended: unknown }[] }[]
      ).slice();
      expect(reconnect[0]?.complete).toBe(false);
      const waited = reconnect[0]?.items ?? [];
      expect(
        waited.filter((item) => item.channel_id === B).map((item) => item.ended !== null),
      ).toEqual([true, true, false]);
      expect(
        waited.filter((item) => item.channel_id === A).map((item) => item.ended !== null),
      ).toEqual([true]);
      expect(reconnect.at(-1)).toMatchObject({ complete: true });
      // The save was noticed at the next status check: a facts pass in that step.
      const save = recording.steps.find((step) => step.name === 'a save');
      expect(save?.calls).toContain('GET /api/server/channelMetadata');
      expect(save?.frames).toHaveProperty('facts eng-1');
      expect(golden.steps.find((step) => step.name === 'a save')?.frames).not.toHaveProperty(
        'facts eng-1',
      );
      // The sync's copy is answered at level off where versions are kept; the rest as before.
      expect(results).toEqual({
        system: { status: 'ok', reason: undefined },
        agent: { status: 'refused', reason: 'agent_control_off' },
        person: { status: 'ok', reason: undefined },
        'system, other engine': { status: 'refused', reason: 'agent_control_off' },
        'person, other engine': { status: 'refused', reason: 'controls_disabled' },
      });

      // 3.7: nothing of a definition in a frame of the tracker or the passes, a log line or a
      // state file. The backup answers carry the whole definition to the hub by design
      // (D-86); they are the control that this search finds the marker.
      const isBackupAnswer = (envelope: AnyEnvelope): boolean =>
        envelope.type === 'result' && typeof envelope.payload.data?.definition === 'string';
      const others = JSON.stringify(frames.filter((envelope) => !isBackupAnswer(envelope)));
      expect(others.length).toBeGreaterThan(5000);
      expect(others).not.toContain(MARKER);
      expect(logText).not.toContain(MARKER);
      expect(diskText).not.toContain(MARKER);
      expect(diskText).toContain('deployments.listed');
      expect(JSON.stringify(frames.filter(isBackupAnswer))).toContain(MARKER);
    },
    120_000,
  );
});
