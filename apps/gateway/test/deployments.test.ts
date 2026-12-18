import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { EngineSession } from '@fivo/engine-connector';
import {
  DEPLOYMENTS_MAX_WAITING,
  deploymentsPayloadSchema,
  engineConfigSchema,
  joinFacts,
} from '@fivo/protocol';
import type { DeploymentItem, EngineConfig, Payload } from '@fivo/protocol';
import { BackupRunner } from '../src/backups';
import { DEPLOYMENTS_FILE, DeploymentStore } from '../src/deployment-store';
import { DeploymentFacts } from '../src/deployments';
import type { DeploymentLimits } from '../src/deployments';
import { InventorySync } from '../src/inventory';
import type { Logger } from '../src/log';
import { Poller } from '../src/poller';
import { DiskQueue } from '../src/queue';
import { StateDir } from '../src/state';
import { FakeDeployEngine, MARKER, deployChannelId } from './helpers/fake-deploy-engine';

// M17 F1, gateway half (openspec/changes/gateway-deployment-facts): the deployment tracker
// with the real poller, the real inventory pass, the real engine session and allow-list, a
// fake engine that works out the delta as the real one does, and a link that is up or down.
// Every name is made up.

const ENGINE = 'eng-1';
const A = deployChannelId(1);
const B = deployChannelId(2);

const folders: string[] = [];
const engines: FakeDeployEngine[] = [];
function tempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-deploy-test-'));
  folders.push(dir);
  return dir;
}
afterEach(async () => {
  for (const engine of engines.splice(0)) await engine.close();
  for (const dir of folders.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

interface BenchOptions {
  channels?: number;
  config?: Partial<EngineConfig>;
  limits?: Partial<DeploymentLimits>;
  dir?: string;
  engine?: FakeDeployEngine;
}

async function bench(options: BenchOptions = {}) {
  const engine = options.engine ?? (await FakeDeployEngine.start(options.channels ?? 0));
  if (options.engine === undefined) engines.push(engine);
  const state = new StateDir(options.dir ?? tempDir());
  const session = new EngineSession({
    baseUrl: engine.url,
    fingerprint: engine.fingerprint,
    serverId: engine.serverId,
    credentials: async () => ({ username: engine.user, password: engine.password }),
  });
  const link = { up: true };
  const frames: Payload<'deployments'>[] = [];
  const facts: Payload<'facts'>[] = [];
  const logs: string[] = [];
  const note = (event: string, fields?: unknown) => logs.push(JSON.stringify({ event, fields }));
  const log = { info: note, warn: note, error: note } as unknown as Logger;
  /** The tracker's local clock: moved by hand. */
  const clock = { t: 0 };
  let now = 1_000_000;
  const config = engineConfigSchema.parse({
    engine_id: ENGINE,
    base_url: engine.url,
    fingerprint: engine.fingerprint,
    server_id: engine.serverId,
    deployment_facts: true,
    ...options.config,
  });
  const passes: Promise<void>[] = [];
  const inventory = new InventorySync({
    session: () => session,
    send: async (payload) => {
      if (!link.up) return false;
      facts.push(payload);
      return true;
    },
    now: () => now,
    log,
    intervalMs: 3_600_000,
  });
  const tracker = new DeploymentFacts({
    state,
    session: () => session,
    send: async (payload) => {
      if (!link.up) return false;
      // Every frame that goes out is a valid frame.
      frames.push(deploymentsPayloadSchema.parse(structuredClone(payload)));
      return true;
    },
    now: () => (now += 1000),
    log,
    lastRead: (id) => inventory.lastRead(id),
    requestPass: (id) => {
      const pass = inventory.run(id);
      passes.push(pass);
      return pass;
    },
    clock: () => clock.t,
    ...(options.limits === undefined ? {} : { limits: options.limits }),
  });
  const poller = new Poller({
    session: () => session,
    send: async () => link.up,
    queue: new DiskQueue(state),
    now: () => now,
    log,
    afterPoll: (id, statuses, tookMs, snapshot) => tracker.observe(id, statuses, tookMs, snapshot),
  });
  poller.configure([config]);
  poller.stop();
  inventory.configure([config]);
  inventory.stop();
  tracker.configure([config]);
  const settle = async (): Promise<void> => {
    await tracker.idle();
    await Promise.all(passes);
    await tracker.idle();
  };
  /** One status check and everything it starts. */
  const check = async (snapshot = false): Promise<void> => {
    await poller.poll(ENGINE, snapshot);
    await settle();
  };
  const items = (from = 0): DeploymentItem[] => frames.slice(from).flatMap((frame) => frame.items);
  return {
    engine,
    state,
    session,
    link,
    frames,
    facts,
    logs,
    clock,
    tracker,
    poller,
    inventory,
    config,
    passes,
    check,
    settle,
    items,
    /** A new connection: the snapshot poll, then what follows it. */
    connect: async (): Promise<void> => {
      link.up = true;
      tracker.linkUp();
      await check(true);
    },
    /** The last item sent for a channel. */
    latest: (channelId: string): DeploymentItem | undefined =>
      items()
        .filter((item) => item.channel_id === channelId)
        .at(-1),
    definitionReads: (): number => engine.count((p) => /^\/api\/channels\/[0-9a-f-]{36}$/.test(p)),
    statusReads: (): number => engine.count((p) => p.endsWith('/status')),
    listReads: (): number => engine.count((p) => p === '/api/channels/idsAndNames'),
  };
}

/** A wrong revision is never reported: every number sent is the one the engine deployed. */
function expectOnlyTrueRevisions(engine: FakeDeployEngine, sent: readonly DeploymentItem[]): void {
  for (const item of sent) {
    if (item.revision === null) continue;
    expect(item.revision, `${item.channel_id} deployed at ${item.deployed_at}`).toBe(
      engine.truth(item.channel_id, item.deployed_at),
    );
  }
}

const isDefinition = (p: string): boolean => /^\/api\/channels\/[0-9a-f-]{36}$/.test(p);
const isStatus = (p: string): boolean => p.endsWith('/status');

describe('deployments are reported as they are seen (2.1)', () => {
  it('on connect: every present deployment, the last frame complete, after what changed', async () => {
    const b = await bench({ channels: 3 });
    b.engine.undeploy(deployChannelId(3));
    await b.connect();
    const list = b.frames.find((frame) => frame.complete);
    expect(list?.items.map((item) => item.channel_id)).toEqual([A, B]);
    expect(list?.items.every((item) => item.ended === null && item.revision_delta === 0)).toBe(
      true,
    );
    expect(list?.items.map((item) => item.deployed_at)).toEqual([
      b.engine.channels.get(A)?.deployed?.at,
      b.engine.channels.get(B)?.deployed?.at,
    ]);
    // A quiet check sends nothing more (the revisions were proved after the connect).
    await b.check();
    const quiet = b.frames.length;
    await b.check();
    expect(b.frames.length).toBe(quiet);
    expectOnlyTrueRevisions(b.engine, b.items());
  });

  it('a new deployment time, a changed number of saves and the template flag each send the item', async () => {
    const b = await bench({ channels: 1 });
    await b.connect();
    let from = b.frames.length;
    b.engine.save(A, 2);
    await b.check();
    expect(b.items(from)).toMatchObject([{ channel_id: A, revision_delta: 2, revision: 1 }]);
    from = b.frames.length;
    b.engine.saveTemplateOf(A);
    await b.check();
    expect(b.items(from)).toMatchObject([{ channel_id: A, code_templates_changed: true }]);
    from = b.frames.length;
    const before = b.engine.channels.get(A)?.deployed?.at;
    b.engine.deploy(A);
    await b.check();
    const sent = b.items(from);
    // The old deployment ends between the two checks; the new one is present.
    expect(sent[0]).toMatchObject({ channel_id: A, deployed_at: before, revision: 1 });
    expect(sent[0]?.ended?.still_at).toBeLessThan(sent[0]?.ended?.seen_at ?? 0);
    expect(sent[1]).toMatchObject({
      channel_id: A,
      deployed_at: b.engine.channels.get(A)?.deployed?.at,
      ended: null,
      revision_delta: 0,
      code_templates_changed: false,
    });
    expect(b.frames.slice(from).every((frame) => !frame.complete)).toBe(true);
    expect(b.latest(A)?.revision).toBe(3);
    expectOnlyTrueRevisions(b.engine, b.items());
  });

  it('undeployed: an end with the times of both checks; a removed channel ends too', async () => {
    const b = await bench({ channels: 2 });
    await b.connect();
    await b.check();
    const from = b.frames.length;
    b.engine.undeploy(A);
    b.engine.remove(B);
    await b.check();
    const ended = b.items(from);
    expect(ended.map((item) => item.channel_id).sort()).toEqual([A, B]);
    for (const item of ended) {
      expect(item.ended).not.toBeNull();
      expect(item.ended?.still_at).toBeLessThan(item.ended?.seen_at ?? 0);
      expect(item.revision).toBe(1);
    }
    expect(b.tracker.present(ENGINE)).toEqual([]);
    // The next connect lists nothing, and says so: one empty complete frame.
    const list = b.frames.length;
    await b.connect();
    expect(b.frames.slice(list)).toMatchObject([{ complete: true, items: [] }]);
  });

  it('a failed check concludes nothing: no end is sent while the engine does not answer', async () => {
    const b = await bench({ channels: 1 });
    await b.connect();
    await b.check();
    const from = b.frames.length;
    b.engine.failing.add('/api/channels/statuses');
    await b.check();
    b.engine.failing.clear();
    await b.check();
    expect(b.frames.length).toBe(from);
    expect(b.tracker.present(ENGINE)).toHaveLength(1);
  });

  it('an engine that sends no template flag reads as false, and a status without the fields is no deployment', async () => {
    const b = await bench({ channels: 1 });
    b.engine.omitTemplatesFlag = true;
    b.engine.add(B, 'Made-up feed 2');
    await b.connect();
    expect(b.frames.find((frame) => frame.complete)?.items).toMatchObject([
      { channel_id: A, code_templates_changed: false },
    ]);
  });

  it('a long list goes in several frames, only the last complete, nothing in between', async () => {
    const b = await bench({ channels: 1201, limits: { perCheck: 0 } });
    await b.connect();
    // First what changed (every deployment is new to this gateway), then the list.
    const complete = b.frames.findIndex((frame) => frame.complete);
    const parts = b.frames.slice(complete - 2, complete + 1);
    expect(parts.map((frame) => frame.items.length)).toEqual([500, 500, 201]);
    expect(parts.map((frame) => frame.complete)).toEqual([false, false, true]);
    expect(new Set(parts.map((frame) => frame.taken_at)).size).toBe(1);
    expect(new Set(parts.flatMap((frame) => frame.items.map((item) => item.channel_id))).size).toBe(
      1201,
    );
    expect(complete).toBe(b.frames.length - 1);
  }, 60_000);

  it('one engine of two: nothing is sent, read or kept for the engine whose switch is off', async () => {
    const b = await bench({ channels: 2, config: { deployment_facts: undefined } });
    await b.connect();
    b.engine.save(A);
    b.engine.deploy(A);
    await b.check();
    expect(b.frames).toEqual([]);
    expect(b.definitionReads() + b.statusReads()).toBe(0);
    expect(b.engine.count((p) => p === '/api/server/channelMetadata')).toBe(0);
    expect(fs.existsSync(b.state.path(DEPLOYMENTS_FILE))).toBe(false);
    expect(b.logs.filter((line) => /deployments\.|versions\./.test(line))).toEqual([]);
  });
});

describe('the deployed revision is proven or unknown (2.2, 3.2)', () => {
  it('deployed at revision 5, then saved twice: 5', async () => {
    const b = await bench();
    b.engine.add(A, 'Made-up feed 1');
    b.engine.save(A, 4);
    b.engine.deploy(A);
    b.engine.save(A, 2);
    await b.connect();
    expect(b.engine.channels.get(A)?.revision).toBe(7);
    expect(b.items()[0]).toMatchObject({ channel_id: A, revision: null, revision_delta: 2 });
    expect(b.latest(A)).toMatchObject({ revision: 5, revision_delta: 2, ended: null });
    // Status, definition, status: three reads, once.
    expect([b.statusReads(), b.definitionReads()]).toEqual([2, 1]);
    await b.check();
    expect([b.statusReads(), b.definitionReads()]).toEqual([2, 1]);
  });

  it.each([
    ['before the revision is read', 1],
    ['after the revision is read', 2],
  ])(
    'a save %s: nothing from that try, the right number from the next quiet one',
    async (_n, at) => {
      const b = await bench();
      b.engine.add(A, 'Made-up feed 1');
      b.engine.save(A, 2);
      b.engine.deploy(A);
      let reads = 0;
      b.engine.onRequest = (_method, p) => {
        // Someone saves between two of the three reads of the first try.
        if ((isStatus(p) || isDefinition(p)) && ++reads === at + 1) b.engine.save(A);
      };
      await b.connect();
      expect(b.items().every((item) => item.revision === null)).toBe(true);
      expect(b.logs.some((line) => line.includes('"resolved":0,"failed":1'))).toBe(true);
      await b.check();
      expect(b.latest(A)).toMatchObject({ revision: 3, revision_delta: 1 });
      expectOnlyTrueRevisions(b.engine, b.items());
    },
  );

  it('a redeploy between the reads: no number for either deployment from that try', async () => {
    const b = await bench();
    b.engine.add(A, 'Made-up feed 1');
    b.engine.save(A, 2);
    b.engine.deploy(A);
    const first = b.engine.channels.get(A)?.deployed?.at;
    let reads = 0;
    b.engine.onRequest = (_method, p) => {
      if (isDefinition(p) && ++reads === 1) {
        // Saved and deployed again right before the definition is read: the saved revision
        // that is read belongs to the new deployment, the delta of the old one was 0.
        b.engine.save(A);
        b.engine.deploy(A);
      }
    };
    await b.connect();
    expect(b.items().every((item) => item.revision === null)).toBe(true);
    await b.check();
    const old = b.items().filter((item) => item.deployed_at === first);
    expect(old.at(-1)).toMatchObject({ revision: null });
    expect(old.at(-1)?.ended).not.toBeNull();
    expect(b.latest(A)).toMatchObject({ revision: 4, ended: null });
    expectOnlyTrueRevisions(b.engine, b.items());
  });

  it('an undeploy between the reads: nothing is reported, and the end carries no number', async () => {
    const b = await bench({ channels: 1 });
    let reads = 0;
    b.engine.onRequest = (_method, p) => {
      if (isDefinition(p) && ++reads === 1) b.engine.undeploy(A);
    };
    await b.connect();
    await b.check();
    expect(b.latest(A)?.ended).not.toBeNull();
    expect(b.items().every((item) => item.revision === null)).toBe(true);
  });

  it('never quiet: ten failed tries, then the revision stays unknown and is not asked for again, also after a restart', async () => {
    const dir = tempDir();
    const b = await bench({ channels: 1, dir });
    // Someone saves during every try.
    b.engine.onRequest = (_method, p) => {
      if (isDefinition(p)) b.engine.save(A);
    };
    await b.connect();
    for (let n = 0; n < 14; n++) await b.check();
    expect(b.definitionReads()).toBe(10);
    expect(b.items().every((item) => item.revision === null)).toBe(true);
    expect(b.logs.filter((line) => line.includes('"given_up":1'))).toHaveLength(1);
    // A gateway restart: the same state folder, a new tracker.
    b.engine.onRequest = undefined;
    const again = await bench({ engine: b.engine, dir });
    await again.connect();
    await again.check();
    expect(b.definitionReads()).toBe(10);
    expect(again.items().every((item) => item.revision === null)).toBe(true);
    // A new deployment is a new question.
    b.engine.deploy(A);
    await again.check();
    expect(again.latest(A)?.revision).toBe(b.engine.channels.get(A)?.revision);
    expectOnlyTrueRevisions(b.engine, [...b.items(), ...again.items()]);
  });

  it('a result below 1 is not believed', async () => {
    const b = await bench();
    b.engine.add(A, 'Made-up feed 1');
    b.engine.save(A, 2);
    b.engine.deploy(A);
    // The engine says three saves since a deploy of a channel at saved revision 3: 3 - 3 = 0.
    b.engine.deltaOverride = 3;
    await b.connect();
    await b.check();
    expect(b.definitionReads()).toBe(2);
    expect(b.items().every((item) => item.revision === null)).toBe(true);
    b.engine.deltaOverride = undefined;
    await b.check();
    expect(b.latest(A)?.revision).toBe(3);
  });

  it('a channel deleted and made again under the same id: its new deployment is revision 1, never the old number', async () => {
    const b = await bench();
    b.engine.add(A, 'Made-up feed 1');
    b.engine.save(A, 6);
    b.engine.deploy(A);
    await b.connect();
    expect(b.latest(A)?.revision).toBe(7);
    b.engine.remake(A);
    await b.check();
    expect(b.latest(A)?.ended).not.toBeNull();
    b.engine.deploy(A);
    await b.check();
    expect(b.latest(A)).toMatchObject({ revision: 1, ended: null });
    expectOnlyTrueRevisions(b.engine, b.items());
  });

  it('made again between the reads while the old copy still runs: that try proves nothing', async () => {
    const b = await bench();
    b.engine.add(A, 'Made-up feed 1');
    b.engine.save(A, 6);
    b.engine.deploy(A);
    let reads = 0;
    b.engine.onRequest = (_method, p) => {
      // Status said 0 saves; then the channel is made again (saved revision 1) and the old
      // deployed copy keeps running: the second status says -6.
      if (isDefinition(p) && ++reads === 1) b.engine.remake(A, true);
    };
    await b.connect();
    expect(b.items().every((item) => item.revision === null)).toBe(true);
    await b.check();
    // What runs is still the copy deployed at revision 7: 1 - (-6).
    expect(b.latest(A)).toMatchObject({ revision: 7, revision_delta: -6 });
    expectOnlyTrueRevisions(b.engine, b.items());
  });

  it('whatever happens between any two calls, a number that is sent is the true one', async () => {
    for (let seed = 1; seed <= 12; seed++) {
      const b = await bench({ channels: 4 });
      let state = seed;
      const random = (): number => (state = (state * 1664525 + 1013904223) >>> 0) / 2 ** 32;
      const ids = [1, 2, 3, 4].map(deployChannelId);
      let wild = true;
      b.engine.onRequest = () => {
        if (!wild || random() > 0.35) return;
        const id = ids[Math.floor(random() * ids.length)] as string;
        const op = Math.floor(random() * 6);
        if (op === 0) b.engine.save(id);
        else if (op === 1) b.engine.deploy(id);
        else if (op === 2) b.engine.undeploy(id);
        else if (op === 3) b.engine.remake(id, random() > 0.5);
        else if (op === 4) b.engine.saveTemplateOf(id);
        else b.engine.restart();
      };
      await b.connect();
      for (let n = 0; n < 12; n++) await b.check();
      wild = false;
      for (let n = 0; n < 3; n++) await b.check();
      expectOnlyTrueRevisions(b.engine, b.items());
      // Once it is quiet, what is present is what the engine has deployed.
      const deployed = [...b.engine.channels]
        .filter(([, channel]) => channel.deployed !== undefined)
        .map(([id, channel]) => `${id}@${channel.deployed?.at}`);
      expect(
        b.tracker
          .present(ENGINE)
          .map((item) => `${item.channel_id}@${item.deployed_at}`)
          .sort(),
      ).toEqual(deployed.sort());
    }
  }, 120_000);
});

describe('paced (2.2, 3.3)', () => {
  it('an engine restart with 250 channels: at most 20 resolved per check, all in 13 checks, nothing asked twice', async () => {
    const b = await bench({ channels: 250 });
    await b.connect();
    for (let n = 0; n < 13; n++) await b.check();
    expect(b.tracker.present(ENGINE).every((item) => item.revision === 1)).toBe(true);
    const asked = b.definitionReads();
    expect(asked).toBe(250);

    b.engine.restart();
    const perCheck: { definitions: number; statuses: number; bulk: number }[] = [];
    for (let n = 0; n < 14; n++) {
      const from = b.engine.requests.length;
      await b.check();
      const calls = b.engine.requests.slice(from).map((request) => request.path);
      perCheck.push({
        definitions: calls.filter(isDefinition).length,
        statuses: calls.filter(isStatus).length,
        bulk: calls.filter((p) => p === '/api/channels/statuses').length,
      });
    }
    expect(Math.max(...perCheck.map((one) => one.definitions))).toBe(20);
    expect(Math.max(...perCheck.map((one) => one.statuses))).toBe(40);
    expect(perCheck.map((one) => one.bulk)).toEqual(Array.from({ length: 14 }, () => 1));
    // 250 / 20: resolved in 13 checks; the 14th asks nothing.
    expect(perCheck.map((one) => one.definitions)).toEqual([
      ...Array.from({ length: 12 }, () => 20),
      10,
      0,
    ]);
    expect(b.tracker.present(ENGINE).every((item) => item.revision === 1)).toBe(true);
    expectOnlyTrueRevisions(b.engine, b.items());
    // 250 ended and 250 new in one check: one frame of 500.
    expect(b.frames.some((frame) => frame.items.length === 500)).toBe(true);
  }, 120_000);

  it('the next status check is not late: it ends while the revision reads of the one before still run', async () => {
    const b = await bench({ channels: 250 });
    let release: () => void = () => undefined;
    const held = new Promise<void>((resolve) => (release = resolve));
    b.engine.gate = (p) => (isDefinition(p) ? held : undefined);
    b.link.up = true;
    b.tracker.linkUp();
    // The poll ends although its round of revision reads is held at the first definition.
    await b.poller.poll(ENGINE, true);
    for (let n = 0; n < 500 && b.definitionReads() === 0; n++) {
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    expect(b.definitionReads()).toBe(1);
    const from = b.engine.requests.length;
    const started = Date.now();
    await b.poller.poll(ENGINE);
    await b.poller.poll(ENGINE);
    expect(Date.now() - started).toBeLessThan(2000);
    const during = b.engine.requests.slice(from).map((request) => request.path);
    // Two more checks, two bulk calls each, and no second round next to the one that runs.
    expect(during.filter((p) => p === '/api/channels/statuses')).toHaveLength(2);
    expect(during.filter((p) => isDefinition(p) || isStatus(p))).toEqual([]);
    release();
    await b.settle();
    expect(b.definitionReads()).toBe(20);
  }, 60_000);

  it('none while the engine answers slower than 5 s, and a slow read ends the round', async () => {
    const b = await bench({ channels: 30 });
    b.link.up = true;
    const statuses = await b.session.channelStatuses();
    b.tracker.linkUp();
    // The status check itself took 6 s: no revision is read after it.
    await b.tracker.observe(ENGINE, statuses, 6000, true);
    await b.settle();
    expect(b.definitionReads()).toBe(0);
    // A check in time, but the third definition read takes 6 s: the round ends there.
    let reads = 0;
    b.engine.onRequest = (_method, p) => {
      if (isDefinition(p) && ++reads === 3) b.clock.t += 6000;
    };
    await b.tracker.observe(ENGINE, statuses, 10);
    await b.settle();
    expect(b.definitionReads()).toBe(3);
    b.engine.onRequest = undefined;
    await b.tracker.observe(ENGINE, statuses, 10);
    await b.settle();
    expect(b.definitionReads()).toBe(23);
  });

  it('an engine that stops answering mid-round: the round ends, the try counts, no number', async () => {
    const b = await bench({ channels: 5 });
    b.engine.onRequest = (_method, p) => {
      if (isDefinition(p)) b.engine.failing.add(p);
    };
    await b.connect();
    expect(b.definitionReads()).toBe(1);
    expect(b.items().every((item) => item.revision === null)).toBe(true);
    b.engine.onRequest = undefined;
    b.engine.failing.clear();
    await b.check();
    expect(b.tracker.present(ENGINE).every((item) => item.revision === 1)).toBe(true);
  });
});

describe('an outage (2.3, 3.4)', () => {
  it('redeployed twice while the link is down: both deployments arrive, in order, before the list', async () => {
    const b = await bench({ channels: 1 });
    await b.connect();
    const d0 = b.engine.channels.get(A)?.deployed?.at;
    b.link.up = false;
    b.engine.save(A);
    b.engine.deploy(A);
    const d1 = b.engine.channels.get(A)?.deployed?.at;
    await b.check();
    b.engine.save(A);
    b.engine.deploy(A);
    const d2 = b.engine.channels.get(A)?.deployed?.at;
    await b.check();
    const from = b.frames.length;
    expect(b.tracker.store.waiting(ENGINE).map((item) => item.deployed_at)).toEqual([d0, d1, d2]);
    // On disk, mode 0600 where the platform has file modes.
    const file = b.state.path(DEPLOYMENTS_FILE);
    expect(JSON.parse(fs.readFileSync(file, 'utf8'))).toMatchObject({ v: 1 });
    if (process.platform !== 'win32') expect(fs.statSync(file).mode & 0o777).toBe(0o600);

    await b.connect();
    const after = b.frames.slice(from);
    expect(after[0]?.complete).toBe(false);
    expect(
      after[0]?.items.map((item) => [item.deployed_at, item.ended === null, item.revision]),
    ).toEqual([
      [d0, false, 1],
      [d1, false, 2],
      [d2, true, 3],
    ]);
    // Each end lies between two checks, in order.
    const [first, second] = after[0]?.items ?? [];
    expect(first?.ended?.seen_at).toBeLessThanOrEqual(second?.ended?.still_at ?? 0);
    expect(after.at(-1)).toMatchObject({ complete: true, items: [{ deployed_at: d2 }] });
    expect(b.tracker.store.waiting(ENGINE)).toEqual([]);
    expectOnlyTrueRevisions(b.engine, b.items());
  });

  it('a gateway restart during the outage keeps what waits and what was resolved', async () => {
    const dir = tempDir();
    const b = await bench({ channels: 2, dir });
    await b.connect();
    b.link.up = false;
    b.engine.save(A);
    b.engine.deploy(A);
    await b.check();
    const asked = b.definitionReads();
    expect(asked).toBe(3);
    const waiting = b.tracker.store.waiting(ENGINE);
    expect(waiting).toHaveLength(2);

    // The gateway restarts: a new tracker on the same state folder, the link still down.
    const again = await bench({ engine: b.engine, dir });
    again.link.up = false;
    expect(again.tracker.store.waiting(ENGINE)).toEqual(waiting);
    await again.check();
    await again.check();
    // Nothing is asked again: both present revisions were kept.
    expect(b.definitionReads()).toBe(asked);
    await again.connect();
    const sent = again.items();
    expect(sent.find((item) => item.ended !== null)).toMatchObject({ channel_id: A, revision: 1 });
    expect(again.frames.at(-1)).toMatchObject({ complete: true });
    expect(again.frames.at(-1)?.items.map((item) => [item.channel_id, item.revision])).toEqual([
      [A, 2],
      [B, 1],
    ]);
    expectOnlyTrueRevisions(b.engine, sent);
  });

  it('the bound: the oldest ended ones are dropped, and the next frame says how many, once', async () => {
    const b = await bench({ channels: 1, limits: { maxWaiting: 5 } });
    await b.connect();
    b.link.up = false;
    for (let n = 0; n < 8; n++) {
      b.engine.deploy(A);
      await b.check();
    }
    // Nine deployments were seen ended or present: five wait, four are counted as lost.
    expect(b.tracker.store.waiting(ENGINE)).toHaveLength(5);
    expect(b.tracker.store.dropped(ENGINE)).toBe(4);
    const kept = b.tracker.store.waiting(ENGINE).map((item) => item.deployed_at);
    expect(kept).toEqual(b.engine.deploys.slice(-5).map((deploy) => deploy.at));
    expect(b.tracker.store.waiting(ENGINE).at(-1)?.ended).toBeNull();
    const from = b.frames.length;
    await b.connect();
    expect(b.frames[from]).toMatchObject({ dropped: 4, complete: false });
    expect(b.frames.slice(from + 1).every((frame) => frame.dropped === undefined)).toBe(true);
    expect(b.tracker.store.dropped(ENGINE)).toBe(0);
  });

  it('the bound is 5,000 items: one more drops the oldest ended one', () => {
    expect(DEPLOYMENTS_MAX_WAITING).toBe(5000);
    const state = new StateDir(tempDir());
    const log = { info: () => undefined, warn: () => undefined, error: () => undefined } as Logger;
    const store = new DeploymentStore(state, log);
    const item = (n: number, ended: boolean): DeploymentItem => ({
      channel_id: A,
      deployed_at: n,
      revision: null,
      revision_delta: 0,
      code_templates_changed: false,
      seen_at: n,
      ended: ended ? { seen_at: n + 1, still_at: n } : null,
    });
    store.put(
      ENGINE,
      Array.from({ length: 5000 }, (_unused, n) => item(n, n > 0)),
    );
    expect([store.size, store.dropped(ENGINE)]).toEqual([5000, 0]);
    store.put(ENGINE, [item(5000, false)]);
    expect([store.size, store.dropped(ENGINE)]).toEqual([5000, 1]);
    // The present one that is older than every ended one is kept; the oldest ended one went.
    expect(
      store
        .waiting(ENGINE)
        .slice(0, 2)
        .map((one) => one.deployed_at),
    ).toEqual([0, 2]);
  });
});

describe('the state folder', () => {
  const log = { info: () => undefined, warn: () => undefined, error: () => undefined } as Logger;

  it.each([
    ['not JSON', '{"v":1,"resolved":'],
    ['an older or newer version', JSON.stringify({ v: 0, resolved: {}, waiting: {}, dropped: {} })],
    ['another shape', JSON.stringify({ v: 1, resolved: [], waiting: 'x' })],
    [
      'an item that is no item',
      JSON.stringify({ v: 1, resolved: {}, waiting: { e: [{}] }, dropped: {} }),
    ],
  ])('a file that is %s is treated as empty, never a crash', (_name, text) => {
    const state = new StateDir(tempDir());
    fs.writeFileSync(state.path(DEPLOYMENTS_FILE), text);
    const store = new DeploymentStore(state, log);
    expect([store.size, store.engines()]).toEqual([0, []]);
    expect(store.resolved(ENGINE, A)).toBeUndefined();
  });

  it('a folder that cannot be written logs once and goes on', () => {
    const state = new StateDir(tempDir());
    const warned: string[] = [];
    const store = new DeploymentStore(state, { ...log, warn: (event) => warned.push(event) });
    // A folder where the file should be: the write fails on every platform.
    fs.mkdirSync(state.path(`${DEPLOYMENTS_FILE}.tmp`));
    store.setResolved(ENGINE, A, { deployed_at: 1, revision: 2 });
    store.save();
    store.save();
    expect(warned).toEqual(['deployments.state_not_written']);
    expect(store.resolved(ENGINE, A)).toEqual({ deployed_at: 1, revision: 2 });
  });

  it('holds ids, times and numbers only, and nothing for an engine that left the config or whose switch went off', async () => {
    const b = await bench({ channels: 2 });
    await b.connect();
    const text = fs.readFileSync(b.state.path(DEPLOYMENTS_FILE), 'utf8');
    expect(JSON.parse(text)).toEqual({
      v: 1,
      resolved: {
        [ENGINE]: {
          [A]: { deployed_at: b.engine.channels.get(A)?.deployed?.at, revision: 1 },
          [B]: { deployed_at: b.engine.channels.get(B)?.deployed?.at, revision: 1 },
        },
      },
      waiting: {},
      dropped: {},
    });
    expect(text).not.toContain('Made-up');
    b.tracker.configure([{ ...b.config, deployment_facts: undefined }]);
    expect(JSON.parse(fs.readFileSync(b.state.path(DEPLOYMENTS_FILE), 'utf8'))).toEqual({
      v: 1,
      resolved: {},
      waiting: {},
      dropped: {},
    });
    expect(b.tracker.present(ENGINE)).toEqual([]);
  });
});

describe('a save is noticed at the next status check (2.4, 3.5)', () => {
  const versions = { deployment_facts: undefined, keep_versions: true } as const;

  it('a save of a deployed and of an undeployed channel each start one pass, with the new revision in its facts', async () => {
    const b = await bench({ channels: 1, config: versions });
    b.engine.add(B, 'Made-up feed 2');
    // The first pass, as after every connect.
    await b.inventory.run(ENGINE);
    await b.check();
    await b.check();
    // One light read per check, and no pass while nothing was saved.
    expect(b.engine.count((p) => p === '/api/server/channelMetadata')).toBe(1 + 2);
    expect(b.listReads()).toBe(1);

    for (const [id, revision] of [
      [A, 2],
      [B, 2],
    ] as const) {
      const from = b.facts.length;
      const passes = b.listReads();
      b.engine.save(id);
      b.clock.t += 60_000;
      await b.check();
      expect(b.listReads()).toBe(passes + 1);
      const sent = joinFacts(b.facts.slice(from).map((frame) => frame.data));
      expect(sent?.details.map((detail) => [detail.channel_id, detail.revision])).toEqual([
        [id, revision],
      ]);
      // The pass read it: the next check asks for nothing.
      b.clock.t += 60_000;
      await b.check();
      expect(b.listReads()).toBe(passes + 1);
    }
    expect(b.frames).toEqual([]);
    expect(b.logs.filter((line) => line.includes('versions.pass_asked'))).toHaveLength(2);
  });

  it('ten saves within 30 s start two passes at most', async () => {
    const b = await bench({ channels: 1, config: versions });
    await b.inventory.run(ENGINE);
    const passes = b.listReads();
    for (let n = 0; n < 10; n++) {
      b.engine.save(A);
      b.clock.t += 2_900;
      await b.check();
    }
    expect(b.listReads() - passes).toBe(1);
    b.clock.t += 4_000;
    await b.check();
    expect(b.listReads() - passes).toBe(2);
    await b.check();
    b.clock.t += 60_000;
    await b.check();
    expect(b.listReads() - passes).toBe(2);
  });

  it('a failed metadata read changes nothing: no pass, no error, and the regular pass still runs', async () => {
    const b = await bench({ channels: 1, config: versions });
    await b.inventory.run(ENGINE);
    const passes = b.listReads();
    b.engine.save(A);
    b.engine.failing.add('/api/server/channelMetadata');
    await b.check();
    await b.check();
    expect(b.listReads()).toBe(passes);
    expect(b.logs.filter((line) => line.includes('versions.'))).toEqual([]);
    b.engine.failing.clear();
    await b.check();
    expect(b.listReads()).toBe(passes + 1);
  });

  it('before the first facts pass nothing is read: that pass is already on its way', async () => {
    const b = await bench({ channels: 1, config: versions });
    await b.check();
    expect(b.engine.count((p) => p === '/api/server/channelMetadata')).toBe(0);
    expect(b.listReads()).toBe(0);
  });
});

describe('the copy while agents are off (2.5, 3.6)', () => {
  const runner = new BackupRunner({
    session: () => undefined,
    log: { info: () => undefined, warn: () => undefined, error: () => undefined } as Logger,
  });
  const engine = (over: Record<string, unknown>): EngineConfig =>
    ({ agent_control_level: 'off', controls_enabled: false, ...over }) as unknown as EngineConfig;
  const args = { channel_id: A };
  const template = { code_template_id: A };

  it('at level off without keep_versions: the sync, an agent and a person are checked as before', () => {
    const off = engine({});
    expect(runner.check(off, 'backup.channel', args, 'system')).toBe('agent_control_off');
    expect(runner.check(off, 'backup.channel', args, 'agent')).toBe('agent_control_off');
    expect(runner.check(off, 'backup.channel', args)).toBe('controls_disabled');
    expect(
      runner.check(engine({ controls_enabled: true }), 'backup.channel', args),
    ).toBeUndefined();
    expect(runner.check(engine({ keep_versions: false }), 'backup.channel', args, 'system')).toBe(
      'agent_control_off',
    );
  });

  it('at level off with keep_versions: only the sync’s copy of a channel passes', () => {
    const kept = engine({ keep_versions: true });
    expect(runner.check(kept, 'backup.channel', args, 'system')).toBeUndefined();
    // An agent's and a person's backup keep their checks.
    expect(runner.check(kept, 'backup.channel', args, 'agent')).toBe('agent_control_off');
    expect(runner.check(kept, 'backup.channel', args)).toBe('controls_disabled');
    // Not another backup, and the arguments are still checked.
    expect(runner.check(kept, 'backup.code_template', template, 'system')).toBe(
      'agent_control_off',
    );
    expect(runner.check(kept, 'backup.channel', { channel_id: 'x' }, 'system')).toBe('bad_args');
  });

  it('above level off nothing changed, with or without keep_versions', () => {
    for (const keep of [undefined, true]) {
      const on = engine({ agent_control_level: 'operate', keep_versions: keep });
      expect(runner.check(on, 'backup.channel', args, 'system')).toBeUndefined();
      expect(runner.check(on, 'backup.channel', args, 'agent')).toBeUndefined();
      expect(runner.check(on, 'backup.channel', args)).toBe('controls_disabled');
    }
  });
});

describe('nothing of a definition leaves the connector (3.7)', () => {
  it('no deployments frame, facts frame, log line or state file holds the marker planted in every definition', async () => {
    const b = await bench({ channels: 3, config: { keep_versions: true } });
    await b.inventory.run(ENGINE);
    await b.connect();
    b.engine.save(A);
    b.engine.deploy(A);
    b.clock.t += 60_000;
    await b.check();
    b.link.up = false;
    b.engine.deploy(B);
    await b.check();
    await b.connect();
    expect(b.definitionReads()).toBeGreaterThan(5);
    const disk = (): string =>
      fs
        .readdirSync(b.state.dir, { recursive: true, withFileTypes: true })
        .filter((entry) => entry.isFile())
        .map((entry) => fs.readFileSync(path.join(entry.parentPath, entry.name), 'latin1'))
        .join('\n');
    const everything = (): string =>
      [JSON.stringify(b.frames), JSON.stringify(b.facts), b.logs.join('\n'), disk()].join('\n');
    expect(everything().length).toBeGreaterThan(1000);
    expect(everything()).not.toContain(MARKER);
    expect(everything()).not.toContain('FAKE-m17f1');
    // The control: the same search finds the marker once it is planted.
    fs.writeFileSync(b.state.path('planted.txt'), `x ${MARKER}-pre`);
    expect(everything()).toContain(MARKER);
    b.logs.push(MARKER);
    fs.rmSync(b.state.path('planted.txt'));
    expect(everything()).toContain(MARKER);
  });
});
