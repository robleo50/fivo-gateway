/**
 * M32 R1b (openspec change engine-plugin-watch, tasks 2.3 to 2.6): the gateway's plugin pass
 * and `read.message_lineage`, against a fake engine made from the contract alone
 * (helpers/fake-plugin.ts). Every request of the pass goes through the real allow-list.
 * Made-up data only.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import type { EngineSession } from '@fivo/engine-connector';
import {
  PLUGIN_LIMITS,
  engineConfigSchema,
  pluginPayloadSchema,
  readResultSchemas,
} from '@fivo/protocol';
import type { EngineConfig, Payload, PluginCursor } from '@fivo/protocol';
import {
  generateSigningKeyPair,
  pluginGenesisHash,
  pluginRecordHash,
  signRulesText,
} from '@fivo/protocol/signing';
import { fileLogger } from '../src/log';
import { PluginSync } from '../src/plugin';
import type { StoredRules } from '../src/plugin';
import { ReadRunner } from '../src/reads';
import { FILES, StateDir } from '../src/state';
import { CHANNEL_A, CHANNEL_B, FakePluginEngine, SERVER_ID } from './helpers/fake-plugin';

type Frame = Payload<'plugin'>;
type Part<P extends Frame['part']> = Extract<Frame, { part: P }>;

const ENGINE = '00000000-0000-4000-8000-0000000000e1';
const PLANTED = 'PLANTED-Quorvath-8840127';
const print = (line: string): void => void process.stdout.write(`${line}\n`);

const config = (over: Record<string, unknown> = {}): EngineConfig =>
  engineConfigSchema.parse({
    engine_id: ENGINE,
    base_url: 'https://engine.example.invalid:8443',
    fingerprint: Array.from({ length: 32 }, () => 'AB').join(':'),
    server_id: SERVER_ID,
    engine_plugin: true,
    ...over,
  });

interface World {
  engine: FakePluginEngine;
  keys: ReturnType<typeof generateSigningKeyPair>;
  /** The parts of the turns the hub stored (a turn is stored whole, at its last part). */
  frames: Frame[];
  /** Every part the link took, stored or not. */
  taken: Frame[];
  /**
   * What the hub does with a turn the link took:
   *   store     stores it and acknowledges it (a healthy hub)
   *   swallow   the socket took it and the hub never stored it (it restarted)
   *   no_ack    stores it, and the acknowledgement is lost on the way
   */
  hubMode: 'store' | 'swallow' | 'no_ack';
  /** The ids of the turns the link took, in order. */
  turns: string[];
  /** The gateway process that is running: the hub's answers go to it. */
  sync: PluginSync | undefined;
  logs: string[];
  refusals: string[];
  cursors: Record<string, PluginCursor>;
  rules: Record<string, StoredRules>;
  /** What the hub holds: one row per engine, chain and number. */
  hub: Map<string, string>;
  /** Records the hub was offered, repeats included. */
  offered: number;
  up: boolean;
  /** Called once a part was taken: the link breaks between two parts. */
  afterTake?: (() => void) | undefined;
  clock: number;
  /** Throws at the next cursor write: the gateway dies between send and the cursor. */
  dieAtCursor: boolean;
  /** A slow engine: every call waits for this. */
  gate: Promise<void> | undefined;
  active: number;
  mostActive: number;
  /** What the sync told the inventory to read again: engine and channel ids. */
  saved: string[];
}

function world(engine = new FakePluginEngine()): World {
  const keys = generateSigningKeyPair();
  engine.publicKey = keys.publicKey;
  return {
    engine,
    keys,
    frames: [],
    taken: [],
    hubMode: 'store',
    turns: [],
    sync: undefined,
    logs: [],
    refusals: [],
    cursors: {},
    rules: {},
    hub: new Map(),
    offered: 0,
    up: true,
    clock: 1_000_000,
    dieAtCursor: false,
    gate: undefined,
    active: 0,
    mostActive: 0,
    saved: [],
  };
}

/** A gateway process: a new one over the same world is a restart. */
function gateway(w: World, engines: EngineConfig[] = [config()]): PluginSync {
  const log = (event: string, fields?: unknown): void =>
    void w.logs.push(`${event} ${JSON.stringify(fields)}`);
  const sync = new PluginSync({
    session: () => ({
      call: async (spec) => {
        w.active++;
        w.mostActive = Math.max(w.mostActive, w.active);
        try {
          if (w.gate !== undefined) await w.gate;
          return await w.engine.call(spec);
        } finally {
          w.active--;
        }
      },
    }),
    saved: (engineId, channelIds) =>
      void w.saved.push(...channelIds.map((id) => `${engineId} ${id}`)),
    send: (frame) => {
      if (!w.up) return Promise.resolve(false);
      // The hub's strict schema: a frame with anything else in it would not be taken.
      const parsed = pluginPayloadSchema.parse(JSON.parse(JSON.stringify(frame)));
      w.taken.push(parsed);
      if (!w.turns.includes(parsed.turn)) w.turns.push(parsed.turn);
      w.afterTake?.();
      // A turn that was not stored leaves nothing behind.
      if (w.hubMode === 'swallow' || !parsed.turn_end) return Promise.resolve(true);
      // The last part: the hub stores the turn's parts together, a record once by engine,
      // chain and number, and acknowledges after that.
      for (const part of w.taken.filter((one) => one.turn === parsed.turn)) {
        w.frames.push(part);
        if (part.part !== 'records') continue;
        for (const record of part.records) {
          w.offered++;
          const key = `${part.engine_id}|${part.chain_id}|${record.n}`;
          if (!w.hub.has(key)) w.hub.set(key, record.hash);
        }
      }
      if (w.hubMode === 'store') w.sync?.acked(parsed.engine_id, parsed.turn);
      return Promise.resolve(true);
    },
    refuse: (code) => void w.refusals.push(code),
    now: () => 1_800_000_500_000,
    clock: () => w.clock,
    log: { info: log, warn: log, error: log },
    commandKey: w.keys.publicKey,
    cursors: {
      read: () => ({ ...w.cursors }),
      write: (next) => {
        if (w.dieAtCursor) {
          w.dieAtCursor = false;
          throw new Error('killed');
        }
        for (const key of Object.keys(w.cursors)) delete w.cursors[key];
        Object.assign(w.cursors, next);
      },
    },
    rules: {
      read: () => ({ ...w.rules }),
      write: (next) => {
        for (const key of Object.keys(w.rules)) delete w.rules[key];
        Object.assign(w.rules, next);
      },
    },
  });
  sync.configure(engines);
  w.sync = sync;
  sync.stop();
  return sync;
}

const parts = <P extends Frame['part']>(w: World, part: P): Part<P>[] =>
  w.frames.filter((frame): frame is Part<P> => frame.part === part);
const numbers = (w: World): number[] =>
  parts(w, 'records').flatMap((frame) => frame.records.map((record) => record.n));
const hubNumbers = (w: World, chain = 'chain-A'): number[] =>
  [...w.hub.keys()]
    .filter((key) => key.startsWith(`${ENGINE}|${chain}|`))
    .map((key) => Number(key.split('|')[2]))
    .sort((a, b) => a - b);
const range = (from: number, to: number): number[] =>
  Array.from({ length: to - from + 1 }, (_unused, index) => from + index);
const ruleSet = (version: number, over: Record<string, unknown> = {}): string =>
  // Odd spacing on purpose: the text must arrive at the plugin as it was signed.
  `{ "format":1,  "version":${version}, ${JSON.stringify({
    server_id: SERVER_ID,
    issued_at: 1,
    mode: 'watch',
    rules: { outside_no_tls: 'on' },
    inside: ['198.51.100.0/24'],
    approved: [],
    channels: {},
    min_prune_days: 30,
    ...over,
  }).slice(1)}`;

describe('2.3 finding the plugin', () => {
  it('2.3 makes no call at all without the config switch', async () => {
    const w = world();
    const sync = gateway(w, [config({ engine_plugin: undefined })]);
    await sync.run(ENGINE);
    await sync.tick(ENGINE);
    await sync.restarted(ENGINE);
    await sync.runAll();
    expect(w.engine.calls).toEqual([]);
    expect(w.frames).toEqual([]);
    expect(sync.lineage(ENGINE)).toBe('plugin_absent');
  });

  it('2.3 an engine without the plugin gets the plugin list read and no call to the plugin', async () => {
    const w = world();
    w.engine.installed = false;
    w.engine.save();
    const sync = gateway(w);
    for (let turn = 0; turn < 5; turn++) {
      w.clock += PLUGIN_LIMITS.intervalMs;
      await sync.tick(ENGINE);
    }
    const withSwitch = [...w.engine.calls];
    // The same engine without the switch, for the comparison of the calls.
    const before = world();
    before.engine.installed = false;
    const off = gateway(before, [config({ engine_plugin: undefined })]);
    for (let turn = 0; turn < 5; turn++) await off.run(ENGINE);
    print(`2.3 calls without the switch: ${JSON.stringify(before.engine.calls)}`);
    print(`2.3 calls with the switch, engine without the plugin: ${JSON.stringify(withSwitch)}`);
    print(`2.3 calls to /api/extensions/fivo/: ${w.engine.pluginCalls().length}`);
    expect(before.engine.calls).toEqual([]);
    expect(withSwitch).toEqual(['GET /api/extensions/plugins']);
    expect(w.engine.pluginCalls()).toEqual([]);
    expect(w.frames).toEqual([
      expect.objectContaining({ part: 'state', plugin: 'absent', status: null, code: null }),
    ]);
  });

  it('2.3 looks again hourly and when the engine came back, and then reads the status', async () => {
    const w = world();
    w.engine.installed = false;
    const sync = gateway(w);
    await sync.run(ENGINE);
    w.clock += PLUGIN_LIMITS.detectIntervalMs - 1;
    await sync.tick(ENGINE);
    expect(w.engine.calls).toHaveLength(1);
    w.clock += 1;
    await sync.tick(ENGINE);
    expect(w.engine.calls).toEqual(['GET /api/extensions/plugins', 'GET /api/extensions/plugins']);
    // Installed, and the engine restarts.
    w.engine.installed = true;
    w.engine.add('start', { plugin: '1.0.0', engine: '4.5.2', guard: 'watch', lineage: 'on' });
    await sync.restarted(ENGINE);
    expect(w.engine.calls.slice(2)).toEqual([
      'GET /api/extensions/plugins',
      'GET /api/extensions/fivo/status',
      'GET /api/extensions/fivo/records?after=0&limit=500',
    ]);
    const state = parts(w, 'state').at(-1);
    expect(state).toMatchObject({ plugin: 'present', code: null });
    expect(state?.status).toMatchObject({ guard: 'watch', lineage: 'on', server_id: SERVER_ID });
    expect(sync.lineage(ENGINE)).toBe('on');
    // Uninstalled again: the hub hears it (the `plugin.gone` finding of R1c).
    w.engine.installed = false;
    await sync.restarted(ENGINE);
    expect(parts(w, 'state').at(-1)).toMatchObject({ plugin: 'absent' });
    expect(sync.lineage(ENGINE)).toBe('plugin_absent');
  });

  it('2.3 a plugin whose path is gone (uninstalled, the restart fell between two polls) is looked up again at the next turn', async () => {
    const w = world();
    const sync = gateway(w);
    await sync.run(ENGINE);
    expect(parts(w, 'state').at(-1)).toMatchObject({ plugin: 'present' });
    // Uninstalled; nobody tells the plugin sync that the engine restarted.
    w.engine.installed = false;
    const before = w.engine.calls.length;
    w.clock += PLUGIN_LIMITS.intervalMs;
    await sync.tick(ENGINE);
    expect(w.engine.calls.slice(before)).toEqual(['GET /api/extensions/fivo/status']);
    expect(parts(w, 'state').at(-1)).toMatchObject({
      plugin: 'unreadable',
      code: 'status_failed',
    });
    // The next turn, long before the hourly look: the list, and the hub hears "absent".
    w.clock += PLUGIN_LIMITS.maxBackoffMs;
    await sync.tick(ENGINE);
    expect(w.engine.calls.slice(before + 1)).toEqual(['GET /api/extensions/plugins']);
    expect(parts(w, 'state').at(-1)).toMatchObject({ plugin: 'absent', code: null });
    expect(PLUGIN_LIMITS.maxBackoffMs).toBeLessThan(PLUGIN_LIMITS.detectIntervalMs);
  });

  it('names the channels of the save records it read, once each, for the inventory to read again', async () => {
    const w = world();
    w.engine.add('start', { plugin: '1.0.0', engine: '4.5.2', guard: 'watch', lineage: 'on' });
    const sync = gateway(w);
    await sync.run(ENGINE);
    expect(w.saved).toEqual([]);
    w.engine.save(CHANNEL_A, 2);
    w.engine.save(CHANNEL_A, 3);
    w.engine.add('deploy', { user: 2, system: false, channel: CHANNEL_A });
    w.clock += PLUGIN_LIMITS.intervalMs;
    await sync.tick(ENGINE);
    expect(w.saved).toEqual([`${ENGINE} ${CHANNEL_A}`]);
    // A turn without a save names none.
    w.engine.add('deploy', { user: 2, system: false, channel: CHANNEL_A });
    w.clock += PLUGIN_LIMITS.intervalMs;
    await sync.tick(ENGINE);
    expect(w.saved).toHaveLength(1);
  });

  it('2.3 drops a status field the contract does not name and reports an unreadable status', async () => {
    const w = world();
    w.engine.statusExtra = { host_name: PLANTED };
    const sync = gateway(w);
    await sync.run(ENGINE);
    expect(JSON.stringify(w.frames)).not.toContain(PLANTED);
    w.engine.guard = PLANTED;
    w.clock += PLUGIN_LIMITS.maxBackoffMs;
    await sync.tick(ENGINE);
    expect(parts(w, 'state').at(-1)).toMatchObject({
      plugin: 'unreadable',
      code: 'status_failed',
      status: null,
    });
    expect(JSON.stringify(w.frames) + w.logs.join()).not.toContain(PLANTED);
  });
});

describe('2.5 collection', () => {
  it('2.5 takes 500 records a call and four calls a turn, and catches a backlog up over turns', async () => {
    const w = world();
    for (let n = 1; n <= 2600; n++) w.engine.save(CHANNEL_A, n);
    const sync = gateway(w);
    await sync.run(ENGINE);
    expect(w.engine.pluginCalls()).toEqual([
      'GET /api/extensions/fivo/status',
      'GET /api/extensions/fivo/records?after=0&limit=500',
      'GET /api/extensions/fivo/records?after=500&limit=500',
      'GET /api/extensions/fivo/records?after=1000&limit=500',
      'GET /api/extensions/fivo/records?after=1500&limit=500',
    ]);
    expect(w.cursors[ENGINE]).toMatchObject({ chain_id: 'chain-A', n: 2000 });
    expect(w.logs.at(-1)).toContain('"behind":true');
    await sync.run(ENGINE);
    expect(numbers(w)).toEqual(range(1, 2600));
    expect(w.cursors[ENGINE]).toEqual({
      chain_id: 'chain-A',
      n: 2600,
      hash: w.engine.lastHash(),
    });
    // The exact lines travel, and the hub can hash them again.
    const first = parts(w, 'records')[0];
    expect(first).toMatchObject({ after: 0, after_hash: pluginGenesisHash('chain-A'), last: 2600 });
    let hash = first?.after_hash ?? '';
    for (const record of first?.records ?? []) {
      hash = pluginRecordHash(hash, 'line' in record ? record.line : '');
      expect(hash).toBe(record.hash);
    }
    // Nothing new: the status only, and no frame.
    const frames = w.frames.length;
    await sync.run(ENGINE);
    expect(w.engine.pluginCalls().at(-1)).toBe('GET /api/extensions/fivo/status');
    expect(w.frames).toHaveLength(frames);
  });

  it('2.5 never runs two turns of one engine at once', async () => {
    const w = world();
    w.engine.save();
    const sync = gateway(w);
    let open: () => void = () => undefined;
    w.gate = new Promise<void>((resolve) => (open = resolve));
    const first = sync.tick(ENGINE);
    await Promise.resolve();
    // The timer fires again while the engine is slow: no second turn.
    await sync.tick(ENGINE);
    await sync.tick(ENGINE);
    const queued = sync.run(ENGINE);
    open();
    w.gate = undefined;
    await Promise.all([first, queued]);
    expect(w.mostActive).toBe(1);
    expect(w.engine.calls.filter((call) => call.endsWith('/plugins'))).toHaveLength(1);
    expect(numbers(w)).toEqual([1]);
  });

  it('2.5 backs off on errors up to five minutes and comes back', async () => {
    const w = world();
    w.engine.save();
    const sync = gateway(w);
    await sync.run(ENGINE);
    w.engine.failing = ['/records'];
    w.engine.save();
    const waits: number[] = [];
    for (let failure = 0; failure < 8; failure++) {
      const calls = w.engine.calls.length;
      await sync.run(ENGINE);
      // How long until the timer's turn is let through again.
      let waited = 0;
      for (;;) {
        const seen = w.engine.calls.length;
        await sync.tick(ENGINE);
        if (w.engine.calls.length > seen) break;
        w.clock += PLUGIN_LIMITS.intervalMs;
        waited += PLUGIN_LIMITS.intervalMs;
      }
      waits.push(waited);
      expect(w.engine.calls.length).toBeGreaterThan(calls);
    }
    expect(waits[0]).toBeLessThan(waits[3] as number);
    expect(Math.max(...waits)).toBe(PLUGIN_LIMITS.maxBackoffMs);
    expect(parts(w, 'state').at(-1)).toMatchObject({ plugin: 'present', code: 'records_failed' });
    w.engine.failing = [];
    await sync.run(ENGINE);
    expect(numbers(w)).toEqual([1, 2]);
    expect(parts(w, 'state').at(-1)).toMatchObject({ plugin: 'present', code: null });
    // Back to every turn.
    const calls = w.engine.calls.length;
    await sync.tick(ENGINE);
    expect(w.engine.calls.length).toBe(calls + 1);
  });
});

describe('2.5 chain faults', () => {
  async function collected(count = 5) {
    const w = world();
    for (let n = 1; n <= count; n++) w.engine.save(CHANNEL_A, n);
    const sync = gateway(w);
    return { w, sync };
  }
  const goesOn = async (w: World, sync: PluginSync): Promise<number> => {
    // Never quiet: a record written after the fault is collected.
    if (w.engine.lastNumber === undefined) {
      const n = w.engine.save(CHANNEL_B, 99);
      await sync.run(ENGINE);
      return n;
    }
    // The test changed the list by hand: the next number is the one after the stated end.
    const n = w.engine.lastNumber + 1;
    w.engine.addLine(
      JSON.stringify({ n, t: 1, k: 'deploy', user: null, system: true, channel: CHANNEL_B }),
    );
    w.engine.lastNumber = n;
    await sync.run(ENGINE);
    return n;
  };
  const show = (name: string, w: World): void =>
    print(
      `chain fault ${name}: ${JSON.stringify(
        parts(w, 'fault').map(({ code, chain_id, n, expected, new_chain_id, resume_after }) => ({
          code,
          chain_id,
          n,
          expected,
          new_chain_id,
          resume_after,
        })),
      )} records sent ${JSON.stringify(numbers(w))}`,
    );

  it('chain fault: a wrong hash', async () => {
    const { w, sync } = await collected();
    const third = w.engine.records[2] as { line: string; hash: string };
    third.line = third.line.replace('"revision":3', '"revision":4');
    await sync.run(ENGINE);
    expect(parts(w, 'fault')).toEqual([
      expect.objectContaining({ code: 'wrong_hash', chain_id: 'chain-A', n: 3, resume_after: 3 }),
    ]);
    expect(numbers(w)).toEqual([1, 2, 4, 5]);
    expect(parts(w, 'records')[1]).toMatchObject({ after: 3, after_hash: third.hash });
    const next = await goesOn(w, sync);
    expect(numbers(w)).toEqual([1, 2, 4, 5, next]);
    expect(parts(w, 'fault')).toHaveLength(1);
    show('wrong_hash', w);
  });

  it('chain fault: a gap', async () => {
    const { w, sync } = await collected();
    w.engine.records.splice(2, 1);
    w.engine.lastNumber = 5;
    await sync.run(ENGINE);
    expect(parts(w, 'fault')).toEqual([
      expect.objectContaining({ code: 'gap', expected: 3, n: 4, resume_after: 3 }),
    ]);
    expect(numbers(w)).toEqual([1, 2, 4, 5]);
    // The record after the gap is taken on its own hash, and the frame says so.
    expect(parts(w, 'records')[1]).toMatchObject({ after: 3, after_hash: null });
    const next = await goesOn(w, sync);
    expect(numbers(w).at(-1)).toBe(next);
    expect(parts(w, 'fault')).toHaveLength(1);
    show('gap', w);
  });

  it('chain fault: a repeated number', async () => {
    const { w, sync } = await collected();
    w.engine.records.splice(2, 0, w.engine.records[1] as { line: string; hash: string });
    w.engine.lastNumber = 5;
    await sync.run(ENGINE);
    expect(parts(w, 'fault')).toEqual([
      expect.objectContaining({ code: 'repeat', n: 2, expected: 3, resume_after: 2 }),
    ]);
    expect(numbers(w)).toEqual([1, 2, 3, 4, 5]);
    w.engine.records.splice(2, 1);
    const next = await goesOn(w, sync);
    expect(numbers(w).at(-1)).toBe(next);
    show('repeat', w);
  });

  it('chain fault: a last_hash that differs from the one kept for the same number', async () => {
    const { w, sync } = await collected();
    await sync.run(ENGINE);
    expect(parts(w, 'fault')).toEqual([]);
    // The fifth record is written again on the engine's server.
    w.engine.records.pop();
    w.engine.save(CHANNEL_B, 7);
    await sync.run(ENGINE);
    expect(parts(w, 'fault')).toEqual([
      expect.objectContaining({ code: 'rewritten', n: 5, expected: 5, resume_after: 5 }),
    ]);
    expect(w.cursors[ENGINE]).toEqual({ chain_id: 'chain-A', n: 5, hash: w.engine.lastHash() });
    // Said once, not at every turn.
    await sync.run(ENGINE);
    expect(parts(w, 'fault')).toHaveLength(1);
    const next = await goesOn(w, sync);
    expect(numbers(w)).toEqual([1, 2, 3, 4, 5, next]);
    show('rewritten', w);
  });

  it('chain fault: a record rewritten below the cursor shows at the next record', async () => {
    const { w, sync } = await collected();
    await sync.run(ENGINE);
    // Record 4 is changed and the chain made good again up to a new record 6.
    const kept = w.engine.records.splice(3);
    w.engine.save(CHANNEL_B, 40);
    w.engine.addLine((kept[1] as { line: string }).line);
    w.engine.save(CHANNEL_A, 6);
    await sync.run(ENGINE);
    // The end is above the cursor, so the status alone shows nothing; the hash kept for
    // record 5 does: record 6 does not chain to it.
    expect(parts(w, 'fault')).toEqual([
      expect.objectContaining({ code: 'wrong_hash', n: 6, resume_after: 6 }),
    ]);
    await goesOn(w, sync);
    expect(parts(w, 'fault')).toHaveLength(1);
    show('rewritten below the cursor', w);
  });

  it('chain fault: a new chain_id', async () => {
    const { w, sync } = await collected();
    await sync.run(ENGINE);
    w.engine.chainId = 'chain-B';
    w.engine.records = [];
    w.engine.save(CHANNEL_A, 1);
    w.engine.save(CHANNEL_A, 2);
    await sync.run(ENGINE);
    expect(parts(w, 'fault')).toEqual([
      expect.objectContaining({
        code: 'new_chain',
        chain_id: 'chain-A',
        n: 5,
        new_chain_id: 'chain-B',
        resume_after: 0,
      }),
    ]);
    expect(parts(w, 'records').at(-1)).toMatchObject({
      chain_id: 'chain-B',
      after: 0,
      after_hash: pluginGenesisHash('chain-B'),
    });
    expect(hubNumbers(w, 'chain-B')).toEqual([1, 2]);
    await goesOn(w, sync);
    expect(hubNumbers(w, 'chain-B')).toEqual([1, 2, 3]);
    expect(parts(w, 'fault')).toHaveLength(1);
    show('new_chain', w);
  });

  it('chain: a first collection of a chain whose start was pruned starts at its first record', async () => {
    const w = world();
    w.engine.first = 41;
    w.engine.save();
    w.engine.save();
    const sync = gateway(w);
    await sync.run(ENGINE);
    expect(parts(w, 'fault')).toEqual([]);
    expect(parts(w, 'records')[0]).toMatchObject({ after: 40, after_hash: null });
    expect(numbers(w)).toEqual([41, 42]);
    expect(w.engine.pluginCalls()[1]).toBe('GET /api/extensions/fivo/records?after=40&limit=500');
  });

  it('chain: an unknown kind or field travels as a counted unknown, never as its text', async () => {
    const w = world();
    w.engine.save();
    w.engine.add('future_kind', { note: PLANTED });
    w.engine.add('save', {
      user: 2,
      system: false,
      channel: CHANNEL_A,
      revision: 1,
      new: false,
      hits: [],
      channel_name: PLANTED,
    });
    w.engine.add('event', {
      user: 2,
      action: 'login',
      ok: true,
      channel: null,
      user_name: PLANTED,
    });
    w.engine.addLine(`not json ${PLANTED}`);
    w.engine.add('deploy', { user: null, system: true, channel: CHANNEL_A });
    const sync = gateway(w);
    await sync.run(ENGINE);
    const records = parts(w, 'records').flatMap((frame) => frame.records);
    expect(records.map((record) => ('unknown' in record ? 'unknown' : 'line'))).toEqual([
      'line',
      'unknown',
      'unknown',
      'unknown',
      'unknown',
      'line',
    ]);
    // The chain holds across them: the hashes are the plugin's, checked on the exact text.
    expect(records.map((record) => record.hash)).toEqual(w.engine.records.map((r) => r.hash));
    expect(parts(w, 'fault')).toEqual([]);
    expect(JSON.stringify(w.frames)).not.toContain(PLANTED);
    expect(w.logs.join()).not.toContain(PLANTED);
    expect(w.logs.at(-1)).toContain('"records":6,"unknown":4');
  });
});

describe('2.5 the cursor across a restart', () => {
  it('2.5 killed between send and the cursor: no record lost, none stored twice', async () => {
    const w = world();
    for (let n = 1; n <= 700; n++) w.engine.save(CHANNEL_A, n);
    const first = gateway(w);
    w.dieAtCursor = true;
    await first.run(ENGINE);
    // The hub took the frames; the gateway died before it wrote its cursor.
    expect(hubNumbers(w)).toEqual(range(1, 700));
    expect(w.cursors[ENGINE]).toBeUndefined();
    for (let n = 701; n <= 720; n++) w.engine.save(CHANNEL_A, n);
    const second = gateway(w);
    await second.run(ENGINE);
    expect(hubNumbers(w)).toEqual(range(1, 720));
    expect(w.hub.size).toBe(720);
    expect(w.offered).toBe(700 + 720);
    expect(w.cursors[ENGINE]).toMatchObject({ n: 720, hash: w.engine.lastHash() });
    print(
      `2.5 killed between send and cursor: records on the engine 720, offered to the hub ${w.offered}, ` +
        `stored by engine, chain and number ${w.hub.size}, missing ${720 - hubNumbers(w).length}, stored twice 0`,
    );
  });

  it('2.5 killed before the link took the frames: nothing lost', async () => {
    const w = world();
    for (let n = 1; n <= 30; n++) w.engine.save(CHANNEL_A, n);
    const first = gateway(w);
    await first.run(ENGINE);
    for (let n = 31; n <= 60; n++) w.engine.save(CHANNEL_A, n);
    w.up = false;
    await first.run(ENGINE);
    // The cursor did not move while the frames wait.
    expect(w.cursors[ENGINE]).toMatchObject({ n: 30 });
    // While they wait nothing is read again.
    const calls = w.engine.calls.length;
    await first.run(ENGINE);
    expect(w.engine.calls.length).toBe(calls);
    // The gateway dies with the frames in memory; the next one reads from the cursor.
    w.up = true;
    const second = gateway(w);
    await second.run(ENGINE);
    expect(hubNumbers(w)).toEqual(range(1, 60));
    expect(w.offered).toBe(60);
    expect(w.engine.pluginCalls().at(-1)).toBe(
      'GET /api/extensions/fivo/records?after=30&limit=500',
    );
    print(
      `2.5 killed before the acknowledgement: stored ${w.hub.size} of 60, offered ${w.offered}`,
    );
  });

  it('2.5 the link comes back with the same gateway: the waiting frames go once', async () => {
    const w = world();
    for (let n = 1; n <= 10; n++) w.engine.save(CHANNEL_A, n);
    const sync = gateway(w);
    w.up = false;
    await sync.run(ENGINE);
    expect(w.cursors[ENGINE]).toBeUndefined();
    w.up = true;
    await sync.runAll();
    expect(hubNumbers(w)).toEqual(range(1, 10));
    expect(w.offered).toBe(10);
    expect(w.cursors[ENGINE]).toMatchObject({ n: 10 });
  });

  it('2.5 a turn the hub refused is read again', async () => {
    const w = world();
    for (let n = 1; n <= 4; n++) w.engine.save(CHANNEL_A, n);
    const sync = gateway(w);
    await sync.run(ENGINE);
    w.engine.save(CHANNEL_A, 5);
    // The hub takes the turn and refuses it, naming it.
    w.hubMode = 'swallow';
    await sync.run(ENGINE);
    expect(w.cursors[ENGINE]).toMatchObject({ n: 4 });
    w.hubMode = 'store';
    await sync.rejected(ENGINE, w.turns.at(-1));
    expect(numbers(w)).toEqual([1, 2, 3, 4, 5]);
    expect(w.cursors[ENGINE]).toMatchObject({ n: 5 });
    // And a first turn that was refused starts from nothing again.
    const fresh = world();
    fresh.engine.save();
    fresh.hubMode = 'swallow';
    const other = gateway(fresh);
    await other.run(ENGINE);
    expect(fresh.cursors[ENGINE]).toBeUndefined();
    fresh.hubMode = 'store';
    await other.rejected(ENGINE, fresh.turns.at(-1));
    expect(numbers(fresh)).toEqual([1]);
    expect(fresh.cursors[ENGINE]).toMatchObject({ n: 1 });
  });
});

describe('fix round 1: the cursor moves only when the hub stored the turn', () => {
  const WAIT = PLUGIN_LIMITS.ackWaitMs;
  async function tenStored() {
    const w = world();
    for (let n = 1; n <= 10; n++) w.engine.save(CHANNEL_A, n);
    const sync = gateway(w);
    await sync.run(ENGINE);
    expect(w.cursors[ENGINE]).toMatchObject({ n: 10 });
    return { w, sync };
  }
  const more = (w: World, from: number, to: number): void => {
    for (let n = from; n <= to; n++) w.engine.save(CHANNEL_A, n);
  };

  it('ack 1: the hub restarts after the socket took a turn and before it stored it: every record is stored', async () => {
    const { w, sync } = await tenStored();
    more(w, 11, 20);
    w.hubMode = 'swallow';
    await sync.run(ENGINE);
    // The link took 11 to 20; the hub never stored them, and the cursor did not move.
    expect(w.taken.filter((f) => f.part === 'records').at(-1)).toMatchObject({ after: 10 });
    expect(hubNumbers(w)).toEqual(range(1, 10));
    expect(w.cursors[ENGINE]).toMatchObject({ n: 10 });
    // The hub is back; nobody sends plugin_rejected. A new link, and record 21 was written.
    w.hubMode = 'store';
    more(w, 21, 21);
    await sync.runAll();
    expect(hubNumbers(w)).toEqual(range(1, 21));
    expect(w.offered).toBe(21);
    expect(w.cursors[ENGINE]).toMatchObject({ n: 21, hash: w.engine.lastHash() });
  });

  it('ack 2: a late plugin_rejected for an older turn: the hole is never left, and nothing is read twice for it', async () => {
    const { w, sync } = await tenStored();
    more(w, 11, 20);
    // Turn N: taken, not stored, and its refusal is slow.
    w.hubMode = 'swallow';
    await sync.run(ENGINE);
    const turnN = w.turns.at(-1);
    // No answer for 60 seconds: the same records go again under a new id, and are stored.
    w.hubMode = 'store';
    w.clock += WAIT;
    await sync.tick(ENGINE);
    expect(w.turns.at(-1)).not.toBe(turnN);
    expect(hubNumbers(w)).toEqual(range(1, 20));
    // Turn N+1 goes out and is stored.
    more(w, 21, 30);
    await sync.run(ENGINE);
    expect(w.cursors[ENGINE]).toMatchObject({ n: 30 });
    // Now the refusal of turn N arrives: it names a turn that is not out, so nothing moves.
    const calls = w.engine.calls.length;
    await sync.rejected(ENGINE, turnN);
    await sync.rejected(ENGINE, undefined);
    await sync.rejected(undefined, turnN);
    expect(w.engine.calls.length).toBe(calls);
    expect(w.cursors[ENGINE]).toMatchObject({ n: 30 });
    expect(hubNumbers(w)).toEqual(range(1, 30));
    expect(w.hub.size).toBe(30);
    // And a refusal that arrives while the hub's hole is open: turn N+2 is refused at once.
    more(w, 31, 40);
    w.hubMode = 'swallow';
    await sync.run(ENGINE);
    w.hubMode = 'store';
    await sync.rejected(ENGINE, w.turns.at(-1));
    expect(hubNumbers(w)).toEqual(range(1, 40));
    expect(w.offered).toBe(40);
  });

  it('ack 3: the acknowledgement is lost: the turn comes again, nothing is stored twice, then the cursor moves', async () => {
    const w = world();
    for (let n = 1; n <= 10; n++) w.engine.save(CHANNEL_A, n);
    const sync = gateway(w);
    w.hubMode = 'no_ack';
    await sync.run(ENGINE);
    expect(hubNumbers(w)).toEqual(range(1, 10));
    expect(w.cursors[ENGINE]).toBeUndefined();
    w.hubMode = 'store';
    w.clock += WAIT - 1;
    await sync.tick(ENGINE);
    expect(w.turns).toHaveLength(1);
    w.clock += 1;
    await sync.tick(ENGINE);
    expect(w.turns).toHaveLength(2);
    // The hub was offered the ten records twice and holds each once.
    expect(w.offered).toBe(20);
    expect(w.hub.size).toBe(10);
    expect(w.cursors[ENGINE]).toMatchObject({ n: 10, hash: w.engine.lastHash() });
    // The turn that came again is the same content under another id.
    const [first, second] = w.turns.map((turn) =>
      w.taken.filter((f) => f.turn === turn).map((f) => ({ ...f, turn: 'the-same' })),
    );
    expect(second).toEqual(first);
  });

  it('ack 4: while a turn waits no turn starts and the engine is not called; it is sent again after 60 s, then with a back-off up to five minutes', async () => {
    const { w, sync } = await tenStored();
    more(w, 11, 12);
    w.hubMode = 'swallow';
    await sync.run(ENGINE);
    const calls = w.engine.calls.length;
    const taken = w.taken.length;
    more(w, 13, 14);
    // Fifty seconds of timer turns, a forced turn, an engine that came back, a new rule set.
    for (
      let waited = 0;
      waited < WAIT - PLUGIN_LIMITS.intervalMs;
      waited += PLUGIN_LIMITS.intervalMs
    ) {
      w.clock += PLUGIN_LIMITS.intervalMs;
      await sync.tick(ENGINE);
      await sync.run(ENGINE);
    }
    await sync.restarted(ENGINE);
    const text = ruleSet(1);
    await sync.rules({
      engine_id: ENGINE,
      version: 1,
      text,
      sig: signRulesText(text, w.keys.privateKey),
    });
    expect(w.engine.calls.length).toBe(calls);
    expect(w.taken.length).toBe(taken);
    expect(w.turns).toHaveLength(2);
    // How long each turn waits before it is sent again, while the hub stays silent.
    const waits: number[] = [];
    for (let repeat = 0; repeat < 6; repeat++) {
      const turns = w.turns.length;
      let waited = 0;
      while (w.turns.length === turns) {
        w.clock += PLUGIN_LIMITS.intervalMs;
        waited += PLUGIN_LIMITS.intervalMs;
        await sync.tick(ENGINE);
      }
      waits.push(waited);
    }
    expect(waits).toEqual([WAIT - 50_000, 2 * WAIT, 4 * WAIT, 300_000, 300_000, 300_000]);
    expect(w.mostActive).toBe(1);
    // Every repeat reads from the same cursor.
    expect(w.cursors[ENGINE]).toMatchObject({ n: 10 });
    expect(w.logs.filter((line) => line.startsWith('plugin.resend')).at(-1)).toContain(
      '"code":"no_ack"',
    );
    // The hub answers again: stored, the cursor moves, and the wait is 60 seconds again.
    w.hubMode = 'store';
    w.clock += 300_000;
    await sync.tick(ENGINE);
    // 11 to 14, and the plugin's own record of the rule set that waited with them (15).
    expect(hubNumbers(w)).toEqual(range(1, 15));
    expect(parts(w, 'rules')).toEqual([expect.objectContaining({ version: 1, accepted: true })]);
    expect(w.engine.rulesBodies).toHaveLength(1);
    expect(w.cursors[ENGINE]).toMatchObject({ n: 15 });
    more(w, 16, 16);
    w.hubMode = 'swallow';
    await sync.run(ENGINE);
    const turns = w.turns.length;
    w.clock += WAIT - 1;
    await sync.tick(ENGINE);
    expect(w.turns).toHaveLength(turns);
    w.clock += 1;
    await sync.tick(ENGINE);
    expect(w.turns).toHaveLength(turns + 1);
  });

  it('ack 5: an acknowledgement of an older turn moves nothing', async () => {
    const { w, sync } = await tenStored();
    more(w, 11, 15);
    w.hubMode = 'swallow';
    await sync.run(ENGINE);
    const older = w.turns.at(-1) as string;
    w.clock += WAIT;
    await sync.tick(ENGINE);
    const newer = w.turns.at(-1) as string;
    expect(newer).not.toBe(older);
    // The slow answer to the older turn arrives.
    sync.acked(ENGINE, older);
    sync.acked(ENGINE, 'a-turn-nobody-sent');
    sync.acked('another-engine', newer);
    expect(w.cursors[ENGINE]).toMatchObject({ n: 10 });
    // Still waiting for the newer one: no call.
    const calls = w.engine.calls.length;
    await sync.run(ENGINE);
    expect(w.engine.calls.length).toBe(calls);
    sync.acked(ENGINE, newer);
    expect(w.cursors[ENGINE]).toMatchObject({ n: 15, hash: w.engine.lastHash() });
    // Twice changes nothing.
    sync.acked(ENGINE, newer);
    expect(w.cursors[ENGINE]).toMatchObject({ n: 15 });
  });

  it('ack 6: the gateway restarts while a turn waits: nothing is lost and nothing is stored twice', async () => {
    for (const lost of ['swallow', 'no_ack'] as const) {
      const { w } = await tenStored();
      more(w, 11, 25);
      w.hubMode = lost;
      await (w.sync as PluginSync).run(ENGINE);
      expect(w.cursors[ENGINE]).toMatchObject({ n: 10 });
      // A new process: no memory of the turn, the cursor from the state folder.
      w.hubMode = 'store';
      const restarted = gateway(w);
      await restarted.run(ENGINE);
      expect(hubNumbers(w), lost).toEqual(range(1, 25));
      expect(w.hub.size, lost).toBe(25);
      expect(w.cursors[ENGINE], lost).toMatchObject({ n: 25 });
      // A turn of the new process has a new id.
      expect(new Set(w.turns).size).toBe(w.turns.length);
    }
  });

  it('ack 7: a lost state part, a lost fault part and a lost rules answer each arrive after the resend', async () => {
    const { w, sync } = await tenStored();
    // One turn with all four kinds of part: the guard went off, a record was changed, a rule
    // set is delivered, and there are new records.
    more(w, 11, 13);
    const twelfth = w.engine.records[11] as { line: string; hash: string };
    twelfth.line = twelfth.line.replace('"revision":12', '"revision":120');
    w.engine.guard = 'off';
    w.hubMode = 'swallow';
    const text = ruleSet(1);
    await sync.rules({
      engine_id: ENGINE,
      version: 1,
      text,
      sig: signRulesText(text, w.keys.privateKey),
    });
    const lostTurn = w.taken.filter((f) => f.turn === w.turns.at(-1));
    expect(lostTurn.map((f) => f.part).sort()).toEqual([
      'fault',
      'records',
      'records',
      'rules',
      'state',
    ]);
    expect(lostTurn.filter((f) => f.turn_end)).toHaveLength(1);
    expect(lostTurn.at(-1)?.turn_end).toBe(true);
    const storedBefore = w.frames.length;
    // The hub never stored it. Sixty seconds later the turn is read and sent again.
    w.hubMode = 'store';
    w.clock += WAIT;
    await sync.tick(ENGINE);
    const arrived = w.frames.slice(storedBefore);
    expect(arrived.find((f) => f.part === 'state')).toMatchObject({
      plugin: 'present',
      status: { guard: 'off' },
    });
    expect(arrived.find((f) => f.part === 'fault')).toMatchObject({ code: 'wrong_hash', n: 12 });
    expect(arrived.find((f) => f.part === 'rules')).toMatchObject({ version: 1, accepted: true });
    // The plugin's answer was kept, not asked for again: the plugin got the set once.
    expect(w.engine.rulesBodies).toHaveLength(1);
    // The plugin's own record of the rule set (14) came with the turn that was read again.
    expect(hubNumbers(w)).toEqual([...range(1, 11), 13, 14]);
    expect(w.cursors[ENGINE]).toMatchObject({ n: 14 });
    // Stored now: the answer is not sent a third time.
    more(w, 15, 15);
    const before = w.frames.length;
    await sync.run(ENGINE);
    expect(w.frames.slice(before).map((f) => f.part)).toEqual(['records']);
  });

  it('ack 9: a turn given up while its parts go out stops there; a new link gets the turn whole', async () => {
    const { w, sync } = await tenStored();
    more(w, 11, 1200);
    // The old link takes the first part and breaks; the new one is up before the second.
    w.hubMode = 'swallow';
    let again: Promise<void> | undefined;
    w.afterTake = () => {
      w.afterTake = undefined;
      again = sync.runAll();
      w.hubMode = 'store';
    };
    await sync.run(ENGINE);
    await again;
    const broken = w.taken.filter((f) => f.turn === w.turns[1]);
    expect(broken).toHaveLength(1);
    expect(broken[0]?.turn_end).toBe(false);
    expect(w.frames.some((f) => f.turn === w.turns[1])).toBe(false);
    expect(hubNumbers(w)).toEqual(range(1, 1200));
    expect(w.cursors[ENGINE]).toMatchObject({ n: 1200 });
  });

  it('ack 10: a hub that refuses every turn: again at once, then with a growing pause, then stored', async () => {
    const { w, sync } = await tenStored();
    more(w, 11, 15);
    w.hubMode = 'swallow';
    await sync.run(ENGINE);
    const waits: number[] = [];
    // The first refusal: the turn goes again at once.
    let turns = w.turns.length;
    await sync.rejected(ENGINE, w.turns.at(-1));
    expect(w.turns).toHaveLength(turns + 1);
    for (let round = 0; round < 7; round++) {
      turns = w.turns.length;
      await sync.rejected(ENGINE, w.turns.at(-1));
      const from = w.clock;
      while (w.turns.length === turns && w.clock - from < 600_000) {
        w.clock += 10_000;
        await sync.tick(ENGINE);
      }
      waits.push(w.clock - from);
    }
    expect(waits).toEqual([20_000, 40_000, 80_000, 160_000, 300_000, 300_000, 300_000]);
    // A new link does not wait for the pause, and a stored turn ends it.
    w.hubMode = 'store';
    await sync.runAll();
    expect(hubNumbers(w)).toEqual(range(1, 15));
    expect(w.cursors[ENGINE]).toMatchObject({ n: 15 });
  });

  it('ack 8: every part of a turn carries its id, the last one is marked, and a new turn has a new id', async () => {
    const { w, sync } = await tenStored();
    more(w, 11, 11);
    await sync.run(ENGINE);
    const byTurn = w.turns.map((turn) => w.taken.filter((f) => f.turn === turn));
    expect(byTurn).toHaveLength(2);
    for (const partsOfTurn of byTurn) {
      expect(partsOfTurn.map((f) => f.turn_end)).toEqual([
        ...partsOfTurn.slice(1).map(() => false),
        true,
      ]);
    }
    expect(new Set(w.turns).size).toBe(2);
    // A turn with nothing to say sends nothing and waits for nothing.
    const taken = w.taken.length;
    await sync.run(ENGINE);
    await sync.run(ENGINE);
    expect(w.taken.length).toBe(taken);
    expect(w.engine.pluginCalls().slice(-2)).toEqual([
      'GET /api/extensions/fivo/status',
      'GET /api/extensions/fivo/status',
    ]);
  });
});

describe('2.4 the rule set', () => {
  const frameOf = (w: World, version: number, text = ruleSet(version)) => ({
    engine_id: ENGINE,
    version,
    text,
    sig: signRulesText(text, w.keys.privateKey),
  });

  it('2.4 delivers a signed set unread and reports that the plugin took it', async () => {
    const w = world();
    const sync = gateway(w);
    await sync.run(ENGINE);
    const sent = frameOf(w, 1);
    await sync.rules(sent);
    // The plugin got the text as it was signed, byte for byte, and its signature.
    expect(w.engine.rulesBodies).toEqual([JSON.stringify({ text: sent.text, sig: sent.sig })]);
    expect(w.engine.pluginCalls()).toContain('POST /api/extensions/fivo/rules');
    expect(parts(w, 'rules')).toEqual([
      expect.objectContaining({ version: 1, accepted: true, reason: null }),
    ]);
    expect(w.rules[ENGINE]).toEqual({ version: 1, text: sent.text, sig: sent.sig });
    expect(parts(w, 'state').at(-1)?.status?.rules).toBeNull();
    // The status shows the version now: not sent again, and the hub hears the new state.
    await sync.run(ENGINE);
    await sync.rules(sent);
    expect(w.engine.rulesBodies).toHaveLength(1);
    expect(parts(w, 'state').at(-1)?.status?.rules).toMatchObject({ version: 1 });
    // The plugin's own record of it was collected like any other.
    expect(numbers(w)).toEqual([1]);
    // A higher version replaces it.
    await sync.rules(frameOf(w, 2));
    expect(parts(w, 'rules').at(-1)).toMatchObject({ version: 2, accepted: true });
    expect(w.logs.join()).not.toContain('198.51.100.0');
  });

  it('2.4 refuses a set before it reaches the engine: signature, size, engine, older version', async () => {
    const w = world();
    const sync = gateway(w);
    await sync.run(ENGINE);
    const good = frameOf(w, 3);
    await sync.rules({ ...good, text: good.text.replace('"on"', '"off"') });
    await sync.rules({
      ...good,
      sig: signRulesText(good.text, generateSigningKeyPair().privateKey),
    });
    const big = `{"pad":"${'x'.repeat(PLUGIN_LIMITS.maxRulesBytes)}"}`;
    await sync.rules(frameOf(w, 4, big));
    await sync.rules({ ...good, engine_id: 'another-engine' });
    expect(w.refusals).toEqual([
      'rules_bad_signature',
      'rules_bad_signature',
      'rules_too_large',
      'rules_unknown_engine',
    ]);
    expect(w.engine.rulesBodies).toEqual([]);
    expect(w.rules).toEqual({});
    await sync.rules(good);
    await sync.rules(frameOf(w, 2));
    expect(w.refusals.at(-1)).toBe('rules_rollback');
    expect(w.rules[ENGINE]?.version).toBe(3);
    expect(w.engine.rulesBodies).toHaveLength(1);
  });

  it('2.4 reports a refusal by the plugin once, and tries again after the engine restarted', async () => {
    const w = world();
    const sync = gateway(w);
    await sync.run(ENGINE);
    await sync.rules(frameOf(w, 1, ruleSet(1, { server_id: SERVER_ID.replace('e001', 'e002') })));
    expect(parts(w, 'rules')).toEqual([
      expect.objectContaining({ version: 1, accepted: false, reason: 'wrong_server' }),
    ]);
    for (let turn = 0; turn < 3; turn++) await sync.run(ENGINE);
    expect(w.engine.rulesBodies).toHaveLength(1);
    // The engine restarts (the poller says it came back): one more try, one more answer.
    w.engine.startedAt += 60_000;
    await sync.restarted(ENGINE);
    expect(w.engine.rulesBodies).toHaveLength(2);
    expect(parts(w, 'rules')).toHaveLength(2);
    // A reason outside the fixed list never travels as its text.
    w.engine.publicKey = undefined;
    const original = w.engine.call;
    w.engine.call = async (spec) => {
      const answer = await original(spec);
      return spec.method === 'POST'
        ? { status: 400, body: JSON.stringify({ accepted: false, reason: PLANTED }) }
        : answer;
    };
    await sync.rules(frameOf(w, 2));
    expect(parts(w, 'rules').at(-1)).toMatchObject({
      version: 2,
      accepted: false,
      reason: 'other',
    });
    expect(JSON.stringify(w.frames) + w.logs.join()).not.toContain(PLANTED);
  });

  it('2.4 a set that could not be delivered is tried again, also by a restarted gateway', async () => {
    const w = world();
    const sync = gateway(w);
    await sync.run(ENGINE);
    w.engine.failing = ['/rules'];
    await sync.rules(frameOf(w, 1));
    expect(parts(w, 'rules')).toEqual([]);
    expect(w.logs.join()).toContain('"step":"rules"');
    w.engine.failing = [];
    // A new gateway process: the set is on disk, the plugin still shows no rules.
    const restarted = gateway(w);
    await restarted.run(ENGINE);
    expect(parts(w, 'rules')).toEqual([expect.objectContaining({ version: 1, accepted: true })]);
    expect(w.engine.rules?.version).toBe(1);
  });
});

describe('nothing of a record, a user or an engine answer in the gateway log', () => {
  it('log search: a planted text is in the engine answers and not in the gateway log', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-plugin-log-'));
    const state = new StateDir(dir);
    const w = world();
    w.engine.statusExtra = { host_name: PLANTED };
    w.engine.save();
    w.engine.add('event', {
      user: 2,
      action: 'login',
      ok: true,
      channel: null,
      user_name: PLANTED,
    });
    w.engine.add('future_kind', { text: PLANTED });
    w.engine.addLine(`${PLANTED} not json`);
    const answers: string[] = [];
    const sync: PluginSync = new PluginSync({
      session: () => ({
        call: async (spec) => {
          const answer = await w.engine.call(spec);
          answers.push(answer.body);
          return answer;
        },
      }),
      send: (frame) => {
        // A hub that stores and acknowledges each turn.
        if (frame.turn_end) sync.acked(frame.engine_id, frame.turn);
        return Promise.resolve(true);
      },
      refuse: () => undefined,
      now: () => 1,
      log: fileLogger(state),
      commandKey: w.keys.publicKey,
      cursors: {
        read: () => ({ ...w.cursors }),
        write: (next) => void Object.assign(w.cursors, next),
      },
      rules: { read: () => ({ ...w.rules }), write: (next) => void Object.assign(w.rules, next) },
    });
    sync.configure([config()]);
    sync.stop();
    await sync.run(ENGINE);
    const text = ruleSet(1, { inside: [PLANTED] });
    await sync.rules({
      engine_id: ENGINE,
      version: 1,
      text,
      sig: signRulesText(text, w.keys.privateKey),
    });
    w.engine.failing = ['/status'];
    await sync.run(ENGINE);
    const logText = fs.readFileSync(state.path(FILES.log), 'utf8');
    const count = (haystack: string, needle: string): number => haystack.split(needle).length - 1;
    const inAnswers = count(answers.join('\n'), PLANTED);
    const inLog = count(logText, PLANTED);
    print(`log search: "${PLANTED}" in the fake engine's answers: ${inAnswers} (positive control)`);
    print(
      `log search: "${PLANTED}" in gateway.log (${logText.split('\n').length - 1} lines): ${inLog}`,
    );
    print(`log search: the engine id in gateway.log: ${count(logText, ENGINE)} (positive control)`);
    expect(inAnswers).toBeGreaterThan(0);
    expect(count(logText, ENGINE)).toBeGreaterThan(0);
    expect(logText).toContain('plugin.done');
    expect(logText).toContain('plugin.rules_delivered');
    expect(logText).toContain('plugin.failed');
    expect(inLog).toBe(0);
    fs.rmSync(dir, { recursive: true, force: true });
  });
});

describe('2.6 read.message_lineage', () => {
  const args = { channel_id: CHANNEL_A, message_id: 5, direction: 'next', limit: 50 };
  function runner(w: World, sync: PluginSync) {
    const logs: string[] = [];
    const log = (event: string, fields?: unknown): void =>
      void logs.push(`${event} ${JSON.stringify(fields)}`);
    const reads = new ReadRunner({
      session: () => ({ call: w.engine.call }) as unknown as EngineSession,
      log: { info: log, warn: log, error: log },
      lineage: (id) => sync.lineage(id),
    });
    return { reads, logs };
  }
  const on = config({ agent_control_level: 'operate' });

  it('2.6 is refused with a fixed reason, and without a call, when there is no plugin or no lineage', async () => {
    const w = world();
    w.engine.installed = false;
    const sync = gateway(w);
    const { reads } = runner(w, sync);
    // Not looked for yet, then looked for and absent.
    expect(reads.check(on, 'read.message_lineage', args, 'agent')).toBe('plugin_absent');
    await sync.run(ENGINE);
    const calls = w.engine.calls.length;
    expect(reads.check(on, 'read.message_lineage', args, 'agent')).toBe('plugin_absent');
    expect(reads.check(on, 'read.message_lineage', args)).toBe('plugin_absent');
    w.engine.installed = true;
    w.engine.lineage = 'off';
    await sync.restarted(ENGINE);
    expect(reads.check(on, 'read.message_lineage', args, 'agent')).toBe('lineage_off');
    w.engine.lineage = 'taken';
    await sync.run(ENGINE);
    expect(reads.check(on, 'read.message_lineage', args, 'agent')).toBe('lineage_taken');
    expect(w.engine.calls.filter((call) => call.includes('/lineage/'))).toEqual([]);
    expect(calls).toBe(1);
    // The rules of every live read: the agent control level, strict arguments.
    w.engine.lineage = 'on';
    await sync.run(ENGINE);
    expect(reads.check(on, 'read.message_lineage', args, 'agent')).toBeUndefined();
    expect(reads.check(config(), 'read.message_lineage', args, 'agent')).toBe('agent_control_off');
    for (const bad of [
      { ...args, limit: 201 },
      { ...args, direction: 'sideways' },
      { ...args, message_id: 0 },
      { ...args, channel_id: 'channel-1' },
      { ...args, content: true },
    ]) {
      expect(reads.check(on, 'read.message_lineage', bad, 'agent')).toBe('bad_args');
    }
    // A reader without the pass (no `lineage`) refuses too.
    const bare = new ReadRunner({
      session: () => undefined,
      log: runner(w, sync).reads['log' as never],
    });
    expect(bare.check(on, 'read.message_lineage', args)).toBe('plugin_absent');
  });

  it('2.6 answers ids and numbers only, for a person and for an agent', async () => {
    const w = world();
    w.engine.hops = [
      {
        source_channel_id: CHANNEL_A,
        source_message_id: 5,
        target_channel_id: CHANNEL_B,
        target_message_id: 9,
        at: 1_800_000_000_123,
        kind: 'script',
        // Not in the contract: must not come through.
        ...({ target_channel_name: PLANTED } as object),
      },
      {
        source_channel_id: null,
        source_message_id: null,
        target_channel_id: CHANNEL_A,
        target_message_id: 5,
        at: 1_800_000_000_100,
        kind: 'other',
      },
    ];
    const sync = gateway(w);
    await sync.run(ENGINE);
    const { reads, logs } = runner(w, sync);
    const expected = {
      direction: 'next',
      hops: [
        {
          source_channel_id: CHANNEL_A,
          source_message_id: 5,
          target_channel_id: CHANNEL_B,
          target_message_id: 9,
          at: 1_800_000_000_123,
          kind: 'script',
        },
      ],
      complete: true,
    };
    const person = await reads.run(ENGINE, 'read.message_lineage', args);
    expect(person).toEqual({ status: 'ok', data: expected });
    // An agent's answer goes through the agent data filter and is the same: ids only.
    const agent = await reads.run(ENGINE, 'read.message_lineage', args, 'agent');
    expect(agent).toEqual({ status: 'ok', data: expected });
    expect(logs.join()).not.toContain('unlisted');
    expect(w.engine.calls.at(-1)).toBe(
      `GET /api/extensions/fivo/lineage/next?channel_id=${CHANNEL_A}&message_id=5&limit=50`,
    );
    const back = await reads.run(ENGINE, 'read.message_lineage', {
      channel_id: CHANNEL_B,
      message_id: 9,
      direction: 'previous',
    });
    expect(back.data).toMatchObject({ direction: 'previous', hops: [expected.hops[0]] });
    expect(w.engine.calls.at(-1)).toContain('/lineage/previous?');
    expect(JSON.stringify([person, agent, back]) + logs.join()).not.toContain(PLANTED);
    expect(readResultSchemas['read.message_lineage'].safeParse(person.data).success).toBe(true);
    // An answer that is not the contract's is a fixed failure code, never its text.
    w.engine.hops = [{ ...(w.engine.hops[0] as object), kind: PLANTED } as never];
    expect(await reads.run(ENGINE, 'read.message_lineage', args)).toEqual({
      status: 'failed',
      reason: 'bad_answer',
    });
    w.engine.failing = ['/lineage/next'];
    expect(await reads.run(ENGINE, 'read.message_lineage', args, 'agent')).toEqual({
      status: 'failed',
      reason: 'engine_error',
    });
    expect(logs.join()).not.toContain(PLANTED);
  });
});
