/**
 * M30 L4a and M32 R1 together (the merge of the two milestones): the gateway opens an engine's
 * content calls only while a Safe view read runs for it (ViewGrant), and makes the plugin's
 * calls only for an engine whose signed config says `engine_plugin`. Neither may widen the
 * other. The allow-list of each engine is built here as gateway.ts builds it. Every "is
 * refused" has the same call passing beside it. Made-up data only.
 */
import { describe, expect, it } from 'vitest';
import {
  PLUGIN_CATALOGUE,
  READ_CALLS,
  READ_CATALOGUE,
  RuntimeAllowList,
  RuntimeAllowListError,
} from '@fivo/engine-connector';
import type { EngineSession, ReadCallKey, RequestSpec } from '@fivo/engine-connector';
import { engineConfigSchema, pluginPayloadSchema } from '@fivo/protocol';
import type { EngineConfig } from '@fivo/protocol';
import { generateSigningKeyPair } from '@fivo/protocol/signing';
import { PluginSync } from '../src/plugin';
import { ReadRunner } from '../src/reads';
import { ViewGrant } from '../src/safe-view-reads';
import { CHANNEL_A, FakePluginEngine, SERVER_ID } from './helpers/fake-plugin';

const WITH_PLUGIN = '00000000-0000-4000-8000-0000000000e1';
const WITHOUT_PLUGIN = '00000000-0000-4000-8000-0000000000e2';

const config = (engineId: string, plugin: boolean): EngineConfig =>
  engineConfigSchema.parse({
    engine_id: engineId,
    base_url: 'https://engine.example.invalid:8443',
    fingerprint: Array.from({ length: 32 }, () => 'AB').join(':'),
    server_id: SERVER_ID,
    agent_control_level: 'operate',
    ...(plugin ? { engine_plugin: true } : {}),
  });

/** The content call of one message, as the content read and the Safe view make it. */
const CONTENT: RequestSpec = { method: 'GET', path: `/api/channels/${CHANNEL_A}/messages/9` };

function setup() {
  const grant = new ViewGrant();
  const engines = new Map([
    [WITH_PLUGIN, new FakePluginEngine()],
    [WITHOUT_PLUGIN, new FakePluginEngine()],
  ]);
  const keys = generateSigningKeyPair();
  for (const engine of engines.values()) engine.publicKey = keys.publicKey;
  // As gateway.ts: the engine's own sensitive reads (none here: the content switch is off),
  // and the content calls only while a Safe view read runs for this engine.
  const allow = (engineId: string): RuntimeAllowList =>
    new RuntimeAllowList({
      sensitiveReads: () => (grant.active(engineId) ? ['message_content' as const] : []),
    });
  const lists = new Map([...engines.keys()].map((id) => [id, allow(id)]));
  const contentOpen = (engineId: string): boolean => {
    try {
      lists.get(engineId)?.check(CONTENT);
      return true;
    } catch (error) {
      if (error instanceof RuntimeAllowListError) return false;
      throw error;
    }
  };
  /** What was true at each call of a plugin turn. */
  const during: { engine: string; path: string; contentOpen: boolean; grant: boolean }[] = [];
  const session = (engineId: string): EngineSession =>
    ({
      call: async (spec: RequestSpec) => {
        lists.get(engineId)?.check(spec);
        during.push({
          engine: engineId,
          path: spec.path,
          contentOpen: contentOpen(engineId),
          grant: grant.active(engineId),
        });
        return (engines.get(engineId) as FakePluginEngine).call(spec);
      },
    }) as unknown as EngineSession;
  const frames: unknown[] = [];
  const log = { info: () => undefined, warn: () => undefined, error: () => undefined };
  let cursors: Record<string, unknown> = {};
  const sync: PluginSync = new PluginSync({
    session,
    send: (frame) => {
      const parsed = pluginPayloadSchema.parse(JSON.parse(JSON.stringify(frame)));
      frames.push(parsed);
      if (parsed.turn_end) queueMicrotask(() => sync.acked(parsed.engine_id, parsed.turn));
      return Promise.resolve(true);
    },
    refuse: () => undefined,
    saved: () => undefined,
    now: () => 1_765_400_000_000,
    log,
    commandKey: keys.publicKey,
    cursors: { read: () => cursors, write: (next) => void (cursors = next) },
    rules: { read: () => ({}), write: () => undefined },
  } as ConstructorParameters<typeof PluginSync>[0]);
  sync.configure([config(WITH_PLUGIN, true), config(WITHOUT_PLUGIN, false)]);
  const runner = new ReadRunner({
    session,
    log,
    viewGrant: grant,
    lineage: (id) => sync.lineage(id),
  });
  return { grant, engines, contentOpen, during, sync, runner, frames };
}

describe('the view grant and the plugin pass on one gateway', () => {
  it('no content call is open during a plugin turn; the control: it is open while a view read runs, for that engine alone', async () => {
    const w = setup();
    (w.engines.get(WITH_PLUGIN) as FakePluginEngine).add('save', { channel: CHANNEL_A });
    await w.sync.tick(WITH_PLUGIN);
    // The turn ran, with calls to the plugin's own paths: the control of "at every call".
    expect(w.during.length).toBeGreaterThan(1);
    expect(w.during.some((call) => call.path.includes('/api/extensions/fivo/'))).toBe(true);
    expect(w.frames.length).toBeGreaterThan(0);
    // At none of them was the content call open, and the turn never held the grant.
    expect(w.during.filter((call) => call.contentOpen || call.grant)).toEqual([]);
    expect(w.contentOpen(WITH_PLUGIN)).toBe(false);
    // The control: the same call, the same list, while a Safe view read runs for the engine.
    await w.grant.during(WITH_PLUGIN, async () => {
      expect(w.contentOpen(WITH_PLUGIN)).toBe(true);
      // One engine only: the other engine's list stays closed.
      expect(w.contentOpen(WITHOUT_PLUGIN)).toBe(false);
    });
    expect(w.contentOpen(WITH_PLUGIN)).toBe(false);
    // A plugin turn while a view read runs for ANOTHER engine: still closed for this one.
    w.during.length = 0;
    await w.grant.during(WITHOUT_PLUGIN, () => w.sync.tick(WITH_PLUGIN));
    expect(w.during.length).toBeGreaterThan(0);
    expect(w.during.filter((call) => call.contentOpen || call.grant)).toEqual([]);
  });

  it('no plugin call goes to an engine without the switch, also while a view read runs for it; the control: the engine with the switch gets them', async () => {
    const w = setup();
    const without = w.engines.get(WITHOUT_PLUGIN) as FakePluginEngine;
    const withPlugin = w.engines.get(WITH_PLUGIN) as FakePluginEngine;
    await w.sync.tick(WITHOUT_PLUGIN);
    await w.grant.during(WITHOUT_PLUGIN, () => w.sync.tick(WITHOUT_PLUGIN));
    expect(without.calls).toEqual([]);
    // The lineage read is refused before any call, with or without a view read running.
    const args = { channel_id: CHANNEL_A, message_id: 9, direction: 'next' };
    // (ReadRunner.check is the gateway's gate before a read runs.)
    const check = (engineId: string, plugin: boolean) =>
      w.runner.check(config(engineId, plugin), 'read.message_lineage', args, 'agent');
    expect(check(WITHOUT_PLUGIN, false)).toBe('plugin_absent');
    await w.grant.during(WITHOUT_PLUGIN, async () => {
      expect(check(WITHOUT_PLUGIN, false)).toBe('plugin_absent');
    });
    expect(without.calls).toEqual([]);
    // The control: the same pass makes the plugin's calls on the engine with the switch, and
    // the same check lets its lineage read through.
    await w.sync.tick(WITH_PLUGIN);
    expect(withPlugin.pluginCalls().length).toBeGreaterThan(0);
    expect(check(WITH_PLUGIN, true)).toBeUndefined();
  });

  it('the catalogue: no plugin call in a Safe view read, no content call in the plugin pass or the lineage read', () => {
    const sensitive = (keys: readonly ReadCallKey[]): string[] =>
      keys.filter((key) => READ_CALLS[key].sensitive !== undefined);
    const plugin = (keys: readonly ReadCallKey[]): string[] =>
      keys.filter((key) => READ_CALLS[key].path.includes('/extensions/fivo/'));
    // Controls: the filters find what they look for.
    expect(sensitive(READ_CATALOGUE['read.message_view'])).toEqual(['messageContent']);
    expect(plugin(READ_CATALOGUE['read.message_lineage'])).toHaveLength(2);
    expect(plugin(PLUGIN_CATALOGUE['plugin.pass']).length).toBeGreaterThan(0);
    expect(plugin(READ_CATALOGUE['read.message_view'])).toEqual([]);
    expect(plugin(READ_CATALOGUE['read.message_trace'])).toEqual([]);
    expect(sensitive(READ_CATALOGUE['read.message_lineage'])).toEqual([]);
    for (const keys of Object.values(PLUGIN_CATALOGUE)) expect(sensitive(keys)).toEqual([]);
  });
});
