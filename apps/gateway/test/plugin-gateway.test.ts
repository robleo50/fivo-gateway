/**
 * M32 R1b (openspec change engine-plugin-watch, group 2): the plugin pass inside the running
 * gateway. A real enrollment, a signed config with the switch for one of two engines, the
 * engine's HTTPS session and allow-list, the link to a fake hub, and a rule set that arrives
 * as a `plugin_rules` frame. The plugin is the fake made from the contract. Made-up data only.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { RequestSpec } from '@fivo/engine-connector';
import { fromBase64Url, sealCredentials } from '@fivo/protocol';
import type { PluginCursor } from '@fivo/protocol';
import { generateSigningKeyPair, signRulesText } from '@fivo/protocol/signing';
import { FakeEngine } from '../../../packages/engine-connector/test/helpers/fake-engine';
import { runCli } from '../src/cli';
import { Gateway } from '../src/gateway';
import { fileLogger } from '../src/log';
import { FILES, StateDir } from '../src/state';
import { FakeHub, TEST_HEARTBEAT_MS } from './helpers/fake-hub';
import { FakePluginEngine } from './helpers/fake-plugin';

const PLANTED = 'PLANTED-Quorvath-8840127';
const timing = { backoffMinMs: 20, backoffMaxMs: 80, heartbeatMs: TEST_HEARTBEAT_MS, repollMs: 40 };
let hub: FakeHub;
let engine: FakeEngine;
let gateway: Gateway | undefined;
let acker: NodeJS.Timeout | undefined;
const folders: string[] = [];
const tempDir = (): string => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-gw-plugin-'));
  folders.push(dir);
  return dir;
};

afterEach(async () => {
  clearInterval(acker);
  await gateway?.stop();
  gateway = undefined;
  await hub.close();
  await engine.close();
  for (const dir of folders.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

describe('the plugin pass in the running gateway', () => {
  it('2.3 2.4 2.5: only the engine with the switch is asked; records and a rule set travel the link', async () => {
    hub = await FakeHub.start();
    engine = await FakeEngine.start({});
    const state = new StateDir(tempDir());
    const ca = path.join(tempDir(), 'hub-ca.pem');
    fs.writeFileSync(ca, hub.caPem);
    const env = { FIVO_GATEWAY_STATE: state.dir, FIVO_GATEWAY_STATUS_PORT: '1' };
    expect(
      await runCli(['enroll', 'made-up-enrollment-token-0001', '--url', hub.url, '--ca', ca], {
        env,
        out: () => undefined,
      }),
    ).toBe(0);

    // The engine's plugin, behind the fake engine's own login and TLS.
    const plugin = new FakePluginEngine();
    plugin.publicKey = hub.commandKeys.publicKey;
    plugin.statusExtra = { host_name: PLANTED };
    plugin.save();
    plugin.add('event', { user: 2, action: 'login', ok: true, channel: null, user_name: PLANTED });
    engine.extra = (method, url, body, headers) => {
      if (!url.pathname.startsWith('/api/extensions/')) return undefined;
      // As the plugin's real calls (JAX-RS, text/plain only): anything else is refused.
      if (url.pathname.startsWith('/api/extensions/fivo/')) {
        if (headers.accept !== 'text/plain') return { status: 406, body: '' };
        if (method === 'POST' && headers['content-type'] !== 'text/plain') {
          return { status: 415, body: '' };
        }
      }
      const query = Object.fromEntries(url.searchParams);
      return plugin.call({
        method,
        path: url.pathname,
        ...(Object.keys(query).length === 0 ? {} : { query }),
        ...(method === 'POST' ? { body: { kind: 'plugin-rules-json', text: body } } : {}),
      } as RequestSpec);
    };
    const config = async (engineId: string, over: Record<string, unknown> = {}) => ({
      engine_id: engineId,
      base_url: engine.url,
      fingerprint: engine.fingerprint,
      server_id: engine.serverId,
      credentials: await sealCredentials(
        fromBase64Url(hub.sealingPublicKey),
        { orgId: hub.orgId, gatewayId: hub.gatewayId, engineId },
        { username: engine.user, password: engine.password },
      ),
      ...over,
    });
    hub.setConfig([await config('eng-1', { engine_plugin: true }), await config('eng-2')]);
    gateway = new Gateway({ state, version: 'test', log: fileLogger(state), timing });
    await gateway.start();

    const present = await hub.waitFor(
      'plugin',
      (frame) => frame.part === 'state' && frame.plugin === 'present',
    );
    expect(present).toMatchObject({ engine_id: 'eng-1' });
    const records = await hub.waitFor('plugin', (frame) => frame.part === 'records');
    expect(records).toMatchObject({ engine_id: 'eng-1', chain_id: 'chain-A', after: 0, last: 2 });
    if (records.part !== 'records') throw new Error('not records');
    expect(records.records.map((r) => ('unknown' in r ? 'unknown' : 'line'))).toEqual([
      'line',
      'unknown',
    ]);

    // The link took the turn, but the hub has not said it stored it: the cursor has not moved,
    // and the gateway reads nothing more from the plugin while it waits.
    const cursorFile = (): Record<string, PluginCursor> =>
      state.readJson<Record<string, PluginCursor>>(FILES.plugin) ?? {};
    const end = await hub.waitFor('plugin', (frame) => frame.turn_end);
    expect(end.turn).toBe(records.turn);
    const pluginCalls = plugin.pluginCalls().length;
    await new Promise((resolve) => setTimeout(resolve, 150));
    expect(cursorFile()).toEqual({});
    expect(plugin.pluginCalls().length).toBe(pluginCalls);
    // An acknowledgement of a turn nobody sent moves nothing; the turn's own does.
    hub.send('plugin_ack', { engine_id: 'eng-1', turn: 'a-turn-nobody-sent' });
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(cursorFile()).toEqual({});
    hub.send('plugin_ack', { engine_id: 'eng-1', turn: end.turn });
    const deadline = Date.now() + 3000;
    while (cursorFile()['eng-1'] === undefined && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    expect(cursorFile()['eng-1']).toMatchObject({ chain_id: 'chain-A', n: 2 });
    // From here on the fake hub stores and acknowledges every turn.
    const answered = new Set([end.turn]);
    acker = setInterval(() => {
      for (const envelope of hub.received) {
        if (envelope.type !== 'plugin' || !envelope.payload.turn_end) continue;
        if (answered.has(envelope.payload.turn)) continue;
        answered.add(envelope.payload.turn);
        hub.send('plugin_ack', {
          engine_id: envelope.payload.engine_id,
          turn: envelope.payload.turn,
        });
      }
    }, 10);

    // A rule set from the hub, signed with the key the gateway pinned at enrollment.
    const text = `{"format":1, "version":1,"server_id":"0e000000-0000-4000-8000-00000000e001","mode":"watch"}`;
    const sig = signRulesText(text, hub.commandKeys.privateKey);
    hub.send('plugin_rules', { engine_id: 'eng-1', version: 1, text, sig });
    const answer = await hub.waitFor('plugin', (frame) => frame.part === 'rules');
    expect(answer).toMatchObject({ engine_id: 'eng-1', version: 1, accepted: true, reason: null });
    expect(plugin.rulesBodies).toEqual([JSON.stringify({ text, sig })]);

    // One that Fivo did not sign never reaches the engine; the hub hears a fixed code.
    hub.send('plugin_rules', {
      engine_id: 'eng-1',
      version: 2,
      text,
      sig: signRulesText(text, generateSigningKeyPair().privateKey),
    });
    expect(await hub.waitFor('error', (e) => e.code === 'rules_bad_signature')).toMatchObject({
      engine_id: 'eng-1',
    });
    // And one for an engine without the switch.
    hub.send('plugin_rules', { engine_id: 'eng-2', version: 1, text, sig });
    await hub.waitFor('error', (e) => e.code === 'rules_unknown_engine');
    expect(plugin.rulesBodies).toHaveLength(1);

    // The plugin was asked through one session only: one plugin list read, for eng-1.
    expect(plugin.calls.filter((call) => call.endsWith('/api/extensions/plugins'))).toHaveLength(1);
    // The cursor and the rule set are in the state folder; the log holds no planted text.
    expect(Object.keys(cursorFile())).toEqual(['eng-1']);
    expect(Object.keys(state.readJson<Record<string, unknown>>(FILES.pluginRules) ?? {})).toEqual([
      'eng-1',
    ]);
    const log = fs.readFileSync(state.path(FILES.log), 'utf8');
    expect(log).toContain('plugin.rules_delivered');
    expect(log).not.toContain(PLANTED);
    expect(JSON.stringify(plugin.calls)).not.toContain(PLANTED);
  });
});
