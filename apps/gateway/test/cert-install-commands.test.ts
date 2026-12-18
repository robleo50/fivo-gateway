import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { EngineConfig, Payload } from '@fivo/protocol';
import { generateSigningKeyPair, signBody } from '@fivo/protocol/signing';
import type { CertInstaller } from '../src/cert-install';
import { installFactsOf } from '../src/cert-install-reads';
import { CommandRunner } from '../src/commands';
import type { RenewalStore } from '../src/renewal-store';
import { RenewalRunner } from '../src/renewals';
import { StateDir } from '../src/state';
import { GuardedUpdate } from '../src/update';

// M15 R3 (task 4.1, section a): the gateway's own checks of an install and a roll back, in
// their order, and what else is held back while one runs or is unfinished. The runner
// itself is a stub here (cert-install.test.ts runs the real one against the fake plugin).

const ORG = '11111111-1111-4111-8111-111111111111';
const GATEWAY = '22222222-2222-4222-8222-222222222222';
const ENGINE = '33333333-3333-4333-8333-333333333333';
const CHANNEL = '55555555-5555-4555-8555-555555555555';
const INSTALL = 'certificate.install_renewal';
const ROLLBACK = 'certificate.rollback_renewal';
const NOW = 1_800_000_000_000;
const keys = generateSigningKeyPair();
const log = { info: () => undefined, warn: () => undefined, error: () => undefined };

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

const rollbackArgs = () => ({
  renewal_id: randomUUID(),
  alias: 'made-up-alias',
  old_fingerprint: 'a'.repeat(64),
  new_fingerprint: 'b'.repeat(64),
});
const installArgs = (trigger: 'manual' | 'automatic' = 'manual') => ({
  ...rollbackArgs(),
  trigger,
});

function harness() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-cert-commands-'));
  dirs.push(dir);
  const flags = {
    busy: undefined as 'running' | 'unfinished' | 'unreadable' | undefined,
    level: 'change',
  };
  const engine = { controls_enabled: true };
  const events: string[] = [];
  const results: Payload<'result'>[] = [];
  const answer = { status: 'installed', reason_code: null, steps: [] };
  const installer = {
    busy: () => flags.busy,
    blocksEngine: () => flags.busy === 'running' || flags.busy === 'unfinished',
    anyBusy: () => flags.busy === 'running',
    install: (_engine: string, command: { id: string }) => {
      events.push(`install ${command.id}`);
      flags.busy = 'running';
      return Promise.resolve({ status: 'ok', data: answer });
    },
    rollback: (_engine: string, command: { id: string }) => {
      events.push(`rollback ${command.id}`);
      flags.busy = 'running';
      return Promise.resolve({ status: 'ok', data: { ...answer, status: 'rolled_back' } });
    },
    settle: (_engine: string, commandId: string) => {
      const held = flags.busy === 'running';
      events.push(`settle ${commandId} ${held ? 'held' : 'not held'}`);
      flags.busy = undefined;
      return held;
    },
  } as unknown as CertInstaller;
  const update = new GuardedUpdate(
    {
      check: () => undefined,
      run: () => {
        events.push('update');
        return Promise.resolve({ status: 'ok' as const });
      },
    },
    () => installer.anyBusy(),
  );
  const renewals = new RenewalRunner({
    session: () => undefined,
    store: { sweep: () => [] } as unknown as RenewalStore,
    now: () => NOW,
    log,
    installer,
    updateOpen: () => update.open,
    afterRenewal: (id) => void events.push(`after ${id === ENGINE ? 'engine' : id}`),
  });
  const config = (): EngineConfig =>
    ({
      engine_id: ENGINE,
      controls_enabled: engine.controls_enabled,
      agent_control_level: flags.level,
    }) as unknown as EngineConfig;
  const runner = new CommandRunner({
    orgId: ORG,
    gatewayId: GATEWAY,
    commandKey: keys.publicKey,
    state: new StateDir(dir),
    engine: (id) => (id === ENGINE ? config() : undefined),
    session: () => undefined,
    hubNow: () => NOW,
    progress: () => undefined,
    result: (payload) => {
      results.push(payload);
      events.push(`result ${payload.command_id}`);
    },
    readStatus: () => Promise.resolve({ version: 'made-up' }),
    afterControl: () => undefined,
    update,
    renewals,
    engineBusy: (id) => installer.blocksEngine(id),
    log,
  });
  const send = async (
    tool: string,
    args: Record<string, unknown>,
    issuedBy?: 'system' | 'agent',
  ): Promise<Payload<'result'>> => {
    const id = randomUUID();
    const gatewayTool = tool.startsWith('gateway.');
    await runner.handle(
      signBody(
        'command',
        {
          id,
          org_id: ORG,
          gateway_id: GATEWAY,
          ...(gatewayTool ? {} : { engine_id: ENGINE }),
          tool,
          args,
          issued_at: NOW,
          deadline: NOW + 1_800_000,
          ...(issuedBy === undefined ? {} : { issued_by: issuedBy }),
        },
        keys.privateKey,
      ),
    );
    const result = results.at(-1);
    if (result === undefined || result.command_id !== id) throw new Error('no result');
    return result;
  };
  return { flags, engine, events, renewals, config, send, update };
}

describe('the gateway’s checks of an install and a roll back', () => {
  it('run in order: the issuer mark, the arguments, controls, the level of an automatic install, then what is running', () => {
    const h = harness();
    const check = (tool: string, args: Record<string, unknown>, mark?: 'system' | 'agent') =>
      h.renewals.check(tool, args, mark, h.config());
    // Everything wrong at once: each check hides the ones after it.
    h.engine.controls_enabled = false;
    h.flags.level = 'operate';
    h.flags.busy = 'running';
    h.update.open = true;
    const bad = { ...installArgs('automatic'), pem: 'x' };
    // 1. The issuer mark: install only `system`, roll back only with no mark.
    for (const mark of [undefined, 'agent'] as const)
      expect(check(INSTALL, bad, mark)).toBe('tool_not_allowed');
    for (const mark of ['system', 'agent'] as const)
      expect(check(ROLLBACK, bad, mark)).toBe('tool_not_allowed');
    // 2. The arguments, strictly.
    expect(check(INSTALL, bad, 'system')).toBe('bad_args');
    expect(check(INSTALL, rollbackArgs(), 'system')).toBe('bad_args');
    expect(check(ROLLBACK, installArgs(), undefined)).toBe('bad_args');
    // 3. Channel controls.
    expect(check(INSTALL, installArgs('automatic'), 'system')).toBe('controls_disabled');
    expect(check(ROLLBACK, rollbackArgs(), undefined)).toBe('controls_disabled');
    h.engine.controls_enabled = true;
    // 4. An automatic install needs the engine at change or full in the signed config.
    for (const level of ['off', 'read', 'operate', 'made-up']) {
      h.flags.level = level;
      expect(check(INSTALL, installArgs('automatic'), 'system'), level).toBe('agent_level');
      // A person's approval and a person's roll back do not depend on the level.
      expect(check(INSTALL, installArgs('manual'), 'system')).toBe('renewal_running');
      expect(check(ROLLBACK, rollbackArgs(), undefined)).toBe('renewal_running');
    }
    // 5. Nothing running or unfinished on the engine.
    for (const level of ['change', 'full']) {
      h.flags.level = level;
      expect(check(INSTALL, installArgs('automatic'), 'system')).toBe('renewal_running');
    }
    h.flags.busy = 'unfinished';
    expect(check(INSTALL, installArgs(), 'system')).toBe('renewal_running');
    h.flags.busy = undefined;
    // 6. No install while a gateway update is staged or running.
    expect(check(INSTALL, installArgs('automatic'), 'system')).toBe('update_running');
    expect(check(ROLLBACK, rollbackArgs(), undefined)).toBeUndefined();
    h.update.open = false;
    expect(check(INSTALL, installArgs('automatic'), 'system')).toBeUndefined();
    // Without the engine's config, or without the runner, both tools are not run at all.
    expect(h.renewals.check(INSTALL, installArgs(), 'system')).toBe('tool_not_allowed');
  });

  it('a refused command is answered `refused` with no data, and nothing is settled for it', async () => {
    const h = harness();
    h.flags.level = 'operate';
    const refused = await h.send(INSTALL, installArgs('automatic'), 'system');
    expect(refused).toMatchObject({ status: 'refused', reason: 'agent_level' });
    expect(refused.data).toBeUndefined();
    expect(h.events.filter((one) => !one.startsWith('result'))).toEqual([]);
    expect(h.events.some((one) => one.startsWith('after'))).toBe(false);
  });

  it('the result goes to the queue first, then the journal goes, then the passes start', async () => {
    const h = harness();
    const done = await h.send(INSTALL, installArgs(), 'system');
    expect(done).toMatchObject({ status: 'ok', data: { status: 'installed' } });
    const id = done.command_id;
    expect(h.events).toEqual([
      `install ${id}`,
      `result ${id}`,
      `settle ${id} held`,
      'after engine',
    ]);
    h.events.length = 0;
    const back = await h.send(ROLLBACK, rollbackArgs());
    expect(back).toMatchObject({ status: 'ok', data: { status: 'rolled_back' } });
    expect(h.events.map((one) => one.split(' ')[0])).toEqual([
      'rollback',
      'result',
      'settle',
      'after',
    ]);
  });
});

describe('while an install or roll back runs or is unfinished', () => {
  it('a second install, a channel command and a gateway update are refused; a read runs', async () => {
    const h = harness();
    h.flags.busy = 'running';
    const refusals = [
      await h.send(INSTALL, installArgs(), 'system'),
      await h.send(ROLLBACK, rollbackArgs()),
      await h.send('channel.stop', { channel_id: CHANNEL }),
      await h.send('channel.redeploy', { channel_id: CHANNEL }),
      await h.send('connector.stop', { channel_id: CHANNEL, meta_data_id: 1 }),
      await h.send('gateway.update', {}),
    ];
    expect(refusals.map((one) => `${one.status} ${one.reason}`)).toEqual(
      Array.from({ length: 6 }, () => 'refused renewal_running'),
    );
    expect(await h.send('engine.read_status', {})).toMatchObject({ status: 'ok' });
    expect(h.events.filter((one) => /^(install|rollback|update)/.test(one))).toEqual([]);
    // Unfinished (a journal waits for its recovery): the engine stays closed; a gateway
    // update is no longer refused for it, the journal survives a restart by design.
    h.flags.busy = 'unfinished';
    const waiting = [
      await h.send(INSTALL, installArgs(), 'system'),
      await h.send('channel.stop', { channel_id: CHANNEL }),
      await h.send('gateway.update', {}),
    ];
    expect(waiting.map((one) => one.reason === 'renewal_running')).toEqual([true, true, false]);
    // A journal that cannot be read: certificate installs and roll backs only.
    h.flags.busy = 'unreadable';
    const unreadable = [
      await h.send(INSTALL, installArgs(), 'system'),
      await h.send(ROLLBACK, rollbackArgs()),
      await h.send('channel.stop', { channel_id: CHANNEL }),
      await h.send('gateway.update', {}),
    ];
    expect(unreadable.map((one) => one.reason === 'renewal_running')).toEqual([
      true,
      true,
      false,
      false,
    ]);
    // Free again: the same channel command gets past this check (no session here).
    h.flags.busy = undefined;
    expect(await h.send('channel.stop', { channel_id: CHANNEL })).toMatchObject({
      status: 'failed',
      reason: 'engine_not_ready',
    });
  });

  it('an update that is staged or running holds installs back; one that failed does not', async () => {
    const h = harness();
    expect(await h.send('gateway.update', {})).toMatchObject({ status: 'ok' });
    expect(h.update.open).toBe(true);
    expect(await h.send(INSTALL, installArgs(), 'system')).toMatchObject({
      status: 'refused',
      reason: 'update_running',
    });
    const failing = new GuardedUpdate(
      {
        check: () => undefined,
        run: () => Promise.resolve({ status: 'failed', reason: 'made_up' }),
      },
      () => false,
    );
    await failing.run({});
    expect(failing.open).toBe(false);
  });
});

describe('what the runner reads of a channel', () => {
  it('a listener with the engine host and its port, a sender, and everything else', () => {
    const facts = installFactsOf(
      CHANNEL,
      'PAUSED',
      [
        { meta_data_id: 0, transport_name: 'TCP Listener', port: 6661 },
        { meta_data_id: 1, transport_name: 'HTTP Sender', host: 'partner.test.example', port: 443 },
        { meta_data_id: 2, transport_name: 'JavaScript Writer' },
        { meta_data_id: 3, transport_name: 'TCP Listener', port: 'a variable' },
      ],
      'engine.test.example',
    );
    expect(facts).toEqual({
      initialState: 'PAUSED',
      connectors: [
        { metaDataId: 0, kind: 'listener', host: 'engine.test.example', port: 6661 },
        { metaDataId: 1, kind: 'sender', host: null, port: null },
        { metaDataId: 2, kind: 'other', host: null, port: null },
        // A listener that cannot be probed from here is watched instead.
        { metaDataId: 3, kind: 'listener', host: null, port: null },
      ],
    });
    expect(installFactsOf(CHANNEL, undefined, [], undefined)).toEqual({
      initialState: null,
      connectors: [],
    });
  });
});
