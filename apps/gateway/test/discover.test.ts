/**
 * `gateway.discover_engine` (M8g) through the command runner: the refusals, the sealed login
 * and its binding, each failure code, and what reaches the log. The engine is the local fake
 * (made-up data); nothing here touches a real engine.
 */
import { generateKeyPairSync } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { DiscoverError } from '@fivo/engine-connector';
import type { DiscoverFailure } from '@fivo/engine-connector';
import {
  DISCOVERY_FAILURE_CODES,
  discoverEngineResultSchema,
  fromBase64Url,
  sealCredentials,
} from '@fivo/protocol';
import type { Payload, Sealed } from '@fivo/protocol';
import { generateSigningKeyPair, signBody } from '@fivo/protocol/signing';
import { FakeEngine } from '../../../packages/engine-connector/test/helpers/fake-engine';
import { CommandRunner } from '../src/commands';
import { Discoverer } from '../src/discover';
import type { DiscovererOptions } from '../src/discover';
import { StateDir } from '../src/state';

const keys = generateSigningKeyPair();
const NOW = 1_800_000_000_000;
const ORG = 'org-1';
const GATEWAY = 'gw-1';
const ENGINE = '0193a000-0000-7000-8000-000000000001';

const sealing = generateKeyPairSync('x25519');
const sealingPublic = fromBase64Url(sealing.publicKey.export({ format: 'jwk' }).x ?? '');
const sealingPrivate = fromBase64Url(sealing.privateKey.export({ format: 'jwk' }).d ?? '');

let dir: string;
let state: StateDir;
let engine: FakeEngine;
let results: Payload<'result'>[];
let lines: string[];

beforeEach(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-gw-discover-'));
  state = new StateDir(dir);
  engine = await FakeEngine.start();
  results = [];
  lines = [];
});

afterEach(async () => {
  await engine.close();
  fs.rmSync(dir, { recursive: true, force: true });
});

const record =
  (level: string) =>
  (event: string, fields: Record<string, unknown> = {}): void =>
    void lines.push(JSON.stringify({ level, event, ...fields }));
const log = { info: record('info'), warn: record('warn'), error: record('error') };

function runner(options: Partial<DiscovererOptions> = {}, withDiscover = true): CommandRunner {
  const discover = new Discoverer({
    orgId: ORG,
    gatewayId: GATEWAY,
    sealingKey: () => sealingPrivate,
    log,
    // The fake listens on a port the system chose.
    portAllowed: () => true,
    ...options,
  });
  return new CommandRunner({
    orgId: ORG,
    gatewayId: GATEWAY,
    commandKey: keys.publicKey,
    state,
    engine: () => undefined,
    session: () => undefined,
    hubNow: () => NOW,
    progress: () => undefined,
    result: (payload) => void results.push(payload),
    readStatus: () => Promise.reject(new Error('not an engine tool')),
    afterControl: () => undefined,
    ...(withDiscover ? { discover } : {}),
    log,
  });
}

const sealed = (
  login = { username: engine.user, password: engine.password },
  binding = { orgId: ORG, gatewayId: GATEWAY, engineId: ENGINE },
): Promise<Sealed> => sealCredentials(sealingPublic, binding, login);

let serial = 0;
async function send(
  to: CommandRunner,
  args: Record<string, unknown>,
  overrides: Record<string, unknown> = {},
): Promise<Payload<'result'>> {
  const body = {
    id: `cmd-${++serial}`,
    org_id: ORG,
    gateway_id: GATEWAY,
    tool: 'gateway.discover_engine',
    args,
    issued_at: NOW,
    deadline: NOW + 120_000,
    ...overrides,
  };
  await to.handle(signBody('command', body, keys.privateKey));
  const result = results.at(-1);
  if (result === undefined || result.command_id !== body.id) throw new Error('no result');
  return result;
}

describe('gateway.discover_engine', () => {
  it('needs no engine in the config: answers the fingerprint, server id and version', async () => {
    const result = await send(runner(), {
      engine_id: ENGINE,
      base_url: engine.url,
      credentials: await sealed(),
    });
    expect(result.status).toBe('ok');
    expect(result.data).toEqual({
      fingerprint: engine.fingerprint.toUpperCase(),
      server_id: engine.serverId,
      version: '4.5.2',
      // M22 O1: this fake lists no connectors, so there is no evidence either way.
      family: 'unclear',
    });
    expect(discoverEngineResultSchema.parse(result.data)).toEqual(result.data);
    expect(engine.requests.map((r) => r.path)).toEqual([
      '/api/users/_login',
      '/api/server/id',
      '/api/server/version',
      '/api/extensions/connectors',
      '/api/users/_logout',
    ]);
  });

  it('is not on the allowlist without its handler, and never carries an engine id', async () => {
    const args = { engine_id: ENGINE, base_url: engine.url, credentials: await sealed() };
    expect(await send(runner({}, false), args)).toMatchObject({
      status: 'refused',
      reason: 'tool_not_allowed',
    });
    expect(await send(runner(), args, { engine_id: ENGINE })).toMatchObject({
      status: 'refused',
      reason: 'malformed',
    });
    expect(engine.requests).toEqual([]);
  });

  it("today's checks come first: signature, addressee, deadline", async () => {
    const args = { engine_id: ENGINE, base_url: engine.url, credentials: await sealed() };
    const to = runner();
    expect(await send(to, args, { org_id: 'org-2' })).toMatchObject({ reason: 'wrong_org' });
    expect(await send(to, args, { gateway_id: 'gw-2' })).toMatchObject({ reason: 'wrong_gateway' });
    expect(await send(to, args, { deadline: NOW })).toMatchObject({ reason: 'deadline_passed' });
    expect(engine.requests).toEqual([]);
  });

  it('refuses a port outside 443 and 8000-9999 as bad_args, before anything is opened', async () => {
    const strict = runner({ portAllowed: undefined as never });
    for (const port of [22, 80, 3306, 5432, 7999, 10000, 65535]) {
      const result = await send(strict, {
        engine_id: ENGINE,
        base_url: `https://127.0.0.1:${port}`,
        credentials: await sealed(),
      });
      expect(result, String(port)).toMatchObject({ status: 'refused', reason: 'bad_args' });
    }
    expect(engine.requests).toEqual([]);
  });

  it('lets 443 and 8000-9999 past the port check', () => {
    const discoverer = new Discoverer({
      orgId: ORG,
      gatewayId: GATEWAY,
      sealingKey: () => sealingPrivate,
      log,
    });
    const credentials = { enc: 'AAAA', ct: 'BBBB' };
    for (const port of [443, 8000, 8443, 9999]) {
      const args = { engine_id: ENGINE, base_url: `https://192.0.2.5:${port}`, credentials };
      expect(discoverer.check(args), String(port)).toBeUndefined();
    }
  });

  it('refuses arguments that are not the fixed shape as bad_args', async () => {
    const credentials = await sealed();
    const to = runner();
    for (const args of [
      {},
      { engine_id: ENGINE, base_url: engine.url },
      { engine_id: ENGINE, base_url: 'http://127.0.0.1:8443', credentials },
      { engine_id: ENGINE, base_url: 'https://127.0.0.1', credentials },
      { engine_id: ENGINE, base_url: 'https://127.0.0.1:8443/api', credentials },
      { engine_id: ENGINE, base_url: 'https://user@127.0.0.1:8443', credentials },
      { engine_id: ENGINE, base_url: 'https://user:pass@127.0.0.1:8443', credentials },
      { engine_id: ENGINE, base_url: 'https://127.0.0.1:8443?x=1', credentials },
      { engine_id: ENGINE, base_url: engine.url, credentials, extra: 1 },
      { engine_id: ENGINE, base_url: engine.url, credentials: { username: 'a', password: 'b' } },
    ]) {
      expect(await send(to, args), JSON.stringify(Object.keys(args))).toMatchObject({
        status: 'refused',
        reason: 'bad_args',
      });
    }
    expect(engine.requests).toEqual([]);
  });

  it('a login sealed with another binding does not open: refused, the engine is never called', async () => {
    const to = runner();
    const login = { username: engine.user, password: engine.password };
    for (const binding of [
      { orgId: 'org-2', gatewayId: GATEWAY, engineId: ENGINE },
      { orgId: ORG, gatewayId: 'gw-2', engineId: ENGINE },
      { orgId: ORG, gatewayId: GATEWAY, engineId: '0193a000-0000-7000-8000-000000000002' },
    ]) {
      const result = await send(to, {
        engine_id: ENGINE,
        base_url: engine.url,
        credentials: await sealed(login, binding),
      });
      expect(result).toMatchObject({ status: 'refused', reason: 'bad_args' });
      expect(result.data).toBeUndefined();
    }
    // Sealed to another gateway's key.
    const other = generateKeyPairSync('x25519');
    const otherPublic = fromBase64Url(other.publicKey.export({ format: 'jwk' }).x ?? '');
    const foreign = await sealCredentials(
      otherPublic,
      { orgId: ORG, gatewayId: GATEWAY, engineId: ENGINE },
      login,
    );
    expect(
      await send(to, { engine_id: ENGINE, base_url: engine.url, credentials: foreign }),
    ).toMatchObject({ status: 'refused', reason: 'bad_args' });
    expect(engine.requests).toEqual([]);
  });

  it('login_refused from the engine itself', async () => {
    const result = await send(runner(), {
      engine_id: ENGINE,
      base_url: engine.url,
      credentials: await sealed({ username: engine.user, password: 'made-up-wrong' }),
    });
    expect(result).toMatchObject({ status: 'failed', reason: 'login_refused' });
    expect(result.data).toBeUndefined();
  });

  it('answers each failure code as failed with that code and no data', async () => {
    for (const code of DISCOVERY_FAILURE_CODES) {
      const to = runner({
        discover: () => Promise.reject(new DiscoverError(code as DiscoverFailure, 'AA:BB')),
      });
      const result = await send(to, {
        engine_id: ENGINE,
        base_url: engine.url,
        credentials: await sealed(),
      });
      expect(result, code).toMatchObject({ status: 'failed', reason: code });
      expect(result.data).toBeUndefined();
      expect(result.final_state).toBeUndefined();
    }
    // An error that is not one of the fixed codes never passes its text on.
    const odd = runner({ discover: () => Promise.reject(new Error('made-up engine text')) });
    const result = await send(odd, {
      engine_id: ENGINE,
      base_url: engine.url,
      credentials: await sealed(),
    });
    expect(result).toMatchObject({ status: 'failed', reason: 'not_mirth' });
    expect(JSON.stringify(result)).not.toContain('made-up engine text');
  });

  it('passes the 60 s cap to the discovery, and a hit cap is `timeout`', async () => {
    let seen: number | undefined;
    const to = runner({
      discover: (options) => {
        seen = options.timeoutMs;
        return Promise.reject(new DiscoverError('timeout'));
      },
    });
    const result = await send(to, {
      engine_id: ENGINE,
      base_url: engine.url,
      credentials: await sealed(),
    });
    expect(seen).toBe(60_000);
    expect(result).toMatchObject({ status: 'failed', reason: 'timeout' });
  });

  it('logs the command id, the engine id and the result code: never the address, the login or an answer', async () => {
    const to = runner();
    await send(to, { engine_id: ENGINE, base_url: engine.url, credentials: await sealed() });
    await send(to, {
      engine_id: ENGINE,
      base_url: engine.url,
      credentials: await sealed({ username: 'made-up-name', password: 'made-up-wrong' }),
    });
    const text = lines.join('\n');
    const finished = lines
      .map((line) => JSON.parse(line) as Record<string, unknown>)
      .filter((line) => line.event === 'discover.finished');
    expect(finished.map((line) => line.code)).toEqual(['ok', 'login_refused']);
    for (const line of finished) {
      expect(Object.keys(line).sort()).toEqual([
        'code',
        'command_id',
        'engine_id',
        'event',
        'level',
      ]);
      expect(line.engine_id).toBe(ENGINE);
    }
    for (const never of [
      engine.user,
      engine.password,
      'made-up-name',
      'made-up-wrong',
      engine.url,
      '127.0.0.1',
      engine.serverId,
      engine.fingerprint,
      engine.fingerprint.toUpperCase(),
      '4.5.2',
    ]) {
      expect(text, never).not.toContain(never);
    }
  });
});
