/**
 * `gateway.run_tls_probe` (M14 CC7) through the command runner: the strict arguments and the
 * refusals. The probe pass itself is covered in tls-probe.test.ts. Made-up ids only.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { runTlsProbeResultSchema } from '@fivo/protocol';
import type { Payload } from '@fivo/protocol';
import { generateSigningKeyPair, signBody } from '@fivo/protocol/signing';
import { CommandRunner } from '../src/commands';
import type { RunnerDeps } from '../src/commands';
import { StateDir } from '../src/state';

const keys = generateSigningKeyPair();
const NOW = 1_800_000_000_000;
const ORG = 'org-1';
const GATEWAY = 'gw-1';
const ENGINE_1 = '0193a000-0000-7000-8000-000000000001';
const ENGINE_2 = '0193a000-0000-7000-8000-000000000002';
/** An engine of another gateway, and one nobody knows. */
const OTHER_GATEWAYS_ENGINE = '0193a000-0000-7000-8000-0000000000aa';
const UNKNOWN_ENGINE = '0193a000-0000-7000-8000-0000000000ff';

let dir: string;
let state: StateDir;
let results: Payload<'result'>[];
let asked: string[][];
let lines: string[];

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-gw-run-probe-'));
  state = new StateDir(dir);
  results = [];
  asked = [];
  lines = [];
});
afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

const record =
  (level: string) =>
  (event: string, fields: Record<string, unknown> = {}): void =>
    void lines.push(JSON.stringify({ level, event, ...fields }));
const log = { info: record('info'), warn: record('warn'), error: record('error') };

function runner(withHandler = true): CommandRunner {
  const mine = new Set([ENGINE_1, ENGINE_2]);
  return new CommandRunner({
    orgId: ORG,
    gatewayId: GATEWAY,
    commandKey: keys.publicKey,
    state,
    engine: ((id: string) =>
      mine.has(id) ? { engine_id: id } : undefined) as RunnerDeps['engine'],
    session: () => undefined,
    hubNow: () => NOW,
    progress: () => undefined,
    result: (payload) => void results.push(payload),
    readStatus: () => Promise.reject(new Error('not an engine tool')),
    afterControl: () => undefined,
    ...(withHandler
      ? {
          tlsProbe: (ids: string[]) => {
            asked.push(ids);
            return { accepted: ids, skipped: [] };
          },
        }
      : {}),
    log,
  });
}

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
    tool: 'gateway.run_tls_probe',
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

describe('gateway.run_tls_probe', () => {
  it('hands the engine ids of this gateway to the probe and answers ids and fixed codes', async () => {
    const result = await send(runner(), { engine_ids: [ENGINE_1, ENGINE_2] });
    expect(result.status).toBe('ok');
    expect(runTlsProbeResultSchema.parse(result.data)).toEqual({
      accepted: [ENGINE_1, ENGINE_2],
      skipped: [],
    });
    expect(asked).toEqual([[ENGINE_1, ENGINE_2]]);
  });

  it("refuses the whole command when it names another gateway's engine or an unknown one", async () => {
    for (const stranger of [OTHER_GATEWAYS_ENGINE, UNKNOWN_ENGINE]) {
      expect(await send(runner(), { engine_ids: [ENGINE_1, stranger] })).toMatchObject({
        status: 'refused',
        reason: 'unknown_engine',
      });
    }
    expect(asked).toEqual([]);
  });

  it('refuses any extra key, so a host, a port or a partner flag can never be passed', async () => {
    const bad: Record<string, unknown>[] = [
      { engine_ids: [ENGINE_1], host: 'partner.example.test' },
      { engine_ids: [ENGINE_1], port: 443 },
      { engine_ids: [ENGINE_1], partner: true },
      { engine_ids: [ENGINE_1], targets: [{ host: '192.0.2.7', port: 6661 }] },
      { engine_ids: [] },
      { engine_ids: [ENGINE_1, ENGINE_1] },
      { engine_ids: 'all' },
      { engineIds: [ENGINE_1] },
      {},
    ];
    for (const args of bad) {
      expect(await send(runner(), args)).toMatchObject({ status: 'refused', reason: 'bad_args' });
    }
    expect(asked).toEqual([]);
    // Nothing of a refused argument reaches the log.
    expect(lines.join('\n')).not.toMatch(/partner\.example\.test|192\.0\.2\.7/);
  });

  it('is not on the allowlist without its handler, and never carries an engine id', async () => {
    expect(await send(runner(false), { engine_ids: [ENGINE_1] })).toMatchObject({
      status: 'refused',
      reason: 'tool_not_allowed',
    });
    expect(await send(runner(), { engine_ids: [ENGINE_1] }, { engine_id: ENGINE_1 })).toMatchObject(
      { status: 'refused', reason: 'malformed' },
    );
    expect(asked).toEqual([]);
  });
});
