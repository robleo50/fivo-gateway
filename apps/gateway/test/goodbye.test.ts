import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { GOODBYE_NOT_TOLD, GOODBYE_TOLD, runCli } from '../src/cli';
import { GOODBYE_TIMEOUT_MS } from '../src/enroll';
import { StateDir } from '../src/state';
import { FakeHub } from './helpers/fake-hub';

// `fivo-gateway goodbye` (M12 C) against a fake hub: one request with the gateway's
// certificate, one line printed, and exit code 0 whatever happened, so an uninstaller never
// stops on it. Everything here is made up.

const folders: string[] = [];
let hub: FakeHub;
let state: StateDir;

function tempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-gw-goodbye-'));
  folders.push(dir);
  return dir;
}

async function goodbye(
  args: string[] = [],
  options: { dir?: string; timeoutMs?: number } = {},
): Promise<{ code: number; out: string[]; ms: number }> {
  const out: string[] = [];
  const started = Date.now();
  const code = await runCli(['goodbye', ...args], {
    env: { FIVO_GATEWAY_STATE: options.dir ?? state.dir },
    out: (line) => void out.push(line),
    ...(options.timeoutMs === undefined ? {} : { goodbyeTimeoutMs: options.timeoutMs }),
  });
  return { code, out, ms: Date.now() - started };
}

describe('fivo-gateway goodbye', () => {
  beforeAll(async () => {
    hub = await FakeHub.start();
    state = new StateDir(tempDir());
    const ca = path.join(tempDir(), 'hub-ca.pem');
    fs.writeFileSync(ca, hub.caPem);
    const code = await runCli(
      ['enroll', 'made-up-enrollment-token-0001', '--url', hub.url, '--ca', ca],
      { env: { FIVO_GATEWAY_STATE: state.dir }, out: () => undefined },
    );
    expect(code).toBe(0);
  });

  afterAll(async () => {
    await hub.close();
    for (const dir of folders) fs.rmSync(dir, { recursive: true, force: true });
  });

  it('tells Fivo with the gateway’s certificate: exactly reason and state_removed, one line, exit 0', async () => {
    hub.goodbyes.length = 0;
    const kept = await goodbye();
    expect(kept).toMatchObject({ code: 0, out: [GOODBYE_TOLD] });
    const removed = await goodbye(['--state-removed']);
    expect(removed).toMatchObject({ code: 0, out: [GOODBYE_TOLD] });
    // The fake hub answers only a request that came with the enrolled certificate.
    expect(hub.goodbyes).toEqual([
      { reason: 'uninstall', state_removed: false },
      { reason: 'uninstall', state_removed: true },
    ]);
    expect(GOODBYE_TOLD).toBe(
      'Fivo was told: this gateway is removed from its host. Revoke it on the Gateways page.',
    );
    // It changes nothing on this machine: the identity and the keys are as they were.
    expect(state.identity()?.gateway_id).toBe(hub.gatewayId);
  });

  it('a refusal prints the failure line and still exits 0', async () => {
    hub.goodbyes.length = 0;
    hub.goodbyeAnswer = 'refused';
    try {
      expect(await goodbye()).toMatchObject({ code: 0, out: [GOODBYE_NOT_TOLD] });
      expect(hub.goodbyes).toHaveLength(1);
      expect(GOODBYE_NOT_TOLD).toBe('Fivo was not told; revoke the gateway on the Gateways page.');
    } finally {
      hub.goodbyeAnswer = 'recorded';
    }
  });

  it('a hub that never answers: one try, the time limit, the failure line, exit 0', async () => {
    expect(GOODBYE_TIMEOUT_MS).toBe(10_000);
    hub.goodbyes.length = 0;
    hub.goodbyeAnswer = 'silent';
    try {
      const run = await goodbye([], { timeoutMs: 300 });
      expect(run).toMatchObject({ code: 0, out: [GOODBYE_NOT_TOLD] });
      expect(run.ms).toBeGreaterThanOrEqual(250);
      expect(run.ms).toBeLessThan(3000);
      // One try: nothing is sent again.
      await new Promise((resolve) => setTimeout(resolve, 400));
      expect(hub.goodbyes).toHaveLength(1);
    } finally {
      hub.goodbyeAnswer = 'recorded';
    }
  });

  it('a gateway that is not enrolled, and a machine with no state folder: the failure line, exit 0, nothing created', async () => {
    hub.goodbyes.length = 0;
    const empty = tempDir();
    expect(await goodbye([], { dir: empty })).toMatchObject({ code: 0, out: [GOODBYE_NOT_TOLD] });
    expect(fs.readdirSync(empty)).toEqual([]);
    const missing = path.join(tempDir(), 'no-such-folder');
    expect(await goodbye(['--state-removed'], { dir: missing })).toMatchObject({
      code: 0,
      out: [GOODBYE_NOT_TOLD],
    });
    expect(fs.existsSync(missing)).toBe(false);
    expect(hub.goodbyes).toEqual([]);
  });

  it('Fivo unreachable: the failure line, exit 0 (last: the fake hub goes offline)', async () => {
    hub.goodbyes.length = 0;
    hub.setOffline(true);
    const run = await goodbye([], { timeoutMs: 2000 });
    expect(run).toMatchObject({ code: 0, out: [GOODBYE_NOT_TOLD] });
    expect(hub.goodbyes).toEqual([]);
  });
});
