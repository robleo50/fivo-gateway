import { createPrivateKey } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { runCli } from '../src/cli';
import { RECOVERY_REFUSED_LINE, certificateExpired, recoverCertificate } from '../src/enroll';
import { Gateway } from '../src/gateway';
import type { LogFields, Logger } from '../src/log';
import { FILES, StateDir } from '../src/state';
import { FakeHub, TEST_HEARTBEAT_MS } from './helpers/fake-hub';

// Recovery of an expired certificate (M12 D) against a fake hub that, like the edge, lets a
// request with an expired client certificate reach nothing. Everything here is made up.

const timing = { backoffMinMs: 20, backoffMaxMs: 60, heartbeatMs: TEST_HEARTBEAT_MS, repollMs: 40 };
const folders: string[] = [];
let hub: FakeHub;
let state: StateDir;
let gateway: Gateway | undefined;
let events: { level: string; event: string; fields: LogFields }[];

const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));
async function until(check: () => boolean, ms = 8000): Promise<void> {
  const end = Date.now() + ms;
  while (!check()) {
    if (Date.now() > end) throw new Error('condition not reached in time');
    await sleep(10);
  }
}
function tempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-gw-recover-'));
  folders.push(dir);
  return dir;
}
const cli = async (...args: string[]): Promise<{ code: number; out: string[] }> => {
  const out: string[] = [];
  const code = await runCli(args, {
    env: { FIVO_GATEWAY_STATE: state.dir },
    out: (line) => void out.push(line),
  });
  return { code, out };
};
const memoryLog = (): Logger => {
  const write =
    (level: string) =>
    (event: string, fields: LogFields = {}): void =>
      void events.push({ level, event, fields });
  return { info: write('info'), warn: write('warn'), error: write('error') };
};
const named = (event: string) => events.filter((e) => e.event === event);

/** Enrolls through the CLI; `days` is the life of the certificate the fake hub issues. */
async function enrolled(days = 30): Promise<void> {
  hub = await FakeHub.start();
  state = new StateDir(tempDir());
  events = [];
  const ca = path.join(tempDir(), 'hub-ca.pem');
  fs.writeFileSync(ca, hub.caPem);
  hub.certificateDays = days;
  const run = await cli('enroll', 'made-up-enrollment-token-0001', '--url', hub.url, '--ca', ca);
  expect(run.code).toBe(0);
  hub.certificateDays = 30;
}
/** A gateway whose certificate ended twelve hours ago. */
const expiredGateway = (): Promise<void> => enrolled(-0.5);

function start(extra: { recoveryRetryMs?: number } = {}): Promise<void> {
  gateway = new Gateway({
    state,
    version: 'test',
    log: memoryLog(),
    timing: { ...timing, ...extra },
  });
  return gateway.start();
}

afterEach(async () => {
  await gateway?.stop();
  gateway = undefined;
  await hub.close();
  for (const dir of folders.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

describe('recovery of an expired certificate', () => {
  it('rotate-cert recovers: two requests with no client certificate, a new key, a valid certificate', async () => {
    await expiredGateway();
    expect(certificateExpired(state)).toBe(true);
    const oldKey = state.read(FILES.tlsKey);
    const oldCertificate = state.read(FILES.certificate);
    const presentedBefore = hub.presented.length;

    const run = await cli('rotate-cert');
    expect(run.code).toBe(0);
    expect(run.out).toHaveLength(1);
    expect(run.out[0]).toMatch(
      /^the certificate had expired; Fivo issued a new one after proof of the old key\. It expires \d{4}-/,
    );
    // Challenge, then recover, and neither on a connection that presented a certificate.
    expect(hub.recoverRequests).toEqual([
      { path: '/gateway/recover/challenge', clientCertificate: false },
      { path: '/gateway/recover', clientCertificate: false },
    ]);
    expect(hub.presented.length).toBe(presentedBefore);
    expect(hub.recoveries).toBe(1);
    // Only the public parts were sent: the request, the nonce, the signature and the id.
    const sent = JSON.parse(hub.enrollBodies.at(-1) ?? '{}') as Record<string, string>;
    expect(Object.keys(sent).sort()).toEqual(['csr', 'gateway_id', 'nonce', 'signature']);
    expect(hub.enrollBodies.join()).not.toContain('PRIVATE KEY');

    expect(certificateExpired(state)).toBe(false);
    expect(state.read(FILES.tlsKey)).not.toBe(oldKey);
    expect(state.read(FILES.certificate)).not.toBe(oldCertificate);
    // The stored key is the key of the stored certificate.
    expect(
      state.certificate()?.checkPrivateKey(createPrivateKey(state.read(FILES.tlsKey) ?? '')),
    ).toBe(true);
    expect(state.read(FILES.chain)).toContain('BEGIN CERTIFICATE');
  });

  it('rotate-cert with a certificate that is still valid renews and never asks for a recovery', async () => {
    await enrolled();
    expect((await cli('rotate-cert')).code).toBe(0);
    expect(hub.recoverRequests).toEqual([]);
    await expect(recoverCertificate(state)).rejects.toThrow('the certificate has not expired');
    expect(hub.recoverRequests).toEqual([]);
  });

  it('rotate-cert when Fivo refuses: one line that says to enroll again, exit 1, nothing on disk changed', async () => {
    await expiredGateway();
    const oldKey = state.read(FILES.tlsKey);
    const oldCertificate = state.read(FILES.certificate);
    hub.recoverAnswer = 'refused';
    const run = await cli('rotate-cert');
    expect(run).toEqual({ code: 1, out: [RECOVERY_REFUSED_LINE] });
    expect(RECOVERY_REFUSED_LINE).toBe(
      'Fivo did not recover the expired certificate. Enroll this gateway again: on the Gateways page choose Enroll gateway and run its install line on this machine.',
    );
    expect(state.read(FILES.tlsKey)).toBe(oldKey);
    expect(state.read(FILES.certificate)).toBe(oldCertificate);
    expect(hub.recoverRequests.every((r) => !r.clientCertificate)).toBe(true);
  });

  it('at start: an expired certificate is recovered before the first link, with no client certificate', async () => {
    await expiredGateway();
    await start();
    await until(() => hub.proofs === 1);
    expect(hub.recoverRequests).toEqual([
      { path: '/gateway/recover/challenge', clientCertificate: false },
      { path: '/gateway/recover', clientCertificate: false },
    ]);
    const order = events.map((e) => e.event);
    expect(order.indexOf('certificate.recovered')).toBeGreaterThan(-1);
    expect(order.indexOf('certificate.recovered')).toBeLessThan(order.indexOf('link.up'));
    // No attempt was made with the expired certificate.
    expect(named('link.failed')).toEqual([]);
    expect(named('certificate.recovered')).toEqual([
      { level: 'info', event: 'certificate.recovered', fields: {} },
    ]);
    process.stdout.write(
      `\ngateway log on made-up data, a recovery: ${JSON.stringify(named('certificate.recovered')[0])}\n`,
    );
    expect(certificateExpired(state)).toBe(false);
  });

  it('after a failed link: while Fivo cannot recover, the link fails on the expired certificate; the next attempt recovers', async () => {
    await expiredGateway();
    hub.recoverAnswer = 'unavailable';
    await start();
    // The link is tried with the expired certificate and refused, more than once.
    await until(() => named('link.failed').length >= 2);
    expect(hub.proofs).toBe(0);
    expect(hub.recoveries).toBe(0);
    // Said once, with a fixed code and no reason text.
    expect(named('certificate.recovery_failed')).toEqual([
      { level: 'warn', event: 'certificate.recovery_failed', fields: { code: 'hub_not_reached' } },
    ]);
    hub.recoverAnswer = 'ok';
    await until(() => hub.proofs === 1);
    expect(hub.recoveries).toBe(1);
    expect(named('certificate.recovered')).toHaveLength(1);
    expect(hub.recoverRequests.every((r) => !r.clientCertificate)).toBe(true);
    expect(certificateExpired(state)).toBe(false);
  });

  it('a refused recovery logs one line that says to enroll again and is not tried again within the hour', async () => {
    await expiredGateway();
    hub.recoverAnswer = 'refused';
    await start();
    // Several link attempts go by; the recovery was asked for once.
    await until(() => named('link.failed').length >= 4);
    expect(hub.recoverRequests).toEqual([
      { path: '/gateway/recover/challenge', clientCertificate: false },
      { path: '/gateway/recover', clientCertificate: false },
    ]);
    expect(named('certificate.recovery_refused')).toEqual([
      {
        level: 'error',
        event: 'certificate.recovery_refused',
        fields: { next_step: RECOVERY_REFUSED_LINE },
      },
    ]);
    process.stdout.write(
      `\ngateway log on made-up data, a refused recovery: ${JSON.stringify(named('certificate.recovery_refused')[0])}\n`,
    );
    // Nothing of the exchange is in any log line.
    const logged = JSON.stringify(events);
    for (const word of ['nonce', 'signature', 'BEGIN', hub.url]) expect(logged).not.toContain(word);
  });

  it('a refused recovery is tried again once the wait is over (an hour; 300 ms here)', async () => {
    await expiredGateway();
    hub.recoverAnswer = 'refused';
    await start({ recoveryRetryMs: 300 });
    await until(() => named('certificate.recovery_refused').length === 1);
    const firstAt = Date.now();
    hub.recoverAnswer = 'ok';
    await until(() => hub.proofs === 1);
    expect(Date.now() - firstAt).toBeGreaterThanOrEqual(200);
    expect(hub.recoveries).toBe(1);
    expect(named('certificate.recovery_refused')).toHaveLength(1);
  });

  it('a gateway whose certificate is still valid links as always and never takes this path', async () => {
    await enrolled();
    await start();
    await until(() => hub.proofs === 1);
    await sleep(100);
    expect(hub.recoverRequests).toEqual([]);
    expect(named('certificate.recovered')).toEqual([]);
  });
});
