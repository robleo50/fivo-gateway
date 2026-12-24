import { X509Certificate, createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { CertInstallAnswerSchema, fromBase64Url, sealCredentials } from '@fivo/protocol';
import { FakePluginEngine } from '../../../packages/engine-connector/test/helpers/fake-plugin-engine';
import { makeSelfSignedCertificate } from '../../../packages/engine-connector/test/helpers/self-signed';
import { runCli } from '../src/cli';
import { Gateway } from '../src/gateway';
import { InstallJournals } from '../src/install-journal';
import { fileLogger } from '../src/log';
import { RenewalStore } from '../src/renewal-store';
import { StateDir } from '../src/state';
import { FakeHub, TEST_HEARTBEAT_MS } from './helpers/fake-hub';

// M15 R3 (tasks 4.3, 4.12), through the whole gateway: a signed install from the hub over
// the link, and a gateway that starts with an unfinished journal. Keys and certificates are
// made in this run; names are made up.

const ENGINE = '33333333-3333-4333-8333-333333333333';
const RENEWAL = '77777777-7777-4777-8777-777777777777';
const ALIAS = 'made-up-alias';
const timing = {
  backoffMinMs: 20,
  backoffMaxMs: 80,
  heartbeatMs: TEST_HEARTBEAT_MS,
  repollMs: 40,
  renewalRecoveryMs: 30,
};
const printOf = (pem: string): string =>
  createHash('sha256').update(new X509Certificate(pem).raw).digest('hex');

let hub: FakeHub | undefined;
let engine: FakePluginEngine | undefined;
let gateway: Gateway | undefined;
const folders: string[] = [];
afterEach(async () => {
  await gateway?.stop();
  gateway = undefined;
  await hub?.close();
  await engine?.close();
  for (const dir of folders.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});
const tempDir = (): string => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-gw-cert-'));
  folders.push(dir);
  return dir;
};

describe('an install through the gateway', () => {
  it('runs a signed install from the hub, then rolls an unfinished journal back at the next start and answers for the interrupted command once', async () => {
    const fakeHub = (hub = await FakeHub.start());
    const fake = (engine = await FakePluginEngine.start());
    const state = new StateDir(tempDir());
    const ca = path.join(tempDir(), 'hub-ca.pem');
    fs.writeFileSync(ca, fakeHub.caPem);
    const enroll = ['enroll', 'made-up-enrollment-token-0001', '--url', fakeHub.url, '--ca', ca];
    const cli = await runCli(enroll, {
      env: { FIVO_GATEWAY_STATE: state.dir, FIVO_GATEWAY_STATUS_PORT: '1' },
      out: () => undefined,
    });
    expect(cli).toBe(0);
    const binding = { orgId: fakeHub.orgId, gatewayId: fakeHub.gatewayId, engineId: ENGINE };
    fakeHub.setConfig([
      {
        engine_id: ENGINE,
        base_url: fake.url,
        fingerprint: fake.fingerprint,
        server_id: fake.serverId,
        controls_enabled: true,
        credentials: await sealCredentials(fromBase64Url(fakeHub.sealingPublicKey), binding, {
          username: fake.user,
          password: fake.password,
        }),
      },
    ]);

    // The store, and the pending pair as a prepare would have left it.
    const old = makeSelfSignedCertificate('made-up-old');
    const fresh = makeSelfSignedCertificate('made-up-new');
    const other = makeSelfSignedCertificate('made-up-other');
    fake.seed('local', [
      { alias: 'other', certificate: other.cert.trimEnd(), key: other.key.trimEnd() },
      { alias: ALIAS, certificate: old.cert.trimEnd(), key: old.key.trimEnd() },
    ]);
    const identity = state.identity();
    if (identity === undefined) throw new Error('not enrolled');
    const sealed = {
      state,
      orgId: fakeHub.orgId,
      gatewayId: fakeHub.gatewayId,
      sealingPublicKey: identity.sealing_public_key,
      sealingPrivateKey: () => state.sealingPrivateKey(),
    };
    const args = {
      renewal_id: RENEWAL,
      alias: ALIAS,
      old_fingerprint: printOf(old.cert),
      new_fingerprint: printOf(fresh.cert),
    };
    await new RenewalStore({ ...sealed, now: () => Date.now() }).put({
      ...args,
      engine_id: ENGINE,
      certificate_pem: fresh.cert,
      key_pem: fresh.key,
      not_before: 1,
      not_after: 2,
      key_algorithm: 'rsa',
      key_size: 2048,
      keep_until: Date.now() + 86_400_000,
      made_at: Date.now(),
    });
    const aliasPrint = (): string | undefined =>
      fake.stores.local
        .filter((one) => one.alias === ALIAS)
        .map((one) => printOf(one.certificate))[0];
    const journalFile = path.join(state.dir, `install-journal-${ENGINE}.sealed`);
    const start = async (): Promise<void> => {
      gateway = new Gateway({
        state,
        version: 'test',
        log: fileLogger(state),
        statusPort: 0,
        timing,
      });
      await gateway.start();
    };

    await start();
    await fakeHub.waitFor('snapshot', (s) => s.engine_id === ENGINE && s.channels !== null);
    const send = (tool: string, extra: Record<string, unknown>) =>
      fakeHub.command(tool, ENGINE, { deadline: fakeHub.now() + 1_800_000, ...extra });
    // Not marked `system`: refused before anything is read.
    const unmarked = send('certificate.install_renewal', { args: { ...args, trigger: 'manual' } });
    expect(await fakeHub.waitFor('result', (r) => r.command_id === unmarked)).toMatchObject({
      status: 'refused',
      reason: 'tool_not_allowed',
    });
    expect(fake.requests.filter((one) => one.path.includes('tlsmanager'))).toEqual([]);

    const id = send('certificate.install_renewal', {
      args: { ...args, trigger: 'manual' },
      issued_by: 'system',
    });
    const installed = await fakeHub.waitFor('result', (r) => r.command_id === id);
    expect(installed.status).toBe('ok');
    expect(CertInstallAnswerSchema.parse(installed.data).status).toBe('installed');
    expect(aliasPrint()).toBe(args.new_fingerprint);
    expect(fs.existsSync(journalFile)).toBe(false);

    // The gateway dies in a second install right after its PUT: the journal is all it left.
    await gateway?.stop();
    gateway = undefined;
    await new InstallJournals(sealed).write({
      engine_id: ENGINE,
      renewal_id: RENEWAL,
      command_id: 'cmd-interrupted',
      kind: 'install',
      alias: ALIAS,
      old_fingerprint: args.old_fingerprint,
      new_fingerprint: args.new_fingerprint,
      step: 'readback',
      trusted_changed: false,
      channels: [],
      started_at: Date.now(),
    });
    // And a journal of an engine this gateway no longer has: kept, named once, blocks nothing.
    const GONE = '99999999-9999-4999-8999-999999999999';
    const goneFile = path.join(state.dir, `install-journal-${GONE}.sealed`);
    fs.copyFileSync(journalFile, goneFile);
    const before = fakeHub.received.length;
    await start();
    const answer = await fakeHub.waitFor(
      'result',
      (r) => r.command_id === 'cmd-interrupted',
      before,
    );
    expect(answer.status).toBe('failed');
    expect(answer.reason).toBe('interrupted');
    expect(CertInstallAnswerSchema.parse(answer.data)).toMatchObject({
      status: 'rolled_back',
      reason_code: 'interrupted',
    });
    expect(aliasPrint()).toBe(args.old_fingerprint);
    expect(fake.stores.local.map((one) => one.alias)).toEqual(['other', ALIAS]);
    expect(fs.existsSync(journalFile)).toBe(false);
    // Once: no second answer for that command, and the engine is free again.
    const again = send('certificate.rollback_renewal', { args });
    const second = await fakeHub.waitFor('result', (r) => r.command_id === again);
    expect(CertInstallAnswerSchema.parse(second.data).status).toBe('rolled_back');
    const answers = fakeHub.received.filter(
      (one) => one.type === 'result' && one.payload.command_id === 'cmd-interrupted',
    );
    expect(answers).toHaveLength(1);
    expect(fs.existsSync(goneFile)).toBe(true);
    const orphaned = fs
      .readFileSync(path.join(state.dir, 'gateway.log'), 'utf8')
      .split('\n')
      .filter((line) => line.includes('renewal.journal_orphaned'));
    expect(orphaned).toHaveLength(1);
    expect(orphaned[0]).toContain(GONE);
    // Nothing of a key or a PEM in what the hub received or in the gateway's log.
    const texts =
      JSON.stringify(fakeHub.received) +
      fs.readFileSync(path.join(state.dir, 'gateway.log'), 'utf8');
    expect(texts).not.toContain('-----BEGIN');
    expect(texts).not.toContain(old.key.split('\n')[1]);
    expect(texts).not.toContain(fresh.key.split('\n')[1]);
  }, 120_000);
});
