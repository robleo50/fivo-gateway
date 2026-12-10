/**
 * `gateway.update` (M8f): the runner's refusals in their order, and the download, hash
 * check, staging and hand-over against a local fake release server. Nothing here touches
 * the network: the release source is injected through the Updater's test seam.
 */
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { Payload } from '@fivo/protocol';
import { generateSigningKeyPair, signBody } from '@fivo/protocol/signing';
import { CommandRunner } from '../src/commands';
import { HOST_FILES, collectHostFacts, remoteUpdateAllowed } from '../src/host';
import type { HostSources } from '../src/host';
import { StateDir } from '../src/state';
import {
  GITHUB_RELEASES,
  MAX_INSTALLER_BYTES,
  UPDATE_TASK_NAME,
  Updater,
  downloadRelease,
} from '../src/update';
import type { ReleaseSource, UpdaterOptions } from '../src/update';

const keys = generateSigningKeyPair();
const NOW = 1_800_000_000_000;
const INSTALLER = '#!/bin/sh\n# a made-up installer for tests\nexit 0\n';
const sha256 = (text: string | Buffer): string => createHash('sha256').update(text).digest('hex');
const log = { info: () => undefined, warn: () => undefined, error: () => undefined };

let dir: string;
let state: StateDir;
let server: http.Server;
let source: ReleaseSource;
let requests: string[];
let results: Payload<'result'>[];
let tasks: string[][];
/** What the fake release server answers per path. */
let files: Record<string, { status?: number; body?: string | Buffer; location?: string }>;

beforeEach(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-gw-update-'));
  state = new StateDir(dir);
  requests = [];
  results = [];
  tasks = [];
  files = { '/gateway-v0.2.0/install.sh': { body: INSTALLER } };
  server = http.createServer((request, response) => {
    requests.push(request.url ?? '');
    const file = files[request.url ?? ''];
    if (file === undefined) return void response.writeHead(404).end();
    if (file.location !== undefined) {
      return void response.writeHead(file.status ?? 302, { Location: file.location }).end();
    }
    response.writeHead(file.status ?? 200).end(file.body ?? '');
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as AddressInfo).port;
  source = { base: `http://127.0.0.1:${port}`, hosts: ['127.0.0.1'], allowHttp: true };
});

afterEach(async () => {
  await new Promise((resolve) => server.close(resolve));
  fs.rmSync(dir, { recursive: true, force: true });
});

function runner(options: Partial<UpdaterOptions> = {}, withUpdater = true): CommandRunner {
  const update = new Updater({
    state,
    version: '0.1.1',
    log,
    now: () => NOW,
    env: {},
    platform: 'linux',
    // No root switch unless a test names one: the machine running the tests has none.
    rootSwitch: undefined,
    source,
    run: (program, args) => {
      tasks.push([program, ...args]);
      return Promise.resolve(0);
    },
    ...options,
  });
  return new CommandRunner({
    orgId: 'org-1',
    gatewayId: 'gw-1',
    commandKey: keys.publicKey,
    state,
    engine: () => undefined,
    session: () => undefined,
    hubNow: () => NOW,
    progress: () => undefined,
    result: (payload) => void results.push(payload),
    readStatus: () => Promise.reject(new Error('not an engine tool')),
    afterControl: () => undefined,
    ...(withUpdater ? { update } : {}),
    log,
  });
}

let serial = 0;
const good = (): Record<string, unknown> => ({
  version: 'gateway-v0.2.0',
  installer: 'install.sh',
  sha256: sha256(INSTALLER),
});
async function send(
  to: CommandRunner,
  args: Record<string, unknown> = good(),
  overrides: Record<string, unknown> = {},
): Promise<Payload<'result'>> {
  const body = {
    id: `cmd-${++serial}`,
    org_id: 'org-1',
    gateway_id: 'gw-1',
    tool: 'gateway.update',
    args,
    issued_at: NOW,
    deadline: NOW + 600_000,
    ...overrides,
  };
  await to.handle(signBody('command', body, keys.privateKey));
  const result = results.at(-1);
  if (result === undefined || result.command_id !== body.id) throw new Error('no result');
  return result;
}
const installed = (kind: string): void => state.write(HOST_FILES.installKind, `${kind}\n`);
const stagedPath = (name = 'install.sh'): string => path.join(dir, 'update', name);
const request = (): unknown => state.readJson(HOST_FILES.request);

describe('gateway.update: refusals, in their order', () => {
  it("today's checks come first: signature, addressee, deadline, replay", async () => {
    installed('systemd');
    const to = runner();
    const other = generateSigningKeyPair();
    await to.handle(signBody('command', { id: 'x', tool: 'gateway.update' }, other.privateKey));
    expect(results.at(-1)).toMatchObject({ status: 'refused', reason: 'bad_signature' });
    expect((await send(to, good(), { org_id: 'org-2' })).reason).toBe('wrong_org');
    expect((await send(to, good(), { gateway_id: 'gw-2' })).reason).toBe('wrong_gateway');
    expect((await send(to, good(), { deadline: NOW })).reason).toBe('deadline_passed');
    expect((await send(to, good(), { engine_id: 'eng-1' })).reason).toBe('malformed');
    const first = await send(to, good(), { id: 'cmd-same' });
    expect(first.status).toBe('ok');
    expect((await send(to, good(), { id: 'cmd-same' })).reason).toBe('replayed');
    expect(requests).toHaveLength(1);
  });

  it("update_disabled: root's switch decides, and the state folder can only add an off", async () => {
    installed('systemd');
    const rootSwitch = path.join(dir, 'root-remote_update');
    // Root says off; the state folder says on: off.
    fs.writeFileSync(rootSwitch, 'off\n');
    state.write(HOST_FILES.remoteUpdate, 'on\n');
    expect(remoteUpdateAllowed(state, rootSwitch)).toBe(false);
    expect((await send(runner({ rootSwitch }))).reason).toBe('update_disabled');
    // Root's file holds something else than `allowed`: off, as the runner reads it.
    fs.writeFileSync(rootSwitch, 'on\n');
    expect(remoteUpdateAllowed(state, rootSwitch)).toBe(false);
    // Root says allowed; the old place still says off: off.
    fs.writeFileSync(rootSwitch, 'Allowed\r\n');
    state.write(HOST_FILES.remoteUpdate, 'off\n');
    expect(remoteUpdateAllowed(state, rootSwitch)).toBe(false);
    // Root says allowed and nothing says off: allowed.
    state.write(HOST_FILES.remoteUpdate, 'on\n');
    expect(remoteUpdateAllowed(state, rootSwitch)).toBe(true);
    // No root file (Docker, Windows, by hand): the state folder alone decides.
    fs.rmSync(rootSwitch);
    expect(remoteUpdateAllowed(state, rootSwitch)).toBe(true);
    expect(requests).toHaveLength(0);
  });

  it('update_disabled: the local switch wins over everything after it', async () => {
    // Not even an installer kind: the switch is checked first.
    state.write(HOST_FILES.remoteUpdate, 'off\n');
    expect(await send(runner(), { version: 'nonsense' })).toMatchObject({
      status: 'refused',
      reason: 'update_disabled',
    });
    installed('systemd');
    expect((await send(runner())).reason).toBe('update_disabled');
    expect(requests).toHaveLength(0);
    expect(fs.existsSync(stagedPath())).toBe(false);
  });

  it('not_newer: the same version, an older one, or a version that is not gateway-vX.Y.Z', async () => {
    // The install kind is still `manual`: the version is checked before it.
    const to = runner();
    for (const version of [
      'gateway-v0.1.1',
      'gateway-v0.1.0',
      'gateway-v0.0.9',
      '0.2.0',
      'gateway-v0.2',
      'gateway-v0.2.0-rc1',
      'gateway-v0.2.0/../../x',
      '',
      7,
    ]) {
      expect(await send(to, { ...good(), version })).toMatchObject({
        status: 'refused',
        reason: 'not_newer',
      });
    }
    expect(requests).toHaveLength(0);
  });

  it('update_unsupported: docker, manual, an unknown kind, or a kind of another platform', async () => {
    expect((await send(runner())).reason).toBe('update_unsupported');
    for (const kind of ['docker', 'manual', 'snap', '']) {
      installed(kind);
      expect((await send(runner())).reason).toBe('update_unsupported');
    }
    installed('windows-service');
    expect((await send(runner({ platform: 'linux' }))).reason).toBe('update_unsupported');
    installed('systemd');
    expect((await send(runner({ platform: 'win32' }))).reason).toBe('update_unsupported');
    expect(requests).toHaveLength(0);
  });

  it("bad_args: the other platform's installer, another file name, a hash that is not one, an extra argument", async () => {
    installed('systemd');
    const to = runner();
    for (const args of [
      { ...good(), installer: 'install.ps1' },
      { ...good(), installer: 'fivo-gateway-linux-x64.cjs' },
      { ...good(), installer: '../install.sh' },
      { ...good(), sha256: 'abc' },
      { ...good(), sha256: sha256(INSTALLER).toUpperCase() },
      { ...good(), url: 'https://example.test/install.sh' },
    ]) {
      expect(await send(to, args)).toMatchObject({ status: 'refused', reason: 'bad_args' });
    }
    installed('windows-service');
    expect((await send(runner({ platform: 'win32' }))).reason).toBe('bad_args');
    expect(requests).toHaveLength(0);
  });

  it('tool_not_allowed: a runner without the updater, and any other gateway tool', async () => {
    installed('systemd');
    expect((await send(runner({}, false))).reason).toBe('tool_not_allowed');
    expect((await send(runner(), good(), { tool: 'gateway.discover_engine' })).reason).toBe(
      'tool_not_allowed',
    );
  });
});

describe('gateway.update: download, hash, staging and hand-over', () => {
  it('linux: stages the installer, writes request.json and answers ok with the staged version', async () => {
    installed('systemd');
    const result = await send(runner());
    expect(result).toMatchObject({ status: 'ok', data: { staged_version: 'gateway-v0.2.0' } });
    expect(requests).toEqual(['/gateway-v0.2.0/install.sh']);
    expect(fs.readFileSync(stagedPath(), 'utf8')).toBe(INSTALLER);
    expect(request()).toEqual({
      version: 'gateway-v0.2.0',
      installer: 'install.sh',
      sha256: sha256(INSTALLER),
      requested_at: NOW,
    });
    // Linux hands over through the file alone: no program is run by the gateway.
    expect(tasks).toEqual([]);
  });

  it('follows a redirect to an allowed host', async () => {
    installed('systemd');
    files['/gateway-v0.2.0/install.sh'] = { location: '/assets/123' };
    files['/assets/123'] = { body: INSTALLER };
    expect((await send(runner())).status).toBe('ok');
    expect(requests).toEqual(['/gateway-v0.2.0/install.sh', '/assets/123']);
  });

  it('hash mismatch: failed, the staged file is removed and nothing is handed over', async () => {
    installed('systemd');
    files['/gateway-v0.2.0/install.sh'] = { body: `${INSTALLER}# one more line\n` };
    expect(await send(runner())).toMatchObject({ status: 'failed', reason: 'hash_mismatch' });
    expect(fs.existsSync(stagedPath())).toBe(false);
    expect(request()).toBeUndefined();
    expect(tasks).toEqual([]);
  });

  it('a hash mismatch also removes a file staged by an earlier update', async () => {
    installed('systemd');
    fs.mkdirSync(path.join(dir, 'update'));
    fs.writeFileSync(stagedPath(), 'left over');
    files['/gateway-v0.2.0/install.sh'] = { body: 'something else' };
    expect((await send(runner())).reason).toBe('hash_mismatch');
    expect(fs.existsSync(stagedPath())).toBe(false);
  });

  it('refuses a redirect to another host or to plain http, a missing file and a file over 1 MB', async () => {
    installed('systemd');
    const port = (server.address() as AddressInfo).port;
    files['/gateway-v0.2.0/install.sh'] = { location: `http://localhost:${port}/assets/123` };
    files['/assets/123'] = { body: INSTALLER };
    expect(await send(runner())).toMatchObject({ status: 'failed', reason: 'download_refused' });
    expect(requests).toEqual(['/gateway-v0.2.0/install.sh']);

    files['/gateway-v0.2.0/install.sh'] = { location: '/gateway-v0.2.0/install.sh' };
    expect((await send(runner())).reason).toBe('download_failed');

    delete files['/gateway-v0.2.0/install.sh'];
    expect((await send(runner())).reason).toBe('download_failed');

    files['/gateway-v0.2.0/install.sh'] = { body: Buffer.alloc(MAX_INSTALLER_BYTES + 1, 0x23) };
    expect((await send(runner())).reason).toBe('too_large');
    expect(fs.existsSync(stagedPath())).toBe(false);
    expect(request()).toBeUndefined();
  });

  it('the real source is GitHub only: https, the fixed repository, the release-asset hosts', async () => {
    expect(GITHUB_RELEASES).toEqual({
      base: 'https://github.com/robleo50/fivo-gateway/releases/download',
      hosts: [
        'github.com',
        'objects.githubusercontent.com',
        'release-assets.githubusercontent.com',
      ],
    });
    // Without the test seam plain http is refused before any connection is made.
    const strict = { base: source.base, hosts: source.hosts };
    await expect(downloadRelease(strict, 'gateway-v0.2.0', 'install.sh', {})).rejects.toMatchObject(
      {
        code: 'download_refused',
      },
    );
    const elsewhere = { ...source, hosts: ['github.com'] };
    await expect(
      downloadRelease(elsewhere, 'gateway-v0.2.0', 'install.sh', {}),
    ).rejects.toMatchObject({ code: 'download_refused' });
    expect(requests).toEqual([]);
  });

  it('one update at a time: a second command while a request waits is failed, a stale request is replaced', async () => {
    installed('systemd');
    expect((await send(runner())).status).toBe('ok');
    expect(await send(runner())).toMatchObject({ status: 'failed', reason: 'update_in_progress' });
    state.write(
      HOST_FILES.request,
      JSON.stringify({ version: 'gateway-v0.1.5', requested_at: NOW - 31 * 60_000 }),
    );
    expect((await send(runner())).status).toBe('ok');
    expect(request()).toMatchObject({ version: 'gateway-v0.2.0' });
  });

  it('windows: stages install.ps1, writes the request, then registers and runs the one-time task as SYSTEM', async () => {
    installed('windows-service');
    const script = 'Write-Host "a made-up installer"\r\n';
    files['/gateway-v0.2.0/install.ps1'] = { body: script };
    const to = runner({ platform: 'win32', installDir: 'C:\\Program Files\\Fivo\\Gateway' });
    const args = { version: 'gateway-v0.2.0', installer: 'install.ps1', sha256: sha256(script) };
    expect(await send(to, args)).toMatchObject({
      status: 'ok',
      data: { staged_version: 'gateway-v0.2.0' },
    });
    expect(fs.readFileSync(stagedPath('install.ps1'), 'utf8')).toBe(script);
    expect(request()).toMatchObject({ installer: 'install.ps1', sha256: sha256(script) });
    expect(tasks).toHaveLength(2);
    const [create = [], run = []] = tasks;
    expect(create.slice(0, 4)).toEqual(['schtasks.exe', '/Create', '/TN', UPDATE_TASK_NAME]);
    expect(create[create.indexOf('/TR') + 1]).toBe(
      'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\\Program Files\\Fivo\\Gateway\\update-runner.ps1"',
    );
    expect(create[create.indexOf('/RU') + 1]).toBe('SYSTEM');
    expect(run).toEqual(['schtasks.exe', '/Run', '/TN', UPDATE_TASK_NAME]);
    // Nothing from the command reaches the task's command line.
    expect(create.join(' ')).not.toContain('gateway-v0.2.0');
  });

  it('windows: a task that cannot be registered fails the update and leaves nothing staged', async () => {
    installed('windows-service');
    const script = 'Write-Host "a made-up installer"\r\n';
    files['/gateway-v0.2.0/install.ps1'] = { body: script };
    const to = runner({ platform: 'win32', installDir: 'C:\\x', run: () => Promise.resolve(1) });
    const args = { version: 'gateway-v0.2.0', installer: 'install.ps1', sha256: sha256(script) };
    expect(await send(to, args)).toMatchObject({ status: 'failed', reason: 'handover_failed' });
    expect(fs.existsSync(stagedPath('install.ps1'))).toBe(false);
    expect(request()).toBeUndefined();
  });
});

describe('host facts', () => {
  const sources: HostSources = {
    hostname: () => 'MADE-UP-HOST-01',
    platform: 'win32',
    release: () => '10.0.17763',
    productName: () => 'Windows Server 2019 Standard',
    osRelease: () => undefined,
    arch: 'x64',
    interfaces: () => ({
      lo: [
        { address: '127.0.0.1', family: 'IPv4', internal: true } as os.NetworkInterfaceInfo,
        { address: '::1', family: 'IPv6', internal: true } as os.NetworkInterfaceInfo,
      ],
      eth0: [
        { address: '2001:db8::15', family: 'IPv6', internal: false } as os.NetworkInterfaceInfo,
        { address: '192.0.2.15', family: 'IPv4', internal: false } as os.NetworkInterfaceInfo,
        { address: '192.0.2.15', family: 'IPv4', internal: false } as os.NetworkInterfaceInfo,
      ],
    }),
    nodeVersion: 'v26.14.0',
  };

  it("reports root's switch when the install has one", () => {
    const rootSwitch = path.join(dir, 'root-remote_update');
    fs.writeFileSync(rootSwitch, 'off\n');
    state.write(HOST_FILES.remoteUpdate, 'on\n');
    expect(collectHostFacts(state, NOW, { ...sources, rootSwitch })?.remote_update).toBe('off');
    fs.writeFileSync(rootSwitch, 'allowed\n');
    expect(collectHostFacts(state, NOW, { ...sources, rootSwitch })?.remote_update).toBe('allowed');
  });

  it('collects the host name, OS, addresses (never loopback), kind, runtime and start time', () => {
    expect(collectHostFacts(state, NOW, sources)).toEqual({
      hostname: 'MADE-UP-HOST-01',
      os: 'Windows Server 2019 Standard 10.0.17763',
      arch: 'x64',
      addresses: ['192.0.2.15', '2001:db8::15'],
      install_kind: 'manual',
      runtime: 'node 26.14.0',
      started_at: NOW,
      remote_update: 'allowed',
    });
  });

  it("reads the installer's kind, the local switch and the updater's outcome from the state folder", () => {
    installed('windows-service');
    state.write(HOST_FILES.remoteUpdate, 'OFF\r\n');
    fs.mkdirSync(path.join(dir, 'update'));
    const outcome = { version: 'gateway-v0.2.0', outcome: 'rolled_back', at: NOW };
    state.write(HOST_FILES.outcome, JSON.stringify(outcome));
    expect(collectHostFacts(state, NOW, sources)).toMatchObject({
      install_kind: 'windows-service',
      remote_update: 'off',
      last_update: outcome,
    });
    // An outcome file the hub would refuse is left out, the rest still goes.
    state.write(HOST_FILES.outcome, JSON.stringify({ ...outcome, outcome: 'exploded' }));
    const facts = collectHostFacts(state, NOW, sources);
    expect(facts?.last_update).toBeUndefined();
    expect(facts?.hostname).toBe('MADE-UP-HOST-01');
  });

  it('linux: the distribution name with the kernel; at most 16 addresses; long values cut', () => {
    const many = Array.from({ length: 40 }, (_, at) => ({
      address: `198.51.100.${at}`,
      family: 'IPv4',
      internal: false,
    })) as os.NetworkInterfaceInfo[];
    const facts = collectHostFacts(state, NOW, {
      ...sources,
      platform: 'linux',
      release: () => '6.8.0-45-generic',
      osRelease: () => 'NAME="Ubuntu"\nPRETTY_NAME="Ubuntu 24.04.1 LTS"\nID=ubuntu\n',
      hostname: () => 'h'.repeat(400),
      interfaces: () => ({ eth0: many }),
    });
    expect(facts?.os).toBe('Ubuntu 24.04.1 LTS (Linux 6.8.0-45-generic)');
    expect(facts?.addresses).toHaveLength(16);
    expect(facts?.hostname).toHaveLength(255);
  });
});
