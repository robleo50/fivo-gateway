import { spawn } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  UploadEngineCredentialsRequestSchema,
  openCredentials,
  sealCredentials,
} from '@fivo/protocol';
import type * as Protocol from '@fivo/protocol';
import { runCli, supportBundle } from '../src/cli';
import { Gateway } from '../src/gateway';
import { fileLogger } from '../src/log';
import { FILES, StateDir } from '../src/state';
import { FakeHub, TEST_HEARTBEAT_MS } from './helpers/fake-hub';

// M8: `fivo-gateway seal-credentials` at a (fake) terminal, and the certificate chain the
// gateway presents on the link. The login below is made up; it is the canary that must
// never show anywhere but inside the sealed blob.

vi.mock('@fivo/protocol', async (original) => {
  const actual = await original<typeof Protocol>();
  return { ...actual, sealCredentials: vi.fn(actual.sealCredentials) };
});

const USER = 'canary-made-up-engine-user';
const PASSWORD = 'canary made-up pass=phrase #1 ü';
const ENGINE = 'eng-1';
const timing = { backoffMinMs: 20, backoffMaxMs: 80, heartbeatMs: TEST_HEARTBEAT_MS, repollMs: 40 };

/** Stands in for `process.stdin` on a terminal: records raw mode, echoes nothing. */
class FakeTerminal extends EventEmitter {
  isTTY = true;
  readonly rawModes: boolean[] = [];
  paused = true;
  setRawMode(mode: boolean): this {
    this.rawModes.push(mode);
    return this;
  }
  resume(): this {
    this.paused = false;
    return this;
  }
  pause(): this {
    this.paused = true;
    return this;
  }
  /** Keys arrive as bytes, a few at a time, as from a keyboard. */
  type(text: string, chunk = 3): void {
    const bytes = Buffer.from(text, 'utf8');
    for (let at = 0; at < bytes.length; at += chunk) {
      this.emit('data', bytes.subarray(at, at + chunk));
    }
  }
}

let hub: FakeHub | undefined;
let gateway: Gateway | undefined;
let state: StateDir;
const folders: string[] = [];

function tempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-gw-hardening-'));
  folders.push(dir);
  return dir;
}
const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));
async function until(check: () => boolean, ms = 5000): Promise<void> {
  const end = Date.now() + ms;
  while (!check()) {
    if (Date.now() > end) throw new Error('condition not reached in time');
    await sleep(10);
  }
}

/** Waits until the list has not grown for a while: a late connection of a gateway just stopped has landed. */
async function quiet(list: readonly unknown[], idleMs = 300): Promise<void> {
  let last = -1;
  let since = Date.now();
  while (Date.now() - since < idleMs) {
    if (list.length !== last) {
      last = list.length;
      since = Date.now();
    }
    await sleep(25);
  }
}

async function enrolled(): Promise<FakeHub> {
  hub = await FakeHub.start();
  state = new StateDir(tempDir());
  const ca = path.join(tempDir(), 'hub-ca.pem');
  fs.writeFileSync(ca, hub.caPem);
  const code = await runCli(
    ['enroll', 'made-up-enrollment-token-0001', '--url', hub.url, '--ca', ca],
    {
      env: { FIVO_GATEWAY_STATE: state.dir },
      out: () => undefined,
    },
  );
  expect(code).toBe(0);
  return hub;
}

interface Run {
  code: number;
  out: string[];
  err: string;
  terminal: FakeTerminal;
}

/** Runs `seal-credentials` at a fake terminal; `keys` are typed once the prompt is up. */
async function seal(
  args: string[],
  keys: string | ((terminal: FakeTerminal) => void),
  options: { terminal?: FakeTerminal; env?: NodeJS.ProcessEnv } = {},
): Promise<Run> {
  const terminal = options.terminal ?? new FakeTerminal();
  const out: string[] = [];
  let err = '';
  const done = runCli(['seal-credentials', ...args], {
    env: { FIVO_GATEWAY_STATE: state.dir, FIVO_GATEWAY_STATUS_PORT: '1', ...options.env },
    out: (line) => out.push(line),
    err: (text) => void (err += text),
    stdin: terminal,
  });
  // The keys are typed only after the first prompt is on the screen, as a person would.
  let finished = false;
  void (async () => {
    while (!finished && !err.includes('Engine user name: ')) await sleep(5);
    if (finished) return;
    if (typeof keys === 'string') terminal.type(keys);
    else keys(terminal);
  })();
  const code = await done;
  finished = true;
  return { code, out, err, terminal };
}

const everythingWritten = (run: Run): string =>
  [
    run.out.join('\n'),
    run.err,
    state.read(FILES.log) ?? '',
    JSON.stringify(supportBundle(state, null)),
  ].join('\n');

function expectNoCanary(text: string): void {
  expect(text).not.toContain(USER);
  expect(text).not.toContain(PASSWORD);
  expect(text).not.toContain('canary');
  expect(text).not.toContain('pass=phrase');
}

afterEach(async () => {
  await gateway?.stop();
  gateway = undefined;
  await hub?.close();
  hub = undefined;
  vi.mocked(sealCredentials).mockClear();
  for (const dir of folders.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

describe('fivo-gateway seal-credentials', () => {
  it('seals the typed login to this gateway’s own key and ids: it opens for that engine only, and only the sealed JSON is on standard output', async () => {
    const fake = await enrolled();
    const run = await seal(['--engine', ENGINE], `${USER}\r${PASSWORD}\r`);
    expect(run.code).toBe(0);

    // Standard output: one line, exactly the JSON the web Credentials form accepts.
    expect(run.out).toHaveLength(1);
    const line = run.out[0] ?? '';
    expect(line).toMatch(/^\{"enc":"[A-Za-z0-9_-]+","ct":"[A-Za-z0-9_-]+"\}$/);
    const sealed = UploadEngineCredentialsRequestSchema.parse(JSON.parse(`${line}\n`));
    expect(Object.keys(sealed)).toEqual(['enc', 'ct']);

    // It opens with the gateway's sealing key for its organization, itself and that engine.
    const key = state.sealingPrivateKey();
    const binding = { orgId: fake.orgId, gatewayId: fake.gatewayId, engineId: ENGINE };
    expect(await openCredentials(key, binding, sealed)).toEqual({
      username: USER,
      password: PASSWORD,
    });
    for (const other of [
      { ...binding, engineId: 'eng-2' },
      { ...binding, gatewayId: 'gw-2' },
      { ...binding, orgId: 'org-2' },
    ]) {
      await expect(openCredentials(key, other, sealed)).rejects.toThrow();
    }
    // The key it sealed to is the one the gateway sent at enrollment (the one Fivo holds).
    expect(state.identity()?.sealing_public_key).toBe(fake.sealingPublicKey);

    // Nothing typed is echoed, logged or bundled; the terminal is put back as it was.
    expectNoCanary(everythingWritten(run));
    expect(run.err).toContain('Engine user name: ');
    expect(run.err).toContain('Engine password: ');
    expect(run.terminal.rawModes).toEqual([true, false]);
    expect(run.terminal.paused).toBe(true);
    expect(run.terminal.listenerCount('data')).toBe(0);
  });

  it('reads keys as a terminal sends them: backspace, arrow keys, a pasted pair of lines, characters split across chunks', async () => {
    const fake = await enrolled();
    const key = state.sealingPrivateKey();
    const binding = { orgId: fake.orgId, gatewayId: fake.gatewayId, engineId: ENGINE };
    const open = async (run: Run) => {
      expect(run.code).toBe(0);
      expectNoCanary(everythingWritten(run));
      return openCredentials(key, binding, JSON.parse(run.out[0] ?? '') as never);
    };
    // A mistyped character taken back, an arrow key pressed by accident, Enter as CR LF.
    const edited = await seal(
      ['--engine', ENGINE],
      `${USER}x\u007f\u001b[D\r\n${PASSWORD}zz\b\b\u001b[A\r\n`,
    );
    expect(await open(edited)).toEqual({ username: USER, password: PASSWORD });
    // Both lines pasted at once, one byte at a time (the ü arrives in two pieces).
    const pasted = await seal(['--engine', ENGINE], (terminal) =>
      terminal.type(`${USER}\n${PASSWORD}\n`, 1),
    );
    expect(await open(pasted)).toEqual({ username: USER, password: PASSWORD });
  });

  it('takes the login from the prompt only: flags, environment variables and files are not read', async () => {
    await enrolled();
    for (const args of [
      ['--engine', ENGINE, '--user', USER, '--password', PASSWORD],
      ['--engine', ENGINE, '--env-file', 'made-up.txt'],
      ['--engine', ENGINE, USER, PASSWORD],
      ['--user', USER],
      ['--engine'],
      ['--engine', 'not an id'],
      [],
    ]) {
      const run = await seal(args, '');
      expect(run.code, args.join(' ')).toBe(2);
      expect(run.out).toEqual([]);
      expect(run.err).toContain('usage: fivo-gateway seal-credentials --engine <engine id>');
      expect(run.terminal.rawModes).toEqual([]);
      expectNoCanary(everythingWritten(run));
    }
    // A login in the environment is ignored: the prompt still asks, and what is typed wins.
    const run = await seal(['--engine', ENGINE], 'typed-user\rtyped-pass\r', {
      env: { MIRTH_USERNAME: USER, MIRTH_PASSWORD: PASSWORD },
    });
    expect(run.code).toBe(0);
    const opened = await openCredentials(
      state.sealingPrivateKey(),
      { orgId: 'org-1', gatewayId: 'gw-1', engineId: ENGINE },
      JSON.parse(run.out[0] ?? '') as never,
    );
    expect(opened).toEqual({ username: 'typed-user', password: 'typed-pass' });
  });

  it('refuses with exit code 2 when the gateway is not enrolled', async () => {
    state = new StateDir(tempDir());
    const fresh = await seal(['--engine', ENGINE], `${USER}\r${PASSWORD}\r`);
    expect(fresh.code).toBe(2);
    expect(fresh.out).toEqual([]);
    expect(fresh.err).toContain('this gateway is not enrolled');
    expect(fresh.err).toContain(state.dir);
    expect(fresh.terminal.rawModes).toEqual([]);

    // Enrolled, but the sealing key is gone or unreadable: the same refusal.
    await enrolled();
    fs.rmSync(state.path(FILES.sealingKey));
    const noKey = await seal(['--engine', ENGINE], `${USER}\r${PASSWORD}\r`);
    expect(noKey.code).toBe(2);
    expect(noKey.out).toEqual([]);
    expect(noKey.err).toContain('this gateway is not enrolled');
    expectNoCanary(everythingWritten(noKey));
  });

  it('refuses with exit code 2 when standard input is not a terminal, without reading it', async () => {
    await enrolled();
    const piped = new FakeTerminal();
    piped.isTTY = false;
    const run = await seal(['--engine', ENGINE], '', { terminal: piped });
    piped.type(`${USER}\n${PASSWORD}\n`);
    expect(run.code).toBe(2);
    expect(run.out).toEqual([]);
    expect(run.err).toContain('standard input is not a terminal');
    expect(run.err).toContain('docker exec -it');
    expect(piped.rawModes).toEqual([]);
    expect(piped.paused).toBe(true);
    expectNoCanary(everythingWritten(run));
  });

  it('the real process refuses a piped login with exit code 2 and writes nothing to standard output', async () => {
    await enrolled();
    const main = path.resolve(import.meta.dirname, '../src/main.ts');
    const child = spawn(
      process.execPath,
      ['--import', 'tsx', main, 'seal-credentials', '--engine', ENGINE],
      {
        cwd: path.resolve(import.meta.dirname, '..'),
        env: { ...process.env, FIVO_GATEWAY_STATE: state.dir },
        stdio: ['pipe', 'pipe', 'pipe'],
      },
    );
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk: Buffer) => (stdout += chunk.toString()));
    child.stderr.on('data', (chunk: Buffer) => (stderr += chunk.toString()));
    child.stdin.on('error', () => undefined);
    child.stdin.end(`${USER}\n${PASSWORD}\n`);
    const code = await new Promise<number | null>((resolve) => child.on('close', resolve));
    expect(stderr).toContain('standard input is not a terminal');
    expect(code).toBe(2);
    expect(stdout).toBe('');
    expectNoCanary(stdout + stderr + (state.read(FILES.log) ?? ''));
  }, 120_000);

  it('refuses with exit code 2 when the user name or the password is empty, or the prompt is cancelled', async () => {
    await enrolled();
    const cases: [string, string][] = [
      [`\r${PASSWORD}\r`, 'the user name is empty: nothing was sealed'],
      [`${USER}\r\r`, 'the password is empty: nothing was sealed'],
      [`${USER}\r${PASSWORD}\u0003`, 'cancelled'],
      [`${USER}\u0004`, 'cancelled'],
      [`${USER}\r${'p'.repeat(1025)}\r`, 'the input is too long'],
    ];
    for (const [keys, message] of cases) {
      const run = await seal(['--engine', ENGINE], keys);
      expect(run.code, message).toBe(2);
      expect(run.out).toEqual([]);
      expect(run.err).toContain(message);
      expect(run.terminal.rawModes).toEqual([true, false]);
      expectNoCanary(everythingWritten(run));
    }
    expect(vi.mocked(sealCredentials)).not.toHaveBeenCalled();
  });

  it('a failure underneath never carries the login out: a fixed message, exit code 1, nothing thrown', async () => {
    await enrolled();
    vi.mocked(sealCredentials).mockImplementationOnce((_key, _binding, login) =>
      Promise.reject(new Error(`made-up failure holding ${login.username} and ${login.password}`)),
    );
    const run = await seal(['--engine', ENGINE], `${USER}\r${PASSWORD}\r`);
    expect(run.code).toBe(1);
    expect(run.out).toEqual([]);
    expect(run.err).toContain('the login could not be sealed');
    expectNoCanary(everythingWritten(run));
  });

  it('says so when the engine is not in the stored configuration, and seals all the same', async () => {
    const fake = await enrolled();
    fake.setConfig([]);
    gateway = new Gateway({
      state,
      version: 'test',
      log: fileLogger(state),
      statusPort: 0,
      timing,
    });
    await gateway.start();
    await until(() => state.read(FILES.config) !== undefined);
    const run = await seal(['--engine', 'eng-typo'], `${USER}\r${PASSWORD}\r`);
    expect(run.code).toBe(0);
    expect(run.out).toHaveLength(1);
    expect(run.err).toContain("engine eng-typo is not in this gateway's stored configuration");
    expectNoCanary(everythingWritten(run));
  });

  it('M23: seals the address in when the engine is in the stored configuration, and no address when it is not', async () => {
    const fake = await enrolled();
    const address = 'https://192.0.2.20:8443';
    // The stored configuration as the gateway keeps it (made-up values; nothing connects).
    const body = {
      org_id: fake.orgId,
      gateway_id: fake.gatewayId,
      seq: 1,
      issued_at: Date.now(),
      engines: [
        {
          engine_id: ENGINE,
          base_url: address,
          fingerprint: Array.from({ length: 32 }, () => 'AB').join(':'),
          server_id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
        },
      ],
    };
    state.write(FILES.config, JSON.stringify({ body }), 0o600);
    const key = state.sealingPrivateKey();
    const open = (engineId: string, line: string) =>
      openCredentials(
        key,
        { orgId: fake.orgId, gatewayId: fake.gatewayId, engineId },
        UploadEngineCredentialsRequestSchema.parse(JSON.parse(line)),
      );

    const known = await seal(['--engine', ENGINE], `${USER}\r${PASSWORD}\r`);
    expect(known.code).toBe(0);
    expect(await open(ENGINE, known.out[0] ?? '')).toEqual({
      username: USER,
      password: PASSWORD,
      baseUrl: address,
    });
    expect(known.err).toContain("sealed for the engine's address");
    expectNoCanary(everythingWritten(known));

    // An engine the configuration does not have: sealed without an address, as before.
    const unknown = await seal(['--engine', 'eng-2'], `${USER}\r${PASSWORD}\r`);
    expect(unknown.code).toBe(0);
    expect(await open('eng-2', unknown.out[0] ?? '')).toEqual({
      username: USER,
      password: PASSWORD,
    });
    expect(unknown.err).not.toContain("sealed for the engine's address");
  });
});

describe('the certificate chain on the link', () => {
  const pemBlocks = (text: string): string[] =>
    text.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [];

  it('presents tls.crt and then the intermediate, never the root; the first certificate is the leaf', async () => {
    const fake = await enrolled();
    // chain.pem as the api sends it: the intermediate, then the root.
    expect(pemBlocks(state.read(FILES.chain) ?? '')).toHaveLength(2);
    const presented = pemBlocks(state.tls().cert).map((pem) => new X509Certificate(pem));
    expect(presented).toHaveLength(2);
    expect(presented[0]?.fingerprint256).toBe(state.certificate()?.fingerprint256);
    expect(presented[1]?.fingerprint256).toBe(
      new X509Certificate(fake.intermediatePem).fingerprint256,
    );
    const root = new X509Certificate(fake.caPem).fingerprint256;
    expect(presented.map((certificate) => certificate.fingerprint256)).not.toContain(root);
  });

  it('the hub, trusting only the root, sees two certificates on the WebSocket, the long-poll fallback and renewal', async () => {
    const fake = await enrolled();
    const start = (): Promise<void> => {
      gateway = new Gateway({
        state,
        version: 'test',
        log: fileLogger(state),
        statusPort: 0,
        timing,
      });
      return gateway.start();
    };
    await start();
    await until(() => fake.proofs === 1);
    expect(fake.sessionKinds).toEqual(['websocket']);
    expect(fake.presented).toEqual([{ certificates: 2, authorized: true }]);

    await gateway?.stop();
    await quiet(fake.presented);
    fake.presented.length = 0;
    fake.blockWebSocket = true;
    await start();
    await until(() => fake.proofs === 2);
    expect(fake.sessionKinds).toEqual(['websocket', 'long-poll']);
    expect(fake.presented.length).toBeGreaterThan(1);
    expect(fake.presented.every((seen) => seen.certificates === 2 && seen.authorized)).toBe(true);

    await gateway?.stop();
    gateway = undefined;
    await quiet(fake.presented);
    fake.presented.length = 0;
    const before = state.certificate()?.fingerprint256;
    const code = await runCli(['rotate-cert'], {
      env: { FIVO_GATEWAY_STATE: state.dir },
      out: () => undefined,
    });
    expect(code).toBe(0);
    expect(state.certificate()?.fingerprint256).not.toBe(before);
    // Every connection counts, as above: a late, correct one of the gateway just stopped may
    // land too, but one that shows the wrong certificate must fail.
    expect(fake.presented.length).toBeGreaterThan(0);
    expect(fake.presented.every((seen) => seen.certificates === 2 && seen.authorized)).toBe(true);
    expect(state.read(FILES.log) ?? '').not.toContain('link.chain_missing');
  });

  it('without chain.pem (an older install) the leaf goes alone, and the warning code is logged once', async () => {
    const fake = await enrolled();
    fs.rmSync(state.path(FILES.chain));
    expect(pemBlocks(state.tls().cert)).toHaveLength(1);
    gateway = new Gateway({
      state,
      version: 'test',
      log: fileLogger(state),
      statusPort: 0,
      timing,
    });
    await gateway.start();
    // Several connects: a hub that trusts only the root refuses the lone leaf each time.
    await until(() => fake.presented.length >= 3);
    expect(fake.presented.every((seen) => seen.certificates === 1 && !seen.authorized)).toBe(true);
    expect(fake.proofs).toBe(0);
    const warnings = (state.read(FILES.log) ?? '')
      .split('\n')
      .filter((line) => line.includes('link.chain_missing'));
    expect(warnings).toHaveLength(1);
    expect(JSON.parse(warnings[0] ?? '{}')).toMatchObject({
      level: 'warn',
      event: 'link.chain_missing',
    });
  });

  it('a chain.pem that holds only the root counts as missing: the root is never presented', async () => {
    const fake = await enrolled();
    state.write(FILES.chain, fake.caPem);
    expect(state.intermediates()).toBeUndefined();
    expect(pemBlocks(state.tls().cert)).toHaveLength(1);
  });
});
