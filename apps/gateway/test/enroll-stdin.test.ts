import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { afterAll, afterEach, describe, expect, it } from 'vitest';
import { runCli, supportBundle } from '../src/cli';
import { codeOf, MAX_CODE } from '../src/enroll-code';
import type { TerminalInput } from '../src/seal-prompt';
import { FILES, StateDir } from '../src/state';
import { FakeHub } from './helpers/fake-hub';

// `fivo-gateway enroll --url <fivo>`: the one-time code comes from standard input (a hidden
// prompt on a console, one line from a pipe), and is never printed, logged or stored.

/** The code the fake hub accepts. Made up. */
const CODE = 'made-up-enrollment-token-0001';
const folders: string[] = [];
let hub: FakeHub | undefined;

function tempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-gw-enroll-'));
  folders.push(dir);
  return dir;
}

class FakeTerminal extends EventEmitter {
  isTTY = true;
  readonly rawModes: boolean[] = [];
  setRawMode(mode: boolean): this {
    this.rawModes.push(mode);
    return this;
  }
  resume(): this {
    return this;
  }
  pause(): this {
    return this;
  }
}

interface Run {
  code: number;
  out: string;
  err: string;
  state: StateDir;
  thrown: string;
}

async function enroll(
  stdin: TerminalInput | undefined,
  feed: (err: () => string) => Promise<void> | void,
  extra: string[] = [],
): Promise<Run> {
  hub ??= await FakeHub.start();
  const state = new StateDir(tempDir());
  const ca = path.join(tempDir(), 'hub-ca.pem');
  fs.writeFileSync(ca, hub.caPem);
  let out = '';
  let err = '';
  let thrown = '';
  const done = runCli(['enroll', ...extra, '--url', hub.url, '--ca', ca], {
    env: { FIVO_GATEWAY_STATE: state.dir },
    out: (line) => void (out += `${line}\n`),
    err: (text) => void (err += text),
    ...(stdin === undefined ? {} : { stdin }),
  }).catch((error: unknown) => {
    thrown = String(error instanceof Error ? `${error.message}\n${error.stack ?? ''}` : error);
    return 1;
  });
  await feed(() => err);
  return { code: await done, out, err, state, thrown };
}

/** Everything a run wrote that a person or a log collector could read. */
const written = (run: Run): string =>
  [
    run.out,
    run.err,
    run.thrown,
    run.state.read(FILES.log) ?? '',
    JSON.stringify(supportBundle(run.state, null)),
    ...(fs.existsSync(run.state.dir)
      ? fs.readdirSync(run.state.dir).map((name) => run.state.read(name) ?? '')
      : []),
  ].join('\n');

const piped = (text: string, end = true): PassThrough => {
  const stream = new PassThrough();
  stream.write(text);
  if (end) stream.end();
  return stream;
};

afterEach(() => {
  // The fake hub takes each code once: give it back for the next test.
  hub?.tokens.add(CODE);
});
afterAll(async () => {
  await hub?.close();
  for (const dir of folders) fs.rmSync(dir, { recursive: true, force: true });
});

describe('enroll takes a positional code that starts with a dash', () => {
  it.each(['--made-up-code-0003', '-made-up-code-0004'])(
    'the code %s is passed on as the code, not read as a flag',
    async (dashed) => {
      hub ??= await FakeHub.start();
      hub.tokens.add(dashed);
      const run = await enroll(undefined, () => undefined, [dashed]);
      expect(run.code).toBe(0);
      expect(run.state.identity()).toBeDefined();
      expect(JSON.parse(hub.enrollBodies.at(-1) ?? '{}')).toMatchObject({ token: dashed });
      expect(written(run)).not.toContain(dashed);
    },
  );

  it('--json first: the code is still read from standard input, not taken from the flag', async () => {
    const run = await enroll(piped(`${CODE}\n`, false), () => undefined, ['--json']);
    expect(run.code).toBe(0);
    expect(JSON.parse(hub?.enrollBodies.at(-1) ?? '{}')).toMatchObject({ token: CODE });
  });

  it('a missing --url still prints the usage and returns 2, even with a dashed code', async () => {
    const out: string[] = [];
    const code = await runCli(['enroll', '--made-up-code-0005'], {
      env: { FIVO_GATEWAY_STATE: tempDir() },
      out: (line) => void out.push(line),
    });
    expect(code).toBe(2);
    expect(out.join(' ')).toContain('usage: fivo-gateway enroll');
  });
});

describe('enroll reads the one-time code from standard input', () => {
  it('piped: one line is read, the gateway enrolls, the code is never written', async () => {
    const run = await enroll(piped(`${CODE}\r\nnot-part-of-the-code\n`, false), () => undefined);
    expect(run.code).toBe(0);
    expect(run.state.identity()).toBeDefined();
    expect(JSON.parse(hub?.enrollBodies.at(-1) ?? '{}')).toMatchObject({ token: CODE });
    expect(run.out).toContain('enrolled as gateway');
    expect(written(run)).not.toContain(CODE);
  });

  it('piped and empty: refused with exit code 2, nothing is sent', async () => {
    const before = hub?.enrollBodies.length ?? 0;
    for (const text of ['', '\n', '   \r\n']) {
      const run = await enroll(piped(text), () => undefined);
      expect(run.code).toBe(2);
      expect(run.err).toContain('no enrollment code was given');
      expect(run.state.identity()).toBeUndefined();
    }
    expect(hub?.enrollBodies.length ?? 0).toBe(before);
  });

  it('piped and over-long: refused, nothing is sent, the input is never printed', async () => {
    const before = hub?.enrollBodies.length ?? 0;
    const long = `${CODE}${'x'.repeat(MAX_CODE)}`;
    for (const text of [`${long}\n`, long.repeat(200), `${CODE} with spaces\n`]) {
      const run = await enroll(piped(text), () => undefined);
      expect(run.code).toBe(2);
      expect(run.err).toMatch(/too long|not an enrollment code/);
      expect(run.state.identity()).toBeUndefined();
      expect(written(run)).not.toContain(CODE);
    }
    expect(hub?.enrollBodies.length ?? 0).toBe(before);
  });

  it('the code in a line: bare, the pasted command, extra spaces, the command alone', () => {
    expect(codeOf(CODE)).toBe(CODE);
    expect(codeOf(`  ${CODE}\t`)).toBe(CODE);
    expect(codeOf(`\ufeff${CODE}`)).toBe(CODE);
    expect(codeOf(`fivo-gateway enroll ${CODE}`)).toBe(CODE);
    expect(codeOf(`  Fivo-Gateway   ENROLL \t  ${CODE}   `)).toBe(CODE);
    expect(codeOf(`\ufeff fivo-gateway enroll ${CODE}`)).toBe(CODE);
    // The command alone carries no code.
    expect(codeOf('fivo-gateway enroll')).toBe('');
    expect(codeOf('  FIVO-GATEWAY enroll   ')).toBe('');
    // Only the whole words in front are dropped: anything else stays, and is refused later.
    expect(codeOf(`fivo-gateway enrollment-${CODE}`)).toBe(`fivo-gateway enrollment-${CODE}`);
    expect(codeOf(`fivo-gateway enroll ${CODE} --url x`)).toBe(`${CODE} --url x`);
    expect(codeOf(`enroll ${CODE}`)).toBe(`enroll ${CODE}`);
  });

  it('piped: a pasted "fivo-gateway enroll <code>" enrolls with the code alone', async () => {
    for (const line of [
      `fivo-gateway enroll ${CODE}\n`,
      `   fivo-gateway   enroll    ${CODE}   \r\n`,
      `FIVO-GATEWAY ENROLL\t${CODE}\n`,
    ]) {
      const run = await enroll(piped(line), () => undefined);
      expect(run.code).toBe(0);
      expect(run.state.identity()).toBeDefined();
      expect(JSON.parse(hub?.enrollBodies.at(-1) ?? '{}')).toMatchObject({ token: CODE });
      expect(written(run)).not.toContain(CODE);
      hub?.tokens.add(CODE);
    }
  });

  it('piped: "fivo-gateway enroll" alone, or with more than a code, is refused unsent', async () => {
    const before = hub?.enrollBodies.length ?? 0;
    for (const [line, message] of [
      ['fivo-gateway enroll\n', 'no enrollment code was given'],
      ['  fivo-gateway enroll   \r\n', 'no enrollment code was given'],
      [`fivo-gateway enroll ${CODE} --url https://made-up.example.test\n`, 'not an enrollment'],
      [`fivo-gateway enroll ${'x'.repeat(MAX_CODE + 1)}\n`, 'not an enrollment code'],
      [`fivo-gateway enroll ${CODE}\u0007\n`, 'not an enrollment code'],
    ] as const) {
      const run = await enroll(piped(line), () => undefined);
      expect(run.code).toBe(2);
      expect(run.err).toContain(message);
      expect(run.state.identity()).toBeUndefined();
      expect(written(run)).not.toContain(CODE);
    }
    expect(hub?.enrollBodies.length ?? 0).toBe(before);
  });

  it('on a console: the pasted command at the hidden prompt enrolls', async () => {
    const terminal = new FakeTerminal();
    const run = await enroll(terminal, async (err) => {
      while (!err().includes('enrollment code')) await new Promise((r) => setTimeout(r, 5));
      terminal.emit('data', Buffer.from(`fivo-gateway enroll ${CODE}\r`, 'utf8'));
    });
    expect(run.code).toBe(0);
    expect(run.state.identity()).toBeDefined();
    expect(JSON.parse(hub?.enrollBodies.at(-1) ?? '{}')).toMatchObject({ token: CODE });
    expect(written(run)).not.toContain(CODE);
  });

  it('a code the hub refuses is not in the error either', async () => {
    const wrong = 'made-up-wrong-code-0002';
    const run = await enroll(piped(`${wrong}\n`), () => undefined);
    expect(run.code).toBe(1);
    expect(run.thrown).not.toBe('');
    expect(written(run)).not.toContain(wrong);
  });

  it('on a console: asked for at a prompt in raw mode, nothing echoed', async () => {
    const terminal = new FakeTerminal();
    const run = await enroll(terminal, async (err) => {
      while (!err().includes('enrollment code')) await new Promise((r) => setTimeout(r, 5));
      // Typed with a mistake and a backspace, a few bytes at a time.
      const bytes = Buffer.from(`${CODE}x\u007f\r`, 'utf8');
      for (let at = 0; at < bytes.length; at += 3)
        terminal.emit('data', bytes.subarray(at, at + 3));
    });
    expect(run.code).toBe(0);
    expect(terminal.rawModes).toEqual([true, false]);
    expect(terminal.listenerCount('data')).toBe(0);
    expect(run.state.identity()).toBeDefined();
    expect(written(run)).not.toContain(CODE);
  });

  it('on a console: Ctrl-C cancels, an empty line is refused', async () => {
    for (const [keys, message] of [
      ['\u0003', 'cancelled'],
      ['\r', 'no enrollment code was given'],
    ] as const) {
      const terminal = new FakeTerminal();
      const run = await enroll(terminal, async (err) => {
        while (!err().includes('enrollment code')) await new Promise((r) => setTimeout(r, 5));
        terminal.emit('data', Buffer.from(keys));
      });
      expect(run.code).toBe(2);
      expect(run.err).toContain(message);
      expect(terminal.rawModes).toEqual([true, false]);
    }
  });

  it('the positional form still works; with no code and no standard input it is usage', async () => {
    const run = await enroll(undefined, () => undefined, [CODE]);
    expect(run.code).toBe(0);
    expect(run.state.identity()).toBeDefined();
    const none = await enroll(undefined, () => undefined);
    expect(none.code).toBe(2);
    expect(none.out).toContain('usage: fivo-gateway enroll');
  });

  it('an enrolled gateway says so before any code is read', async () => {
    const first = await enroll(piped(`${CODE}\n`), () => undefined);
    expect(first.code).toBe(0);
    const stream = piped('made-up-second-code-0003\n');
    let out = '';
    await expect(
      runCli(['enroll', '--url', hub?.url ?? ''], {
        env: { FIVO_GATEWAY_STATE: first.state.dir },
        out: (line) => void (out += line),
        err: (text) => void (out += text),
        stdin: stream,
      }),
    ).rejects.toThrow('already enrolled');
    expect(stream.readableLength).toBeGreaterThan(0);
  });

  it('--help describes the prompt and the pipe', async () => {
    let out = '';
    expect(await runCli(['--help'], { env: {}, out: (line) => void (out += line) })).toBe(0);
    expect(out).toContain('fivo-gateway enroll --url <fivo>');
    expect(out).toContain('standard');
  });
});
