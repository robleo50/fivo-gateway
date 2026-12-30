import fs from 'node:fs';
import https from 'node:https';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { makeSelfSignedCertificate } from '../../../../packages/engine-connector/test/helpers/self-signed';
import { runCli } from '../../src/cli';
import {
  ORIGIN,
  PINNED_FILES,
  digestOf,
  fileStates,
  filesPresent,
  installFromFolder,
  installFromOrigin,
  removeFiles,
  secondLookFolder,
} from '../../src/second-look/files';
import type { PinnedFile } from '../../src/second-look/files';

// The second look serves the supporting databases, which are switched off in every built
// program (../supporting-databases-off.test.ts): turned on here only.
vi.mock('../../../../packages/protocol/src/supporting-databases-release', () => ({
  SUPPORTING_DATABASES_RELEASED: true,
}));

// The files of the second look (M30 L6b): installed on purpose, checked against fixed digests.
// The files here are made up; the real ones are 205 MB and are never needed.

const MODEL = Buffer.from('a made-up model');
const TOKENIZER = Buffer.from('a made-up tokenizer');
const pin = (name: string, source: string, bytes: Buffer): PinnedFile => ({
  name,
  source,
  bytes: bytes.length,
  sha256: digestOf(bytes),
});
const PINS = [
  pin('model_quint8.onnx', 'onnx/model_quint8.onnx', MODEL),
  pin('tokenizer.json', 'tokenizer.json', TOKENIZER),
];

const cleanups: (() => void)[] = [];
afterEach(() => {
  for (const cleanup of cleanups.splice(0)) cleanup();
});
function tempDir(files: Record<string, Buffer> = {}): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-second-look-'));
  cleanups.push(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const [name, bytes] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), bytes);
  }
  return dir;
}
const GOOD = { 'model_quint8.onnx': MODEL, 'tokenizer.json': TOKENIZER };

describe('the pinned files', () => {
  it('are two, of a fixed commit, over https', () => {
    expect(ORIGIN).toMatch(/^https:\/\/huggingface\.co\/.+\/resolve\/[0-9a-f]{40}\/$/);
    for (const file of PINNED_FILES) expect(file.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(PINNED_FILES.map((file) => file.name)).toEqual(['model_quint8.onnx', 'tokenizer.json']);
  });
});

describe('install from a folder', () => {
  it('takes the files side by side or as the publisher lays them out', async () => {
    for (const files of [GOOD, { 'onnx/model_quint8.onnx': MODEL, 'tokenizer.json': TOKENIZER }]) {
      const folder = path.join(tempDir(), 'second-look');
      expect(filesPresent(folder)).toBe(false);
      await installFromFolder(tempDir(files), folder, PINS);
      expect(filesPresent(folder)).toBe(true);
      expect((await fileStates(folder, PINS)).map((file) => file.state)).toEqual(['ok', 'ok']);
      expect(fs.readdirSync(folder).sort()).toEqual(['model_quint8.onnx', 'tokenizer.json']);
    }
  });

  it('refuses a file that differs and leaves what was there', async () => {
    const folder = path.join(tempDir(), 'second-look');
    await installFromFolder(tempDir(GOOD), folder, PINS);
    const changed = Buffer.from(TOKENIZER);
    changed[0] = 0x41;
    for (const wrong of [changed, Buffer.concat([TOKENIZER, TOKENIZER]), Buffer.alloc(0)]) {
      const from = tempDir({ ...GOOD, 'tokenizer.json': wrong });
      await expect(installFromFolder(from, folder, PINS)).rejects.toThrow(
        'tokenizer.json is not the expected file',
      );
    }
    await expect(
      installFromFolder(tempDir({ 'tokenizer.json': TOKENIZER }), folder, PINS),
    ).rejects.toThrow('model_quint8.onnx is not in that folder');
    expect((await fileStates(folder, PINS)).map((file) => file.state)).toEqual(['ok', 'ok']);
    expect(fs.readdirSync(folder)).toHaveLength(2);
  });

  it('says which file differs or is missing', async () => {
    const folder = tempDir({ 'tokenizer.json': MODEL });
    expect(await fileStates(folder, PINS)).toEqual([
      { name: 'model_quint8.onnx', state: 'missing' },
      { name: 'tokenizer.json', state: 'differs' },
    ]);
  });

  it('removes its own files and nothing else', () => {
    const folder = tempDir({ ...GOOD, 'note.txt': MODEL });
    expect(removeFiles(folder, PINS)).toBe(true);
    expect(fs.readdirSync(folder)).toEqual(['note.txt']);
    expect(removeFiles(folder, PINS)).toBe(false);
    const alone = tempDir(GOOD);
    removeFiles(alone, PINS);
    expect(fs.existsSync(alone)).toBe(false);
  });
});

describe('install with --download', () => {
  type Answer = { status: number; location?: string; body?: Buffer };
  async function server(answers: Record<string, Answer>) {
    const made = makeSelfSignedCertificate('localhost');
    const asked: { path: string; agent: string | undefined }[] = [];
    const listening = https.createServer(
      { key: made.key, cert: made.cert },
      (request, response) => {
        asked.push({ path: request.url ?? '', agent: request.headers['user-agent'] });
        const answer = answers[request.url ?? ''] ?? { status: 404 };
        response.writeHead(answer.status, answer.location ? { location: answer.location } : {});
        response.end(answer.body);
      },
    );
    await new Promise<void>((resolve) => listening.listen(0, '127.0.0.1', resolve));
    cleanups.push(() => void listening.close());
    const port = (listening.address() as AddressInfo).port;
    return { origin: `https://localhost:${port}/at/`, ca: made.cert, asked };
  }

  it('follows a redirect, checks the files and sends nothing about the gateway', async () => {
    const { origin, ca, asked } = await server({
      '/at/onnx/model_quint8.onnx': { status: 302, location: '/store/1' },
      '/store/1': { status: 200, body: MODEL },
      '/at/tokenizer.json': { status: 200, body: TOKENIZER },
    });
    const folder = path.join(tempDir(), 'second-look');
    await installFromOrigin(folder, {}, { origin, ca, pins: PINS });
    expect((await fileStates(folder, PINS)).map((file) => file.state)).toEqual(['ok', 'ok']);
    expect(asked.map((one) => one.path)).toEqual([
      '/at/onnx/model_quint8.onnx',
      '/store/1',
      '/at/tokenizer.json',
    ]);
    expect(new Set(asked.map((one) => one.agent))).toEqual(new Set(['fivo-gateway']));
  });

  it.each([
    ['another file', { status: 200, body: TOKENIZER }, 'is not the expected file'],
    ['an error', { status: 503 }, 'answered 503'],
    ['a redirect away from https', { status: 302, location: 'http://localhost/x' }, 'not https'],
    [
      'a redirect without an end',
      { status: 302, location: '/at/onnx/model_quint8.onnx' },
      'too often',
    ],
  ])('refuses %s and installs nothing', async (_name, answer: Answer, reason) => {
    const { origin, ca } = await server({ '/at/onnx/model_quint8.onnx': answer });
    const folder = path.join(tempDir(), 'second-look');
    await expect(installFromOrigin(folder, {}, { origin, ca, pins: PINS })).rejects.toThrow(reason);
    expect(fs.readdirSync(folder)).toEqual([]);
  });

  it('refuses a server whose certificate is not trusted', async () => {
    const { origin } = await server({});
    const folder = path.join(tempDir(), 'second-look');
    await expect(installFromOrigin(folder, {}, { origin, pins: PINS })).rejects.toThrow(
      'cannot be reached',
    );
  });
});

describe('fivo-gateway second-look', () => {
  async function cli(state: string, ...args: string[]) {
    const lines: string[] = [];
    const code = await runCli(['second-look', ...args], {
      env: { FIVO_GATEWAY_STATE: state },
      out: (line) => lines.push(line),
    });
    return { code, text: lines.join('\n') };
  }

  it('says what is installed and refuses the made-up files', async () => {
    const state = tempDir();
    expect(await cli(state, 'status')).toMatchObject({ code: 1 });
    expect((await cli(state, 'status')).text).toContain('is not installed');
    const refused = await cli(state, 'install', tempDir(GOOD));
    expect(refused).toMatchObject({ code: 1 });
    expect(refused.text).toContain('not installed: model_quint8.onnx is not the expected file');
    expect((await cli(state, 'install', path.join(state, 'none'))).text).toContain(
      'does not exist',
    );
    // Planted past the install: status says so.
    fs.mkdirSync(secondLookFolder(state), { recursive: true });
    fs.writeFileSync(path.join(secondLookFolder(state), 'tokenizer.json'), TOKENIZER);
    const planted = await cli(state, 'status');
    expect(planted.text).toContain('tokenizer.json: differs');
    expect(planted.text).toContain('install it again');
    expect(await cli(state, 'remove')).toEqual({ code: 0, text: 'removed' });
    expect(await cli(state, 'remove')).toEqual({ code: 0, text: 'nothing to remove' });
  });

  it.each([
    [[]],
    [['install']],
    [['install', '--other']],
    [['status', 'x']],
    [['remove', 'a', 'b']],
  ])('shows its usage for %j', async (args) => {
    const answer = await cli(tempDir(), ...args);
    expect(answer.code).toBe(2);
    expect(answer.text).toContain('usage: fivo-gateway second-look install <folder>');
  });
});
