import { generateKeyPairSync } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { fromBase64Url, openCredentials, sealedSchema } from '@fivo/protocol';
import { readVariables, runSeal } from '../src/seal-credentials';

// tools/seal-credentials: only the sealed JSON comes out, and the gateway that owns the
// sealing key can open it for exactly the organization, gateway and engine it was bound to.

const USER = 'made-up-engine-user';
const PASSWORD = 'made-up engine pass=phrase #1';
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-seal-test-'));
const file = path.join(dir, 'made-up-engine-login.txt');
fs.writeFileSync(
  file,
  `# made-up login\nexport MIRTH_USERNAME=${USER}\nMIRTH_PASSWORD="${PASSWORD}"\nOTHER_USER='x'\n`,
);
const keys = generateKeyPairSync('x25519');
const publicKey = keys.publicKey.export({ format: 'jwk' }).x ?? '';
const privateKey = fromBase64Url(keys.privateKey.export({ format: 'jwk' }).d ?? '');
const ids = ['--org', 'org-1', '--gateway', 'gw-1', '--engine', 'eng-1'];

async function run(args: string[]): Promise<{ code: number; out: string[]; err: string[] }> {
  const out: string[] = [];
  const err: string[] = [];
  const code = await runSeal(args, { out: (t) => out.push(t), err: (t) => err.push(t) });
  return { code, out, err };
}

afterAll(() => fs.rmSync(dir, { recursive: true, force: true }));

describe('seal-credentials', () => {
  it('writes only the sealed JSON, which the gateway opens for the bound ids only', async () => {
    const result = await run(['--env-file', file, '--sealing-key', publicKey, ...ids]);
    expect(result.code).toBe(0);
    expect(result.err).toEqual([]);
    expect(result.out).toHaveLength(1);
    const text = result.out[0] ?? '';
    expect(text).not.toContain(USER);
    expect(text).not.toContain(PASSWORD);
    const sealed = sealedSchema.parse(JSON.parse(text));
    expect(Object.keys(sealed).sort()).toEqual(['ct', 'enc']);

    const binding = { orgId: 'org-1', gatewayId: 'gw-1', engineId: 'eng-1' };
    expect(await openCredentials(privateKey, binding, sealed)).toEqual({
      username: USER,
      password: PASSWORD,
    });
    await expect(
      openCredentials(privateKey, { ...binding, engineId: 'eng-2' }, sealed),
    ).rejects.toThrow();
    await expect(
      openCredentials(privateKey, { ...binding, orgId: 'org-2' }, sealed),
    ).rejects.toThrow();
  });

  it('other variable names can be given; a missing one is named, never shown', async () => {
    const custom = await run([
      '--env-file',
      file,
      '--sealing-key',
      publicKey,
      ...ids,
      '--user-var',
      'OTHER_USER',
      '--password-var',
      'MIRTH_PASSWORD',
    ]);
    expect(custom.code).toBe(0);
    const failures = [
      ['--env-file', file, '--sealing-key', publicKey, ...ids, '--password-var', 'NOT_THERE'],
      ['--env-file', path.join(dir, 'no-such-file'), '--sealing-key', publicKey, ...ids],
      ['--env-file', file, '--sealing-key', 'too-short', ...ids],
      ['--env-file', file, '--sealing-key', publicKey, '--org', 'org-1'],
      ['--env-file', file, '--sealing-key', publicKey, ...ids, '--org'],
    ];
    for (const args of failures) {
      const result = await run(args);
      expect(result.code).toBe(1);
      expect(result.out).toEqual([]);
      const said = result.err.join('\n');
      expect(said).not.toContain(USER);
      expect(said).not.toContain(PASSWORD);
    }
    expect((await run(failures[0] ?? [])).err).toEqual(['NOT_THERE is not set in the file']);
  });

  it('reads NAME=value lines with comments, export and quotes', () => {
    const found = readVariables(`# c\nA=1\n export B = "two words"\nC='x=y'\nnot a line\nD=\n`);
    expect(Object.fromEntries(found)).toEqual({ A: '1', B: 'two words', C: 'x=y', D: '' });
  });
});
