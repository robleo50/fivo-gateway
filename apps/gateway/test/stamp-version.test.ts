import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { VERSION } from '../src/cli';

const here = path.dirname(fileURLToPath(import.meta.url));
const script = path.join(here, '..', 'release', 'stamp-version.mjs');
const cli = path.join(here, '..', 'src', 'cli.ts');

/** Runs the script on a copy of cli.ts; returns the exit code and the copy's text. */
function stamp(tag: string, text = fs.readFileSync(cli, 'utf8')): { code: number; text: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'stamp-'));
  const file = path.join(dir, 'cli.ts');
  fs.writeFileSync(file, text);
  let code = 0;
  try {
    execFileSync(process.execPath, [script, tag, file], { stdio: 'pipe' });
  } catch (error) {
    code = (error as { status?: number }).status ?? 1;
  }
  const result = fs.readFileSync(file, 'utf8');
  fs.rmSync(dir, { recursive: true, force: true });
  return { code, text: result };
}

describe('release/stamp-version.mjs', () => {
  it('the source keeps a plain x.y.z version', () => {
    expect(VERSION).toMatch(/^\d+\.\d+\.\d+$/);
  });

  it('writes the tag into the VERSION line and nowhere else', () => {
    const before = fs.readFileSync(cli, 'utf8');
    const { code, text } = stamp('gateway-v7.8.9', before);
    expect(code).toBe(0);
    expect(text).toContain("export const VERSION = '7.8.9';");
    expect(text.replace("'7.8.9';", `'${VERSION}';`)).toBe(before);
  });

  it('refuses a tag that is not gateway-vX.Y.Z, and changes nothing', () => {
    for (const tag of ['v1.2.3', 'gateway-v1.2', "gateway-v1.2.3'; evil", '']) {
      const before = fs.readFileSync(cli, 'utf8');
      const { code, text } = stamp(tag, before);
      expect(code).toBe(1);
      expect(text).toBe(before);
    }
  });

  it('refuses a file without exactly one VERSION line', () => {
    expect(stamp('gateway-v1.0.0', 'export const OTHER = 1;\n').code).toBe(1);
    const twice = "export const VERSION = '1.0.0';\nexport const VERSION = '1.0.0';\n";
    expect(stamp('gateway-v2.0.0', twice)).toEqual({ code: 1, text: twice });
  });
});
