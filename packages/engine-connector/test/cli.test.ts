import { describe, expect, it } from 'vitest';
import { main, optionsFrom, parseArgs, redact } from '../src/cli';

const ARGS = [
  '--phase',
  'a',
  '--target',
  'https://127.0.0.1:8443',
  '--fingerprint',
  'AA',
  '--server-id',
  'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
  '--out',
  'made-up-folder',
];
const ENV = { MIRTH_TEST_USER: 'made-up-user', MIRTH_TEST_PASSWORD: 'made-up-password' };

describe('probe CLI', () => {
  it('reads the five flags, also behind a bare --', () => {
    expect(parseArgs(['--', ...ARGS])).toEqual({
      phase: 'a',
      target: 'https://127.0.0.1:8443',
      fingerprint: 'AA',
      'server-id': 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
      out: 'made-up-folder',
    });
  });

  it('takes credentials from the environment only', () => {
    const options = optionsFrom(ARGS, ENV);
    expect(options.user).toBe('made-up-user');
    expect(options.password).toBe('made-up-password');
    expect(() => optionsFrom(ARGS, {})).toThrow(/MIRTH_TEST_USER and MIRTH_TEST_PASSWORD/);
    expect(() => optionsFrom(ARGS, { MIRTH_TEST_USER: 'made-up-user' })).toThrow(
      /must both be set/,
    );
  });

  it('has no flag for credentials and does not echo a refused argument', async () => {
    for (const extra of [
      ['--user', 'typed-user'],
      ['--password', 'typed-password'],
      ['typed-password'],
    ]) {
      const printed: string[] = [];
      const code = await main([...ARGS, ...extra], ENV, (text) => printed.push(text));
      expect(code).toBe(1);
      expect(printed.join('')).toMatch(/unknown argument/);
      expect(printed.join('')).not.toMatch(/typed-/);
    }
  });

  it('requires every flag and a valid phase', () => {
    expect(() => parseArgs(ARGS.slice(2))).toThrow(/--phase is required/);
    expect(() => parseArgs([...ARGS, '--phase', 'b'])).toThrow(/given twice/);
    expect(() => optionsFrom(['--phase', 'c', ...ARGS.slice(2)], ENV)).toThrow(/a or b/);
  });

  it('redacts credential values from any text', () => {
    expect(
      redact('x made-up-password y made-up-user', ['made-up-user', 'made-up-password', '']),
    ).toBe('x <redacted> y <redacted>');
  });
});
