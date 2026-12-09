import { pathToFileURL } from 'node:url';
import { runProbe } from './probe';
import type { ProbeOptions } from './probe';

const USAGE =
  'usage: probe --phase a|b --target <https url> --fingerprint <sha256 colon hex> --server-id <uuid> --out <folder>\n' +
  'credentials come only from the environment variables MIRTH_TEST_USER and MIRTH_TEST_PASSWORD\n';

const FLAGS = ['phase', 'target', 'fingerprint', 'server-id', 'out'] as const;
type Flag = (typeof FLAGS)[number];

/** Parses the five flags. Anything else is an error: there is no flag for credentials. */
export function parseArgs(argv: readonly string[]): Record<Flag, string> {
  const values: Partial<Record<Flag, string>> = {};
  const args = argv.filter((arg) => arg !== '--');
  for (let i = 0; i < args.length; i += 2) {
    const flag = args[i] ?? '';
    const value = args[i + 1];
    const name = flag.startsWith('--') ? flag.slice(2) : '';
    if (!(FLAGS as readonly string[]).includes(name)) {
      // The argument itself is not echoed: it could be a credential typed by mistake.
      throw new Error(`unknown argument at position ${i + 1}`);
    }
    if (value === undefined || value.startsWith('--')) throw new Error(`--${name} needs a value`);
    if (values[name as Flag] !== undefined) throw new Error(`--${name} given twice`);
    values[name as Flag] = value;
  }
  for (const flag of FLAGS) {
    if (values[flag] === undefined) throw new Error(`--${flag} is required`);
  }
  return values as Record<Flag, string>;
}

export function optionsFrom(
  argv: readonly string[],
  env: Readonly<Record<string, string | undefined>>,
): ProbeOptions {
  const args = parseArgs(argv);
  if (args.phase !== 'a' && args.phase !== 'b') throw new Error('--phase must be a or b');
  const user = env.MIRTH_TEST_USER ?? '';
  const password = env.MIRTH_TEST_PASSWORD ?? '';
  if (user === '' || password === '') {
    throw new Error('MIRTH_TEST_USER and MIRTH_TEST_PASSWORD must both be set in the environment');
  }
  return {
    phase: args.phase,
    target: args.target,
    fingerprint: args.fingerprint,
    serverId: args['server-id'],
    outDir: args.out,
    user,
    password,
  };
}

/** Last line of defence: no credential value leaves through an error message. */
export function redact(text: string, secrets: readonly string[]): string {
  let out = text;
  for (const secret of secrets) {
    if (secret !== '') out = out.split(secret).join('<redacted>');
  }
  return out;
}

export async function main(
  argv: readonly string[],
  env: Readonly<Record<string, string | undefined>>,
  write: (text: string) => void,
): Promise<number> {
  const secrets = [env.MIRTH_TEST_USER ?? '', env.MIRTH_TEST_PASSWORD ?? ''];
  try {
    const options = optionsFrom(argv, env);
    const result = await runProbe(options);
    for (const call of result.calls) {
      write(`${call.name}  ${call.method} ${call.path}  ${call.status}\n`);
    }
    write(`probe phase ${options.phase} completed: ${result.calls.length} calls, see summary.md\n`);
    return 0;
  } catch (error) {
    const message = error instanceof Error ? error.message : 'unknown error';
    write(`probe failed: ${redact(message, secrets)}\n${USAGE}`);
    return 1;
  }
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exitCode = await main(process.argv.slice(2), process.env, (text) =>
    process.stdout.write(text),
  );
}
