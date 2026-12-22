/**
 * Seals an engine's login to a gateway's sealing key, on the PC of whoever holds the login.
 * It is the stand-in for the web screen (M6): the login is read from a local file, sealed
 * with HPKE bound to the organization, gateway and engine, and only the sealed JSON is
 * written out. The user name and password are never printed, logged or put in an error.
 *
 * M23: this tool is not told the engine's address, so the login it seals carries none; the
 * gateway accepts such a login as before (`fivo-gateway seal-credentials` and the web form
 * seal the address in).
 *
 * Run it through tools/seal-credentials (see apps/gateway/README.md).
 */
import fs from 'node:fs';
import { fromBase64Url, sealCredentials } from '@fivo/protocol';
import type { Sealed } from '@fivo/protocol';

export interface SealArguments {
  envFile: string;
  sealingKey: string;
  orgId: string;
  gatewayId: string;
  engineId: string;
  userVar: string;
  passwordVar: string;
}

export const SEAL_USAGE = `usage: seal-credentials --env-file <path> --sealing-key <base64url> --org <org id>
                        --gateway <gateway id> --engine <engine id>
                        [--user-var MIRTH_USERNAME] [--password-var MIRTH_PASSWORD]

Reads the engine user name and password from the two variables in the file, seals them to
the gateway's sealing public key, and writes only the sealed JSON to standard output.`;

export class SealUsageError extends Error {}

const ID = /^[A-Za-z0-9._:-]{1,128}$/;

export function parseSealArguments(args: string[]): SealArguments {
  const flags = new Map<string, string>();
  for (let index = 0; index < args.length; index += 2) {
    const name = args[index] ?? '';
    const value = args[index + 1];
    if (!name.startsWith('--') || value === undefined) throw new SealUsageError(SEAL_USAGE);
    flags.set(name.slice(2), value);
  }
  const need = (name: string): string => {
    const value = flags.get(name);
    if (value === undefined || value === '') throw new SealUsageError(`--${name} is required`);
    return value;
  };
  const parsed: SealArguments = {
    envFile: need('env-file'),
    sealingKey: need('sealing-key'),
    orgId: need('org'),
    gatewayId: need('gateway'),
    engineId: need('engine'),
    userVar: flags.get('user-var') ?? 'MIRTH_USERNAME',
    passwordVar: flags.get('password-var') ?? 'MIRTH_PASSWORD',
  };
  for (const [name, value] of [
    ['org', parsed.orgId],
    ['gateway', parsed.gatewayId],
    ['engine', parsed.engineId],
  ] as const) {
    if (!ID.test(value)) throw new SealUsageError(`--${name} is not an id`);
  }
  if (!/^[A-Za-z0-9_-]{43}$/.test(parsed.sealingKey)) {
    throw new SealUsageError('--sealing-key must be the 32-byte X25519 public key, base64url');
  }
  for (const name of [parsed.userVar, parsed.passwordVar]) {
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
      throw new SealUsageError('--user-var and --password-var must be variable names');
    }
  }
  return parsed;
}

/** `NAME=value` lines; `#` comments, `export `, and one pair of quotes are understood. */
export function readVariables(text: string): Map<string, string> {
  const found = new Map<string, string>();
  for (const line of text.split(/\r?\n/)) {
    const match = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/.exec(line);
    if (match === null) continue;
    const raw = match[2] ?? '';
    const quoted = /^(['"])(.*)\1$/.exec(raw);
    found.set(match[1] ?? '', quoted === null ? raw : (quoted[2] ?? ''));
  }
  return found;
}

export async function sealFromFile(args: SealArguments): Promise<Sealed> {
  let text: string;
  try {
    text = fs.readFileSync(args.envFile, 'utf8');
  } catch {
    throw new SealUsageError('the file given with --env-file cannot be read');
  }
  const variables = readVariables(text);
  const username = variables.get(args.userVar);
  const password = variables.get(args.passwordVar);
  // Messages name the variable, never what it holds.
  if (username === undefined || username === '') {
    throw new SealUsageError(`${args.userVar} is not set in the file`);
  }
  if (password === undefined || password === '') {
    throw new SealUsageError(`${args.passwordVar} is not set in the file`);
  }
  return sealCredentials(
    fromBase64Url(args.sealingKey),
    { orgId: args.orgId, gatewayId: args.gatewayId, engineId: args.engineId },
    { username, password },
  );
}

/** The command: sealed JSON on `out`, anything else on `err`. Returns the exit code. */
export async function runSeal(
  args: string[],
  io: { out: (text: string) => void; err: (text: string) => void },
): Promise<number> {
  try {
    const sealed = await sealFromFile(parseSealArguments(args));
    io.out(JSON.stringify(sealed));
    return 0;
  } catch (error) {
    // Only this module's own messages are shown: nothing that could echo the file.
    io.err(error instanceof SealUsageError ? error.message : 'the login could not be sealed');
    return 1;
  }
}
