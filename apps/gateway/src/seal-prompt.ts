/**
 * `fivo-gateway seal-credentials --engine <engine id>` (M8): the customer seals the engine
 * login on the gateway host, so nobody else ever sees it.
 *
 * The user name and password are typed at a prompt on the terminal and nowhere else: no
 * flag, no environment variable, no file, no pipe. Neither is echoed. The organization id,
 * the gateway id and the sealing key come from this gateway's own state folder, so the
 * sealed JSON opens only on this gateway, for the engine named. Only the sealed JSON goes to
 * standard output; prompts and messages go to standard error. What was typed is never
 * printed, logged or put in an error: every message here is a fixed text.
 */
import { createPrivateKey, createPublicKey } from 'node:crypto';
import { StringDecoder } from 'node:string_decoder';
import { configBodySchema, fromBase64Url, sealCredentials } from '@fivo/protocol';
import { FILES } from './state';
import type { StateDir } from './state';

/** The part of `process.stdin` the prompt uses. A test gives a fake one. */
export interface TerminalInput {
  isTTY?: boolean;
  setRawMode?: (mode: boolean) => unknown;
  on(event: 'data', listener: (chunk: Buffer | string) => void): unknown;
  off(event: 'data', listener: (chunk: Buffer | string) => void): unknown;
  /** The end of a pipe. Only `enroll` reading a piped code uses these two. */
  once?(event: 'end' | 'error', listener: () => void): unknown;
  removeListener?(event: 'end' | 'error', listener: () => void): unknown;
  resume(): unknown;
  pause(): unknown;
}

export interface SealPromptIo {
  /** Standard output: the sealed JSON, one line, and nothing else. */
  out: (line: string) => void;
  /** Standard error: prompts and messages. */
  err: (text: string) => void;
  stdin: TerminalInput;
}

export const SEAL_PROMPT_USAGE = 'usage: fivo-gateway seal-credentials --engine <engine id>';

const ID = /^[A-Za-z0-9._:-]{1,128}$/;
/** A login longer than this was not typed by a person. */
const MAX_INPUT = 1024;

export class Refusal extends Error {}

/**
 * Reads lines typed on a terminal in raw mode, so nothing is echoed. Enter ends a line;
 * backspace removes a character; Ctrl-C and Ctrl-D cancel. What arrives after a line's end
 * is kept for the next line, so a pasted "user, Enter, password, Enter" works too.
 */
export class HiddenReader {
  readonly #input: TerminalInput;
  readonly #decoder = new StringDecoder('utf8');
  #pending: string[] = [];
  #afterReturn = false;
  #escape: 'none' | 'started' | 'sequence' = 'none';
  #wake: (() => void) | undefined;
  readonly #listener = (chunk: Buffer | string): void => {
    const text = typeof chunk === 'string' ? chunk : this.#decoder.write(chunk);
    this.#pending.push(...text);
    this.#wake?.();
  };

  constructor(input: TerminalInput) {
    this.#input = input;
    input.setRawMode?.(true);
    input.on('data', this.#listener);
    input.resume();
  }

  close(): void {
    this.#input.off('data', this.#listener);
    this.#input.setRawMode?.(false);
    this.#input.pause();
    this.#pending = [];
  }

  async line(): Promise<string> {
    const typed: string[] = [];
    for (;;) {
      const character = this.#pending.shift();
      if (character === undefined) {
        await new Promise<void>((resolve) => (this.#wake = resolve));
        this.#wake = undefined;
        continue;
      }
      // Arrow keys and the like arrive as escape sequences: not part of a login.
      if (this.#escape === 'started') {
        this.#escape = character === '[' || character === 'O' ? 'sequence' : 'none';
        continue;
      }
      if (this.#escape === 'sequence') {
        if (character >= '@' && character <= '~') this.#escape = 'none';
        continue;
      }
      const afterReturn = this.#afterReturn;
      this.#afterReturn = false;
      if (character === '\n' && afterReturn) continue;
      if (character === '\r' || character === '\n') {
        this.#afterReturn = character === '\r';
        return typed.join('');
      }
      if (character === '\u0003' || character === '\u0004') throw new Refusal('cancelled');
      if (character === '\u001b') this.#escape = 'started';
      else if (character === '\u007f' || character === '\b') typed.pop();
      else if (character >= ' ') {
        if (typed.length >= MAX_INPUT) throw new Refusal('the input is too long');
        typed.push(character);
      }
    }
  }
}

/** This gateway's sealing public key, derived from the private key that will open the blob. */
function sealingPublicKey(state: StateDir): string | undefined {
  const pem = state.read(FILES.sealingKey);
  if (pem === undefined) return undefined;
  try {
    const key = createPublicKey(createPrivateKey(pem)).export({ format: 'jwk' }).x;
    return typeof key === 'string' && /^[A-Za-z0-9_-]{43}$/.test(key) ? key : undefined;
  } catch {
    return undefined;
  }
}

/** Runs the command and returns the exit code: 0 sealed, 2 refused, 1 failed. */
export async function runSealPrompt(
  args: string[],
  state: StateDir,
  io: SealPromptIo,
): Promise<number> {
  const say = (text: string): void => io.err(`${text}\n`);
  if (args.length !== 2 || args[0] !== '--engine' || !ID.test(args[1] ?? '')) {
    // Anything else on the command line is refused, so a login is never given as an argument.
    say(SEAL_PROMPT_USAGE);
    say('The user name and password are asked for at a prompt; they are never arguments.');
    return 2;
  }
  const engineId = args[1] ?? '';
  const identity = state.identity();
  const publicKey = sealingPublicKey(state);
  if (
    identity === undefined ||
    publicKey === undefined ||
    typeof identity.org_id !== 'string' ||
    typeof identity.gateway_id !== 'string' ||
    !ID.test(identity.org_id) ||
    !ID.test(identity.gateway_id)
  ) {
    say(`this gateway is not enrolled: no enrollment can be read in ${state.dir}`);
    say('Enroll it first (`fivo-gateway enroll --url <fivo>`). On Windows the state');
    say('folder is readable by SYSTEM and Administrators only: use an elevated prompt.');
    return 2;
  }
  if (identity.sealing_public_key !== undefined && identity.sealing_public_key !== publicKey) {
    say('the sealing key in the state folder is not the one this gateway enrolled with');
    return 1;
  }
  if (io.stdin.isTTY !== true || typeof io.stdin.setRawMode !== 'function') {
    say('standard input is not a terminal: the login is typed at a prompt, never piped in.');
    say('In a container, run it with a terminal: `docker exec -it <container> ...`.');
    return 2;
  }
  // A typing mistake in the engine id seals a login nothing can open: say so, and go on.
  const stored = configBodySchema.safeParse(state.readJson<{ body?: unknown }>(FILES.config)?.body);
  if (stored.success && !stored.data.engines.some((engine) => engine.engine_id === engineId)) {
    say(`note: engine ${engineId} is not in this gateway's stored configuration (yet).`);
    say('Check the id against the Engines tab; the sealed login opens for that id only.');
  }
  // M23: where the engine's address is known (it is in the stored configuration), it goes
  // inside the sealed login, and the gateway sends the login to no other address. Where it
  // is not known the login is sealed without one, as before.
  const baseUrl = stored.success
    ? stored.data.engines.find((engine) => engine.engine_id === engineId)?.base_url
    : undefined;

  let username: string;
  let password: string;
  const reader = new HiddenReader(io.stdin);
  try {
    say(`Sealing the login of engine ${engineId} to gateway ${identity.gateway_id}.`);
    say('Nothing you type is shown.');
    io.err('Engine user name: ');
    username = await reader.line();
    io.err('\nEngine password: ');
    password = await reader.line();
    io.err('\n');
  } catch (error) {
    io.err('\n');
    say(error instanceof Refusal ? error.message : 'the login could not be read');
    return 2;
  } finally {
    reader.close();
  }
  if (username === '' || password === '') {
    say(`the ${username === '' ? 'user name' : 'password'} is empty: nothing was sealed`);
    return 2;
  }
  try {
    const sealed = await sealCredentials(
      fromBase64Url(publicKey),
      { orgId: identity.org_id, gatewayId: identity.gateway_id, engineId },
      { username, password, ...(baseUrl === undefined ? {} : { baseUrl }) },
    );
    io.out(JSON.stringify({ enc: sealed.enc, ct: sealed.ct }));
  } catch {
    // A fixed text: an error from underneath is never shown, whatever it holds.
    say('the login could not be sealed');
    return 1;
  }
  say('Sealed. The line above is safe to send: it opens only on this gateway, for this engine.');
  if (baseUrl !== undefined) {
    say("It is sealed for the engine's address in this gateway's configuration as well.");
  }
  return 0;
}
