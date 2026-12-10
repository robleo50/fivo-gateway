/**
 * Where `fivo-gateway enroll` gets the one-time code when it is not on the command line:
 * standard input. On a console it is asked for with the input hidden; when standard input is
 * piped (the installers do this) one line is read. A pasted `fivo-gateway enroll <code>` is
 * read as its code. The code is never echoed, logged or put in an error: every message here
 * is a fixed text.
 */
import { StringDecoder } from 'node:string_decoder';
import { HiddenReader, Refusal } from './seal-prompt';
import type { TerminalInput } from './seal-prompt';

/** A one-time code longer than this is not one of ours. */
export const MAX_CODE = 512;

/** A piped line may also carry the pasted words in front of the code, and a line end. */
const MAX_LINE = MAX_CODE + 64;

/**
 * The Gateways screen used to show the code as `fivo-gateway enroll <code>`, and people
 * paste that whole line at the prompt. Those words, in any case and followed by white
 * space (or by nothing), are not part of the code.
 */
const PASTED_COMMAND = /^fivo-gateway\s+enroll(?:\s+|$)/i;

export class CodeRefusal extends Error {}

/**
 * The code in one line that was typed, pasted or piped: without a byte order mark, without
 * the spaces around it, and without a pasted `fivo-gateway enroll` in front of it.
 */
export function codeOf(line: string): string {
  let code = line.charCodeAt(0) === 0xfeff ? line.slice(1) : line;
  code = code.trim();
  return code.replace(PASTED_COMMAND, '').trim();
}

/** One line from a pipe. Reading stops at the first line end; the rest is left alone. */
function pipedLine(input: TerminalInput): Promise<string> {
  return new Promise((resolve, reject) => {
    const decoder = new StringDecoder('utf8');
    let text = '';
    const finish = (error?: Error): void => {
      input.off('data', onData);
      input.removeListener?.('end', onEnd);
      input.removeListener?.('error', onEnd);
      input.pause();
      if (error) reject(error);
      else resolve(text.split(/\r?\n/, 1)[0] ?? '');
    };
    const onData = (chunk: Buffer | string): void => {
      text += typeof chunk === 'string' ? chunk : decoder.write(chunk);
      const end = text.indexOf('\n');
      if ((end === -1 ? text.length : end) > MAX_LINE) {
        finish(new CodeRefusal('the enrollment code is too long: nothing was sent'));
      } else if (end !== -1) finish();
    };
    const onEnd = (): void => finish();
    input.on('data', onData);
    input.once?.('end', onEnd);
    input.once?.('error', onEnd);
    input.resume();
  });
}

/** Reads the one-time code from standard input. Throws a `CodeRefusal` with a fixed text. */
export async function readEnrollmentCode(
  input: TerminalInput,
  err: (text: string) => void,
): Promise<string> {
  let code: string;
  if (input.isTTY === true && typeof input.setRawMode === 'function') {
    const reader = new HiddenReader(input);
    try {
      err('One-time enrollment code (nothing you type or paste is shown): ');
      code = await reader.line();
    } catch (error) {
      throw new CodeRefusal(
        error instanceof Refusal && error.message === 'cancelled'
          ? 'cancelled'
          : 'the enrollment code could not be read',
      );
    } finally {
      reader.close();
      err('\n');
    }
  } else {
    code = await pipedLine(input);
  }
  // A byte order mark, spaces around a pasted code, or the pasted command are not part of it.
  code = codeOf(code);
  if (code === '') throw new CodeRefusal('no enrollment code was given: nothing was sent');
  if (code.length > MAX_CODE || /[^\x21-\x7e]/.test(code)) {
    throw new CodeRefusal('that is not an enrollment code: nothing was sent');
  }
  return code;
}
