/**
 * Where `fivo-gateway enroll` gets the one-time code when it is not on the command line:
 * standard input. On a console it is asked for with the input hidden; when standard input is
 * piped (the installers do this) one line is read. The code is never echoed, logged or put
 * in an error: every message here is a fixed text.
 */
import { StringDecoder } from 'node:string_decoder';
import { HiddenReader, Refusal } from './seal-prompt';
import type { TerminalInput } from './seal-prompt';

/** A one-time code longer than this is not one of ours. */
export const MAX_CODE = 512;

export class CodeRefusal extends Error {}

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
      if ((end === -1 ? text.length : end) > MAX_CODE + 2) {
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
  // A byte order mark or spaces around a pasted code are not part of it.
  if (code.charCodeAt(0) === 0xfeff) code = code.slice(1);
  code = code.trim();
  if (code === '') throw new CodeRefusal('no enrollment code was given: nothing was sent');
  if (code.length > MAX_CODE || /[^\x21-\x7e]/.test(code)) {
    throw new CodeRefusal('that is not an enrollment code: nothing was sent');
  }
  return code;
}
