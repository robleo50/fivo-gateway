/**
 * The second look (M30 L6b): asks a small local model whether lists of words look like personal
 * data. It may block a list and never clears one: `blocked: false` means "nothing found" and
 * nothing more. The model runs in a process of its own, started for one call and ended after it.
 *
 * The process gets the words and the folder of the model's files. It gets no login, no address,
 * no config, and an environment that is empty but for what Node needs.
 */
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';
import sea from 'node:sea';
import { LIMITS, PROCESS_COMMAND, answerSchema, requestSchema } from './contract';
import type { ListVerdict, ProcessError } from './contract';
import { filesPresent } from './files';
import { isBlocked } from './reader';

export type { ListVerdict } from './contract';

export type SecondLookFailure =
  | ProcessError
  /** More lists, words or characters than allowed, or a list without a word. */
  | 'over_limit'
  /** Another second look is running: one at a time, for the memory it takes. */
  | 'busy'
  | 'timeout'
  /** Anything but one well-formed answer that fits the lists. */
  | 'bad_answer';

export type SecondLookResult =
  | { outcome: 'read'; lists: ListVerdict[] }
  | { outcome: 'not_available' }
  | { outcome: 'failed'; code: SecondLookFailure };

export interface SecondLookOptions {
  /** The folder of the model's files: `secondLookFolder(state.dir)`. */
  folder: string;
  /** Shorter than the limit, never longer. */
  timeoutMs?: number;
  /** Tests and the trial only: another program (and its first arguments) than the gateway. */
  program?: string[];
}

/** One argument inside NODE_OPTIONS, which splits at spaces and reads `\` as an escape. */
function quoted(text: string): string {
  return `"${text.replace(/[\\"]/g, '\\$&')}"`;
}

/** The gateway itself: the single executable, or Node with the script it runs. */
function ownProgram(): string[] {
  return sea.isSea() ? [process.execPath] : [process.execPath, path.resolve(process.argv[1] ?? '')];
}

/** What the process is started with: Node's limits, and no variable of the gateway's own. */
export function processEnvironment(readable: string[]): Record<string, string> {
  const options = [
    // Without --allow-net, --allow-child-process, --allow-addons and --allow-fs-write.
    '--permission',
    // The runtime's second thread; a thread is under the same limits.
    '--allow-worker',
    ...readable.map((file) => `--allow-fs-read=${quoted(file)}`),
    `--max-old-space-size=${LIMITS.heapMegabytes}`,
  ];
  return {
    // Not arguments: the single executable takes Node's options only from here.
    NODE_OPTIONS: options.join(' '),
    ...(process.platform === 'win32' && process.env.SystemRoot !== undefined
      ? { SystemRoot: process.env.SystemRoot }
      : {}),
  };
}

let running = false;

/**
 * Per list, whether the model blocks it and how many of its words it marked; or that the model is
 * not installed; or that the look failed. Never throws, and never turns a failure into a pass.
 */
export async function secondLook(
  lists: string[][],
  options: SecondLookOptions,
): Promise<SecondLookResult> {
  if (!filesPresent(options.folder)) return { outcome: 'not_available' };
  const request = requestSchema.safeParse({ v: 1, lists });
  if (!request.success) return { outcome: 'failed', code: 'over_limit' };
  if (running) return { outcome: 'failed', code: 'busy' };
  running = true;
  try {
    const answer = await ask(JSON.stringify(request.data), options);
    if (typeof answer === 'string') return { outcome: 'failed', code: answer };
    return judge(answer.text, answer.code, lists);
  } catch {
    return { outcome: 'failed', code: 'crashed' };
  } finally {
    running = false;
  }
}

function judge(text: string, code: number | null, lists: string[][]): SecondLookResult {
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    return { outcome: 'failed', code: text === '' ? 'crashed' : 'bad_answer' };
  }
  const answer = answerSchema.safeParse(json);
  if (!answer.success) return { outcome: 'failed', code: 'bad_answer' };
  if ('error' in answer.data) return { outcome: 'failed', code: answer.data.error };
  if (code !== 0) return { outcome: 'failed', code: 'crashed' };
  const verdicts = answer.data.lists;
  const fits =
    verdicts.length === lists.length &&
    verdicts.every((verdict, at) => {
      const words = lists[at]?.length ?? 0;
      return verdict.marked <= words && verdict.blocked === isBlocked(words, verdict.marked);
    });
  return fits ? { outcome: 'read', lists: verdicts } : { outcome: 'failed', code: 'bad_answer' };
}

function ask(
  request: string,
  options: SecondLookOptions,
): Promise<SecondLookFailure | { text: string; code: number | null }> {
  const [executable = process.execPath, ...first] = options.program ?? ownProgram();
  const folder = path.resolve(options.folder);
  return new Promise((resolve) => {
    const child = spawn(executable, [...first, PROCESS_COMMAND, folder], {
      cwd: folder,
      env: processEnvironment([...first, folder]),
      // Its error output is thrown away: a crash report could quote what it was reading.
      stdio: ['pipe', 'pipe', 'ignore'],
      windowsHide: true,
    });
    const kill = (): void => void child.kill('SIGKILL');
    // A gateway that ends takes the process along.
    process.once('exit', kill);
    let failure: SecondLookFailure | undefined;
    const timer = setTimeout(
      () => {
        failure = 'timeout';
        kill();
      },
      Math.min(options.timeoutMs ?? LIMITS.runMs, LIMITS.runMs),
    );
    const chunks: Buffer[] = [];
    let bytes = 0;
    child.stdout.on('data', (chunk: Buffer) => {
      bytes += chunk.length;
      if (bytes > LIMITS.answerBytes) {
        failure ??= 'bad_answer';
        kill();
      } else chunks.push(chunk);
    });
    const finish = (result: SecondLookFailure | { text: string; code: number | null }): void => {
      clearTimeout(timer);
      process.removeListener('exit', kill);
      resolve(result);
    };
    child.once('error', () => finish('crashed'));
    child.once('close', (code) =>
      finish(failure ?? { text: Buffer.concat(chunks).toString('utf8'), code }),
    );
    // A process that ended before it read everything: its end is reported above.
    child.stdin.on('error', () => undefined);
    child.stdin.end(request);
    try {
      // The engine and the gateway on this machine go first.
      if (child.pid !== undefined)
        os.setPriority(child.pid, os.constants.priority.PRIORITY_BELOW_NORMAL);
    } catch {
      // Not allowed here: it runs at the normal priority.
    }
    if (process.platform === 'linux' && child.pid !== undefined) {
      try {
        // When the machine runs out of memory the kernel ends this process first: never the
        // engine beside it. A look that is ended is `failed`.
        fs.writeFileSync(`/proc/${child.pid}/oom_score_adj`, '1000');
      } catch {
        // It ended already, or /proc is closed: the kernel chooses by size, as always.
      }
    }
  });
}
