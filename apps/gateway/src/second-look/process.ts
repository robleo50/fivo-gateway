/**
 * The process of the second look (M30 L6b): lists of words on standard input, one JSON answer on
 * standard output, then it ends. `second-look.ts` starts it with Node's permission model on: no
 * network, no other program, no writing, and reading only the program and the model's folder. It
 * checks that by itself first and refuses to read a word without those limits.
 *
 * Words are data. They are never printed, logged or put into an error; every failure is one
 * fixed word.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { LIMITS, requestSchema } from './contract';
import type { ListVerdict, ProcessAnswer, ProcessError } from './contract';
import { MODEL_FILE, PINNED_FILES, TOKENIZER_FILE, digestOf } from './files';
import type { PinnedFile } from './files';
import { THRESHOLD, isBlocked, scoreWord } from './reader';
import type { ModelInput, RunModel } from './reader';
import { loadRuntime } from './runtime';
import type { Runtime } from './runtime';
import { Tokenizer } from './tokenizer';

class Refusal extends Error {
  constructor(readonly code: ProcessError) {
    super(code);
  }
}

interface Permission {
  has(scope: string, reference?: string): boolean;
}

/** True when Node itself refuses this process the network, other programs and writing. */
export function isLimited(
  permission = (process as unknown as { permission?: Permission }).permission,
): boolean {
  // An older Node has the model without the network part: `net` is then not a scope it knows,
  // and it would answer "no" for a network it does not guard.
  const major = Number(process.versions.node.split('.')[0]);
  return (
    permission !== undefined &&
    major >= 25 &&
    !permission.has('net') &&
    !permission.has('child') &&
    !permission.has('fs.write')
  );
}

async function readInput(): Promise<string> {
  const chunks: Buffer[] = [];
  let bytes = 0;
  for await (const chunk of process.stdin as AsyncIterable<Buffer>) {
    bytes += chunk.length;
    if (bytes > LIMITS.requestBytes) throw new Refusal('bad_request');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

/** Reads a file and checks the very bytes that are used, so none can change in between. */
function readPinned(folder: string, pins: readonly PinnedFile[], name: string): Buffer {
  const pin = pins.find((file) => file.name === name);
  if (pin === undefined) throw new Refusal('files_changed');
  const file = path.join(folder, name);
  // The size first: a file that grew is not read into memory.
  if (fs.statSync(file).size !== pin.bytes) throw new Refusal('files_changed');
  const bytes = fs.readFileSync(file);
  if (digestOf(bytes) !== pin.sha256) throw new Refusal('files_changed');
  return bytes;
}

async function openModel(ort: Runtime, model: Buffer): Promise<RunModel> {
  ort.env.wasm.numThreads = Math.min(2, os.availableParallelism());
  ort.env.logLevel = 'fatal';
  const session = await ort.InferenceSession.create(model, { executionProviders: ['wasm'] });
  const whole = (values: number[], dims: number[]) =>
    new ort.Tensor('int64', BigInt64Array.from(values, BigInt), dims);
  return async (input: ModelInput) => {
    const length = input.input_ids.length;
    const result = await session.run({
      input_ids: whole(input.input_ids, [1, length]),
      attention_mask: whole(new Array<number>(length).fill(1), [1, length]),
      words_mask: whole(input.words_mask, [1, length]),
      text_lengths: whole([input.text_length], [1, 1]),
      span_idx: whole(input.span_idx, [1, input.spans, 2]),
      span_mask: new ort.Tensor('bool', Uint8Array.from(input.span_mask), [1, input.spans]),
    });
    const logits = result.logits;
    if (logits === undefined || !(logits.data instanceof Float32Array)) {
      throw new Error('the model gave no scores');
    }
    return logits.data;
  };
}

async function read(folder: string, pins: readonly PinnedFile[]): Promise<ListVerdict[]> {
  const ends = Date.now() + LIMITS.runMs;
  if (!isLimited()) throw new Refusal('not_limited');
  const text = await readInput();
  let lists: string[][];
  try {
    lists = requestSchema.parse(JSON.parse(text)).lists;
  } catch {
    // The parser's own message quotes the input: it goes nowhere.
    throw new Refusal('bad_request');
  }
  const tokenizer = new Tokenizer(readPinned(folder, pins, TOKENIZER_FILE).toString('utf8'));
  const run = await openModel(loadRuntime(), readPinned(folder, pins, MODEL_FILE));
  const seen = new Map<string, boolean>();
  const verdicts: ListVerdict[] = [];
  for (const words of lists) {
    let marked = 0;
    for (const word of words) {
      let mark = seen.get(word);
      if (mark === undefined) {
        // The gateway ends a slow process. This is for one whose gateway is gone.
        if (Date.now() > ends) throw new Refusal('crashed');
        mark = (await scoreWord(tokenizer, run, word)) >= THRESHOLD;
        seen.set(word, mark);
      }
      if (mark) marked++;
    }
    verdicts.push({ blocked: isBlocked(words.length, marked), marked });
  }
  return verdicts;
}

/** The whole life of the process. Returns its exit code. */
export async function runProcess(
  folder: string | undefined,
  pins: readonly PinnedFile[] = PINNED_FILES,
): Promise<number> {
  // The runtime prints with console: nothing but the answer may reach standard output.
  const silent = (): void => undefined;
  Object.assign(console, { log: silent, info: silent, warn: silent, error: silent, debug: silent });
  let answer: ProcessAnswer;
  try {
    if (folder === undefined) throw new Refusal('bad_request');
    answer = { v: 1, lists: await read(folder, pins) };
  } catch (error) {
    answer = { v: 1, error: error instanceof Refusal ? error.code : 'crashed' };
  }
  await new Promise<void>((resolve) => {
    process.stdout.write(JSON.stringify(answer), () => resolve());
  });
  return 'error' in answer ? 1 : 0;
}
