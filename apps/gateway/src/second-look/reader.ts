/**
 * The reader of the second look (M30 L6b): one word at a time goes into one fixed sentence, a
 * GLiNER model scores every run of words in it for each kind of personal data, and the word is
 * marked when a run that touches it reaches the threshold. A list is blocked when at least half
 * of its words are marked. Nothing here writes a word anywhere.
 */
import type { Tokenizer } from './tokenizer';

/** The kinds of personal data the model is asked about, in the words the trial used. */
export const LABELS = [
  'person name',
  'date of birth',
  'social security number',
  'street address',
  'phone number',
  'medical record number',
  'clinic or doctor name',
] as const;

export const THRESHOLD = 0.3;
/** The longest run of words the model scores (`max_width` of its config). */
const MAX_WIDTH = 12;

const BEFORE = ['The', 'value', 'of', 'this', 'patient', 'record', 'field', 'is'];
const AFTER = ['.'];
/** How GLiNER cuts a sentence into words: runs of letters and digits, else one character. */
const PARTS = /[\p{L}\p{N}_]+(?:[-_][\p{L}\p{N}_]+)*|\S/gu;

export interface ModelInput {
  /** Whole numbers, each a 64-bit integer for the model. */
  input_ids: number[];
  words_mask: number[];
  /** The number of words of the sentence, the added ones included. */
  text_length: number;
  span_idx: number[];
  span_mask: number[];
  spans: number;
}

/** Runs the model on one sentence: a score before the sigmoid per start, width and label. */
export type RunModel = (input: ModelInput) => Promise<ArrayLike<number>>;

export function prepare(tokenizer: Tokenizer, word: string): ModelInput {
  const parts = [...BEFORE, ...(word.match(PARTS) ?? []), ...AFTER];
  const input_ids = [tokenizer.marker('[CLS]')];
  const words_mask = [0];
  const push = (ids: number[], number: number): void => {
    ids.forEach((id, at) => {
      input_ids.push(id);
      words_mask.push(at === 0 ? number : 0);
    });
  };
  for (const label of LABELS) {
    push([tokenizer.marker('<<ENT>>')], 0);
    push(tokenizer.encode(label), 0);
  }
  push([tokenizer.marker('<<SEP>>')], 0);
  parts.forEach((part, at) => push(tokenizer.encode(part), at + 1));
  push([tokenizer.marker('[SEP]')], 0);

  const span_idx: number[] = [];
  const span_mask: number[] = [];
  for (let start = 0; start < parts.length; start++) {
    for (let width = 0; width < MAX_WIDTH; width++) {
      const inside = start + width < parts.length;
      span_idx.push(inside ? start : 0, inside ? start + width : 0);
      span_mask.push(inside ? 1 : 0);
    }
  }
  return {
    input_ids,
    words_mask,
    text_length: parts.length,
    span_idx,
    span_mask,
    spans: span_mask.length,
  };
}

/** The best score, 0 to 1, of any run that touches the word, for any label. */
export function bestScore(input: ModelInput, logits: ArrayLike<number>): number {
  if (logits.length !== input.text_length * MAX_WIDTH * LABELS.length) {
    throw new Error('the model gave an answer of another size');
  }
  const first = BEFORE.length;
  const last = input.text_length - AFTER.length - 1;
  let best = -Infinity;
  for (let start = 0; start <= last; start++) {
    for (let width = 0; width < MAX_WIDTH; width++) {
      const end = start + width;
      if (end < first || end >= input.text_length) continue;
      for (let label = 0; label < LABELS.length; label++) {
        const logit = logits[(start * MAX_WIDTH + width) * LABELS.length + label];
        // Not a number is a broken model, never "nothing found".
        if (logit === undefined || Number.isNaN(logit)) throw new Error('the model gave no score');
        if (logit > best) best = logit;
      }
    }
  }
  return 1 / (1 + Math.exp(-best));
}

/** Scores one word. A word without a visible character has nothing to read: 0. */
export async function scoreWord(
  tokenizer: Tokenizer,
  run: RunModel,
  word: string,
): Promise<number> {
  const input = prepare(tokenizer, word);
  if (input.text_length === BEFORE.length + AFTER.length) return 0;
  return bestScore(input, await run(input));
}

export function isBlocked(words: number, marked: number): boolean {
  return marked > 0 && marked * 2 >= words;
}
