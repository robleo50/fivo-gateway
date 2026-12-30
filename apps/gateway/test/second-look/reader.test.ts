import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { LABELS, bestScore, isBlocked, prepare, scoreWord } from '../../src/second-look/reader';
import { Tokenizer } from '../../src/second-look/tokenizer';

// The tokenizer and the scores of the second look (M30 L6b), against what the Python library
// gives for the same made-up words. The fixtures come from tools/second-look-trial.

const here = import.meta.dirname;
const text = fs.readFileSync(path.join(here, 'tokenizer.json'), 'utf8');
const vocabulary = (JSON.parse(text) as { model: { vocab: [string, number][] } }).model.vocab;
const reference = JSON.parse(fs.readFileSync(path.join(here, 'reference.json'), 'utf8')) as {
  words: { word: string; pieces: string[][] }[];
  labels: { label: string; pieces: string[] }[];
};
const known = new Set(vocabulary.map(([piece]) => piece));
// The library names an unknown piece by its text.
const expected = (pieces: string[]) => pieces.map((piece) => (known.has(piece) ? piece : '[UNK]'));
const tokenizer = new Tokenizer(text);
const named = (ids: number[]) => ids.map((id) => vocabulary[id]?.[0]);
const PARTS = /[\p{L}\p{N}_]+(?:[-_][\p{L}\p{N}_]+)*|\S/gu;

describe('the tokenizer', () => {
  it.each(reference.words)('cuts $word as the Python library does', ({ word, pieces }) => {
    const parts = word.match(PARTS) ?? [];
    expect(parts.map((part) => named(tokenizer.encode(part)))).toEqual(pieces.map(expected));
  });

  it('cuts the labels as the Python library does', () => {
    expect(reference.labels.map(({ label }) => label)).toEqual([...LABELS]);
    for (const { label, pieces } of reference.labels) {
      expect(named(tokenizer.encode(label))).toEqual(expected(pieces));
    }
  });

  it('never makes a marker out of text', () => {
    const markers = ['[CLS]', '[SEP]', '<<ENT>>', '<<SEP>>'].map((name) => tokenizer.marker(name));
    for (const name of ['[CLS]', '[SEP]', '<<ENT>>', '<<SEP>>', 'a<<SEP>>b']) {
      expect(tokenizer.encode(name).filter((id) => markers.includes(id))).toEqual([]);
      const ids = prepare(tokenizer, name).input_ids;
      // One start, one end, one mark per label and one before the sentence: the program's own.
      expect(ids.filter((id) => markers.includes(id))).toHaveLength(LABELS.length + 3);
    }
  });
});

describe('the score of a word', () => {
  const CELLS = 12 * LABELS.length;
  const quiet = (words: number) => new Float32Array(words * CELLS).fill(-10);

  it('counts a run that touches the word, and no other', () => {
    const input = prepare(tokenizer, 'Anderson');
    expect(input.text_length).toBe(10);
    const cell = (start: number, width: number, label = 0) =>
      (start * 12 + width) * LABELS.length + label;
    const only = (at: number) => {
      const logits = quiet(10);
      logits[at] = 5;
      return bestScore(input, logits);
    };
    expect(only(cell(8, 0))).toBeGreaterThan(0.99);
    expect(only(cell(8, 0, 6))).toBeGreaterThan(0.99);
    expect(only(cell(6, 2))).toBeGreaterThan(0.99);
    // "record field" and the full stop are not the word.
    expect(only(cell(5, 1))).toBeLessThan(0.01);
    expect(only(cell(9, 0))).toBeLessThan(0.01);
  });

  it('refuses an answer of another size or without a number: that is no "nothing found"', () => {
    const input = prepare(tokenizer, 'Anderson');
    expect(() => bestScore(input, quiet(9))).toThrow('another size');
    expect(() => bestScore(input, new Float32Array(10 * CELLS).fill(NaN))).toThrow('no score');
  });

  it('does not ask the model about a word without a visible character', async () => {
    const asked = () => Promise.reject(new Error('asked'));
    await expect(scoreWord(tokenizer, asked, ' \t')).resolves.toBe(0);
    await expect(scoreWord(tokenizer, asked, 'x')).rejects.toThrow('asked');
  });

  it('blocks a list from half of its words on', () => {
    expect([isBlocked(4, 1), isBlocked(4, 2), isBlocked(1, 0), isBlocked(1, 1)]).toEqual([
      false,
      true,
      false,
      true,
    ]);
    expect([isBlocked(3, 1), isBlocked(3, 2)]).toEqual([false, true]);
  });
});
