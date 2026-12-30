/**
 * The tokenizer of the second look (M30 L6b): the part of DeBERTa v3's `tokenizer.json` that a
 * short sentence needs. A word is normalized (NFKC), gets the marker of a word start, and is cut
 * into the vocabulary pieces with the best total score (a unigram model, found by Viterbi).
 * Checked against the Python library's token ids in `test/second-look/reader.test.ts`.
 */
import { z } from 'zod';

/** The control characters the model's own normalizer drops; it reads the others as spaces. */
// eslint-disable-next-line no-control-regex
const DROPPED = /[\u0000-\u0008\u000b\u000e-\u001f\u007f\u200b-\u200f\ufeff]/gu;
const WORD_START = '\u2581';
/** The score of a character the vocabulary does not have: worse than any piece by this much. */
const UNKNOWN_PENALTY = 10;

const tokenizerFileSchema = z.object({
  added_tokens: z.array(z.object({ id: z.number().int(), content: z.string() })),
  model: z.object({
    type: z.literal('Unigram'),
    unk_id: z.number().int(),
    vocab: z.array(z.tuple([z.string(), z.number()])).min(1),
  }),
});

export class Tokenizer {
  private readonly pieces = new Map<string, number>();
  private readonly scores: number[];
  private readonly added = new Map<string, number>();
  private readonly unknown: number;
  private readonly unknownScore: number;
  private readonly longest: number;

  constructor(json: string) {
    const file = tokenizerFileSchema.parse(JSON.parse(json));
    this.unknown = file.model.unk_id;
    this.scores = file.model.vocab.map(([, score]) => score);
    let longest = 1;
    let worst = 0;
    file.model.vocab.forEach(([piece, score], id) => {
      this.pieces.set(piece, id);
      longest = Math.max(longest, [...piece].length);
      worst = Math.min(worst, score);
    });
    for (const token of file.added_tokens) {
      this.added.set(token.content, token.id);
      // A marker is only ever put in by this program. Text never becomes one.
      this.pieces.delete(token.content);
    }
    this.longest = longest;
    this.unknownScore = worst - UNKNOWN_PENALTY;
  }

  /** The id of a marker such as `[CLS]`. */
  marker(name: string): number {
    const id = this.added.get(name);
    if (id === undefined) throw new Error('the tokenizer lacks a marker');
    return id;
  }

  /** The ids of one word of a sentence. A word may hold spaces only when it is a label. */
  encode(word: string): number[] {
    const text = word.replace(DROPPED, '').normalize('NFKC').trim().replace(/\s+/gu, ' ');
    // A character that leaves nothing behind (a zero-width space) is still a word: a bare start.
    return text.split(' ').flatMap((part) => this.cut([...`${WORD_START}${part}`]));
  }

  private cut(characters: string[]): number[] {
    const best: { score: number; from: number; id: number }[] = [{ score: 0, from: 0, id: -1 }];
    for (let end = 1; end <= characters.length; end++) {
      // Every character is reachable: alone it is at least the unknown piece.
      let choice = {
        score: (best[end - 1]?.score ?? 0) + this.unknownScore,
        from: end - 1,
        id: this.unknown,
      };
      for (let from = Math.max(0, end - this.longest); from < end; from++) {
        const id = this.pieces.get(characters.slice(from, end).join(''));
        if (id === undefined) continue;
        const score = (best[from]?.score ?? 0) + (this.scores[id] ?? this.unknownScore);
        if (score > choice.score) choice = { score, from, id };
      }
      best.push(choice);
    }
    const ids: number[] = [];
    for (let end = characters.length; end > 0;) {
      const step = best[end];
      if (step === undefined) break;
      // Unknown characters in a row are one unknown piece.
      if (step.id !== this.unknown || ids[0] !== this.unknown) ids.unshift(step.id);
      end = step.from;
    }
    return ids;
  }
}
