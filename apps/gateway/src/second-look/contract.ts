/**
 * What goes into the process of the second look and what comes out (M30 L6b): one strict JSON
 * message each way. Everything outside these shapes and limits is `failed`.
 */
import { z } from 'zod';

export const LIMITS = {
  lists: 200,
  words: 30,
  characters: 24,
  /** From the start of the process to its answer. */
  runMs: 300_000,
  /** No message within the other limits is larger. */
  requestBytes: 2 * 1024 * 1024,
  answerBytes: 64 * 1024,
  /** The memory of the process outside the model's own, which build.mjs caps at 1.5 GiB. */
  heapMegabytes: 512,
} as const;

/** The first argument that makes the gateway's program the process of the second look. */
export const PROCESS_COMMAND = 'second-look-read';

const wordSchema = z.string().refine((word) => {
  // Characters as a database counts them, not UTF-16 units.
  const length = [...word].length;
  return length >= 1 && length <= LIMITS.characters;
});

/** A list without a word is refused: nothing would have been read, and that is not a pass. */
export const requestSchema = z.strictObject({
  v: z.literal(1),
  lists: z.array(z.array(wordSchema).min(1).max(LIMITS.words)).min(1).max(LIMITS.lists),
});

export const PROCESS_ERRORS = ['bad_request', 'files_changed', 'not_limited', 'crashed'] as const;

export const answerSchema = z.union([
  z.strictObject({
    v: z.literal(1),
    lists: z.array(
      z.strictObject({ blocked: z.boolean(), marked: z.number().int().min(0).max(LIMITS.words) }),
    ),
  }),
  z.strictObject({ v: z.literal(1), error: z.enum(PROCESS_ERRORS) }),
]);

export type ProcessAnswer = z.infer<typeof answerSchema>;
export type ProcessError = (typeof PROCESS_ERRORS)[number];
export interface ListVerdict {
  /** True: the second look blocks the list. False: nothing found, which clears nothing. */
  blocked: boolean;
  /** How many of its words look like personal data. */
  marked: number;
}
