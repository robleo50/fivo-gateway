import { describe, expect, it } from 'vitest';
import { PLANTS, SHOWN_IN_A_NAME, leaksIn, plantForms } from './safe-view-plants';
import { fixedPart, namePart, said } from './safe-view-sentence';

// M30 L1: Fivo's own sentences (a tool's summary) are listed as `fixed`, so the filter shows
// them as they are. That holds only while each value is filtered on its way in. The
// patients are made up (safe-view-plants.ts).

describe("Fivo's own sentences in an agent's answer", () => {
  it('carries no planted detail through any value', () => {
    let planted = 0;
    for (const plant of PLANTS) {
      for (const form of plantForms(plant)) {
        planted++;
        const plain = said`Fivo queued ${form} on engine ${form}; the gateway runs it within ${30} seconds.`;
        expect(leaksIn(plain), plain).toEqual([]);
        // In the place of a thing's name only a person's name in words is shown.
        const named = said`Channel ${namePart(form)} was stopped.`;
        expect(leaksIn(named), named).toEqual(
          SHOWN_IN_A_NAME.includes(form) ? ['quorvath', 'zimbleton'] : [],
        );
      }
    }
    expect(planted).toBe(PLANTS.length * 6);
  });

  it('keeps the words of the code, numbers, ids and fixed parts', () => {
    const id = '3f0c2b7e-9d4a-4c1e-8b5f-2a6d77788899';
    expect(
      said`Run ${fixedPart('done')}: ${2} of ${fixedPart('3 steps')} issued for ${id}${null}${undefined}.`,
    ).toBe(`Run done: 2 of 3 steps issued for ${id}.`);
    expect(said`Alert ${12345} stays open.`).toBe('Alert 12345 stays open.');
    expect(said`Channel ${namePart('Cerner_ORM_Inbound_6661')} is up.`).toBe(
      'Channel Cerner_ORM_Inbound_6661 is up.',
    );
  });
});

// Task 6.10: the sentence for the code a command ended with, in a field of its own.
describe('the explanation of a result code', () => {
  it('is the fixed sentence of a known code and nothing of the summary it was found in', async () => {
    const {
      HIDDEN_TEXT_CHANGED,
      HIDDEN_TEXT_CHANGED_SENTENCE,
      RESULT_EXPLANATIONS,
      explanationOf,
    } = await import('./safe-view');
    expect(explanationOf(HIDDEN_TEXT_CHANGED)).toBe(HIDDEN_TEXT_CHANGED_SENTENCE);
    expect(explanationOf(`failed: ${HIDDEN_TEXT_CHANGED}`)).toBe(HIDDEN_TEXT_CHANGED_SENTENCE);
    for (const none of [null, undefined, '', 'issued', 'engine_error', 'constructor', 'toString'])
      expect(explanationOf(none)).toBeNull();
    // Whatever stands beside the code, the answer is one of the fixed sentences or nothing.
    const fixed = new Set<string | null>([null, ...Object.values(RESULT_EXPLANATIONS)]);
    for (const plant of PLANTS) {
      for (const form of plantForms(plant)) {
        for (const summary of [
          form,
          `${HIDDEN_TEXT_CHANGED} ${form}`,
          `${form} ${HIDDEN_TEXT_CHANGED}`,
        ]) {
          const answer = explanationOf(summary);
          expect(fixed.has(answer)).toBe(true);
          expect(leaksIn(answer ?? '')).toEqual([]);
        }
      }
    }
    // Every sentence is Fivo's own: no planted detail, no marker of a hidden value but the example.
    for (const sentence of Object.values(RESULT_EXPLANATIONS))
      expect(leaksIn(sentence)).toEqual([]);
  });
});
