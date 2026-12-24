/**
 * M30 L1: Fivo's own sentences in an agent's answer (a tool's `summary`). The inventory lists
 * such a sentence as `fixed`, so the agent data filter shows it as it is; that holds only
 * because the sentence is put together here from values that are filtered first:
 *
 *   - a number is shown (a count or a number Fivo made);
 *   - a string is filtered as a `label`: an id and a listed word stay, anything else is a
 *     marker;
 *   - `namePart` filters it as the name of a thing (`name`);
 *   - `fixedPart` shows it as it is: only for a word of a fixed set, a time Fivo made or
 *     another sentence of Fivo. Never for text of an engine or a person.
 *
 * The words between the values are the code's own. A tool of /mcp builds its summary with
 * `said`; the leak test of the api fails on a summary built from a plain template.
 */
import { safeText } from './safe-view';

class Part {
  constructor(readonly text: string) {}
}

/** A word of a fixed set, a time Fivo made or another sentence of Fivo: shown as it is. */
export const fixedPart = (text: string | number): Part => new Part(String(text));

/** The name of a channel, an engine or another thing: filtered as a `name`. */
export const namePart = (text: string): Part => new Part(safeText(text, 'name').text);

type Value = string | number | Part | null | undefined;

const shown = (value: Value): string => {
  if (value === null || value === undefined) return '';
  if (value instanceof Part) return value.text;
  if (typeof value === 'number') return Number.isFinite(value) ? String(value) : '';
  return safeText(value, 'label').text;
};

/** A sentence of Fivo: `said\`Alert ${number} is acknowledged.\``. */
export function said(words: TemplateStringsArray, ...values: Value[]): string {
  let text = words[0] ?? '';
  values.forEach((value, at) => {
    text += shown(value) + (words[at + 1] ?? '');
  });
  return text;
}
