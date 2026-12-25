/**
 * M30 L2: the change check's wire contract (openspec/changes/m30-change-check). Before a
 * person approves an agent's change, Fivo says whether the change sends data somewhere new,
 * changes an address, or writes message data to a log, a map or a name. It warns; a person
 * decides. The check itself is `@fivo/domain` (change-check.ts): this file holds only what
 * an answer, an approval, a command row and an audit row may carry of it: fixed codes and
 * places. Never code, an address, a map value or a key.
 */
import { z } from 'zod';
import { CHANNEL_SCRIPTS } from './engine-reads';

/** The kinds of finding, the most serious first. */
export const CHANGE_CHECK_CODES = [
  'new_destination',
  'address_changed',
  'address_unknown',
  'code_not_read',
  'message_data_logged',
  'message_data_in_map',
  'message_data_in_name',
] as const;
export type ChangeCheckCode = (typeof CHANGE_CHECK_CODES)[number];

/**
 * Where a finding is. A channel's scripts as fivo_get_channel_code addresses them (with
 * `metaDataId` and `step`), and Fivo's own words for the other places.
 */
export const CHANGE_CHECK_PLACES = [
  ...CHANNEL_SCRIPTS,
  'code_template',
  'global_deploy',
  'global_undeploy',
  'global_preprocessor',
  'global_postprocessor',
  'configuration_map',
  /** A destination connector of an imported channel (`metaDataId`). */
  'destination',
  /** An imported channel itself (its name). */
  'channel',
] as const;
export type ChangeCheckPlaceName = (typeof CHANGE_CHECK_PLACES)[number];

/** No list of findings is longer than this; the count is still the whole count. */
export const CHANGE_CHECK_MAX_FINDINGS = 200;

/** One finding as an agent, a command row and an audit row see it: a code and a place. */
export const changeCheckFindingSchema = z.strictObject({
  code: z.enum(CHANGE_CHECK_CODES),
  script: z.enum(CHANGE_CHECK_PLACES),
  metaDataId: z.number().int().min(0).max(2_147_483_647).optional(),
  step: z.number().int().min(0).max(999).optional(),
});
export type ChangeCheckShown = z.infer<typeof changeCheckFindingSchema>;

/** The `changeCheck` field of a change tool's answer. */
export const changeCheckAnswerSchema = z.strictObject({
  /** False when the current code could not be read: everything was treated as new. */
  compared: z.boolean(),
  /** How many findings the person was shown. */
  count: z.number().int().min(0),
  findings: z.array(changeCheckFindingSchema).max(CHANGE_CHECK_MAX_FINDINGS),
});
export type ChangeCheckAnswer = z.infer<typeof changeCheckAnswerSchema>;

/** The dispatch check's refusal: the real text gives a finding the person was not shown. */
export const CHANGE_CHECK_DIFFERS = 'change_check_differs';
export const CHANGE_CHECK_DIFFERS_SENTENCE =
  'Not sent: on the engine’s real code the change check finds a warning the person was not ' +
  'shown. Nothing was changed; read the code again and ask again.';

/** One finding's key: its code and its place. What "shown" is compared by. */
export const changeCheckKey = (found: ChangeCheckShown): string =>
  `${found.code}|${found.script}|${found.metaDataId ?? ''}|${found.step ?? ''}`;

/**
 * The canonical text of what a person was shown: whether the code was compared, and the
 * sorted keys. Its SHA-256 goes into the action an approval and a form bind to.
 */
export function canonicalChangeCheck(
  answer: Pick<ChangeCheckAnswer, 'compared' | 'findings'>,
): string {
  const keys = [...new Set(answer.findings.map(changeCheckKey))].sort();
  return JSON.stringify({ compared: answer.compared, findings: keys });
}

/**
 * The three kinds about where data goes count as one kind when the dispatch check compares:
 * the text an agent may read hides literals, so Fivo cannot always tell a changed address
 * from a new one before the approval. The person was told that this place's destinations
 * change.
 */
const FAMILY: Record<ChangeCheckCode, string> = {
  new_destination: 'destination',
  address_changed: 'destination',
  address_unknown: 'destination',
  code_not_read: 'code_not_read',
  message_data_logged: 'message_data_logged',
  message_data_in_map: 'message_data_in_map',
  message_data_in_name: 'message_data_in_name',
};
const familyKey = (found: ChangeCheckShown): string =>
  `${FAMILY[found.code]}|${found.script}|${found.metaDataId ?? ''}|${found.step ?? ''}`;

/** The findings of the real text that the person was not shown. Empty: the change may go. */
export function changeCheckNotShown(
  shown: readonly ChangeCheckShown[],
  real: readonly ChangeCheckShown[],
): ChangeCheckShown[] {
  const seen = new Set(shown.map(familyKey));
  return real.filter((found) => !seen.has(familyKey(found)));
}

/** A clean change has its own sentence: the check ran and found nothing. */
export const CHANGE_CHECK_CLEAN = 'The change check found nothing to warn about.';

/** The first words of a summary or a form when the check warns: the count, never lost. */
export const changeCheckFound = (count: number): string =>
  `The change check found ${count} warning${count === 1 ? '' : 's'}.`;

/**
 * How many warnings a summary or a form begins with; 0 for a clean change and for a text the
 * change check did not write. For the web app, which shows a warning as a warning.
 */
export function changeCheckWarningCount(text: string): number {
  const found = /^The change check found (\d{1,4}) warnings?\./.exec(text.slice(0, 64));
  return found === null ? 0 : Number(found[1]);
}
