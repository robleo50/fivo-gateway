/**
 * M20 U8c: how a person reads the end of an engine alert command (engine-alerts.ts). In its own
 * file: the sentences of the other engine-tab saves are shared, and the alert's contract is
 * read by the reads' list, which those sentences' file reads in turn.
 */
import {
  ENGINE_ALERT_EXISTS,
  ENGINE_ALERT_NAME_TAKEN,
  ENGINE_ALERT_NOT_EDITABLE,
} from './engine-alerts';
import { ENGINE_TAB_SAVE_SENTENCES, engineTabFailure } from './engine-tab-save';

const ALERT_SENTENCES: Readonly<Record<string, string>> = {
  [ENGINE_ALERT_NAME_TAKEN]:
    'Another alert on the engine already has this name; nothing was saved. Choose another name.',
  [ENGINE_ALERT_EXISTS]:
    'The engine already has an alert with this id; nothing was created. Ask for the new alert again.',
  [ENGINE_ALERT_NOT_EDITABLE]:
    'This alert has a shape Fivo does not change; nothing was saved. Change it in the engine’s own administrator.',
  not_found: 'The engine no longer has this alert; nothing was saved.',
};

/** A gateway's failure code of an alert command as a person reads it. */
export function engineAlertFailure(code: string): {
  reason: string;
  sentence: string;
  mayHaveChanged: boolean;
} {
  const reason = code === 'revision_conflict' ? 'revision_moved' : code;
  const own = Object.hasOwn(ALERT_SENTENCES, reason) ? ALERT_SENTENCES[reason] : undefined;
  if (own !== undefined) return { reason, sentence: own, mayHaveChanged: false };
  return engineTabFailure(reason);
}
/** The sentence of a fixed code, for the tests that print every end. */
export const engineAlertSentence = (code: string): string | undefined =>
  ALERT_SENTENCES[code] ?? ENGINE_TAB_SAVE_SENTENCES[code];
