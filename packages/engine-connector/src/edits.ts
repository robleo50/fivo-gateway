/**
 * M10 AC6b2a: an agent's targeted code edits, written into a stored definition. Used by the
 * hub at dispatch on the backup made just before, never on the gateway and never against an
 * engine. Each edit is found with the locator the read side uses (reads/channel.ts), so what
 * `read.channel_code` shows at an address is exactly what an edit at that address replaces.
 * Nothing else in the definition is touched: connector properties, passwords and every other
 * script are carried over as they are.
 *
 * Nothing here logs, and no error carries any part of a definition or of the code: a fixed
 * code only.
 */
import { HIDDEN_PREFIX, MASK, maskCode } from './reads/mask';
import type { HiddenText } from './reads/mask';
import { channelOf, locateChannelCode, templateCodeSlot } from './reads/channel';
import { isObj, unwrap } from './reads/mirth-json';
import type { Obj } from './reads/mirth-json';

export type EditErrorCode =
  | 'bad_definition'
  | 'edit_target_missing'
  | 'edit_target_not_code'
  /** M30 L1: a hidden-text marker that cannot be put back. Nothing is written. */
  | 'hidden_text_changed'
  // M16 (tls-settings.ts): one connector's TLS settings.
  | 'connector_not_found'
  | 'connector_not_supported'
  | 'wrong_side'
  | 'tls_settings_unknown';

/** An edit that could not be written. A fixed code only. */
export class EditError extends Error {
  constructor(readonly code: EditErrorCode) {
    super(`edit: ${code}`);
    this.name = 'EditError';
  }
}

export interface CodeEdit {
  script: string;
  metaDataId?: number | undefined;
  step?: number | undefined;
  code: string;
}

/**
 * M30 L1: an agent's code with the engine's text put back at each hidden-text marker. The
 * agent read the filter's view of the secret-masked code, so that is what is restored from;
 * when the masked and the plain code show the same, the plain code is. A marker that cannot
 * be put back, or a result that would hold a marker or the mask word, is never written.
 */
function putBack(code: string, current: unknown, hidden: HiddenText | undefined): string {
  if (!code.includes(HIDDEN_PREFIX)) return code;
  const plain = typeof current === 'string' ? current : '';
  const masked = maskCode(plain).text;
  const view = hidden?.show(plain, 'code') === hidden?.show(masked, 'code') ? plain : masked;
  const restored = hidden?.restore(code, view, 'code');
  if (restored === undefined || restored.includes(HIDDEN_PREFIX) || restored.includes(MASK)) {
    throw new EditError('hidden_text_changed');
  }
  return restored;
}

function parse(definition: string): Obj {
  let stored: unknown;
  try {
    stored = JSON.parse(definition);
  } catch {
    throw new EditError('bad_definition');
  }
  if (!isObj(stored)) throw new EditError('bad_definition');
  return stored;
}

/**
 * The channel definition with each edit's code written at its address. Throws EditError:
 * `edit_target_missing` when there is no such script, connector, rule or step;
 * `edit_target_not_code` when the place holds no script to replace (a mapper-style step, whose
 * code the read side only composes for display). Either way nothing is returned.
 */
export function applyChannelEdits(
  definition: string,
  edits: readonly CodeEdit[],
  hidden?: HiddenText,
): string {
  const stored = parse(definition);
  const channel = channelOf(stored);
  for (const edit of edits) {
    const slot = locateChannelCode(channel, {
      script: edit.script,
      meta_data_id: edit.metaDataId,
      step: edit.step,
    });
    if (slot === undefined) throw new EditError('edit_target_missing');
    if (slot.write === undefined) throw new EditError('edit_target_not_code');
    slot.write(putBack(edit.code, slot.read(), hidden));
  }
  return JSON.stringify(stored);
}

/**
 * M30 L2: the code of a code template's stored definition, for the change check at dispatch.
 * Undefined when the definition holds no code. The caller must not store, log or return it.
 */
export function readTemplateCode(definition: string): string | undefined {
  const code = templateCodeSlot(unwrap(parse(definition))).read();
  return typeof code === 'string' ? code : undefined;
}

/** The code template definition with its code replaced. Throws EditError like the above. */
export function applyTemplateEdit(definition: string, code: string, hidden?: HiddenText): string {
  const stored = parse(definition);
  const slot = templateCodeSlot(unwrap(stored));
  if (slot.write === undefined) throw new EditError('edit_target_not_code');
  slot.write(putBack(code, slot.read(), hidden));
  return JSON.stringify(stored);
}
