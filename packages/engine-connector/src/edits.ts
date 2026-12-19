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
import { channelOf, locateChannelCode, templateCodeSlot } from './reads/channel';
import { isObj, unwrap } from './reads/mirth-json';
import type { Obj } from './reads/mirth-json';

export type EditErrorCode =
  | 'bad_definition'
  | 'edit_target_missing'
  | 'edit_target_not_code'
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
export function applyChannelEdits(definition: string, edits: readonly CodeEdit[]): string {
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
    slot.write(edit.code);
  }
  return JSON.stringify(stored);
}

/** The code template definition with its code replaced. Throws EditError like the above. */
export function applyTemplateEdit(definition: string, code: string): string {
  const stored = parse(definition);
  const slot = templateCodeSlot(unwrap(stored));
  if (slot.write === undefined) throw new EditError('edit_target_not_code');
  slot.write(code);
  return JSON.stringify(stored);
}
