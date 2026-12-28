/**
 * M20 U8b: a person's save from the engine's own tabs (docs/design/m20-engine-administrator.md,
 * U8; openspec change m20-engine-tab-writes): one code template's code, the four global
 * scripts, or the whole configuration map.
 *
 * One mechanism (D-171): the commands are the agents' (`code_template.update`,
 * `global_scripts.update`, `configuration_map.update`, agent-updates.ts), issued by a person,
 * with the same frames, the same backup before the write and the same comparison with the
 * engine. No new tool and no second path.
 *
 * A configuration value never reaches the browser: the read says only whether one is set. An
 * entry whose value the person did not type carries SETTINGS_PLACEHOLDER, which the gateway
 * replaces with the engine's own value; a typed value travels in the request body and,
 * sealed, to the signed frame, and is in no answer, log line, error or audit row. The diff
 * names keys, never values.
 */
import { z } from 'zod';
import {
  configurationEntrySchema,
  globalScriptsSchema,
  PLACEHOLDER_UNKNOWN,
  UPDATE_LIMITS,
} from './agent-updates';
import { BACKUP_LIMITS } from './engine-backups';
import {
  FORBIDDEN_CHARACTER,
  REVISION_MOVED,
  SAVE_UNVERIFIED,
  STORED_DIFFERS,
} from './channel-save';

export const ENGINE_TAB_KINDS = ['code_template', 'global_scripts', 'configuration_map'] as const;
export type EngineTabKind = (typeof ENGINE_TAB_KINDS)[number];

/** The gateway feature a save needs (GATEWAY_FEATURE_MINIMUMS). */
export const ENGINE_TAB_SAVE_FEATURE = 'engine_tab_save';

/** The read of this content is cut: what is not shown whole is never written back. */
export const READ_CUT = 'read_cut';
/** The new code still holds a hidden value, and the text around it changed. */
export const MASKED_CODE = 'masked_code';

/** What each kind is called in a sentence. */
export const ENGINE_TAB_WORDS: Record<EngineTabKind, string> = {
  code_template: 'code template',
  global_scripts: 'global scripts',
  configuration_map: 'configuration map',
};

const uuid = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i)
  .transform((value) => value.toLowerCase());
const digest = z.string().regex(/^[0-9a-f]{64}$/);

/** The changed content and the state of the engine it was edited from, per kind. */
export const codeTemplateContentSchema = z.strictObject({
  code: z.string().min(1).max(UPDATE_LIMITS.maxCodeBytes),
  /** The revision `read.code_template` gave. */
  expectedRevision: z.number().int().min(0).max(2_147_483_647),
});
export const globalScriptsContentSchema = z.strictObject({
  scripts: globalScriptsSchema,
  /** The `digest` of `read.global_scripts`. */
  expectedDigest: digest,
});
export const configurationMapContentSchema = z.strictObject({
  entries: z.array(configurationEntrySchema).max(UPDATE_LIMITS.maxMapEntries),
  /** The `digest` of `read.configuration_map`. */
  expectedDigest: digest,
});

/** What the save adds to the diff's body: the confirmation, the reason and D-51. */
const confirmation = {
  /** The `confirmDigest` of the diff the person was shown and confirmed. */
  confirmDigest: digest,
  reason: z.string().trim().min(1).max(BACKUP_LIMITS.maxReasonChars),
  /** The customer's written change approval (D-51): required on an engine not classified test. */
  approvalRef: z.string().trim().min(1).max(160).optional(),
};

/** POST .../<kind>/save/diff */
export const EngineTabDiffRequestSchemas = {
  code_template: codeTemplateContentSchema,
  global_scripts: globalScriptsContentSchema,
  configuration_map: configurationMapContentSchema,
} as const;
/** POST .../<kind>/save */
export const EngineTabSaveRequestSchemas = {
  code_template: codeTemplateContentSchema.extend(confirmation),
  global_scripts: globalScriptsContentSchema.extend(confirmation),
  configuration_map: configurationMapContentSchema.extend(confirmation),
} as const;

export const CodeTemplateParamsSchema = z.object({
  orgId: uuid,
  engineId: uuid,
  codeTemplateId: uuid,
});

/**
 * One changed place, never a value: `code` for a template, a script's name, or a
 * configuration key. Of an entry's value it says only that one was typed (`changed`) or that
 * it was emptied (`cleared`).
 */
export interface EngineTabChange {
  place: string;
  kind: 'added' | 'removed' | 'changed';
  value?: 'changed' | 'cleared';
  comment?: 'changed';
}

export interface EngineTabDiffResponse {
  kind: EngineTabKind;
  changes: EngineTabChange[];
  /** Send this back with the save: it confirms exactly this content for this engine. */
  confirmDigest: string;
}

export interface EngineTabSaveResponse {
  commandId: string;
  /** The backup of what the engine had just before the save: roll back from it. */
  backupId: string;
  status: 'succeeded' | 'failed' | 'pending';
  /** A fixed code when failed; null otherwise. */
  reason: string | null;
  summary: string;
  /** False only when it is certain that nothing was written to the engine. */
  mayHaveChanged: boolean;
}

/** The fixed sentences of a save's end. `mayHaveChanged` codes never say "nothing was saved". */
export const ENGINE_TAB_SAVE_SENTENCES: Readonly<Record<string, string>> = {
  [REVISION_MOVED]:
    'This changed on the engine after you opened it; nothing was saved. Load the engine’s version and make your change again.',
  [PLACEHOLDER_UNKNOWN]:
    'A hidden value has nothing on the engine to be kept from: the key is new or renamed, or the text around a hidden value changed. Type that value again; nothing was saved.',
  [MASKED_CODE]:
    'A line with a hidden value (***masked***) was changed, copied or moved, or a line of the same login call was. Put it back as it was shown, or type the real values in its place; nothing was saved.',
  [READ_CUT]:
    'This is too long for Fivo to show whole, so it cannot be saved from here; nothing was saved. Change it in the engine’s own administrator.',
  [FORBIDDEN_CHARACTER]:
    'The text holds a control character the engine cannot store; nothing was saved. Remove it and save again.',
  [STORED_DIFFERS]:
    'The engine took the save but holds something other than what was sent. Check it on the engine, and roll back from the backup taken before the save if it is wrong.',
  [SAVE_UNVERIFIED]:
    'The save was sent to the engine, but Fivo could not check what the engine holds now. Load the engine’s version to see; the backup taken before the save is there to roll back from.',
  bad_definition: 'The engine cannot take this content; nothing was saved.',
  definition_too_large: 'This is too large to save; nothing was saved.',
  controls_disabled: 'Channel controls are off for this engine; nothing was saved.',
  engine_not_ready:
    'The gateway has no session with the engine yet; nothing was saved. Try again in a moment.',
  not_found: 'The engine no longer has this; nothing was saved.',
  engine_error: 'The engine refused the save; nothing was saved.',
  tool_not_allowed:
    'The gateway of this engine must be updated before this can be saved; nothing was saved.',
  renewal_running:
    'A certificate is being installed on this engine; nothing was saved. Try again when it is done.',
  deadline_passed: 'The gateway got the save too late and did not run it; nothing was saved.',
};

/** Ends after which the engine may hold something new, or it is not known. */
const MAY_HAVE_CHANGED: ReadonlySet<string> = new Set([STORED_DIFFERS, SAVE_UNVERIFIED]);

/**
 * A gateway's failure code as a person reads it. A code that is not in the list above (an
 * answer the gateway could not read, a code of a later release) never says "nothing was
 * saved": it is answered as not checked.
 */
export function engineTabFailure(code: string): {
  reason: string;
  sentence: string;
  mayHaveChanged: boolean;
} {
  const sentence = Object.hasOwn(ENGINE_TAB_SAVE_SENTENCES, code)
    ? ENGINE_TAB_SAVE_SENTENCES[code]
    : undefined;
  if (sentence === undefined) {
    return {
      reason: SAVE_UNVERIFIED,
      sentence: ENGINE_TAB_SAVE_SENTENCES[SAVE_UNVERIFIED]!,
      mayHaveChanged: true,
    };
  }
  return { reason: code, sentence, mayHaveChanged: MAY_HAVE_CHANGED.has(code) };
}
