/**
 * M10 slice AC6b2b: an agent's import of a new channel (docs/design/m10-agent-control.md,
 * "Tool catalogue" action tools, "Safety model"; D-81, D-86). Agents only, tier 3,
 * hard-confirmed. A new channel only: there is nothing to back up and nothing may be
 * overwritten.
 *
 *   channel.import  one whole channel definition (JSON text), created on the engine
 *
 * The command row holds `{ channel_id, definition }` where `definition` is sealed with
 * BACKUP_SECRETS_KEY: no plain definition at rest. At dispatch the hub opens it into the
 * frame below, hub -> gateway, and nowhere else. On the gateway the channel id is read first
 * (the backup's GET): only a 404 lets the one POST go. The import never deploys or starts the
 * channel.
 */
import { z } from 'zod';
import { BACKUP_LIMITS } from './engine-backups';

export const IMPORT_TOOL = 'channel.import';
export const isImportTool = (tool: string): tool is typeof IMPORT_TOOL => tool === IMPORT_TOOL;

const uuid = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i)
  .transform((value) => value.toLowerCase());

/** The arguments of the signed import frame. Strict: anything else is `bad_args`. */
export const importArgsSchema = z.strictObject({
  /** The id the definition itself carries; the gateway checks the two are the same. */
  channel_id: uuid,
  definition: z.string().min(2).max(BACKUP_LIMITS.maxDefinitionBytes),
});

/** The hub could not build the frame: nothing was sent. */
export const IMPORT_NOT_SENT = 'import_not_sent';
/** The engine already has a channel with this id (or did not answer 404): nothing was posted. */
export const IMPORT_CHANNEL_EXISTS = 'channel_exists';
/** The engine answered the one POST with `false`: it did not create the channel. */
export const IMPORT_NOT_TAKEN = 'import_not_taken';

/** Why an import failed after it was issued. Fixed codes, never engine text, never code. */
export const IMPORT_FAILURE_CODES = [
  IMPORT_NOT_SENT,
  IMPORT_CHANNEL_EXISTS,
  IMPORT_NOT_TAKEN,
  'backup_key_missing',
  'edits_unreadable',
  'engine_not_ready',
  'engine_error',
  'bad_answer',
  'bad_definition',
  // M30 L2 (change-check.ts CHANGE_CHECK_DIFFERS).
  'change_check_differs',
] as const;

/**
 * The canonical text of a definition: its JSON parsed and written again. What an approval's
 * digest covers, what is sealed and what the engine gets, so a text with a repeated key can
 * never be checked as one channel and read by the engine as another. Undefined when the text
 * is not a JSON object.
 */
export function canonicalDefinition(text: string): string | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return undefined;
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return undefined;
  return JSON.stringify(parsed);
}
