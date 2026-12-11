/**
 * M10 slice AC6b1: the first four change tools of the catalogue (docs/design/
 * m10-agent-control.md, "Tool catalogue" action tools, "Safety model"; D-81, question 10).
 * Agents only: a person has no path to any of them, and the gateway refuses one that is not
 * marked `issued_by: agent`.
 *
 *   channel.set_enabled        tier 3  POST /channels/{id}/enabled/{true|false}
 *   channel.set_initial_state  tier 3  POST /channels/{id}/initialState/{STARTED|PAUSED|STOPPED}
 *   message.reprocess          tier 3  POST /channels/{id}/messages/{messageId}/_reprocess,
 *                                      no query: never `replace`, so the original message is
 *                                      never overwritten
 *   channel.clear_statistics   tier 4  POST /channels/_clearStatistics for exactly one channel
 *
 * The two definition changes carry `backupId`: the stored backup of the same channel made just
 * before (0049: no stored backup, no command). No argument ever holds message content or any
 * part of a definition.
 */
import { z } from 'zod';

export const CHANGE_TOOLS = [
  'channel.set_enabled',
  'channel.set_initial_state',
  'message.reprocess',
  'channel.clear_statistics',
] as const;
export type ChangeTool = (typeof CHANGE_TOOLS)[number];

export const isChangeTool = (tool: string): tool is ChangeTool =>
  (CHANGE_TOOLS as readonly string[]).includes(tool);

/** The change tools that need a stored backup of the channel first (`backupId`). */
export const BACKUP_FIRST_TOOLS: readonly ChangeTool[] = [
  'channel.set_enabled',
  'channel.set_initial_state',
];

/** A channel's initial state, as Mirth 4.5.2 names the three values. */
export const INITIAL_STATES = ['STARTED', 'PAUSED', 'STOPPED'] as const;
export type InitialState = (typeof INITIAL_STATES)[number];

/** Mirth's message id is an int64; Fivo takes the part a JSON number holds exactly. */
export const MESSAGE_ID_MAX = Number.MAX_SAFE_INTEGER;
export const messageIdSchema = z.number().int().min(1).max(MESSAGE_ID_MAX);

const uuid = z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);

/** The arguments of each signed change frame. Strict: anything else is `bad_args`. */
export const changeArgsSchemas = {
  'channel.set_enabled': z.strictObject({
    channel_id: uuid,
    backupId: uuid,
    enabled: z.boolean(),
  }),
  'channel.set_initial_state': z.strictObject({
    channel_id: uuid,
    backupId: uuid,
    state: z.enum(INITIAL_STATES),
  }),
  'message.reprocess': z.strictObject({ channel_id: uuid, message_id: messageIdSchema }),
  'channel.clear_statistics': z.strictObject({ channel_id: uuid }),
} as const satisfies Record<ChangeTool, z.ZodType>;

export type ChangeArgs = {
  [Tool in ChangeTool]: z.infer<(typeof changeArgsSchemas)[Tool]>;
};
