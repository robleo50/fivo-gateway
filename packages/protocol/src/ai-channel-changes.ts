/**
 * M38 C1a (openspec/changes/m38-ai-switch-and-channel-lock): the switch "AI channel changes"
 * of an organization, and the channel lock of every engine that is not a test engine. The one
 * list of the tools both stop, used by the api, the gateway and a test that compares it with
 * the database's own list (db/migrations/0180).
 */
import { z } from 'zod';
import type { AccessMay } from './roles-access';

/**
 * The commands that change a channel, or the code and values channels share. Code templates,
 * the global scripts and the configuration map are here because every channel that uses them
 * changes with them: without them the lock could be walked around. fivo_assign_certificate
 * reaches the engine as `channel.update`, so it is stopped too.
 */
export const AI_CHANNEL_CHANGE_TOOLS = [
  'channel.update',
  'channel.import',
  'channel.set_enabled',
  'channel.set_initial_state',
  'code_template.update',
  'global_scripts.update',
  'configuration_map.update',
] as const;
export type AiChannelChangeTool = (typeof AI_CHANNEL_CHANGE_TOOLS)[number];

/**
 * The tier 3 and tier 4 tools that change no channel. Every tool of those tiers is in this
 * list or in the one above; a test fails when a new one is in neither.
 */
export const AI_OTHER_CHANGE_TIER_TOOLS = [
  'message.reprocess',
  'channel.clear_statistics',
] as const;

export function isAiChannelChange(tool: string): tool is AiChannelChangeTool {
  return (AI_CHANNEL_CHANGE_TOOLS as readonly string[]).includes(tool);
}

/** The fixed reasons: the api's refusal, the gateway's, and the audit action's end. */
export const AI_CHANNEL_CHANGES_OFF = 'ai_channel_changes_off';
export const CHANNEL_LOCKED = 'channel_locked';

/**
 * What an agent may do to the channels of one engine: `open` (a test engine while the switch
 * is at Yes), `off` (the switch is at No) or `locked` (not a test engine). This is also the
 * word in the engine's signed gateway configuration.
 */
export const AI_CHANNEL_STATES = ['open', 'off', 'locked'] as const;
export type AiChannelState = (typeof AI_CHANNEL_STATES)[number];

/** The state from the two facts. The switch is named first: it stops every engine. */
export function aiChannelState(facts: {
  /** The organization's switch. */
  allowed: boolean;
  /** True for every engine that is not a test engine, an unknown kind included. */
  customerEngine: boolean;
}): AiChannelState {
  if (!facts.allowed) return 'off';
  return facts.customerEngine ? 'locked' : 'open';
}

/**
 * Why an agent's `tool` is refused in this state, or null when it may go on. A state that is
 * missing or unknown counts as locked. The api and the gateway both ask here.
 *
 * C2: this is the one place where an approved change set will let a channel it names through
 * (`locked` only, never `off`). The database's twin is the policy commands_ai_channel_lock.
 */
export function aiChannelRefusal(
  state: AiChannelState | undefined,
  tool: string,
): typeof AI_CHANNEL_CHANGES_OFF | typeof CHANNEL_LOCKED | null {
  if (!isAiChannelChange(tool)) return null;
  if (state === 'open') return null;
  return state === 'off' ? AI_CHANNEL_CHANGES_OFF : CHANNEL_LOCKED;
}

/** The gateway feature: knows `ai_channel_changes` in an engine's configuration. */
export const AI_CHANNEL_CHANGES_FEATURE = 'ai_channel_changes';

export const AI_CHANNEL_CHANGES_REASON_MAX = 200;

/** GET and PUT /orgs/:orgId/ai-channel-changes: the switch and its last change. */
export interface AiChannelChanges {
  allowed: boolean;
  /**
   * The last change; null when the switch was never set (it is at Yes then). `by` is null when
   * the reader may not see that person.
   */
  last: { at: string; by: string | null; reason: string } | null;
  /** Whether the reader may set it, and why not. */
  change: AccessMay;
}

/** PUT: an admin of the organization, at organization or operator level. */
export const SetAiChannelChangesRequestSchema = z.strictObject({
  allowed: z.boolean(),
  reason: z.string().min(1).max(AI_CHANNEL_CHANGES_REASON_MAX),
});
export type SetAiChannelChangesRequest = z.infer<typeof SetAiChannelChangesRequestSchema>;
