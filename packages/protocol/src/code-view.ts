/**
 * M38 C1b (openspec/changes/m38-code-view): the code view of one AI connection (agent). An admin
 * lets one agent see more of channel code than the agent data filter shows by itself:
 *
 *   closed             the filter as it is (also when nothing is stored);
 *   code               position 1: literals, table and column names, folders, test codes, the
 *                      words of a template;
 *   code_and_comments  position 2: also comments.
 *
 * Not released (code-view-release.ts, D-282): every view is closed, whatever is stored or sent.
 *
 * It opens the fields of CODE_VIEW_OPENED and nothing else. What stays hidden in both positions
 * is in safe-view-open.ts; the secret mask of the gateway runs before and knows no view.
 */
import { z } from 'zod';
import { CODE_VIEW_RELEASED } from './code-view-release';
import type { AccessMay } from './roles-access';

export const CODE_VIEWS = ['closed', 'code', 'code_and_comments'] as const;
export type CodeView = (typeof CODE_VIEWS)[number];
/** The two open positions: what a signed command and an answer may name. Closed is no word. */
export const OPEN_CODE_VIEWS = ['code', 'code_and_comments'] as const;
export type OpenCodeView = (typeof OPEN_CODE_VIEWS)[number];

export const codeViewSchema = z.enum(CODE_VIEWS);
export const openCodeViewSchema = z.enum(OPEN_CODE_VIEWS);

/** The view that holds for a view that is asked for: closed while the code view is not released. */
export const heldCodeView = (view: CodeView): CodeView => (CODE_VIEW_RELEASED ? view : 'closed');

/** A stored or received word as the view that holds. Anything unknown is closed. */
export const codeViewOf = (value: unknown): CodeView =>
  heldCodeView(codeViewSchema.safeParse(value).data ?? 'closed');

/** The one of two views that shows less. */
export const narrowerCodeView = (a: CodeView, b: CodeView): CodeView =>
  CODE_VIEWS.indexOf(a) <= CODE_VIEWS.indexOf(b) ? a : b;

/** Whether `next` shows more than `current`: opening or widening. */
export const widensCodeView = (current: CodeView, next: CodeView): boolean =>
  CODE_VIEWS.indexOf(next) > CODE_VIEWS.indexOf(current);

/** The gateway feature: knows `code_view` in the signed body of an agent's command. */
export const CODE_VIEW_FEATURE = 'agent_code_view';

/** The three places a connector's settings stand in. */
const inSettings = (...names: string[]): string[] =>
  ['settings[]', 'plugins[].settings[]', 'data_types[].settings[]'].flatMap((place) =>
    names.map((name) => `${place}.${name}`),
  );

/**
 * What an open view opens: per read, the fields. A list of what is opened, never of what stays
 * closed: a read or a field that is not here is filtered as with a closed view.
 */
export const CODE_VIEW_OPENED = {
  'read.channel_code': ['code'],
  'read.code_template': ['code'],
  'read.global_scripts': ['scripts[].code'],
  'read.connector_settings': [
    ...inSettings('code', 'folder', 'sql', 'label', 'key', 'template', 'property'),
    'not_shown[].property',
    'plugins[].not_shown[].property',
    'data_types[].not_shown[].property',
  ],
  'read.document_template': ['template'],
  'read.configuration_map': ['entries[].key'],
} as const satisfies Record<string, readonly string[]>;
export type CodeViewRead = keyof typeof CODE_VIEW_OPENED;

export const isCodeViewRead = (command: string): command is CodeViewRead =>
  Object.hasOwn(CODE_VIEW_OPENED, command);

/** The fields an open view opens in the answer of a read or of its tool (`result.` before). */
export function codeViewOpens(scope: string): readonly string[] {
  if (isCodeViewRead(scope)) return CODE_VIEW_OPENED[scope];
  const read = scope.replace(/^fivo_get_/, 'read.');
  return read !== scope && isCodeViewRead(read)
    ? CODE_VIEW_OPENED[read].map((path) => `result.${path}`)
    : [];
}

/** An agent's edit whose read was made in another view than the one that holds now. */
export const CODE_VIEW_CHANGED = 'code_view_changed';
export const CODE_VIEW_CHANGED_SENTENCE = CODE_VIEW_RELEASED
  ? 'What this agent may see of the code is not what it was when the code was read, or the call ' +
    'does not carry the codeView the read gave. Read the code again and send the edit made from ' +
    'it, with its codeView; nothing was saved.'
  : 'The call names a codeView, and no read gives one. Read the code again and send the edit ' +
    'made from it, without codeView; nothing was saved.';

/** Opening or widening while the code view is not released: the refusal's code and sentence. */
export const CODE_VIEW_NOT_RELEASED = 'code_view_not_released';
export const CODE_VIEW_NOT_RELEASED_SENTENCE = 'The code view is not available yet.';

// ---------------------------------------------------------------------------------------
// The setting, for people
// ---------------------------------------------------------------------------------------

export const CODE_VIEW_REASON_MAX = 200;

/** One change of a setting for AI agents, from its history (0181). `by` null: not to be seen. */
export interface AiSettingChange<T extends string> {
  old: T;
  new: T;
  at: string;
  by: string | null;
  /** Null when a code view was closed without one. */
  reason: string | null;
}

/** GET and PUT /orgs/:orgId/agents/:agentId/code-view. */
export interface AgentCodeView {
  agentId: string;
  view: CodeView;
  /** The last change; null when it was never opened. */
  last: { at: string; by: string | null; reason: string | null } | null;
  /** Whether the reader may open or widen it, and whether the reader may close it. */
  open: AccessMay;
  close: AccessMay;
}

/** PUT: the reason is asked for each change that shows more. */
export const SetAgentCodeViewRequestSchema = z.strictObject({
  view: codeViewSchema,
  reason: z.string().max(CODE_VIEW_REASON_MAX).optional(),
});
export type SetAgentCodeViewRequest = z.infer<typeof SetAgentCodeViewRequestSchema>;

/** GET .../history of either setting: the newest first. */
export interface AiSettingHistory<T extends string> {
  changes: AiSettingChange<T>[];
  /** True when there are older changes than the answer holds. */
  truncated: boolean;
}
