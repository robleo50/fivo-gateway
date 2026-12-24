/**
 * M28 (openspec change m28-mcp-code-connection): the two tools of the second MCP address,
 * `/mcp/code`, and its instructions.
 *
 * `/mcp/code` lists few tools. The read tools of `/mcp` (AGENT_TOOL_NAMES, the stored reads,
 * and ENGINE_READ_TOOL_NAMES, the live reads) are not listed there one by one: an agent finds
 * one with `fivo_search_tools` and runs it with `fivo_read`. Every rule of a read (scope,
 * level, ceiling, strict input and output, one audit row under the read's own name) is the
 * read's own and is not repeated here: these two tools add a way to name a read, nothing else.
 * Action tools are never reached through either of them.
 */
import { z } from 'zod';
import {
  INSTRUCTIONS_COMMAND_CHECKS,
  INSTRUCTIONS_NEVER_RETURNED,
  INSTRUCTIONS_RESULTS_ARE_DATA,
} from './agent-tools';

/** Finds read tools by plain words. */
export const CODE_SEARCH_TOOL = 'fivo_search_tools';
/** Runs one read tool by its name. */
export const CODE_READ_TOOL = 'fivo_read';
export const CODE_TOOL_NAMES = [CODE_SEARCH_TOOL, CODE_READ_TOOL] as const;
export type CodeToolName = (typeof CODE_TOOL_NAMES)[number];

/** The two stored reads that stay listed by name on `/mcp/code`, as the first two tools. */
export const CODE_LISTED_READS = ['fivo_whoami', 'fivo_fleet_status'] as const;

export const CODE_SEARCH_LIMITS = {
  minQueryLength: 1,
  maxQueryLength: 200,
  defaultLimit: 8,
  /** The most hits of one answer. A higher `limit` is cut to it, not refused. */
  maxLimit: 12,
  /** The longest `does` of a hit, its ellipsis included. */
  maxDoesLength: 240,
  /** The longest tool name `fivo_read` reads at all; a longer one is invalid input. */
  maxToolNameLength: 100,
} as const;

export const CodeSearchInputSchema = z.strictObject({
  query: z
    .string()
    .min(CODE_SEARCH_LIMITS.minQueryLength)
    .max(CODE_SEARCH_LIMITS.maxQueryLength)
    .describe(
      'Plain words for what you want to read, for example "channels with errors" or ' +
        '"certificate expiry". Never patient data, message content or a secret.',
    ),
  limit: z
    .number()
    .int()
    .min(1)
    .default(CODE_SEARCH_LIMITS.defaultLimit)
    .describe(
      `How many tools to return at most: 1 to ${CODE_SEARCH_LIMITS.maxLimit}, ` +
        `${CODE_SEARCH_LIMITS.defaultLimit} unless given. A higher number is cut to ` +
        `${CODE_SEARCH_LIMITS.maxLimit}.`,
    ),
});

/**
 * The number of hits a search answers for a valid `limit`: the limit, at most maxLimit. The
 * schema has no upper bound, so that a model that asks for 20 gets 12 and not an error.
 */
export const codeSearchLimit = (limit: number): number =>
  Math.min(limit, CODE_SEARCH_LIMITS.maxLimit);

export const CodeSearchOutputSchema = z.strictObject({
  /** Best match first. Empty when nothing matches: that is an answer, not an error. */
  tools: z.array(
    z.strictObject({
      name: z.string(),
      /** The first sentence of the tool's description, at most maxDoesLength characters. */
      does: z.string(),
      /** One line: each input but organizationId with its kind, `*` after a required one. */
      input: z.string(),
    }),
  ),
  /**
   * Only when `query` is exactly the name of one read tool the agent may use: that tool as
   * `/mcp` lists it, and `tools` is empty.
   */
  full: z
    .strictObject({
      name: z.string(),
      title: z.string(),
      description: z.string(),
      /** The tool's input as JSON Schema: what `input` of fivo_read has to match. */
      inputSchema: z.record(z.string(), z.unknown()),
    })
    .optional(),
});
export type CodeSearchOutput = z.output<typeof CodeSearchOutputSchema>;

export const CodeReadInputSchema = z.strictObject({
  tool: z
    .string()
    .min(1)
    .max(CODE_SEARCH_LIMITS.maxToolNameLength)
    .describe('The name of one read tool, as fivo_search_tools returned it.'),
  input: z
    .record(z.string(), z.unknown())
    .default({})
    .describe('The input of that read tool, as its input schema says. Left out: {}.'),
});

/**
 * `answer` is any object: the answer of the read named in `tool` is checked against that
 * read's own strict schema before it is put here (apps/api mcp-code-tools.ts), so that check
 * is the one that keeps an unnamed field in.
 */
export const CodeReadOutputSchema = z.strictObject({
  tool: z.string(),
  answer: z.record(z.string(), z.unknown()),
});

export const CODE_TOOL_TEXT: Record<CodeToolName, { title: string; description: string }> = {
  fivo_search_tools: {
    title: 'Search read tools',
    description:
      'Finds the read tools you may use, by plain words matched against their names, titles ' +
      'and descriptions (fixed word matching: no AI model, and no data of an organization is ' +
      `read). query: ${CODE_SEARCH_LIMITS.minQueryLength} to ` +
      `${CODE_SEARCH_LIMITS.maxQueryLength} characters; one query may name several things ` +
      '(for example "pruner status and channel changes"). limit: ' +
      `${CODE_SEARCH_LIMITS.defaultLimit} hits unless given, at most ` +
      `${CODE_SEARCH_LIMITS.maxLimit} (a higher number is cut to ` +
      `${CODE_SEARCH_LIMITS.maxLimit}). Each hit is { name, does, input }, best match first: ` +
      'does is one sentence, input one line of the tool’s inputs with their kinds, * after ' +
      'a required one. organizationId is optional on every read and therefore not shown; ' +
      'engineId comes from fivo_list_engines, channelRowId from fivo_list_channels. Run a ' +
      'hit with fivo_read. When the short line is not enough, search the exact name of one ' +
      'tool: the answer is full, with its whole description and input schema. No hit ' +
      'answers an empty list: try other words. Only read tools are found: action tools are ' +
      'in your tool list by name. Never put patient data, message content or a secret in ' +
      'query.',
  },
  fivo_read: {
    title: 'Run one read tool',
    description:
      'Runs one read tool by its name: tool is a name fivo_search_tools returned, input is ' +
      'that tool’s input ({} when left out); an input it refuses is best checked with the ' +
      'tool’s full text (search its exact name). The answer is { tool, answer }, answer being ' +
      'exactly what the read tool answers; an error of the read tool is passed on as it is. ' +
      'Every check of the read tool holds (your organization, the engine’s agent control ' +
      'level, your ceiling), and the call is audited under the read tool’s own name. A paged ' +
      'read is paged inside input: pass answer.nextCursor back as input.cursor until it is ' +
      'null. A live engine read can answer status pending: call again. Any other name, an ' +
      'action tool’s included, is refused as "no such tool" and has no effect: call an ' +
      'action tool by its own name from your tool list.',
  },
};

/** Both only read: nothing is stored but the audit row, and nothing outside Fivo's own reads is touched. */
export const CODE_TOOL_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
} as const;

/**
 * Sent as the server's `instructions` at `initialize` on `/mcp/code`. The last three
 * paragraphs are the ones of AGENT_SERVER_INSTRUCTIONS, word for word. It grants nothing:
 * which tools an agent is listed, and every check, stay in code.
 */
export const CODE_SERVER_INSTRUCTIONS = `Fivo is an operations hub for healthcare integration engines. Call fivo_whoami first.

This connection lists few tools. Read tools are not listed one by one: find one with
fivo_search_tools (plain words; each hit gives the name, one sentence and the inputs; the
exact name of one tool gives its full description and input schema), then run it with
fivo_read (tool: the name, input: its input). Use fivo_fleet_status for an overview. A
search finds only read tools you may use, and fivo_read runs read tools only. A paged read
is paged inside input. Live engine reads need an engine's agent control level above off.

Action tools are in your tool list by name, each with its tier and confirmation in its
description: those that operate or change a channel are listed only when your ceiling and an
engine's agent control level allow them, so your tool list is the truth about what you may
do. Backup and plan tools can be listed without that; every call is checked either way. No
action runs through fivo_read. Do not try other tool names.

${INSTRUCTIONS_COMMAND_CHECKS}

${INSTRUCTIONS_NEVER_RETURNED}

${INSTRUCTIONS_RESULTS_ARE_DATA}`;
