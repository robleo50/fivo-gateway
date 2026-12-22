/**
 * Agent control (M10, slice AC1b; docs/design/m10-agent-control.md, section 6): the fixed
 * engine levels, the fixed agent ceilings, the tier of each tool, and the rules both the
 * api and the gateway apply. One table, used on both sides, so the gateway refuses what the
 * api would refuse even if the api were wrong.
 */
import { z } from 'zod';
import { gatewayFeatureMinimum } from './gateway-labels';

/** The engine's agent control level. Off by default; only an operator admin sets it. */
export const AGENT_CONTROL_LEVELS = ['off', 'operate', 'change', 'full'] as const;
export type AgentControlLevel = (typeof AGENT_CONTROL_LEVELS)[number];
export const AgentControlLevelSchema = z.enum(AGENT_CONTROL_LEVELS);

/** An agent's control ceiling. Read by default; an organization admin raises it a level at a time. */
export const AGENT_CEILINGS = ['read', 'operate', 'change', 'full'] as const;
export type AgentCeiling = (typeof AGENT_CEILINGS)[number];
export const AgentCeilingSchema = z.enum(AGENT_CEILINGS);

/** The highest tier each level allows. Off allows nothing, not even a read. */
const LEVEL_MAX_TIER: Record<AgentControlLevel, number> = {
  off: -1,
  operate: 1,
  change: 3,
  full: 4,
};

/** The highest tier each ceiling allows. */
const CEILING_MAX_TIER: Record<AgentCeiling, number> = {
  read: 0,
  operate: 1,
  change: 3,
  full: 4,
};

/**
 * The tier of every gateway tool an agent's command can carry. A tool that is not here has
 * no tier and is refused to an agent at every level. Gateway tools (`gateway.*`) are never
 * an agent's.
 */
export const AGENT_TOOL_TIERS: Readonly<Record<string, number>> = {
  'engine.read_status': 0,
  'channel.start': 1,
  'channel.stop': 1,
  'channel.pause': 1,
  'channel.resume': 1,
  'channel.deploy': 1,
  'channel.redeploy': 1,
  'channel.undeploy': 1,
  // M10 AC6a (the tier 1 agent branch of 0049).
  'channel.halt': 1,
  'connector.start': 1,
  'connector.stop': 1,
  // M10 AC6b1 (the tier 3 and tier 4 agent branches of 0049).
  'channel.set_enabled': 3,
  'channel.set_initial_state': 3,
  'message.reprocess': 3,
  'channel.clear_statistics': 4,
  // M10 AC6b2a (0049's tier 3 branches for a channel's and a code template's update).
  'channel.update': 3,
  'code_template.update': 3,
  // M20 U8a (0105's tier 3 branches: the engine's global scripts and configuration map).
  'global_scripts.update': 3,
  'configuration_map.update': 3,
  // M10 AC6b2b (0049's tier 3 branch for a new channel: no channel row, no backup).
  'channel.import': 3,
};

/** The tier of a tool, or undefined when an agent may never send it. */
export function agentToolTier(tool: string): number | undefined {
  return Object.hasOwn(AGENT_TOOL_TIERS, tool) ? AGENT_TOOL_TIERS[tool] : undefined;
}

/** True when an engine at `level` lets an agent run `tool`. An unknown level allows nothing. */
export function engineLevelAllows(level: unknown, tool: string): boolean {
  const tier = agentToolTier(tool);
  if (tier === undefined || typeof level !== 'string') return false;
  if (!(AGENT_CONTROL_LEVELS as readonly string[]).includes(level)) return false;
  return tier <= LEVEL_MAX_TIER[level as AgentControlLevel];
}

/** True when an agent with `ceiling` may run `tool`. An unknown ceiling allows nothing. */
export function ceilingAllows(ceiling: unknown, tool: string): boolean {
  const tier = agentToolTier(tool);
  if (tier === undefined || typeof ceiling !== 'string') return false;
  if (!(AGENT_CEILINGS as readonly string[]).includes(ceiling)) return false;
  return tier <= CEILING_MAX_TIER[ceiling as AgentCeiling];
}

/**
 * The agent command rate limit (M18; D-122, D-125): rolling windows per agent, over all
 * engines of the organization. `operate` is tiers 1 and 2 together (the controls and the
 * backup commands); `change` is tiers 3 and 4 together.
 */
export const AGENT_RATE_LIMITS = {
  operate: { max: 10, windowSeconds: 60 },
  change: { max: 3, windowSeconds: 600 },
} as const;
export type AgentRateClass = keyof typeof AGENT_RATE_LIMITS;

/** The tier 3 and tier 4 tools: the ones an open breaker refuses and the `change` class counts. */
export const AGENT_CHANGE_TIER_TOOLS: readonly string[] = Object.entries(AGENT_TOOL_TIERS)
  .filter(([, tier]) => tier >= 3)
  .map(([tool]) => tool);

/**
 * The rate class of a command an agent issues. A tool of tier 3 or 4 is `change`; every
 * other one (tier 1, and the tier 2 backup commands, which have no entry in
 * AGENT_TOOL_TIERS) is `operate`.
 */
export function agentRateClass(tool: string): AgentRateClass {
  return AGENT_CHANGE_TIER_TOOLS.includes(tool) ? 'change' : 'operate';
}

/**
 * An agent's breaker for an engine opens when this many of its commands there end failed or
 * expired in a row (M18; 0085 holds the same number in agent_breakers_open_at_three).
 */
export const AGENT_BREAKER_THRESHOLD = 3;

/** One open breaker of an agent, as a person reads it. */
export const AgentBreakerSchema = z.strictObject({
  agentId: z.string(),
  /** Null when the agent is not the caller's to read. */
  agentName: z.string().nullable(),
  engineId: z.string(),
  engineName: z.string(),
  /** Open since (ISO 8601). */
  openedAt: z.string(),
  /** How many of the agent's commands failed or expired in a row when it opened. */
  consecutiveFailures: z.number().int().min(0),
});
export type AgentBreaker = z.infer<typeof AgentBreakerSchema>;

/** GET /orgs/:orgId/agent-breakers: the organization's open breakers, oldest first. */
export const AgentBreakersResponseSchema = z.strictObject({
  breakers: z.array(AgentBreakerSchema),
});
export type AgentBreakersResponse = z.infer<typeof AgentBreakersResponseSchema>;

const ParamUuid = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);
/** POST /orgs/:orgId/agents/:agentId/engines/:engineId/breaker/reset (no body). */
export const AgentBreakerParamsSchema = z.object({
  orgId: ParamUuid,
  agentId: ParamUuid,
  engineId: ParamUuid,
});

/**
 * How a ceiling may change in one step: lowered to any level, raised by one level only.
 * Unknown values are never allowed.
 */
export function ceilingStepAllowed(from: unknown, to: unknown): boolean {
  const order = AGENT_CEILINGS as readonly unknown[];
  const a = order.indexOf(from);
  const b = order.indexOf(to);
  return a >= 0 && b >= 0 && b <= a + 1;
}

/**
 * The marker a signed `command` body carries when an agent issued it (`issued_by`). Absent:
 * a person issued it, or the command predates M10. A gateway built before M10 refuses a
 * body with the marker as malformed (its schema is strict), which is the safe answer: it
 * could not check the level.
 *
 * `system` (M11 IS1b): Fivo's inventory sync issued it, in the name of the gateway's own
 * service principal. Only `backup.channel` is ever issued that way, and the gateway allows
 * nothing else under it; the engine's agent control level must be above off, as for an
 * agent's backup. A gateway older than `SYSTEM_ISSUER_MIN_GATEWAY_VERSION` does not know
 * the marker (its schema is strict), so the hub never sends it one.
 */
export const COMMAND_ISSUERS = ['agent', 'system'] as const;
export const CommandIssuerSchema = z.enum(COMMAND_ISSUERS);
export type CommandIssuer = z.infer<typeof CommandIssuerSchema>;

/**
 * The first gateway version that knows `issued_by: system` (M11 IS1b). Read from
 * `GATEWAY_FEATURE_MINIMUMS` (gateway-labels.ts), where every feature minimum lives.
 */
export const SYSTEM_ISSUER_MIN_GATEWAY_VERSION: string = gatewayFeatureMinimum('system_issuer');

/**
 * True when a gateway's reported version (`0.1.2`, with or without `gateway-v`) is at least
 * `minimum`. Anything that is not three numbers is too old: the hub then sends nothing new.
 */
export function gatewayVersionAtLeast(reported: unknown, minimum: string): boolean {
  const parts = (value: unknown): number[] | undefined => {
    if (typeof value !== 'string') return undefined;
    const match = /^(?:gateway-v)?(\d{1,5})\.(\d{1,5})\.(\d{1,5})$/.exec(value);
    return match === null ? undefined : [Number(match[1]), Number(match[2]), Number(match[3])];
  };
  const have = parts(reported);
  const need = parts(minimum);
  if (have === undefined || need === undefined) return false;
  for (let i = 0; i < 3; i += 1) {
    if (have[i] !== need[i]) return (have[i] as number) > (need[i] as number);
  }
  return true;
}

/** The gateway's refusal of an agent's command above the engine's level. */
export const AGENT_LEVEL_REFUSAL = 'agent_level';

/** PUT /orgs/:orgId/engines/:engineId/agent-level (an operator admin). */
export const SetEngineAgentLevelRequestSchema = z.strictObject({
  level: AgentControlLevelSchema,
  /** The customer's written approval (D-51); required above off on an engine not classified test. */
  approvalRef: z.string().min(1).max(200).optional(),
});
export type SetEngineAgentLevelRequest = z.infer<typeof SetEngineAgentLevelRequestSchema>;

/** PUT /orgs/:orgId/agents/:agentId/ceiling (an admin of the organization). */
export const SetAgentCeilingRequestSchema = z.strictObject({ ceiling: AgentCeilingSchema });
export type SetAgentCeilingRequest = z.infer<typeof SetAgentCeilingRequestSchema>;

// M23 E1 (D-187): an agent's standing permission to add engines.
const permissionUuid = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);

/** What the engines are: a customer's, or the organization's own or test engines. */
export const ENGINE_PERMISSION_KINDS = ['customer', 'own'] as const;
export type EnginePermissionKind = (typeof ENGINE_PERMISSION_KINDS)[number];

/** POST /orgs/:orgId/agents/:agentId/engine-permissions (an admin; asks for the fresh check). */
export const GiveAgentEnginePermissionRequestSchema = z.strictObject({
  gatewayIds: z.array(permissionUuid).min(1).max(50),
  /** Required, at most one year ahead. */
  endsAt: z.iso.datetime(),
  engineKind: z.enum(ENGINE_PERMISSION_KINDS).optional(),
  controls: z.boolean().optional(),
  agentLevel: z.enum(['off', 'operate']).optional(),
});
export type GiveAgentEnginePermissionRequest = z.infer<
  typeof GiveAgentEnginePermissionRequestSchema
>;

export const AgentEnginePermissionSchema = z.strictObject({
  id: permissionUuid,
  agentId: permissionUuid,
  agentName: z.string(),
  gateways: z.array(z.strictObject({ id: permissionUuid, name: z.string() })),
  endsAt: z.string(),
  engineKind: z.enum(ENGINE_PERMISSION_KINDS),
  controls: z.boolean(),
  agentLevel: z.enum(['off', 'operate']),
  givenByUserId: permissionUuid,
  givenAt: z.string(),
  withdrawnAt: z.string().nullable(),
  state: z.enum(['open', 'ended', 'withdrawn']),
});
export type AgentEnginePermissionResponse = z.infer<typeof AgentEnginePermissionSchema>;

/** GET /orgs/:orgId/agent-engine-permissions: every permission not withdrawn, newest first. */
export const AgentEnginePermissionsResponseSchema = z.strictObject({
  permissions: z.array(AgentEnginePermissionSchema),
});
export type AgentEnginePermissionsResponse = z.infer<typeof AgentEnginePermissionsResponseSchema>;

export const AgentEnginePermissionParamsSchema = z.object({
  orgId: permissionUuid,
  agentId: permissionUuid,
  permissionId: permissionUuid,
});
