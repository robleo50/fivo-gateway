import { z } from 'zod';

/** Wire contracts shared by api, worker, gateway and web. */
export const HealthResponseSchema = z.object({
  status: z.enum(['ok', 'starting']),
  build: z.string().min(1),
});
export type HealthResponse = z.infer<typeof HealthResponseSchema>;

/** Build identifier baked into each image through the BUILD_SHA build argument. */
export function buildSha(env: Record<string, string | undefined> = process.env): string {
  const value = env.BUILD_SHA?.trim();
  return value ? value : 'unknown';
}

// The gateway link (M4). Signing uses node:crypto and lives under '@fivo/protocol/signing',
// so this entry stays usable in a browser (the web app seals credentials with it in M6).
export * from './canonical';
export * from './messages';
export * from './sealing';
// M7: the read tools of /mcp (names, limits, instructions, strict schemas).
export * from './agent-tools';
// ---------------------------------------------------------------------------------------
// M3 slice 3a: sign-in, sessions, members, facilities.
// ---------------------------------------------------------------------------------------

/** The session cookie. The __Host- prefix needs Secure, path / and no Domain. */
export const SESSION_COOKIE_NAME = '__Host-fivo_session';

const Uuid = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i)
  .transform((value) => value.toLowerCase());

const Email = z
  .string()
  .max(320)
  .transform((value) => value.trim().toLowerCase())
  .pipe(z.string().regex(/^[^@\s]+@[^@\s]+$/));

export const MembershipRoleSchema = z.enum(['admin', 'approver', 'analyst', 'auditor']);
export type MembershipRoleName = z.infer<typeof MembershipRoleSchema>;

/** Every refusal has this shape. The code says what kind; it never says why in detail. */
export const ErrorResponseSchema = z.object({
  error: z.enum([
    'invalid_request',
    'invalid_credentials',
    'unauthenticated',
    'password_change_required',
    'forbidden',
    'origin',
    'not_found',
    'conflict',
    'unavailable',
    'internal',
  ]),
});
export type ErrorResponse = z.infer<typeof ErrorResponseSchema>;
export type ErrorCode = ErrorResponse['error'];

/** POST /auth/sign-in. The e-mail is not checked for shape: every failure answers alike. */
export const SignInRequestSchema = z.strictObject({
  email: z.string().min(1).max(320),
  password: z.string().min(1).max(1024),
});
export type SignInRequest = z.infer<typeof SignInRequestSchema>;

/** The answer of POST /auth/sign-in, GET /auth/session and POST /auth/org. */
export const SessionResponseSchema = z.object({
  user: z.object({ id: Uuid, email: z.string(), displayName: z.string() }),
  mustChangePassword: z.boolean(),
  organizations: z.array(z.object({ id: Uuid, name: z.string() })),
  activeOrgId: Uuid.nullable(),
  /**
   * The caller's own memberships (M6a), every one of them. The browser uses them to decide
   * which buttons to show; the api and row-level security decide what is allowed.
   */
  memberships: z.array(
    z.object({
      role: MembershipRoleSchema,
      level: z.enum(['operator', 'organization', 'facility']),
      operatorId: Uuid.nullable(),
      orgId: Uuid.nullable(),
      facilityId: Uuid.nullable(),
    }),
  ),
});
export type SessionResponse = z.infer<typeof SessionResponseSchema>;

/** POST /auth/password. */
export const ChangePasswordRequestSchema = z.strictObject({
  currentPassword: z.string().min(1).max(1024),
  newPassword: z.string().min(1).max(1024),
});
export type ChangePasswordRequest = z.infer<typeof ChangePasswordRequestSchema>;

/** POST /auth/org. */
export const SwitchOrgRequestSchema = z.strictObject({ orgId: Uuid });
export type SwitchOrgRequest = z.infer<typeof SwitchOrgRequestSchema>;

export const OrgParamsSchema = z.object({ orgId: Uuid });
export const MemberParamsSchema = z.object({ orgId: Uuid, membershipId: Uuid });

export const MemberSchema = z.strictObject({
  membershipId: Uuid,
  userId: Uuid,
  email: z.string(),
  displayName: z.string(),
  disabled: z.boolean(),
  level: z.enum(['organization', 'facility']),
  facilityId: Uuid.nullable(),
  role: MembershipRoleSchema,
});
export type MemberResponse = z.infer<typeof MemberSchema>;

/** GET /orgs/:orgId/members. */
export const MembersResponseSchema = z.strictObject({ members: z.array(MemberSchema) });
export type MembersResponse = z.infer<typeof MembersResponseSchema>;

/** POST /orgs/:orgId/members. displayName is needed only when the e-mail has no account. */
export const AddMemberRequestSchema = z.strictObject({
  email: Email,
  displayName: z.string().min(1).max(200).optional(),
  role: MembershipRoleSchema,
  facilityId: Uuid.optional(),
});
export type AddMemberRequest = z.infer<typeof AddMemberRequestSchema>;

/** oneTimePassword is present only when an account was created, and is shown this once. */
export const AddMemberResponseSchema = z.strictObject({
  membershipId: Uuid,
  userId: Uuid,
  oneTimePassword: z.string().optional(),
});
export type AddMemberResponse = z.infer<typeof AddMemberResponseSchema>;

/** PATCH /orgs/:orgId/members/:membershipId. */
export const ChangeMemberRoleRequestSchema = z.strictObject({ role: MembershipRoleSchema });
export type ChangeMemberRoleRequest = z.infer<typeof ChangeMemberRoleRequestSchema>;

/** GET /orgs/:orgId/facilities. */
export const FacilitiesResponseSchema = z.strictObject({
  facilities: z.array(z.strictObject({ id: Uuid, name: z.string(), partOf: Uuid.nullable() })),
});
export type FacilitiesResponse = z.infer<typeof FacilitiesResponseSchema>;

// ---------------------------------------------------------------------------------------
// M3 slice 3b: agents, their tokens, and the whoami tool of /mcp.
// ---------------------------------------------------------------------------------------

/** Every agent token starts with this label. It is not a secret. */
export const AGENT_TOKEN_LABEL = 'fivo_at_';

export const AgentParamsSchema = z.object({ orgId: Uuid, agentId: Uuid });

const IsoTime = z.string().min(1);

export const AgentSchema = z.strictObject({
  id: Uuid,
  name: z.string(),
  trustLevel: z.string(),
  scopeLevel: z.enum(['organization', 'facility']),
  facilityId: Uuid.nullable(),
  createdAt: IsoTime,
  expiresAt: IsoTime.nullable(),
  revokedAt: IsoTime.nullable(),
  /** The live token's display fields, never the token. */
  token: z
    .strictObject({
      id: Uuid,
      prefix: z.string(),
      createdAt: IsoTime,
      lastUsedAt: IsoTime.nullable(),
    })
    .nullable(),
});
export type AgentResponse = z.infer<typeof AgentSchema>;

/** GET /orgs/:orgId/agents. */
export const AgentsResponseSchema = z.strictObject({ agents: z.array(AgentSchema) });
export type AgentsResponse = z.infer<typeof AgentsResponseSchema>;

/** POST /orgs/:orgId/agents. Give facilityId for a facility-scope agent. */
export const CreateAgentRequestSchema = z.strictObject({
  name: z.string().min(1).max(200),
  trustLevel: z
    .string()
    .regex(/^[a-z][a-z0-9_]{0,31}$/)
    .optional(),
  facilityId: Uuid.optional(),
});
export type CreateAgentRequest = z.infer<typeof CreateAgentRequestSchema>;

export const CreateAgentResponseSchema = z.strictObject({ agentId: Uuid });
export type CreateAgentResponse = z.infer<typeof CreateAgentResponseSchema>;

/**
 * POST /orgs/:orgId/agents/:agentId/tokens. The token is in this answer and nowhere else,
 * ever again. rotated says that a live token was revoked to make room for it.
 */
export const IssueAgentTokenResponseSchema = z.strictObject({
  tokenId: Uuid,
  token: z.string().regex(/^fivo_at_[A-Za-z0-9_-]{43}$/),
  prefix: z.string(),
  rotated: z.boolean(),
});
export type IssueAgentTokenResponse = z.infer<typeof IssueAgentTokenResponseSchema>;

/** The answer of the whoami tool of /mcp. */
export const WhoamiSchema = z.strictObject({
  agent: z.strictObject({
    id: Uuid,
    name: z.string(),
    trustLevel: z.string(),
    scope: z.strictObject({
      level: z.enum(['organization', 'facility']),
      orgId: Uuid,
      facilityId: Uuid.nullable(),
    }),
  }),
  organizations: z.array(z.strictObject({ id: Uuid, name: z.string() })),
});
export type Whoami = z.infer<typeof WhoamiSchema>;

// ---------------------------------------------------------------------------------------
// M5 slice 5a: engines, channels and channel controls.
// ---------------------------------------------------------------------------------------

export const EngineParamsSchema = z.object({ orgId: Uuid, engineId: Uuid });
export const ChannelParamsSchema = z.object({ orgId: Uuid, engineId: Uuid, channelRowId: Uuid });
export const CommandParamsSchema = z.object({ orgId: Uuid, commandId: Uuid });

/** POST /orgs/:orgId/engines. The engine takes the facility of its gateway. */
export const RegisterEngineRequestSchema = z.strictObject({
  name: z.string().min(1).max(200),
  gatewayId: Uuid,
  /** https://host[:port], nothing after. */
  baseUrl: z
    .string()
    .max(300)
    .regex(/^https:\/\/[^/?#@\s]+$/),
  /** SHA-256 of the engine's certificate: 32 hex pairs with colons. */
  pinnedCertFingerprint: z.string().regex(/^([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$/),
  expectedServerId: z.string().min(1).max(128),
});
export type RegisterEngineRequest = z.infer<typeof RegisterEngineRequestSchema>;

export const RegisterEngineResponseSchema = z.strictObject({ engineId: Uuid });
export type RegisterEngineResponse = z.infer<typeof RegisterEngineResponseSchema>;

/** PATCH /orgs/:orgId/engines/:engineId. Operator admins only. */
export const SetEngineControlsRequestSchema = z.strictObject({ controlsEnabled: z.boolean() });
export type SetEngineControlsRequest = z.infer<typeof SetEngineControlsRequestSchema>;

/**
 * PUT /orgs/:orgId/engines/:engineId/credentials: the sealed JSON exactly as
 * tools/seal-credentials prints it. Fivo cannot open it.
 */
export const UploadEngineCredentialsRequestSchema = z.strictObject({
  enc: z
    .string()
    .max(1024)
    .regex(/^[A-Za-z0-9_-]+$/),
  ct: z
    .string()
    .max(8192)
    .regex(/^[A-Za-z0-9_-]+$/),
});
export type UploadEngineCredentialsRequest = z.infer<typeof UploadEngineCredentialsRequestSchema>;

export const EngineSchema = z.strictObject({
  id: Uuid,
  name: z.string(),
  gatewayId: Uuid,
  facilityId: Uuid,
  baseUrl: z.string(),
  pinnedCertFingerprint: z.string().nullable(),
  expectedServerId: z.string().nullable(),
  controlsEnabled: z.boolean(),
  hasCredentials: z.boolean(),
  state: z.string().nullable(),
  discoveredVersion: z.string().nullable(),
  createdAt: IsoTime,
  /** Null for an active engine (M6a). */
  retiredAt: IsoTime.nullable(),
});
export type EngineResponse = z.infer<typeof EngineSchema>;

/** GET /orgs/:orgId/engines. */
export const EnginesResponseSchema = z.strictObject({ engines: z.array(EngineSchema) });
export type EnginesResponse = z.infer<typeof EnginesResponseSchema>;

export const ChannelSchema = z.strictObject({
  /** The row id: what a command names. */
  id: Uuid,
  /** The channel's id inside the engine. */
  channelId: z.string(),
  name: z.string(),
  state: z.string().nullable(),
  received: z.number(),
  filtered: z.number(),
  sent: z.number(),
  errored: z.number(),
  queued: z.number(),
  updatedAt: IsoTime.nullable(),
});
export type ChannelResponse = z.infer<typeof ChannelSchema>;

/** GET /orgs/:orgId/engines/:engineId/channels. */
export const ChannelsResponseSchema = z.strictObject({ channels: z.array(ChannelSchema) });
export type ChannelsResponse = z.infer<typeof ChannelsResponseSchema>;

/** The channel controls a person can issue. The gateway's allowlist has the last word. */
export const COMMAND_TOOL_NAMES = [
  'channel.start',
  'channel.stop',
  'channel.pause',
  'channel.resume',
  'channel.deploy',
  'channel.redeploy',
  'channel.undeploy',
] as const;

/** POST /orgs/:orgId/engines/:engineId/channels/:channelRowId/commands. */
export const IssueCommandRequestSchema = z.strictObject({ tool: z.enum(COMMAND_TOOL_NAMES) });
export type IssueCommandRequest = z.infer<typeof IssueCommandRequestSchema>;

/** The 202 answer: the command is queued, not done. Read it with GET .../commands/:id. */
export const IssueCommandResponseSchema = z.strictObject({ commandId: Uuid });
export type IssueCommandResponse = z.infer<typeof IssueCommandResponseSchema>;

/** GET /orgs/:orgId/commands/:commandId. */
export const CommandSchema = z.strictObject({
  id: Uuid,
  engineId: Uuid,
  channelRowId: Uuid.nullable(),
  tool: z.string(),
  status: z.enum([
    'queued',
    'sent',
    'running',
    'succeeded',
    'failed',
    'expired',
    'cancelled',
    'refused',
  ]),
  resultSummary: z.string().nullable(),
  issuedByUserId: Uuid.nullable(),
  issuedAt: IsoTime,
  deadlineAt: IsoTime,
  updatedAt: IsoTime,
});
export type CommandResponse = z.infer<typeof CommandSchema>;

// ---------------------------------------------------------------------------------------
// M5 slice 5b: live status. GET /orgs/:orgId/events is a server-sent-events stream; each
// event's data line is one JSON object. There are no `id:` lines: a browser that
// reconnects reads the lists again. GET /orgs/:orgId/channels is the polling fallback.
// ---------------------------------------------------------------------------------------

/** The `event:` names of the stream, in the order a new stream may first send them. */
export const LIVE_EVENT_NAMES = ['hello', 'channels', 'command', 'engines', 'gateways'] as const;
export type LiveEventName = (typeof LIVE_EVENT_NAMES)[number];

/** `event: hello`: sent once, when a stream opens. */
export const LiveHelloEventSchema = z.strictObject({ serverTime: IsoTime });
export type LiveHelloEvent = z.infer<typeof LiveHelloEventSchema>;

/** `event: channels`: the changed channels of one engine, each in full. */
export const LiveChannelsEventSchema = z.strictObject({
  engineId: Uuid,
  channels: z.array(ChannelSchema),
});
export type LiveChannelsEvent = z.infer<typeof LiveChannelsEventSchema>;

/** `event: command`: a command whose status changed, in full. */
export const LiveCommandEventSchema = CommandSchema;
export type LiveCommandEvent = z.infer<typeof LiveCommandEventSchema>;

/** `event: engines`: a hint. The browser reads GET /orgs/:orgId/engines again. */
export const LiveEnginesEventSchema = z.strictObject({ engineIds: z.array(Uuid) });
export type LiveEnginesEvent = z.infer<typeof LiveEnginesEventSchema>;

/** GET /orgs/:orgId/channels?since=<ISO time>. Without `since`: every channel. */
export const ChannelChangesQuerySchema = z.object({ since: z.iso.datetime().optional() });

export const ChannelChangeSchema = ChannelSchema.extend({ engineId: Uuid });
export type ChannelChange = z.infer<typeof ChannelChangeSchema>;

/** The polling answer. Send `serverTime` as the next `since`. */
export const ChannelChangesResponseSchema = z.strictObject({
  serverTime: IsoTime,
  channels: z.array(ChannelChangeSchema),
});
export type ChannelChangesResponse = z.infer<typeof ChannelChangesResponseSchema>;

// ---------------------------------------------------------------------------------------
// M6 slice 6a: the routes the web app's new screens use. Everything a web session needs
// for them is in this section. Times are ISO strings; ids are UUIDs.

/** `event: gateways`: a hint. The browser reads GET /orgs/:orgId/gateways again. */
export const LiveGatewaysEventSchema = z.strictObject({ gatewayIds: z.array(Uuid) });
export type LiveGatewaysEvent = z.infer<typeof LiveGatewaysEventSchema>;

const Name = z.string().trim().min(1).max(200);

export const FacilityParamsSchema = z.object({ orgId: Uuid, facilityId: Uuid });
export const FacilitySchema = z.strictObject({
  id: Uuid,
  name: z.string(),
  partOf: Uuid.nullable(),
});
export type FacilityResponse = z.infer<typeof FacilitySchema>;

/** POST /orgs/:orgId/facilities. Admins at organization or operator level. Answers 201. */
export const CreateFacilityRequestSchema = z.strictObject({ name: Name });
export type CreateFacilityRequest = z.infer<typeof CreateFacilityRequestSchema>;

/** PATCH /orgs/:orgId/facilities/:facilityId: a new name. Answers the facility. */
export const RenameFacilityRequestSchema = z.strictObject({ name: Name });
export type RenameFacilityRequest = z.infer<typeof RenameFacilityRequestSchema>;

export const GatewayParamsSchema = z.object({ orgId: Uuid, gatewayId: Uuid });

export const GatewayStatusSchema = z.enum(['pending', 'active', 'revoked']);

export const GatewaySchema = z.strictObject({
  id: Uuid,
  facilityId: Uuid,
  name: z.string(),
  status: GatewayStatusSchema,
  /** True while this api holds a proved link of the gateway. */
  linkUp: z.boolean(),
  lastSeenAt: IsoTime.nullable(),
  reportedVersion: z.string().nullable(),
  certExpiresAt: IsoTime.nullable(),
  engineCount: z.number().int().nonnegative(),
  createdAt: IsoTime,
});
export type GatewayResponse = z.infer<typeof GatewaySchema>;

/** GET /orgs/:orgId/gateways. Every role except auditor. */
export const GatewaysResponseSchema = z.strictObject({ gateways: z.array(GatewaySchema) });
export type GatewaysResponse = z.infer<typeof GatewaysResponseSchema>;

/** POST /orgs/:orgId/gateways: a pending gateway and its one-time enrollment token. */
export const EnrollGatewayRequestSchema = z.strictObject({
  facilityId: Uuid,
  name: Name,
  /** How long the token can be used. Default 24, at most 168. */
  ttlHours: z.number().int().min(1).max(168).optional(),
});
export type EnrollGatewayRequest = z.infer<typeof EnrollGatewayRequestSchema>;

/**
 * The gateway release the Gateways screen builds its install lines for: the release tag and
 * the SHA-256 (lower-case hex) of that release's two installers. Public values, set on the
 * api by Linkworks (GATEWAY_RELEASE_VERSION, GATEWAY_INSTALL_SH_SHA256,
 * GATEWAY_INSTALL_PS1_SHA256).
 */
export const GatewayInstallSchema = z.strictObject({
  version: z.string().regex(/^gateway-v\d+\.\d+\.\d+$/),
  linuxSha256: z.string().regex(/^[0-9a-f]{64}$/),
  windowsSha256: z.string().regex(/^[0-9a-f]{64}$/),
});
export type GatewayInstall = z.infer<typeof GatewayInstallSchema>;

/**
 * 201. `token` is in this answer once and never again: only its hash is stored. `install`
 * is null when the api has no release set; an older api leaves it out.
 */
export const EnrollGatewayResponseSchema = z.strictObject({
  gatewayId: Uuid,
  token: z.string().min(1),
  expiresAt: IsoTime,
  install: GatewayInstallSchema.nullable().optional(),
});
export type EnrollGatewayResponse = z.infer<typeof EnrollGatewayResponseSchema>;

export const CommandStatusSchema = z.enum([
  'queued',
  'sent',
  'running',
  'succeeded',
  'failed',
  'expired',
  'cancelled',
  'refused',
]);

/**
 * GET /orgs/:orgId/commands: newest first, 100 at a time. `cursor` is the `nextCursor` of
 * the page before. Filters: an engine, a channel (its row id), a status.
 */
export const CommandsQuerySchema = z.strictObject({
  engine: Uuid.optional(),
  channel: Uuid.optional(),
  status: CommandStatusSchema.optional(),
  cursor: Uuid.optional(),
});
export type CommandsQuery = z.infer<typeof CommandsQuerySchema>;

export const CommandsResponseSchema = z.strictObject({
  commands: z.array(CommandSchema),
  /** Null on the last page. */
  nextCursor: Uuid.nullable(),
});
export type CommandsResponse = z.infer<typeof CommandsResponseSchema>;

/**
 * POST /orgs/:orgId/commands/:commandId/cancel answers 200 with the cancelled command
 * (CommandSchema), or 409 when the command is no longer queued.
 */
export const CancelCommandResponseSchema = CommandSchema;
export type CancelCommandResponse = z.infer<typeof CancelCommandResponseSchema>;

export const AuditActorTypeSchema = z.enum(['user', 'agent', 'gateway', 'system']);

/**
 * GET /orgs/:orgId/audit: newest first, 100 at a time. `before` is the `nextBefore` of the
 * page before (a seq). Filters: a time range, an actor type, an action prefix
 * (`command.` finds every command event), an engine, an outcome.
 */
export const AuditQuerySchema = z.strictObject({
  before: z.coerce.number().int().positive().optional(),
  from: z.iso.datetime().optional(),
  to: z.iso.datetime().optional(),
  actorType: AuditActorTypeSchema.optional(),
  action: z
    .string()
    .regex(/^[a-z0-9_.]{1,100}$/)
    .optional(),
  engine: Uuid.optional(),
  outcome: z
    .string()
    .regex(/^[a-z0-9_]{1,50}$/)
    .optional(),
});
export type AuditQuery = z.infer<typeof AuditQuerySchema>;

/** One event, as the table holds it. Parameters are never stored, so never returned. */
export const AuditEventSchema = z.strictObject({
  seq: z.number().int().positive(),
  occurredAt: IsoTime,
  actorType: AuditActorTypeSchema,
  actorId: Uuid.nullable(),
  onBehalfOfUserId: Uuid.nullable(),
  operatorAction: z.boolean(),
  action: z.string(),
  targetType: z.string().nullable(),
  targetId: z.string().nullable(),
  engineId: Uuid.nullable(),
  outcome: z.string(),
  durationMs: z.number().int().nullable(),
  correlationId: Uuid.nullable(),
});
export type AuditEventResponse = z.infer<typeof AuditEventSchema>;

export const AuditResponseSchema = z.strictObject({
  events: z.array(AuditEventSchema),
  /** Null on the last page. */
  nextBefore: z.number().int().positive().nullable(),
});
export type AuditResponse = z.infer<typeof AuditResponseSchema>;

/** GET /orgs/:orgId/audit/verify: the whole chain of the organization, walked now. */
export const AuditVerifyResponseSchema = z.strictObject({
  ok: z.boolean(),
  /** Events checked and found good. */
  count: z.number().int().nonnegative(),
  /** The seq of the head row; 0 for an empty chain. */
  headSeq: z.number().int().nonnegative(),
  /** The first seq at which the chain is broken; null when ok. */
  firstBrokenSeq: z.number().int().positive().nullable(),
});
export type AuditVerifyResponse = z.infer<typeof AuditVerifyResponseSchema>;

const Count = z.number().int().nonnegative();
const Named = z.strictObject({ id: Uuid, name: z.string() });

/** GET /orgs/:orgId/overview: counts from one read. Every role except auditor. */
export const OverviewResponseSchema = z.strictObject({
  serverTime: IsoTime,
  /** Online: state up or degraded. Offline: every other state, or none reported yet. */
  engines: z.strictObject({ online: Count, offline: Count }),
  /** By reported state, lower case; `unknown` when a channel has no state yet. */
  channels: z.array(z.strictObject({ state: z.string(), count: Count })),
  /** Silent: active, and not seen for more than 2 minutes. */
  gateways: z.strictObject({ active: Count, pending: Count, silent: Count }),
  /** Commands issued in the last 24 hours, by status. */
  commands: z.array(z.strictObject({ status: CommandStatusSchema, count: Count })),
  needsAttention: z.strictObject({
    offlineEngines: z.array(Named),
    silentGateways: z.array(Named),
    /** Channels whose state is `error`, with their engine. */
    errorChannels: z.array(Named.extend({ engineId: Uuid })),
  }),
});
export type OverviewResponse = z.infer<typeof OverviewResponseSchema>;

/** GET /orgs/:orgId/engines?includeRetired=true also lists retired engines. */
export const EnginesQuerySchema = z.strictObject({
  includeRetired: z.enum(['true', 'false']).optional(),
});
export type EnginesQuery = z.infer<typeof EnginesQuerySchema>;

/**
 * POST /orgs/:orgId/engines/:engineId/retire answers 200. Final. 409 when the engine is
 * already retired, or while one of its commands is sent or running.
 */
export const RetireEngineResponseSchema = z.strictObject({
  engineId: Uuid,
  retiredAt: IsoTime,
  /** The queued commands that were cancelled with it. */
  cancelledCommandIds: z.array(Uuid),
});
export type RetireEngineResponse = z.infer<typeof RetireEngineResponseSchema>;
