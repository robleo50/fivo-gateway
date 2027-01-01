import { z } from 'zod';
import { codeViewSchema } from './code-view';
import { AgentCeilingSchema, AgentControlLevelSchema } from './agent-control';
import { HISTORY_GRANULARITIES } from './agent-tools';
import { SAVED_MAPS_RELEASED } from './saved-maps-release';
import {
  ENROLLMENT_MAX_TTL_HOURS,
  GATEWAY_DOWN_LONG_DAYS,
  GATEWAY_DOWN_LONG_DAYS_MAX,
  GATEWAY_DOWN_LONG_DAYS_MIN,
  GATEWAY_LINK_STATES,
  GatewayLabelSchema,
} from './gateway-labels';
import { ENGINE_FAMILIES } from './supported-engine-versions';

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
export * from './add-engine';
// M23: the one compare of two engine addresses (the gateway and Fivo Connect).
export * from './engine-address';
// M11 IS1: the inventory facts of an engine and the `facts` frame.
export * from './inventory';
export * from './connection-security';
// M13 CC3: certificate metadata and the `certificates` frame.
export * from './certificates';
export * from './certificate-store-words';
export * from './code-reader-release';
export * from './code-uses';
export * from './code-view-release';
// M15: the renewal of an own, self-signed certificate (record, codes, schedule, commands).
export * from './certificate-renewal';
export * from './certificate-assign';
// M35 F2a: the fix job, a fix from the map that needs more than one command.
export * from './fix-jobs';
export * from './plan-fix';
// Whether a fix can be started from the map: no.
export * from './topology-fixes-release';
// M35 F2a: what the preview of "secure a connection" answers.
export * from './secure-connection-preview';
export * from './certificate-assign-person';
export * from './certificate-by-hand';
export * from './certificate-create';
// M29 C1: the Certificates page and fivo_certificate_overview.
export * from './certificate-overview';
export * from './certificate-automation';
export * from './certificate-presented';
// M13 CC2: the TLS handshake probe and the `tls_probes` frame.
export * from './tls-probes';
// M13 CC4: the engine access audit and the `access` frame.
export * from './access';
// M32 R1: the engine plugin's contract, chain check and frames.
export * from './engine-plugin';
export * from './engine-plugin-card';
export * from './engine-database';
export * from './engine-database-setup';
// M30 L3 part 2: what Fivo answers about an engine's own database.
export * from './engine-database-answers';
export * from './engine-database-api';
// M30 L6: the databases beside an engine.
export * from './supporting-databases';
export * from './supporting-databases-release';
export * from './supporting-database-words';
export * from './supporting-database-setup';
// M30 L6 part C: what Fivo answers about them, to people and to agents.
export * from './supporting-databases-api';
// M17 F1: the `deployments` frame of the gateway.
export * from './deployments';
export * from './sealing';
// M7: the read tools of /mcp (names, limits, instructions, strict schemas).
export * from './agent-tools';
// M28: the two tools and the instructions of the second MCP address, /mcp/code.
export * from './code-tools';
export * from './channel-activity';
export * from './agent-control';
// M12 A1: gateway labels, the feature minimums and their limits.
export * from './gateway-labels';
export * from './approvals';
// M13 CC1e: compliance findings for people (the routes and the Compliance page).
export * from './compliance';
// M14 CC5: asset inventory, the PHI flow map and the supported-versions list.
export * from './supported-engine-versions';
export * from './known-engine-flaws';
// M25 K2: the rules the compliance checks give evidence for, with status and date.
export * from './compliance-rules';
export * from './asset-inventory';
// M17 F2: the links between the channels of one engine, derived when read.
export * from './channel-links';
export * from './channel-changes';
export * from './address-changes';
// M34 T3: the answer of the Topology map, and a made-up example of it for tests.
export * from './topology';
// M35 O2: what one channel reads and writes (openspec change topology-script-reader).
export * from './channel-uses';
export * from './topology-example';
export * from './connection-list';
export * from './topology-views';
// M35 step 5: one row for each engine and day, with a map when it changed (topology-stored-map).
export * from './saved-maps-release';
export * from './topology-saved-map';
// M17 F10: partners, channel contexts, suggestions and proposals.
export * from './channel-context';
// M14 CC8: the evidence pack (the document, its statement, caps and route shapes).
export * from './evidence-pack';
export * from './alert-rules';
// M10 AC2a: the live engine reads (read commands, args and result field lists).
export * from './engine-reads';
// M10 AC2b: the 21 read tools on /mcp (names, inputs, outputs, text, refusals).
export * from './engine-read-tools';
// M20 U1: the same reads for signed-in people (route params and answers).
export * from './people-engine-reads';
// M20 U7a: message content for named content viewers (routes, switch, viewers, refusals).
export * from './message-content';
// M26: what Setup, Roles reads and sets.
export * from './roles-access';
// M38 C1a: the switch "AI channel changes" and the channel lock.
export * from './ai-channel-changes';
// M10 AC5: backup commands (whole definitions, gateway -> hub only, encrypted at the hub).
export * from './engine-backups';
// M10 AC6b1: enable, initial state, reprocess and clear statistics (agents only).
export * from './agent-changes';
export * from './agent-updates';
export * from './code-view';
export * from './safe-view';
export * from './change-check';
export * from './safe-view-answer';
export * from './safe-view-inventory';
export * from './safe-view-sentence';
export * from './safe-view-sets';
// M30 L4a: Safe view of one message (structure, made-up values, stand-ins, findings).
export * from './stand-ins';
export * from './message-view-lists';
export * from './message-view-values';
export * from './message-view-hl7';
export * from './message-view-tree';
export * from './message-view';
export * from './channel-save';
export * from './pruning-limit';
export * from './message-writes';
export * from './engine-tab-save';
export * from './server-settings';
export * from './engine-alerts';
export * from './engine-alert-ends';
export * from './certificate-assignment';
export * from './agent-import';
// M20 U5c: a person creates a channel (new, clone, import) and exports one.
export * from './channel-create';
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

/**
 * Every refusal has this shape. The code says what kind; it never says why in detail.
 * `reason` (M8g) is a second fixed code on a few refusals whose cause the person can fix
 * (for example `port_not_allowed`); it is never free text.
 */
export const ErrorResponseSchema = z.object({
  reason: z
    .string()
    .regex(/^[a-z0-9_]{1,64}$/)
    .optional(),
  error: z.enum([
    'invalid_request',
    'invalid_credentials',
    'unauthenticated',
    'password_change_required',
    'second_factor_setup_required',
    'fresh_check_required',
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

// M21 S1: the second sign-in step (authenticator app).

/**
 * The cookie between the right password and the code. It opens nothing but
 * POST /auth/sign-in/code: it is not a session and no other route reads it.
 */
export const SIGN_IN_STEP_COOKIE_NAME = '__Host-fivo_step';
/** The cookie of a remembered browser: it skips the code at sign-in, nothing else. */
export const REMEMBER_COOKIE_NAME = '__Host-fivo_remember';

/** The 202 answer of POST /auth/sign-in when a code is needed. No session exists yet. */
export const SignInStepResponseSchema = z.strictObject({
  secondFactor: z.literal('code_required'),
});
export type SignInStepResponse = z.infer<typeof SignInStepResponseSchema>;

/** POST /auth/sign-in/code: a 6-digit code from the app, or a backup code. */
export const SignInCodeRequestSchema = z.strictObject({
  code: z.string().min(1).max(64),
  /** Remember this browser (SECOND_FACTOR_REMEMBER_HOURS). */
  remember: z.boolean().optional(),
});
export type SignInCodeRequest = z.infer<typeof SignInCodeRequestSchema>;

/** GET /auth/second-factor. */
export const SecondFactorStatusResponseSchema = z.strictObject({
  required: z.boolean(),
  enrolled: z.boolean(),
  backupCodesLeft: z.number().int().min(0),
  keyAvailable: z.boolean(),
  rememberHours: z.number().int().min(0),
  /** M21 S2: wrong codes and wrong passwords inside a session in the last 24 hours. */
  wrongTries: z.number().int().min(0),
});

// M21 S2: a fresh check (the password, and a code when the person has an app) before a
// sensitive action. A guarded route answers 403 `fresh_check_required` until the session
// holds a check that is at most FRESH_CHECK_MINUTES old.

export const FRESH_CHECK_MINUTES = 10;

/** At this many wrong tries in 24 hours the Members screen and "Your account" say so. */
export const WRONG_TRIES_NOTICE = 10;

/**
 * The one list of actions that need a fresh check. The name goes into the audit row of the
 * check. See "Fresh check" in the design of openspec change m21-authenticator-sign-in.
 */
export const FRESH_CHECK_ACTIONS = [
  'sign_in_reset',
  'agent_token_issue',
  'member_add',
  'member_role_change',
  'agent_ceiling_raise',
  'engine_agent_level_raise',
  'approval_tier_3_4',
  'message_open',
  'content_viewer_name',
  'content_switch_on',
  // M20: a person's own writes to an engine, one per kind of write. The same change as an
  // agent's tier 3 or 4 change, so the same check.
  'channel_save',
  'channel_create',
  'engine_tab_save',
  'definition_rollback',
  'message_write',
  // M23: a standing permission for an agent to add engines.
  'agent_engine_permission_give',
  // M38 C1a: the switch "AI channel changes" back to Yes.
  'ai_channel_changes_allow',
  // M38 C1b: opening or widening an agent's code view.
  'agent_code_view_open',
] as const;
export type FreshCheckAction = (typeof FRESH_CHECK_ACTIONS)[number];

/** POST /auth/fresh-check. `code` only for a person who has an authenticator app. */
export const FreshCheckRequestSchema = z.strictObject({
  password: z.string().min(1).max(1024),
  code: z.string().min(1).max(64).optional(),
  action: z.enum(FRESH_CHECK_ACTIONS),
});
export type FreshCheckRequest = z.infer<typeof FreshCheckRequestSchema>;

/** Its answer: until when the check holds for this session. */
export const FreshCheckResponseSchema = z.strictObject({ until: z.string() });
export type FreshCheckResponse = z.infer<typeof FreshCheckResponseSchema>;
export type SecondFactorStatusResponse = z.infer<typeof SecondFactorStatusResponseSchema>;

/**
 * POST /auth/second-factor/setup. Empty for a first setup; replacing an app needs the
 * current password and a current code from that app.
 */
export const SecondFactorSetupRequestSchema = z.strictObject({
  currentPassword: z.string().min(1).max(1024).optional(),
  code: z.string().min(1).max(64).optional(),
});
export type SecondFactorSetupRequest = z.infer<typeof SecondFactorSetupRequestSchema>;

/** Its answer, once: the key and the setup address the browser draws as a QR image. */
export const SecondFactorSetupResponseSchema = z.strictObject({
  secret: z.string(),
  otpauthUri: z.string(),
  expiresAt: z.string(),
});
export type SecondFactorSetupResponse = z.infer<typeof SecondFactorSetupResponseSchema>;

/** POST /auth/second-factor/setup/confirm. */
export const SecondFactorConfirmRequestSchema = z.strictObject({
  code: z.string().min(1).max(64),
});
export type SecondFactorConfirmRequest = z.infer<typeof SecondFactorConfirmRequestSchema>;

/** POST /auth/second-factor/backup-codes: the current password and a current code. */
export const BackupCodesRequestSchema = z.strictObject({
  currentPassword: z.string().min(1).max(1024),
  code: z.string().min(1).max(64),
});
export type BackupCodesRequest = z.infer<typeof BackupCodesRequestSchema>;

/** Eight backup codes, shown once (after a setup, and after new ones were asked for). */
export const BackupCodesResponseSchema = z.strictObject({
  backupCodes: z.array(z.string()),
});
export type BackupCodesResponse = z.infer<typeof BackupCodesResponseSchema>;

/** The answer of POST /orgs/:orgId/members/:membershipId/sign-in-reset, once. */
export const SignInResetResponseSchema = z.strictObject({
  oneTimePassword: z.string(),
});
export type SignInResetResponse = z.infer<typeof SignInResetResponseSchema>;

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
  /**
   * The person's second sign-in step (M21). setupRequired: SECOND_FACTOR is required and
   * there is no app yet, so every route but the setup refuses.
   */
  secondFactor: z.object({ enrolled: z.boolean(), setupRequired: z.boolean() }).optional(),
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
  /**
   * M21 S2: true when the person had WRONG_TRIES_NOTICE or more wrong codes or session
   * passwords in the last 24 hours and the asking admin covers every membership of the person.
   */
  manyWrongTries: z.boolean().optional(),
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
  /** M10 AC1c: the agent's control ceiling. */
  ceiling: AgentCeilingSchema,
  /** M38 C1b: what the agent sees of channel code. */
  codeView: codeViewSchema,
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
  /**
   * M22 O1: the engine family, `mirth` or `oie`; default `mirth`. A manual registration has
   * no evidence read on the engine, so the admin says which it is.
   */
  engineFamily: z.enum(ENGINE_FAMILIES).optional(),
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

/** An engine's data classification (db/migrations/0004). Anything but test is a customer engine. */
export const PHI_CLASSIFICATIONS = ['none', 'test', 'phi'] as const;
export const PhiClassificationSchema = z.enum(PHI_CLASSIFICATIONS);
export type PhiClassification = z.infer<typeof PhiClassificationSchema>;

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
  /** M10 AC1c: none, test or phi. Anything but test is a customer engine (D-51). */
  phiClassification: PhiClassificationSchema,
  /** M10 AC1c: the agent control level an operator admin set; off when none. */
  agentLevel: AgentControlLevelSchema,
});
export type EngineResponse = z.infer<typeof EngineSchema>;

/** GET /orgs/:orgId/engines. */
export const EnginesResponseSchema = z.strictObject({ engines: z.array(EngineSchema) });
export type EnginesResponse = z.infer<typeof EnginesResponseSchema>;

/**
 * A channel's group on its engine (M17 F8): the engine's own id of the group and its name.
 * `name` is null when the engine gave none; a display then shows the id.
 */
export const ChannelGroupRefSchema = z.strictObject({
  id: z.string(),
  name: z.string().nullable(),
});
export type ChannelGroupRef = z.infer<typeof ChannelGroupRefSchema>;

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
  /** M17 F8: null for a channel in no group (the engine's Default Group), never told by name. */
  group: ChannelGroupRefSchema.nullable(),
  /**
   * M27 (m27-deploy-facts): the channel's current deployment as its engine's gateway reported
   * it. Each is null when it is not known: the channel is not deployed, or the gateway reports
   * no deployments. Null never means 0.
   */
  /** The engine's own deployment time. */
  deployedAt: IsoTime.nullable(),
  /** The saved revision that is deployed; null also while the gateway could not prove it. */
  deployedRevision: z.number().int().nullable(),
  /** Saves since the deployment (the engine's revision delta). */
  savesSinceDeploy: z.number().int().nullable(),
  /** A code template the channel uses was saved after the deployment. */
  codeTemplatesChanged: z.boolean().nullable(),
  /** The engine's lifetime counters; null when its gateway reports none. */
  lifetime: z
    .strictObject({
      received: z.number().nullable(),
      filtered: z.number().nullable(),
      sent: z.number().nullable(),
      errored: z.number().nullable(),
    })
    .nullable(),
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
export const LIVE_EVENT_NAMES = [
  'hello',
  'channels',
  'command',
  'engines',
  'gateways',
  // M9c.
  'alerts',
] as const;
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

/** `event: alerts` (M9c): a hint. The browser reads its alert lists again. Ids only (D-30). */
export const LiveAlertsEventSchema = z.strictObject({ alertIds: z.array(Uuid) });
export type LiveAlertsEvent = z.infer<typeof LiveAlertsEventSchema>;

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

/** The host facts of a gateway as the web app reads them. Every value may be unknown. */
export const GatewayHostSchema = z.strictObject({
  hostname: z.string().nullable(),
  os: z.string().nullable(),
  arch: z.string().nullable(),
  addresses: z.array(z.string()),
  installKind: z.enum(['systemd', 'windows-service', 'docker', 'manual']).nullable(),
  runtime: z.string().nullable(),
  startedAt: IsoTime.nullable(),
  /** The switch on the host itself. */
  remoteUpdate: z.enum(['allowed', 'off']).nullable(),
  lastUpdate: z
    .strictObject({
      version: z.string(),
      outcome: z.enum(['succeeded', 'rolled_back', 'failed']),
      at: IsoTime,
    })
    .nullable(),
});
export type GatewayHost = z.infer<typeof GatewayHostSchema>;

/**
 * A remote update: `requested` until the gateway has staged it, `restarting` until it links
 * again, then `succeeded` or `failed`. `reason` is a fixed code (for example `rolled_back`,
 * `no_link_after_update`, `hash_mismatch`, `too_old`), never free text.
 */
export const GatewayUpdateSchema = z.strictObject({
  commandId: Uuid,
  version: z.string(),
  state: z.enum(['requested', 'restarting', 'succeeded', 'failed']),
  reason: z.string().nullable(),
  requestedAt: IsoTime,
  updatedAt: IsoTime,
});
export type GatewayUpdate = z.infer<typeof GatewayUpdateSchema>;

/** PATCH /orgs/:orgId/gateways/:gatewayId: notes and the remote-update switch. Admins. */
export const ChangeGatewayRequestSchema = z
  .strictObject({
    /** Empty text clears the notes. */
    notes: z.string().max(500).optional(),
    remoteUpdateEnabled: z.boolean().optional(),
  })
  .refine((body) => body.notes !== undefined || body.remoteUpdateEnabled !== undefined, {
    message: 'nothing to change',
  });
export type ChangeGatewayRequest = z.infer<typeof ChangeGatewayRequestSchema>;

/** POST /orgs/:orgId/gateways/:gatewayId/update answers 202. Admins. No request body. */
export const UpdateGatewayResponseSchema = z.strictObject({
  commandId: Uuid,
  /** The release the gateway was asked to move to. */
  version: z.string(),
});
export type UpdateGatewayResponse = z.infer<typeof UpdateGatewayResponseSchema>;

export const GatewaySchema = z.strictObject({
  id: Uuid,
  facilityId: Uuid,
  name: z.string(),
  status: GatewayStatusSchema,
  /** True while this api holds a proved link of the gateway. */
  linkUp: z.boolean(),
  /** The link as last recorded on the row (M9a), and when it last changed. */
  linkState: z.enum(GATEWAY_LINK_STATES),
  linkChangedAt: IsoTime.nullable(),
  lastSeenAt: IsoTime.nullable(),
  reportedVersion: z.string().nullable(),
  certExpiresAt: IsoTime.nullable(),
  engineCount: z.number().int().nonnegative(),
  createdAt: IsoTime,
  /** Where the gateway runs, as it reported at its last link (M8f). Null before that. */
  host: GatewayHostSchema.nullable(),
  reportedHostAt: IsoTime.nullable(),
  /** The address the edge saw the link come from, when the edge gave one. */
  seenFrom: z.string().nullable(),
  /** Free text for people, at most 500 characters. */
  notes: z.string().max(500).nullable(),
  /** The switch in Fivo: off means no update is ever sent to this gateway. */
  remoteUpdateEnabled: z.boolean(),
  /** The last remote update asked for, and how it went. Null when there was none. */
  update: GatewayUpdateSchema.nullable(),
  /**
   * What is wrong with this row and what to do next (M12 A1), in the fixed label order.
   * Computed at read time from the row; empty for a healthy or a revoked gateway.
   */
  labels: z.array(GatewayLabelSchema),
});
export type GatewayResponse = z.infer<typeof GatewaySchema>;

/**
 * The read-only check scripts of a gateway release (M12 B): the release tag and the SHA-256
 * (lower-case hex) of `fivo-gateway-check.ps1` and `fivo-gateway-check.sh`, each null when
 * that one is not known. Public values: a tag and hashes of public files.
 */
export const GatewayCheckSchema = z.strictObject({
  version: z.string().regex(/^gateway-v\d+\.\d+\.\d+$/),
  windowsSha256: z
    .string()
    .regex(/^[0-9a-f]{64}$/)
    .nullable(),
  linuxSha256: z
    .string()
    .regex(/^[0-9a-f]{64}$/)
    .nullable(),
});
export type GatewayCheck = z.infer<typeof GatewayCheckSchema>;

/** GET /orgs/:orgId/gateways. Every role except auditor. */
export const GatewaysResponseSchema = z.strictObject({
  gateways: z.array(GatewaySchema),
  /** The release the api would update a gateway to (`gateway-v1.2.3`), or null when not set. */
  latestVersion: z.string().nullable(),
  /**
   * The check scripts of that release ("Check a machine"), or null when there is no release
   * or it has neither script. An api from before M12 B leaves it out.
   */
  check: GatewayCheckSchema.nullable().optional(),
});
export type GatewaysResponse = z.infer<typeof GatewaysResponseSchema>;

/** POST /orgs/:orgId/gateways: a pending gateway and its one-time enrollment token. */
export const EnrollGatewayRequestSchema = z.strictObject({
  facilityId: Uuid,
  name: Name,
  /** How long the token can be used. Default 24, at most 168. */
  ttlHours: z.number().int().min(1).max(ENROLLMENT_MAX_TTL_HOURS).optional(),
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

// ---------------------------------------------------------------------------------------
// M8 slice 8g: add a Mirth engine from the Gateways page. The gateway finds the engine's
// certificate, server id and version itself (`gateway.discover_engine`).
// ---------------------------------------------------------------------------------------

/**
 * POST /orgs/:orgId/gateways/:gatewayId/engine-discoveries/prepare answers 201: the id the
 * new engine will get and the gateway's sealing public key. The browser seals the Mirth login
 * to that key with exactly these three ids bound in. Admins at organization or operator
 * level. No request body. The prepared id can be used once, until `expiresAt`.
 */
export const PrepareEngineDiscoveryResponseSchema = z.strictObject({
  engineId: Uuid,
  /** The gateway's X25519 public key, raw 32 bytes, base64url. Public. */
  sealingPublicKey: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
  orgId: Uuid,
  gatewayId: Uuid,
  expiresAt: IsoTime,
});
export type PrepareEngineDiscoveryResponse = z.infer<typeof PrepareEngineDiscoveryResponseSchema>;

/**
 * POST /orgs/:orgId/gateways/:gatewayId/engine-discoveries answers 202. `baseUrl` is
 * `https://host:port` and nothing else; the port is 443 or 8000 to 9999. `credentials` is
 * the sealed login: Fivo cannot open it. Refusals carry a `reason`: `bad_address`,
 * `port_not_allowed`, `not_linked`, `gateway_not_active`, `not_prepared`, `name_taken`,
 * `rate_limited`, `unknown_facility`.
 */
export const RequestEngineDiscoveryRequestSchema = z.strictObject({
  engineId: Uuid,
  name: z.string().trim().min(1).max(200),
  baseUrl: z.string().min(1).max(300),
  credentials: UploadEngineCredentialsRequestSchema,
  /** Default: the gateway's facility. */
  facilityId: Uuid.optional(),
});
export type RequestEngineDiscoveryRequest = z.infer<typeof RequestEngineDiscoveryRequestSchema>;

export const RequestEngineDiscoveryResponseSchema = z.strictObject({ commandId: Uuid });
export type RequestEngineDiscoveryResponse = z.infer<typeof RequestEngineDiscoveryResponseSchema>;

export const EngineDiscoveryParamsSchema = z.object({
  orgId: Uuid,
  gatewayId: Uuid,
  commandId: Uuid,
});

/**
 * GET /orgs/:orgId/gateways/:gatewayId/engine-discoveries/:commandId: how a discovery is
 * going. `working` until the gateway has answered and the engine is registered; then `added`
 * (with the engine) or `failed` (with a fixed `code`: one of the gateway's failure codes
 * `unreachable`, `tls_failed`, `not_mirth`, `login_refused`, `timeout`, `address_mismatch`,
 * `cert_mismatch` (M23: the login was sealed for another address or certificate), or `too_old`,
 * `bad_args`, `expired`, `cancelled`, `server_id_conflict`, `name_taken`, `not_registered`).
 * Never the sealed login, never the Mirth user name.
 */
export const EngineDiscoverySchema = z.strictObject({
  commandId: Uuid,
  engineId: Uuid,
  state: z.enum(['working', 'added', 'failed']),
  code: z.string().nullable(),
  /** Set when `added`. The fingerprint is the certificate SHA-256 now pinned. */
  engine: z
    .strictObject({
      id: Uuid,
      name: z.string(),
      version: z.string().nullable(),
      serverId: z.string(),
      fingerprint: z.string(),
    })
    .nullable(),
  /** Set when `code` is `server_id_conflict`: the engine that already has this server id. */
  conflictEngine: z.strictObject({ id: Uuid, name: z.string() }).nullable(),
});
export type EngineDiscoveryResponse = z.infer<typeof EngineDiscoverySchema>;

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
 * (`command.` finds every command event), one actor (its id), an engine, an outcome.
 */
export const AuditQuerySchema = z.strictObject({
  before: z.coerce.number().int().positive().optional(),
  from: z.iso.datetime().optional(),
  to: z.iso.datetime().optional(),
  actorType: AuditActorTypeSchema.optional(),
  actorId: Uuid.optional(),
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

/**
 * One event, as the table holds it, plus the actor's name. Parameters are never stored, so
 * never returned. `actorName` is not in the audit table: it is read at request time, under
 * the caller's row-level security, and is null when the caller may not read the actor's row
 * (the web app then shows the kind and a short id). It is never an e-mail address.
 */
export const AuditEventSchema = z.strictObject({
  seq: z.number().int().positive(),
  occurredAt: IsoTime,
  actorType: AuditActorTypeSchema,
  actorId: Uuid.nullable(),
  actorName: z.string().nullable(),
  onBehalfOfUserId: Uuid.nullable(),
  operatorAction: z.boolean(),
  action: z.string(),
  targetType: z.string().nullable(),
  targetId: z.string().nullable(),
  engineId: Uuid.nullable(),
  outcome: z.string(),
  durationMs: z.number().int().nullable(),
  correlationId: Uuid.nullable(),
  /**
   * M27 U2: the names of what the event was done to, read at request time as the caller and
   * only for an admin of the organization; an auditor's answer has no such field. Optional
   * so that the web app and the api may deploy a minute apart. Names and a command's tool
   * code only: never a reason, an argument, an address, a setting's value or an e-mail.
   */
  target: z
    .strictObject({
      name: z.string().nullable(),
      channel: z.string().nullable(),
      engine: z.string().nullable(),
      tool: z.string().nullable(),
    })
    .optional(),
});
export type AuditEventResponse = z.infer<typeof AuditEventSchema>;

export const AuditResponseSchema = z.strictObject({
  events: z.array(AuditEventSchema),
  /** Null on the last page. */
  nextBefore: z.number().int().positive().nullable(),
});
export type AuditResponse = z.infer<typeof AuditResponseSchema>;

/** Why a chain check failed (packages/audit VerifyReason). */
export const AUDIT_VERIFY_REASONS = [
  'hash_mismatch',
  'prev_hash_mismatch',
  'seq_gap',
  'head_mismatch',
  'head_missing',
  'checkpoint_signature_invalid',
  'checkpoint_untrusted_key',
  'checkpoint_link_broken',
  'checkpoint_mismatch',
] as const;
export type AuditVerifyReason = (typeof AUDIT_VERIFY_REASONS)[number];

/** The audit retention of an organization, in whole days (M14 CC6, 0066). */
export const RETENTION_AUDIT_DAYS = { min: 2190, max: 10950, default: 2190 } as const;

/** GET and PUT /orgs/:orgId/settings/retention answer this. */
export const RetentionSettingResponseSchema = z.strictObject({
  retentionAuditDays: z.number().int(),
  range: z.strictObject({ min: z.number().int(), max: z.number().int() }),
  /** When the organization's settings were last changed; null when never. */
  updatedAt: IsoTime.nullable(),
  /** True for an admin at organization or operator level. */
  canEdit: z.boolean(),
});
export type RetentionSettingResponse = z.infer<typeof RetentionSettingResponseSchema>;

/**
 * PUT /orgs/:orgId/settings/retention: an admin at organization or operator level. 400 with
 * reason `retention_out_of_range` outside 2190 to 10950 whole days.
 */
export const SetRetentionRequestSchema = z.strictObject({
  retentionAuditDays: z.number(),
});
export type SetRetentionRequest = z.infer<typeof SetRetentionRequestSchema>;

/** How often the compliance watcher runs for an organization, in whole hours (M14 CC7, 0067). */
export const COMPLIANCE_WATCH_HOURS = { min: 1, max: 168, default: 24 } as const;

/** The fixed codes a watcher run ends with when its outcome is `error`. */
export const COMPLIANCE_WATCH_ERROR_CODES = ['run_failed', 'run_interrupted'] as const;

/** One watcher run: times, counts and fixed codes only. */
export const ComplianceWatchRunSchema = z.strictObject({
  startedAt: IsoTime,
  /** Null while the run is under way. */
  finishedAt: IsoTime.nullable(),
  outcome: z.enum(['ok', 'error']).nullable(),
  errorCode: z.string().max(32).nullable(),
  enginesChecked: z.number().int(),
  /** Gateways asked to run their TLS probe pass again. */
  probesRequested: z.number().int(),
  /** Gateways not asked, per reason; their engines were checked on stored facts. */
  gatewaysOffline: z.number().int(),
  gatewaysOutdated: z.number().int(),
  gatewaysRevoked: z.number().int(),
  findingsOpened: z.number().int(),
  findingsResolved: z.number().int(),
});
export type ComplianceWatchRun = z.infer<typeof ComplianceWatchRunSchema>;

/** GET and PUT /orgs/:orgId/settings/compliance-watch answer this. */
export const ComplianceWatchSettingResponseSchema = z.strictObject({
  complianceWatchHours: z.number().int(),
  range: z.strictObject({ min: z.number().int(), max: z.number().int() }),
  /** True for an admin at organization or operator level. */
  canEdit: z.boolean(),
  /** The newest run, or null when the watcher has not run for the organization yet. */
  lastRun: ComplianceWatchRunSchema.nullable(),
});
export type ComplianceWatchSettingResponse = z.infer<typeof ComplianceWatchSettingResponseSchema>;

/**
 * PUT /orgs/:orgId/settings/compliance-watch: an admin at organization or operator level.
 * 400 with reason `compliance_watch_out_of_range` outside 1 to 168 whole hours.
 */
export const SetComplianceWatchRequestSchema = z.strictObject({
  complianceWatchHours: z.number(),
});
export type SetComplianceWatchRequest = z.infer<typeof SetComplianceWatchRequestSchema>;

/**
 * What each compliance check found, in plain words: our own fixed text, for the alert of a
 * finding and its notification. Never evidence.
 */
export const COMPLIANCE_CHECK_TITLES: Readonly<Record<string, string>> = {
  // M32 R1c: what Fivo makes of the engine plugin's record.
  'plugin.chain_broken': 'The plugin’s record of changes has a break',
  'plugin.gone': 'The Fivo plugin is no longer on the engine',
  'plugin.records_lost': 'The plugin lost entries of its record',
  'plugin.guard_off': 'The plugin’s guard or its rules are not working',
  'plugin.changed_outside': 'Channels were saved or deployed outside Fivo',
  'plugin.event_flood': 'An engine wrote more events in a day than Fivo keeps one by one',
  'plugin.rule_hit.outside_no_tls': 'A saved channel sends outside the network without encryption',
  // Ended (D-266): no pass opens it. The words are for a finding or an evidence pack of before.
  'plugin.rule_hit.new_outside_address':
    'A saved channel used a new outside address (Fivo no longer checks this)',
  'plugin.rule_hit.tls_checks_off': 'A saved channel has its certificate checks switched off',
  'plugin.rule_hit.retention_short': 'A saved channel keeps its messages for too short a time',
  'plugin.rule_hit.broken_route': 'A saved channel routes to a channel that does not exist',
  'plugin.rule_hit.address_at_run_time': 'A saved channel builds an address when a message runs',
  'access.failed_login_burst': 'Many failed logins within an hour',
  'access.default_admin': 'The default admin account is in use',
  'access.shared_account': 'An account is used from several addresses',
  'access.dormant_account': 'An account has not been used for 90 days',
  'access.after_hours': 'Logins outside business hours',
  'access.event_retention_short': 'The engine keeps its events for less than the retention period',
  'access.mfa_not_reported': 'Multi-factor authentication is not reported',
  'cert.expiring': 'Certificate expires within 30 days',
  'cert.expired': 'Certificate has expired',
  'cert.expired_unused': 'Expired certificates left on the engine',
  'cert.weak_key': 'Certificate has a weak key or signature',
  'cert.inventory_partial': 'Certificate inventory is incomplete',
  'cert.renewal_blocked': 'Certificate renewal is blocked and needs a person',
  'cert.renewal_unknown_trust': 'A certificate was renewed: look at connectors on other engines',
  'engine.encryption_key_short': 'Encryption key is shorter than 256 bits',
  'engine.export_unencrypted': 'Exports are not encrypted',
  'engine.properties_unencrypted': 'Stored properties are not encrypted',
  'engine.smtp_plaintext': 'SMTP is sent without encryption',
  'engine.auto_logoff_off': 'Administrator auto-logout is off or over 15 minutes',
  'engine.login_notification_off': 'Login notification is off',
  'engine.gateway_uses_admin': 'The gateway signs in with an admin account',
  'engine.unsupported_version': 'The engine version is not supported',
  'engine.known_flaw': 'The engine version has published security flaws',
  'tls.plaintext_phi': 'A connection is not encrypted',
  'tls.plaintext': 'A connection without patient data is not encrypted',
  'tls.old_version': 'A connection uses an old TLS version',
  'tls.weak_cipher': 'A connection uses a weak cipher',
  'tls.config_mismatch': 'A connector setting and its handshake disagree',
  'tls.chain_invalid': 'A certificate chain is not valid',
  'tls.admin_plain_http': 'The engine admin server answers without TLS',
  // M30 L3: the engine's own database. Plain words; they name no table.
  'database.login_too_wide': 'The gateway refused the database login for the rights it holds',
  'dbhealth.channels_not_granted': 'Channels the database login cannot read yet',
  'dbhealth.queue_old': 'Messages have waited in a queue for over an hour',
  'dbhealth.sessions_blocked': 'Database sessions are blocked by a lock',
  'dbhealth.connections_near_limit': 'The database is close to its connection limit',
  'dbhealth.database_up_engine_down': 'The database answers but the engine is down',
  'dbhealth.pruning_behind': 'Stored messages grow and pruning does not keep up',
};
/** The title of a check, or fixed words for an id this build does not know. */
export const complianceCheckTitle = (checkId: string | null): string =>
  (checkId === null ? undefined : COMPLIANCE_CHECK_TITLES[checkId]) ?? 'Compliance check';

/** GET /orgs/:orgId/audit/verify: the whole chain of the organization, walked now. */
export const AuditVerifyResponseSchema = z.strictObject({
  ok: z.boolean(),
  /** Events checked and found good. */
  count: z.number().int().nonnegative(),
  /** The seq of the head row; 0 for an empty chain. */
  headSeq: z.number().int().nonnegative(),
  /** The first seq at which the chain is broken; null when ok. */
  firstBrokenSeq: z.number().int().positive().nullable(),
  /** Why it is broken, as a fixed code; null when ok. */
  reason: z.enum(AUDIT_VERIFY_REASONS).nullable(),
  /**
   * M14 CC6: the signed checkpoint the check started from, when events up to `seq` were
   * removed under the retention policy; null for a trail that still starts at 1.
   */
  checkpoint: z.strictObject({ seq: z.number().int().positive(), createdAt: IsoTime }).nullable(),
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

// ---------------------------------------------------------------------------------------
// M9 slice 9a: history settings and the worker principal ("Turn on alerting").
// ---------------------------------------------------------------------------------------

const RetentionDays = z.number().int().min(1).max(3650);
const RetentionRange = z.strictObject({ default: Count, min: Count, max: Count });

/**
 * GET and PATCH /orgs/:orgId/history-settings answer this. Admins at organization or
 * operator level. `ranges` are the days an admin may choose from, per level.
 */
export const HistorySettingsResponseSchema = z.strictObject({
  /** An IANA zone name: where the organization's day starts. */
  timeZone: z.string(),
  retentionDays: z.strictObject({
    minute: RetentionDays,
    hour: RetentionDays,
    day: RetentionDays,
    /** State transitions, engine and gateway link events. */
    event: RetentionDays,
    /** Alerts, their timelines and deliveries. */
    alert: RetentionDays,
  }),
  ranges: z.strictObject({
    minute: RetentionRange,
    hour: RetentionRange,
    day: RetentionRange,
    event: RetentionRange,
    alert: RetentionRange,
  }),
  /** Null until an admin has saved the settings once: the defaults are in force. */
  updatedAt: IsoTime.nullable(),
});
export type HistorySettingsResponse = z.infer<typeof HistorySettingsResponseSchema>;

/**
 * PATCH /orgs/:orgId/history-settings. What is left out stays as it is. 400 with reason
 * `retention_out_of_range` or `unknown_zone`.
 */
export const UpdateHistorySettingsRequestSchema = z.strictObject({
  timeZone: z.string().min(1).max(64).optional(),
  retentionDays: z
    .strictObject({
      minute: RetentionDays.optional(),
      hour: RetentionDays.optional(),
      day: RetentionDays.optional(),
      event: RetentionDays.optional(),
      alert: RetentionDays.optional(),
    })
    .optional(),
});
export type UpdateHistorySettingsRequest = z.infer<typeof UpdateHistorySettingsRequestSchema>;

/**
 * GET /orgs/:orgId/alerting (admins) and POST /orgs/:orgId/alerting/turn-on (operator
 * admins only; 409 with reason `no_engine` when the organization has no engine).
 */
export const AlertingStatusResponseSchema = z.strictObject({
  /** The organization has an engine that is not retired. */
  hasEngine: z.boolean(),
  /** The worker can act for the organization: history is rolled up and pruned. */
  workerReady: z.boolean(),
});
export type AlertingStatusResponse = z.infer<typeof AlertingStatusResponseSchema>;

// ---------------------------------------------------------------------------------------
// M9 slice 9c: alerts (docs/design/m9-alerting-history.md, sections 4 and 7).
// ---------------------------------------------------------------------------------------

export const ALERT_KINDS = [
  'channel_state',
  'error_count',
  'queue_depth',
  'no_messages',
  'engine_stale',
  'gateway_link_down',
  'cert_pin_change',
  'gateway_attention',
  'cert_expiry',
  'compliance_finding',
  'audit_chain_broken',
  'agent_breaker_open',
  'agent_engine_added',
  'cert_renewal_failed',
  'cert_presented_mismatch',
  'fix_put_back_failed',
  'topology_map_not_saved',
] as const;
export const AlertKindSchema = z.enum(ALERT_KINDS);

/**
 * The kinds this release raises and offers a rule for. While no daily map is saved
 * (SAVED_MAPS_RELEASED) its alert is not raised and no rule of it is made or shown.
 */
export const ALERT_KINDS_OFFERED: readonly (typeof ALERT_KINDS)[number][] = ALERT_KINDS.filter(
  (kind) => kind !== 'topology_map_not_saved' || SAVED_MAPS_RELEASED,
);

/**
 * The words people read about an agent_engine_added alert (0121, M23 E1), in the app and in
 * a notification. Fixed sentences: never the engine's address, its login, the approval
 * reference or the agent's reason.
 */
export const AGENT_ENGINE_ADDED_ALERT_TEXT = {
  added:
    'An agent added this engine to Fivo by itself, under its standing permission to add ' +
    'engines. This is for your information: nothing waits for you and nothing is held up.',
  action:
    'If you did not expect it, withdraw the agent’s permission in Setup, Roles, ' +
    'Agents, and retire the engine.',
  resolved: 'This notice is closed: it was acknowledged, a week went by, or the engine is gone.',
} as const;
/** An agent_engine_added alert stays open at most this many days after the registration. */
export const AGENT_ENGINE_ADDED_DAYS = 7;

/**
 * The words people read about an agent_breaker_open alert (0085), in the app and in a
 * notification. Fixed sentences: never an engine's text, never message content.
 */
export const AGENT_BREAKER_ALERT_TEXT = {
  open:
    'Three of this agent’s commands on this engine failed or expired in a row, so Fivo ' +
    'refuses its changes to channel definitions and code on this engine. Starts, stops, ' +
    'backups and reads still work, and so does everything on other engines.',
  action:
    'Look at the agent’s failed commands in the audit log, then reset the breaker in ' +
    'Setup, Roles, Agents. Only a person can reset it.',
  resolved: 'The breaker is closed again: a person reset it, or the agent or the engine is gone.',
} as const;

/**
 * The words people read about an audit_chain_broken alert (0069), in the app and in a
 * notification. Our own fixed sentences: never event content, a name or a hash.
 */
export const AUDIT_CHAIN_ALERT_TEXT = {
  /** The chain did not verify: a row, a link or the head does not match. */
  broken: "The organization's audit trail failed its daily check.",
  /** The reason is about keys: not verified, which is not proof of a change. */
  unverified:
    "The organization's audit trail could not be verified by its daily check: a checkpoint is signed by a key the worker does not trust, or the worker has no trusted key set (AUDIT_CHECKPOINT_PUBLIC_KEYS).",
  action: 'Do not change the database. Contact the Fivo operator.',
  resolved: "A later daily check of the organization's audit trail was clean.",
  noCleanCheck: 'none recorded',
} as const;

/** The numbers an audit_chain_broken alert carries in `observed`, read defensively. */
export function auditChainObserved(observed: Record<string, unknown>): {
  firstBrokenSeq: number | null;
  unverified: boolean;
  /** Null when no clean check is recorded. */
  lastOkAt: Date | null;
} {
  const n = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null);
  const first = n(observed.first_broken_seq);
  const lastOk = n(observed.last_ok_at);
  return {
    firstBrokenSeq: first !== null && first > 0 ? first : null,
    unverified: observed.unverified === 1,
    lastOkAt: lastOk !== null && lastOk > 0 ? new Date(lastOk * 1000) : null,
  };
}
export type AlertKindName = z.infer<typeof AlertKindSchema>;
export const AlertSeveritySchema = z.enum(['warning', 'critical']);
export const AlertStatusSchema = z.enum(['pending', 'firing', 'acknowledged', 'resolved']);

const Seconds = (max: number) => z.number().int().min(0).max(max);
/** A channel state word as the engine reports it (upper case, as Mirth does). */
const ChannelStateWord = z
  .string()
  .regex(/^[A-Z_]{1,32}$/)
  .max(32);

/**
 * The numbers of a rule, one strict schema per kind (section 4.1). Nothing here is ever
 * used as a column or table name: these are thresholds, windows and durations only.
 */
export const AlertRuleParamsSchemas = {
  channel_state: z.strictObject({
    states: z.array(ChannelStateWord).min(1).max(8),
    forSeconds: Seconds(86_400),
  }),
  error_count: z.strictObject({
    min: z.number().int().min(1).max(1_000_000),
    windowSeconds: Seconds(86_400).min(60),
  }),
  queue_depth: z.strictObject({
    min: z.number().int().min(1).max(10_000_000),
    forSeconds: Seconds(86_400),
  }),
  no_messages: z.strictObject({
    windowSeconds: Seconds(7 * 86_400).min(300),
  }),
  engine_stale: z.strictObject({ forSeconds: Seconds(86_400) }),
  gateway_link_down: z.strictObject({ forSeconds: Seconds(86_400) }),
  cert_pin_change: z.strictObject({ forSeconds: Seconds(0) }),
  /** M12 A2: the `down_long` cut-off of the gateway labels, in whole days. */
  gateway_attention: z.strictObject({
    downLongDays: z
      .number()
      .int()
      .min(GATEWAY_DOWN_LONG_DAYS_MIN)
      .max(GATEWAY_DOWN_LONG_DAYS_MAX)
      .default(GATEWAY_DOWN_LONG_DAYS),
  }),
  /**
   * M13 CC3: a certificate of an engine close to its expiry. The Java trust store's public
   * CAs are left out unless `includeJavaTruststore` is on. M29 C2: the days come from the
   * organization's stored warning days per kind of certificate (`CertWarningDays`, 0140; the
   * Monitoring tab of the Certificates page). `warnDays` and `criticalDays` are read by
   * nothing any more and no form offers them; they stay accepted, with their defaults, so a
   * stored rule and a request that still carries them are valid, and nothing rewrites them.
   */
  cert_expiry: z
    .strictObject({
      warnDays: z.number().int().min(1).max(365).default(30),
      criticalDays: z.number().int().min(0).max(365).default(7),
      includeJavaTruststore: z.boolean().default(false),
    })
    .refine((params) => params.criticalDays < params.warnDays, { path: ['criticalDays'] }),
  /**
   * M14 CC7: one alert per open compliance finding of severity high (the rule's severity)
   * or critical (always critical). No numbers: the findings decide.
   */
  compliance_finding: z.strictObject({}),
  /**
   * M14 (0069): the organization's audit chain failed its daily check. No numbers: the
   * latest run of the check decides. Organization scope only.
   */
  audit_chain_broken: z.strictObject({}),
  /**
   * M18 (0085): an agent's breaker for an engine is open. No numbers: the breaker rows
   * decide. Organization scope only; one alert per agent and engine.
   */
  agent_breaker_open: z.strictObject({}),
  /**
   * M23 E1 (0121): an agent added an engine under its standing permission. No numbers: the
   * registration decides. Organization scope only; one alert per engine, once.
   */
  agent_engine_added: z.strictObject({}),
  /**
   * M29 C2 (0140): a certificate renewal ended failed, rolled back or lapsed (the rule's
   * severity) or with a failed rollback (always critical). No numbers: the renewals decide.
   * One alert per engine and alias.
   */
  cert_renewal_failed: z.strictObject({}),
  /**
   * M35 F2a (0171, D-275): a fix job ended `put_back_failed`: a side could not be put back.
   * Always critical. No numbers: the stored job decides. One alert per job, on the engine
   * of the step that could not be put back; closed when a person settles the job.
   */
  fix_put_back_failed: z.strictObject({}),
  /**
   * M35 step 5 (0206, D-288): the settings of an engine were read on a day and no map of that day
   * was saved. No numbers: the saved maps decide. One alert per engine, until a map is saved again.
   */
  topology_map_not_saved: z.strictObject({}),
  /**
   * M29 C3c (0143): a listener presents another certificate than the one assigned to its
   * connector. No numbers: the stored assignment, certificate and handshake decide. One
   * alert per connector.
   */
  cert_presented_mismatch: z.strictObject({}),
} as const;
export type AlertRuleParams = {
  [K in AlertKindName]: z.infer<(typeof AlertRuleParamsSchemas)[K]>;
};

/** One alert as people and agents see it. Ids, numbers, fixed words and times only. */
export const AlertSummarySchema = z.strictObject({
  id: Uuid,
  /** Null while pending. */
  number: z.number().int().positive().nullable(),
  kind: AlertKindSchema,
  severity: AlertSeveritySchema,
  status: AlertStatusSchema,
  targetType: z.enum(['channel', 'engine', 'gateway', 'organization']),
  engineId: Uuid.nullable(),
  engineName: z.string().nullable(),
  channelRowId: Uuid.nullable(),
  channelName: z.string().nullable(),
  gatewayId: Uuid.nullable(),
  gatewayName: z.string().nullable(),
  facilityId: Uuid.nullable(),
  pendingSince: IsoTime,
  firedAt: IsoTime.nullable(),
  lastFiredAt: IsoTime.nullable(),
  acknowledgedAt: IsoTime.nullable(),
  acknowledgedByUserId: Uuid.nullable(),
  /** Set when the first acknowledgement of this firing was an agent's. */
  acknowledgedByAgentId: Uuid.nullable(),
  /** That agent's name; null when the agent is not the caller's to read. */
  acknowledgedByAgentName: z.string().max(200).nullable(),
  /** That agent's reason: untrusted text, shown as plain text only, never sent outside Fivo. */
  acknowledgedByAgentReason: z.string().max(200).nullable(),
  resolvedAt: IsoTime.nullable(),
  resolveReason: z.string().nullable(),
  /** No fresh data for the target since then (its gateway or engine is not answering). */
  noDataSince: IsoTime.nullable(),
  silenced: z.boolean(),
  flapping: z.boolean(),
  flapCount: Count,
  /** The observed number and the rule's threshold, when the kind has them. */
  observed: z.record(z.string(), z.number()),
  /** A compliance_finding alert: the finding it stands for. Null for every other kind. */
  findingId: Uuid.nullable(),
  /** That finding's check id; null when the finding is not the caller's to read. */
  checkId: z.string().max(64).nullable(),
  /** An agent_breaker_open or agent_engine_added alert: its agent. Null for every other kind. */
  agentId: Uuid.nullable(),
  /** That agent's name; null when the agent is not the caller's to read. */
  agentName: z.string().max(200).nullable(),
});
export type AlertSummary = z.infer<typeof AlertSummarySchema>;

export const AlertEventSchema = z.strictObject({
  at: IsoTime,
  fromStatus: AlertStatusSchema.nullable(),
  toStatus: AlertStatusSchema,
  actorType: z.enum(['worker', 'user', 'agent']),
  actorId: Uuid.nullable(),
  reason: z.string(),
});

/** GET /orgs/:orgId/alerts (firing or history). */
export const AlertListResponseSchema = z.strictObject({
  alerts: z.array(AlertSummarySchema),
  /** Pass it back as `cursor` for the next page; null on the last page. */
  nextCursor: z.string().nullable(),
  /** The evaluator's last pass for the organization; null before the first. */
  lastPassAt: IsoTime.nullable(),
  serverTime: IsoTime,
});
export type AlertListResponse = z.infer<typeof AlertListResponseSchema>;

/** GET /orgs/:orgId/alerts/:alertId. */
export const AlertDetailResponseSchema = z.strictObject({
  alert: AlertSummarySchema,
  rule: z.strictObject({
    id: Uuid,
    scopeLevel: z.enum(['organization', 'facility', 'engine', 'channel']),
    isDefault: z.boolean(),
    params: z.record(z.string(), z.unknown()),
    resolveAfterSeconds: Count,
    cooldownSeconds: Count,
  }),
  events: z.array(AlertEventSchema),
  acknowledgements: z.array(
    z.strictObject({
      at: IsoTime,
      /** Exactly one of userId and agentId is set: a person's or an agent's. */
      userId: Uuid.nullable(),
      userName: z.string().nullable(),
      agentId: Uuid.nullable(),
      /** The agent's name; null when the agent is not the caller's to read. */
      agentName: z.string().max(200).nullable(),
      /**
       * A person's note or an agent's reason: untrusted text, shown as plain text only and
       * never sent outside Fivo.
       */
      note: z.string().nullable(),
    }),
  ),
  /** Whether the caller may acknowledge it now. */
  canAcknowledge: z.boolean(),
});
export type AlertDetailResponse = z.infer<typeof AlertDetailResponseSchema>;

export const AlertParamsSchema = z.object({ orgId: Uuid, alertId: Uuid });

/** GET /orgs/:orgId/alerts?view=firing|history&kind&severity&engineId&from&to&cursor. */
export const AlertListQuerySchema = z.object({
  view: z.enum(['firing', 'history']).default('firing'),
  kind: AlertKindSchema.optional(),
  severity: AlertSeveritySchema.optional(),
  engineId: Uuid.optional(),
  from: z.iso.datetime().optional(),
  to: z.iso.datetime().optional(),
  cursor: z
    .string()
    .regex(/^\d{1,19}$/)
    .optional(),
});

/** POST /orgs/:orgId/alerts/:alertId/acknowledge. */
export const AcknowledgeAlertRequestSchema = z.strictObject({
  note: z.string().trim().max(200).optional(),
});
export type AcknowledgeAlertRequest = z.infer<typeof AcknowledgeAlertRequestSchema>;

// ---------------------------------------------------------------------------------------
// M9 slice 9b: history views. Every role but auditor (D-46), read under row-level security
// as the caller. Bounds in HISTORY_LIMITS (agent-tools.ts). A range past its bound is 400
// invalid_request with reason `range_too_long`; a `from` not before `to`, reason
// `range_invalid`.
// ---------------------------------------------------------------------------------------

export const ChannelHistoryParamsSchema = z.object({
  orgId: Uuid,
  engineId: Uuid,
  channelRowId: Uuid,
});

/** GET /orgs/:orgId/engines/:engineId/channels/:channelRowId/history */
export const ChannelHistoryQuerySchema = z.strictObject({
  from: z.iso.datetime().optional(),
  to: z.iso.datetime().optional(),
  granularity: z.enum(HISTORY_GRANULARITIES).optional(),
});
export type ChannelHistoryQuery = z.infer<typeof ChannelHistoryQuerySchema>;

/** GET /orgs/:orgId/engines/:engineId/history */
export const EngineHistoryQuerySchema = z.strictObject({
  from: z.iso.datetime().optional(),
  to: z.iso.datetime().optional(),
});
export type EngineHistoryQuery = z.infer<typeof EngineHistoryQuerySchema>;

export const ChannelTransitionSchema = z.strictObject({
  at: IsoTime,
  /** Null: the channel's first sighting. */
  fromState: z.string().nullable(),
  toState: z.string(),
  source: z.enum(['delta', 'snapshot', 'gone']),
});
export type ChannelTransition = z.infer<typeof ChannelTransitionSchema>;

/** One counter bucket: deltas, never negative; only buckets in which something moved. */
export const CounterBucketSchema = z.strictObject({
  bucket: IsoTime,
  received: Count,
  filtered: Count,
  sent: Count,
  errored: Count,
  queuedLast: Count,
  queuedMax: Count,
  /** The engine's statistics were cleared in this bucket: the delta is the new count. */
  reset: z.boolean(),
  /** The first delta after the gateway's link came back: it can cover earlier time. */
  gap: z.boolean(),
});
export type CounterBucket = z.infer<typeof CounterBucketSchema>;

export const ChannelHistoryResponseSchema = z.strictObject({
  channel: z.strictObject({ id: Uuid, name: z.string(), engineId: Uuid }),
  from: IsoTime,
  to: IsoTime,
  granularity: z.enum(HISTORY_GRANULARITIES),
  /** Oldest first, at most HISTORY_LIMITS.maxEvents (the newest of them). */
  transitions: z.array(ChannelTransitionSchema),
  /** More state changes fell in the range than were answered. */
  transitionsCut: z.boolean(),
  /** Oldest first: every bucket of the range in which something moved. */
  buckets: z.array(CounterBucketSchema),
});
export type ChannelHistoryResponse = z.infer<typeof ChannelHistoryResponseSchema>;

export const EngineStateChangeSchema = z.strictObject({
  at: IsoTime,
  fromState: z.string().nullable(),
  toState: z.string(),
  /** The gateway's fixed failure code; null while the engine answers. */
  code: z.string().nullable(),
});
export type EngineStateChange = z.infer<typeof EngineStateChangeSchema>;

export const LinkEventSchema = z.strictObject({
  at: IsoTime,
  kind: z.enum(['up', 'down', 'silent']),
  reason: z.string().nullable(),
});
export type LinkEvent = z.infer<typeof LinkEventSchema>;

export const EngineHistoryResponseSchema = z.strictObject({
  engine: z.strictObject({ id: Uuid, name: z.string(), gatewayId: Uuid }),
  from: IsoTime,
  to: IsoTime,
  /** Oldest first, at most HISTORY_LIMITS.maxEvents each (the newest of them). */
  stateChanges: z.array(EngineStateChangeSchema),
  linkEvents: z.array(LinkEventSchema),
  /** More rows fell in the range than were answered. */
  cut: z.boolean(),
});
export type EngineHistoryResponse = z.infer<typeof EngineHistoryResponseSchema>;

// ---------------------------------------------------------------------------------------
// M9 slice 9d: notification settings (admins of the organization). Addresses and URLs go in
// once; reads show an e-mail address, or a webhook's scheme and host and its secret's last
// four characters. The signing secret is in the create answer only.
// ---------------------------------------------------------------------------------------

export const DestinationParamsSchema = z.object({ orgId: Uuid, destinationId: Uuid });
export const RuleParamsSchema = z.object({ orgId: Uuid, ruleId: Uuid });

const Severity = z.enum(['warning', 'critical']);

export const CreateDestinationRequestSchema = z.strictObject({
  kind: z.enum(['email', 'webhook']),
  label: z.string().trim().min(1).max(80),
  address: z.string().trim().min(3).max(2048),
  facilityId: Uuid.nullable().optional(),
  minSeverity: Severity.optional(),
  orgDefault: z.boolean().optional(),
  sendResolved: z.boolean().optional(),
});
export type CreateDestinationRequest = z.infer<typeof CreateDestinationRequestSchema>;

export const UpdateDestinationRequestSchema = z.strictObject({
  label: z.string().trim().min(1).max(80).optional(),
  facilityId: Uuid.nullable().optional(),
  minSeverity: Severity.optional(),
  orgDefault: z.boolean().optional(),
  sendResolved: z.boolean().optional(),
  enabled: z.boolean().optional(),
});
export type UpdateDestinationRequest = z.infer<typeof UpdateDestinationRequestSchema>;

export const ConfirmDestinationRequestSchema = z.strictObject({
  code: z.string().trim().min(4).max(16),
});

export const NotifyNamesRequestSchema = z.strictObject({ notifyNames: z.boolean() });

export const RuleContactsRequestSchema = z.strictObject({
  contacts: z
    .array(z.strictObject({ destinationId: Uuid, mode: z.enum(['add', 'replace']) }))
    .max(20),
});
export type RuleContactsRequest = z.infer<typeof RuleContactsRequestSchema>;

export const DestinationSchema = z.strictObject({
  id: Uuid,
  kind: z.enum(['email', 'webhook']),
  label: z.string(),
  facilityId: Uuid.nullable(),
  address: z.string(),
  secretLast4: z.string().nullable(),
  minSeverity: Severity,
  orgDefault: z.boolean(),
  sendResolved: z.boolean(),
  enabled: z.boolean(),
  confirmedAt: z.string().nullable(),
  confirmSentAt: z.string().nullable(),
  deadCount: z.number().int(),
});
export type Destination = z.infer<typeof DestinationSchema>;

export const DeadDeliverySchema = z.strictObject({
  id: Uuid,
  destinationId: Uuid,
  alertId: Uuid.nullable(),
  alertNumber: z.number().int().nullable(),
  event: z.string(),
  attempts: z.number().int(),
  lastErrorCode: z.string().nullable(),
  lastAttemptAt: z.string().nullable(),
});
export type DeadDelivery = z.infer<typeof DeadDeliverySchema>;

export const NotificationSettingsResponseSchema = z.strictObject({
  notifyNames: z.boolean(),
  destinations: z.array(DestinationSchema),
  deadDeliveries: z.array(DeadDeliverySchema),
  waiting: z.strictObject({ email: z.number().int(), webhook: z.number().int() }),
  sending: z.strictObject({
    email: z.boolean().nullable(),
    webhook: z.boolean().nullable(),
    senderAt: z.string().nullable(),
    secretsKey: z.boolean(),
  }),
});
export type NotificationSettingsResponse = z.infer<typeof NotificationSettingsResponseSchema>;

export const CreateDestinationResponseSchema = z.strictObject({
  destination: DestinationSchema,
  /** Webhook only: shown this once. */
  signingSecret: z.string().nullable(),
});
export type CreateDestinationResponse = z.infer<typeof CreateDestinationResponseSchema>;

export const RuleContactsResponseSchema = RuleContactsRequestSchema;
export type RuleContactsResponse = z.infer<typeof RuleContactsResponseSchema>;

// ---------------------------------------------------------------------------------------
// M17 F7: the AI provider per organization (openspec/changes/m17-ai-provider).
// ---------------------------------------------------------------------------------------

/** `local` (M17 F7b): the model server beside Fivo's own server, named by its environment. */
export const AiProviderKindSchema = z.enum(['anthropic', 'openai', 'openai_compatible', 'local']);

/** PUT /orgs/:orgId/ai-provider. The key is write-only: no answer ever carries it. */
export const SaveAiProviderRequestSchema = z.strictObject({
  kind: AiProviderKindSchema,
  address: z.string().max(2048).nullable().optional(),
  model: z.string().max(400),
  key: z.string().max(1000).nullable().optional(),
  dailyTokenLimit: z.number().int().optional(),
});
export type SaveAiProviderRequest = z.infer<typeof SaveAiProviderRequestSchema>;

/** POST /orgs/:orgId/ai-provider/enable. */
export const EnableAiProviderRequestSchema = z.strictObject({ confirmed: z.boolean().optional() });
export type EnableAiProviderRequest = z.infer<typeof EnableAiProviderRequestSchema>;

export const AiProviderResponseSchema = z.strictObject({
  set: z.boolean(),
  kind: AiProviderKindSchema.nullable(),
  address: z.string().nullable(),
  model: z.string().nullable(),
  keyLast4: z.string().nullable(),
  dailyTokenLimit: z.number().int(),
  enabled: z.boolean(),
  test: z
    .strictObject({ ok: z.boolean(), code: z.string(), at: z.string(), current: z.boolean() })
    .nullable(),
  confirmed: z.boolean(),
  usedToday: z.number().int(),
  day: z.string(),
  timeZone: z.string(),
  secretsKey: z.boolean(),
  /**
   * The local model of this installation: whether it is offered and the model names that
   * may be chosen. Never its address, and never whether it has a key.
   */
  local: z.strictObject({ offered: z.boolean(), models: z.array(z.string()) }),
});
export type AiProviderResponse = z.infer<typeof AiProviderResponseSchema>;

/** POST /orgs/:orgId/ai-provider/test: `ok` and how long it took, or one fixed code. */
export const AiProviderTestResponseSchema = z.strictObject({
  ok: z.boolean(),
  ms: z.number().int().nullable(),
  code: z.string().nullable(),
  provider: AiProviderResponseSchema,
});
export type AiProviderTestResponse = z.infer<typeof AiProviderTestResponseSchema>;
