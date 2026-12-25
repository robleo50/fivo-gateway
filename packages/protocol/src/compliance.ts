/**
 * Compliance findings for people (M13 CC1 slice e; docs/design/m13-compliance-evidence.md,
 * "CC1 findings and checks (0061)"): the routes under /orgs/:orgId/compliance and the
 * Compliance page. Findings are evidence for the customer's own program (D-83): nothing
 * here says "compliant" or "certified".
 *
 * Unlike the two agent tools, these answers may carry the free text a person wrote (an
 * exception's reason, the compensating control): they go to members of the organization
 * only, never to an agent. Who may write is decided in packages/domain
 * (compliance/findings.ts) and enforced by row-level security (db/migrations/0061).
 */
import { z } from 'zod';
import { FindingRuleSchema } from './compliance-rules';

const Uuid = z.uuid();
const IsoTime = z.string().min(1);

export const COMPLIANCE_SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const;
export const COMPLIANCE_STATES = ['open', 'excepted', 'resolved'] as const;
export type ComplianceSeverity = (typeof COMPLIANCE_SEVERITIES)[number];
export type ComplianceState = (typeof COMPLIANCE_STATES)[number];

/** The longest exception reason and compensating control (varchar(1000) in 0061). */
export const COMPLIANCE_TEXT_MAX = 1000;
/** An exception ends at most this many days out (one year, as 0061's check). */
export const COMPLIANCE_EXCEPTION_MAX_DAYS = 365;

const CheckId = z
  .string()
  .regex(/^[a-z]+(\.[a-z0-9_]+)+$/)
  .max(64);
/** A calendar day, `YYYY-MM-DD`. */
const Day = z.string().regex(/^\d{4}-\d{2}-\d{2}$/);

/** GET /orgs/:orgId/compliance/findings. */
export const ComplianceFindingsQuerySchema = z.strictObject({
  engine: Uuid.optional(),
  severity: z.enum(COMPLIANCE_SEVERITIES).optional(),
  state: z.enum(COMPLIANCE_STATES).optional(),
  check: CheckId.optional(),
  cursor: Uuid.optional(),
});
export type ComplianceFindingsQuery = z.infer<typeof ComplianceFindingsQuerySchema>;

export const ComplianceFindingParamsSchema = z.object({ orgId: Uuid, findingId: Uuid });
/** M13 CC4: PUT /orgs/:orgId/compliance/engine-users/:engineUserId/service-account. */
export const EngineUserParamsSchema = z.object({ orgId: Uuid, engineUserId: Uuid });
export const SetServiceAccountRequestSchema = z.strictObject({ on: z.boolean() });
export const EngineUserFlagResponseSchema = z.strictObject({
  id: Uuid,
  engineId: Uuid,
  mirthUserId: z.number().int().nonnegative(),
  serviceAccount: z.boolean(),
});
export type EngineUserFlagResponse = z.infer<typeof EngineUserFlagResponseSchema>;
export const ComplianceExceptionParamsSchema = z.object({
  orgId: Uuid,
  findingId: Uuid,
  exceptionId: Uuid,
});

/** POST .../findings/:findingId/exceptions: both fields are required. */
export const AcceptExceptionRequestSchema = z.strictObject({
  reason: z.string().min(1).max(4000),
  /** When the exception ends, ISO 8601: in the future and at most one year out. */
  expiresAt: z.iso.datetime({ offset: true }),
});
export type AcceptExceptionRequest = z.infer<typeof AcceptExceptionRequestSchema>;

/** PUT .../findings/:findingId/remediation: the three fields as they should now stand. */
export const SetRemediationRequestSchema = z.strictObject({
  ownerId: Uuid.nullable(),
  targetDate: Day.nullable(),
  compensatingControl: z.string().max(4000).nullable(),
});
export type SetRemediationRequest = z.infer<typeof SetRemediationRequestSchema>;

const EvidenceValue = z.union([z.string(), z.number(), z.boolean(), z.null(), z.array(z.string())]);

export const ComplianceFindingSchema = z.strictObject({
  id: Uuid,
  engineId: Uuid,
  checkId: z.string(),
  area: z.string().nullable(),
  /** The HIPAA section the check gives evidence for. */
  hipaa: z.string().nullable(),
  /**
   * M25 K2: the sections of the rules the check gives evidence for, each with its rule's
   * name, status and the day that status was checked. In force first, then proposed, then
   * benchmark. Empty for a check that is no longer in the catalogue.
   */
  rules: z.array(FindingRuleSchema),
  targetKind: z.string(),
  targetId: Uuid,
  severity: z.enum(COMPLIANCE_SEVERITIES),
  /** `excepted` while an unexpired, unrevoked exception stands. */
  state: z.enum(COMPLIANCE_STATES),
  /** Facts only: ids, counts, fixed codes and dates. */
  evidence: z.record(z.string(), EvidenceValue),
  firstSeenAt: IsoTime,
  lastSeenAt: IsoTime,
  resolvedAt: IsoTime.nullable(),
  ownerId: Uuid.nullable(),
  /** Null when the caller may not read the owner's name. */
  ownerName: z.string().nullable(),
  targetDate: Day.nullable(),
  compensatingControl: z.string().nullable(),
  /** When the standing exception ends; null without one. */
  exceptionExpiresAt: IsoTime.nullable(),
});
export type ComplianceFinding = z.infer<typeof ComplianceFindingSchema>;

export const ComplianceExceptionSchema = z.strictObject({
  id: Uuid,
  acceptedById: Uuid,
  acceptedByName: z.string().nullable(),
  reason: z.string(),
  createdAt: IsoTime,
  expiresAt: IsoTime,
  revokedAt: IsoTime.nullable(),
  revokedById: Uuid.nullable(),
  revokedByName: z.string().nullable(),
  /** standing: in force now; expired: ran out by its date; revoked: ended by a person. */
  status: z.enum(['standing', 'expired', 'revoked']),
});
export type ComplianceException = z.infer<typeof ComplianceExceptionSchema>;

export const COMPLIANCE_HISTORY_EVENTS = [
  'first_seen',
  'exception_accepted',
  'exception_revoked',
  'exception_expired',
  'resolved',
] as const;
export const ComplianceHistoryItemSchema = z.strictObject({
  at: IsoTime,
  event: z.enum(COMPLIANCE_HISTORY_EVENTS),
  /** The person, for an accept or a revoke; null when unknown to the caller. */
  byName: z.string().nullable(),
});
export type ComplianceHistoryItem = z.infer<typeof ComplianceHistoryItemSchema>;

/** GET /orgs/:orgId/compliance/findings: not resolved first, highest severity first. */
export const ComplianceFindingsResponseSchema = z.strictObject({
  findings: z.array(ComplianceFindingSchema),
  nextCursor: Uuid.nullable(),
  /**
   * M31 U0: how many findings match the same filters in all, whatever the cursor. Optional:
   * an api built before it leaves it out, and the page then counts what it has loaded.
   */
  total: z.number().int().nonnegative().optional(),
  /** The check ids the organization has findings for (the filter's choices). */
  checkIds: z.array(z.string()),
  serverTime: IsoTime,
  /** Whether the caller may accept, revoke and set remediation (admin or approver). */
  canManage: z.boolean(),
});
export type ComplianceFindingsResponse = z.infer<typeof ComplianceFindingsResponseSchema>;

/** GET one finding, and the answer of every write: the finding as it now stands. */
export const ComplianceFindingDetailResponseSchema = z.strictObject({
  finding: ComplianceFindingSchema,
  /** Newest first. */
  exceptions: z.array(ComplianceExceptionSchema),
  /** Oldest first. */
  history: z.array(ComplianceHistoryItemSchema),
  /** The people the caller may name as owner; empty when the caller may not manage. */
  ownerChoices: z.array(z.strictObject({ id: Uuid, name: z.string() })),
  serverTime: IsoTime,
  canManage: z.boolean(),
});
export type ComplianceFindingDetailResponse = z.infer<typeof ComplianceFindingDetailResponseSchema>;

// ---------------------------------------------------------------------------------------
// M13 CC4g: the Access tab of the Compliance page ("CC4 engine access audit (0063)").
// Workforce names only: no e-mail address and no phone number is stored, so none is here.
// Counts, ids and fixed codes; never an event's attributes and never message content.
// ---------------------------------------------------------------------------------------

export const ACCESS_FAILED_LOGIN_DAYS = 7;
export const ACCESS_COUNT_DAYS = 30;

/** GET /orgs/:orgId/compliance/engines/:engineId/access. */
export const EngineAccessParamsSchema = z.object({ orgId: Uuid, engineId: Uuid });

export const EngineAccessUserSchema = z.strictObject({
  id: Uuid,
  mirthUserId: z.number().int().nonnegative(),
  username: z.string(),
  /** First and last name as the engine holds them; null when it holds neither. */
  displayName: z.string().nullable(),
  lastLoginAt: IsoTime.nullable(),
  /** The account the gateway itself signs in with. */
  isGatewayAccount: z.boolean(),
  /** Set by an admin: an account a system uses, not one person. */
  serviceAccount: z.boolean(),
  /** Set when the engine's user list no longer holds the user. */
  removedAt: IsoTime.nullable(),
});
export type EngineAccessUser = z.infer<typeof EngineAccessUserSchema>;

const AccessWho = {
  mirthUserId: z.number().int().nonnegative().nullable(),
  username: z.string().nullable(),
  displayName: z.string().nullable(),
};

export const EngineAccessResponseSchema = z.strictObject({
  engineId: Uuid,
  serverTime: IsoTime,
  /** When the gateway's access pass last reached the hub; null before the first pass. */
  lastPassAt: IsoTime.nullable(),
  /** Whether the caller may set the service-account flag (an admin). */
  canManage: z.boolean(),
  users: z.array(EngineAccessUserSchema),
  /** Failed logins of the last ACCESS_FAILED_LOGIN_DAYS days, by user and IP address. */
  failedLogins: z.array(
    z.strictObject({
      ...AccessWho,
      ipAddress: z.string().nullable(),
      failures: z.number().int().nonnegative(),
      lastAt: IsoTime,
    }),
  ),
  /** Message access of the last ACCESS_COUNT_DAYS days, by user and action: counts only. */
  messageAccess: z.array(
    z.strictObject({
      ...AccessWho,
      action: z.string(),
      events: z.number().int().nonnegative(),
      lastAt: IsoTime,
    }),
  ),
  /** The gateway account's own events, one count per UTC day, newest first. */
  gatewayDaily: z.array(z.strictObject({ day: Day, events: z.number().int().nonnegative() })),
});
export type EngineAccessResponse = z.infer<typeof EngineAccessResponseSchema>;

/**
 * GET /orgs/:orgId/engines/:engineId/engine-users (M20 U8c): the engine's own users for the
 * Settings card. A user name, the last sign-in and when the list was read, and nothing else
 * about a person: no first or last name, no role text, no e-mail, no phone, no id.
 */
export const EngineUsersResponseSchema = z.strictObject({
  users: z.array(
    z.strictObject({
      username: z.string(),
      /** Null when the engine has no sign-in of the user. */
      lastLoginAt: IsoTime.nullable(),
    }),
  ),
  /** When the gateway last read the engine's user list; null before the first list. */
  asOf: IsoTime.nullable(),
});
export type EngineUsersResponse = z.infer<typeof EngineUsersResponseSchema>;

/** Minutes of the day in the organization's time zone, and a bit per day (bit 0 Sunday). */
export const BusinessHoursSchema = z.strictObject({
  start: z.number().int().min(0).max(1440),
  end: z.number().int().min(0).max(1440),
  days: z.number().int().min(0).max(127),
});
export type BusinessHoursValue = z.infer<typeof BusinessHoursSchema>;

/** PUT /orgs/:orgId/compliance/business-hours: the hours, or null to clear them. */
export const SetBusinessHoursRequestSchema = z.strictObject({
  hours: BusinessHoursSchema.nullable(),
});

/** GET and PUT /orgs/:orgId/compliance/business-hours. */
export const BusinessHoursResponseSchema = z.strictObject({
  /** Null until an admin sets them: the after-hours check is off. */
  hours: BusinessHoursSchema.nullable(),
  /** The organization's time zone the minutes are read in; null when none is stored. */
  timeZone: z.string().nullable(),
  /** Whether the caller may set them (an admin). */
  canManage: z.boolean(),
});
export type BusinessHoursResponse = z.infer<typeof BusinessHoursResponseSchema>;
