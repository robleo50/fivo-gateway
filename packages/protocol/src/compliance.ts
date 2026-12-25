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
  /** M33 C1: a member's id, or `none` for the findings nobody owns. */
  owner: z.union([Uuid, z.literal('none')]).optional(),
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
  /**
   * M33 C1: what the finding is about, by name. Optional: an api built before it leaves it
   * out, and the page then names the engine only.
   */
  place: z
    .strictObject({
      /** What `targetKind` means here; a kind this build does not know reads as `engine`. */
      kind: z.enum(['connector', 'channel', 'certificate', 'engine_user', 'engine']),
      /**
       * The stored name: the connector's, the channel's, the certificate's alias or subject,
       * the account's user name, the engine's. Null when the row is gone or has no name.
       */
      name: z.string().nullable(),
      /** connector and channel: the channel's row and name; null otherwise or when gone. */
      channelId: Uuid.nullable(),
      channelName: z.string().nullable(),
      /** connector: `host:port` from the finding's stored facts, else the last stored probe. */
      address: z.string().nullable(),
      /** The stored row is removed, or the caller reads none. */
      gone: z.boolean(),
    })
    .optional(),
});
export type ComplianceFindingPlace = NonNullable<z.infer<typeof ComplianceFindingSchema>['place']>;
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
/** M33 C4: the days of the rule access.dormant_account (DORMANT_DAYS in checks.ts), for the words. */
export const ACCESS_DORMANT_DAYS = 90;
/** M33 C4: the days of the gateway account's own counts the Access tab opens to. */
export const ACCESS_OWN_DAYS = 14;

/**
 * M33 C4: what the Access tab warns about on one account, from stored rows.
 *   - `shared_with_gateway`: the gateway's account is `admin`, or is the only account that
 *     has signed in, and is not marked as a service account: people may use it too.
 *   - `gateway_admin`: the gateway signs in with an administrator account (the rule of the
 *     check engine.gateway_uses_admin).
 *   - `dormant`: no login for 90 days (the rule of the check access.dormant_account).
 */
export const ACCESS_USER_WARNINGS = ['shared_with_gateway', 'gateway_admin', 'dormant'] as const;
export type AccessUserWarning = (typeof ACCESS_USER_WARNINGS)[number];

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
  /** M33 C4: what the tab warns about on this account; empty when nothing. */
  warnings: z.array(z.enum(ACCESS_USER_WARNINGS)),
  /** With `dormant`: whole days without a login (since Fivo first saw it when it never had one). */
  daysWithoutLogin: z.number().int().nonnegative().nullable(),
  /** Failed logins of the last ACCESS_FAILED_LOGIN_DAYS days, all addresses together. */
  failedLogins: z.number().int().nonnegative(),
  /**
   * Message events of the last ACCESS_COUNT_DAYS days by action code. Null for the gateway's
   * account: its events are stored as the gateway's own day counts, so what people did on
   * that account cannot be told. Null is never shown as 0.
   */
  messages: z.record(z.string(), z.number().int().nonnegative()).nullable(),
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
  /**
   * M33 C4: the time of the oldest event Fivo holds of this engine (a listed event or a day
   * of the gateway's own counts); null when it holds none. Later than the start of a window:
   * the window is not whole, and the tab says since when.
   */
  eventsSince: IsoTime.nullable(),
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

// ---------------------------------------------------------------------------------------
// M33 C1: Findings by check, and owner and target date for a group
// (docs/design/m33-compliance-pages.md, "Findings: fix").
// ---------------------------------------------------------------------------------------

/** The most findings one group write names. */
export const COMPLIANCE_GROUP_WRITE_MAX = 500;

/** GET /orgs/:orgId/compliance/findings/groups: the filters of the list, without a cursor. */
export const ComplianceFindingGroupsQuerySchema = ComplianceFindingsQuerySchema.omit({
  cursor: true,
});
export type ComplianceFindingGroupsQuery = z.infer<typeof ComplianceFindingGroupsQuerySchema>;

const GroupCount = z.number().int().nonnegative();

export const ComplianceFindingGroupSchema = z.strictObject({
  checkId: z.string(),
  /** The highest severity among the group's findings. */
  severity: z.enum(COMPLIANCE_SEVERITIES),
  /** The findings of the check that match the filters. */
  count: GroupCount,
  /** Of them, open (neither excepted nor resolved): what "Assign all" would set. */
  open: GroupCount,
  /** Of them, not resolved and without an owner. */
  withoutOwner: GroupCount,
  /** Of them, not resolved and with a target date before today (UTC). */
  pastTarget: GroupCount,
  engineIds: z.array(Uuid),
  /** True when the findings do not all share one owner (or all none). */
  ownerSeveral: z.boolean(),
  /** The owner all share; null when none has one, or when `ownerSeveral`. */
  ownerId: Uuid.nullable(),
  /** Null when the caller may not read the owner's name. */
  ownerName: z.string().nullable(),
  /** True when the findings do not all share one target date (or all none). */
  targetDateSeveral: z.boolean(),
  targetDate: Day.nullable(),
  oldestFirstSeenAt: IsoTime,
});
export type ComplianceFindingGroup = z.infer<typeof ComplianceFindingGroupSchema>;

/**
 * GET /orgs/:orgId/compliance/findings/groups: one group per check, highest severity first,
 * counted by the database under the caller's row-level security.
 */
export const ComplianceFindingGroupsResponseSchema = z.strictObject({
  groups: z.array(ComplianceFindingGroupSchema),
  /** The line on top: what the filters match, never what is loaded. */
  totals: z.strictObject({
    checks: GroupCount,
    findings: GroupCount,
    bySeverity: z.strictObject({
      critical: GroupCount,
      high: GroupCount,
      medium: GroupCount,
      low: GroupCount,
      info: GroupCount,
    }),
    withoutOwner: GroupCount,
    pastTarget: GroupCount,
  }),
  /** The owners the organization's findings name (the owner filter's choices). */
  owners: z.array(z.strictObject({ id: Uuid, name: z.string().nullable() })),
  /** The people the caller may name as owner; empty when the caller may not manage. */
  ownerChoices: z.array(z.strictObject({ id: Uuid, name: z.string() })),
  serverTime: IsoTime,
  canManage: z.boolean(),
});
export type ComplianceFindingGroupsResponse = z.infer<typeof ComplianceFindingGroupsResponseSchema>;

/**
 * PUT /orgs/:orgId/compliance/findings/remediation: owner and target date as they should now
 * stand on every named finding. Ids, never a filter; no repeats. The compensating control of
 * each finding stays. All or nothing.
 */
export const SetGroupRemediationRequestSchema = z.strictObject({
  findingIds: z.array(Uuid).min(1).max(COMPLIANCE_GROUP_WRITE_MAX),
  ownerId: Uuid.nullable(),
  targetDate: Day.nullable(),
});
export type SetGroupRemediationRequest = z.infer<typeof SetGroupRemediationRequestSchema>;

export const SetGroupRemediationResponseSchema = z.strictObject({
  /** How many findings were set: all that were named. */
  updated: GroupCount,
});
export type SetGroupRemediationResponse = z.infer<typeof SetGroupRemediationResponseSchema>;

// ---------------------------------------------------------------------------------------
// M33 C7: the access review of one engine (0155)
// ---------------------------------------------------------------------------------------
//
// A person says Needed or Not needed for every account of ONE connected engine and signs.
// Fivo stores and audits the review and changes nothing on the engine. A signed review is
// never changed; a new look is a new review. It is no part of an evidence pack.

/** What a person signs. Versioned: the review row stores the version the person saw. */
export const ACCESS_REVIEW_STATEMENT_VERSION = 1;
export const ACCESS_REVIEW_STATEMENT =
  'I have looked at the accounts of this engine listed here and marked each as needed or ' +
  'not needed. My signature cannot be undone or changed. Fivo records my review and changes ' +
  'nothing on the engine: an account marked not needed stays as it is until someone ' +
  'disables or removes it there. This review is evidence for the organization\u2019s own ' +
  'program; it is not a certification and does not state that the organization meets any rule.';

export const ACCESS_REVIEW_DECISIONS = ['needed', 'not_needed'] as const;
export type AccessReviewDecision = (typeof ACCESS_REVIEW_DECISIONS)[number];

/** The longest reason a person may write beside a decision. */
export const ACCESS_REVIEW_REASON_MAX = 500;
/** An engine's accounts the Access tab reads at most, so a review holds at most this many. */
export const ACCESS_REVIEW_ACCOUNTS_MAX = 500;
/** The earlier reviews of an engine the list shows, newest first. */
export const ACCESS_REVIEW_LIST_MAX = 50;

/** Why a signature is refused. Nothing is written with any of them. */
export const ACCESS_REVIEW_REFUSALS = {
  account_missing: 'The review leaves out an account of the engine. Decide on every account.',
  account_unknown: 'The review names an account that is not a current account of this engine.',
  account_duplicate: 'The review names an account twice.',
  accounts_changed:
    'The accounts of the engine changed since you opened the review. Load them again and decide on the new list.',
  pass_unknown: 'The review names an access read that Fivo does not hold.',
  access_never_read:
    'Fivo has not read the accounts of this engine yet, so there is nothing to review.',
  engine_retired: 'The engine is retired. A retired engine is not reviewed.',
  no_accounts: 'Fivo holds no current account of this engine, so there is nothing to review.',
} as const;
export type AccessReviewRefusal = keyof typeof ACCESS_REVIEW_REFUSALS;

/** GET and POST /orgs/:orgId/compliance/engines/:engineId/access-reviews. */
export const AccessReviewParamsSchema = z.object({
  orgId: Uuid,
  engineId: Uuid,
  reviewId: Uuid,
});

/**
 * POST .../access-reviews: the decision of EVERY current account of the engine, and the time
 * of the access pass the person saw (`lastPassAt` of the access read).
 */
export const SignAccessReviewRequestSchema = z.strictObject({
  passAt: z.iso.datetime(),
  statementVersion: z.literal(ACCESS_REVIEW_STATEMENT_VERSION),
  accounts: z
    .array(
      z.strictObject({
        engineUserId: Uuid,
        decision: z.enum(ACCESS_REVIEW_DECISIONS),
        /** Optional; trimmed, and empty is stored as none. */
        reason: z.string().max(ACCESS_REVIEW_REASON_MAX).nullable().optional(),
      }),
    )
    .max(ACCESS_REVIEW_ACCOUNTS_MAX),
});
export type SignAccessReviewRequest = z.infer<typeof SignAccessReviewRequestSchema>;

export const AccessReviewSummarySchema = z.strictObject({
  id: Uuid,
  signedAt: IsoTime,
  /** The reviewer's name; null when the caller may not see who it is. */
  reviewerName: z.string().nullable(),
  /** True when the caller signed it. */
  reviewedByYou: z.boolean(),
  statementVersion: z.number().int(),
  /** The newest access pass at the signature: the review's accounts are that pass's list. */
  passAt: IsoTime,
  accountCount: z.number().int().nonnegative(),
  neededCount: z.number().int().nonnegative(),
  notNeededCount: z.number().int().nonnegative(),
});
export type AccessReviewSummary = z.infer<typeof AccessReviewSummarySchema>;

export const AccessReviewAccountSchema = z.strictObject({
  engineUserId: Uuid,
  /** The engine's user number and user name as they stood at the signature. */
  mirthUserId: z.number().int().nonnegative(),
  username: z.string(),
  isGatewayAccount: z.boolean(),
  serviceAccount: z.boolean(),
  decision: z.enum(ACCESS_REVIEW_DECISIONS),
  reason: z.string().nullable(),
  /** Whether the engine's user list still holds the account now. */
  stillOnEngine: z.boolean(),
});
export type AccessReviewAccount = z.infer<typeof AccessReviewAccountSchema>;

/** One review with its accounts: the answer of a signature and of GET .../:reviewId. */
export const AccessReviewResponseSchema = z.strictObject({
  engineId: Uuid,
  review: AccessReviewSummarySchema,
  statement: z.strictObject({ version: z.number().int(), text: z.string() }),
  accounts: z.array(AccessReviewAccountSchema),
});
export type AccessReviewResponse = z.infer<typeof AccessReviewResponseSchema>;

/** GET .../access-reviews: the last reviews of an engine and what changed since the last. */
export const EngineAccessReviewsResponseSchema = z.strictObject({
  engineId: Uuid,
  serverTime: IsoTime,
  /** The access pass a review signed now would rest on; null when the accounts were never read. */
  passAt: IsoTime.nullable(),
  /** Whether the caller may sign (an admin or approver at organization or operator level). */
  canSign: z.boolean(),
  /** Why nobody can sign a review of this engine now; null when a review can be signed. */
  blocked: z.enum(['access_never_read', 'engine_retired', 'no_accounts']).nullable(),
  /** The statement a signature made now stores. */
  statement: z.strictObject({ version: z.number().int(), text: z.string() }),
  /** Newest first, ACCESS_REVIEW_LIST_MAX at most. */
  reviews: z.array(AccessReviewSummarySchema),
  /**
   * Against the newest review; null when the engine was never reviewed. Ids of rows of the
   * access read (`users[].id`).
   */
  sinceLast: z
    .strictObject({
      /** Current accounts the last review did not hold. */
      newAccountIds: z.array(Uuid),
      /** Accounts the last review marked not needed that the engine still lists. */
      notNeededStillPresentIds: z.array(Uuid),
    })
    .nullable(),
});
export type EngineAccessReviewsResponse = z.infer<typeof EngineAccessReviewsResponseSchema>;
