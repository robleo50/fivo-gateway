/**
 * Approvals (M10, slices AC3a and AC1c; docs/design/m10-agent-control.md, Rob's answer to
 * question 3): the people routes over the approvals an agent asked for. Moved here from
 * apps/api/src/approval-routes.ts with the Approvals screen, so the api and the web app use
 * one contract. Who sees and decides what is decided in packages/domain (approvals.ts) and
 * enforced by row-level security (db/migrations/0046).
 */
import { z } from 'zod';

const Uuid = z.uuid();

/** The longest decision reason a person may give (APPROVAL_REASON_MAX in packages/domain). */
export const APPROVAL_DECISION_REASON_MAX = 200;

export const APPROVAL_STATUSES = ['pending', 'approved', 'rejected', 'expired', 'used'] as const;
export const ApprovalStatusSchema = z.enum(APPROVAL_STATUSES);
export type ApprovalStatus = z.infer<typeof ApprovalStatusSchema>;

/** The list filter: pending (still open), decided (everything else) or all. */
export const APPROVAL_LIST_STATES = ['pending', 'decided', 'all'] as const;
export type ApprovalListState = (typeof APPROVAL_LIST_STATES)[number];

/** GET /orgs/:orgId/approvals. */
export const ApprovalListQuerySchema = z.strictObject({
  state: z.enum(APPROVAL_LIST_STATES).optional(),
  cursor: Uuid.optional(),
});

export const ApprovalParamsSchema = z.object({ orgId: Uuid, approvalId: Uuid });

/** POST /orgs/:orgId/approvals/:approvalId/approve and .../reject. */
export const DecideApprovalRequestSchema = z.strictObject({
  reason: z.string().max(APPROVAL_DECISION_REASON_MAX).optional(),
});
export type DecideApprovalRequest = z.infer<typeof DecideApprovalRequestSchema>;

const IsoTime = z.string().min(1);

/** One approval as the api answers it: times in ISO 8601. */
export const ApprovalSummarySchema = z.strictObject({
  id: Uuid,
  engineId: Uuid,
  agentId: Uuid,
  /** Null when the caller cannot read the agent. */
  agentName: z.string().nullable(),
  tool: z.string(),
  tier: z.number().int(),
  argsHash: z.string(),
  summary: z.string(),
  reason: z.string().nullable(),
  /** A pending or approved row past its time reads expired. */
  status: ApprovalStatusSchema,
  requestedAt: IsoTime,
  expiresAt: IsoTime,
  decidedByUserId: Uuid.nullable(),
  decidedAt: IsoTime.nullable(),
  decisionReason: z.string().nullable(),
  usedAt: IsoTime.nullable(),
});
export type ApprovalSummary = z.infer<typeof ApprovalSummarySchema>;

/** GET /orgs/:orgId/approvals: newest first, 100 at a time. */
export const ApprovalListResponseSchema = z.strictObject({
  approvals: z.array(ApprovalSummarySchema),
  nextCursor: Uuid.nullable(),
});
export type ApprovalListResponse = z.infer<typeof ApprovalListResponseSchema>;

/** GET one, and the answer of approve and reject: the approval as it now stands. */
export const ApprovalResponseSchema = z.strictObject({ approval: ApprovalSummarySchema });
export type ApprovalResponse = z.infer<typeof ApprovalResponseSchema>;
