import { z } from 'zod';
import type { AgentControlLevel } from './agent-control';
import type { MembershipRoleName } from './index';

// M26 (openspec/changes/m26-roles-page): what Setup, Roles reads. The api decides `may`; the
// screen turns `why` into a sentence and never works a right out by itself.

/** Why a person may not change a setting. Fixed codes, never a text. */
export const ACCESS_WHY = [
  /** M38 C1b: a revoked agent reads nothing. */
  'agent_revoked',
  /** Only an admin of the organization (organization or operator level). */
  'admin_only',
  /** Only an operator-level admin. */
  'operator_admin_only',
  /** Only an organization-level admin of the organization itself. */
  'organization_admin_only',
  /** It is the person's own membership. */
  'own_membership',
  /** An operator-level role is not given or changed in an organization. */
  'operator_staff',
  /** An operator admin switches content on for a test engine only (D-208). */
  'test_engines_only',
  /** M35 F1: a test engine has no switch "changes from the map". */
  'test_engine_no_switch',
  /** Needs the person's authenticator app (an engine that is not a test engine, M27 U9). */
  'second_factor_needed',
  /** A person with only auditor roles never opens messages. */
  'auditor',
  /** M38 C1b: the code view of an agent cannot be opened yet (D-282). */
  'code_view_not_released',
  'retired',
] as const;
export type AccessWhy = (typeof ACCESS_WHY)[number];

export interface AccessMay {
  may: boolean;
  /** Null exactly when `may` is true. */
  why: AccessWhy | null;
}

export type ContentReach = 'test' | 'all';

export interface AccessRoleRow {
  /** Null for an operator-level role: it is not changed in an organization. */
  membershipId: string | null;
  level: 'operator' | 'organization' | 'facility';
  facilityId: string | null;
  role: MembershipRoleName;
  change: AccessMay;
  remove: AccessMay;
}

export interface AccessPerson {
  userId: string;
  displayName: string;
  /** Null for operator staff, except in their own answer. */
  email: string | null;
  you: boolean;
  /** Holds no membership of the organization itself: a role of its operator only. */
  operatorStaff: boolean;
  disabled: boolean;
  authenticator: boolean;
  /** One entry for each role the person holds over the organization; never empty. */
  roles: AccessRoleRow[];
  content: {
    /** The right in force now, or null. */
    right: { reach: ContentReach; grantedAt: string; expiresAt: string | null } | null;
    change: AccessMay;
    /** The reaches the caller may give this person; empty when `change.may` is false. */
    reaches: ContentReach[];
    /** True when the right must have an end, at most 30 days on (operator staff). */
    needsEnd: boolean;
  };
  resetSignIn: AccessMay;
}

/** GET /orgs/:orgId/access/people */
export interface AccessPeopleResponse {
  people: AccessPerson[];
  add: AccessMay;
  /** The roles the caller may give for the whole organization now (rule 1 of design.md). */
  organizationRoles: MembershipRoleName[];
}

export interface AccessEngine {
  engineId: string;
  name: string;
  facilityId: string;
  testEngine: boolean;
  controls: { on: boolean; change: AccessMay };
  agentLevel: { level: AgentControlLevel; change: AccessMay };
  /** `switchOn` and `switchOff` differ: off is always allowed to whoever could switch on. */
  content: { on: boolean; switchOn: AccessMay; switchOff: AccessMay };
  /**
   * M35 F1: the switch "changes from the map". A test engine needs none: `on` is true there
   * and `change.may` is false for everybody (the page draws no control). `changedAt` and
   * `changedBy` say the last turn; `changedBy` is the person's name, or null when it was
   * never turned or the reader may not see that person.
   */
  mapChanges: {
    on: boolean;
    changedAt: string | null;
    changedBy: string | null;
    change: AccessMay;
  };
}

/** GET /orgs/:orgId/access/engines: engines that are not retired, by name. */
export interface AccessEnginesResponse {
  engines: AccessEngine[];
}

/** PUT /orgs/:orgId/content-viewers/:userId: sets, changes or (reach null) ends the right. */
export interface SetContentRightRequest {
  reach: ContentReach | null;
  /** ISO 8601. Left out: until removed. Not with reach null. */
  expiresAt?: string;
}

/** PATCH /orgs/:orgId/members/:membershipId. At least one of the two. */
export interface ChangeMemberRequest {
  role?: MembershipRoleName;
  /** A facility's id, or null for the whole organization. */
  facilityId?: string | null;
}

/** The reason code of the 403 of rule 1. */
export const ORGANIZATION_ADMIN_REQUIRED = 'organization_admin_required';

// Zod schemas of the two requests above (R1). They are written out here and do not import
// from ./index, which exports this file before it defines its own schemas.

const AccessUuid = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i)
  .transform((value) => value.toLowerCase());
const AccessRole = z.enum(['admin', 'approver', 'analyst', 'auditor']);

export const ContentReachSchema = z.enum(['test', 'all']);

export const ContentRightParamsSchema = z.object({ orgId: AccessUuid, userId: AccessUuid });

/** PUT /orgs/:orgId/content-viewers/:userId. An end (`reach: null`) takes no `expiresAt`. */
export const SetContentRightRequestSchema = z
  .strictObject({
    reach: ContentReachSchema.nullable(),
    expiresAt: z.iso.datetime({ offset: true }).optional(),
  })
  .refine((body) => body.reach !== null || body.expiresAt === undefined, {
    message: 'expiresAt is not given with reach null.',
  });

/** PATCH /orgs/:orgId/members/:membershipId. At least one of the two. */
export const ChangeMemberRequestSchema = z
  .strictObject({
    role: AccessRole.optional(),
    facilityId: AccessUuid.nullable().optional(),
  })
  .refine((body) => body.role !== undefined || body.facilityId !== undefined, {
    message: 'Give role, facilityId or both.',
  });
