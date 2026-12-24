import { z } from 'zod';
import { gatewayFeatureMinimum } from './gateway-labels';

// M29 C3a (openspec/changes/m29-create-certificate): a NEW self-signed certificate in an
// engine's local certificate store. The wire contract of the gateway command
// `certificate.create` and what its answer may carry. The key pair is made on the gateway:
// nothing here has a field for a key or a PEM body.

/** The gateway command. Under `certificate.`: a gateway that does not run it refuses it. */
export const CERT_CREATE_TOOL = 'certificate.create';
/** The installer's time rules apply: nothing starts writing with under 15 minutes left. */
export const CERT_CREATE_DEADLINE_SECONDS = 1800;
/** The first gateway release that runs `certificate.create`. Below it the hub never sends it. */
export const CERT_CREATE_GATEWAY_MINIMUM: string = gatewayFeatureMinimum('cert_create');

export const CERT_CREATE_KEY_KINDS = ['rsa_2048', 'rsa_4096', 'ec_p256'] as const;
export type CertCreateKeyKind = (typeof CERT_CREATE_KEY_KINDS)[number];
export const CERT_CREATE_KEY_KIND_DEFAULT: CertCreateKeyKind = 'rsa_2048';

export const CERT_CREATE_VALIDITY_MIN_DAYS = 365;
export const CERT_CREATE_VALIDITY_MAX_DAYS = 825;
export const CERT_CREATE_VALIDITY_DEFAULT_DAYS = 825;
export const CERT_CREATE_DNS_NAMES_MAX = 20;
/** A proposal nobody answered lapses after this many days. */
export const CERT_CREATE_LAPSE_DAYS = 14;
export const CERT_CREATE_REASON_MAX = 200;

/**
 * An alias: ASCII letters, digits, dot, underscore, hyphen. A Java keystore compares aliases
 * without regard to case; with these characters that means the same everywhere.
 */
export const CERT_CREATE_ALIAS = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
/** A common name or an organization name: 1 to 64 plain characters, no control character. */
export const CERT_CREATE_NAME = /^[A-Za-z0-9*]([A-Za-z0-9 ._*'()&,-]{0,62}[A-Za-z0-9.)*])?$/;
/** A DNS name, lower case, with an optional `*.` in front. At most 253 characters. */
export const CERT_CREATE_DNS_NAME =
  /^(\*\.)?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;

/** Two aliases are the same entry of a Java keystore when this is equal. */
export const certAliasKey = (alias: string): string => alias.toLowerCase();

const Id = z.string().uuid();
const DnsName = z.string().max(253).regex(CERT_CREATE_DNS_NAME);

/** What a person or an agent asks for. The same fields are the row's and the command's. */
export const CertCreateFieldsSchema = z.strictObject({
  alias: z.string().regex(CERT_CREATE_ALIAS),
  common_name: z.string().regex(CERT_CREATE_NAME),
  dns_names: z
    .array(DnsName)
    .max(CERT_CREATE_DNS_NAMES_MAX)
    .refine((names) => new Set(names).size === names.length, { message: 'dns_names' }),
  organization_name: z.string().regex(CERT_CREATE_NAME).nullable(),
  validity_days: z
    .number()
    .int()
    .min(CERT_CREATE_VALIDITY_MIN_DAYS)
    .max(CERT_CREATE_VALIDITY_MAX_DAYS),
  key_kind: z.enum(CERT_CREATE_KEY_KINDS),
});
export type CertCreateFields = z.infer<typeof CertCreateFieldsSchema>;

/** The arguments of `certificate.create`, strictly. */
export const CertCreateArgsSchema = CertCreateFieldsSchema.extend({ creation_id: Id });
export type CertCreateArgs = z.infer<typeof CertCreateArgsSchema>;

/** The DNS names of the certificate: those asked, and the common name when it is one. */
export function certCreateSanNames(fields: {
  common_name: string;
  dns_names: readonly string[];
}): string[] {
  const own = fields.common_name.toLowerCase();
  const names = [...fields.dns_names];
  if (own.length <= 253 && CERT_CREATE_DNS_NAME.test(own) && !names.includes(own)) {
    names.unshift(own);
  }
  return names;
}

/** How a creation ended on the engine. `failed`: nothing was written. */
export const CERT_CREATE_ANSWER_STATUSES = [
  'created',
  'rolled_back',
  'rollback_failed',
  'failed',
] as const;
export type CertCreateAnswerStatus = (typeof CERT_CREATE_ANSWER_STATUSES)[number];

export const CERT_CREATE_STEP_CODES = [
  'precheck',
  'generate',
  'backup',
  'reread',
  'build',
  'write',
  'readback',
  'rollback',
] as const;
export type CertCreateStepCode = (typeof CERT_CREATE_STEP_CODES)[number];

/** The reason codes of an answer: a fixed list, never free text. */
export const CERT_CREATE_ANSWER_CODES = [
  // Before the write: the answer's status is `failed`.
  /** The alias is in the local or the trusted store, compared without regard to case. */
  'alias_exists',
  /**
   * The local store holds no entry. A roll back would have to write an empty store, which
   * the plugin was never recorded taking: nothing is written.
   */
  'store_empty',
  'store_changed',
  'store_shape_unknown',
  'plugin_missing',
  'engine_unreachable',
  'certificate_chain',
  'key_type_unsupported',
  'generation_failed',
  'backup_failed',
  'time_short',
  // After the write: the code of the step that failed.
  'write_failed',
  'readback_failed',
  'rollback_failed',
  /** At a roll back: the alias holds another certificate than the one written. */
  'alias_changed',
  'backup_missing',
  'backup_unreadable',
  /** The gateway stopped in the middle; what it had written was removed at its next start. */
  'interrupted',
] as const;
export type CertCreateAnswerCode = (typeof CERT_CREATE_ANSWER_CODES)[number];

const IsoTime = z.string().datetime();
const Fingerprint = z.string().regex(/^[0-9a-f]{64}$/);

/**
 * The `data` of the answer. Strict. `certificate` is there once a pair was made: public
 * facts only. The frame is `ok` only for `created`; otherwise `failed` with `reason` equal
 * to `reason_code`; `refused` without data when the gateway did nothing at all.
 */
export const CertCreateAnswerSchema = z
  .strictObject({
    status: z.enum(CERT_CREATE_ANSWER_STATUSES),
    reason_code: z.enum(CERT_CREATE_ANSWER_CODES).nullable(),
    steps: z
      .array(
        z.strictObject({
          code: z.enum(CERT_CREATE_STEP_CODES),
          at: IsoTime,
          outcome: z.enum(['ok', 'failed']),
        }),
      )
      .max(20),
    certificate: z
      .strictObject({
        fingerprint_sha256: Fingerprint,
        not_before: IsoTime,
        not_after: IsoTime,
        key_algorithm: z.enum(['rsa', 'ec']),
        key_size: z.number().int().min(256).max(4096),
      })
      .nullable(),
  })
  .refine(
    (value) =>
      value.status === 'created'
        ? value.reason_code === null && value.certificate !== null
        : value.reason_code !== null,
    { message: 'reason_code' },
  );
export type CertCreateAnswer = z.infer<typeof CertCreateAnswerSchema>;

// ---------------------------------------------------------------------------------------
// The hub half (M29 C3a, tasks 3.1 to 3.3): the record for people, the routes' contract,
// the refusals with their sentences, the audit actions and the agent's tool.
// ---------------------------------------------------------------------------------------

export const CERT_CREATION_STATUSES = [
  'proposed',
  'approved',
  'creating',
  'created',
  'failed',
  'rolled_back',
  'rollback_failed',
  'cancelled',
  'lapsed',
] as const;
export type CertCreationStatus = (typeof CERT_CREATION_STATUSES)[number];

/** A creation that still waits for a person, a command or an answer. */
export const CERT_CREATION_OPEN_STATUSES: readonly CertCreationStatus[] = [
  'proposed',
  'approved',
  'creating',
];

/**
 * The hub's own reason codes of a creation, beside the gateway's (CERT_CREATE_ANSWER_CODES).
 *   command_not_sent   the command never reached the gateway (it expired, was refused or was
 *                      cancelled before it was sent): `failed`, nothing was written.
 *   result_unknown     the command was sent and no answer came: `rollback_failed`, the
 *                      state of the engine is not known (M15's `result_unknown`).
 *   create_refused     the gateway refused the command before it did anything: `failed`.
 */
export const CERT_CREATION_HUB_CODES = [
  'command_not_sent',
  'result_unknown',
  'create_refused',
] as const;
export type CertCreationHubCode = (typeof CERT_CREATION_HUB_CODES)[number];

/**
 * Why Fivo cannot create a certificate on an engine now, or approve a proposal: one fixed
 * code each, with the sentence a person and an agent read. Nothing is written for a refusal.
 */
export const CERT_CREATION_REFUSALS = {
  engine_retired: 'This engine is retired.',
  controls_disabled: 'Channel controls are off for this engine.',
  plugin_missing:
    'The engine has no certificate plugin that answers, so Fivo cannot write its certificate store.',
  gateway_outdated:
    'The gateway of this engine runs a release that cannot create certificates yet.',
  gateway_offline: 'The gateway of this engine is offline.',
  alias_exists: 'The engine’s certificate store already holds a certificate with this alias.',
  creation_open: 'A new certificate with this alias is already under way on this engine.',
  install_running: 'A certificate is being installed or created on this engine.',
  rollback_running: 'A certificate roll back is under way on this engine.',
  gateway_updating: 'The gateway of this engine is being updated.',
  wrong_state: 'This proposal was already answered.',
} as const;
export type CertCreationRefusal = keyof typeof CERT_CREATION_REFUSALS;

/** The refusals an engine carries before any alias is named: what the form's first step lists. */
export const CERT_CREATION_ENGINE_REFUSALS = [
  'engine_retired',
  'controls_disabled',
  'plugin_missing',
  'gateway_outdated',
  'gateway_offline',
] as const satisfies readonly CertCreationRefusal[];
export type CertCreationEngineRefusal = (typeof CERT_CREATION_ENGINE_REFUSALS)[number];

export const CERT_CREATION_AUDIT_ACTIONS = {
  /**
   * An agent stored a proposal. Under `mcp.`: row-level security (0030) lets an agent append
   * only actions that start so, as M15's `mcp.cert_renewal_proposed`.
   */
  proposed: 'mcp.certificate_proposed',
  approved: 'certificate.creation_approved',
  declined: 'certificate.creation_declined',
  issued: 'certificate.creation_issued',
  created: 'certificate.creation_created',
  failed: 'certificate.creation_failed',
  rolledBack: 'certificate.creation_rolled_back',
  rollbackFailed: 'certificate.creation_rollback_failed',
  lapsed: 'certificate.creation_lapsed',
  /** An answer that settles nothing (a command that was never sent). Once per command. */
  resultIgnored: 'certificate.creation_result_ignored',
} as const;

/** How a creation ended, as its audit action. */
export const certCreationOutcomeAction = (status: CertCreateAnswerStatus): string =>
  ({
    created: CERT_CREATION_AUDIT_ACTIONS.created,
    failed: CERT_CREATION_AUDIT_ACTIONS.failed,
    rolled_back: CERT_CREATION_AUDIT_ACTIONS.rolledBack,
    rollback_failed: CERT_CREATION_AUDIT_ACTIONS.rollbackFailed,
  })[status];

/** One creation, for people. Public facts only: no field for a key or a PEM body. */
export const CertCreationSchema = z.strictObject({
  id: Id,
  engineId: Id,
  /** Null for a reader who reads no engine row (an auditor). */
  engineName: z.string().nullable(),
  alias: z.string(),
  commonName: z.string(),
  dnsNames: z.array(z.string()).max(CERT_CREATE_DNS_NAMES_MAX),
  organizationName: z.string().nullable(),
  validityDays: z.number().int(),
  keyKind: z.enum(CERT_CREATE_KEY_KINDS),
  /** Who asks. `name` is the person's display name or the agent's name, null when unreadable. */
  requestedBy: z.strictObject({
    kind: z.enum(['user', 'agent']),
    id: Id,
    name: z.string().nullable(),
  }),
  /**
   * The reason an agent gave, for the person who decides. In the routes for people only:
   * never in a tool answer, a log or an audit row.
   */
  agentReason: z.string().nullable(),
  approvedBy: z.strictObject({ id: Id, name: z.string().nullable() }).nullable(),
  approvedAt: IsoTime.nullable(),
  status: z.enum(CERT_CREATION_STATUSES),
  reasonCode: z.string().nullable(),
  /** The new certificate, once created. */
  fingerprintSha256: Fingerprint.nullable(),
  notBefore: IsoTime.nullable(),
  notAfter: IsoTime.nullable(),
  /** The stored certificate of the inventory, once the engine's next read listed it. */
  certificateId: Id.nullable(),
  createdAt: IsoTime,
  finishedAt: IsoTime.nullable(),
  /** True when the reader may approve or decline it (a proposal on an engine they cover). */
  mayDecide: z.boolean(),
});
export type CertCreation = z.infer<typeof CertCreationSchema>;

/** One engine of the form's first step: whether a certificate can be created on it now. */
export const CertCreationEngineSchema = z.strictObject({
  id: Id,
  name: z.string(),
  /** The reader is admin or approver covering it. */
  mayCreate: z.boolean(),
  /** Why Fivo cannot create one on it now, or null. */
  refusal: z.enum(CERT_CREATION_ENGINE_REFUSALS).nullable(),
  /**
   * The stored inventory lists no certificate in the engine's local store. The gateway
   * refuses a creation into an empty store (`store_empty`): the first certificate has to
   * be made in the engine's own TLS Manager for now.
   */
  storeEmpty: z.boolean(),
});
export type CertCreationEngine = z.infer<typeof CertCreationEngineSchema>;

export const OrgCertCreationsResponseSchema = z.strictObject({
  /** Open creations and those that ended in the last 30 days, newest first, at most 200. */
  creations: z.array(CertCreationSchema).max(200),
  /** The engines in use the reader reads. */
  engines: z.array(CertCreationEngineSchema),
});
export type OrgCertCreationsResponse = z.infer<typeof OrgCertCreationsResponseSchema>;

export const CertCreationResponseSchema = z.strictObject({ creation: CertCreationSchema });
export type CertCreationResponse = z.infer<typeof CertCreationResponseSchema>;

export const CertCreationEngineParamsSchema = z.object({ orgId: Id, engineId: Id });
export const CertCreationParamsSchema = z.object({ orgId: Id, engineId: Id, creationId: Id });

/** What a person sends: the fields, in the form's names. Strict. */
export const CreateCertificateRequestSchema = z.strictObject({
  alias: CertCreateFieldsSchema.shape.alias,
  commonName: CertCreateFieldsSchema.shape.common_name,
  dnsNames: CertCreateFieldsSchema.shape.dns_names,
  organizationName: CertCreateFieldsSchema.shape.organization_name,
  validityDays: CertCreateFieldsSchema.shape.validity_days,
  keyKind: CertCreateFieldsSchema.shape.key_kind,
});
export type CreateCertificateRequest = z.infer<typeof CreateCertificateRequestSchema>;

/** An alias suggested from a common name: its letters, digits, dots and hyphens, lower case. */
export function certAliasSuggestion(commonName: string): string {
  const alias = commonName
    .toLowerCase()
    .replace(/^\*\./, 'wildcard.')
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^[^a-z0-9]+/, '')
    .replace(/-+$/, '')
    .slice(0, 64);
  return CERT_CREATE_ALIAS.test(alias) ? alias : '';
}

// The agent's tool (`fivo_plan_certificate`, apps/api/src/mcp-certificate-tools.ts).

export const PLAN_CERTIFICATE_TOOL = 'fivo_plan_certificate';

export const PlanCertificateInputSchema = z.strictObject({
  engineId: Id.describe('The engine that gets the certificate (fivo_list_engines).'),
  alias: z
    .string()
    .regex(CERT_CREATE_ALIAS)
    .describe(
      'The name of the new entry in the engine’s certificate store: 1 to 64 letters, ' +
        'digits, dots, underscores and hyphens. It must not exist yet, in any case.',
    ),
  commonName: z
    .string()
    .regex(CERT_CREATE_NAME)
    .describe('The common name (CN) of the certificate, usually the host name partners call.'),
  dnsNames: z
    .array(DnsName)
    .max(CERT_CREATE_DNS_NAMES_MAX)
    .optional()
    .describe('More DNS names for the certificate, lower case; at most 20.'),
  organizationName: z
    .string()
    .regex(CERT_CREATE_NAME)
    .optional()
    .describe('The organization (O) of the subject. Optional.'),
  validityDays: z
    .number()
    .int()
    .min(CERT_CREATE_VALIDITY_MIN_DAYS)
    .max(CERT_CREATE_VALIDITY_MAX_DAYS)
    .optional()
    .describe('How long the certificate is valid: 365 to 825 days. Default 825.'),
  keyKind: z
    .enum(CERT_CREATE_KEY_KINDS)
    .optional()
    .describe('The key: rsa_2048 (default), rsa_4096 or ec_p256.'),
  reason: z
    .string()
    .min(1)
    .max(CERT_CREATE_REASON_MAX)
    .describe(
      'Why, in one line of at most 200 characters. No patient data, no message content, ' +
        'no password, key or token.',
    ),
});
export type PlanCertificateInput = z.infer<typeof PlanCertificateInputSchema>;

/** What the tool answers: ids, the alias the agent gave, the fixed state and one sentence. */
export const PlanCertificateOutputSchema = z.strictObject({
  creationId: Id,
  engineId: Id,
  alias: z.string().regex(CERT_CREATE_ALIAS),
  status: z.literal('proposed'),
  summary: z.string(),
});
export type PlanCertificateOutput = z.infer<typeof PlanCertificateOutputSchema>;

export const PLAN_CERTIFICATE_SUMMARY =
  'The certificate is proposed; nothing on the engine changed. A person with the admin or ' +
  'approver role must approve it in the Fivo web app (Certificates, Renewals). Only then ' +
  'does the gateway make the key and the self-signed certificate: the private key never ' +
  'leaves the gateway and the engine. No channel uses the certificate until it is assigned. ' +
  'Waiting proposals are listed by fivo_certificate_overview.';

/** Why the plan tool refused, besides CERT_CREATION_REFUSALS. */
export const PLAN_CERTIFICATE_REFUSALS = {
  facility_scope: 'This tool is for agents of organization scope.',
  scope: 'This engine is not in the agent’s scope.',
  level_off: 'Agent control is off for this engine.',
  level: 'This engine’s agent control level does not allow this: it must be change or full.',
  ceiling: 'This agent’s control ceiling does not allow this: it must be change or full.',
} as const;
export type PlanCertificateRefusal = keyof typeof PLAN_CERTIFICATE_REFUSALS;

/** The audit action of a refused plan call: the code is in the action. */
export const certCreationRefusedAction = (code: string): string =>
  `mcp.certificate_refused_${code}`;
