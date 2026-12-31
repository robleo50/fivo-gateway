import { z } from 'zod';
import { FIX_JOB_MAX_OPEN_PROPOSALS, FIX_JOB_PROPOSAL_DAYS } from './fix-jobs';

// M35 F2a (openspec/changes/topology-secure-connection, design.md "fivo_plan_fix", task 3.5):
// the contract of the one tool by which an agent proposes a fix from the Topology map.
// Ids, names of store entries, a public fingerprint, fixed words and times.

export const PLAN_FIX_TOOL = 'fivo_plan_fix';
export const PLAN_FIX_REASON_MAX = 500;
/** How many other senders one refusal names by id; the count beside them is never cut. */
export const PLAN_FIX_SENDERS_LISTED = 50;

const Id = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i, 'must be a UUID');
const Alias = z.string().min(1).max(255);

const PlanFixEndSchema = z.strictObject({
  engineId: Id.describe('The engine of this end.'),
  channelRowId: Id.describe('The channel (channelRowId of fivo_topology_map).'),
  metaDataId: z
    .number()
    .int()
    .min(0)
    .max(100_000)
    .describe('The connector’s number in the channel; 0 is the source.'),
});

/** The kinds the tool knows by name and refuses: `kind_not_available`. */
export const PLAN_FIX_KINDS_LATER = ['message_limit'] as const;

const CertificateSchema = z.strictObject({
  alias: Alias.describe('Its alias in the local certificate store of its engine.'),
  fingerprintSha256: z
    .string()
    .regex(/^[0-9a-f]{64}$/)
    .describe('Its SHA-256 fingerprint, 64 lower-case hex digits.'),
});
const Reason = z
  .string()
  .min(1)
  .max(PLAN_FIX_REASON_MAX)
  .describe(
    'Why, in one line of at most 500 characters. No patient data, no message content, no ' +
      'password, key or token.',
  );
const OrganizationId = Id.optional().describe(
  'Optional: left out, it is the organization of the token. No other one is accepted.',
);

/** kind secure_connection: exactly this, whatever the listed schema leaves open. */
export const PlanFixSecureInputSchema = z.strictObject({
  organizationId: OrganizationId,
  kind: z.literal('secure_connection'),
  receiver: PlanFixEndSchema,
  sender: PlanFixEndSchema,
  certificate: CertificateSchema,
  trustedAlias: Alias.optional(),
  reason: Reason,
});
export type PlanFixSecureInput = z.infer<typeof PlanFixSecureInputSchema>;

/** kind renew_certificate: the certificate and its engine; who trusts it is read, never given. */
export const PlanFixRenewInputSchema = z.strictObject({
  organizationId: OrganizationId,
  kind: z.literal('renew_certificate'),
  engineId: Id,
  certificate: CertificateSchema,
  trustedAlias: Alias.optional(),
  reason: Reason,
});
export type PlanFixRenewInput = z.infer<typeof PlanFixRenewInputSchema>;
export type PlanFixInput = PlanFixSecureInput | PlanFixRenewInput;

/**
 * What tools/list shows: one object with the fields of both kinds, since a client expects an
 * object and not a choice of two. A call is checked against the schema of its own kind.
 */
export const PlanFixInputSchema = z.strictObject({
  organizationId: OrganizationId,
  kind: z
    .enum(['secure_connection', 'renew_certificate'])
    .describe(
      'What to fix. secure_connection: needs receiver and sender, and no engineId. ' +
        'renew_certificate: needs engineId, and no receiver or sender.',
    ),
  receiver: PlanFixEndSchema.optional().describe('secure_connection only: the end that listens.'),
  sender: PlanFixEndSchema.optional().describe('secure_connection only: the end that sends.'),
  engineId: Id.optional().describe(
    'renew_certificate only: the engine whose local store holds the certificate.',
  ),
  certificate: CertificateSchema.describe(
    'secure_connection: the self-signed certificate the receiver would present. ' +
      'renew_certificate: the self-signed certificate to renew.',
  ),
  trustedAlias: Alias.optional().describe(
    'secure_connection: the name the sender’s engine would trust the certificate under. Left ' +
      'out: a name made from its alias; where the sender’s engine trusts it already, the name ' +
      'it has there is used. renew_certificate: the name the new certificate would be trusted ' +
      'under beside the old one, on every engine. Left out: the alias with the month. The ' +
      'answer gives the name.',
  ),
  reason: Reason,
});

const Count = z.number().int().min(0);
/** What a renewal would touch and what Fivo does not know: ids and counts, never a name. */
export const PlanFixRenewalSchema = z.strictObject({
  /** The connectors that trust the certificate, at most PLAN_FIX_SENDERS_LISTED of them. */
  trustingConnectors: z
    .array(z.strictObject({ engineId: Id, channelRowId: Id, metaDataId: Count }))
    .max(PLAN_FIX_SENDERS_LISTED),
  /** All of them: never cut. */
  trustingConnectorsCount: Count,
  /** Connectors of which Fivo does not know whether they trust it, by reason. */
  notKnown: z.strictObject({
    trustListCut: Count,
    engineNotReadLately: Count,
    settingsNotRead: Count,
    trustedNameUnknown: Count,
    /** Engines of the organization this agent does not read. */
    enginesNotReadable: Count,
    /** A sender outside Fivo’s engines can reach a listener that presents it. */
    outsideSendersPossible: z.boolean(),
  }),
  /** True: the person who approves has to say that they checked what Fivo does not know. */
  personMustConfirmNotKnown: z.boolean(),
});
export type PlanFixRenewal = z.infer<typeof PlanFixRenewalSchema>;

export const PlanFixOutputSchema = z.strictObject({
  jobId: Id,
  kind: z.enum(['secure_connection', 'renew_certificate']),
  state: z.literal('proposed'),
  /** Until when a person can approve it; then it lapses. */
  approveUntil: z.iso.datetime(),
  /** The name the certificate would be trusted under: given, taken from the store, or made. */
  trustedAlias: Alias,
  /** True: this agent had proposed exactly this before, and it is still open. */
  alreadyProposed: z.boolean(),
  /** renew_certificate only. */
  renewal: PlanFixRenewalSchema.optional(),
  summary: z.string(),
});
export type PlanFixOutput = z.infer<typeof PlanFixOutputSchema>;

export const PLAN_FIX_SUMMARY =
  'A person approves it on the Topology map in Fivo; nothing has changed.';

/** Every refusal of the tool, with its one sentence. Fixed words: no name and no value. */
export const PLAN_FIX_REFUSALS = {
  /** topology-fixes-release.ts: every call, whatever it holds. */
  topology_fixes_off:
    'Fivo makes no fix from the Topology map. Use fivo_assign_certificate for the certificates ' +
    'of one connector and fivo_plan_cert_renewal for a renewal on one engine, when they are in ' +
    'your tool list. Switch the receiver first, then each sender.',
  ceiling: 'This agent’s control ceiling does not allow this: it must be change or full.',
  kind_not_available:
    'This kind of fix cannot be proposed with this tool yet. secure_connection and renew_certificate can.',
  facility_scope:
    'Only an agent of organization scope can propose a renewal, because it changes every engine that trusts the certificate.',
  same_channel: 'Both ends are in one channel. A person changes that in the channel editor.',
  scope: 'An engine is not in the agent’s scope.',
  engine_retired: 'An engine of this fix is retired.',
  controls_disabled: 'Controls are off for an engine of this fix.',
  level_off: 'Agent control is off for an engine of this fix.',
  level: 'The agent control level of every engine of this fix must be change or full.',
  map_changes_off: 'Changes from the map are off for an engine of this fix.',
  gateway_outdated: 'The gateway of an engine of this fix must be updated first.',
  certificate_not_found:
    'The local certificate store of that engine holds no certificate with that alias.',
  fingerprint_mismatch: 'The certificate under that alias has another fingerprint.',
  no_private_key: 'That certificate has no private key on the engine, so it cannot be presented.',
  certificate_not_yet_valid: 'That certificate is not valid yet, or its start is not known.',
  certificate_expired: 'That certificate has expired, or its end is not known.',
  validity_unknown: 'The dates of that certificate are not known, so it is not renewed.',
  partner_certificate: 'That certificate belongs to a partner, and the partner replaces it.',
  ca_signed_by_person:
    'Only a certificate known to be self-signed can be proposed. A person handles a CA-signed one.',
  partner_later:
    'A partner trusts that certificate, and a renewal with a partner cannot be proposed with this tool yet.',
  not_presented:
    'No connector presents that certificate, so there is no order to keep. fivo_plan_cert_renewal proposes a renewal on its engine alone.',
  no_trusting_end:
    'No connector Fivo knows trusts that certificate, so there is no order to keep. fivo_plan_cert_renewal proposes a renewal on its engine alone.',
  trust_not_known:
    'Fivo finds no connector that trusts that certificate, but it does not know that of every connector: an engine was not read lately, or a trusted name has no certificate Fivo knows. Try again after the next reading.',
  too_many_trusting: 'Too many connectors trust that certificate for one fix.',
  trusting_not_running:
    'A channel that trusts that certificate does not run, so the change could not be tested.',
  changes_not_deployed:
    'A channel that trusts that certificate has saved changes that are not deployed.',
  ends_not_connected:
    'The Topology map holds no connection that is on between these two connectors.',
  other_senders: 'Another sender that is on sends to this listener in clear. It would be refused.',
  receiver_not_running: 'The receiver’s channel does not run, so the change could not be tested.',
  sender_would_start:
    'The sender’s channel is paused or stopped, and a redeploy would start it. A person decides that.',
  revision_unknown: 'Fivo has not read the revision of a channel of this fix yet.',
  alias_not_usable:
    'A name cannot be used for the certificate. Give trustedAlias: 1 to 64 letters, digits, ' +
    'dots, underscores and hyphens, not in the trusted store of an engine that would trust it.',
  job_open_on_channel: 'Another fix is open on one of these channels.',
  renewal_open: 'That certificate has an open renewal already.',
  rollback_running: 'A roll back is running on one of these channels or engines.',
  install_running: 'Certificate work is open on an engine of this fix.',
  too_many_open: `This agent has ${FIX_JOB_MAX_OPEN_PROPOSALS} open proposals. A person approves or declines them, or they lapse after ${FIX_JOB_PROPOSAL_DAYS} days.`,
  not_allowed: 'This agent may not propose this.',
} as const;
export type PlanFixRefusal = keyof typeof PLAN_FIX_REFUSALS;
export const isPlanFixRefusal = (code: string): code is PlanFixRefusal =>
  Object.hasOwn(PLAN_FIX_REFUSALS, code);

/** What `other_senders` says beside its sentence: ids of what the agent reads, and counts. */
export interface PlanFixOtherSenders {
  otherSenders: { engineId: string; channelRowId: string; metaDataId: number | null }[];
  otherSendersCount: number;
  otherSendersNotReadable: number;
}
