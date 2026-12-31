/**
 * M29 C3b: a person points one connector of one channel at a certificate in one step
 * (openspec/changes/m29-assign-certificate-person). The gateway command `certificate.assign`
 * writes the connector's TLS settings, redeploys the channel when it was deployed, checks the
 * result and puts the old definition back when the check fails.
 *
 * Nothing here is a secret and nothing is a definition: ids, aliases, SHA-256 fingerprints,
 * fixed options, a revision and a digest. No schema below has a field for a PEM body, a key
 * or any part of a channel definition.
 */
import { z } from 'zod';
import { ASSIGN_LIMITS } from './certificate-assignment';
import { gatewayFeatureMinimum } from './gateway-labels';

export const CERT_ASSIGN_TOOL = 'certificate.assign';
/** The installer's time rules apply: nothing starts writing with less than 15 minutes left. */
export const CERT_ASSIGN_DEADLINE_SECONDS = 1800;
/** The gateway release that runs the command: gateway-v0.1.42, the M29 gate of C3b. */
export const CERT_ASSIGN_GATEWAY_MINIMUM: string = gatewayFeatureMinimum('cert_assign');

const Id = z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
const Fingerprint = z.string().regex(/^[0-9a-f]{64}$/);
const IsoTime = z.string().datetime();

/** A certificate named by alias and fingerprint: the alias alone could hold another one. */
export const CertAssignRefSchema = z.strictObject({
  alias: z.string().min(1).max(ASSIGN_LIMITS.maxAliasChars),
  fingerprint: Fingerprint,
});
export type CertAssignRef = z.infer<typeof CertAssignRefSchema>;

/**
 * The change, in the words of TlsAssignment with a fingerprint beside every alias. At least
 * one field; `trust_system_certificates` only with `trusted_certificates`; no certificate
 * twice in the list.
 */
export const CertAssignChangeSchema = z
  .strictObject({
    server_certificate: CertAssignRefSchema.optional(),
    client_certificate: CertAssignRefSchema.optional(),
    trusted_certificates: z
      .array(CertAssignRefSchema)
      .min(1)
      .max(ASSIGN_LIMITS.maxTrusted)
      .optional(),
    trust_system_certificates: z.boolean().optional(),
    revocation_checks_off: z.literal(true).optional(),
    hostname_check_off: z.literal(true).optional(),
  })
  .refine(
    (change) => {
      const trusted = change.trusted_certificates;
      return (
        Object.keys(change).length > 0 &&
        (change.trust_system_certificates === undefined || trusted !== undefined) &&
        (trusted === undefined ||
          (new Set(trusted.map((one) => one.alias)).size === trusted.length &&
            new Set(trusted.map((one) => one.fingerprint)).size === trusted.length))
      );
    },
    { message: 'change' },
  );
export type CertAssignChange = z.infer<typeof CertAssignChangeSchema>;

/** The command's arguments. Strict: any other field is refused. */
export const CertAssignArgsSchema = z.strictObject({
  assignment_id: Id,
  /** The engine's id of the channel. */
  channel_id: Id,
  meta_data_id: z.number().int().min(0).max(ASSIGN_LIMITS.maxMetaDataId),
  change: CertAssignChangeSchema,
  /** The channel's revision the person's preview was computed at. */
  expected_revision: z.number().int().min(0).max(2_147_483_647),
  /**
   * M35 F2a: set only by a fix job, for the sender it paused itself (0171 lets no other
   * command carry it). The gateway then accepts a paused channel that deploys started.
   * Known to a gateway at the `cert_public_export` minimum; an older one refuses it.
   */
  paused_by_fix_job: z.literal(true).optional(),
  /** `ConnectorTls.digest` of the settings the person saw. */
  settings_digest: Fingerprint,
});
export type CertAssignArgs = z.infer<typeof CertAssignArgsSchema>;

/** The engine-neutral assignment of a change: its aliases and options. */
export function certAssignTls(
  metaDataId: number,
  change: CertAssignChange,
): {
  metaDataId: number;
  serverCertificate?: string;
  clientCertificate?: string;
  trustedCertificates?: string[];
  trustSystemCertificates?: boolean;
  revocationChecksOff?: true;
  hostnameCheckOff?: true;
} {
  return {
    metaDataId,
    ...(change.server_certificate === undefined
      ? {}
      : { serverCertificate: change.server_certificate.alias }),
    ...(change.client_certificate === undefined
      ? {}
      : { clientCertificate: change.client_certificate.alias }),
    ...(change.trusted_certificates === undefined
      ? {}
      : { trustedCertificates: change.trusted_certificates.map((one) => one.alias) }),
    ...(change.trust_system_certificates === undefined
      ? {}
      : { trustSystemCertificates: change.trust_system_certificates }),
    ...(change.revocation_checks_off === true ? { revocationChecksOff: true as const } : {}),
    ...(change.hostname_check_off === true ? { hostnameCheckOff: true as const } : {}),
  };
}

/**
 * How an assignment ended on the engine. `failed`: nothing was written.
 * `saved_not_deployed`: the channel was not deployed; it is saved and still not deployed.
 */
export const CERT_ASSIGN_ANSWER_STATUSES = [
  'assigned',
  'saved_not_deployed',
  'failed',
  'rolled_back',
  'rollback_failed',
] as const;
export type CertAssignAnswerStatus = (typeof CERT_ASSIGN_ANSWER_STATUSES)[number];

export const CERT_ASSIGN_STEP_CODES = [
  'precheck',
  'backup',
  'reread',
  'build',
  'write',
  'readback',
  'redeploy',
  'verify',
  'rollback',
] as const;
export type CertAssignStepCode = (typeof CERT_ASSIGN_STEP_CODES)[number];

/** The reason codes of an answer: a fixed list, never free text. */
export const CERT_ASSIGN_ANSWER_CODES = [
  // Before the write: the answer's status is `failed`.
  'time_short',
  'engine_unreachable',
  'plugin_missing',
  'store_shape_unknown',
  'channel_unknown',
  /** The channel is between two states, or a redeploy would start what is stopped (D-139). */
  'channel_would_start',
  /** Saved changes that are not deployed: a redeploy would put them live (D-158). */
  'changes_not_deployed',
  /** The revision or the connector's TLS settings are not the ones the person saw. */
  'channel_changed',
  'definition_unreadable',
  'connector_not_found',
  'connector_not_supported',
  'wrong_side',
  'tls_settings_unknown',
  'address_not_https',
  'checks_needed',
  'self_signed_needs_checks_off',
  'dormant_settings',
  'nothing_to_change',
  'certificate_not_found',
  'fingerprint_mismatch',
  'no_private_key',
  'certificate_expired',
  'certificate_not_yet_valid',
  'backup_failed',
  /** A named certificate changed between the two reads. */
  'store_changed',
  /** The built definition differs in more than the connector's TLS settings: nothing sent. */
  'build_failed',
  /** The channel changed before the PUT, or between the read and it: nothing was written. */
  'revision_moved',
  /** M35: nobody is known to have changed it (engine-backups.ts CHANGE_TIME_MISSING). */
  'change_time_missing',
  'change_time_ahead',
  // After the write: the code of the step that failed.
  'write_failed',
  'readback_failed',
  'redeploy_failed',
  'verify_failed',
  'rollback_failed',
  /** At a roll back: somebody saved the channel after this command's PUT. Not overwritten. */
  'channel_changed_by_other',
  'backup_missing',
  'backup_unreadable',
  /** The gateway stopped in the middle; what it had written was put back at its next start. */
  'interrupted',
] as const;
export type CertAssignAnswerCode = (typeof CERT_ASSIGN_ANSWER_CODES)[number];

export const CERT_ASSIGN_CHANNEL_STATES = ['started', 'paused', 'stopped', 'not_deployed'] as const;
export type CertAssignChannelState = (typeof CERT_ASSIGN_CHANNEL_STATES)[number];

/** How the result was checked. `presented`: the listener shows the assigned certificate. */
export const CERT_ASSIGN_CHECKS = ['presented', 'not_probed', 'not_deployed'] as const;
export type CertAssignCheck = (typeof CERT_ASSIGN_CHECKS)[number];

/** What a probe saw: a fingerprint, `none` (no certificate presented) or `not_probed`. */
const Presented = z.union([Fingerprint, z.enum(['none', 'not_probed'])]);

/**
 * The `data` of the answer. Strict: fixed words, times, fingerprints and one revision. The
 * frame is `ok` for `assigned` and `saved_not_deployed`; otherwise `failed` with `reason`
 * equal to `reason_code`; `refused` without data when the gateway did nothing at all.
 */
export const CertAssignAnswerSchema = z
  .strictObject({
    status: z.enum(CERT_ASSIGN_ANSWER_STATUSES),
    reason_code: z.enum(CERT_ASSIGN_ANSWER_CODES).nullable(),
    steps: z
      .array(
        z.strictObject({
          code: z.enum(CERT_ASSIGN_STEP_CODES),
          at: IsoTime,
          outcome: z.enum(['ok', 'verified_idle', 'skipped', 'failed']),
        }),
      )
      .max(20),
    /** The channel's state before anything; null when it was never read. */
    channel_state: z.enum(CERT_ASSIGN_CHANNEL_STATES).nullable(),
    check: z.enum(CERT_ASSIGN_CHECKS).nullable(),
    presented_before: Presented,
    presented_after: Presented,
    /** The channel's revision after the write, once it is known. */
    revision_after: z.number().int().min(0).nullable(),
    /**
     * M35 F2a: only after the roll back of a sender a fix job had paused. The channel was
     * not redeployed: its definition is as before, and this is the state it was left in.
     */
    left: z.enum(['paused', 'stopped', 'not_deployed']).optional(),
  })
  .refine(
    (value) =>
      value.status === 'assigned' || value.status === 'saved_not_deployed'
        ? value.reason_code === null && value.check !== null
        : value.reason_code !== null,
    { message: 'reason_code' },
  );
export type CertAssignAnswer = z.infer<typeof CertAssignAnswerSchema>;

/** The states of a row of `certificate_assignments` (migration 0142). */
export const CERT_ASSIGNMENT_STATUSES = [
  'approved',
  'assigning',
  'assigned',
  'saved_not_deployed',
  'failed',
  'rolled_back',
  'rollback_failed',
] as const;
export type CertAssignmentStatus = (typeof CERT_ASSIGNMENT_STATUSES)[number];

/** An assignment that still waits for its command or its answer: open certificate work. */
export const CERT_ASSIGNMENT_OPEN_STATUSES: readonly CertAssignmentStatus[] = [
  'approved',
  'assigning',
];
