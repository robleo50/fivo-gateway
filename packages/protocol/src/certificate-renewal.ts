/**
 * M15 (openspec/changes/m15-self-signed-cert-renewal): the renewal of an own, self-signed
 * certificate in the engine plugin's certificate store. R1: the record, its states and fixed
 * codes, the schedule, the marks and the routes for people.
 *
 * Nothing here can carry a PEM body or a key: every schema is strict, every text is a fixed
 * word, an id, a fingerprint, a date or the alias (255 characters at most). The new key and
 * certificate are made and kept on the gateway.
 */
import { z } from 'zod';
import { gatewayFeatureMinimum } from './gateway-labels';

const Id = z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
const Fingerprint = z.string().regex(/^[0-9a-f]{64}$/);
const Alias = z.string().min(1).max(255);
const IsoTime = z.string().regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/);

// ---------------------------------------------------------------------------------------
// States
// ---------------------------------------------------------------------------------------

export const CERT_RENEWAL_STATUSES = [
  'proposed',
  'prepared',
  'approved',
  'installing',
  'installed',
  'rolled_back',
  'rollback_failed',
  /** Nothing was written to the engine. */
  'failed',
  'cancelled',
  'lapsed',
] as const;
export type CertRenewalStatus = (typeof CERT_RENEWAL_STATUSES)[number];

/** A renewal in one of these is open: at most one per engine and alias. */
export const CERT_RENEWAL_OPEN_STATUSES = [
  'proposed',
  'prepared',
  'approved',
  'installing',
] as const satisfies readonly CertRenewalStatus[];

/**
 * Every move a renewal may make (design.md "The record"). `failed` is reached only from
 * `proposed` (the prepare was refused) and from `installing` before the first write: it
 * always means that nothing was written to the engine.
 */
export const CERT_RENEWAL_TRANSITIONS: Record<CertRenewalStatus, readonly CertRenewalStatus[]> = {
  proposed: ['prepared', 'failed', 'cancelled'],
  prepared: ['approved', 'cancelled', 'lapsed'],
  // Back to prepared: the install was missed, or the automatic approval no longer holds.
  approved: ['installing', 'prepared', 'cancelled'],
  // Back to approved: the command expired without reaching the gateway. Back to prepared:
  // the same, for an automatic renewal whose approval no longer holds (the switch was turned
  // off or the engine's level lowered meanwhile; row-level security refuses `approved` then).
  installing: ['installed', 'rolled_back', 'rollback_failed', 'failed', 'approved', 'prepared'],
  // A person's rollback.
  installed: ['rolled_back', 'rollback_failed'],
  rollback_failed: ['rolled_back'],
  rolled_back: [],
  failed: [],
  cancelled: [],
  lapsed: [],
};

export function canMoveCertRenewal(from: CertRenewalStatus, to: CertRenewalStatus): boolean {
  return CERT_RENEWAL_TRANSITIONS[from].includes(to);
}

export const CERT_RENEWAL_TRIGGERS = ['manual', 'automatic'] as const;
export type CertRenewalTrigger = (typeof CERT_RENEWAL_TRIGGERS)[number];

// ---------------------------------------------------------------------------------------
// Fixed codes
// ---------------------------------------------------------------------------------------

/** Why a renewal cannot be opened for a stored certificate: one code per reason. */
export const CERT_RENEWAL_REFUSALS = [
  /** The engine's own keystore (keystore.jks): changing it needs an engine restart. */
  'engine_keystore',
  /** An entry of the plugin's trusted store: a partner's or a twin, never renewed alone. */
  'trusted_store',
  /** Seen in a handshake or a Java trust store only: not an entry of the local store. */
  'not_in_local_store',
  'certificate_gone',
  'partner_certificate',
  'no_private_key',
  /** CA-signed: its issuer is not its subject. */
  'not_self_signed',
  /** The stored row has no dates, so the length of validity is not known. */
  'validity_unknown',
  'engine_retired',
  'controls_disabled',
  /** The gateway is below the `cert_renewal` feature minimum, or has reported no release. */
  'gateway_outdated',
  /** An open renewal of this engine and alias exists. */
  'renewal_open',
] as const;
export type CertRenewalRefusal = (typeof CERT_RENEWAL_REFUSALS)[number];

/** Why an action on a renewal was refused (besides the role). */
export const CERT_RENEWAL_ACTION_REFUSALS = [
  /** The renewal is not in a state the action applies to. */
  'wrong_state',
  /** The install time is in the past or more than 60 days ahead. */
  'install_time_out_of_range',
  /** Automatic renewal is not stopped for this certificate. */
  'not_stopped',
  'schedule_out_of_range',
] as const;
export type CertRenewalActionRefusal = (typeof CERT_RENEWAL_ACTION_REFUSALS)[number];

/**
 * The reason codes a renewal row may carry (`reason_code`). The gateway's own refusals of
 * groups 3 and 4 join this list with their slices; the database holds the form only
 * (lower case and underscores, 40 characters).
 */
export const CERT_RENEWAL_REASON_CODES = [
  'fingerprint_mismatch',
  'alias_shared',
  'channel_unknown',
  'channel_would_start',
  'store_changed',
  'store_shape_unknown',
  'redeploy_failed',
  'verify_failed',
  'interrupted',
  'result_unknown',
  'install_missed',
  'certificate_gone',
  'engine_retired',
  'alias_changed',
  /** A person cancelled it. */
  'cancelled_by_person',
  /** M35 F3a: the fix job it was made for was put back before the install. */
  'fix_job_put_back',
  /** M35 F3a: the fix job it was made for ended before the install (declined, lapsed). */
  'fix_job_ended',
  /** R5: the gateway made no key after every try; the worker cancelled the renewal. */
  'prepare_failed',
  /** R5: the pending pair reached its `keep_until` on the gateway without being installed. */
  'pair_expired',
  // R2: why the gateway made no key (CERT_PREPARE_FAILURE_CODES, below).
  'alias_not_found',
  'alias_ambiguous',
  'certificate_chain',
  'certificate_unreadable',
  'no_private_key',
  'key_encrypted',
  'key_unreadable',
  'key_mismatch',
  'not_self_signed',
  'key_type_unsupported',
  'extension_unsupported',
  'validity_mismatch',
  'plugin_missing',
  // R3: what the gateway answers to an install or a rollback (CERT_INSTALL_ANSWER_CODES).
  'pending_missing',
  'pending_unreadable',
  'backup_missing',
  'backup_unreadable',
  'backup_failed',
  'write_failed',
  'readback_failed',
  'rollback_failed',
  'time_short',
  'controls_disabled',
  'engine_unreachable',
  /**
   * R3 (Rob, 17 Dec): a channel to redeploy has a saved change that is not deployed. A
   * redeploy would put it live. Before any write: nothing is written. Since the check right
   * before each redeploy (fix round 1) also after one, on a renewal that was rolled back.
   */
  'changes_not_deployed',
  /** R3: the gateway refused the install before doing anything. Nothing was written. */
  'install_refused',
  /** R3: a person rolled an installed renewal back. The install itself had worked. */
  'rolled_back_by_person',
] as const;
export type CertRenewalReasonCode = (typeof CERT_RENEWAL_REASON_CODES)[number];

/**
 * R2. Why the gateway refused to make a key, read from the store itself: each ends the
 * renewal `failed` (nothing was made and nothing was written). Letters and underscores
 * only: the form `reason_code` holds. Any other answer to a prepare (the engine could not
 * be reached, the deadline passed, the command was refused as malformed) says nothing
 * about the certificate and leaves the renewal `proposed`.
 */
export const CERT_PREPARE_FAILURE_CODES = [
  /** No entry of the local store has the alias. */
  'alias_not_found',
  /** More than one entry has the alias. */
  'alias_ambiguous',
  /** The alias holds another certificate than the one asked about. */
  'fingerprint_mismatch',
  /** Another alias of the local store holds the same certificate. */
  'alias_shared',
  /** The entry holds more than one certificate. */
  'certificate_chain',
  'certificate_unreadable',
  'no_private_key',
  /** The key is encrypted: it cannot be compared, and its form cannot be carried over. */
  'key_encrypted',
  'key_unreadable',
  /** The key is not the certificate's. */
  'key_mismatch',
  /** Not signed by its own key, or its issuer is not its subject. */
  'not_self_signed',
  /** Not RSA and not EC on P-256, P-384 or P-521. */
  'key_type_unsupported',
  /** A critical extension that is not carried over. */
  'extension_unsupported',
  /** The certificate's own length of validity is not the one the command names. */
  'validity_mismatch',
  /** The store is in a form this gateway does not know. */
  'store_shape_unknown',
  /** The engine has no certificate plugin. */
  'plugin_missing',
] as const satisfies readonly CertRenewalReasonCode[];
export type CertPrepareFailureCode = (typeof CERT_PREPARE_FAILURE_CODES)[number];

/**
 * R2. Other fixed codes of the gateway's renewal commands (never a renewal's reason code):
 * the pending pair of an export is not there or cannot be opened, or the new pair could not
 * be made or kept.
 */
export const CERT_RENEWAL_GATEWAY_CODES = [
  'pending_missing',
  'pending_unreadable',
  'generation_failed',
  'seal_failed',
] as const;
export type CertRenewalGatewayCode = (typeof CERT_RENEWAL_GATEWAY_CODES)[number];

/** The steps of an install, in order, and of a rollback. */
export const CERT_RENEWAL_STEP_CODES = [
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
export type CertRenewalStepCode = (typeof CERT_RENEWAL_STEP_CODES)[number];

export const CERT_RENEWAL_STEP_OUTCOMES = [
  'ok',
  'failed',
  'skipped',
  /** Watched for two minutes with no traffic: not claimed as verified. */
  'verified_idle',
] as const;

/** One reported step. Three short fixed words: the table's check allows nothing longer. */
export const CertRenewalStepSchema = z.strictObject({
  code: z.enum(CERT_RENEWAL_STEP_CODES),
  at: IsoTime,
  outcome: z.string().regex(/^[a-z_]{1,40}$/),
});
export type CertRenewalStep = z.infer<typeof CertRenewalStepSchema>;

// ---------------------------------------------------------------------------------------
// Validity, keeping and the schedule
// ---------------------------------------------------------------------------------------

export const CERT_RENEWAL_VALIDITY_MIN_DAYS = 365;
export const CERT_RENEWAL_VALIDITY_MAX_DAYS = 825;
/** The gateway deletes a pending pair this long after it was made, also unasked. */
export const CERT_RENEWAL_KEEP_DAYS = 90;
/** An install time lies between now and this many days ahead. */
export const CERT_RENEWAL_INSTALL_AHEAD_MAX_DAYS = 60;
/** A manual renewal lapses this long after it last became prepared. */
export const CERT_RENEWAL_LAPSE_DAYS = 14;

/** The old certificate's length of validity in whole days, held between 365 and 825. */
export function certRenewalValidityDays(notBefore: Date, notAfter: Date): number {
  const days = Math.round((notAfter.getTime() - notBefore.getTime()) / 86_400_000);
  return Math.min(
    CERT_RENEWAL_VALIDITY_MAX_DAYS,
    Math.max(CERT_RENEWAL_VALIDITY_MIN_DAYS, Number.isFinite(days) ? days : 0),
  );
}

export const CERT_RENEWAL_SCHEDULE_DEFAULTS = {
  auto: false,
  prepareDays: 60,
  installDays: 35,
  windowHour: 2,
} as const;
export const CERT_RENEWAL_PREPARE_DAYS_MAX = 90;
/** One day above the 30-day expiry alert, so a renewal that works raises no alert. */
export const CERT_RENEWAL_INSTALL_DAYS_MIN = 31;
/** Days between the preparation and the install: time for a partner to get the certificate. */
export const CERT_RENEWAL_PREPARE_LEAD_MIN_DAYS = 7;

export const CertRenewalScheduleSchema = z
  .strictObject({
    auto: z.boolean(),
    prepareDays: z.number().int().max(CERT_RENEWAL_PREPARE_DAYS_MAX),
    installDays: z.number().int().min(CERT_RENEWAL_INSTALL_DAYS_MIN),
    windowHour: z.number().int().min(0).max(23),
  })
  .refine((value) => value.installDays <= value.prepareDays - CERT_RENEWAL_PREPARE_LEAD_MIN_DAYS, {
    message: 'schedule_out_of_range',
  });
export type CertRenewalSchedule = z.infer<typeof CertRenewalScheduleSchema>;

// ---------------------------------------------------------------------------------------
// The gateway release
// ---------------------------------------------------------------------------------------

/**
 * The first gateway release that knows the `certificate.*` commands: for a gateway below
 * it no renewal is opened and no command is sent. It is the `cert_renewal` entry of
 * GATEWAY_FEATURE_MINIMUMS (task 3.5), set to the release of the M15 gate by task 6.8 and
 * since then part of the `below_minimum` label.
 */
export const CERT_RENEWAL_GATEWAY_MINIMUM: string = gatewayFeatureMinimum('cert_renewal');

/** True when `reported` is a release at or above `minimum`. Unknown text is below. */
export function gatewayReleaseAtLeast(reported: string | null, minimum: string): boolean {
  const parts = (text: string): number[] | null => {
    const found = /^(\d{1,5})\.(\d{1,5})\.(\d{1,5})$/.exec(text);
    return found === null ? null : [Number(found[1]), Number(found[2]), Number(found[3])];
  };
  const have = reported === null ? null : parts(reported);
  const need = parts(minimum);
  if (have === null || need === null) return false;
  for (let index = 0; index < 3; index += 1) {
    if ((have[index] as number) !== (need[index] as number)) {
      return (have[index] as number) > (need[index] as number);
    }
  }
  return true;
}

// ---------------------------------------------------------------------------------------
// The commands. Engine commands without a channel row; arguments are ids, the alias,
// fingerprints, days, a time and fixed words. Row-level security (0095,
// commands_certificate_guard) admits exactly these keys with the renewal's own values.
// ---------------------------------------------------------------------------------------

export const CERT_RENEWAL_TOOLS = {
  prepare: 'certificate.prepare_renewal',
  exportPublic: 'certificate.export_public',
  install: 'certificate.install_renewal',
  rollback: 'certificate.rollback_renewal',
  discard: 'certificate.discard_renewal',
} as const;
export type CertRenewalTool = (typeof CERT_RENEWAL_TOOLS)[keyof typeof CERT_RENEWAL_TOOLS];

/** Issued only by the organization's worker principal, marked `issued_by: system`. */
export const CERT_RENEWAL_WORKER_TOOLS: readonly CertRenewalTool[] = [
  CERT_RENEWAL_TOOLS.prepare,
  CERT_RENEWAL_TOOLS.install,
  CERT_RENEWAL_TOOLS.discard,
];
/** Issued only by a person: an admin or approver covering the engine. */
export const CERT_RENEWAL_PERSON_TOOLS: readonly CertRenewalTool[] = [
  CERT_RENEWAL_TOOLS.exportPublic,
  CERT_RENEWAL_TOOLS.rollback,
];

export const CERT_RENEWAL_DEADLINE_SECONDS: Record<CertRenewalTool, number> = {
  'certificate.prepare_renewal': 120,
  'certificate.export_public': 30,
  'certificate.install_renewal': 1800,
  'certificate.rollback_renewal': 1800,
  'certificate.discard_renewal': 120,
};

export function isCertRenewalTool(tool: string): tool is CertRenewalTool {
  return (Object.values(CERT_RENEWAL_TOOLS) as string[]).includes(tool);
}
/** Every tool name under `certificate.`: the gateway refuses any it does not run. */
export function isCertificateToolName(tool: string): boolean {
  return tool.startsWith('certificate.');
}

export const CertPrepareRenewalArgsSchema = z.strictObject({
  renewal_id: Id,
  alias: Alias,
  old_fingerprint: Fingerprint,
  validity_days: z
    .number()
    .int()
    .min(CERT_RENEWAL_VALIDITY_MIN_DAYS)
    .max(CERT_RENEWAL_VALIDITY_MAX_DAYS),
  /** The gateway deletes the pending pair at this time by itself. */
  keep_until: IsoTime,
});
export type CertPrepareRenewalArgs = z.infer<typeof CertPrepareRenewalArgsSchema>;

export const CertInstallRenewalArgsSchema = z.strictObject({
  renewal_id: Id,
  alias: Alias,
  old_fingerprint: Fingerprint,
  new_fingerprint: Fingerprint,
  /** `automatic` when the worker approved it: the gateway then checks the engine's level. */
  trigger: z.enum(CERT_RENEWAL_TRIGGERS),
});
export type CertInstallRenewalArgs = z.infer<typeof CertInstallRenewalArgsSchema>;

export const CertDiscardRenewalArgsSchema = z.strictObject({ renewal_id: Id });
export type CertDiscardRenewalArgs = z.infer<typeof CertDiscardRenewalArgsSchema>;

/** The new certificate of a prepared renewal (M15). */
export const CertExportRenewalArgsSchema = z.strictObject({
  renewal_id: Id,
  new_fingerprint: Fingerprint,
});
/**
 * M35 F2a: a certificate the engine's local store holds, by its alias and its fingerprint.
 * The gateway answers it only when the entry under the alias is that certificate. Sent only
 * to a gateway at or above CERT_PUBLIC_EXPORT_GATEWAY_MINIMUM: an older one knows the first
 * form alone and would refuse this one as `bad_args`.
 */
export const CertExportStoredArgsSchema = z.strictObject({
  alias: Alias,
  fingerprint: Fingerprint,
});
/** Either form, each strict: no field of one fits the other. The answer is the same. */
export const CertExportPublicArgsSchema = z.union([
  CertExportRenewalArgsSchema,
  CertExportStoredArgsSchema,
]);
export type CertExportPublicArgs = z.infer<typeof CertExportPublicArgsSchema>;

/** The first gateway release that exports a stored certificate by alias and fingerprint. */
export const CERT_PUBLIC_EXPORT_GATEWAY_MINIMUM: string =
  gatewayFeatureMinimum('cert_public_export');

export const CertRollbackRenewalArgsSchema = z.strictObject({
  renewal_id: Id,
  alias: Alias,
  old_fingerprint: Fingerprint,
  new_fingerprint: Fingerprint,
});
export type CertRollbackRenewalArgs = z.infer<typeof CertRollbackRenewalArgsSchema>;

// ---------------------------------------------------------------------------------------
// R2: what the gateway answers (the result frame's `data`). Strict: nothing else is read.
// ---------------------------------------------------------------------------------------

/** A prepare that worked: what Fivo stores of the new certificate. Never a PEM, never a key. */
export const CertPrepareResultSchema = z.strictObject({
  new_fingerprint: Fingerprint,
  not_before: IsoTime,
  not_after: IsoTime,
  key_algorithm: z.enum(['rsa', 'ec']),
  key_size: z.number().int().min(256).max(4096),
});
export type CertPrepareResult = z.infer<typeof CertPrepareResultSchema>;

/** The longest PEM of one certificate an export may carry. */
export const CERT_EXPORT_PEM_MAX = 16_384;
/**
 * An export: the new public certificate, for the person who asked and nobody else. Exactly
 * one CERTIFICATE block and nothing around it; the hub checks its fingerprint again.
 */
export const CertExportResultSchema = z.strictObject({
  certificate_pem: z
    .string()
    .max(CERT_EXPORT_PEM_MAX)
    .regex(
      /^-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/]{64}\n)*[A-Za-z0-9+/]{1,64}={0,2}\n-----END CERTIFICATE-----\n$/,
    ),
});
export type CertExportResult = z.infer<typeof CertExportResultSchema>;

// ---------------------------------------------------------------------------------------
// R3: what the gateway answers to `certificate.install_renewal` and to
// `certificate.rollback_renewal` (the result frame's `data`). The hub half is built
// (packages/domain/src/certificate-renewal-install.ts); the gateway half fills this.
// ---------------------------------------------------------------------------------------

/** How an install or a rollback ended on the engine. `failed`: nothing was written. */
export const CERT_INSTALL_ANSWER_STATUSES = [
  'installed',
  'rolled_back',
  'rollback_failed',
  'failed',
] as const;
export type CertInstallAnswerStatus = (typeof CERT_INSTALL_ANSWER_STATUSES)[number];

/**
 * The reason codes an install or rollback answer may carry: a fixed list, each one also a
 * code of CERT_RENEWAL_REASON_CODES. A code the gateway needs and that is missing here is
 * added by a PR to this list, never sent as free text: an answer with an unknown code is
 * not read at all.
 */
export const CERT_INSTALL_ANSWER_CODES = [
  // Before the first write (the answer's status is `failed`, or a rollback that did nothing).
  'pending_missing',
  'pending_unreadable',
  'fingerprint_mismatch',
  'alias_not_found',
  'alias_ambiguous',
  'alias_shared',
  /** A rollback: the alias holds neither what the renewal wrote nor nothing. */
  'alias_changed',
  'channel_unknown',
  'channel_would_start',
  'store_changed',
  'store_shape_unknown',
  'plugin_missing',
  /** A rollback: the backup of this renewal is no longer kept, or cannot be opened. */
  'backup_missing',
  'backup_unreadable',
  'backup_failed',
  /** Under 15 minutes to the deadline before the first write. */
  'time_short',
  'controls_disabled',
  'engine_unreachable',
  /**
   * A deployed channel to redeploy differs from its saved definition (a saved channel or code
   * template change that is not deployed): the redeploy would put that change live.
   */
  'changes_not_deployed',
  /**
   * An entry of a store that would be rewritten holds more than one certificate, whatever
   * its alias: the plugin drops or refuses a chain when the store is written.
   */
  'certificate_chain',
  /**
   * A key of the local store, the new one included, is not RSA and the plugin is below
   * 1.0.7 or its version cannot be read: the plugin could not take the store.
   */
  'key_type_unsupported',
  // After the first write: the code of the step that failed.
  'write_failed',
  'readback_failed',
  'redeploy_failed',
  'verify_failed',
  'rollback_failed',
  /** The gateway restarted in the middle and rolled back at its start. */
  'interrupted',
] as const satisfies readonly CertRenewalReasonCode[];
export type CertInstallAnswerCode = (typeof CERT_INSTALL_ANSWER_CODES)[number];

/** The most steps one answer carries: an install and a later rollback fit in the table's 40. */
export const CERT_INSTALL_ANSWER_STEPS_MAX = 20;

/**
 * The `data` of the answer to an install or a rollback. Strict: an answer with any other
 * field, a longer text or an unknown word is not read, and the hub then records that the
 * state of the engine is not known (`rollback_failed`, `result_unknown`).
 *
 * FOR THE GATEWAY SESSION (tasks 4.2, 4.3):
 *  - `status` is what is true on the engine when the command ends. `failed` only when
 *    nothing was written (for a rollback: nothing was put back).
 *  - `reason_code`: null for `installed`; required for `failed` and `rollback_failed`; for
 *    `rolled_back` after an install the code of the step that failed; null for a rollback a
 *    person asked for that worked.
 *  - `steps`: at most 20, in order. A step carries NO channel name and no other text. Steps
 *    that run once per channel (`redeploy`, `verify`) are grouped into ONE row per step
 *    code with the worst outcome of its channels: `failed`, then `verified_idle`, then
 *    `ok`. `at` is the time the step ended, UTC.
 *  - The frame: `status: ok` only when the command reached what it was asked for (an
 *    install: `installed`; a rollback: `rolled_back`); otherwise `status: failed` with
 *    `reason` equal to `reason_code` and the same `data`. `status: refused` WITHOUT `data`
 *    when the gateway refused the command before doing anything (not marked `system`, a
 *    malformed argument, another install running): nothing was read and nothing written.
 *    An automatic install on an engine whose level in the signed config is below change is
 *    such a refusal, with the frame's reason `agent_level`: there is no answer code for it.
 *  - The same answer may be sent again after a lost link: the hub settles it once.
 */
export const CertInstallAnswerSchema = z
  .strictObject({
    status: z.enum(CERT_INSTALL_ANSWER_STATUSES),
    reason_code: z.enum(CERT_INSTALL_ANSWER_CODES).nullable(),
    steps: z
      .array(
        z.strictObject({
          code: z.enum(CERT_RENEWAL_STEP_CODES),
          at: IsoTime,
          outcome: z.enum(CERT_RENEWAL_STEP_OUTCOMES),
        }),
      )
      .max(CERT_INSTALL_ANSWER_STEPS_MAX),
  })
  .refine(
    (value) =>
      value.status === 'installed'
        ? value.reason_code === null
        : value.status === 'rolled_back' || value.reason_code !== null,
    { message: 'reason_code' },
  );
export type CertInstallAnswer = z.infer<typeof CertInstallAnswerSchema>;

/** Why the route refuses a person's roll back, besides the role: one fixed code each. */
export const CERT_ROLLBACK_REFUSALS = [
  /** The renewal is not installed and not `rollback_failed`. */
  'wrong_state',
  'engine_retired',
  'controls_disabled',
  /** The gateway is below the `cert_renewal` minimum, or its release is not known. */
  'gateway_outdated',
  /** The gateway has no link now. Nothing is kept to send later. */
  'gateway_offline',
  /** An install is open on this engine. */
  'install_running',
  /** A roll back is open on this engine. */
  'rollback_running',
  /** An update of the engine's gateway is open: it restarts the gateway. */
  'gateway_updating',
  /** M35 F3a: the fix job of this renewal took the old certificate off its senders. */
  'senders_dropped_old',
] as const;
export type CertRollbackRefusal = (typeof CERT_ROLLBACK_REFUSALS)[number];

/** A discard: whether a pending pair was there. */
export const CertDiscardResultSchema = z.strictObject({ deleted: z.boolean() });

/** The route's refusals of a download, besides the role and the state. */
export const CERT_EXPORT_REFUSALS = [
  /** The gateway has no link now. Nothing is kept to send later. */
  'gateway_offline',
  /** No answer within the deadline. */
  'gateway_timeout',
  /** The gateway refused or failed. */
  'export_failed',
] as const;
export type CertExportRefusal = (typeof CERT_EXPORT_REFUSALS)[number];

// ---------------------------------------------------------------------------------------
// Audit actions (R1: what a person does; R2: the gateway's prepare and a person's download)
// ---------------------------------------------------------------------------------------

export const CERT_RENEWAL_AUDIT_ACTIONS = {
  opened: 'certificate.renewal_opened',
  approved: 'certificate.renewal_approved',
  cancelled: 'certificate.renewal_cancelled',
  partnerReady: 'certificate.renewal_partner_ready',
  marksSet: 'certificate.renewal_marks_set',
  resumed: 'certificate.renewal_resumed',
  scheduleSet: 'certificate.renewal_schedule_set',
  /** The gateway made the new key and certificate (actor: the gateway). */
  prepared: 'certificate.renewal_prepared',
  /** The gateway refused to make one; the renewal is `failed` (actor: the gateway). */
  failed: 'certificate.renewal_failed',
  /** A person downloaded the new public certificate. The fingerprint only. */
  downloaded: 'certificate.renewal_downloaded',
  /** R3: a person asked for a roll back (actor: the person). */
  rollbackRequested: 'certificate.renewal_rollback_requested',
  /** R3: the gateway did not roll back and wrote nothing; the renewal is as it was. */
  rollbackRefused: 'certificate.renewal_rollback_refused',
  /** R3: an answer that settles nothing (an older or never sent command). Once per command. */
  resultIgnored: 'certificate.renewal_result_ignored',
  /** R3: bookkeeping, one per handled answer, no correlation id: `read` ends the command. */
  answerSettled: 'certificate.renewal_answer_settled',
} as const;

/** R3: one event per reported step, `certificate.renewal_step_<code>`; its outcome is the step's. */
export const certRenewalStepAction = (code: CertRenewalStepCode): string =>
  `certificate.renewal_step_${code}`;
/** R3: how an install or a rollback ended, `certificate.renewal_<status>` (actor: the gateway). */
export const certRenewalOutcomeAction = (status: CertInstallAnswerStatus): string =>
  `certificate.renewal_${status}`;

// ---------------------------------------------------------------------------------------
// The routes for people
// ---------------------------------------------------------------------------------------

/** An agent's reason: one line, stored on the renewal, shown to people only. */
export const CERT_RENEWAL_REASON_MAX = 200;

/** A person's roll back, as its command row tells it. */
export const CERT_ROLLBACK_STATES = [
  /** Queued, sent or running on the gateway. */
  'running',
  'succeeded',
  /** The gateway did not roll back: nothing was written. */
  'refused',
  'failed',
  /** No answer within the deadline. */
  'expired',
  'cancelled',
] as const;
export type CertRollbackState = (typeof CERT_ROLLBACK_STATES)[number];

export const CertRenewalSchema = z.strictObject({
  id: Id,
  engineId: Id,
  certificateId: Id,
  alias: Alias,
  oldFingerprint: Fingerprint,
  /** The engine's own channel ids of the channels that use the certificate: they restart. */
  channelIds: z.array(Id),
  trigger: z.enum(CERT_RENEWAL_TRIGGERS),
  validityDays: z.number().int(),
  requestedBy: z.strictObject({ kind: z.enum(['user', 'agent', 'service']), id: Id }),
  /**
   * The reason an agent gave with its proposal, for the person who decides: plain text of at
   * most 200 characters, null for a renewal a person or the worker opened. In the routes for
   * people only: never in a tool answer, a log or an audit row.
   */
  agentReason: z.string().max(CERT_RENEWAL_REASON_MAX).nullable(),
  status: z.enum(CERT_RENEWAL_STATUSES),
  reasonCode: z.string().nullable(),
  newFingerprint: Fingerprint.nullable(),
  newNotBefore: z.string().nullable(),
  newNotAfter: z.string().nullable(),
  newKeyAlgorithm: z.enum(['rsa', 'ec']).nullable(),
  newKeySize: z.number().int().nullable(),
  preparedAt: z.string().nullable(),
  approvedBy: z.strictObject({ kind: z.enum(['user', 'service']), id: Id }).nullable(),
  approvedAt: z.string().nullable(),
  installAt: z.string().nullable(),
  partnerReadyAt: z.string().nullable(),
  steps: z.array(CertRenewalStepSchema),
  finishedAt: z.string().nullable(),
  createdAt: z.string(),
  /**
   * R3: the latest roll back a person asked for, read from its command row; null when there
   * was none or the reader does not read the engine's commands. For people only.
   */
  rollback: z
    .strictObject({
      commandId: Id,
      state: z.enum(CERT_ROLLBACK_STATES),
      /** The fixed code of a roll back that did not run or did not work; else null. */
      code: z.string().nullable(),
      requestedAt: z.string(),
    })
    .nullable(),
});
export type CertRenewal = z.infer<typeof CertRenewalSchema>;
export type CertRenewalRollback = NonNullable<CertRenewal['rollback']>;

export const CertRenewalMarksSchema = z.strictObject({
  engineId: Id,
  alias: Alias,
  onHold: z.boolean(),
  waitForPartner: z.boolean(),
  autoStoppedAt: z.string().nullable(),
  autoStoppedCode: z.string().nullable(),
});
export type CertRenewalMarks = z.infer<typeof CertRenewalMarksSchema>;

export const CertRenewalsResponseSchema = z.strictObject({
  renewals: z.array(CertRenewalSchema),
  marks: z.array(CertRenewalMarksSchema),
  schedule: CertRenewalScheduleSchema,
  /** True for an admin or approver covering the engine. */
  canAct: z.boolean(),
});
export type CertRenewalsResponse = z.infer<typeof CertRenewalsResponseSchema>;

/** Why a connector on another engine is not ready for the renewal's new certificate. */
export const RENEWAL_SENDER_REASONS = [
  /** It trusts the old certificate and not the new one. */
  'trusts_only_old',
  /** It trusts more names than Fivo stores: the certificate may be one of them. */
  'list_cut',
  /** Its engine was not read within two of its own readings: what is stored may be old. */
  'facts_old',
  /** Its security settings were not read yet, and it may send to a listener with the certificate. */
  'not_read',
  /**
   * Its settings were read and do not say which certificates it trusts: code, a database or an
   * address in a variable. It holds an automatic install only when the map links it.
   */
  'cannot_tell',
  /** It trusts a name with no stored certificate behind it: that may be this certificate. */
  'alias_unknown',
] as const;
export type RenewalSenderReason = (typeof RENEWAL_SENDER_REASONS)[number];
/** At most this many are listed; `total` counts them all. */
export const RENEWAL_SENDERS_LISTED = 100;

/** An automatic install is told of for this long: one finding, `cert.renewal_unknown_trust`. */
export const CERT_RENEWAL_NOTICE_DAYS = 30;

const SenderName = z.string().max(255).nullable();
const RenewalSenderSchema = z.strictObject({
  engineId: Id,
  engineName: SenderName,
  channelRowId: Id,
  channelName: SenderName,
  metaDataId: z.number().int().min(0),
  connectorName: SenderName,
  reason: z.enum(RENEWAL_SENDER_REASONS),
});
/**
 * The connectors on other engines that would lose the connection when the new certificate is
 * installed, or of which Fivo does not know it (certificate-renewal-waits). An automatic
 * install waits for them; a person sees them before the approval. Engines the reader does not
 * read are a number, never a name.
 */
export const RenewalSendersSchema = z.strictObject({
  senders: z.array(RenewalSenderSchema).max(RENEWAL_SENDERS_LISTED),
  total: z.number().int().min(0),
  /** Of `total`: those Fivo does not know the trusted certificates of. */
  notKnown: z.number().int().min(0),
  /**
   * D-292: those that hold nothing and are only named. Their settings do not say which
   * certificates they trust, and the map draws none of them to a listener that presents this
   * certificate; their engine holds it. None of them stands in `senders`.
   */
  named: z.strictObject({
    connectors: z.array(RenewalSenderSchema).max(RENEWAL_SENDERS_LISTED),
    total: z.number().int().min(0),
  }),
  enginesNotReadable: z.number().int().min(0),
});
export type RenewalSenders = z.infer<typeof RenewalSendersSchema>;
/**
 * Null: no install can follow and nothing was named, or it belongs to a fix job. For an
 * installed automatic renewal with a notice: nothing in `senders`, and in `named` those the
 * notice names.
 */
export const RenewalSendersResponseSchema = z.strictObject({
  senders: RenewalSendersSchema.nullable(),
});
export type RenewalSendersResponse = z.infer<typeof RenewalSendersResponseSchema>;

export const CertRenewalResponseSchema = z.strictObject({ renewal: CertRenewalSchema });
export type CertRenewalResponse = z.infer<typeof CertRenewalResponseSchema>;

export const CertRenewalMarksResponseSchema = z.strictObject({ marks: CertRenewalMarksSchema });
export type CertRenewalMarksResponse = z.infer<typeof CertRenewalMarksResponseSchema>;

export const CertRenewalScheduleResponseSchema = z.strictObject({
  schedule: CertRenewalScheduleSchema,
  timeZone: z.string(),
  /** True for an admin at organization or operator level: the only people who set it. */
  canManage: z.boolean(),
});
export type CertRenewalScheduleResponse = z.infer<typeof CertRenewalScheduleResponseSchema>;

export const CertRenewalEngineParamsSchema = z.object({ orgId: Id, engineId: Id });
export const CertRenewalParamsSchema = z.object({ orgId: Id, engineId: Id, renewalId: Id });

export const StartCertRenewalRequestSchema = z.strictObject({ certificateId: Id });
/** `installAt` null: install now. */
export const ApproveCertRenewalRequestSchema = z.strictObject({ installAt: IsoTime.nullable() });
export const SetCertRenewalMarksRequestSchema = z.strictObject({
  alias: Alias,
  onHold: z.boolean(),
  waitForPartner: z.boolean(),
});
export const ResumeCertRenewalRequestSchema = z.strictObject({ alias: Alias });
export const SetCertRenewalScheduleRequestSchema = z.strictObject({
  auto: z.boolean(),
  prepareDays: z.number().int(),
  installDays: z.number().int(),
  windowHour: z.number().int(),
});

// ---------------------------------------------------------------------------------------
// R4: the agent's proposal (`fivo_plan_cert_renewal`, apps/api/src/mcp-cert-renewal-tools.ts)
// ---------------------------------------------------------------------------------------

/** The one renewal tool that writes: it opens a proposal and nothing more. */
export const PLAN_CERT_RENEWAL_TOOL = 'fivo_plan_cert_renewal';

export const PlanCertRenewalInputSchema = z.strictObject({
  engineId: Id.describe('The engine of the certificate (fivo_list_engines).'),
  certificateId: Id.describe(
    'The stored certificate to renew: the id of a row of fivo_certificate_inventory.',
  ),
  reason: z
    .string()
    .min(1)
    .max(CERT_RENEWAL_REASON_MAX)
    .describe(
      'Why, in one line of at most 200 characters. No patient data, no message content, ' +
        'no password, key or token.',
    ),
});
export type PlanCertRenewalInput = z.infer<typeof PlanCertRenewalInputSchema>;

/** What the tool answers: ids, the fixed state and one fixed sentence. Never the reason. */
export const PlanCertRenewalOutputSchema = z.strictObject({
  renewalId: Id,
  engineId: Id,
  certificateId: Id,
  status: z.literal('proposed'),
  summary: z.string(),
});
export type PlanCertRenewalOutput = z.infer<typeof PlanCertRenewalOutputSchema>;

export const PLAN_CERT_RENEWAL_SUMMARY =
  'The renewal is proposed. Fivo asks the gateway to make the new key and certificate; ' +
  'nothing on the engine changes. A person with the admin or approver role must approve ' +
  'the install in the Fivo web app (the engine page, Certificates) before anything is ' +
  'installed. Follow it with fivo_get_cert_renewal.';

/**
 * Why the plan tool refused, besides the eligibility codes of CERT_RENEWAL_REFUSALS: each is
 * the code of the answer and the end of its audit action (`mcp.cert_renewal_refused_<code>`).
 */
export const PLAN_CERT_RENEWAL_REFUSALS = {
  facility_scope: 'This tool is for agents of organization scope.',
  scope: 'This engine is not in the agent’s scope.',
  level_off: 'Agent control is off for this engine.',
  level: 'This engine’s agent control level does not allow this: it must be change or full.',
  ceiling: 'This agent’s control ceiling does not allow this: it must be change or full.',
  certificate_not_found: 'No such certificate on this engine.',
} as const;
export type PlanCertRenewalRefusal = keyof typeof PLAN_CERT_RENEWAL_REFUSALS;

/** One sentence per eligibility code, for an agent. Fixed text: no alias, no name. */
export const CERT_RENEWAL_REFUSAL_SENTENCES: Record<CertRenewalRefusal, string> = {
  engine_keystore:
    'Not renewed by Fivo: this is the engine’s own keystore, which needs an engine restart.',
  trusted_store: 'Not renewed by Fivo: this is an entry of the trusted store.',
  not_in_local_store: 'Not renewed by Fivo: it is not an entry of the engine’s local store.',
  certificate_gone: 'This certificate is no longer in the engine’s certificate store.',
  partner_certificate: 'Not renewed by Fivo: this is a partner’s certificate.',
  no_private_key: 'Not renewed by Fivo: the store holds no private key for it.',
  not_self_signed:
    'Not renewed by Fivo: this certificate is signed by a certificate authority, not by itself.',
  validity_unknown: 'Not renewed by Fivo: its validity dates are not known.',
  engine_retired: 'This engine is retired.',
  controls_disabled: 'Channel controls are off for this engine.',
  gateway_outdated: 'The gateway of this engine runs a release that cannot renew certificates yet.',
  renewal_open: 'This certificate already has an open renewal; nothing was stored.',
};

/** The audit action of a refused proposal: the code is readable in the trail. */
export const certRenewalRefusedAction = (code: string): string =>
  `mcp.cert_renewal_refused_${code}`;

// ---------------------------------------------------------------------------------------
// R4: the open renewals of an organization, for the Compliance page
// ---------------------------------------------------------------------------------------

/** One renewal with its engine's name: everything `CertRenewal` holds. */
export const OrgCertRenewalSchema = CertRenewalSchema.extend({
  /** Null for a reader who reads no engine row (an auditor). */
  engineName: z.string().nullable(),
});
export type OrgCertRenewal = z.infer<typeof OrgCertRenewalSchema>;

export const OrgCertRenewalsResponseSchema = z.strictObject({
  /** Open renewals and those that ended in the last 30 days, newest first, at most 200. */
  renewals: z.array(OrgCertRenewalSchema),
  marks: z.array(CertRenewalMarksSchema),
  schedule: CertRenewalScheduleSchema,
  timeZone: z.string(),
});
export type OrgCertRenewalsResponse = z.infer<typeof OrgCertRenewalsResponseSchema>;
