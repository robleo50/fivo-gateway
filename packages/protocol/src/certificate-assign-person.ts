/**
 * M29 C3b, the app half (openspec/changes/m29-assign-certificate-person, tasks 5 and 6): what
 * the routes for people take and answer when a person assigns a certificate to a connector.
 * The gateway command and its answer are in certificate-assign.ts.
 *
 * Nothing here is a secret and nothing is a definition: ids, names of channels and
 * connectors, aliases, SHA-256 fingerprints, fixed words, a revision and a digest. No schema
 * below has a field for a PEM body, a key or any part of a channel definition.
 */
import { z } from 'zod';
import {
  CERT_ASSIGNMENT_STATUSES,
  CERT_ASSIGN_ANSWER_CODES,
  CERT_ASSIGN_CHECKS,
  CERT_ASSIGN_STEP_CODES,
  CertAssignChangeSchema,
} from './certificate-assign';
import type { CertAssignAnswerStatus } from './certificate-assign';
import { ASSIGN_LIMITS } from './certificate-assignment';

const Id = z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
const Fingerprint = z.string().regex(/^[0-9a-f]{64}$/);
const IsoTime = z.string().datetime();
const MetaDataId = z.number().int().min(0).max(ASSIGN_LIMITS.maxMetaDataId);
const Revision = z.number().int().min(0).max(2_147_483_647);

/** A person's channel backup is the basis of a preview for this long. */
export const CERT_ASSIGN_BACKUP_FRESH_SECONDS = 600;

/**
 * The hub's own reason codes of an assignment's end (beside CERT_ASSIGN_ANSWER_CODES):
 *   command_not_sent   the command never reached the gateway: `failed`, nothing was written.
 *   result_unknown     the command was sent and no answer came, or an answer that cannot be
 *                      read: `rollback_failed`, the state of the channel is not known.
 *   assign_refused     the gateway refused the command before it did anything: `failed`.
 */
export const CERT_ASSIGNMENT_HUB_CODES = [
  'command_not_sent',
  'result_unknown',
  'assign_refused',
] as const;
export type CertAssignmentHubCode = (typeof CERT_ASSIGNMENT_HUB_CODES)[number];

/** Every reason code a stored assignment can carry. */
export const CERT_ASSIGNMENT_REASON_CODES = [
  ...CERT_ASSIGN_ANSWER_CODES,
  ...CERT_ASSIGNMENT_HUB_CODES,
] as const;
export type CertAssignmentReasonCode = (typeof CERT_ASSIGNMENT_REASON_CODES)[number];

/**
 * Why Fivo does not preview or start an assignment: one fixed code each, with the sentence
 * a person reads. Nothing is written on the engine for a refusal.
 */
export const CERT_ASSIGNMENT_REFUSALS = {
  engine_retired: 'This engine is retired.',
  controls_disabled: 'Channel controls are off for this engine.',
  plugin_missing:
    'The engine has no certificate plugin that answers, so Fivo cannot assign its certificates.',
  gateway_outdated:
    'The gateway of this engine needs an update first: its release cannot assign certificates yet.',
  gateway_offline: 'The gateway of this engine is offline.',
  install_running:
    'Other certificate work is under way on this engine. Try again when it has ended.',
  rollback_running: 'A certificate roll back is under way on this engine.',
  gateway_updating: 'The gateway of this engine is being updated.',
  assignment_open: 'An assignment for this connector is already under way.',
  channel_removed: 'This channel is no longer on the engine.',
  revision_unknown:
    'The engine gave no revision for this channel, so a later change could not be noticed.',
  definition_unreadable: 'The channel’s stored definition could not be read.',
  connector_not_found: 'The channel has no such connector.',
  connector_not_supported: 'This kind of connector cannot take a certificate.',
  wrong_side:
    'These fields do not fit the connector: a listener presents a server certificate, a sender presents a client certificate and trusts certificates.',
  tls_settings_unknown:
    'The connector’s TLS settings are in a form Fivo does not know, so it does not change them.',
  address_not_https: 'The sender’s address is plain http, so it would never use TLS.',
  checks_needed:
    'The revocation and host name checks may be off only when every trusted certificate is self-signed and the public certificate authorities are not trusted.',
  self_signed_needs_checks_off:
    'A self-signed certificate cannot be trusted while a revocation check stays at hard fail: nothing would connect.',
  dormant_settings:
    'The connector’s TLS is off but still holds earlier settings that would come to life with it. Name them in the change, or clear them in the engine first.',
  nothing_to_change: 'The connector already has these settings.',
  certificate_not_found: 'The engine’s certificate store holds no certificate with that alias.',
  fingerprint_mismatch:
    'The certificate under that alias is no longer the one you chose. Read the certificates again.',
  no_private_key:
    'That certificate has no private key on the engine, so a connector cannot present it.',
  certificate_expired: 'That certificate has expired.',
  certificate_not_yet_valid: 'That certificate is not valid yet.',
  alias_not_usable:
    'An alias holds characters Fivo does not show, so it is not assigned from here.',
  backup_not_usable:
    'The preview is too old or was made for another channel. Preview the change again.',
  channel_changed: 'The channel was saved after the preview was made. Preview the change again.',
  preview_outdated:
    'The connector’s settings are no longer the ones the preview showed. Preview the change again.',
  not_confirmed: 'The change was not confirmed.',
  tls_on_not_acknowledged:
    'This turns TLS on for a connector that had none. Tick the box that says you know plain-text partners will be cut off.',
} as const;
export type CertAssignmentRefusal = keyof typeof CERT_ASSIGNMENT_REFUSALS;

/** The refusals an engine carries before any channel is named. */
export const CERT_ASSIGNMENT_ENGINE_REFUSALS = [
  'engine_retired',
  'controls_disabled',
  'plugin_missing',
  'gateway_outdated',
  'gateway_offline',
] as const satisfies readonly CertAssignmentRefusal[];
export type CertAssignmentEngineRefusal = (typeof CERT_ASSIGNMENT_ENGINE_REFUSALS)[number];

export const CERT_ASSIGNMENT_AUDIT_ACTIONS = {
  issued: 'certificate.assignment_issued',
  assigned: 'certificate.assignment_assigned',
  savedNotDeployed: 'certificate.assignment_saved_not_deployed',
  failed: 'certificate.assignment_failed',
  rolledBack: 'certificate.assignment_rolled_back',
  rollbackFailed: 'certificate.assignment_rollback_failed',
} as const;

/** How an assignment ended, as its audit action. */
export const certAssignmentOutcomeAction = (status: CertAssignAnswerStatus): string =>
  ({
    assigned: CERT_ASSIGNMENT_AUDIT_ACTIONS.assigned,
    saved_not_deployed: CERT_ASSIGNMENT_AUDIT_ACTIONS.savedNotDeployed,
    failed: CERT_ASSIGNMENT_AUDIT_ACTIONS.failed,
    rolled_back: CERT_ASSIGNMENT_AUDIT_ACTIONS.rolledBack,
    rollback_failed: CERT_ASSIGNMENT_AUDIT_ACTIONS.rollbackFailed,
  })[status];

const Alias = z.string().min(1).max(255);
const CheckMode = z.enum(['off', 'soft_fail', 'hard_fail']);

/** One connector's TLS settings in engine-neutral words: aliases and switches only. */
export const CertAssignSettingsSchema = z.strictObject({
  configured: z.boolean(),
  enabled: z.boolean(),
  serverCertificate: Alias.nullable(),
  clientCertificate: Alias.nullable(),
  trustedCertificates: z.array(Alias).max(200),
  trustSystemCertificates: z.boolean(),
  crlCheck: CheckMode,
  ocspCheck: CheckMode,
  hostnameCheck: z.boolean(),
});
export type CertAssignSettings = z.infer<typeof CertAssignSettingsSchema>;

export const CERT_ASSIGN_CONNECTOR_TYPES = [
  'http_listener',
  'http_sender',
  'tcp_listener',
  'tcp_sender',
  'web_service_listener',
  'web_service_sender',
] as const;

/** One assignment, for people. */
export const CertAssignmentSchema = z.strictObject({
  id: Id,
  engineId: Id,
  engineName: z.string().nullable(),
  channelRowId: Id,
  channelName: z.string().nullable(),
  metaDataId: MetaDataId,
  connectorName: z.string().nullable(),
  change: CertAssignChangeSchema,
  settingsBefore: CertAssignSettingsSchema,
  settingsAfter: CertAssignSettingsSchema,
  requestedBy: z.strictObject({ id: Id, name: z.string().nullable() }),
  status: z.enum(CERT_ASSIGNMENT_STATUSES),
  reasonCode: z.string().nullable(),
  /** The steps the gateway answered, in order: fixed codes only. */
  steps: z
    .array(
      z.strictObject({
        code: z.enum(CERT_ASSIGN_STEP_CODES),
        outcome: z.enum(['ok', 'verified_idle', 'skipped', 'failed']),
      }),
    )
    .max(20),
  check: z.enum(CERT_ASSIGN_CHECKS).nullable(),
  presentedBefore: z.string().nullable(),
  presentedAfter: z.string().nullable(),
  revisionAfter: Revision.nullable(),
  createdAt: IsoTime,
  finishedAt: IsoTime.nullable(),
});
export type CertAssignment = z.infer<typeof CertAssignmentSchema>;

export const CertAssignmentEngineSchema = z.strictObject({
  id: Id,
  name: z.string(),
  /** The person is admin or approver covering the engine. */
  mayAssign: z.boolean(),
  /** Why nothing can be assigned on the engine now, or null. */
  refusal: z.enum(CERT_ASSIGNMENT_ENGINE_REFUSALS).nullable(),
});
export type CertAssignmentEngine = z.infer<typeof CertAssignmentEngineSchema>;

/**
 * M34 T1 (openspec/changes/certificates-page-clear-rows): where an assignment of the list
 * stands today. At most one per connector is `current`.
 *   open        still under way.
 *   ended       ended without the certificate in place (failed, rolled back, saved only).
 *   current     the newest installed one of its connector, and the certificate stored as
 *               assigned for that connector (0143) is the one it set.
 *   history     installed, and a newer installed one of the same connector followed.
 *   not_known   the newest installed one, but Fivo holds no stored fact of what the connector
 *               is set to (a sender, an older gateway, an alias with no stored certificate).
 *   outside     the newest installed one, but the stored fact names another certificate, or
 *               none: it was set outside Fivo.
 */
export const CERT_ASSIGNMENT_STANDINGS = [
  'open',
  'ended',
  'current',
  'history',
  'not_known',
  'outside',
] as const;
export type CertAssignmentStandingWord = (typeof CERT_ASSIGNMENT_STANDINGS)[number];

export const CertAssignmentStandingSchema = z.strictObject({
  assignmentId: Id,
  standing: z.enum(CERT_ASSIGNMENT_STANDINGS),
  /** With `outside`: the alias the connector is set to now; null when it is set to none. */
  outsideAlias: z.string().nullable(),
});
export type CertAssignmentStanding = z.infer<typeof CertAssignmentStandingSchema>;

export const OrgCertAssignmentsResponseSchema = z.strictObject({
  assignments: z.array(CertAssignmentSchema).max(200),
  engines: z.array(CertAssignmentEngineSchema).max(2000),
  /** One per assignment of the list, in its order. */
  standings: z.array(CertAssignmentStandingSchema).max(200),
});
export type OrgCertAssignmentsResponse = z.infer<typeof OrgCertAssignmentsResponseSchema>;

export const CertAssignmentResponseSchema = z.strictObject({ assignment: CertAssignmentSchema });
export type CertAssignmentResponse = z.infer<typeof CertAssignmentResponseSchema>;

/** A certificate a person can choose, from the engine's stored inventory. */
export const CertAssignOptionCertificateSchema = z.strictObject({
  id: Id,
  /** `local`: the connector can present it. `trusted`: the connector can trust it. */
  store: z.enum(['local', 'trusted']),
  alias: Alias,
  fingerprint: Fingerprint,
  selfSigned: z.boolean(),
  notAfter: IsoTime.nullable(),
});
export type CertAssignOptionCertificate = z.infer<typeof CertAssignOptionCertificateSchema>;

/** The first step's lists: the engine's channels and the certificates that can be chosen. */
export const CertAssignOptionsResponseSchema = z.strictObject({
  refusal: z.enum(CERT_ASSIGNMENT_ENGINE_REFUSALS).nullable(),
  channels: z.array(z.strictObject({ channelRowId: Id, name: z.string() })).max(5000),
  /**
   * Local store: only certificates with a private key that are valid now. Trusted store:
   * only certificates that are valid now.
   */
  certificates: z.array(CertAssignOptionCertificateSchema).max(2000),
});
export type CertAssignOptionsResponse = z.infer<typeof CertAssignOptionsResponseSchema>;

export const CertAssignConnectorSchema = z.strictObject({
  metaDataId: MetaDataId,
  name: z.string().nullable(),
  type: z.enum(CERT_ASSIGN_CONNECTOR_TYPES),
  side: z.enum(['server', 'client']),
  settings: CertAssignSettingsSchema,
});
export type CertAssignConnector = z.infer<typeof CertAssignConnectorSchema>;

/** A channel's connectors that can take a certificate, read from the person's backup. */
export const CertAssignConnectorsResponseSchema = z.strictObject({
  revision: Revision,
  /** Null: Fivo does not know whether the channel is deployed. */
  deployed: z.boolean().nullable(),
  connectors: z.array(CertAssignConnectorSchema).max(500),
});
export type CertAssignConnectorsResponse = z.infer<typeof CertAssignConnectorsResponseSchema>;

export const CertAssignPreviewRequestSchema = z.strictObject({
  metaDataId: MetaDataId,
  change: CertAssignChangeSchema,
});
export type CertAssignPreviewRequest = z.infer<typeof CertAssignPreviewRequestSchema>;

/** What the person confirms. The four first fields go back with the assignment as they are. */
export const CertAssignPreviewSchema = z.strictObject({
  backupId: Id,
  expectedRevision: Revision,
  settingsDigest: Fingerprint,
  metaDataId: MetaDataId,
  change: CertAssignChangeSchema,
  connectorType: z.enum(CERT_ASSIGN_CONNECTOR_TYPES),
  side: z.enum(['server', 'client']),
  before: CertAssignSettingsSchema,
  after: CertAssignSettingsSchema,
  /** The connector had no TLS: partners that connect in plain text are cut off. */
  turnsTlsOn: z.boolean(),
  /** Null: not known. True: the channel is redeployed (a short interruption). */
  deployed: z.boolean().nullable(),
  /** The checks that are off after the change (a client-side connector only). */
  checksOff: z.strictObject({ revocation: z.boolean(), hostname: z.boolean() }),
  /** A sender's address is built from a variable: https could not be checked. */
  addressUnreadable: z.boolean(),
});
export type CertAssignPreview = z.infer<typeof CertAssignPreviewSchema>;

export const CertAssignPreviewResponseSchema = z.strictObject({ preview: CertAssignPreviewSchema });
export type CertAssignPreviewResponse = z.infer<typeof CertAssignPreviewResponseSchema>;

/**
 * The assignment a person starts: the preview's own values, their confirmation and, when
 * TLS is turned on for a connector that had none, their second acknowledgement. The server
 * computes the settings before and after again: none is taken from here.
 */
export const AssignCertificateRequestSchema = z.strictObject({
  backupId: Id,
  expectedRevision: Revision,
  settingsDigest: Fingerprint,
  metaDataId: MetaDataId,
  change: CertAssignChangeSchema,
  confirm: z.boolean(),
  acknowledgeTlsOn: z.boolean().optional(),
});
export type AssignCertificateRequest = z.infer<typeof AssignCertificateRequestSchema>;

export const CertAssignEngineParamsSchema = z.object({ orgId: Id, engineId: Id });
export const CertAssignChannelParamsSchema = z.object({
  orgId: Id,
  engineId: Id,
  channelRowId: Id,
});
export const CertAssignmentParamsSchema = z.object({ orgId: Id, engineId: Id, assignmentId: Id });
