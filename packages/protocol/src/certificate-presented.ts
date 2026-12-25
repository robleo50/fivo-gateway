/**
 * M29 C3c (openspec/changes/m29-presented-certificate): the check "a listener presents the
 * certificate assigned to it". One contract for the alert, the Monitoring tab of the
 * Certificates page and `fivo_certificate_overview`: fixed codes, ids, an alias and SHA-256
 * fingerprints. Never a PEM body, a key or another TLS setting.
 */
import { z } from 'zod';

const Id = z.string().uuid();
const Fingerprint = z.string().regex(/^[0-9a-f]{64}$/);

/**
 * The config switch of an engine and the gateway feature that knows it: the gateway then
 * sends `server_certificate_alias` with each listener connector of the inventory sync.
 */
export const CERT_ALIAS_FACTS_FEATURE = 'cert_alias_facts';

/** What the check says about one listener connector with an assigned certificate. */
export const CERT_PRESENTED_RESULTS = ['match', 'mismatch', 'unknown'] as const;
export type CertPresentedResult = (typeof CERT_PRESENTED_RESULTS)[number];

/**
 * Why a comparison was not made (`unknown`), in the order the check tries them. None of
 * them opens an alert and none closes one.
 */
export const CERT_PRESENTED_UNKNOWN_REASONS = [
  /** A renewal of the alias or an assignment on the connector is open or just ended. */
  'work_in_progress',
  /** The local store of the engine, as last read, has no certificate of that alias. */
  'certificate_not_found',
  /** It has more than one. */
  'certificate_ambiguous',
  /** The channel is not deployed and started, or its state is not known or not fresh. */
  'channel_not_started',
  /** No handshake with this listener is stored. */
  'not_probed',
  /** The last handshake did not end with a certificate. */
  'probe_failed',
  /** The last handshake is older than the last change of the assignment or the certificate. */
  'probe_older_than_change',
] as const;
export type CertPresentedUnknownReason = (typeof CERT_PRESENTED_UNKNOWN_REASONS)[number];

/** The next step of a mismatch, as a fixed code. */
export const CERT_PRESENTED_NEXT_STEPS = [
  'none',
  'redeploy_channel',
  'redeploy_or_assign',
] as const;
export type CertPresentedNextStep = (typeof CERT_PRESENTED_NEXT_STEPS)[number];

/** One listener connector with an assigned certificate, and what the check says now. */
export const CertPresentedCheckSchema = z.strictObject({
  engineId: Id,
  channelRowId: Id,
  connectorId: Id,
  /** The connector's number in its channel: 0 is the source. */
  metaDataId: z.number().int().min(0),
  /** The assigned alias, as the gateway reported it. */
  alias: z.string().max(255),
  result: z.enum(CERT_PRESENTED_RESULTS),
  /** Set only for `unknown`. */
  reason: z.enum(CERT_PRESENTED_UNKNOWN_REASONS).nullable(),
  /** The fingerprint of the alias in the engine's local store; null when not one. */
  assignedFingerprint: Fingerprint.nullable(),
  /** What the listener presented at the last handshake; null when none is stored. */
  presentedFingerprint: Fingerprint.nullable(),
  /** When the gateway made that handshake. */
  probedAt: z.string().nullable(),
  nextStep: z.enum(CERT_PRESENTED_NEXT_STEPS),
});
export type CertPresentedCheck = z.infer<typeof CertPresentedCheckSchema>;

/** The same for a person's page: with the names the person may read anyway. */
export const CertPresentedRowSchema = CertPresentedCheckSchema.extend({
  channelName: z.string(),
  connectorName: z.string().nullable(),
});
export type CertPresentedRow = z.infer<typeof CertPresentedRowSchema>;

/**
 * The check of an organization or one engine: the listeners with an assigned certificate
 * (at most CERT_PRESENTED_MAX_ROWS, a mismatch first), and how many listener connectors'
 * assignment no gateway has reported: those are not compared at all.
 */
export const CERT_PRESENTED_MAX_ROWS = 500;
export const CertPresentedCountsSchema = z.strictObject({
  match: z.number().int().min(0),
  mismatch: z.number().int().min(0),
  unknown: z.number().int().min(0),
  /** Connectors with a stored handshake whose assignment was not reported. */
  notReported: z.number().int().min(0),
});
export type CertPresentedCounts = z.infer<typeof CertPresentedCountsSchema>;

/** The fixed sentences of the alert, for a notification, the page and an agent. */
export const CERT_PRESENTED_ALERT_TEXT = {
  open: 'This listener presents another certificate than the one assigned to it.',
  redeploy_channel:
    'Redeploy the channel: the listener still presents the certificate the alias held before.',
  redeploy_or_assign:
    'Redeploy the channel. If the listener still presents another certificate, assign the certificate to the connector again on the Certificates page.',
  resolved: 'The listener presents the assigned certificate.',
} as const;

/** `Source` for number 0, else `Destination <number>`: the engine's own numbering. */
export const connectorWord = (metaDataId: number): string =>
  metaDataId === 0 ? 'Source (connector 0)' : `Destination (connector ${metaDataId})`;

/** What a cert_presented_mismatch alert stores in `observed`, read back; null when not that. */
export function certPresentedObserved(observed: Record<string, unknown>): {
  metaDataId: number;
  alias: string;
  assigned: string;
  presented: string;
  nextStep: Exclude<CertPresentedNextStep, 'none'>;
} | null {
  const { meta_data_id: id, alias, assigned, presented, next_step: step } = observed;
  if (typeof id !== 'number' || !Number.isInteger(id) || id < 0) return null;
  if (typeof alias !== 'string' || alias === '' || alias.length > 255) return null;
  if (typeof assigned !== 'string' || !Fingerprint.safeParse(assigned).success) return null;
  if (typeof presented !== 'string' || !Fingerprint.safeParse(presented).success) return null;
  if (step !== 'redeploy_channel' && step !== 'redeploy_or_assign') return null;
  return { metaDataId: id, alias, assigned, presented, nextStep: step };
}
