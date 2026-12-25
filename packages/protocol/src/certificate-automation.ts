/**
 * M29 C2 (openspec/changes/m29-certificate-automation): automatic renewal per engine and the
 * warning days per kind of certificate. One contract for the route, the page, the agent
 * tools, the renewal pass and the alert pass, so none of them holds a number of its own.
 * Settings only: no schema here has a field for a PEM body, a private key or a password.
 */
import { z } from 'zod';
import {
  CERT_PRESENTED_MAX_ROWS,
  CertPresentedCountsSchema,
  CertPresentedRowSchema,
} from './certificate-presented';

const Id = z.string().uuid();
const DAY_MS = 86_400_000;

// ---------------------------------------------------------------------------------------
// The setting per engine
// ---------------------------------------------------------------------------------------

/**
 * `automatic`: Fivo opens, prepares, approves and installs. `ask`: Fivo opens and prepares,
 * a person approves. `off`: Fivo opens nothing. The organization's switch is the master:
 * while it is off nothing is automatic on any engine.
 */
export const CERT_RENEWAL_MODES = ['automatic', 'ask', 'off'] as const;
export type CertRenewalMode = (typeof CERT_RENEWAL_MODES)[number];
/** An engine nobody chose for: notify by default, autorun is opted into (D-84). */
export const CERT_RENEWAL_MODE_DEFAULT: CertRenewalMode = 'ask';

/**
 * Why the engine's setting does nothing right now, as fixed codes: the page says "Automatic,
 * but controls are off". Empty when the setting works as chosen, and always for `off`.
 */
export const CERT_RENEWAL_BLOCKERS = [
  /** The organization's switch is off. */
  'organization_off',
  'controls_off',
  /** The engine's agent control level is below change. */
  'level_below_change',
  /** The gateway's release cannot renew, or it reported none. */
  'gateway_release',
] as const;
export type CertRenewalBlocker = (typeof CERT_RENEWAL_BLOCKERS)[number];

/** What a setting really does on an engine: the blockers in the order of the list above. */
export function certRenewalBlockers(facts: {
  mode: CertRenewalMode;
  organizationAuto: boolean;
  controlsEnabled: boolean | null;
  level: string | null;
  gatewayCanRenew: boolean | null;
}): CertRenewalBlocker[] {
  if (facts.mode === 'off') return [];
  const out: CertRenewalBlocker[] = [];
  if (!facts.organizationAuto) out.push('organization_off');
  if (facts.controlsEnabled !== true) out.push('controls_off');
  if (facts.level !== 'change' && facts.level !== 'full') out.push('level_below_change');
  if (facts.gatewayCanRenew !== true) out.push('gateway_release');
  return out;
}

// ---------------------------------------------------------------------------------------
// Warning days
// ---------------------------------------------------------------------------------------

/** The three kinds of certificate in use that warn before they end. */
export const CERT_EXPIRY_KINDS = ['selfSigned', 'caSigned', 'partner'] as const;
export type CertExpiryKind = (typeof CERT_EXPIRY_KINDS)[number];

export const CERT_WARNING_DAYS_MIN = 2;
export const CERT_WARNING_DAYS_MAX = 365;

const DaysPair = z.strictObject({
  warn: z.number().int().min(CERT_WARNING_DAYS_MIN).max(CERT_WARNING_DAYS_MAX),
  critical: z.number().int().min(1),
});
export const CertWarningDaysSchema = z
  .strictObject({ selfSigned: DaysPair, caSigned: DaysPair, partner: DaysPair })
  .refine((value) => CERT_EXPIRY_KINDS.every((kind) => value[kind].critical < value[kind].warn), {
    message: 'warning_days_out_of_range',
  });
export type CertWarningDays = z.infer<typeof CertWarningDaysSchema>;

/** The shipped days (0140): the columns' defaults. */
export const CERT_WARNING_DAYS_DEFAULTS: CertWarningDays = {
  selfSigned: { warn: 30, critical: 7 },
  caSigned: { warn: 60, critical: 14 },
  partner: { warn: 30, critical: 7 },
};

/**
 * The kind of a stored certificate. A partner's is `partner` whoever issued it; an entry of
 * the Java trust store warns as a partner's does (the cert_expiry rule's own opt-in).
 */
export function certExpiryKind(cert: {
  ownership: string;
  selfSigned: boolean | null;
  source: string;
}): CertExpiryKind {
  if (cert.ownership !== 'own' || cert.source === 'java_truststore') return 'partner';
  return cert.selfSigned === true ? 'selfSigned' : 'caSigned';
}

/**
 * What the stored days say about a certificate that ends at `notAfter`: `critical` under the
 * critical days (also when it has ended), `warning` under the warning days, else null. The
 * alert, the page and the overview all ask this one function.
 */
export function certExpiryLevel(
  days: CertWarningDays,
  kind: CertExpiryKind,
  notAfter: Date,
  now: Date,
): { level: 'critical' | 'warning'; thresholdDays: number } | null {
  const left = (notAfter.getTime() - now.getTime()) / DAY_MS;
  if (left < days[kind].critical) return { level: 'critical', thresholdDays: days[kind].critical };
  if (left < days[kind].warn) return { level: 'warning', thresholdDays: days[kind].warn };
  return null;
}

// ---------------------------------------------------------------------------------------
// The route for people
// ---------------------------------------------------------------------------------------

export const CertAutomationEngineSchema = z.strictObject({
  engineId: Id,
  name: z.string(),
  facilityId: Id.nullable(),
  mode: z.enum(CERT_RENEWAL_MODES),
  blockers: z.array(z.enum(CERT_RENEWAL_BLOCKERS)),
  /**
   * When the gateway's certificate pass for this engine last reached the hub: how old what
   * the page and the alerts read is. Null before the first pass. (Monitoring tab.)
   */
  lastCertificatePassAt: z.string().nullable(),
});
export type CertAutomationEngine = z.infer<typeof CertAutomationEngineSchema>;

/** `GET /orgs/:orgId/certificate-automation`. */
export const CertAutomationResponseSchema = z.strictObject({
  /** The database time of the read: what the age of a certificate pass counts from. */
  asOf: z.string(),
  /** The organization's switch: the master. */
  auto: z.boolean(),
  engines: z.array(CertAutomationEngineSchema),
  warningDays: CertWarningDaysSchema,
  /** True for an admin at organization or operator level: the only people who change any of it. */
  canManage: z.boolean(),
  /**
   * M29 C3c: each listener with an assigned certificate and what it presented at the last
   * handshake, a mismatch first (Monitoring tab). The alert reads the same rows.
   */
  presented: z.strictObject({
    counts: CertPresentedCountsSchema,
    rows: z.array(CertPresentedRowSchema).max(CERT_PRESENTED_MAX_ROWS),
  }),
});
export type CertAutomationResponse = z.infer<typeof CertAutomationResponseSchema>;

/** `PUT /orgs/:orgId/engines/:engineId/certificate-renewal-mode`. */
export const SetCertRenewalModeRequestSchema = z.strictObject({
  mode: z.enum(CERT_RENEWAL_MODES),
});
/** `PUT /orgs/:orgId/certificate-warning-days`: the bounds are checked in the domain. */
export const SetCertWarningDaysRequestSchema = z.strictObject({
  selfSigned: z.strictObject({ warn: z.number().int(), critical: z.number().int() }),
  caSigned: z.strictObject({ warn: z.number().int(), critical: z.number().int() }),
  partner: z.strictObject({ warn: z.number().int(), critical: z.number().int() }),
});

export const CERT_AUTOMATION_AUDIT_ACTIONS = {
  modeSet: 'certificate.renewal_mode_set',
  warningDaysSet: 'certificate.warning_days_set',
} as const;

/** What an agent reads with the schedule (`fivo_get_cert_renewal`): never changed by a tool. */
export const CertRenewalEngineSettingSchema = z.strictObject({
  engineId: Id,
  mode: z.enum(CERT_RENEWAL_MODES),
});
