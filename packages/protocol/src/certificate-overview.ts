/**
 * M29 C1 (openspec/changes/m29-certificates-page): the Certificates page and
 * `fivo_certificate_overview`. One contract for both doors: the codes a renewal cell and an
 * attention entry carry, the route's answer for people, and the counting rule the page and
 * the tool share. Stored certificate metadata only: no schema here has a field for a PEM
 * body, a private key or a password.
 */
import { z } from 'zod';
import { CertWarningDaysSchema } from './certificate-automation';
import { CERT_RENEWAL_STATUSES } from './certificate-renewal';
import { CERTIFICATE_OWNERSHIPS, CERTIFICATE_SOURCES } from './certificates';

const DAY_MS = 86_400_000;

/**
 * What a certificate's renewal cell says, in the order the rule tries them (design.md).
 *
 * M34 T1 (openspec/changes/certificates-page-clear-rows): the word `needs_approval` is gone.
 * It was said for "used, own, self-signed, not automatic" when nothing waited for an approval.
 * That case now says `start_renewal` inside the warning days and `not_automatic` before them.
 * A renewal that waits for a person is `open` with the status `prepared`, as before.
 * `own_copy` is new. `fivo_certificate_overview` never answered a renewal word.
 */
export const CERT_RENEWAL_WORDS = [
  /** An open renewal: the cell shows its state. */
  'open',
  'not_used',
  /** Trusted, and an own certificate of the same organization on an engine the caller reads. */
  'own_copy',
  /** Any other trusted certificate. */
  'partner',
  /** Own, issued by another certificate: a person replaces it. */
  'by_hand_ca',
  /** Own and self-signed, but not one Fivo renews. */
  'by_hand',
  'on_hold',
  'automatic',
  /** Not automatic, inside its warning days: a person starts the renewal. */
  'start_renewal',
  /** Not automatic, before its warning days: nothing to do yet. */
  'not_automatic',
] as const;
export type CertRenewalWord = (typeof CERT_RENEWAL_WORDS)[number];

/** Why a certificate needs attention, the worst first. */
export const CERT_ATTENTION_REASONS = [
  'expired_in_use',
  'expiring_critical',
  'renewal_failed',
  'renewal_stopped',
  'renewal_waiting_approval',
  'expiring_soon',
  'ca_signed_due',
  'partner_due',
] as const;
export type CertAttentionReason = (typeof CERT_ATTENTION_REASONS)[number];

/** The next step for a certificate, as a fixed code. */
export const CERT_NEXT_STEPS = [
  'approve_renewal',
  'wait_for_prepare',
  'wait_for_install',
  'review_failed_renewal',
  'resume_automatic_renewal',
  'release_hold',
  'wait_for_automatic_renewal',
  'start_renewal',
  'replace_by_hand',
  'ask_partner',
  'none',
] as const;
export type CertNextStep = (typeof CERT_NEXT_STEPS)[number];

/**
 * M29 C3a: an agent's proposal of a NEW certificate that waits for a person. It has no stored
 * certificate yet, so it is no reason of a certificate: `fivo_certificate_overview` lists
 * it after every certificate, with this reason and this next step.
 */
export const CERT_CREATION_ATTENTION_REASON = 'creation_waiting_approval';
export const CERT_CREATION_NEXT_STEP = 'approve_creation';

/** Under this many days left a used certificate is critical (the compliance checks' border). */
export const CERT_CRITICAL_DAYS = 7;
/** Under this many days left a used certificate is "expiring". */
export const CERT_SOON_DAYS = 30;
/** With this many days left or fewer a used CA-signed or partner certificate is due. */
export const CERT_BY_HAND_DAYS = 60;

/** Whole days from `asOf` to the expiry; negative once expired; null without a date. */
export function certDaysLeft(notAfter: string | null, asOf: string): number | null {
  if (notAfter === null) return null;
  const days = Math.floor((Date.parse(notAfter) - Date.parse(asOf)) / DAY_MS);
  return Number.isFinite(days) ? days : null;
}

/** What the counting rule reads of a row. */
export interface CountedCertificate {
  engineId: string;
  fingerprintSha256: string;
  source: (typeof CERTIFICATE_SOURCES)[number];
  notAfter: string | null;
  inUse: boolean;
}

export interface CertificateCounts {
  /** Rows, the Java trust store's entries left out. */
  certificates: number;
  /** Engines that hold at least one of them. */
  engines: number;
  /** In use, by engine and fingerprint. */
  inUse: number;
  /** In use, not expired, under 30 days left; by engine and fingerprint. */
  expiringWithin30Days: number;
  /** Expired and in use; by engine and fingerprint. */
  expiredInUse: number;
  /** Expired and in use under no source; by engine and fingerprint. */
  expiredUnused: number;
  /** Entries of the Java trust store: counted here and nowhere else. */
  publicCas: number;
}

/**
 * The counts of a list of rows. A certificate an engine holds in two stores (one
 * fingerprint) is one certificate in every count of use and expiry (and one row of the page's
 * answer, so there `certificates` is the number of rows), as the
 * cert_expiry alert counts it: in use when one of its rows is, ending when its first row does.
 */
export function certificateCounts(
  rows: readonly CountedCertificate[],
  asOf: string,
): CertificateCounts {
  const now = Date.parse(asOf);
  const listed = rows.filter((row) => row.source !== 'java_truststore');
  const groups = new Map<string, { inUse: boolean; end: number | null }>();
  for (const row of listed) {
    const key = `${row.engineId}:${row.fingerprintSha256}`;
    const end = row.notAfter === null ? null : Date.parse(row.notAfter);
    const group = groups.get(key);
    if (!group) groups.set(key, { inUse: row.inUse, end });
    else {
      group.inUse ||= row.inUse;
      if (end !== null && (group.end === null || end < group.end)) group.end = end;
    }
  }
  const all = [...groups.values()];
  const expired = (g: { end: number | null }) => g.end !== null && g.end <= now;
  return {
    certificates: listed.length,
    engines: new Set(listed.map((row) => row.engineId)).size,
    inUse: all.filter((g) => g.inUse).length,
    expiringWithin30Days: all.filter(
      (g) => g.inUse && g.end !== null && g.end > now && g.end - now < CERT_SOON_DAYS * DAY_MS,
    ).length,
    expiredInUse: all.filter((g) => g.inUse && expired(g)).length,
    expiredUnused: all.filter((g) => !g.inUse && expired(g)).length,
    publicCas: rows.length - listed.length,
  };
}

// ---------------------------------------------------------------------------------------
// GET /orgs/:orgId/certificates
// ---------------------------------------------------------------------------------------

/** The most certificates one answer of the route holds; `truncated` says there are more. */
export const ORG_CERTIFICATES_MAX = 1000;

/** The most stored rows one row of the answer names (one per store; a store may repeat). */
export const ORG_CERTIFICATE_STORES_MAX = 20;

export const OrgCertificatesQuerySchema = z.strictObject({
  /** One engine; without it, every engine the caller reads. */
  engineId: z.uuid().optional(),
  /** `true`: also the Java trust store's public CAs. */
  publicCas: z.enum(['true', 'false']).optional(),
});
export type OrgCertificatesQuery = z.infer<typeof OrgCertificatesQuerySchema>;

export const OrgCertificateSchema = z.strictObject({
  id: z.string(),
  engineId: z.string(),
  source: z.enum(CERTIFICATE_SOURCES),
  ownership: z.enum(CERTIFICATE_OWNERSHIPS),
  /** Empty when the store gave none. */
  alias: z.string(),
  subject: z.string().nullable(),
  issuer: z.string().nullable(),
  fingerprintSha256: z.string(),
  sanDns: z.array(z.string()).max(50),
  notBefore: z.string().nullable(),
  notAfter: z.string().nullable(),
  keyAlgorithm: z.string().nullable(),
  keySize: z.number().int().nonnegative().nullable(),
  selfSigned: z.boolean(),
  /** Only that the store holds a key for it. The key itself is never read. */
  hasPrivateKey: z.boolean(),
  /** The in-use rule of the compliance checks. */
  inUse: z.boolean(),
  /** Own, not self-signed, not an entry of the Java trust store. */
  caSigned: z.boolean(),
  /**
   * The channels that use it. `engineChannelId` is the engine's own id; `channelId` and
   * `name` are Fivo's row and its name, null when Fivo knows no channel of that engine by it.
   */
  channels: z
    .array(
      z.strictObject({
        engineChannelId: z.string(),
        channelId: z.string().nullable(),
        name: z.string().nullable(),
      }),
    )
    .max(500),
  renewal: z.strictObject({
    word: z.enum(CERT_RENEWAL_WORDS),
    /** The open renewal when the word is `open`. */
    renewalId: z.string().nullable(),
    status: z.enum(CERT_RENEWAL_STATUSES).nullable(),
  }),
  nextStep: z.enum(CERT_NEXT_STEPS),
  /**
   * M34 T1: every stored row of this engine and fingerprint, this row's own first. A
   * certificate an engine holds in two stores is one row here; an address that names the id
   * of any of them opens it.
   */
  stores: z
    .array(
      z.strictObject({
        id: z.string(),
        source: z.enum(CERTIFICATE_SOURCES),
        alias: z.string(),
      }),
    )
    .min(1)
    .max(ORG_CERTIFICATE_STORES_MAX),
  /** Expired and used by no channel: the page folds these into one line with their number. */
  folded: z.boolean(),
  /**
   * Set when the word is `own_copy`: the own certificate it is a copy of. Only ever an engine
   * the caller reads; null says nothing about any other engine.
   */
  copyOf: z
    .strictObject({ engineId: z.string(), engineName: z.string(), alias: z.string() })
    .nullable(),
});
export type OrgCertificate = z.infer<typeof OrgCertificateSchema>;

export const OrgCertificatesResponseSchema = z.strictObject({
  /** The database time of the read: what "days left" counts from. */
  asOf: z.string(),
  /** The engines in use the caller reads (all of them, also with no certificate). */
  engines: z.array(
    z.strictObject({ id: z.string(), name: z.string(), facilityId: z.string().nullable() }),
  ),
  /**
   * One row per engine and fingerprint: those in use first, then the soonest expiry, rows
   * without a date last. The order and the cut are the server's, made before the cap.
   */
  certificates: z.array(OrgCertificateSchema).max(ORG_CERTIFICATES_MAX),
  /** There are more than ORG_CERTIFICATES_MAX; the first of that order are listed. */
  truncated: z.boolean(),
  /** Whether the Java trust store's public CAs are in the list. */
  publicCas: z.boolean(),
  /** The organization's stored switch for automatic renewal. */
  autoRenewal: z.boolean(),
  /** M29 C2: the organization's stored warning days: what the page colours and filters by. */
  warningDays: CertWarningDaysSchema,
});
export type OrgCertificatesResponse = z.infer<typeof OrgCertificatesResponseSchema>;

// ---------------------------------------------------------------------------------------
// fivo_certificate_overview
// ---------------------------------------------------------------------------------------

export const CERT_OVERVIEW_LIMIT_DEFAULT = 25;
export const CERT_OVERVIEW_LIMIT_MAX = 100;
/** The most stored rows one overview reads; `certificatesTruncated` says there are more. */
export const CERT_OVERVIEW_SCAN_MAX = 2000;
