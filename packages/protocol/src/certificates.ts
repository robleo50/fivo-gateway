/**
 * M13 CC3 (docs/design/m13-compliance-evidence.md): the certificate pass of the gateway and
 * its `certificates` frame.
 *
 * Certificate metadata only. A PEM body, a private key and a keystore password are never in
 * this shape: the schema is strict, every text is bounded, and the gateway builds each row
 * from the named fields of a parsed certificate. The pass says which sources it read
 * (`plugin`, `keystore_scan`, `truststore_scan`); the hub marks a stored certificate as gone
 * only from a complete pass, and only for the sources that pass read.
 */
import { z } from 'zod';
import { certificateFieldsShape } from './engine-reads';

export const CERTIFICATE_SOURCES = [
  'novamap_local',
  'novamap_trusted',
  'engine_keystore',
  'java_truststore',
  /** The leaf certificates the handshake probe of CC2 saw (tls-probes.ts). */
  'handshake',
] as const;
export type CertificateSource = (typeof CERTIFICATE_SOURCES)[number];
/** The sources a certificate pass may carry. */
export const CERTIFICATE_PASS_SOURCES = [
  'novamap_local',
  'novamap_trusted',
  'engine_keystore',
  'java_truststore',
  'handshake',
] as const satisfies readonly CertificateSource[];

export const CERTIFICATE_OWNERSHIPS = ['own', 'partner'] as const;
export type CertificateOwnership = (typeof CERTIFICATE_OWNERSHIPS)[number];

/**
 * Own: the local store and the engine keystore. Partner: the trusted stores. A handshake
 * certificate says its own ownership (own for a listener, partner for a sender); this is
 * only its default.
 */
export const ownershipOfSource = (source: CertificateSource): CertificateOwnership =>
  source === 'novamap_local' || source === 'engine_keystore' ? 'own' : 'partner';

/** How the read of the engine's certificate plugin went. */
export const CERTIFICATE_PLUGIN_STATES = ['ok', 'not_installed', 'failed'] as const;
/**
 * How a local keystore read went. `unavailable`: the gateway cannot see the engine's files
 * (it does not run on the engine host, or no mirth.properties was readable). `off`: the
 * gateway's `keystoreScan` switch is off.
 */
export const KEYSTORE_SCAN_STATES = ['ok', 'unavailable', 'failed', 'off'] as const;
export type KeystoreScanState = (typeof KEYSTORE_SCAN_STATES)[number];
/** Why a keystore read failed or was unavailable. Fixed words, never a path or a message. */
export const KEYSTORE_SCAN_CODES = [
  /** No settings file of the engine was found, and the gateway cannot say more. */
  'no_properties',
  /** The engine's address is known to be another machine than the gateway's. */
  'engine_on_another_machine',
  /** Looking for the engine's settings file was refused (file rights). */
  'properties_unreadable',
  'no_keystore_path',
  'keystore_unreadable',
  'keystore_too_large',
  'keystore_format',
  'keystore_type_unsupported',
  'integrity_check_failed',
  'no_java_home',
  'truststore_unreadable',
] as const;
export type KeystoreScanCode = (typeof KEYSTORE_SCAN_CODES)[number];
/**
 * The codes a hub of before 2027 does not know, each with the older word that is still true.
 * Such a hub refuses the whole pass for one of them, so the gateway says the older word to it
 * (apps/gateway/src/certificates.ts). A new code goes in here too.
 */
export const KEYSTORE_SCAN_CODE_BEFORE: Partial<Record<KeystoreScanCode, KeystoreScanCode>> = {
  engine_on_another_machine: 'no_properties',
  properties_unreadable: 'no_properties',
};

export const CERTIFICATES_MAX = 5000;
const count = z.number().int().nonnegative().max(1_000_000);
/** A Mirth channel id. */
const channelId = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);

export const passCertificateSchema = z.strictObject({
  source: z.enum(CERTIFICATE_PASS_SOURCES),
  ownership: z.enum(CERTIFICATE_OWNERSHIPS),
  alias: z.string().max(255),
  ...certificateFieldsShape,
  /** Only that an entry with a key exists beside it. The key is never opened. */
  has_private_key: z.boolean(),
  channel_ids: z.array(channelId).max(500),
});
export type PassCertificate = z.infer<typeof passCertificateSchema>;

export const certificatePassSchema = z.strictObject({
  engine_id: z.string().regex(/^[A-Za-z0-9._:-]{1,128}$/),
  taken_at: z.number().int().nonnegative(),
  /** False when a source that was tried failed: the hub then marks nothing as gone. */
  complete: z.boolean(),
  plugin: z.enum(CERTIFICATE_PLUGIN_STATES),
  keystore_scan: z.enum(KEYSTORE_SCAN_STATES),
  keystore_scan_code: z.enum(KEYSTORE_SCAN_CODES).nullable(),
  truststore_scan: z.enum(KEYSTORE_SCAN_STATES),
  truststore_scan_code: z.enum(KEYSTORE_SCAN_CODES).nullable(),
  /**
   * M13 CC2: `ok` when this pass carries every leaf certificate of the engine's last full,
   * complete TLS probe pass (source `handshake`); only then may a stored handshake
   * certificate be marked as gone. Absent or `none`: the pass says nothing about them.
   */
  handshake: z.enum(['ok', 'none']).optional(),
  /** Private-key entries seen in the keystores: counted, never opened. */
  private_key_entries: count,
  /** Entries that were not a certificate this gateway could parse. */
  unparsed: count,
  /** Channel names of the plugin that match no channel of the engine. */
  unmatched_channels: count,
  certificates: z.array(passCertificateSchema).max(CERTIFICATES_MAX),
});
export type CertificatePass = z.infer<typeof certificatePassSchema>;

/** The sources a pass read in full: only their stored rows may be marked as gone. */
export function sourcesCovered(pass: CertificatePass): CertificateSource[] {
  if (!pass.complete) return [];
  const covered: CertificateSource[] = [];
  if (pass.plugin !== 'failed') covered.push('novamap_local', 'novamap_trusted');
  if (pass.keystore_scan === 'ok') covered.push('engine_keystore');
  if (pass.truststore_scan === 'ok') covered.push('java_truststore');
  if (pass.handshake === 'ok') covered.push('handshake');
  return covered;
}

/**
 * The `certificates` frame, cut like `facts`: the pass is one JSON text in parts of at most
 * CERTIFICATES_PART_CHARS characters; the hub joins the parts of a pass in order and checks
 * the whole against `certificatePassSchema`.
 */
export const CERTIFICATES_PART_CHARS = 128 * 1024;
export const CERTIFICATES_MAX_PARTS = 64;

export const certificatesPayloadSchema = z
  .strictObject({
    engine_id: z.string().regex(/^[A-Za-z0-9._:-]{1,128}$/),
    /** Grows with every certificate pass of an engine on a gateway. */
    pass: z.number().int().nonnegative(),
    /** The same word as in the pass itself, readable before the parts are joined. */
    complete: z.boolean(),
    /** 1 to `parts`. */
    part: z.number().int().min(1).max(CERTIFICATES_MAX_PARTS),
    parts: z.number().int().min(1).max(CERTIFICATES_MAX_PARTS),
    data: z.string().min(1).max(CERTIFICATES_PART_CHARS),
  })
  .refine((frame) => frame.part <= frame.parts, { path: ['part'] });
export type CertificatesPayload = z.infer<typeof certificatesPayloadSchema>;

/** Checks the pass and cuts it into frames. Throws on a pass the schema refuses. */
export function splitCertificates(pass: CertificatePass, passId: number): CertificatesPayload[] {
  const text = JSON.stringify(certificatePassSchema.parse(pass));
  const parts = Math.max(1, Math.ceil(text.length / CERTIFICATES_PART_CHARS));
  if (parts > CERTIFICATES_MAX_PARTS) throw new Error('the certificate pass is too large to send');
  const frames: CertificatesPayload[] = [];
  for (let part = 1; part <= parts; part++) {
    frames.push({
      engine_id: pass.engine_id,
      pass: passId,
      complete: pass.complete,
      part,
      parts,
      data: text.slice((part - 1) * CERTIFICATES_PART_CHARS, part * CERTIFICATES_PART_CHARS),
    });
  }
  return frames;
}

/** The pass from its parts in order, or undefined when they do not check. */
export function joinCertificates(parts: readonly string[]): CertificatePass | undefined {
  let body: unknown;
  try {
    body = JSON.parse(parts.join(''));
  } catch {
    return undefined;
  }
  const parsed = certificatePassSchema.safeParse(body);
  return parsed.success ? parsed.data : undefined;
}

/** The hub's answer code for a pass it did not store (sent as `error` with the engine id). */
export const CERTIFICATES_REJECTED = 'certificates_rejected';
/** A certificate pass runs with the inventory sync, at most this often per engine. */
export const CERTIFICATES_INTERVAL_MS = 6 * 60 * 60 * 1000;

/**
 * GET /orgs/:orgId/engines/:engineId/certificates (M13 CC3b): the stored certificates of one
 * engine that are still there, soonest expiry first, for the engine page. Metadata only,
 * the same rows `fivo_certificate_inventory` answers from.
 */
export const ENGINE_CERTIFICATES_MAX = 500;
export const EngineCertificateResponseSchema = z.strictObject({
  id: z.string(),
  source: z.enum(CERTIFICATE_SOURCES),
  ownership: z.enum(CERTIFICATE_OWNERSHIPS),
  alias: z.string(),
  subject: z.string().nullable(),
  issuer: z.string().nullable(),
  fingerprintSha256: z.string(),
  notAfter: z.string().nullable(),
  selfSigned: z.boolean(),
  hasPrivateKey: z.boolean(),
  /** How many channels of the engine use it. */
  channelCount: z.number().int().nonnegative(),
});
export type EngineCertificateResponse = z.infer<typeof EngineCertificateResponseSchema>;
/** A code as stored. Not the enum: a hub that was rolled back can hold a newer one. */
const storedScanCode = z
  .string()
  .regex(/^[a-z_]{1,64}$/)
  .nullable();
/**
 * How the engine's last certificate pass went, and how many certificates are stored per
 * source: what `certificateStoreReasons` makes its words from. States, fixed codes and counts.
 */
export const EngineCertificateStoresSchema = z.strictObject({
  receivedAt: z.string(),
  plugin: z.enum(CERTIFICATE_PLUGIN_STATES),
  keystoreScan: z.enum(KEYSTORE_SCAN_STATES),
  keystoreScanCode: storedScanCode,
  truststoreScan: z.enum(KEYSTORE_SCAN_STATES),
  truststoreScanCode: storedScanCode,
  stored: z.strictObject({
    plugin: z.number().int().nonnegative(),
    handshake: z.number().int().nonnegative(),
    engineKeystore: z.number().int().nonnegative(),
    javaTruststore: z.number().int().nonnegative(),
  }),
});
export type EngineCertificateStores = z.infer<typeof EngineCertificateStoresSchema>;
export const EngineCertificatesResponseSchema = z.strictObject({
  /** The database time of the read: what "days left" counts from. */
  asOf: z.string(),
  /** Null: no certificate pass of this engine is stored. */
  stores: EngineCertificateStoresSchema.nullable(),
  certificates: z.array(EngineCertificateResponseSchema).max(ENGINE_CERTIFICATES_MAX),
  /** The engine has more than ENGINE_CERTIFICATES_MAX certificates; the soonest are listed. */
  truncated: z.boolean(),
});
export type EngineCertificatesResponse = z.infer<typeof EngineCertificatesResponseSchema>;
