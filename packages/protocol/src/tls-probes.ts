/**
 * M13 CC2 (docs/design/m13-compliance-evidence.md, "CC2 encryption per connection (0062)"):
 * the gateway's TLS handshake probe and its `tls_probes` frame.
 *
 * Handshake facts only: where the handshake went, how it ended, the protocol version, the
 * cipher name, the leaf certificate's fingerprint and dates, whether the chain validates and
 * whether the name matches. The probe never writes an application byte, so nothing of a
 * message can be in this shape; the schema is strict and every text is bounded.
 */
import { z } from 'zod';

/** How one handshake ended. Fixed words, never an error message. */
export const TLS_PROBE_OUTCOMES = [
  /** A TLS session was negotiated. */
  'ok',
  /** TCP connected, and no ServerHello came (a plain listener): no TLS on this endpoint. */
  'no_tls',
  /** The port refused the TCP connection. */
  'refused',
  /** The TCP connection did not open within the timeout. */
  'timeout',
  /** The configured name does not resolve. */
  'dns',
  /** The endpoint speaks TLS and ended the handshake with an alert: no session, no facts. */
  'handshake_failed',
  /** No route to the host or the network. */
  'unreachable',
] as const;
export type TlsProbeOutcome = (typeof TLS_PROBE_OUTCOMES)[number];

/** The protocol names as Node reports them (`tlsSocket.getProtocol()`). */
export const TLS_VERSIONS = ['SSLv3', 'TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3'] as const;
export type TlsVersion = (typeof TLS_VERSIONS)[number];
/** Negotiating one of these is the finding `tls.old_version`. */
export const TLS_OLD_VERSIONS: readonly string[] = ['SSLv3', 'TLSv1', 'TLSv1.1'];

export const TLS_PROBE_DIRECTIONS = ['listener', 'sender'] as const;
export type TlsProbeDirection = (typeof TLS_PROBE_DIRECTIONS)[number];

/**
 * The connector transports whose endpoint gets a handshake. A listener is probed on the
 * engine host; a sender's host and port only while the organization's
 * `probe_partner_endpoints` switch is on. Every other transport (database, file, SFTP/FTP,
 * JavaScript, channel-to-channel, SMTP, DICOM, JMS) is never probed.
 */
export const TLS_PROBE_LISTENER_TRANSPORTS: readonly string[] = [
  'HTTP Listener',
  'TCP Listener',
  'Web Service Listener',
];
export const TLS_PROBE_SENDER_TRANSPORTS: readonly string[] = [
  'HTTP Sender',
  'TCP Sender',
  'Web Service Sender',
];

/**
 * The cipher allow-list (IETF names). A negotiated suite outside it is the finding
 * `tls.weak_cipher`: that covers RC4, 3DES, NULL, EXPORT, anonymous suites and CBC with
 * SHA-1. Kept: every TLS 1.3 suite, and on TLS 1.2 the AEAD suites (GCM, CCM, ChaCha20)
 * and CBC with SHA-256 or SHA-384.
 */
export const TLS_CIPHER_ALLOW_LIST: readonly string[] = [
  // TLS 1.3
  'TLS_AES_128_GCM_SHA256',
  'TLS_AES_256_GCM_SHA384',
  'TLS_CHACHA20_POLY1305_SHA256',
  'TLS_AES_128_CCM_SHA256',
  'TLS_AES_128_CCM_8_SHA256',
  // TLS 1.2, ECDHE
  'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256',
  'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384',
  'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
  'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
  'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256',
  'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256',
  'TLS_ECDHE_ECDSA_WITH_AES_128_CCM',
  'TLS_ECDHE_ECDSA_WITH_AES_256_CCM',
  'TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256',
  'TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384',
  'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256',
  'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384',
  // TLS 1.2, DHE
  'TLS_DHE_RSA_WITH_AES_128_GCM_SHA256',
  'TLS_DHE_RSA_WITH_AES_256_GCM_SHA384',
  'TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256',
  'TLS_DHE_RSA_WITH_AES_128_CCM',
  'TLS_DHE_RSA_WITH_AES_256_CCM',
  'TLS_DHE_RSA_WITH_AES_128_CBC_SHA256',
  'TLS_DHE_RSA_WITH_AES_256_CBC_SHA256',
  // TLS 1.2, RSA key exchange
  'TLS_RSA_WITH_AES_128_GCM_SHA256',
  'TLS_RSA_WITH_AES_256_GCM_SHA384',
  'TLS_RSA_WITH_AES_128_CCM',
  'TLS_RSA_WITH_AES_256_CCM',
  'TLS_RSA_WITH_AES_128_CBC_SHA256',
  'TLS_RSA_WITH_AES_256_CBC_SHA256',
];
export const tlsCipherAllowed = (cipher: string): boolean => TLS_CIPHER_ALLOW_LIST.includes(cipher);

/** The gateway makes at most this many handshakes at once, and this many per pass. */
export const TLS_PROBE_CONCURRENCY = 4;
export const TLS_PROBES_MAX = 200;
/** Per handshake: the TCP connect, and then the wait for the ServerHello. */
export const TLS_PROBE_TIMEOUT_MS = 5000;
/** A full pass of an engine runs once a day. */
export const TLS_PROBE_INTERVAL_MS = 24 * 60 * 60 * 1000;
// History rows are kept for the organization's audit retention (alert_settings
// .retention_audit_days, 0066); the worker's daily retention pass prunes them (M14 CC6).

const time = z.number().int().nonnegative();
/** A Mirth channel id. */
const channelId = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);
/** A host name or an IP address: never a URL, a path, a user or a variable. */
export const tlsProbeHostSchema = z
  .string()
  .min(1)
  .max(255)
  .regex(
    /^(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?\.)*[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?\.?$|^[0-9A-Fa-f:.]+$/,
  );

export const tlsProbeSchema = z
  .strictObject({
    /** The channel and connector (metaDataId) probed; both null for the admin server. */
    channel_id: channelId.nullable(),
    meta_data_id: z.number().int().min(0).max(2_147_483_647).nullable(),
    direction: z.enum(TLS_PROBE_DIRECTIONS),
    host: tlsProbeHostSchema,
    port: z.number().int().min(1).max(65_535),
    outcome: z.enum(TLS_PROBE_OUTCOMES),
    tls_version: z.enum(TLS_VERSIONS).nullable(),
    /** The IETF name of the negotiated suite. */
    cipher: z
      .string()
      .regex(/^[A-Za-z0-9_-]{1,128}$/)
      .nullable(),
    leaf_fingerprint_sha256: z
      .string()
      .regex(/^[0-9a-f]{64}$/)
      .nullable(),
    leaf_not_before: time.nullable(),
    leaf_not_after: time.nullable(),
    /** The presented chain validates against the gateway's Node trust store. */
    chain_valid: z.boolean().nullable(),
    /** The leaf certificate names the host the handshake went to. */
    hostname_match: z.boolean().nullable(),
    probed_at: time,
  })
  .refine((p) => (p.channel_id === null) === (p.meta_data_id === null), { path: ['meta_data_id'] })
  .refine((p) => p.channel_id !== null || p.direction === 'listener', { path: ['direction'] })
  .refine((p) => (p.outcome === 'ok') === (p.tls_version !== null), { path: ['tls_version'] });
export type TlsProbe = z.infer<typeof tlsProbeSchema>;

export const tlsProbePassSchema = z.strictObject({
  engine_id: z.string().regex(/^[A-Za-z0-9._:-]{1,128}$/),
  taken_at: time,
  /** False when the pass was cut short: the hub then marks no target as gone. */
  complete: z.boolean(),
  /**
   * True for the daily pass over every target of the engine. False for the pass after a
   * channel's revision changed, which holds that channel's targets only.
   */
  full: z.boolean(),
  /** The organization's `probe_partner_endpoints` switch as the gateway knew it. */
  partner: z.boolean(),
  /** Targets left out because the pass already held TLS_PROBES_MAX. */
  skipped: z.number().int().nonnegative().max(1_000_000),
  probes: z.array(tlsProbeSchema).max(TLS_PROBES_MAX),
});
export type TlsProbePass = z.infer<typeof tlsProbePassSchema>;

/**
 * The `tls_probes` frame, cut like `certificates`: the pass is one JSON text in parts of at
 * most TLS_PROBES_PART_CHARS characters; the hub joins the parts of a pass in order and
 * checks the whole against `tlsProbePassSchema`.
 */
export const TLS_PROBES_PART_CHARS = 128 * 1024;
export const TLS_PROBES_MAX_PARTS = 8;

export const tlsProbesPayloadSchema = z
  .strictObject({
    engine_id: z.string().regex(/^[A-Za-z0-9._:-]{1,128}$/),
    /** Grows with every probe pass of an engine on a gateway. */
    pass: z.number().int().nonnegative(),
    /** The same word as in the pass itself, readable before the parts are joined. */
    complete: z.boolean(),
    /** 1 to `parts`. */
    part: z.number().int().min(1).max(TLS_PROBES_MAX_PARTS),
    parts: z.number().int().min(1).max(TLS_PROBES_MAX_PARTS),
    data: z.string().min(1).max(TLS_PROBES_PART_CHARS),
  })
  .refine((frame) => frame.part <= frame.parts, { path: ['part'] });
export type TlsProbesPayload = z.infer<typeof tlsProbesPayloadSchema>;

/** Checks the pass and cuts it into frames. Throws on a pass the schema refuses. */
export function splitTlsProbes(pass: TlsProbePass, passId: number): TlsProbesPayload[] {
  const text = JSON.stringify(tlsProbePassSchema.parse(pass));
  const parts = Math.max(1, Math.ceil(text.length / TLS_PROBES_PART_CHARS));
  if (parts > TLS_PROBES_MAX_PARTS) throw new Error('the probe pass is too large to send');
  const frames: TlsProbesPayload[] = [];
  for (let part = 1; part <= parts; part++) {
    frames.push({
      engine_id: pass.engine_id,
      pass: passId,
      complete: pass.complete,
      part,
      parts,
      data: text.slice((part - 1) * TLS_PROBES_PART_CHARS, part * TLS_PROBES_PART_CHARS),
    });
  }
  return frames;
}

/** The pass from its parts in order, or undefined when they do not check. */
export function joinTlsProbes(parts: readonly string[]): TlsProbePass | undefined {
  let body: unknown;
  try {
    body = JSON.parse(parts.join(''));
  } catch {
    return undefined;
  }
  const parsed = tlsProbePassSchema.safeParse(body);
  return parsed.success ? parsed.data : undefined;
}

/** The hub's answer code for a pass it did not store (sent as `error` with the engine id). */
export const TLS_PROBES_REJECTED = 'tls_probes_rejected';

/**
 * What `fivo_get_channel` and the channel page show per connector: the last handshake.
 * Null when the connector was never probed (a transport that is not probed, partner probing
 * off, or no pass yet).
 */
export const ConnectorTlsSchema = z.strictObject({
  outcome: z.enum(TLS_PROBE_OUTCOMES),
  version: z.string().nullable(),
  cipher: z.string().nullable(),
  probedAt: z.string(),
});
export type ConnectorTls = z.infer<typeof ConnectorTlsSchema>;
