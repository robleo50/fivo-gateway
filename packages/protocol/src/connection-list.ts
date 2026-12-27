/**
 * M34 T6 (openspec/changes/topology-map, tasks 4.1 and 4.2; D-273): the connections of every
 * engine a person reads, as rows made for a list. The Connections tab of Certificates and the
 * channel page read it. The rows are worked out from the Topology map of each engine
 * (topology.ts) by the same functions, so the list and the map never disagree; the server
 * orders, filters and cuts them, and says when it cut.
 *
 * Nothing here is message content, channel code, a password or a private key. A host is null
 * for a reader who is not shown connector addresses (D-266). An end the caller cannot read
 * is `out_of_reach` and carries nothing.
 */
import { z } from 'zod';
import {
  TOPOLOGY_CERTAINTIES,
  TOPOLOGY_END_SIDES,
  TOPOLOGY_ENCRYPTION_RESTS_ON,
  TOPOLOGY_ENCRYPTION_STATES,
  TOPOLOGY_UNRESOLVED_REASONS,
  TopologyConnectionSchema,
  TopologyPlaceSchema,
  topologyPatientDataExposure,
  TOPOLOGY_SOURCES,
  TopologySourceTimeSchema,
} from './topology';
import type { TopologyConnection } from './topology';

const Id = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i, 'must be a UUID');
const IsoTime = z.iso.datetime();
const Count = z.number().int().nonnegative();
const Name = z.string().max(255);
const Fingerprint = z.string().regex(/^[0-9a-f]{64}$/);

export const CONNECTION_LIST_LIMITS = {
  /** Rows of one answer; `total` is never cut. */
  maxRows: 500,
  /** Engines one answer reads; more is said in `sourceCut`. */
  maxEngines: 50,
  /** The furthest day the look ahead takes. */
  maxAheadDays: 365,
  /** A certificate that ends within this many days is "ending soon". */
  soonDays: 30,
  /** Certificates named per row that could stop it, and names listed in `whereUsed`. */
  maxNamed: 50,
} as const;

/**
 * Why a connection stands where it stands, worst first:
 *   patient_data_not_encrypted  it counts as carrying patient data and is known to be plain;
 *   certificate_ended           a certificate an end presents has ended;
 *   certificate_ending          one ends within CONNECTION_LIST_LIMITS.soonDays days;
 *   not_known                   its encryption is not known, or it is encrypted and no
 *                               certificate with an end date is known for it;
 *   fine                        the rest.
 */
export const CONNECTION_NEEDS = [
  'patient_data_not_encrypted',
  'certificate_ended',
  'certificate_ending',
  'not_known',
  'fine',
] as const;
export type ConnectionNeed = (typeof CONNECTION_NEEDS)[number];

/** The next step as a fixed code; the page words it. Nothing here is done by Fivo. */
export const CONNECTION_NEXT_STEPS = [
  'encrypt',
  'replace_certificate',
  'plan_renewal',
  'update_gateway',
  'find_out',
  'none',
] as const;
export type ConnectionNextStep = (typeof CONNECTION_NEXT_STEPS)[number];

/** How a connection uses the certificate that was asked about. */
export const CONNECTION_CERTIFICATE_USES = [
  'sender_presents',
  'receiver_presents',
  'sender_trusts',
  'receiver_trusts',
  /** Its channel uses the certificate; the stored facts do not say on which connection. */
  'channel_uses',
] as const;
export type ConnectionCertificateUse = (typeof CONNECTION_CERTIFICATE_USES)[number];

/** Said wherever the look ahead is shown: what it rests on and what it does not say. */
export const CONNECTION_LOOK_AHEAD_NOTE =
  'This comes from the stored end dates of the certificates. A connection could stop when a ' +
  'certificate it presents has ended; the other side may still accept an ended certificate. ' +
  'A connection with one end switched off still counts when the certificate is not that of ' +
  'the end that is off. ' +
  'Fivo stores no forecast and sends nothing.';

/** The one rule of the order and of the counts, for the list and for any other reader. */
export function connectionNeed(
  connection: Pick<TopologyConnection, 'facts'>,
  soonDays: number = CONNECTION_LIST_LIMITS.soonDays,
): ConnectionNeed {
  if (topologyPatientDataExposure(connection) === 'not_encrypted') {
    return 'patient_data_not_encrypted';
  }
  const days = connection.facts.certificates?.daysLeft ?? null;
  if (days !== null && days < 0) return 'certificate_ended';
  if (days !== null && days <= soonDays) return 'certificate_ending';
  const state = connection.facts.encryption?.state;
  if (state === 'not_known' || (state === 'encrypted' && days === null)) return 'not_known';
  return 'fine';
}

export function connectionNextStep(
  connection: Pick<TopologyConnection, 'facts'>,
  need: ConnectionNeed = connectionNeed(connection),
): ConnectionNextStep {
  if (need === 'patient_data_not_encrypted') return 'encrypt';
  if (need === 'certificate_ended') return 'replace_certificate';
  if (need === 'certificate_ending') return 'plan_renewal';
  if (need === 'fine') return 'none';
  return connection.facts.encryption?.setting === 'absent' ? 'update_gateway' : 'find_out';
}

/** One end of a row. Every kind of end of the map; what does not apply is null. */
export const ConnectionRowEndSchema = z.strictObject({
  kind: z.enum([
    'channel',
    'other_engine',
    'place',
    'unknown_sender',
    'out_of_reach',
    'unresolved',
  ]),
  /** The engine and channel of an end on an engine the caller reads. */
  engineId: Id.nullable(),
  engineName: Name.nullable(),
  channelRowId: Id.nullable(),
  channelName: Name.nullable(),
  connectorName: Name.nullable(),
  metaDataId: Count.nullable(),
  /** An outside place: its address, null when none is stored or the reader is not shown it. */
  host: Name.nullable(),
  port: z.number().int().min(0).max(65535).nullable(),
  hostShown: z.boolean(),
  /** An end Fivo cannot resolve. */
  reason: z.enum(TOPOLOGY_UNRESOLVED_REASONS).nullable(),
  target: Name.nullable(),
});
export type ConnectionRowEnd = z.infer<typeof ConnectionRowEndSchema>;

const RowCertificate = z.strictObject({
  alias: Name.nullable(),
  certificateId: Id.nullable(),
  fingerprintSha256: Fingerprint.nullable(),
  notAfter: IsoTime.nullable(),
  daysLeft: z.number().int().nullable(),
  side: z.enum(['sender', 'receiver']),
});
export type ConnectionRowCertificate = z.infer<typeof RowCertificate>;

export const ConnectionRowSchema = z.strictObject({
  /** The connection's id on the map of `engineId`. */
  id: z.string().min(1).max(120),
  /** The engine whose map the row was read from: the sender's when the caller reads it. */
  engineId: Id,
  engineName: Name,
  from: ConnectionRowEndSchema,
  to: ConnectionRowEndSchema,
  transport: Name.nullable(),
  /**
   * False: switched off, which is: no end Fivo knows on the engines the caller reads is on.
   * Such rows stand apart, after the others. One end on: the row counts.
   */
  active: z.boolean().nullable(),
  /** The one end that is off while the other is on or not known; null or absent: none. */
  offEnd: z.enum(TOPOLOGY_END_SIDES).nullable().optional(),
  /** What that means in plain words (`topologyOffEndWords`); null or absent: no end is off alone. */
  offEndWords: z.string().max(200).nullable().optional(),
  certainty: z.enum(TOPOLOGY_CERTAINTIES),
  encryption: z.enum(TOPOLOGY_ENCRYPTION_STATES),
  restsOn: z.enum(TOPOLOGY_ENCRYPTION_RESTS_ON),
  patientData: z.enum(['carries', 'does_not_carry', 'not_known']),
  /** The presented certificate that ends first; null: none with an end date is known. */
  certificate: RowCertificate.nullable(),
  /** Presented certificates beside `certificate`. */
  moreCertificates: Count,
  need: z.enum(CONNECTION_NEEDS),
  nextStep: z.enum(CONNECTION_NEXT_STEPS),
  /** With a certificate asked about: how this connection uses it. Else empty. */
  uses: z.array(z.enum(CONNECTION_CERTIFICATE_USES)).max(CONNECTION_CERTIFICATE_USES.length),
  /** With a look ahead: the presented certificates that end by the chosen day. Else empty. */
  couldStop: z.array(RowCertificate).max(CONNECTION_LIST_LIMITS.maxNamed),
});
export type ConnectionRow = z.infer<typeof ConnectionRowSchema>;

/** Over every connection of the engines and the channel asked for, whatever else is filtered. */
export const ConnectionCountsSchema = z.strictObject({
  connections: Count,
  patientDataNotEncrypted: Count,
  patientDataEncryptionNotKnown: Count,
  certificateEnded: Count,
  certificateEnding: Count,
  notKnown: Count,
  /** Switched off: counted in the numbers above too. */
  off: Count,
});
export type ConnectionCounts = z.infer<typeof ConnectionCountsSchema>;

export const ConnectionLookAheadSchema = z.strictObject({
  days: Count,
  until: IsoTime,
  /** Connections that present a certificate that ends by `until`. */
  couldStop: Count,
  /** Connections that should have a certificate and none with an end date is known. */
  certificatesNotKnown: Count,
});

/**
 * Where one certificate is used, on every engine the caller reads. `used` is `not_known`
 * when nothing was found and Fivo could not look everywhere: never "not used" then.
 */
export const ConnectionWhereUsedSchema = z.strictObject({
  fingerprintSha256: Fingerprint,
  /** The names (aliases) the engines store it under. */
  names: z.array(Name).max(CONNECTION_LIST_LIMITS.maxNamed),
  /** Engines that store it. */
  engines: z.array(z.strictObject({ id: Id, name: Name })).max(CONNECTION_LIST_LIMITS.maxNamed),
  /**
   * `not_used` is said only when every engine the caller reads was asked, nothing was cut,
   * and every own end of every network connection is known. Else it is `not_known`.
   */
  used: z.enum(['used', 'not_used', 'not_known']),
  /** What was asked: every engine the caller reads, one engine, or one channel. */
  scope: z.enum(['all', 'engine', 'channel']),
  /**
   * True: nothing inside `scope` uses it and everything there could be checked. With a
   * narrowed scope `used` is still `not_known`: another engine or channel may use it.
   */
  notUsedInScope: z.boolean(),
  connections: Count,
  /** Channels of the marked connections, and channels the engines say use it. */
  channels: z
    .array(z.strictObject({ engineId: Id, engineName: Name, channelRowId: Id, name: Name }))
    .max(CONNECTION_LIST_LIMITS.maxNamed),
  channelCount: Count,
  /** Outside places (partners) at the other side of the marked connections. */
  partners: Count,
  /** What Fivo could not check, as connections of the engines read. */
  couldNotCheck: z.strictObject({
    /** The gateway sent no security settings: it needs an update. */
    gatewayNeedsUpdate: Count,
    /**
     * What an own end (a channel of an engine the caller reads) presents or trusts is not
     * known. An outside place or an unknown sender is never counted: that is not Fivo's to know.
     */
    settingsNotKnown: Count,
    /** An end the caller cannot read. */
    outOfReach: Count,
  }),
});
export type ConnectionWhereUsed = z.infer<typeof ConnectionWhereUsedSchema>;

export const CONNECTION_SHOW = ['all', 'needs_work', 'could_stop'] as const;

/** GET /orgs/:orgId/connections */
export const ConnectionListQuerySchema = z.strictObject({
  engine: Id.optional(),
  /** A channel's row id: the connections of that channel (the channel page). */
  channel: Id.optional(),
  /** A certificate's SHA-256 fingerprint: only the connections that use it, with `whereUsed`. */
  certificate: Fingerprint.optional(),
  /** Look ahead this many days. */
  ahead: z.coerce.number().int().min(1).max(CONNECTION_LIST_LIMITS.maxAheadDays).optional(),
  show: z.enum(CONNECTION_SHOW).optional(),
  q: z.string().max(100).optional(),
});
export type ConnectionListQuery = z.infer<typeof ConnectionListQuerySchema>;

export const ConnectionListResponseSchema = z.strictObject({
  serverTime: IsoTime,
  /**
   * The engines read, by name. `asOf`: when the inventory was stored; null: none yet.
   * `sources`: the time of each thing the encryption and certificate columns rest on, each
   * held against its own interval, as the map's layers say it.
   */
  engines: z.array(
    z.strictObject({
      id: Id,
      name: Name,
      asOf: IsoTime.nullable(),
      stale: z.boolean(),
      sources: z.array(TopologySourceTimeSchema).max(TOPOLOGY_SOURCES.length),
    }),
  ),
  /** Worst first; the switched-off ones after all others. */
  rows: z.array(ConnectionRowSchema).max(CONNECTION_LIST_LIMITS.maxRows),
  /** Rows that fit the filters, before the cut. */
  total: Count,
  truncated: z.boolean(),
  counts: ConnectionCountsSchema,
  /** True: a cap of the readers was reached, so connections may be missing. */
  sourceCut: z.boolean(),
  lookAhead: ConnectionLookAheadSchema.nullable(),
  lookAheadNote: z.string(),
  whereUsed: ConnectionWhereUsedSchema.nullable(),
});
export type ConnectionListResponse = z.infer<typeof ConnectionListResponseSchema>;

/** GET /orgs/:orgId/connections/:engineId/:connectionId: one connection for the side panel. */
export const ConnectionDetailParamsSchema = z.strictObject({
  orgId: Id,
  engineId: Id,
  connectionId: z.string().min(1).max(120),
});
export const ConnectionDetailResponseSchema = z.strictObject({
  serverTime: IsoTime,
  engine: z.strictObject({ id: Id, name: Name }),
  /** The connection as the map of the engine holds it, every layer. */
  connection: TopologyConnectionSchema,
  /** The names of the channels its ends name, by object id. */
  channels: z.array(z.strictObject({ object: z.string().max(300), name: Name })).max(2),
  places: z.array(TopologyPlaceSchema).max(2),
});
export type ConnectionDetailResponse = z.infer<typeof ConnectionDetailResponseSchema>;
