/**
 * M34 T3: the answer of the Topology map (openspec/changes/topology-map/design.md, "One
 * answer, two readers"; D-268). One engine as objects (channels, connections, outside places,
 * channel groups) with the facts of its layers. The route for people and the tool
 * `fivo_topology_map` give the same `TopologyMap`.
 *
 * Rules every reader of this contract may rest on:
 *   - Every fact has a form for "Fivo does not know" (`not_known`). Not known is counted per
 *     layer in `layers.<layer>.notKnown` and never counts as fine.
 *   - A connection is a sender and a receiver. An end is a channel (of this engine, or of
 *     another engine the caller reads), an outside place (a partner: not visible to Fivo), an
 *     unknown sender (a listener nobody Fivo knows sends to), an end the caller cannot read
 *     (out of reach: it carries nothing else at all) or a target Fivo cannot resolve.
 *   - A host is a host name or an IP address only, and null for a reader who is not shown
 *     connector addresses (D-266). No id in the answer is made from a host.
 *   - Nothing here is message content, channel code, a password or a private key.
 */
import { z } from 'zod';
import { ASSET_CLASSIFICATIONS } from './asset-inventory';
import { CHANNEL_CHANGE_WHO_KINDS } from './channel-changes';
import { CONNECTION_SETTING_WORDS } from './connection-security';

/** Any UUID-shaped id, as the tools' schemas take them. */
const Id = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i, 'must be a UUID');
const IsoTime = z.iso.datetime();
const Count = z.number().int().nonnegative();
const Name = z.string().max(255);
/**
 * The id of an object of the map: `channel:<row id>`, `place:<row id>` or `group:<the group's
 * id on the engine>`.
 */
const ObjectId = z.string().min(1).max(300);

// ---------------------------------------------------------------------------------------
// Layers, limits, fixed words
// ---------------------------------------------------------------------------------------

/**
 * The layers, in the order of the design's table: the six of M34, then Backups (M35 F1,
 * openspec/changes/topology-backups).
 */
export const TOPOLOGY_LAYERS = [
  'encryption',
  'patient_data',
  'certificates',
  'findings',
  'changes',
  'people',
  'backups',
] as const;
export type TopologyLayer = (typeof TOPOLOGY_LAYERS)[number];

export const TOPOLOGY_LIMITS = {
  /** Channels and connections of one answer for people: the caps of the flow map. */
  maxChannels: 10_000,
  maxConnections: 50_000,
  /** The tool's own, smaller caps: one answer must stay under the agent result limit. */
  toolMaxChannels: 300,
  toolMaxConnections: 600,
  /** Steps from the start object. */
  defaultDepth: 1,
  maxDepth: 6,
  /** The days the layers Changes and People and agents look back. */
  changeDays: 30,
  /** Saves and address changes read for those two layers; more is said in `cut`. */
  maxChangeRows: 5_000,
  /** Rows one list of the summary names; its `count` is never cut. */
  maxSummaryRows: 500,
  /** Findings, certificates and people one object lists; its counts are never cut. */
  maxPerObject: 20,
  /** A layer's facts are stale when they are older than this many passes. */
  stalePasses: 2,
} as const;

/** `not_applicable`: nothing goes over a network (a route inside the engine, a local folder). */
export const TOPOLOGY_ENCRYPTION_STATES = [
  'encrypted',
  'not_encrypted',
  'not_known',
  'not_applicable',
] as const;
export type TopologyEncryptionState = (typeof TOPOLOGY_ENCRYPTION_STATES)[number];

/** What the state rests on. `probe`: the last handshake test. `setting`: the stored setting. */
export const TOPOLOGY_ENCRYPTION_RESTS_ON = ['probe', 'setting', 'nothing'] as const;
export type TopologyEncryptionRestsOn = (typeof TOPOLOGY_ENCRYPTION_RESTS_ON)[number];

/**
 * What the last handshake test of a connection said:
 *   encrypted, not_encrypted  it answered: a TLS session, or plain text;
 *   no_answer                 it ran and is no result (refused, timed out, ended in an alert);
 *   none                      no test is stored.
 */
export const TOPOLOGY_PROBE_WORDS = ['encrypted', 'not_encrypted', 'no_answer', 'none'] as const;
export type TopologyProbeWord = (typeof TOPOLOGY_PROBE_WORDS)[number];

/** Whether the system trust store counts beside the listed certificates. */
export const TOPOLOGY_SYSTEM_TRUST = ['counts', 'does_not_count', 'not_known'] as const;
export type TopologySystemTrust = (typeof TOPOLOGY_SYSTEM_TRUST)[number];

/**
 * How Fivo knows a connection:
 *   connector       one connector of a channel and what stands at its other side;
 *   channel_writer  a Channel Writer whose stored target is a channel of the engine;
 *   folder, port    two connectors of the engine that use the same folder or port;
 *   engine_address  a sender whose address is another engine's, where a listener has its port.
 */
export const TOPOLOGY_CONNECTION_RULES = [
  'connector',
  'channel_writer',
  'folder',
  'port',
  'engine_address',
] as const;
export type TopologyConnectionRule = (typeof TOPOLOGY_CONNECTION_RULES)[number];

/** The two ends of a connection. */
export const TOPOLOGY_END_SIDES = ['sender', 'receiver'] as const;
export type TopologyEndSide = (typeof TOPOLOGY_END_SIDES)[number];

/** `likely`: the settings of both ends point at the same place; no message was seen. */
export const TOPOLOGY_CERTAINTIES = ['certain', 'likely'] as const;

export const TOPOLOGY_PLACE_KINDS = ['network', 'database', 'file', 'javascript', 'other'] as const;
export type TopologyPlaceKind = (typeof TOPOLOGY_PLACE_KINDS)[number];

/** Why Fivo cannot say where a connection ends. */
export const TOPOLOGY_UNRESOLVED_REASONS = [
  'no_target',
  'target_not_listed',
  'variable_target',
  'variable_address',
] as const;
export type TopologyUnresolvedReason = (typeof TOPOLOGY_UNRESOLVED_REASONS)[number];

/** Said once wherever a channel is marked `linksMayBeIncomplete`. */
export const TOPOLOGY_CODE_ROUTING_NOTE =
  'The map is built from stored connector settings only. A channel with a JavaScript ' +
  'connector or step may send to channels or systems the map does not show: its links may ' +
  'be incomplete.';

/** Said once wherever a connection is `likely`. */
export const TOPOLOGY_LIKELY_NOTE =
  'Likely: the settings of both ends point at the same folder, port or address, but Fivo ' +
  'has not seen a message go from one to the other.';

// ---------------------------------------------------------------------------------------
// The facts of the layers
// ---------------------------------------------------------------------------------------

/**
 * A certificate by its stored facts: never a private key. Three forms:
 *   stored            `certificateId` is a certificate of the engine's store;
 *   handshake only    no `certificateId`, a `fingerprintSha256`: the handshake test showed it;
 *   not found         no `certificateId`, no fingerprint, an `alias`: the connector's settings
 *                     name the alias and no stored certificate of the engine has it
 *                     (`topologyCertificateNotFound`).
 */
export const TopologyCertificateSchema = z.strictObject({
  /** The stored certificate; null: only the handshake showed it, or it was not found. */
  certificateId: Id.nullable(),
  alias: Name.nullable(),
  fingerprintSha256: z
    .string()
    .regex(/^[0-9a-f]{64}$/)
    .nullable(),
  notAfter: IsoTime.nullable(),
  /** Whole days until `notAfter` at the time of the answer; negative: it has ended. */
  daysLeft: z.number().int().nullable(),
});
export type TopologyCertificate = z.infer<typeof TopologyCertificateSchema>;

/** What an end presents or trusts. `none`: Fivo knows that there is none. */
export const TopologyCertificateSetSchema = z.discriminatedUnion('state', [
  z.strictObject({ state: z.literal('not_known') }),
  z.strictObject({ state: z.literal('none') }),
  z.strictObject({
    state: z.literal('known'),
    certificates: z.array(TopologyCertificateSchema).min(1).max(TOPOLOGY_LIMITS.maxPerObject),
    count: Count,
  }),
]);
export type TopologyCertificateSet = z.infer<typeof TopologyCertificateSetSchema>;

/**
 * What an end trusts. `none`: Fivo knows that it trusts no certificate (its settings do not
 * encrypt, or they list none and the system trust store does not count). `known` may list no
 * certificate when the system trust store counts.
 */
export const TopologyTrustSetSchema = z.discriminatedUnion('state', [
  z.strictObject({ state: z.literal('not_known') }),
  z.strictObject({ state: z.literal('none') }),
  z.strictObject({
    state: z.literal('known'),
    certificates: z.array(TopologyCertificateSchema).max(TOPOLOGY_LIMITS.maxPerObject),
    /** Certificates the list names, before it was cut to TOPOLOGY_LIMITS.maxPerObject. */
    count: Count,
    /** True: the end trusts more certificates than Fivo stores; `count` is then too low. */
    cut: z.boolean(),
    /** `not_known`: the settings do not say. */
    systemTrust: z.enum(TOPOLOGY_SYSTEM_TRUST),
  }),
]);
export type TopologyTrustSet = z.infer<typeof TopologyTrustSetSchema>;

/** What one end of a connection on an engine does about certificates. */
export const TopologyEndSecuritySchema = z.strictObject({
  presents: TopologyCertificateSetSchema,
  trusts: TopologyTrustSetSchema,
  /** Whether the receiving end asks the sender for a certificate of its own. */
  clientCertificate: z.enum(['asked', 'not_asked', 'not_known']),
});
export type TopologyEndSecurity = z.infer<typeof TopologyEndSecuritySchema>;

/**
 * Layer Encryption, on a connection (D-271: a test that answered wins over a setting, and a
 * setting is never proof). `setting` and `probe` are both given so a reader can show both
 * when they differ.
 */
export const TopologyEncryptionFactSchema = z.strictObject({
  state: z.enum(TOPOLOGY_ENCRYPTION_STATES),
  restsOn: z.enum(TOPOLOGY_ENCRYPTION_RESTS_ON),
  /** When what it rests on was read; null with `nothing`. */
  at: IsoTime.nullable(),
  /**
   * What the stored settings say. `absent`: the gateway sent no security settings for the
   * connector: it needs an update. Never read as "not encrypted" and never as fine.
   */
  setting: z.enum(CONNECTION_SETTING_WORDS),
  /** What the last handshake test said. */
  probe: z.enum(TOPOLOGY_PROBE_WORDS),
  /** True: the test and the settings, or the two ends, say the opposite: show both. */
  differs: z.boolean(),
});
export type TopologyEncryptionFact = z.infer<typeof TopologyEncryptionFactSchema>;

/**
 * Layer Patient data, on a channel and on the connections of that channel.
 *   carries          a person said the channel carries patient data;
 *   does_not_carry   a person said it does not;
 *   not_known        nobody said, or a person said "unknown".
 * `countsAsPatientData` is how the compliance checks count it: true unless `does_not_carry`.
 */
export const TopologyPatientDataFactSchema = z.strictObject({
  state: z.enum(['carries', 'does_not_carry', 'not_known']),
  countsAsPatientData: z.boolean(),
  /** As stored; null: nobody set one. */
  classification: z.enum(ASSET_CLASSIFICATIONS).nullable(),
});
export type TopologyPatientDataFact = z.infer<typeof TopologyPatientDataFactSchema>;

/** Layer Certificates, on a connection: what each end on an engine presents and trusts. */
export const TopologyCertificatesFactSchema = z.strictObject({
  /**
   * Null: nothing can be said of that end (an unknown sender, an end out of reach, a target
   * Fivo cannot resolve). An outside place has what the last handshake test showed of it.
   */
  sender: TopologyEndSecuritySchema.nullable(),
  receiver: TopologyEndSecuritySchema.nullable(),
  /** The fewest days left of a certificate an end presents; null: none known. */
  daysLeft: z.number().int().nullable(),
});
export type TopologyCertificatesFact = z.infer<typeof TopologyCertificatesFactSchema>;

export const TOPOLOGY_FINDING_SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const;

export const TopologyFindingSchema = z.strictObject({
  id: Id,
  /** A fixed id of the compliance checks, for example `tls.plaintext_phi`. */
  checkId: z.string().max(64),
  severity: z.enum(TOPOLOGY_FINDING_SEVERITIES),
  state: z.enum(['open', 'excepted']),
});
export type TopologyFinding = z.infer<typeof TopologyFindingSchema>;

/** Layer Findings, on a channel and on a connection. `not_known`: no compliance pass yet. */
export const TopologyFindingsFactSchema = z.discriminatedUnion('state', [
  z.strictObject({ state: z.literal('not_known') }),
  z.strictObject({
    state: z.literal('known'),
    open: Count,
    excepted: Count,
    /** Of the open ones; null: none open. */
    highestSeverity: z.enum(TOPOLOGY_FINDING_SEVERITIES).nullable(),
    /** Not resolved, highest severity first; at most TOPOLOGY_LIMITS.maxPerObject. */
    findings: z.array(TopologyFindingSchema).max(TOPOLOGY_LIMITS.maxPerObject),
  }),
]);
export type TopologyFindingsFact = z.infer<typeof TopologyFindingsFactSchema>;

/**
 * Layer Changes, on a channel (its saves and the address changes of its connectors) and on a
 * connection (the address changes of its sending connector), in the last
 * TOPOLOGY_LIMITS.changeDays days. `not_known`: Fivo had not begun to record it.
 */
export const TopologyChangesFactSchema = z.strictObject({
  saves: z.discriminatedUnion('state', [
    z.strictObject({ state: z.literal('not_known') }),
    z.strictObject({ state: z.literal('known'), count: Count, lastAt: IsoTime.nullable() }),
  ]),
  addresses: z.discriminatedUnion('state', [
    z.strictObject({ state: z.literal('not_known') }),
    z.strictObject({
      state: z.literal('known'),
      count: Count,
      /** Of them, addresses outside the network the engine had not used in 90 days. */
      newCount: Count,
      lastAt: IsoTime.nullable(),
    }),
  ]),
});
export type TopologyChangesFact = z.infer<typeof TopologyChangesFactSchema>;

/** Someone who saved a channel in the period. A person's name is for people only. */
export const TopologyActorSchema = z.strictObject({
  /** `agent`, `person` (through Fivo), or how the engine names who saved. */
  kind: z.enum(['agent', 'person', ...CHANNEL_CHANGE_WHO_KINDS]),
  /** A Fivo agent or member; null for an account of the engine. */
  id: Id.nullable(),
  /** The engine's own user number; null when Fivo wrote, or none is recorded. */
  engineUserNumber: Count.nullable(),
  name: Name.nullable(),
  saves: Count,
  lastAt: IsoTime,
});
export type TopologyActor = z.infer<typeof TopologyActorSchema>;

/** Layer People and agents, on a channel. `not_known`: the saves were not recorded yet. */
export const TopologyPeopleFactSchema = z.strictObject({
  /** The member who owns the channel; null: nobody is set. */
  owner: z.strictObject({ userId: Id, name: Name.nullable() }).nullable(),
  changedBy: z.discriminatedUnion('state', [
    z.strictObject({ state: z.literal('not_known') }),
    z.strictObject({
      state: z.literal('known'),
      /** Most recent first; at most TOPOLOGY_LIMITS.maxPerObject. */
      actors: z.array(TopologyActorSchema).max(TOPOLOGY_LIMITS.maxPerObject),
      count: Count,
      /** Saves in the period that name no person and no agent. */
      savesWithoutPerson: Count,
    }),
  ]),
});
export type TopologyPeopleFact = z.infer<typeof TopologyPeopleFactSchema>;

/** The four things the layer Backups says of a channel. */
export const TOPOLOGY_BACKUP_STATES = ['current', 'changed', 'none', 'not_known'] as const;
export type TopologyBackupState = (typeof TOPOLOGY_BACKUP_STATES)[number];

/**
 * Layer Backups, on a channel (M35 F1). Fivo holds the revision of the channel as the
 * inventory last read it, and the revision of each stored backup.
 *   `current`    a backup of the channel's present revision is stored;
 *   `changed`    the newest backup is of another revision: the channel changed since;
 *   `none`       no backup of the channel is stored;
 *   `not_known`  Fivo holds no revision of the channel, or none of its newest backup, so it
 *                cannot say. Counted in `layers.backups.notKnown`, never as backed up.
 * Times and revisions only: nothing of a definition.
 */
export const TopologyBackupsFactSchema = z.discriminatedUnion('state', [
  z.strictObject({
    state: z.literal('current'),
    /** When the newest backup of the present revision was made. */
    lastAt: IsoTime,
    revision: Count,
  }),
  z.strictObject({
    state: z.literal('changed'),
    /** When the newest backup was made, and the revision it holds. */
    lastAt: IsoTime,
    revision: Count,
    /** The channel's revision now. */
    channelRevision: Count,
  }),
  z.strictObject({ state: z.literal('none') }),
  z.strictObject({
    state: z.literal('not_known'),
    /** When the newest backup was made; null: none is stored. */
    lastAt: IsoTime.nullable(),
  }),
]);
export type TopologyBackupsFact = z.infer<typeof TopologyBackupsFactSchema>;

/**
 * The switch "changes from the map" of the engine (M35 F1, migration 0170). A test engine
 * has none: changes are allowed. A customer engine is off until an operator-level admin
 * turns it on. Backing up and comparing never depend on it.
 */
export const EngineMapChangesSchema = z.strictObject({
  /** False: an engine classified `test`. True: every other engine. */
  customerEngine: z.boolean(),
  /** True: a person who may change the engine may do so from the map. */
  allowed: z.boolean(),
  /** When the switch was last turned; null: never, or a test engine. */
  changedAt: IsoTime.nullable(),
});
export type EngineMapChanges = z.infer<typeof EngineMapChangesSchema>;

/** PUT /orgs/:orgId/engines/:engineId/map-changes (an operator-level admin). */
export const EngineMapChangesRequestSchema = z.strictObject({ enabled: z.boolean() });
export type EngineMapChangesRequest = z.infer<typeof EngineMapChangesRequestSchema>;
export interface EngineMapChangesResponse {
  mapChanges: EngineMapChanges;
}

// ---------------------------------------------------------------------------------------
// Objects
// ---------------------------------------------------------------------------------------

/** A channel group of the engine. Channels in no group (the Default Group) have none. */
export const TopologyGroupSchema = z.strictObject({
  /** `group:<groupId>`. */
  id: ObjectId,
  /** The group's own id on the engine. */
  groupId: Name,
  /** Null: the engine gave no name. */
  name: Name.nullable(),
  /** Channels of the group on the engine, whatever the answer was cut to. */
  channelCount: Count,
});
export type TopologyGroup = z.infer<typeof TopologyGroupSchema>;

/** A channel of the engine. A layer that was not asked for has no key in `facts`. */
export const TopologyChannelSchema = z.strictObject({
  /** `channel:<channelRowId>`. */
  id: ObjectId,
  channelRowId: Id,
  name: Name,
  enabled: z.boolean().nullable(),
  /** The id of its group object; null: no group. Groups are stored facts of the inventory. */
  group: ObjectId.nullable(),
  /** The last state the gateway reported; null: none yet. */
  state: z.string().max(64).nullable(),
  /** True: routes may be in code, so the connections listed may not be all (see the note). */
  linksMayBeIncomplete: z.boolean(),
  /** Steps from the start object; null without one. */
  depth: Count.nullable(),
  /** Its connections on the engine, whatever the answer was cut to. */
  connectionCount: Count,
  facts: z.strictObject({
    patientData: TopologyPatientDataFactSchema.optional(),
    findings: TopologyFindingsFactSchema.optional(),
    changes: TopologyChangesFactSchema.optional(),
    people: TopologyPeopleFactSchema.optional(),
    backups: TopologyBackupsFactSchema.optional(),
  }),
});
export type TopologyChannel = z.infer<typeof TopologyChannelSchema>;

/** A place outside the engines Fivo reads: a partner's system, a database, a folder. */
export const TopologyPlaceSchema = z.strictObject({
  /** `place:<row id>`: never made from the address. */
  id: ObjectId,
  kind: z.enum(TOPOLOGY_PLACE_KINDS),
  scheme: z.string().max(32).nullable(),
  /** Null: no address is stored, or the reader is not shown it (see `hostShown`). */
  host: Name.nullable(),
  port: z.number().int().min(0).max(65535).nullable(),
  /** False: an address is stored and this reader is not shown it. */
  hostShown: z.boolean(),
  /** Fivo reads nothing on the other side. Always this word, so no reader guesses. */
  visibility: z.literal('not_visible_to_fivo'),
  depth: Count.nullable(),
  connectionCount: Count,
});
export type TopologyPlace = z.infer<typeof TopologyPlaceSchema>;

const ConnectorOfEnd = {
  /** Null: the connector of this end is not stored. */
  connectorId: Id.nullable(),
  /** The connector's number in the channel (0 is the source). */
  metaDataId: Count.nullable(),
  connectorName: Name.nullable(),
  connectorEnabled: z.boolean().nullable(),
};

/**
 * One end of a connection.
 *   channel         a channel of this engine (`object` is in `channels` unless cut);
 *   other_engine    a channel of another engine the caller reads;
 *   place           an outside place (`object` is in `places`): not visible to Fivo;
 *   unknown_sender  a listener that no sender Fivo knows points at;
 *   out_of_reach    an end the caller cannot read: nothing else is said about it;
 *   unresolved      Fivo cannot say where it ends (`target`: the variable as stored, never
 *                   resolved; null otherwise).
 */
export const TopologyEndSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('channel'), object: ObjectId, ...ConnectorOfEnd }),
  z.strictObject({
    kind: z.literal('other_engine'),
    engineId: Id,
    engineName: Name,
    channelRowId: Id,
    channelName: Name,
    ...ConnectorOfEnd,
  }),
  z.strictObject({ kind: z.literal('place'), object: ObjectId }),
  z.strictObject({ kind: z.literal('unknown_sender') }),
  z.strictObject({ kind: z.literal('out_of_reach') }),
  z.strictObject({
    kind: z.literal('unresolved'),
    reason: z.enum(TOPOLOGY_UNRESOLVED_REASONS),
    target: Name.nullable(),
  }),
]);
export type TopologyEnd = z.infer<typeof TopologyEndSchema>;

/** A sender and a receiver. A layer that was not asked for has no key in `facts`. */
export const TopologyConnectionSchema = z.strictObject({
  /** Stable while the connectors are: made from their row ids. */
  id: z.string().min(1).max(120),
  from: TopologyEndSchema,
  to: TopologyEndSchema,
  rule: z.enum(TOPOLOGY_CONNECTION_RULES),
  certainty: z.enum(TOPOLOGY_CERTAINTIES),
  /** The transport of the connector the connection was read from. */
  transport: Name.nullable(),
  /**
   * False: switched off, which is: no end Fivo knows on the engines the caller reads is on
   * (its channel or its connector is off). One end on: not switched off, and it counts.
   * Null: not known. It stays on the map either way.
   */
  active: z.boolean().nullable(),
  /**
   * The one end that is switched off while the other end is on or not known; null: none, or
   * both are. Only ends on engines the caller reads: nothing is said of any other end.
   * Absent in an answer of before this field.
   */
  offEnd: z.enum(TOPOLOGY_END_SIDES).nullable().optional(),
  /**
   * The ends that are not switched off whose own test or setting says "not encrypted", on a
   * channel that counts as carrying patient data: the ends the compliance check
   * `tls.plaintext_phi` opens a finding on. Given with the layers Encryption and Patient
   * data only. Absent in an answer of before this field.
   */
  plainPatientDataEnds: z.array(z.enum(TOPOLOGY_END_SIDES)).max(2).optional(),
  facts: z.strictObject({
    encryption: TopologyEncryptionFactSchema.optional(),
    patientData: TopologyPatientDataFactSchema.optional(),
    certificates: TopologyCertificatesFactSchema.optional(),
    findings: TopologyFindingsFactSchema.optional(),
    changes: TopologyChangesFactSchema.optional(),
  }),
});
export type TopologyConnection = z.infer<typeof TopologyConnectionSchema>;

// ---------------------------------------------------------------------------------------
// The answer
// ---------------------------------------------------------------------------------------

/**
 * What a layer's facts are read from. Each has its own rhythm, so each is held against its
 * own interval:
 *   settings          the stored settings of the channels and connectors (the inventory pass);
 *   connection_test   the handshake test of a connection (TLS_PROBE_INTERVAL_MS);
 *   certificate_list  the certificates of the engine (CERTIFICATES_INTERVAL_MS).
 */
export const TOPOLOGY_SOURCES = ['settings', 'connection_test', 'certificate_list'] as const;
export type TopologySource = (typeof TOPOLOGY_SOURCES)[number];

/** The time of one source of a layer. */
export const TopologySourceTimeSchema = z.strictObject({
  source: z.enum(TOPOLOGY_SOURCES),
  /** When it was last read; null: never. */
  asOf: IsoTime.nullable(),
  /** The seconds between two readings of this source; null: not known. */
  passSeconds: Count.nullable(),
  /**
   * True: older than TOPOLOGY_LIMITS.stalePasses of its own readings. `settings` never read
   * is stale. A test or a certificate list that never ran is not: `asOf` null says it, and
   * the facts that would rest on it say not known.
   */
  stale: z.boolean(),
});
export type TopologySourceTime = z.infer<typeof TopologySourceTimeSchema>;

/** The time of one layer's facts and how much of it Fivo does not know. */
export const TopologyLayerInfoSchema = z.strictObject({
  /** When the layer's first source (`settings` when `sources` is given) was last read; null: never. */
  asOf: IsoTime.nullable(),
  /** The seconds between two passes that read it; null: not known. */
  passSeconds: Count.nullable(),
  /**
   * True: older than TOPOLOGY_LIMITS.stalePasses passes, or never read. With `sources`: one
   * of them is stale, each held against its own interval.
   */
  stale: z.boolean(),
  /**
   * Given when the layer rests on more than one source (encryption, certificates): the
   * time of each, the settings first.
   */
  sources: z.array(TopologySourceTimeSchema).min(1).max(TOPOLOGY_SOURCES.length).optional(),
  /** Facts of this layer that say `not_known`, over the whole engine, whatever was cut. */
  notKnown: Count,
});
export type TopologyLayerInfo = z.infer<typeof TopologyLayerInfoSchema>;

/** A connection named so that nobody has to look it up. */
export const TopologySummaryConnectionSchema = z.strictObject({
  connectionId: z.string().min(1).max(120),
  channelRowId: Id,
  channelName: Name,
  metaDataId: Count.nullable(),
  connectorName: Name.nullable(),
});
export type TopologySummaryConnection = z.infer<typeof TopologySummaryConnectionSchema>;

const SummaryConnections = z.strictObject({
  count: Count,
  /** At most TOPOLOGY_LIMITS.maxSummaryRows, by channel name; `count` is never cut. */
  connections: z.array(TopologySummaryConnectionSchema).max(TOPOLOGY_LIMITS.maxSummaryRows),
});

/**
 * Over the whole engine as the caller reads it, whatever the answer was cut to. The two lists
 * and the Encryption layer's `notKnown` leave out a connection that is switched off (`active`
 * false: no end Fivo knows on the engines the caller reads is on); `switchedOff` gives their
 * numbers apart. A connection with one end on counts, as the compliance checks count that
 * end, and one whose `active` is not known stays in.
 */
export const TopologySummarySchema = z.strictObject({
  channels: Count,
  connections: Count,
  places: Count,
  /** Connections that count as carrying patient data and are known to have no encryption. */
  patientDataNotEncrypted: SummaryConnections,
  /** Connections that count as carrying patient data whose encryption is not known. */
  patientDataEncryptionNotKnown: SummaryConnections,
  /** Switched-off connections the two lists and the Encryption layer's count leave out. */
  switchedOff: z.strictObject({
    patientDataNotEncrypted: Count,
    patientDataEncryptionNotKnown: Count,
    /** With or without patient data: left out of `layers.encryption.notKnown`. */
    encryptionNotKnown: Count,
  }),
  /** Channels whose links may be incomplete (routes in code, or a target held in a variable). */
  linksMayBeIncomplete: z.strictObject({
    count: Count,
    channels: z
      .array(z.strictObject({ channelRowId: Id, channelName: Name }))
      .max(TOPOLOGY_LIMITS.maxSummaryRows),
  }),
});
export type TopologySummary = z.infer<typeof TopologySummarySchema>;

/** Why the lists are not the whole engine. */
export const TOPOLOGY_CUT_REASONS = [
  /** More channels or connections than the cap of the answer. */
  'channel_cap',
  'connection_cap',
  /** Objects further from the start object than `depth`. */
  'depth',
  /** A cap of the readers the map joins (channel links, changes) was reached. */
  'source_cap',
  /** The tool left objects out to stay under the size of one agent answer. */
  'answer_size',
] as const;
export type TopologyCutReason = (typeof TOPOLOGY_CUT_REASONS)[number];

export const TopologyCutSchema = z.strictObject({
  /** Empty: `channels`, `connections` and `places` are the whole engine. */
  reasons: z.array(z.enum(TOPOLOGY_CUT_REASONS)).max(TOPOLOGY_CUT_REASONS.length),
  /** Left out of each list. */
  channels: Count,
  connections: Count,
  places: Count,
});
export type TopologyCut = z.infer<typeof TopologyCutSchema>;

export const TopologyMapSchema = z.strictObject({
  engine: z.strictObject({ id: Id, name: Name }),
  /** The engine's switch "changes from the map", whatever layers were asked for. */
  mapChanges: EngineMapChangesSchema,
  /** When the inventory was last stored; null: none yet, and every list is empty. */
  asOf: IsoTime.nullable(),
  /** True: `asOf` is older than TOPOLOGY_LIMITS.stalePasses inventory passes, or null. */
  stale: z.boolean(),
  /** The object the answer starts from and how far it goes; null: the whole engine. */
  start: z.strictObject({ object: ObjectId, depth: Count }).nullable(),
  /** One entry per layer asked for. */
  layers: z.strictObject({
    encryption: TopologyLayerInfoSchema.optional(),
    patient_data: TopologyLayerInfoSchema.optional(),
    certificates: TopologyLayerInfoSchema.optional(),
    findings: TopologyLayerInfoSchema.optional(),
    changes: TopologyLayerInfoSchema.optional(),
    people: TopologyLayerInfoSchema.optional(),
    backups: TopologyLayerInfoSchema.optional(),
  }),
  groups: z.array(TopologyGroupSchema),
  channels: z.array(TopologyChannelSchema),
  places: z.array(TopologyPlaceSchema),
  connections: z.array(TopologyConnectionSchema),
  summary: TopologySummarySchema,
  cut: TopologyCutSchema,
});
export type TopologyMap = z.infer<typeof TopologyMapSchema>;

/** What both readers may ask: GET /orgs/:orgId/topology/engines/:engineId. */
export const TopologyMapQuerySchema = z.strictObject({
  /** An object id of the map (`channel:…`, `group:…`, `place:…`); none: the whole engine. */
  start: ObjectId.optional(),
  depth: z.coerce.number().int().min(0).max(TOPOLOGY_LIMITS.maxDepth).optional(),
  /** Layer names with commas between; none: all of them. */
  layers: z
    .string()
    .max(120)
    .regex(/^[a-z_]+(,[a-z_]+)*$/)
    .optional(),
});
export type TopologyMapQuery = z.infer<typeof TopologyMapQuerySchema>;

export const TopologyMapParamsSchema = z.strictObject({ orgId: Id, engineId: Id });

export const TopologyMapResponseSchema = z.strictObject({
  serverTime: IsoTime,
  /** TOPOLOGY_CODE_ROUTING_NOTE and TOPOLOGY_LIKELY_NOTE. */
  note: z.string(),
  likelyNote: z.string(),
  map: TopologyMapSchema,
});
export type TopologyMapResponse = z.infer<typeof TopologyMapResponseSchema>;

/** The layers of a `layers` query text; null: a name is not a layer. None given: all of them. */
export function topologyLayersOf(text: string | undefined): TopologyLayer[] | null {
  if (text === undefined) return [...TOPOLOGY_LAYERS];
  const asked = text.split(',');
  if (asked.some((name) => !(TOPOLOGY_LAYERS as readonly string[]).includes(name))) return null;
  return TOPOLOGY_LAYERS.filter((layer) => asked.includes(layer));
}

/**
 * The connections of an answer that count as carrying patient data and have no encryption,
 * and those whose encryption is not known: the one rule of the summary, for the page too.
 * `whenOn`: what it would be were the connection not switched off.
 *
 * Not encrypted is decided end by end (`plainPatientDataEnds`), as the compliance check
 * `tls.plaintext_phi` decides it, so the map's number and the findings cannot disagree: an
 * end that is on, says "not encrypted" and is on a channel that counts as patient data. An
 * answer without that field is decided by the connection's own state.
 */
export function topologyPatientDataExposure(
  connection: Pick<TopologyConnection, 'facts'> & {
    active?: boolean | null;
    plainPatientDataEnds?: readonly TopologyEndSide[] | undefined;
  },
  whenOn = false,
): 'not_encrypted' | 'not_known' | 'none' {
  const { encryption, patientData } = connection.facts;
  if (encryption === undefined || patientData === undefined) return 'none';
  // Switched off (no known end is on): in neither list, as the compliance checks leave it out.
  if (connection.active === false && !whenOn) return 'none';
  const plain = connection.plainPatientDataEnds;
  if (plain === undefined) {
    if (!patientData.countsAsPatientData) return 'none';
    if (encryption.state === 'not_encrypted') return 'not_encrypted';
  } else if (plain.length > 0) {
    return 'not_encrypted';
  }
  if (!patientData.countsAsPatientData) return 'none';
  return encryption.state === 'not_known' ? 'not_known' : 'none';
}

/**
 * What a switched-off end means, in plain words; null: no end is off alone. The one text of
 * the panel, the list and the tool's readers.
 */
export function topologyOffEndWords(
  connection: Pick<TopologyConnection, 'facts'> & {
    offEnd?: TopologyEndSide | null | undefined;
    plainPatientDataEnds?: readonly TopologyEndSide[] | undefined;
  },
): string | null {
  const off = connection.offEnd ?? null;
  if (off === null) return null;
  const on = off === 'receiver' ? 'sender' : 'receiver';
  const verb = on === 'sender' ? 'would send' : 'would receive';
  const state = connection.facts.encryption?.state;
  const what =
    (connection.plainPatientDataEnds ?? []).includes(on) || state === 'not_encrypted'
      ? `${verb} without encryption`
      : state === 'encrypted'
        ? `${verb} with encryption`
        : state === 'not_known'
          ? `is still counted: Fivo does not know whether it is encrypted`
          : 'is still counted';
  return `The ${off} is switched off. The ${on} is on and ${what}.`;
}

/** True: the settings name this alias and no stored certificate of the engine has it. */
export function topologyCertificateNotFound(certificate: TopologyCertificate): boolean {
  return (
    certificate.certificateId === null &&
    certificate.fingerprintSha256 === null &&
    certificate.alias !== null
  );
}
