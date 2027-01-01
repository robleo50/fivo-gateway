/**
 * M14 CC8 (openspec/changes/m14-inventory-map-evidence-pack/design.md, "CC8 evidence pack
 * (migration 0068)"): the evidence pack as a document, and the shapes of its routes.
 *
 * A pack is one JSON document for one organization and one period, built from stored rows
 * and never changed. Its hash is the SHA-256 (hex) of its RFC 8785 canonical text in UTF-8
 * (`canonicalJson`); the statement, the format version, the period and the organization
 * are inside the hashed document. Every number in it is an integer.
 *
 * A pack never says a fact is empty when its creator could not read it: such a fact
 * carries a fixed code (`not_readable_by_creator`), and a period before Fivo collected
 * anything reads `not_collected`, not "nothing happened".
 */
import { z } from 'zod';
import { ADDRESS_CHANGE_KINDS } from './address-changes';
import { NO_CERTIFICATE_PASS, certificateStoreReasons } from './certificate-store-words';
import { CHANNEL_CHANGE_WHO_KINDS, CHANNEL_CHANGE_WHO_TEXT_MAX } from './channel-changes';
import { COMPLIANCE_RULE_STATUSES } from './compliance-rules';
import {
  ASSET_CLASSIFICATIONS,
  ASSET_CRITICALITIES,
  FLOW_EDGE_KINDS,
  FLOW_ENDPOINT_KINDS,
  FLOW_NODE_KINDS,
} from './asset-inventory';
import { LINKS_MARK_NOTE, SCRIPTS_NOT_READ_YET, linksMarkCount } from './code-uses';
import { SAVED_MAPS_RELEASED } from './saved-maps-release';
import { TOPOLOGY_END_SIDES, TOPOLOGY_LAYERS } from './topology';
import type { TopologyLayer } from './topology';

const Uuid = z.uuid();
const Id = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i, 'must be a UUID');
const Time = z.iso.datetime();
const Day = z.iso.date();
const Count = z.number().int().nonnegative();
const Sha256 = z.string().regex(/^[0-9a-f]{64}$/);
// Caps count UTF-16 units, columns count characters: a varchar(1024) of emoji is 2048 units,
// a varchar(1000) 2000, and a varchar(64) 128. Text without a column cap is clipped by the
// builder to 1000 characters.
const Name = z.string().max(2048);
const Code = z.string().max(128);
const FLOW_ID_MAX = 1500;

export const EVIDENCE_PACK_TYPE = 'fivo.evidence_pack.v1';
/**
 * The version a pack built now has. 2 (M25 K2): the findings section holds `checkRules`,
 * the rules of each listed check as they stood when the pack was built. A stored pack of
 * version 1 has no such list and is read by its own version: nothing is added to it in
 * parsing, so its hash, its PDF and its CSV stay what they were. 3 (M33): one more section,
 * `channelChanges`, the saves of channels in the pack's period. A stored pack of version 1
 * or 2 has no such section and is read by its own version in the same way. 4 (M32 R1g, D-266):
 * one more section, `addressChanges`, the recorded changes of the addresses channels send to
 * in the pack's period. A stored pack of version 1, 2 or 3 has no such section and is read by
 * its own version in the same way. 5 (M35 F5): one more section, `topologyMap`, the Topology map
 * of each engine as of creation. A stored pack of version 1 to 4 has no such section and is
 * read by its own version in the same way. 6 (M35 step 5): the section `topologyMap` names the
 * saved maps of the period too. A pack is made in it once the saved maps are released
 * (SAVED_MAPS_RELEASED); a stored one is read whatever the switch says.
 */
export const EVIDENCE_PACK_FORMAT_VERSION: 5 | 6 = SAVED_MAPS_RELEASED ? 6 : 5;
/** Every version this build reads. */
export const EVIDENCE_PACK_FORMAT_VERSIONS = [1, 2, 3, 4, 5, 6] as const;

/** Said once in a pack of format version 6, beside the saved maps of its period. */
export const EVIDENCE_SAVED_MAPS_NOTE =
  'Of the period: once a day, before midnight, Fivo saves which map an engine has whose settings ' +
  'it read that day: a map of its own, or the day of the last map when nothing in it differs. So a ' +
  'day with a saved map is a day on which Fivo read the engine. It says when, and nothing of the ' +
  'hours before or after that reading. Two SHA-256 values are given: of the map, and of the record ' +
  'of the day. This pack checked both for every day with a saved map.';

/** The statement every pack carries, inside the hashed document and in every export. */
export const EVIDENCE_STATEMENT_VERSION = 1;
export const EVIDENCE_STATEMENT =
  "This pack is evidence that Fivo gathered from stored facts for the organization's own " +
  'compliance program. It is not a certification and it does not state that the ' +
  'organization or any system meets HIPAA or any other rule.';

/** What a person signs. Versioned: the sign-off row stores the version the person saw. */
export const EVIDENCE_SIGNOFF_STATEMENT_VERSION = 1;
export const EVIDENCE_SIGNOFF_STATEMENT =
  'I have reviewed this evidence pack and I sign off the document with the SHA-256 shown ' +
  'here. My sign-off records that I reviewed it; it is not a certification and does not ' +
  'state that the organization meets any rule.';

/** Said wherever a stored pack is shown without its free text (the tool). */
export const EVIDENCE_HASH_NOTE_STORED =
  'The hash is the stored one. It covers the full document, including the names and the ' +
  'free text this answer leaves out.';
export const EVIDENCE_HASH_NOTE_DRAFT =
  'This is a draft built for an agent and not stored. Its hash covers the draft as built, ' +
  'without names and free text, so it differs from the hash of a pack a person stores.';

/** Changing the bytes a renderer writes for the same pack needs a new version. */
export const EVIDENCE_PDF_RENDERER_VERSION = 1;
/**
 * M35 F5: the renderer of a pack that holds the section Topology (format version 5 and
 * later): it draws the map. A pack without that section is still written by renderer 1,
 * byte for byte as before, so an export made earlier and one made now are the same file.
 */
export const EVIDENCE_PDF_RENDERER_VERSION_WITH_MAP = 2;
/** The PDF renderer version of one document. */
export const evidencePdfRendererVersionOf = (content: {
  sections: Record<string, unknown>;
}): number =>
  'topologyMap' in content.sections
    ? EVIDENCE_PDF_RENDERER_VERSION_WITH_MAP
    : EVIDENCE_PDF_RENDERER_VERSION;
export const EVIDENCE_CSV_RENDERER_VERSION = 1;

export const EVIDENCE_PACK_LIMITS = {
  /** Days of a period, counting both ends. */
  periodDaysMax: 366,
  engines: 500,
  channels: 5000,
  flowEndpoints: 10_000,
  flowEdges: 20_000,
  flowExits: 2000,
  flowCodeRouting: 5000,
  probes: 5000,
  unprobed: 5000,
  certificates: 2000,
  accessCounts: 2000,
  findings: 2000,
  exceptions: 1000,
  watchRuns: 1000,
  checkpoints: 500,
  /** Saves a pack lists, newest first. Its counts are of every save of the period. */
  channelChanges: 5000,
  /** Address changes a pack lists, newest first. Its counts are of every change of the period. */
  addressChanges: 5000,
  /** M35 F5: the objects of the Topology section, over all engines of the pack. */
  topologyGroups: 5000,
  topologyChannels: 5000,
  topologyPlaces: 10_000,
  topologyConnections: 20_000,
  /** M35 step 5: a row for each engine and day of the period, over all engines of the pack. */
  topologySavedMapDays: 10_000,
  /** UTF-8 bytes of the canonical text; a larger pack is refused (`pack_too_large`). */
  contentBytesMax: 16 * 1024 * 1024,
  /** Packs one list page holds. */
  pageSize: 50,
  /** A certificate counts as expiring within this many days of creation. */
  expiringDays: 30,
} as const;

/** The HIPAA section each part of the pack is evidence for. */
export const EVIDENCE_SECTIONS = {
  inventory: { title: 'Inventory', hipaa: ['164.310(d)(1)', '164.306'] },
  flowMap: { title: 'PHI flow map', hipaa: ['164.310(d)(1)', '164.306'] },
  encryption: { title: 'Encryption', hipaa: ['164.312(e)'] },
  certificates: { title: 'Certificates', hipaa: ['164.312(e)'] },
  accessAudit: { title: 'Access audit', hipaa: ['164.312(b)'] },
  findings: { title: 'Findings and exceptions', hipaa: ['164.308(a)(1)(ii)(D)'] },
  retention: { title: 'Retention', hipaa: ['164.316(b)(2)'] },
  /** M33: in a pack of format version 3 or later only. */
  channelChanges: { title: 'Channel changes', hipaa: ['164.312(b)'] },
  /**
   * M32 R1g: in a pack of format version 4 or later only. The record of a change of a
   * channel's configuration, as `channelChanges` is: 164.312(b) and nothing more.
   */
  addressChanges: { title: 'Address changes', hipaa: ['164.312(b)'] },
  /**
   * M35 F5: in a pack of format version 5 or later only. The Topology map: where the data
   * goes and how each connection is protected, as the flow map and the encryption section are.
   */
  topologyMap: { title: 'Topology', hipaa: ['164.310(d)(1)', '164.312(e)'] },
} as const;
/**
 * Every section a pack can hold, in the order they are shown. `channelChanges` is in a pack
 * of format version 3 or later only, `addressChanges` of 4 or later and `topologyMap` of 5 or
 * later: read a document's own
 * sections with
 * `evidenceSectionNamesOf`, never with this list.
 */
export const EVIDENCE_SECTION_NAMES = [
  'inventory',
  'flowMap',
  'encryption',
  'certificates',
  'accessAudit',
  'findings',
  'retention',
  'channelChanges',
  'addressChanges',
  'topologyMap',
] as const;
export type EvidenceSectionName = (typeof EVIDENCE_SECTION_NAMES)[number];

/**
 * What a section's facts are true of: the moment the pack was built, the period, or both
 * (each list then says which in `basisNote`).
 */
export const EVIDENCE_BASES = ['as_of_creation', 'of_period', 'mixed'] as const;

/** Why a fact has no value. `ok`: it has one. */
export const EVIDENCE_FACT_CODES = [
  'ok',
  'none_recorded',
  'not_readable_by_creator',
  'not_collected',
] as const;
export type EvidenceFactCode = (typeof EVIDENCE_FACT_CODES)[number];

/** What stands in for a free text. `none`: nobody wrote one. */
export const EVIDENCE_TEXT_CODES = [
  'ok',
  'none',
  'withheld_secret_filter',
  'omitted_for_agent',
] as const;

/** The paths of an approver's pack that carry `not_readable_by_creator`. */
export const EVIDENCE_APPROVER_UNREADABLE = [
  'retention.oldestAuditEvent',
  'retention.lastRetentionRun',
] as const;
/** The same for an agent's draft. */
export const EVIDENCE_AGENT_UNREADABLE = [
  'retention.checkpoints',
  'retention.signingKeys',
] as const;
/** What a tool answer never carries; said in every answer. */
export const EVIDENCE_AGENT_OMITTED = [
  'builtBy.name',
  'inventory.engines[].owner.name',
  'inventory.channels[].owner.name',
  'accessAudit.counts[].displayName',
  'findings.findings[].remediationOwner.name',
  'findings.findings[].compensatingControl.text',
  'findings.exceptions[].acceptedBy.name',
  'findings.exceptions[].revokedBy.name',
  'findings.exceptions[].reason.text',
  'channelChanges.changes[].who',
  'addressChanges.changes[].who',
] as const;

/**
 * M32 R1g: the one fixed sentence of the section Address changes. It says what the record
 * cannot show, so nobody reads more into it than Fivo knows.
 */
export const EVIDENCE_ADDRESS_CHANGES_NOTE =
  'This section lists the recorded changes of the addresses channels send to: a host and a ' +
  'port, never a path, a query, a user name or a password. Fivo reads the settings of ' +
  'channels and not network traffic. What an engine had when recording began is not a ' +
  'change. An address changed and changed back between two readings is not seen.';

// ---------------------------------------------------------------------------------------
// M35 F5: the section Topology
// ---------------------------------------------------------------------------------------

/**
 * Layers of the map a pack does not repeat in its section Topology. Findings and changes are
 * sections of their own, for the period; People and agents names people, and a pack names a
 * person only where the creator may read the name.
 */
export const EVIDENCE_TOPOLOGY_LAYERS_ELSEWHERE = ['findings', 'changes', 'people'] as const;
export type EvidenceTopologyLayer = Exclude<
  TopologyLayer,
  (typeof EVIDENCE_TOPOLOGY_LAYERS_ELSEWHERE)[number]
>;
/**
 * The layers the section holds, read from TOPOLOGY_LAYERS: a layer the map gains later is one
 * more row of the section, never a new format version.
 */
export const evidenceTopologyLayers = (): EvidenceTopologyLayer[] =>
  TOPOLOGY_LAYERS.filter(
    (layer): layer is EvidenceTopologyLayer =>
      !(EVIDENCE_TOPOLOGY_LAYERS_ELSEWHERE as readonly string[]).includes(layer),
  );
/** The words for a layer on a page. A layer without an entry is shown by its own name. */
export const EVIDENCE_TOPOLOGY_LAYER_TITLES: Record<string, string> = {
  encryption: 'Encryption',
  patient_data: 'Patient data',
  certificates: 'Certificates',
  backups: 'Backups',
};
/**
 * Layers of the approved design that this version of Fivo does not collect yet. A pack names
 * each as not collected, so nobody reads its absence as "nothing to report". The entry goes
 * when the layer is in TOPOLOGY_LAYERS.
 */
export const EVIDENCE_TOPOLOGY_LAYERS_NOT_COLLECTED = ['Storage and pruning'] as const;

/** The one fixed text of the section Topology: what the map is and what it cannot show. */
export const EVIDENCE_TOPOLOGY_NOTE =
  'This section is the Topology map of each engine as Fivo held it when the pack was made: ' +
  'the channels, the connections between them and to outside systems, and what Fivo knows ' +
  'of each. Fivo reads the stored settings of channels, the result of its own connection ' +
  'tests and the certificate list of the engine. It does not read messages or network ' +
  'traffic. "Encrypted by test" means a connection test completed an encrypted (TLS) ' +
  'session. "Encrypted by setting" means the stored settings ask for encryption and no ' +
  'test confirmed it: a setting is not proof. "Not known" means Fivo cannot say; it is ' +
  'counted apart and never counts as encrypted. A connection that is switched off is not ' +
  'in the two patient data counts; its numbers are given apart. The two patient data ' +
  'counts hold connections only: what a script of a channel does by itself is not in them, ' +
  `and it is counted nowhere. ${SCRIPTS_NOT_READ_YET} The mark of a channel is "links may ` +
  `be incomplete". ${LINKS_MARK_NOTE} Nothing here ` +
  'states that a connection or an engine meets any rule.';

/** The note of one pack: the fixed text and the number of marked channels. */
export const evidenceTopologyNote = (
  engines: readonly { channels: number; linksMayBeIncomplete: number }[],
): string => {
  const sum = (pick: (engine: (typeof engines)[number]) => number): number =>
    engines.reduce((n, engine) => n + pick(engine), 0);
  const marked = sum((engine) => engine.linksMayBeIncomplete);
  return `${EVIDENCE_TOPOLOGY_NOTE} Marked: ${linksMarkCount(
    marked,
    sum((engine) => engine.channels),
  )}.`;
};

/**
 * The channels of the flow map marked codeRouting, of how many: beside the list and its total
 * wherever a person reads it, so that a list without rows is never a bare 0.
 */
export const flowCodeRoutingCount = (flowMap: {
  engines: readonly { channelCount: number }[];
  codeRoutingChannels: { total: number };
}): { marked: number; channels: number } => ({
  marked: flowMap.codeRoutingChannels.total,
  channels: flowMap.engines.reduce((n, engine) => n + engine.channelCount, 0),
});

/** The word a cut carries when the pack's own cap, not the map's, left objects out. */
export const EVIDENCE_TOPOLOGY_PACK_CAP = 'pack_cap';

/**
 * What stands for the host of one side of an address change. `ok`: the host is given.
 * `none`: that side holds no fixed host. `omitted_for_agent`: there is one, and the draft
 * built for an agent leaves it out because the agent is not shown it.
 */
export const EVIDENCE_ADDRESS_HOST_CODES = ['ok', 'none', 'omitted_for_agent'] as const;

/**
 * M33: the one fixed sentence of the section Channel changes. The pack lists that a channel
 * was saved and who is recorded, never what the save changed: a definition can hold
 * credentials and names.
 */
export const EVIDENCE_CHANNEL_CHANGES_NOTE =
  'This section lists that a channel was saved, when, and who is recorded for the save. It ' +
  'holds no channel definition, no setting value, no script and no comparison of versions: ' +
  'what changed inside a channel is not in this pack.';

// ---------------------------------------------------------------------------------------
// Pieces
// ---------------------------------------------------------------------------------------

const FactCode = z.enum(EVIDENCE_FACT_CODES);
/** A time, or the code that says why there is none. */
const TimeFact = z.strictObject({ code: FactCode, at: Time.nullable() });
/** An audit event's time, action and outcome, or the code that says why there is none. */
const EventFact = z.strictObject({
  code: FactCode,
  at: Time.nullable(),
  action: Code.nullable(),
  outcome: Code.nullable(),
});
export type EvidenceTimeFact = z.infer<typeof TimeFact>;
export type EvidenceEventFact = z.infer<typeof EventFact>;

const EvidenceValue = z.union([
  z.string(),
  z.number().int(),
  z.boolean(),
  z.null(),
  z.array(z.string()),
]);
const FindingCounts = z.strictObject({
  total: Count,
  open: Count,
  excepted: Count,
  resolved: Count,
});
export type EvidenceFindingCounts = z.infer<typeof FindingCounts>;

/**
 * Every schema of the document in two forms. `full`: the stored document. `agent`: what a
 * tool answer carries, where a person is a member id only, a free text is a boolean
 * (`hasReason`, `hasCompensatingControl`) and an engine user has no display name.
 */
function shapes(agent: boolean) {
  // The static type is always the stored document's: the agent form differs at run time
  // only, and its answers are checked by the schema, not by the compiler.
  const FullPerson = z.strictObject({ id: Id, name: Name.nullable() });
  /** A Fivo person: member id, and the name when the creator could read it. */
  const Person = (agent ? z.strictObject({ id: Id }) : FullPerson) as typeof FullPerson;
  const TextFact = z.strictObject({
    code: z.enum(EVIDENCE_TEXT_CODES),
    text: z.string().max(2000).nullable(),
  });

  const EngineRow = z.strictObject({
    id: Id,
    name: Name,
    product: Code.nullable(),
    version: Code.nullable(),
    versionSupport: Code.nullable(),
    criticality: z.enum(ASSET_CRITICALITIES).nullable(),
    owner: Person.nullable(),
    registeredAt: Time,
    /** When the engine's facts were last stored; null: the engine has no facts yet. */
    factsCollectedAt: Time.nullable(),
  });
  const ChannelRow = z.strictObject({
    id: Id,
    engineId: Id,
    name: Name,
    /**
     * M17 F8: the channel's group on its engine (the group's name, or its id when the engine
     * gave no name); null: the channel is in no group. Optional only for reading: a pack
     * stored before F8 has no such key and must still parse with its hash intact. The builder
     * always writes it.
     */
    groupName: Name.nullable().optional(),
    enabled: z.boolean().nullable(),
    classification: z.enum(ASSET_CLASSIFICATIONS),
    /** False: nobody classified the channel, so it counts as phi. */
    setByPerson: z.boolean(),
    criticality: z.enum(ASSET_CRITICALITIES).nullable(),
    owner: Person.nullable(),
    collectedAt: Time.nullable(),
  });
  const EndpointRow = z.strictObject({
    engineId: Id,
    id: z.string().max(FLOW_ID_MAX),
    kind: z.enum(FLOW_NODE_KINDS),
    direction: z.enum(['inbound', 'outbound']).nullable(),
    endpointKind: z.enum(FLOW_ENDPOINT_KINDS).nullable(),
    scheme: z.string().max(32).nullable(),
    host: Name.nullable(),
    port: z.number().int().min(0).max(65535).nullable(),
    target: Name.nullable(),
    /** `not_stored`: Fivo holds no address; the map never says such data stays on the engine. */
    address: z.enum(['stored', 'not_stored']),
  });
  const EdgeRow = z.strictObject({
    engineId: Id,
    connectorId: Id,
    kind: z.enum(FLOW_EDGE_KINDS),
    from: z.string().max(FLOW_ID_MAX),
    to: z.string().max(FLOW_ID_MAX),
    channelRowId: Id,
    metaDataId: Count,
    transport: Name.nullable(),
    enabled: z.boolean().nullable(),
    /** The last TLS probe's outcome; null: the connector has no probe. */
    tlsProbe: z.string().max(32).nullable(),
    probedAt: Time.nullable(),
    /**
     * M34 T2: whether the connection counts as encrypted, what that rests on and what the
     * settings say. Not in a document built before M34 T2.
     */
    encryption: Code.optional(),
    encryptionBasis: Code.optional(),
    encryptionSetting: Code.optional(),
  });
  const ExitRow = z.strictObject({
    engineId: Id,
    channelRowId: Id,
    connectorId: Id,
    classification: z.enum(ASSET_CLASSIFICATIONS),
    setByPerson: z.boolean(),
    to: z.string().max(FLOW_ID_MAX),
    /** M34 T2: `probe` or `setting`. Not in a document built before: then it was a probe. */
    basis: Code.optional(),
  });
  const CodeRoutingRow = z.strictObject({ engineId: Id, channelRowId: Id });
  const ProbeRow = z.strictObject({
    engineId: Id,
    channelRowId: Id.nullable(),
    connectorId: Id.nullable(),
    direction: Code,
    host: Name,
    port: Count,
    outcome: Code,
    tlsVersion: Code.nullable(),
    cipher: z.string().max(128).nullable(),
    chainValid: z.boolean().nullable(),
    hostnameMatch: z.boolean().nullable(),
    leafFingerprintSha256: Sha256.nullable(),
    leafNotAfter: Time.nullable(),
    probedAt: Time,
    firstSeenAt: Time,
  });
  const UnprobedRow = z.strictObject({
    engineId: Id,
    channelRowId: Id,
    connectorId: Id,
    transport: Name.nullable(),
    /** What the stored rows say: no address, an address in a variable, or just no probe yet. */
    reason: z.enum(['address_not_stored', 'address_variable', 'no_probe_stored']),
  });
  const CertificateRow = z.strictObject({
    id: Id,
    engineId: Id,
    fingerprintSha256: Sha256,
    source: Code,
    alias: Name,
    subject: Name.nullable(),
    issuer: Name.nullable(),
    notBefore: Time.nullable(),
    notAfter: Time.nullable(),
    keyAlgorithm: Code.nullable(),
    keySize: Count.nullable(),
    signatureAlgorithm: Code.nullable(),
    selfSigned: z.boolean(),
    isCa: z.boolean(),
    hasPrivateKey: z.boolean(),
    ownership: Code,
    usedByChannels: Count,
    /** As of creation; null: the certificate has no stored end date. */
    expired: z.boolean().nullable(),
    firstSeenAt: Time,
    lastSeenAt: Time,
  });
  const AccessCountRow = z.strictObject({
    engineId: Id,
    /** The engine's own user number; null: the engine named no user for these events. */
    mirthUserId: Count.nullable(),
    /** Null: no stored engine user has that number. */
    username: Name.nullable(),
    ...((agent ? {} : { displayName: Name.nullable() }) as {
      displayName: z.ZodNullable<typeof Name>;
    }),
    action: Code,
    events: Count,
    failures: Count,
  });
  const FindingRow = z.strictObject({
    id: Id,
    engineId: Id,
    engineName: Name.nullable(),
    engineRetired: z.boolean(),
    checkId: Code,
    /** The check's title when the pack was built: a later change of wording leaves old packs alone. */
    title: Name,
    area: Code.nullable(),
    hipaa: z.string().max(128).nullable(),
    targetKind: Code,
    targetId: Id,
    /** The channel's, certificate's, engine user's or engine's name; null: none stored. */
    targetName: Name.nullable(),
    severity: Code,
    /** The state when the pack was built. */
    state: Code,
    firstSeenAt: Time,
    lastSeenAt: Time,
    resolvedAt: Time.nullable(),
    evidence: z.record(z.string(), EvidenceValue),
    remediationOwner: Person.nullable(),
    targetDate: Time.nullable(),
    ...((agent ? { hasCompensatingControl: z.boolean() } : { compensatingControl: TextFact }) as {
      compensatingControl: typeof TextFact;
    }),
  });
  /**
   * M25 K2: one section of one rule a listed check gives evidence for, with the rule's name,
   * status, status date, scope and source as they stood when the pack was built.
   */
  const CheckRuleRow = z.strictObject({
    checkId: Code,
    ruleId: Code,
    ruleName: z.string().max(200),
    section: z.string().max(128),
    status: z.enum(COMPLIANCE_RULE_STATUSES),
    statusCheckedOn: Day,
    appliesTo: z.string().max(300),
    source: z.string().max(300),
  });
  const ExceptionRow = z.strictObject({
    id: Id,
    findingId: Id,
    acceptedBy: Person,
    ...((agent ? { hasReason: z.boolean() } : { reason: TextFact }) as { reason: typeof TextFact }),
    createdAt: Time,
    expiresAt: Time,
    revokedAt: Time.nullable(),
    revokedBy: Person.nullable(),
  });
  const WatchRunRow = z.strictObject({
    startedAt: Time,
    finishedAt: Time.nullable(),
    outcome: Code.nullable(),
    errorCode: Code.nullable(),
    enginesChecked: Count,
    probesRequested: Count,
    gatewaysOffline: Count,
    gatewaysOutdated: Count,
    gatewaysRevoked: Count,
    findingsOpened: Count,
    findingsResolved: Count,
  });
  const CheckpointRow = z.strictObject({
    seq: Count,
    createdAt: Time,
    prunedBefore: Time,
    eventsDeleted: Count,
    keyId: z.string().regex(/^[0-9a-f]{16}$/),
    /** SHA-256 of the signing key's public half. */
    publicKeySha256: Sha256,
  });

  /**
   * M33: one save of a channel. It says that a version was saved, when and who is recorded;
   * nothing of the definition is here.
   */
  const ChannelChangeRow = z.strictObject({
    /** The stored version row. */
    id: Id,
    engineId: Id,
    channelRowId: Id,
    channelName: Name,
    /** The channel's id on its engine. */
    mirthChannelId: Name,
    at: Time,
    /** `saved`: the engine's time of the save. `seen`: when Fivo first saw the version. */
    atKind: z.enum(['saved', 'seen']),
    fromVersion: Count,
    toVersion: Count,
    whoKind: z.enum(CHANNEL_CHANGE_WHO_KINDS),
    /** The fixed words of the Changes page. A tool answer leaves it out: it can hold names. */
    ...((agent ? {} : { who: z.string().max(CHANNEL_CHANGE_WHO_TEXT_MAX) }) as {
      who: z.ZodString;
    }),
    /** The engine's own user number; null: the engine gave none. */
    engineUserNumber: z.number().int().nullable(),
    /** Null: no stored engine user has that number. */
    username: Name.nullable(),
    /** The Fivo command that wrote the version; null: none is known to have. */
    commandId: Id.nullable(),
  });
  /**
   * Null in every count: Fivo kept no version, so the number of saves is not known.
   * `withoutRecordedPerson`: the engine recorded no user, or a user number its stored list
   * does not hold. `onSharedOrGatewayAccount`: a shared account or Fivo's own. Together
   * they are every save that names no person (CHANNEL_CHANGE_NO_PERSON_KINDS).
   */
  const changeCounts = {
    saves: Count.nullable(),
    withoutRecordedPerson: Count.nullable(),
    onSharedOrGatewayAccount: Count.nullable(),
    channelsChanged: Count.nullable(),
  };

  /** M32 R1g: the address at one side of a change: a host and a port, and nothing else. */
  const AddressSide = z.strictObject({
    /** `at_run_time`: built when a message runs, so no host. `none`: no connection, or no address. */
    state: z.enum(['address', 'at_run_time', 'none']),
    host: Name.nullable(),
    hostCode: z.enum(EVIDENCE_ADDRESS_HOST_CODES),
    port: z.number().int().min(0).max(65535).nullable(),
    /** Null: not known. */
    encrypted: z.boolean().nullable(),
  });
  /**
   * M32 R1g: one recorded change of the address a channel's connection sends to. The row
   * names its channel and its connection, so nobody has to look an address up.
   */
  const AddressChangeRow = z.strictObject({
    /** The stored change row. */
    id: Id,
    engineId: Id,
    channelRowId: Id,
    channelName: Name,
    /** The connection's number in the channel (0 is the source) and its name on the engine. */
    connector: Count,
    connectorName: Name.nullable(),
    connectorEnabled: z.boolean().nullable(),
    kind: z.enum(ADDRESS_CHANGE_KINDS),
    before: AddressSide,
    after: AddressSide,
    /** True: outside the network and not used by this engine in the 90 days before. */
    isNew: z.boolean(),
    /** The channel version that holds the change; null: not known. */
    version: z.number().int().nullable(),
    at: Time,
    /** `saved`: the engine's time of the save. `seen`: when Fivo saw the change. */
    atKind: z.enum(['saved', 'seen']),
    whoKind: z.enum(CHANNEL_CHANGE_WHO_KINDS),
    /** The fixed words of the Changes page. A tool answer leaves it out: it can hold names. */
    ...((agent ? {} : { who: z.string().max(CHANNEL_CHANGE_WHO_TEXT_MAX) }) as {
      who: z.ZodString;
    }),
    /** Null: no stored engine user is recorded for the save. */
    username: Name.nullable(),
    /** The Fivo command that wrote the version; null: none is known to have. */
    commandId: Id.nullable(),
  });
  /**
   * Null in every count: Fivo does not record the addresses yet, so the number of changes is
   * not known. `newOutsideAddresses`: changes Fivo marked as new. `outsideNotEncrypted`:
   * changes whose after side is a fixed address outside the network and is not encrypted.
   */
  const addressCounts = {
    changes: Count.nullable(),
    newOutsideAddresses: Count.nullable(),
    outsideNotEncrypted: Count.nullable(),
    channels: Count.nullable(),
  };

  // ---- M35 F5: the Topology map -------------------------------------------------------
  const MapObject = z.string().min(1).max(300);
  /**
   * One value of a layer fact's detail: a word of Fivo's own, a number, yes or no. Never a
   * text a person typed: a name has a field of its own (`certificates[].alias`), so the agent
   * data filter treats it as the name it is.
   */
  const MapValue = z.union([Code, z.number().int(), z.boolean(), z.null()]);
  /** A certificate an end presents, by its stored facts. Never a key. */
  const MapCertificate = z.strictObject({
    end: z.enum(TOPOLOGY_END_SIDES),
    /** The alias a person gave it on the engine. */
    alias: Name.nullable(),
    fingerprintSha256: Code.nullable(),
    notAfter: Time.nullable(),
  });
  /**
   * What one layer says of one object, in one form for every layer, so a layer the map gains
   * is one more key and not a new format. `state` is the layer's own word; `not_known` is the
   * same word in every layer. `restsOn` is given by Encryption only (`probe`, `setting`,
   * `nothing`); `at`: when what the fact rests on was read, where the layer has such a time.
   * Patient data of a connection is that of the channel that holds it; its `detail` gives the
   * state of the channel at each end too (`senderChannel`, `receiverChannel`; null: that end
   * has no channel in this pack), so a row says what `plainPatientDataEnds` rests on.
   */
  const MapFact = z.strictObject({
    state: Code,
    restsOn: Code.nullable(),
    at: Time.nullable(),
    detail: z.record(z.string().max(64), MapValue),
    /** Certificates only: what each end presents, where that is known. */
    certificates: z.array(MapCertificate).max(128).optional(),
  });
  const MapFacts = z.record(z.string().max(64), MapFact);
  const MapGroupRow = z.strictObject({
    engineId: Id,
    /** `group:<the group's id on the engine>`. */
    id: MapObject,
    name: Name.nullable(),
    channelCount: Count,
  });
  const MapChannelRow = z.strictObject({
    engineId: Id,
    /** `channel:<channelRowId>`: what a connection's end names. */
    id: MapObject,
    channelRowId: Id,
    name: Name,
    enabled: z.boolean().nullable(),
    /** The id of its group; null: in no group. */
    group: MapObject.nullable(),
    /** True: marked. False: not marked, which never says that its links are all here. */
    linksMayBeIncomplete: z.boolean(),
    connectionCount: Count,
    /** By layer name. */
    facts: MapFacts,
  });
  const MapPlaceRow = z.strictObject({
    engineId: Id,
    /** `place:<row id>`: never made from the address. */
    id: MapObject,
    kind: Code,
    scheme: z.string().max(32).nullable(),
    /** Null: no address is stored, or the reader the pack was built for is not shown it. */
    host: Name.nullable(),
    port: z.number().int().min(0).max(65535).nullable(),
    /** False: an address is stored and is not shown. */
    hostShown: z.boolean(),
    connectionCount: Count,
  });
  /**
   * One end of a connection. `kind`: `channel` (of this engine; `object` names it),
   * `other_engine` (a channel of another engine of the organization), `place` (an outside
   * place; `object` names it), `unknown_sender`, `out_of_reach` or `unresolved` (`reason`
   * says why, `target` holds the variable as stored).
   */
  const MapEnd = z.strictObject({
    kind: Code,
    object: MapObject.nullable(),
    /** The channel's name, for `channel` and `other_engine`. */
    name: Name.nullable(),
    /** The other engine's name, for `other_engine`. */
    engineName: Name.nullable(),
    /** The connector's number in the channel (0 is the source) and its name. */
    connector: Count.nullable(),
    connectorName: Name.nullable(),
    reason: Code.nullable(),
    target: Name.nullable(),
  });
  const MapConnectionRow = z.strictObject({
    engineId: Id,
    id: z.string().min(1).max(120),
    from: MapEnd,
    to: MapEnd,
    /** How Fivo knows the connection (TOPOLOGY_CONNECTION_RULES). */
    rule: Code,
    /** `likely`: the settings of both ends point at the same place; no message was seen. */
    certainty: Code,
    transport: Name.nullable(),
    /** False: no end Fivo knows is on. Null: not known. The map's own `active`. */
    active: z.boolean().nullable(),
    /** The one end that is switched off while the other is on (the map's `offEnd`). */
    offEnd: z.enum(TOPOLOGY_END_SIDES).nullable(),
    /**
     * The ends that are on, say "not encrypted" and are on a channel that counts as patient
     * data (the map's `plainPatientDataEnds`): what the map's count of patient data without
     * encryption is decided by.
     */
    plainPatientDataEnds: z.array(z.enum(TOPOLOGY_END_SIDES)).max(2),
    /** By layer name. */
    facts: MapFacts,
  });

  /** M35 step 5: what is said of one engine and day of the period. */
  const SavedMapDayRow = z.strictObject({
    engineId: Id,
    day: Day,
    /** The next five are null: no map was saved. */
    readAt: Time.nullable(),
    timeZone: z.string().max(64).nullable(),
    /** The day whose map it is: this one or an earlier one. */
    mapDay: Day.nullable(),
    mapSha256: Sha256.nullable(),
    rowSha256: Sha256.nullable(),
    sentence: z.string().max(200),
  });

  const rows = {
    inventory_engines: EngineRow,
    inventory_channels: ChannelRow,
    flow_endpoints: EndpointRow,
    flow_edges: EdgeRow,
    flow_plaintext_exits: ExitRow,
    flow_code_routing: CodeRoutingRow,
    encryption_probes: ProbeRow,
    encryption_unprobed: UnprobedRow,
    certificates: CertificateRow,
    access_counts: AccessCountRow,
    findings: FindingRow,
    check_rules: CheckRuleRow,
    exceptions: ExceptionRow,
    watch_runs: WatchRunRow,
    retention_checkpoints: CheckpointRow,
    channel_changes: ChannelChangeRow,
    address_changes: AddressChangeRow,
    topology_groups: MapGroupRow,
    topology_channels: MapChannelRow,
    topology_places: MapPlaceRow,
    topology_connections: MapConnectionRow,
    saved_map_days: SavedMapDayRow,
  };

  /** A capped list: `total` is the count before the cap. The tool's summary has no rows. */
  const list = <T extends z.ZodType>(row: T) => {
    const stored = z.strictObject({ total: Count, truncated: z.boolean(), rows: z.array(row) });
    return (
      agent ? z.strictObject({ total: Count, truncated: z.boolean() }) : stored
    ) as typeof stored;
  };
  const StoredCheckpoints = z.strictObject({
    code: FactCode,
    total: Count,
    truncated: z.boolean(),
    rows: z.array(CheckpointRow),
  });
  const head = {
    hipaa: z.array(z.string().max(64)),
    basis: z.enum(EVIDENCE_BASES),
    /** One sentence: what is of the period and what is as of creation. */
    basisNote: z.string().max(600),
  };

  const sections = z.strictObject({
    inventory: z.strictObject({
      ...head,
      asOf: Time,
      /** Engines that are not retired; `retiredEngineCount` says how many are. */
      engineCount: Count,
      retiredEngineCount: Count,
      enginesWithoutFacts: Count,
      channelCount: Count,
      engines: list(EngineRow),
      channels: list(ChannelRow),
    }),
    flowMap: z.strictObject({
      ...head,
      asOf: Time,
      /** FLOW_MAP_CODE_ROUTING_NOTE: what the map cannot show. */
      note: z.string().max(1024),
      engines: z.array(
        z.strictObject({
          engineId: Id,
          /** Null: no inventory stored yet for this engine; its map is empty. */
          inventoryAsOf: Time.nullable(),
          channelCount: Count,
          connectorCount: Count,
          codeRoutingChannels: Count,
          /** True: a cap cut this engine's map. */
          truncated: z.boolean(),
        }),
      ),
      endpoints: list(EndpointRow),
      edges: list(EdgeRow),
      plaintextPhiExits: list(ExitRow),
      codeRoutingChannels: list(CodeRoutingRow),
    }),
    encryption: z.strictObject({
      ...head,
      asOf: Time,
      /** Per engine: when Fivo first stored a probe. `not_collected`: never. */
      collection: z.array(
        z.strictObject({
          engineId: Id,
          code: FactCode,
          firstStoredAt: Time.nullable(),
          lastProbedAt: Time.nullable(),
        }),
      ),
      outcomeCounts: z.array(z.strictObject({ outcome: Code, count: Count })),
      probes: list(ProbeRow),
      unprobedConnectors: list(UnprobedRow),
      /** `tls.*` findings open in the period; the rows are in the findings section. */
      findings: FindingCounts,
    }),
    certificates: z.strictObject({
      ...head,
      asOf: Time,
      /** Per engine: the last certificate pass. `not_collected`: none stored. */
      passes: z.array(
        z.strictObject({
          engineId: Id,
          code: FactCode,
          complete: z.boolean().nullable(),
          plugin: Code.nullable(),
          keystoreScan: Code.nullable(),
          truststoreScan: Code.nullable(),
          /**
           * Why a store was not read, as the gateway's fixed code; null where it gave none or
           * the store was read. Absent in a pack from before these were kept: one more key
           * and not a new format.
           */
          keystoreScanCode: Code.nullable().optional(),
          truststoreScanCode: Code.nullable().optional(),
          receivedAt: Time.nullable(),
          lastCompleteAt: Time.nullable(),
        }),
      ),
      /**
       * Certificates from the Java truststore (public CA certificates), by count. Only
       * those that are expired or used by a channel are listed.
       */
      truststore: z.array(
        z.strictObject({
          engineId: Id,
          total: Count,
          expired: Count,
          expiring: Count,
          listed: Count,
        }),
      ),
      expiringDays: Count,
      certificates: list(CertificateRow),
      findings: FindingCounts,
    }),
    accessAudit: z.strictObject({
      ...head,
      /** The day of the gateway account's own counts is a UTC day. */
      ownCountsDayBasis: z.literal('utc_day'),
      engines: z.array(
        z.strictObject({
          engineId: Id,
          engineName: Name,
          engineRetired: z.boolean(),
          /** `not_collected`: Fivo stored no access event and no access pass for the engine. */
          code: FactCode,
          firstStoredAt: Time.nullable(),
          firstEventAt: Time.nullable(),
          /** True: the period starts before Fivo stored anything for the engine. */
          periodStartsBeforeCollection: z.boolean(),
          lastPassAt: Time.nullable(),
          lastPassComplete: z.boolean().nullable(),
          lastPassErrorCode: Code.nullable(),
          gaps: Count.nullable(),
          lastGapAt: Time.nullable(),
          events: Count,
          failures: Count,
          ownEvents: Count,
          ownFailures: Count,
        }),
      ),
      counts: list(AccessCountRow),
      findings: FindingCounts,
    }),
    findings: z.strictObject({
      ...head,
      stateAsOf: Time,
      counts: FindingCounts,
      severityCounts: z.array(z.strictObject({ severity: Code, count: Count })),
      /** When Fivo stored its first finding; `not_collected`: there is none at all. */
      firstFinding: TimeFact,
      withheldTexts: Count,
      findings: list(FindingRow),
      exceptions: list(ExceptionRow),
      watcher: z.strictObject({
        /** `none_recorded`: no watcher run in the period. */
        code: FactCode,
        firstRunEver: Time.nullable(),
        ok: Count,
        error: Count,
        unfinished: Count,
      }),
      watchRuns: list(WatchRunRow),
    }),
    retention: z.strictObject({
      ...head,
      asOf: Time,
      retentionDays: Count,
      /** False: the organization has no settings row, so the default applies. */
      settingStored: z.boolean(),
      oldestAuditEvent: TimeFact,
      oldestAccessEvent: TimeFact,
      oldestProbeHistory: TimeFact,
      /** `not_readable_by_creator`: the list is not empty, it could not be read. */
      checkpoints: (agent
        ? z.strictObject({ code: FactCode, total: Count, truncated: z.boolean() })
        : StoredCheckpoints) as typeof StoredCheckpoints,
      signingKeys: z.strictObject({
        code: FactCode,
        rows: z.array(z.strictObject({ keyId: Code, publicKeySha256: Sha256, checkpoints: Count })),
      }),
      lastRetentionRun: EventFact,
      lastChainCheck: EventFact,
    }),
  });

  /** Format version 2: the same, with the rules of the listed checks in the findings section. */
  const sectionsWithRules = sections.extend({
    findings: sections.shape.findings.extend({ checkRules: list(CheckRuleRow) }),
  });

  /** M33, format version 3: the saves of channels in the pack's period. */
  const channelChanges = z.strictObject({
    ...head,
    /** EVIDENCE_CHANNEL_CHANGES_NOTE: what the section does not hold. */
    note: z.string().max(1024),
    /** When Fivo first kept a version of a channel of a listed engine. `not_collected`: never. */
    versionsKept: TimeFact,
    totals: z.strictObject(changeCounts),
    /** Every engine that is not retired, and every retired one with a save in the period. */
    engines: z.array(
      z.strictObject({
        engineId: Id,
        engineName: Name,
        engineRetired: z.boolean(),
        /** `not_collected`: Fivo kept no version of this engine's channels. */
        code: FactCode,
        firstKeptAt: Time.nullable(),
        /** True: the period starts before Fivo kept a version for the engine. */
        periodStartsBeforeCollection: z.boolean(),
        ...changeCounts,
      }),
    ),
    /** Newest first. */
    changes: list(ChannelChangeRow),
  });
  const sectionsWithChanges = sectionsWithRules.extend({ channelChanges });

  /** M32 R1g, format version 4: the recorded address changes of the pack's period. */
  const addressChanges = z.strictObject({
    ...head,
    /** EVIDENCE_ADDRESS_CHANGES_NOTE: what the record cannot show. */
    note: z.string().max(1024),
    /** Since when Fivo records the addresses of a listed engine. `not_collected`: not yet. */
    recordedSince: TimeFact,
    totals: z.strictObject(addressCounts),
    /** Every engine that is not retired, and every retired one with a change in the period. */
    engines: z.array(
      z.strictObject({
        engineId: Id,
        engineName: Name,
        engineRetired: z.boolean(),
        /** `not_collected`: Fivo does not record this engine's addresses yet. */
        code: FactCode,
        recordedSince: Time.nullable(),
        /** True: the period starts before Fivo recorded the engine's addresses. */
        periodStartsBeforeCollection: z.boolean(),
        ...addressCounts,
      }),
    ),
    /** Newest first. */
    changes: list(AddressChangeRow),
  });
  const sectionsWithAddresses = sectionsWithChanges.extend({ addressChanges });

  /** M35 F5, format version 5: the Topology map of each engine, as of creation. */
  const topologyMap = z.strictObject({
    ...head,
    asOf: Time,
    /** evidenceTopologyNote: what the map is, what it cannot show and for how many channels. */
    note: z.string().max(2048),
    /** The layers the section holds, in the map's order. */
    layers: z.array(z.strictObject({ layer: Code, title: z.string().max(128) })),
    /** Layers this version of Fivo does not collect: named, never silently absent. */
    layersNotCollected: z.array(z.strictObject({ title: z.string().max(128) })),
    /** Every engine that is not retired, as the inventory section lists them. */
    engines: z.array(
      z.strictObject({
        engineId: Id,
        engineName: Name,
        /** `not_collected`: no inventory is stored for the engine, so its map is empty. */
        code: FactCode,
        inventoryAsOf: Time.nullable(),
        /** True: the inventory is older than two of its own readings, or was never read. */
        stale: z.boolean(),
        /**
         * The map's own summary of the engine (`summary` of the Topology map at `asOf`):
         * taken over, never counted again by the pack.
         */
        channels: Count,
        connections: Count,
        places: Count,
        groups: Count,
        /** Connections that count as carrying patient data and are known to have no encryption. */
        patientDataNotEncrypted: Count,
        /** Connections that count as carrying patient data whose encryption is not known. */
        patientDataEncryptionNotKnown: Count,
        /** Switched-off connections the two counts above and Encryption's not known leave out. */
        switchedOff: z.strictObject({
          patientDataNotEncrypted: Count,
          patientDataEncryptionNotKnown: Count,
          encryptionNotKnown: Count,
        }),
        /**
         * What the two patient data counts above leave out: they hold connections only. Taken
         * over from `code` of the Topology map, of channels that count as carrying patient data
         * and are switched on.
         */
        scripts: z.strictObject({
          /** `not_collected`: no script of the engine was read. Never read that as zero uses. */
          code: FactCode,
          /** `read`, `partly_read` or `not_read` (CODE_STATES), and why not (CODE_STATE_REASONS). */
          state: Code,
          /**
           * `switched_off`: Fivo does not read scripts yet. Null: read, or no gateway that reads
           * scripts serves the engine.
           */
          notReadReason: Code.nullable(),
          /** Uses found in scripts whose encryption is not known; null: not known. */
          patientDataUsesEncryptionNotKnown: Count.nullable(),
          /** Channels whose scripts were not read, or not to their end; null: not known. */
          patientDataChannelsNotRead: Count.nullable(),
        }),
        linksMayBeIncomplete: Count,
        /**
         * What the lists of this section leave out for the engine, by number. `reasons`: the
         * map's own (TOPOLOGY_CUT_REASONS) and `pack_cap` for the pack's cap. Empty: nothing.
         */
        cut: z.strictObject({
          reasons: z.array(Code).max(16),
          channels: Count,
          connections: Count,
          places: Count,
        }),
      }),
    ),
    /** One row per engine and layer of `layers`: when it was last read, and its not known. */
    engineLayers: z.array(
      z.strictObject({
        engineId: Id,
        layer: Code,
        asOf: Time.nullable(),
        /** The seconds between two readings; null: not known. */
        passSeconds: Count.nullable(),
        /** True: older than two of its own readings, or never read. */
        stale: z.boolean(),
        /** Facts of the layer that say not known, over the whole engine. */
        notKnown: Count,
      }),
    ),
    /**
     * For a layer that rests on more than one source (Encryption, Certificates): the time of
     * each: `settings`, `connection_test`, `certificate_list` (TOPOLOGY_SOURCES).
     */
    layerSources: z.array(
      z.strictObject({
        engineId: Id,
        layer: Code,
        source: Code,
        asOf: Time.nullable(),
        passSeconds: Count.nullable(),
        stale: z.boolean(),
      }),
    ),
    groups: list(MapGroupRow),
    channels: list(MapChannelRow),
    places: list(MapPlaceRow),
    connections: list(MapConnectionRow),
  });
  const sectionsWithMap = sectionsWithAddresses.extend({ topologyMap });

  /** M35 step 5, format version 6: what the section Topology says of the saved maps as well. */
  const savedMaps = {
    /** EVIDENCE_SAVED_MAPS_NOTE. */
    savedMapNote: z.string().max(1024),
    /** One row per engine of `engines`. */
    savedMapEngines: z.array(
      z.strictObject({
        engineId: Id,
        /** Days of the period with a row: Fivo read the engine and saved which map; of `periodDays`. */
        savedDays: Count,
        /** The days of the period that are over; the day of the pack only once its map is saved. */
        periodDays: Count,
        sentence: z.string().max(200),
        /** The last row of the period, both fingerprints checked; null: none was saved. */
        last: z
          .strictObject({
            day: Day,
            readAt: Time,
            timeZone: z.string().max(64),
            /** The day whose map it is: `day` or an earlier one, also before the period. */
            mapDay: Day,
            mapSha256: Sha256,
            rowSha256: Sha256,
            /** SAVED_MAP_STATES. */
            state: Code,
            sentence: z.string().max(200),
          })
          .nullable(),
      }),
    ),
    savedMapDays: list(SavedMapDayRow),
  };
  const topologyMapWithSaved = topologyMap.extend(savedMaps);
  const sectionsWithSavedMaps = sectionsWithAddresses.extend({ topologyMap: topologyMapWithSaved });

  /**
   * What a tool answer carries for a pack of any version: `checkRules` is there from version
   * 2, `channelChanges` from version 3, `addressChanges` from version 4 and `topologyMap` from 5. One object and no union, so a client reads one
   * published schema. Never used for the stored document.
   */
  const sectionsOfEitherVersion = sections.extend({
    findings: sections.shape.findings.extend({ checkRules: list(CheckRuleRow).optional() }),
    channelChanges: channelChanges.optional(),
    addressChanges: addressChanges.optional(),
    // From version 6 with the saved maps (each is absent before).
    topologyMap: topologyMapWithSaved
      .partial({ savedMapNote: true, savedMapEngines: true, savedMapDays: true })
      .optional(),
  });

  return {
    Person,
    TextFact,
    rows,
    sections,
    sectionsWithRules,
    sectionsWithChanges,
    sectionsWithAddresses,
    sectionsWithMap,
    sectionsWithSavedMaps,
    sectionsOfEitherVersion,
  };
}

const full = shapes(false);
const forAgent = shapes(true);

export const EvidencePeriodSchema = z.strictObject({
  /** Calendar days in `timeZone`, both included. */
  start: Day,
  end: Day,
  timeZone: z.string().max(64),
  startInstant: Time,
  /** The first instant after the last day. */
  endInstant: Time,
  /** True: the last day is the day the pack was built, so it is covered up to `coveredUntil`. */
  lastDayPartial: z.boolean(),
  coveredUntil: Time,
});
export type EvidencePeriod = z.infer<typeof EvidencePeriodSchema>;

const header = {
  type: z.literal(EVIDENCE_PACK_TYPE),
  statement: z.strictObject({ version: z.number().int().min(1), text: z.string().max(1000) }),
  organization: z.strictObject({ id: Id, name: Name }),
  period: EvidencePeriodSchema,
  /** The moment of the one snapshot every section was read in. */
  builtAt: Time,
  builtFor: z.enum(['person', 'agent']),
  /** The paths whose value the creator could not read; each carries the code in place. */
  notReadableByCreator: z.array(z.string().max(128)),
};

const builtBy = z.strictObject({
  kind: z.enum(['user', 'agent']),
  id: Id,
  name: Name.nullable(),
});
/** A document stored before the rule mapping (M25 K2): it holds no `checkRules`. */
const ContentV1 = z.strictObject({
  ...header,
  formatVersion: z.literal(1),
  builtBy,
  sections: full.sections,
});
/** A document stored before the channel changes (M33): it holds no such section. */
const ContentV2 = z.strictObject({
  ...header,
  formatVersion: z.literal(2),
  builtBy,
  sections: full.sectionsWithRules,
});

/** A document stored before the address changes (M32 R1g): it holds no such section. */
const ContentV3 = z.strictObject({
  ...header,
  formatVersion: z.literal(3),
  builtBy,
  sections: full.sectionsWithChanges,
});

/** A document stored before the Topology map (M35 F5): it holds no such section. */
const ContentV4 = z.strictObject({
  ...header,
  formatVersion: z.literal(4),
  builtBy,
  sections: full.sectionsWithAddresses,
});

/** A document stored before the saved maps (M35 step 5): it says nothing of them. */
const ContentV5 = z.strictObject({
  ...header,
  formatVersion: z.literal(5),
  builtBy,
  sections: full.sectionsWithMap,
});

/** A document with the saved maps of its period. */
const ContentV6 = z.strictObject({
  ...header,
  formatVersion: z.literal(6),
  builtBy,
  sections: full.sectionsWithSavedMaps,
});

/**
 * The stored document: version 1 without the rule mapping, version 2 with it, version 3 with
 * the channel changes too, version 4 with the address changes too, version 5 with the Topology
 * map too, version 6 with the saved maps of the period too, and nothing else. All are
 * strict, so a version 1 document with `checkRules`, a version 2 document with
 * `channelChanges`, a version 3 document with `addressChanges` and a version 4 document
 * without it fail. Parsing adds no key: a parsed document hashes as the stored one.
 */
export const EvidencePackContentSchema = z.discriminatedUnion('formatVersion', [
  ContentV1,
  ContentV2,
  ContentV3,
  ContentV4,
  ContentV5,
  ContentV6,
]);
export type EvidencePackContentV1 = z.infer<typeof ContentV1>;
export type EvidencePackContentV2 = z.infer<typeof ContentV2>;
export type EvidencePackContentV3 = z.infer<typeof ContentV3>;
export type EvidencePackContentV4 = z.infer<typeof ContentV4>;
export type EvidencePackContentV5 = z.infer<typeof ContentV5>;
export type EvidencePackContentV6 = z.infer<typeof ContentV6>;
export type EvidencePackContent =
  | EvidencePackContentV1
  | EvidencePackContentV2
  | EvidencePackContentV3
  | EvidencePackContentV4
  | EvidencePackContentV5
  | EvidencePackContentV6;

/** The sections one document holds, in order: seven up to format version 2, eight in 3, nine in 4, ten from 5. */
export const evidenceSectionNamesOf = (content: {
  sections: Record<string, unknown>;
}): EvidenceSectionName[] => EVIDENCE_SECTION_NAMES.filter((name) => name in content.sections);

/** `none`: the pack was built before the rule mapping existed (format version 1). */
export const EVIDENCE_RULE_MAPPING = ['in_pack', 'none'] as const;
export type EvidenceRuleMapping = (typeof EVIDENCE_RULE_MAPPING)[number];
export const evidenceRuleMappingOf = (content: EvidencePackContent): EvidenceRuleMapping =>
  content.formatVersion >= 2 ? 'in_pack' : 'none';
export type EvidencePerson = z.infer<typeof full.Person>;
export type EvidenceTextFact = z.infer<typeof full.TextFact>;

export const EVIDENCE_LIST_NAMES = [
  'inventory_engines',
  'inventory_channels',
  'flow_endpoints',
  'flow_edges',
  'flow_plaintext_exits',
  'flow_code_routing',
  'encryption_probes',
  'encryption_unprobed',
  'certificates',
  'access_counts',
  'findings',
  'check_rules',
  'exceptions',
  'watch_runs',
  'retention_checkpoints',
  'channel_changes',
  'address_changes',
  'topology_groups',
  'topology_channels',
  'topology_places',
  'topology_connections',
  'saved_map_days',
] as const;
export type EvidenceListName = (typeof EVIDENCE_LIST_NAMES)[number];
export type EvidenceRows = { [K in EvidenceListName]: z.infer<(typeof full.rows)[K]> };

/**
 * Which section a list belongs to, and where it is in the document. `check_rules` is in a
 * document from format version 2, `channel_changes` from 3, `address_changes` from 4 and the
 * four `topology_` lists of the map from 5, `saved_map_days` from 6: a reader must not assume
 * that the key, or the section, is there.
 */
export const EVIDENCE_LISTS: Record<
  EvidenceListName,
  { section: EvidenceSectionName; key: string; title: string }
> = {
  inventory_engines: { section: 'inventory', key: 'engines', title: 'Engines' },
  inventory_channels: { section: 'inventory', key: 'channels', title: 'Channels' },
  flow_endpoints: { section: 'flowMap', key: 'endpoints', title: 'Endpoints' },
  flow_edges: { section: 'flowMap', key: 'edges', title: 'Connections' },
  flow_plaintext_exits: {
    section: 'flowMap',
    key: 'plaintextPhiExits',
    title: 'PHI channels with an outbound connection without TLS',
  },
  flow_code_routing: {
    section: 'flowMap',
    key: 'codeRoutingChannels',
    title: 'Channels marked codeRouting',
  },
  encryption_probes: { section: 'encryption', key: 'probes', title: 'TLS probes' },
  encryption_unprobed: {
    section: 'encryption',
    key: 'unprobedConnectors',
    title: 'Connectors without a probe',
  },
  certificates: { section: 'certificates', key: 'certificates', title: 'Certificates' },
  access_counts: { section: 'accessAudit', key: 'counts', title: 'Access events' },
  findings: { section: 'findings', key: 'findings', title: 'Findings' },
  check_rules: {
    section: 'findings',
    key: 'checkRules',
    title: 'Rules the listed checks give evidence for',
  },
  exceptions: { section: 'findings', key: 'exceptions', title: 'Exceptions' },
  watch_runs: { section: 'findings', key: 'watchRuns', title: 'Watcher runs' },
  retention_checkpoints: { section: 'retention', key: 'checkpoints', title: 'Audit checkpoints' },
  channel_changes: {
    section: 'channelChanges',
    key: 'changes',
    title: 'Saves of channels in the period (newest first)',
  },
  address_changes: {
    section: 'addressChanges',
    key: 'changes',
    title: 'Address changes in the period (newest first)',
  },
  topology_groups: { section: 'topologyMap', key: 'groups', title: 'Channel groups of the map' },
  topology_channels: { section: 'topologyMap', key: 'channels', title: 'Channels of the map' },
  topology_places: {
    section: 'topologyMap',
    key: 'places',
    title: 'Outside places of the map (not visible to Fivo)',
  },
  topology_connections: {
    section: 'topologyMap',
    key: 'connections',
    title: 'Connections of the map',
  },
  saved_map_days: {
    section: 'topologyMap',
    key: 'savedMapDays',
    title: 'Saved map of each day of the period',
  },
};

// ---------------------------------------------------------------------------------------
// The tool fivo_evidence_pack (its entry in agent-tools.ts uses these)
// ---------------------------------------------------------------------------------------

export const EVIDENCE_TOOL_PAGE_DEFAULT = 50;
export const EVIDENCE_TOOL_PAGE_MAX = 200;

/** Exactly one of packId and period: checked by the tool (no refine on an MCP input). */
export const EvidencePackToolInputSchema = z.strictObject({
  organizationId: Id.optional(),
  /** A stored pack. Exactly one of packId and period. */
  packId: Id.optional(),
  /** A draft for these days (in the organization's time zone), built now and not stored. */
  period: z.strictObject({ start: Day, end: Day }).optional(),
  /** One list of the pack; without it, the summary. */
  section: z.enum(EVIDENCE_LIST_NAMES).optional(),
  offset: z.number().int().min(0).max(1_000_000).optional(),
  limit: z.number().int().min(1).max(EVIDENCE_TOOL_PAGE_MAX).optional(),
});

const agentRowLists = EVIDENCE_LIST_NAMES.map((name) =>
  z.array(forAgent.rows[name]),
) as unknown as [z.ZodType, z.ZodType, ...z.ZodType[]];

export const EvidencePackToolOutputSchema = z.strictObject({
  /** False: a draft, built for this call and written nowhere. */
  stored: z.boolean(),
  packId: Id.nullable(),
  /**
   * `ok`: the stored hash equals the hash of the stored document. `hash_mismatch`: it does
   * not, and nothing of the document is shown. `draft`: nothing is stored.
   */
  integrity: z.enum(['ok', 'hash_mismatch', 'format_unreadable', 'draft']),
  contentSha256: Sha256,
  hashNote: z.string().max(400),
  statement: z.string().max(1000),
  createdAt: Time.nullable(),
  /** Member ids, never names. */
  createdBy: Id.nullable(),
  signOff: z.strictObject({ signedBy: Id, signedAt: Time, contentSha256: Sha256 }).nullable(),
  /** Fields of the document no tool answer carries. */
  omittedFields: z.array(z.string().max(128)),
  document: z
    .strictObject({
      formatVersion: z.number().int(),
      organization: z.strictObject({ id: Id, name: Name }),
      period: EvidencePeriodSchema,
      builtAt: Time,
      builtFor: z.enum(['person', 'agent']),
      builtBy: z.strictObject({ kind: z.enum(['user', 'agent']), id: Id }),
      notReadableByCreator: z.array(z.string().max(128)),
    })
    .nullable(),
  /**
   * M25 K2. `in_pack`: the list `check_rules` holds the rules of each listed check as they
   * stood when the pack was built. `none`: the pack was built before the rule mapping existed
   * and holds none; `check_rules` is then empty. Null: the document is not shown.
   */
  ruleMapping: z.enum(EVIDENCE_RULE_MAPPING).nullable(),
  /** Without `section`: every section with its HIPAA sections, counts, codes and flags. */
  sections: forAgent.sectionsOfEitherVersion.nullable(),
  /** With `section`: the list asked for. */
  list: z
    .strictObject({
      section: z.enum(EVIDENCE_LIST_NAMES),
      total: Count,
      /** True: the pack's own cap cut this list when it was built. */
      truncated: z.boolean(),
      offset: Count,
      /** Null: no more rows. */
      nextOffset: Count.nullable(),
      /**
       * Only with a list that is filled from a mark (`flow_code_routing`,
       * `topology_channels`): the pack's own note of the section, which says what the mark
       * covers and that a channel without it may have more links too.
       */
      note: z.string().max(4096).optional(),
      /** Only with `flow_code_routing`: `total` is the marked channels of this many. */
      ofChannels: Count.optional(),
      rows: z.union(agentRowLists),
    })
    .nullable(),
});
export type EvidencePackToolOutput = z.infer<typeof EvidencePackToolOutputSchema>;
/** The sections of a tool answer: as the document's, without the rows of any list. */
export type EvidenceAgentSections = EvidencePackToolOutput['sections'];

// ---------------------------------------------------------------------------------------
// The routes for people
// ---------------------------------------------------------------------------------------

/** Fixed codes of a refusal (`code` of the error answer). */
export const EVIDENCE_REFUSALS = {
  period_invalid: 'The period must be two dates, the end on or after the start.',
  period_too_long: 'A period is at most 366 days.',
  period_in_future: 'The period must not end after today.',
  pack_too_large: 'This pack would be too large to store.',
  hash_mismatch: 'The stored hash no longer matches the stored document.',
  format_unreadable:
    'The stored document matches its hash but this version of Fivo can no longer read its format.',
  pack_unbuildable: 'A stored value does not fit the pack format, so no pack can be built.',
  pack_timed_out: 'A read for this pack ran out of time, so no pack was built.',
  hash_differs: 'The hash sent is not the hash of this pack.',
  already_signed: 'This pack is already signed off.',
} as const;
export type EvidenceRefusalCode = keyof typeof EVIDENCE_REFUSALS;

export const EvidencePackParamsSchema = z.object({ orgId: Uuid, packId: Uuid });
/** `?content=1` on the read by id: the whole document comes too (it can be megabytes). */
export const EvidencePackReadQuerySchema = z.object({ content: z.literal('1').optional() });
export const EvidencePackListQuerySchema = z.object({
  /** The pack id the last page ended with. */
  cursor: Uuid.optional(),
});
export const CreateEvidencePackRequestSchema = z.strictObject({
  periodStart: Day,
  periodEnd: Day,
});
export type CreateEvidencePackRequest = z.infer<typeof CreateEvidencePackRequestSchema>;
/** The hash the person saw on the screen; another one is refused. */
export const SignOffEvidencePackRequestSchema = z.strictObject({ contentSha256: Sha256 });

const SignOff = z.strictObject({
  signedBy: full.Person,
  signedAt: Time,
  contentSha256: Sha256,
  statementVersion: z.number().int(),
});
const PackSummary = z.strictObject({
  id: Id,
  periodStart: Day,
  periodEnd: Day,
  formatVersion: z.number().int(),
  contentSha256: Sha256,
  createdBy: full.Person,
  createdAt: Time,
  signOff: SignOff.nullable(),
  exportCount: Count,
});
export type EvidencePackSummary = z.infer<typeof PackSummary>;

const SectionSummary = z.strictObject({
  section: z.enum(EVIDENCE_SECTION_NAMES),
  title: z.string(),
  hipaa: z.array(z.string()),
  basis: z.enum(EVIDENCE_BASES),
  basisNote: z.string(),
  lists: z.array(
    z.strictObject({
      list: z.enum(EVIDENCE_LIST_NAMES),
      title: z.string(),
      total: Count,
      listed: Count,
      truncated: z.boolean(),
      /**
       * Only for `flow_code_routing`: `total` is the marked channels of this many, and the
       * pack's own note of the section says what the mark covers.
       */
      ofChannels: Count.optional(),
      note: z.string().optional(),
    }),
  ),
  /** Paths in this section that carry a code instead of a value. */
  codes: z.array(z.strictObject({ path: z.string(), code: Code })),
});
export type EvidenceSectionSummary = z.infer<typeof SectionSummary>;

const Caller = {
  /** Admin or approver at organization or operator level. */
  canCreate: z.boolean(),
  canSign: z.boolean(),
  canExport: z.boolean(),
  /**
   * The facts a pack this caller creates would carry as `not_readable_by_creator`; an
   * admin's pack has them all. Empty for an admin.
   */
  creatorUnreadable: z.array(z.string()),
};

export const EvidencePackListResponseSchema = z.strictObject({
  serverTime: Time,
  /** The organization's time zone and today's date in it: the latest end a period may have. */
  timeZone: z.string(),
  today: Day,
  periodDaysMax: z.number().int(),
  ...Caller,
  statement: z.strictObject({ version: z.number().int(), text: z.string() }),
  signOffStatement: z.strictObject({ version: z.number().int(), text: z.string() }),
  /** Newest first. */
  packs: z.array(PackSummary),
  nextCursor: Id.nullable(),
});
export type EvidencePackListResponse = z.infer<typeof EvidencePackListResponseSchema>;

export const EvidencePackResponseSchema = z.strictObject({
  serverTime: Time,
  ...Caller,
  /** False once signed, for everyone. */
  signable: z.boolean(),
  pack: PackSummary,
  /** `hash_mismatch`: the document is not shown, and sign-off and export are refused. */
  integrity: z.enum(['ok', 'hash_mismatch', 'format_unreadable']),
  signOffStatement: z.strictObject({ version: z.number().int(), text: z.string() }),
  /**
   * The head of the document (its statement, period and when it was built) and a summary per
   * section. Both are null exactly when `integrity` is not `ok`: `integrity` says whether a
   * pack is intact, never a null here or in `content`.
   */
  header: z
    .strictObject({
      statement: z.strictObject({ version: z.number().int(), text: z.string() }),
      period: EvidencePeriodSchema,
      builtAt: Time,
      notReadableByCreator: z.array(z.string()),
    })
    .nullable(),
  sections: z.array(SectionSummary).nullable(),
  /**
   * M25 K2. `in_pack`: the pack holds the rules of each listed check as they stood when it was
   * built. `none`: it was built before the rule mapping existed and holds none. Null exactly
   * when `integrity` is not `ok`.
   */
  ruleMapping: z.enum(EVIDENCE_RULE_MAPPING).nullable(),
  /**
   * M33. The head of the section Channel changes as the pack holds it: its fixed sentence,
   * since when Fivo kept versions, and its counts (null where no version was kept: never
   * zero). Null: the pack holds no such section (format version 1 or 2), or `integrity` is
   * not `ok`.
   */
  channelChanges: z
    .strictObject({
      note: z.string(),
      versionsKept: TimeFact,
      totals: z.strictObject({
        saves: Count.nullable(),
        withoutRecordedPerson: Count.nullable(),
        onSharedOrGatewayAccount: Count.nullable(),
        channelsChanged: Count.nullable(),
      }),
    })
    .nullable(),
  /**
   * M32 R1g. The head of the section Address changes as the pack holds it: its fixed
   * sentence, since when Fivo records addresses, and its counts (null where nothing is
   * recorded yet: never zero). Null: the pack holds no such section (format version 1 to 3),
   * or `integrity` is not `ok`.
   */
  addressChanges: z
    .strictObject({
      note: z.string(),
      recordedSince: TimeFact,
      totals: z.strictObject({
        changes: Count.nullable(),
        newOutsideAddresses: Count.nullable(),
        outsideNotEncrypted: Count.nullable(),
        channels: Count.nullable(),
      }),
    })
    .nullable(),
  /**
   * M35 F5. The head of the section Topology as the pack holds it: its fixed text, the layers
   * it holds and those not collected, and per engine the map's own summary, the time of each
   * layer and what was cut. Null: the pack holds no such section (format version 1 to 4), or
   * `integrity` is not `ok`.
   */
  topologyMap: z
    .strictObject({
      note: z.string(),
      asOf: Time,
      layers: full.sectionsWithMap.shape.topologyMap.shape.layers,
      layersNotCollected: full.sectionsWithMap.shape.topologyMap.shape.layersNotCollected,
      engines: full.sectionsWithMap.shape.topologyMap.shape.engines,
      engineLayers: full.sectionsWithMap.shape.topologyMap.shape.engineLayers,
      layerSources: full.sectionsWithMap.shape.topologyMap.shape.layerSources,
      /** M35 step 5: from format version 6. */
      savedMapNote: full.sectionsWithSavedMaps.shape.topologyMap.shape.savedMapNote.optional(),
      savedMapEngines:
        full.sectionsWithSavedMaps.shape.topologyMap.shape.savedMapEngines.optional(),
    })
    .nullable(),
  /**
   * The certificate stores that were not read when the pack was built, per engine, each with
   * its reason in words; an engine whose stores were all read is not listed. Null: the pack
   * is from before the reasons were kept, or `integrity` is not `ok`.
   */
  certificateStores: z
    .array(
      z.strictObject({
        engineId: Id,
        engineName: z.string(),
        reasons: z.array(z.strictObject({ what: z.string(), why: z.string() })).min(1),
      }),
    )
    .nullable(),
  /**
   * The whole document, only when the read by id asks for it (`?content=1`) and `integrity`
   * is `ok`. The create and sign-off answers and a plain read leave it out (null): a screen
   * needs the summary, not megabytes of rows.
   */
  content: EvidencePackContentSchema.nullable(),
});
export type EvidencePackResponse = z.infer<typeof EvidencePackResponseSchema>;

/**
 * What a pack says of the certificate stores that were not read, for the screen and the PDF.
 * Undefined for a pack without the codes: it is shown as it always was.
 */
export function evidenceStoreReasons(
  content: EvidencePackContent,
): NonNullable<EvidencePackResponse['certificateStores']> | undefined {
  const { passes } = content.sections.certificates;
  const keeps = passes.some(
    (pass) => pass.keystoreScanCode !== undefined || pass.truststoreScanCode !== undefined,
  );
  if (!keeps) return undefined;
  const names = new Map(content.sections.inventory.engines.rows.map((e) => [e.id, e.name]));
  return passes.flatMap((pass) => {
    const reasons =
      pass.code === 'ok'
        ? certificateStoreReasons({
            plugin: pass.plugin,
            keystoreScan: pass.keystoreScan,
            keystoreScanCode: pass.keystoreScanCode ?? null,
            truststoreScan: pass.truststoreScan,
            truststoreScanCode: pass.truststoreScanCode ?? null,
          }).map(({ what, why }) => ({ what, why }))
        : [{ what: 'Not known.', why: NO_CERTIFICATE_PASS }];
    return reasons.length === 0
      ? []
      : [{ engineId: pass.engineId, engineName: names.get(pass.engineId) ?? 'An engine', reasons }];
  });
}

// ---------------------------------------------------------------------------------------
// M33 C6: readiness (GET /orgs/:orgId/compliance/evidence/readiness)
// ---------------------------------------------------------------------------------------
//
// What a pack created now would show, per section, before anyone creates it: counts read
// with the pack's own reads in one snapshot. Nothing of it is stored, it is no part of a
// pack, it never blocks one, and no state says that anything meets a rule.

/** `not_collected`: Fivo has stored nothing for the section yet. */
export const EVIDENCE_READINESS_STATES = ['ready', 'gaps', 'not_collected'] as const;
export type EvidenceReadinessState = (typeof EVIDENCE_READINESS_STATES)[number];

/**
 * The rows of the readiness list: the sections of a pack created now (format version 5, so
 * the channel changes, the address changes and the Topology map are among them).
 */
export const EVIDENCE_READINESS_SECTIONS = EVIDENCE_SECTION_NAMES;
export type EvidenceReadinessSection = (typeof EVIDENCE_READINESS_SECTIONS)[number];
export const EVIDENCE_CHANNEL_CHANGES_SECTION = EVIDENCE_SECTIONS.channelChanges;

/** Saves are counted over this many days back from now. */
export const EVIDENCE_READINESS_CHANGE_DAYS = 90;

/** Every fact a readiness row can carry. Fixed codes: the words are the web app's. */
export const EVIDENCE_READINESS_CODES = [
  'no_engines',
  'channels_unclassified',
  'engines_without_facts',
  'inventory_not_stored',
  'phi_connections_without_tls',
  'connections_not_checked',
  'engines_never_checked_for_tls',
  'certificate_reads_missing',
  'certificate_reads_incomplete',
  'certificates_expired',
  'certificates_expiring',
  'access_never_read',
  'gateway_shares_account',
  // M33 C7: the signed access reviews (0155). Shown in the list only: no part of a pack.
  'engines_never_reviewed',
  'last_review',
  'checks_never_ran',
  'findings_open',
  'findings_without_owner',
  'versions_not_kept',
  'saves_counted',
  'saves_without_person',
  'saves_shared_account',
  // M32 R1g: the address changes. Information only: a new address is no gap and has no fix.
  'addresses_not_recorded',
  'address_changes_counted',
  'address_changes_new',
  'address_changes_outside_unencrypted',
  // M35 F5: the Topology map. The readiness list does not build the map: it says how many
  // engines have the stored inventory the map is made from. Information only.
  'map_engines_stored',
  'chain_check_ok',
  'chain_check_missing',
  'chain_check_failed',
  'retention_run_ok',
  'retention_run_missing',
  'retention_run_not_readable',
] as const;
export type EvidenceReadinessCode = (typeof EVIDENCE_READINESS_CODES)[number];

/** The page that fixes a gap. The web app links only to pages the person may open. */
export const EVIDENCE_READINESS_PAGES = [
  'inventory',
  'data_flow',
  'certificates',
  'access',
  'findings',
  'changes',
] as const;
export type EvidenceReadinessPage = (typeof EVIDENCE_READINESS_PAGES)[number];

const ReadinessFact = z.strictObject({
  code: z.enum(EVIDENCE_READINESS_CODES),
  /** `gap`: an auditor will see something missing. `info`: a fact beside the state. */
  kind: z.enum(['gap', 'info']),
  /** Null: the fact is no count. */
  count: Count.nullable(),
  /** What `count` is a part of ("23 of 140"); null: nothing. */
  of: Count.nullable(),
  /** True: a cap was reached while counting, so `count` is at least this. */
  atLeast: z.boolean(),
  at: Time.nullable(),
  fix: z.enum(EVIDENCE_READINESS_PAGES).nullable(),
});
export type EvidenceReadinessFact = z.infer<typeof ReadinessFact>;

const ReadinessRow = z.strictObject({
  section: z.enum(EVIDENCE_READINESS_SECTIONS),
  title: z.string(),
  hipaa: z.array(z.string()),
  /** True: a pack created now holds the section. Every row is, since format version 3. */
  inPack: z.boolean(),
  state: z.enum(EVIDENCE_READINESS_STATES),
  facts: z.array(ReadinessFact),
});
export type EvidenceReadinessRow = z.infer<typeof ReadinessRow>;

export const EvidenceReadinessResponseSchema = z.strictObject({
  serverTime: Time,
  /** The format version a pack created now has. */
  formatVersion: z.number().int(),
  /** Of the sections a pack holds (`inPack`): how many are `ready`. */
  readyCount: Count,
  sectionCount: Count,
  changeDays: z.number().int(),
  expiringDays: z.number().int(),
  sections: z.array(ReadinessRow),
});
export type EvidenceReadinessResponse = z.infer<typeof EvidenceReadinessResponseSchema>;
