/**
 * M14 CC5 (openspec/changes/m14-inventory-map-evidence-pack/design.md, "CC5 asset inventory
 * and PHI flow map"): what people say about engines and channels (PHI classification,
 * criticality, owner), what agents propose, and the PHI flow map derived from the stored
 * inventory. The routes under /orgs/:orgId/compliance/inventory, the Inventory tab and the
 * three tools use these shapes.
 *
 * Evidence for the customer's own program: nothing here says "compliant" or "certified".
 * The flow map and the tool answers carry member ids, never a person's name, and never a
 * proposal's rationale; the route answers for people carry both.
 */
import { z } from 'zod';
import { LINKS_MARK_NOTE, SCRIPTS_NOT_READ_YET } from './code-uses';
import {
  CONNECTION_ENCRYPTION_BASES,
  CONNECTION_ENCRYPTION_STATES,
  CONNECTION_SETTING_WORDS,
} from './connection-security';
import { ENGINE_VERSION_SUPPORT } from './supported-engine-versions';

const Uuid = z.uuid();
/** Any UUID-shaped id, as the tools' schemas take them. */
const Id = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i, 'must be a UUID');
const IsoTime = z.string().min(1);

export const ASSET_CLASSIFICATIONS = ['phi', 'no_phi', 'unknown'] as const;
export type AssetClassification = (typeof ASSET_CLASSIFICATIONS)[number];
export const ASSET_CRITICALITIES = ['low', 'medium', 'high'] as const;
export type AssetCriticality = (typeof ASSET_CRITICALITIES)[number];
export const PROPOSAL_DECISIONS = ['accepted', 'rejected'] as const;
export type ProposalDecision = (typeof PROPOSAL_DECISIONS)[number];

/** A channel nobody classified counts as this. */
export const DEFAULT_CLASSIFICATION: AssetClassification = 'phi';
/** The longest proposal rationale (varchar(500) in 0065). */
export const PROPOSAL_RATIONALE_MAX = 500;

/** True when a channel of this classification is treated as carrying PHI. */
export const countsAsPhi = (classification: AssetClassification | null | undefined): boolean =>
  classification !== 'no_phi';

// ---------------------------------------------------------------------------------------
// The flow map
// ---------------------------------------------------------------------------------------

/** The transport names of Mirth's channel-to-channel connectors (see flow-map.ts). */
export const CHANNEL_WRITER_TRANSPORT = 'Channel Writer';
export const CHANNEL_READER_TRANSPORT = 'Channel Reader';
/** The stored connector property that names a Channel Writer's target channel. */
export const CHANNEL_WRITER_TARGET_PROPERTY = 'channelId';
/** Its value while no target is chosen. */
export const CHANNEL_WRITER_NO_TARGET = 'none';

export const FLOW_MAP_LIMITS = {
  /** Channels of one engine the map lists. */
  maxChannels: 10_000,
  /** Edges of one engine the map lists. */
  maxEdges: 50_000,
  /** The tool's own, smaller caps: one answer must stay under the agent result limit. */
  toolMaxChannels: 300,
  toolMaxEdges: 600,
  /** Engines one organization-wide tool answer covers. */
  toolMaxEngines: 25,
} as const;

/**
 * Said with every map (decision recorded in design.md, CC5): the map is built from stored
 * connector settings only, so a route made in channel code is not on it.
 */
export const FLOW_MAP_CODE_ROUTING_NOTE =
  'This map is built from stored connector settings only. Routing done in channel code ' +
  '(for example a router call in a JavaScript step) is not in the stored inventory and is ' +
  'not shown. On this map codeRouting marks a script only: such a channel may send to channels ' +
  'or systems this map does not list. An address or a target that is not known is shown as such. ' +
  LINKS_MARK_NOTE;

/** How many channels of the engines asked about had their code read. */
export interface CodeReadCounts {
  channels: number;
  read: number;
  partlyRead: number;
  notRead: number;
}
const codeReadWords = ({ channels, read, partlyRead, notRead }: CodeReadCounts): string =>
  `Fivo read the code of ${read} of ${channels} channels` +
  (partlyRead + notRead === 0
    ? ''
    : ` (${partlyRead} ${partlyRead === 1 ? 'was' : 'were'} read in part, ${notRead} not)`) +
  '; the global scripts of the engine are not read yet.';

/**
 * The sentence of the flow map and of the links: what was read and what was not. Without
 * counts (the reader is off, or no gateway reads code) it is FLOW_MAP_CODE_ROUTING_NOTE and that
 * scripts are not read yet.
 */
export function flowMapCodeNote(counts: CodeReadCounts | undefined, of: 'map' | 'links'): string {
  if (counts === undefined) return `${FLOW_MAP_CODE_ROUTING_NOTE} ${SCRIPTS_NOT_READ_YET}`;
  return of === 'map'
    ? `This map is built from stored connector settings only. ${codeReadWords(counts)} What code ` +
        'reads, writes and hands over is in the links between channels, not on this map; channels ' +
        'with a JavaScript Writer, a JavaScript Reader or a JavaScript step are flagged ' +
        'codeRouting and may send to channels or systems this map does not list.'
    : 'These links are built from stored connector settings and from what channel code uses ' +
        `(rules table and route). ${codeReadWords(counts)} A use in code may not run for every ` +
        'message. What was not read or is not known is listed as unknown.';
}

export const FLOW_NODE_KINDS = ['channel', 'endpoint', 'unresolved', 'variable'] as const;
export type FlowNodeKind = (typeof FLOW_NODE_KINDS)[number];
export const FLOW_ENDPOINT_KINDS = ['network', 'database', 'file', 'javascript', 'other'] as const;
export type FlowEndpointKind = (typeof FLOW_ENDPOINT_KINDS)[number];
export const FLOW_EDGE_KINDS = ['inbound', 'channel', 'outbound'] as const;
export type FlowEdgeKind = (typeof FLOW_EDGE_KINDS)[number];

const ShortText = z.string().max(255);

/**
 * One node. `kind` says which fields are filled:
 *   channel     channelRowId, mirthChannelId, name, enabled, classification, setByPerson,
 *               criticality, ownerId, codeRouting
 *   endpoint    direction, endpointKind, scheme, host (null when no address is stored), port
 *   unresolved  target: the channel id a Channel Writer names that the engine does not
 *               list, or null when no target is chosen
 *   variable    target: the expression as stored (a host or a channel id held in a
 *               variable), with direction, scheme and port for a host
 */
export const FlowNodeSchema = z.strictObject({
  id: z.string().max(400),
  kind: z.enum(FLOW_NODE_KINDS),
  channelRowId: Id.nullable(),
  mirthChannelId: ShortText.nullable(),
  name: ShortText.nullable(),
  enabled: z.boolean().nullable(),
  classification: z.enum(ASSET_CLASSIFICATIONS).nullable(),
  /** False while the classification is the default (nobody set it). */
  setByPerson: z.boolean().nullable(),
  criticality: z.enum(ASSET_CRITICALITIES).nullable(),
  /** The owner's member (user) id; never a name. */
  ownerId: Id.nullable(),
  /** True: a JavaScript connector, or a step that is or may hold a script. False: not marked only. */
  codeRouting: z.boolean().nullable(),
  direction: z.enum(['inbound', 'outbound']).nullable(),
  endpointKind: z.enum(FLOW_ENDPOINT_KINDS).nullable(),
  scheme: z.string().max(32).nullable(),
  host: ShortText.nullable(),
  port: z.number().int().min(0).max(65535).nullable(),
  target: ShortText.nullable(),
});
export type FlowNode = z.infer<typeof FlowNodeSchema>;

export const FlowEdgeSchema = z.strictObject({
  /** The connector's row id: one edge per connector. */
  connectorId: Id,
  kind: z.enum(FLOW_EDGE_KINDS),
  from: z.string().max(400),
  to: z.string().max(400),
  /** The channel the connector belongs to. */
  channelRowId: Id,
  metaDataId: z.number().int().nonnegative(),
  transport: ShortText.nullable(),
  /** False: the connector is disabled; it stays on the map. Null: not stored. */
  enabled: z.boolean().nullable(),
  /** The outcome of the connector's last TLS probe (CC2), or null when it was not probed. */
  tlsProbe: z.string().max(32).nullable(),
  probedAt: IsoTime.nullable(),
  /**
   * M34 T2 (D-271): whether the connection counts as encrypted, what that rests on (a probe
   * that answered, else the connector's settings, else nothing) and what the settings say
   * (`absent`: the gateway sent none). A probe and a setting that differ are both here:
   * `tlsProbe` and `encryptionSetting`. Left out only by an answer built before M34 T2.
   */
  encryption: z.enum(CONNECTION_ENCRYPTION_STATES).optional(),
  encryptionBasis: z.enum(CONNECTION_ENCRYPTION_BASES).optional(),
  encryptionSetting: z.enum(CONNECTION_SETTING_WORDS).optional(),
});
export type FlowEdge = z.infer<typeof FlowEdgeSchema>;

/**
 * A channel that counts as PHI with an outbound edge that counts as not encrypted: its last
 * probe found no TLS, or (M34 T2) no probe answered and its settings say plain text. `basis`
 * says which; a setting is not proof.
 */
export const FlowPlaintextExitSchema = z.strictObject({
  engineId: Id,
  channelRowId: Id,
  connectorId: Id,
  classification: z.enum(ASSET_CLASSIFICATIONS),
  setByPerson: z.boolean(),
  to: z.string().max(400),
  /** Left out only by an answer built before M34 T2: then it was a probe. */
  basis: z.enum(['probe', 'setting']).optional(),
});
export type FlowPlaintextExit = z.infer<typeof FlowPlaintextExitSchema>;

export const EngineFlowMapSchema = z.strictObject({
  engineId: Id,
  /** When the stored inventory was last accepted; null: none yet, and the map is empty. */
  asOf: IsoTime.nullable(),
  nodes: z.array(FlowNodeSchema),
  edges: z.array(FlowEdgeSchema),
  plaintextPhiExits: z.array(FlowPlaintextExitSchema),
  /** True: a cap cut the lists; the counts say how much there is. */
  truncated: z.boolean(),
  channelCount: z.number().int().nonnegative(),
  connectorCount: z.number().int().nonnegative(),
});
export type EngineFlowMap = z.infer<typeof EngineFlowMapSchema>;

// ---------------------------------------------------------------------------------------
// The routes for people
// ---------------------------------------------------------------------------------------

export const InventoryChannelParamsSchema = z.object({ orgId: Uuid, channelRowId: Uuid });
export const InventoryEngineParamsSchema = z.object({ orgId: Uuid, engineId: Uuid });
export const InventoryProposalParamsSchema = z.object({ orgId: Uuid, proposalId: Uuid });

/** PUT .../inventory/channels/:channelRowId: the assignment as it should now stand. */
export const SetChannelAssignmentRequestSchema = z.strictObject({
  classification: z.enum(ASSET_CLASSIFICATIONS).nullable(),
  criticality: z.enum(ASSET_CRITICALITIES).nullable(),
  ownerId: Uuid.nullable(),
});
export type SetChannelAssignmentRequest = z.infer<typeof SetChannelAssignmentRequestSchema>;

/** M33 C3: the most channels, or proposals, one bulk request names. */
export const BULK_ASSIGNMENT_MAX = 500;

/**
 * M33 C3. PUT .../inventory/channels: the fields in `set` on every named channel, in one
 * transaction. A field left out stays as it is on each channel; null puts it back to "not
 * set". The request names its rows (never a filter), each once. Setting `no_phi` needs the
 * second yes: `confirmNoPhi` equal to the number of channels.
 */
export const SetChannelAssignmentsRequestSchema = z.strictObject({
  channelRowIds: z.array(Uuid).min(1).max(BULK_ASSIGNMENT_MAX),
  set: z.strictObject({
    classification: z.enum(ASSET_CLASSIFICATIONS).nullable().optional(),
    criticality: z.enum(ASSET_CRITICALITIES).nullable().optional(),
    ownerId: Uuid.nullable().optional(),
  }),
  confirmNoPhi: z.number().int().nonnegative().optional(),
});
export type SetChannelAssignmentsRequest = z.infer<typeof SetChannelAssignmentsRequestSchema>;

/**
 * M33 C3. POST .../inventory/proposals/accept: accepts the named open proposals in one
 * transaction. When any of them proposes `no_phi`, `confirmNoPhi` must be the number of
 * them that do.
 */
export const AcceptProposalsRequestSchema = z.strictObject({
  proposalIds: z.array(Uuid).min(1).max(BULK_ASSIGNMENT_MAX),
  confirmNoPhi: z.number().int().nonnegative().optional(),
});
export type AcceptProposalsRequest = z.infer<typeof AcceptProposalsRequestSchema>;

/** PUT .../inventory/engines/:engineId. */
export const SetEngineAssignmentRequestSchema = z.strictObject({
  criticality: z.enum(ASSET_CRITICALITIES).nullable(),
  ownerId: Uuid.nullable(),
});
export type SetEngineAssignmentRequest = z.infer<typeof SetEngineAssignmentRequestSchema>;

const InventoryProposalSchema = z.strictObject({
  id: Id,
  classification: z.enum(ASSET_CLASSIFICATIONS),
  criticality: z.enum(ASSET_CRITICALITIES),
  /** The agent's own words: for people only. */
  rationale: z.string(),
  proposedByAgentId: Id,
  proposedByAgentName: z.string().nullable(),
  createdAt: IsoTime,
});

const InventoryEngineSchema = z.strictObject({
  id: Id,
  name: z.string(),
  /** The stored product key and version; null until the engine's facts are stored. */
  product: z.string().nullable(),
  version: z.string().nullable(),
  versionSupport: z.enum(ENGINE_VERSION_SUPPORT).nullable(),
  criticality: z.enum(ASSET_CRITICALITIES).nullable(),
  ownerId: Id.nullable(),
  inventoryAsOf: IsoTime.nullable(),
});

const InventoryChannelSchema = z.strictObject({
  id: Id,
  engineId: Id,
  name: z.string(),
  /** M17 F8: the channel's group on its engine; null for a channel in no group. */
  group: z.strictObject({ id: z.string(), name: z.string().nullable() }).nullable(),
  enabled: z.boolean(),
  /** What counts: the person's choice, or `phi` while none is set. */
  classification: z.enum(ASSET_CLASSIFICATIONS),
  setByPerson: z.boolean(),
  criticality: z.enum(ASSET_CRITICALITIES).nullable(),
  ownerId: Id.nullable(),
  updatedAt: IsoTime.nullable(),
  openProposal: InventoryProposalSchema.nullable(),
});

/** GET /orgs/:orgId/compliance/inventory. */
export const InventoryResponseSchema = z.strictObject({
  serverTime: IsoTime,
  /** Whether the caller may set assignments and decide proposals. */
  canManage: z.boolean(),
  engines: z.array(InventoryEngineSchema),
  channels: z.array(InventoryChannelSchema),
  /** The people the caller may name as owner, and the names of the current owners. */
  owners: z.array(z.strictObject({ id: Id, name: z.string() })),
  truncated: z.boolean(),
});
export type InventoryResponse = z.infer<typeof InventoryResponseSchema>;
export type InventoryEngine = z.infer<typeof InventoryEngineSchema>;
export type InventoryChannel = z.infer<typeof InventoryChannelSchema>;

/** GET /orgs/:orgId/compliance/inventory/engines/:engineId/flow. */
export const EngineFlowResponseSchema = z.strictObject({
  serverTime: IsoTime,
  note: z.string(),
  map: EngineFlowMapSchema,
});
export type EngineFlowResponse = z.infer<typeof EngineFlowResponseSchema>;

// ---------------------------------------------------------------------------------------
// fivo_propose_classification (the two read tools are in agent-tools.ts)
// ---------------------------------------------------------------------------------------

export const PROPOSE_CLASSIFICATION_TOOL = 'fivo_propose_classification';

export const ProposeClassificationInputSchema = z.strictObject({
  /** Left out: the token's organization. */
  organizationId: Id.optional(),
  channelRowId: Id.describe('Fivo’s channel row id (fivo_list_channels), never a name.'),
  classification: z
    .enum(ASSET_CLASSIFICATIONS)
    .describe('phi: carries patient data; no_phi: does not; unknown: cannot be told.'),
  criticality: z.enum(ASSET_CRITICALITIES),
  rationale: z
    .string()
    .min(1)
    .max(PROPOSAL_RATIONALE_MAX)
    .describe(
      'Why, in one line of at most 500 characters. No patient data, no message content, ' +
        'no password, key or token.',
    ),
});
export type ProposeClassificationInput = z.infer<typeof ProposeClassificationInputSchema>;

export const ProposeClassificationOutputSchema = z.strictObject({
  proposalId: Id,
  channelRowId: Id,
  engineId: Id,
  status: z.literal('open'),
  summary: z.string(),
});
export type ProposeClassificationOutput = z.infer<typeof ProposeClassificationOutputSchema>;
