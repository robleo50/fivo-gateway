/**
 * M35 O2, task 2.5 (openspec/changes/topology-script-reader, "Channel documentation"): the one
 * answer to "what does this channel read and write". The channel page and the tool
 * `fivo_channel_uses` give the same `ChannelUses`, made by one function
 * (packages/domain/src/channel-uses.ts). Its objects are those of the Topology map, by the same ids.
 *
 * Not known, not read and "uses nothing" are three different things: a use with the state
 * `not_known`, a script with the state `not_read`, and a script with the state `no_use`.
 */
import { z } from 'zod';
import {
  CHANNEL_LINK_CERTAINTIES,
  CHANNEL_LINK_LIMITS,
  CHANNEL_LINK_RULES,
  ChannelLinkUnknownSchema,
  ScriptPlaceSchema,
} from './channel-links';
import {
  CODE_NOT_KNOWN_REASONS,
  CODE_NOT_READ_REASONS,
  CODE_OPERATIONS,
  CODE_SCRIPT_STATES,
  CODE_STATES,
  CODE_STATE_REASONS,
  CODE_SURE,
  LINKS_MARK_NOTE,
  SCRIPTS_NOT_READ_YET,
} from './code-uses';
import {
  TOPOLOGY_OBJECT_KINDS,
  TOPOLOGY_USE_DIRECTIONS,
  TopologyCodeUseSchema,
  TopologyObjectSchema,
} from './topology';

const Id = z.string().min(1).max(200);
const Name = z.string().max(255);
const ObjectId = z.string().min(1).max(300);
const Count = z.number().int().min(0);
const IsoTime = z.iso.datetime();

/** Rows of one answer. What a limit leaves out is counted in `leftOut`. */
export const CHANNEL_USES_LIMITS = {
  sources: 50,
  destinations: 250,
  uses: 500,
  scripts: 500,
  before: 250,
  after: 250,
  unknown: 100,
} as const;
export type ChannelUsesList = keyof typeof CHANNEL_USES_LIMITS;

/** Where a fact comes from: a connector's settings, its own SQL, or a script. */
export const CHANNEL_USE_ORIGINS = ['setting', 'statement', 'code'] as const;
export type ChannelUseOrigin = (typeof CHANNEL_USE_ORIGINS)[number];

/** The rules of the channel links, and the one that finds a channel of another engine. */
export const CHANNEL_NEIGHBOUR_RULES = [...CHANNEL_LINK_RULES, 'engine_address'] as const;

export const CHANNEL_USES_NOTE =
  'Origin setting: from the stored connector settings. Origin statement or code: found by ' +
  'reading the SQL and the scripts; a line of code may not run for every message, so a use ' +
  'in code says what the channel can do, not what it did. The global scripts are not read yet.';
/** Beside the state `not_read`: what is missing, and what the listed uses then are. */
export const CHANNEL_USES_NOT_READ_NOTE =
  'The code of this channel was not read: only what its settings say is here, and it may ' +
  'read and write more. The global scripts are not read yet.';
/** The same with the reader off (`switched_off`): what the lists are, and what they are not. */
export const CHANNEL_USES_OFF_NOTE =
  `${SCRIPTS_NOT_READ_YET} Only what the settings of the channel name is here. The lists uses ` +
  'and scripts are empty for every channel until then: an empty list is no finding. A channel ' +
  `with a script or with SQL may read and write more, and its links may be incomplete. ${LINKS_MARK_NOTE}`;
export const CHANNEL_USES_EARLIER_NOTE =
  'The code of this channel was not read the last time. The uses with the origin statement or ' +
  'code are from an earlier read and may have changed. A line of code may not run for every ' +
  'message. The global scripts are not read yet.';
export const channelUsesNote = (code: {
  state: string;
  reason?: string | null;
  earlierUses: boolean;
}): string =>
  code.reason === 'switched_off' && !code.earlierUses
    ? CHANNEL_USES_OFF_NOTE
    : code.state !== 'not_read'
      ? CHANNEL_USES_NOTE
      : code.earlierUses
        ? CHANNEL_USES_EARLIER_NOTE
        : CHANNEL_USES_NOT_READ_NOTE;

const ConnectorFields = {
  connectorId: Id.nullable(),
  /** The connector's number in the channel (0 is the source); null: a script of the channel. */
  metaDataId: Count.nullable(),
  connectorName: Name.nullable(),
};

/**
 * What one connector's settings say it reads or writes. A connector that is a script is not here
 * when `scripts` has it.
 */
export const ChannelSettingUseSchema = z.strictObject({
  /** An object of `objects`, or `channel:<row id>`. */
  object: ObjectId,
  origin: z.literal('setting'),
  /** `not_known`: the address is held in a variable, or the settings do not say it. */
  sure: z.enum(['found', 'not_known']),
  ...ConnectorFields,
  transport: Name.nullable(),
  kind: z.enum(TOPOLOGY_OBJECT_KINDS),
  direction: z.enum(TOPOLOGY_USE_DIRECTIONS),
  /** Whether the connector is on; null: not known. */
  on: z.boolean().nullable(),
});
export type ChannelSettingUse = z.infer<typeof ChannelSettingUseSchema>;

/** What a statement or a script uses. `script.on` false: that part is switched off. */
export const ChannelCodeUseSchema = z.strictObject({
  object: ObjectId,
  origin: z.enum(['statement', 'code']),
  sure: z.enum(CODE_SURE),
  /** With `sure` not_known: why. */
  reason: z.enum(CODE_NOT_KNOWN_REASONS).optional(),
  ...ConnectorFields,
  script: ScriptPlaceSchema,
  kind: z.enum(TOPOLOGY_OBJECT_KINDS),
  operation: z.enum(CODE_OPERATIONS),
  oneOf: z.literal(true).optional(),
  tables: TopologyCodeUseSchema.shape.tables,
  tablesNotKnown: Count.optional(),
  encryption: TopologyCodeUseSchema.shape.encryption,
});
export type ChannelCodeUse = z.infer<typeof ChannelCodeUseSchema>;

const LinkSide = z.strictObject({
  ...ConnectorFields,
  /** Given when this end was found in SQL or a script. */
  script: ScriptPlaceSchema.optional(),
});
/** A channel that hands messages to this one (`before`), or takes them from it (`after`). */
export const ChannelNeighbourSchema = z.strictObject({
  channelRowId: Id,
  channelName: Name,
  engineId: Id,
  engineName: Name,
  rule: z.enum(CHANNEL_NEIGHBOUR_RULES),
  certainty: z.enum(CHANNEL_LINK_CERTAINTIES),
  origin: z.enum(CHANNEL_USE_ORIGINS),
  /** The end on this channel, and the end on the other one. */
  here: LinkSide,
  there: LinkSide,
  /** The object it goes through, when it is in `objects`. */
  through: ObjectId.optional(),
  tables: z.array(z.string().max(512)).max(CHANNEL_LINK_LIMITS.maxLinkTables).optional(),
  tableCount: Count.optional(),
  oneOf: z.literal(true).optional(),
  /** False: switched off. Null: not known. */
  active: z.boolean().nullable(),
});
export type ChannelNeighbour = z.infer<typeof ChannelNeighbourSchema>;

/** One script of the channel: it uses something, uses nothing, or was not read. */
export const ChannelScriptSchema = z.strictObject({
  metaDataId: Count.nullable(),
  connectorName: Name.nullable(),
  script: ScriptPlaceSchema,
  state: z.enum(CODE_SCRIPT_STATES),
  reason: z.enum(CODE_NOT_READ_REASONS).optional(),
});
export type ChannelScript = z.infer<typeof ChannelScriptSchema>;

const ListCounts = z.strictObject({
  sources: Count,
  destinations: Count,
  uses: Count,
  scripts: Count,
  before: Count,
  after: Count,
  unknown: Count,
});

export const ChannelUsesSchema = z.strictObject({
  channel: z.strictObject({
    channelRowId: Id,
    name: Name,
    enabled: z.boolean().nullable(),
    engineId: Id,
    engineName: Name,
  }),
  /** When the engine's inventory was last stored; null: none yet. */
  inventoryAsOf: IsoTime.nullable(),
  /** channelUsesNote: what a use in code says, or that the code was not read. */
  note: z.string().max(1024),
  likelyNote: z.string().max(1024),
  code: z.strictObject({
    state: z.enum(CODE_STATES),
    /** Null for `read` only. */
    reason: z.enum(CODE_STATE_REASONS).nullable(),
    /** The channel version the uses are of; null: never read. */
    revision: z.number().int().nullable(),
    /** Null while the last read did not succeed. */
    lastReadAt: IsoTime.nullable(),
    /**
     * The scripts that run, and those of them that were not read to their end. Null while
     * nothing is read: they were not counted, which is not 0.
     */
    scripts: Count.nullable(),
    scriptsNotRead: Count.nullable(),
    /** True: the code was not read, and `uses` holds what an earlier read found. */
    earlierUses: z.boolean(),
  }),
  /** The own uses of the engine's global scripts are not read yet. */
  globalScripts: z.literal('not_read'),
  /** What the rows below name, each once. Its counts are over the whole engine. */
  objects: z.array(TopologyObjectSchema.omit({ depth: true })),
  sources: z.array(ChannelSettingUseSchema).max(CHANNEL_USES_LIMITS.sources),
  destinations: z.array(ChannelSettingUseSchema).max(CHANNEL_USES_LIMITS.destinations),
  uses: z.array(ChannelCodeUseSchema).max(CHANNEL_USES_LIMITS.uses),
  scripts: z.array(ChannelScriptSchema).max(CHANNEL_USES_LIMITS.scripts),
  before: z.array(ChannelNeighbourSchema).max(CHANNEL_USES_LIMITS.before),
  after: z.array(ChannelNeighbourSchema).max(CHANNEL_USES_LIMITS.after),
  /** What keeps the links of this channel from being whole, with a fixed reason. */
  unknown: z.array(ChannelLinkUnknownSchema).max(CHANNEL_USES_LIMITS.unknown),
  /** Rows of each list that this answer does not hold. */
  leftOut: ListCounts,
  /** True: a limit over the whole engine was reached, so a list may lack rows not counted. */
  truncated: z.boolean(),
});
export type ChannelUses = z.infer<typeof ChannelUsesSchema>;

/** GET /orgs/:orgId/engines/:engineId/channels/:channelRowId/uses. */
export const ChannelUsesResponseSchema = z.strictObject({
  serverTime: IsoTime,
  uses: ChannelUsesSchema,
});
export type ChannelUsesResponse = z.infer<typeof ChannelUsesResponseSchema>;
