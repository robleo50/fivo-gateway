/**
 * M17 F2 part one: the links between the channels of one engine
 * (openspec/changes/m17-channel-links/design.md; D-142). Worked out when read from the
 * stored connector settings, never stored. Every link names its rule and its certainty;
 * there is no score. What the stored settings cannot show is listed as unknown, with a
 * fixed reason, so "no link" and "cannot be known" never look the same.
 *
 * No answer carries channel code, a password or message content: every value here comes
 * from settings that passed the gateway's filter.
 */
import { z } from 'zod';

/** Any UUID-shaped id, as the tools' schemas take them. */
const Id = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i, 'must be a UUID');
/** ISO 8601 in UTC, as Date.prototype.toISOString writes it. */
const IsoTime = z.iso.datetime();
const Count = z.number().int().nonnegative();
/** Names set by people, cut by the builder. */
const Name = z.string().max(200);
/** A folder, a host or a database address as stored (at most 255 characters). */
const Place = z.string().max(255);

export const CHANNEL_LINK_RULES = ['channel_writer', 'folder', 'port'] as const;
export type ChannelLinkRule = (typeof CHANNEL_LINK_RULES)[number];

/** `certain`: a Channel Writer whose stored target is a channel of the engine. Else `likely`. */
export const CHANNEL_LINK_CERTAINTIES = ['certain', 'likely'] as const;
export type ChannelLinkCertainty = (typeof CHANNEL_LINK_CERTAINTIES)[number];

/** Said once wherever a likely link is shown. */
export const CHANNEL_LINK_LIKELY_NOTE =
  'Likely: the settings of both channels point at the same folder or port, but Fivo has ' +
  'not seen a message go from one to the other.';

/** How the file names of a folder link compare; null for the other rules. */
export const CHANNEL_LINK_FILE_NAMES = ['match', 'not_compared'] as const;
export type ChannelLinkFileNames = (typeof CHANNEL_LINK_FILE_NAMES)[number];

export const CHANNEL_LINK_UNKNOWN_REASONS = [
  'javascript_connector',
  'javascript_step',
  'variable_target',
  'variable_address',
  'no_target',
  'target_not_listed',
] as const;
export type ChannelLinkUnknownReason = (typeof CHANNEL_LINK_UNKNOWN_REASONS)[number];

export const CHANNEL_RELATED_KINDS = [
  'folder_written',
  'folder_read',
  'outside_host',
  'database',
] as const;
export type ChannelRelatedKind = (typeof CHANNEL_RELATED_KINDS)[number];

/**
 * The column names that count as a message ID column, compared with letters and digits
 * only and in lower case (MSG_ID, MsgId and msgid are the same name).
 */
export const MESSAGE_ID_COLUMN_NAMES = [
  'msgid',
  'messageid',
  'messagecontrolid',
  'controlid',
  'msh10',
] as const;

export const CHANNEL_LINK_LIMITS = {
  /** Channels of one engine the links are worked out for. */
  maxChannels: 10_000,
  /** Connectors of one engine that are read. */
  maxConnectors: 60_000,
  /** Links of one engine. */
  maxLinks: 20_000,
  /** Links one folder or one port may give: a place shared by very many channels stops here. */
  maxLinksPerPlace: 1_000,
  /** Related groups, and the members one group lists (its `memberCount` is not cut). */
  maxRelated: 5_000,
  maxRelatedMembers: 100,
  /** Unknown rows. */
  maxUnknown: 20_000,
} as const;

/** One end of a link: a channel and its connector. */
export const ChannelLinkEndSchema = z.strictObject({
  channelRowId: Id,
  channelName: Name,
  channelEnabled: z.boolean().nullable(),
  /** Null only for the target of a Channel Writer whose source connector is not stored. */
  connectorId: Id.nullable(),
  metaDataId: Count.nullable(),
  connectorName: Name.nullable(),
  transport: Name.nullable(),
  connectorEnabled: z.boolean().nullable(),
});
export type ChannelLinkEnd = z.infer<typeof ChannelLinkEndSchema>;

export const ChannelLinkSchema = z.strictObject({
  rule: z.enum(CHANNEL_LINK_RULES),
  certainty: z.enum(CHANNEL_LINK_CERTAINTIES),
  from: ChannelLinkEndSchema,
  to: ChannelLinkEndSchema,
  /** `folder`: the file scheme (file, ftp, ...). `port`: tcp, dicom or http. Else null. */
  scheme: z.string().max(32).nullable(),
  /** `folder`: the folder as the writer has it. `port`: the address the sender uses. Else null. */
  place: Place.nullable(),
  port: z.number().int().nullable(),
  fileNames: z.enum(CHANNEL_LINK_FILE_NAMES).nullable(),
  /** True: both channels and both connectors are enabled. A link that is off stays listed. */
  active: z.boolean(),
});
export type ChannelLink = z.infer<typeof ChannelLinkSchema>;

/** A connector of a channel, as a member of a related group. */
export const ChannelRelatedMemberSchema = z.strictObject({
  channelRowId: Id,
  channelName: Name,
  connectorId: Id,
  metaDataId: Count,
});

/** Channels that use one place. Related, not a flow: no link is made by it. */
export const ChannelRelatedGroupSchema = z.strictObject({
  kind: z.enum(CHANNEL_RELATED_KINDS),
  scheme: z.string().max(32).nullable(),
  place: Place,
  port: z.number().int().nullable(),
  /** The channels that use the place. */
  channelCount: Count,
  /** Their connectors, by channel; at most CHANNEL_LINK_LIMITS.maxRelatedMembers. */
  members: z.array(ChannelRelatedMemberSchema).max(CHANNEL_LINK_LIMITS.maxRelatedMembers),
  memberCount: Count,
});
export type ChannelRelatedGroup = z.infer<typeof ChannelRelatedGroupSchema>;

/** A connector or a channel whose links cannot be known, and why. */
export const ChannelLinkUnknownSchema = z.strictObject({
  reason: z.enum(CHANNEL_LINK_UNKNOWN_REASONS),
  channelRowId: Id,
  channelName: Name,
  /** Null for `javascript_step`, which is about the channel. */
  connectorId: Id.nullable(),
  metaDataId: Count.nullable(),
  connectorName: Name.nullable(),
  transport: Name.nullable(),
  /** The variable, or the channel id that is not listed; never resolved. */
  target: Place.nullable(),
});
export type ChannelLinkUnknown = z.infer<typeof ChannelLinkUnknownSchema>;

export const ChannelWithoutIdColumnSchema = z.strictObject({
  channelRowId: Id,
  channelName: Name,
  enabled: z.boolean().nullable(),
});
export type ChannelWithoutIdColumn = z.infer<typeof ChannelWithoutIdColumnSchema>;

export const EngineChannelLinksSchema = z.strictObject({
  engineId: Id,
  /** When the inventory was last stored; null: none yet, every list is empty. */
  asOf: IsoTime.nullable(),
  links: z.array(ChannelLinkSchema),
  related: z.array(ChannelRelatedGroupSchema),
  unknown: z.array(ChannelLinkUnknownSchema),
  noIdColumn: z.array(ChannelWithoutIdColumnSchema),
  /** True: a cap of CHANNEL_LINK_LIMITS was reached, so a list is not complete. */
  truncated: z.boolean(),
  channelCount: Count,
  connectorCount: Count,
});
export type EngineChannelLinks = z.infer<typeof EngineChannelLinksSchema>;

/**
 * M17 F3: what the drawing of the flow says about one channel, beside the links
 * (openspec/changes/m17-flow-diagram/design.md, decision 1). The page joins it to the flow
 * map and the links by `channelRowId`. Only the route for people carries it; the tool's
 * answer is as it was.
 */
export const EngineLinksChannelSchema = z.strictObject({
  channelRowId: Id,
  /** The channel's group on the engine; null: none, the engine's Default Group. */
  group: z.strictObject({ id: Place, name: Place.nullable() }).nullable(),
  /** The last state the gateway reported, as the engine page shows it; null: none yet. */
  state: z.string().max(64).nullable(),
  /** When that state was last written. Not the time the channel entered the state. */
  stateAt: IsoTime.nullable(),
  /** The last saved version Fivo saw. Not known to be the version that runs. */
  revision: z.number().int().nullable(),
  /** When the engine says the channel was last saved. */
  lastModified: IsoTime.nullable(),
});
export type EngineLinksChannel = z.infer<typeof EngineLinksChannelSchema>;

/** GET /orgs/:orgId/compliance/inventory/engines/:engineId/links. */
export const EngineChannelLinksResponseSchema = z.strictObject({
  serverTime: IsoTime,
  /**
   * M17 F3: one row per channel the links were worked out for (the same rows, the same cap),
   * by `channelRowId`. Empty while there is no stored inventory.
   */
  channels: z.array(EngineLinksChannelSchema),
  /** FLOW_MAP_CODE_ROUTING_NOTE: links made in channel code are not in the stored settings. */
  note: z.string(),
  likelyNote: z.string(),
  links: EngineChannelLinksSchema,
});
export type EngineChannelLinksResponse = z.infer<typeof EngineChannelLinksResponseSchema>;

/** What one call of fivo_list_channel_links pages over. */
export const CHANNEL_LINK_INCLUDES = ['links', 'related', 'unknown', 'no_id_column'] as const;
export type ChannelLinkInclude = (typeof CHANNEL_LINK_INCLUDES)[number];

/** The counts of the first page, under the call's channel filter. */
export const ChannelLinkCountsSchema = z.strictObject({
  links: Count,
  certain: Count,
  likely: Count,
  active: Count,
  related: Count,
  unknown: Count,
  noIdColumn: Count,
});
export type ChannelLinkCounts = z.infer<typeof ChannelLinkCountsSchema>;
