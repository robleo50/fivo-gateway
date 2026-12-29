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
import {
  CODE_NOT_KNOWN_REASONS,
  CODE_NOT_READ_REASONS,
  CODE_OPERATIONS,
  CODE_SCRIPT_KINDS,
  CODE_STATE_REASONS,
  CODE_STATES,
  CODE_USE_KINDS,
} from './code-uses';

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

/**
 * `table` and `route` are found in channel code and in the SQL of database connectors (M35 O2,
 * topology-script-reader): a channel writes to a table another one reads, and code hands a
 * message to a channel. Both are always `likely`.
 */
export const CHANNEL_LINK_RULES = ['channel_writer', 'folder', 'port', 'table', 'route'] as const;
export type ChannelLinkRule = (typeof CHANNEL_LINK_RULES)[number];

/** `certain`: a Channel Writer whose stored target is a channel of the engine. Else `likely`. */
export const CHANNEL_LINK_CERTAINTIES = ['certain', 'likely'] as const;
export type ChannelLinkCertainty = (typeof CHANNEL_LINK_CERTAINTIES)[number];

/** Said once wherever a likely link is shown. */
export const CHANNEL_LINK_LIKELY_NOTE =
  'Likely: the settings of both channels point at the same folder or port, but Fivo has ' +
  'not seen a message go from one to the other.';

/** The same, where the code of channels was read as well. */
export const CHANNEL_LINK_LIKELY_CODE_NOTE =
  'Likely: the settings or the code of both channels point at the same folder, port or ' +
  'table, or the code of one hands the message to the other. A line of code may not run for ' +
  'every message, and Fivo has not seen a message go from one to the other.';

export const channelLinkLikelyNote = (isCodeRead: boolean): string =>
  isCodeRead ? CHANNEL_LINK_LIKELY_CODE_NOTE : CHANNEL_LINK_LIKELY_NOTE;

/** How the file names of a folder link compare; null for the other rules. */
export const CHANNEL_LINK_FILE_NAMES = ['match', 'not_compared'] as const;
export type ChannelLinkFileNames = (typeof CHANNEL_LINK_FILE_NAMES)[number];

export const CHANNEL_LINK_UNKNOWN_REASONS = [
  'javascript_connector',
  /** A step or rule that is a script, or may hold one (an iterator, an external script). */
  'javascript_step',
  'variable_target',
  'variable_address',
  'no_target',
  'target_not_listed',
  // Found in code (M35 O2).
  /** Two channels of the engine have the name that code hands a message to. */
  'target_name_twice',
  /** A script that runs was not read, or not to its end (`because`). */
  'script_not_read',
  /** A use in code whose address is not known (`because`, `target`: the variable's name). */
  'code_address_not_known',
  /** A use of a known database whose table is made when the code runs. */
  'code_table_not_known',
  /**
   * Code uses a known place that a channel of this engine may use as well (a folder, a file
   * server, a socket or a web address of the engine itself), and no rule compares it. One row
   * per script and kind (`useKind`); the place itself is with the uses.
   */
  'code_place_not_compared',
  /** The gateway found more than it could send, so the uses of the channel are not all here. */
  'code_left_out',
  /** The uses are those of an earlier read; the channel's code was not read since (`codeReason`). */
  'code_not_read',
] as const;
export type ChannelLinkUnknownReason = (typeof CHANNEL_LINK_UNKNOWN_REASONS)[number];

export const CHANNEL_RELATED_KINDS = [
  'folder_written',
  'folder_read',
  'outside_host',
  'database',
  /** One table, by its database and its name (`table`): found in code and in SQL. */
  'table',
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
  /** Uses in code of one engine that are read, and scripts that were not read. */
  maxCodeUses: 60_000,
  /** Tables one link names; `tableCount` is not cut. */
  maxLinkTables: 50,
} as const;

const ScriptPlaceFields = {
  script: z.enum(CODE_SCRIPT_KINDS),
  /** The number of the step or rule; inside an iterator, the numbers from the outside in. */
  step: z.array(Count).max(8).optional(),
  /** The code template it stands in; `line` is then a line of the template. */
  template: z.string().max(128).optional(),
  line: Count.optional(),
};
/** Where in a channel something was found in code. Never the code itself. */
export const ScriptPlaceSchema = z.strictObject({
  ...ScriptPlaceFields,
  /** False: the script, the step, the rule or the connector is switched off. */
  on: z.boolean(),
});
export type ScriptPlace = z.infer<typeof ScriptPlaceSchema>;

/** One end of a link: a channel and its connector. */
export const ChannelLinkEndSchema = z.strictObject({
  channelRowId: Id,
  channelName: Name,
  channelEnabled: z.boolean().nullable(),
  /**
   * Null for a channel script (`script` names it), and for a target channel whose source
   * connector is not stored.
   */
  connectorId: Id.nullable(),
  metaDataId: Count.nullable(),
  connectorName: Name.nullable(),
  transport: Name.nullable(),
  connectorEnabled: z.boolean().nullable(),
  /** Given when this end was found in code or SQL: the first place of it. */
  script: ScriptPlaceSchema.optional(),
});
export type ChannelLinkEnd = z.infer<typeof ChannelLinkEndSchema>;

export const ChannelLinkSchema = z.strictObject({
  rule: z.enum(CHANNEL_LINK_RULES),
  certainty: z.enum(CHANNEL_LINK_CERTAINTIES),
  from: ChannelLinkEndSchema,
  to: ChannelLinkEndSchema,
  /** `folder`: the file scheme (file, ftp, ...). `port`: tcp, dicom or http. Else null. */
  scheme: z.string().max(32).nullable(),
  /**
   * `folder`: the folder as the writer has it. `port`: the address the sender uses. `table`:
   * the database. Else null.
   */
  place: Place.nullable(),
  port: z.number().int().nullable(),
  fileNames: z.enum(CHANNEL_LINK_FILE_NAMES).nullable(),
  /** True: both channels and both connectors are enabled. A link that is off stays listed. */
  active: z.boolean(),
  /** `table` only: the tables both channels use, each with its database. */
  tables: z
    .array(z.strictObject({ database: Place, table: z.string().max(512) }))
    .max(CHANNEL_LINK_LIMITS.maxLinkTables)
    .optional(),
  tableCount: Count.optional(),
  /** The code can use any one of several addresses, and this is one of them. */
  oneOf: z.literal(true).optional(),
});
export type ChannelLink = z.infer<typeof ChannelLinkSchema>;

/** A connector of a channel, as a member of a related group. */
export const ChannelRelatedMemberSchema = z.strictObject({
  channelRowId: Id,
  channelName: Name,
  /** Null for a channel script: `script` names it. */
  connectorId: Id.nullable(),
  metaDataId: Count.nullable(),
  script: ScriptPlaceSchema.optional(),
  /** What code or SQL does with the place; absent for a member known by its settings alone. */
  operations: z.array(z.enum(CODE_OPERATIONS)).max(CODE_OPERATIONS.length).optional(),
});
export type ChannelRelatedMember = z.infer<typeof ChannelRelatedMemberSchema>;

/** Channels that use one place. Related, not a flow: no link is made by it. */
export const ChannelRelatedGroupSchema = z.strictObject({
  kind: z.enum(CHANNEL_RELATED_KINDS),
  scheme: z.string().max(32).nullable(),
  place: Place,
  port: z.number().int().nullable(),
  /** `table` only; `place` is its database. */
  table: z.string().max(512).optional(),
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
  /** Null for a row about the channel or a channel script. */
  connectorId: Id.nullable(),
  metaDataId: Count.nullable(),
  connectorName: Name.nullable(),
  transport: Name.nullable(),
  /** The variable, or the channel id that is not listed; never resolved. */
  target: Place.nullable(),
  /** The script the row is about, when it is about one. */
  script: ScriptPlaceSchema.optional(),
  /** What the use in code is of. */
  useKind: z.enum(CODE_USE_KINDS).optional(),
  /** Why the script was not read, or why the address of the use is not known. */
  because: z
    .enum([...new Set([...CODE_NOT_READ_REASONS, ...CODE_NOT_KNOWN_REASONS]), 'port_not_given'])
    .optional(),
  /** Why the code of the channel was not read. */
  codeReason: z.enum(CODE_STATE_REASONS).optional(),
});
export type ChannelLinkUnknown = z.infer<typeof ChannelLinkUnknownSchema>;

export const ChannelWithoutIdColumnSchema = z.strictObject({
  channelRowId: Id,
  channelName: Name,
  enabled: z.boolean().nullable(),
});
export type ChannelWithoutIdColumn = z.infer<typeof ChannelWithoutIdColumnSchema>;

/**
 * True when the row can hide a link between channels. Only a mail server that is not known
 * cannot: no channel of an engine receives from one by the code of another. A web address
 * that is not known can be the engine's own.
 */
export const mayHideLinks = (row: Pick<ChannelLinkUnknown, 'reason' | 'useKind'>): boolean =>
  !(row.reason === 'code_address_not_known' && row.useKind === 'mail');

/** How much of the channel code of an engine was read. */
export const ChannelLinksCodeSchema = z.strictObject({
  state: z.enum(CODE_STATES),
  reason: z.enum(CODE_STATE_REASONS).nullable(),
  channels: Count,
  read: Count,
  partlyRead: Count,
  notRead: Count,
  /** The own uses of the engine's global scripts are not read yet. */
  globalScripts: z.literal('not_read'),
  /** Pairs of a writer and a reader of one table that a limit left out. */
  linksLeftOut: Count,
  /** True: with `truncated`, the limit cut only what code gave; the links of the settings are whole. */
  cutInCodeOnly: z.boolean(),
});
export type ChannelLinksCode = z.infer<typeof ChannelLinksCodeSchema>;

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
  /** Absent: no gateway that reads code serves the engine, and nothing here is from code. */
  code: ChannelLinksCodeSchema.optional(),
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
  /** flowMapCodeNote: what was read of the channels' code and what was not. */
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
