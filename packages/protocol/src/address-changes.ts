import { z } from 'zod';
import { ChannelChangeWhoSchema } from './channel-changes';

// Passive address history (openspec/changes/passive-address-history, D-266): which address a
// channel's outgoing connection used before and after a save. Fivo records it and points out
// an address that is new. Nobody approves, confirms or reviews anything here. Addresses are
// a host and a port only: never a path, a query, a user name or a password.

const Id = z.uuid();
const IsoTime = z.iso.datetime();
const Name = z.string().max(255);

/** An outside address counts as new when the engine did not use it in this many days before. */
export const ADDRESS_NEW_AFTER_DAYS = 90;

export const ADDRESS_CHANGE_LIMITS = { defaultPage: 50, maxPage: 200, maxSearch: 100 } as const;

/** added: a connection appeared. changed: its address is another one. removed: it is gone. */
export const ADDRESS_CHANGE_KINDS = ['added', 'changed', 'removed'] as const;
export type AddressChangeKind = (typeof ADDRESS_CHANGE_KINDS)[number];

/** What stands at one side of a change. `at_run_time`: built when a message runs, so no host. */
export const AddressSideSchema = z.strictObject({
  state: z.enum(['address', 'at_run_time', 'none']),
  /** Null unless `state` is `address`, and for a reader who is not shown addresses. */
  host: Name.nullable(),
  port: z.number().int().min(0).max(65535).nullable(),
  /** Null: not known. */
  encrypted: z.boolean().nullable(),
});
export type AddressSide = z.infer<typeof AddressSideSchema>;

export const AddressChangeSchema = z.strictObject({
  id: Id,
  engineId: Id,
  engineName: Name,
  channelRowId: Id,
  channelName: Name,
  /** The connection's number in the channel (0 is the source) and its name in the engine. */
  connector: z.number().int().min(0),
  connectorName: Name.nullable(),
  connectorEnabled: z.boolean().nullable(),
  kind: z.enum(ADDRESS_CHANGE_KINDS),
  before: AddressSideSchema,
  after: AddressSideSchema,
  /** True: outside the network and not used by this engine in the 90 days before. */
  isNew: z.boolean(),
  /** The channel version that holds the change; null when it is not known. */
  revision: z.number().int().nullable(),
  /** `saved`: the engine's own time of the save; `seen`: when Fivo saw it. */
  at: IsoTime,
  atKind: z.enum(['saved', 'seen']),
  who: ChannelChangeWhoSchema,
});
export type AddressChange = z.infer<typeof AddressChangeSchema>;

/** GET /orgs/:orgId/compliance/changes/addresses. */
export const AddressChangesQuerySchema = z.strictObject({
  from: IsoTime.optional(),
  to: IsoTime.optional(),
  engine: Id.optional(),
  /** Part of a channel name, a connection name or a host. */
  q: z.string().max(ADDRESS_CHANGE_LIMITS.maxSearch).optional(),
  /** Only addresses that were new. */
  newOnly: z.enum(['true']).optional(),
  cursor: z.string().max(200).optional(),
  limit: z.coerce.number().int().min(1).max(ADDRESS_CHANGE_LIMITS.maxPage).optional(),
});
export type AddressChangesQuery = z.infer<typeof AddressChangesQuerySchema>;

export const AddressChangesResponseSchema = z.strictObject({
  serverTime: IsoTime,
  from: IsoTime,
  to: IsoTime,
  /** When Fivo began to record addresses for what the caller sees; null: nothing yet. */
  recordedSince: IsoTime.nullable(),
  /** Newest first; one page. */
  changes: z.array(AddressChangeSchema).max(ADDRESS_CHANGE_LIMITS.maxPage),
  nextCursor: z.string().nullable(),
  /** Under all the filters of the call, whatever the page. */
  total: z.number().int().min(0),
  /** New addresses under the same filters, `newOnly` left aside. */
  newTotal: z.number().int().min(0),
});
export type AddressChangesResponse = z.infer<typeof AddressChangesResponseSchema>;
