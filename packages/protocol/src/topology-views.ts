import { z } from 'zod';
import { TOPOLOGY_LAYERS } from './topology';

// M34 T5b (openspec/changes/topology-map, task 3.4; migration 0166): the saved views of the
// Topology map. A person saves the map of one engine under a name, for themselves or for
// their organization, and can send its address as a link.
//
// What is stored is ids, layer names, numbers and a plain-text name, and nothing else: the
// schemas are strict, every list has a limit and the whole has a size limit. No host, no
// channel name and no finding can be stored. A view keeps a map and gives no access: the api
// answers with the ids the reader may read, and says when it left some out.

export const TOPOLOGY_VIEW_LIMITS = {
  /** Views one person may keep in one organization. */
  maxPerPerson: 50,
  nameLength: 80,
  /** Objects a view may hold open (the page's own limit). */
  maxOpen: 100,
  /** Objects whose place a view keeps. */
  maxPlaces: 2_000,
  /** The stored view as JSON text, in bytes. The table refuses more than 100,000. */
  maxBytes: 90_000,
  /** Views one answer lists. */
  maxListed: 500,
} as const;

const Id = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i, 'must be a UUID');

/**
 * The id of an object as a view may keep it: `channel:` or `place:` with a row id,
 * `object:` with the hash of an object (M35 O1), or `group:` with the group's id on the engine. Letters, digits and hyphens only: no dot, no
 * slash and no space, so that no host name, address or sentence fits.
 */
export const TOPOLOGY_VIEW_OBJECT =
  /^(?:(?:channel|place):[0-9a-f-]{36}|object:[0-9a-f]{32}|group:[A-Za-z0-9-]{1,64})$/;
const ViewObject = z.string().regex(TOPOLOGY_VIEW_OBJECT);

/** A whole number of the drawing: far more room than any map needs. */
const Coordinate = z.number().int().min(-10_000_000).max(10_000_000);

/** One line of plain text: no control character, and no space at either end. */
export const TopologyViewNameSchema = z
  .string()
  .min(1)
  .max(TOPOLOGY_VIEW_LIMITS.nameLength)
  // eslint-disable-next-line no-control-regex
  .regex(/^[^\u0000-\u001f\u007f-\u009f\u2028\u2029]+$/, 'must be one line of plain text')
  .refine((name) => name === name.trim(), 'must not start or end with a space');

/** The two views of the map (M35 O1): channels only, or with every source and destination. */
export const TOPOLOGY_SHOWS = ['channels', 'objects'] as const;
export type TopologyShow = (typeof TOPOLOGY_SHOWS)[number];

/** The map as a view keeps it. */
export const TopologyViewContentSchema = z
  .strictObject({
    /** The start object; null: the whole engine. */
    start: ViewObject.nullable(),
    /** `all`, or the opened objects in the order they were opened. */
    open: z.union([z.literal('all'), z.array(ViewObject).max(TOPOLOGY_VIEW_LIMITS.maxOpen)]),
    /** The layers that are on. */
    layers: z.array(z.enum(TOPOLOGY_LAYERS)).max(TOPOLOGY_LAYERS.length),
    /** Where each object stands: x, y and the number of its group's area. */
    places: z
      .record(ViewObject, z.tuple([Coordinate, Coordinate, z.number().int().min(0).max(10_000)]))
      .refine(
        (places) => Object.keys(places).length <= TOPOLOGY_VIEW_LIMITS.maxPlaces,
        `at most ${TOPOLOGY_VIEW_LIMITS.maxPlaces} places`,
      ),
    /** The zoom and where the map stands in its frame; null: fitted when opened. */
    viewport: z
      .strictObject({
        k: z.number().min(0.02).max(2),
        x: z.number().min(-100_000_000).max(100_000_000),
        y: z.number().min(-100_000_000).max(100_000_000),
      })
      .nullable(),
    /**
     * M35 O1: which of the two views of the map it is. Absent: saved before the map had two
     * views; it opens as Sources and destinations (`objects`).
     */
    show: z.enum(TOPOLOGY_SHOWS).optional(),
    /** The switched-off parts are hidden; absent: they are drawn. */
    off: z.literal('hidden').optional(),
  })
  .refine(
    (view) => JSON.stringify(view).length <= TOPOLOGY_VIEW_LIMITS.maxBytes,
    'the view is too large',
  );
export type TopologyViewContent = z.infer<typeof TopologyViewContentSchema>;

/** A saved view as the api answers it: what the reader may read of it. */
export const TopologyViewSchema = z.strictObject({
  id: Id,
  engineId: Id,
  name: TopologyViewNameSchema,
  shared: z.boolean(),
  /** True: the reader saved it. */
  mine: z.boolean(),
  /** True: the reader may rename and remove it (its owner, or an admin for a shared view). */
  canChange: z.boolean(),
  /**
   * True: the view holds objects the reader does not read, or that are gone from the engine.
   * They are left out of `view`; how many and which is not said.
   */
  outOfReach: z.boolean(),
  view: TopologyViewContentSchema,
  updatedAt: z.iso.datetime(),
});
export type TopologyView = z.infer<typeof TopologyViewSchema>;

export const TopologyViewListParamsSchema = z.strictObject({ orgId: Id, engineId: Id });
export const TopologyViewParamsSchema = z.strictObject({ orgId: Id, viewId: Id });

/** GET /orgs/:orgId/topology/engines/:engineId/views */
export const TopologyViewListResponseSchema = z.strictObject({
  views: z.array(TopologyViewSchema).max(TOPOLOGY_VIEW_LIMITS.maxListed),
  /** How many of them the reader saved, and how many a person may keep. */
  mine: z.number().int().min(0),
  limit: z.number().int().min(1),
});
export type TopologyViewListResponse = z.infer<typeof TopologyViewListResponseSchema>;

/** POST /orgs/:orgId/topology/engines/:engineId/views */
export const TopologyViewCreateSchema = z.strictObject({
  name: TopologyViewNameSchema,
  shared: z.boolean(),
  view: TopologyViewContentSchema,
});
export type TopologyViewCreate = z.infer<typeof TopologyViewCreateSchema>;

/** PATCH /orgs/:orgId/topology/views/:viewId: a new name, the sharing, or both. */
export const TopologyViewChangeSchema = z
  .strictObject({ name: TopologyViewNameSchema.optional(), shared: z.boolean().optional() })
  .refine(
    (change) => change.name !== undefined || change.shared !== undefined,
    'nothing to change',
  );
export type TopologyViewChange = z.infer<typeof TopologyViewChangeSchema>;

export const TopologyViewResponseSchema = z.strictObject({ view: TopologyViewSchema });
export type TopologyViewResponse = z.infer<typeof TopologyViewResponseSchema>;

/** The one sentence for a view that holds what the reader cannot read, or what is gone. */
export const TOPOLOGY_VIEW_OUT_OF_REACH =
  'Some objects of this view are out of reach for you or are gone from the engine. They are not shown.';
