/**
 * M35 step 5 (openspec/changes/topology-stored-map; D-288, migration 0206): one row for each engine
 * and day, and a map whenever it differs from the last one that is stored. A row holds its map or
 * points to the day whose map was the same. This file holds the document that is stored, the answer
 * a reader gets for a day, and the sentences: the page, `fivo_topology_map`, the PDF and the CSV
 * print what `savedMapSentence` gives.
 *
 * A saved map says when Fivo read the engine. No field and no word says that it held before or
 * after that reading, and nothing in it is a fact of the day it is looked at.
 */
import { z } from 'zod';
import {
  TOPOLOGY_CERTAINTIES,
  TOPOLOGY_CONNECTION_RULES,
  TOPOLOGY_END_SIDES,
  TOPOLOGY_SOURCES,
  TopologyChannelSchema,
  TopologyConnectionSchema,
  TopologyCutSchema,
  TopologyEncryptionFactSchema,
  TopologyGroupSchema,
  TopologyObjectSchema,
  TopologyPatientDataFactSchema,
  TopologyPlaceSchema,
  TopologySummarySchema,
  TopologyUseSchema,
  type TopologyLayer,
} from './topology';

/** A new field of the document needs a new format; an old document is read by the one it names. */
export const SAVED_MAP_FORMAT = 1;

/**
 * The version of the rules that turn stored settings into the map (links, objects, encryption,
 * paths). Raise it with every change that can give another map for the same settings.
 */
export const TOPOLOGY_RULE_VERSION = 1;

/** The layers a saved map has. The others are facts of the day they are looked at. */
export const SAVED_MAP_LAYERS = [
  'encryption',
  'patient_data',
] as const satisfies readonly TopologyLayer[];

const Uuid = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/, 'must be a UUID');
const Hash = z.string().regex(/^[0-9a-f]{64}$/);
const Count = z.number().int().nonnegative();
const Name = z.string().max(255);
const Time = z.iso.datetime();
const ConnectionId = z.string().min(1).max(120);

/** A calendar day that exists, `YYYY-MM-DD`. */
export const isCalendarDay = (day: string): boolean => {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) return false;
  const time = new Date(`${day}T12:00:00Z`);
  return !Number.isNaN(time.getTime()) && time.toISOString().startsWith(day);
};
export const CalendarDaySchema = z.string().refine(isCalendarDay, 'must be a day, YYYY-MM-DD');

// ---------------------------------------------------------------------------------------
// The map of that moment
// ---------------------------------------------------------------------------------------

/**
 * The live map (topology.ts) without what is a fact of the moment it is read: the state of a
 * channel, findings, certificates, changes, people, backups, open fixes, the switch for changes,
 * and whether a reading is old. The id of a connector is its channel and its number in it
 * (`metaDataId`): `connectorId` is always null, because the row of a connector can be made again
 * without a change of the channel. The other end on another engine is an outside place.
 */
export const SavedTopologyMapSchema = z.strictObject({
  engine: z.strictObject({ id: Uuid, name: Name }),
  /** When Fivo read the settings the map is made of. */
  readAt: Time,
  start: z.strictObject({ object: z.string().min(1).max(300), depth: Count }).nullable(),
  layers: z.strictObject({
    encryption: z.strictObject({
      /** The time of each source of the layer; null: it never ran. */
      sources: z.array(
        z.strictObject({ source: z.enum(TOPOLOGY_SOURCES), readAt: Time.nullable() }),
      ),
      notKnown: Count,
    }),
    patient_data: z.strictObject({ notKnown: Count }),
  }),
  groups: z.array(TopologyGroupSchema),
  channels: z.array(
    TopologyChannelSchema.omit({ state: true, facts: true }).extend({
      facts: z.strictObject({ patientData: TopologyPatientDataFactSchema }),
    }),
  ),
  places: z.array(TopologyPlaceSchema),
  connections: z.array(
    TopologyConnectionSchema.omit({ openJob: true, facts: true }).extend({
      facts: z.strictObject({
        encryption: TopologyEncryptionFactSchema,
        patientData: TopologyPatientDataFactSchema,
      }),
    }),
  ),
  objects: z.array(TopologyObjectSchema),
  uses: z.array(TopologyUseSchema),
  summary: TopologySummarySchema,
  cut: TopologyCutSchema,
});
export type SavedTopologyMap = z.infer<typeof SavedTopologyMapSchema>;

/**
 * The same map as it is stored: without any time. When the settings and each source were read
 * stands in the row of the day, and when the test of one connection ran is left out (`at` is
 * null): what the test said is here, so another result is another map and another time is not.
 */
export const StoredTopologyMapSchema = SavedTopologyMapSchema.omit({ readAt: true }).extend({
  layers: z.strictObject({
    encryption: z.strictObject({ notKnown: Count }),
    patient_data: z.strictObject({ notKnown: Count }),
  }),
  connections: z.array(
    SavedTopologyMapSchema.shape.connections.element.extend({
      facts: z.strictObject({
        encryption: TopologyEncryptionFactSchema.extend({ at: z.null() }),
        patientData: TopologyPatientDataFactSchema,
      }),
    }),
  ),
});
export type StoredTopologyMap = z.infer<typeof StoredTopologyMapSchema>;

/** Of a row: when each source of the layer Encryption was last read then; null: never. */
export const SavedSourceTimesSchema = z
  .array(z.strictObject({ source: z.enum(TOPOLOGY_SOURCES), readAt: Time.nullable() }))
  .max(TOPOLOGY_SOURCES.length);
export type SavedSourceTimes = z.infer<typeof SavedSourceTimesSchema>;

const pathMarks = {
  /** As sure as its weakest step. */
  certainty: z.enum(TOPOLOGY_CERTAINTIES),
  /** An end of one of its steps is switched off. */
  switchedOff: z.literal(true).optional(),
  /** The path is a loop: it is recorded once, however many paths lead to it. */
  loop: z.literal(true).optional(),
  /** Every way on goes round a loop, which is a path of its own. */
  intoLoop: z.literal(true).optional(),
  /** Fivo knows no way into its first channel. */
  noEntry: z.literal(true).optional(),
};

/**
 * What is stored: the content of a map and nothing that only says when somebody looked. RFC 8785
 * canonical JSON with every list in one order; its fingerprint is the SHA-256 of that text. Two
 * nights with the same fingerprint have the same map. The version of the rules is a part of it: a
 * new version stores a new map. The day and the reading are in the row, under a fingerprint of
 * its own.
 */
export const SavedMapDocumentSchema = z.strictObject({
  format: z.literal(SAVED_MAP_FORMAT),
  engineId: Uuid,
  ruleVersion: z.number().int().min(1),
  /** Until the script reader is released (D-279): what code uses is not in the map. */
  scripts: z.literal('not_read'),
  /** As one who is shown every address and reads this engine alone sees it. */
  map: StoredTopologyMapSchema,
  /** Where messages could go by the settings, never where a message went. */
  paths: z.strictObject({
    /** `steps`: positions in `map.connections`, from 0, in the order a message would take them. */
    list: z.array(z.strictObject({ steps: z.array(Count).min(1), ...pathMarks })),
    limit: Count,
    leftOut: Count,
    /** False: at least that many. */
    leftOutIsExact: z.boolean(),
  }),
  /**
   * The connections whose other end was on another engine of the organization: what the map says
   * of them to one who reads that engine too. Never the channel there: its address.
   */
  otherEngines: z.array(
    z.strictObject({
      /** The connection of `map` it stands for. */
      connection: ConnectionId,
      engineId: Uuid,
      /** The address of a sender on that engine; null: `connection` holds the address. */
      host: Name.nullable(),
      /** The address that sender uses for the listener here; null: `connection` holds it. */
      listener: Name.nullable(),
      rule: z.enum(TOPOLOGY_CONNECTION_RULES),
      certainty: z.enum(TOPOLOGY_CERTAINTIES),
      active: z.boolean().nullable(),
      offEnd: z.enum(TOPOLOGY_END_SIDES).nullable(),
      encryption: TopologyEncryptionFactSchema.extend({ at: z.null() }),
      plainPatientDataEnds: z.array(z.enum(TOPOLOGY_END_SIDES)).max(2),
    }),
  ),
});
export type SavedMapDocument = z.infer<typeof SavedMapDocumentSchema>;

// ---------------------------------------------------------------------------------------
// What is said of a day
// ---------------------------------------------------------------------------------------

/**
 * saved          the map is there and shown: the day's own, or the one its row points to;
 * none           the day has no row. Fivo does not know why, and does not say that it did not read;
 * altered        the row or the map it holds or points to does not match its fingerprint;
 * newer_format   the text is what was saved, and this release cannot read it (after a rollback).
 */
export const SAVED_MAP_STATES = ['saved', 'none', 'altered', 'newer_format'] as const;
export type SavedMapState = (typeof SAVED_MAP_STATES)[number];

const MONTHS = [
  'January',
  'February',
  'March',
  'April',
  'May',
  'June',
  'July',
  'August',
  'September',
  'October',
  'November',
  'December',
] as const;

/** `2026-03-12`: "12 March". */
export const savedMapDayWords = (day: string): string =>
  `${Number(day.slice(8, 10))} ${MONTHS[Number(day.slice(5, 7)) - 1] ?? ''}`;

/** The time of a reading on the clock of the zone the map was saved in: "11:41 PM". */
export const savedMapTimeWords = (at: string, timeZone: string): string =>
  new Intl.DateTimeFormat('en-US', { hour: 'numeric', minute: '2-digit', hour12: true, timeZone })
    .format(new Date(at))
    // Some builds put a narrow space before AM and PM: one spelling everywhere.
    .replace(/\s+/gu, ' ');

/** The one sentence of a day, word for word the same on the page, in the tool, PDF and CSV. */
export function savedMapSentence(
  said:
    | {
        state: 'saved';
        day: string;
        readAt: string;
        timeZone: string;
        /** The day whose map this is: `day` itself, or an earlier one with the same map. */
        mapDay: string;
      }
    | { state: Exclude<SavedMapState, 'saved'>; day: string },
): string {
  const day = savedMapDayWords(said.day);
  switch (said.state) {
    case 'saved':
      return said.mapDay === said.day
        ? `Map of ${day}, read at ${savedMapTimeWords(said.readAt, said.timeZone)}.`
        : `Read ${day}, ${savedMapTimeWords(said.readAt, said.timeZone)}. ` +
            `Same map as ${savedMapDayWords(said.mapDay)}.`;
    case 'none':
      return `No map was saved on ${day}.`;
    case 'altered':
      return `The map of ${day} was altered. It is not shown.`;
    case 'newer_format':
      return `The map of ${day} was saved by a newer version of Fivo. It is not shown.`;
  }
}

/** Of a period: how many of its days have a row, that is Fivo read the engine and saved which map. */
export const savedMapCountSentence = (saved: number, days: number): string =>
  saved === 0
    ? 'No map was saved in this period.'
    : `A map was saved on ${saved} of ${days} ${days === 1 ? 'day' : 'days'}.`;

/** An alert holds numbers only: the day 12 March 2026 is 20260312 in its `observed`. */
export const savedMapDayNumber = (day: string): number => Number(day.replaceAll('-', ''));
/** The day of a topology_map_not_saved alert; null: none that can be read. */
export function mapNotSavedDay(observed: Record<string, unknown>): string | null {
  const { day } = observed;
  if (typeof day !== 'number' || !Number.isInteger(day)) return null;
  const text = String(day).replace(/^(\d{4})(\d{2})(\d{2})$/, '$1-$2-$3');
  return isCalendarDay(text) ? text : null;
}
/** Beside the sentence of the day, in the app and in a notification. */
export const MAP_NOT_SAVED_ALERT_TEXT = {
  open: 'Fivo read the settings of this engine on that day and could not save the map. The settings are stored as always.',
  action:
    'Nothing is needed on the engine. If the alert is still open tomorrow, look at the log of the Fivo worker.',
  resolved: 'A map of this engine is saved again.',
} as const;

/** Said once beside a saved map. */
export const SAVED_MAP_NOTE =
  'It shows the settings at the time of that reading and nothing of the hours before or after ' +
  'it. What changed is in the changes of each channel and of the addresses. What scripts use ' +
  'was not read. A path says where messages could go, not where a message went.';

export const SavedMapPathsSchema = z.strictObject({
  /** Every path the map holds, whatever `list` gives. */
  count: Count,
  /** Paths over the limit. */
  leftOut: Count,
  leftOutIsExact: z.boolean(),
  /** The first of them, by the ids of `map.connections`. The tool leaves the list out. */
  list: z.array(z.strictObject({ steps: z.array(ConnectionId).min(1), ...pathMarks })).optional(),
});
export type SavedMapPaths = z.infer<typeof SavedMapPathsSchema>;

/** The answer for one past day, for a person and for an agent. */
export const SavedMapAnswerSchema = z.strictObject({
  engineId: Uuid,
  day: CalendarDaySchema,
  timeZone: z.string().min(1).max(64),
  state: z.enum(SAVED_MAP_STATES),
  sentence: z.string().max(200),
  /** The reading of this day, also when its map is the one of an earlier day. */
  readAt: Time.nullable(),
  /** The day the map is from: `day`, or an earlier one; null: no map is shown. */
  mapDay: CalendarDaySchema.nullable(),
  /** The fingerprint of the map: the same on every day that has this map. */
  mapSha256: Hash.nullable(),
  /** The fingerprint of this day's row: its day, its reading and which map. */
  rowSha256: Hash.nullable(),
  /** The nearest days that have a row; null: none on that side. */
  nearest: z.strictObject({
    before: CalendarDaySchema.nullable(),
    after: CalendarDaySchema.nullable(),
  }),
  /** SAVED_MAP_NOTE, with a map only. */
  note: z.string().max(1024).nullable(),
  paths: SavedMapPathsSchema.nullable(),
  map: SavedTopologyMapSchema.nullable(),
});
export type SavedMapAnswer = z.infer<typeof SavedMapAnswerSchema>;

/** Paths the page is given; the count says how many there are. */
export const SAVED_MAP_PATHS_LISTED = 100;
/** The most paths of one engine a document holds. */
export const SAVED_MAP_PATH_LIMIT = 5_000;

/** GET /orgs/:orgId/topology/engines/:engineId/days: the days that have a row, newest first. */
export const SavedMapDaysResponseSchema = z.strictObject({
  timeZone: z.string().min(1).max(64),
  /** Today in `timeZone`: always the live map. */
  today: CalendarDaySchema,
  days: z.array(CalendarDaySchema),
});
export type SavedMapDaysResponse = z.infer<typeof SavedMapDaysResponseSchema>;

/** GET /orgs/:orgId/topology/engines/:engineId/days/:day */
export const SavedMapParamsSchema = z.strictObject({
  orgId: z.string().regex(/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i, 'must be a UUID'),
  engineId: z.string().regex(/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i, 'must be a UUID'),
  day: CalendarDaySchema,
});
