/**
 * Contract for the Mirth Connect 4.5.2 REST answers Fivo relies on, written from the probe run
 * against the test Mirth (docs/probe/m1-mirth-4.5.2.md).
 *
 * The recorded fixtures hold shapes, not values, so these schemas check structure and types.
 * They do not restrict state or status strings to a fixed set; the values seen in the run are
 * exported as plain lists for reference. Unknown fields are ignored, so a newer Mirth that
 * adds a field still parses.
 */
import { z } from 'zod';

/**
 * Mirth writes JSON lists in three forms: an empty list is `null`, a one-item list is the
 * bare item, and only two or more items are an array. This returns an array every time.
 */
export function normalizeMirthList<T>(value: T | readonly T[] | null | undefined): T[] {
  if (value === null || value === undefined) return [];
  if (Array.isArray(value)) return [...(value as readonly T[])];
  return [value as T];
}

/** A list field in any of Mirth's three forms, parsed to an array of `item`. */
export function mirthList<T extends z.ZodType>(item: T) {
  return z.preprocess((value) => normalizeMirthList(value), z.array(item));
}

/** Channel states seen in the probe run (deploy, pause, resume, stop, start, redeploy). */
export const CHANNEL_STATES_SEEN = ['STARTED', 'PAUSED', 'STOPPED'] as const;
/** Connector message statuses seen in the probe run's message search. */
export const CONNECTOR_STATUSES_SEEN = ['SENT', 'TRANSFORMED'] as const;

/** A Java calendar as Mirth writes it: epoch milliseconds and a time zone name. */
export const mirthDateSchema = z.object({
  time: z.number().int(),
  timezone: z.string(),
});

const STATUS_KEY = 'com.mirth.connect.donkey.model.message.Status';

/** A statistics map: one entry per message status with its count. */
export const statisticsMapSchema = z
  .object({
    entry: mirthList(z.object({ [STATUS_KEY]: z.string(), long: z.number().int() })),
  })
  .transform((map) => map.entry.map((entry) => ({ status: entry[STATUS_KEY], count: entry.long })));

const statusFields = {
  channelId: z.string(),
  name: z.string(),
  state: z.string(),
  statistics: statisticsMapSchema,
  lifetimeStatistics: statisticsMapSchema,
  queueEnabled: z.boolean(),
  queued: z.number().int(),
  waitForPrevious: z.boolean(),
  statusType: z.string(),
};

/** The status of one connector (source or destination) inside a channel status. */
export const connectorStatusSchema = z.object({
  ...statusFields,
  // M35 F3a: the counts of a connector, in the form of the channel's (recorded on Mirth 4.5.2).
  // Any other form reads as no counts, never as 0, and never refuses the status answer.
  statistics: statisticsMapSchema.catch([]),
  lifetimeStatistics: statisticsMapSchema.catch([]),
  metaDataId: z.number().int(),
});

/** The status of one channel, with its connectors under `childStatuses`. */
export const dashboardStatusSchema = z
  .object({
    ...statusFields,
    deployedRevisionDelta: z.number().int(),
    // Absent on an undeployed channel (state UNDEPLOYED), which the poller asks for with
    // includeUndeployed=true. Seen on the test Mirth 4.5.2 on 9 Dec 2026.
    deployedDate: mirthDateSchema.optional(),
    // M17 F1: true when a code template the channel uses was saved after the deploy. Read as
    // optional, and anything that is not a boolean reads as absent: a status answer is never
    // refused over this field. Absent means false.
    codeTemplatesChanged: z.boolean().optional().catch(undefined),
    childStatuses: z.object({ dashboardStatus: mirthList(connectorStatusSchema) }).nullable(),
  })
  .transform(({ childStatuses, ...status }) => ({
    ...status,
    connectors: childStatuses?.dashboardStatus ?? [],
  }));

/** `GET /api/channels/statuses`: parsed to an array of channel statuses. */
export const channelStatusesResponseSchema = z
  .object({
    list: z.object({ dashboardStatus: mirthList(dashboardStatusSchema) }).nullable(),
  })
  .transform((body) => body.list?.dashboardStatus ?? []);

/** `GET /api/channels/{channelId}/status`: parsed to the one channel status. */
export const channelStatusResponseSchema = z
  .object({ dashboardStatus: dashboardStatusSchema })
  .transform((body) => body.dashboardStatus);

export const channelStatisticsSchema = z.object({
  serverId: z.string(),
  channelId: z.string(),
  received: z.number().int(),
  sent: z.number().int(),
  error: z.number().int(),
  filtered: z.number().int(),
  queued: z.number().int(),
});

/** `GET /api/channels/statistics`: parsed to an array, one row per channel. */
export const channelStatisticsResponseSchema = z
  .object({
    list: z.object({ channelStatistics: mirthList(channelStatisticsSchema) }).nullable(),
  })
  .transform((body) => body.list?.channelStatistics ?? []);

/**
 * One connector message in a message search answer. `status` was present on every connector
 * message in the run. `metaDataMap` was present and `null` every time with content excluded;
 * its filled form has not been seen, so it is left untyped.
 */
export const connectorMessageSchema = z.object({
  messageId: z.number().int(),
  metaDataId: z.number().int(),
  channelId: z.string(),
  connectorName: z.string(),
  serverId: z.string(),
  receivedDate: mirthDateSchema,
  status: z.string(),
  metaDataMap: z.unknown(),
  errorCode: z.number().int(),
  sendAttempts: z.number().int(),
  sendDate: mirthDateSchema.optional(),
  responseDate: mirthDateSchema.optional(),
});

export const messageSchema = z
  .object({
    messageId: z.number().int(),
    serverId: z.string(),
    channelId: z.string(),
    receivedDate: mirthDateSchema,
    processed: z.boolean(),
    connectorMessages: z.object({
      entry: mirthList(
        z.object({ int: z.number().int(), connectorMessage: connectorMessageSchema }),
      ),
    }),
  })
  .transform(({ connectorMessages, ...message }) => ({
    ...message,
    connectorMessages: connectorMessages.entry.map((entry) => entry.connectorMessage),
  }));

/** `GET /api/channels/{channelId}/messages`: parsed to an array of messages. */
export const messageSearchResponseSchema = z
  .object({ list: z.object({ message: mirthList(messageSchema) }).nullable() })
  .transform((body) => body.list?.message ?? []);

/** `GET /api/server/version`: plain text. */
export const serverVersionSchema = z.string().min(1);
/** `GET /api/server/id`: plain text. */
export const serverIdSchema = z.string().min(1);

/** `GET /api/system/stats`: parsed to the stats object without its Java class wrapper. */
export const systemStatsResponseSchema = z
  .object({
    'com.mirth.connect.model.SystemStats': z.object({
      timestamp: mirthDateSchema,
      cpuUsagePct: z.number(),
      allocatedMemoryBytes: z.number().int(),
      freeMemoryBytes: z.number().int(),
      maxMemoryBytes: z.number().int(),
      diskFreeBytes: z.number().int(),
      diskTotalBytes: z.number().int(),
    }),
  })
  .transform((body) => body['com.mirth.connect.model.SystemStats']);

export type MirthDate = z.infer<typeof mirthDateSchema>;
export type ConnectorStatus = z.infer<typeof connectorStatusSchema>;
export type DashboardStatus = z.infer<typeof dashboardStatusSchema>;
export type ChannelStatistics = z.infer<typeof channelStatisticsSchema>;
export type ConnectorMessage = z.infer<typeof connectorMessageSchema>;
export type Message = z.infer<typeof messageSchema>;
export type SystemStats = z.infer<typeof systemStatsResponseSchema>;
