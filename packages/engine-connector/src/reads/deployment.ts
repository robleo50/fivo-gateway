/**
 * M17 F1 (openspec/changes/gateway-deployment-facts): the two small facts the gateway's
 * deployment tracker takes from answers the allow-list already has: the saved revision of one
 * channel (from `GET /channels/{id}`) and every channel's last-modified time (from
 * `GET /server/channelMetadata`). Each answer is parsed here and dropped: a number or a map
 * of ids to times leaves this module, never a part of a definition.
 */
import { channelOf } from './channel';
import { int, mapEntries, obj, time } from './mirth-json';

/** A channel id of the engine: a UUID. */
const CHANNEL_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The saved revision in a channel definition, or undefined when the answer holds none. */
export function channelRevisionOf(body: unknown): number | undefined {
  const revision = int(channelOf(body).revision);
  return revision === null || revision < 0 ? undefined : revision;
}

/** Channel id -> last-modified time (epoch ms, null when the engine gave none). */
export function channelModifiedTimesOf(body: unknown): Map<string, number | null> {
  const times = new Map<string, number | null>();
  for (const { key, value } of mapEntries(body)) {
    if (CHANNEL_ID.test(key) && !times.has(key)) times.set(key, time(obj(value).lastModified));
  }
  return times;
}
