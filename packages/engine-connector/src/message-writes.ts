// M20 U7b: the message writes against an engine session. The calls, their source and what is
// never sent are in message-write-calls.ts. Each write is sent once and never retried here.
import type { RequestSpec } from './allowlist';
import { EngineCallError } from './session';
import type { EngineSession } from './session';

/** The filter of a bulk write, as the signed command carries it. */
export interface MessageFilterArgs {
  status?: string | undefined;
  meta_data_id?: number | undefined;
  received_from?: string | undefined;
  received_to?: string | undefined;
  min_message_id?: number | undefined;
  max_message_id?: number | undefined;
}

/** A time as Mirth's own client writes it, in UTC: Mirth answers 404 to the Z form. */
const mirthTime = (iso: string): string =>
  new Date(Date.parse(iso)).toISOString().replace('Z', '+0000');

/** The engine's query keys of a filter: the same keys the message list sends. */
export function messageFilterQuery(filter: MessageFilterArgs): Record<string, string> {
  const query: Record<string, string> = {};
  if (filter.status !== undefined) query.status = filter.status;
  if (filter.meta_data_id !== undefined) query.includedMetaDataId = String(filter.meta_data_id);
  if (filter.received_from !== undefined) query.startDate = mirthTime(filter.received_from);
  if (filter.received_to !== undefined) query.endDate = mirthTime(filter.received_to);
  if (filter.min_message_id !== undefined) query.minMessageId = String(filter.min_message_id);
  if (filter.max_message_id !== undefined) query.maxMessageId = String(filter.max_message_id);
  return query;
}

const ok = async (
  session: EngineSession,
  spec: RequestSpec,
  statuses: readonly number[],
): Promise<string> => {
  const response = await session.call(spec);
  if (!statuses.includes(response.status)) {
    // The status only: an engine's error body could quote a message.
    throw new EngineCallError('unexpected_status', response.call.id, response.status);
  }
  return response.body;
};

/** How many messages match the filter now (`GET .../messages/count`, the list's own keys). */
export async function countMessages(
  session: EngineSession,
  channelId: string,
  filter: MessageFilterArgs = {},
): Promise<number> {
  const body = await ok(
    session,
    {
      method: 'GET',
      path: `/api/channels/${channelId}/messages/count`,
      query: messageFilterQuery(filter),
    },
    [200],
  );
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    throw new EngineCallError('bad_answer', 'read-message-count');
  }
  const value = (parsed as { long?: unknown } | null)?.long ?? parsed;
  const count = typeof value === 'string' && /^[0-9]{1,15}$/.test(value) ? Number(value) : value;
  if (typeof count !== 'number' || !Number.isSafeInteger(count) || count < 0) {
    throw new EngineCallError('bad_answer', 'read-message-count');
  }
  return count;
}

/**
 * The channel's destinations as its deployed status names them (`GET .../status`), or
 * undefined when the channel is not deployed. Names and metaDataIds only.
 */
export async function channelDestinations(
  session: EngineSession,
  channelId: string,
): Promise<{ meta_data_id: number; name: string }[] | undefined> {
  const response = await session.call({ method: 'GET', path: `/api/channels/${channelId}/status` });
  if (response.status === 404) return undefined;
  if (response.status !== 200) {
    throw new EngineCallError('unexpected_status', response.call.id, response.status);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(response.body);
  } catch {
    throw new EngineCallError('bad_answer', response.call.id);
  }
  const status = (parsed as { dashboardStatus?: unknown } | null)?.dashboardStatus;
  if (typeof status !== 'object' || status === null) return undefined;
  const children = (status as { childStatuses?: { dashboardStatus?: unknown } | null })
    .childStatuses?.dashboardStatus;
  const list = Array.isArray(children) ? children : children === undefined ? [] : [children];
  const destinations: { meta_data_id: number; name: string }[] = [];
  for (const child of list) {
    const { metaDataId, name } = (child ?? {}) as { metaDataId?: unknown; name?: unknown };
    const id = typeof metaDataId === 'string' ? Number(metaDataId) : metaDataId;
    if (typeof id !== 'number' || !Number.isInteger(id) || id < 1 || id > 2_147_483_647) continue;
    destinations.push({
      meta_data_id: id,
      name: typeof name === 'string' ? name.slice(0, 255) : '',
    });
  }
  return destinations.sort((a, b) => a.meta_data_id - b.meta_data_id);
}

const reprocessQuery = (replace: boolean, destinations: readonly number[] | undefined) => ({
  replace: replace ? 'true' : 'false',
  filterDestinations: destinations === undefined ? 'false' : 'true',
});
const listOf = (key: string, destinations: readonly number[] | undefined) =>
  destinations === undefined ? {} : { queryList: { [key]: destinations.map(String) } };

/** Reprocess one message. Sent once; success is the engine's 204. */
export async function reprocessOne(
  session: EngineSession,
  channelId: string,
  messageId: number,
  replace: boolean,
  destinations?: readonly number[],
): Promise<void> {
  await ok(
    session,
    {
      method: 'POST',
      path: `/api/channels/${channelId}/messages/${messageId}/_reprocess`,
      query: reprocessQuery(replace, destinations),
      ...listOf('metaDataId', destinations),
    },
    [204],
  );
}

/** Reprocess the filtered result. Sent once; success is the engine's 204. */
export async function reprocessFiltered(
  session: EngineSession,
  channelId: string,
  filter: MessageFilterArgs,
  replace: boolean,
  destinations?: readonly number[],
): Promise<void> {
  await ok(
    session,
    {
      method: 'POST',
      path: `/api/channels/${channelId}/messages/_reprocess`,
      query: { ...messageFilterQuery(filter), ...reprocessQuery(replace, destinations) },
      ...listOf('metaDataId', destinations),
    },
    [204],
  );
}

/** Remove one message. Sent once; success is the engine's 204. */
export async function removeOne(
  session: EngineSession,
  channelId: string,
  messageId: number,
): Promise<void> {
  await ok(
    session,
    { method: 'DELETE', path: `/api/channels/${channelId}/messages/${messageId}` },
    [204],
  );
}

/** Remove the filtered result. Sent once; success is the engine's 204. */
export async function removeFiltered(
  session: EngineSession,
  channelId: string,
  filter: MessageFilterArgs,
): Promise<void> {
  await ok(
    session,
    {
      method: 'DELETE',
      path: `/api/channels/${channelId}/messages`,
      query: messageFilterQuery(filter),
    },
    [204],
  );
}

/** Remove every message of one channel. Sent once; success is the engine's 204. */
export async function removeAll(
  session: EngineSession,
  channelId: string,
  restartRunning: boolean,
  clearStatistics: boolean,
): Promise<void> {
  await ok(
    session,
    {
      method: 'DELETE',
      path: `/api/channels/${channelId}/messages/_removeAll`,
      query: {
        restartRunningChannels: restartRunning ? 'true' : 'false',
        clearStatistics: clearStatistics ? 'true' : 'false',
      },
    },
    [204],
  );
}

/**
 * Send a message to a channel. Sent once. The engine answers the new message's id (201 on
 * Mirth 4.5.2); the id is returned when the answer names one, null otherwise. The answer's
 * text is never returned or logged. Without `destinations` the engine stores the message and
 * gives it to no destination at all: "all of them" is every id, named (the gateway does).
 */
export async function sendMessage(
  session: EngineSession,
  channelId: string,
  text: string,
  destinations?: readonly number[],
): Promise<number | null> {
  const body = await ok(
    session,
    {
      method: 'POST',
      path: `/api/channels/${channelId}/messages`,
      ...listOf('destinationMetaDataId', destinations),
      body: { kind: 'message-text-utf8', text },
    },
    [200, 201, 204],
  );
  try {
    const parsed: unknown = JSON.parse(body);
    const value = (parsed as { long?: unknown } | null)?.long ?? parsed;
    const id = typeof value === 'string' && /^[0-9]{1,15}$/.test(value) ? Number(value) : value;
    return typeof id === 'number' && Number.isSafeInteger(id) && id >= 1 ? id : null;
  } catch {
    return null;
  }
}

/**
 * M20 U7c: import one message, as an engine exported it. Sent once; success is the engine's
 * 204 (it names no new id). The engine stores it under a new id and sets RECEIVED, QUEUED and
 * PENDING to ERROR: it processes nothing and sends nothing onward. The text is never returned
 * or logged; the caller has checked it (message-import-xml.ts).
 */
export async function importMessage(
  session: EngineSession,
  channelId: string,
  xml: string,
): Promise<void> {
  await ok(
    session,
    {
      method: 'POST',
      path: `/api/channels/${channelId}/messages/_import`,
      body: { kind: 'message-xml', text: xml },
    },
    [204],
  );
}
