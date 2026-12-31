/**
 * What Mirth Connect 4.5.2 and OIE 4.7.0 do with `PUT /channels/{id}`, for the fakes. Read in
 * the source of both (the same code) and measured on throwaway engines of both on 28 Dec 2026:
 * no revision is compared, only times. See src/writes/channel-guard.ts.
 */
import { isDeepStrictEqual } from 'node:util';

type Body = Record<string, unknown>;
const record = (value: unknown): Body =>
  typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as Body) : {};

/** `exportData.metadata.lastModified.time` of a channel's object; null: none. */
export function storedTimeOf(channel: Body): number | null {
  const metadata = record(record(channel.exportData).metadata);
  const time = Number(record(metadata.lastModified).time ?? NaN);
  return Number.isFinite(time) ? time : null;
}

/** The same channel with this last modified time; null: with none. */
export function withTime(channel: Body, time: number | null): Body {
  const exported = record(channel.exportData);
  const metadata: Body = { enabled: true, ...record(exported.metadata) };
  delete metadata.lastModified;
  if (time !== null) metadata.lastModified = { time, timezone: 'UTC' };
  return { ...channel, exportData: { ...exported, metadata } };
}

/** SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ssZ"): undefined for anything else, as milliseconds. */
function parsed(startEdit: string): number | undefined {
  const at = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)([+-]\d\d)(\d\d)$/.exec(startEdit);
  return at === null ? undefined : Date.parse(`${at[1]}${at[2]}:${at[3]}`);
}

/** `equal`: only the time is stored; `taken`: the next revision; `refused`: the answer false. */
export function channelPut(
  held: Body,
  sent: Body,
  query: URLSearchParams,
  now: number = Date.now(),
): 'equal' | 'taken' | 'refused' {
  const plain = (channel: Body): Body => {
    const copy = { ...channel };
    for (const key of ['id', 'revision', 'exportData']) delete copy[key];
    return copy;
  };
  if (isDeepStrictEqual(plain(held), plain(sent))) return 'equal';
  if (query.get('override') === 'true') return 'taken';
  // No time, or one it cannot parse: the engine's own now. No stored time: a now after that.
  const started = parsed(query.get('startEdit') ?? '') ?? now;
  return started < (storedTimeOf(held) ?? now + 1) ? 'refused' : 'taken';
}
