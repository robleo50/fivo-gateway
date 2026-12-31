/**
 * M35: what keeps a channel write from landing on somebody else's change.
 *
 * Mirth Connect 4.5.2 and OIE 4.7.0 hold the same code (DefaultChannelController.updateChannel,
 * ChannelServlet.updateChannel, ChannelMetadata.getLastModified). `PUT /channels/{id}`:
 *
 *   - never compares revisions. It refuses (`false`) only when the time in the `startEdit` query
 *     is BEFORE the channel's stored last modified time;
 *   - without `startEdit`, or with one it cannot parse (milliseconds, as its own OpenAPI example
 *     has them), it takes its own "now": a change made after Fivo's read is then overwritten;
 *   - a channel with no stored time counts as modified "now", taken a moment after `startEdit`:
 *     such a write is refused, but for the odd one that falls in the same millisecond;
 *   - a definition equal to the stored one is answered `true` before any of this, and only the
 *     time and the tags are stored.
 *
 * So every channel PUT names a time. For a channel with a stored time it is that time itself,
 * from the read, rounded up to the second (the form has no milliseconds): nobody's clock is
 * compared with another's, and any later stored time is refused.
 *
 * For a channel without one no value works: one the engine takes must not be before the "now" of
 * the PUT, and would then also pass over a change made in between. Such a channel keeps its
 * refusal, with its true reason: the PUT names 1970, which only an equal definition passes.
 */
import { channelOf } from '../reads/channel';
import type { EngineClock } from './definition-write';

/** Why the engine was not asked to take a write, though the revision is the expected one. */
export type ChannelNotTaken =
  /** The engine holds no last modified time for the channel. */
  | 'change_time_missing'
  /** The stored time is later than the engine's own clock: a new change could be earlier. */
  | 'change_time_ahead';

export interface ChannelGuard {
  /** The `startEdit` of the PUT. */
  startEdit: string;
  /** Set when the PUT can pass only for an equal definition: the reason of a refusal. */
  refusal?: ChannelNotTaken;
}

/** Before every stored time: the engine takes only a definition equal to the one it holds. */
const NEVER = '1970-01-01T00:00:00-0000';
/** The last second a four digit year can say. */
const LAST = Date.UTC(9999, 11, 31, 23, 59, 59);
/** The `Date` header is cut to the second: one more second, and the read came after it. */
const MARGIN_MS = 1000;
/** A stored time this little ahead is a change of just now: wait for the clock to pass it. */
const MAX_WAIT_MS = 2000;
const MAX_READS = 4;

/** `yyyy-MM-dd'T'HH:mm:ssZ`, the one form the engine parses. `-0000`: no `+` to encode. */
const FORM = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}-0000$/;
const startEditOf = (ms: number): string => `${new Date(ms).toISOString().slice(0, 19)}-0000`;

/** True for exactly what `guardedRead` makes: a real second in UTC. For the allow-list. */
export function isStartEdit(value: string): boolean {
  if (!FORM.test(value)) return false;
  const ms = Date.parse(value.replace('-0000', 'Z'));
  return Number.isFinite(ms) && startEditOf(ms) === value;
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** `exportData.metadata.lastModified.time` of a channel definition (JSON); null: none. */
export function changeTimeOf(definition: string): number | null {
  let at: unknown = channelOf(JSON.parse(definition));
  for (const key of ['exportData', 'metadata', 'lastModified', 'time']) {
    at = isRecord(at) ? at[key] : undefined;
  }
  const time = typeof at === 'string' && /^\d{1,15}$/.test(at) ? Number(at) : at;
  return typeof time === 'number' && Number.isSafeInteger(time) && time >= 0 ? time : null;
}

/**
 * Reads a channel before its write, and says which `startEdit` the PUT must name. A channel
 * changed within the last second is read again once the engine's clock has passed that second:
 * a change in the rest of it would otherwise look like the one that was read. Another revision
 * than `expectedRevision` ends the reading: nothing will be sent.
 */
export async function guardedRead<T extends { revision: number | null; definition: string }>(
  clock: EngineClock,
  read: () => Promise<T>,
  expectedRevision: number,
): Promise<{ current: T; guard: ChannelGuard }> {
  for (let reads = 1; ; reads += 1) {
    const current = await read();
    const time = changeTimeOf(current.definition);
    if (time === null) {
      return { current, guard: { startEdit: NEVER, refusal: 'change_time_missing' } };
    }
    const second = Math.ceil(time / 1000) * 1000;
    // The engine's own time. Not known (no `Date` header): the stored time decides alone.
    const now = clock.now();
    const wait = now === undefined ? 0 : second + MARGIN_MS - now;
    if (current.revision !== expectedRevision || (wait <= 0 && second <= LAST)) {
      return { current, guard: { startEdit: startEditOf(Math.min(second, LAST)) } };
    }
    if (wait > MAX_WAIT_MS || second > LAST || reads >= MAX_READS) {
      return { current, guard: { startEdit: NEVER, refusal: 'change_time_ahead' } };
    }
    await new Promise((resolve) => setTimeout(resolve, wait));
  }
}

/**
 * A channel the engine has no metadata of at all is answered with a 5xx and not with `false`
 * (its code reads the time of an entry that is not there). True when a read after that shows
 * the very definition that was read before the PUT: nothing was written. Any doubt is false.
 */
export async function nothingWritten(
  guard: ChannelGuard,
  before: { revision: number | null; definition: string },
  read: () => Promise<{ revision: number | null; definition: string }>,
): Promise<boolean> {
  if (guard.refusal !== 'change_time_missing') return false;
  try {
    const after = await read();
    return after.revision === before.revision && after.definition === before.definition;
  } catch {
    return false;
  }
}
