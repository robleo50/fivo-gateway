/**
 * M35: a channel write against the rule the engines really have (helpers/engine-time-rule.ts):
 * times are compared, revisions are not. Everything is made up; every request passes the real
 * runtime allow-list.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { RequestSpec } from '../src/index';
import {
  RuntimeAllowList,
  definitionJsonToXml,
  definitionXmlToJson,
  runChannelSave,
  runDefinitionUpdate,
} from '../src/index';
import { changeTimeOf, isStartEdit } from '../src/writes/channel-guard';
import { channelPut, storedTimeOf, withTime } from './helpers/engine-time-rule';

const ID = '11111111-2222-4333-8444-555555555555';
const MAX = 1_000_000;
const LIMITS = { maxDefinitionBytes: MAX };
const MINUTE = 60_000;
/** The gateway's clock in every test. */
const HERE = Date.parse('2026-12-28T15:00:00.400Z');

type Body = Record<string, unknown>;
const body = (description: string): Body => ({
  id: ID,
  name: 'Made-up guard',
  description,
  sourceConnector: { metaDataId: 0, name: 'Source' },
  destinationConnectors: null,
});
const definition = (description: string, revision = 4): string =>
  JSON.stringify({ channel: withTime({ ...body(description), revision }, 1) });

interface Options {
  /** The stored time; null: none. */
  time: number | null;
  /** The engine's clock minus the gateway's. */
  skewMs?: number;
  /** Runs once, after the answer of the first read and before the PUT. */
  between?: (engine: { save: (description: string, time: number | null) => void }) => void;
  /** The engine has no metadata entry of the channel: a 500 in place of `false`. */
  noEntry?: boolean;
}

/** Either engine in memory: both hold the same code for this. */
function engine(options: Options) {
  const gate = new RuntimeAllowList();
  const calls: RequestSpec[] = [];
  const now = () => Date.now() + (options.skewMs ?? 0);
  let held = { ...withTime(body('as it was'), options.time), revision: 4 } as Body & {
    revision: number;
  };
  let between = options.between;
  const save = (description: string, time: number | null) => {
    held = { ...withTime({ ...held, description }, time), revision: held.revision + 1 };
  };
  const answer = (status: number, text: string) => ({
    status,
    body: text,
    headers: { date: new Date(now()).toUTCString() },
  });
  return {
    calls,
    puts: () => calls.filter((call) => call.method === 'PUT'),
    now,
    state: () => [held.revision, held.description],
    call: async (spec: RequestSpec) => {
      gate.check(spec);
      calls.push(spec);
      if (spec.method === 'GET') {
        const read = answer(200, definitionJsonToXml(JSON.stringify({ channel: held }), MAX));
        between?.({ save });
        between = undefined;
        return read;
      }
      const sent = JSON.parse(definitionXmlToJson(spec.body?.text ?? '', MAX)) as {
        channel: Body;
      };
      const end = channelPut(held, sent.channel, new URLSearchParams(spec.query ?? {}), now());
      if (end === 'refused')
        return options.noEntry ? answer(500, 'made-up') : answer(200, '{"boolean":false}');
      held = { ...sent.channel, revision: held.revision + (end === 'taken' ? 1 : 0) } as never;
      return answer(200, '{"boolean":true}');
    },
    time: () => storedTimeOf(held),
  };
}

const update = (e: ReturnType<typeof engine>, description = 'put back', expected = 4) =>
  runDefinitionUpdate(e, { kind: 'channel', id: ID }, definition(description), LIMITS, expected);
const save = (e: ReturnType<typeof engine>, description = 'put back') =>
  runChannelSave(e, ID, definition(description), LIMITS, 4);

const clockAt = (ms = HERE) => {
  vi.useFakeTimers({ now: ms, shouldAdvanceTime: true });
};
afterEach(() => void vi.useRealTimers());

describe('the rule itself, as measured on Mirth 4.5.2 and OIE 4.7.0', () => {
  const held = (time: number | null) => withTime(body('one'), time);
  const query = (text: string) => new URLSearchParams(text);
  const OLD = Date.parse('2026-12-28T14:00:00.123Z');
  it.each([
    ['stored time, no startEdit: a changed channel is overwritten', OLD, '', 'taken'],
    ['stored time, startEdit rounded down', OLD, 'startEdit=2026-12-28T14:00:00-0000', 'refused'],
    ['stored time, startEdit rounded up', OLD, 'startEdit=2026-12-28T14:00:01-0000', 'taken'],
    [
      'milliseconds are not parsed: the engine’s now',
      OLD,
      'startEdit=2026-12-28T13:00:00.000-0000',
      'taken',
    ],
    ['no stored time, no startEdit', null, '', 'refused'],
    ['no stored time, the time of the read', null, 'startEdit=2026-12-28T15:00:00-0000', 'refused'],
    ['no stored time, a time ahead', null, 'startEdit=2026-12-28T15:01:00-0000', 'taken'],
  ] as const)('%s', (_name, time, text, end) => {
    expect(channelPut(held(time), body('two'), query(text), HERE)).toBe(end);
    expect(channelPut(held(time), body('one'), query(text), HERE)).toBe('equal');
  });
});

describe.each([
  ['the same clock', 0],
  ['the engine 10 minutes ahead', 10 * MINUTE],
  ['the engine 10 minutes behind', -10 * MINUTE],
])('a channel write, %s', (_name, skewMs) => {
  const runners = [
    ['update', update],
    ['save', save],
  ] as const;

  it.each(runners)('%s: a channel nobody changed is written, once', async (_run, run) => {
    clockAt();
    const time = HERE + skewMs - 60 * MINUTE + 123;
    const e = engine({ time, skewMs });
    expect(await run(e)).toMatchObject({ updated: true, revision: 4 });
    expect(e.state()).toEqual([5, 'put back']);
    expect(e.puts()).toHaveLength(1);
    // The stored time, rounded up; nobody's clock.
    const sent = e.puts()[0]?.query?.startEdit ?? '';
    expect(Date.parse(sent.replace('-0000', 'Z'))).toBe(Math.ceil(time / 1000) * 1000);
    // What it stores is a time of the engine's clock: the next write works as well.
    vi.setSystemTime(Date.now() + 5000);
    expect(
      await runDefinitionUpdate(e, { kind: 'channel', id: ID }, definition('again'), LIMITS, 5),
    ).toMatchObject({ updated: true });
  });

  it.each(runners)('%s: a change after the read is never overwritten', async (_run, run) => {
    clockAt();
    const e = engine({
      time: HERE + skewMs - 60 * MINUTE,
      skewMs,
      between: (one) => one.save('theirs', Date.now() + skewMs),
    });
    const answer = await run(e);
    expect(answer).toMatchObject({ updated: false });
    expect(answer).not.toHaveProperty('notTaken');
    expect(e.state()).toEqual([5, 'theirs']);
    expect(e.puts()).toHaveLength(1);
  });

  it.each(runners)(
    '%s: no stored time: refused with the true reason, changed or not',
    async (_run, run) => {
      clockAt();
      for (const [between, state] of [
        [undefined, [4, 'as it was']],
        [(one) => one.save('theirs', Date.now() + skewMs), [5, 'theirs']],
        [(one) => one.save('theirs', null), [5, 'theirs']],
      ] as [Options['between'], unknown[]][]) {
        const e = engine({ time: null, skewMs, ...(between === undefined ? {} : { between }) });
        expect(await run(e)).toMatchObject({ updated: false, notTaken: 'change_time_missing' });
        expect(e.state()).toEqual(state);
        expect(e.puts().map((put) => put.query)).toEqual([
          { startEdit: '1970-01-01T00:00:00-0000' },
        ]);
      }
    },
  );

  it('no stored time, the same definition: taken, and the channel has a time from then on', async () => {
    clockAt();
    const e = engine({ time: null, skewMs });
    expect(await update(e, 'as it was')).toMatchObject({ updated: true });
    expect(e.state()).toEqual([4, 'as it was']);
    expect(e.time()).not.toBeNull();
    vi.setSystemTime(Date.now() + 5000);
    expect(await update(e, 'put back')).toMatchObject({ updated: true });
    expect(e.state()).toEqual([5, 'put back']);
    // And never over a change.
    const raced = engine({ time: null, skewMs, between: (one) => one.save('theirs', null) });
    expect(await update(raced, 'as it was')).toMatchObject({ updated: false });
    expect(raced.state()).toEqual([5, 'theirs']);
  });

  it('a time ahead of the engine’s clock is refused with its own reason', async () => {
    clockAt();
    const e = engine({ time: HERE + skewMs + 5 * MINUTE, skewMs });
    expect(await update(e)).toMatchObject({ updated: false, notTaken: 'change_time_ahead' });
    expect(e.state()).toEqual([4, 'as it was']);
  });
});

describe('the edges', () => {
  /** Lets the wait of a guarded read pass at once. */
  const later = async <T>(run: Promise<T>): Promise<T> => {
    await vi.advanceTimersByTimeAsync(2500);
    return run;
  };

  it('a change of the same second as the read is waited out, and a second one is seen', async () => {
    clockAt();
    const e = engine({
      // Stored 300 ms before the read; the next change comes 200 ms after it.
      time: HERE - 300,
      between: (one) => one.save('theirs', HERE + 200),
    });
    expect(await later(update(e))).toEqual({ updated: false, revision: 5 });
    expect(e.puts()).toHaveLength(0);
    // The control: nobody changed it, and it is written after the wait.
    const quiet = engine({ time: Date.now() - 100 });
    expect(await later(update(quiet))).toMatchObject({ updated: true });
    expect(quiet.calls.map((call) => call.method)).toEqual(['GET', 'GET', 'PUT', 'GET']);
  });

  it('another revision than the expected one sends nothing, with or without a time', async () => {
    for (const time of [null, 1, Date.now() + MINUTE]) {
      const e = engine({ time });
      expect(await update(e, 'put back', 3)).toEqual({ updated: false, revision: 4 });
      expect(e.puts()).toHaveLength(0);
    }
  });

  it('no metadata entry: the engine’s 500 wrote nothing, and the reason says so', async () => {
    for (const run of [update, save]) {
      const e = engine({ time: null, noEntry: true });
      expect(await run(e)).toMatchObject({ updated: false, notTaken: 'change_time_missing' });
      // The control: the channel changed as well, so nothing is claimed.
      const changed = engine({
        time: null,
        noEntry: true,
        between: (one) => one.save('theirs', null),
      });
      await expect(run(changed)).rejects.toMatchObject({ code: 'save_unverified' });
    }
  });

  it('reads the stored time, and only a real one', () => {
    const at = (lastModified: unknown) =>
      changeTimeOf(JSON.stringify({ channel: { exportData: { metadata: { lastModified } } } }));
    expect(at({ time: 1_700_000_000_123, timezone: 'UTC' })).toBe(1_700_000_000_123);
    expect(at({ time: '1700000000123' })).toBe(1_700_000_000_123);
    for (const none of [undefined, null, '', {}, { time: null }, { time: 'x' }, { time: 1.5 }]) {
      expect(at(none), JSON.stringify(none)).toBeNull();
    }
    expect(changeTimeOf('{"channel":{"exportData":null}}')).toBeNull();
    expect(changeTimeOf('{"channel":{}}')).toBeNull();
  });

  it('knows the one form of startEdit', () => {
    expect(isStartEdit('1970-01-01T00:00:00-0000')).toBe(true);
    expect(isStartEdit('2028-02-29T23:59:59-0000')).toBe(true);
    expect(isStartEdit('2027-02-29T23:59:59-0000')).toBe(false);
    expect(isStartEdit('2027-02-28T23:59:59.000-0000')).toBe(false);
  });
});
