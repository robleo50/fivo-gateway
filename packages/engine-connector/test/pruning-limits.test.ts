import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  PruningLimitsError,
  applyPruningLimits,
  readPruningLimits,
  readPruningSettings,
  runPruningLimits,
} from '../src/index';
import type { ChannelPruningLimits } from '../src/index';
import { LimitsEngine } from './helpers/limits-engine';
import type { Json, LimitsEngineHooks } from './helpers/limits-engine';
import { readForm } from './helpers/save-engine';

// M40 slice 4 (openspec/changes/m40-pruning-limit, design.md 1 and 2; tasks 1.1 and 1.2). Made-up
// channels only; every request passes the real runtime allow-list. No engine is called.

const ID = '11111111-2222-4333-8444-555555555555';
const LIMITS = { maxDefinitionBytes: 16 * 1024 * 1024 };
/** Stands in the channel's definition: no answer may ever hold it. */
const PLANTED = 'planted-value-7731';
const TIME = Date.parse('2026-12-20T10:00:00.250Z');
const days = (messageDays: number | null, contentDays: number | null): ChannelPruningLimits => ({
  messageDays,
  contentDays,
});

const recorded = (version: string): Json =>
  readForm(
    JSON.parse(
      readFileSync(
        join(__dirname, 'fixtures', `channel-definition-${version}`, 'channel.json'),
        'utf8',
      ),
    ),
  );
const withSettings = (definition: Json, pruningSettings: unknown, version?: string): Json => {
  const copy = structuredClone(definition);
  copy.channel.exportData = {
    ...copy.channel.exportData,
    metadata: {
      enabled: true,
      lastModified: { time: TIME, timezone: 'UTC' },
      ...(pruningSettings === undefined ? {} : { pruningSettings }),
      userId: 1,
    },
  };
  if (version !== undefined) copy.channel['@version'] = version;
  return copy;
};
const held = (messages?: number, content?: number, rest: Json = {}): Json => ({
  ...(messages === undefined ? {} : { pruneMetaDataDays: messages }),
  ...(content === undefined ? {} : { pruneContentDays: content }),
  archiveEnabled: false,
  pruneErroredMessages: true,
  ...rest,
});

/** Every path where two definitions differ. */
function differs(a: unknown, b: unknown, path = ''): string[] {
  if (typeof a === 'object' && a !== null && typeof b === 'object' && b !== null) {
    const [x, y] = [a as Json, b as Json];
    return [...new Set([...Object.keys(x), ...Object.keys(y)])].flatMap((key) =>
      differs(x[key], y[key], `${path}/${key}`),
    );
  }
  return a === b ? [] : [path];
}
const SETTINGS = '/channel/exportData/metadata/pruningSettings';

// The recorded definition is Mirth 4.5.2's; OIE 4.7.0 has the same four fields (its API schema,
// packages/oie-ui oie-schema.d.ts) and is taken as the same definition with its version.
describe.each([
  ['Mirth 4.5.2', '4.5.2', undefined],
  ['OIE 4.7.0', '4.5.2', '4.7.0'],
  ['Mirth 4.0.1', '4.0.1', undefined],
])('applyPruningLimits on a definition of %s', (_name, file, version) => {
  const base = withSettings(recorded(file), held(30, 30), version);
  const apply = (definition: Json, set: ChannelPruningLimits): Json =>
    JSON.parse(applyPruningLimits(JSON.stringify(definition), set)) as Json;

  it('changes the two values and nothing else', () => {
    expect(differs(base, apply(base, days(60, 14)))).toEqual([
      `${SETTINGS}/pruneMetaDataDays`,
      `${SETTINGS}/pruneContentDays`,
    ]);
    expect(differs(base, apply(base, days(60, 30)))).toEqual([`${SETTINGS}/pruneMetaDataDays`]);
  });

  it('null leaves the key out, as the engine writes it', () => {
    const after = apply(base, days(30, null));
    expect(after.channel.exportData.metadata.pruningSettings).toEqual({
      pruneMetaDataDays: 30,
      archiveEnabled: false,
      pruneErroredMessages: true,
    });
    expect(readPruningLimits(JSON.stringify(after))).toEqual(days(30, null));
  });

  it('a channel without settings gets them, with the engine’s own first values beside', () => {
    for (const none of [undefined, null, '', {}]) {
      const bare = withSettings(recorded(file), none, version);
      expect(readPruningLimits(JSON.stringify(bare))).toEqual(days(null, null));
      expect(apply(bare, days(90, 30)).channel.exportData.metadata.pruningSettings).toEqual({
        pruneMetaDataDays: 90,
        pruneContentDays: 30,
        archiveEnabled: true,
        pruneErroredMessages: false,
      });
    }
  });

  it.each([
    ['a field nobody knows', held(30, 30, { pruneAttachmentDays: 3 })],
    ['a list', [held(30, 30)]],
    ['a text', 'P30D'],
    ['days that are no number', { ...held(), pruneMetaDataDays: 'thirty' }],
    ['half a day', held(1.5)],
    ['a negative number', held(-1)],
    ['a switch that is no switch', held(30, 30, { archiveEnabled: 'perhaps' })],
    ['no archive switch', { pruneMetaDataDays: 30 }],
  ])('refuses %s', (_what, settings) => {
    const text = JSON.stringify(withSettings(recorded(file), settings, version));
    for (const run of [() => readPruningLimits(text), () => applyPruningLimits(text, days(1, 1))]) {
      expect(run).toThrow(new PruningLimitsError('bad_definition'));
    }
  });

  it('refuses a channel without metadata, and a text that is no channel', () => {
    const bare = structuredClone(base);
    delete bare.channel.exportData.metadata;
    for (const text of [JSON.stringify(bare), '{', '[]', '{"channel":{}}']) {
      expect(() => applyPruningLimits(text, days(1, 1))).toThrow('bad_definition');
    }
  });
});

const channel = (settings: unknown = held(30, 30), extra: Json = {}): Json => ({
  '@version': '4.5.2',
  id: ID,
  revision: 4,
  name: 'Made-up limits',
  description: PLANTED,
  sourceConnector: { metaDataId: 0, name: 'Source' },
  exportData: {
    metadata: {
      enabled: true,
      lastModified: { time: TIME, timezone: 'UTC' },
      ...(settings === undefined ? {} : { pruningSettings: settings }),
      userId: 1,
    },
    dependentIds: null,
    dependencyIds: null,
    channelTags: {
      channelTag: { id: ID, name: 'made-up tag', channelIds: { string: ['a-1', 'b-2'] } },
    },
  },
  ...extra,
});

async function run(
  hooks: LimitsEngineHooks = {},
  change: {
    was?: ChannelPruningLimits;
    set?: ChannelPruningLimits;
    revision?: number;
    errored?: boolean | null;
  } = {},
  start: Json = channel(),
) {
  const engine = new LimitsEngine(start, hooks);
  const answer = await runPruningLimits(
    engine,
    ID,
    {
      expectedRevision: change.revision ?? 4,
      was: change.was ?? days(30, 30),
      // The start of `channel()`: on.
      pruneErrored: change.errored === undefined ? true : change.errored,
      set: change.set ?? days(60, 30),
    },
    LIMITS,
  );
  // Whatever the end: numbers and a code, never a value of the definition.
  expect(JSON.stringify(answer)).not.toContain(PLANTED);
  return { engine, answer };
}
const steps = (engine: LimitsEngine): string => engine.calls.map((c) => c.method).join(' ');

describe('runPruningLimits', () => {
  it('done: one PUT with startEdit alone, the revision stays, and only the limits differ', async () => {
    const start = channel();
    const { engine, answer } = await run({}, { set: days(60, 14) }, start);
    expect(answer).toEqual({
      failed: null,
      held: days(60, 14),
      revisionBefore: 4,
      revisionAfter: 4,
    });
    expect(steps(engine)).toBe('GET PUT GET');
    expect(Object.keys(engine.puts[0]?.query ?? {})).toEqual(['startEdit']);
    expect(
      differs(start, engine.channel).filter((path) => !path.includes('/lastModified/')),
    ).toEqual([
      '/exportData/metadata/pruningSettings/pruneMetaDataDays',
      '/exportData/metadata/pruningSettings/pruneContentDays',
    ]);
  });

  it('done on a channel without settings, and when a content limit is taken away', async () => {
    const bare = await run(
      {},
      { was: days(null, null), set: days(90, 30), errored: false },
      channel(null),
    );
    expect(bare.answer).toMatchObject({ failed: null, held: days(90, 30) });
    const content = await run({}, { set: days(30, null) });
    expect(content.answer).toMatchObject({ failed: null, held: days(30, null) });
    expect(content.engine.limits).toEqual([30, undefined]);
  });

  it('a channel the engine keeps no time of is saved too: its definition is equal', async () => {
    const start = channel();
    delete start.exportData.metadata.lastModified;
    expect((await run({}, {}, start)).answer).toMatchObject({ failed: null, held: days(60, 30) });
  });

  // The revision is the same in all four: only what is on the engine itself tells.
  it('a channel disabled after the page was read stays disabled', async () => {
    const start = channel();
    start.exportData.metadata.enabled = false;
    const { engine, answer } = await run({}, {}, start);
    expect(answer.failed).toBeNull();
    expect(engine.metadata.enabled).toBe(false);
  });

  it('disabled while the gateway reads: the newest read is what is written, never an older one', async () => {
    // Changed a moment ago: the guard reads again until the engine's clock has passed that second.
    const start = channel();
    start.exportData.metadata.lastModified.time = Date.now();
    const { engine, answer } = await run(
      { afterGet: (e, n) => (n === 1 ? e.save((c) => (c.metadata.enabled = false)) : undefined) },
      {},
      start,
    );
    expect(answer.failed).toBeNull();
    expect(steps(engine)).toMatch(/^GET (GET )+PUT GET$/);
    expect(engine.metadata.enabled).toBe(false);
  });

  it('a tag and another archive setting of after the page was read stay', async () => {
    const start = channel(held(30, 30, { archiveEnabled: true, pruneErroredMessages: false }));
    start.exportData.channelTags = {
      channelTag: { id: ID, name: 'later tag', channelIds: { string: ID } },
    };
    const { engine, answer } = await run({}, { errored: false }, start);
    expect(answer.failed).toBeNull();
    expect(engine.beside.channelTags.channelTag.name).toBe('later tag');
    expect(engine.metadata.pruningSettings).toMatchObject({
      archiveEnabled: true,
      pruneErroredMessages: false,
    });
  });

  it('limits_moved: other limits at the same revision; nothing is sent, the held ones are said', async () => {
    const { engine, answer } = await run({}, {}, channel(held(7, 7)));
    expect(answer).toMatchObject({ failed: 'limits_moved', held: days(7, 7), revisionAfter: 4 });
    expect(steps(engine)).toBe('GET');
    expect(engine.limits).toEqual([7, 7]);
  });

  // The gate's finding: no revision and no limit shows it, and it decides what the pruner deletes.
  describe('"prune errored messages" is the one the person’s count was made with, or nothing is sent', () => {
    const set = { lower: days(14, 14), raise: days(60, 30) };
    it.each([
      ['turned on since the count, a lower limit', true, false, set.lower],
      ['turned on since the count, a raise', true, false, set.raise],
      ['turned off since the count, a lower limit', false, true, set.lower],
      ['turned off since the count, a raise', false, true, set.raise],
    ])('limits_moved: %s', async (_what, onEngine, counted, asked) => {
      const start = channel(held(30, 30, { pruneErroredMessages: onEngine }));
      const moved = await run({}, { set: asked, errored: counted }, start);
      expect(moved.answer).toEqual({
        failed: 'limits_moved',
        held: days(30, 30),
        revisionBefore: 4,
        revisionAfter: 4,
      });
      expect(steps(moved.engine)).toBe('GET');
      expect(moved.engine.channel).toEqual(start);
      // The control: the same channel, the same limits, the value the engine holds.
      const equal = await run({}, { set: asked, errored: onEngine }, start);
      expect(equal.answer).toMatchObject({ failed: null, held: asked });
      expect(steps(equal.engine)).toBe('GET PUT GET');
      expect(equal.engine.metadata.pruningSettings.pruneErroredMessages).toBe(onEngine);
    });

    it('null, no number was given: saved with either value, which stays', async () => {
      for (const onEngine of [true, false]) {
        const start = channel(held(30, 30, { pruneErroredMessages: onEngine }));
        const { engine, answer } = await run({}, { errored: null }, start);
        expect(answer).toMatchObject({ failed: null, held: days(60, 30) });
        expect(steps(engine)).toBe('GET PUT GET');
        expect(engine.metadata.pruningSettings.pruneErroredMessages).toBe(onEngine);
      }
    });

    it('no settings, and settings of before the field: off', async () => {
      const old = { pruneMetaDataDays: 30, pruneContentDays: 30, archiveEnabled: false };
      for (const [settings, was] of [
        [null, days(null, null)],
        [{}, days(null, null)],
        [old, days(30, 30)],
      ] as const) {
        const ask = { was, set: days(20, 10) };
        const off = await run({}, { ...ask, errored: false }, channel(settings));
        expect(off.answer.failed).toBeNull();
        const on = await run({}, { ...ask, errored: true }, channel(settings));
        expect(on.answer.failed).toBe('limits_moved');
        expect(steps(on.engine)).toBe('GET');
      }
      const read = (settings: unknown) =>
        readPruningSettings(JSON.stringify({ channel: channel(settings) })).pruneErrored;
      expect([read(old), read(held(30, 30))]).toEqual([false, true]);
    });
  });

  it('limits_moved: another revision with the same limits; nothing is sent', async () => {
    const { engine, answer } = await run({}, { revision: 3 });
    expect(answer).toMatchObject({ failed: 'limits_moved', held: days(30, 30), revisionAfter: 4 });
    expect(engine.puts).toHaveLength(0);
  });

  it('limits_moved: the definition changed between the read and the write; the engine refuses', async () => {
    const { engine, answer } = await run({
      beforePut: (e) => e.save((c) => (c.definition.description = 'edited by hand')),
    });
    expect(answer).toMatchObject({ failed: 'limits_moved', held: null, revisionAfter: null });
    expect(engine.definition).toMatchObject({ description: 'edited by hand', revision: 5 });
    expect(engine.limits).toEqual([30, 30]);
  });

  it('limits_put_back: the engine says saved and holds 10; the old limit is written back once', async () => {
    const { engine, answer } = await run({
      keep: (metadata, n) => (n === 1 ? { ...metadata, pruningSettings: held(10, 10) } : metadata),
    });
    expect(answer).toMatchObject({ failed: 'limits_put_back', held: days(30, 30) });
    expect(steps(engine)).toMatch(/^GET PUT GET (GET )+PUT GET$/);
    expect(engine.puts).toHaveLength(2);
    expect(engine.puts[1]?.query?.startEdit).not.toBe(engine.puts[0]?.query?.startEdit);
    expect(engine.limits).toEqual([30, 30]);
  });

  it('limits_put_back without a second write when the engine kept the old limits', async () => {
    const { engine, answer } = await run({
      keep: (metadata) => ({ ...metadata, pruningSettings: held(30, 30) }),
    });
    expect(answer).toMatchObject({ failed: 'limits_put_back', held: days(30, 30) });
    expect(engine.puts).toHaveLength(1);
  });

  it('limits_put_back_failed: the old limits do not stand after the put-back', async () => {
    const { engine, answer } = await run({
      keep: (metadata) => ({ ...metadata, pruningSettings: held(10, 10) }),
    });
    expect(answer).toMatchObject({ failed: 'limits_put_back_failed', held: days(10, 10) });
    expect(engine.puts).toHaveLength(2);
  });

  it.each([
    ['its write', 'PUT 2', 'lost' as const, days(10, 10)],
    ['its last read', 'GET', { status: 500, body: '' }, null],
  ])('limits_put_back_failed: %s of the put-back fails', async (_what, at, other, left) => {
    let wrote = 0;
    const { answer } = await run({
      keep: (metadata) => ({ ...metadata, pruningSettings: held(10, 10) }),
      afterPut: (_e, n) => (wrote = n),
      instead: (what) =>
        what === at || (at === 'GET' && wrote === 2 && what.startsWith('GET')) ? other : undefined,
    });
    expect(answer).toMatchObject({ failed: 'limits_put_back_failed', held: left });
  });

  it.each<[string, (engine: LimitsEngine) => void]>([
    ['disabled', (e) => e.save((c) => (c.metadata.enabled = false))],
    [
      'tagged',
      (e) => e.save((c) => (c.beside.channelTags = { channelTag: { id: ID, name: 'new tag' } })),
    ],
    [
      'given another archive setting',
      (e) => e.save((c) => (c.metadata.pruningSettings.archiveEnabled = true)),
    ],
    ['edited', (e) => e.save((c) => (c.definition.description = 'edited by hand'))],
  ])('stored_differs: %s at the same moment; nothing more is written', async (_what, change) => {
    // With the asked limits, and with other ones: neither is a reason to write again.
    for (const limits of [undefined, held(10, 10)]) {
      const { engine, answer } = await run({
        afterPut: (e) => {
          if (limits !== undefined) e.metadata.pruningSettings = { ...limits };
          change(e);
        },
      });
      expect(answer.failed).toBe('stored_differs');
      expect(answer.held).toEqual(limits === undefined ? days(60, 30) : days(10, 10));
      expect(engine.puts).toHaveLength(1);
    }
  });

  it('stored_differs: the other change comes just before the put-back; it is not written over', async () => {
    const { engine, answer } = await run({
      keep: (metadata) => ({ ...metadata, pruningSettings: held(10, 10) }),
      afterGet: (e, n) => {
        if (n === 2) e.metadata.enabled = false;
      },
    });
    expect(answer.failed).toBe('stored_differs');
    expect(engine.puts).toHaveLength(1);
    expect(engine.metadata.enabled).toBe(false);
  });

  it('another order of a tag’s channels is no change', async () => {
    const { answer } = await run({
      afterPut: (e) => {
        e.beside.channelTags.channelTag.channelIds.string.reverse();
      },
    });
    expect(answer.failed).toBeNull();
  });

  it.each([
    ['the answer is lost', 'PUT 1', 'lost' as const],
    ['a 500', 'PUT 1', { status: 500, body: '' }],
    ['an answer nobody understands', 'PUT 1', { status: 200, body: 'saved' }],
    ['the read after it fails', 'GET 2', { status: 500, body: '' }],
    ['the read after it is lost', 'GET 2', 'lost' as const],
  ])('save_unverified: %s; nothing is said to be held', async (_what, at, other) => {
    const { engine, answer } = await run({
      instead: (what) => (what === at ? other : undefined),
    });
    expect(answer).toEqual({
      failed: 'save_unverified',
      held: null,
      revisionBefore: 4,
      revisionAfter: null,
    });
    expect(engine.puts).toHaveLength(1);
  });

  it.each([
    ['not_found', 'GET 1', { status: 404, body: '' }],
    ['bad_answer', 'GET 1', { status: 200, body: 'no channel' }],
    ['engine_error', 'GET 1', { status: 500, body: '' }],
    ['engine_error', 'GET 1', 'lost' as const],
    ['engine_error', 'PUT 1', { status: 403, body: '' }],
    ['not_found', 'PUT 1', { status: 404, body: '' }],
    ['limits_moved', 'PUT 1', { status: 409, body: '' }],
  ])('%s: %s fails; the engine is as it was', async (code, at, other) => {
    const { engine, answer } = await run({ instead: (what) => (what === at ? other : undefined) });
    expect(answer.failed).toBe(code);
    expect(engine.limits).toEqual([30, 30]);
  });

  it('nothing is sent for a number that would not be written back, or settings nobody knows', async () => {
    for (const [code, start] of [
      ['number_not_kept', channel(held(30, 30), { note: '1.50' })],
      ['bad_definition', channel(held(30, 30, { more: 1 }))],
    ] as const) {
      const { engine, answer } = await run({}, {}, start);
      expect(answer.failed).toBe(code);
      expect(steps(engine)).toBe('GET');
    }
  });

  it('a refusal for the time names the time, and nothing was written', async () => {
    const start = channel();
    delete start.exportData.metadata.lastModified;
    const { engine, answer } = await run(
      { beforePut: (e) => (e.definition.description = 'edited by hand') },
      {},
      start,
    );
    expect(answer.failed).toBe('change_time_missing');
    expect(engine.limits).toEqual([30, 30]);
  });
});
