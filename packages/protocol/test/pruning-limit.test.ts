import { describe, expect, it } from 'vitest';
import {
  EngineReadToolInputSchemas,
  PRUNING_LIMIT_ENDS,
  PRUNING_LIMIT_MAY_HAVE_CHANGED,
  PRUNING_LIMIT_NO_WAY_BACK,
  PruningLimitRequestSchema,
  engineDatabaseReadArgsSchema,
  gatewayFeatureMinimum,
  gatewayVersionAtLeast,
  olderThanSchema,
  pruningLimitArgsSchema,
  pruningLimitFailure,
  pruningLimitLowered,
  pruningLimitProblem,
  pruningLimitResultSchema,
  pruningLimitSaved,
  readArgsGatewayFeature,
} from '../src/index';
import type { PruningLimits } from '../src/index';

// M40 slice 4 (openspec/changes/m40-pruning-limit): the bounds, the forms and the fixed words of a
// change of the pruning limits. Made-up numbers only.

const CHANNEL = '11111111-2222-4333-8444-555555555555';
const limits = (messageDays: number | null, contentDays: number | null): PruningLimits => ({
  messageDays,
  contentDays,
});

describe('which limits can be set', () => {
  it.each<[PruningLimits, PruningLimits, string | null]>([
    [limits(30, 30), limits(60, 30), null],
    [limits(null, null), limits(1, null), null],
    [limits(null, null), limits(3650, 3650), null],
    [limits(null, null), limits(null, 7), null],
    [limits(30, 14), limits(30, null), null],
    [limits(30, 30), limits(30, 30), 'no_changes'],
    [limits(30, 30), limits(0, null), 'days_out_of_range'],
    [limits(30, 30), limits(3651, 30), 'days_out_of_range'],
    [limits(30, 30), limits(30, 1.5), 'days_out_of_range'],
    [limits(30, 30), limits(30, 31), 'content_above_messages'],
    // Never taken away: the channel would keep patient data for ever.
    [limits(30, 30), limits(null, 30), 'limit_not_removable'],
    [limits(30, null), limits(null, null), 'limit_not_removable'],
    [limits(null, 14), limits(null, null), 'limit_not_removable'],
  ])('%j -> %j: %s', (was, set, problem) => {
    expect(pruningLimitProblem(was, set)).toBe(problem);
    const args = {
      channel_id: CHANNEL,
      limits: {
        expected_revision: 4,
        was: { message_days: was.messageDays, content_days: was.contentDays },
        prune_errored: false,
        set: { message_days: set.messageDays, content_days: set.contentDays },
      },
    };
    // The gateway's schema and the api's rule are the same rule.
    expect(pruningLimitArgsSchema.safeParse(args).success).toBe(problem === null);
  });

  it('lower is a number where there was none, or a smaller one, for each of the two', () => {
    const lowered = (was: PruningLimits, set: PruningLimits) => {
      const { messages, content } = pruningLimitLowered(was, set);
      return [messages, content];
    };
    expect(lowered(limits(30, 30), limits(60, 30))).toEqual([false, false]);
    expect(lowered(limits(30, 30), limits(14, 14))).toEqual([true, true]);
    expect(lowered(limits(null, null), limits(3650, null))).toEqual([true, false]);
    expect(lowered(limits(60, null), limits(60, 30))).toEqual([false, true]);
    expect(lowered(limits(60, 30), limits(60, null))).toEqual([false, false]);
  });

  it('the request is strict and has no default for the tick', () => {
    const request = {
      was: limits(30, 30),
      pruneErrored: false,
      set: limits(14, 14),
      expectedRevision: 4,
      reason: 'Made-up reason',
      deletes: true,
    };
    expect(PruningLimitRequestSchema.safeParse(request).success).toBe(true);
    for (const bad of [
      { ...request, deletes: undefined },
      { ...request, definition: '{}' },
      { ...request, reason: ' ' },
      { ...request, set: { messageDays: 14 } },
    ]) {
      expect(PruningLimitRequestSchema.safeParse(bad).success).toBe(false);
    }
  });
});

describe('"prune errored messages" as the numbers were made with it', () => {
  const request = {
    was: limits(30, 30),
    set: limits(14, 14),
    expectedRevision: 4,
    reason: 'Made-up reason',
    deletes: true,
  };
  const wire = {
    expected_revision: 4,
    was: { message_days: 30, content_days: 30 },
    set: { message_days: 14, content_days: 14 },
  };
  const api = (more: object) => PruningLimitRequestSchema.safeParse({ ...request, ...more });
  const frame = (more: object) =>
    pruningLimitArgsSchema.safeParse({ channel_id: CHANNEL, limits: { ...wire, ...more } });

  it('on, off and not known go through as they are', () => {
    for (const value of [true, false, null]) {
      expect(api({ pruneErrored: value }).data?.pruneErrored).toBe(value);
      expect(frame({ prune_errored: value }).data?.limits.prune_errored).toBe(value);
    }
  });

  it('missing is refused and never read as not known; so is anything but the three', () => {
    for (const value of [undefined, 'false', 0, {}]) {
      expect(api({ pruneErrored: value }).success, String(value)).toBe(false);
      expect(frame({ prune_errored: value }).success, String(value)).toBe(false);
    }
    expect(api({}).success).toBe(false);
    expect(frame({}).success).toBe(false);
  });
});

describe('the words of the ends', () => {
  it('"Nothing was saved" is said of an end where the engine took nothing, and of no other', () => {
    for (const [code, words] of Object.entries(PRUNING_LIMIT_ENDS)) {
      expect(pruningLimitFailure(code)).toBe(words);
      expect(words.includes('Nothing was saved'), code).toBe(
        !PRUNING_LIMIT_MAY_HAVE_CHANGED.includes(code),
      );
    }
    // A refusal of the gateway came before anything; an unknown code is a result not known.
    expect(pruningLimitFailure('controls_disabled')).toContain('Nothing was saved');
    for (const code of [null, 'made_up_code', 'no_answer', 'constructor']) {
      expect(pruningLimitFailure(code)).toBe(PRUNING_LIMIT_ENDS.save_unverified);
    }
  });

  it('what was saved, in days', () => {
    expect(pruningLimitSaved(limits(60, 30))).toBe(
      'Saved and checked on the engine: messages 60 days, content 30 days.',
    );
    expect(pruningLimitSaved(limits(1, null))).toBe(
      'Saved and checked on the engine: messages 1 day, content as long as the message.',
    );
    expect(pruningLimitSaved(limits(null, 3650))).toBe(
      'Saved and checked on the engine: messages no limit, content 3,650 days.',
    );
    expect(PRUNING_LIMIT_NO_WAY_BACK).toContain('cannot be brought back');
  });

  it('the result holds numbers alone: one word more is refused', () => {
    const result = {
      pruning_limits: {
        held: { message_days: 60, content_days: null },
        revision_before: 4,
        revision_after: 4,
      },
    };
    expect(pruningLimitResultSchema.safeParse(result).success).toBe(true);
    const more = { pruning_limits: { ...result.pruning_limits, definition: '<channel/>' } };
    expect(pruningLimitResultSchema.safeParse(more).success).toBe(false);
  });
});

describe('the live count older_than', () => {
  const asked = { recipe: 'older_than', channel_id: CHANNEL, days: 14, errored: false };
  it('needs a channel, days and errored; no other recipe takes one of them', () => {
    expect(engineDatabaseReadArgsSchema.safeParse(asked).success).toBe(true);
    expect(engineDatabaseReadArgsSchema.safeParse({ recipe: 'pruning' }).success).toBe(true);
    for (const bad of [
      { recipe: 'older_than' },
      { ...asked, days: undefined },
      { ...asked, errored: undefined },
      { ...asked, days: 0 },
      { ...asked, days: 3651 },
      { ...asked, recipe: 'pruning' },
      { recipe: 'pruning', days: 14 },
      { ...asked, sql: 'SELECT 1' },
    ]) {
      expect(engineDatabaseReadArgsSchema.safeParse(bad).success, JSON.stringify(bad)).toBe(false);
    }
  });

  it('is asked only of a gateway that knows it: gateway-v0.1.65 and newer', () => {
    expect(readArgsGatewayFeature('read.engine_database', asked)).toBe('pruning_limit');
    expect(gatewayVersionAtLeast('0.1.64', gatewayFeatureMinimum('pruning_limit'))).toBe(false);
    expect(gatewayVersionAtLeast('0.1.65', gatewayFeatureMinimum('pruning_limit'))).toBe(true);
  });

  it('a part is never larger than the whole', () => {
    const counted = {
      channel_id: CHANNEL,
      days: 14,
      errored: false,
      older_than: 12,
      capped: false,
      with_error: 0,
      queued: 2,
      unfinished: 0,
      removable: 10,
    };
    expect(olderThanSchema.safeParse(counted).success).toBe(true);
    expect(olderThanSchema.safeParse({ ...counted, removable: 13 }).success).toBe(false);
  });

  it('the agent’s tool names the count and has no word for a change of a limit', () => {
    const schema = EngineReadToolInputSchemas.fivo_read_engine_database!;
    const base = { engineId: CHANNEL, recipe: 'older_than', channelRowId: CHANNEL, days: 14 };
    expect(schema.safeParse({ ...base, errored: true }).success).toBe(true);
    expect(schema.safeParse({ ...base, errored: true, set: { message_days: 14 } }).success).toBe(
      false,
    );
  });
});
