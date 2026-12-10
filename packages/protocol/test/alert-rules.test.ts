import { describe, expect, it } from 'vitest';
import {
  CreateSilenceRequestSchema,
  ScheduleInputSchema,
  scheduleOpen,
  splitSchedule,
  StoredScheduleSchema,
} from '../src/index';

// Slice 9e: schedules are split at midnight when saved, so evaluation never guesses.

describe('rule schedules', () => {
  it('keeps a window inside one day as it is, in minutes', () => {
    expect(
      splitSchedule({ kind: 'weekly', windows: [{ days: [1, 3], start: '08:00', end: '17:30' }] }),
    ).toEqual({
      kind: 'weekly',
      windows: [
        { day: 1, start: 480, end: 1050 },
        { day: 3, start: 480, end: 1050 },
      ],
    });
    expect(splitSchedule({ kind: 'always' })).toEqual({ kind: 'always' });
  });

  it('splits a window that crosses midnight, Sunday wrapping to Monday', () => {
    expect(
      splitSchedule({ kind: 'weekly', windows: [{ days: [5, 7], start: '22:00', end: '06:00' }] }),
    ).toEqual({
      kind: 'weekly',
      windows: [
        { day: 1, start: 0, end: 360 },
        { day: 5, start: 1320, end: 1440 },
        { day: 6, start: 0, end: 360 },
        { day: 7, start: 1320, end: 1440 },
      ],
    });
    // Ending at midnight: one window to 24:00, nothing on the next day.
    expect(
      splitSchedule({ kind: 'weekly', windows: [{ days: [2], start: '18:00', end: '00:00' }] }),
    ).toEqual({ kind: 'weekly', windows: [{ day: 2, start: 1080, end: 1440 }] });
    // The whole day.
    expect(
      splitSchedule({ kind: 'weekly', windows: [{ days: [2], start: '00:00', end: '24:00' }] }),
    ).toEqual({ kind: 'weekly', windows: [{ day: 2, start: 0, end: 1440 }] });
  });

  it('refuses a window of no length or one that starts at 24:00', () => {
    expect(() =>
      splitSchedule({ kind: 'weekly', windows: [{ days: [1], start: '09:00', end: '09:00' }] }),
    ).toThrow(RangeError);
    expect(() =>
      splitSchedule({ kind: 'weekly', windows: [{ days: [1], start: '24:00', end: '06:00' }] }),
    ).toThrow(RangeError);
    expect(
      ScheduleInputSchema.safeParse({
        kind: 'weekly',
        windows: [{ days: [8], start: '09:00', end: '10:00' }],
      }).success,
    ).toBe(false);
    expect(
      ScheduleInputSchema.safeParse({
        kind: 'weekly',
        windows: [{ days: [1], start: '9:00', end: '10:00' }],
      }).success,
    ).toBe(false);
  });

  it('is open inside a stored window only: start included, end not', () => {
    const schedule = splitSchedule({
      kind: 'weekly',
      windows: [{ days: [6], start: '22:00', end: '06:00' }],
    });
    expect(scheduleOpen(schedule, 6, 21 * 60 + 59)).toBe(false);
    expect(scheduleOpen(schedule, 6, 22 * 60)).toBe(true);
    expect(scheduleOpen(schedule, 7, 0)).toBe(true);
    expect(scheduleOpen(schedule, 7, 5 * 60 + 59)).toBe(true);
    expect(scheduleOpen(schedule, 7, 6 * 60)).toBe(false);
    expect(scheduleOpen(schedule, 1, 2 * 60)).toBe(false);
    expect(scheduleOpen({ kind: 'always' }, 3, 700)).toBe(true);
    // Stored windows are strict: the end after the start.
    expect(
      StoredScheduleSchema.safeParse({
        kind: 'weekly',
        windows: [{ day: 1, start: 600, end: 600 }],
      }).success,
    ).toBe(false);
  });

  it('silences last at most seven days and need a reason', () => {
    const base = { scopeLevel: 'organization', scopeId: null, minutes: 30, reason: 'Made-up' };
    expect(CreateSilenceRequestSchema.safeParse(base).success).toBe(true);
    expect(
      CreateSilenceRequestSchema.safeParse({ ...base, minutes: 7 * 24 * 60 + 1 }).success,
    ).toBe(false);
    expect(CreateSilenceRequestSchema.safeParse({ ...base, reason: '  ' }).success).toBe(false);
  });
});
