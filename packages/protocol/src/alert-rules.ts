import { z } from 'zod';

// M9 slice 9e: the rule editor, schedules, pause and silences (docs/design/
// m9-alerting-history.md, sections 4.2, 4.4 and 7.1). Self-contained on purpose: index.ts
// re-exports this file, so nothing here may import from index.ts. A rule's kind and its
// numbers are checked again in packages/domain against ALERT_KINDS and the strict schema of
// the kind (AlertRuleParamsSchemas); nothing in a rule is ever a column or table name.

const Uuid = z
  .string()
  .regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i)
  .transform((value) => value.toLowerCase());
const IsoTime = z.string().min(1);
const KindName = z.string().regex(/^[a-z_]{1,32}$/);
const Severity = z.enum(['warning', 'critical']);

/** Minutes after midnight, local time. */
export const MINUTES_PER_DAY = 1440;

/** "HH:MM", 00:00 to 24:00. */
const ClockTime = z.string().regex(/^(?:[01]\d|2[0-3]):[0-5]\d$|^24:00$/);

/**
 * A schedule as an admin enters it: `always`, or weekly windows. A window names its days
 * (ISO, 1 Monday to 7 Sunday) and a start and an end time. An end at or before the start
 * crosses midnight: it is split into two windows when saved (the start day to 24:00, the
 * next day from 00:00), so the evaluator never has to guess.
 */
export const ScheduleInputSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('always') }),
  z.strictObject({
    kind: z.literal('weekly'),
    windows: z
      .array(
        z.strictObject({
          days: z.array(z.number().int().min(1).max(7)).min(1).max(7),
          start: ClockTime,
          end: ClockTime,
        }),
      )
      .min(1)
      .max(14),
  }),
]);
export type ScheduleInput = z.infer<typeof ScheduleInputSchema>;

/** One stored window: one day, start before end, in minutes after local midnight. */
export const StoredWindowSchema = z
  .strictObject({
    day: z.number().int().min(1).max(7),
    start: z
      .number()
      .int()
      .min(0)
      .max(MINUTES_PER_DAY - 1),
    end: z.number().int().min(1).max(MINUTES_PER_DAY),
  })
  .refine((window) => window.end > window.start, { message: 'end must be after start' });

/** A schedule as stored in alert_rules.schedule and as the evaluator reads it. */
export const StoredScheduleSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('always') }),
  z.strictObject({
    kind: z.literal('weekly'),
    windows: z.array(StoredWindowSchema).min(1).max(28),
  }),
]);
export type StoredSchedule = z.infer<typeof StoredScheduleSchema>;
export type StoredWindow = z.infer<typeof StoredWindowSchema>;

const minutesOf = (time: string): number => {
  const [hours, minutes] = time.split(':').map(Number);
  return (hours ?? 0) * 60 + (minutes ?? 0);
};

/**
 * Splits windows that cross midnight and orders the result. A window whose end is at or
 * before its start (22:00 to 06:00) becomes two: day d 22:00-24:00 and day d+1 (Sunday
 * wraps to Monday) 00:00-06:00. A start of 24:00 is refused, as is a window of no length
 * (start equal to end is read as the whole day plus none: refused).
 */
export function splitSchedule(input: ScheduleInput): StoredSchedule {
  if (input.kind === 'always') return { kind: 'always' };
  const out = new Map<string, StoredWindow>();
  const add = (day: number, start: number, end: number) => {
    if (end <= start) return;
    out.set(`${day}:${start}:${end}`, { day, start, end });
  };
  for (const window of input.windows) {
    const start = minutesOf(window.start);
    const end = minutesOf(window.end);
    if (start >= MINUTES_PER_DAY) throw new RangeError('A window cannot start at 24:00.');
    if (start === end) throw new RangeError('A window must have a length.');
    for (const day of new Set(window.days)) {
      if (end > start) {
        add(day, start, end);
      } else {
        add(day, start, MINUTES_PER_DAY);
        add((day % 7) + 1, 0, end);
      }
    }
  }
  const windows = [...out.values()].sort(
    (a, b) => a.day - b.day || a.start - b.start || a.end - b.end,
  );
  return { kind: 'weekly', windows };
}

/**
 * Whether a stored schedule is open at a local time (ISO weekday and minutes after
 * midnight in the rule's zone). `always` is always open.
 */
export function scheduleOpen(schedule: StoredSchedule, isoDay: number, minute: number): boolean {
  if (schedule.kind === 'always') return true;
  return schedule.windows.some(
    (window) => window.day === isoDay && window.start <= minute && minute < window.end,
  );
}

// ---------------------------------------------------------------------------------------
// Rules.
// ---------------------------------------------------------------------------------------

export const RuleScopeLevelSchema = z.enum(['organization', 'facility', 'engine', 'channel']);

/** The settings of a rule an admin may change. Severity, numbers, clocks, schedule, zone. */
const RuleSettings = {
  enabled: z.boolean(),
  severity: Severity,
  /** Checked against the strict schema of the rule's kind in packages/domain. */
  params: z.record(z.string(), z.unknown()),
  resolveAfterSeconds: z.number().int().min(0).max(86_400),
  cooldownSeconds: z.number().int().min(0).max(86_400),
  schedule: ScheduleInputSchema,
  /** An IANA zone name; null: the organization's zone. */
  timeZone: z.string().min(1).max(64).nullable(),
};

/** POST /orgs/:orgId/alert-rules: an override for one facility, engine or channel. */
export const CreateAlertRuleRequestSchema = z.strictObject({
  kind: KindName,
  scopeLevel: z.enum(['facility', 'engine', 'channel']),
  scopeId: Uuid,
  ...RuleSettings,
});
export type CreateAlertRuleRequest = z.infer<typeof CreateAlertRuleRequestSchema>;

/** PUT /orgs/:orgId/alert-rules/:ruleId. `version` is the one the editor read (409 `stale`). */
export const UpdateAlertRuleRequestSchema = z.strictObject({
  version: z.number().int().min(1),
  ...RuleSettings,
});
export type UpdateAlertRuleRequest = z.infer<typeof UpdateAlertRuleRequestSchema>;

/** POST /orgs/:orgId/alert-rules/:ruleId/reset (defaults only). */
export const ResetAlertRuleRequestSchema = z.strictObject({ version: z.number().int().min(1) });

/** POST /orgs/:orgId/alert-rules/:ruleId/pause: a silence on the rule. */
export const PauseAlertRuleRequestSchema = z.strictObject({
  minutes: z
    .number()
    .int()
    .min(1)
    .max(7 * 24 * 60),
  reason: z.string().trim().max(200).optional(),
});
export type PauseAlertRuleRequest = z.infer<typeof PauseAlertRuleRequestSchema>;

export const AlertRuleParamsRouteSchema = z.object({ orgId: Uuid, ruleId: Uuid });

export const AlertRuleViewSchema = z.strictObject({
  id: Uuid,
  kind: KindName,
  scopeLevel: RuleScopeLevelSchema,
  scopeId: Uuid.nullable(),
  /** The facility, engine or channel name; null for the organization. */
  scopeName: z.string().nullable(),
  /** The engine of a channel-scope rule. */
  scopeEngineName: z.string().nullable(),
  enabled: z.boolean(),
  isDefault: z.boolean(),
  severity: Severity,
  params: z.record(z.string(), z.unknown()),
  resolveAfterSeconds: z.number().int(),
  cooldownSeconds: z.number().int(),
  schedule: StoredScheduleSchema,
  timeZone: z.string().nullable(),
  version: z.number().int(),
  updatedAt: IsoTime,
  /** A silence on this rule in force now ends then; null when not paused. */
  pausedUntil: IsoTime.nullable(),
});
export type AlertRuleView = z.infer<typeof AlertRuleViewSchema>;

/** The shipped numbers of a kind (what "Reset to default" puts back). */
export const ShippedRuleSchema = z.strictObject({
  kind: KindName,
  enabled: z.boolean(),
  severity: Severity,
  params: z.record(z.string(), z.unknown()),
  resolveAfterSeconds: z.number().int(),
  cooldownSeconds: z.number().int(),
});

/** GET /orgs/:orgId/alert-rules (organization admins). */
export const AlertRuleListResponseSchema = z.strictObject({
  rules: z.array(AlertRuleViewSchema),
  shipped: z.array(ShippedRuleSchema),
  /** The organization's zone, the default of every rule without one. */
  orgTimeZone: z.string(),
  /** Whether the caller may create silences (pause): admins and approvers. */
  canPause: z.boolean(),
});
export type AlertRuleListResponse = z.infer<typeof AlertRuleListResponseSchema>;

export const CoveredTargetSchema = z.strictObject({
  type: z.enum(['channel', 'engine', 'gateway']),
  id: Uuid,
  name: z.string(),
  /** The engine of a channel. */
  engineName: z.string().nullable(),
});

/** GET /orgs/:orgId/alert-rules/:ruleId: the rule and the targets it decides now. */
export const AlertRuleDetailResponseSchema = z.strictObject({
  rule: AlertRuleViewSchema,
  /** At most 200, by name. */
  covers: z.array(CoveredTargetSchema),
  coversTotal: z.number().int().nonnegative(),
  orgTimeZone: z.string(),
  canPause: z.boolean(),
});
export type AlertRuleDetailResponse = z.infer<typeof AlertRuleDetailResponseSchema>;

/** The targets an admin can scope an override to (GET /orgs/:orgId/alert-rules/scopes). */
export const RuleScopesResponseSchema = z.strictObject({
  facilities: z.array(z.strictObject({ id: Uuid, name: z.string() })),
  engines: z.array(z.strictObject({ id: Uuid, name: z.string() })),
  channels: z.array(z.strictObject({ id: Uuid, name: z.string(), engineName: z.string() })),
});
export type RuleScopesResponse = z.infer<typeof RuleScopesResponseSchema>;

// ---------------------------------------------------------------------------------------
// Silences.
// ---------------------------------------------------------------------------------------

/** The longest silence the table allows. */
export const SILENCE_MAX_MINUTES = 7 * 24 * 60;
/** A pause of a cert_pin_change rule is at most this long (section 4.1). */
export const PIN_PAUSE_MAX_MINUTES = 24 * 60;

export const SilenceScopeLevelSchema = z.enum([
  'organization',
  'facility',
  'engine',
  'channel',
  'rule',
]);

/** POST /orgs/:orgId/silences. Starts now unless `startsAt` is given. */
export const CreateSilenceRequestSchema = z.strictObject({
  scopeLevel: SilenceScopeLevelSchema,
  /** Null for the organization. */
  scopeId: Uuid.nullable(),
  startsAt: z.iso.datetime().optional(),
  minutes: z.number().int().min(1).max(SILENCE_MAX_MINUTES),
  reason: z.string().trim().min(1).max(200),
});
export type CreateSilenceRequest = z.infer<typeof CreateSilenceRequestSchema>;

export const SilenceParamsSchema = z.object({ orgId: Uuid, silenceId: Uuid });
export const SilenceListQuerySchema = z.object({
  view: z.enum(['active', 'past']).default('active'),
});

export const SilenceViewSchema = z.strictObject({
  id: Uuid,
  scopeLevel: SilenceScopeLevelSchema,
  scopeId: Uuid.nullable(),
  /** What it covers, as people read it ("Engine LAB-1", "Rule: channel state"). */
  scopeName: z.string().nullable(),
  startsAt: IsoTime,
  endsAt: IsoTime,
  endedAt: IsoTime.nullable(),
  /** Typed by a person; stays in Fivo, never in the audit trail or a notification. */
  reason: z.string(),
  createdByName: z.string().nullable(),
  endedByName: z.string().nullable(),
  /** Whether it is in force now. */
  active: z.boolean(),
});
export type SilenceView = z.infer<typeof SilenceViewSchema>;

/** GET /orgs/:orgId/silences?view=active|past. */
export const SilenceListResponseSchema = z.strictObject({
  silences: z.array(SilenceViewSchema),
  serverTime: IsoTime,
  /** Whether the caller may create and end silences. */
  canSilence: z.boolean(),
});
export type SilenceListResponse = z.infer<typeof SilenceListResponseSchema>;
