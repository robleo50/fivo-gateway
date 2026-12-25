/**
 * M30 L4a: Safe view. The structure of one message as an agent may see it: made-up values,
 * stand-ins and statements ("valid date", "number"), never a real value. Message text in,
 * view out. Pure: no engine, no disk; the clock, the random source and the stand-in table
 * are passed in. It runs on the gateway, so the text never leaves the customer's network.
 *
 * It fails closed: a message that is too large, takes too long, cannot be read or makes
 * this code throw is hidden whole, and the view says only that.
 *
 * In this slice every caller gets stand-ins only and nothing here can switch that off. L4b
 * (the BAA setting) will add its switch in one place: a `StandIns` the gateway builds for a
 * connection with the setting on. Nothing of it is built here.
 */
import { z } from 'zod';
import { hl7View, isShownSegment } from './message-view-hl7';
import type { RawValues, SegmentView } from './message-view-hl7';
import { asIsAllowed, messageStructure } from './message-view-lists';
import { treeView, HIDDEN_NAME } from './message-view-tree';
import type { LeafView } from './message-view-tree';
import {
  Budget,
  Findings,
  FINDING_CODES,
  FIX_CODES,
  MADE_UP_VALUES,
  SHAPES,
  SIZE_RANGES,
  STATEMENTS,
  UNREADABLE_REASONS,
  VALUE_KINDS,
  VIEW_LIMITS,
  ViewStop,
} from './message-view-values';
import type { Finding, Place, UnreadableReason } from './message-view-values';
import { STAND_IN_PATTERN } from './stand-ins';
import type { RandomInt, StandIns } from './stand-ins';

export const MESSAGE_FORMATS = ['hl7v2', 'xml', 'json', 'fhir', 'csv'] as const;
export type MessageFormat = (typeof MESSAGE_FORMATS)[number];

interface Found {
  findings: Finding[];
  more_findings: boolean;
}
export type MessageView =
  | { readable: false; format: MessageFormat | 'unknown'; reason: UnreadableReason }
  | ({
      readable: true;
      format: 'hl7v2';
      message_type: string | null;
      version: string | null;
      delimiters: 'standard' | 'custom';
      segments: SegmentView[];
    } & Found)
  | ({ readable: true; format: 'xml' | 'json' | 'fhir' | 'csv'; leaves: LeafView[] } & Found);

export interface ViewDeps {
  now: () => number;
  random: RandomInt;
  standIns: StandIns;
}

/** The format a text shows by its first characters, when that is certain. */
function sniff(text: string): 'hl7v2' | 'xml' | 'json' | null {
  let i = 0;
  while (i < 64 && (text[i] === '\ufeff' || text[i] === '\u000b' || /\s/.test(text[i] ?? 'x'))) i++;
  const head = text.slice(i, i + 4);
  if (/^(MSH|FHS|BHS)[^A-Za-z0-9\s]/.test(head)) return 'hl7v2';
  if (head.startsWith('<')) return 'xml';
  if (head.startsWith('{') || head.startsWith('[')) return 'json';
  return null;
}

function build(
  text: string,
  deps: ViewDeps,
  hint: MessageFormat | undefined,
  budget: Budget,
  rawValues?: RawValues,
): MessageView {
  let format: MessageFormat | 'unknown' = 'unknown';
  try {
    if (typeof text !== 'string' || text.length > VIEW_LIMITS.maxChars) {
      throw new ViewStop('too_large');
    }
    if (text.trim() === '') throw new ViewStop('empty');
    const seen = sniff(text);
    // What the text shows wins over what the caller expects; CSV and an HL7 v2 message
    // without its header are read only when the caller names the format.
    const chosen = seen ?? (hint === 'hl7v2' || hint === 'csv' ? hint : null);
    if (chosen === null) throw new ViewStop('format_not_supported');
    format = chosen;
    const findings = new Findings();
    const context = { random: deps.random, standIns: deps.standIns, dates: 'hl7' as const };
    if (chosen === 'hl7v2') {
      const start = text.charCodeAt(0) === 0xfeff ? 1 : 0;
      const body = hl7View(text.slice(start), context, budget, findings, rawValues);
      return {
        readable: true,
        format: chosen,
        ...body,
        findings: findings.list,
        more_findings: findings.more,
      };
    }
    const tree = treeView(chosen, text, context, budget, findings);
    return { readable: true, ...tree, findings: findings.list, more_findings: findings.more };
  } catch (error) {
    // Everything is hidden: nothing that was built so far is returned.
    rawValues?.clear();
    return { readable: false, format, reason: error instanceof ViewStop ? error.reason : 'failed' };
  }
}

/** The Safe view of one message text. Never throws. */
export function buildMessageView(text: string, deps: ViewDeps, hint?: MessageFormat): MessageView {
  let budget: Budget;
  try {
    budget = new Budget(deps.now);
  } catch {
    return { readable: false, format: 'unknown', reason: 'failed' };
  }
  return build(text, deps, hint, budget);
}

export const BETWEEN_CODES = [
  'value_lost',
  'value_cut_off',
  'value_moved',
  'value_changed',
] as const;
/** What changed at one place between two stages of one message. Never a value. */
export interface BetweenFinding {
  code: (typeof BETWEEN_CODES)[number];
  from_stage: string;
  to_stage: string;
  /** The place in the later stage. */
  place: Place;
  /** `value_moved`: where the earlier stage held the value. */
  from_place: Place | null;
}
export interface StagesView {
  stages: { stage: string; view: MessageView }[];
  between: BetweenFinding[];
  more_between: boolean;
}
export const STAGES_LIMITS = { maxStages: 8, maxBetween: 100 } as const;
const STAGE_NAME = /^[a-z][a-z0-9_]{0,31}$/;

const segmentOf = (key: string): string => key.slice(0, key.indexOf('-'));

function compare(
  from: string,
  to: string,
  before: RawValues,
  after: RawValues,
  budget: Budget,
  out: StagesView,
): void {
  const where = (values: RawValues): Map<string, string> => {
    const index = new Map<string, string>();
    for (const [key, { value }] of values)
      if (value.length >= 3 && !index.has(value)) index.set(value, key);
    return index;
  };
  const [inBefore, inAfter] = [where(before), where(after)];
  const afterSegments = new Set([...after.keys()].map(segmentOf));
  const add = (code: BetweenFinding['code'], place: Place, from_place: Place | null): void => {
    if (out.between.length < STAGES_LIMITS.maxBetween) {
      out.between.push({ code, from_stage: from, to_stage: to, place, from_place });
    } else out.more_between = true;
  };
  for (const [key, b] of before) {
    budget.tick();
    const a = after.get(key);
    if (a?.value === b.value) continue;
    if (!a) {
      // A segment the later stage does not have at all is another message layout: no finding.
      if (!afterSegments.has(segmentOf(key))) continue;
      const movedTo = inAfter.get(b.value);
      const target = movedTo === undefined ? undefined : after.get(movedTo);
      if (target && movedTo !== undefined && before.get(movedTo)?.value !== b.value) {
        add('value_moved', target.place, b.place);
      } else add('value_lost', b.place, null);
    } else if (b.value.startsWith(a.value)) add('value_cut_off', a.place, null);
    else {
      const cameFrom = inBefore.get(a.value);
      const source = cameFrom === undefined || cameFrom === key ? undefined : before.get(cameFrom);
      if (source) add('value_moved', a.place, source.place);
      else add('value_changed', a.place, null);
    }
  }
}

/**
 * The Safe view of the stages of one message (raw, transformed, sent, ...), and what
 * changed between each HL7 v2 stage and the next. The comparison is made on the real values
 * here, on the gateway; only the code and the places leave. Never throws.
 */
export function buildStagesView(
  stages: readonly { stage: string; text: string; hint?: MessageFormat }[],
  deps: ViewDeps,
): StagesView {
  const out: StagesView = { stages: [], between: [], more_between: false };
  let previous: { stage: string; values: RawValues } | null = null;
  for (const { stage, text, hint } of stages.slice(0, STAGES_LIMITS.maxStages)) {
    const name = STAGE_NAME.test(stage) ? stage : 'stage';
    let view: MessageView;
    const values: RawValues = new Map();
    try {
      const budget = new Budget(deps.now);
      view = build(text, deps, hint, budget, values);
      if (view.readable && view.format === 'hl7v2') {
        if (previous) compare(previous.stage, name, previous.values, values, budget, out);
        previous = { stage: name, values };
      }
    } catch {
      // A comparison that fails or runs out of time hides this stage and every finding
      // between stages: half a list would say "nothing else changed".
      view = { readable: false, format: 'unknown', reason: 'failed' };
      out.between = [];
      out.more_between = false;
      previous = null;
    }
    out.stages.push({ stage: name, view });
  }
  previous?.values.clear();
  return out;
}

// --- The strict schema of a view: what the api checks an answer of the gateway against. ---

const allMadeUp = Object.values(MADE_UP_VALUES).flat() as string[];
const kind = z.enum(VALUE_KINDS);
const ViewValueShape = z.discriminatedUnion('shown', [
  z.strictObject({ kind, shown: z.literal('made_up'), value: z.enum(allMadeUp) }),
  z.strictObject({ kind, shown: z.literal('stand_in'), value: z.string().regex(STAND_IN_PATTERN) }),
  z.strictObject({
    kind,
    shown: z.literal('as_is'),
    value: z.string().min(1).max(64),
  }),
  z.strictObject({ kind, shown: z.literal('statement'), says: z.enum(STATEMENTS) }),
  z.strictObject({
    kind,
    shown: z.literal('hidden'),
    says: z.literal('filled'),
    size: z.enum(SIZE_RANGES).optional(),
  }),
]);

/**
 * A value that is shown as it is must pass the same test the view used (`asIsAllowed`), for
 * its kind. So a gateway that is wrong, or that lies, is caught by the api: a name in a code
 * field does not pass because it is short and in capitals.
 */
export const ViewValueSchema = ViewValueShape.refine(
  (value) => value.shown !== 'as_is' || asIsAllowed(value.kind, value.value),
  { message: 'not a value that may be shown as it is' },
);

const count = z.number().int().min(0).max(100_000);
/** A segment of the standard, or the stand-in name of a Z segment. */
const segmentName = z
  .string()
  .max(8)
  .refine((name) => isShownSegment(name) || /^Z-\d{1,4}$/.test(name));
export const PlaceSchema = z.strictObject({
  segment: segmentName.nullable(),
  position: count,
  field: count,
  repetition: count,
  component: count,
});
/** A shown name (listed, so short and plain), `#n`, `@name`, `#text` or the hidden mark. */
const pathPart = z.union([
  z.literal(HIDDEN_NAME),
  z.string().regex(/^(#\d{1,6}|#text|@?[A-Za-z][A-Za-z0-9_. -]{0,47})$/),
]);
const path = z.array(pathPart).max(VIEW_LIMITS.maxDepth * 2 + 4);
export const FindingSchema = z.strictObject({
  code: z.enum(FINDING_CODES),
  fix: z.enum(FIX_CODES).nullable(),
  place: PlaceSchema.nullable(),
  path: path.nullable(),
  looks_like: z.enum(SHAPES).optional(),
});
const found = {
  findings: z.array(FindingSchema).max(VIEW_LIMITS.maxFindings),
  more_findings: z.boolean(),
};
export const MessageViewSchema = z.union([
  z.strictObject({
    readable: z.literal(false),
    format: z.enum([...MESSAGE_FORMATS, 'unknown']),
    reason: z.enum(UNREADABLE_REASONS),
  }),
  z.strictObject({
    readable: z.literal(true),
    format: z.literal('hl7v2'),
    message_type: z.string().max(7).refine(messageStructure).nullable(),
    version: z
      .string()
      .regex(/^2(\.\d){1,2}$/)
      .nullable(),
    delimiters: z.enum(['standard', 'custom']),
    segments: z
      .array(
        z.strictObject({
          name: segmentName.nullable(),
          position: count,
          fields: z.array(
            z.strictObject({
              field: count,
              repetition: count,
              component: count,
              value: ViewValueSchema,
            }),
          ),
        }),
      )
      .max(VIEW_LIMITS.maxValues),
    ...found,
  }),
  z.strictObject({
    readable: z.literal(true),
    format: z.enum(['xml', 'json', 'fhir', 'csv']),
    leaves: z.array(z.strictObject({ path, value: ViewValueSchema })).max(VIEW_LIMITS.maxValues),
    ...found,
  }),
]);

export const StagesViewSchema = z.strictObject({
  stages: z
    .array(z.strictObject({ stage: z.string().regex(STAGE_NAME), view: MessageViewSchema }))
    .max(STAGES_LIMITS.maxStages),
  between: z
    .array(
      z.strictObject({
        code: z.enum(BETWEEN_CODES),
        from_stage: z.string().regex(STAGE_NAME),
        to_stage: z.string().regex(STAGE_NAME),
        place: PlaceSchema,
        from_place: PlaceSchema.nullable(),
      }),
    )
    .max(STAGES_LIMITS.maxBetween),
  more_between: z.boolean(),
});
