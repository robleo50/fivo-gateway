/**
 * M30 L4a: what the Safe view shows for one value. This file is the approved table (Rob,
 * 2026-12-24) as code: a kind of value in, what may be shown out. A kind that is not handled
 * here is hidden. No real value is ever returned, with one exception the table names: a test
 * code, a unit or a message type, and only when the value has the strict shape of one.
 *
 * A made-up value is picked at random from a fixed pool. It never depends on the real value:
 * not on its length, its first letter, its number of words or its place among other values.
 */
import { asIsAllowed } from './message-view-lists';
import { STAND_IN_MAX_REAL_LENGTH } from './stand-ins';
import type { RandomInt, StandInKind, StandIns } from './stand-ins';

export const VALUE_KINDS = [
  'name',
  'street',
  'city',
  'county',
  'zip',
  'phone',
  'email',
  'url',
  'date',
  'age',
  'patient_number',
  'visit_number',
  'accession_number',
  'order_number',
  'account_number',
  'insurance_number',
  'policy_number',
  'claim_number',
  'doctor_number',
  'secret_id',
  'sex',
  'race',
  'language',
  'religion',
  'marital_status',
  'result',
  'text',
  'embedded',
  'code',
  'diagnosis_code',
  'unit',
  'message_code',
  'trigger_event',
  'message_type',
  'version',
  'resource_type',
  'code_system',
  'unknown',
] as const;
export type ValueKind = (typeof VALUE_KINDS)[number];

const STAND_IN_OF: Partial<Record<ValueKind, StandInKind>> = {
  patient_number: 'patient',
  visit_number: 'visit',
  accession_number: 'accession',
  order_number: 'order',
  account_number: 'account',
  insurance_number: 'insurance',
  policy_number: 'policy',
  claim_number: 'claim',
  doctor_number: 'doctor',
  code: 'code',
  diagnosis_code: 'code',
};

export const STATEMENTS = [
  'valid date',
  'date format fault',
  'valid age',
  'age format fault',
  'valid code',
  'unknown code',
  'number',
  'text',
] as const;
export type Statement = (typeof STATEMENTS)[number];

export const SIZE_RANGES = [
  '1-10',
  '11-100',
  '101-1000',
  '1001-10000',
  '10001-100000',
  'over 100000',
] as const;
export type SizeRange = (typeof SIZE_RANGES)[number];

export function sizeRange(length: number): SizeRange {
  if (length <= 10) return '1-10';
  if (length <= 100) return '11-100';
  if (length <= 1000) return '101-1000';
  if (length <= 10_000) return '1001-10000';
  if (length <= 100_000) return '10001-100000';
  return 'over 100000';
}

const numbered = (count: number, make: (n: number) => string): string[] =>
  Array.from({ length: count }, (_, i) => make(i + 1));

/** The pools of made-up values. Every entry says by itself that it is made up. */
export const MADE_UP_VALUES = {
  name: [
    'Alder',
    'Birch',
    'Cedar',
    'Elm',
    'Fir',
    'Hazel',
    'Juniper',
    'Larch',
    'Maple',
    'Oak',
    'Pine',
    'Rowan',
    'Spruce',
    'Willow',
    'Yew',
    'Aspen',
  ].map((tree) => `Sample-${tree}`),
  street: numbered(20, (n) => `${n} Sample Street`),
  city: ['Sampleton', 'Sampleville', 'Sampleford', 'Samplebury', 'Sample City', 'Samplemouth'],
  county: ['Sample County', 'Example County', 'Specimen County'],
  zip: ['00001', '00002', '00003', '00004', '00005'],
  phone: numbered(100, (n) => `555-01${String(n - 1).padStart(2, '0')}`),
  email: numbered(20, (n) => `sample${n}@made-up.invalid`),
  url: numbered(20, (n) => `https://made-up.invalid/sample${n}`),
} as const satisfies Partial<Record<ValueKind, readonly string[]>>;
type MadeUpKind = keyof typeof MADE_UP_VALUES;
const isMadeUpKind = (kind: ValueKind): kind is MadeUpKind => kind in MADE_UP_VALUES;

/** One value as an agent sees it. */
export type ViewValue =
  | { kind: ValueKind; shown: 'made_up'; value: string }
  | { kind: ValueKind; shown: 'stand_in'; value: string }
  | { kind: ValueKind; shown: 'as_is'; value: string }
  | { kind: ValueKind; shown: 'statement'; says: Statement }
  | { kind: ValueKind; shown: 'hidden'; says: 'filled'; size?: SizeRange };

export const FAULT_CODES = ['format', 'code_unknown', 'wrong_place', 'encoding'] as const;
export const SHAPES = ['date', 'phone', 'email', 'ssn', 'number'] as const;
export type Shape = (typeof SHAPES)[number];
export const VALUE_FIXES = ['reformat_date', 'fix_character_set'] as const;

/** A fault of one value: a fixed code and, when it can be proven, the kind of fix. */
export interface ValueFault {
  code: (typeof FAULT_CODES)[number];
  fix: (typeof VALUE_FIXES)[number] | null;
  looks_like?: Shape;
}

export interface Shown {
  value: ViewValue;
  faults: ValueFault[];
}

export interface ValueContext {
  random: RandomInt;
  standIns: StandIns;
  /** How a date is written in this format: HL7 v2 (`YYYYMMDD...`) or ISO 8601. */
  dates: 'hl7' | 'iso' | 'either';
}

/** No shape rule looks at more than this: a longer value has no shape. */
const SHAPE_MAX = 256;

const daysIn = (y: number, m: number): number => new Date(Date.UTC(y, m, 0)).getUTCDate();
const validYmd = (y: number, m: number, d: number): boolean =>
  y >= 1800 && y <= 2199 && m >= 1 && m <= 12 && d >= 1 && d <= daysIn(y, m);
const validClock = (h: number, m: number, s: number): boolean => h < 24 && m < 60 && s < 60;

/** HL7 v2 TS: YYYY[MM[DD[HH[MM[SS[.S+]]]]]][+/-ZZZZ]. */
export function validHl7Date(text: string): boolean {
  if (text.length < 4 || text.length > 26) return false;
  const m = /^(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\.\d{1,4})?([+-]\d{4})?$/.exec(text);
  if (!m) return false;
  // A later part needs every part before it.
  for (let i = 3; i <= 6; i++) if (m[i] !== undefined && m[i - 1] === undefined) return false;
  if (m[7] !== undefined && m[6] === undefined) return false;
  return (
    validYmd(Number(m[1]), Number(m[2] ?? 1), Number(m[3] ?? 1)) &&
    validClock(Number(m[4] ?? 0), Number(m[5] ?? 0), Number(m[6] ?? 0))
  );
}

/** ISO 8601 as FHIR and JSON write it: YYYY[-MM[-DD[Thh:mm[:ss[.s+]][Z|+hh:mm]]]]. */
export function validIsoDate(text: string): boolean {
  if (text.length < 4 || text.length > 40) return false;
  const m =
    /^(\d{4})(?:-(\d{2})(?:-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:\d{2})?)?)?)?$/.exec(
      text,
    );
  if (!m) return false;
  return (
    validYmd(Number(m[1]), Number(m[2] ?? 1), Number(m[3] ?? 1)) &&
    validClock(Number(m[4] ?? 0), Number(m[5] ?? 0), Number(m[6] ?? 0))
  );
}

function validSlashDate(text: string): boolean {
  const m = /^(\d{1,2})[/.](\d{1,2})[/.](\d{4})$/.exec(text);
  if (!m) return false;
  const [a, b, y] = [Number(m[1]), Number(m[2]), Number(m[3])];
  return validYmd(y, a, b) || validYmd(y, b, a);
}

const validDate = (text: string, dates: ValueContext['dates']): boolean =>
  (dates !== 'iso' && validHl7Date(text)) || (dates !== 'hl7' && validIsoDate(text));
const anyDate = (text: string): boolean =>
  (text.length >= 8 && validHl7Date(text)) ||
  (text.length >= 8 && validIsoDate(text)) ||
  validSlashDate(text);

/** The shape of another kind of detail a value has, for the fault "in the wrong place". */
export function shapeOf(raw: string): Shape | null {
  const text = raw.trim();
  if (text.length === 0 || text.length > SHAPE_MAX) return null;
  if (/^\d{3}-\d{2}-\d{4}$/.test(text)) return 'ssn';
  if (text.includes('@') && /^[^\s@]{1,64}@[^\s@]{1,190}$/.test(text)) return 'email';
  if (anyDate(text)) return 'date';
  if (/^[\d\s()+.x-]{7,24}$/.test(text)) {
    let digits = 0;
    for (const ch of text) if (ch >= '0' && ch <= '9') digits++;
    if (digits >= 7 && digits <= 15 && /[\s()+.-]/.test(text)) return 'phone';
  }
  if (/^\d{5,}$/.test(text)) return 'number';
  return null;
}

const set = (...codes: string[]): ReadonlySet<string> => new Set(codes);
/** Codes of HL7 v2 user tables and of FHIR, lower case. Shape rules for the open tables. */
const CODE_TABLES: Record<string, (code: string) => boolean> = {
  sex: (c) => set('f', 'm', 'o', 'u', 'a', 'n', 'x', 'male', 'female', 'other', 'unknown').has(c),
  race: (c) => /^\d{4}-\d$/.test(c) || set('a', 'b', 'c', 'h', 'i', 'n', 'o', 'p', 'w', 'u').has(c),
  marital_status: (c) =>
    set(
      ...['a', 'b', 'c', 'd', 'e', 'g', 'i', 'l', 'm', 'n', 'o', 'p', 'r', 's', 't', 'u', 'w'],
      'unk',
    ).has(c),
  language: (c) => /^[a-z]{2,3}(-[a-z]{2,4})?$/.test(c),
  religion: (c) => /^[a-z]{3}$/.test(c) || /^10\d\d$/.test(c),
};

const MOJIBAKE = /\uFFFD|\u00C3[\u0080-\u00BF\u2018-\u203A]|\u00C2[\u00A0-\u00BF]/;
/** Text that was decoded with the wrong character set. One pass, no repeats. */
export const brokenCharacters = (text: string): boolean => MOJIBAKE.test(text);

const hidden = (kind: ValueKind, raw: string, withSize: boolean): ViewValue =>
  withSize
    ? { kind, shown: 'hidden', says: 'filled', size: sizeRange(raw.length) }
    : { kind, shown: 'hidden', says: 'filled' };

/** A longer text, or one with a space, cannot be a code. */
const CODE_MAX = 20;
const NAME_LIKE: ReadonlySet<ValueKind> = new Set(['name', 'street', 'city', 'county', 'zip']);

/**
 * What may be shown of one value of one kind, and its faults. `raw` is not empty (an empty
 * value is no value: the caller leaves it out). The result never holds `raw` or a part of
 * it, except a value that `asIsAllowed` passes: an entry of a fixed list or a shape no name
 * has. `typed` says that the caller knows the type of a number (HL7 CX.5): a number of nine
 * digits without it can be a Social Security number, and the stand-in table is told so.
 */
export function showValue(
  kind: ValueKind,
  raw: string,
  context: ValueContext,
  typed = false,
): Shown {
  const text = raw.length <= SHAPE_MAX ? raw.trim() : raw;
  const faults: ValueFault[] = [];
  if (brokenCharacters(raw)) faults.push({ code: 'encoding', fix: 'fix_character_set' });
  const shape = shapeOf(text);
  const done = (value: ViewValue): Shown => ({ value, faults });

  if (isMadeUpKind(kind)) {
    const zipOk = kind === 'zip' && text.length <= 10 && /^\d{5}(-\d{4})?$/.test(text);
    const wrong =
      (NAME_LIKE.has(kind) && shape !== null && !zipOk) ||
      (kind === 'phone' && shape !== null && shape !== 'phone' && shape !== 'number') ||
      (kind === 'email' && shape !== null && shape !== 'email') ||
      (kind === 'url' && shape !== null);
    if (wrong && shape) faults.push({ code: 'wrong_place', fix: null, looks_like: shape });
    else if (kind === 'email' && shape !== 'email') faults.push({ code: 'format', fix: null });
    const pool = MADE_UP_VALUES[kind];
    return done({ kind, shown: 'made_up', value: pool[context.random(pool.length)] as string });
  }

  if (asIsAllowed(kind, text)) return done({ kind, shown: 'as_is', value: text });

  const standInKind = STAND_IN_OF[kind];
  if (standInKind) {
    // A code that is on no list gets a stand-in; text that cannot be a code stays hidden.
    if (standInKind === 'code' && (text.length > CODE_MAX || /\s/.test(text))) {
      faults.push(
        shape === null
          ? { code: 'format', fix: null }
          : { code: 'wrong_place', fix: null, looks_like: shape },
      );
      return done(hidden(kind, raw, false));
    }
    if (shape === 'ssn' || shape === 'email') {
      faults.push({ code: 'wrong_place', fix: null, looks_like: shape });
      return done(hidden('secret_id', raw, false));
    }
    if (text.length === 0 || text.length > STAND_IN_MAX_REAL_LENGTH) {
      faults.push({ code: 'format', fix: null });
      return done(hidden(kind, raw, false));
    }
    const doubt =
      standInKind !== 'code' && !typed && text.length === 9 && /^\d{9}$/.test(text)
        ? 'possible_ssn'
        : undefined;
    return done({
      kind,
      shown: 'stand_in',
      value: context.standIns.standIn(standInKind, text, doubt),
    });
  }

  switch (kind) {
    case 'date': {
      if (validDate(text, context.dates)) {
        return done({ kind, shown: 'statement', says: 'valid date' });
      }
      const other = shape === 'date';
      // Digits alone in a date field are a date that is written wrongly, not another detail.
      if (shape !== null && !other && shape !== 'number') {
        faults.push({ code: 'wrong_place', fix: null, looks_like: shape });
      } else faults.push({ code: 'format', fix: other ? 'reformat_date' : null });
      return done({ kind, shown: 'statement', says: 'date format fault' });
    }
    case 'age': {
      const ok =
        text.length <= 12 &&
        /^\d{1,3}( ?(y|m|w|d|yr|yrs|years?|months?|weeks?|days?))?$/i.test(text);
      if (!ok) faults.push({ code: 'format', fix: null });
      return done({ kind, shown: 'statement', says: ok ? 'valid age' : 'age format fault' });
    }
    case 'sex':
    case 'race':
    case 'language':
    case 'religion':
    case 'marital_status': {
      const known = text.length <= 16 && (CODE_TABLES[kind]?.(text.toLowerCase()) ?? false);
      if (!known) {
        faults.push(
          shape === null
            ? { code: 'code_unknown', fix: null }
            : { code: 'wrong_place', fix: null, looks_like: shape },
        );
      }
      return done({ kind, shown: 'statement', says: known ? 'valid code' : 'unknown code' });
    }
    case 'result': {
      const isNumber = text.length <= 32 && /^[+-]?\d{1,15}(\.\d{1,10})?$/.test(text);
      return done({ kind, shown: 'statement', says: isNumber ? 'number' : 'text' });
    }
    case 'message_code':
    case 'trigger_event':
    case 'message_type':
      faults.push({ code: 'format', fix: null });
      return done(hidden(kind, raw, false));
    case 'unit':
    case 'version':
    case 'resource_type':
    case 'code_system':
    case 'secret_id':
      return done(hidden(kind, raw, false));
    case 'text':
    case 'embedded':
      return done(hidden(kind, raw, true));
    default:
      // Not on the list: hidden.
      return done(hidden('unknown', raw, true));
  }
}

export const VIEW_LIMITS = {
  /** A longer message is hidden whole. */
  maxChars: 2_000_000,
  /** A view that takes longer is hidden whole. */
  maxMs: 2_000,
  /** More values than this in one message: hidden whole. */
  maxValues: 5_000,
  maxDepth: 64,
  /** Findings beyond this are dropped and `more_findings` says so. */
  maxFindings: 200,
} as const;

export const UNREADABLE_REASONS = [
  'empty',
  'too_large',
  'too_slow',
  'too_many_values',
  'too_deep',
  'not_readable',
  'format_not_supported',
  'failed',
] as const;
export type UnreadableReason = (typeof UNREADABLE_REASONS)[number];

/** Stops a view: the whole message is hidden, with the reason. */
export class ViewStop extends Error {
  constructor(readonly reason: UnreadableReason) {
    super(reason);
  }
}

/** Bounds the work on one message: a deadline and a count of values. */
export class Budget {
  #values = 0;
  #ticks = 0;
  readonly #deadline: number;
  constructor(
    private readonly now: () => number,
    private readonly limits: { maxMs: number; maxValues: number } = VIEW_LIMITS,
  ) {
    this.#deadline = now() + limits.maxMs;
  }
  /** Call inside every loop. Reads the clock every 64th call. */
  tick(): void {
    if ((this.#ticks++ & 63) === 0 && this.now() > this.#deadline) throw new ViewStop('too_slow');
  }
  value(): void {
    this.tick();
    if (++this.#values > this.limits.maxValues) throw new ViewStop('too_many_values');
  }
}

export const FINDING_CODES = [
  ...FAULT_CODES,
  'missing_segment',
  'repeated_segment',
  'unknown_segment',
  'broken_line',
  'missing_field',
  'shifted_fields',
  'unknown_version',
  'custom_delimiters',
  'delimiters_incomplete',
  'delimiters_damaged',
  'line_endings',
  'mllp_framing',
  'mllp_damaged',
  'control_characters',
  'column_count',
] as const;
export type FindingCode = (typeof FINDING_CODES)[number];

export const FIX_CODES = [
  ...VALUE_FIXES,
  'escape_the_escape_character',
  'use_carriage_return',
  'strip_framing',
  'join_lines',
  'remove_separator',
  'add_separator',
  'move_to_email_component',
] as const;
export type FixCode = (typeof FIX_CODES)[number];

/** A place in an HL7 v2 message. 0 means "the whole": field 0 is the segment itself. */
export interface Place {
  /** The segment's name when it has the shape of one, otherwise null. */
  segment: string | null;
  /** The segment's position in the message, from 1; 0 for a segment that is missing. */
  position: number;
  field: number;
  repetition: number;
  component: number;
}

/** One fault finding: a fixed code, the place, and the kind of fix when it is proven. */
export interface Finding {
  code: FindingCode;
  fix: FixCode | null;
  /** HL7 v2: the place. Null for a finding about the whole message and in other formats. */
  place: Place | null;
  /** XML, JSON, FHIR and CSV: the path, of shown names, `#n` and hidden-name marks. */
  path: string[] | null;
  looks_like?: Shape;
}

/** Collects findings up to the limit. */
export class Findings {
  readonly list: Finding[] = [];
  more = false;
  add(finding: Finding): void {
    if (this.list.length < VIEW_LIMITS.maxFindings) this.list.push(finding);
    else this.more = true;
  }
}
