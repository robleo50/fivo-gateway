/**
 * M30 L4a: the Safe view of an HL7 v2 message. Segments, fields, repetitions and components
 * are read with the message's own delimiters; every value goes through `showValue` with the
 * kind its place has in the catalog below. A place that is not in the catalog, a Z segment
 * and a segment this file does not know are hidden. Fault findings follow the fixed rules of
 * the L7 trial (tools/local-ai-trial/src/rules.mjs): a code, the place, the kind of fix.
 */
import { HL7_VERSIONS, MESSAGE_CODES, triggerEvent } from './message-view-lists';
import { showValue, sizeRange, ViewStop } from './message-view-values';
import type {
  Findings,
  Budget,
  Place,
  ValueContext,
  ValueKind,
  ViewValue,
} from './message-view-values';

export interface FieldView {
  field: number;
  repetition: number;
  /** 0: the field (or the repetition) as a whole. */
  component: number;
  value: ViewValue;
}
export interface SegmentView {
  /**
   * A segment of the standard by its name; a Z segment by a stand-in name (`Z-1`, `Z-2`, in
   * the order they first appear); null for a line that is no segment.
   */
  name: string | null;
  position: number;
  fields: FieldView[];
}
export interface Hl7Body {
  /** Message code and trigger event, `ORU^R01`: a listed code, and an event by its shape. */
  message_type: string | null;
  /** The version of MSH-12 when it is a known one. */
  version: string | null;
  delimiters: 'standard' | 'custom';
  segments: SegmentView[];
}

interface Rule {
  whole?: ValueKind;
  comps?: readonly ValueKind[];
  /** CX: component 5 names the type of the number. */
  cx?: boolean;
}

const N = 'name';
const U = 'unknown';
const TYPES: Record<string, readonly ValueKind[]> = {
  XPN: [N, N, N, N, N, N],
  XCN: ['doctor_number', N, N, N, N, N, N],
  XON: [N],
  XAD: ['street', 'street', 'city', U, 'zip', U, U, U, 'county'],
  XTN: ['phone', U, U, 'email', 'phone', 'phone', 'phone', 'phone', U, U, U, 'phone'],
  CE: ['code', 'text', 'code', 'code', 'text', 'code'],
  CU: ['unit', 'text', 'code'],
  TS: ['date'],
  CED: ['diagnosis_code', 'text', 'code', 'diagnosis_code', 'text', 'code'],
  MT: ['message_code', 'trigger_event', 'message_type'],
};

/** Segment, field number, rule. `=kind` is the whole field; `CX:` and `EI:` are numbers. */
const CATALOG_TEXT: Record<string, Record<number, string>> = {
  MSH: { 7: 'TS', 9: 'MT' },
  EVN: { 2: 'TS', 5: 'XCN', 6: 'TS' },
  PID: {
    ...{ 2: 'CX:patient', 3: 'CX:patient', 4: 'CX:patient', 5: 'XPN', 6: 'XPN', 7: 'TS' },
    ...{ 8: 'C:sex', 9: 'XPN', 10: 'C:race', 11: 'XAD', 12: '=county', 13: 'XTN', 14: 'XTN' },
    ...{ 15: 'C:language', 16: 'C:marital_status', 17: 'C:religion', 18: 'CX:account' },
    ...{ 19: '=secret_id', 20: '=secret_id', 21: 'CX:patient', 29: 'TS', 33: 'TS' },
  },
  PD1: { 4: 'XCN' },
  NK1: {
    ...{ 2: 'XPN', 4: 'XAD', 5: 'XTN', 6: 'XTN', 13: 'XON', 15: 'C:sex', 16: 'TS' },
    ...{ 30: 'XPN', 31: 'XTN', 32: 'XAD', 37: '=secret_id' },
  },
  PV1: {
    ...{ 5: 'CX:visit', 7: 'XCN', 8: 'XCN', 9: 'XCN', 17: 'XCN', 19: 'CX:visit' },
    ...{ 44: 'TS', 45: 'TS', 50: 'CX:visit', 52: 'XCN' },
  },
  PV2: { 8: 'TS', 9: 'TS' },
  GT1: {
    ...{ 2: 'CX:account', 3: 'XPN', 4: 'XPN', 5: 'XAD', 6: 'XTN', 7: 'XTN', 8: 'TS' },
    ...{ 9: 'C:sex', 12: '=secret_id', 16: 'XON', 17: 'XAD', 18: 'XTN' },
  },
  IN1: {
    ...{ 2: 'CX:insurance', 3: 'CX:insurance', 4: 'XON', 5: 'XAD', 6: 'XPN', 7: 'XTN' },
    ...{ 8: 'CX:insurance', 9: 'XON', 10: 'CX:insurance', 11: 'XON', 12: 'TS', 13: 'TS' },
    ...{ 16: 'XPN', 18: 'TS', 19: 'XAD', 36: 'CX:policy', 43: 'C:sex', 44: 'XAD' },
    ...{ 49: 'CX:insurance' },
  },
  IN2: { 2: '=secret_id' },
  ORC: {
    ...{ 2: 'EI:order', 3: 'EI:accession', 4: 'EI:order', 9: 'TS', 10: 'XCN', 11: 'XCN' },
    ...{ 12: 'XCN', 15: 'TS' },
  },
  OBR: {
    ...{ 2: 'EI:order', 3: 'EI:accession', 4: 'CE', 6: 'TS', 7: 'TS', 8: 'TS', 10: 'XCN' },
    ...{ 14: 'TS', 16: 'XCN', 22: 'TS', 28: 'XCN' },
  },
  OBX: { 3: 'CE', 5: '=result', 6: 'CU', 14: 'TS', 16: 'XCN', 18: '=secret_id', 19: 'TS' },
  NTE: { 3: '=text' },
  SPM: { 2: 'EI:accession', 17: 'TS', 18: 'TS' },
  DG1: { 3: 'CED', 5: 'TS', 16: 'XCN' },
  MRG: { 1: 'CX:patient', 3: 'CX:account', 5: 'CX:visit', 7: 'XPN' },
  FT1: { 4: 'TS', 20: 'XCN', 21: 'XCN' },
  TXA: { 4: 'TS', 6: 'TS', 7: 'TS', 9: 'XCN' },
};

function compile(text: string): Rule {
  if (text.startsWith('=')) return { whole: text.slice(1) as ValueKind };
  const [type, of] = text.split(':') as [string, string | undefined];
  if (type === 'CX') return { comps: [`${of}_number` as ValueKind], cx: true };
  if (type === 'EI') return { comps: [`${of}_number` as ValueKind] };
  if (type === 'C') return { comps: [of as ValueKind, 'text'] };
  return { comps: TYPES[type] ?? [] };
}
const CATALOG = new Map<string, Map<number, Rule>>(
  Object.entries(CATALOG_TEXT).map(([segment, fields]) => [
    segment,
    new Map(Object.entries(fields).map(([n, text]) => [Number(n), compile(text)])),
  ]),
);

/**
 * The kind of the leaf at a place of the catalog. Both readers ask this, the pipe form and
 * HL7 v2 written as XML, so one rule decides. `idType` is component 5 of a CX number: a
 * Social Security, licence or passport number is hidden and never gets a stand-in.
 */
export function hl7KindOf(
  segment: string,
  field: number,
  component: number,
  idType = '',
): ValueKind {
  const rule = CATALOG.get(segment)?.get(field);
  if (!rule) return 'unknown';
  if (rule.whole) return rule.whole;
  const at = Math.max(component, 1) - 1;
  const kind = rule.comps?.[at] ?? 'unknown';
  if (!rule.cx || at !== 0) return kind;
  const type = idType.trim().toUpperCase();
  if (SECRET_ID_TYPES.has(type) || /^NN[A-Z]{3}$/.test(type)) return 'secret_id';
  return ID_TYPE_KIND[type] ?? kind;
}
/** True when the field is a CX number, whose component 5 names its type. */
export const hl7HasIdType = (segment: string, field: number): boolean =>
  CATALOG.get(segment)?.get(field)?.cx === true;

/** Segments of the standard this file knows by name. Their unlisted fields are hidden. */
const KNOWN_SEGMENTS = new Set([
  ...CATALOG.keys(),
  ...['MSA', 'ERR', 'QRD', 'QRF', 'QPD', 'RCP', 'RXA', 'RXE', 'RXO', 'RXR', 'RXD', 'RXG'],
  ...['TQ1', 'TQ2', 'SCH', 'AIG', 'AIL', 'AIP', 'AIS', 'RGS', 'ROL', 'PR1', 'ACC', 'DB1'],
  ...['UB1', 'UB2', 'AL1', 'IN3', 'FHS', 'BHS', 'FTS', 'BTS', 'SFT', 'UAC', 'CTI', 'CTD'],
  ...['BLG', 'DSC', 'SAC', 'OBS', 'PRT', 'ARV', 'IAM', 'GOL', 'PRB', 'DRG', 'PDA', 'ADD'],
]);
/** A segment name that is shown as it is: a segment of the standard, nothing else. */
export const isShownSegment = (name: string): boolean => KNOWN_SEGMENTS.has(name);
const REQUIRED_FIELDS = new Set(['MSH-9', 'MSH-10', 'MSH-12', 'PID-3', 'PID-5', 'OBR-4', 'OBX-3']);
const REQUIRED_SEGMENTS: Record<string, readonly string[]> = {
  ADT: ['EVN', 'PID'],
  ORU: ['PID', 'OBR'],
  ORM: ['PID', 'ORC'],
  OML: ['PID', 'ORC'],
  SIU: ['SCH', 'PID'],
  MDM: ['EVN', 'PID', 'TXA'],
  DFT: ['PID', 'FT1'],
  VXU: ['PID'],
};
const ONCE_PER_MESSAGE = new Set(['MSH', 'EVN', 'PID', 'PV1', 'MSA']);
const SECRET_ID_TYPES = new Set(['SS', 'SSN', 'DL', 'PPN', 'PPT', 'NI', 'TAX', 'ITIN', 'SB']);
const ID_TYPE_KIND: Record<string, ValueKind> = {
  MR: 'patient_number',
  PI: 'patient_number',
  PT: 'patient_number',
  VN: 'visit_number',
  AN: 'account_number',
};

const SEGMENT_NAME = /^[A-Z][A-Z0-9]{2}$/;
const ESCAPE_BODY =
  /^(?:[FSTREHN]|X[0-9A-Fa-f]{2,20}|[ZCM][0-9A-Za-z]{0,20}|\.[a-z]{2}[ +\-0-9]{0,6})$/;

/** True when every escape character of a field opens a known escape sequence. One pass. */
function escapesAreValid(raw: string, escape: string): boolean {
  let at = raw.indexOf(escape);
  while (at !== -1) {
    const end = raw.indexOf(escape, at + 1);
    if (end === -1 || end - at > 24 || !ESCAPE_BODY.test(raw.slice(at + 1, end))) return false;
    at = raw.indexOf(escape, end + 1);
  }
  return true;
}

const isDelimiter = (ch: string | undefined): ch is string =>
  ch !== undefined && ch.length === 1 && ch > ' ' && ch < '\u007f' && !/[A-Za-z0-9]/.test(ch);

interface Delimiters {
  field: string;
  component: string;
  repetition: string;
  escape: string;
  standard: boolean;
  fault: 'delimiters_incomplete' | 'delimiters_damaged' | null;
}

function readDelimiters(header: string): Delimiters {
  const field = header[3];
  if (!isDelimiter(field)) throw new ViewStop('not_readable');
  const end = header.indexOf(field, 4);
  const encoding = header.slice(4, end === -1 ? Math.min(header.length, 12) : Math.min(end, 12));
  const chars: string[] = [];
  for (const ch of encoding.slice(0, 4)) {
    if (!isDelimiter(ch) || ch === field || chars.includes(ch)) break;
    chars.push(ch);
  }
  if (chars.length === 0) throw new ViewStop('not_readable');
  const length = end === -1 ? chars.length : end - 4;
  // A character that is missing can never match: the code point 0 is not in a message.
  const [component, repetition = '\u0000', escape = '\u0000'] = chars;
  return {
    field,
    component: component as string,
    repetition,
    escape,
    standard: field === '|' && encoding.startsWith('^~\\&'),
    fault: length < 4 ? 'delimiters_incomplete' : length > 5 ? 'delimiters_damaged' : null,
  };
}

const PROBE: ValueContext = { random: () => 0, standIns: { standIn: () => '' }, dates: 'hl7' };

/** True when a field breaks a rule of its place: the test the shift finding is built on. */
function fieldProblem(segment: string, n: number, raw: string, d: Delimiters): boolean {
  if (raw === '') return REQUIRED_FIELDS.has(`${segment}-${n}`);
  if (raw.length > 256) return false;
  const rule = CATALOG.get(segment)?.get(n);
  if (!rule) return false;
  const bad = (kind: ValueKind, text: string): boolean =>
    showValue(kind, text, PROBE).faults.some((fault) => fault.code !== 'encoding');
  if (rule.whole) return bad(rule.whole, raw);
  const first = raw.split(d.repetition)[0] ?? '';
  return first.split(d.component).some((part, i) => part !== '' && bad(rule.comps?.[i] ?? U, part));
}

function problems(segment: string, f: readonly string[], from: number, d: Delimiters): number {
  let count = 0;
  for (let n = from; n < f.length; n++) if (fieldProblem(segment, n, f[n] ?? '', d)) count++;
  return count;
}

/**
 * Fields shifted: one separator too many or too few repairs every field after it (the L7
 * rule). Returns the field and the kind of fix, or null.
 */
function findShift(
  segment: string,
  f: readonly string[],
  d: Delimiters,
  budget: Budget,
): { field: number; fix: 'remove_separator' | 'add_separator' } | null {
  if (f.length > 60) return null;
  // A repair must leave the whole segment without a problem. An empty field left of the
  // real shift can look like one too, so the last place that repairs everything is taken.
  let found: { field: number; fix: 'remove_separator' | 'add_separator' } | null = null;
  for (let p = 1; p < f.length; p++) {
    budget.tick();
    if (problems(segment, f, p, d) < 2) break;
    const clean = (candidate: string[]): boolean => problems(segment, candidate, 1, d) === 0;
    const at = f[p] ?? '';
    if (at === '') {
      if (clean([...f.slice(0, p), ...f.slice(p + 1)]))
        found = { field: p, fix: 'remove_separator' };
    } else if (at.length <= 64) {
      for (let i = 1; i < at.length; i++) {
        if (clean([...f.slice(0, p), at.slice(0, i), at.slice(i), ...f.slice(p + 1)])) {
          found = { field: p, fix: 'add_separator' };
          break;
        }
      }
    }
  }
  return found;
}

/** What `hl7View` keeps of the real values, for the comparison of two stages. Never returned. */
export type RawValues = Map<string, { value: string; place: Place }>;

export function hl7View(
  input: string,
  context: ValueContext,
  budget: Budget,
  findings: Findings,
  rawValues?: RawValues,
): Hl7Body {
  let text = input;
  const whole = (code: Parameters<Findings['add']>[0]['code'], at: Place | null = null): void =>
    findings.add({ code, fix: null, place: at, path: null });

  // MLLP framing that was stored with the message: a start block, an end block.
  const start = text.startsWith('\u000b');
  const end = text.endsWith('\u001c\r') ? 2 : text.endsWith('\u001c') ? 1 : 0;
  if (start || end > 0) {
    text = text.slice(start ? 1 : 0, text.length - end);
    if (start && end > 0)
      findings.add({ code: 'mllp_framing', fix: 'strip_framing', place: null, path: null });
    else whole('mllp_damaged');
  }
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(text)) whole('control_characters');
  if (text.includes('\n')) {
    findings.add({ code: 'line_endings', fix: 'use_carriage_return', place: null, path: null });
  }

  const lines = text.split(/\r\n|\r|\n/);
  const firstLine = lines.find((line) => line !== '') ?? '';
  const headed = /^(MSH|FHS|BHS)/.test(firstLine);
  const d: Delimiters = headed
    ? readDelimiters(firstLine)
    : { field: '|', component: '^', repetition: '~', escape: '\\', standard: true, fault: null };
  if (!headed) {
    if (!SEGMENT_NAME.test(firstLine.slice(0, 3)) || firstLine[3] !== '|') {
      throw new ViewStop('not_readable');
    }
    whole('missing_segment', {
      segment: 'MSH',
      position: 0,
      field: 0,
      repetition: 0,
      component: 0,
    });
  }
  if (d.fault) whole(d.fault);
  else if (!d.standard) whole('custom_delimiters');

  const segments: SegmentView[] = [];
  let messageType: string | null = null;
  let version: string | null = null;
  let position = 0;
  let shiftTries = 0;
  let batch = false;
  let seen = new Set<string>();
  let required: readonly string[] = [];
  const occurrences = new Map<string, number>();
  const zNames = new Map<string, string>();
  const closeMessage = (): void => {
    for (const name of required) {
      if (!seen.has(name)) {
        whole('missing_segment', {
          segment: name,
          position: 0,
          field: 0,
          repetition: 0,
          component: 0,
        });
      }
    }
  };

  for (const line of lines) {
    budget.tick();
    if (line === '') continue;
    position++;
    const name = line.slice(0, 3);
    const fields: FieldView[] = [];
    const known = KNOWN_SEGMENTS.has(name);
    // A segment of the standard is shown by its name. A Z segment's name is a customer's own
    // three letters and can be a word or a name (ZOE): it gets a stand-in name, Z-1, Z-2, in
    // the order of first appearance. Anything else can be a word of a broken line: hidden.
    let shownName: string | null = known ? name : null;
    if (!known && SEGMENT_NAME.test(name) && name.startsWith('Z')) {
      shownName = zNames.get(name) ?? `Z-${zNames.size + 1}`;
      zNames.set(name, shownName);
    }
    const place = (field: number, repetition: number, component: number): Place => ({
      segment: shownName,
      position,
      field,
      repetition,
      component,
    });
    if (!SEGMENT_NAME.test(name) || (line.length > 3 && line[3] !== d.field)) {
      // Not a segment: a line that a stray line ending cut off the one before, or damage.
      budget.value();
      const value: ViewValue = {
        kind: U,
        shown: 'hidden',
        says: 'filled',
        size: sizeRange(line.length),
      };
      segments.push({
        name: null,
        position,
        fields: [{ field: 0, repetition: 1, component: 0, value }],
      });
      findings.add({
        code: 'broken_line',
        fix: 'join_lines',
        place: { segment: null, position, field: 0, repetition: 0, component: 0 },
        path: null,
      });
      continue;
    }

    const parts = line.split(d.field);
    const isHeader = name === 'MSH' || name === 'FHS' || name === 'BHS';
    // In a header segment field 1 is the separator itself, so the parts move up by one.
    const f = isHeader ? [name, d.field, ...parts.slice(1)] : parts;
    if (name === 'FHS' || name === 'BHS') batch = true;
    if (name === 'MSH') {
      if (seen.has('MSH') && !batch) whole('repeated_segment', place(0, 0, 0));
      closeMessage();
      seen = new Set();
      const type = (f[9] ?? '').split(d.component);
      const [code = '', event = ''] = type;
      // The message's type on top of the view: a listed code, and an event by its shape.
      if (MESSAGE_CODES.has(code)) messageType ??= triggerEvent(event) ? `${code}^${event}` : code;
      required = REQUIRED_SEGMENTS[code] ?? [];
      const stated = (f[12] ?? '').split(d.component)[0] ?? '';
      if (HL7_VERSIONS.includes(stated)) version ??= stated;
      else if (stated !== '') whole('unknown_version', place(12, 1, 1));
    } else if (seen.has(name) && ONCE_PER_MESSAGE.has(name)) {
      whole('repeated_segment', place(0, 0, 0));
    }
    seen.add(name);
    const occurrence = (occurrences.get(name) ?? 0) + 1;
    occurrences.set(name, occurrence);

    const rules = CATALOG.get(name);
    if (!known && !name.startsWith('Z')) whole('unknown_segment', place(0, 0, 0));

    let shiftedFrom = Infinity;
    if (rules && !isHeader && shiftTries < 50) {
      shiftTries++;
      const shift = findShift(name, f, d, budget);
      if (shift) {
        shiftedFrom = shift.field;
        findings.add({
          code: 'shifted_fields',
          fix: shift.fix,
          place: place(shift.field, 0, 0),
          path: null,
        });
      }
    }

    const emit = (kind: ValueKind, raw: string, at: Place, typed = false): void => {
      budget.value();
      const shifted = at.field >= shiftedFrom;
      const shown = showValue(kind, raw, context, typed);
      fields.push({
        field: at.field,
        repetition: at.repetition,
        component: at.component,
        value: shown.value,
      });
      for (const fault of shown.faults) {
        if (shifted && fault.code !== 'encoding') continue;
        const toEmail = kind === 'phone' && fault.looks_like === 'email';
        findings.add({
          code: fault.code,
          fix: toEmail ? 'move_to_email_component' : fault.fix,
          place: at,
          path: null,
          ...(fault.looks_like ? { looks_like: fault.looks_like } : {}),
        });
      }
      if (rawValues && !isHeader && rules && rawValues.size < 20_000) {
        const key = `${name}#${occurrence}-${at.field}[${at.repetition}].${at.component}`;
        rawValues.set(key, { value: raw, place: at });
      }
    };

    for (let n = 1; n < f.length; n++) {
      budget.tick();
      const raw = f[n] ?? '';
      if (isHeader && n <= 2) continue;
      if (raw === '') {
        if (n < shiftedFrom && REQUIRED_FIELDS.has(`${name}-${n}`)) {
          findings.add({ code: 'missing_field', fix: null, place: place(n, 0, 0), path: null });
        }
        continue;
      }
      if (!escapesAreValid(raw, d.escape)) {
        findings.add({
          code: 'encoding',
          fix: 'escape_the_escape_character',
          place: place(n, 0, 0),
          path: null,
        });
      }
      const rule = rules?.get(n);
      if (name === 'MSH' && n === 12) {
        // The version is shown only when it is one of the list.
        const stated = raw.split(d.component)[0] ?? '';
        budget.value();
        const value: ViewValue = HL7_VERSIONS.includes(stated)
          ? { kind: 'version', shown: 'as_is', value: stated }
          : { kind: U, shown: 'hidden', says: 'filled' };
        fields.push({ field: n, repetition: 1, component: 1, value });
        continue;
      }
      if (!rule) {
        emit(U, raw, place(n, 1, 0));
        continue;
      }
      if (rule.whole) {
        emit(rule.whole, raw, place(n, 1, 0));
        continue;
      }
      const repetitions = raw.split(d.repetition);
      for (let r = 0; r < repetitions.length; r++) {
        const comps = (repetitions[r] ?? '').split(d.component);
        const idType = rule.cx ? (comps[4] ?? '') : '';
        for (let c = 0; c < comps.length; c++) {
          const part = comps[c] ?? '';
          if (part === '') continue;
          emit(hl7KindOf(name, n, c + 1, idType), part, place(n, r + 1, c + 1), idType !== '');
        }
      }
    }
    for (const required of REQUIRED_FIELDS) {
      const [segment, n] = required.split('-') as [string, string];
      if (segment === name && Number(n) >= f.length && Number(n) < shiftedFrom) {
        findings.add({
          code: 'missing_field',
          fix: null,
          place: place(Number(n), 0, 0),
          path: null,
        });
      }
    }
    segments.push({ name: shownName, position, fields });
  }
  closeMessage();
  if (segments.length === 0) throw new ViewStop('empty');
  return {
    message_type: messageType,
    version,
    delimiters: d.standard ? 'standard' : 'custom',
    segments,
  };
}
