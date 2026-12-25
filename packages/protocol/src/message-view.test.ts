import { describe, expect, it } from 'vitest';
import {
  MADE_UP_VALUES,
  MessageViewSchema,
  StagesViewSchema,
  VIEW_LIMITS,
  buildMessageView,
  buildStagesView,
  asIsAllowed,
  makeStandIn,
  standInKindOf,
  unitText,
} from './index';
import type { Finding, MessageView, RandomInt, StandInKind, StandIns, ViewDeps } from './index';
import { PLANTS, leaksIn, needles, plantForms } from './safe-view-plants';

// M30 L4a (openspec/changes/m30-safe-view): the Safe view of one message. Every patient,
// number and address here is made up: invented words, reserved numbers (555-01xx,
// example.invalid). Every "no value shows" check has a positive control beside it: the same
// search finds the values in the message text itself.

/** A random source that gives the same row of numbers for the same seed. */
function seeded(seed = 7): RandomInt {
  let state = seed;
  return (below) => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return Math.floor((state / 2 ** 32) * below);
  };
}

/** A stand-in table in memory, as the gateway's: random, collision-checked. */
class MemoryStandIns implements StandIns {
  readonly byReal = new Map<string, string>();
  readonly used = new Set<string>();
  constructor(private readonly random: RandomInt) {}
  readonly doubts = new Map<string, string>();
  standIn(kind: StandInKind, real: string, doubt?: string): string {
    if (doubt) this.doubts.set(real, doubt);
    const key = `${kind}\u0000${real}`;
    let made = this.byReal.get(key);
    if (made === undefined) {
      do made = makeStandIn(kind, this.random);
      while (this.used.has(made));
      this.used.add(made);
      this.byReal.set(key, made);
    }
    return made;
  }
}

function deps(seed = 7): ViewDeps & { standIns: MemoryStandIns } {
  const random = seeded(seed);
  return { now: Date.now, random, standIns: new MemoryStandIns(random) };
}

type Segment = [string, Record<number, string>];
const line = ([name, fields]: Segment): string => {
  const last = Math.max(...Object.keys(fields).map(Number));
  const start = name === 'MSH' ? 2 : 1;
  const parts = Array.from({ length: last - start + 1 }, (_, i) => fields[i + start] ?? '');
  return [name, ...parts].join('|');
};
const hl7 = (segments: Segment[]): string => segments.map(line).join('\r');
const clone = (segments: Segment[]): Segment[] => segments.map(([n, f]) => [n, { ...f }]);
const DOCTOR = 'DOC4471^HALVERSTROM^IRENKA';
const HOME = '4417 Marrowgate Crescent^^Velmstead^OH^44999';

/** A made-up result message with every detail of the approved table. */
const BASE: Segment[] = [
  [
    'MSH',
    {
      2: '^~\\&',
      3: 'LABAPP',
      4: 'VELMSTEAD',
      5: 'EHRAPP',
      6: 'VELMSTEAD',
      7: '20261103101500',
      9: 'ORU^R01',
      10: 'MSG88401',
      11: 'P',
      12: '2.5.1',
    },
  ],
  ['EVN', { 1: 'R01', 2: '20261103101500' }],
  [
    'PID',
    {
      1: '1',
      2: 'MRN8840127',
      3: 'MRN8840127^^^VELM^MR~078-05-1120^^^SSA^SS',
      5: 'ZIMBLETON^QUORVATH^T',
      6: 'TREVANWICK^ODALYS',
      7: '19470329',
      8: 'F',
      9: 'ZIMB^QUORVY',
      10: '2106-3',
      11: `${HOME}^US^^^Harrowmere`,
      12: 'Harrowmere',
      13: '(555)010-4477~^NET^Internet^quorvath.zimbleton@example.invalid',
      14: '(555)010-4478',
      15: 'eng',
      16: 'M',
      17: 'CHR',
      18: 'AC99102837',
      19: '078-05-1120',
      20: 'DL-K7729104',
      29: '20261104',
    },
  ],
  ['NK1', { 1: '1', 2: 'ZIMBLETON^ODALYS', 3: 'SPO', 4: HOME, 5: '(555)010-4479' }],
  [
    'PV1',
    {
      1: '1',
      2: 'I',
      3: 'W4^401^1',
      7: DOCTOR,
      19: 'V55019283',
      44: '20261101083000',
      45: '20261103090000',
    },
  ],
  [
    'GT1',
    {
      1: '1',
      2: 'AC99102837',
      3: 'ZIMBLETON^QUORVATH',
      5: HOME,
      6: '(555)010-4477',
      8: '19470329',
      9: 'F',
      12: '078-05-1120',
      16: 'BRAXTONWICK FOUNDRY',
    },
  ],
  [
    'IN1',
    {
      1: '1',
      2: 'PLAN77',
      3: 'INS-POL-661204',
      4: 'NORTHVELM MUTUAL',
      8: 'GRP5512',
      16: 'ZIMBLETON^QUORVATH',
      36: 'POL-99177203',
    },
  ],
  ['ORC', { 1: 'RE', 2: 'ORD4490217', 3: 'ACC-7712904' }],
  [
    'OBR',
    {
      1: '1',
      2: 'ORD4490217',
      3: 'ACC-7712904',
      4: '2345-7^Glucose^LN',
      7: '20261103074500',
      16: DOCTOR,
    },
  ],
  [
    'OBX',
    {
      1: '1',
      2: 'NM',
      3: '2345-7^Glucose^LN',
      5: '7341.5',
      6: 'mg/dL',
      7: '70-99',
      8: 'H',
      11: 'F',
      14: '20261103081000',
      18: 'UDI-00844588003288',
    },
  ],
  [
    'OBX',
    {
      1: '2',
      2: 'TX',
      3: 'NOTE^Clinical note^L',
      5: 'Patient Quorvath Zimbleton called from (555) 010-4477 about claim CLM20261177',
    },
  ],
  [
    'OBX',
    {
      1: '3',
      2: 'ED',
      3: 'PDF^Report^L',
      5: '^application^pdf^Base64^JVBERi0xLjQKJcfsj6IKNSAwIG9iago8PC9MZW5ndGg',
    },
  ],
  [
    'NTE',
    {
      1: '1',
      3: 'Seen at 4417 Marrowgate Crescent; passport PX4491027; vehicle 1FVZZ99X8MN004417; age 93 years',
    },
  ],
  [
    'ZPI',
    {
      1: '1',
      2: 'MRN8840127',
      3: 'Zimbleton',
      4: 'https://social.example.invalid/u/quorvathz',
      5: 'scan_zimbleton_4417_marrowgate.pdf',
    },
  ],
];

/** The pieces of the made-up patient that no view may hold, in lower case. */
const NEEDLES = [
  ...['zimbleton', 'quorvath', 'quorvy', 'zimb', 'trevanwick', 'odalys', 'marrowgate', '4417'],
  ...['velmstead', 'velm', '44999', 'harrowmere', '010-44', '@example', 'quorvathz'],
  ...['social.example', '19470329', '1947', '20261103', '20261101', '20261104', '8840127'],
  ...['55019283', '7712904', '4490217', '99102837', '661204', '99177203', 'grp5512', 'plan77'],
  ...['20261177', '078-05-1120', 'k7729104', 'px4491027', '00844588003288'],
  ...['1fvzz99x8mn004417', 'jvberi0x', 'halverstrom', 'irenka', 'doc4471', 'braxtonwick'],
  ...['northvelm', 'labapp', 'ehrapp', 'msg88401', '7341', '70-99', 'glucose', 'clinical'],
];
// The pieces of the L1 plants. A piece of two digits (an age) is left out: a view holds
// field numbers and positions, and an age never shows as anything but "valid age".
const L1_NEEDLES = needles().filter((needle) => needle.length >= 4);
const found = (value: unknown): string[] => {
  const hay = JSON.stringify(value).toLowerCase();
  return [...NEEDLES.filter((needle) => hay.includes(needle)), ...leaksIn(hay, L1_NEEDLES)];
};

const codes = (view: MessageView | Finding[]): string[] =>
  (Array.isArray(view) ? view : view.readable ? view.findings : []).map((f) => f.code);
const show = (title: string, value: unknown): void => {
  // eslint-disable-next-line no-console
  console.log(`\n--- ${title} ---\n${typeof value === 'string' ? value : JSON.stringify(value)}`);
};

const PATIENT_JSON = {
  patient: {
    firstName: 'Quorvath',
    last_name: 'Zimbleton',
    mothersMaidenName: 'Trevanwick',
    dob: '1947-03-29',
    age: '93 years',
    sex: 'F',
    mrn: 'MRN8840127',
    ssn: '078-05-1120',
    passportNumber: 'PX4491027',
    address: {
      street: '4417 Marrowgate Crescent',
      city: 'Velmstead',
      county: 'Harrowmere',
      zip: '44999',
    },
    phone: '(555) 010-4477',
    email: 'quorvath.zimbleton@example.invalid',
    website: 'https://social.example.invalid/u/quorvathz',
    Zimbleton: 'a key that holds a name',
    favouriteColour: 'Marrowgate blue',
    _name: 'Zimbleton',
    'name<b>': 'Quorvath',
  },
  visit: { visitNumber: 'V55019283', admitDate: '2026-11-01', dischargeDate: '11/03/2026' },
  orders: [
    {
      orderNumber: 'ORD4490217',
      accessionNumber: 'ACC-7712904',
      testCode: '2345-7',
      result: '7341.5',
      units: 'mg/dL',
      note: 'Patient Quorvath Zimbleton called from (555) 010-4477',
      pdf: 'JVBERi0xLjQKJcfsj6IKNSAwIG9iago8PC9MZW5ndGg',
    },
  ],
  insurance: {
    memberId: 'INS-POL-661204',
    policyNumber: 'POL-99177203',
    claimNumber: 'CLM20261177',
  },
};
const PATIENT_FHIR = {
  resourceType: 'Patient',
  id: 'pat-8840127',
  identifier: [
    { system: 'urn:velmstead:mrn', value: 'MRN8840127' },
    { system: 'http://hl7.org/fhir/sid/us-ssn', value: '078-05-1120' },
  ],
  name: [
    {
      use: 'official',
      family: 'Zimbleton',
      given: ['Quorvath', 'T'],
      text: 'Quorvath T Zimbleton',
    },
  ],
  telecom: [
    { system: 'phone', value: '(555) 010-4477' },
    { system: 'email', value: 'quorvath.zimbleton@example.invalid' },
    { value: '(555) 010-4478' },
  ],
  gender: 'female',
  quorvathNickname: 'Quorvy',
  birthDate: '1947-03-29',
  address: [
    {
      line: ['4417 Marrowgate Crescent'],
      city: 'Velmstead',
      district: 'Harrowmere',
      state: 'OH',
      postalCode: '44999',
    },
  ],
  maritalStatus: {
    coding: [
      {
        system: 'http://terminology.hl7.org/CodeSystem/v3-MaritalStatus',
        code: 'M',
        display: 'Married',
      },
    ],
  },
  contained: [
    {
      resourceType: 'Observation',
      code: { coding: [{ system: 'http://loinc.org', code: '2345-7', display: 'Glucose' }] },
      valueQuantity: {
        value: 7341.5,
        unit: 'mg/dL',
        system: 'http://unitsofmeasure.org',
        code: 'mg/dL',
      },
      effectiveDateTime: '2026-11-03T08:10:00Z',
      note: [{ text: 'Seen at 4417 Marrowgate Crescent' }],
    },
  ],
};
const PATIENT_XML = `<?xml version="1.0"?>
<!-- Quorvath Zimbleton -->
<patient xmlns="urn:velmstead" id="pat-8840127">
  <name><given>Quorvath</given><family>Zimbleton</family></name>
  <birthTime value="19470329"/><sex>F</sex><mrn>MRN8840127</mrn><ssn>078-05-1120</ssn>
  <addr><streetAddressLine>4417 Marrowgate Crescent</streetAddressLine><city>Velmstead</city><postalCode>44999</postalCode></addr>
  <phone>(555) 010-4477</phone><Zimbleton>hidden name</Zimbleton>
  <note><![CDATA[Quorvath called about claim CLM20261177 <urgent>]]></note>
  <PID><PID.3><PID.3.1>MRN8840127</PID.3.1></PID.3><PID.5><PID.5.1>ZIMBLETON</PID.5.1></PID.5><PID.7>1947-03-29</PID.7></PID>
  <order accession="ACC-7712904"><testCode>2345-7</testCode><result>7341.5</result><units>mg/dL</units></order>
</patient>`;
const PATIENT_CSV = [
  'MRN,Last Name,first_name,DOB,Sex,Phone,Zimbleton,Accession Number,Test Code,Result,Units,Notes',
  'MRN8840127,Zimbleton,Quorvath,1947-03-29,F,(555) 010-4477,x,ACC-7712904,2345-7,7341.5,mg/dL,"Seen at 4417 Marrowgate Crescent, Velmstead"',
  'MRN8840127,Zimbleton,Quorvath,03/29/1947,Q,(555) 010-4478,y,ACC-7712904,GLU,high,mg/dL,',
].join('\r\n');

describe('Safe view of an HL7 v2 message', () => {
  it('shows structure, made-up values, stand-ins and statements, and no real value', () => {
    const text = hl7(BASE);
    const view = buildMessageView(text, deps());
    expect(MessageViewSchema.safeParse(view).success).toBe(true);
    if (!view.readable || view.format !== 'hl7v2') throw new Error('not read');
    expect(found(view)).toEqual([]);
    // Positive control: the same search finds every piece in the message itself.
    expect(NEEDLES.filter((needle) => !text.toLowerCase().includes(needle))).toEqual([]);
    expect(view.findings).toEqual([]);
    expect(view.message_type).toBe('ORU^R01');
    expect(view.version).toBe('2.5.1');

    const at = (segment: string, field: number, repetition = 1, component = 1) =>
      view.segments
        .find((s) => s.name === segment)
        ?.fields.find(
          (f) => f.field === field && f.repetition === repetition && f.component === component,
        )?.value;
    expect(at('PID', 5)).toMatchObject({ kind: 'name', shown: 'made_up' });
    expect(MADE_UP_VALUES.name).toContain((at('PID', 5) as { value: string }).value);
    expect(at('PID', 7)).toEqual({ kind: 'date', shown: 'statement', says: 'valid date' });
    expect(at('PID', 8)).toEqual({ kind: 'sex', shown: 'statement', says: 'valid code' });
    expect(at('PID', 3)).toMatchObject({ kind: 'patient_number', shown: 'stand_in' });
    // A number whose type is SS is a Social Security number: hidden, never a stand-in.
    expect(at('PID', 3, 2)).toEqual({ kind: 'secret_id', shown: 'hidden', says: 'filled' });
    expect(at('PID', 19, 1, 0)).toEqual({ kind: 'secret_id', shown: 'hidden', says: 'filled' });
    expect(at('PID', 13, 2, 4)).toMatchObject({ kind: 'email', shown: 'made_up' });
    expect(at('OBX', 5, 1, 0)).toEqual({ kind: 'result', shown: 'statement', says: 'number' });
    expect(at('OBX', 3)).toEqual({ kind: 'code', shown: 'as_is', value: '2345-7' });
    expect(at('OBX', 6)).toEqual({ kind: 'unit', shown: 'as_is', value: 'mg/dL' });
    expect(at('NTE', 3, 1, 0)).toEqual({
      kind: 'text',
      shown: 'hidden',
      says: 'filled',
      size: '11-100',
    });
    expect(at('Z-1', 3, 1, 0)).toMatchObject({ kind: 'unknown', shown: 'hidden' });
    expect(at('MSH', 4, 1, 0)).toMatchObject({ kind: 'unknown', shown: 'hidden' });

    // The same real number gives the same stand-in everywhere in the message.
    const [pid2, pid3, zpiHidden] = [at('PID', 2), at('PID', 3), at('Z-1', 2, 1, 0)];
    expect(pid2).toEqual(pid3);
    expect(zpiHidden?.shown).toBe('hidden');
    expect(at('OBR', 3)).toEqual(at('ORC', 3));
    expect(standInKindOf((at('OBR', 3) as { value: string }).value)).toBe('accession');
    show(
      'view: HL7 v2 (PID, OBR and the first OBX)',
      view.segments.filter((s, i) => s.name === 'PID' || s.name === 'OBR' || i === 9),
    );
  });

  it('hides every plant of the L1 leak test in every field it is put into', () => {
    const forms = PLANTS.flatMap((plant) => plantForms(plant));
    let views = 0;
    for (const [s, [, fields]] of BASE.entries()) {
      for (const n of Object.keys(fields).map(Number)) {
        if (s === 0 && n === 2) continue;
        for (const [i, form] of forms.entries()) {
          // Every form in every field would be 19,000 views; each field gets a third of them.
          if ((i + n + s) % 3 !== 0) continue;
          const planted = clone(BASE);
          (planted[s] as Segment)[1][n] = form;
          const view = buildMessageView(hl7(planted), deps());
          expect(MessageViewSchema.safeParse(view).success).toBe(true);
          const leaks = found(view);
          if (leaks.length > 0)
            throw new Error(`${BASE[s]?.[0]}-${n}, form ${i}: ${leaks.join(' ')}`);
          views++;
        }
      }
    }
    expect(views).toBeGreaterThan(3000);
    // Positive control: with the view switched off (the text as it is) the plants are found.
    const off = clone(BASE);
    (off[2] as Segment)[1][5] = forms[0] as string;
    expect(found(hl7(off)).length).toBeGreaterThan(10);
  });

  it('shows a code as it is only from a fixed list or by a shape no name has', () => {
    // What the chat's review found shown: names in capitals, years, a chart number.
    const names = ['GARCIA', 'MARIA', 'SMITH', 'LEE', '1984', '6789', '12345-9', 'Garcia'];
    for (const kind of ['code', 'diagnosis_code', 'unit', 'message_code', 'message_type']) {
      for (const name of names) expect(asIsAllowed(kind, name), `${kind} ${name}`).toBe(false);
    }
    expect(asIsAllowed('code', 'L123')).toBe(false);
    // Positive control: real codes, units and types are shown.
    for (const code of [
      '2345-7',
      '718-7',
      'GLU',
      'CBC',
      'HBA1C',
      'LN',
      'SCT',
      'I10',
      'CPT',
      'HL70001',
    ])
      expect(asIsAllowed('code', code), code).toBe(true);
    expect(asIsAllowed('diagnosis_code', 'E11.9')).toBe(true);
    expect(asIsAllowed('code', 'E11.9')).toBe(false);
    for (const unit of ['mg/dL', '10*3/uL', '%', 'mmol/L', 'MG/DL', 'mL/min/1.73m2'])
      expect(unitText(unit), unit).toBe(true);
    for (const notUnit of ['Zimbleton', 'Jo/Ann', '03/29/1947', 'mg per dL', 'Min', 'MIN', 'LEE'])
      expect(unitText(notUnit), notUnit).toBe(false);

    const planted = clone(BASE);
    (planted[8] as Segment)[1][4] = 'GARCIA^MARIA^SMITH^1984^6789^12345-9';
    (planted[9] as Segment)[1][3] = 'GLU^Glucose^SMITH';
    (planted[10] as Segment)[1][3] = 'GARCIA^Clinical note^L';
    planted.push(['DG1', { 1: '1', 3: 'E11.9^Diabetes^I10^GARCIA' }]);
    const shared = deps();
    const view = buildMessageView(hl7(planted), shared);
    if (!view.readable || view.format !== 'hl7v2') throw new Error('not read');
    const text = JSON.stringify(view);
    for (const name of ['GARCIA', 'MARIA', 'SMITH', '1984', '6789', '12345-9']) {
      expect(text).not.toContain(name);
      expect(hl7(planted)).toContain(name);
    }
    const values = (segment: number, field: number) =>
      view.segments[segment]?.fields.filter((f) => f.field === field).map((f) => f.value);
    // Every code that is on no list has a stand-in of the kind "code"; the listed ones show.
    expect(values(8, 4)?.map((v) => v.shown)).toEqual([
      'stand_in',
      'hidden',
      'stand_in',
      'stand_in',
      'hidden',
      'stand_in',
    ]);
    expect(values(9, 3)?.[0]).toEqual({ kind: 'code', shown: 'as_is', value: 'GLU' });
    expect(values(10, 3)?.[2]).toEqual({ kind: 'code', shown: 'as_is', value: 'L' });
    expect(values(14, 3)?.[0]).toEqual({ kind: 'diagnosis_code', shown: 'as_is', value: 'E11.9' });
    expect(values(14, 3)?.[2]).toEqual({ kind: 'code', shown: 'as_is', value: 'I10' });
    // The same code has the same stand-in everywhere, so two uses of one code are seen.
    const garcia = shared.standIns.byReal.get('code\u0000GARCIA');
    expect(garcia).toMatch(/^COD-/);
    expect(values(8, 4)?.[0]).toEqual({ kind: 'code', shown: 'stand_in', value: garcia });
    expect(values(10, 3)?.[0]).toEqual({ kind: 'code', shown: 'stand_in', value: garcia });
    expect(values(14, 3)?.[3]).toEqual({
      kind: 'diagnosis_code',
      shown: 'stand_in',
      value: garcia,
    });
    // Text that cannot be a code stays hidden.
    const long = clone(BASE);
    (long[9] as Segment)[1][3] = 'GARCIA MARIA^x^ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    const hiddenView = buildMessageView(hl7(long), deps());
    expect(JSON.stringify(hiddenView)).not.toMatch(/GARCIA|ABCDEFGH/);
    // The same in JSON.
    const json = buildMessageView('{"patient":{"code":"GARCIA","testCode":"2345-7"}}', deps());
    expect(JSON.stringify(json)).not.toContain('GARCIA');
    expect(JSON.stringify(json)).toContain('"shown":"as_is","value":"2345-7"');
  });

  it('the schema of the api refuses a value that the view would not show as it is', () => {
    const view = buildMessageView(hl7(BASE), deps());
    expect(MessageViewSchema.safeParse(view).success).toBe(true);
    // A gateway that is wrong: it sends a name where a code may be shown.
    for (const [kind, value] of [
      ['code', 'GARCIA'],
      ['unit', 'SMITH'],
      ['message_code', 'LEE'],
      ['code', '1984'],
      ['version', '9.9'],
    ]) {
      const wrong = JSON.parse(JSON.stringify(view)) as {
        segments: { fields: { value: unknown }[] }[];
      };
      (wrong.segments[2] as { fields: { value: unknown }[] }).fields[0] = {
        field: 1,
        repetition: 1,
        component: 1,
        value: { kind, shown: 'as_is', value },
      } as never;
      expect(MessageViewSchema.safeParse(wrong).success, `${kind} ${value}`).toBe(false);
    }
    const names = JSON.parse(JSON.stringify(view)) as {
      segments: { name: string }[];
      message_type: string;
    };
    (names.segments[2] as { name: string }).name = 'ZOE';
    expect(MessageViewSchema.safeParse(names).success).toBe(false);
    (names.segments[2] as { name: string }).name = 'Z-1';
    expect(MessageViewSchema.safeParse(names).success).toBe(true);
    names.message_type = 'LEE^ANN';
    expect(MessageViewSchema.safeParse(names).success).toBe(false);
  });

  it('shows a message type only from the list and a Z segment by a stand-in name', () => {
    const typed = clone(BASE);
    (typed[0] as Segment)[1][9] = 'LEE^ANN^LEE_ANN';
    typed.push(['ZOE', { 1: 'x' }], ['ZAC', { 1: 'y' }], ['ZOE', { 1: 'z' }]);
    const view = buildMessageView(hl7(typed), deps());
    if (!view.readable || view.format !== 'hl7v2') throw new Error('not read');
    expect(view.message_type).toBeNull();
    expect(JSON.stringify(view)).not.toMatch(/LEE|ANN|ZOE|ZAC/);
    expect(view.segments[0]?.fields.filter((f) => f.field === 9).map((f) => f.value.shown)).toEqual(
      ['hidden', 'hidden', 'hidden'],
    );
    expect(view.segments.slice(-4).map((s) => s.name)).toEqual(['Z-1', 'Z-2', 'Z-3', 'Z-2']);
    // Positive control: the made-up message's own type is on the list and is shown.
    const base = buildMessageView(hl7(BASE), deps());
    if (!base.readable || base.format !== 'hl7v2') throw new Error('not read');
    expect(base.message_type).toBe('ORU^R01');
    expect(base.segments[0]?.fields.filter((f) => f.field === 9).map((f) => f.value)).toEqual([
      { kind: 'message_code', shown: 'as_is', value: 'ORU' },
      { kind: 'trigger_event', shown: 'as_is', value: 'R01' },
    ]);
  });

  it('tells the stand-in table when nine digits without a type can be a Social Security number', () => {
    const untyped = clone(BASE);
    (untyped[2] as Segment)[1][3] = '123456789';
    (untyped[2] as Segment)[1][18] = '987654321^^^^AN';
    const shared = deps();
    const view = buildMessageView(hl7(untyped), shared);
    expect(JSON.stringify(view)).not.toMatch(/123456789|987654321/);
    expect([...shared.standIns.doubts]).toEqual([['123456789', 'possible_ssn']]);
    // It keeps its stand-in in this slice (L4b must hide it before a real number shows).
    expect(shared.standIns.byReal.get('patient\u0000123456789')).toMatch(/^PAT-/);
    expect(shared.standIns.byReal.get('account\u0000987654321')).toMatch(/^ACT-/);
  });

  it('HL7 v2 written as XML follows the same rules as the pipe form', () => {
    const cx = (type: string): string =>
      `<ORU_R01><MSH><MSH.9><MSH.9.1>ORU</MSH.9.1><MSH.9.2>R01</MSH.9.2></MSH.9></MSH>` +
      `<ORU_R01.PATIENT_RESULT><ORU_R01.PATIENT><PID><PID.3><PID.3.1>078051120</PID.3.1><PID.3.5>${type}</PID.3.5></PID.3>` +
      `<PID.5><PID.5.1>ZIMBLETON</PID.5.1></PID.5></PID></ORU_R01.PATIENT>` +
      `<ORU_R01.ORDER_OBSERVATION><OBR><OBR.4><OBR.4.1>GARCIA</OBR.4.1></OBR.4></OBR><ZOE><ZOE.1>x</ZOE.1></ZOE></ORU_R01.ORDER_OBSERVATION>` +
      `</ORU_R01.PATIENT_RESULT></ORU_R01>`;
    const leafOf = (type: string, end: string) => {
      const view = buildMessageView(cx(type), deps());
      if (!view.readable || view.format === 'hl7v2') throw new Error('not read');
      expect(JSON.stringify(view)).not.toMatch(/078051120|ZIMBLETON|GARCIA|ZOE/);
      expect(MessageViewSchema.safeParse(view).success).toBe(true);
      return view.leaves.find((l) => l.path.join('/').endsWith(end))?.value;
    };
    for (const secret of ['SS', 'ss', 'DL', 'PPN', 'NNUSA']) {
      expect(leafOf(secret, 'PID.3.1'), secret).toEqual({
        kind: 'secret_id',
        shown: 'hidden',
        says: 'filled',
      });
    }
    // Positive control: a medical record number gets a stand-in, a root that is a message
    // structure is read, and its groups are shown.
    expect(leafOf('MR', 'PID.3.1')).toMatchObject({ kind: 'patient_number', shown: 'stand_in' });
    expect(leafOf('MR', 'OBR.4.1')).toMatchObject({ kind: 'code', shown: 'stand_in' });
    expect(leafOf('MR', 'MSH.9.1')).toEqual({ kind: 'message_code', shown: 'as_is', value: 'ORU' });
    const view = buildMessageView(cx('MR'), deps());
    expect(view.readable && view.format !== 'hl7v2' && view.leaves[2]?.path).toEqual([
      'ORU_R01',
      'ORU_R01.PATIENT_RESULT',
      'ORU_R01.PATIENT',
      'PID',
      'PID.3',
      'PID.3.1',
    ]);
    // A root that is no listed structure hides everything under it.
    const lee = buildMessageView(cx('MR').replaceAll('ORU_R01', 'LEE_A01'), deps());
    expect(lee.readable && lee.format !== 'hl7v2' && lee.leaves.map((l) => l.path)).toEqual([
      ['[[hidden:text]]'],
    ]);
  });

  it('reads custom delimiters, MLLP framing and damaged line endings without showing a value', () => {
    const custom = hl7(BASE)
      .replaceAll('|', '#')
      .replaceAll('^', '!')
      .replaceAll('~', '*')
      .replace('!*\\&', '!*\\$');
    const viewCustom = buildMessageView(custom, deps());
    expect(viewCustom).toMatchObject({
      readable: true,
      delimiters: 'custom',
      message_type: 'ORU^R01',
    });
    expect(codes(viewCustom)).toEqual(['custom_delimiters']);
    expect(found(viewCustom)).toEqual([]);

    const framed = buildMessageView(`\u000b${hl7(BASE)}\u001c\r`, deps());
    expect(framed.readable && framed.findings).toEqual([
      { code: 'mllp_framing', fix: 'strip_framing', place: null, path: null },
    ]);
    expect(codes(buildMessageView(`\u000b${hl7(BASE)}`, deps()))).toEqual(['mllp_damaged']);

    const broken = hl7(BASE).replaceAll('\r', '\r\n').replace('Seen at 4417', 'Seen at\n4417');
    const viewBroken = buildMessageView(broken, deps());
    expect(codes(viewBroken)).toEqual(['line_endings', 'broken_line']);
    expect(found(viewBroken)).toEqual([]);
    expect(
      viewBroken.readable &&
        viewBroken.format === 'hl7v2' &&
        viewBroken.segments.filter((s) => s.name === null).length,
    ).toBe(1);
  });
});

describe('fault findings', () => {
  const edit = (segment: number, field: number, value: string): string => {
    const edited = clone(BASE);
    (edited[segment] as Segment)[1][field] = value;
    return hl7(edited);
  };
  const lineOf = (name: string): string => line(BASE.find(([n]) => n === name) as Segment);
  const pid = lineOf('PID');
  const text = hl7(BASE);
  const place = (
    segment: string,
    position: number,
    field: number,
    repetition = 0,
    component = 0,
  ) => ({ segment, position, field, repetition, component });
  type Case = [string, string, Partial<Finding>];
  const cases: Case[] = [
    [
      'a date written with slashes',
      edit(2, 7, '03/29/1947'),
      { code: 'format', fix: 'reformat_date', place: place('PID', 3, 7, 1, 1) },
    ],
    ['a date written as ISO', edit(2, 7, '1947-03-29'), { code: 'format', fix: 'reformat_date' }],
    ['a date that does not exist', edit(2, 7, '19470231'), { code: 'format', fix: null }],
    [
      'an unknown sex code',
      edit(2, 8, 'Q'),
      { code: 'code_unknown', fix: null, place: place('PID', 3, 8, 1, 1) },
    ],
    [
      'a phone number in a name field',
      edit(2, 5, '(555) 010-4477'),
      { code: 'wrong_place', looks_like: 'phone', place: place('PID', 3, 5, 1, 1) },
    ],
    [
      'a date in a name field',
      edit(3, 2, '19470329'),
      { code: 'wrong_place', looks_like: 'date', place: place('NK1', 4, 2, 1, 1) },
    ],
    [
      'an e-mail address in the phone number',
      edit(2, 14, 'quorvath@example.invalid'),
      { code: 'wrong_place', looks_like: 'email', fix: 'move_to_email_component' },
    ],
    [
      'a Social Security number as account number',
      edit(2, 18, '078-05-1120'),
      { code: 'wrong_place', looks_like: 'ssn' },
    ],
    [
      'free text in a code field',
      edit(9, 3, 'glucose level'),
      { code: 'format', place: place('OBX', 10, 3, 1, 1) },
    ],
    [
      'one separator too many',
      text.replace(pid, pid.replace('|19470329|', '||19470329|')),
      { code: 'shifted_fields', fix: 'remove_separator', place: place('PID', 3, 7) },
    ],
    [
      'one separator too few',
      text.replace(pid, pid.replace('|19470329|F|', '|19470329F|')),
      { code: 'shifted_fields', fix: 'add_separator', place: place('PID', 3, 7) },
    ],
    [
      'text decoded with the wrong character set',
      edit(2, 5, 'ZIMBLET\u00c3\u00b6N^QUORVATH'),
      { code: 'encoding', fix: 'fix_character_set', place: place('PID', 3, 5, 1, 1) },
    ],
    [
      'an escape character that opens no escape',
      edit(12, 3, 'ratio a \\ b'),
      { code: 'encoding', fix: 'escape_the_escape_character', place: place('NTE', 13, 3) },
    ],
    [
      'a required field that is empty',
      edit(2, 3, ''),
      { code: 'missing_field', place: place('PID', 3, 3) },
    ],
    [
      'a required segment that is missing',
      hl7(BASE.filter(([n]) => n !== 'OBR')),
      { code: 'missing_segment', place: place('OBR', 0, 0) },
    ],
    [
      'a segment that may be there once, twice',
      text.replace(pid, `${pid}\r${pid}`),
      { code: 'repeated_segment', place: place('PID', 4, 0) },
    ],
    ['a version this build does not know', edit(0, 12, '2.99'), { code: 'unknown_version' }],
    [
      'line feeds between the segments',
      text.replaceAll('\r', '\n'),
      { code: 'line_endings', fix: 'use_carriage_return', place: null },
    ],
    [
      'delimiters damaged by an XML escape',
      text.replace('^~\\&|', '^~\\&amp;|'),
      { code: 'delimiters_damaged' },
    ],
    [
      'a segment that is not of the standard',
      `${text}\rQQQ|1|Zimbleton`,
      { code: 'unknown_segment', place: { ...place('', 15, 0), segment: null } },
    ],
    ['no MSH segment', hl7(BASE.slice(2)), { code: 'missing_segment', place: place('MSH', 0, 0) }],
  ];

  it('finds each planted fault with a fixed code, the place and the kind of fix, and never a value', () => {
    const rows: string[] = [];
    for (const [what, message, expected] of cases) {
      const view = buildMessageView(message, deps(), 'hl7v2');
      if (!view.readable) throw new Error(`${what}: ${view.reason}`);
      expect(MessageViewSchema.safeParse(view).success, what).toBe(true);
      expect(view.findings, what).toContainEqual(expect.objectContaining(expected));
      expect(found(view), what).toEqual([]);
      const hit = view.findings.find((f) => f.code === expected.code) as Finding;
      const where = hit.place
        ? `${hit.place.segment ?? '?'}[${hit.place.position}]-${hit.place.field}.${hit.place.repetition}.${hit.place.component}`
        : 'message';
      rows.push(
        `${what.padEnd(44)} ${hit.code.padEnd(20)} ${where.padEnd(16)} ${hit.fix ?? '-'}${hit.looks_like ? ` (looks like: ${hit.looks_like})` : ''}`,
      );
    }
    // Positive control: the message without a planted fault has no finding (first test).
    show(
      'findings table (fault, code, place segment[position]-field.repetition.component, fix)',
      rows.join('\n'),
    );
  });

  it('a number that a shift moves into a code field is not shown', () => {
    const obr = lineOf('OBR');
    // The accession number L123 moves to where the test code belongs.
    const shifted = text.replace(obr, 'OBR|1|ORD4490217||L123|2345-7^Glucose^LN|||20261103074500');
    const view = buildMessageView(shifted, deps());
    expect(JSON.stringify(view)).not.toContain('L123');
    expect(shifted).toContain('L123');
  });
});

describe('Safe view of XML, JSON, FHIR and CSV', () => {
  const formats: [string, string, string][] = [
    ['json', JSON.stringify(PATIENT_JSON), 'json'],
    ['fhir', JSON.stringify(PATIENT_FHIR), 'fhir'],
    ['xml', PATIENT_XML, 'xml'],
    ['csv', PATIENT_CSV, 'csv'],
  ];
  it.each(formats)(
    '%s: names from the list, values by their kind, nothing else',
    (hint, text, format) => {
      const view = buildMessageView(text, deps(), hint as 'json');
      expect(MessageViewSchema.safeParse(view).success).toBe(true);
      if (!view.readable || view.format === 'hl7v2') throw new Error('not read');
      expect(view.format).toBe(format);
      expect(found(view)).toEqual([]);
      expect(found(text).length).toBeGreaterThan(8);
      const shown = view.leaves.map((leaf) => `${leaf.path.join('/')}=${leaf.value.shown}`);
      expect(shown.some((entry) => entry.endsWith('=stand_in'))).toBe(true);
      expect(shown.some((entry) => entry.endsWith('=made_up'))).toBe(true);
      expect(shown.some((entry) => entry.includes('[[hidden:text]]'))).toBe(true);
      show(`view: ${format}`, view);
    },
  );

  it('gives a FHIR identifier the kind of its resource and hides a Social Security number', () => {
    const view = buildMessageView(JSON.stringify(PATIENT_FHIR), deps());
    if (!view.readable || view.format === 'hl7v2') throw new Error('not read');
    const leaf = (path: string) => view.leaves.find((l) => l.path.join('/') === path)?.value;
    expect(leaf('identifier/#1/value')).toMatchObject({
      kind: 'patient_number',
      shown: 'stand_in',
    });
    expect(leaf('identifier/#2/value')).toEqual({
      kind: 'secret_id',
      shown: 'hidden',
      says: 'filled',
    });
    expect(leaf('telecom/#1/value')).toMatchObject({ kind: 'phone', shown: 'made_up' });
    // A telecom without a system: the kind is not certain, so it is hidden.
    expect(leaf('telecom/#3/value')).toMatchObject({ shown: 'hidden' });
    expect(leaf('birthDate')).toEqual({ kind: 'date', shown: 'statement', says: 'valid date' });
    expect(leaf('maritalStatus/coding/#1/code')).toEqual({
      kind: 'marital_status',
      shown: 'statement',
      says: 'valid code',
    });
    expect(leaf('contained/#1/valueQuantity/value')).toEqual({
      kind: 'result',
      shown: 'statement',
      says: 'number',
    });
    expect(leaf('contained/#1/code/coding/#1/system')).toEqual({
      kind: 'code_system',
      shown: 'as_is',
      value: 'http://loinc.org',
    });
  });

  it('finds the faults of a CSV row and the same number has the same stand-in in every format', () => {
    const shared = deps();
    const csv = buildMessageView(PATIENT_CSV, shared, 'csv');
    const json = buildMessageView(JSON.stringify(PATIENT_JSON), shared);
    const v2 = buildMessageView(hl7(BASE), shared);
    if (!csv.readable || csv.format === 'hl7v2' || !json.readable || json.format === 'hl7v2')
      throw new Error('not read');
    expect(csv.findings).toContainEqual({
      code: 'format',
      fix: 'reformat_date',
      place: null,
      path: ['#2', 'DOB'],
    });
    expect(csv.findings).toContainEqual({
      code: 'code_unknown',
      fix: null,
      place: null,
      path: ['#2', 'Sex'],
    });
    const mrn = shared.standIns.byReal.get('patient\u0000MRN8840127');
    expect(mrn).toMatch(/^PAT-/);
    for (const view of [csv, json, v2]) expect(JSON.stringify(view)).toContain(mrn);
  });

  it('hides a message whole when it cannot be read or its format is not supported', () => {
    const unreadable: [string, string | undefined, string][] = [
      ['Quorvath Zimbleton, 4417 Marrowgate Crescent', undefined, 'format_not_supported'],
      ['{"patient": {"firstName": "Quorvath"', 'json', 'not_readable'],
      ['<patient><name>Quorvath</nam></patient>', 'xml', 'not_readable'],
      ['<!DOCTYPE p [<!ENTITY a "Quorvath">]><p>&a;</p>', 'xml', 'not_readable'],
      ['MSHAQuorvath|Zimbleton', 'hl7v2', 'not_readable'],
      ['Quorvath Zimbleton 8840127', 'hl7v2', 'not_readable'],
      ['"Quorvath', 'csv', 'not_readable'],
      ['   ', undefined, 'empty'],
    ];
    for (const [text, hint, reason] of unreadable) {
      const view = buildMessageView(text, deps(), hint as 'json' | undefined);
      expect(view).toMatchObject({ readable: false, reason });
      expect(Object.keys(view).sort()).toEqual(['format', 'readable', 'reason']);
      expect(MessageViewSchema.safeParse(view).success).toBe(true);
    }
  });
});

describe('a made-up value is never derived from the real one', () => {
  const variant = (changes: [number, number, string][]): string => {
    const edited = clone(BASE);
    for (const [s, n, value] of changes) (edited[s] as Segment)[1][n] = value;
    return hl7(edited);
  };
  // The same structure, every hidden value another one: other lengths, first letters, a
  // different number of words, another sex, another number, another note of the same size range.
  const other = variant([
    [2, 2, 'X1'],
    [2, 3, 'X1^^^VELM^MR~999-00-1234^^^SSA^SS'],
    [2, 5, 'DE LA OSTRANDER VAN HOLT^Al^B'],
    [2, 6, 'Y^Bartholomew'],
    [2, 7, '2001'],
    [2, 8, 'M'],
    [2, 11, '1 A St^^Li^OH^10001-0001^US^^^Ko'],
    [2, 13, '+1 555 010 9999~^NET^Internet^a@example.invalid'],
    [2, 18, 'AC1'],
    [5, 2, 'AC1'],
    [7, 3, 'ACC-1'],
    [8, 3, 'ACC-1'],
    [9, 5, '2'],
    [12, 3, 'Another note with other words.'],
  ]);

  it('two messages that differ only in hidden values give the same view, value for value', () => {
    const [a, b] = [buildMessageView(hl7(BASE), deps(3)), buildMessageView(other, deps(3))];
    expect(b).toEqual(a);
    expect(other).not.toEqual(hl7(BASE));
    // With another random row only stand-ins and made-up values differ.
    const c = buildMessageView(other, deps(99));
    expect(c).not.toEqual(a);
    const blank = (view: MessageView): unknown =>
      JSON.parse(JSON.stringify(view), (key, value: unknown) => {
        const v = value as { shown?: string } | null;
        return v && typeof v === 'object' && (v.shown === 'made_up' || v.shown === 'stand_in')
          ? { ...v, value: '*' }
          : value;
      });
    expect(blank(c)).toEqual(blank(a));
    // Positive control: a difference in structure or in validity does show.
    expect(buildMessageView(variant([[2, 7, '1947-03-29']]), deps(3))).not.toEqual(a);
    expect(buildMessageView(variant([[2, 5, 'ZIMBLETON']]), deps(3))).not.toEqual(a);
  });

  it('the order of real people does not show: two relatives swapped give the same view', () => {
    const two = (first: string, second: string): string =>
      hl7([
        ...BASE.slice(0, 3),
        ['NK1', { 1: '1', 2: first }],
        ['NK1', { 1: '2', 2: second }],
        ...BASE.slice(4),
      ]);
    const [a, b] = [two('AARON^AL', 'ZIMBLETON^QUORVATH'), two('ZIMBLETON^QUORVATH', 'AARON^AL')];
    expect(buildMessageView(a, deps(5))).toEqual(buildMessageView(b, deps(5)));
    expect(a).not.toEqual(b);
  });
});

describe('the stages of one message', () => {
  it('a planted mapping fault is found from the answer alone', () => {
    const sent = clone(BASE);
    const pidFields = (sent[2] as Segment)[1];
    // The made-up channel swaps family and given name, loses the date of birth, cuts the
    // street off and writes the order number where the accession number belongs.
    pidFields[5] = 'QUORVATH^ZIMBLETON^T';
    pidFields[7] = '';
    pidFields[11] = `${HOME.replace('Marrowgate Crescent', 'Marrow')}^US^^^Harrowmere`;
    (sent[8] as Segment)[1][3] = 'ORD4490217';
    const shared = deps();
    const answer = buildStagesView(
      [
        { stage: 'raw', text: hl7(BASE) },
        { stage: 'sent', text: hl7(sent) },
      ],
      shared,
    );
    expect(StagesViewSchema.safeParse(answer).success).toBe(true);
    expect(found(answer)).toEqual([]);
    const at = (field: number, component: number) => ({
      segment: 'PID',
      position: 3,
      field,
      repetition: 1,
      component,
    });
    const between = answer.between.map(({ code, place, from_place }) => ({
      code,
      place,
      from_place,
    }));
    expect(between).toContainEqual({ code: 'value_moved', place: at(5, 1), from_place: at(5, 2) });
    expect(between).toContainEqual({ code: 'value_moved', place: at(5, 2), from_place: at(5, 1) });
    expect(between).toContainEqual({ code: 'value_lost', place: at(7, 1), from_place: null });
    expect(between).toContainEqual({ code: 'value_cut_off', place: at(11, 1), from_place: null });
    // The wrong number is seen by its stand-in: OBR-3 of the sent stage holds the stand-in
    // that OBR-2 has, an order number, not the accession number of the raw stage.
    const obr = (stage: number, field: number) => {
      const view = answer.stages[stage]?.view;
      if (!view?.readable || view.format !== 'hl7v2') throw new Error('not read');
      return view.segments
        .find((s) => s.name === 'OBR')
        ?.fields.find((f) => f.field === field && f.component === 1)?.value;
    };
    const order = shared.standIns.byReal.get('order\u0000ORD4490217');
    expect(obr(0, 2)).toMatchObject({ value: order });
    expect(between).toContainEqual(
      expect.objectContaining({
        code: 'value_moved',
        place: { segment: 'OBR', position: 9, field: 3, repetition: 1, component: 1 },
      }),
    );
    expect(obr(0, 3)).not.toEqual(obr(1, 3));
    // Positive control: the same message twice has nothing between its stages.
    const same = buildStagesView(
      [
        { stage: 'raw', text: hl7(BASE) },
        { stage: 'sent', text: hl7(BASE) },
      ],
      deps(),
    );
    expect(same.between).toEqual([]);
    show(
      'between the stages raw and sent',
      answer.between
        .map(
          (b) =>
            `${b.code} ${b.place.segment}-${b.place.field}.${b.place.component}${b.from_place ? ` from ${b.from_place.segment}-${b.from_place.field}.${b.from_place.component}` : ''}`,
        )
        .join('\n'),
    );
  });
});

describe('bounded work on hostile input', () => {
  const megabytes = (n: number): string => {
    const note = `NTE|1||${'Quorvath Zimbleton 4417 Marrowgate Crescent '.repeat(200)}`;
    const body = hl7(BASE);
    const lines = Math.ceil((n * 1024 * 1024 - body.length) / (note.length + 1));
    return `${body}\r${Array.from({ length: lines }, () => note).join('\r')}`.slice(
      0,
      n * 1024 * 1024,
    );
  };
  const measure = (text: string): { view: MessageView; ms: number; mb: number } => {
    const before = process.memoryUsage().heapUsed;
    const start = performance.now();
    const view = buildMessageView(text, deps());
    return {
      view,
      ms: performance.now() - start,
      mb: (process.memoryUsage().heapUsed - before) / 1048576,
    };
  };

  it('reads a message of 1 MB in time and hides one of 50 MB whole, at once', () => {
    const small = measure(megabytes(1));
    expect(small.view.readable).toBe(true);
    expect(found(small.view)).toEqual([]);
    expect(small.ms).toBeLessThan(VIEW_LIMITS.maxMs);
    const large = megabytes(50);
    const big = measure(large);
    expect(big.view).toEqual({ readable: false, format: 'unknown', reason: 'too_large' });
    expect(big.ms).toBeLessThan(100);
    expect(large.length).toBe(50 * 1024 * 1024);
    show(
      'time and memory',
      `1 MB: ${small.ms.toFixed(1)} ms, heap +${small.mb.toFixed(1)} MB (read)\n50 MB: ${big.ms.toFixed(2)} ms, heap +${big.mb.toFixed(1)} MB (hidden whole: too_large)`,
    );
  });

  it('hides everything when the time runs out, a part fails or there are too many values', () => {
    let clock = 0;
    const slow = buildMessageView(hl7(BASE), { ...deps(), now: () => (clock += 500) });
    expect(slow).toEqual({ readable: false, format: 'hl7v2', reason: 'too_slow' });
    const failing: StandIns = {
      standIn: () => {
        throw new Error('Quorvath Zimbleton');
      },
    };
    expect(buildMessageView(hl7(BASE), { ...deps(), standIns: failing })).toEqual({
      readable: false,
      format: 'hl7v2',
      reason: 'failed',
    });
    const noRandom = buildMessageView(hl7(BASE), { ...deps(), random: () => Number.NaN });
    expect(found(noRandom)).toEqual([]);
    expect(MessageViewSchema.safeParse(noRandom).success).toBe(false);
    const many = `MSH|^~\\&|A|B|C|D|20261103||ORU^R01|1|P|2.5\r${'NTE|1||Zimbleton\r'.repeat(6000)}`;
    expect(buildMessageView(many, deps())).toMatchObject({
      readable: false,
      reason: 'too_many_values',
    });
    const deep = `${'{"patient":'.repeat(200)}"Quorvath"${'}'.repeat(200)}`;
    expect(buildMessageView(deep, deps())).toMatchObject({ readable: false, reason: 'too_deep' });
    const deepXml = `${'<patient>'.repeat(200)}Quorvath${'</patient>'.repeat(200)}`;
    expect(buildMessageView(deepXml, deps())).toMatchObject({
      readable: false,
      reason: 'too_deep',
    });
    // Positive control: the same message with its real parts is read.
    expect(buildMessageView(hl7(BASE), deps()).readable).toBe(true);
  });

  it('long hostile input ends in time in every format and shows nothing', () => {
    const n = 200_000;
    const hostile = [
      `MSH|^~\\&|${'|'.repeat(n)}`,
      `MSH|^~\\&|A|B|C|D|20261103||ORU^R01|1|P|2.5\rPID|${'^'.repeat(n)}`,
      `MSH|^~\\&|A|B|C|D|20261103||ORU^R01|1|P|2.5\rPID|||${'~'.repeat(n)}`,
      `MSH|^~\\&|A|B|C|D|20261103||ORU^R01|1|P|2.5\rNTE|1||${'\\'.repeat(n)}`,
      `MSH|^~\\&|A|B|C|D|20261103||ORU^R01|1|P|2.5\rPID|1||||||${'1'.repeat(n)}|${'a@'.repeat(n / 2)}`,
      `MSH|^~\\&|A|B|C|D|20261103||ORU^R01|1|P|2.5${'\rPID|1||||19470329|F|ZIMB|||||||'.repeat(4000)}`,
      `MSH|^~\\&|A|B|C|D|20261103||ORU^R01|1|P|2.5\r${'\n'.repeat(n)}`,
      `<a ${'x="1" '.repeat(n / 6)}>`,
      `<a>${'<b/>'.repeat(n / 4)}</a>`,
      `<a>${'&amp;'.repeat(n / 5)}</a>`,
      `<a><!--${'-'.repeat(n)}`,
      `{"patient":[${'{"dob":"1947-03-29"},'.repeat(n / 20)}{}]}`,
      `{"dob":"${'1947-03-29T'.repeat(n / 11)}"}`,
      `{"phone":"${'(555) '.repeat(n / 6)}"}`,
      `MRN,DOB\r\n${'"'.repeat(n)}`,
      `MRN,DOB\r\n${',,,,'.repeat(n / 4)}`,
      `MRN,DOB\r\n${'Quorvath,1947-03-29\r\n'.repeat(n / 20)}`,
      `${' '.repeat(n)}MSH|^~\\&|`,
    ];
    for (const [i, text] of hostile.entries()) {
      const start = performance.now();
      const view = buildMessageView(text, deps(), i >= 14 ? 'csv' : undefined);
      expect(performance.now() - start, `input ${i}`).toBeLessThan(VIEW_LIMITS.maxMs + 500);
      expect(MessageViewSchema.safeParse(view).success, `input ${i}`).toBe(true);
      expect(found(view), `input ${i}`).toEqual([]);
    }
  });
});

describe('a value spliced into any place of the text', () => {
  it('never shows, in any format, wherever it lands', () => {
    const pieces = [
      ...['Zimbleton', '8840127', '(555) 010-4477', '1947-03-29', '078-05-1120', 'Marrowgate'],
      ...['quorvath.zimbleton@example.invalid', 'Quorvath|Zimbleton', '^Zimbleton~', '"Zimbleton"'],
      ...['<Zimbleton>', ',Zimbleton,', '\rPID|1||8840127', '\\Zimbleton\\'],
    ];
    const texts: [string, 'hl7v2' | 'json' | 'xml' | 'csv'][] = [
      [hl7(BASE), 'hl7v2'],
      [JSON.stringify(PATIENT_JSON), 'json'],
      [JSON.stringify(PATIENT_FHIR), 'json'],
      [PATIENT_XML, 'xml'],
      [PATIENT_CSV, 'csv'],
    ];
    const random = seeded(11);
    const tally = { read: 0, hidden_whole: 0 };
    for (let i = 0; i < 6000; i++) {
      const [text, hint] = texts[i % texts.length] as (typeof texts)[number];
      const piece = pieces[random(pieces.length)] as string;
      const at = random(text.length + 1);
      // Half of the time the piece replaces what stood there, so it can take a field over.
      const spliced =
        text.slice(0, at) + piece + text.slice(at + (random(2) === 0 ? 0 : random(12)));
      const view = buildMessageView(spliced, deps(i + 1), hint);
      const leaks = found(view);
      if (leaks.length > 0)
        throw new Error(`${hint} at ${at}, piece ${pieces.indexOf(piece)}: ${leaks.join(' ')}`);
      if (!MessageViewSchema.safeParse(view).success)
        throw new Error(`${hint} at ${at}: not the schema`);
      tally[view.readable ? 'read' : 'hidden_whole']++;
    }
    // Positive control: most spliced messages are still read, so the search had views to fail on.
    expect(tally.read).toBeGreaterThan(3000);
    expect(tally.hidden_whole).toBeGreaterThan(100);
  });
});

describe('property: common names, places and years in every position', () => {
  const list = (text: string): string[] => text.split(' ');
  const FIRST = list(
    'James Mary Robert Patricia John Jennifer Michael Linda David Elizabeth William Barbara Richard Susan Joseph Jessica Thomas Sarah Charles Karen Christopher Lisa Daniel Nancy Matthew Betty Anthony Margaret Mark Sandra Donald Ashley Steven Kimberly Paul Emily Andrew Donna Joshua Michelle Kenneth Carol Kevin Amanda Brian Dorothy George Melissa Timothy Deborah Ronald Stephanie Edward Rebecca Jason Sharon Jeffrey Laura Ryan Cynthia Jacob Kathleen Gary Amy Nicholas Angela Eric Shirley Jonathan Anna Stephen Brenda Larry Pamela Justin Emma Scott Nicole Brandon Helen Benjamin Samantha Samuel Katherine Gregory Christine Frank Debra Alexander Rachel Raymond Carolyn Patrick Janet Jack Maria Dennis Heather Jerry Diane Tyler Ruth Aaron Julie Jose Olivia Adam Joyce Nathan Virginia Henry Victoria Zoe Ann Lee Kim Roy Ian Max Eva Ada Zac Zed',
  );
  const LAST = list(
    'Smith Johnson Williams Brown Jones Garcia Miller Davis Rodriguez Martinez Hernandez Lopez Gonzalez Wilson Anderson Taylor Moore Jackson Martin Perez Thompson White Harris Sanchez Clark Ramirez Lewis Robinson Walker Young Allen King Wright Torres Nguyen Hill Flores Green Adams Nelson Baker Hall Rivera Campbell Mitchell Carter Roberts Gomez Phillips Evans Turner Diaz Parker Cruz Edwards Collins Reyes Stewart Morris Morales Murphy Cook Rogers Gutierrez Ortiz Morgan Cooper Peterson Bailey Reed Kelly Howard Ramos Cox Ward Richardson Watson Brooks Chavez Wood Bennett Gray Mendoza Ruiz Hughes Price Alvarez Castillo Sanders Patel Myers Long Ross Foster Jimenez',
  );
  const STREETS =
    'Main Street,Oak Avenue,Maple Drive,Cedar Lane,Elm Street,Park Avenue,Washington Street,Lake Road,Hillcrest Drive,Sunset Boulevard,Church Street,Highland Avenue,Mill Road,River Road,Spring Street,Walnut Street,Chestnut Street,Franklin Street,Lincoln Avenue,Jefferson Street,Madison Avenue,Cherry Lane,Dogwood Drive,Forest Avenue,Meadow Lane,Ridge Road,Valley Road,Willow Street,Birch Lane,Pine Street'.split(
      ',',
    );
  const CITIES = list(
    'Springfield Franklin Clinton Georgetown Salem Fairview Madison Arlington Ashland Dover Oxford Burlington Manchester Milton Newport Auburn Dayton Lexington Milford Riverside Cleveland Hudson Kingston Bristol Lakewood Greenville Chester Marion Columbus Dallas Houston Phoenix Denver Boston Seattle Portland Austin Memphis Tucson Omaha',
  );
  const YEARS = list(
    '1931 1938 1942 1947 1953 1958 1961 1964 1969 1972 1976 1979 1983 1984 1987 1991 1995 1998 2003 2009',
  );
  const ENDINGS = list(
    '6789 4821 9034 7716 3058 8842 5527 6193 2087 9471 3365 7302 1596 8250 4409 6638 5914 2771 9906 3142',
  );
  const COMMON = [...new Set([...FIRST, ...LAST, ...STREETS, ...CITIES, ...YEARS, ...ENDINGS])];
  const FORMS = [...new Set(COMMON.flatMap((value) => [value, value.toUpperCase()]))];

  // The rule of the first build, kept here as the positive control: what it would have shown.
  const oldCode = (text: string): boolean => {
    if (text.length === 0 || text.length > 8) return false;
    if (/^\d{1,5}-\d$/.test(text) || /^\d{1,4}$/.test(text)) return true;
    return /^[A-Z][A-Z0-9_.-]*$/.test(text) && text.replace(/\D/g, '').length <= 2;
  };
  const oldType = (text: string): boolean => /^[A-Z][A-Z0-9]{2}$/.test(text);

  /**
   * Every string of a view that can come from the message: a value shown as it is, a part
   * of a path, a segment name, the message type and the version. Every other string is one
   * of a fixed set of this code, a made-up value of a pool or a random stand-in; the schema
   * checks that.
   */
  function fromMessage(view: MessageView): string[] {
    if (!view.readable) return [];
    const out: string[] = [];
    const leaf = (value: { shown: string; value?: string }): void => {
      if (value.shown === 'as_is' && value.value !== undefined) out.push(value.value);
    };
    for (const finding of view.findings)
      out.push(finding.place?.segment ?? '', ...(finding.path ?? []));
    if (view.format === 'hl7v2') {
      out.push(view.message_type ?? '', view.version ?? '');
      for (const segment of view.segments) {
        out.push(segment.name ?? '');
        for (const field of segment.fields) leaf(field.value);
      }
    } else {
      for (const entry of view.leaves) {
        out.push(...entry.path);
        leaf(entry.value);
      }
    }
    return out;
  }
  const tokens = (text: string): string[] => text.toLowerCase().split(/[^a-z0-9]+/);
  const shows = (view: MessageView, planted: string): boolean => {
    const needle = planted.toLowerCase();
    return fromMessage(view).some((text) =>
      needle.includes(' ') ? text.toLowerCase().includes(needle) : tokens(text).includes(needle),
    );
  };

  type Plant = (value: string) => { text: string; old: boolean };
  /** Every position of the HL7 message: a field, each of its components, a segment name. */
  function hl7Positions(): Plant[] {
    const out: Plant[] = [];
    BASE.forEach(([name, fields], s) => {
      const put =
        (n: number, make: (was: string, value: string) => string): Plant =>
        (value) => {
          const planted = clone(BASE);
          (planted[s] as Segment)[1][n] = make(fields[n] ?? '', value);
          // The first build showed a capital word in a code field and three capitals in MSH-9.
          const codeField = ['OBR-4', 'OBX-3', 'OBX-6'].includes(`${name}-${n}`);
          const old =
            (codeField && oldCode(value)) || (name === 'MSH' && n === 9 && oldType(value));
          return { text: hl7(planted), old };
        };
      for (const n of Object.keys(fields).map(Number)) {
        if (name === 'MSH' && n === 2) continue;
        out.push(put(n, (_, value) => value));
        const parts = (fields[n] ?? '').split('~')[0]?.split('^') ?? [];
        // One component more than the field has, so an empty code position is covered too.
        for (let c = 0; c <= Math.min(parts.length, 6); c++) {
          out.push(
            put(n, (was, value) => {
              const comps = (was.split('~')[0] ?? '').split('^');
              comps[c] = value;
              return comps.join('^');
            }),
          );
        }
      }
      if (s > 0) {
        out.push((value) => {
          const planted = clone(BASE);
          (planted[s] as Segment)[0] = value;
          return { text: hl7(planted), old: /^Z[A-Z0-9]{2}$/.test(value) };
        });
      }
    });
    return out;
  }
  /** Every value and every key of a JSON document. */
  function jsonPositions(doc: unknown): Plant[] {
    const count = { n: 0 };
    const walk = (
      node: unknown,
      target: number,
      value: string,
      seen: { n: number; old: boolean },
    ): unknown => {
      if (Array.isArray(node)) return node.map((item) => walk(item, target, value, seen));
      if (node !== null && typeof node === 'object') {
        return Object.fromEntries(
          Object.entries(node).map(([key, child]) => {
            const renamed = seen.n++ === target ? value : key;
            if (/code$/i.test(key) && typeof child !== 'object' && seen.n === target)
              seen.old = oldCode(value);
            return [renamed, walk(child, target, value, seen)];
          }),
        );
      }
      return seen.n++ === target ? value : node;
    };
    walk(doc, -1, '', count as { n: number; old: boolean });
    return Array.from({ length: count.n }, (_, target) => (value: string) => {
      const seen = { n: 0, old: false };
      return { text: JSON.stringify(walk(doc, target, value, seen)), old: seen.old };
    });
  }
  /** Every text, attribute value and element name of an XML document. */
  function xmlPositions(doc: string): Plant[] {
    const parts = doc.split(/(<[^>]+>)/);
    const out: Plant[] = [];
    parts.forEach((part, i) => {
      const swap = (text: string): string =>
        [...parts.slice(0, i), text, ...parts.slice(i + 1)].join('');
      if (!part.startsWith('<')) {
        if (part.trim() !== '')
          out.push((value) => ({
            text: swap(value),
            old:
              /Code>$|\.4\.1>$|\.3\.1>$/.test(parts[i - 1] ?? '') &&
              !/PID/.test(parts[i - 1] ?? '') &&
              oldCode(value),
          }));
        return;
      }
      const open = /^<([A-Za-z][\w.]*)/.exec(part);
      if (!open) return;
      const name = open[1] as string;
      // The name position: the opening and the closing tag get the value, with its spaces
      // taken out so that the document stays XML.
      out.push((value) => ({
        text: doc
          .replaceAll(`<${name}`, `<${value.replaceAll(' ', '')}`)
          .replaceAll(`</${name}>`, `</${value.replaceAll(' ', '')}>`),
        old: false,
      }));
      const attributes = [...part.matchAll(/="([^"]*)"/g)];
      attributes.forEach((_, k) => {
        let seen = 0;
        out.push((value) => ({
          text: swap(part.replace(/="([^"]*)"/g, (all) => (seen++ === k ? `="${value}"` : all))),
          old: false,
        }));
        seen = 0;
      });
    });
    return out;
  }
  function csvPositions(doc: string): Plant[] {
    const rows = doc.split('\r\n').map((row) => row.split(','));
    return rows.flatMap((row, r) =>
      row.map((_, c): Plant => (value) => ({
        text: rows
          .map((cells, y) => cells.map((cell, x) => (y === r && x === c ? value : cell)).join(','))
          .join('\r\n'),
        old: r > 0 && rows[0]?.[c] === 'Test Code' && oldCode(value),
      })),
    );
  }
  const HL7_XML =
    '<ORU_R01><MSH><MSH.9><MSH.9.1>ORU</MSH.9.1><MSH.9.2>R01</MSH.9.2></MSH.9><MSH.12>2.5.1</MSH.12></MSH>' +
    '<ORU_R01.PATIENT_RESULT><ORU_R01.PATIENT><PID><PID.3><PID.3.1>MRN8840127</PID.3.1><PID.3.5>MR</PID.3.5></PID.3><PID.5><PID.5.1>ZIMBLETON</PID.5.1><PID.5.2>QUORVATH</PID.5.2></PID.5><PID.7>19470329</PID.7><PID.8>F</PID.8></PID></ORU_R01.PATIENT>' +
    '<ORU_R01.ORDER_OBSERVATION><OBR><OBR.3><OBR.3.1>ACC-7712904</OBR.3.1></OBR.3><OBR.4><OBR.4.1>2345-7</OBR.4.1><OBR.4.2>Glucose</OBR.4.2><OBR.4.3>LN</OBR.4.3></OBR.4></OBR>' +
    '<ORU_R01.OBSERVATION><OBX><OBX.3><OBX.3.1>GLU</OBX.3.1></OBX.3><OBX.5>7341.5</OBX.5><OBX.6><OBX.6.1>mg/dL</OBX.6.1></OBX.6></OBX></ORU_R01.OBSERVATION></ORU_R01.ORDER_OBSERVATION></ORU_R01.PATIENT_RESULT></ORU_R01>';
  const csvPlain = PATIENT_CSV.replace(/"[^"]*"/, 'note');

  it('none of 600 common names, streets, cities and years shows, in 2,000 messages of every format', () => {
    expect(COMMON.length).toBeGreaterThanOrEqual(300);
    const formats: [string, Plant[], 'hl7v2' | 'json' | 'xml' | 'csv'][] = [
      ['HL7 v2', hl7Positions(), 'hl7v2'],
      ['JSON', jsonPositions(PATIENT_JSON), 'json'],
      ['FHIR', jsonPositions(PATIENT_FHIR), 'json'],
      ['XML', xmlPositions(PATIENT_XML), 'xml'],
      ['HL7 v2 as XML', xmlPositions(HL7_XML), 'xml'],
      ['CSV', csvPositions(csvPlain), 'csv'],
    ];
    const random = seeded(23);
    const rows: string[] = [];
    let [oldTotal, newTotal, readTotal] = [0, 0, 0];
    for (const [format, positions, hint] of formats) {
      let [oldLeaks, newLeaks, read] = [0, 0, 0];
      for (let i = 0; i < 2000; i++) {
        const value = FORMS[(i * 7 + random(FORMS.length)) % FORMS.length] as string;
        // Every position in turn, so that all of them are covered several times.
        const plant = positions[i % positions.length] as Plant;
        const { text, old } = plant(value);
        const view = buildMessageView(text, deps(i + 1), hint);
        if (!MessageViewSchema.safeParse(view).success)
          throw new Error(`${format} ${i}: not the schema`);
        if (view.readable) read++;
        if (old) oldLeaks++;
        if (shows(view, value)) {
          newLeaks++;
        }
      }
      rows.push(
        `${format.padEnd(14)} positions ${String(positions.length).padStart(4)}  messages 2000  read ${String(read).padStart(4)}  shown by the first rule ${String(oldLeaks).padStart(3)}  shown now ${newLeaks}`,
      );
      [oldTotal, newTotal, readTotal] = [
        oldTotal + oldLeaks,
        newTotal + newLeaks,
        readTotal + read,
      ];
    }
    show('property test: common names in every position', rows.join('\n'));
    expect(newTotal).toBe(0);
    // Positive control: the first build's rule showed planted values, and the search finds a
    // value that is shown (a listed code planted the same way).
    expect(oldTotal).toBeGreaterThan(20);
    expect(readTotal).toBeGreaterThan(6000);
    const control = clone(BASE);
    (control[9] as Segment)[1][3] = 'HBA1C';
    expect(shows(buildMessageView(hl7(control), deps()), 'hba1c')).toBe(true);
    expect(shows(buildMessageView(hl7(BASE), deps()), 'hba1c')).toBe(false);
  });
});
