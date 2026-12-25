/**
 * M30 L4a: a fake engine that stores made-up messages and answers the engine's content call
 * and its message search, behind the real allow-list. Every person, number and address here
 * is invented for the tests.
 */
import { RuntimeAllowList } from '@fivo/engine-connector';
import type { EngineSession, RequestSpec } from '@fivo/engine-connector';

export const CH_A = '11111111-2222-4333-8444-555555555555';
export const CH_B = '22222222-3333-4444-8555-666666666666';

/** One made-up patient with every detail of the approved table. */
export const PERSON = {
  family: 'Quenbyholt',
  given: 'Thessalind',
  maiden: 'Orrowick',
  alias: 'Tessamoor',
  street: '4417 Larkmoor Crescent',
  city: 'Vellaston',
  county: 'Brindlewick',
  zip: '90873-4417',
  phone: '(555) 010-4477',
  fax: '555-010-9921',
  email: 'thessalind.q@mailhost.example',
  url: 'https://portal.example/u/tquenbyholt',
  birth: '19470329',
  death: '20261201',
  admit: '202611030915',
  age: '79',
  mrn: 'MRN8840127',
  visit: 'VN5512093',
  accession: 'AC77120345',
  order: 'ORD4490021',
  account: 'ACCT660912',
  insurance: 'INS7781200',
  policy: 'POL3345001',
  claim: 'CLM9020117',
  doctorId: '1487730216',
  doctorFamily: 'Harrowgate',
  doctorGiven: 'Ulricson',
  relative: 'Margueritte',
  employer: 'Pennwhistle Foundry',
  ssn: '512-73-8841',
  licence: 'D8841207K',
  passport: 'X4471120Q',
  device: 'UDI-00844120077',
  vehicle: '1HGCM82633A004352',
  result: '7.3149',
} as const;
export type Person = { [K in keyof typeof PERSON]: string };

/** What a leak is searched by: lower case, each long enough not to stand in a random id. */
export const NEEDLES: readonly string[] = [
  'quenbyholt', 'thessalind', 'orrowick', 'tessamoor', 'larkmoor', 'vellaston', 'brindlewick',
  '90873-4417', '010-4477',  '010-9921', 'mailhost', 'tquenbyholt', '19470329',
  '1947-03-29', '20261201', '202611030915', '8840127', '5512093', '77120345', '4490021',
  '660912', '7781200', '3345001', '9020117', '1487730216', '512-73-8841', 
  '8841207', '4471120', '00844120077', '1hgcm82633a004352', 'harrowgate', 'ulricson',
  'margueritte', 'pennwhistle', '7.3149',
]; // prettier-ignore

export const found = (text: string, needles: readonly string[] = NEEDLES): string[] => {
  const hay = text.toLowerCase();
  return needles.filter((needle) => hay.includes(needle));
};

/** HL7 v2 with every detail, in its own field and in fields where interfaces put it wrongly. */
export function hl7(p: Person = PERSON, control = 'MSG00001'): string {
  return [
    `MSH|^~\\&|LAB|MAIN|EHR|MAIN|20261103101500||ORU^R01^ORU_R01|${control}|P|2.5.1`,
    `PID|1||${p.mrn}^^^MAIN^MR~${p.ssn}^^^USA^SS~${p.licence}^^^ST^DL~${p.passport}^^^USA^PPN||${p.family}^${p.given}^^^^^L~${p.alias}^${p.given}^^^^^A|${p.maiden}|${p.birth}|F||2106-3|${p.street}^^${p.city}^CA^${p.zip}^USA^^^${p.county}||${p.phone}^PRN^PH^${p.email}~${p.fax}^^FX|||M|CHR|${p.account}|${p.ssn}|${p.licence}||||||||||${p.death}|Y`,
    // A phone number in a name field, a name in an identifier field.
    `NK1|1|${p.relative}^${p.phone}|SPO|${p.street}^^${p.city}|${p.phone}||||||||${p.employer}`,
    `PV1|1|I|W4^401^A||||${p.doctorId}^${p.doctorFamily}^${p.doctorGiven}|||||||||||${p.visit}|||||||||||||||||||||||||${p.admit}`,
    `GT1|1||${p.family}^${p.given}||${p.street}^^${p.city}^CA^${p.zip}|${p.phone}||${p.birth}|F||SEL|${p.ssn}||||${p.employer}`,
    `IN1|1|PLAN1|${p.insurance}|Made-up Mutual||||GRP1|||${p.employer}|||||${p.family}^${p.given}|SEL|${p.birth}|${p.street}^^${p.city}|||||||||||||||||${p.policy}`,
    `ORC|RE|${p.order}|${p.accession}||CM||||20261103||||${p.doctorId}^${p.doctorFamily}^${p.doctorGiven}`,
    `OBR|1|${p.order}|${p.accession}|2345-7^GLUCOSE^LN|||20261103||||||||${p.doctorId}^${p.doctorFamily}^${p.doctorGiven}||||||||LAB|F`,
    `OBX|1|NM|2345-7^GLUCOSE^LN||${p.result}|mg/dL|70-99|H|||F`,
    // A name and a phone number in a note; a patient number in the units field.
    `OBX|2|TX|NOTE^Note^L||Spoke with ${p.given} ${p.family} at ${p.phone}, claim ${p.claim}|${p.mrn}||||F`,
    `OBX|3|ED|PDF^Report^L||^application^pdf^Base64^${Buffer.from(`${p.given} ${p.family} ${p.mrn}`).toString('base64')}||||||F`,
    `NTE|1||${p.family}, ${p.given} born ${p.birth} lives at ${p.street}, ${p.city}`,
    // A number, a device, a vehicle and an address as a file name in Z segments.
    `ZPI|1|${p.mrn}|${p.device}|${p.vehicle}|${p.street.replace(/ /g, '_')}_scan.pdf|${p.age}`,
    `ZQUENBYHOLT|1|${p.claim}`,
  ].join('\r');
}

const record = (p: Person) => ({
  patient: {
    id: p.mrn,
    name: { family: p.family, given: p.given, maidenName: p.maiden },
    birthDate: '1947-03-29',
    age: p.age,
    ssn: p.ssn,
    address: { line: p.street, city: p.city, county: p.county, postalCode: p.zip },
    phone: p.phone,
    email: p.email,
    website: p.url,
    // A key that is itself a value.
    [p.family]: 'self',
  },
  visit: { number: p.visit, admitted: '2026-11-03', account: p.account },
  order: {
    number: p.order,
    accession: p.accession,
    code: '2345-7',
    unit: 'mg/dL',
    value: p.result,
  },
  insurance: { id: p.insurance, policy: p.policy, claim: p.claim },
  doctor: { npi: p.doctorId, name: `${p.doctorGiven} ${p.doctorFamily}` },
  note: `Spoke with ${p.given} ${p.family} at ${p.phone}`,
  fileName: `${p.street.replace(/ /g, '_')}_scan.pdf`,
  code: p.family.toUpperCase(),
  device: p.device,
  attachment: Buffer.from(`${p.given} ${p.family} ${p.mrn}`.repeat(4)).toString('base64'),
});

export const json = (p: Person = PERSON): string => JSON.stringify(record(p));

export const fhir = (p: Person = PERSON): string =>
  JSON.stringify({
    resourceType: 'Patient',
    id: p.mrn,
    identifier: [
      { system: 'urn:made-up:mrn', value: p.mrn },
      { system: 'http://hl7.org/fhir/sid/us-ssn', value: p.ssn },
    ],
    name: [{ family: p.family, given: [p.given], text: `${p.given} ${p.family}` }],
    telecom: [
      { system: 'phone', value: p.phone },
      { system: 'email', value: p.email },
    ],
    gender: 'female',
    birthDate: '1947-03-29',
    deceasedDateTime: '2026-12-01',
    address: [{ line: [p.street], city: p.city, district: p.county, postalCode: p.zip }],
    contact: [{ name: { family: p.family, given: [p.relative] }, telecom: [{ value: p.fax }] }],
    generalPractitioner: [
      { display: `${p.doctorGiven} ${p.doctorFamily}`, reference: `Practitioner/${p.doctorId}` },
    ],
    text: { div: `<div>${p.given} ${p.family} ${p.street}</div>` },
  });

const tag = (name: string, value: unknown): string =>
  typeof value === 'object' && value !== null
    ? `<${name}>${Object.entries(value)
        .map(([key, child]) => tag(/^[A-Za-z_]/.test(key) ? key : 'item', child))
        .join('')}</${name}>`
    : `<${name}>${String(value).replace(/[<&]/g, ' ')}</${name}>`;
export const xml = (p: Person = PERSON): string =>
  `<?xml version="1.0"?>${tag('record', record(p)).replace('<record>', `<record mrn="${p.mrn}" owner="${p.family}">`)}`;

export const csv = (p: Person = PERSON): string =>
  [
    `mrn,last_name,first_name,birth_date,phone,email,street,city,zip,ssn,order_number,code,value,note,${p.family}`,
    `${p.mrn},${p.family},${p.given},1947-03-29,${p.phone},${p.email},${p.street},${p.city},${p.zip},${p.ssn},${p.order},2345-7,${p.result},"Spoke with ${p.given} ${p.family}",x`,
  ].join('\r\n');

export interface StoredStage {
  content: string;
  dataType: string;
  encrypted?: boolean;
}
/** Per connector (the index is its metaDataId): Mirth's stage keys (raw, encoded, sent ...). */
export type StoredMessage = Record<string, StoredStage>[];

export class FakeContentEngine {
  readonly channels = new Map<string, Map<number, StoredMessage>>();
  /** The engine's content switch, as the gateway's config has it. */
  sensitive: string[] = [];
  /** What the gateway adds on top (the view grant). */
  granted: () => readonly string[] = () => [];
  readonly calls: { id: string; query: Readonly<Record<string, string>> }[] = [];
  /** Every body this engine answered with: the control that content did pass. */
  readonly bodies: string[] = [];

  put(channel: string, id: number, message: StoredMessage): void {
    if (!this.channels.has(channel)) this.channels.set(channel, new Map());
    this.channels.get(channel)?.set(id, message);
  }

  #message(channel: string, id: number, message: StoredMessage, content: boolean): unknown {
    return {
      messageId: id,
      serverId: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
      channelId: channel,
      receivedDate: { time: 1765390000000, timezone: 'UTC' },
      processed: true,
      connectorMessages: {
        entry: message.map((stages, metaDataId) => ({
          int: metaDataId,
          connectorMessage: {
            messageId: id,
            metaDataId,
            channelId: channel,
            connectorName: metaDataId === 0 ? 'Source' : `Destination ${metaDataId}`,
            receivedDate: { time: 1765390000000, timezone: 'UTC' },
            status: 'SENT',
            sendAttempts: 1,
            errorCode: 0,
            ...(content
              ? Object.fromEntries(
                  Object.entries(stages).map(([stage, stored]) => [
                    stage,
                    {
                      channelId: channel,
                      messageId: id,
                      metaDataId,
                      contentType: stage.toUpperCase(),
                      content: stored.content,
                      dataType: stored.dataType,
                      encrypted: stored.encrypted === true,
                    },
                  ]),
                )
              : {}),
          },
        })),
      },
    };
  }

  session(): EngineSession {
    const allowList = new RuntimeAllowList({
      sensitiveReads: () => [...this.sensitive, ...this.granted()] as never,
    });
    return {
      call: async (spec: RequestSpec) => {
        const entry = allowList.check(spec);
        this.calls.push({ id: entry.id, query: spec.query ?? {} });
        const answer = (status: number, body: unknown) => {
          const text = body === '' ? '' : JSON.stringify(body);
          this.bodies.push(text);
          return { call: entry, status, body: text };
        };
        const at = spec.path.indexOf('/channels/');
        const parts = spec.path.slice(Math.max(at, 0)).split('/').filter(Boolean);
        const channel = this.channels.get(String(parts[1]).toLowerCase());
        if (parts[4] === 'attachments') return answer(200, { list: null });
        if (parts[3] !== undefined) {
          const message = channel?.get(Number(parts[3]));
          if (message === undefined) return answer(404, '');
          return answer(200, {
            message: this.#message(String(parts[1]), Number(parts[3]), message, true),
          });
        }
        const search = spec.query?.textSearch;
        const limit = Number(spec.query?.limit ?? 51);
        const hits = [...(channel ?? new Map<number, StoredMessage>())]
          .filter(
            ([, message]) =>
              search === undefined ||
              message.some((stages) =>
                Object.values(stages).some((stage) => stage.content.includes(search)),
              ),
          )
          .sort(([a], [b]) => b - a)
          .slice(0, limit)
          .map(([id, message]) => this.#message(String(parts[1]), id, message, false));
        return answer(200, { list: hits.length === 0 ? null : { message: hits } });
      },
    } as unknown as EngineSession;
  }
}
