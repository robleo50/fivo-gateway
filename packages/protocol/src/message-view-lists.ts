/**
 * M30 L4a: the only values a Safe view shows as they are. Each is on a fixed list in this
 * file or has a shape that a name cannot have (a LOINC code with its check digit, an ICD-10
 * code in a diagnosis field, a trigger event). `asIsAllowed` is the one test: the view uses
 * it to decide, and the api's schema uses it to check what a gateway sent.
 *
 * No entry of a list is also a common first or last name. Adding an entry is a reviewed
 * change.
 */
import { HL7_MESSAGE_TYPES } from './safe-view-words';

const words = (text: string): ReadonlySet<string> => new Set(text.split(' '));

/** Common test and order mnemonics, in capitals as laboratories write them. */
export const TEST_MNEMONICS = words(
  'GLU CBC BMP CMP HGB HCT WBC RBC PLT MCV MCH MCHC RDW MPV BUN CREA ALT AST ALP TBIL DBIL ' +
    'ALB TSH FT3 FT4 T3 T4 HBA1C A1C CHOL HDL LDL TRIG INR PTT APTT CRP ESR PSA HCG BNP TROP ' +
    'GGT LDH CKMB TIBC FERR B12 HIV HCV RPR CO2 EGFR',
);
/** Names of coding systems (HL7 table 0396 and what interfaces write for them). */
export const CODING_SYSTEMS = words(
  'LN L SCT I10 I10C I9 I9C ICD10 ICD9 CPT C4 C5 NDC RXNORM UCUM CVX MVX SNM SNM3 LOINC ' +
    'HCPCS CDT DRG NCI UNII ISO',
);

/** A LOINC code: one to seven digits, a dash and the right check digit (mod 10, Luhn). */
export function loincCode(text: string): boolean {
  if (text.length < 3 || text.length > 9 || !/^\d{1,7}-\d$/.test(text)) return false;
  let sum = 0;
  const digits = text.slice(0, -2);
  for (let i = 0; i < digits.length; i++) {
    const digit = digits.charCodeAt(digits.length - 1 - i) - 48;
    const doubled = i % 2 === 0 ? digit * 2 : digit;
    sum += doubled > 9 ? doubled - 9 : doubled;
  }
  return (10 - (sum % 10)) % 10 === text.charCodeAt(text.length - 1) - 48;
}

/** An ICD-10 code by its shape: a letter, a digit, a digit or A or B, then up to four more. */
export const icd10Code = (text: string): boolean =>
  text.length <= 8 && /^[A-TV-Z]\d[0-9AB](\.?[0-9A-KXZ]{1,4})?$/.test(text);

/** Units as UCUM writes them. The case counts: `min` is a unit, `Min` and `MIN` are not. */
const UNITS = words(
  '% g mg ug mcg ng pg kg L dL mL uL fL mol mmol umol nmol pmol mEq U IU mIU uIU mU kU mmHg ' +
    'cm mm um s sec min h hr wk yr Cel degF pH cells bpm mOsm [iU] [pH] [degF] {cells} {ratio} ' +
    '{titer} {copies} m2 HPF LPF 1 24h 100 1.73m2 ratio titer',
);
/** The same in capitals, as older interfaces write them; only inside a unit with a `/`. */
const UNITS_UPPER: ReadonlySet<string> = new Set([...UNITS].map((unit) => unit.toUpperCase()));
/** Units that are also written alone in capitals. None is a name. */
const UNITS_UPPER_ALONE = words('MG UG MCG NG PG KG DL ML UL FL MMOL UMOL NMOL MEQ IU MIU MMHG');
const power = (part: string): boolean => /^10\*\d{1,2}$/.test(part);

/** A unit: a listed word, or parts between `/` that are each a listed word or `10*n`. */
export function unitText(text: string): boolean {
  if (text.length === 0 || text.length > 20) return false;
  if (UNITS.has(text) || UNITS_UPPER_ALONE.has(text) || power(text)) return true;
  if (!text.includes('/')) return false;
  const parts = text.split('/');
  return (
    parts.every((part) => UNITS.has(part) || power(part)) ||
    parts.every((part) => UNITS_UPPER.has(part) || power(part))
  );
}

/** Message codes of HL7 v2: the L1 list and the rest of the common ones. */
export const MESSAGE_CODES: ReadonlySet<string> = new Set([
  ...HL7_MESSAGE_TYPES,
  ...words('ORR OUL ORG MFK ADR RRA RRE RGV PPR REF RRI SRM SRR QCN NMD PEX OSR ORF RDR'),
]);
/** A trigger event: a letter and two digits. */
export const triggerEvent = (text: string): boolean => /^[A-Z]\d{2}$/.test(text);
/** A message structure: a listed code alone or with a trigger event, `ORU_R01`. */
export const messageStructure = (text: string): boolean =>
  text.length <= 7 &&
  MESSAGE_CODES.has(text.slice(0, 3)) &&
  (text.length === 3 || ((text[3] === '_' || text[3] === '^') && triggerEvent(text.slice(4))));

/** Group names of HL7 v2 written as XML (`ORU_R01.PATIENT_RESULT`). */
export const HL7_GROUPS = words(
  'PATIENT PATIENT_RESULT VISIT ORDER_OBSERVATION OBSERVATION ORDER ORDER_DETAIL SPECIMEN ' +
    'TIMING TIMING_QTY INSURANCE PROCEDURE RESPONSE COMMON_ORDER CONTAINER PATIENT_VISIT ' +
    'OBSERVATION_REQUEST RESOURCES FINANCIAL',
);

export const HL7_VERSIONS: readonly string[] = [
  ...['2.1', '2.2', '2.3', '2.3.1', '2.4', '2.5', '2.5.1'],
  ...['2.6', '2.7', '2.7.1', '2.8', '2.8.1', '2.8.2', '2.9'],
];
export const FHIR_RESOURCES: readonly string[] = [
  ...['Patient', 'Practitioner', 'PractitionerRole', 'Organization', 'Encounter', 'Observation'],
  ...['DiagnosticReport', 'ServiceRequest', 'Specimen', 'Coverage', 'Claim', 'Account', 'Bundle'],
  ...['MessageHeader', 'Condition', 'Procedure', 'MedicationRequest', 'AllergyIntolerance'],
  ...['Immunization', 'DocumentReference', 'Location', 'RelatedPerson', 'Composition'],
  ...['OperationOutcome', 'Appointment', 'Binary', 'Device', 'Medication'],
];
/** Code systems that are shown as they are: a fixed list, never the message's own text. */
export const KNOWN_SYSTEMS: readonly string[] = [
  'http://loinc.org',
  'http://snomed.info/sct',
  'http://unitsofmeasure.org',
  'http://hl7.org/fhir/sid/icd-10-cm',
  'http://www.nlm.nih.gov/research/umls/rxnorm',
  '2.16.840.1.113883.6.1',
  '2.16.840.1.113883.6.96',
];

/** The kinds of value that can be shown as they are, each with its own test. */
const AS_IS: Record<string, (text: string) => boolean> = {
  code: (text) =>
    loincCode(text) ||
    TEST_MNEMONICS.has(text) ||
    CODING_SYSTEMS.has(text) ||
    (text.length === 7 && /^HL7\d{4}$/.test(text)),
  diagnosis_code: (text) => icd10Code(text),
  unit: unitText,
  message_code: (text) => MESSAGE_CODES.has(text),
  trigger_event: triggerEvent,
  message_type: messageStructure,
  version: (text) => HL7_VERSIONS.includes(text),
  resource_type: (text) => FHIR_RESOURCES.includes(text),
  code_system: (text) => KNOWN_SYSTEMS.includes(text),
};

/** True when a value of a kind may be shown as it is. The view and the api's schema ask this. */
export function asIsAllowed(kind: string, text: string): boolean {
  return text.length > 0 && text.length <= 64 && (AS_IS[kind]?.(text) ?? false);
}
