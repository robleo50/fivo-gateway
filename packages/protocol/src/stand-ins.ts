/**
 * M30 L4a: stand-ins. A stand-in takes the place of a real patient, visit, accession, order,
 * account, insurance, policy or claim number, or of a doctor's number, in what an agent sees.
 * A code that is on no list gets one too (`COD-`). It is random: never calculated from the real number and never a hash of it. The table that
 * links the two lives on the gateway host only (apps/gateway/src/stand-in-table.ts).
 *
 * Pure: no engine, no disk, no node:crypto. The random source is passed in.
 */

/** The kinds of number that get a stand-in (the approved Safe view table). */
export const STAND_IN_KINDS = [
  'patient',
  'visit',
  'accession',
  'order',
  'account',
  'insurance',
  'policy',
  'claim',
  'doctor',
  'code',
] as const;
export type StandInKind = (typeof STAND_IN_KINDS)[number];

export const STAND_IN_PREFIX: Readonly<Record<StandInKind, string>> = {
  patient: 'PAT',
  visit: 'VIS',
  accession: 'ACC',
  order: 'ORD',
  account: 'ACT',
  insurance: 'INS',
  policy: 'POL',
  claim: 'CLM',
  doctor: 'DOC',
  code: 'COD',
};

/** 32 characters (no I, L, O, U): one character is five random bits, with no bias. */
export const STAND_IN_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
/** Eight characters: 32^8, about 1.1e12 per kind. A table of 100,000 never runs out. */
export const STAND_IN_LENGTH = 8;
export const STAND_IN_PATTERN = /^(PAT|VIS|ACC|ORD|ACT|INS|POL|CLM|DOC|COD)-[0-9A-HJKMNP-TV-Z]{8}$/;

/** A real number longer than this is not an identifier: it gets no stand-in and is hidden. */
export const STAND_IN_MAX_REAL_LENGTH = 128;

/** A uniform whole number from 0 up to, not including, `below`. */
export type RandomInt = (below: number) => number;

/** What the view builder asks of the gateway's table. */
export interface StandIns {
  /**
   * The stand-in of a real value of a kind: the same one every time, made when new. `doubt`
   * is the caller's reason to doubt that the value is what its field says. In L4a nothing
   * depends on it: every caller gets the stand-in. L4b must hide such a value before it ever
   * shows a real number.
   */
  standIn(kind: StandInKind, real: string, doubt?: StandInDoubt): string;
}

/** `possible_ssn`: nine digits in a number field whose type is not given. */
export type StandInDoubt = 'possible_ssn';

/** A new random stand-in of a kind. The caller checks it against the ones in use. */
export function makeStandIn(kind: StandInKind, random: RandomInt): string {
  let tail = '';
  for (let i = 0; i < STAND_IN_LENGTH; i++) {
    const n = random(STAND_IN_ALPHABET.length);
    if (!Number.isInteger(n) || n < 0 || n >= STAND_IN_ALPHABET.length) {
      throw new Error('random source out of range');
    }
    tail += STAND_IN_ALPHABET.charAt(n);
  }
  return `${STAND_IN_PREFIX[kind]}-${tail}`;
}

/** The kind a text names when it has the exact shape of a stand-in, otherwise null. */
export function standInKindOf(text: string): StandInKind | null {
  if (text.length !== STAND_IN_LENGTH + 4 || !STAND_IN_PATTERN.test(text)) return null;
  const prefix = text.slice(0, 3);
  return STAND_IN_KINDS.find((kind) => STAND_IN_PREFIX[kind] === prefix) ?? null;
}
