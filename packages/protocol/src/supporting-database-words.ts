/**
 * M30 L6: the lists and patterns the screener of a supporting database blocks a column by.
 *
 * One file, read by the function inside the customer's database (supporting-database-setup.ts
 * writes these texts into its body) and by the gateway, so the two cannot drift apart. Every
 * pattern is written for both PostgreSQL and JavaScript, for plain ASCII, without a backslash,
 * and is matched without regard to case.
 *
 * A match only ever blocks. The names are common first and last names of the United States;
 * none stands for a real person.
 */

const FIRST_NAMES =
  'james john robert michael william david richard joseph thomas charles christopher daniel ' +
  'matthew anthony mark donald steven paul andrew joshua kenneth kevin brian george timothy ' +
  'ronald edward jason jeffrey ryan jacob gary nicholas eric jonathan stephen larry justin ' +
  'scott brandon benjamin samuel gregory alexander frank patrick raymond jack dennis jerry ' +
  'tyler aaron jose adam nathan henry douglas zachary peter kyle noah ethan jeremy walter ' +
  'christian keith roger terry austin sean gerald carl dylan harold jordan jesse bryan lawrence ' +
  'arthur gabriel bruce logan juan albert willie elijah wayne randy vincent mason roy ralph ' +
  'bobby russell philip eugene carlos luis miguel jorge pedro manuel francisco antonio liam ' +
  'oliver lucas mateo ' +
  'mary patricia jennifer linda elizabeth barbara susan jessica sarah karen lisa nancy betty ' +
  'sandra margaret ashley kimberly emily donna michelle carol amanda melissa deborah stephanie ' +
  'rebecca sharon laura cynthia dorothy amy kathleen angela shirley emma brenda pamela nicole ' +
  'anna samantha katherine christine helen debra rachel carolyn janet maria catherine heather ' +
  'diane olivia julie joyce victoria ruth virginia lauren kelly christina joan evelyn judith ' +
  'andrea hannah megan cheryl jacqueline martha madison teresa gloria sara janice ann kathryn ' +
  'abigail sophia frances jean alice judy isabella julia grace denise amber doris marilyn ' +
  'danielle beverly charlotte natalie theresa diana brittany kayla alexis lori marie carmen ' +
  'rosa ana guadalupe luz ava mia amelia';

const LAST_NAMES =
  'smith johnson williams brown jones garcia miller davis rodriguez martinez hernandez lopez ' +
  'gonzalez gonzales wilson anderson taylor moore jackson martin lee perez thompson white harris ' +
  'sanchez clark ramirez lewis robinson walker young allen king wright torres nguyen hill flores ' +
  'green adams nelson baker hall rivera campbell mitchell carter roberts gomez phillips evans ' +
  'turner diaz parker cruz edwards collins reyes stewart morris morales murphy cook rogers ' +
  'gutierrez ortiz morgan cooper peterson bailey reed howard ramos kim cox ward richardson ' +
  'watson brooks chavez wood bennett gray mendoza ruiz hughes price alvarez castillo sanders ' +
  'patel myers long ross foster jimenez powell jenkins perry sullivan bell coleman butler ' +
  'henderson barnes gonzales fisher vasquez simmons romero patterson hamilton graham reynolds ' +
  'griffin wallace moreno west cole hayes bryant herrera gibson ellis tran medina aguilar ' +
  'stevens murray ford castro marshall owens harrison fernandez mcdonald woods washington ' +
  'kennedy wells vargas chen freeman webb tucker guzman burns crawford olson simpson porter ' +
  'hunter gordon mendez silva shaw snyder dixon munoz hunt hicks holmes palmer wagner black ' +
  'robertson boyd stone salazar fox warren mills meyer rice schmidt garza daniels ferguson ' +
  'nichols stephens soto weaver gardner payne kelley dunn hawkins';

/** Common first and last names, in lower case, each once. */
export const SCREENER_COMMON_NAMES: readonly string[] = [
  ...new Set(`${FIRST_NAMES} ${LAST_NAMES}`.split(' ')),
].sort();

const MONTHS = '(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)';

/** What a value must not look like. Each is counted by the screener and blocks at one hit. */
export const SCREENER_VALUE_PATTERNS = {
  /** Five digits in a row: a ZIP code, a record number, an account. */
  digits: '[0-9]{5}',
  date:
    '[0-9]{1,4}[-/.][0-9]{1,2}[-/.][0-9]{1,4}' +
    `|(^|[^a-z])${MONTHS}[a-z]*[^a-z0-9]{0,3}[0-9]` +
    `|[0-9][^a-z0-9]{0,3}${MONTHS}`,
  ssn: '[0-9]{3}[^0-9a-z]{0,2}[0-9]{2}[^0-9a-z]{0,2}[0-9]{4}',
  phone: '[0-9]{3}[^0-9a-z]{0,3}[0-9]{4}',
  /** An e-mail address, a web address or a network address. */
  address: '@|://|www[.]|[0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,3}',
  /** A whole word that is a common name; a digit or a sign ends a word too. */
  name: `(^|[^a-z])(${SCREENER_COMMON_NAMES.join('|')})([^a-z]|$)`,
  /** More than one word: a space, a list sign, or anything outside plain printable ASCII. */
  words: '[^!-~]|[,;&|]',
} as const;
export type ScreenerValuePattern = keyof typeof SCREENER_VALUE_PATTERNS;

/** Words that block a column wherever they stand in its name or comment. */
const PERSONAL_PARTS = [
  'patient',
  'name',
  'birth',
  'doctor',
  'physician',
  'provider',
  'clinic',
  'hospital',
  'facility',
  'practice',
  'site',
  'address',
  'street',
  'county',
  'phone',
  'mobile',
  'mail',
  'postal',
  'postcode',
  'zipcode',
  'accession',
  'account',
  'insur',
  'policy',
  'member',
  'subscriber',
  'beneficiar',
  'guarantor',
  'guardian',
  'relative',
  'mother',
  'father',
  'spouse',
  'contact',
  'social',
  'passport',
  'licen[cs]e',
  'vehicle',
  'device',
  'serial',
  'photo',
  'picture',
  'finger',
  'biometric',
  'gender',
  'ethnic',
  'relig',
  'marital',
  'death',
  'deceas',
  'diagnos',
  'medical',
  'encounter',
  'visit',
  'remark',
  'employer',
  'occupation',
  'location',
  'client',
  'customer',
  'person',
  'signature',
  'website',
  'record[^a-z]{0,3}(no|nr|num|id|key)',
];

/** Shorter words, that block only as a whole word (`age`, but not `message`). */
const PERSONAL_WORDS = [
  'zip',
  'dob',
  'dod',
  'ssn',
  'mrn',
  'npi',
  'dea',
  'pid',
  'pt',
  'pat',
  'sex',
  'age',
  'race',
  'city',
  'town',
  'note',
  'notes',
  'comment',
  'comments',
  'fax',
  'tel',
  'cell',
  'plate',
  'vin',
  'url',
  'ip',
  'kin',
  'dr',
  'md',
  'pcp',
  'nm',
  'initials',
  'acct',
  'addr',
  'loc',
  'acc',
  'user',
  'author',
];

/** The pattern a column's name and comment are held against, after `personalText`. */
export const SCREENER_PERSONAL_PATTERN =
  `${PERSONAL_PARTS.join('|')}` +
  `|(^|[^a-z])(${PERSONAL_WORDS.join('|')})([^a-z]|$)` +
  '|^(first|last|middle|mid|mi|given|family|full)$';

/** A name as the pattern reads it: `PatientZip` is `patient_zip`. ASCII only, as in the function. */
export const personalText = (text: string): string =>
  text.replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/[A-Z]/g, (letter) => letter.toLowerCase());

const personal = new RegExp(SCREENER_PERSONAL_PATTERN);
/** True when a column's name or comment holds a listed word. */
export const holdsPersonalWord = (text: string): boolean => personal.test(personalText(text));

const valuePatterns = Object.entries(SCREENER_VALUE_PATTERNS).map(
  ([key, pattern]) => [key as ScreenerValuePattern, new RegExp(pattern, 'i')] as const,
);
/** The patterns a value matches. */
export const valuePatternsOf = (value: string): ScreenerValuePattern[] =>
  valuePatterns.filter(([, pattern]) => pattern.test(value)).map(([key]) => key);
