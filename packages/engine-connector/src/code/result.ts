import { HOST } from './address';
import { isFolderName, isPathWord, isPlainHost, isPlainName, isSetUpName } from './names';

// What may leave the script reader (M35 O2, design "What leaves the gateway"): the closed result
// type and the one function every result goes through. Each string has a pattern and a length.
// What does not fit is dropped and counted, never cut and passed on. Nothing here ever holds a
// piece of a script: no text, no literal that is not an address or a name, no error text.

export const SCRIPT_KINDS = [
  'deploy',
  'undeploy',
  'preprocessor',
  'postprocessor',
  'attachment',
  'batch',
  'global_deploy',
  'global_undeploy',
  'global_preprocessor',
  'global_postprocessor',
  'filter',
  'transformer',
  'response_transformer',
  /** The script of a JavaScript or database connector. */
  'connector_script',
  /** The script a Database Reader runs after each message. */
  'after_script',
  /** The SQL field of a database connector, and the one that runs after each message. */
  'statement',
  'after_statement',
] as const;
export type ScriptKind = (typeof SCRIPT_KINDS)[number];

export const USE_KINDS = ['database', 'web', 'file', 'mail', 'network', 'channel'] as const;
export type UseKind = (typeof USE_KINDS)[number];

export const OPERATIONS = ['read', 'write', 'delete', 'send', 'call', 'not_known'] as const;
export type Operation = (typeof OPERATIONS)[number];

/** Why an address is not known. */
export const NOT_KNOWN_REASONS = [
  /** Taken from the message, or made by code that only runs on the engine. */
  'built_at_run_time',
  /** Nothing Fivo reads gives the variable a value. */
  'variable_not_found',
  /** There is a value, but the reader does not know its form or where it is kept. */
  'not_read',
  /** There is a value that may identify a person or be a key: it stays on the gateway. */
  'not_shown',
] as const;
export type NotKnownReason = (typeof NOT_KNOWN_REASONS)[number];

/** Why a script was not read, or not to its end. */
export const NOT_READ_REASONS = [
  'too_large',
  'not_readable',
  'code_at_run_time',
  'function_not_found',
  'unknown_library',
  /** A class or a thing the reader does not know: it may send or read anything. */
  'unknown_class',
  'starts_a_program',
  'outside_file',
  'unknown_step',
] as const;
export type NotReadReason = (typeof NOT_READ_REASONS)[number];

export interface ScriptPlace {
  kind: ScriptKind;
  /** The number of the connector (its metaDataId); none for a channel script. */
  connector?: number;
  /** The number of the step or rule; inside an iterator, the numbers from the outside in. */
  step?: number[];
}

export interface AddressParts {
  scheme?: string;
  host?: string;
  port?: number;
  /** The named instance of a SQL Server: two instances of one server are two databases. */
  instance?: string;
  database?: string;
  path?: string;
  folder?: string;
  /** The path or the folder goes on, with a part that is not known or not shown. */
  cut?: true;
  channel?: string;
  channelId?: string;
}

export interface CodeUse {
  place: ScriptPlace & {
    /** The code template the call stands in; `line` is then a line of the template. */
    template?: string;
  };
  line?: number;
  /** False when the step, the connector or the rule is switched off. */
  on: boolean;
  kind: UseKind;
  operation: Operation;
  address: AddressParts;
  /** Without letter case unless the script quotes the name. For `call`: the procedure. */
  tables: string[];
  /** Tables whose name is built when the script runs. */
  tablesNotKnown: number;
  /** `not_known`: a part of the address is missing; the parts that are there are known. */
  sure: 'found' | 'likely' | 'not_known';
  /** The script can use any one of several addresses; each is a use of its own. */
  oneOf: boolean;
  reason?: NotKnownReason;
  /** The variable or map key the missing part is held in. */
  variable?: string;
}

export interface ScriptRead {
  place: ScriptPlace;
  on: boolean;
  /**
   * `uses`: read to its end, with uses. `no_use`: read to its end, and it uses nothing.
   * `not_read`: not read, or not to its end; uses that were found are still listed.
   */
  state: 'uses' | 'no_use' | 'not_read';
  reason?: NotReadReason;
}

export interface CodeUses {
  scripts: ScriptRead[];
  uses: CodeUse[];
  dropped: {
    /** Values that did not fit their pattern. */
    values: number;
    /** Uses beyond the limit. */
    uses: number;
    /** Tables beyond the limit. */
    tables: number;
    /** Further values a variable can have, beyond the limit. */
    alternatives: number;
  };
}

/**
 * Raised whenever the reader's answer to the same code changes (a new class, a new rule for a
 * name). The gateway then reads every channel again and the hub sees which reader gave a row.
 */
export const CODE_READER_VERSION = 3;

export const RESULT_LIMITS = { maxTables: 50, maxUses: 500, maxStepDepth: 8 } as const;

const SCHEMES = new Set(['http', 'https', 'ftp', 'ftps', 'sftp', 'smb']);
const IPV6 = /^[0-9A-Fa-f:.]{2,45}$/;
const NAME = /^[A-Za-z0-9_][A-Za-z0-9_$#.-]{0,127}$/;
const PATH = /^(?:\/[A-Za-z0-9_.-]{1,40}){1,16}$/;
const FOLDER = /^(?:[A-Za-z]:)?\/?(?:[A-Za-z0-9_$#. -]{1,64}(?:\/[A-Za-z0-9_$#. -]{1,64}){0,15})?$/;
/** What an engine takes for a channel's name. */
const CHANNEL = /^[A-Za-z0-9_][A-Za-z0-9 _-]{0,63}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const TABLE_PART = /^[A-Za-z_][A-Za-z0-9_$ -]{0,127}$/;
const VARIABLE = /^[A-Za-z_$][A-Za-z0-9_$.-]{0,63}$/;
const TEMPLATE = /^[A-Za-z0-9_][A-Za-z0-9 _.()-]{0,127}$/;

/**
 * A name that may point to a person or be a key: a long run of digits, a date, the shape of a
 * social security number, or a long mix of letters and digits. `oneNumber`: a long name of the
 * set-up with one number in it (`PatientOrders2024`) is no mix.
 */
export function looksPersonal(text: string, oneNumber = false): boolean {
  if (text.length > 256) return true;
  if (/\d{6}/.test(text)) return true;
  if (/(?:19|20)\d\d[-_. ]\d{1,2}[-_. ]\d{1,2}(?!\d)/.test(text)) return true;
  if (/(?<!\d)\d{1,2}[-_. ]\d{1,2}[-_. ](?:19|20)\d\d/.test(text)) return true;
  if (/\d{3}[-_. ]\d{2}[-_. ]\d{4}/.test(text)) return true;
  for (const word of text.split(/[ _.-]/)) {
    if (word.length < 16 || (oneNumber && /^\D*\d+\D*$/.test(word))) continue;
    let digits = 0;
    for (const ch of word) if (ch >= '0' && ch <= '9') digits += 1;
    if (digits >= 3 && digits < word.length) return true;
  }
  return false;
}

const isPlain = (text: string, pattern: RegExp): boolean =>
  text.length <= 1_024 && pattern.test(text) && !looksPersonal(text);
const isName = (text: string, pattern: RegExp, maxParts?: number): boolean =>
  isPlain(text, pattern) && isPlainName(text, maxParts);
/** A table, a database: judged as it is written, by its digits. */
const isGiven = (text: string, pattern: RegExp): boolean =>
  text.length <= 1_024 && pattern.test(text) && !looksPersonal(text, true) && isSetUpName(text);
const everyPart = (text: string, pattern: RegExp, fits: (part: string) => boolean): boolean =>
  text.length <= 1_024 &&
  pattern.test(text) &&
  text
    .replace(/^[A-Za-z]:/, '')
    .split('/')
    .every((part) => part === '' || (fits(part) && !looksPersonal(part, fits === isFolderName)));

const FITS: { readonly [K in keyof AddressParts]-?: (value: AddressParts[K]) => boolean } = {
  scheme: (v) => typeof v === 'string' && SCHEMES.has(v),
  host: (v) =>
    typeof v === 'string' && v.length <= 253 && (HOST.test(v) || IPV6.test(v)) && isPlainHost(v),
  port: (v) => typeof v === 'number' && Number.isInteger(v) && v >= 1 && v <= 65_535,
  instance: (v) => typeof v === 'string' && isGiven(v, NAME),
  database: (v) => typeof v === 'string' && isGiven(v, NAME),
  path: (v) => typeof v === 'string' && everyPart(v, PATH, isPathWord),
  folder: (v) => typeof v === 'string' && v !== '' && everyPart(v, FOLDER, isFolderName),
  cut: (v) => v === true,
  channel: (v) => typeof v === 'string' && isName(v, CHANNEL),
  channelId: (v) => typeof v === 'string' && UUID.test(v),
};
const ADDRESS_FIELDS = Object.keys(FITS) as (keyof AddressParts)[];

const isCount = (value: number | undefined): value is number =>
  value !== undefined && Number.isInteger(value) && value >= 0 && value <= 1_000_000;

function placeOf(place: ScriptPlace): ScriptPlace {
  const out: ScriptPlace = { kind: place.kind };
  if (isCount(place.connector)) out.connector = place.connector;
  if (place.step !== undefined && place.step.every(isCount)) {
    out.step = place.step.slice(0, RESULT_LIMITS.maxStepDepth);
  }
  return out;
}

/** The one exit: a new object with the fields of the type and nothing else. */
export function checkedResult(found: CodeUses): CodeUses {
  const dropped = { ...found.dropped };
  const uses: CodeUse[] = [];
  for (const use of found.uses) {
    if (uses.length >= RESULT_LIMITS.maxUses) {
      dropped.uses += 1;
      continue;
    }
    const address: AddressParts = {};
    let reason = use.reason;
    let lost = false;
    for (const field of ADDRESS_FIELDS) {
      const value = use.address[field];
      if (value === undefined) continue;
      if ((FITS[field] as (v: unknown) => boolean)(value)) {
        Object.assign(address, { [field]: value });
      } else {
        dropped.values += 1;
        lost = true;
        reason ??= 'not_shown';
      }
    }
    const tables: string[] = [];
    let tablesNotKnown = use.tablesNotKnown;
    for (const table of use.tables) {
      if (tables.length >= RESULT_LIMITS.maxTables) dropped.tables += 1;
      else if (table.split('.').every((part) => isGiven(part, TABLE_PART))) tables.push(table);
      else {
        dropped.values += 1;
        tablesNotKnown += 1;
      }
    }
    const place: CodeUse['place'] = placeOf(use.place);
    let line = use.line;
    if (use.place.template !== undefined) {
      if (isName(use.place.template, TEMPLATE)) place.template = use.place.template;
      else {
        // Without the template's name its line would point into the script.
        dropped.values += 1;
        line = undefined;
      }
    }
    const sure = lost ? 'not_known' : use.sure;
    const out: CodeUse = {
      place,
      on: use.on,
      kind: use.kind,
      operation: use.operation,
      address,
      tables,
      tablesNotKnown,
      sure,
      oneOf: use.oneOf,
    };
    if (isCount(line)) out.line = line;
    if (sure === 'not_known') {
      out.reason = reason ?? 'not_read';
      if (use.variable !== undefined) {
        if (isName(use.variable, VARIABLE)) out.variable = use.variable;
        else dropped.values += 1;
      }
    }
    uses.push(out);
  }
  const scripts = found.scripts.map((script): ScriptRead => {
    const out: ScriptRead = { place: placeOf(script.place), on: script.on, state: script.state };
    if (script.state === 'not_read') out.reason = script.reason ?? 'not_readable';
    return out;
  });
  return { scripts, uses, dropped };
}
