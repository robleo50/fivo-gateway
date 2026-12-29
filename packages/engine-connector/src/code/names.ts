// Names of channel code that both the change check and the script reader know (moved here from
// the change check by M35 O2).

/** Names the check cannot follow: code made or found when the script runs. */
export const NOT_FOLLOWED = new Set([
  'eval',
  'Function',
  'forName',
  'getClass',
  'getMethod',
  'getMethods',
  'getDeclaredMethod',
  'getDeclaredMethods',
  'getConstructor',
  'getDeclaredConstructor',
  'newInstance',
  'invoke',
  'loadClass',
  'ClassLoader',
  'URLClassLoader',
  'defineClass',
  'JavaAdapter',
  'JavaImporter',
  'evaluateString',
  'evaluateReader',
  'compileString',
  'executeScript',
  'ScriptEngine',
  'ScriptEngineManager',
  'ScriptUtil',
  'JavaScriptUtil',
  'importScript',
  'constructor',
  '__proto__',
  'getDeclaredField',
  'setAccessible',
  'MethodHandles',
  'Proxy',
  'Reflect',
]);
/** A computed member of one of these can name any class or any global. */
export const ROOTS = new Set([
  'Packages',
  'java',
  'javax',
  'org',
  'com',
  'net',
  'this',
  'globalThis',
]);

/** Taken from the message, by name. */
export const MESSAGE_NAMES = new Set([
  'msg',
  'tmp',
  'message',
  'messageObject',
  'response',
  'reader',
]);

export const MESSAGE_OBJECT = 'connectorMessage';

// --- Names and words that may leave the script reader ------------------------------------
// Both lists work the same way round: only what is known to be harmless passes.

/** Parts of a name that say it holds a login, a key or a session. The one list of them. */
const LOGIN_PARTS = new Set([
  ...['pass', 'password', 'passwd', 'passphrase', 'pw', 'pwd', 'secret', 'secrets', 'token'],
  ...['tokens', 'key', 'keys', 'apikey', 'auth', 'oauth', 'authorization', 'authentication'],
  ...['cred', 'creds', 'credential', 'credentials', 'user', 'users', 'username', 'userid', 'usr'],
  ...['uid', 'login', 'logon', 'session', 'sess', 'sessionid', 'sig', 'signature', 'jwt'],
  ...['bearer', 'cert', 'certificate', 'private', 'otp', 'pin', 'salt', 'nonce', 'hmac', 'sas'],
]);
/** The same inside a name written without capitals: `dbpassword`, `accesskey`, `dbuser`. */
const LOGIN_INSIDE = /passw|passphrase|secret|token|apikey|credential|jwt|bearer|username|userid/;
const LOGIN_END = /(?:pass|pwd|pw|key|user|usr|login|auth|session|cert|sig)$/;

/** The words of a name: at `_`, `-`, `.`, digits and capitals. `DBUser` is db and user. */
function partsOf(name: string): string[] {
  return name.match(/[A-Z]+(?![a-z])|[A-Z]?[a-z]+/g) ?? [];
}

/**
 * Whether the name of a variable, a map key or a function says that it holds a login, a key or a
 * session. Its value is then never followed into a part of an address.
 */
export function namesLogin(name: string): boolean {
  if (name.length > 256) return true;
  const parts = partsOf(name).map((part) => part.toLowerCase());
  if (parts.includes('code') && parts.some((part) => part.startsWith('auth'))) return true;
  return (
    parts.some(
      (part) => LOGIN_PARTS.has(part) || LOGIN_INSIDE.test(part) || LOGIN_END.test(part),
    ) || LOGIN_INSIDE.test(parts.join(''))
  );
}

/** Everyday short words without a vowel. */
const SHORT_WORDS = new Set([
  ...['html', 'http', 'https', 'smtp', 'sftp', 'ftps', 'xslt', 'mllp', 'dcmtk'],
  ...['sqlexpress', 'mssqlserver'],
]);
/** The letters that follow each letter in everyday words and in two of them put together. */
const FOLLOWS: Readonly<Record<string, string>> = {
  ...{ a: 'bcdfgiklmnprstuvwxyz', b: 'abcehijlmorstuy', c: 'acehiklorstuy', d: 'abdegilmnorsuvwy' },
  ...{ e: 'abcdefghiklmnopqrstuvwxy', f: 'aefilorstuy', g: 'aeghilnorsuy', h: 'aeilmnortuy' },
  ...{ i: 'abcdefgklmnopqrstvxz', j: 'aeou', k: 'aefilnosuy', l: 'abcdefgiklmoprstuvy' },
  ...{ m: 'abeilmnopsuy', n: 'abcdefgiklmnoprstuvy', o: 'abcdefghiklmnoprstuvwxy' },
  ...{ p: 'adehiloprstuy', q: 'u', r: 'abcdefgiklmnopqrstuvwy', s: 'abcefhiklmnopqrstuwy' },
  ...{ t: 'abcefhilmoprstuwy', u: 'abcdefgiklmnoprstxy', v: 'aeiouy', w: 'abehiklnors' },
  ...{ x: 'aceioptuy', y: 'acdeilmnoprstwz', z: 'aeiloyz' },
};

/** Letters that can be a word: not a run of letters somebody or something drew. */
export function isWord(text: string): boolean {
  if (!/^(?:[a-z]{1,20}|[A-Z][a-z]{1,19}|[A-Z]{1,12})$/.test(text)) return false;
  const word = text.toLowerCase();
  if (word.length <= 3 || SHORT_WORDS.has(word)) return true;
  const vowels = word.match(/[aeiouy]/g)?.length ?? 0;
  if (vowels === 0) return false;
  if (/[bcdfghjklmnpqrstvwxz]{6}|[aeiouy]{5}/.test(word)) return false;
  if (word.length < 5) return !/q[^u]/.test(word);
  for (let i = 1; i < word.length; i += 1) {
    if (FOLLOWS[word[i - 1] as string]?.includes(word[i] as string) !== true) return false;
  }
  const share = vowels / word.length;
  return word.length < 7 || (share >= 0.25 && share <= 0.7);
}

/**
 * A part of a path that may leave: words joined with `-`, `_`, `.` or capitals, and at most one
 * short number or version (`v1`, `v2.1`, `R4`, `A04`). Anything else is taken for a key, an
 * identifier or a person: two numbers can be a day and a month.
 */
export function isPathWord(segment: string): boolean {
  if (segment.length === 0 || segment.length > 40) return false;
  const parts: string[] = [];
  let numbers = 0;
  // v2.1 is one version.
  const text = segment.replace(/(^|[-_])v?\d{1,2}\.\d{1,2}$/i, '$1v1');
  for (const piece of text.split(/[-_.]/)) {
    if (/^(?:\d{1,2}|[A-Za-z]\d{1,2})$/.test(piece)) numbers += 1;
    else if (/^(?:hl7|x12)$/i.test(piece)) numbers += 0;
    else if (/^(?:[a-z]+|[A-Z]+)$/.test(piece)) parts.push(piece);
    // patientOrders, PatientOrders: humps of two letters or more.
    else if (/^(?:[a-z]{2,}|[A-Z][a-z]+)(?:[A-Z][a-z]+)*$/.test(piece)) {
      parts.push(...(piece.match(/[A-Z]?[a-z]+/g) ?? []));
    } else return false;
  }
  const count = parts.length + numbers;
  if (numbers > 1 || count > 5) return false;
  if (count > 1 && parts.some((part) => part.length < 2)) return false;
  return areWords(parts);
}

function areWords(parts: readonly string[]): boolean {
  // qd-wx-kz-rt, AbCxZe: pieces too short to say anything are no words when there are many.
  if (parts.length >= 3 && parts.join('').length < parts.length * 3) return false;
  if (parts.filter((part) => part.length > 1 && !/[aeiouy]/i.test(part)).length > 2) return false;
  return parts.every(isWord);
}

/**
 * The name of a host's label, a channel, a template or a variable: as a
 * part of a path, with up to two numbers of at most four digits anywhere in it (`labdb01`,
 * `orders_2024`), and short forms (`lisprd`).
 */
export function isPlainName(name: string, maxParts = 8): boolean {
  if (name.length === 0 || name.length > 64) return false;
  if (/\d{5}/.test(name)) return false;
  // hl7 and x12 are words with a digit.
  const text = name.replace(/hl7|x12|db2/gi, '-');
  // A digit inside a word: lab01x9, never a name but often a key.
  if (/\d[A-Za-z]/.test(text)) return false;
  if ((text.match(/\d+/g) ?? []).length > 2) return false;
  const parts: string[] = [];
  for (const run of text.match(/[A-Za-z]+/g) ?? []) {
    if (/^[A-Z]{1,20}$/.test(run)) parts.push(run);
    else {
      const humps = partsOf(run);
      // aXbQz: capitals that make no humps.
      if (humps.length > 1 && humps.some((hump) => hump.length < 2)) return false;
      // Three humps or more: words of three letters on average, the longer ones real.
      if (humps.length > 2) {
        if (run.length < humps.length * 3) return false;
        if (humps.filter((hump) => /^[A-Z]{2}/.test(hump)).length > 2) return false;
        if (humps.some((hump) => hump.length > 4 && !isWord(hump))) return false;
      }
      parts.push(...humps);
    }
  }
  if (parts.length > maxParts) return false;
  if (parts.length >= 4 && parts.join('').length < parts.length * 3) return false;
  if (parts.filter((part) => part.length > 4 && !/[aeiouy]/i.test(part)).length > 1) return false;
  return parts.every((part) => {
    if (part.length > 20) return false;
    return part.length <= 8 ? !/^[^aeiouy]{8}$/i.test(part) : isWord(part) || isWord(lower(part));
  });
}
const lower = (text: string): string => text.toLowerCase();

const MONTH = '(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]{0,6}';
/** 2_3_80, 2 Jan 1980, Jan 2 1980: a day somebody was born. */
const SHORT_DATE = new RegExp(
  `(?<!\\d)\\d{1,2}[-_. ]\\d{1,2}[-_. ]\\d{2}(?!\\d)|` +
    `\\d[-_. ]?${MONTH}[-_. ]?\\d\\d|(?<![a-z])${MONTH}[-_. ]?\\d{1,2}[-_. ]\\d\\d`,
  'i',
);

/**
 * A name a person gave to a part of the set-up: a table, a procedure, a schema, a database, an
 * instance. It is judged by its digits and not by its words: `tblOrders`, `PGxResults` and
 * `lkpProviders` are no words, and a key is found in a web path, not where SQL wants a table.
 */
export function isSetUpName(name: string, maxDigits = 4): boolean {
  if (name.length === 0 || name.length > 64 || /\d{5}/.test(name)) return false;
  if ((name.match(/\d/g) ?? []).length > maxDigits) return false;
  if ((name.match(/[A-Za-z](?=\d)|\d(?=[A-Za-z])/g) ?? []).length > 3) return false;
  // A long word with several numbers is a key; PatientOrders2024 has one.
  const isMix = (word: string): boolean =>
    word.length >= 16 &&
    (word.match(/\d/g) ?? []).length >= 3 &&
    (word.match(/\d+/g) ?? []).length > 1;
  return !SHORT_DATE.test(name) && !name.split(/[ _.-]/).some(isMix);
}

/**
 * A part of a folder that a script writes out: names as above with one space between them
 * (`ANALYZER-6300C V7 DEV`), each with at most four digits and five in all. No option
 * (` -user`) and no word for a password: what follows them is no folder.
 */
export function isFolderName(segment: string): boolean {
  if (!isSetUpName(segment, 5)) return false;
  const words = segment.split(' ');
  return words.every(
    (word) =>
      /^[A-Za-z0-9_][A-Za-z0-9_$#.-]*$/.test(word) &&
      isSetUpName(word) &&
      (words.length === 1 || !/^(?:pass(?:word|wd|phrase)?|pwd?|secret|token)$/i.test(word)),
  );
}

/** A host: an address of numbers, or labels that are plain names. */
export function isPlainHost(host: string): boolean {
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || /^[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*$/.test(host)) {
    return host.length <= 45;
  }
  if (host.length > 253) return false;
  return host
    .split('.')
    .every((label) => /^ip(?:-\d{1,3}){4}$/.test(label) || isPlainName(label, 6));
}
