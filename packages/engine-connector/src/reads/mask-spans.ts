/**
 * M38 C0a: where the secrets of a text stand (openspec/changes/m38-secret-mask-and-edits).
 * mask.ts puts the mask word there; this file only finds the places. Nothing here logs or
 * throws, and no regular expression runs over an unbounded text with a nested repeat: every
 * scan is linear, or counts its steps against a budget and then fails closed.
 */

/** `[from, to)` of a text. */
export interface Span {
  from: number;
  to: number;
}

/** Login calls: how far one call is read, and the steps one text may cost in all. */
export const LOGIN_LIMITS = {
  maxCallChars: 20_000,
  maxSteps: 8_000_000,
  maxTemplateDepth: 8,
  /** M38 C0a2: the steps of following variables, and how many copies one is followed over. */
  maxFlowSteps: 8_000_000,
  maxCopies: 32,
} as const;

export const SECRET_NAME =
  /(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|apikey|auth(?:orization)?|credential|private[_-]?key|access[_-]?key|client[_-]?secret|bearer|sas|signature)/i;

/** `push` of a list of any length (a spread of a very long one overflows the stack). */
function append<X>(list: X[], items: readonly X[]): void {
  for (const item of items) list.push(item);
}

const isWordChar = (c: string): boolean => /[A-Za-z0-9_$]/.test(c);
const isQuote = (c: string): boolean => c === "'" || c === '"' || c === '`';

// ---------------------------------------------------------------------------------------
// Login calls
// ---------------------------------------------------------------------------------------

interface Literal extends Span {
  /** The argument of the call it stands in, from 0. */
  arg: number;
  body: string;
  /** The key of a map or property lookup (`$cfg('db.user')`): not a secret itself. */
  key: boolean;
  number: boolean;
}

interface Call {
  name: string;
  /** The word before the name's dot: `DriverManager` in `DriverManager.getConnection`. */
  receiver: string;
  args: number;
  literals: readonly Literal[];
  /** The text of the first argument, for calls that name what they set. */
  first: string;
}

/** Which arguments are the login: from one, up to another (all that follow when left out). */
interface LoginArgs {
  from: number;
  to?: number;
  /** A bare number there is no login (a map value, a timeout). */
  noNumbers?: true;
}
type Rule = (call: Call) => LoginArgs | undefined;

const all: Rule = () => ({ from: 0 });
const atLeast =
  (args: number, from = 0): Rule =>
  (call) =>
    call.args >= args ? { from } : undefined;
const bodyOf = (call: Call, arg: number): string =>
  call.literals
    .filter((literal) => literal.arg === arg)
    .map((literal) => literal.body)
    .join('');
const isJdbc = (text: string): boolean => /^\s*jdbc:/i.test(text);

/** Either mask word (mask.ts MASK, DEFINITION_MASK): a masked text is read again as it was. */
const MASK_WORD = /\*\*\*masked\*\*\*|__FIVO_MASKED__/;

/** `user:password` built for a Basic header: only when the literals hold the colon. */
const basicPair: Rule = (call) =>
  call.literals.some((literal) => literal.body.includes(':') || MASK_WORD.test(literal.body))
    ? { from: 0, noNumbers: true }
    : undefined;

/** `setHeader('X-Api-Key', 'value')`: a secret when the first argument names one. */
const keyed: Rule = (call) =>
  SECRET_NAME.test(call.first) ||
  /(?:user(?:[._-]?(?:name|id))?['"`]?|principal)\s{0,20}$/i.test(call.first)
    ? { from: 1, noNumbers: true }
    : undefined;

/**
 * The calls that take a login, by the method's or the constructor's name, with the argument
 * the login starts at. Signatures: Mirth's own from its user API (DatabaseConnectionFactory,
 * SMTPConnection); JDBC, java.net, JavaMail, JMS, JSch, sshj, Commons Net, HttpClient, jCIFS and
 * the MongoDB driver from their published API. A name with several signatures is told apart
 * by its receiver and the number of arguments; when that is not certain, more is masked.
 */
const LOGIN_CALLS: Readonly<Record<string, Rule>> = {
  // (driver, address), (driver, address, Properties), (driver, address, user, password).
  createDatabaseConnection: atLeast(3, 2),
  // Mirth's, as above; or JMS (user, password).
  createConnection: (call) => {
    if (call.args >= 3) return { from: 2 };
    if (call.receiver === 'DatabaseConnectionFactory' || call.args < 2) return undefined;
    return isJdbc(bodyOf(call, 1)) ? undefined : { from: 0 };
  },
  createQueueConnection: atLeast(2),
  createTopicConnection: atLeast(2),
  createXAConnection: atLeast(2),
  createContext: atLeast(2),
  // DriverManager (url), (url, Properties), (url, user, password); DataSource (user, password).
  getConnection: (call) => {
    if (call.args >= 3) return { from: 1 };
    if (call.args < 2) return undefined;
    return call.receiver === 'DriverManager' || isJdbc(bodyOf(call, 0)) ? { from: 1 } : { from: 0 };
  },
  // Setters.
  setPassword: all,
  setPasswd: all,
  setPwd: all,
  setPassphrase: all,
  setPassPhrase: all,
  setKeyPassword: all,
  setKeyStorePassword: all,
  setTrustStorePassword: all,
  setUser: all,
  setUsername: all,
  setUserName: all,
  setUserId: all,
  setUserID: all,
  setLogin: all,
  setCredentials: all,
  setClientSecret: all,
  setSecretKey: all,
  setAccessKey: all,
  setApiKey: all,
  setToken: all,
  setBearerAuth: all,
  setBasicAuth: all,
  setAuthentication: atLeast(2),
  // Constructors and factories of a login.
  PasswordAuthentication: all,
  UsernamePasswordCredentials: all,
  UsernamePasswordAuthenticationToken: all,
  NTCredentials: all,
  NtlmPasswordAuthentication: all,
  NtlmPasswordAuthenticator: all,
  AuthenticationContext: all,
  BasicAWSCredentials: all,
  BasicSessionCredentials: all,
  AwsBasicCredentials: all,
  createCredential: all,
  createPlainCredential: all,
  createScramSha1Credential: all,
  createScramSha256Credential: all,
  // Mirth (host, port[, timeout], useAuthentication, secure, user, password, from).
  SMTPConnection: (call) =>
    call.args >= 7 ? { from: call.args - 3, to: call.args - 1 } : undefined,
  // JSch (host), (user, host), (user, host, port).
  getSession: (call) => (call.args >= 2 ? { from: 0, to: 1 } : undefined),
  // JSch (key), (key, passphrase), (key, public key, passphrase).
  addIdentity: atLeast(2, 1),
  // Commons Net, and any client with (user, password[, account]).
  login: atLeast(2),
  authenticate: atLeast(2),
  // sshj and Ganymed.
  authPassword: all,
  authPublickey: atLeast(2),
  authenticateWithPassword: all,
  authenticateWithPublicKey: all,
  // JavaMail (user, password), (host, user, password), (host, port, user, password).
  connect: (call) => {
    if (call.args >= 4) return { from: 2 };
    if (call.args === 3) return { from: 1 };
    if (call.args < 2) return undefined;
    const second = bodyOf(call, 1);
    return second !== '' && !/^\d+$/.test(second) ? { from: 0 } : undefined;
  },
  // Basic-auth builders: Mirth FileUtil.encode, java.util, Commons Codec, javax.xml.bind.
  encode: basicPair,
  encodeToString: basicPair,
  encodeBase64: basicPair,
  encodeBase64String: basicPair,
  encodeBase64URLSafeString: basicPair,
  printBase64Binary: basicPair,
  btoa: basicPair,
  basic: (call) => (call.receiver === 'Credentials' ? { from: 0 } : undefined),
  // Calls that name what they set.
  setRequestProperty: keyed,
  addRequestProperty: keyed,
  setHeader: keyed,
  addHeader: keyed,
  header: keyed,
  setProperty: keyed,
  addProperty: keyed,
  put: keyed,
};

const LOGIN_NAME = new RegExp(
  // Longest first, so that a name is not read as the start of another.
  `(?<![A-Za-z0-9_$])(?:${Object.keys(LOGIN_CALLS)
    .sort((a, b) => b.length - a.length)
    .join('|')})(?![A-Za-z0-9_$])`,
  'g',
);

/** A lookup by key: the literal in it names a value and is not one. */
const LOOKUP = /^(?:\$|\$(?:c|co|s|g|gc|cfg|r)|get|getProperty|getenv|getOrDefault|getBytes)$/;

/** The steps left for one text, shared by all its calls. */
class Budget {
  constructor(public left: number) {}
}

/** The end of the literal that opens at `at` (after its quote), or -1. */
function literalEnd(text: string, at: number, limit: number, depth = 0): number {
  const quote = text.charAt(at);
  let i = at + 1;
  while (i < limit) {
    const c = text.charAt(i);
    if (c === '\\') {
      i += text.startsWith('\r\n', i + 1) ? 3 : 2;
      continue;
    }
    if (c === quote) return i + 1;
    if (quote !== '`') {
      if (c === '\n' || c === '\r') return -1;
    } else if (c === '$' && text.charAt(i + 1) === '{') {
      // `${...}`: code again, with literals of its own.
      if (depth >= LOGIN_LIMITS.maxTemplateDepth) return -1;
      let braces = 1;
      i += 2;
      while (i < limit && braces > 0) {
        const inner = text.charAt(i);
        if (isQuote(inner)) {
          i = literalEnd(text, i, limit, depth + 1);
          if (i < 0) return -1;
          continue;
        }
        if (inner === '{') braces++;
        else if (inner === '}') braces--;
        i++;
      }
      continue;
    }
    i++;
  }
  return -1;
}

/** Past white space and comments; `lineComment`: the code itself is commented out. */
function skipBlank(text: string, at: number, limit: number, lineComment: boolean): number {
  let i = at;
  for (;;) {
    const start = i;
    while (i < limit && /\s/.test(text.charAt(i))) i++;
    if (text.startsWith('//', i)) {
      if (lineComment) i += 2;
      else {
        const end = text.indexOf('\n', i);
        i = end < 0 || end > limit ? limit : end + 1;
      }
    } else if (text.startsWith('/*', i)) {
      const end = text.indexOf('*/', i + 2);
      i = end < 0 || end + 2 > limit ? limit : end + 2;
    }
    if (i === start) return i;
  }
}

interface Frame {
  close: string;
  lookup: boolean;
  /** The argument this bracket is at. */
  arg: number;
}

/**
 * What may be a literal in a stretch nobody could read as code: on each line everything from
 * the first quote to the line's end but its closing marks, and everything between back quotes.
 */
function looseLiterals(text: string, from: number, to: number): Span[] {
  const spans: Span[] = [];
  const lines = (start: number, end: number): void => {
    for (let at = start; at < end;) {
      const next = text.indexOf('\n', at);
      const lineEnd = next < 0 || next > end ? end : next;
      let first = at;
      while (first < lineEnd && !isQuote(text.charAt(first))) first++;
      let last = lineEnd;
      while (last > first + 1 && /[\s);,\]}]/.test(text.charAt(last - 1))) last--;
      if (last > first + 1 && isQuote(text.charAt(last - 1))) last--;
      if (last > first + 1) spans.push({ from: first + 1, to: last });
      at = lineEnd + 1;
    }
  };
  const open = text.indexOf('`', from);
  if (open < 0 || open >= to) lines(from, to);
  else {
    const last = text.lastIndexOf('`', to - 1);
    const close = last > open ? last : to;
    lines(from, open);
    if (close > open + 1) spans.push({ from: open + 1, to: close });
    lines(close + 1, to);
  }
  return spans;
}

/** The arguments of the call whose bracket opens at `open`; undefined when it cannot be read. */
function readCall(
  text: string,
  open: number,
  limit: number,
  lineComment: boolean,
  budget: Budget,
): { end: number; args: number; literals: Literal[]; comments: Span[]; first: string } | undefined {
  const frames: Frame[] = [{ close: ')', lookup: false, arg: 0 }];
  const literals: Literal[] = [];
  const comments: Span[] = [];
  let arg = 0;
  let any = false;
  let firstEnd = -1;
  let i = open + 1;
  /** The word just read, and whether a value stands before the next token. */
  let word = '';
  let value = false;
  while (i < limit) {
    const at = i;
    const blank = skipBlank(text, i, limit, lineComment);
    if (blank > i) {
      append(comments, looseLiterals(text, i, blank));
      i = blank;
      budget.left -= i - at;
      continue;
    }
    const c = text.charAt(i);
    const top = frames[frames.length - 1] as Frame;
    if (isQuote(c)) {
      const end = literalEnd(text, i, limit);
      if (end < 0) {
        budget.left -= limit - i;
        return undefined;
      }
      literals.push({
        from: i + 1,
        to: end - 1,
        arg,
        body: text.slice(i + 1, end - 1),
        key: top.lookup && top.arg === 0,
        number: false,
      });
      any = true;
      word = '';
      value = true;
      i = end;
    } else if (/[0-9]/.test(c)) {
      let j = i + 1;
      while (j < limit && /[A-Za-z0-9_.]/.test(text.charAt(j))) j++;
      literals.push({
        from: i,
        to: j,
        arg,
        body: text.slice(i, j),
        key: top.lookup && top.arg === 0,
        number: true,
      });
      any = true;
      word = '';
      value = true;
      i = j;
    } else if (isWordChar(c)) {
      let j = i + 1;
      while (j < limit && isWordChar(text.charAt(j))) j++;
      word = text.slice(i, j);
      any = true;
      value = true;
      i = j;
    } else if (c === '(' || c === '[' || c === '{') {
      frames.push({
        close: c === '(' ? ')' : c === '[' ? ']' : '}',
        lookup: c === '(' ? LOOKUP.test(word) : c === '[' && value,
        arg: 0,
      });
      any = true;
      word = '';
      value = false;
      i++;
    } else if (c === ')' || c === ']' || c === '}') {
      if (top.close !== c) return undefined;
      frames.pop();
      i++;
      if (frames.length === 0) {
        budget.left -= i - at;
        return {
          end: i,
          args: any ? arg + 1 : 0,
          literals,
          comments,
          first: text.slice(open + 1, firstEnd < 0 ? i - 1 : firstEnd),
        };
      }
      word = '';
      value = true;
    } else {
      if (c === '*' && text.charAt(i + 1) === '/') return undefined;
      if (c === ',') {
        if (frames.length === 1) {
          if (arg === 0) firstEnd = i;
          arg++;
        } else top.arg++;
      }
      if (c === ';' && frames.length === 1) return undefined;
      word = '';
      value = false;
      i++;
    }
    budget.left -= i - at;
    if (budget.left <= 0) return undefined;
  }
  return undefined;
}

/** Whether the place on its line stands in a line comment or in a one-line string. */
function placeOnLine(text: string, at: number): 'code' | 'comment' | 'string' {
  const start = Math.max(text.lastIndexOf('\n', at - 1) + 1, at - 2_000);
  let quote = '';
  for (let i = start; i < at; i++) {
    const c = text.charAt(i);
    if (quote !== '') {
      if (c === '\\') i++;
      else if (c === quote) quote = '';
    } else if (isQuote(c)) quote = c;
    else if (c === '/' && text.charAt(i + 1) === '/') return 'comment';
  }
  return quote === '' ? 'code' : 'string';
}

/** The end of the run of commented-out lines that `at` stands in. */
function commentBlockEnd(text: string, at: number, limit: number): number {
  let end = text.indexOf('\n', at);
  while (end >= 0 && end < limit) {
    let i = end + 1;
    while (i < limit && (text.charAt(i) === ' ' || text.charAt(i) === '\t')) i++;
    if (!text.startsWith('//', i)) return end;
    end = text.indexOf('\n', i);
  }
  return limit;
}

export interface LoginSpans {
  /** Each secret: a literal's body (`quoted`), or a bare number. */
  secrets: (Span & { quoted: boolean })[];
  /**
   * Each call that holds one, from its name to its closing bracket; and each assignment, map
   * entry or call of the script's own function that gives a login argument its text.
   */
  calls: Span[];
}

/** A login call as the variables are followed from it. */
interface LoginSite {
  at: number;
  open: number;
  /** Undefined: the call could not be read, every argument in reach may be the login. */
  login: LoginArgs | undefined;
}

/**
 * The secrets in the login calls of a text, in order and without overlap. A call that cannot
 * be read as code (no closing bracket, an open string) has every literal in reach masked.
 */
export function loginSpans(text: string): LoginSpans {
  const { secrets, calls, sites, spent } = callSpans(text);
  if (sites.length > 0 || spent) {
    const flow = spent ? undefined : new Flow(text).follow(sites);
    if (flow === undefined || flow.failed) {
      // Which variables hold a login is not known: every literal of the text is a secret.
      append(
        secrets,
        looseLiterals(text, 0, text.length).map((s) => ({ ...s, quoted: true })),
      );
      return { secrets: disjoint(secrets), calls: [{ from: 0, to: text.length }] };
    }
    append(secrets, flow.secrets);
    append(calls, flow.units);
  }
  return { secrets: disjoint(secrets), calls };
}

function callSpans(text: string): LoginSpans & { sites: LoginSite[]; spent: boolean } {
  const sites: LoginSite[] = [];
  let spent = false;
  const secrets: (Span & { quoted: boolean })[] = [];
  const calls: Span[] = [];
  const budget = new Budget(LOGIN_LIMITS.maxSteps);
  LOGIN_NAME.lastIndex = 0;
  for (let found = LOGIN_NAME.exec(text); found !== null; found = LOGIN_NAME.exec(text)) {
    const at = found.index;
    const name = found[0];
    if (budget.left <= 0) {
      // Too much to read: every literal from here on is a secret.
      for (const span of looseLiterals(text, at, text.length))
        secrets.push({ ...span, quoted: true });
      calls.push({ from: at, to: text.length });
      spent = true;
      break;
    }
    const limit = Math.min(text.length, at + LOGIN_LIMITS.maxCallChars);
    // The cost of looking at the line; the calls themselves count what they read.
    budget.left -= 16;
    let open = at + name.length;
    // `factory['createConnection'](...)`.
    if (isQuote(text.charAt(open)) && /^.\s{0,20}\]/.test(text.slice(open, open + 24)))
      open = text.indexOf(']', open) + 1;
    open = skipBlank(text, open, limit, false);
    if (text.charAt(open) !== '(') continue;
    const place = placeOnLine(text, at);
    budget.left -= Math.min(2_000, at);
    const call = readCall(text, open, limit, place === 'comment', budget);
    if (call === undefined) {
      const lineEnd = text.indexOf('\n', open);
      const blockEnd = text.indexOf('*/', open);
      const end = Math.min(
        limit,
        place === 'comment'
          ? commentBlockEnd(text, open, limit)
          : place === 'string'
            ? lineEnd < 0
              ? limit
              : lineEnd
            : limit,
        blockEnd < 0 ? limit : blockEnd,
      );
      if (place !== 'string') sites.push({ at, open, login: undefined });
      const loose = looseLiterals(text, open + 1, end);
      if (loose.length > 0) calls.push({ from: at, to: end });
      for (const span of loose) secrets.push({ ...span, quoted: true });
      budget.left -= end - open;
      continue;
    }
    const receiver = /([A-Za-z0-9_$]{1,80})\s{0,20}\.\s{0,20}$/.exec(
      text.slice(Math.max(0, at - 124), at),
    )?.[1];
    const login = (LOGIN_CALLS[name] as Rule)({
      name,
      receiver: receiver ?? '',
      args: call.args,
      literals: call.literals,
      first: call.first,
    });
    if (login === undefined) continue;
    sites.push({ at, open, login });
    const held = [
      ...call.literals
        .filter(
          (literal) =>
            literal.arg >= login.from &&
            literal.arg < (login.to ?? call.args) &&
            !literal.key &&
            !(literal.number && login.noNumbers === true) &&
            literal.to > literal.from,
        )
        .map((literal) => ({ from: literal.from, to: literal.to, quoted: !literal.number })),
      ...call.comments.map((span) => ({ ...span, quoted: true })),
    ];
    if (held.length === 0) continue;
    append(secrets, held);
    calls.push({ from: at, to: call.end });
  }
  return { secrets, calls, sites, spent };
}

/** In order, with a span that overlaps an earlier one left out (a call inside a call). */
export function disjoint<T extends Span>(spans: T[]): T[] {
  const sorted = [...spans].sort((a, b) => a.from - b.from || b.to - a.to);
  const out: T[] = [];
  let end = -1;
  for (const span of sorted) {
    if (span.from < end) continue;
    out.push(span);
    end = span.to;
  }
  return out;
}

// ---------------------------------------------------------------------------------------
// M38 C0a2: a login kept in a variable
// ---------------------------------------------------------------------------------------

/** The kinds of token. `Open`: a quote with no end on its line (a back quote: in the text). */
const T = { Word: 0, Text: 1, Number: 2, Mark: 3, Open: 4, Regex: 5 } as const;
type T = (typeof T)[keyof typeof T];

const NO_NAME = new Set(
  (
    'var let const new typeof return function if else for each while do in instanceof of null true ' +
    'false undefined void delete throw case default switch break continue try catch finally'
  ).split(' '),
);
/** Words after which an expression goes on. */
const GOES_ON = new Set(
  'var let const new typeof return function else do in instanceof of void delete throw case'.split(
    ' ',
  ),
);
/** Mirth's own objects: no address is followed into them (every transformer writes them). */
const MESSAGE_NAMES = new Set(
  ['msg', 'tmp', 'message', 'response', 'logger', 'connectorMessage'].concat(
    ['channelMap', 'globalMap', 'globalChannelMap', 'connectorMap', 'responseMap', 'sourceMap'],
    ['configurationMap'],
  ),
);
/** Ways to a variable without its name. */
const REFLECTS = new Set(['eval', 'arguments', 'Function', 'with']);
const MAP_CALL = /^\$(?:c|co|s|g|gc|cfg|r)?$/;
const GET = /^(?:get|getProperty|getenv|getOrDefault)$/;
/** Rows and results: the text in the call names a column or is a query, never the login. */
const FETCH = /^(?:execute\w{0,40}|get(?:String|Int|Long|Object)|next|read\w{0,40})$/;
const KEYED_PUT = /^(?:put|set|setProperty|putIfAbsent|replace)$/;
const ADDS = /^(?:append|push|unshift|add|insert|concat)$/;
const NUMBER_CALL = /^(?:String|Number|parseInt|valueOf|BigInteger|Integer|Long)$/;
/** An address is no login; the URL rules mask what stands inside it. */
const ADDRESS = /^\s{0,20}(?:jdbc:|[a-z][a-z0-9+.-]{1,20}:\/\/)/i;

function isNameCode(code: number): boolean {
  return (
    (code >= 97 && code <= 122) ||
    (code >= 65 && code <= 90) ||
    (code >= 48 && code <= 57) ||
    code === 95 ||
    code === 36 ||
    (code >= 0xaa && !(code >= 0x2000 && code <= 0x206f) && code !== 0x3000 && code !== 0xfeff)
  );
}

/** Tokens `[from, to)`. */
type Range = readonly [number, number];

/** Something that gives a name its value: `=`, an entry put in a map, an added item. */
interface Given {
  /** First token, for the lines that belong together. */
  start: number;
  root: string;
  props: string[];
  /** A property that is not a fixed word: it may be any. */
  unknown: boolean;
  /** Where the value starts, or the arguments that are it. */
  value: number | Range[];
  /** The last token of a call that gives it. */
  end?: number;
}

interface Func {
  names: string[];
  params: string[];
  /** Its first bracket, and the token after its body. */
  from: number;
  to: number;
  /** The first token of the function, where a value that is one starts. */
  head: number;
  arrow: boolean;
}

/** A name whose value is followed: a variable or one property of it, a map key, a function. */
interface Node {
  kind: 'name' | 'key' | 'func';
  name: string;
  prop: string | undefined;
  /** The property counts only inside an object or a list. */
  inside: boolean;
  masked: boolean;
  /** The nodes whose value holds this one. */
  users: Node[];
}

interface Step {
  node: Node;
  /** The token it was named at. */
  at: number;
  depth: number;
}

interface Ref {
  root: string;
  props: string[];
  unknown: boolean;
  method: string | undefined;
  /** The bracket of the call the name ends in. */
  open: number;
}

/**
 * Follows the variables of a text from its login calls back to the literals they are given.
 * One pass makes the tokens; the rest looks names up. Names are compared as whole words, the
 * scope is the text. Every loop counts against one budget: when it ends `failed` is set.
 */
class Flow {
  readonly secrets: (Span & { quoted: boolean })[] = [];
  readonly units: Span[] = [];
  failed = false;
  #left: number = LOGIN_LIMITS.maxFlowSteps;

  // The tokens. `prev` and `next` are in the same stream: code, or a run of comments.
  readonly #kind: T[] = [];
  readonly #from: number[] = [];
  readonly #to: number[] = [];
  readonly #comment: boolean[] = [];
  readonly #line: boolean[] = [];
  readonly #prev: number[] = [];
  readonly #next: number[] = [];
  readonly #match: number[] = [];
  /** An opening brace of an object, not of a block. */
  readonly #object: boolean[] = [];
  /** The statement of a code token (-1: a comment or a mark between two). */
  readonly #piece: number[] = [];
  readonly #pieceFrom: number[] = [];
  readonly #pieceTo: number[] = [];

  readonly #given: Given[] = [];
  readonly #byRoot = new Map<string, Given[]>();
  readonly #byKey = new Map<string, Given[]>();
  readonly #funcs: Func[] = [];
  readonly #funcByName = new Map<string, Func[]>();
  readonly #funcByParam = new Map<string, Func[]>();
  readonly #funcByHead = new Map<number, Func>();
  readonly #calls = new Map<string, number[]>();
  /** Names a head brings in: a function's own and its parameters, `catch (name)`. */
  readonly #heads: { name: string; param: boolean; from: number; to: number }[] = [];

  readonly #nodes = new Map<string, Node>();
  readonly #done = new Set<string>();
  #queue: Step[] = [];
  /** Following an address: nothing is masked, what gives it is noted. */
  #address: { given: Set<Given>; calls: Set<number> } | undefined;

  constructor(readonly text: string) {
    this.#tokens();
    if (!this.failed) this.#index();
  }

  // --- tokens

  #spend(steps: number): boolean {
    this.#left -= steps;
    if (this.#left <= 0) this.failed = true;
    return !this.failed;
  }

  #mark(i: number, c: string): boolean {
    return i >= 0 && this.#kind[i] === T.Mark && this.text[this.#from[i] as number] === c;
  }

  #word(i: number): string {
    if (i < 0 || this.#kind[i] !== T.Word) return '';
    const word = this.text.slice(this.#from[i], this.#to[i]);
    return word.includes('\\')
      ? word.replace(/\\u([0-9a-fA-F]{4})/g, (_all, hex: string) =>
          String.fromCharCode(parseInt(hex, 16)),
        )
      : word;
  }

  /** Whether a value ends with this token. */
  #ends(i: number): boolean {
    if (i < 0) return false;
    if (this.#kind[i] === T.Word) return !GOES_ON.has(this.#word(i));
    if (this.#kind[i] !== T.Mark) return true;
    return /[)\]}]/.test(this.text.charAt(this.#from[i] as number));
  }

  /** Whether a line that starts with this token starts a statement after a value. */
  #begins(i: number): boolean {
    if (this.#kind[i] === T.Word) return !/^(?:in|instanceof|of)$/.test(this.#word(i));
    return this.#kind[i] !== T.Mark;
  }

  #tokens(): void {
    const { text } = this;
    let limit = text.length;
    let after = 0;
    let comment = false;
    let line = true;
    let commentLine = true;
    let lastCode = -1;
    let lastComment = -1;
    interface Open {
      at: number;
      c: string;
      group: boolean;
      piece: number;
    }
    const code: { stack: Open[]; count: Record<string, number> } = { stack: [], count: {} };
    let commentStack: typeof code = { stack: [], count: {} };
    let piece = -1;
    let fresh = true;
    const push = (kind: T, from: number, to: number): number => {
      const at = this.#kind.length;
      const prev = comment ? lastComment : lastCode;
      this.#kind.push(kind);
      this.#from.push(from);
      this.#to.push(to);
      this.#comment.push(comment);
      this.#line.push(comment ? commentLine : line);
      this.#prev.push(prev);
      this.#next.push(-1);
      this.#match.push(-1);
      this.#object.push(false);
      this.#piece.push(-1);
      if (prev >= 0) this.#next[prev] = at;
      if (comment) {
        commentLine = false;
        lastComment = at;
      } else {
        lastCode = at;
        lastComment = -1;
        if (commentStack.stack.length > 0) commentStack = { stack: [], count: {} };
      }
      return at;
    };
    const inPiece = (at: number): void => {
      if (comment) return;
      const top = code.stack[code.stack.length - 1];
      const prev = this.#prev[at] as number;
      if (
        top?.group !== true &&
        (fresh || (this.#line[at] === true && this.#ends(prev) && this.#begins(at)))
      ) {
        piece = this.#pieceFrom.length;
        this.#pieceFrom.push(this.#from[at] as number);
        this.#pieceTo.push(0);
      }
      fresh = false;
      line = false;
      this.#piece[at] = piece;
      this.#pieceTo[piece] = this.#to[at] as number;
    };
    let i = 0;
    for (;;) {
      if (i >= limit) {
        if (!comment) return;
        comment = false;
        limit = text.length;
        i = after;
        continue;
      }
      if (!this.#spend(1)) return;
      const c = text.charAt(i);
      const char = text.charCodeAt(i);
      if (c === '\n' || c === '\r') {
        line = true;
        commentLine = true;
        i++;
        continue;
      }
      if (isNameCode(char) || (c === '\\' && text.charAt(i + 1) === 'u')) {
        let j = i;
        if (char >= 48 && char <= 57) {
          while (j < limit && (isNameCode(text.charCodeAt(j)) || text.charAt(j) === '.')) j++;
          inPiece(push(T.Number, i, j));
        } else {
          while (j < limit) {
            if (isNameCode(text.charCodeAt(j))) j++;
            else if (/^\\u[0-9a-fA-F]{4}/.test(text.slice(j, j + 6))) j += 6;
            else break;
          }
          if (j === i) {
            i++;
            continue;
          }
          inPiece(push(T.Word, i, j));
        }
        if (!this.#spend(j - i)) return;
        i = j;
        continue;
      }
      if (/\s/.test(c)) {
        i++;
        continue;
      }
      if (c === '/' && (text.charAt(i + 1) === '/' || text.charAt(i + 1) === '*')) {
        if (comment) {
          i += 2;
          continue;
        }
        const block = text.charAt(i + 1) === '*';
        const end = text.indexOf(block ? '*/' : '\n', i + 2);
        limit = end < 0 ? text.length : end;
        after = end < 0 ? text.length : block ? end + 2 : end;
        comment = true;
        i += 2;
        continue;
      }
      if (isQuote(c)) {
        const end = literalEnd(text, i, limit);
        if (end < 0) {
          const stop = c === '`' ? limit : this.#lineEnd(i, limit);
          inPiece(push(T.Open, i, stop));
          if (!this.#spend(stop - i)) return;
          i++;
        } else {
          inPiece(push(T.Text, i, end));
          if (!this.#spend(end - i)) return;
          i = end;
        }
        continue;
      }
      if (c === '/' && !comment && text.charAt(i - 1) !== '<' && !this.#ends(lastCode)) {
        const end = this.#regexEnd(i, limit);
        if (this.failed) return;
        if (end > 0) {
          inPiece(push(T.Regex, i, end));
          i = end;
          continue;
        }
      }
      // A mark. Brackets are matched within the code, and within one run of comments.
      const before = comment ? lastComment : lastCode;
      const now = comment ? commentStack : code;
      if (c === '(' || c === '[' || c === '{') {
        const object =
          c === '{' &&
          ((this.#kind[before] === T.Mark &&
            /[([,=:?|&+]/.test(text.charAt(this.#from[before] as number))) ||
            this.#word(before) === 'return');
        const at = push(T.Mark, i, i + 1);
        inPiece(at);
        this.#object[at] = object;
        const group = c !== '{' || object;
        now.stack.push({ at, c, group, piece });
        now.count[c] = (now.count[c] ?? 0) + 1;
        if (!comment && !group) fresh = true;
      } else if (c === ')' || c === ']' || c === '}') {
        const opens = c === ')' ? '(' : c === ']' ? '[' : '{';
        const at = push(T.Mark, i, i + 1);
        let block = false;
        if ((now.count[opens] ?? 0) > 0) {
          for (;;) {
            const open = now.stack.pop() as Open;
            now.count[open.c] = (now.count[open.c] as number) - 1;
            if (open.c !== opens) continue;
            this.#match[open.at] = at;
            this.#match[at] = open.at;
            if (!comment) {
              piece = open.piece;
              block = !open.group;
            }
            break;
          }
        }
        if (!comment) {
          line = false;
          fresh = false;
          if (block) fresh = now.stack[now.stack.length - 1]?.group !== true;
          else if (piece >= 0) {
            this.#piece[at] = piece;
            this.#pieceTo[piece] = i + 1;
          }
          // The statement a block stands in reaches over it only inside brackets.
          if (block && !fresh && piece >= 0) this.#pieceTo[piece] = i + 1;
        }
      } else {
        const at = push(T.Mark, i, i + 1);
        const between = (c === ';' || c === ',') && now.stack[now.stack.length - 1]?.group !== true;
        if (!comment && between) {
          fresh = true;
          line = false;
        } else inPiece(at);
      }
      i++;
    }
  }

  #lineEnd(at: number, limit: number): number {
    const end = this.text.indexOf('\n', at);
    return end < 0 || end > limit ? limit : end;
  }

  /** The end of a regular expression literal that starts at `at`, or -1. */
  #regexEnd(at: number, limit: number): number {
    let list = false;
    let i = at + 1;
    for (; i < limit; i++) {
      const c = this.text.charAt(i);
      if (c === '\n') break;
      if (c === '\\') i++;
      else if (c === '[') list = true;
      else if (c === ']') list = false;
      else if (c === '/' && !list) {
        this.#spend(i - at);
        return i + 1;
      }
    }
    this.#spend(i - at);
    return -1;
  }

  // --- what gives a name its value

  #add<K>(map: Map<K, Given[]> | Map<K, Func[]> | Map<K, number[]>, key: K, item: unknown): void {
    const lists = map as Map<K, unknown[]>;
    const list = lists.get(key);
    if (list === undefined) lists.set(key, [item]);
    else list.push(item);
  }

  /** The text of a literal that is all of a range; undefined for anything else. */
  #fixed([from, to]: Range): string | undefined {
    let found = -1;
    for (let i = from; i < to; i++) {
      if (this.#comment[i] !== this.#comment[from]) continue;
      if (found >= 0) return undefined;
      found = i;
    }
    if (found < 0) return undefined;
    if (this.#kind[found] === T.Number) return this.text.slice(this.#from[found], this.#to[found]);
    if (this.#kind[found] !== T.Text) return undefined;
    return this.text.slice((this.#from[found] as number) + 1, (this.#to[found] as number) - 1);
  }

  /** The arguments of a bracket, or undefined when it has no end. */
  #args(open: number): Range[] | undefined {
    const close = this.#match[open] ?? -1;
    if (close < 0) return undefined;
    const args: Range[] = [];
    let from = this.#next[open] as number;
    for (let i = from; i >= 0 && i < close; i = this.#next[i] as number) {
      if (!this.#spend(1)) return undefined;
      const match = this.#match[i] as number;
      if (match > i) i = match;
      else if (this.#mark(i, ',')) {
        args.push([from, i]);
        from = this.#next[i] as number;
      }
    }
    if (args.length > 0 || (this.#next[open] as number) !== close) args.push([from, close]);
    return args;
  }

  /** The name that ends at token `at`, read backwards: `cfg.db['pw']`. */
  #target(at: number): (Omit<Given, 'value'> & { names?: string[] }) | undefined {
    const props: string[] = [];
    let unknown = false;
    let i = at;
    while (i >= 0 && this.#spend(1)) {
      const before = this.#prev[i] as number;
      if (this.#kind[i] === T.Word) {
        const word = this.#word(i);
        if (this.#mark(before, '.')) {
          props.unshift(word);
          i = this.#prev[before] as number;
          if (this.#mark(i, '?')) i = this.#prev[i] as number;
          continue;
        }
        if (word === 'this') {
          const root = props.shift();
          return root === undefined ? undefined : { start: i, root, props, unknown };
        }
        return NO_NAME.has(word) ? undefined : { start: i, root: word, props, unknown };
      }
      const open = this.#match[i] as number;
      if (open < 0 || open > i) return undefined;
      const owner = this.#prev[open] as number;
      if (this.#mark(i, ']') && this.#ends(owner)) {
        const key = this.#fixed([open + 1, i]);
        if (key === undefined) unknown = true;
        else props.unshift(key);
        i = owner;
        continue;
      }
      if (this.#mark(i, ')')) {
        // `text.append('a').append('b')`: the name is before the first call.
        const dot = this.#kind[owner] === T.Word ? (this.#prev[owner] as number) : -1;
        if (!this.#mark(dot, '.')) return undefined;
        i = this.#prev[dot] as number;
        continue;
      }
      if (props.length > 0) return undefined;
      // `var [user, word] = [...]`, `var { user, word } = {...}`.
      const names: string[] = [];
      for (let j = open + 1; j < i && this.#spend(1); j++) {
        const word = this.#word(j);
        if (word !== '' && !NO_NAME.has(word)) names.push(word);
      }
      return { start: open, root: '', props, unknown, names };
    }
    return undefined;
  }

  #index(): void {
    const { text } = this;
    for (let i = 0; i < this.#kind.length; i++) {
      if (!this.#spend(1)) return;
      if (this.#kind[i] === T.Word) {
        const next = this.#next[i] as number;
        const word = this.#word(i);
        if (word === 'function') this.#function(i);
        else if (word === 'in' || word === 'of') this.#each(i);
        else if (word === 'catch' && this.#mark(next, '(')) {
          const at = this.#next[next] as number;
          this.#heads.push({ name: this.#word(at), param: true, from: i, to: at });
        } else if (this.#mark(next, '(')) this.#call(i, next);
        continue;
      }
      if (!this.#mark(i, '=')) continue;
      const at = this.#from[i] as number;
      const after = text.charAt(at + 1);
      if (after === '>') {
        this.#arrow(i);
        continue;
      }
      if (after === '=' || /[=!<>]/.test(text.charAt(at - 1))) continue;
      const value = this.#next[i] as number;
      let target = this.#prev[i] as number;
      // `+=`, `||=`, `??=`.
      for (let k = 0; k < 2 && this.#kind[target] === T.Mark; k++) {
        if (!/[-+*/%|&?^]/.test(text.charAt(this.#from[target] as number))) break;
        target = this.#prev[target] as number;
      }
      const found = this.#target(target);
      if (found === undefined || value < 0) continue;
      const { names, ...given } = found;
      for (const root of names ?? [given.root]) this.#give({ ...given, root, value });
    }
  }

  /** `for (var name in value)`. */
  #each(at: number): void {
    const target = this.#target(this.#prev[at] as number);
    const value = this.#next[at] as number;
    if (target === undefined || value < 0) return;
    let before = this.#prev[target.start] as number;
    if (/^(?:var|let|const)$/.test(this.#word(before))) before = this.#prev[before] as number;
    if (!this.#mark(before, '(')) return;
    if (!/^(?:for|each)$/.test(this.#word(this.#prev[before] as number))) return;
    const { names, ...given } = target;
    for (const root of names ?? [given.root]) this.#give({ ...given, root, value });
  }

  #give(given: Given, key?: string): void {
    this.#given.push(given);
    if (given.root !== '') this.#add(this.#byRoot, given.root, given);
    if (key !== undefined) this.#add(this.#byKey, key, given);
  }

  #call(at: number, open: number): void {
    const name = this.#word(at);
    if (NO_NAME.has(name)) return;
    this.#add(this.#calls, name, at);
    const dollar = MAP_CALL.test(name);
    const put = KEYED_PUT.test(name);
    const dot = this.#prev[at] as number;
    if (!dollar && !((put || ADDS.test(name)) && this.#mark(dot, '.'))) return;
    const args = this.#args(open);
    const end = this.#match[open] as number;
    if (args === undefined || args.length < (dollar || put ? 2 : 1)) return;
    const owner = dollar ? undefined : this.#target(this.#prev[dot] as number);
    const given = {
      start: owner?.start ?? at,
      root: owner?.root ?? '',
      props: owner?.props ?? [],
      unknown: owner?.unknown ?? false,
      end,
    };
    if (!dollar && !put) {
      this.#give({ ...given, value: args });
      return;
    }
    const key = this.#fixed(args[0] as Range);
    this.#give(
      {
        ...given,
        props: key === undefined ? given.props : [...given.props, key],
        unknown: given.unknown || key === undefined,
        value: args.slice(1),
      },
      key,
    );
  }

  /** The names a function value goes by: `f = function`, `f: function`. */
  #namesBefore(at: number): string[] {
    const mark = this.#prev[at] as number;
    if (!this.#mark(mark, '=') && !this.#mark(mark, ':')) return [];
    const name = this.#word(this.#prev[mark] as number);
    return name === '' ? [] : [name];
  }

  #function(at: number): void {
    let open = this.#next[at] as number;
    const names = this.#namesBefore(at);
    if (this.#kind[open] === T.Word) {
      names.push(this.#word(open));
      open = this.#next[open] as number;
    }
    if (!this.#mark(open, '(')) return;
    const args = this.#args(open);
    const body = args === undefined ? -1 : (this.#next[this.#match[open] as number] as number);
    if (args === undefined || !this.#mark(body, '{')) return;
    const end = this.#match[body] as number;
    this.#func(at, open, end < 0 ? this.#kind.length : end + 1, names, args, false);
  }

  #arrow(at: number): void {
    const before = this.#prev[at] as number;
    const body = this.#next[this.#next[at] as number] as number;
    if (body === undefined || body < 0) return;
    let head = before;
    let args: Range[] | undefined = [[before, before + 1]];
    if (this.#mark(before, ')')) {
      head = this.#match[before] as number;
      args = head < 0 ? undefined : this.#args(head);
    }
    if (args === undefined) return;
    const end = this.#mark(body, '{') ? (this.#match[body] as number) + 1 : this.#end(body);
    this.#func(head, head, end, this.#namesBefore(head), args, true);
  }

  #func(
    head: number,
    from: number,
    to: number,
    names: string[],
    args: readonly Range[],
    arrow: boolean,
  ): void {
    const params = args.map(([first, end]) => {
      for (let i = first; i < end && this.#spend(1); i++) {
        if (this.#kind[i] === T.Word && this.#comment[i] === this.#comment[first])
          return this.#word(i);
      }
      return '';
    });
    const func: Func = { names, params, from, to, head, arrow };
    this.#funcs.push(func);
    this.#funcByHead.set(head, func);
    const close = this.#match[from] as number;
    const last = close < 0 ? from : close;
    for (const name of names) this.#heads.push({ name, param: false, from: head, to: last });
    for (const name of params) this.#heads.push({ name, param: true, from: head, to: last });
    for (const name of new Set(names)) this.#add(this.#funcByName, name, func);
    for (const name of new Set(params)) if (name !== '') this.#add(this.#funcByParam, name, func);
  }

  /** The token after the expression that starts at `start`. */
  #end(start: number): number {
    const comment = this.#comment[start];
    let last = -1;
    for (let i = start; i >= 0; i = this.#next[i] as number) {
      if (!this.#spend(1)) return start;
      if (this.#kind[i] === T.Mark) {
        const c = this.text.charAt(this.#from[i] as number);
        if (/[,;)\]}]/.test(c)) return i;
        if (/[([{]/.test(c)) {
          const close = this.#match[i] as number;
          if (close < 0) {
            // No end: all in reach.
            const reach = (this.#from[i] as number) + LOGIN_LIMITS.maxCallChars;
            let j = i;
            while (j < this.#kind.length && (this.#from[j] as number) < reach) j++;
            this.#spend(j - i);
            return j;
          }
          last = close;
          i = close;
          continue;
        }
      } else if (last >= 0 && this.#line[i] === true && this.#ends(last) && this.#begins(i)) {
        return i;
      }
      last = i;
    }
    if (comment === true) return last + 1;
    return this.#kind.length;
  }

  // --- following

  /** The name that starts at token `at`, read forwards to the call it ends in. */
  #ref(at: number): Ref | undefined {
    let root = this.#word(at);
    const props: string[] = [];
    let unknown = false;
    let method: string | undefined;
    let open = -1;
    let i = this.#next[at] as number;
    if (this.#mark(i, '(')) return { root, props, unknown, method, open: i };
    while (i >= 0 && this.#spend(1)) {
      if (this.#mark(i, '?') && this.#mark(this.#next[i] as number, '.'))
        i = this.#next[i] as number;
      if (this.#mark(i, '.')) {
        const name = this.#next[i] as number;
        if (this.#kind[name] !== T.Word) break;
        i = this.#next[name] as number;
        if (this.#mark(i, '(')) {
          method = this.#word(name);
          open = i;
          break;
        }
        props.push(this.#word(name));
      } else if (this.#mark(i, '[') && (this.#match[i] as number) >= 0) {
        const close = this.#match[i] as number;
        const key = this.#fixed([i + 1, close]);
        if (key === undefined) unknown = true;
        else props.push(key);
        i = this.#next[close] as number;
      } else break;
    }
    if (root === 'this') {
      const first = props.shift();
      if (first === undefined) return undefined;
      root = first;
    }
    return { root, props, unknown, method, open };
  }

  #node(kind: Node['kind'], name: string, prop: string | undefined, inside: boolean): Node {
    const id = `${kind}\0${name}\0${prop ?? ''}\0${prop === undefined ? '' : inside ? 2 : 1}`;
    let node = this.#nodes.get(id);
    if (node === undefined) {
      node = { kind, name, prop, inside, masked: false, users: [] };
      this.#nodes.set(id, node);
    }
    return node;
  }

  #follow(node: Node, user: Node, at: number, depth: number): void {
    if (node !== user) node.users.push(user);
    this.#queue.push({ node, at, depth: depth + 1 });
  }

  /** The names and literals a value is made of: all, or those of one property of it. */
  #walk(
    [from, to]: Range,
    user: Node,
    depth: number,
    prop: string | undefined,
    inside: boolean,
    literals: boolean,
  ): { found: boolean; func: boolean } {
    interface Frame {
      close: number;
      type: 'call' | 'object' | 'list' | 'other';
      lookup: boolean;
      numbers: boolean;
      item: number;
      /** The part asked for is around this bracket, so all in it is. */
      whole: boolean;
      on: boolean;
    }
    const base: Frame = {
      close: -1,
      type: 'other',
      lookup: false,
      numbers: true,
      item: 0,
      whole: prop === undefined,
      on: prop === undefined || !inside,
    };
    const frames: Frame[] = [base];
    let found = false;
    let func = false;
    // Within a run of comments its own words count; in code a comment holds old values only.
    const inComment = this.#comment[from] === true;
    let start = from;
    while (!inComment && this.#comment[start - 1] === true && this.#spend(1)) start--;
    const literal = (i: number): void => {
      const number = this.#kind[i] === T.Number;
      const a = (this.#from[i] as number) + (number ? 0 : 1);
      const b = (this.#to[i] as number) - (this.#kind[i] === T.Text ? 1 : 0);
      if (b <= a) return;
      const body = this.text.slice(a, Math.min(b, a + 200));
      if (!number && ADDRESS.test(body)) return;
      found = true;
      if (MASK_WORD.test(body)) user.masked = true;
      if (literals) this.secrets.push({ from: a, to: b, quoted: !number });
    };
    for (let i = from < to ? start : to; i < to; i++) {
      if (!this.#spend(1)) break;
      const top = frames[frames.length - 1] as Frame;
      const kind = this.#kind[i] as T;
      if (this.#comment[i] === true && !inComment) {
        // An old value in a comment between.
        if (top.on && (kind === T.Text || kind === T.Open)) literal(i);
        continue;
      }
      const before = this.#prev[i] as number;
      const next = this.#next[i] as number;
      if (kind === T.Mark) {
        const c = this.text.charAt(this.#from[i] as number);
        const close = this.#match[i] as number;
        if (c === '=' && this.text.charAt((this.#from[i] as number) + 1) === '>') func = true;
        if (c === '(' || c === '[' || c === '{') {
          const owned = i > from && this.#ends(before);
          if (c === '[' && owned && close > i) {
            i = close;
            continue;
          }
          const callee = c === '(' && owned ? this.#word(before) : '';
          const frame: Frame = {
            close,
            type:
              c === '(' && owned
                ? 'call'
                : c === '['
                  ? 'list'
                  : c === '{' && (this.#object[i] === true || i === from)
                    ? 'object'
                    : 'other',
            lookup: LOOKUP.test(callee) || FETCH.test(callee),
            numbers: callee === '' ? top.numbers : NUMBER_CALL.test(callee),
            item: 0,
            whole: top.whole,
            on: top.on,
          };
          if (frame.type === 'list') frame.on = frame.whole || prop === '0';
          if (frame.type === 'object') frame.on = frame.whole;
          frames.push(frame);
        } else if (i === top.close) frames.pop();
        else if (c === ',') {
          top.item++;
          if (top.type === 'list') top.on = top.whole || String(top.item) === prop;
          if (top.type === 'object') top.on = top.whole;
        }
        continue;
      }
      if (
        top.type === 'object' &&
        this.#mark(next, ':') &&
        (this.#mark(before, '{') || this.#mark(before, ','))
      ) {
        const key = kind === T.Word ? this.#word(i) : this.#fixed([i, i + 1]);
        top.on = top.whole || key === undefined || key === prop;
        // Everything under the property asked for is it.
        if (!top.whole && key === prop && prop !== undefined) {
          const value = this.#next[next] as number;
          if (value >= 0) {
            const end = Math.min(this.#end(value), to);
            const all = this.#walk([value, end], user, depth, undefined, false, literals);
            found ||= all.found;
            func ||= all.func;
            i = Math.max(i, end - 1);
          }
        }
        continue;
      }
      if (kind === T.Text || kind === T.Open || kind === T.Number) {
        const key = top.lookup && top.item === 0;
        if (top.on && !key && (kind !== T.Number || top.numbers)) literal(i);
        if (kind === T.Text && top.on && this.text.charAt(this.#from[i] as number) === '`') {
          // The variables of a template.
          const body = this.text.slice(this.#from[i], this.#to[i]);
          const start = body.indexOf('${');
          this.#spend(body.length);
          if (start >= 0)
            for (const [name] of body.slice(start).matchAll(/[A-Za-z_$][A-Za-z0-9_$]*/g))
              if (!NO_NAME.has(name) && name !== '$')
                this.#follow(this.#node('name', name, undefined, false), user, i, depth);
        }
        continue;
      }
      if (kind !== T.Word) continue;
      const word = this.#word(i);
      if (word === 'function') func = true;
      if (NO_NAME.has(word) || this.#mark(before, '.')) continue;
      if (top.lookup && top.item === 0) continue;
      // The name is under another property than the one asked for.
      if (!top.on && top !== base) continue;
      const ref = this.#ref(i);
      if (ref === undefined) continue;
      const seen = (node: Node): void => this.#follow(node, user, i, depth);
      if (ref.open >= 0) {
        const called = ref.method ?? ref.root;
        if (ref.method === undefined ? MAP_CALL.test(called) : GET.test(called)) {
          const first = this.#args(ref.open)?.[0];
          const key = first === undefined ? undefined : this.#fixed(first);
          if (key !== undefined && !/^\d+$/.test(key)) {
            seen(this.#node('key', key, undefined, false));
            continue;
          }
          if (ref.method === undefined) continue;
          if (key !== undefined) ref.props.push(key);
        } else if (this.#funcByName.has(called)) {
          seen(this.#node('func', called, top.whole ? undefined : prop, false));
          continue;
        } else if (ref.method !== undefined && FETCH.test(ref.method)) continue;
      }
      const last = ref.unknown ? undefined : ref.props[ref.props.length - 1];
      seen(
        top.whole
          ? this.#node('name', ref.root, last, false)
          : this.#node('name', ref.root, prop, inside),
      );
    }
    return { found, func };
  }

  #unit(from: number, to: number): void {
    if (to > from)
      this.units.push({ from: this.#from[from] as number, to: this.#to[to - 1] as number });
  }

  #visit({ node, at, depth }: Step, literals: boolean): void {
    if (depth > LOGIN_LIMITS.maxCopies) {
      this.failed = true;
      return;
    }
    const once = (id: string): boolean => {
      if (this.#done.has(id)) return false;
      this.#done.add(id);
      return true;
    };
    const { name, prop, inside } = node;
    if (this.#address !== undefined && node.kind === 'name' && MESSAGE_NAMES.has(name)) return;
    if (node.kind === 'name') {
      // A parameter: what each call of the function gives at that place.
      let own: Func | undefined;
      for (const func of this.#funcByParam.get(name) ?? []) {
        if (!this.#spend(1)) return;
        if (func.from <= at && at < func.to && (own === undefined || func.from > own.from))
          own = func;
      }
      if (own !== undefined && once(`p${own.from}\0${name}\0${prop ?? '\0'}\0${inside}`)) {
        const index = own.params.indexOf(name);
        for (const called of new Set(own.names)) {
          for (const call of this.#calls.get(called) ?? []) {
            const open = this.#next[call] as number;
            this.#address?.calls.add(call);
            const arg = this.#args(open)?.[index];
            if (this.failed) return;
            if (arg === undefined) continue;
            const { found, func } = this.#walk(arg, node, depth, prop, inside, literals);
            if (found && !func && literals) this.#unit(call, (this.#match[open] as number) + 1);
          }
        }
      }
    }
    if (!once(`${node.kind}\0${name}\0${prop ?? '\0'}\0${inside}`)) return;
    if (node.kind === 'func') {
      for (const func of this.#funcByName.get(name) ?? [])
        this.#returns(func, node, depth, literals);
      return;
    }
    const list = node.kind === 'key' ? this.#byKey.get(name) : this.#byRoot.get(name);
    for (const given of list ?? []) {
      if (!this.#spend(1)) return;
      const all = node.kind === 'key' || prop === undefined || given.unknown;
      const part = all || given.props.includes(prop as string) ? undefined : prop;
      const within = part !== undefined && (inside || given.props.length > 0);
      this.#address?.given.add(given);
      if (typeof given.value === 'number') {
        const func = this.#funcByHead.get(given.value);
        if (func !== undefined) {
          this.#returns(func, node, depth, literals);
          continue;
        }
        const end = this.#end(given.value);
        const result = this.#walk([given.value, end], node, depth, part, within, literals);
        if (result.found && !result.func && literals) this.#unit(given.start, end);
      } else {
        for (const range of given.value) {
          const result = this.#walk(range, node, depth, part, within, literals);
          if (result.found && !result.func && literals)
            this.#unit(given.start, (given.end as number) + 1);
        }
      }
    }
  }

  /** What a function of the text gives back. */
  #returns(func: Func, node: Node, depth: number, literals: boolean): void {
    const id = `r${func.from}\0${node.prop ?? '\0'}`;
    if (this.#done.has(id)) return;
    this.#done.add(id);
    const give = (start: number): void => {
      if (start < 0) return;
      const end = this.#end(start);
      const result = this.#walk([start, end], node, depth, node.prop, false, literals);
      if (result.found && !result.func && literals) this.#unit(start, end);
    };
    if (func.arrow) {
      const params = this.#match[func.from] as number;
      const arrow = this.#next[params >= 0 ? params : func.from] as number;
      const body = this.#next[this.#next[arrow] as number] as number;
      if (!this.#mark(body, '{')) {
        give(body);
        return;
      }
    }
    for (let i = func.from; i < func.to; i++) {
      if (!this.#spend(1)) return;
      if (this.#kind[i] === T.Word && this.#word(i) === 'return') give(this.#next[i] as number);
    }
  }

  #run(literals: boolean): void {
    for (let i = 0; i < this.#queue.length && !this.failed; i++) {
      this.#visit(this.#queue[i] as Step, literals);
    }
    this.#queue = [];
  }

  /** The token that starts at a place of the text, or -1. */
  #at(place: number): number {
    let low = 0;
    let high = this.#from.length - 1;
    while (low < high) {
      const mid = (low + high + 1) >> 1;
      if ((this.#from[mid] as number) <= place) low = mid;
      else high = mid - 1;
    }
    return this.#from[low] === place ? low : -1;
  }

  readonly #sites: { open: number; at: number; args: Range[]; login: LoginArgs; node: Node }[] = [];

  /** Finds every literal that a variable brings to a login argument of `sites`. */
  follow(sites: readonly LoginSite[]): this {
    for (const [index, site] of sites.entries()) {
      const open = this.#at(site.open);
      if (this.failed) return this;
      if (open < 0) continue;
      const node: Node = {
        kind: 'func',
        name: `\0${index}`,
        prop: undefined,
        inside: false,
        masked: false,
        users: [],
      };
      const args = site.login === undefined ? undefined : this.#args(open);
      if (args === undefined || site.login === undefined) {
        // Not read as a call: every name up to the end of the statement may be the login.
        let end = open + 1;
        while (end < this.#kind.length && !this.#mark(end, ';') && this.#spend(1)) {
          if ((this.#from[end] as number) > site.open + LOGIN_LIMITS.maxCallChars) break;
          end++;
        }
        this.#walk([open + 1, end], node, 0, undefined, false, false);
        this.#sites.push({ open, at: site.at, args: [], login: { from: 0 }, node });
        continue;
      }
      const { from, to } = site.login;
      for (const arg of args.slice(from, to)) this.#walk(arg, node, 0, undefined, false, false);
      this.#sites.push({ open, at: site.at, args, login: site.login, node });
    }
    this.#run(true);
    return this;
  }

  // --- the guard of an edit

  /** The nodes that a masked literal reaches. */
  #maskedNodes(): Set<Node> {
    const found = new Set<Node>();
    const add = (node: Node): void => {
      if (found.has(node)) return;
      found.add(node);
      open.push(node);
    };
    const open: Node[] = [];
    for (const node of this.#nodes.values()) if (node.masked) add(node);
    for (const { node } of this.#sites) if (node.masked) add(node);
    while (open.length > 0) for (const user of (open.pop() as Node).users) add(user);
    return found;
  }

  /** The names that hold a masked login: `name`, `name.prop`, a map key, a function. */
  maskedNames(): MaskedNames {
    const names: MaskedNames = { names: new Map(), keys: new Set(), funcs: new Set() };
    for (const node of this.#maskedNodes()) {
      if (node.name.startsWith('\0')) continue;
      if (node.kind === 'key') names.keys.add(node.name);
      else if (node.kind === 'func') names.funcs.add(node.name);
      else {
        const props = names.names.get(node.name);
        if (node.prop === undefined || props === null) names.names.set(node.name, null);
        else names.names.set(node.name, (props ?? new Set<string>()).add(node.prop));
      }
    }
    return names;
  }

  #pieceText(piece: number): string {
    return this.text.slice(this.#pieceFrom[piece], this.#pieceTo[piece]);
  }

  /**
   * The statements that use one of the names, in order, then the lines where one stands in what
   * may be code or text (a quote after a slash or a tag). Giving it a value is no use of it.
   */
  uses({ names, keys, funcs }: MaskedNames): string[] {
    const pieces = new Set<number>();
    const unsure = new Set<number>();
    let slash = false;
    const named = (body: string): boolean => {
      for (const [name] of body.matchAll(/[A-Za-z_$][A-Za-z0-9_$]*/g))
        if (names.has(name)) return true;
      return false;
    };
    for (let i = 0; i < this.#kind.length && this.#spend(1); i++) {
      const piece = this.#piece[i] as number;
      const start = this.#from[i] as number;
      if (this.#line[i] === true && this.#comment[i] !== true) slash = false;
      if (this.#mark(i, '/')) slash = true;
      const quoted = this.#kind[i] === T.Text || this.#kind[i] === T.Regex;
      const odd =
        slash ||
        (this.#kind[i] === T.Text &&
          (this.#mark(this.#prev[i] as number, '>') || this.#ends(this.#prev[i] as number)));
      if (odd && (quoted || this.#comment[i] === true)) {
        if (named(this.text.slice(start, this.#to[i])))
          unsure.add(this.text.lastIndexOf('\n', start) + 1);
      }
      if (piece < 0) continue;
      if (this.#kind[i] === T.Text) {
        if (keys.size > 0 && keys.has(this.#fixed([i, i + 1]) ?? '')) pieces.add(piece);
        // A template names its variables inside.
        if (this.text.charAt(start) === '`' && names.size > 0) {
          const body = this.text.slice(start, this.#to[i]);
          const code = body.indexOf('${');
          if (code >= 0 && named(body.slice(code))) pieces.add(piece);
        }
        continue;
      }
      if (this.#kind[i] !== T.Word) continue;
      const word = this.#word(i);
      const before = this.#prev[i] as number;
      if (funcs.has(word) || REFLECTS.has(word)) pieces.add(piece);
      if (this.#mark(before, '.') || (word !== 'this' && !names.has(word))) continue;
      const ref = this.#ref(i);
      // `this[name]` may be any variable.
      if (ref === undefined && this.#mark(this.#next[i] as number, '[')) pieces.add(piece);
      const props = ref === undefined ? undefined : names.get(ref.root);
      if (ref === undefined || props === undefined) continue;
      if (this.#mark(this.#next[i] as number, ':') && /[{,]/.test(this.#char(before))) continue;
      if (
        props !== null &&
        !ref.unknown &&
        ref.props.length > 0 &&
        !ref.props.some((prop) => props.has(prop))
      )
        continue;
      if (this.#isTarget(i)) continue;
      pieces.add(piece);
    }
    const lines = [...unsure].sort((a, b) => a - b);
    return [
      ...[...pieces].sort((a, b) => a - b).map((piece) => this.#pieceText(piece)),
      ...lines.map((from) => this.text.slice(from, this.#lineEnd(from, this.text.length))),
    ];
  }

  /** The functions called in a statement that uses one of the names. */
  calledWith(masked: MaskedNames): Set<string> {
    const uses = new Set(this.uses(masked));
    const called = new Set<string>();
    for (const [name, calls] of this.#calls) {
      for (const call of calls) {
        const piece = this.#piece[call] as number;
        if (!this.#spend(1) || piece < 0 || !uses.has(this.#pieceText(piece))) continue;
        called.add(name);
        break;
      }
    }
    return called;
  }

  #char(i: number): string {
    return i < 0 || this.#kind[i] !== T.Mark ? '' : this.text.charAt(this.#from[i] as number);
  }

  #targets: Set<number> | undefined;
  /** Whether the name at `at` is only given a value there (`p = ...`, not `p += ...`). */
  #isTarget(at: number): boolean {
    this.#targets ??= new Set(
      this.#given
        .filter(({ value }) => {
          if (typeof value !== 'number') return false;
          const equals = this.#prev[value] as number;
          return !/[-+*/%|&?^]/.test(this.text.charAt((this.#from[equals] as number) - 1));
        })
        .map(({ start }) => start),
    );
    return this.#targets.has(at);
  }

  /**
   * What decides where the masked logins of the text go, besides the calls themselves: the
   * names that the other arguments and the object of each such call are made of.
   */
  route(): Route {
    const masked = this.#maskedNodes();
    const route = { given: new Set<Given>(), calls: new Set<number>() };
    this.#address = route;
    this.#done.clear();
    const node: Node = {
      kind: 'func',
      name: '\0route',
      prop: undefined,
      inside: false,
      masked: false,
      users: [],
    };
    for (const site of this.#sites) {
      if (!masked.has(site.node)) continue;
      const { from, to } = site.login;
      for (const [index, arg] of site.args.entries())
        if (index < from || (to !== undefined && index >= to))
          this.#walk(arg, node, 0, undefined, false, false);
      const at = this.#at(site.at);
      const dot = at < 0 ? -1 : (this.#prev[at] as number);
      const owner = this.#mark(dot, '.') ? this.#target(this.#prev[dot] as number) : undefined;
      if (owner !== undefined)
        this.#follow(
          this.#node('name', owner.root, owner.props[owner.props.length - 1], false),
          node,
          at,
          0,
        );
      this.#run(false);
    }
    this.#address = undefined;
    const names: MaskedNames = { names: new Map(), keys: new Set(), funcs: new Set() };
    for (const id of this.#done) {
      const [kind, name, prop] = id.split('\0') as [string, string, string];
      if (kind === 'key') names.keys.add(name);
      if (kind !== 'name') continue;
      const props = names.names.get(name);
      if (prop === '' || props === null) names.names.set(name, null);
      else names.names.set(name, (props ?? new Set<string>()).add(prop));
    }
    for (const call of route.calls) names.funcs.add(this.#word(call));
    const callees = new Set<string>();
    for (const site of this.#sites)
      if (masked.has(site.node)) callees.add(this.#word(this.#at(site.at)));
    return { ...names, callees };
  }

  /**
   * The statements that give one of the names a value, call one of the functions or make one
   * of the called names anew, then the heads that bring one of them in.
   */
  gives({ names, keys, funcs, callees }: Route): string[] {
    const pieces = new Set<number>();
    const add = (at: number): void => {
      if ((this.#piece[at] ?? -1) >= 0) pieces.add(this.#piece[at] as number);
    };
    for (const given of this.#given) {
      if (!this.#spend(1)) break;
      const key = given.props[given.props.length - 1];
      // The head of a function is compared below, not its body.
      if (typeof given.value === 'number' && this.#funcByHead.has(given.value)) continue;
      if (typeof given.value === 'number' && callees.has(key ?? given.root)) add(given.start);
      const props = names.get(given.root);
      if (
        props === null ||
        (props !== undefined &&
          (given.unknown ||
            given.props.length === 0 ||
            given.props.some((prop) => props.has(prop)))) ||
        (typeof given.value !== 'number' &&
          keys.size > 0 &&
          (given.unknown || (key !== undefined && keys.has(key))))
      )
        add(given.start);
    }
    for (const name of funcs) for (const call of this.#calls.get(name) ?? []) add(call);
    const heads = this.#heads.filter(
      ({ name, param }) => names.has(name) || (!param && (callees.has(name) || funcs.has(name))),
    );
    return [
      ...[...pieces].sort((a, b) => a - b).map((piece) => this.#pieceText(piece)),
      ...heads.map(({ from, to }) => this.text.slice(this.#from[from], this.#to[to])),
    ];
  }
}

interface MaskedNames {
  /** Null: the whole variable. Otherwise the properties of it. */
  names: Map<string, Set<string> | null>;
  keys: Set<string>;
  funcs: Set<string>;
}
interface Route extends MaskedNames {
  /** The names of what is called with a masked login. */
  callees: Set<string>;
}

/**
 * Whether an edit leaves every masked login of a text where it goes (M38 C0a2). `shown` is the
 * masked text, `edited` the text that came back with mask words in it. Not so when a statement
 * that uses a variable with a masked login is new or changed, or when what gives such a login
 * call its address is. A statement taken out is no harm.
 */
export function sameLoginRoutes(edited: string, shown: string): boolean {
  if (edited === shown) return true;
  const flowOf = (text: string): Flow | undefined | false => {
    const { sites, spent } = callSpans(text);
    if (spent) return false;
    if (sites.length === 0) return undefined;
    const flow = new Flow(text).follow(sites);
    return flow.failed ? false : flow;
  };
  const was = flowOf(shown);
  if (was === false) return false;
  let called = new Set<string>();
  const now = flowOf(edited);
  if (now === false) return false;
  if (was !== undefined) {
    const names = was.maskedNames();
    if (names.names.size + names.keys.size + names.funcs.size > 0) {
      const known = was.uses(names);
      const flow = now ?? new Flow(edited);
      called = was.calledWith(names);
      let next = 0;
      for (const use of flow.uses(names)) {
        while (next < known.length && known[next] !== use) next++;
        if (next++ >= known.length) return false;
      }
      if (flow.failed) return false;
    }
  }
  if (now === undefined) return true;
  const route = now.route();
  for (const name of called) route.callees.add(name);
  const before = (was ?? new Flow(shown)).gives(route);
  const after = now.gives(route);
  return (
    !now.failed &&
    was?.failed !== true &&
    before.length === after.length &&
    before.every((text, index) => text === after[index])
  );
}

// ---------------------------------------------------------------------------------------
// Literals, key blocks, JWTs and inline logins: linear forms of the expressions of M10
// ---------------------------------------------------------------------------------------

/**
 * The one-line string literals of a line or a text. A quote with no end on its line opens
 * nothing. The steps are counted: over the budget the rest is one literal (fails closed).
 */
export function literalSpans(text: string, budget = { left: text.length * 4 + 100_000 }): Span[] {
  const spans: Span[] = [];
  let i = 0;
  while (i < text.length) {
    const quote = text.charAt(i);
    if (!isQuote(quote)) {
      i++;
      continue;
    }
    let j = i + 1;
    let closed = false;
    while (j < text.length) {
      const c = text.charAt(j);
      if (c === '\n') break;
      if (c === '\\') {
        if (j + 1 >= text.length || text.charAt(j + 1) === '\n') break;
        j += 2;
        continue;
      }
      if (c === quote) {
        closed = true;
        break;
      }
      j++;
    }
    if (closed) {
      spans.push({ from: i + 1, to: j });
      i = j + 1;
      continue;
    }
    budget.left -= j - i;
    if (budget.left <= 0) {
      spans.push({ from: i + 1, to: text.length });
      return spans;
    }
    i++;
  }
  return spans;
}

const PEM_BEGIN = /-----BEGIN [A-Z0-9 ]{0,60}(?:PRIVATE KEY|CERTIFICATE)-----/g;
const PEM_END = /-----END [A-Z0-9 ]{0,80}-----/g;

/** PEM blocks. One with no end (a cut text) runs over the base64 lines that follow. */
export function pemSpans(text: string): Span[] {
  const spans: Span[] = [];
  // Asked once: with no end after one block there is none after a later one.
  let ends = true;
  PEM_BEGIN.lastIndex = 0;
  for (let found = PEM_BEGIN.exec(text); found !== null; found = PEM_BEGIN.exec(text)) {
    const after = found.index + found[0].length;
    PEM_END.lastIndex = after;
    const end: RegExpExecArray | null = ends ? PEM_END.exec(text) : null;
    ends = end !== null;
    let to = end === null ? after : end.index + end[0].length;
    if (end === null) while (to < text.length && /[A-Za-z0-9+/=\s\\]/.test(text.charAt(to))) to++;
    spans.push({ from: found.index, to });
    PEM_BEGIN.lastIndex = Math.max(to, after);
  }
  return spans;
}

const isJwtChar = (c: string): boolean => /[A-Za-z0-9_-]/.test(c) && c !== '';

/** `eyJ....` in three parts of at least 8 characters each. */
export function jwtSpans(text: string): Span[] {
  const spans: Span[] = [];
  let runEnd = -1;
  const endOf = (at: number): number => {
    let end = at;
    while (end < text.length && isJwtChar(text.charAt(end))) end++;
    return end;
  };
  for (let at = text.indexOf('eyJ'); at >= 0; at = text.indexOf('eyJ', at + 1)) {
    if (at > 0 && /\w/.test(text.charAt(at - 1))) continue;
    if (at >= runEnd) runEnd = endOf(at);
    if (runEnd - at < 11 || text.charAt(runEnd) !== '.') continue;
    const second = endOf(runEnd + 1);
    if (second - runEnd - 1 < 8 || text.charAt(second) !== '.') continue;
    const third = endOf(second + 1);
    if (third - second - 1 < 8) continue;
    spans.push({ from: at, to: third });
    at = third - 1;
  }
  return spans;
}

/** `:user/password@`, as in Oracle's `jdbc:oracle:thin:user/password@host`. */
export function inlineUserSpans(text: string): Span[] {
  const spans: Span[] = [];
  let stop = -1;
  for (let at = text.indexOf(':'); at >= 0; at = text.indexOf(':', at + 1)) {
    let slash = at + 1;
    while (slash < text.length && !/[\s:/@'"`]/.test(text.charAt(slash))) slash++;
    if (slash === at + 1 || text.charAt(slash) !== '/') continue;
    if (stop <= slash) {
      stop = slash + 1;
      while (stop < text.length && !/[\s@'"`]/.test(text.charAt(stop))) stop++;
    }
    if (stop === slash + 1 || text.charAt(stop) !== '@') continue;
    spans.push({ from: at, to: stop + 1 });
    at = stop;
  }
  return spans;
}
