import { PORT, hostPort } from './address';
import { isFolderName, isPathWord, isPlainHost, isPlainName, isSetUpName } from './names';
import type { AddressParts, NotKnownReason } from './result';
import type { SqlProduct } from './sql';

// The shapes of an address in channel code (M35 O2): a connection string, a web address, a
// folder, a host with a port. The text still has places nobody filled in: a private-use
// character stands for each value that was not followed yet. A shape asks for a value only when
// it stands in a part of the address that may leave the gateway, so a user name, a password and
// a parameter are cut off before anyone looks at what is in them.
//
// A form it does not know gives not known, never a guess.

/** Between the parts of an address given as several arguments (host, port). */
export const PART = '\u0001';

const FIRST_HOLE = 0xe000;
const MAX_HOLES = 6_000;
export const holeChar = (index: number): string =>
  String.fromCharCode(FIRST_HOLE + Math.min(index, MAX_HOLES));
export const holeIndex = (char: string): number => char.charCodeAt(0) - FIRST_HOLE;
const isHole = (c: number): boolean => c >= FIRST_HOLE && c <= FIRST_HOLE + MAX_HOLES;

export function firstHole(text: string): number {
  for (let i = 0; i < text.length; i += 1) if (isHole(text.charCodeAt(i))) return i;
  return -1;
}

/** Why a part is missing: the value that was not known, or a fixed reason. */
export type Miss = { hole: string } | { reason: NotKnownReason };
export type Shape =
  | { need: string }
  | {
      parts: AddressParts;
      miss?: Miss;
      /** `SELECT ... INTO name` makes a table there; elsewhere the name is a variable. */
      intoTable?: boolean;
      /** Whose rules the SQL of this connection follows. */
      product?: SqlProduct;
    };
/**
 * Whether the value of a hole can still be looked for. `script`: only where the scripts say it,
 * not in the configuration map, because the place may as well hold a password.
 */
export type CanOpen = (hole: string, script: boolean) => boolean;
/** `mapped`: the values in the text that the configuration map gave. */
export type ShapeReader = (text: string, canOpen: CanOpen, mapped?: readonly string[]) => Shape;

class Parts {
  readonly parts: AddressParts = {};
  private need: string | undefined;
  private miss: Miss | undefined;
  constructor(private readonly canOpen: CanOpen) {}

  /** The text when it has no hole; otherwise the hole is asked for, or the part is missing. */
  clean(text: string, script = false): string | undefined {
    let closed: string | undefined;
    for (const ch of text) {
      if (!isHole(ch.charCodeAt(0))) continue;
      if (this.canOpen(ch, script)) {
        this.need ??= ch;
        return undefined;
      }
      closed ??= ch;
    }
    if (closed === undefined) return text;
    this.miss ??= { hole: closed };
    return undefined;
  }

  missing(reason: NotKnownReason): void {
    this.miss ??= { reason };
  }

  /** Nothing of it can be told: what was read so far goes too. */
  unreadable(): Shape {
    if (this.need !== undefined) return { need: this.need };
    return { parts: {}, miss: this.miss ?? { reason: 'not_read' } };
  }

  /** `host:port`, `[::1]:port`. */
  hostAndPort(text: string): void {
    if (firstHole(text) < 0) {
      const read = hostPort(text);
      if (read === undefined || read === 'dynamic') this.missing('not_read');
      else {
        this.known(read.host);
        if (read.port !== undefined) this.port(read.port);
      }
      return;
    }
    const colon = text.lastIndexOf(':');
    const host = this.clean(colon < 0 ? text : text.slice(0, colon));
    if (host !== undefined) this.host(host);
    if (colon >= 0) {
      const port = this.clean(text.slice(colon + 1));
      if (port !== undefined) this.port(port);
    }
  }

  host(text: string): void {
    const read = hostPort(text.trim());
    if (read === undefined || read === 'dynamic') this.missing('not_read');
    else {
      this.known(read.host);
      if (read.port !== undefined) this.port(read.port);
    }
  }

  private known(host: string): void {
    if (isPlainHost(host)) this.parts.host = host;
    else this.missing('not_shown');
  }

  /** The value when it is a name; a key or an identifier is not shown. */
  name(field: 'database' | 'instance' | 'channel', text: string): void {
    if (field === 'channel' ? isPlainName(text) : isSetUpName(text)) this.parts[field] = text;
    else this.missing('not_shown');
  }

  port(text: string): void {
    const value = text.trim();
    if (PORT.test(value) && Number(value) >= 1 && Number(value) <= 65_535) {
      this.parts.port = Number(value);
    } else this.missing('not_read');
  }

  database(text: string | undefined): void {
    if (text === undefined || text === '') {
      this.missing('not_read');
      return;
    }
    const name = this.clean(text);
    if (name !== undefined) this.name('database', name);
  }

  /**
   * The leading parts of a path that are words of an address. At the first one that is not, the
   * path ends: a shorter path costs little, a key in it costs much. The configuration map is
   * not asked for a piece of a path. `fits` is the rule for one part.
   */
  segments(text: string, fits: (segment: string) => boolean = isPathWord): string[] {
    const good: string[] = [];
    for (const segment of text.split('/')) {
      if (segment === '') continue;
      const clean = this.clean(segment, true);
      if (clean === undefined) {
        this.parts.cut = true;
        break;
      }
      if (!fits(clean)) {
        this.parts.cut = true;
        this.missing('not_shown');
        break;
      }
      good.push(clean);
    }
    return good;
  }

  done(): Shape {
    if (this.need !== undefined) return { need: this.need };
    return this.miss === undefined ? { parts: this.parts } : { parts: this.parts, miss: this.miss };
  }
}

/** `text` up to the first of the characters, and the rest with that character. */
function cutAt(text: string, chars: string): [string, string] {
  for (let i = 0; i < text.length; i += 1) {
    if (chars.includes(text[i] as string)) return [text.slice(0, i), text.slice(i)];
  }
  return [text, ''];
}

const afterUser = (authority: string): string => authority.slice(authority.lastIndexOf('@') + 1);

/**
 * An `@` behind what was taken for the host may be the end of a password that holds `/`, `?` or
 * even `?name=`. The host is then a piece of the login: nothing of it may leave.
 */
const loginMayGoOn = (rest: string): boolean => rest.includes('@');

/** The `name=value` parts of a SQL Server string; a value in braces may hold a `;`. */
function properties(text: string): string[] | undefined {
  const found: string[] = [];
  let i = 0;
  while (i < text.length) {
    let end = i;
    let equals = -1;
    while (end < text.length && text[end] !== ';') {
      if (text[end] === '=' && equals < 0) {
        equals = end;
        let value = end + 1;
        while (text[value] === ' ') value += 1;
        if (text[value] === '{') {
          let close = value + 1;
          for (;;) {
            close = text.indexOf('}', close);
            if (close < 0) return undefined;
            if (text[close + 1] !== '}') break;
            close += 2;
          }
          end = close;
        }
      }
      end += 1;
    }
    if (end > i) found.push(text.slice(i, end));
    i = end + 1;
  }
  return found;
}

function sqlServer(rest: string, jtds: boolean, out: Parts): Shape {
  if (!rest.startsWith('//')) {
    out.clean(rest.slice(0, 1));
    return out.unreadable();
  }
  const [authority, tail] = cutAt(rest.slice(2), ';');
  let server = authority;
  let database: string | undefined;
  if (jtds) {
    const slash = server.indexOf('/');
    if (slash >= 0) {
      database = server.slice(slash + 1);
      server = server.slice(0, slash);
    }
  }
  if (loginMayGoOn(rest) || server.includes('/') || database?.includes('/') === true) {
    return out.unreadable();
  }
  const list = properties(tail);
  if (list === undefined) return out.unreadable();
  const known = new Map<string, string>();
  let unknownTail: string | undefined;
  for (const one of list) {
    const equals = one.indexOf('=');
    const name = (equals < 0 ? one : one.slice(0, equals)).trim().toLowerCase();
    if (firstHole(name) >= 0) {
      // ';' + options: the scripts may say what is in it; the configuration map is not asked.
      unknownTail ??= name;
      continue;
    }
    const field = {
      databasename: 'database',
      database: 'database',
      servername: 'server',
      server: 'server',
      portnumber: 'port',
      port: 'port',
      instancename: 'instance',
      instance: 'instance',
    }[name];
    if (field === undefined || equals < 0) continue;
    // Twice the same: one of the two may be a piece of a password.
    if (known.has(field)) return out.unreadable();
    let value = one.slice(equals + 1).trim();
    if (value.startsWith('{') && value.endsWith('}')) value = value.slice(1, -1);
    known.set(field, value);
  }
  if (server === '') server = known.get('server') ?? '';
  const slash = server.indexOf('\\');
  let instance = known.get('instance');
  if (slash >= 0) {
    const [name, port] = cutAt(server.slice(slash + 1), ':');
    instance = name;
    server = server.slice(0, slash) + port;
  }
  out.hostAndPort(server);
  if (instance !== undefined) {
    const name = out.clean(instance);
    if (name !== undefined) out.name('instance', name);
  }
  const port = known.get('port');
  if (port !== undefined) {
    const value = out.clean(port);
    if (value !== undefined) out.port(value);
  }
  database = known.get('database') ?? database;
  if ((database === undefined || database === '') && unknownTail !== undefined) {
    out.clean(unknownTail, true);
  }
  out.database(database);
  return out.done();
}

function slashForm(rest: string, db2: boolean, out: Parts): Shape {
  if (!rest.startsWith('//')) {
    out.clean(rest.slice(0, 1));
    return out.unreadable();
  }
  const [authority, tail] = cutAt(rest.slice(2), '/?;#');
  if (loginMayGoOn(tail)) return out.unreadable();
  const server = afterUser(authority);
  if (server.includes(',') || server.includes('(')) return out.unreadable();
  out.hostAndPort(server);
  const [database, more] = cutAt(tail.startsWith('/') ? tail.slice(1) : '', db2 ? ':?;#' : '?;#');
  if (database.includes('/') || (db2 && more.startsWith('/'))) return out.unreadable();
  out.database(database);
  return out.done();
}

/** The one value of `(NAME = value)` in an Oracle description, `undefined` for none or several. */
function described(text: string, name: string): string | undefined {
  const found = [
    ...text.matchAll(new RegExp(`\\(\\s{0,8}${name}\\s{0,8}=\\s{0,8}([^()\\s]{1,256})`, 'gi')),
  ];
  return found.length === 1 ? found[0]?.[1] : undefined;
}

function oracle(rest: string, out: Parts): Shape {
  const at = rest.lastIndexOf('@');
  if (at < 0) {
    const hole = firstHole(rest);
    if (hole === 0) out.clean(rest.slice(0, 1));
    return out.unreadable();
  }
  const left = rest.slice(0, at);
  // `@host/service?key=a@b`: the last `@` is not the one before the host.
  if ((left.includes('@') && left.includes('?')) || left.includes('(') || left.startsWith('//')) {
    return out.unreadable();
  }
  let right = rest.slice(at + 1);
  if (right.startsWith('(')) {
    const host = described(right, 'HOST');
    const port = described(right, 'PORT');
    const service = described(right, 'SERVICE_NAME');
    const sid = described(right, 'SID');
    if (host === undefined || (service === undefined) === (sid === undefined)) {
      return out.unreadable();
    }
    const name = out.clean(host);
    if (name !== undefined) out.host(name);
    if (port !== undefined) {
      const value = out.clean(port);
      if (value !== undefined) out.port(value);
    }
    out.database(service ?? sid);
    return out.done();
  }
  right = cutAt(right, '?')[0].replace(/^(?:tcps?:)?\/\//i, '');
  const [server, path] = cutAt(right, '/');
  if (path !== '') {
    out.hostAndPort(server);
    // service, service:dedicated, service/instance
    out.database(cutAt(path.slice(1), ':/')[0]);
    return out.done();
  }
  const pieces = server.split(':');
  if (pieces.length === 3) {
    out.hostAndPort(`${pieces[0]}:${pieces[1]}`);
    out.database(pieces[2]);
    return out.done();
  }
  // A name of tnsnames.ora, or a value that is still to be looked for.
  if (firstHole(server) >= 0) out.clean(server);
  return out.unreadable();
}

/** A connection string: server, port, database and the instance of a SQL Server. */
export const connectionString: ShapeReader = (whole, canOpen) => {
  const shape = readConnection(whole, canOpen);
  const intoTable = /^\s{0,8}jdbc:(?:sqlserver|jtds|sybase|postgresql|ucanaccess|odbc):/i.test(
    whole.slice(0, 40),
  );
  if ('need' in shape) return shape;
  const product = productOf(whole);
  return {
    ...shape,
    ...(intoTable ? { intoTable } : {}),
    ...(product === undefined ? {} : { product }),
  };
};

const PRODUCTS: readonly [RegExp, SqlProduct][] = [
  [
    /^(?:jdbc:(?:sqlserver|jtds:sqlserver):|com\.microsoft\.sqlserver|net\.sourceforge\.jtds)/i,
    'mssql',
  ],
  [/^(?:jdbc:postgresql:|org\.postgresql)/i, 'postgres'],
  [/^(?:jdbc:(?:mysql|mariadb):|com\.mysql|org\.mariadb)/i, 'mysql'],
  [/^(?:jdbc:oracle:|oracle\.jdbc)/i, 'oracle'],
  [/^(?:jdbc:db2:|com\.ibm\.db2)/i, 'db2'],
];
/** The database a connection string or a driver's class is for. */
export function productOf(text: string): SqlProduct | undefined {
  const start = text.trimStart().slice(0, 40);
  return PRODUCTS.find(([pattern]) => pattern.test(start))?.[1];
}

const readConnection: ShapeReader = (whole, canOpen) => {
  const out = new Parts(canOpen);
  const text = whole.trim();
  const driver = /^jdbc:([a-z0-9]{1,24}):/i.exec(text.slice(0, 40));
  if (driver === null) {
    const hole = firstHole(text);
    // Only a value that can hold the start of the string: nothing behind it is looked at.
    if (hole >= 0 && /^(?:j|jd|jdb|jdbc|jdbc:[a-z0-9]{0,24})?$/i.test(text.slice(0, hole))) {
      out.clean(text.slice(hole, hole + 1));
    }
    return out.unreadable();
  }
  const rest = text.slice(driver[0].length);
  switch ((driver[1] as string).toLowerCase()) {
    case 'sqlserver':
      return sqlServer(rest, false, out);
    case 'jtds':
      return /^sqlserver:/i.test(rest) ? sqlServer(rest.slice(10), true, out) : out.unreadable();
    case 'postgresql':
    case 'mysql':
    case 'mariadb':
      return slashForm(rest, false, out);
    case 'db2':
      return slashForm(rest, true, out);
    case 'oracle': {
      const kind = /^(?:thin|oci8?):/i.exec(rest);
      return kind === null ? out.unreadable() : oracle(rest.slice(kind[0].length), out);
    }
    default:
      return out.unreadable();
  }
};

const FILE_SCHEMES = new Set(['ftp', 'ftps', 'sftp', 'smb', 'file']);

/** A web address: scheme, host, port and path; no user, no query, no fragment. */
export const webAddress: ShapeReader = (whole, canOpen) => {
  const out = new Parts(canOpen);
  const text = whole.trim();
  const scheme = /^([a-z][a-z0-9+.-]{0,20}):\/\//i.exec(text.slice(0, 32));
  if (scheme === null) {
    const hole = firstHole(text);
    if (hole >= 0 && /^[a-z0-9+.-]{0,20}:?\/{0,2}$/i.test(text.slice(0, hole))) {
      out.clean(text.slice(hole, hole + 1));
    }
    return out.unreadable();
  }
  const name = (scheme[1] as string).toLowerCase();
  if (FILE_SCHEMES.has(name)) return folder(false, true)(text, canOpen);
  if (name !== 'http' && name !== 'https') return out.unreadable();
  out.parts.scheme = name;
  const [authority, tail] = cutAt(text.slice(scheme[0].length), '/?#;\\');
  if (loginMayGoOn(tail)) return out.unreadable();
  out.hostAndPort(afterUser(authority));
  const segments = out.segments(cutAt(tail, '?#;')[0]);
  if (segments.length > 0) out.parts.path = `/${segments.join('/')}`;
  return out.done();
};

/**
 * A folder: `\` is read as `/`. The last part is a file's name and is not kept, unless `whole`
 * says that the path is the folder itself. A part the script writes out is a name of the set-up;
 * one the configuration map gave, and with `strict` every one, must be words of an address.
 */
export const folder =
  (whole: boolean, strict = false): ShapeReader =>
  (given, canOpen, mapped = []) => {
    const out = new Parts(canOpen);
    let text = given.trim().replaceAll('\\', '/');
    if (firstHole(text) === 0) {
      if (out.clean(text.slice(0, 1)) === undefined) return out.unreadable();
    }
    let root = '';
    const scheme = /^(ftps?|sftp|smb|file):\/\//i.exec(text.slice(0, 10));
    if (scheme !== null) {
      const name = (scheme[1] as string).toLowerCase();
      const [authority, tail] = cutAt(text.slice(scheme[0].length), '/');
      const path = cutAt(tail, '?#')[0];
      if (loginMayGoOn(tail)) return out.unreadable();
      if (name !== 'file') {
        out.parts.scheme = name;
        out.hostAndPort(afterUser(authority));
      } else if (authority !== '') return out.unreadable();
      text = path;
      root = '/';
    } else if (text.startsWith('//')) {
      const [host, path] = cutAt(text.slice(2), '/');
      out.parts.scheme = 'smb';
      const name = out.clean(host);
      if (name !== undefined) out.host(name);
      text = path;
      root = '/';
    } else if (/^[a-z]:\//i.test(text.slice(0, 3))) {
      root = text.slice(0, 3);
      text = text.slice(3);
    } else if (text.startsWith('/')) root = '/';
    if (!whole) {
      const slash = text.lastIndexOf('/');
      if (slash < 0 && root === '') {
        // A bare file name stands in the engine's own folder, which no script tells.
        out.clean(text);
        out.missing('not_read');
        return out.done();
      }
      const file = text.slice(slash + 1);
      // The name itself is not needed, but a value of a script in it may hold more folders.
      for (const ch of file) if (isHole(ch.charCodeAt(0)) && canOpen(ch, true)) return { need: ch };
      text = text.slice(0, Math.max(slash, 0));
    }
    const pieces = mapped.flatMap((value) => value.split(/[\\/]/).map((one) => one.trim()));
    const isMapped = (segment: string): boolean =>
      pieces.some((one) => one !== '' && (segment.includes(one) || one.includes(segment)));
    const segments = out.segments(text, (segment) =>
      strict || isMapped(segment) ? isPathWord(segment) : isFolderName(segment),
    );
    const path = root + segments.join('/');
    if (path !== '' && !(path === '/' && text.replaceAll('/', '') !== '')) out.parts.folder = path;
    if (out.parts.folder === undefined) delete out.parts.cut;
    return out.done();
  };

/** host PART port; both may be missing. */
export const server =
  (scheme?: string): ShapeReader =>
  (text, canOpen) => {
    const out = new Parts(canOpen);
    if (scheme !== undefined) out.parts.scheme = scheme;
    const [host = '', port = ''] = text.split(PART);
    const name = out.clean(host);
    if (name !== undefined) out.host(name);
    if (port !== '') {
      const value = out.clean(port);
      if (value !== undefined) out.port(value);
    }
    return out.done();
  };

/** host PART port PART folder the login changed to PART path of a file or a folder. */
export const remoteFolder =
  (scheme: string, whole: boolean): ShapeReader =>
  (text, canOpen, mapped) => {
    const [host = '', port = '', changed = '', path = ''] = text.split(PART);
    const where = server(scheme)(`${host}${PART}${port}`, canOpen);
    if ('need' in where) return where;
    let full = path.replaceAll('\\', '/');
    const relative = !full.startsWith('/') && firstHole(full) !== 0;
    if (changed !== '' && relative) full = `${changed.replace(/\/{1,8}$/, '')}/${full}`;
    if (full === '' || (!whole && !full.includes('/') && firstHole(full) < 0)) {
      return { parts: where.parts, miss: where.miss ?? { reason: 'not_read' } };
    }
    const inside = folder(whole)(full, canOpen, mapped);
    if ('need' in inside) return inside;
    const miss = where.miss ?? inside.miss;
    const parts = { ...where.parts };
    if (inside.parts.folder !== undefined) parts.folder = inside.parts.folder;
    if (inside.parts.cut === true) parts.cut = true;
    return miss === undefined ? { parts } : { parts, miss };
  };

/** server PART port PART database, each given to a setter of its own. */
export const databaseServer: ShapeReader = (text, canOpen) => {
  const [host = '', port = '', database = ''] = text.split(PART);
  const where = server()(`${host}${PART}${port}`, canOpen);
  if ('need' in where) return where;
  const out = new Parts(canOpen);
  out.database(database);
  const name = out.done();
  if ('need' in name) return name;
  const miss = where.miss ?? name.miss;
  const parts = { ...where.parts, ...name.parts };
  return miss === undefined ? { parts } : { parts, miss };
};

/** A channel, by its name or by its id. */
export const channelTarget =
  (byId: boolean): ShapeReader =>
  (text, canOpen) => {
    const out = new Parts(canOpen);
    const name = out.clean(text.trim());
    if (name === '') out.missing('not_read');
    else if (name !== undefined) {
      if (byId) out.parts.channelId = name;
      else out.name('channel', name);
    }
    return out.done();
  };
