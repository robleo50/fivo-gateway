/**
 * M30 L1: values an engine or Fivo makes from a small set (a state, a data type, a connector
 * type, a product, a version, a time zone, an algorithm) and times an engine made. Each kind
 * has its own list, so the general word list of free text (safe-view-words.ts) does not grow.
 *
 * A value is shown only when the WHOLE value is on the list of its kind or has the strict
 * shape of that kind. Anything else is not read in parts here: it falls to the strict rule
 * of a `label` (safe-view.ts). None of these kinds is for a field a person fills.
 */

export const SET_KINDS = [
  /** A time the engine made: a log line's time, a run time of the pruner, the build date. */
  'time',
  /** The state of a channel, a connector, a connection, the pruner, the server or a message. */
  'state',
  /** The data type of a connector or of a stage of a message. */
  'data_type',
  /** The type of a connector: `TCP Listener`, `Source: HTTP Sender`. */
  'connector_type',
  /** The type of a filter or transformer step, or of a code template. */
  'step_type',
  /** A product with its version: a database, an operating system, a Java VM, an architecture. */
  'product',
  /** A version of digits and dots. */
  'version',
  /** A time zone the runtime knows. */
  'zone',
  /** An encryption, digest or signature algorithm, or a TLS version. */
  'algorithm',
] as const;
export type SetKind = (typeof SET_KINDS)[number];

const words = (text: string): ReadonlySet<string> => new Set(text.split('|'));

const STATES = words(
  'started|stopped|paused|deploying|undeploying|starting|stopping|pausing|deployed|undeployed|' +
    'not deployed|syncing|unknown|idle|connected|connecting|disconnected|receiving|sending|' +
    'reading|writing|polling|waiting|waiting for response|running|not running|received|' +
    'filtered|transformed|sent|queued|error|pending|info|failure',
);
const DATA_TYPES = words('hl7v2|hl7v3|xml|json|raw|delimited|edi/x12|ncpdp|dicom');
const CONNECTOR_WORDS = words(
  'tcp|http|https|file|database|javascript|channel|smtp|web|service|dicom|jms|document|ftp|' +
    'sftp|smb|listener|sender|reader|writer|dispatcher|receiver',
);
const STEP_TYPES = words(
  'javascript|mapper|message builder|rule builder|xslt step|xslt|external script|' +
    'destination set filter|iterator|java_script_step|mapper_step|message_builder_step|' +
    'xslt_step|external_script_step|iterator_step|destination_set_filter_step|' +
    'java_script_rule|rule_builder_rule|external_script_rule|iterator_rule|function|' +
    'drag_and_drop_code|compiled_code|drag-and-drop code block|compiled code block',
);
const PRODUCT_WORDS = words(
  'derby|postgres|postgresql|mysql|mariadb|oracle|sqlserver|sql|server|microsoft|apache|' +
    'linux|windows|mac|os|x|macos|darwin|freebsd|ubuntu|debian|centos|red|hat|enterprise|' +
    'rhel|alpine|win32|amd64|x86_64|x86|aarch64|arm64|i386|openjdk|java|hotspot|hotspot(tm)|' +
    'java(tm)|64-bit|32-bit|vm|client|eclipse|temurin|adoptium|corporation|zulu|azul|graalvm|' +
    'se|runtime|environment|jdk|jre|mirth|connect|open|integration|engine|oie|nextgen|' +
    'standard|datacenter|pro|home|edition|lts',
);
const ALGORITHMS = words(
  'aes|des|desede|rsa|ec|ecdsa|dsa|ed25519|aes/cbc/pkcs5padding|aes/gcm/nopadding|' +
    'aes/ecb/pkcs5padding|desede/cbc/pkcs5padding|pbkdf2withhmacsha1|pbkdf2withhmacsha256|' +
    'pbkdf2withhmacsha512|md5|bcrypt|sha1|sha-1|sha256|sha-256|sha384|sha-384|sha512|sha-512|' +
    'sha1withrsa|sha256withrsa|sha384withrsa|sha512withrsa|sha256withecdsa|sha384withecdsa|' +
    'sha512withecdsa|sslv3|tlsv1|tlsv1.1|tlsv1.2|tlsv1.3',
);

/**
 * The forms of a time the connector returns (packages/engine-connector/src/reads/run.ts and
 * its recorded responses): the day alone (`2024-07-11`, the build date), the day and the
 * time to the minute (`2026-12-09 02:00`, the pruner), to the second or to a fraction with a
 * point or a comma (`2026-12-10 10:00:00.000` a connection log, `2026-12-10 10:00:01,123` a
 * server log), and the ISO form with `T` and a zone (`Z`, `+0000`, `+00:00`).
 */
const TIME =
  /^(\d{4})-(\d{2})-(\d{2})(?:[ T](\d{2}):(\d{2})(?::(\d{2})(?:[.,]\d{1,6})?)?(?:Z|[+-]\d{2}:?\d{2})?)?$/;

function isTime(value: string): boolean {
  const found = TIME.exec(value);
  if (found === null) return false;
  const [year, month, day, hour, minute, second] = found.slice(1).map((part) => Number(part ?? 0));
  return (
    (year ?? 0) >= 2000 &&
    (year ?? 0) <= 2099 &&
    (month ?? 0) >= 1 &&
    (month ?? 0) <= 12 &&
    (day ?? 0) >= 1 &&
    (day ?? 0) <= 31 &&
    (hour ?? 0) <= 23 &&
    (minute ?? 0) <= 59 &&
    (second ?? 0) <= 59
  );
}

const VERSION_SHAPE =
  /^[vV]?(\d{1,3})\.(\d{1,3})(?:\.(\d{1,5}))?(?:\.(\d{1,3}))?(?:_\d{1,3})?(?:-\d{1,3})?(?:-(?:generic|amd64|arm64|aws|azure|snapshot|lts))?$/;

/**
 * A version of digits and dots: two to four parts of one to three digits (the third may have
 * five, an operating system's build, when the first two have at most two). Never a date: a
 * day, a month and a year of two or four digits, in either order, or a year first.
 */
export function isVersion(value: string): boolean {
  const found = VERSION_SHAPE.exec(value);
  if (found === null) return false;
  const [a = '', b = '', c, d] = found.slice(1);
  if (c !== undefined && c.length > 3 && (a.length > 2 || b.length > 2 || d !== undefined))
    return false;
  if (c !== undefined && d === undefined && (c.length === 2 || c.length === 4)) {
    const first = Number(a);
    const second = Number(b);
    const dayMonth = first >= 1 && first <= 31 && second >= 1 && second <= 12;
    const monthDay = first >= 1 && first <= 12 && second >= 1 && second <= 31;
    if (dayMonth || monthDay) return false;
  }
  return true;
}

const YEAR = /^20\d{2}$/;

function isProduct(value: string): boolean {
  const tokens = value.split(' ');
  if (tokens.length > 8) return false;
  let named = false;
  let versions = 0;
  let numbers = 0;
  for (const raw of tokens) {
    let token = raw;
    if (token.startsWith('(')) token = token.slice(1);
    if (token.endsWith(')') && !token.endsWith('(tm)')) token = token.slice(0, -1);
    if (token.endsWith(',')) token = token.slice(0, -1);
    if (PRODUCT_WORDS.has(token.toLowerCase())) named = true;
    else if (isVersion(token)) versions++;
    else if (YEAR.test(token) || /^\d{1,2}$/.test(token)) numbers++;
    else return false;
  }
  // One number beside the name at most (`Windows Server 2022`, `Windows 11`): never a row of them.
  return named && versions <= 2 && numbers <= 1;
}

function isConnectorType(value: string): boolean {
  const type = value.replace(/^(?:Source|Destination): /, '');
  const tokens = type.split(' ');
  return tokens.length <= 4 && tokens.every((token) => CONNECTOR_WORDS.has(token.toLowerCase()));
}

const ZONE_SHAPE = /^[A-Za-z][A-Za-z0-9_+-]{0,31}(?:\/[A-Za-z][A-Za-z0-9_+-]{0,31}){0,2}$/;

function isZone(value: string): boolean {
  if (!ZONE_SHAPE.test(value)) return false;
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: value });
    return true;
  } catch {
    return false;
  }
}

const SERVER_CODE = /^code_\d{1,3}$/;

/** Whether the whole value is on the list of its kind, or has that kind's strict shape. */
export function wholeValueShown(value: string, kind: SetKind): boolean {
  if (value.length > 80) return false;
  // Printable ASCII only: no control, invisible or foreign character takes part in a match.
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code > 0x7e) return false;
  }
  if (value !== value.trim() || value.includes('  ')) return false;
  const lower = value.toLowerCase();
  switch (kind) {
    case 'time':
      return isTime(value);
    case 'state':
      return STATES.has(lower) || SERVER_CODE.test(value);
    case 'data_type':
      return DATA_TYPES.has(lower);
    case 'connector_type':
      return isConnectorType(value);
    case 'step_type':
      return STEP_TYPES.has(lower);
    case 'product':
      return isProduct(value);
    case 'version':
      return isVersion(value);
    case 'zone':
      return isZone(value);
    case 'algorithm':
      return ALGORITHMS.has(lower);
  }
}
