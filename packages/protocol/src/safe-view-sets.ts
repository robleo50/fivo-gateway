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
  /** M38 C0b: a value the engine lets a person choose for a connector, or a time plan. */
  'setting',
  /** M38 C0b: the name of a connector's property, with the names of the objects it stands in. */
  'setting_name',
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

/** The values of a connector's settings that the engine offers, in lower case. */
const SETTINGS: ReadonlySet<string> = new Set([
  ...words(
    // When and how it polls, reads and answers.
    'interval|time|cron|none|move|delete|after_processing|date|name|size|file|ftp|sftp|s3|smb|webdav|' +
      'smb202|smb210|smb300|smb302|smb311|ask|yes|no|' +
      'auto-generate (before processing)|auto-generate (after source transformer)|' +
      'auto-generate (destinations completed)|postprocessor|' +
      // Requests, encodings and content types.
      'get|post|put|patch|delete|head|options|basic|digest|javascript|custom|oauth2|header|query|' +
      'default_encoding|utf-8|utf-16|utf-16le|utf-16be|iso-8859-1|us-ascii|windows-1252|' +
      'text/plain|text/html|text/xml|text/csv|text/css|application/json|application/xml|application/pdf|' +
      'application/octet-stream|application/soap+xml|application/fhir+json|application/fhir+xml|' +
      'application/hl7-v2|application/x-www-form-urlencoded|multipart/form-data|' +
      // The framing of a message, a segment's end, acknowledgement codes.
      'mllp|0b|1c0d|1c|0d|0a|02|03|04|06|15|\\r|\\n|\\r\\n|aa|ae|ar|ca|ce|cr|aa,ca|ae,ce|ar,cr|' +
      'msh_segment|destination_encoded|yyyymmddhhmmss|yyyymmddhhmmss.sss|' +
      // Documents, mail, DICOM.
      'pdf|rtf|attachment|both|inches|mm|twips|ssl|tls|starttls|notls|aes|3des|without|low|med|high|' +
      'default|soap11http|soap12http|' +
      'please select one|org.postgresql.driver|com.mysql.jdbc.driver|com.mysql.cj.jdbc.driver|' +
      'oracle.jdbc.driver.oracledriver|net.sourceforge.jtds.jdbc.driver|org.sqlite.jdbc|' +
      'com.microsoft.sqlserver.jdbc.sqlserverdriver|org.mariadb.jdbc.driver|sun.jdbc.odbc.jdbcodbcdriver|' +
      'com.mirth.connect.connectors.ws.defaultacceptmessage',
  ),
  // The engine's own default of what is binary: a pattern with the sign that parts the words.
  'application/.*(?<!json|xml)$|image/.*|video/.*|audio/.*',
]);
const DESTINATION_RESPONSE = /^d\d{1,3}$/;
const REGION =
  /^(?:us|eu|ap|ca|sa|me|af|il|cn)-(?:gov-)?(?:north|south|east|west|central|northeast|southeast|northwest|southwest)-\d$/;

/**
 * A time plan of the engine (Quartz): six or seven fields with one `?`, each of `*`, a number
 * in the range of its field, a range, a step or a list. No date, no phone number has the form.
 */
function isCron(value: string): boolean {
  const fields = value.split(' ');
  if (fields.length < 6 || fields.length > 7 || !fields.includes('?')) return false;
  const most = [59, 59, 23, 31, 12, 7, 2099];
  return fields.every((field, at) => {
    if (field === '*') return true;
    if (field === '?') return at === 3 || at === 5;
    if (at === 6 && !/^20\d{2}$/.test(field)) return false;
    return field.split(/[,/-]/).every((part, index) => {
      if (part === '*') return index === 0;
      if (at === 5 && /^(?:SUN|MON|TUE|WED|THU|FRI|SAT)$/.test(part)) return true;
      if (at === 4 && /^(?:JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC)$/.test(part))
        return true;
      return /^\d{1,4}$/.test(part) && Number(part) <= (most[at] ?? 0);
    });
  });
}

/**
 * The property names of the connector classes the gateway has a list for: the same names as
 * packages/engine-connector/src/reads/connector-settings-list.ts (a gateway test compares
 * them). A name that is not here may be from a person or an extension: the rule of a label.
 */
const SETTING_NAMES: ReadonlySet<string> = new Set(
  `
acceptTo ackBytes afterProcessingAction aggregateResults allDay anonymous applicationEntity async
attachmentContents attachmentNames attachmentTypes attachments attachmentsVariable authType
authentication authenticationType authenticatorClass batchMessageDelimiterIncluded batchProperties
batchScript batchSkipRecords bcc bigEndian binary binaryMimeTypes binaryMimeTypesRegex body bufSize
bufferSize cacheResults canBatch cc channelId channelTemplate charset charsetEncoding checkFileAge
checkRemoteHost className clientId columnNames columnWidths configurationSettings connectTo
connectionFactoryClass connectionProperties content contentType contextPath convertLineBreaks
credentials credentialsVariable cronJobs customHeaders dataTypeBinary dateFormat dayOfMonth defts
description deserializationProperties dest destinationConnectorProperties destinationName
directoryRecursion documentType driver durableTopic duration encoding encrypt encryption
endOfMessageBytes endingHour endingMinute envelope errorACKCode errorACKMessage errorMoveToDirectory
errorMoveToFileName errorOnExists errorReadingAction errorResponseAction escapeWithDoubleQuote
expression fetchSize fileAge fileFilter fileSizeMaximum fileSizeMinimum firstResponse from
handleRepetitions handleSubcomponents headers headersVariable host hostKeyChecking html idleTo ignoreCR
ignoreDot ignoreFileSizeMaximum ignoreResponse inactiveDays includeFilterTransformer includeMetadata
inferX12Delimiters initialCommands isUseAttachmentsVariable isUseCredentialsVariable
isUseHeadersVariable jndiConnectionFactoryName jndiInitialContextFactory jndiProviderUrl
keepConnectionOpen keyAuth keyFile keyPW keyStore keyStorePW knownHostsFile level
listenerConnectorProperties localAddress localApplicationEntity localHost localPort locationKey
locationURI mapVariables maxConnections maxIdleTime maxRetries method moveToDirectory moveToFileName
msh15ACKAccept multipart nackBytes nativeData noClientAuth nossl2 numberedRows oneWay opaque operation
originalIdMapVariable originalMessageControlId output outputAppend outputPattern overrideLocalBinding
pageHeight pageUnit pageWidth parameters parametersVariable parseMultipart passPhrase passcode passive
password passwordAuth pdv1 pluginPointName pluginProperties pollConnectorProperties
pollConnectorPropertiesAdvanced pollOnStart pollingFrequency pollingHour pollingMinute pollingType port
priority processBatch processingThreads properties proxyAddress proxyPort query queueBufferSize
queueEnabled queueOnResponseTimeout rcvpdulen realm reaper reattachAttachments receiveTimeout
reconnectInterval reconnectIntervalMillis regenerateTemplate regex region rejectedACKCode
rejectedACKMessage releaseTo remoteAddress remotePort replyTo requestTo resourceIds
respondAfterProcessing respondOnNewConnection responseAddress responseBinaryMimeTypes
responseBinaryMimeTypesRegex responseContentType responseDataTypeBinary responseGenerationProperties
responseHeaders responseHeadersVariable responseIncludeMetadata responseParseMultipart responsePort
responseStatusCode responseTimeout responseValidationProperties responseVariable responseXmlBody
retryCount retryInterval retryIntervalMillis rotate rspDelay rspTo scheme schemeProperties script secure
segmentDelimiter select selector sendFirst sendTimeout serializationProperties serverMode service
serviceName shutdownDelay smbMaxVersion smbMinVersion smtpHost smtpPort sndpdulen soCloseDelay
soapAction soapBinding socketTimeout sorcvbuf sortBy sosndbuf sourceConnectorProperties splitType
startOfMessageBytes startingHour startingMinute staticResources stgcmt stripNamespaces subject
successfulACKCode successfulACKMessage tcpDelay template temporary threadAssignmentVariable threadCount
timeout tls to tokenLocation topic transmissionModeProperties trustStore trustStorePW ts1 uidnegrsp
update updateMode url useAuthentication useDefaultCredentialProviderChain useHeadersVariable useJndi
useMLLPv2 useMtom useParametersVariable usePreemptiveAuthentication useProxyServer
useResponseHeadersVariable useScript useStrictParser useStrictValidation useTemporaryCredentials
username validateConnection validateMessageControlId validateResponse verificationURL weekly wsdlUrl
xmlBody
`
    .trim()
    .split(/\s+/),
);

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
    case 'setting':
      return (
        SETTINGS.has(lower) ||
        DESTINATION_RESPONSE.test(value) ||
        REGION.test(value) ||
        isCron(value)
      );
    case 'setting_name':
      return value.split('.').every((part) => SETTING_NAMES.has(part));
  }
}
