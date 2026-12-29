import type { UseKind } from './result';

import { CONTAINER_CLASSES, hasList, listed } from './methods';

export { CONTAINER_CLASSES };

// What the script reader knows (M35 O2). A script is "read, no use" only when every class it
// names and every method it calls is one the reader reports, or one on the list of its class in
// `methods.ts`. Anything else makes the script `not_read: unknown_class`.

/** Classes of text, numbers, dates, XML and JSON: whatever comes out of them is one of these too. */
export const PLAIN_CLASSES = new Set([
  ...['String', 'Number', 'Boolean', 'Date', 'RegExp', 'Math', 'JSON', 'XML', 'XMLList', 'QName'],
  ...['Namespace', 'BigInt', 'Integer', 'Long', 'Double', 'Float', 'Short', 'Byte', 'Character'],
  ...['StringBuilder', 'StringBuffer', 'SimpleDateFormat', 'DateFormat', 'DecimalFormat', 'UUID'],
  ...['NumberFormat', 'BigDecimal', 'BigInteger', 'LocalDate', 'LocalTime', 'LocalDateTime'],
  ...['ZonedDateTime', 'OffsetDateTime', 'Instant', 'Duration', 'Period', 'ZoneId', 'ChronoUnit'],
  ...['DateTimeFormatter', 'Calendar', 'GregorianCalendar', 'TimeZone', 'Locale', 'Base64'],
  ...['StringTokenizer', 'Pattern', 'Matcher', 'MessageDigest', 'Hex', 'DigestUtils', 'DateUtil'],
  ...['DatatypeConverter', 'URLEncoder', 'URLDecoder', 'DateTime', 'DateTimeFormat', 'StringUtils'],
  ...[
    'StringEscapeUtils',
    'NumberUtils',
    'DateUtils',
    'DateFormatUtils',
    'WordUtils',
    'Uint8Array',
  ],
  ...['JSONObject', 'JSONArray', 'JsonObject', 'JsonArray', 'JsonNode', 'JsonParser', 'Document'],
  ...['Element', 'Node', 'NodeList', 'UUIDGenerator', 'XmlUtil', 'JsonUtil', 'HashUtil'],
  ...['Exception', 'Error', 'SerializerFactory', 'Random', 'AtomicInteger', 'AtomicLong'],
]);

/** What the engine puts into the source map: names and numbers of the message, headers. */
export const SOURCE_MAP_KEYS = new Set([
  ...[
    'headers',
    'parameters',
    'remoteAddress',
    'remotePort',
    'localAddress',
    'localPort',
    'method',
  ],
  ...['uri', 'url', 'protocol', 'query', 'contextPath', 'originalFilename', 'fileDirectory'],
  ...['fileSize', 'fileLastModified', 'pollId', 'pollSequenceId', 'pollComplete', 'batchId'],
  ...['batchSequenceId', 'batchComplete', 'sourceChannelId', 'sourceMessageId', 'destinationSet'],
  ...['sourceChannelIds', 'sourceMessageIds'],
]);

/** They call what they are given, on some thing at least. */
export const CALLS_BACK = new Set([
  ...['forEach', 'map', 'filter', 'reduce', 'reduceRight', 'some', 'every', 'sort', 'findIndex'],
  ...['flatMap', 'find', 'replace', 'stringify', 'parse', 'removeIf', 'computeIfAbsent', 'collect'],
  ...['computeIfPresent', 'compute', 'merge', 'replaceAll', 'ifPresent', 'orElseGet', 'from'],
  ...['anyMatch', 'allMatch', 'noneMatch', 'sorted', 'comparing', 'generate', 'iterate', 'toArray'],
  ...['peek', 'min', 'max', 'transform', 'then', 'catch', 'forEachOrdered', 'forEachRemaining'],
]);

/**
 * Methods of text and numbers. No client, connection or file has one that reaches out, so they
 * are harmless on a thing nobody knows; and what they give is text, a number or a list of texts.
 */
export const PLAIN_RESULTS = new Set([
  ...['toString', 'trim', 'trimStart', 'trimEnd', 'strip', 'split', 'replaceAll', 'replaceFirst'],
  ...['replace', 'substring', 'substr', 'indexOf', 'lastIndexOf', 'charAt', 'charCodeAt', 'match'],
  ...['codePointAt', 'matches', 'toUpperCase', 'toLowerCase', 'toLocaleUpperCase', 'padStart'],
  ...['toLocaleLowerCase', 'startsWith', 'endsWith', 'padEnd', 'repeat', 'equals', 'length'],
  ...['equalsIgnoreCase', 'compareTo', 'compareToIgnoreCase', 'localeCompare', 'toFixed'],
  ...['toPrecision', 'intValue', 'longValue', 'doubleValue', 'floatValue', 'booleanValue'],
  ...['hashCode', 'toCharArray', 'getBytes', 'isBlank', 'hasOwnProperty', 'toISOString'],
  // Of getClass() only the name may be asked: names.ts.
  ...['toXMLString', 'getClass'],
]);

/** What `ChannelUtil` tells without doing anything. */
export const CHANNEL_QUESTIONS = new Set([
  ...['getChannelNames', 'getChannelIds', 'getChannelName', 'getDeployedChannelNames'],
  ...['getDeployedChannelIds', 'getDeployedChannelName', 'getDeployedChannelId'],
  ...['getChannelState', 'getConnectorState'],
]);

/** Classes whose use must show up: named in a script, and no use of the kind found, it is said. */
export const CLASSES: Readonly<Record<string, UseKind>> = {
  DatabaseConnectionFactory: 'database',
  DriverManager: 'database',
  DataSource: 'database',
  BasicDataSource: 'database',
  HikariDataSource: 'database',
  HikariConfig: 'database',
  SQLServerDataSource: 'database',
  PGSimpleDataSource: 'database',
  MysqlDataSource: 'database',
  OracleDataSource: 'database',
  MongoClient: 'database',
  MongoClients: 'database',
  Jedis: 'database',
  URL: 'web',
  URLConnection: 'web',
  HttpURLConnection: 'web',
  HttpsURLConnection: 'web',
  HttpClient: 'web',
  HttpClients: 'web',
  HttpClientBuilder: 'web',
  CloseableHttpClient: 'web',
  DefaultHttpClient: 'web',
  HttpGet: 'web',
  HttpPost: 'web',
  HttpPut: 'web',
  HttpPatch: 'web',
  HttpDelete: 'web',
  HttpHead: 'web',
  HttpRequest: 'web',
  GetMethod: 'web',
  PostMethod: 'web',
  PutMethod: 'web',
  DeleteMethod: 'web',
  XMLHttpRequest: 'web',
  WebServiceClient: 'web',
  SOAPConnectionFactory: 'web',
  OkHttpClient: 'web',
  RestTemplate: 'web',
  WebClient: 'web',
  FTPClient: 'file',
  FTPSClient: 'file',
  JSch: 'file',
  ChannelSftp: 'file',
  SFTPClient: 'file',
  SSHClient: 'file',
  SmbFile: 'file',
  SmbFileInputStream: 'file',
  SmbFileOutputStream: 'file',
  S3Client: 'file',
  AmazonS3: 'file',
  AmazonS3Client: 'file',
  AmazonS3ClientBuilder: 'file',
  FileWriter: 'file',
  FileOutputStream: 'file',
  FileReader: 'file',
  FileInputStream: 'file',
  RandomAccessFile: 'file',
  FileChannel: 'file',
  SMTPConnectionFactory: 'mail',
  SMTPConnection: 'mail',
  Transport: 'mail',
  HtmlEmail: 'mail',
  SimpleEmail: 'mail',
  MultiPartEmail: 'mail',
  JavaMailSender: 'mail',
  Socket: 'network',
  SSLSocket: 'network',
  SSLSocketFactory: 'network',
  SocketFactory: 'network',
  ServerSocket: 'network',
  DatagramSocket: 'network',
  MulticastSocket: 'network',
  SocketChannel: 'network',
  DatagramChannel: 'network',
  VMRouter: 'channel',
  SMTPClient: 'mail',
  SMTPSClient: 'mail',
  AuthenticatingSMTPClient: 'mail',
  TelnetClient: 'network',
};
/** Classes the calls below read; naming one says nothing yet. */
export const READ_CLASSES = new Set([
  ...['File', 'Path', 'Paths', 'Files', 'FileUtil', 'FileUtils', 'URI', 'InetAddress'],
  ...['InetSocketAddress', 'PrintWriter', 'PrintStream', 'BufferedWriter', 'OutputStreamWriter'],
  ...['Jsoup', 'Request', 'ChannelUtil'],
]);
/** Calls that make a thing whatever class they are called on. */
export const MADE_BY = new Set([
  'createDatabaseConnection',
  'getSession',
  'getTransport',
  'createSocket',
]);

/** Harmless around a stream the script made, and a way out around one out of a map. */
export const WRAPS = new Set([
  ...['InputStreamReader', 'BufferedReader', 'BufferedInputStream', 'BufferedOutputStream'],
  ...['DataInputStream', 'DataOutputStream', 'ObjectInputStream', 'ObjectOutputStream'],
  ...['GZIPInputStream', 'GZIPOutputStream', 'ZipInputStream', 'ZipOutputStream'],
  ...['InflaterInputStream', 'DeflaterOutputStream', 'PrintWriter', 'PrintStream'],
  ...['BufferedWriter', 'OutputStreamWriter', 'Scanner', 'XMLWriter', 'InputSource'],
  ...['StreamSource', 'StreamResult'],
]);
/** Methods that read all of what they are given, or write into it. */
export const MOVES = new Set([
  ...['load', 'loadFromXML', 'store', 'storeToXML', 'writeTo', 'transferTo', 'readFrom'],
  ...['writeValue', 'output', 'marshal', 'unmarshal', 'transform', 'evaluate'],
]);
/** Members that are called without a call: `'' + thing`, `JSON.stringify(thing)`. */
export const CALLED_UNSEEN = new Set([
  ...['toString', 'valueOf', 'toJSON', '__iterator__', 'prepareStackTrace'],
]);

/** A thing whose use is reported where it is made, or a class with a list of its methods. */
export const isKnownClass = (name: string): boolean =>
  Object.hasOwn(CLASSES, name) || READ_CLASSES.has(name) || MADE_BY.has(name) || hasList(name);
/** `new X(..)`: on the list of X, or reported because X is named. */
export const canMake = (name: string, args: number): boolean =>
  Object.hasOwn(CLASSES, name) || listed(name, 'new', args) !== undefined;
