// What the script reader knows to reach nothing, method by method (M35 O2, gate B, second run).
//
// THE RULE, AND WHY IT MUST NOT BE TURNED BACK. The unit of trust is (class, method), never a
// class. A class has a list of the methods that open no connection, read and write no file,
// start no thread or process, load no code and call nothing they were given; with each stands
// what it gives back. A method that is not on the list of its class is not known: the script is
// `not_read: unknown_class`, unless the reader reports the call as a use. A class without a list
// is not known. `new X(..)` is the method `new` of X. No pattern of names (`set...`) and no
// general list of names holds for a class. Twice a list of classes was taken for "every method
// of them is harmless", and twice ordinary code that reaches out read as "no use"
// (`Session.getStore`, `URI.toURL().getContent()`, `MimeBodyPart.saveFile`,
// `File.createTempFile`, `Logger.addAppender`). So: add a method to a list only after asking of
// that one method "can it reach out, or call what it is given?", and never add a class to make
// a script read.

/** `plain`, `same` (what it was asked of), `?` (not known), `el` (what a list holds), or a class. */
export type Gives = string;
type List = ReadonlyMap<string, Gives>;

/** `name`, `name=Class`, `name/2` (with two arguments only). */
function list(spec: string, otherwise: Gives = 'plain'): Map<string, Gives> {
  const out = new Map<string, Gives>();
  for (const word of spec.split(/\s+/)) {
    if (word === '') continue;
    const [name = '', gives = otherwise] = word.split('=');
    out.set(name, gives);
  }
  return out;
}

/** Text, numbers, dates and XML of JavaScript, and the texts and numbers of Java. */
export const JS_PLAIN = new Set([
  ...['String', 'Number', 'Boolean', 'Date', 'RegExp', 'Math', 'JSON', 'XML', 'XMLList', 'QName'],
  ...['Namespace', 'BigInt', 'Integer', 'Long', 'Double', 'Float', 'Short', 'Byte', 'Character'],
  ...['BigDecimal', 'BigInteger'],
]);

const PLAIN = list(`
  new toString valueOf trim trimStart trimEnd trimLeft trimRight strip split join replace
  replaceAll replaceFirst substring substr slice indexOf lastIndexOf charAt charCodeAt
  codePointAt concat match matches search test exec toUpperCase toLowerCase toLocaleUpperCase
  toLocaleLowerCase startsWith endsWith includes contains padStart padEnd repeat equals
  equalsIgnoreCase isEmpty isBlank compareTo compareToIgnoreCase localeCompare getBytes
  toCharArray format toFixed toPrecision toExponential intValue longValue doubleValue floatValue
  booleanValue shortValue hashCode fromCharCode normalize length intern isNaN isFinite isInteger
  parseInt parseFloat parseLong parseDouble parseBoolean toHexString toBinaryString isDigit
  isLetter isWhitespace isLetterOrDigit getNumericValue getClass=Class
  abs ceil floor round max min pow sqrt random trunc sign log log10 exp
  parse stringify
  now UTC getTime getFullYear getMonth getDate getDay getHours getMinutes getSeconds
  getMilliseconds getTimezoneOffset getYear getUTCDate getUTCFullYear getUTCMonth getUTCHours
  getUTCMinutes getUTCSeconds getUTCDay setTime setFullYear setMonth setDate setHours setMinutes
  setSeconds setMilliseconds setUTCHours setYear toISOString toLocaleString toLocaleDateString
  toLocaleTimeString toDateString toTimeString toUTCString toGMTString toJSON before after
  toInstant=Instant
  push pop shift unshift splice sort reverse map filter forEach reduce reduceRight some every
  find findIndex fill flat flatMap keys values entries isArray hasOwnProperty
  child children elements attribute attributes descendants parent localName name namespace text
  appendChild prependChild copy comments childIndex insertChildAfter insertChildBefore
  toXMLString hasSimpleContent hasComplexContent nodeKind removeNamespace addNamespace setName
  setLocalName setNamespace setChildren processingInstructions inScopeNamespaces
  namespaceDeclarations
  setScale add subtract multiply divide remainder negate toPlainString signum scale
  stripTrailingZeros toBigInteger
`);
const JS_LIST = list(
  `new push pop shift unshift splice slice concat sort reverse map filter forEach reduce
  reduceRight some every find findIndex fill flat flatMap keys values entries from of
  join=plain indexOf=plain lastIndexOf=plain includes=plain toString=plain isArray=plain
  hasOwnProperty=plain`,
  'el',
);
const JS_OBJECT = list(
  `new keys values entries assign freeze getOwnPropertyNames hasOwnProperty=plain toString=plain
  valueOf isPrototypeOf=plain propertyIsEnumerable=plain`,
  'el',
);
const COLLECTION = list(
  `new add addAll addElement addFirst addLast get getFirst getLast put putAll putIfAbsent
  getOrDefault remove removeAll removeFirst removeLast clear keySet values entrySet iterator
  listIterator next nextElement getKey getValue setValue toArray subList set push pop peek poll
  offer firstElement lastElement elementAt sort reverse shuffle asList unmodifiableList
  unmodifiableMap synchronizedList synchronizedMap keys elements forEach firstKey lastKey first
  last stringPropertyNames propertyNames
  list=same map=same append=same emptyList=same emptyMap=same singletonList=same
  singletonMap=same
  size=plain isEmpty=plain contains=plain containsAll=plain containsKey=plain
  containsValue=plain hasNext=plain hasMoreElements=plain indexOf=plain lastIndexOf=plain
  toString=plain equals=plain hashCode=plain getProperty=plain setProperty=plain length=plain`,
  'el',
);
const ENGINE_MAP = list(
  `get put remove values entrySet putAll clear getOrDefault containsKey=plain size=plain
  isEmpty=plain keySet=plain toString=plain`,
  '?',
);
/** A message of the engine, one of its contents, and an answer of a destination. */
const MESSAGE = list(`
  getRawData getEncodedData getTransformedData getProcessedRawData getMessageId getChannelId
  getChannelName getMetaDataId getConnectorName getServerId getSendAttempts getReceivedDate
  getStatus getProcessingState getResponseData getResponseError getProcessingError
  getPostProcessorError getContent getDataType getImportId toString getMessage getStatusMessage
  getError setMessage setStatus setStatusMessage setError
  getRaw=message getEncoded=message getTransformed=message getResponse=message getSent=message
  getProcessedRaw=message getProcessedResponse=message getResponseTransformed=message
  getMergedConnectorMessage=message getChannelMap=? getConnectorMap=? getSourceMap=?
  getResponseMap=? getConnectorMessages=? getDestinationIdMap=? getDestinationNameMap=?
`);
const THROWABLE = list(`
  new getMessage getLocalizedMessage getCause=caught getStackTrace=? printStackTrace
  getScriptStackTrace getWrappedException=caught getUndeclaredThrowable=caught toString
  initCause=same
`);
const OF_KIND: Readonly<Record<string, List>> = {
  plain: PLAIN,
  text: PLAIN,
  given: PLAIN,
  list: JS_LIST,
  object: JS_OBJECT,
  mixed: new Map([...JS_OBJECT, ...JS_LIST]),
  message: MESSAGE,
  caught: THROWABLE,
  'engine:logger': list(
    'trace debug info warn error fatal log isDebugEnabled isInfoEnabled isTraceEnabled getName',
  ),
  // An alert goes the way the engine's settings say.
  'engine:alerts': list('sendAlert'),
  'engine:destinationSet': list('remove removeAll removeAllExcept'),
  'engine:replacer': list('replaceValues replaceValuesInMap hasReplaceableValues'),
  // What the router does is reported.
  'engine:router': list(''),
};

/** Classes that hold what they are given: what comes out of them is not known by their name. */
export const CONTAINER_CLASSES = new Set([
  ...['ArrayList', 'LinkedList', 'List', 'Vector', 'Stack', 'ArrayDeque', 'Queue', 'HashMap'],
  ...['LinkedHashMap', 'TreeMap', 'Hashtable', 'ConcurrentHashMap', 'HashSet', 'LinkedHashSet'],
  ...['TreeSet', 'Collections', 'Arrays', 'Collection', 'Iterator', 'Map', 'Set', 'Lists', 'Maps'],
  ...['ListBuilder', 'MapBuilder', 'Properties'],
]);

const CLASS_LISTS = new Map<string, Map<string, Gives>>();
/** Every object of Java has these. `equals` of a web address looks its server's name up. */
const OF_EVERY_OBJECT = list('toString equals hashCode getClass=Class');
function define(names: string, spec: string): void {
  const methods = new Map([...OF_EVERY_OBJECT, ...list(spec)]);
  for (const name of names.split(/\s+/)) if (name !== '') CLASS_LISTS.set(name, methods);
}

// --- Text, numbers, dates -----------------------------------------------------------------
// What may be loaded by its name is the driver of a database only: `uses.ts`, `harmless`.
define('Class', 'getName getSimpleName getCanonicalName forName=LoadedDriver');
define('LoadedDriver', 'newInstance=?');
define(
  'StringBuilder StringBuffer',
  `new append=same insert=same reverse=same deleteCharAt=same setLength length charAt indexOf
  lastIndexOf substring setCharAt capacity isEmpty`,
);
define(
  'StringUtils',
  `isBlank isNotBlank isEmpty isNotEmpty trim trimToEmpty trimToNull leftPad rightPad substring
  substringBefore substringAfter substringBeforeLast substringAfterLast substringBetween replace
  replaceOnce replaceAll replaceEach join split splitByWholeSeparator upperCase lowerCase
  capitalize uncapitalize contains containsIgnoreCase containsAny containsOnly equals
  equalsIgnoreCase startsWith startsWithIgnoreCase endsWith endsWithIgnoreCase strip stripStart
  stripEnd stripToEmpty stripToNull stripAccents defaultString defaultIfBlank defaultIfEmpty
  repeat reverse left right mid length indexOf lastIndexOf remove removeStart removeEnd
  abbreviate center chomp chop countMatches deleteWhitespace isNumeric isAlpha isAlphanumeric
  isWhitespace normalizeSpace swapCase truncate`,
);
define(
  'StringEscapeUtils',
  `escapeXml escapeXml10 escapeXml11 unescapeXml escapeHtml3 escapeHtml4 unescapeHtml3
  unescapeHtml4 escapeJava unescapeJava escapeJson unescapeJson escapeCsv unescapeCsv
  escapeEcmaScript escapeHtml unescapeHtml escapeSql escapeJavaScript`,
);
define(
  'NumberUtils',
  'toInt toLong toDouble toFloat isNumber isDigits isCreatable isParsable createInteger max min',
);
define('WordUtils', 'capitalize capitalizeFully uncapitalize wrap initials');
define(
  'BooleanUtils',
  'toBoolean isTrue isFalse isNotTrue isNotFalse toStringYesNo toStringTrueFalse',
);
define(
  'DateUtils',
  `addDays addHours addMinutes addMonths addYears addSeconds addWeeks addMilliseconds parseDate
  parseDateStrictly truncate isSameDay round ceiling setDays setHours setMinutes setMonths
  setSeconds setYears toCalendar=Calendar`,
);
define('DateFormatUtils', 'format formatUTC');
define('DigestUtils', 'md5Hex sha1Hex sha256Hex sha384Hex sha512Hex md5 sha1 sha256 sha512');
define('Hex', 'encodeHexString decodeHex encodeHex');
define(
  'DatatypeConverter',
  `printBase64Binary parseBase64Binary printHexBinary parseHexBinary parseDateTime=Calendar
  printDateTime parseInt parseLong parseDouble printInt printLong`,
);
define('URLEncoder', 'encode');
define('URLDecoder', 'decode');
define('Normalizer', 'normalize isNormalized');
define('Pattern', 'compile=same matcher=Matcher quote matches split pattern flags');
define(
  'Matcher',
  'matches find group groupCount end replaceAll replaceFirst reset=same lookingAt hitEnd',
);
define('StringTokenizer', 'new hasMoreTokens nextToken countTokens hasMoreElements nextElement');
define('UUID', 'randomUUID=same fromString=same nameUUIDFromBytes=same');
define(
  'Random SecureRandom',
  'new nextInt nextLong nextDouble nextFloat nextBoolean nextGaussian nextBytes',
);
define(
  'AtomicInteger AtomicLong',
  'new get set incrementAndGet getAndIncrement decrementAndGet addAndGet intValue longValue',
);
define(
  'SimpleDateFormat DateFormat',
  `new format parse setLenient setTimeZone toPattern applyPattern getDateInstance=same
  getDateTimeInstance=same getTimeInstance=same getInstance=same`,
);
define(
  'DecimalFormat NumberFormat',
  `new format parse setMaximumFractionDigits setMinimumFractionDigits setMinimumIntegerDigits
  setMaximumIntegerDigits setGroupingUsed setRoundingMode applyPattern getInstance=same
  getNumberInstance=same getIntegerInstance=same getCurrencyInstance=same
  getPercentInstance=same`,
);
define(
  'Calendar GregorianCalendar',
  `new getInstance=same setTime set add get getTime getTimeInMillis setTimeInMillis setTimeZone
  getTimeZone=TimeZone clear before after getActualMaximum getActualMinimum clone=same
  setLenient setFirstDayOfWeek roll`,
);
define('TimeZone', 'getTimeZone=same getDefault=same getID getOffset getRawOffset getDisplayName');
define('Locale', 'new getDefault=same forLanguageTag=same getLanguage getCountry toLanguageTag');
define(
  'LocalDate LocalTime LocalDateTime ZonedDateTime OffsetDateTime Instant',
  `now=same of=same parse=same ofEpochMilli=same ofEpochSecond=same ofInstant=same from=same
  plusDays=same plusHours=same plusMinutes=same plusSeconds=same plusMonths=same plusYears=same
  plusWeeks=same plusMillis=same plusNanos=same minusDays=same minusHours=same minusMinutes=same
  minusSeconds=same minusMonths=same minusYears=same minusWeeks=same minusMillis=same
  withYear=same withMonth=same withDayOfMonth=same withHour=same withMinute=same
  withSecond=same withNano=same withZoneSameInstant=ZonedDateTime
  withZoneSameLocal=ZonedDateTime truncatedTo=same atZone=ZonedDateTime
  atStartOfDay=LocalDateTime atTime=LocalDateTime atOffset=OffsetDateTime toLocalDate=LocalDate
  toLocalDateTime=LocalDateTime toLocalTime=LocalTime toInstant=Instant
  toOffsetDateTime=OffsetDateTime format isBefore isAfter isEqual getYear getMonthValue
  getDayOfMonth getDayOfYear getHour getMinute getSecond getNano toEpochMilli toEpochSecond
  toEpochDay compareTo lengthOfMonth isLeapYear`,
);
define(
  'Duration Period',
  `between=same ofDays=same ofHours=same ofMinutes=same ofSeconds=same ofMillis=same
  ofMonths=same ofYears=same toMillis toDays toHours toMinutes getSeconds getDays getMonths
  getYears isNegative isZero`,
);
define('ZoneId ZoneOffset', 'of=same systemDefault=same ofHours=same getId');
define(
  'DateTimeFormatter',
  `ofPattern=same withZone=same withLocale=same format print parseMillis
  parseDateTime=DateTime`,
);
define('ChronoUnit', 'between');
define('TimeUnit', 'toMillis toSeconds toMinutes toHours toDays convert');
define(
  'DateTime',
  `new now=same parse=same plusDays=same plusHours=same plusMinutes=same plusSeconds=same
  plusMonths=same plusYears=same plusWeeks=same minusDays=same minusHours=same minusMinutes=same
  minusSeconds=same minusMonths=same minusYears=same minusWeeks=same withZone=same
  withTimeAtStartOfDay=same getMillis toDate isBefore isAfter isEqual getYear getMonthOfYear
  getDayOfMonth getHourOfDay getMinuteOfHour getSecondOfMinute getDayOfWeek getDayOfYear`,
);
define(
  'DateTimeFormat ISODateTimeFormat',
  'forPattern=DateTimeFormatter dateTime=DateTimeFormatter date=DateTimeFormatter dateTimeNoMillis=DateTimeFormatter basicDate=DateTimeFormatter basicDateTime=DateTimeFormatter',
);
define('DateTimeZone', 'forID=same getDefault=same getID');
define('Charset', 'forName=same defaultCharset=same name displayName');
// Named for their values only.
define(
  `RoundingMode MathContext StandardCharsets Types XPathConstants OutputKeys XMLConstants Status
  Level DeployedState RecipientType ChronoField DayOfWeek Month`,
  '',
);
define(
  'Timestamp',
  'new valueOf=same getTime toLocalDateTime=LocalDateTime toInstant=Instant before after',
);
define('Objects', 'equals isNull nonNull hash toString');

// --- The process itself ----------------------------------------------------------------------
define(
  'System',
  `currentTimeMillis nanoTime lineSeparator getProperty getenv arraycopy identityHashCode println
  print printf flush`,
);
define('Thread', 'sleep currentThread=? getName getId yield interrupted');

// --- Collections ----------------------------------------------------------------------------
for (const name of CONTAINER_CLASSES) CLASS_LISTS.set(name, COLLECTION);

// --- Streams in memory, and around a stream the script made ----------------------------------
// `read` and `write` here stay in memory, or go to a thing whose use is reported where it is
// made; a stream out of a map around which one of these is put makes the script not read.
define('StringReader', 'new close read ready');
define('StringWriter', 'new write append=same flush close getBuffer=StringBuffer');
define('ByteArrayOutputStream', 'new write toByteArray size reset flush close');
define('ByteArrayInputStream', 'new read available close reset');
define('InputStreamReader', 'new close ready');
define('BufferedReader', 'new readLine read ready close');
define(
  'Scanner',
  'new hasNext hasNextLine next nextLine nextInt hasNextInt useDelimiter=same close',
);
define('GZIPOutputStream', 'new write finish flush close');
define('GZIPInputStream', 'new read available close');
define(
  'IOUtils',
  'toString toByteArray closeQuietly readLines=ArrayList toInputStream=InputStream',
);
define('InputStream', 'read readAllBytes available close');
define('OutputStream', 'write flush close');
define(
  'PrintWriter PrintStream BufferedWriter OutputStreamWriter',
  'new write print println printf newLine flush close append=same',
);
define('FileWriter', 'write append=same flush close');
define('FileOutputStream', 'write flush close');
define('FileReader', 'read ready close');
define('FileInputStream', 'read available close');

// --- Files and addresses: what touches the disk or the network is reported, not listed ------
define(
  'File',
  `new getName getPath getAbsolutePath getCanonicalPath getParent getParentFile=File exists
  isFile isDirectory length lastModified canRead canWrite isHidden isAbsolute toPath=Path
  toURI=URI`,
);
define(
  'Path',
  `getFileName=Path getParent=Path getRoot=Path resolve=Path resolveSibling=Path normalize=Path
  toAbsolutePath=Path toFile=File startsWith endsWith getNameCount isAbsolute`,
);
define(
  'URI',
  `new create=same getHost getPort getPath getScheme getQuery getRawPath getRawQuery getFragment
  getAuthority toASCIIString resolve=same normalize=same isAbsolute`,
);
define(
  'InetAddress',
  'getByName=same getLocalHost=same getHostName getHostAddress getCanonicalHostName',
);
define('InetSocketAddress', 'new getHostName getHostString getPort getAddress=InetAddress');
define('SmbFile', 'getName getPath exists isDirectory isFile length lastModified');
define('ChannelUtil', '');

// --- Digests, keys, Base64 -------------------------------------------------------------------
define('MessageDigest', 'getInstance=same digest update reset getAlgorithm');
define('Mac Cipher', 'getInstance=same init doFinal update getIV getAlgorithm');
define('SecretKeySpec IvParameterSpec GCMParameterSpec', 'new getEncoded getIV');
define(
  'Base64',
  `getEncoder=same getDecoder=same getMimeEncoder=same getMimeDecoder=same getUrlEncoder=same
  getUrlDecoder=same withoutPadding=same encodeToString encode decode encodeBase64
  encodeBase64String decodeBase64 encodeBase64URLSafeString isBase64`,
);

// --- XML and JSON, built and parsed from text ------------------------------------------------
// A parser that is given an address reads it: that call is reported (`parse`, `build`, `read`).
define(
  'DocumentBuilderFactory',
  `newInstance=same newDocumentBuilder=DocumentBuilder setNamespaceAware setValidating
  setFeature setIgnoringComments setIgnoringElementContentWhitespace setCoalescing
  setExpandEntityReferences`,
);
define('DocumentBuilder', 'parse=Node newDocument=Node reset');
define(
  'Document Element Node NodeList',
  `getElementsByTagName=Node getElementsByTagNameNS=Node getDocumentElement=Node item=Node
  getChildNodes=Node getFirstChild=Node getLastChild=Node getNextSibling=Node
  getPreviousSibling=Node getParentNode=Node getOwnerDocument=Node createElement=Node
  createElementNS=Node createTextNode=Node createCDATASection=Node createComment=Node
  appendChild=Node removeChild=Node insertBefore=Node replaceChild=Node cloneNode=Node
  importNode=Node getAttributeNode=Node getTextContent getAttribute getNodeName getNodeValue
  getNodeType getLocalName getNamespaceURI getTagName getLength hasAttribute hasChildNodes
  hasAttributes setAttribute setAttributeNS setTextContent setNodeValue removeAttribute normalize
  getPrefix getData getValue getName`,
);
define('InputSource', 'new setEncoding');
define('StreamSource StreamResult DOMSource', 'new');
define('DOMResult', 'new getNode=Node');
// Without a style sheet it only writes a document out; a style sheet is code.
define('TransformerFactory', 'newInstance=same newTransformer/0=Transformer setFeature');
define('Transformer', 'setOutputProperty transform');
define('XPathFactory', 'newInstance=same newXPath=XPath');
define('XPath', 'evaluate/2 evaluate/3=Node');
define(
  'JSONObject',
  `new get=? opt=? getString getInt getLong getDouble getBoolean optString optInt optLong
  optDouble optBoolean getJSONObject=same optJSONObject=same getJSONArray=JSONArray
  optJSONArray=JSONArray put=same has isNull length names=JSONArray remove=? keySet=? isEmpty`,
);
define(
  'JSONArray',
  `new get=? opt=? getString getInt getLong getDouble getBoolean optString optInt
  getJSONObject=JSONObject optJSONObject=JSONObject getJSONArray=same put=same length isNull
  isEmpty`,
);

// --- The engine's own ------------------------------------------------------------------------
define('DateUtil', 'convertDate getCurrentDate getDate=plain formatDate');
define('UUIDGenerator', 'getUUID');
define('XmlUtil', 'prettyPrint decode encode toJson');
define('JsonUtil', 'prettyPrint escape toXml');
define('HashUtil', 'generate');
define('ACKGenerator', 'generateAckResponse');
define(
  'SerializerFactory',
  'getSerializer=Serializer getHL7Serializer=Serializer getX12Serializer=Serializer getEDISerializer=Serializer getNCPDPSerializer=Serializer',
);
define('Serializer', 'toXML fromXML toJSON fromJSON');
define(
  'Response ImmutableResponse',
  `new getMessage getStatus getStatusMessage getError setMessage setStatus setStatusMessage
  setError`,
);
define(
  'ResponseFactory',
  `getSentResponse=Response getErrorResponse=Response getFilteredResponse=Response
  getQueuedResponse=Response getResponse=Response`,
);
define('RawMessage', 'new getRawData getSourceMap=? setSourceMap getDestinationMetaDataIds=?');
define(
  'Attachment',
  'new getId getContent getType getAttachmentId getContentString setId setContent setType',
);
// The attachments of the message, in the engine's own store.
define(
  'AttachmentUtil',
  `getMessageAttachments=ArrayList getMessageAttachmentIds=ArrayList getMessageAttachment=Attachment
  createAttachment=Attachment addAttachment=Attachment updateAttachment=Attachment
  reAttachMessage`,
);
define(
  'Logger',
  `getLogger=same getRootLogger=same trace debug info warn error fatal log isDebugEnabled
  isInfoEnabled isTraceEnabled getName`,
);
define('LogManager LoggerFactory', 'getLogger=Logger getRootLogger=Logger');

// --- Around a database: the statement is reported where its text is given -----------------
const ROWS = `next getString getInt getLong getDouble getFloat getBoolean getBigDecimal getShort
  getByte getObject=? getTimestamp getDate getTime getBytes getMetaData=ResultSetMetaData wasNull
  close first last previous beforeFirst afterLast absolute getRow findColumn isClosed
  isBeforeFirst isAfterLast isFirst isLast size`;
define('ResultSet CachedRowSet', ROWS);
define(
  'ResultSetMetaData',
  'getColumnCount getColumnName getColumnLabel getColumnType getColumnTypeName getTableName',
);
define(
  'DatabaseConnection',
  'close setAutoCommit commit rollback getConnection=Connection getAddress',
);
define(
  'Connection',
  `close commit rollback setAutoCommit getAutoCommit isClosed createStatement=Statement
  setReadOnly setTransactionIsolation`,
);
const PARAMETERS = `setString setInt setLong setDouble setFloat setBoolean setBigDecimal
  setObject setTimestamp setDate setTime setNull setBytes setShort clearParameters close
  getResultSet=ResultSet getUpdateCount getMoreResults getGeneratedKeys=ResultSet
  registerOutParameter setQueryTimeout setFetchSize setMaxRows isClosed clearBatch`;
define('Statement', PARAMETERS);
// Without an argument these run the statement that `prepareStatement` was given, and reported.
define(
  'PreparedStatement CallableStatement',
  `${PARAMETERS} ${ROWS} executeQuery/0=ResultSet executeUpdate/0 execute/0 executeBatch/0
  addBatch/0`,
);
define(
  `DataSource BasicDataSource HikariDataSource HikariConfig SQLServerDataSource PGSimpleDataSource
  MysqlDataSource OracleDataSource`,
  `setUrl setURL setJdbcUrl setServerName setPortNumber setPort setDatabaseName setUser
  setPassword setUsername setDriverClassName setMaximumPoolSize setMaxTotal close`,
);

// --- Around a request, a mail, a transfer: reported where the thing is made ------------------
define('URL', 'new getHost getPort getPath getProtocol getQuery getFile toExternalForm toURI=URI');
// `connect` of a connection that `URL.openConnection` made, which is reported.
define(
  'HttpURLConnection HttpsURLConnection URLConnection',
  `setRequestMethod setRequestProperty addRequestProperty setDoOutput setDoInput
  setConnectTimeout setReadTimeout setUseCaches setInstanceFollowRedirects
  setFixedLengthStreamingMode setChunkedStreamingMode getResponseCode getResponseMessage
  getHeaderField getContentType getContentLength getInputStream=InputStream
  getOutputStream=OutputStream getErrorStream=InputStream connect disconnect`,
);
define(
  'HttpClients',
  'createDefault=CloseableHttpClient createSystem=CloseableHttpClient custom=HttpClientBuilder',
);
define(
  'HttpClientBuilder',
  `create=same build=CloseableHttpClient setDefaultRequestConfig=same setSSLContext=same
  setSSLSocketFactory=same setDefaultCredentialsProvider=same disableRedirectHandling=same
  useSystemProperties=same setConnectionTimeToLive=same`,
);
// `execute` sends a request that is reported where it is made (`new HttpPost(..)`).
define('CloseableHttpClient HttpClient DefaultHttpClient', 'execute=HttpResponse close');
define(
  'HttpGet HttpPost HttpPut HttpPatch HttpDelete HttpHead',
  'setEntity setHeader addHeader setConfig setURI getURI=URI releaseConnection abort getMethod',
);
define(
  'HttpResponse CloseableHttpResponse',
  'getEntity=HttpEntity getStatusLine=StatusLine getFirstHeader=Header getLastHeader=Header close',
);
define('StatusLine', 'getStatusCode getReasonPhrase');
define('Header BasicHeader BasicNameValuePair', 'new getName getValue');
define('HttpEntity', 'getContent=InputStream getContentLength getContentType=Header isChunked');
define('EntityUtils', 'toString toByteArray consume consumeQuietly');
define(
  'StringEntity ByteArrayEntity UrlEncodedFormEntity',
  'new setContentType setContentEncoding setChunked',
);
define('ContentType', 'create=same parse=same getMimeType withCharset=same');
define(
  'RequestConfig',
  `custom=same setConnectTimeout=same setSocketTimeout=same setConnectionRequestTimeout=same
  build=same`,
);
define(
  'Socket SSLSocket',
  `getOutputStream=OutputStream getInputStream=InputStream close setSoTimeout setKeepAlive
  setTcpNoDelay isConnected isClosed shutdownOutput shutdownInput`,
);
define(
  'FTPClient FTPSClient',
  `login logout disconnect enterLocalPassiveMode enterLocalActiveMode setFileType
  setControlEncoding setConnectTimeout setDefaultTimeout setDataTimeout setBufferSize
  getReplyCode getReplyString isConnected completePendingCommand printWorkingDirectory`,
);
define('JSch', 'setKnownHosts setConfig');
// `connect` and the transfers of a session that `getSession` made, which is reported.
define(
  'SshSession',
  'connect setConfig setPassword setTimeout disconnect isConnected openChannel=ChannelSftp',
);
define('ChannelSftp', 'connect disconnect exit quit isConnected pwd');
// A session of mail only holds settings: `getStore` and `getTransport` are not among them.
define('Session', 'getInstance=same getDefaultInstance=same setDebug getProperties=Properties');
define(
  'MimeMessage',
  `new setFrom setRecipients addRecipient addRecipients setRecipient setSubject setText
  setContent setSentDate setHeader addHeader setReplyTo saveChanges`,
);
define('MimeBodyPart', 'new setText setContent setFileName setHeader setDisposition');
define('MimeMultipart', 'new addBodyPart getCount');
define('InternetAddress', 'new getAddress getPersonal');
// `send` of a connection that `createSMTPConnection` made, which is reported.
define('SMTPConnection', 'send');
// `send` of a mail whose server is reported where the mail is made.
define(
  'HtmlEmail SimpleEmail MultiPartEmail',
  `setHostName setSmtpPort setFrom addTo addCc addBcc setSubject setMsg setHtmlMsg setTextMsg
  setAuthentication setSSLOnConnect setStartTLSEnabled setCharset send`,
);
define('VMRouter', 'new');
// The rest of a request that is reported where its address is given.
define(
  'JsoupConnection',
  `get=? post=? execute=? data=same header=same userAgent=same timeout=same method=same
  ignoreContentType=same requestBody=same`,
);
define(
  'FluentRequest',
  `execute=FluentResponse bodyString=same bodyByteArray=same bodyForm=same addHeader=same
  setHeader=same connectTimeout=same socketTimeout=same`,
);
define('FluentResponse', 'returnContent=FluentContent returnResponse=HttpResponse discardContent');
define('FluentContent', 'asString asBytes');
define('MessageHeaders', 'getHeader getHeaderList=ArrayList getKeys=ArrayList containsKey get=?');
define(
  'MessageParameters',
  'getParameter getParameterList=ArrayList getKeys=ArrayList containsKey get=?',
);

/** What a call gives that is reported, or read by the code of `uses.ts` itself: no list. */
const GIVES: Readonly<Record<string, List>> = {
  Jsoup: list('connect=JsoupConnection'),
  Request: list(
    `Get=FluentRequest Post=FluentRequest Put=FluentRequest Patch=FluentRequest
    Delete=FluentRequest Head=FluentRequest Options=FluentRequest`,
  ),
  DatabaseConnectionFactory: list(
    'createDatabaseConnection=DatabaseConnection createConnection=Connection',
  ),
  DriverManager: list('getConnection=Connection'),
  DatabaseConnection: list(
    `executeQuery=ResultSet executeCachedQuery=ResultSet executeUpdate
    executeUpdateAndGetGeneratedKeys=ResultSet`,
  ),
  Connection: list('prepareStatement=PreparedStatement prepareCall=CallableStatement'),
  Statement: list('executeQuery=ResultSet executeUpdate'),
  DataSource: list('getConnection=Connection'),
  BasicDataSource: list('getConnection=Connection'),
  HikariDataSource: list('getConnection=Connection'),
  URL: list('openConnection=HttpURLConnection openStream=InputStream'),
  FileUtil: list('read readBytes decode encode rtfToPlainText'),
  Files: list('readAllBytes readString readAllLines=ArrayList exists isDirectory size'),
  FileUtils: list('readFileToString readFileToByteArray readLines=ArrayList'),
  Paths: list('get=Path'),
  Path: list('of=Path'),
  JSch: list('getSession=SshSession'),
  SMTPConnectionFactory: list('createSMTPConnection=SMTPConnection'),
  ChannelUtil: list(
    `getChannelNames=ArrayList getChannelIds=ArrayList getChannelName getDeployedChannelNames=ArrayList
    getDeployedChannelIds=ArrayList getDeployedChannelName getDeployedChannelId getChannelState=?
    getConnectorState=?`,
  ),
};

const isThrowable = (name: string): boolean =>
  /^(?:[A-Z][A-Za-z]{0,60})?(?:Exception|Error)$/.test(name);
/** The errors of JavaScript: objects of the script, whose members it can replace. */
export const JS_ERRORS = new Set([
  ...['Error', 'EvalError', 'RangeError', 'ReferenceError', 'SyntaxError', 'TypeError'],
  ...['URIError', 'InternalError', 'JavaException'],
]);

/** `given:msg|PID` is a part of the message: `kinds.ts`. */
const nameOf = (kind: string): string => (kind.startsWith('given') ? 'given' : kind);
function listOf(given: string): List | undefined {
  const kind = nameOf(given);
  if (Object.hasOwn(OF_KIND, kind)) return OF_KIND[kind];
  if (JS_PLAIN.has(kind)) return PLAIN;
  if (kind === 'Object') return JS_OBJECT;
  if (kind === 'Array') return JS_LIST;
  if (kind.startsWith('map:')) return ENGINE_MAP;
  return CLASS_LISTS.get(kind) ?? (isThrowable(kind) ? THROWABLE : undefined);
}
const pick = (methods: List | undefined, name: string, args: number): Gives | undefined =>
  methods?.get(`${name}/${args}`) ?? methods?.get(name);

/** What a method on the list of its class gives; undefined: it is not on the list. */
export const listed = (kind: string, name: string, args: number): Gives | undefined =>
  pick(listOf(kind), name, args);
/** The same, and what a call gives that is reported as a use. */
export const givenBy = (kind: string, name: string, args: number): Gives | undefined =>
  listed(kind, name, args) ??
  pick(Object.hasOwn(GIVES, kind) ? GIVES[kind] : undefined, name, args);
/** The class has a list: naming it, alone, reaches nothing. */
export const hasList = (name: string): boolean =>
  CLASS_LISTS.has(name) ||
  isThrowable(name) ||
  JS_PLAIN.has(name) ||
  name === 'Object' ||
  name === 'Array';

/**
 * Calls on a list that do more with an argument than write its text (`toString`): they read every
 * member of it, and a member of a Java object is a call (`content` of a web address is
 * `getContent()`). Harmless only when the argument is known to be data (`KindReader.isData`).
 * - `new JSONObject(x)`, `new JSONArray(x)`, and `put(key, x)` when x is a map or a list: org.json
 *   calls every public getter of what it finds in there.
 * - `JSON.stringify(x)`: Rhino 1.7.13 (`NativeJSON.jo`) reads every member of a Java object.
 * - `Object.values`, `entries` and `assign` read every member too.
 * `JSONObject.wrap` and `valueToString` do the same and are on no list: never harmless.
 */
const READS_MEMBERS: Readonly<Record<string, ReadonlySet<string>>> = {
  JSONObject: new Set(['new', 'put']),
  JSONArray: new Set(['new', 'put']),
  given: new Set(['stringify']),
  plain: new Set(['stringify']),
  text: new Set(['stringify']),
  object: new Set(['values', 'entries', 'assign']),
  mixed: new Set(['values', 'entries', 'assign']),
};
export const readsMembers = (kind: string, name: string): boolean =>
  Object.hasOwn(READS_MEMBERS, nameOf(kind)) && READS_MEMBERS[nameOf(kind)]?.has(name) === true;

/** For the tests: every class with a list, and its list. */
export const CLASS_METHODS: ReadonlyMap<string, List> = CLASS_LISTS;
/** For the tests: the lists of what is no class of Java. */
export const KIND_METHODS: Readonly<Record<string, List>> = {
  ...OF_KIND,
  'map:channel': ENGINE_MAP,
};
