/**
 * M38 C0b: what `read.connector_settings` may show of a connector, per property class of the
 * engine (openspec/changes/m38-connector-settings-read). A list of what is shown, never of
 * what is hidden: a property that is not here is given by its name only.
 *
 * The rule of a property is the slot of the answer its value goes in, and the slot is the kind
 * the agent data filter gives it (@fivo/protocol safe-view-inventory.ts, settings[].<slot>).
 *
 * The property names are those of Mirth 4.5.2 as this repo has them recorded
 * (test/fixtures/channel-definition-*, definition-xml-4.5.2) or as the vendored OIE editor
 * reads and writes them (packages/oie-ui: core/channel-xml.ts, connectors/file.tsx). A name
 * that is in neither is not here, and so is shown by its name only.
 */

export type Slot =
  /** A flag or a number of the engine; any other value goes to `label`. */
  | 'scalar'
  /** A value the engine lets a person choose from, or a time plan. */
  | 'setting'
  | 'label'
  | 'text'
  | 'host'
  /** An address with a scheme: everything behind its `?` is masked. */
  | 'url'
  | 'folder'
  /** SQL, or code when the connector runs a script in its place. */
  | 'sql'
  /** A message template: shown only when it is one (isMessageTemplate). */
  | 'template'
  /** A map of names to values: each value under the mask. */
  | 'map'
  /** A map that may hold a login under any name: the names only. */
  | 'names'
  /** A list of short texts. */
  | 'list'
  | 'cron'
  /** Not shown: a secret by its meaning. */
  | 'secret'
  /** Not shown: message content or a file a person pasted. */
  | 'content'
  /** Not shown: code. */
  | 'code'
  /** Not shown here: the template of a Document Writer has its own read. */
  | 'document';

/** A property that holds an object of its own; `of` names the classes it may be of. */
export interface Section {
  of?: Readonly<Record<string, Spec>>;
  spec?: Spec;
}
export type Rule = Slot | Section;
export type Spec = Readonly<Record<string, Rule>>;

const spec = (slots: Partial<Record<Slot, string>>, sections: Spec = {}): Spec => {
  const rules: Record<string, Rule> = {};
  for (const [slot, names] of Object.entries(slots))
    for (const name of names.split(' ')) rules[name] = slot as Slot;
  return { ...rules, ...sections };
};

const SOURCE = {
  sourceConnectorProperties: {
    spec: spec({
      setting: 'responseVariable',
      scalar: 'respondAfterProcessing processBatch firstResponse processingThreads queueBufferSize',
      map: 'resourceIds',
    }),
  },
};
const DESTINATION = {
  destinationConnectorProperties: {
    spec: spec({
      scalar:
        'queueEnabled sendFirst retryIntervalMillis regenerateTemplate retryCount rotate ' +
        'includeFilterTransformer threadCount validateResponse queueBufferSize reattachAttachments',
      label: 'threadAssignmentVariable',
      map: 'resourceIds',
    }),
  },
};
const LISTENER = { listenerConnectorProperties: { spec: spec({ host: 'host', scalar: 'port' }) } };
const POLL = {
  pollConnectorProperties: {
    spec: spec(
      {
        setting: 'pollingType',
        scalar: 'pollOnStart pollingFrequency pollingHour pollingMinute',
        cron: 'cronJobs',
      },
      {
        pollConnectorPropertiesAdvanced: {
          spec: spec({
            scalar:
              'weekly inactiveDays dayOfMonth allDay startingHour startingMinute endingHour endingMinute',
          }),
        },
      },
    ),
  },
};
const FRAME = spec({
  setting: 'pluginPointName startOfMessageBytes endOfMessageBytes ackBytes nackBytes',
  scalar: 'useMLLPv2 maxRetries',
});
const TRANSMISSION = {
  transmissionModeProperties: {
    of: {
      'com.mirth.connect.plugins.mllpmode.MLLPModeProperties': FRAME,
      'com.mirth.connect.model.transmission.framemode.FrameModeProperties': FRAME,
    },
  },
};
const FILE_SCHEMES = {
  schemeProperties: {
    of: {
      'com.mirth.connect.connectors.file.SftpSchemeProperties': spec({
        scalar: 'passwordAuth keyAuth',
        folder: 'keyFile knownHostsFile',
        setting: 'hostKeyChecking',
        names: 'configurationSettings',
        secret: 'passPhrase',
      }),
      // The commands sent after the connect can hold a login.
      'com.mirth.connect.connectors.file.FTPSchemeProperties': spec({ secret: 'initialCommands' }),
      'com.mirth.connect.connectors.file.S3SchemeProperties': spec({
        scalar: 'useDefaultCredentialProviderChain useTemporaryCredentials duration',
        setting: 'region',
        names: 'customHeaders',
      }),
      'com.mirth.connect.connectors.file.SmbSchemeProperties': spec({
        setting: 'smbMinVersion smbMaxVersion',
      }),
    },
  },
};
const JMS =
  'jndiInitialContextFactory jndiConnectionFactoryName connectionFactoryClass destinationName clientId';

/** By the class name of a connector's properties. */
export const CONNECTOR_SETTINGS: Readonly<Record<string, Spec>> = {
  'com.mirth.connect.connectors.tcp.TcpReceiverProperties': spec(
    {
      scalar:
        'serverMode remotePort overrideLocalBinding reconnectInterval receiveTimeout bufferSize maxConnections ' +
        'keepConnectionOpen dataTypeBinary respondOnNewConnection responsePort',
      host: 'remoteAddress responseAddress',
      setting: 'charsetEncoding',
    },
    { ...SOURCE, ...LISTENER, ...TRANSMISSION },
  ),
  'com.mirth.connect.connectors.tcp.TcpDispatcherProperties': spec(
    {
      scalar:
        'serverMode remotePort overrideLocalBinding localPort sendTimeout bufferSize maxConnections ' +
        'keepConnectionOpen checkRemoteHost responseTimeout ignoreResponse queueOnResponseTimeout dataTypeBinary',
      host: 'remoteAddress localAddress',
      setting: 'charsetEncoding',
      template: 'template',
    },
    { ...DESTINATION, ...TRANSMISSION },
  ),
  'com.mirth.connect.connectors.http.HttpReceiverProperties': spec(
    {
      scalar:
        'xmlBody parseMultipart includeMetadata binaryMimeTypesRegex responseDataTypeBinary responseStatusCode ' +
        'useResponseHeadersVariable timeout',
      setting: 'binaryMimeTypes responseContentType charset',
      label: 'responseHeadersVariable',
      folder: 'contextPath',
      map: 'responseHeaders',
      content: 'staticResources',
    },
    { ...SOURCE, ...LISTENER },
  ),
  'com.mirth.connect.connectors.http.HttpDispatcherProperties': spec(
    {
      scalar:
        'useProxyServer proxyPort useHeadersVariable useParametersVariable responseXmlBody responseParseMultipart ' +
        'responseIncludeMetadata responseBinaryMimeTypesRegex multipart useAuthentication ' +
        'usePreemptiveAuthentication dataTypeBinary socketTimeout overrideLocalBinding',
      url: 'host',
      host: 'proxyAddress',
      setting: 'method responseBinaryMimeTypes authenticationType contentType charset',
      label: 'headersVariable parametersVariable',
      map: 'headers parameters',
      template: 'content',
      secret: 'username password',
    },
    DESTINATION,
  ),
  'com.mirth.connect.connectors.file.FileReceiverProperties': spec(
    {
      setting:
        'scheme afterProcessingAction errorReadingAction errorResponseAction sortBy charsetEncoding',
      folder:
        'host fileFilter moveToDirectory moveToFileName errorMoveToDirectory errorMoveToFileName',
      scalar:
        'regex directoryRecursion ignoreDot anonymous timeout secure passive validateConnection checkFileAge ' +
        'fileAge fileSizeMinimum fileSizeMaximum ignoreFileSizeMaximum binary',
      secret: 'username password',
    },
    { ...SOURCE, ...POLL, ...FILE_SCHEMES },
  ),
  'com.mirth.connect.connectors.file.FileDispatcherProperties': spec(
    {
      setting: 'scheme charsetEncoding',
      folder: 'host outputPattern',
      scalar:
        'anonymous timeout keepConnectionOpen maxIdleTime secure passive validateConnection outputAppend ' +
        'errorOnExists temporary binary',
      template: 'template',
      secret: 'username password',
    },
    { ...DESTINATION, ...FILE_SCHEMES },
  ),
  'com.mirth.connect.connectors.jdbc.DatabaseReceiverProperties': spec(
    {
      setting: 'driver encoding',
      url: 'url',
      sql: 'select update',
      scalar:
        'useScript aggregateResults cacheResults keepConnectionOpen updateMode retryCount retryInterval fetchSize',
      secret: 'username password',
    },
    { ...SOURCE, ...POLL },
  ),
  'com.mirth.connect.connectors.jdbc.DatabaseDispatcherProperties': spec(
    {
      setting: 'driver',
      url: 'url',
      sql: 'query',
      scalar: 'useScript',
      secret: 'username password',
    },
    DESTINATION,
  ),
  'com.mirth.connect.connectors.js.JavaScriptReceiverProperties': spec(
    { code: 'script' },
    { ...SOURCE, ...POLL },
  ),
  'com.mirth.connect.connectors.js.JavaScriptDispatcherProperties': spec(
    { code: 'script' },
    DESTINATION,
  ),
  'com.mirth.connect.connectors.vm.VmReceiverProperties': spec({ scalar: 'canBatch' }, SOURCE),
  'com.mirth.connect.connectors.vm.VmDispatcherProperties': spec(
    { label: 'channelId', template: 'channelTemplate', list: 'mapVariables' },
    DESTINATION,
  ),
  'com.mirth.connect.connectors.dimse.DICOMReceiverProperties': spec(
    {
      scalar:
        'localPort soCloseDelay releaseTo requestTo idleTo reaper rspDelay pdv1 sndpdulen rcvpdulen async ' +
        'bigEndian bufSize defts nativeData sorcvbuf sosndbuf tcpDelay noClientAuth nossl2',
      host: 'localHost',
      label: 'applicationEntity localApplicationEntity',
      setting: 'tls',
      folder: 'dest keyStore trustStore',
      secret: 'keyPW keyStorePW trustStorePW',
    },
    { ...SOURCE, ...LISTENER },
  ),
  'com.mirth.connect.connectors.dimse.DICOMDispatcherProperties': spec(
    {
      scalar:
        'port localPort acceptTo async bufSize connectTo pdv1 rcvpdulen reaper releaseTo rspTo shutdownDelay ' +
        'sndpdulen soCloseDelay sorcvbuf sosndbuf stgcmt tcpDelay ts1 uidnegrsp noClientAuth nossl2',
      host: 'host localHost',
      label: 'applicationEntity localApplicationEntity',
      setting: 'priority tls',
      folder: 'keyStore trustStore',
      template: 'template',
      secret: 'username passcode keyPW keyStorePW trustStorePW',
    },
    DESTINATION,
  ),
  'com.mirth.connect.connectors.jms.JmsReceiverProperties': spec(
    {
      scalar: 'useJndi topic durableTopic reconnectIntervalMillis',
      url: 'jndiProviderUrl',
      label: `${JMS} selector`,
      names: 'connectionProperties',
      secret: 'username password',
    },
    SOURCE,
  ),
  'com.mirth.connect.connectors.jms.JmsDispatcherProperties': spec(
    {
      scalar: 'useJndi topic',
      url: 'jndiProviderUrl',
      label: JMS,
      names: 'connectionProperties',
      template: 'template',
      secret: 'username password',
    },
    DESTINATION,
  ),
  'com.mirth.connect.connectors.smtp.SmtpDispatcherProperties': spec(
    {
      host: 'smtpHost localAddress',
      scalar:
        'smtpPort overrideLocalBinding localPort timeout authentication isUseHeadersVariable html ' +
        'isUseAttachmentsVariable',
      setting: 'encryption charsetEncoding',
      label: 'to from cc bcc replyTo headersVariable attachmentsVariable',
      text: 'subject',
      map: 'headers',
      template: 'body',
      content: 'attachments',
      secret: 'username password',
    },
    DESTINATION,
  ),
  'com.mirth.connect.connectors.doc.DocumentDispatcherProperties': spec(
    {
      folder: 'host outputPattern',
      setting: 'documentType output pageUnit',
      scalar: 'encrypt pageWidth pageHeight',
      document: 'template',
      secret: 'password',
    },
    DESTINATION,
  ),
  'com.mirth.connect.connectors.ws.WebServiceReceiverProperties': spec(
    { setting: 'className soapBinding', label: 'serviceName' },
    { ...SOURCE, ...LISTENER },
  ),
  'com.mirth.connect.connectors.ws.WebServiceDispatcherProperties': spec(
    {
      url: 'wsdlUrl locationURI soapAction',
      label: 'service port operation headersVariable attachmentsVariable',
      scalar:
        'socketTimeout useAuthentication oneWay isUseHeadersVariable useMtom isUseAttachmentsVariable',
      map: 'headers',
      template: 'envelope',
      content: 'attachmentNames attachmentContents attachmentTypes',
      secret: 'username password',
    },
    DESTINATION,
  ),
};

/** The plugin properties of a connector Fivo knows: a listener's HTTP authentication. */
const HTTP_AUTH = {
  setting: 'authType',
  label: 'realm credentialsVariable',
  scalar: 'isUseCredentialsVariable',
  secret: 'credentials',
};
export const PLUGIN_SETTINGS: Readonly<Record<string, Spec>> = {
  'com.mirth.connect.plugins.httpauth.NoneHttpAuthProperties': spec({ setting: 'authType' }),
  'com.mirth.connect.plugins.httpauth.basic.BasicHttpAuthProperties': spec(HTTP_AUTH),
  'com.mirth.connect.plugins.httpauth.digest.DigestHttpAuthProperties': spec({
    ...HTTP_AUTH,
    secret: 'credentials opaque',
  }),
  'com.mirth.connect.plugins.httpauth.custom.CustomHttpAuthProperties': spec({
    setting: 'authType',
    label: 'authenticatorClass',
    names: 'properties',
  }),
  'com.mirth.connect.plugins.httpauth.javascript.JavaScriptHttpAuthProperties': spec({
    setting: 'authType',
    code: 'script',
  }),
  'com.mirth.connect.plugins.httpauth.oauth2.OAuth2HttpAuthProperties': spec({
    setting: 'authType tokenLocation',
    label: 'locationKey',
    url: 'verificationURL',
  }),
};

const TYPES = 'com.mirth.connect.plugins.datatypes.';
const SCRIPT = { code: 'batchScript' };
/** The five groups of a data type's properties, by the class of each group. */
const DATA_TYPE_GROUPS: Spec = {
  serializationProperties: {
    of: {
      [`${TYPES}hl7v2.HL7v2SerializationProperties`]: spec({
        scalar:
          'handleRepetitions handleSubcomponents useStrictParser useStrictValidation stripNamespaces ' +
          'convertLineBreaks',
        setting: 'segmentDelimiter',
      }),
      [`${TYPES}hl7v3.HL7V3SerializationProperties`]: spec({ scalar: 'stripNamespaces' }),
      [`${TYPES}xml.XMLSerializationProperties`]: spec({ scalar: 'stripNamespaces' }),
      [`${TYPES}edi.EDISerializationProperties`]: spec({ scalar: 'inferX12Delimiters' }),
      [`${TYPES}delimited.DelimitedSerializationProperties`]: spec({
        scalar: 'escapeWithDoubleQuote numberedRows ignoreCR',
        list: 'columnWidths columnNames',
      }),
    },
  },
  deserializationProperties: {
    of: {
      [`${TYPES}hl7v2.HL7v2DeserializationProperties`]: spec({
        scalar: 'useStrictParser useStrictValidation',
        setting: 'segmentDelimiter',
      }),
      [`${TYPES}ncpdp.NCPDPDeserializationProperties`]: spec({ scalar: 'useStrictValidation' }),
      [`${TYPES}delimited.DelimitedDeserializationProperties`]: spec({
        scalar: 'escapeWithDoubleQuote',
        list: 'columnWidths',
      }),
    },
  },
  batchProperties: {
    of: {
      [`${TYPES}hl7v2.HL7v2BatchProperties`]: spec({ setting: 'splitType', ...SCRIPT }),
      [`${TYPES}xml.XMLBatchProperties`]: spec({ scalar: 'level', ...SCRIPT }),
      [`${TYPES}delimited.DelimitedBatchProperties`]: spec({
        scalar: 'batchSkipRecords batchMessageDelimiterIncluded',
        ...SCRIPT,
      }),
    },
  },
  responseGenerationProperties: {
    of: {
      [`${TYPES}hl7v2.HL7v2ResponseGenerationProperties`]: spec({
        setting: 'segmentDelimiter successfulACKCode errorACKCode rejectedACKCode dateFormat',
        text: 'successfulACKMessage errorACKMessage rejectedACKMessage',
        scalar: 'msh15ACKAccept',
      }),
    },
  },
  responseValidationProperties: {
    of: {
      [`${TYPES}hl7v2.HL7v2ResponseValidationProperties`]: spec({
        setting: 'successfulACKCode errorACKCode rejectedACKCode originalMessageControlId',
        scalar: 'validateMessageControlId',
        label: 'originalIdMapVariable',
      }),
    },
  },
};
export const DATA_TYPE_SETTINGS: Spec = DATA_TYPE_GROUPS;

/** The class of the one connector whose template has its own read. */
export const DOCUMENT_WRITER_CLASS =
  'com.mirth.connect.connectors.doc.DocumentDispatcherProperties';

/** Every property name of the lists, for the test that the filter knows each. */
export function listedSettingNames(): string[] {
  const names = new Set<string>();
  const walk = (one: Spec): void => {
    for (const [name, rule] of Object.entries(one)) {
      names.add(name);
      if (typeof rule !== 'object') continue;
      if (rule.spec !== undefined) walk(rule.spec);
      for (const inner of Object.values(rule.of ?? {})) walk(inner);
    }
  };
  for (const one of [...Object.values(CONNECTOR_SETTINGS), ...Object.values(PLUGIN_SETTINGS)])
    walk(one);
  walk(DATA_TYPE_SETTINGS);
  return [...names, 'pluginProperties', 'expression', 'description'].sort();
}
