/* eslint-disable no-console, no-undef */
// Records the fixtures of this folder: made-up channels on two local, throwaway Mirth Connect
// 4.5.2 containers, and the engine's XML and JSON answers of each. See README.md.
//
//   MIRTH_UTF8_URL=https://127.0.0.1:<port> MIRTH_CP1252_URL=https://127.0.0.1:<port>
//   MIRTH_USER=<user> MIRTH_PASSWORD=<password> node record.mjs <outDir> <fixtureDir>
//
// Never point this at an engine that is not such a container: it creates channels.
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
const need = (name) => {
  const value = process.env[name];
  if (value === undefined || value === '') throw new Error(`set ${name}`);
  return value;
};
// Two local throwaway containers, addressed by 127.0.0.1 only.
const ENGINES = { utf8: need('MIRTH_UTF8_URL'), cp1252: need('MIRTH_CP1252_URL') };
for (const url of Object.values(ENGINES)) {
  if (!/^https:\/\/127\.0\.0\.1:\d+$/.test(url)) throw new Error('only https://127.0.0.1:<port>');
}
const cookies = {};
async function login(engine) {
  const r = await fetch(`${ENGINES[engine]}/api/users/_login`, {
    method: 'POST',
    headers: {
      'X-Requested-With': 'OpenAPI',
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
    },
    body: new URLSearchParams({ username: need('MIRTH_USER'), password: need('MIRTH_PASSWORD') }).toString(),
  });
  cookies[engine] = (r.headers.getSetCookie?.() ?? []).map((c) => c.split(';')[0]).join('; ');
  return r.status;
}
async function call(engine, method, path, { accept = 'application/json', type, body } = {}) {
  const r = await fetch(`${ENGINES[engine]}/api${path}`, {
    method,
    headers: {
      'X-Requested-With': 'OpenAPI',
      Accept: accept,
      Cookie: cookies[engine],
      ...(type ? { 'Content-Type': type } : {}),
    },
    body,
  });
  return { status: r.status, bytes: Buffer.from(await r.arrayBuffer()) };
}


const out = process.argv[2];
const V = '4.5.2';
const esc = (t) =>
  t
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/\r/g, '&#xd;');
const el = (name, text) => (text === '' ? `<${name}></${name}>` : `<${name}>${esc(text)}</${name}>`);
let seq = 0;
const uuid = () => `0a0a0a0a-0000-4000-8000-${String(++seq).padStart(12, '0')}`;

const P = 'com.mirth.connect.connectors.';
const srcProps = `<sourceConnectorProperties version="${V}"><responseVariable>None</responseVariable><respondAfterProcessing>true</respondAfterProcessing><processBatch>false</processBatch><firstResponse>false</firstResponse><processingThreads>1</processingThreads><resourceIds class="linked-hash-map"><entry><string>Default Resource</string><string>[Default Resource]</string></entry></resourceIds><queueBufferSize>1000</queueBufferSize></sourceConnectorProperties>`;
const dstProps = `<destinationConnectorProperties version="${V}"><queueEnabled>false</queueEnabled><sendFirst>false</sendFirst><retryIntervalMillis>10000</retryIntervalMillis><regenerateTemplate>false</regenerateTemplate><retryCount>0</retryCount><rotate>false</rotate><includeFilterTransformer>false</includeFilterTransformer><threadCount>1</threadCount><threadAssignmentVariable></threadAssignmentVariable><validateResponse>false</validateResponse><resourceIds class="linked-hash-map"><entry><string>Default Resource</string><string>[Default Resource]</string></entry></resourceIds><queueBufferSize>1000</queueBufferSize><reattachAttachments>true</reattachAttachments></destinationConnectorProperties>`;
const listener = (port) =>
  `<listenerConnectorProperties version="${V}"><host>0.0.0.0</host><port>${port}</port></listenerConnectorProperties>`;
const poll = `<pollConnectorProperties version="${V}"><pollingType>INTERVAL</pollingType><pollOnStart>false</pollOnStart><pollingFrequency>5000</pollingFrequency><pollingHour>0</pollingHour><pollingMinute>0</pollingMinute><cronJobs/><pollConnectorPropertiesAdvanced><weekly>true</weekly><inactiveDays><boolean>false</boolean><boolean>false</boolean><boolean>false</boolean><boolean>false</boolean><boolean>false</boolean><boolean>false</boolean><boolean>false</boolean><boolean>false</boolean></inactiveDays><dayOfMonth>1</dayOfMonth><allDay>true</allDay><startingHour>8</startingHour><startingMinute>0</startingMinute><endingHour>17</endingHour><endingMinute>0</endingMinute></pollConnectorPropertiesAdvanced></pollConnectorProperties>`;
const mapOf = (...pairs) =>
  pairs.map(([k, v]) => `<entry><string>${esc(k)}</string><list><string>${esc(v)}</string></list></entry>`).join('');

/** Every source connector type of a stock 4.5.2: [transport name, properties XML]. */
const SOURCES = {
  'Channel Reader': `<properties class="${P}vm.VmReceiverProperties" version="${V}"><pluginProperties/>${srcProps}</properties>`,
  'HTTP Listener': `<properties class="${P}http.HttpReceiverProperties" version="${V}"><pluginProperties/>${listener(18081)}${srcProps}<xmlBody>false</xmlBody><parseMultipart>true</parseMultipart><includeMetadata>false</includeMetadata><binaryMimeTypes>application/.*(?&lt;!json|xml)$|image/.*|video/.*|audio/.*</binaryMimeTypes><binaryMimeTypesRegex>true</binaryMimeTypesRegex><responseContentType>text/plain</responseContentType><responseDataTypeBinary>false</responseDataTypeBinary><responseStatusCode></responseStatusCode><responseHeaders class="linked-hash-map">${mapOf(['X-Made-Up', 'one'])}</responseHeaders><responseHeadersVariable></responseHeadersVariable><useResponseHeadersVariable>false</useResponseHeadersVariable><charset>UTF-8</charset><contextPath>/made-up</contextPath><timeout>30000</timeout><staticResources/></properties>`,
  'TCP Listener': `<properties class="${P}tcp.TcpReceiverProperties" version="${V}"><pluginProperties/>${listener(16661)}${srcProps}<transmissionModeProperties class="com.mirth.connect.plugins.mllpmode.MLLPModeProperties"><pluginPointName>MLLP</pluginPointName><startOfMessageBytes>0B</startOfMessageBytes><endOfMessageBytes>1C0D</endOfMessageBytes><useMLLPv2>false</useMLLPv2><ackBytes>06</ackBytes><nackBytes>15</nackBytes><maxRetries>2</maxRetries></transmissionModeProperties><serverMode>true</serverMode><remoteAddress></remoteAddress><remotePort></remotePort><overrideLocalBinding>false</overrideLocalBinding><reconnectInterval>5000</reconnectInterval><receiveTimeout>0</receiveTimeout><bufferSize>65536</bufferSize><maxConnections>10</maxConnections><keepConnectionOpen>true</keepConnectionOpen><dataTypeBinary>false</dataTypeBinary><charsetEncoding>DEFAULT_ENCODING</charsetEncoding><respondOnNewConnection>0</respondOnNewConnection><responseAddress></responseAddress><responsePort></responsePort></properties>`,
  'File Reader': `<properties class="${P}file.FileReceiverProperties" version="${V}"><pluginProperties/>${poll}${srcProps}<scheme>FILE</scheme><host>/made/up/in</host><fileFilter>*</fileFilter><regex>false</regex><directoryRecursion>false</directoryRecursion><ignoreDot>true</ignoreDot><anonymous>true</anonymous><username>anonymous</username><password>anonymous</password><timeout>10000</timeout><secure>true</secure><passive>true</passive><validateConnection>true</validateConnection><afterProcessingAction>NONE</afterProcessingAction><moveToDirectory></moveToDirectory><moveToFileName></moveToFileName><errorReadingAction>NONE</errorReadingAction><errorResponseAction>AFTER_PROCESSING</errorResponseAction><errorMoveToDirectory></errorMoveToDirectory><errorMoveToFileName></errorMoveToFileName><checkFileAge>true</checkFileAge><fileAge>1000</fileAge><fileSizeMinimum>0</fileSizeMinimum><fileSizeMaximum></fileSizeMaximum><ignoreFileSizeMaximum>true</ignoreFileSizeMaximum><sortBy>date</sortBy><binary>false</binary><charsetEncoding>DEFAULT_ENCODING</charsetEncoding></properties>`,
  'Database Reader': `<properties class="${P}jdbc.DatabaseReceiverProperties" version="${V}"><pluginProperties/>${poll}${srcProps}<driver>Please Select One</driver><url></url><username></username><password></password><select>SELECT made_up FROM nowhere WHERE a &lt; 2</select><update></update><useScript>false</useScript><aggregateResults>false</aggregateResults><cacheResults>true</cacheResults><keepConnectionOpen>true</keepConnectionOpen><updateMode>1</updateMode><retryCount>3</retryCount><retryInterval>10000</retryInterval><fetchSize>1000</fetchSize><encoding>DEFAULT_ENCODING</encoding></properties>`,
  'JavaScript Reader': `<properties class="${P}js.JavaScriptReceiverProperties" version="${V}"><pluginProperties/>${poll}${srcProps}<script>return "made up";</script></properties>`,
  'JMS Listener': `<properties class="${P}jms.JmsReceiverProperties" version="${V}"><pluginProperties/>${srcProps}<useJndi>false</useJndi><jndiProviderUrl></jndiProviderUrl><jndiInitialContextFactory></jndiInitialContextFactory><jndiConnectionFactoryName></jndiConnectionFactoryName><connectionFactoryClass></connectionFactoryClass><connectionProperties class="linked-hash-map"/><username></username><password></password><destinationName>made.up.queue</destinationName><topic>false</topic><clientId></clientId><selector></selector><reconnectIntervalMillis>10000</reconnectIntervalMillis><durableTopic>false</durableTopic></properties>`,
  'Web Service Listener': `<properties class="${P}ws.WebServiceReceiverProperties" version="${V}"><pluginProperties/>${listener(18082)}${srcProps}<className>com.mirth.connect.connectors.ws.DefaultAcceptMessage</className><serviceName>MadeUp</serviceName><soapBinding>DEFAULT</soapBinding></properties>`,
  'DICOM Listener': `<properties class="${P}dimse.DICOMReceiverProperties" version="${V}"><pluginProperties/>${listener(10104)}${srcProps}<applicationEntity></applicationEntity><localHost></localHost><localPort></localPort><localApplicationEntity></localApplicationEntity><soCloseDelay>50</soCloseDelay><releaseTo>5</releaseTo><requestTo>5</requestTo><idleTo>60</idleTo><reaper>10</reaper><rspDelay>0</rspDelay><pdv1>false</pdv1><sndpdulen>16</sndpdulen><rcvpdulen>16</rcvpdulen><async>0</async><bigEndian>false</bigEndian><bufSize>1</bufSize><defts>false</defts><dest></dest><nativeData>false</nativeData><sorcvbuf>0</sorcvbuf><sosndbuf>0</sosndbuf><tcpDelay>true</tcpDelay><keyPW></keyPW><keyStore></keyStore><keyStorePW></keyStorePW><noClientAuth>true</noClientAuth><nossl2>true</nossl2><tls>notls</tls><trustStore></trustStore><trustStorePW></trustStorePW></properties>`,
};
const DESTINATIONS = {
  'Channel Writer': `<properties class="${P}vm.VmDispatcherProperties" version="${V}"><pluginProperties/>${dstProps}<channelId>none</channelId><channelTemplate>\${message.encodedData}</channelTemplate><mapVariables/></properties>`,
  'HTTP Sender': `<properties class="${P}http.HttpDispatcherProperties" version="${V}"><pluginProperties/>${dstProps}<host>https://made-up.invalid/in?a=1&amp;b=2</host><useProxyServer>false</useProxyServer><proxyAddress></proxyAddress><proxyPort></proxyPort><method>post</method><headers class="linked-hash-map">${mapOf(['X-One', 'a'], ['X-Two', 'b'])}</headers><parameters class="linked-hash-map"/><useHeadersVariable>false</useHeadersVariable><headersVariable></headersVariable><useParametersVariable>false</useParametersVariable><parametersVariable></parametersVariable><responseXmlBody>false</responseXmlBody><responseParseMultipart>true</responseParseMultipart><responseIncludeMetadata>false</responseIncludeMetadata><responseBinaryMimeTypes>application/.*(?&lt;!json|xml)$|image/.*|video/.*|audio/.*</responseBinaryMimeTypes><responseBinaryMimeTypesRegex>true</responseBinaryMimeTypesRegex><multipart>false</multipart><useAuthentication>true</useAuthentication><authenticationType>Basic</authenticationType><usePreemptiveAuthentication>false</usePreemptiveAuthentication><username>made-up-user</username><password>made-up-pass-1</password><content>\${message.encodedData}</content><contentType>text/plain</contentType><dataTypeBinary>false</dataTypeBinary><charset>UTF-8</charset><socketTimeout>30000</socketTimeout></properties>`,
  'TCP Sender': `<properties class="${P}tcp.TcpDispatcherProperties" version="${V}"><pluginProperties/>${dstProps}<transmissionModeProperties class="com.mirth.connect.plugins.mllpmode.MLLPModeProperties"><pluginPointName>MLLP</pluginPointName><startOfMessageBytes>0B</startOfMessageBytes><endOfMessageBytes>1C0D</endOfMessageBytes><useMLLPv2>false</useMLLPv2><ackBytes>06</ackBytes><nackBytes>15</nackBytes><maxRetries>2</maxRetries></transmissionModeProperties><serverMode>false</serverMode><remoteAddress>127.0.0.1</remoteAddress><remotePort>6660</remotePort><overrideLocalBinding>false</overrideLocalBinding><localAddress>0.0.0.0</localAddress><localPort>0</localPort><sendTimeout>5000</sendTimeout><bufferSize>65536</bufferSize><maxConnections>10</maxConnections><keepConnectionOpen>false</keepConnectionOpen><checkRemoteHost>false</checkRemoteHost><responseTimeout>5000</responseTimeout><ignoreResponse>false</ignoreResponse><queueOnResponseTimeout>true</queueOnResponseTimeout><dataTypeBinary>false</dataTypeBinary><charsetEncoding>DEFAULT_ENCODING</charsetEncoding><template>\${message.encodedData}</template></properties>`,
  'File Writer': `<properties class="${P}file.FileDispatcherProperties" version="${V}"><pluginProperties/>${dstProps}<scheme>FILE</scheme><host>/made/up/out</host><outputPattern>out-\${date.get("yyyyMMdd")}.txt</outputPattern><anonymous>true</anonymous><username>anonymous</username><password>anonymous</password><timeout>10000</timeout><keepConnectionOpen>true</keepConnectionOpen><maxIdleTime>0</maxIdleTime><secure>true</secure><passive>true</passive><validateConnection>true</validateConnection><outputAppend>true</outputAppend><errorOnExists>false</errorOnExists><temporary>false</temporary><binary>false</binary><charsetEncoding>DEFAULT_ENCODING</charsetEncoding><template>\${message.encodedData}</template></properties>`,
  'Database Writer': `<properties class="${P}jdbc.DatabaseDispatcherProperties" version="${V}"><pluginProperties/>${dstProps}<driver>Please Select One</driver><url></url><username></username><password></password><query>INSERT INTO nowhere (a) VALUES ('x &amp; y')</query><useScript>false</useScript></properties>`,
  'JavaScript Writer': `<properties class="${P}js.JavaScriptDispatcherProperties" version="${V}"><pluginProperties/>${dstProps}<script>return "ok";</script></properties>`,
  'JMS Sender': `<properties class="${P}jms.JmsDispatcherProperties" version="${V}"><pluginProperties/>${dstProps}<useJndi>false</useJndi><jndiProviderUrl></jndiProviderUrl><jndiInitialContextFactory></jndiInitialContextFactory><jndiConnectionFactoryName></jndiConnectionFactoryName><connectionFactoryClass></connectionFactoryClass><connectionProperties class="linked-hash-map"/><username></username><password></password><destinationName>made.up.out</destinationName><topic>false</topic><clientId></clientId><template>\${message.encodedData}</template></properties>`,
  'Web Service Sender': `<properties class="${P}ws.WebServiceDispatcherProperties" version="${V}"><pluginProperties/>${dstProps}<wsdlUrl></wsdlUrl><service></service><port></port><operation>Press Get Operations</operation><locationURI></locationURI><socketTimeout>30000</socketTimeout><useAuthentication>false</useAuthentication><username></username><password></password><envelope></envelope><oneWay>false</oneWay><headers class="linked-hash-map"/><headersVariable></headersVariable><isUseHeadersVariable>false</isUseHeadersVariable><useMtom>false</useMtom><attachmentNames/><attachmentContents/><attachmentTypes/><attachmentsVariable></attachmentsVariable><isUseAttachmentsVariable>false</isUseAttachmentsVariable><soapAction></soapAction><wsdlDefinitionMap><map class="linked-hash-map"/></wsdlDefinitionMap></properties>`,
  'SMTP Sender': `<properties class="${P}smtp.SmtpDispatcherProperties" version="${V}"><pluginProperties/>${dstProps}<smtpHost>made-up.invalid</smtpHost><smtpPort>25</smtpPort><overrideLocalBinding>false</overrideLocalBinding><localAddress>0.0.0.0</localAddress><localPort>0</localPort><timeout>5000</timeout><encryption>none</encryption><authentication>false</authentication><username></username><password></password><to>nobody@made-up.invalid</to><from>fivo@made-up.invalid</from><cc></cc><bcc></bcc><replyTo></replyTo><headers class="linked-hash-map"/><headersVariable></headersVariable><isUseHeadersVariable>false</isUseHeadersVariable><subject>made up</subject><charsetEncoding>DEFAULT_ENCODING</charsetEncoding><html>false</html><body>hello</body><attachments/><attachmentsVariable></attachmentsVariable><isUseAttachmentsVariable>false</isUseAttachmentsVariable></properties>`,
  'Document Writer': `<properties class="${P}doc.DocumentDispatcherProperties" version="${V}"><pluginProperties/>${dstProps}<host>/made/up/docs</host><outputPattern>doc.pdf</outputPattern><documentType>pdf</documentType><encrypt>false</encrypt><output>FILE</output><password></password><pageWidth>8.5</pageWidth><pageHeight>11</pageHeight><pageUnit>INCHES</pageUnit><template>&lt;html&gt;&lt;body&gt;made up&lt;/body&gt;&lt;/html&gt;</template></properties>`,
  'DICOM Sender': `<properties class="${P}dimse.DICOMDispatcherProperties" version="${V}"><pluginProperties/>${dstProps}<host>127.0.0.1</host><port>104</port><applicationEntity></applicationEntity><localHost></localHost><localPort></localPort><localApplicationEntity></localApplicationEntity><template>\${DICOMMESSAGE}</template><acceptTo>5000</acceptTo><async>0</async><bufSize>1</bufSize><connectTo>0</connectTo><priority>med</priority><passcode></passcode><pdv1>false</pdv1><rcvpdulen>16</rcvpdulen><reaper>10</reaper><releaseTo>5</releaseTo><rspTo>60</rspTo><shutdownDelay>1000</shutdownDelay><sndpdulen>16</sndpdulen><soCloseDelay>50</soCloseDelay><sorcvbuf>0</sorcvbuf><sosndbuf>0</sosndbuf><stgcmt>false</stgcmt><tcpDelay>true</tcpDelay><ts1>false</ts1><uidnegrsp>false</uidnegrsp><username></username><keyPW></keyPW><keyStore></keyStore><keyStorePW></keyStorePW><noClientAuth>true</noClientAuth><nossl2>true</nossl2><tls>notls</tls><trustStore></trustStore><trustStorePW></trustStorePW></properties>`,
};

const dataType = (tag) =>
  `<${tag} class="com.mirth.connect.plugins.datatypes.hl7v2.HL7v2DataTypeProperties" version="${V}"><serializationProperties class="com.mirth.connect.plugins.datatypes.hl7v2.HL7v2SerializationProperties" version="${V}"><handleRepetitions>true</handleRepetitions><handleSubcomponents>true</handleSubcomponents><useStrictParser>false</useStrictParser><useStrictValidation>false</useStrictValidation><stripNamespaces>false</stripNamespaces><segmentDelimiter>\\r</segmentDelimiter><convertLineBreaks>true</convertLineBreaks></serializationProperties><deserializationProperties class="com.mirth.connect.plugins.datatypes.hl7v2.HL7v2DeserializationProperties" version="${V}"><useStrictParser>false</useStrictParser><useStrictValidation>false</useStrictValidation><segmentDelimiter>\\r</segmentDelimiter></deserializationProperties><batchProperties class="com.mirth.connect.plugins.datatypes.hl7v2.HL7v2BatchProperties" version="${V}"><splitType>MSH_Segment</splitType><batchScript></batchScript></batchProperties><responseGenerationProperties class="com.mirth.connect.plugins.datatypes.hl7v2.HL7v2ResponseGenerationProperties" version="${V}"><segmentDelimiter>\\r</segmentDelimiter><successfulACKCode>AA</successfulACKCode><successfulACKMessage></successfulACKMessage><errorACKCode>AE</errorACKCode><errorACKMessage>An Error Occurred Processing Message.</errorACKMessage><rejectedACKCode>AR</rejectedACKCode><rejectedACKMessage>Message Rejected.</rejectedACKMessage><msh15ACKAccept>false</msh15ACKAccept><dateFormat>yyyyMMddHHmmss.SSS</dateFormat></responseGenerationProperties><responseValidationProperties class="com.mirth.connect.plugins.datatypes.hl7v2.HL7v2ResponseValidationProperties" version="${V}"><successfulACKCode>AA,CA</successfulACKCode><errorACKCode>AE,CE</errorACKCode><rejectedACKCode>AR,CR</rejectedACKCode><validateMessageControlId>true</validateMessageControlId><originalMessageControlId>Destination_Encoded</originalMessageControlId><originalIdMapVariable></originalIdMapVariable></responseValidationProperties></${tag}>`;

const head = (n, name) =>
  `<name>${esc(name)}</name><sequenceNumber>${n}</sequenceNumber><enabled>true</enabled>`;
const jsStep = (n, name, script) =>
  `<com.mirth.connect.plugins.javascriptstep.JavaScriptStep version="${V}">${head(n, name)}${el('script', script)}</com.mirth.connect.plugins.javascriptstep.JavaScriptStep>`;
const strings = (values) => (values.length === 0 ? '' : values.map((v) => el('string', v)).join(''));
const mapperStep = (n, values) =>
  `<com.mirth.connect.plugins.mapper.MapperStep version="${V}">${head(n, 'map one')}<variable>madeUp</variable><mapping>msg['MSH']['MSH.3']['MSH.3.1'].toString()</mapping><defaultValue>''</defaultValue><replacements>${values
    .map(
      ([a, b]) =>
        `<org.apache.commons.lang3.tuple.ImmutablePair><left class="string">${esc(a)}</left><right class="string">${esc(b)}</right></org.apache.commons.lang3.tuple.ImmutablePair>`,
    )
    .join('')}</replacements><scope>CHANNEL</scope></com.mirth.connect.plugins.mapper.MapperStep>`;
const builderStep = (n) =>
  `<com.mirth.connect.plugins.messagebuilder.MessageBuilderStep version="${V}">${head(n, 'build one')}<messageSegment>tmp['MSH']['MSH.3']['MSH.3.1']</messageSegment><mapping>"made &amp; up"</mapping><defaultValue></defaultValue><replacements/></com.mirth.connect.plugins.messagebuilder.MessageBuilderStep>`;
const xsltStep = (n) =>
  `<com.mirth.connect.plugins.xsltstep.XsltStep version="${V}">${head(n, 'xslt one')}<sourceXml>msg</sourceXml><resultVariable>out</resultVariable><template>&lt;xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"&gt;&lt;/xsl:stylesheet&gt;</template><useCustomFactory>false</useCustomFactory><customFactory></customFactory></com.mirth.connect.plugins.xsltstep.XsltStep>`;
const externalStep = (n) =>
  `<com.mirth.connect.plugins.scriptfilestep.ExternalScriptStep version="${V}">${head(n, 'file one')}<scriptPath>/made/up/step.js</scriptPath></com.mirth.connect.plugins.scriptfilestep.ExternalScriptStep>`;
const destinationSetStep = (n, ids) =>
  `<com.mirth.connect.plugins.destinationsetfilter.DestinationSetFilterStep version="${V}">${head(n, 'set one')}<behavior>REMOVE</behavior><metaDataIds>${ids.map((i) => `<int>${i}</int>`).join('')}</metaDataIds><field>msg['MSH']['MSH.9']['MSH.9.1'].toString()</field><condition>EQUALS</condition><values>${strings(['"ADT"'])}</values></com.mirth.connect.plugins.destinationsetfilter.DestinationSetFilterStep>`;
const iteratorStep = (n) =>
  `<com.mirth.connect.model.IteratorStep version="${V}">${head(n, 'each one')}<properties><target>msg['OBX']</target><indexVariable>i</indexVariable><prefixSubstitutions><string>msg['OBX']</string></prefixSubstitutions><children>${jsStep(0, 'inner', 'logger.info(i);')}</children></properties></com.mirth.connect.model.IteratorStep>`;
const ruleHead = (n, name, operator) =>
  `${head(n, name)}${operator ? `<operator>${operator}</operator>` : ''}`;
const builderRule = (n, values, operator) =>
  `<com.mirth.connect.plugins.rulebuilder.RuleBuilderRule version="${V}">${ruleHead(n, 'rule', operator)}<field>msg['MSH']['MSH.9']['MSH.9.1'].toString()</field><condition>EQUALS</condition><values>${strings(values)}</values></com.mirth.connect.plugins.rulebuilder.RuleBuilderRule>`;
const jsRule = (n, script, operator) =>
  `<com.mirth.connect.plugins.javascriptrule.JavaScriptRule version="${V}">${ruleHead(n, 'js rule', operator)}${el('script', script)}</com.mirth.connect.plugins.javascriptrule.JavaScriptRule>`;
const externalRule = (n, operator) =>
  `<com.mirth.connect.plugins.scriptfilerule.ExternalScriptRule version="${V}">${ruleHead(n, 'file rule', operator)}<scriptPath>/made/up/rule.js</scriptPath></com.mirth.connect.plugins.scriptfilerule.ExternalScriptRule>`;
const iteratorRule = (n, operator) =>
  `<com.mirth.connect.model.IteratorRule version="${V}">${ruleHead(n, 'each rule', operator)}<properties><target>msg['OBX']</target><indexVariable>i</indexVariable><prefixSubstitutions/><children>${jsRule(0, 'return true;')}</children><intersectIterations>true</intersectIterations><breakEarly>true</breakEarly></properties></com.mirth.connect.model.IteratorRule>`;

const transformer = (tag, steps, full = true) =>
  `<${tag} version="${V}"><elements>${steps}</elements>${full ? `<inboundTemplate encoding="base64"></inboundTemplate><outboundTemplate encoding="base64"></outboundTemplate><inboundDataType>HL7V2</inboundDataType><outboundDataType>HL7V2</outboundDataType>${dataType('inboundProperties')}${dataType('outboundProperties')}` : '<inboundDataType>RAW</inboundDataType><outboundDataType>RAW</outboundDataType>'}</${tag}>`;
const filter = (rules) => `<filter version="${V}"><elements>${rules}</elements></filter>`;

function source(transport, { steps = '', rules = '', full = true } = {}) {
  return `<sourceConnector version="${V}"><metaDataId>0</metaDataId><name>sourceConnector</name>${SOURCES[transport]}${transformer('transformer', steps, full)}${filter(rules)}<transportName>${transport}</transportName><mode>SOURCE</mode><enabled>true</enabled><waitForPrevious>true</waitForPrevious></sourceConnector>`;
}
function destination(id, transport, { steps = '', rules = '', response = '', name, full = true } = {}) {
  return `<connector version="${V}"><metaDataId>${id}</metaDataId>${el('name', name ?? `Destination ${id}`)}${DESTINATIONS[transport]}${transformer('transformer', steps, full)}${transformer('responseTransformer', response, full)}${filter(rules)}<transportName>${transport}</transportName><mode>DESTINATION</mode><enabled>true</enabled><waitForPrevious>true</waitForPrevious></connector>`;
}
const column = (name, type, mapping) =>
  `<metaDataColumn><name>${name}</name><type>${type}</type><mappingName>${mapping}</mappingName></metaDataColumn>`;
function channel({
  name,
  description = 'Made up for the XML read. No real names.',
  src = source('Channel Reader'),
  dests = [],
  columns = [column('SOURCE', 'STRING', 'mirth_source'), column('TYPE', 'STRING', 'mirth_type')],
  scripts = {},
}) {
  const id = uuid();
  const s = {
    preprocessingScript: 'return message;',
    postprocessingScript: 'return;',
    deployScript: 'return;',
    undeployScript: 'return;',
    ...scripts,
  };
  const xml = `<channel version="${V}"><id>${id}</id><nextMetaDataId>${dests.length + 1}</nextMetaDataId>${el('name', name)}${el('description', description)}<revision>0</revision>${src}<destinationConnectors>${dests.join('')}</destinationConnectors>${Object.entries(
    s,
  )
    .map(([k, v]) => el(k, v))
    .join('')}<properties version="${V}"><clearGlobalChannelMap>true</clearGlobalChannelMap><messageStorageMode>DEVELOPMENT</messageStorageMode><encryptData>false</encryptData><encryptAttachments>false</encryptAttachments><encryptCustomMetaData>false</encryptCustomMetaData><removeContentOnCompletion>false</removeContentOnCompletion><removeOnlyFilteredOnCompletion>false</removeOnlyFilteredOnCompletion><removeAttachmentsOnCompletion>false</removeAttachmentsOnCompletion><initialState>STOPPED</initialState><storeAttachments>true</storeAttachments><metaDataColumns>${columns.join('')}</metaDataColumns><attachmentProperties version="${V}"><type>None</type><properties/></attachmentProperties><resourceIds class="linked-hash-map"><entry><string>Default Resource</string><string>[Default Resource]</string></entry></resourceIds></properties></channel>`;
  return { id, name, xml };
}

/** Texts that test the conversion: each becomes the whole script of one step. */
const TEXTS = {
  'leading and trailing spaces': '   var a = 1;   ',
  tabs: '\tif (a) {\n\t\treturn\ttrue;\n\t}',
  'cr lf': 'line one\r\nline two\r\n',
  'lone cr': 'a\rb',
  'less than and ampersand': 'if (a < b && c > d) { x = "<tag attr=\'v\'>&amp;</tag>"; }',
  quotes: `var q = "double" + 'single' + \`back\`;`,
  backslashes: 'var re = /\\d+\\.\\d+\\\\/; var p = "C:\\\\made\\\\up";',
  'cdata like': 'var x = "<![CDATA[ not a section ]]>"; // ]]> and <!-- not a comment -->',
  'doctype like': 'var d = "<!DOCTYPE html>"; var e = "&unknown; &#65; &#x41;";',
  'word true': 'true',
  'word false': 'false',
  'word null': 'null',
  'word True': 'True',
  integer: '42',
  'negative integer': '-7',
  decimal: '1.50',
  'small decimal': '0.00000012',
  'smaller decimal': '0.0000001',
  exponent: '1e5',
  'exponent upper': '2.5E-3',
  'exponent plus': '12E+2',
  'minus zero': '-0',
  'minus zero decimal': '-0.00',
  'leading zero': '007',
  'plus sign': '+5',
  'big integer': '123456789012345678901234567890',
  'long decimal': '3.141592653589793238462643383279',
  'huge exponent': '1E400',
  'number with space': ' 42',
  'number with newline': '42\n',
  'only spaces': '   ',
  'only newline': '\n',
  'only tab': '\t',
  empty: '',
  'right double quote U+201D': 'var s = "\u201Cquoted\u201D";',
  'en dash U+2013': '// a \u2013 b',
  'accents and symbols': '// \u00E9\u00FC\u00DF \u20AC \u00A9 \u00A0nbsp',
  emoji: '// \u{1F600} \u{1F44D} \u{1F34F} \u{1F468}\u200D\u{1F469}\u200D\u{1F467}',
  'cjk and rtl': '// \u65E5\u672C\u8A9E \u05E2\u05D1\u05E8\u05D9\u05EA',
  'line separators': 'a\u2028b\u2029c\u0085d',
  'slash and unicode escapes': 'var u = "\\u0041 / \\/";',
  'zero width and bom': 'a\uFEFFb\u200Bc',
  'private use and last bmp': '\uE000 \uFFFD',
};

const channels = [];
const add = (spec) => channels.push(channel(spec));

// Connector types: each source once, every destination in one channel, and in pairs.
const destinationNames = Object.keys(DESTINATIONS);
Object.keys(SOURCES).forEach((transport, at) => {
  add({
    name: `made-up source ${transport}`,
    src: source(transport),
    dests: [destination(1, destinationNames[at % destinationNames.length])],
  });
});
add({ name: 'made-up every destination', dests: destinationNames.map((t, at) => destination(at + 1, t)) });
// Destination counts.
add({ name: 'made-up no destination', dests: [] });
add({ name: 'made-up one destination', dests: [destination(1, 'Channel Writer')] });
add({
  name: 'made-up three destinations',
  dests: [destination(1, 'Channel Writer'), destination(2, 'HTTP Sender'), destination(3, 'File Writer')],
});
add({ name: 'made-up thin transformers', src: source('Channel Reader', { full: false }), dests: [destination(1, 'Channel Writer', { full: false })] });
// Lists: empty, one item, several.
add({ name: 'made-up no metadata column', columns: [] });
add({ name: 'made-up one metadata column', columns: [column('ONE', 'NUMBER', 'one')] });
add({
  name: 'made-up five metadata columns',
  columns: ['STRING', 'NUMBER', 'BOOLEAN', 'TIMESTAMP', 'STRING'].map((t, i) => column(`C${i}`, t, `c${i}`)),
});
// Steps and rules of every type; value lists empty, single and several.
add({
  name: 'made-up every step and rule',
  src: source('HTTP Listener', {
    steps: [
      jsStep(0, 'js one', 'var a = 1;'),
      mapperStep(1, []),
      mapperStep(2, [['a', 'b']]),
      mapperStep(3, [['a', 'b'], ['c', 'd'], ['e', 'f']]),
      builderStep(4),
      xsltStep(5),
      externalStep(6),
      destinationSetStep(7, []),
      destinationSetStep(8, [1]),
      destinationSetStep(9, [1, 2]),
      iteratorStep(10),
    ].join(''),
    rules: [
      builderRule(0, []),
      builderRule(1, ['"A"'], 'AND'),
      builderRule(2, ['"A"', '"B"', '"C"'], 'OR'),
      jsRule(3, 'return true;', 'AND'),
      externalRule(4, 'AND'),
      iteratorRule(5, 'OR'),
    ].join(''),
  }),
  dests: [
    destination(1, 'Channel Writer', { steps: jsStep(0, 'only step', 'return;'), rules: jsRule(0, 'return true;'), response: jsStep(0, 'response step', 'return;') }),
    destination(2, 'JavaScript Writer', { steps: jsStep(0, 'a', 'return;') + jsStep(1, 'b', 'return;') }),
  ],
});
// Text cases, one step each, and in the channel's own scripts and description.
add({
  name: 'made-up text cases',
  description: '  Leading spaces, a tab\there, "quotes", <angle> & ampersand.\r\nSecond line.  ',
  src: source('Channel Reader', {
    steps: Object.entries(TEXTS)
      .map(([name, text], n) => jsStep(n, name, text))
      .join(''),
  }),
  dests: [destination(1, 'Channel Writer', { name: '  spaced name  ' })],
  scripts: {
    preprocessingScript: '// Modify the message variable below to pre process data\r\nreturn message;\r\n',
    postprocessingScript: '\treturn;\t',
    deployScript: 'true',
    undeployScript: '',
  },
});
// One channel per text that fails as JSON on a windows-1252 JVM, and ones that do not.
const charset = {
  'U+201D': 'var s = "\u201Cquoted\u201D";',
  'U+1F44D': '// thumbs \u{1F44D}',
  'U+1F34F': '// apple \u{1F34F}',
  'U+0141': '// \u0141\u00F3d\u017A',
  'U+2013': '// a \u2013 b',
  'U+00E9': '// caf\u00E9',
  'U+1F600': '// grin \u{1F600}',
};
for (const [code, text] of Object.entries(charset)) {
  add({ name: `made-up charset ${code}`, description: `Made up ${text}`, scripts: { deployScript: text } });
}
// A 1 MB script.
const line = 'logger.info("made-up line of a long script: 0123456789 abcdefghijklmnopqrstuvwxyz");\n';
add({ name: 'made-up one megabyte script', scripts: { preprocessingScript: line.repeat(Math.ceil(1_048_576 / line.length)) } });
// A control character: the engine's own serializer writes a character reference XML 1.0 forbids.
add({ name: 'made-up control character', scripts: { deployScript: 'a\u0001b' } });

const slug = (name) => name.replace(/^made-up /, '').replace(/[^a-z0-9]+/gi, '-').toLowerCase();
const report = [];
for (const engine of ['utf8', 'cp1252']) {
  const dir = join(out, engine);
  mkdirSync(dir, { recursive: true });
  if ((await login(engine)) !== 200) throw new Error('login failed');
  for (const one of channels) {
    const post = await call(engine, 'POST', '/channels', { type: 'application/xml', body: one.xml });
    const xml = await call(engine, 'GET', `/channels/${one.id}`, { accept: 'application/xml' });
    const json = await call(engine, 'GET', `/channels/${one.id}`);
    const file = slug(one.name);
    if (xml.status === 200) writeFileSync(join(dir, `${file}.xml`), xml.bytes);
    if (json.status === 200) writeFileSync(join(dir, `${file}.json`), json.bytes);
    report.push({
      engine,
      file,
      id: one.id,
      post: post.status,
      created: post.bytes.toString().slice(0, 40),
      xml: xml.status,
      xmlBytes: xml.bytes.length,
      json: json.status,
      jsonBytes: json.status === 200 ? json.bytes.length : 0,
    });
  }
}
writeFileSync(join(out, 'report.json'), JSON.stringify(report, null, 1));
for (const r of report) {
  console.log(`${r.engine}\t${r.file}\tpost ${r.post} ${r.post === 200 ? r.created : ''}\txml ${r.xml} ${r.xmlBytes}\tjson ${r.json} ${r.jsonBytes}`);
}

// Packs the answers into the fixture folder: gzip files and recording.json.
const recorded = out;
const target = process.argv[3];
mkdirSync(target, { recursive: true });
const sha = (bytes) => createHash('sha256').update(bytes).digest('hex');
const names = [...new Set(report.map((r) => r.file))];
const packed = names.map((name) => {
  const entry = { name };
  for (const engine of ['utf8', 'cp1252']) {
    const row = report.find((r) => r.engine === engine && r.file === name);
    const xml = readFileSync(join(recorded, engine, `${name}.xml`));
    const jsonPath = join(recorded, engine, `${name}.json`);
    const json = existsSync(jsonPath) ? readFileSync(jsonPath) : undefined;
    entry[engine] = {
      xml_status: row.xml,
      xml_bytes: xml.length,
      xml_sha256: sha(xml),
      json_status: row.json,
      json_bytes: json?.length ?? null,
      json_sha256: json === undefined ? null : sha(json),
    };
    if (engine === 'utf8') {
      writeFileSync(join(target, `${name}.xml.gz`), gzipSync(xml, { level: 9 }));
      if (json !== undefined) writeFileSync(join(target, `${name}.json.gz`), gzipSync(json, { level: 9 }));
    }
  }
  return entry;
});
writeFileSync(
  join(target, 'recording.json'),
  `${JSON.stringify(
    {
      engine: 'Mirth Connect 4.5.2 (nextgenhealthcare/connect:4.5.2), two local throwaway containers',
      recorded_on: new Date().toISOString().slice(0, 10),
      engines: {
        utf8: 'default JVM options',
        cp1252: 'VMOPTIONS=-Dfile.encoding=windows-1252',
      },
      channels: packed,
    },
    null,
    2,
  )}\n`,
);
const differ = packed.filter((c) => c.utf8.xml_sha256 !== c.cp1252.xml_sha256).map((c) => c.name);
console.log('channels', packed.length, 'xml differs between engines:', differ);
