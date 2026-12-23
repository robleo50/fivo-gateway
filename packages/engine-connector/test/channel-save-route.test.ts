import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  ChannelSaveError,
  DEFINITION_MASK,
  SECRET_ROUTE_HARMLESS_KEYS,
  SECRET_ROUTE_KEYS,
  isDefinitionSecretKey,
  maskChannelDefinition,
  runChannelSave,
  secretRouteChanges,
} from '../src/index';
import type { RequestSpec } from '../src/index';
import { putJson, readForm, xmlOfText } from './helpers/save-engine';

// M20 U5a, the route rule (decided 21 Dec): a masked secret never follows a connector to
// another destination. When a connector keeps a masked value and a property that may decide
// where, or how safely, its secrets travel changed, the gateway restores nothing: the save
// ends `secret_destination_changed` before any write, with the connector's metaDataId. The
// fixtures are the made-up definitions of Mirth 4.0.1 and 4.5.2 (every `fake-pass-N` is a
// planted fake secret). No PHI, no real channel.

const FIXTURES = join(__dirname, 'fixtures');
const CHANNEL_ID = '11111111-2222-4333-8444-555555555555';
/**
 * The settings of the recorded Mirth 4.5.2 connectors that are on neither list. The route rule
 * fails closed, so a change to any of them asks for the masked values again. Pinned here so a
 * setting that appears or goes is noticed. The hand-made 4.0.1 definitions have none.
 */
const UNLISTED_4_5_2 =
  'acceptTo ackBytes afterProcessingAction aggregateResults algorithms allDay ' +
  'applicationEntity async attachmentContents attachmentNames attachmentTypes ' +
  'attachments attachmentsVariable bigEndian binary binaryMimeTypes ' +
  'binaryMimeTypesRegex boolean bufSize cacheResults checkFileAge checkRemoteHost ' +
  'className clientId connectTo cronJobs dataTypeBinary dayOfMonth defts dest ' +
  'directoryRecursion durableTopic encoding endOfMessageBytes endingHour ' +
  'endingMinute errorMoveToDirectory errorMoveToFileName errorOnExists ' +
  'errorReadingAction errorResponseAction fetchSize fileAge fileFilter ' +
  'fileSizeMaximum fileSizeMinimum html idleTo ignoreDot ignoreFileSizeMaximum ' +
  'ignoreResponse inactiveDays includeMetadata isUseAttachmentsVariable ' +
  'isUseHeadersVariable localApplicationEntity localHost map mapVariables ' +
  'maxConnections maxIdleTime maxRetries moveToDirectory moveToFileName multipart ' +
  'nackBytes nativeData oneWay opaque operation output outputAppend pageHeight pageUnit ' +
  'pageWidth parseMultipart pdv1 pluginPointName pollConnectorPropertiesAdvanced ' +
  'pollOnStart pollingHour pollingMinute pollingType priority ' +
  'qopModes queueOnResponseTimeout rcvpdulen reaper regex releaseTo requestTo ' +
  'respondOnNewConnection responseAddress responseBinaryMimeTypes ' +
  'responseBinaryMimeTypesRegex responseContentType responseDataTypeBinary ' +
  'responseHeaders responseHeadersVariable responseIncludeMetadata ' +
  'responseParseMultipart responsePort responseStatusCode responseXmlBody ' +
  'retryInterval rspDelay rspTo selector serverMode shutdownDelay sndpdulen ' +
  'soCloseDelay soapBinding sorcvbuf sortBy sosndbuf startOfMessageBytes ' +
  'startingHour startingMinute staticResources stgcmt tcpDelay temporary topic ' +
  'transmissionModeProperties ts1 uidnegrsp update updateMode useMLLPv2 useMtom ' +
  'useResponseHeadersVariable validateConnection weekly wsdlDefinitionMap xmlBody';

const PLANTED = /fake-pass-\d+/g;
const LIMITS = { maxDefinitionBytes: 16 * 1024 * 1024 };

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- test reads nested fields freely
type Json = Record<string, any>;
const load = (version: string, file = 'channel.json'): Json =>
  // M20: a channel in the form the engine's XML read gives (helpers/save-engine.ts readForm).
  ((text: Json): Json => (file === 'channel.json' ? readForm(text) : text))(
    JSON.parse(readFileSync(join(FIXTURES, `channel-definition-${version}`, file), 'utf8')),
  );
const planted = (text: string): string[] => [...new Set(text.match(PLANTED) ?? [])].sort();

function engine(held: Json) {
  const calls: RequestSpec[] = [];
  const puts: Json[] = [];
  let current = structuredClone(held);
  return {
    calls,
    puts,
    async call(spec: RequestSpec) {
      calls.push(spec);
      if (spec.method === 'GET') return { status: 200, body: xmlOfText(JSON.stringify(current)) };
      const sent = JSON.parse(putJson(spec)) as Json;
      puts.push(sent);
      current = structuredClone(sent);
      return { status: 200, body: '{"boolean":true}' };
    },
  };
}

const read = (raw: Json): Json => JSON.parse(maskChannelDefinition(raw).definition) as Json;
const connectors = (channel: Json): Json[] => [
  channel.channel.sourceConnector,
  ...channel.channel.destinationConnectors.connector,
];
const byId = (channel: Json, metaDataId: number): Json =>
  connectors(channel).find((c) => c.metaDataId === metaDataId) as Json;

/** Saves; answers what was written, or the refusal (always before any write). */
async function save(
  raw: Json,
  edited: Json,
): Promise<{ written?: Json; code?: string; connectors?: readonly number[] }> {
  const fake = engine(raw);
  try {
    await runChannelSave(fake, CHANNEL_ID, JSON.stringify(edited), LIMITS, raw.channel.revision);
  } catch (error) {
    expect(error).toBeInstanceOf(ChannelSaveError);
    expect(fake.puts).toHaveLength(0);
    expect(fake.calls.filter((c) => c.method !== 'GET')).toHaveLength(0);
    const failure = error as ChannelSaveError;
    // A code and connector ids: nothing of a definition.
    expect(planted(`${failure.message}${String(failure.stack)}${JSON.stringify(failure)}`)).toEqual(
      [],
    );
    return { code: failure.code, connectors: failure.connectors };
  }
  expect(fake.puts).toHaveLength(1);
  return { written: fake.puts[0] as Json };
}

/** One edit of one connector's `properties` that must refuse the restore for it. */
const ROUTE_EDITS: [string, number, (properties: Json) => void][] = [
  ['HTTP: the URL', 2, (p) => (p.host = 'https://other.example.test/api')],
  ['HTTP: a Velocity variable as the URL', 2, (p) => (p.host = '${madeUpAddress}')],
  ['HTTP: the method', 2, (p) => (p.method = 'put')],
  ['HTTP: the proxy switched on', 2, (p) => (p.useProxyServer = true)],
  ['HTTP: the proxy address', 2, (p) => (p.proxyAddress = 'proxy.example.test')],
  ['HTTP: the authentication type', 2, (p) => (p.authenticationType = 'Digest')],
  ['HTTP: authentication switched off', 2, (p) => (p.useAuthentication = false)],
  ['HTTP: the user name', 2, (p) => (p.username = 'other-fake-user')],
  ['HTTP: a header that is not a secret', 2, (p) => (p.headers.entry[1].list.string = 'x/y')],
  ['HTTP: a header added', 2, (p) => p.headers.entry.push({ string: 'Host', list: {} })],
  ['HTTP: the properties class', 2, (p) => (p['@class'] = 'com.example.made.up.Properties')],
  ['HTTP: a property the code does not know', 2, (p) => (p.madeUpPluginSetting = 'x')],
  ['HTTP: a harmless name where it is not known', 2, (p) => (p.headers.timeout = 5)],
  ['Database: the JDBC URL', 3, (p) => (p.url = 'jdbc:postgresql://other.example.test/fake')],
  ['Database: the driver', 3, (p) => (p.driver = 'com.example.made.up.Driver')],
  ['File: the scheme', 4, (p) => (p.scheme = 'FTP')],
  ['File: the host', 4, (p) => (p.host = 'other.example.test/out')],
  ['File: host key checking', 4, (p) => (p.schemeProperties.hostKeyChecking = 'no')],
  ['File: the key file', 4, (p) => (p.schemeProperties.keyFile = '/opt/fake/other')],
  ['File: the file name', 4, (p) => (p.outputPattern = '../other.txt')],
  ['SMTP: the host', 5, (p) => (p.smtpHost = 'other.example.test')],
  ['SMTP: the port', 5, (p) => (p.smtpPort = 2525)],
  ['SMTP: the encryption', 5, (p) => (p.encryption = 'none')],
  ['SMTP: the authentication', 5, (p) => (p.authentication = !p.authentication)],
  ['Web Service: the WSDL URL', 6, (p) => (p.wsdlUrl = 'https://other.example.test/ws?wsdl')],
  ['Web Service: a location added', 6, (p) => (p.locationURI = 'https://other.example.test/ws')],
  ['DICOM: the host', 7, (p) => (p.host = 'other.example.test')],
  ['DICOM: the port', 7, (p) => (p.port = 11999)],
  ['DICOM: TLS', 7, (p) => (p.tls = 'notls')],
  ['DICOM: the trust store', 7, (p) => (p.trustStore = '/opt/fake/other.jks')],
  ['JMS: the connection factory', 9, (p) => (p.connectionFactoryClass = 'com.example.Other')],
  ['JMS: the destination', 9, (p) => (p.destinationName = 'other.queue')],
  ['source: the listener port', 0, (p) => (p.listenerConnectorProperties.port = '9099')],
  ['source: the context path', 0, (p) => (p.contextPath = '/other')],
  ['source: the response', 0, (p) => (p.sourceConnectorProperties.responseVariable = 'd1')],
  [
    'source: the authentication type',
    0,
    (p) => (Object.values(p.pluginProperties as Json)[0].authType = 'NONE'),
  ],
];

/** Edits of a connector's `properties` that never refuse: its secrets are kept. */
const HARMLESS_EDITS: [string, number, (properties: Json) => void][] = [
  ['the retry count', 2, (p) => (p.destinationConnectorProperties.retryCount = 3)],
  ['the queue', 2, (p) => (p.destinationConnectorProperties.queueEnabled = true)],
  ['the content template', 2, (p) => (p.content = '${message.rawData}')],
  ['a timeout added', 2, (p) => (p.socketTimeout = 45000)],
  ['the file template', 4, (p) => (p.template = '${message.rawData}')],
  ['the mail subject and body', 5, (p) => ((p.subject = 'Made-up'), (p.body = 'Made-up'))],
  ['the SOAP envelope', 6, (p) => (p.envelope = '<made-up/>')],
  ['the source queue size', 0, (p) => (p.sourceConnectorProperties.queueBufferSize = 500)],
];

describe.each(['4.0.1', '4.5.2'])('the route rule on the gateway, Mirth %s', (version) => {
  const raw = load(version);

  it.each(ROUTE_EDITS)(
    'refuses the restore before any write: %s',
    async (_name, metaDataId, change) => {
      const edited = read(raw);
      change(byId(edited, metaDataId).properties);
      expect(await save(raw, edited)).toEqual({
        code: 'secret_destination_changed',
        connectors: [metaDataId],
      });
    },
  );

  it.each(HARMLESS_EDITS)('keeps every secret: %s', async (_name, metaDataId, change) => {
    const edited = read(raw);
    change(byId(edited, metaDataId).properties);
    const { written } = await save(raw, edited);
    const expected = structuredClone(raw);
    change(byId(expected, metaDataId).properties);
    expect(written).toEqual(expected);
  });

  it('a change outside `properties` (enabled, wait for previous) keeps every secret', async () => {
    const edited = read(raw);
    byId(edited, 2).enabled = false;
    byId(edited, 3).waitForPrevious = false;
    const { written } = await save(raw, edited);
    expect(byId(written as Json, 2).properties).toEqual(byId(raw, 2).properties);
    expect(byId(written as Json, 3).properties).toEqual(byId(raw, 3).properties);
  });

  it('a new address with every secret of the connector typed again is accepted', async () => {
    const edited = read(raw);
    const db = byId(edited, 3).properties;
    db.url = 'jdbc:postgresql://other.example.test:5432/fake';
    db.password = 'made-up-typed-pw-1';
    const { written } = await save(raw, edited);
    expect(byId(written as Json, 3).properties.url).toBe(
      'jdbc:postgresql://other.example.test:5432/fake',
    );
    expect(byId(written as Json, 3).properties.password).toBe('made-up-typed-pw-1');
    // No secret the engine held went with the connector.
    expect(planted(JSON.stringify(byId(written as Json, 3).properties))).toEqual([]);
    // The other connectors keep theirs.
    expect(byId(written as Json, 2)).toEqual(byId(raw, 2));
  });

  it('a new address with only one of two secrets typed again is refused', async () => {
    const edited = read(raw);
    const http = byId(edited, 2).properties;
    http.host = 'https://other.example.test/api';
    http.password = 'made-up-typed-pw-2';
    // proxyPassword and the X-Api-Key header are still masked.
    expect((await save(raw, edited)).code).toBe('secret_destination_changed');
  });

  it('a secret typed again beside one that is kept, nothing else changed, is accepted', async () => {
    const edited = read(raw);
    byId(edited, 2).properties.password = 'made-up-typed-pw-3';
    const { written } = await save(raw, edited);
    const http = byId(written as Json, 2).properties;
    expect(http.password).toBe('made-up-typed-pw-3');
    expect(http.proxyPassword).toBe(byId(raw, 2).properties.proxyPassword);
    expect(http.headers).toEqual(byId(raw, 2).properties.headers);
  });

  it('a masked literal in a connector’s own transformer does not follow it either', async () => {
    const held = structuredClone(raw);
    const tcp = byId(held, 1);
    tcp.transformer = {
      elements: {
        'com.mirth.connect.plugins.javascriptstep.JavaScriptStep': [
          { name: 'Login', sequenceNumber: 0, script: "var password = 'fake-pass-950';" },
        ],
      },
    };
    const edited = read(held);
    expect(JSON.stringify(byId(edited, 1))).not.toMatch(PLANTED);
    byId(edited, 1).properties.remoteAddress = 'other.example.test';
    expect(await save(held, edited)).toEqual({
      code: 'secret_destination_changed',
      connectors: [1],
    });
  });

  it('a masked sample message is message content, not a secret: the address may change', async () => {
    const edited = read(raw);
    // The TCP sender holds no credential; its transformer's sample message is masked.
    expect(JSON.stringify(byId(edited, 1).transformer)).toContain(DEFINITION_MASK);
    byId(edited, 1).properties.remoteAddress = 'other.example.test';
    const { written } = await save(raw, edited);
    expect(byId(written as Json, 1).properties.remoteAddress).toBe('other.example.test');
    expect(byId(written as Json, 1).transformer).toEqual(byId(raw, 1).transformer);
  });

  it('a destination cloned with the mask word has no source; one that takes the id over is refused', async () => {
    const cloned = read(raw);
    const copy = structuredClone(byId(cloned, 2));
    copy.metaDataId = 99;
    copy.properties.host = 'https://other.example.test/api';
    cloned.channel.destinationConnectors.connector.push(copy);
    expect((await save(raw, cloned)).code).toBe('mask_without_source');

    // The clone keeps the id, the name and the transport; the first one is taken out.
    const swapped = read(raw);
    const taken = structuredClone(byId(swapped, 3));
    taken.properties.url = 'jdbc:postgresql://other.example.test:5432/fake';
    swapped.channel.destinationConnectors.connector = [
      ...(swapped.channel.destinationConnectors.connector as Json[]).filter(
        (c) => c.metaDataId !== 3,
      ),
      taken,
    ];
    expect(await save(raw, swapped)).toEqual({
      code: 'secret_destination_changed',
      connectors: [3],
    });
  });

  it('a changed transport, or a connector with its metaDataId taken out, has no source', async () => {
    const retyped = read(raw);
    byId(retyped, 5).transportName = 'HTTP Sender';
    expect((await save(raw, retyped)).code).toBe('mask_without_source');

    const source = read(raw);
    delete source.channel.sourceConnector.metaDataId;
    source.channel.sourceConnector.transportName = 'TCP Listener';
    expect((await save(raw, source)).code).toBe('mask_without_source');

    const single = structuredClone(raw);
    single.channel.destinationConnectors.connector = byId(raw, 5);
    const edited = read(single);
    delete edited.channel.destinationConnectors.connector.metaDataId;
    edited.channel.destinationConnectors.connector.properties.smtpHost = 'other.example.test';
    expect((await save(single, edited)).code).toBe('mask_without_source');
  });

  it('every refused connector is named, by its place only', async () => {
    const edited = read(raw);
    byId(edited, 3).properties.url = 'jdbc:postgresql://other.example.test/fake';
    byId(edited, 5).properties.smtpHost = 'other.example.test';
    byId(edited, 0).properties.contextPath = '/other';
    const refusal = await save(raw, edited);
    expect(refusal.code).toBe('secret_destination_changed');
    expect([...(refusal.connectors ?? [])].sort()).toEqual([0, 3, 5]);

    // What Fivo's api lists before the save, from the masked definition alone.
    const places = secretRouteChanges(edited, read(raw));
    expect(places).toEqual(
      expect.arrayContaining([
        { metaDataId: 0, changed: ['contextPath'] },
        { metaDataId: 3, changed: ['url'] },
        { metaDataId: 5, changed: ['smtpHost'] },
      ]),
    );
    expect(places).toHaveLength(3);
    expect(JSON.stringify(places)).not.toContain('other.example.test');
    expect(planted(JSON.stringify(places))).toEqual([]);
  });

  it('every property of the made-up connectors is on one list or is a secret', () => {
    const route = SECRET_ROUTE_KEYS as readonly string[];
    const harmless = SECRET_ROUTE_HARMLESS_KEYS as readonly string[];
    expect(route.filter((key) => harmless.includes(key))).toEqual([]);
    const normal = (key: string): string => key.toLowerCase().replace(/[^a-z0-9]/g, '');
    const unknown = new Set<string>();
    const walk = (value: unknown): void => {
      if (Array.isArray(value)) return value.forEach(walk);
      if (typeof value !== 'object' || value === null) return;
      for (const [key, item] of Object.entries(value)) {
        // A class name used as a key (a plugin's, a receiver's) is not a property.
        // The two queue blocks only hold settings that are each on a list.
        const block = /^(source|destination)ConnectorProperties$/.test(key);
        if (!key.includes('.') && !block && !isDefinitionSecretKey(key)) {
          if (!route.includes(normal(key)) && !harmless.includes(normal(key))) unknown.add(key);
        }
        if (!isDefinitionSecretKey(key)) walk(item);
      }
    };
    for (const connector of connectors(raw)) walk(connector.properties);
    walk(load(version, 'receivers.json'));
    expect([...unknown].sort()).toEqual(version === '4.5.2' ? UNLISTED_4_5_2.split(' ') : []);
  });
});
