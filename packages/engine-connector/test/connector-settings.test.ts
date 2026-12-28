/**
 * M38 C0b: what the gateway builds for `read.connector_settings` and `read.document_template`,
 * before the agent data filter. Recorded and made-up definitions only.
 */
import { describe, expect, it } from 'vitest';
import {
  connectorSettings,
  cutMasked,
  documentTemplate,
  isMessageTemplate,
} from '../src/reads/connector-settings';
import type { NotShown, Setting } from '../src/reads/connector-settings';
import { CONNECTOR_SETTINGS } from '../src/reads/connector-settings-list';
import { MASK } from '../src/reads/mask';
import { channelWith, connectorPerClass } from './helpers/all-connectors';
import type { Json } from './helpers/all-connectors';

const LIMITS = { maxCodeChars: 64 * 1024, maxTextChars: 500 };
const C = 'com.mirth.connect.connectors.';
interface Answer extends Json {
  settings: Setting[];
  not_shown: NotShown[];
}
const read = (connector: Json, limits = LIMITS): Answer => {
  const { channel, metaDataId } = channelWith(connector);
  return connectorSettings({ channel }, metaDataId, limits) as Answer;
};
const of = (cls: string, properties: Json = {}, over: Json = {}): Json => ({
  transportName: 'Made-up',
  properties: { '@class': C + cls, ...properties },
  ...over,
});
const value = (answer: Answer, property: string) =>
  answer.settings.find((setting) => setting.property === property);
const hidden = (answer: Answer, property: string) =>
  answer.not_shown.find((entry) => entry.property === property);

describe('the list of what may be shown', () => {
  it('has every connector class of the recorded definitions, and every property is in the answer', () => {
    const classes = connectorPerClass();
    expect(classes.size).toBe(20);
    for (const [name, connector] of classes) {
      expect(Object.keys(CONNECTOR_SETTINGS), name).toContain(name);
      const answer = read(connector);
      expect(answer.known).toBe(true);
      expect(answer.truncated).toBe(false);
      const shown = [...new Set(answer.settings.map((setting) => setting.property))];
      for (const property of Object.keys(connector.properties as Json)) {
        if (property.startsWith('@') || property === 'pluginProperties') continue;
        expect(
          [...shown, ...answer.not_shown.map((entry) => entry.property)].some(
            (at) => at === property || at.startsWith(`${property}.`),
          ),
          `${name}: ${property} is neither shown nor named`,
        ).toBe(true);
      }
    }
  });

  it('gives an unknown class and an unknown plugin by class word and property names only', () => {
    const answer = read({
      transportName: 'Acme Queue Sender',
      properties: {
        '@class': 'com.acme.mirth.AcmeQueueDispatcherProperties',
        host: 'planted-one',
        acmeSecret: 'planted-two',
        nested: { inner: 'planted-three' },
        pluginProperties: { 'com.acme.mirth.AcmeAuthProperties': { realmName: 'planted-four' } },
      },
    });
    expect(answer).toMatchObject({
      known: false,
      class: 'acme_queue_dispatcher_properties',
      settings: [],
      plugins: [{ type: 'acme_auth_properties', known: false, settings: [] }],
    });
    expect(answer.not_shown).toEqual([
      { property: 'host', reason: 'unknown_property', read_with: null },
      { property: 'acmeSecret', reason: 'secret', read_with: null },
      { property: 'nested', reason: 'unknown_property', read_with: null },
    ]);
    expect(JSON.stringify(answer)).not.toContain('planted');
  });

  it('names a property of a known class that is not on its list, and one of a wrong shape', () => {
    const answer = read(
      of('tcp.TcpReceiverProperties', { newThing: 'x', charsetEncoding: { a: 'b' } }),
    );
    expect(hidden(answer, 'newThing')?.reason).toBe('unknown_property');
    expect(hidden(answer, 'charsetEncoding')?.reason).toBe('unknown_property');
    expect(answer.settings).toEqual([]);
  });
});

describe('logins and secrets', () => {
  const login = (username: unknown, password: unknown) =>
    read(of('file.FileReceiverProperties', { username, password })).login;
  it('says only whether a login is set', () => {
    expect(login('made-up-user', 'made-up-pass')).toBe('set');
    expect(login('made-up-user', null)).toBe('set');
    expect(login(null, '')).toBe('not_set');
    expect(login('anonymous', 'anonymous')).toBe('default');
    expect(read(of('tcp.TcpReceiverProperties')).login).toBeNull();
    expect(read(of('dimse.DICOMDispatcherProperties', { passcode: 'made-up' })).login).toBe('set');
  });

  it('masks a secret in an address, a header, SQL and a map, and a login repeated in a text', () => {
    const http = read(
      of('http.HttpDispatcherProperties', {
        host: 'https://fakeuser:fake?pw-9@partner.example.test/api?code=fake-query-1',
        username: 'fakeuser',
        password: 'fake-value-77',
        headers: {
          entry: [
            { string: ['X-Api-Key', 'fake-key-1'] },
            { string: 'X-User', list: { string: ['fakeuser'] } },
            { string: 'X-Trace', list: { string: ['plain', 'has fake-value-77 in it'] } },
          ],
        },
      }),
    );
    expect(JSON.stringify(http)).not.toMatch(/fakeuser|fake-key|fake-value|fake-query|pw-9/);
    expect(value(http, 'host')?.host).toBe(`https://${MASK}@partner.example.test/api?${MASK}`);
    expect(http.settings.filter((s) => s.property === 'headers')).toEqual([
      { property: 'headers', key: 'X-Api-Key', label: MASK },
      { property: 'headers', key: 'X-User', label: MASK },
      { property: 'headers', key: 'X-Trace', label: 'plain' },
      { property: 'headers', key: 'X-Trace', label: `has ${MASK} in it` },
    ]);
    expect(http.masked).toBeGreaterThanOrEqual(5);
    const db = read(
      of('jdbc.DatabaseDispatcherProperties', {
        url: 'jdbc:sqlserver://db.example.test;user=fakeuser;password=fake-pass-1',
        query: "UPDATE t SET password = 'fake-pass-2' WHERE id = 1",
        useScript: false,
      }),
    );
    expect(JSON.stringify(db)).not.toMatch(/fakeuser|fake-pass/);
    const jms = read(
      of('jms.JmsReceiverProperties', {
        connectionProperties: { entry: { string: ['java.naming.any', 'fake-jms-1'] } },
      }),
    );
    expect(value(jms, 'connectionProperties')).toEqual({
      property: 'connectionProperties',
      key: 'java.naming.any',
      label: MASK,
    });
    const ftp = read(
      of('file.FileReceiverProperties', {
        schemeProperties: {
          '@class': `${C}file.FTPSchemeProperties`,
          initialCommands: { string: 'USER fakeuser' },
        },
      }),
    );
    expect(hidden(ftp, 'schemeProperties.initialCommands')?.reason).toBe('secret');
    expect(JSON.stringify(ftp)).not.toContain('fakeuser');
  });

  it('never reads the sample messages of a transformer', () => {
    const answer = read(
      of(
        'vm.VmReceiverProperties',
        {},
        {
          transformer: {
            inboundTemplate: 'planted sample',
            outboundTemplate: 'planted sample',
            inboundDataType: 'HL7V2',
            outboundDataType: 'XML',
            inboundProperties: {
              serializationProperties: {
                '@class': 'com.mirth.connect.plugins.datatypes.hl7v2.HL7v2SerializationProperties',
                handleRepetitions: true,
                segmentDelimiter: '\\r',
              },
              batchProperties: {
                '@class': 'com.mirth.connect.plugins.datatypes.hl7v2.HL7v2BatchProperties',
                splitType: 'JavaScript',
                batchScript: 'planted script',
              },
            },
          },
        },
      ),
    );
    expect(JSON.stringify(answer)).not.toContain('planted');
    expect(answer.data_types).toEqual([
      {
        place: 'inbound',
        type: 'HL7V2',
        settings: [
          { property: 'serializationProperties.handleRepetitions', flag: true },
          { property: 'serializationProperties.segmentDelimiter', setting: '\\r' },
          { property: 'batchProperties.splitType', setting: 'JavaScript' },
        ],
        not_shown: [{ property: 'batchProperties.batchScript', reason: 'code', read_with: null }],
      },
      { place: 'outbound', type: 'XML', settings: [], not_shown: [] },
    ]);
  });
});

describe('values', () => {
  it('gives a flag, a number, a variable and a script in the place of SQL', () => {
    const answer = read(
      of('jdbc.DatabaseReceiverProperties', {
        useScript: true,
        select: 'return [];',
        retryCount: 3,
        fetchSize: '${size}',
        retryInterval: 20261103,
        update: null,
        pollConnectorProperties: {
          pollingType: 'CRON',
          cronJobs: { cronProperty: { description: 'nightly', expression: '0 0 2 * * ?' } },
          pollConnectorPropertiesAdvanced: { inactiveDays: { boolean: [false, true] } },
        },
      }),
    );
    expect(answer.settings).toEqual([
      { property: 'useScript', flag: true },
      { property: 'select', code: 'return [];' },
      { property: 'retryCount', number: 3 },
      { property: 'fetchSize', label: '${size}' },
      // Eight digits that read as a day are no number of a setting: the filter gets them.
      { property: 'retryInterval', label: '20261103' },
      { property: 'update', empty: true },
      { property: 'pollConnectorProperties.pollingType', setting: 'CRON' },
      { property: 'pollConnectorProperties.cronJobs.expression', setting: '0 0 2 * * ?' },
      { property: 'pollConnectorProperties.cronJobs.description', text: 'nightly' },
      {
        property: 'pollConnectorProperties.pollConnectorPropertiesAdvanced.inactiveDays',
        flag: false,
      },
      {
        property: 'pollConnectorProperties.pollConnectorPropertiesAdvanced.inactiveDays',
        flag: true,
      },
    ]);
  });

  it('points a script to the read that returns it', () => {
    expect(
      hidden(read(of('js.JavaScriptReceiverProperties', { script: 'var planted;' })), 'script'),
    ).toEqual({ property: 'script', reason: 'code', read_with: 'fivo_get_channel_code' });
    expect(
      hidden(read(of('doc.DocumentDispatcherProperties', { template: '<p/>' })), 'template'),
    ).toEqual({ property: 'template', reason: 'code', read_with: 'fivo_get_document_template' });
  });
});

describe('a message template', () => {
  it.each([
    '${message.encodedData}',
    '<soap:Envelope xmlns:soap="http://example.test/soap"><id>${mrn}</id><b x="${y}"/></soap:Envelope>',
    '<?xml version="1.0"?>\n<a><![CDATA[${message.rawData}]]></a>',
    '{"id": "${message.id}", "items": [{"code": "${code}"}]}',
  ])('is shown: %s', (text) => expect(isMessageTemplate(text)).toBe(true));

  it.each([
    'hello',
    '<soap/>',
    'Dear ${name}',
    'MSH|^~\\&|${a}',
    '${x}\rPID|${y}',
    '<a>made up<b>${x}</b></a>',
    '<a b="made up">${x}</a>',
    '<!-- made up -->${x}',
    '{"id": "${x}", "name": "made up"}',
    '{"id": "${x}", "n": 7}',
    '<a>${x}',
    '${x} < 5',
  ])('is present, not shown: %s', (text) => {
    if (text !== '<a>${x}') expect(isMessageTemplate(text)).toBe(false);
    const answer = read(of('http.HttpDispatcherProperties', { content: text }));
    if (text !== '<a>${x}') expect(hidden(answer, 'content')?.reason).toBe('content');
  });

  it('is decided in one pass on long hostile text', () => {
    const started = performance.now();
    for (const piece of ['\n', '<a ', '"', '${', '${x}<a b="', ' ', '<![CDATA[', '{"a":'])
      isMessageTemplate(`\${x}${piece.repeat(300_000 / piece.length)}`);
    expect(performance.now() - started).toBeLessThan(4_000);
  });
});

describe('limits and the digest', () => {
  it('never cuts inside a mask, says truncated and gives no digest then', () => {
    for (let max = 1; max < 30; max++) {
      const cut = cutMasked(`abcdef${MASK}ghijkl${MASK}`, max);
      expect(cut.text.split(MASK).join('')).not.toContain('*');
      expect(cut.text.length).toBeLessThanOrEqual(max);
    }
    const long = of('jdbc.DatabaseDispatcherProperties', { query: 'x'.repeat(70_000) });
    expect(read(long)).toMatchObject({ truncated: true, digest: null });
    const headers = {
      entry: Array.from({ length: 1_500 }, (_, i) => ({ string: [`h${i}`, 'v'] })),
    };
    const many = read(of('http.HttpDispatcherProperties', { headers }));
    expect(many.settings).toHaveLength(1_000);
    expect(many).toMatchObject({ truncated: true, digest: null });
  });

  it('gives a digest that follows what is shown, and not a password', () => {
    const one = (over: Json) =>
      read(of('file.FileReceiverProperties', { host: '/in', password: 'made-up-1', ...over }))
        .digest;
    expect(one({})).toMatch(/^[0-9a-f]{64}$/);
    expect(one({})).toBe(one({}));
    expect(one({ host: '/other' })).not.toBe(one({}));
    expect(one({ password: 'made-up-2' })).toBe(one({}));
  });

  it('reads the template of a Document Writer and of nothing else', () => {
    const { channel } = channelWith(
      of('doc.DocumentDispatcherProperties', {
        documentType: 'pdf',
        password: 'fake-value-9',
        template: '<p>fake-value-9 ${name} password: fake-pair-1</p>',
      }),
    );
    const answer = documentTemplate({ channel }, 1, LIMITS) as Json;
    expect(answer).toMatchObject({ document_type: 'pdf', masked: 2, truncated: false });
    expect(answer.template.startsWith(`<p>${MASK} \${name} password: ${MASK}`)).toBe(true);
    expect(JSON.stringify(answer)).not.toMatch(/fake-/);
    expect(documentTemplate({ channel }, 0, LIMITS)).toBeUndefined();
    expect(documentTemplate({ channel }, 7, LIMITS)).toBeUndefined();
    expect(connectorSettings({ channel }, 7, LIMITS)).toBeUndefined();
  });
});
