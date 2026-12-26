import fs from 'node:fs';
import { describe, expect, it } from 'vitest';
import { channelFacts } from '../src/reads/inventory';
import { connectorSecurity } from '../src/tls-settings';
import type { ConnectorSecurity } from '../src/tls-settings';

// M34 T2 (connection-security-facts, task 1.1): the read-only reader of a connector's security
// settings, on the definitions a real engine answered. Every channel is made up.
//
//   fixtures/channel-definition-4.5.2   recorded from Mirth Connect 4.5.2 (see its README)
//   fixtures/novamap-1.0.0              the certificate plugin's block as Mirth 4.5.2 stores it
//
// No definition was ever recorded from an OIE 4.7.0 in this repository. Its form here is the
// recorded Mirth 4.5.2 definition with OIE's version in it, as test/definition-family.test.ts
// does: the connector is given no family and must give the same answer for both.

type Json = Record<string, unknown>;
const fixture = (file: string): Json =>
  JSON.parse(fs.readFileSync(new URL(`./fixtures/${file}`, import.meta.url), 'utf8')) as Json;

const recorded = fixture('channel-definition-4.5.2/channel.json') as {
  channel: { sourceConnector: Json; destinationConnectors: { connector: Json[] } };
};
const receivers = fixture('channel-definition-4.5.2/receivers.json') as Record<string, Json>;
const listenerAuth = fixture('channel-definition-4.5.2/listener-auth.json') as Record<string, Json>;
const blocks = (
  fixture('novamap-1.0.0/tls-settings.json') as {
    connectors: { name: string; type: string; stored: Json | null }[];
  }
).connectors;
const block = (name: string): Json | null => {
  const found = blocks.find((entry) => entry.name === name);
  if (found === undefined) throw new Error(`no recording named ${name}`);
  return found.stored;
};

const TLS_CLASS = 'org.openintegrationengine.tlsmanager.shared.properties.TLSConnectorProperties';
const RECEIVER_NAMES: Record<string, string> = {
  'com.mirth.connect.connectors.tcp.TcpReceiverProperties': 'TCP Listener',
  'com.mirth.connect.connectors.jdbc.DatabaseReceiverProperties': 'Database Reader',
  'com.mirth.connect.connectors.file.FileReceiverProperties': 'File Reader',
  'com.mirth.connect.connectors.ws.WebServiceReceiverProperties': 'Web Service Listener',
  'com.mirth.connect.connectors.dimse.DICOMReceiverProperties': 'DICOM Listener',
  'com.mirth.connect.connectors.jms.JmsReceiverProperties': 'JMS Listener',
  'com.mirth.connect.connectors.js.JavaScriptReceiverProperties': 'JavaScript Reader',
  'com.mirth.connect.connectors.vm.VmReceiverProperties': 'Channel Reader',
};

/** The same JSON with every engine version replaced: the made-up OIE 4.7.0 form. */
const asVersion = <T>(value: T, version: string): T =>
  JSON.parse(JSON.stringify(value).replaceAll('"4.5.2"', `"${version}"`)) as T;

const destination = (name: string, version: string): Json => {
  const found = recorded.channel.destinationConnectors.connector.find(
    (connector) => connector.transportName === name,
  );
  if (found === undefined) throw new Error(`no recorded ${name}`);
  return asVersion(found, version);
};
const source = (className: string, version: string): Json =>
  asVersion(
    {
      ...recorded.channel.sourceConnector,
      transportName: RECEIVER_NAMES[className],
      properties: receivers[className],
    },
    version,
  );
/** A connector with its properties changed. */
const withProperties = (connector: Json, over: Json): Json => ({
  ...connector,
  properties: { ...(connector.properties as Json), ...over },
});

const NOTHING = {
  ownCertificate: null,
  trustedCertificates: [],
  trustedCut: false,
  trustSystemCertificates: null,
  clientCertificate: null,
};
const said = (encryption: ConnectorSecurity['encryption']): ConnectorSecurity => ({
  encryption,
  ...NOTHING,
});

const ENGINES = [
  ['Mirth Connect', '4.5.2'],
  ['OIE', '4.7.0'],
] as const;

describe.each(ENGINES)('the security settings of a connector, %s %s', (_family, version) => {
  const tcpListener = () =>
    source('com.mirth.connect.connectors.tcp.TcpReceiverProperties', version);
  const tcpSender = () => destination('TCP Sender', version);
  const plugin = (name: string) => asVersion(block(name), version);

  it('TCP, server side: on with the alias and what the listener asks for; off without a block', () => {
    // The recorded listener has no plugin settings at all: plain text.
    expect((tcpListener().properties as Json).pluginProperties).toBeNull();
    expect(connectorSecurity(tcpListener())).toEqual(said('off'));
    // The plugin's block as the engine stores it, switched on.
    expect(
      connectorSecurity(withProperties(tcpListener(), { pluginProperties: plugin('listener') })),
    ).toEqual({
      encryption: 'on',
      ownCertificate: 'fivo-test-m15-a',
      trustedCertificates: [],
      trustedCut: false,
      trustSystemCertificates: true,
      clientCertificate: 'none',
    });
    // A listener that requires a client certificate.
    const requiring = plugin('listener') as Record<string, Json>;
    (requiring[TLS_CLASS] as Json).clientAuthMode = 'REQUIRED';
    expect(
      connectorSecurity(withProperties(tcpListener(), { pluginProperties: requiring })),
    ).toMatchObject({ encryption: 'on', clientCertificate: 'required' });
    // The block is there and its TLS is switched off: the settings say plain text, and no
    // alias of the dormant block is read out.
    expect(
      connectorSecurity(
        withProperties(tcpListener(), { pluginProperties: plugin('listener switched off') }),
      ),
    ).toEqual(said('off'));
  });

  it('TCP, client side: on with the certificate presented and the ones trusted; off without a block', () => {
    expect(connectorSecurity(tcpSender())).toEqual(said('off'));
    expect(
      connectorSecurity(
        withProperties(tcpSender(), { pluginProperties: plugin('sender two trusted') }),
      ),
    ).toMatchObject({ encryption: 'on', clientCertificate: null });
    const two = connectorSecurity(
      withProperties(tcpSender(), { pluginProperties: plugin('sender two trusted') }),
    );
    expect(two.trustedCertificates).toHaveLength(2);
    expect(two.trustedCut).toBe(false);
    expect(typeof two.trustSystemCertificates).toBe('boolean');
    // A TCP sender in server mode presents the server certificate; a listener in client mode
    // presents none of its own under the server alias.
    expect(
      connectorSecurity(
        withProperties(tcpSender(), { serverMode: true, pluginProperties: plugin('listener') }),
      ),
    ).toMatchObject({
      encryption: 'on',
      ownCertificate: 'fivo-test-m15-a',
      clientCertificate: 'none',
    });
    expect(
      connectorSecurity(
        withProperties(tcpListener(), { serverMode: false, pluginProperties: plugin('listener') }),
      ),
    ).toMatchObject({ encryption: 'on', ownCertificate: null, clientCertificate: null });
  });

  it('caps the trusted list and says so', () => {
    const many = plugin('sender two trusted') as Record<string, Json>;
    (many[TLS_CLASS] as Json).trustedServerCertificates = {
      '@class': 'linked-hash-set',
      string: Array.from({ length: 70 }, (_, index) => `made-up-${index}`),
    };
    const cut = connectorSecurity(withProperties(tcpSender(), { pluginProperties: many }));
    expect(cut.trustedCertificates).toHaveLength(64);
    expect(cut.trustedCut).toBe(true);
    // An alias longer than 255 characters is left out of the list, and the list says it was cut.
    (many[TLS_CLASS] as Json).trustedServerCertificates = {
      '@class': 'linked-hash-set',
      string: ['made-up-one', 'x'.repeat(256)],
    };
    expect(
      connectorSecurity(withProperties(tcpSender(), { pluginProperties: many })),
    ).toMatchObject({ trustedCertificates: ['made-up-one'], trustedCut: true });
  });

  it('anything doubtful is not known, and nothing of the block is read out', () => {
    const MARK = 'FAKE-m34-marker';
    const unknownField = plugin('listener') as Record<string, Json>;
    (unknownField[TLS_CLASS] as Json).madeUpField = MARK;
    const badValue = plugin('listener') as Record<string, Json>;
    (badValue[TLS_CLASS] as Json).crlMode = MARK;
    const longAlias = plugin('listener') as Record<string, Json>;
    (longAlias[TLS_CLASS] as Json).serverCertificateAlias = MARK.repeat(30);
    const doubtful: Json[] = [
      // A field or a value of the block this version does not know.
      withProperties(tcpListener(), { pluginProperties: unknownField }),
      withProperties(tcpListener(), { pluginProperties: badValue }),
      withProperties(tcpListener(), { pluginProperties: longAlias }),
      // The block of another encryption plugin, alone and beside the known one.
      withProperties(tcpListener(), {
        pluginProperties: {
          'com.example.madeup.ssl.SslConnectorProperties': { keyPassword: MARK },
        },
      }),
      withProperties(tcpListener(), {
        pluginProperties: {
          ...(plugin('listener') as Json),
          'com.example.madeup.ssl.SslConnectorProperties': { enabled: true, alias: MARK },
        },
      }),
      // Plugin settings that are not an object, and a block that is not one.
      withProperties(tcpListener(), { pluginProperties: MARK }),
      withProperties(tcpListener(), { pluginProperties: { [TLS_CLASS]: MARK } }),
      // The class and the name disagree, or neither is known.
      { ...tcpListener(), transportName: 'File Reader' },
      { ...tcpListener(), transportName: `Made-up ${MARK}` },
      withProperties(tcpListener(), { '@class': `com.example.${MARK}` }),
      // A TCP connector whose mode is not a yes or a no.
      withProperties(tcpListener(), { serverMode: MARK }),
      // No settings at all, and things that are no connector.
      { transportName: 'TCP Listener' },
      { transportName: 'TCP Listener', properties: MARK },
    ];
    for (const connector of doubtful) {
      const read = connectorSecurity(connector);
      expect(read, JSON.stringify(connector).slice(0, 160)).toEqual(said('not_known'));
      expect(JSON.stringify(read)).not.toContain(MARK);
    }
    for (const nothing of [null, undefined, MARK, 7, []]) {
      expect(connectorSecurity(nothing)).toEqual(said('not_known'));
    }
  });

  it('a connector with no pluginProperties key at all reads as one without plugin settings', () => {
    // Mirth 4.5.2 always answers the key (null). Its XML-to-JSON rules leave an empty element
    // out or give an empty text: both mean no plugin settings (tls-settings.ts).
    for (const connector of [tcpListener(), tcpSender()]) {
      const properties = { ...(connector.properties as Json) };
      delete properties.pluginProperties;
      expect(connectorSecurity({ ...connector, properties })).toEqual(said('off'));
      expect(connectorSecurity(withProperties(connector, { pluginProperties: '' }))).toEqual(
        said('off'),
      );
    }
  });

  it('HTTP: a listener by the plugin, a sender by its address; authentication settings are not encryption', () => {
    // The recorded HTTP Listener carries the settings of basic authentication: not an
    // encryption plugin, so the listener is plain.
    const httpListener = asVersion(recorded.channel.sourceConnector, version);
    expect(Object.keys((httpListener.properties as Json).pluginProperties as Json)).toEqual([
      'com.mirth.connect.plugins.httpauth.basic.BasicHttpAuthProperties',
    ]);
    expect(connectorSecurity(httpListener)).toEqual(said('off'));
    // Every recorded authentication type, alone and beside the certificate plugin's block.
    for (const [type, auth] of Object.entries(listenerAuth)) {
      const settings = asVersion(auth, version);
      expect(
        connectorSecurity(withProperties(httpListener, { pluginProperties: settings })),
        type,
      ).toEqual(said('off'));
      expect(
        connectorSecurity(
          withProperties(httpListener, {
            pluginProperties: { ...settings, ...(plugin('listener') as Json) },
          }),
        ),
        type,
      ).toMatchObject({ encryption: 'on', ownCertificate: 'fivo-test-m15-a' });
    }
    // The recorded HTTP Sender goes to an https address; the same sender to http does not.
    const httpSender = destination('HTTP Sender', version);
    expect(connectorSecurity(httpSender)).toEqual(said('on'));
    expect(
      connectorSecurity(withProperties(httpSender, { host: 'http://partner.example.test/api' })),
    ).toEqual(said('off'));
    // An address in a variable, and one with no scheme: not known.
    for (const host of [
      '${partnerUrl}',
      'https://${partnerHost}/api',
      'partner.example.test',
      '',
    ]) {
      expect(connectorSecurity(withProperties(httpSender, { host })), host).toEqual(
        said('not_known'),
      );
    }
    // https with the plugin's block switched on: the certificate presented and the trust.
    expect(
      connectorSecurity(
        withProperties(httpSender, { pluginProperties: plugin('sender one trusted') }),
      ),
    ).toMatchObject({ encryption: 'on', trustedCut: false, clientCertificate: null });
    // The Web Service Sender: its service address decides; a WSDL address alone does not.
    const wsSender = destination('Web Service Sender', version);
    expect((wsSender.properties as Json).locationURI ?? null).toBeNull();
    expect(connectorSecurity(wsSender)).toEqual(said('not_known'));
    expect(
      connectorSecurity(withProperties(wsSender, { locationURI: 'https://ws.example.test/fake' })),
    ).toEqual(said('on'));
    expect(
      connectorSecurity(withProperties(wsSender, { locationURI: 'http://ws.example.test/fake' })),
    ).toEqual(said('not_known'));
    // The recorded Web Service Listener carries digest authentication only: plain.
    expect(
      connectorSecurity(
        source('com.mirth.connect.connectors.ws.WebServiceReceiverProperties', version),
      ),
    ).toEqual(said('off'));
  });

  it('file, database, channel and the other connectors', () => {
    const cases: [Json, ConnectorSecurity['encryption']][] = [
      // The recorded File Writer and File Reader use SFTP.
      [destination('File Writer', version), 'on'],
      [source('com.mirth.connect.connectors.file.FileReceiverProperties', version), 'on'],
      [withProperties(destination('File Writer', version), { scheme: 'FILE' }), 'not_applicable'],
      [
        withProperties(destination('File Writer', version), { scheme: 'FTP', secure: false }),
        'off',
      ],
      [withProperties(destination('File Writer', version), { scheme: 'FTP', secure: true }), 'on'],
      [withProperties(destination('File Writer', version), { scheme: 'SMB' }), 'not_known'],
      [withProperties(destination('File Writer', version), { scheme: 'S3' }), 'not_known'],
      // A database connection: its driver and URL decide, and they are never read.
      [destination('Database Writer', version), 'not_known'],
      [
        source('com.mirth.connect.connectors.jdbc.DatabaseReceiverProperties', version),
        'not_known',
      ],
      // Channel to channel, and a document on the engine's own disk: no network connection.
      [destination('Channel Writer', version), 'not_applicable'],
      [source('com.mirth.connect.connectors.vm.VmReceiverProperties', version), 'not_applicable'],
      [destination('Document Writer', version), 'not_applicable'],
      // The recorded SMTP Sender uses TLS, the recorded DICOM Sender a cipher.
      [destination('SMTP Sender', version), 'on'],
      [withProperties(destination('SMTP Sender', version), { encryption: 'none' }), 'off'],
      [withProperties(destination('SMTP Sender', version), { encryption: '${mode}' }), 'not_known'],
      [destination('DICOM Sender', version), 'on'],
      [withProperties(destination('DICOM Sender', version), { tls: 'notls' }), 'off'],
      [withProperties(destination('DICOM Sender', version), { tls: 'without' }), 'not_known'],
      // Code decides where these connect.
      [destination('JavaScript Writer', version), 'not_known'],
      [
        source('com.mirth.connect.connectors.js.JavaScriptReceiverProperties', version),
        'not_known',
      ],
      [destination('JMS Sender', version), 'not_known'],
      [source('com.mirth.connect.connectors.jms.JmsReceiverProperties', version), 'not_known'],
    ];
    for (const [connector, expected] of cases) {
      expect(connectorSecurity(connector), String(connector.transportName)).toEqual(said(expected));
    }
    // The certificate plugin has no block on these: one that is there is not known.
    expect(
      connectorSecurity(
        withProperties(destination('File Writer', version), {
          pluginProperties: plugin('listener'),
        }),
      ),
    ).toEqual(said('not_known'));
  });

  it('the inventory read carries the settings of every connector and nothing else of them', () => {
    const facts = channelFacts(asVersion(recorded, version));
    const connectors = facts?.connectors as { transport_name: string; security: Json }[];
    expect(connectors).toHaveLength(12);
    const byName = Object.fromEntries(
      connectors.map((connector) => [connector.transport_name, connector.security.encryption]),
    );
    expect(byName).toEqual({
      'HTTP Listener': 'off',
      'TCP Sender': 'off',
      'HTTP Sender': 'on',
      'Database Writer': 'not_known',
      'File Writer': 'on',
      'SMTP Sender': 'on',
      'Web Service Sender': 'not_known',
      'DICOM Sender': 'on',
      'Document Writer': 'not_applicable',
      'JMS Sender': 'not_known',
      'JavaScript Writer': 'not_known',
      'Channel Writer': 'not_applicable',
    });
    for (const connector of connectors) {
      expect(Object.keys(connector.security).sort()).toEqual([
        'client_certificate',
        'encryption',
        'own_certificate_alias',
        'trust_system',
        'trusted_aliases',
        'trusted_cut',
      ]);
    }
    // The recorded fixture's planted fake secrets reach no fact.
    expect(JSON.stringify(facts)).not.toMatch(/fake-pass-\d+/);
  });
});
