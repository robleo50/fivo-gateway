import { describe, expect, it } from 'vitest';
import { assignedServerCertificate } from '../src/tls-settings';

// M29 C3c: the alias of a listener's assigned certificate, from one connector of a channel
// read. Made-up connectors in the JSON shape of Mirth 4.5.2.

const CLASS = 'org.openintegrationengine.tlsmanager.shared.properties.TLSConnectorProperties';
const block = (over: Record<string, unknown> = {}) => ({
  '@version': '1.0.0',
  isTlsManagerEnabled: true,
  trustSystemTruststore: true,
  crlMode: 'HARD_FAIL',
  ocspMode: 'HARD_FAIL',
  isHostnameVerificationEnabled: true,
  serverCertificateAlias: 'made-up-one',
  ...over,
});
const connector = (plugin: unknown, kind: 'Receiver' | 'Dispatcher' = 'Receiver', more = {}) => ({
  metaDataId: 0,
  transportName: kind === 'Receiver' ? 'TCP Listener' : 'TCP Sender',
  properties: {
    '@class': `com.mirth.connect.connectors.tcp.Tcp${kind}Properties`,
    pluginProperties: plugin,
    ...more,
  },
});

describe('assignedServerCertificate', () => {
  it('gives the alias of a listener, null when none is assigned, and nothing when it is not known', () => {
    // The positive control: a listener with the plugin on and an alias.
    expect(assignedServerCertificate(connector({ [CLASS]: block() }))).toBe('made-up-one');
    // None assigned: no plugin settings, the plugin's TLS off, or no alias.
    expect(assignedServerCertificate(connector(null))).toBeNull();
    expect(assignedServerCertificate(connector(''))).toBeNull();
    expect(
      assignedServerCertificate(connector({ [CLASS]: block({ isTlsManagerEnabled: false }) })),
    ).toBeNull();
    expect(
      assignedServerCertificate(connector({ [CLASS]: block({ serverCertificateAlias: '' }) })),
    ).toBeNull();
    // Not known: the client side, a connector the plugin does not support, a block this
    // version does not know, an alias that is too long, something that is no connector.
    expect(
      assignedServerCertificate(connector({ [CLASS]: block() }, 'Dispatcher')),
    ).toBeUndefined();
    expect(
      assignedServerCertificate(connector({ [CLASS]: block() }, 'Receiver', { serverMode: false })),
    ).toBeUndefined();
    expect(
      assignedServerCertificate({
        metaDataId: 0,
        transportName: 'File Reader',
        properties: { '@class': 'com.mirth.connect.connectors.file.FileReceiverProperties' },
      }),
    ).toBeUndefined();
    expect(
      assignedServerCertificate(connector({ [CLASS]: block({ madeUpField: true }) })),
    ).toBeUndefined();
    expect(
      assignedServerCertificate(
        connector({ [CLASS]: block({ serverCertificateAlias: 'a'.repeat(256) }) }),
      ),
    ).toBeUndefined();
    expect(assignedServerCertificate(null)).toBeUndefined();
    // A TCP sender in server mode is a listener too.
    expect(
      assignedServerCertificate(
        connector({ [CLASS]: block() }, 'Dispatcher', { serverMode: true }),
      ),
    ).toBe('made-up-one');
  });
});
