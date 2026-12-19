import fs from 'node:fs';
import { describe, expect, it } from 'vitest';
import { applyTlsAssignment, readConnectorTls } from '../src/tls-settings';
import type { TlsAssignment } from '../src/tls-settings';

// M16 task 1.2: the settings block as a real engine stores it (Mirth 4.5.2, TLS Manager 1.0.0).
// The fixture holds the plugin settings only; the channel around them is made up.

type Json = Record<string, unknown>;
interface Recorded {
  name: string;
  type: 'tcp_listener' | 'tcp_sender';
  stored: Json | null;
}

const { connectors } = JSON.parse(
  fs.readFileSync(new URL('./fixtures/novamap-1.0.0/tls-settings.json', import.meta.url), 'utf8'),
) as { connectors: Recorded[] };

const recorded = (name: string): Recorded => {
  const found = connectors.find((connector) => connector.name === name);
  if (found === undefined) throw new Error(`no recording named ${name}`);
  return found;
};

const CLASS = {
  tcp_listener: ['com.mirth.connect.connectors.tcp.TcpReceiverProperties', 'TCP Listener'],
  tcp_sender: ['com.mirth.connect.connectors.tcp.TcpDispatcherProperties', 'TCP Sender'],
} as const;

/** A made-up channel whose source connector holds the given plugin settings. */
const definition = (type: Recorded['type'], pluginProperties: Json | null): string =>
  JSON.stringify({
    channel: {
      '@version': '4.5.2',
      id: '11111111-2222-4333-8444-555555555555',
      sourceConnector: {
        '@version': '4.5.2',
        metaDataId: 0,
        transportName: CLASS[type][1],
        properties: { '@class': CLASS[type][0], '@version': '4.5.2', pluginProperties },
      },
      destinationConnectors: null,
    },
  });

const pluginsOf = (text: string): unknown =>
  (
    JSON.parse(text) as {
      channel: { sourceConnector: { properties: { pluginProperties: unknown } } };
    }
  ).channel.sourceConnector.properties.pluginProperties;

describe('the settings block as the engine stores it', () => {
  it.each([
    ['none', { configured: false, enabled: false, trustedCertificates: [] }],
    ['listener', { enabled: true, serverCertificate: 'fivo-test-m15-a', clientCertificate: null }],
    ['listener mixed case', { enabled: true, serverCertificate: 'FIVO-Test-M15-A' }],
    ['listener switched off', { enabled: false, serverCertificate: 'fivo-test-m15-b' }],
    ['sender none trusted', { clientCertificate: 'fivo-test-m15-a', trustedCertificates: [] }],
    [
      'sender one trusted',
      {
        trustedCertificates: ['fivo-test-m15-t1'],
        trustSystemCertificates: false,
        crlCheck: 'off',
        ocspCheck: 'off',
        hostnameCheck: false,
      },
    ],
    [
      'sender two trusted',
      { trustedCertificates: ['fivo-test-m15-t1', 'fivo-test-m15-t2'], hostnameCheck: true },
    ],
  ])('is read: %s', (name, expected) => {
    const { type, stored } = recorded(name);
    expect(readConnectorTls(definition(type, stored), 0).settings).toMatchObject(expected);
  });

  it.each<[string, Omit<TlsAssignment, 'metaDataId'>]>([
    ['listener', { serverCertificate: 'fivo-test-m15-a' }],
    ['sender none trusted', { clientCertificate: 'fivo-test-m15-a' }],
    [
      'sender one trusted',
      {
        trustedCertificates: ['fivo-test-m15-t1'],
        revocationChecksOff: true,
        hostnameCheckOff: true,
      },
    ],
    [
      'sender two trusted',
      {
        trustedCertificates: ['fivo-test-m15-t1', 'fivo-test-m15-t2'],
        revocationChecksOff: true,
      },
    ],
  ])('is written as the engine gives it back: %s', (name, assignment) => {
    const { type, stored } = recorded(name);
    const written = applyTlsAssignment(definition(type, null), { metaDataId: 0, ...assignment });
    expect(pluginsOf(written)).toEqual(stored);
  });
});
