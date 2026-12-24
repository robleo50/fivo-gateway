import { describe, expect, it } from 'vitest';
import { EditError, applyChannelEdits } from '../src/edits';
import {
  applyTlsAssignment,
  onlyTlsChanged,
  planTlsAssignment,
  readConnectorTls,
  tlsAssignmentRule,
} from '../src/tls-settings';
import type { TlsAssignment } from '../src/tls-settings';

// M16 tasks 2.4 and 2.5: one connector's TLS settings of the certificate plugin, read from and
// written into a stored definition. Every name, alias, script and password here is made up.

const BLOCK = 'org.openintegrationengine.tlsmanager.shared.properties.TLSConnectorProperties';
const OTHER = 'com.mirth.connect.plugins.httpauth.NoneHttpAuthProperties';
const ID = '11111111-2222-4333-8444-555555555555';
const PASS_A = 'made-up-planted-source-pass-5510';
const PASS_B = 'made-up-planted-dest-pass-5511';
const SCRIPT = '// made-up planted script 5512';
const PEM = '-----BEGIN MADE UP MARKER-----';

type Json = Record<string, unknown>;

const block = (over: Json = {}): Json => ({
  '@version': '4.5.2',
  isTlsManagerEnabled: true,
  trustSystemTruststore: true,
  trustedServerCertificates: { '@class': 'empty-set' },
  crlMode: 'HARD_FAIL',
  ocspMode: 'HARD_FAIL',
  subjectDnValidationMode: 'NONE',
  isUseServerDefaultProtocols: true,
  usedProtocols: { '@class': 'linked-hash-set', string: ['TLSv1.3', 'TLSv1.2'] },
  isUseServerDefaultCiphers: true,
  usedCiphers: { '@class': 'empty-set' },
  clientAuthMode: 'NONE',
  isHostnameVerificationEnabled: true,
  ...over,
});

interface Shape {
  source?: Json;
  sourceTransport?: string;
  dest?: Json;
  destTransport?: string;
  wrapped?: boolean;
}

/** A made-up channel: an HTTP listener and an HTTP sender unless told otherwise. */
function channel(shape: Shape = {}): Json {
  const inner = {
    '@version': '4.5.2',
    id: ID,
    name: 'Made-up Clinic Alpha Inbound',
    revision: 3,
    deployScript: SCRIPT,
    description: PEM,
    sourceConnector: {
      '@version': '4.5.2',
      metaDataId: 0,
      name: 'Source',
      transportName: shape.sourceTransport ?? 'HTTP Listener',
      properties: {
        '@class': 'com.mirth.connect.connectors.http.HttpReceiverProperties',
        '@version': '4.5.2',
        pluginProperties: null,
        password: PASS_A,
        ...shape.source,
      },
      filter: { elements: [] },
    },
    destinationConnectors: {
      connector: [
        {
          '@version': '4.5.2',
          metaDataId: 1,
          name: 'Dest',
          transportName: shape.destTransport ?? 'HTTP Sender',
          properties: {
            '@class': 'com.mirth.connect.connectors.http.HttpDispatcherProperties',
            '@version': '4.5.2',
            pluginProperties: null,
            host: 'https://partner.example.invalid/in',
            password: PASS_B,
            ...shape.dest,
          },
        },
        {
          '@version': '4.5.2',
          metaDataId: 2,
          name: 'File',
          transportName: 'File Writer',
          properties: {
            '@class': 'com.mirth.connect.connectors.file.FileDispatcherProperties',
            pluginProperties: null,
          },
        },
      ],
    },
  };
  return shape.wrapped === false ? inner : { channel: inner };
}
const text = (shape: Shape = {}) => JSON.stringify(channel(shape));

/** A block the serializer would never write: one required field is missing. */
function without(field: string): Json {
  const made = block();
  delete made[field];
  return made;
}

function thrown(run: () => unknown): string {
  try {
    run();
  } catch (error) {
    return error instanceof EditError ? error.code : 'other';
  }
  return 'none';
}

const inner = (definition: Json): Json => (definition.channel ?? definition) as Json;
function propertiesOf(definition: Json, metaDataId: number): Json {
  const c = inner(definition);
  const connector =
    metaDataId === 0
      ? (c.sourceConnector as Json)
      : ((c.destinationConnectors as { connector: Json[] }).connector.find(
          (d) => d.metaDataId === metaDataId,
        ) as Json);
  return connector.properties as Json;
}
const blockOf = (definition: Json, metaDataId: number): Json | undefined =>
  (propertiesOf(definition, metaDataId).pluginProperties as Json | null | undefined)?.[BLOCK] as
    Json | undefined;

/**
 * The two parsed definitions without the plugin's block: they must be equal. `emptyAs` is
 * what the connector's plugin settings were when they held nothing (null, '', or absent).
 */
function withoutBlock(definition: Json, metaDataId: number, emptyAs: unknown): Json {
  const copy = structuredClone(definition);
  const properties = propertiesOf(copy, metaDataId);
  const plugins = properties.pluginProperties as Json | null | undefined;
  if (plugins !== null && typeof plugins === 'object') {
    delete plugins[BLOCK];
    if (Object.keys(plugins).length === 0) {
      if (emptyAs === undefined) delete properties.pluginProperties;
      else properties.pluginProperties = emptyAs;
    }
  }
  return copy;
}

const SERVER: TlsAssignment = { metaDataId: 0, serverCertificate: 'made-up-server' };
const CLIENT: TlsAssignment = {
  metaDataId: 1,
  clientCertificate: 'made-up-client',
  trustedCertificates: ['made-up-partner'],
  revocationChecksOff: true,
  hostnameCheckOff: true,
};

describe('applyTlsAssignment: only the named settings change (2.4)', () => {
  const empties: [string, Shape, unknown][] = [
    ['null plugin settings', {}, null],
    ['empty text', { source: { pluginProperties: '' }, dest: { pluginProperties: '' } }, ''],
  ];
  for (const [label, shape, emptyAs] of empties) {
    for (const assignment of [SERVER, CLIENT]) {
      it(`without a block, ${label}, connector ${assignment.metaDataId}`, () => {
        const before = channel(shape);
        const made = JSON.parse(applyTlsAssignment(JSON.stringify(before), assignment)) as Json;
        expect(blockOf(made, assignment.metaDataId)).toBeDefined();
        expect(withoutBlock(made, assignment.metaDataId, emptyAs)).toEqual(before);
      });
    }
  }

  it('without a block and without the plugin settings field at all', () => {
    const before = channel();
    delete propertiesOf(before, 0).pluginProperties;
    const made = JSON.parse(applyTlsAssignment(JSON.stringify(before), SERVER)) as Json;
    expect(withoutBlock(made, 0, undefined)).toEqual(before);
  });

  it('a new block is the plugin’s defaults plus the named fields and the enabled flag', () => {
    const server = JSON.parse(applyTlsAssignment(text(), SERVER)) as Json;
    expect(blockOf(server, 0)).toEqual({
      '@version': '4.5.2',
      isTlsManagerEnabled: true,
      trustSystemTruststore: true,
      trustedServerCertificates: { '@class': 'linked-hash-set' },
      crlMode: 'HARD_FAIL',
      ocspMode: 'HARD_FAIL',
      subjectDnValidationMode: 'NONE',
      isUseServerDefaultProtocols: true,
      usedProtocols: { '@class': 'linked-hash-set' },
      isUseServerDefaultCiphers: true,
      usedCiphers: { '@class': 'linked-hash-set' },
      clientAuthMode: 'NONE',
      isHostnameVerificationEnabled: true,
      serverCertificateAlias: 'made-up-server',
    });
    // The caller named what to trust: a new block does not trust the system truststore.
    const client = JSON.parse(applyTlsAssignment(text(), CLIENT)) as Json;
    expect(blockOf(client, 1)).toMatchObject({
      isTlsManagerEnabled: true,
      trustSystemTruststore: false,
      trustedServerCertificates: { '@class': 'linked-hash-set', string: 'made-up-partner' },
      crlMode: 'DISABLED',
      ocspMode: 'DISABLED',
      isHostnameVerificationEnabled: false,
      clientCertificateAlias: 'made-up-client',
    });
    // Unless it says so.
    const both = JSON.parse(
      applyTlsAssignment(text(), {
        metaDataId: 1,
        trustedCertificates: ['made-up-ca'],
        trustSystemCertificates: true,
      }),
    ) as Json;
    expect(blockOf(both, 1)?.trustSystemTruststore).toBe(true);
    // A client certificate alone leaves the defaults.
    const alone = JSON.parse(
      applyTlsAssignment(text(), { metaDataId: 1, clientCertificate: 'made-up-client' }),
    ) as Json;
    expect(blockOf(alone, 1)).toMatchObject({ trustSystemTruststore: true, crlMode: 'HARD_FAIL' });
  });

  it('with a block: every other field of the block and of the definition is equal', () => {
    for (const metaDataId of [0, 1]) {
      const existing = block({
        isTlsManagerEnabled: false,
        subjectDnValidationMode: 'PARTIAL',
        subjectDnValidationFilter: 'CN=made-up',
        clientAuthMode: 'REQUESTED',
        ocspMode: 'SOFT_FAIL',
        trustedServerCertificates: { '@class': 'linked-hash-set', string: ['old-a', 'old-b'] },
      });
      const plugins = { [OTHER]: { '@version': '4.5.2', authType: 'NONE' }, [BLOCK]: existing };
      const shape: Shape =
        metaDataId === 0
          ? { source: { pluginProperties: plugins } }
          : { dest: { pluginProperties: plugins } };
      const before = channel(shape);
      const assignment: TlsAssignment =
        metaDataId === 0
          ? SERVER
          : { metaDataId: 1, clientCertificate: 'made-up-client', trustedCertificates: ['new-a'] };
      const made = JSON.parse(applyTlsAssignment(JSON.stringify(before), assignment)) as Json;
      // The rest of the definition, the other plugin's entry included.
      expect(withoutBlock(made, metaDataId, null)).toEqual(withoutBlock(before, metaDataId, null));
      expect((propertiesOf(made, metaDataId).pluginProperties as Json)[OTHER]).toEqual(
        plugins[OTHER],
      );
      // The block: only the named fields and the enabled flag differ.
      const written = blockOf(made, metaDataId) as Json;
      const named =
        metaDataId === 0
          ? ['isTlsManagerEnabled', 'serverCertificateAlias']
          : ['isTlsManagerEnabled', 'clientCertificateAlias', 'trustedServerCertificates'];
      for (const key of new Set([...Object.keys(existing), ...Object.keys(written)])) {
        if (named.includes(key)) continue;
        expect(written[key], key).toEqual(existing[key]);
      }
      expect(written.isTlsManagerEnabled).toBe(true);
      if (metaDataId === 1) {
        expect(written.trustedServerCertificates).toEqual({
          '@class': 'linked-hash-set',
          string: 'new-a',
        });
        // Not named: the system truststore and the checks stay as a person set them.
        expect(written.trustSystemTruststore).toBe(true);
        expect(written.ocspMode).toBe('SOFT_FAIL');
      }
    }
  });

  it('an unwrapped definition, text booleans and planted secrets are carried over', () => {
    const shape: Shape = {
      wrapped: false,
      dest: {
        pluginProperties: {
          [BLOCK]: block({ isTlsManagerEnabled: 'false', isHostnameVerificationEnabled: 'true' }),
        },
      },
    };
    const before = channel(shape);
    const out = applyTlsAssignment(JSON.stringify(before), {
      metaDataId: 1,
      trustedCertificates: ['made-up-partner'],
      trustSystemCertificates: false,
      revocationChecksOff: true,
      hostnameCheckOff: true,
    });
    const made = JSON.parse(out) as Json;
    // A boolean keeps the kind it was stored as.
    expect(blockOf(made, 1)).toMatchObject({
      isTlsManagerEnabled: 'true',
      isHostnameVerificationEnabled: 'false',
      trustSystemTruststore: false,
    });
    expect(withoutBlock(made, 1, null)).toEqual(withoutBlock(before, 1, null));
    for (const planted of [PASS_A, PASS_B, SCRIPT, PEM]) expect(out).toContain(planted);
  });

  it('a code edit and a TLS assignment do not touch each other', () => {
    const edited = applyChannelEdits(text(), [{ script: 'deploy', code: '// new deploy' }]);
    const both = JSON.parse(applyTlsAssignment(edited, SERVER)) as Json;
    expect(inner(both).deployScript).toBe('// new deploy');
    expect(withoutBlock(both, 0, null)).toEqual(JSON.parse(edited));
  });
});

describe('readConnectorTls and planTlsAssignment (2.5)', () => {
  it('reads no block as the plugin’s defaults, off', () => {
    const read = readConnectorTls(text(), 0);
    expect(read).toMatchObject({ metaDataId: 0, type: 'http_listener', side: 'server' });
    expect(read.address).toBeNull();
    expect(read.settings).toEqual({
      configured: false,
      enabled: false,
      serverCertificate: null,
      clientCertificate: null,
      trustedCertificates: [],
      trustSystemCertificates: true,
      crlCheck: 'hard_fail',
      ocspCheck: 'hard_fail',
      hostnameCheck: true,
    });
    expect(read.digest).toMatch(/^[0-9a-f]{64}$/);
  });

  it('one and several trusted certificates, read and written', () => {
    const sets: [unknown, string[]][] = [
      [{ '@class': 'linked-hash-set', string: 'only-one' }, ['only-one']],
      [{ '@class': 'linked-hash-set', string: ['one', 'two', 'three'] }, ['one', 'two', 'three']],
      [{ string: ['no-class-a', 'no-class-b'] }, ['no-class-a', 'no-class-b']],
      [{ '@class': 'empty-set' }, []],
      [{ '@class': 'linked-hash-set' }, []],
      [null, []],
      ['', []],
    ];
    for (const [stored, members] of sets) {
      const definition = text({
        dest: { pluginProperties: { [BLOCK]: block({ trustedServerCertificates: stored }) } },
      });
      expect(readConnectorTls(definition, 1).settings.trustedCertificates).toEqual(members);
    }
    // Written: one member as a plain string, several as an array, in the order given.
    for (const aliases of [['solo'], ['b', 'a', 'c']]) {
      const assignment = { metaDataId: 1, trustedCertificates: aliases };
      const made = JSON.parse(applyTlsAssignment(text(), assignment)) as Json;
      expect(blockOf(made, 1)?.trustedServerCertificates).toEqual({
        '@class': 'linked-hash-set',
        string: aliases.length === 1 ? aliases[0] : aliases,
      });
      expect(readConnectorTls(JSON.stringify(made), 1).settings.trustedCertificates).toEqual(
        aliases,
      );
    }
    // A set stored without a class is written without one; an empty-set becomes a real set.
    const plain = JSON.parse(
      applyTlsAssignment(
        text({
          dest: {
            pluginProperties: { [BLOCK]: block({ trustedServerCertificates: { string: 'x' } }) },
          },
        }),
        { metaDataId: 1, trustedCertificates: ['y', 'z'] },
      ),
    ) as Json;
    expect(blockOf(plain, 1)?.trustedServerCertificates).toEqual({ string: ['y', 'z'] });
  });

  it('the plan is what the write then reads back, and says when nothing changes', () => {
    const cases: [Shape, TlsAssignment][] = [
      [{}, SERVER],
      [{}, CLIENT],
      [{ dest: { pluginProperties: { [BLOCK]: block() } } }, CLIENT],
    ];
    for (const [shape, assignment] of cases) {
      const plan = planTlsAssignment(text(shape), assignment);
      expect(plan.changes).toBe(true);
      expect(plan.current).toEqual(readConnectorTls(text(shape), assignment.metaDataId));
      const written = applyTlsAssignment(text(shape), assignment);
      expect(readConnectorTls(written, assignment.metaDataId).settings).toEqual(plan.after);
      // The same assignment again changes nothing.
      expect(planTlsAssignment(written, assignment).changes).toBe(false);
      expect(JSON.parse(applyTlsAssignment(written, assignment))).toEqual(JSON.parse(written));
    }
    // The digest follows the block: another setting, another digest.
    const one = readConnectorTls(text({ dest: { pluginProperties: { [BLOCK]: block() } } }), 1);
    const two = readConnectorTls(
      text({ dest: { pluginProperties: { [BLOCK]: block({ ocspMode: 'DISABLED' }) } } }),
      1,
    );
    expect(one.digest).not.toBe(two.digest);
    expect(one.digest).not.toBe(readConnectorTls(text(), 1).digest);
  });

  it('refuses an unknown field, a wrong kind and a missing required field', () => {
    const odd: Json[] = [
      block({ someNewerField: true }),
      block({ isTlsManagerEnabled: 'yes' }),
      block({ isTlsManagerEnabled: 1 }),
      block({ crlMode: 'STRICT' }),
      block({ ocspMode: null }),
      block({ clientAuthMode: 7 }),
      block({ serverCertificateAlias: { value: 'x' } }),
      block({ '@version': 4 }),
      block({ trustedServerCertificates: ['a'] }),
      block({ trustedServerCertificates: 'a' }),
      block({ trustedServerCertificates: { '@class': 'tree-set', string: 'a' } }),
      block({ trustedServerCertificates: { '@class': 'empty-set', string: 'a' } }),
      block({ trustedServerCertificates: { '@class': 'linked-hash-set', string: [1, 2] } }),
      block({ trustedServerCertificates: { '@class': 'linked-hash-set', entry: 'a' } }),
      block({ usedCiphers: { '@class': 'linked-hash-set', string: [''] } }),
      without('crlMode'),
      without('isHostnameVerificationEnabled'),
    ];
    for (const stored of odd) {
      const definition = text({ dest: { pluginProperties: { [BLOCK]: stored } } });
      const label = JSON.stringify(stored).slice(0, 200);
      expect(
        thrown(() => readConnectorTls(definition, 1)),
        label,
      ).toBe('tls_settings_unknown');
      expect(
        thrown(() => applyTlsAssignment(definition, CLIENT)),
        label,
      ).toBe('tls_settings_unknown');
      expect(
        thrown(() => planTlsAssignment(definition, CLIENT)),
        label,
      ).toBe('tls_settings_unknown');
    }
    // The plugin settings themselves, or the block, in a form that is not known.
    for (const plugins of [[], 'text', 7, { [BLOCK]: [block()] }, { [BLOCK]: null }]) {
      expect(
        thrown(() => readConnectorTls(text({ dest: { pluginProperties: plugins } }), 1)),
        JSON.stringify(plugins).slice(0, 80),
      ).toBe('tls_settings_unknown');
    }
    // No version anywhere to write a new block with.
    const bare = {
      sourceConnector: { transportName: 'HTTP Listener', properties: { pluginProperties: null } },
    };
    expect(thrown(() => applyTlsAssignment(JSON.stringify(bare), SERVER))).toBe(
      'tls_settings_unknown',
    );
    expect(readConnectorTls(JSON.stringify(bare), 0).side).toBe('server');
  });

  it('refuses an unsupported connector, a missing one and a definition that is not one', () => {
    expect(thrown(() => readConnectorTls(text(), 2))).toBe('connector_not_supported');
    expect(thrown(() => applyTlsAssignment(text(), { ...CLIENT, metaDataId: 2 }))).toBe(
      'connector_not_supported',
    );
    expect(thrown(() => readConnectorTls(text(), 9))).toBe('connector_not_found');
    expect(thrown(() => readConnectorTls('not json', 0))).toBe('bad_definition');
    expect(thrown(() => readConnectorTls('[]', 0))).toBe('bad_definition');
    // The class and the name disagree, or one of them is not a connector of the plugin.
    expect(thrown(() => readConnectorTls(text({ destTransport: 'HTTP Listener' }), 1))).toBe(
      'connector_not_supported',
    );
    expect(thrown(() => readConnectorTls(text({ destTransport: 'SMTP Sender' }), 1))).toBe(
      'connector_not_supported',
    );
    expect(thrown(() => readConnectorTls(text({ dest: { '@class': 'made.up.Other' } }), 1))).toBe(
      'connector_not_supported',
    );
  });

  it('the side: the type, and for TCP the connector’s own mode', () => {
    const tcp = (kind: 'Receiver' | 'Dispatcher', mode?: unknown): Json => ({
      '@class': `com.mirth.connect.connectors.tcp.Tcp${kind}Properties`,
      ...(mode === undefined ? {} : { serverMode: mode }),
    });
    const sides: [Shape, number, string, string][] = [
      [{}, 0, 'http_listener', 'server'],
      [{}, 1, 'http_sender', 'client'],
      [{ source: tcp('Receiver'), sourceTransport: 'TCP Listener' }, 0, 'tcp_listener', 'server'],
      [
        { source: tcp('Receiver', false), sourceTransport: 'TCP Listener' },
        0,
        'tcp_listener',
        'client',
      ],
      [
        { source: tcp('Receiver', 'true'), sourceTransport: 'TCP Listener' },
        0,
        'tcp_listener',
        'server',
      ],
      [{ dest: tcp('Dispatcher'), destTransport: 'TCP Sender' }, 1, 'tcp_sender', 'client'],
      [{ dest: tcp('Dispatcher', true), destTransport: 'TCP Sender' }, 1, 'tcp_sender', 'server'],
      [
        {
          source: { '@class': 'com.mirth.connect.connectors.ws.WebServiceReceiverProperties' },
          sourceTransport: 'Web Service Listener',
        },
        0,
        'web_service_listener',
        'server',
      ],
      [
        {
          dest: { '@class': 'com.mirth.connect.connectors.ws.WebServiceDispatcherProperties' },
          destTransport: 'Web Service Sender',
        },
        1,
        'web_service_sender',
        'client',
      ],
    ];
    for (const [shape, id, type, side] of sides) {
      expect(readConnectorTls(text(shape), id), `${type} ${side}`).toMatchObject({ type, side });
    }
    expect(
      thrown(() =>
        readConnectorTls(
          text({ source: tcp('Receiver', 'maybe'), sourceTransport: 'TCP Listener' }),
          0,
        ),
      ),
    ).toBe('connector_not_supported');
    // A server certificate for a client, client fields for a server: wrong side.
    expect(
      thrown(() => applyTlsAssignment(text(), { metaDataId: 1, serverCertificate: 'x' })),
    ).toBe('wrong_side');
    for (const field of [
      { clientCertificate: 'x' },
      { trustedCertificates: ['x'] },
      { trustSystemCertificates: false },
      { revocationChecksOff: true as const },
      { hostnameCheckOff: true as const },
    ]) {
      expect(
        thrown(() => planTlsAssignment(text(), { metaDataId: 0, ...field })),
        JSON.stringify(field),
      ).toBe('wrong_side');
    }
    // A TCP listener in client mode takes a trusted certificate.
    const client = text({ source: tcp('Receiver', false), sourceTransport: 'TCP Listener' });
    expect(
      planTlsAssignment(client, { metaDataId: 0, trustedCertificates: ['made-up-partner'] }).after
        .trustedCertificates,
    ).toEqual(['made-up-partner']);
  });

  it('a sender’s address: plainly http, plainly https, or not readable', () => {
    const addresses: [Json, string, unknown][] = [
      [{ host: 'http://partner.example.invalid/in' }, 'HTTP Sender', 'http'],
      [{ host: ' HTTP://partner.example.invalid' }, 'HTTP Sender', 'http'],
      [{ host: 'http://${made_up_host}/in' }, 'HTTP Sender', 'http'],
      [{ host: 'https://partner.example.invalid/in' }, 'HTTP Sender', 'https'],
      [{ host: '${made_up_url}' }, 'HTTP Sender', 'unreadable'],
      [{ host: '' }, 'HTTP Sender', 'unreadable'],
    ];
    for (const [dest, destTransport, address] of addresses) {
      expect(readConnectorTls(text({ dest, destTransport }), 1).address, String(dest.host)).toBe(
        address,
      );
    }
    const ws = (wsdlUrl: string, locationURI: string): Shape => ({
      dest: {
        '@class': 'com.mirth.connect.connectors.ws.WebServiceDispatcherProperties',
        wsdlUrl,
        locationURI,
      },
      destTransport: 'Web Service Sender',
    });
    expect(readConnectorTls(text(ws('https://a.invalid?wsdl', '')), 1).address).toBe('https');
    expect(
      readConnectorTls(text(ws('https://a.invalid?wsdl', 'http://a.invalid/s')), 1).address,
    ).toBe('http');
    expect(readConnectorTls(text(ws('${made_up}', '${made_up}')), 1).address).toBe('unreadable');
    // A TCP sender has no URL.
    expect(
      readConnectorTls(
        text({
          dest: { '@class': 'com.mirth.connect.connectors.tcp.TcpDispatcherProperties' },
          destTransport: 'TCP Sender',
        }),
        1,
      ).address,
    ).toBeNull();
  });

  it('no error and no read carries any other part of the definition', () => {
    const definition = text({ dest: { pluginProperties: { [BLOCK]: block({ odd: PASS_B }) } } });
    for (const run of [
      () => readConnectorTls(definition, 1),
      () => applyTlsAssignment(definition, CLIENT),
      () => readConnectorTls(text(), 2),
    ]) {
      try {
        run();
        expect.unreachable();
      } catch (error) {
        for (const planted of [PASS_A, PASS_B, SCRIPT, PEM]) {
          expect(String(error)).not.toContain(planted);
          expect(JSON.stringify(error)).not.toContain(planted);
        }
      }
    }
    const read = JSON.stringify(readConnectorTls(text(), 1));
    for (const planted of [PASS_A, PASS_B, SCRIPT, PEM]) expect(read).not.toContain(planted);
  });
});

describe('planTlsAssignment: earlier settings that are switched off (3.9)', () => {
  const off = (over: Json = {}): Json => ({
    pluginProperties: { [BLOCK]: block({ isTlsManagerEnabled: false, ...over }) },
  });
  const on = (over: Json = {}): Json => ({ pluginProperties: { [BLOCK]: block(over) } });
  const one = (alias: string): Json => ({ '@class': 'linked-hash-set', string: alias });
  const ONLY_CLIENT: TlsAssignment = { metaDataId: 1, clientCertificate: 'made-up-client' };
  const ONLY_TRUST: TlsAssignment = { metaDataId: 1, trustedCertificates: ['made-up-partner'] };
  const LISTENER: TlsAssignment = { metaDataId: 0, serverCertificate: 'made-up-server' };
  const sender = (properties: Json, assignment: TlsAssignment = ONLY_CLIENT): string[] =>
    planTlsAssignment(text({ dest: properties }), assignment).dormant;
  const listener = (properties: Json): string[] =>
    planTlsAssignment(text({ source: properties }), LISTENER).dormant;

  // Each condition on its own: the block's value, the fixed word, and a call that names it.
  const CLIENT_SIDE: [string, Json, TlsAssignment, string, TlsAssignment | null][] = [
    [
      'a client certificate the call does not name',
      { clientCertificateAlias: 'made-up-old-client' },
      ONLY_TRUST,
      'client_certificate',
      { ...ONLY_TRUST, clientCertificate: 'made-up-client' },
    ],
    [
      'a trusted list the call does not name',
      { trustedServerCertificates: one('made-up-old-partner') },
      ONLY_CLIENT,
      'trusted_certificates',
      { ...ONLY_CLIENT, trustedCertificates: ['made-up-partner'] },
    ],
    [
      'CRL at soft fail',
      { crlMode: 'SOFT_FAIL' },
      ONLY_CLIENT,
      'revocation_checks',
      { ...ONLY_CLIENT, revocationChecksOff: true },
    ],
    [
      'OCSP off',
      { ocspMode: 'DISABLED' },
      ONLY_CLIENT,
      'revocation_checks',
      { ...ONLY_CLIENT, revocationChecksOff: true },
    ],
    [
      'the hostname check off',
      { isHostnameVerificationEnabled: false },
      ONLY_CLIENT,
      'hostname_check',
      { ...ONLY_CLIENT, hostnameCheckOff: true },
    ],
    [
      'the hostname check off, as text',
      { isTlsManagerEnabled: 'false', isHostnameVerificationEnabled: 'false' },
      ONLY_CLIENT,
      'hostname_check',
      { ...ONLY_CLIENT, hostnameCheckOff: true },
    ],
    [
      'nothing trusted at all',
      { trustSystemTruststore: false },
      ONLY_CLIENT,
      'nothing_trusted',
      { ...ONLY_CLIENT, trustedCertificates: ['made-up-partner'] },
    ],
  ];
  const BOTH_SIDES: [string, Json, string][] = [
    ['a subject check', { subjectDnValidationMode: 'EXACT' }, 'subject_check'],
    ['own protocols', { isUseServerDefaultProtocols: false }, 'own_protocols'],
    ['own ciphers', { isUseServerDefaultCiphers: false }, 'own_ciphers'],
  ];

  for (const [label, over, assignment, word, naming] of CLIENT_SIDE) {
    it(`a sender, ${label}: ${word}`, () => {
      expect(sender(off(over), assignment)).toEqual([word]);
      // The call names it: nothing dormant is left.
      if (naming !== null) expect(sender(off(over), naming)).toEqual([]);
      // The same values in a block that is on: it behaves as it is.
      const same = { ...over };
      delete same.isTlsManagerEnabled;
      expect(sender(on(same), assignment)).toEqual([]);
      // On a server side the client fields have no effect.
      expect(listener(off(over))).toEqual([]);
    });
  }
  for (const [label, over, word] of BOTH_SIDES) {
    it(`a sender and a listener, ${label}: ${word}`, () => {
      expect(sender(off(over))).toEqual([word]);
      expect(listener(off(over))).toEqual([word]);
      expect(sender(on(over))).toEqual([]);
      expect(listener(on(over))).toEqual([]);
    });
  }
  it('a listener that asks for or requires client certificates: client_authentication', () => {
    for (const mode of ['REQUESTED', 'REQUIRED']) {
      expect(listener(off({ clientAuthMode: mode }))).toEqual(['client_authentication']);
      expect(listener(on({ clientAuthMode: mode }))).toEqual([]);
      // A field of the other side is ignored on a client.
      expect(sender(off({ clientAuthMode: mode }))).toEqual([]);
    }
    expect(sender(off({ serverCertificateAlias: 'made-up-old-server' }))).toEqual([]);
  });
  it('a block that is off and holds only the plugin’s defaults passes on both sides', () => {
    // The protocol and cipher lists do not matter while the engine's defaults are used.
    for (const over of [
      {},
      { usedCiphers: one('MADE_UP_CIPHER') },
      { isTlsManagerEnabled: 'false' },
    ]) {
      for (const plan of [
        planTlsAssignment(text({ dest: off(over) }), ONLY_CLIENT),
        planTlsAssignment(text({ dest: off(over) }), ONLY_TRUST),
        planTlsAssignment(text({ source: off(over) }), LISTENER),
      ]) {
        expect(plan.dormant).toEqual([]);
        expect(plan.changes).toBe(true);
        expect(plan.after.enabled).toBe(true);
      }
    }
    // A connector without a block has nothing earlier in it.
    expect(sender({})).toEqual([]);
    expect(listener({})).toEqual([]);
  });
  it('several at once are all told, as fixed words and never a value', () => {
    const found = sender(
      off({
        clientCertificateAlias: 'made-up-old-client',
        trustSystemTruststore: false,
        trustedServerCertificates: one('made-up-old-partner'),
        crlMode: 'DISABLED',
        ocspMode: 'DISABLED',
        isHostnameVerificationEnabled: false,
        subjectDnValidationMode: 'PARTIAL',
        subjectDnValidationFilter: 'CN=made-up',
      }),
      { metaDataId: 1, trustSystemCertificates: true },
    );
    expect(found).toEqual([
      'client_certificate',
      'trusted_certificates',
      'revocation_checks',
      'hostname_check',
      'subject_check',
    ]);
    expect(JSON.stringify(found)).not.toContain('made-up');
    // Naming every one of the client's settings leaves the subject check, which no call names.
    expect(
      sender(off({ subjectDnValidationMode: 'PARTIAL', crlMode: 'DISABLED' }), {
        metaDataId: 1,
        clientCertificate: 'made-up-client',
        trustedCertificates: ['made-up-partner'],
        revocationChecksOff: true,
        hostnameCheckOff: true,
      }),
    ).toEqual(['subject_check']);
  });
});

describe('tlsAssignmentRule and onlyTlsChanged (M29 C3b: one code for the hub and the gateway)', () => {
  const trust = (named: boolean[], selfSigned: string[] = []) => ({
    namedSelfSigned: named,
    trustedSelfSigned: (alias: string) => selfSigned.includes(alias),
  });
  const rule = (shape: Shape, assignment: TlsAssignment, facts = trust([])) =>
    tlsAssignmentRule(planTlsAssignment(text(shape), assignment), assignment, facts);

  it('the rules in their order: address, checks, self-signed at hard fail, dormant, no change', () => {
    const server: TlsAssignment = { metaDataId: 0, serverCertificate: 'made-up-a' };
    expect(rule({}, server)).toBeUndefined();
    expect(
      rule(
        {
          source: { pluginProperties: { [BLOCK]: block({ serverCertificateAlias: 'made-up-a' }) } },
        },
        server,
      ),
    ).toBe('nothing_to_change');
    const trusted: TlsAssignment = { metaDataId: 1, trustedCertificates: ['made-up-p'] };
    expect(
      rule({ dest: { host: 'http://partner.example.invalid/in' } }, trusted, trust([false])),
    ).toBe('address_not_https');
    // A CA-signed partner certificate at hard fail is taken; a self-signed one is not.
    expect(rule({}, trusted, trust([false]))).toBeUndefined();
    expect(rule({}, trusted, trust([true]))).toBe('self_signed_needs_checks_off');
    const off: TlsAssignment = { ...trusted, revocationChecksOff: true, hostnameCheckOff: true };
    expect(rule({}, off, trust([true]))).toBeUndefined();
    expect(rule({}, off, trust([false]))).toBe('checks_needed');
    expect(rule({}, { ...off, trustSystemCertificates: true }, trust([true]))).toBe(
      'checks_needed',
    );
    // Checks asked off without naming what is trusted: the trusted store decides.
    const held = {
      dest: {
        pluginProperties: {
          [BLOCK]: block({
            trustSystemTruststore: false,
            trustedServerCertificates: { '@class': 'linked-hash-set', string: 'made-up-p' },
          }),
        },
      },
    };
    const only: TlsAssignment = { metaDataId: 1, hostnameCheckOff: true };
    expect(rule(held, only, trust([], ['made-up-p']))).toBeUndefined();
    expect(rule(held, only, trust([], []))).toBe('checks_needed');
    const dormant = {
      source: {
        pluginProperties: {
          [BLOCK]: block({ isTlsManagerEnabled: false, clientAuthMode: 'REQUIRED' }),
        },
      },
    };
    expect(rule(dormant, server)).toBe('dormant_settings');
  });

  it('proves that an assignment changed nothing but the connector’s block', () => {
    const before = text();
    const after = applyTlsAssignment(before, { metaDataId: 0, serverCertificate: 'made-up-a' });
    expect(onlyTlsChanged(before, after, 0)).toBe(true);
    expect(onlyTlsChanged(before, before, 0)).toBe(true);
    // The block of another connector, a script, a password, another plugin's entry: not this.
    expect(onlyTlsChanged(before, after, 1)).toBe(false);
    for (const [from, to] of [
      [SCRIPT, '// made-up other script'],
      [PASS_B, 'made-up-other-pass'],
      ['"name":"Dest"', '"name":"Dest 2"'],
    ] as const) {
      expect(onlyTlsChanged(before, after.replace(from, to), 0)).toBe(false);
    }
    expect(onlyTlsChanged(before, 'not json', 0)).toBe(false);
    expect(onlyTlsChanged(before, after, 9)).toBe(false);
  });
});
