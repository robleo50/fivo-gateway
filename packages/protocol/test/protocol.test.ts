import { generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  CanonicalJsonError,
  DISCOVERY_FAILURE_CODES,
  ENGINE_FAMILIES,
  GATEWAY_TOOLS,
  MESSAGE_TYPES,
  ProtocolError,
  REFUSAL_REASONS,
  RegisterEngineRequestSchema,
  SealError,
  TOOLS,
  canonicalJson,
  commandBodySchema,
  configBodySchema,
  discoverEngineArgsSchema,
  discoverEngineResultSchema,
  discoveryPort,
  fromBase64Url,
  gatewayUpdateArgsSchema,
  hostFactsSchema,
  isDiscoveryPort,
  isGatewayToolName,
  isNewerGatewayVersion,
  makeEnvelope,
  open,
  openCredentials,
  parseEnvelope,
  payloadSchemas,
  seal,
  sealCredentials,
  toBase64Url,
} from '../src/index';
import {
  exportSigningPublicKey,
  generateSigningKeyPair,
  importSigningPublicKey,
  openSigned,
  signBody,
  verifyBody,
} from '../src/signing';

describe('canonical JSON (RFC 8785)', () => {
  it('sorts keys by UTF-16 code unit, as in RFC 8785 section 3.2.3', () => {
    const code = (...units: number[]): string => String.fromCharCode(...units);
    // In RFC order: CR, "1", U+0080, o-diaeresis, euro, grinning face (surrogates), U+FB33.
    const order = [[13], [0x31], [0x80], [0xf6], [0x20ac], [0xd83d, 0xde00], [0xfb33]].map((u) =>
      code(...u),
    );
    const input = Object.fromEntries([...order].reverse().map((key, index) => [key, index]));
    const text = canonicalJson(input);
    const positions = order.map((key) => text.indexOf(JSON.stringify(key) + ':'));
    expect(positions.every((at) => at >= 0)).toBe(true);
    expect(positions).toEqual([...positions].sort((x, y) => x - y));
  });

  it('writes numbers and literals as in the RFC 8785 section 3.2.2 example', () => {
    const input = {
      numbers: [333333333.3333333, 1e30, 4.5, 2e-3, 0.000000000000000000000000001],
      literals: [null, true, false],
    };
    expect(canonicalJson(input)).toBe(
      '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27]}',
    );
    expect(canonicalJson('€$\u000f\nA\'B"\\/')).toBe('"€$\\u000f\\nA\'B\\"\\\\/"');
  });

  it('gives the same text whatever the key order, with no white space', () => {
    const a = canonicalJson({ b: [1, { d: 1, c: 2 }], a: 'x' });
    expect(a).toBe(canonicalJson({ a: 'x', b: [1, { c: 2, d: 1 }] }));
    expect(a).toBe('{"a":"x","b":[1,{"c":2,"d":1}]}');
    expect(canonicalJson(-0)).toBe('0');
  });

  it('refuses what JSON cannot carry instead of dropping it', () => {
    const bad = [{ a: undefined }, [NaN], { a: Infinity }, 1n, new Date(0), '\ud800', () => 1];
    for (const value of bad) expect(() => canonicalJson(value)).toThrow(CanonicalJsonError);
  });

  it('round-trips base64url', () => {
    const bytes = new Uint8Array([0, 250, 251, 252, 253, 254, 255]);
    expect(toBase64Url(bytes)).toBe('APr7_P3-_w');
    expect(fromBase64Url('APr7_P3-_w')).toEqual(bytes);
    expect(() => fromBase64Url('a+b')).toThrow();
  });
});

const health = { reachable: true, code: 'ok', version: '4.5.2', checked_at: 5 };
const samples = {
  hello: { nonce: 'bm9uY2Utbm9uY2Utbm9uY2U', server_time: 1 },
  proof: { nonce: 'bm9uY2U', signature: 'c2ln', gateway_id: 'gw-1', version: '0.1.0' },
  config: { body: { any: 1 }, sig: 'c2ln' },
  snapshot: { engine_id: 'eng-1', seq: 1, taken_at: 5, engine: health, channels: [] },
  delta: { engine_id: 'eng-1', seq: 2, taken_at: 6, changed: [], removed: ['made-up-id'] },
  command: { body: { any: 1 }, sig: 'c2ln' },
  progress: { command_id: 'cmd-1', engine_id: 'eng-1', state: 'STOPPED', attempt: 1, at: 7 },
  result: { command_id: 'cmd-1', status: 'refused', reason: 'replayed', at: 8 },
  cancel: { command_id: 'cmd-1' },
  heartbeat: { server_time: 9 },
  error: { code: 'sequence_gap', message: 'send a snapshot' },
  facts: { engine_id: 'eng-1', pass: 1, part: 1, parts: 1, data: '{}' },
  certificates: { engine_id: 'eng-1', pass: 1, complete: true, part: 1, parts: 1, data: '{}' },
  tls_probes: { engine_id: 'eng-1', pass: 1, complete: true, part: 1, parts: 1, data: '{}' },
  access: { engine_id: 'eng-1', pass: 1, complete: true, part: 1, parts: 1, data: '{}' },
  deployments: { engine_id: 'eng-1', taken_at: 1, complete: true, items: [] },
  plugin: {
    part: 'fault',
    engine_id: 'eng-1',
    taken_at: 1,
    code: 'gap',
    chain_id: 'chain-1',
    n: 7,
    expected: 5,
    new_chain_id: null,
    resume_after: 6,
    turn: 'turn-0001',
    turn_end: true,
  },
  plugin_ack: { engine_id: 'eng-1', turn: 'turn-0001' },
  plugin_rules: { engine_id: 'eng-1', version: 1, text: '{}', sig: 'A'.repeat(86) },
  engine_database: {
    engine_id: 'eng-1',
    pass: 1,
    at: 1,
    sets: ['fast'],
    took_ms: 1,
    outcome: 'failed',
    code: 'connect_failed',
  },
  code_uses: { engine_id: 'eng-1', items: [{ any: 1 }] },
} as const;

describe('gateway link messages', () => {
  it('has exactly the eleven message types of the design note the facts frame (M11), the certificates, tls_probes and access frames (M13) the deployments frame (M17 F1), the engine_database frame (M30 L3), the three plugin frames (M32 R1) and the code_uses frame (M35 O2)', () => {
    expect([...MESSAGE_TYPES].sort()).toEqual(Object.keys(payloadSchemas).sort());
    expect(MESSAGE_TYPES).toHaveLength(21);
  });

  it.each(MESSAGE_TYPES)('round-trips a %s envelope', (type) => {
    const envelope = makeEnvelope(type, samples[type] as never, 1000);
    const parsed = parseEnvelope(JSON.parse(JSON.stringify(envelope)));
    expect(parsed).toEqual(envelope);
    expect(parsed.v).toBe(1);
  });

  it('refuses an unknown major version with a clear error', () => {
    const envelope = { ...makeEnvelope('heartbeat', {}), v: 2 };
    expect(() => parseEnvelope(envelope)).toThrow(/version 2 is not supported.*version 1/);
    let code: string | undefined;
    try {
      parseEnvelope(envelope);
    } catch (error) {
      code = (error as ProtocolError).code;
    }
    expect(code).toBe('unsupported_version');
  });

  it('refuses an unknown type, a malformed payload and extra payload fields', () => {
    const base = makeEnvelope('cancel', { command_id: 'cmd-1' });
    expect(() => parseEnvelope({ ...base, type: 'shutdown' })).toThrow(ProtocolError);
    expect(() => parseEnvelope({ ...base, payload: {} })).toThrow(/malformed cancel/);
    expect(() => parseEnvelope({ ...base, payload: { command_id: 'c', extra: 1 } })).toThrow();
    expect(() => parseEnvelope('text')).toThrow(ProtocolError);
  });

  it('gives envelopes distinct ids', () => {
    const ids = new Set(Array.from({ length: 200 }, () => makeEnvelope('heartbeat', {}).id));
    expect(ids.size).toBe(200);
  });

  const engine = {
    engine_id: 'eng-1',
    base_url: 'https://engine.example:8443',
    fingerprint: Array(32).fill('AB').join(':'),
    server_id: 'made-up-server-id',
  };
  const config = (engines: unknown[]) => ({
    org_id: 'org-1',
    gateway_id: 'gw-1',
    seq: 1,
    issued_at: 1,
    engines,
  });

  it('defaults controls to off, the poll to 60 s and the heartbeat to 15 s', () => {
    const parsed = configBodySchema.parse(config([engine]));
    expect(parsed.heartbeat_interval_s).toBe(15);
    expect(parsed.engines[0]).toMatchObject({
      controls_enabled: false,
      poll_interval_s: 60,
      credentials: null,
      kind: 'mirth',
    });
  });

  it('refuses an engine URL with a path, credentials or plain http', () => {
    for (const url of ['http://e.example', 'https://u:p@e.example', 'https://e.example/api']) {
      const body = config([{ ...engine, base_url: url }]);
      expect(configBodySchema.safeParse(body).success).toBe(false);
    }
  });
});

const body = { id: 'cmd-1', tool: 'channel.stop', args: { channel_id: 'x' }, deadline: 99 };

describe('Ed25519 signing over canonical JSON', () => {
  const keys = generateSigningKeyPair();

  it('verifies a signed body whatever the key order on the wire', () => {
    const signed = signBody('command', body, keys.privateKey);
    const reordered = {
      deadline: 99,
      args: { channel_id: 'x' },
      tool: 'channel.stop',
      id: 'cmd-1',
    };
    expect(verifyBody('command', reordered, signed.sig, keys.publicKey)).toBe(true);
    const wire: unknown = JSON.parse(JSON.stringify(signed));
    expect(openSigned('command', wire, keys.publicKey)).toEqual({ body });
  });

  it('refuses a changed body, a changed signature and another key', () => {
    const { sig } = signBody('command', body, keys.privateKey);
    expect(verifyBody('command', { ...body, deadline: 100 }, sig, keys.publicKey)).toBe(false);
    const flipped = (sig.startsWith('A') ? 'B' : 'A') + sig.slice(1);
    expect(verifyBody('command', body, flipped, keys.publicKey)).toBe(false);
    expect(verifyBody('command', body, 'c2hvcnQ', keys.publicKey)).toBe(false);
    expect(verifyBody('command', body, sig, generateSigningKeyPair().publicKey)).toBe(false);
    expect(openSigned('command', { body, sig: flipped }, keys.publicKey)).toBeUndefined();
    expect(openSigned('command', { body }, keys.publicKey)).toBeUndefined();
  });

  it('does not accept a config signature as a command signature', () => {
    const { sig } = signBody('config', body, keys.privateKey);
    expect(verifyBody('config', body, sig, keys.publicKey)).toBe(true);
    expect(verifyBody('command', body, sig, keys.publicKey)).toBe(false);
  });

  it('refuses a key that is not Ed25519', () => {
    const p256 = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const { sig } = signBody('command', body, keys.privateKey);
    expect(verifyBody('command', body, sig, p256.publicKey)).toBe(false);
  });

  it('exports and imports the pinned public key as 32 raw bytes', () => {
    const raw = exportSigningPublicKey(keys.publicKey);
    expect(raw).toHaveLength(43);
    const { sig } = signBody('command', body, keys.privateKey);
    expect(verifyBody('command', body, sig, importSigningPublicKey(raw))).toBe(true);
    expect(() => importSigningPublicKey('c2hvcnQ')).toThrow();
  });
});

function x25519(): { publicKey: Uint8Array; privateKey: Uint8Array } {
  const jwk = generateKeyPairSync('x25519').privateKey.export({ format: 'jwk' });
  return { publicKey: fromBase64Url(jwk.x ?? ''), privateKey: fromBase64Url(jwk.d ?? '') };
}

const binding = { orgId: 'org-1', gatewayId: 'gw-1', engineId: 'eng-1' };
const credentials = { username: 'made-up-user', password: 'made-up pass&=1' };

describe('HPKE sealing of engine credentials', () => {
  const gateway = x25519();

  it('opens what was sealed for the same organization, gateway and engine', async () => {
    const sealed = await sealCredentials(gateway.publicKey, binding, credentials);
    expect(fromBase64Url(sealed.enc)).toHaveLength(32);
    expect(JSON.stringify(sealed)).not.toContain('made-up');
    expect(await openCredentials(gateway.privateKey, binding, sealed)).toEqual(credentials);
  });

  it('gives a different blob each time', async () => {
    const a = await sealCredentials(gateway.publicKey, binding, credentials);
    const b = await sealCredentials(gateway.publicKey, binding, credentials);
    expect(a.ct).not.toBe(b.ct);
    expect(a.enc).not.toBe(b.enc);
  });

  it.each([
    ['another engine', { ...binding, engineId: 'eng-2' }],
    ['another gateway', { ...binding, gatewayId: 'gw-2' }],
    ['another organization', { ...binding, orgId: 'org-2' }],
  ])('cannot be opened for %s', async (_name, other) => {
    const sealed = await sealCredentials(gateway.publicKey, binding, credentials);
    await expect(openCredentials(gateway.privateKey, other, sealed)).rejects.toThrow(SealError);
  });

  it('cannot be opened with another key or after tampering', async () => {
    const sealed = await seal(gateway.publicKey, binding, new Uint8Array([1, 2, 3]));
    await expect(open(x25519().privateKey, binding, sealed)).rejects.toThrow(SealError);
    const ct = (sealed.ct.startsWith('A') ? 'B' : 'A') + sealed.ct.slice(1);
    await expect(open(gateway.privateKey, binding, { ...sealed, ct })).rejects.toThrow(SealError);
    expect(await open(gateway.privateKey, binding, sealed)).toEqual(new Uint8Array([1, 2, 3]));
  });

  it('refuses a public key of the wrong length', async () => {
    await expect(seal(new Uint8Array(31), binding, new Uint8Array(1))).rejects.toThrow(SealError);
  });
});

describe('M8f: host facts in proof and gateway-scoped commands', () => {
  const proof = { nonce: 'bm9uY2U', signature: 'c2ln', gateway_id: 'gw-1', version: '0.2.0' };
  const host = {
    hostname: 'MADE-UP-HOST-01',
    os: 'Windows Server 2019 Standard 10.0.17763',
    arch: 'x64',
    addresses: ['192.0.2.15', '2001:db8::15'],
    install_kind: 'windows-service',
    runtime: 'node 26.14.0',
    started_at: 1_700_000_000_000,
    remote_update: 'allowed',
    last_update: { version: 'gateway-v0.2.0', outcome: 'succeeded', at: 1_700_000_000_000 },
  };

  it('accepts a proof without host (an older gateway), with host, and with an empty host', () => {
    expect(parseEnvelope(makeEnvelope('proof', proof)).payload).toEqual(proof);
    const parsed = parseEnvelope(
      JSON.parse(JSON.stringify(makeEnvelope('proof', { ...proof, host } as never))),
    );
    expect(parsed.payload).toEqual({ ...proof, host });
    expect(hostFactsSchema.parse({})).toEqual({});
  });

  it('refuses unknown host fields and anything over the caps', () => {
    const bad: unknown[] = [
      { ...host, engine: 'anything' },
      { ...host, hostname: 'h'.repeat(256) },
      { ...host, os: 'o'.repeat(129) },
      { ...host, addresses: Array.from({ length: 17 }, (_, at) => `192.0.2.${at}`) },
      { ...host, addresses: ['a'.repeat(46)] },
      { ...host, install_kind: 'snap' },
      { ...host, remote_update: 'maybe' },
      { ...host, last_update: { version: 'gateway-v0.2.0', outcome: 'unknown', at: 1 } },
      { ...host, last_update: { version: 'gateway-v0.2.0', outcome: 'failed', at: 1, log: 'x' } },
    ];
    for (const value of bad) {
      expect(hostFactsSchema.safeParse(value).success).toBe(false);
      expect(() =>
        parseEnvelope({ ...makeEnvelope('proof', proof), payload: { ...proof, host: value } }),
      ).toThrow(/malformed proof/);
    }
  });

  const command = { id: 'cmd-1', org_id: 'org-1', gateway_id: 'gw-1', issued_at: 1, deadline: 2 };

  it('an engine tool must carry engine_id; a gateway tool must not', () => {
    const ok = [
      { ...command, tool: 'channel.stop', engine_id: 'eng-1' },
      { ...command, tool: 'engine.read_status', engine_id: 'eng-1' },
      { ...command, tool: 'gateway.update' },
      // The name decides, not the allowlist: 8g adds gateway.discover_engine.
      { ...command, tool: 'gateway.discover_engine' },
    ];
    for (const body of ok) expect(commandBodySchema.safeParse(body).success).toBe(true);
    const refused = [
      { ...command, tool: 'channel.stop' },
      { ...command, tool: 'engine.read_status' },
      { ...command, tool: 'gateway.update', engine_id: 'eng-1' },
      { ...command, tool: 'gateway.anything', engine_id: 'eng-1' },
    ];
    for (const body of refused) expect(commandBodySchema.safeParse(body).success).toBe(false);
    expect(GATEWAY_TOOLS).toEqual([
      'gateway.update',
      'gateway.discover_engine',
      'gateway.run_tls_probe',
    ]);
    for (const tool of GATEWAY_TOOLS) expect(isGatewayToolName(tool)).toBe(true);
    for (const tool of TOOLS) expect(isGatewayToolName(tool)).toBe(false);
  });

  it('lists the update refusals and reads update arguments strictly', () => {
    for (const reason of ['update_disabled', 'not_newer', 'update_unsupported']) {
      expect(REFUSAL_REASONS).toContain(reason);
    }
    const args = { version: 'gateway-v1.2.3', installer: 'install.sh', sha256: 'a'.repeat(64) };
    expect(gatewayUpdateArgsSchema.safeParse(args).success).toBe(true);
    const bad = [
      { ...args, version: '1.2.3' },
      { ...args, version: 'gateway-v1.2.3/../x' },
      { ...args, installer: 'evil.sh' },
      { ...args, sha256: 'A'.repeat(64) },
      { ...args, url: 'https://example.test/x' },
    ];
    for (const value of bad) expect(gatewayUpdateArgsSchema.safeParse(value).success).toBe(false);
  });

  it('compares versions by number, strictly', () => {
    expect(isNewerGatewayVersion('gateway-v0.2.0', '0.1.1')).toBe(true);
    expect(isNewerGatewayVersion('gateway-v0.10.0', '0.9.9')).toBe(true);
    expect(isNewerGatewayVersion('gateway-v1.0.0', 'gateway-v0.99.99')).toBe(true);
    expect(isNewerGatewayVersion('gateway-v0.1.1', '0.1.1')).toBe(false);
    expect(isNewerGatewayVersion('gateway-v0.1.0', '0.1.1')).toBe(false);
    expect(isNewerGatewayVersion('latest', '0.1.1')).toBe(false);
    expect(isNewerGatewayVersion('gateway-v9.9.9', 'unknown')).toBe(false);
  });
});

describe('gateway.discover_engine (M8g)', () => {
  const credentials = { enc: 'AAAA', ct: 'BBBB' };
  const args = { engine_id: 'eng-1', base_url: 'https://192.0.2.15:8443', credentials };

  it('is a gateway tool: its command carries no engine_id', () => {
    const command = {
      id: 'cmd-1',
      org_id: 'org-1',
      gateway_id: 'gw-1',
      tool: 'gateway.discover_engine',
      args,
      issued_at: 1,
      deadline: 2,
    };
    expect(commandBodySchema.safeParse(command).success).toBe(true);
    expect(commandBodySchema.safeParse({ ...command, engine_id: 'eng-1' }).success).toBe(false);
  });

  it('args: an id, https://host:port and nothing else, and a sealed login', () => {
    expect(discoverEngineArgsSchema.parse(args)).toEqual(args);
    for (const base_url of [
      'https://mirth.lab.example:8443',
      'https://MIRTH-01:443',
      'https://[2001:db8::15]:8443',
      'https://198.51.100.20:9999',
    ]) {
      expect(discoverEngineArgsSchema.safeParse({ ...args, base_url }).success, base_url).toBe(
        true,
      );
    }
    for (const base_url of [
      'http://192.0.2.15:8443',
      'https://192.0.2.15',
      'https://192.0.2.15:8443/',
      'https://192.0.2.15:8443/api',
      'https://192.0.2.15:8443?x=1',
      'https://192.0.2.15:8443#x',
      'https://user@192.0.2.15:8443',
      'https://user:secret@192.0.2.15:8443',
      'https://192.0.2.15:8443 ',
      'https://a b:8443',
      'https://:8443',
      'https://host:',
      'https://host:123456',
      'ftp://host:8443',
      '',
    ]) {
      expect(discoverEngineArgsSchema.safeParse({ ...args, base_url }).success, base_url).toBe(
        false,
      );
    }
    expect(discoverEngineArgsSchema.safeParse({ ...args, extra: 1 }).success).toBe(false);
    expect(
      discoverEngineArgsSchema.safeParse({ engine_id: 'eng-1', base_url: args.base_url }).success,
    ).toBe(false);
    for (const bad of [
      { enc: 'AAAA' },
      { enc: 'AA AA', ct: 'BBBB' },
      { enc: 'AAAA', ct: 'BBBB', username: 'made-up' },
      { enc: 'A'.repeat(1025), ct: 'BBBB' },
      { enc: 'AAAA', ct: 'B'.repeat(8193) },
    ]) {
      expect(discoverEngineArgsSchema.safeParse({ ...args, credentials: bad }).success).toBe(false);
    }
  });

  it('ports: 443 or 8000 to 9999', () => {
    expect(discoveryPort('https://192.0.2.15:8443')).toBe(8443);
    expect(discoveryPort('https://[2001:db8::15]:443')).toBe(443);
    expect(discoveryPort('https://192.0.2.15')).toBeUndefined();
    expect(discoveryPort('https://192.0.2.15:8443/x')).toBeUndefined();
    for (const port of [443, 8000, 8443, 9999])
      expect(isDiscoveryPort(port), String(port)).toBe(true);
    for (const port of [0, 22, 80, 444, 3389, 5432, 7999, 10000, 65535, 8443.5, Number.NaN]) {
      expect(isDiscoveryPort(port), String(port)).toBe(false);
    }
  });

  it('result data: a colon-hex SHA-256, a server id and a version, nothing else', () => {
    const fingerprint = Array.from({ length: 32 }, () => 'AB').join(':');
    const data = {
      fingerprint,
      server_id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
      version: '4.5.2',
    };
    expect(discoverEngineResultSchema.parse(data)).toEqual(data);
    expect(discoverEngineResultSchema.safeParse({ ...data, fingerprint: 'AB:CD' }).success).toBe(
      false,
    );
    expect(
      discoverEngineResultSchema.safeParse({
        ...data,
        fingerprint: fingerprint.replaceAll(':', ''),
      }).success,
    ).toBe(false);
    expect(
      discoverEngineResultSchema.safeParse({ ...data, server_id: 'made up text' }).success,
    ).toBe(false);
    expect(discoverEngineResultSchema.safeParse({ ...data, version: '<b>4</b>' }).success).toBe(
      false,
    );
    expect(discoverEngineResultSchema.safeParse({ ...data, banner: 'made-up' }).success).toBe(
      false,
    );
    // M22 O1: the family evidence is optional (an older gateway leaves it out) and one of three.
    for (const family of ['mirth', 'oie', 'unclear']) {
      expect(discoverEngineResultSchema.parse({ ...data, family })).toEqual({ ...data, family });
    }
    for (const family of ['OIE', 'made-up', '', null, 1]) {
      expect(
        discoverEngineResultSchema.safeParse({ ...data, family }).success,
        String(family),
      ).toBe(false);
    }
    // An api built before O1 (the same strict schema without the field) refuses an answer that
    // carries it: the api must be on O1 before any gateway release that sends `family`.
    const beforeO1 = discoverEngineResultSchema.omit({ family: true });
    expect(beforeO1.parse(data)).toEqual(data);
    for (const family of ['mirth', 'oie', 'unclear']) {
      expect(beforeO1.safeParse({ ...data, family }).success, family).toBe(false);
    }
  });

  it('M22 O1: a manual registration takes an optional family, mirth or oie only', () => {
    const request = {
      name: 'Made-up engine',
      gatewayId: '0193a000-0000-7000-8000-000000000001',
      baseUrl: 'https://engine.example.invalid:8443',
      pinnedCertFingerprint: Array.from({ length: 32 }, () => 'AB').join(':'),
      expectedServerId: 'made-up-server',
    };
    expect(RegisterEngineRequestSchema.parse(request)).toEqual(request);
    for (const engineFamily of ['mirth', 'oie']) {
      expect(RegisterEngineRequestSchema.parse({ ...request, engineFamily }).engineFamily).toBe(
        engineFamily,
      );
    }
    for (const engineFamily of ['unclear', 'OIE', '']) {
      expect(RegisterEngineRequestSchema.safeParse({ ...request, engineFamily }).success).toBe(
        false,
      );
    }
    expect(ENGINE_FAMILIES).toEqual(['mirth', 'oie']);
  });

  it('failure codes are fixed', () => {
    expect(DISCOVERY_FAILURE_CODES).toEqual([
      'unreachable',
      'tls_failed',
      'not_mirth',
      'login_refused',
      'timeout',
      'address_mismatch',
      'cert_mismatch',
    ]);
  });
});
