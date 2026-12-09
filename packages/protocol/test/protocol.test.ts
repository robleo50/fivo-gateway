import { generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  CanonicalJsonError,
  MESSAGE_TYPES,
  ProtocolError,
  SealError,
  canonicalJson,
  configBodySchema,
  fromBase64Url,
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
} as const;

describe('gateway link messages', () => {
  it('has exactly the eleven message types of the design note', () => {
    expect([...MESSAGE_TYPES].sort()).toEqual(Object.keys(payloadSchemas).sort());
    expect(MESSAGE_TYPES).toHaveLength(11);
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
