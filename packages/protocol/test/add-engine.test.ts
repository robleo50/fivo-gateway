import { CipherSuite, DhkemX25519HkdfSha256, HkdfSha256, Aes256Gcm } from '@hpke/core';
import { beforeAll, describe, expect, it } from 'vitest';
import {
  SealError,
  addEngineInputSchema,
  addEngineOutputSchema,
  openCredentials,
  seal,
  sealCredentials,
} from '../src/index';

const ID = '01a25bb8-f097-74c3-b339-e1c496e68fe8';
const binding = { orgId: ID, gatewayId: ID, engineId: ID };
const request = { name: 'test engine', address: 'https://192.0.2.10:8443', reason: 'a test' };
const cert = Array.from({ length: 32 }, () => 'AB').join(':');
let publicKey: Uint8Array;
let privateKey: Uint8Array;

beforeAll(async () => {
  const suite = new CipherSuite({
    kem: new DhkemX25519HkdfSha256(),
    kdf: new HkdfSha256(),
    aead: new Aes256Gcm(),
  });
  const pair = await suite.kem.generateKeyPair();
  publicKey = new Uint8Array(await suite.kem.serializePublicKey(pair.publicKey));
  privateKey = new Uint8Array(await suite.kem.serializePrivateKey(pair.privateKey));
});

describe('M23: the address inside the sealed login', () => {
  it('comes back with the login, and is absent when it was not given', async () => {
    const login = { username: 'made-up', password: 'made-up-too' };
    const locked = { ...login, baseUrl: request.address, certSha256: cert };
    expect(
      await openCredentials(privateKey, binding, await sealCredentials(publicKey, binding, locked)),
    ).toEqual(locked);
    expect(
      Object.keys(
        await openCredentials(
          privateKey,
          binding,
          await sealCredentials(publicKey, binding, login),
        ),
      ),
    ).toEqual(['username', 'password']);
  });

  it('is never dropped when it cannot be read', async () => {
    for (const lock of [{ base_url: 1 }, { base_url: null }, { cert_sha256: false }]) {
      const text = JSON.stringify({ username: 'a', password: 'b', ...lock });
      const sealed = await seal(publicKey, binding, new TextEncoder().encode(text));
      await expect(openCredentials(privateKey, binding, sealed)).rejects.toThrow(SealError);
    }
  });
});

describe('M23: the tool contract', () => {
  it('takes a request with and without the sealed login', () => {
    expect(addEngineInputSchema.safeParse(request).success).toBe(true);
    const prepared = { engineId: ID, sealedLogin: { enc: 'AA', ct: 'BB' } };
    expect(addEngineInputSchema.safeParse({ ...request, prepared }).success).toBe(true);
  });

  it('refuses a plain login, another address form and a level above operate', () => {
    for (const extra of [
      { password: 'x' },
      { username: 'x' },
      { credentials: { username: 'x', password: 'y' } },
      { address: 'http://192.0.2.10:8443' },
      { address: 'https://user@192.0.2.10:8443' },
      { address: 'https://192.0.2.10:8443/api' },
      { agentLevel: 'change' },
      { agentLevel: 'full' },
      { reason: ' ' },
    ]) {
      expect(
        addEngineInputSchema.safeParse({ ...request, ...extra }).success,
        JSON.stringify(extra),
      ).toBe(false);
    }
  });

  it('has one object as its output', () => {
    const ids = { engineId: ID, organizationId: ID, gatewayId: ID };
    expect(
      addEngineOutputSchema.safeParse({ ...ids, status: 'started', commandId: ID, summary: 's' })
        .success,
    ).toBe(true);
  });
});
