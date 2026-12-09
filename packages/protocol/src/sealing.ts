/**
 * Engine credentials sealed to one gateway: HPKE (RFC 9180) base mode with DHKEM(X25519,
 * HKDF-SHA256), HKDF-SHA256 and AES-256-GCM. Runs in browsers and in Node (WebCrypto).
 *
 * The organization, gateway and engine ids are bound into the HPKE `info` and the AEAD
 * associated data. Opening with any other id fails, so a sealed blob cannot be replayed onto
 * another engine or another gateway. Fivo stores and relays only the sealed form.
 */
import { Aes256Gcm, CipherSuite, DhkemX25519HkdfSha256, HkdfSha256 } from '@hpke/core';
import { canonicalJsonBytes, fromBase64Url, toBase64Url } from './canonical';
import type { Sealed } from './messages';

export interface SealBinding {
  orgId: string;
  gatewayId: string;
  engineId: string;
}

export class SealError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SealError';
  }
}

function suite(): CipherSuite {
  return new CipherSuite({
    kem: new DhkemX25519HkdfSha256(),
    kdf: new HkdfSha256(),
    aead: new Aes256Gcm(),
  });
}

function bindingBytes(binding: SealBinding): Uint8Array {
  return canonicalJsonBytes({
    purpose: 'fivo.engine-credentials.v1',
    org_id: binding.orgId,
    gateway_id: binding.gatewayId,
    engine_id: binding.engineId,
  });
}

function buffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

/** Seals `plaintext` to the gateway's raw 32-byte X25519 public key. */
export async function seal(
  recipientPublicKey: Uint8Array,
  binding: SealBinding,
  plaintext: Uint8Array,
): Promise<Sealed> {
  if (recipientPublicKey.length !== 32) throw new SealError('an X25519 public key is 32 bytes');
  const hpke = suite();
  const info = buffer(bindingBytes(binding));
  const recipientKey = await hpke.kem.importKey('raw', buffer(recipientPublicKey), true);
  const sender = await hpke.createSenderContext({ recipientPublicKey: recipientKey, info });
  const ct = await sender.seal(buffer(plaintext), info);
  return { enc: toBase64Url(new Uint8Array(sender.enc)), ct: toBase64Url(new Uint8Array(ct)) };
}

/** Opens a sealed blob with the gateway's raw 32-byte X25519 private key. Throws SealError. */
export async function open(
  recipientPrivateKey: Uint8Array,
  binding: SealBinding,
  sealed: Sealed,
): Promise<Uint8Array> {
  try {
    const hpke = suite();
    const info = buffer(bindingBytes(binding));
    const recipientKey = await hpke.kem.importKey('raw', buffer(recipientPrivateKey), false);
    const recipient = await hpke.createRecipientContext({
      recipientKey,
      enc: buffer(fromBase64Url(sealed.enc)),
      info,
    });
    return new Uint8Array(await recipient.open(buffer(fromBase64Url(sealed.ct)), info));
  } catch {
    // One message for every cause: the caller learns nothing about why it failed.
    throw new SealError('the sealed blob could not be opened for this engine');
  }
}

export interface EngineCredentials {
  username: string;
  password: string;
}

export function sealCredentials(
  recipientPublicKey: Uint8Array,
  binding: SealBinding,
  credentials: EngineCredentials,
): Promise<Sealed> {
  const text = JSON.stringify({ username: credentials.username, password: credentials.password });
  return seal(recipientPublicKey, binding, new TextEncoder().encode(text));
}

export async function openCredentials(
  recipientPrivateKey: Uint8Array,
  binding: SealBinding,
  sealed: Sealed,
): Promise<EngineCredentials> {
  const text = new TextDecoder().decode(await open(recipientPrivateKey, binding, sealed));
  const value = JSON.parse(text) as Partial<EngineCredentials>;
  if (typeof value.username !== 'string' || typeof value.password !== 'string') {
    throw new SealError('the sealed blob does not hold credentials');
  }
  return { username: value.username, password: value.password };
}
