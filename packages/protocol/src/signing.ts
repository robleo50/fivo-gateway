/**
 * Ed25519 signatures over canonical JSON, for commands and for the gateway's config.
 *
 * What is signed is `<context>\n<canonical JSON of the body>`, so a signed config can never be
 * read as a command or the other way round. Verify the body exactly as it arrived, before any
 * schema fills in defaults.
 */
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { canonicalJson, fromBase64Url, toBase64Url } from './canonical';
import { signedSchema } from './messages';
import type { Signed } from './messages';

export const SIGNING_CONTEXTS = { command: 'fivo.command.v1', config: 'fivo.config.v1' } as const;
export type SigningContext = keyof typeof SIGNING_CONTEXTS;

export function signingBytes(context: SigningContext, body: unknown): Buffer {
  return Buffer.from(`${SIGNING_CONTEXTS[context]}\n${canonicalJson(body)}`, 'utf8');
}

export function signBody(context: SigningContext, body: unknown, privateKey: KeyObject): Signed {
  const sig = sign(null, signingBytes(context, body), privateKey);
  return { body, sig: toBase64Url(sig) };
}

/** True only for an Ed25519 key and a signature over exactly this body in this context. */
export function verifyBody(
  context: SigningContext,
  body: unknown,
  sig: string,
  publicKey: KeyObject,
): boolean {
  try {
    if (publicKey.asymmetricKeyType !== 'ed25519') return false;
    const signature = fromBase64Url(sig);
    if (signature.length !== 64) return false;
    return verify(null, signingBytes(context, body), publicKey, signature);
  } catch {
    return false;
  }
}

/** Returns the body as it arrived if the signature holds, otherwise undefined. */
export function openSigned(
  context: SigningContext,
  payload: unknown,
  publicKey: KeyObject,
): { body: unknown } | undefined {
  const signed = signedSchema.safeParse(payload);
  if (!signed.success) return undefined;
  if (!verifyBody(context, signed.data.body, signed.data.sig, publicKey)) return undefined;
  return { body: signed.data.body };
}

export function generateSigningKeyPair(): { publicKey: KeyObject; privateKey: KeyObject } {
  return generateKeyPairSync('ed25519');
}

/** The raw 32-byte public key, base64url: the form the gateway pins at enrollment. */
export function exportSigningPublicKey(key: KeyObject): string {
  const jwk = (key.type === 'private' ? createPublicKey(key) : key).export({ format: 'jwk' });
  if (jwk.crv !== 'Ed25519' || jwk.x === undefined) throw new Error('not an Ed25519 key');
  return jwk.x;
}

export function importSigningPublicKey(raw: string): KeyObject {
  if (fromBase64Url(raw).length !== 32) throw new Error('an Ed25519 public key is 32 bytes');
  return createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: raw }, format: 'jwk' });
}

export function importSigningPrivateKey(pem: string): KeyObject {
  const key = createPrivateKey(pem);
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('not an Ed25519 key');
  return key;
}

/**
 * What a gateway signs to prove it holds the private key of its client certificate: the hub's
 * nonce under a fixed context (ECDSA P-256 with SHA-256, DER, base64url on the wire).
 */
export function proofBytes(nonce: string): Buffer {
  return Buffer.from(`fivo.gateway-proof.v1\n${nonce}`, 'utf8');
}
