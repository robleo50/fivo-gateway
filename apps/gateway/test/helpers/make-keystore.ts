/**
 * Test keystores, built at test time (never a real one): a JKS and JCEKS writer that follows
 * the JDK's layout byte for byte, and PKCS#12 from node-forge's own writer. The "protected
 * key" of a private-key entry is whatever bytes the test plants: the reader must step over
 * them.
 */
import { createHash, randomBytes } from 'node:crypto';
import forge from 'node-forge';

export type JavaEntry =
  | { kind: 'trusted'; alias: string; der: Buffer }
  | { kind: 'key'; alias: string; protectedKey: Buffer; chain: Buffer[] }
  | { kind: 'secret'; alias: string };

const u2 = (n: number) => {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(n);
  return b;
};
const u4 = (n: number) => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n);
  return b;
};
const utf = (text: string) => {
  const bytes = Buffer.from(text, 'utf8');
  return Buffer.concat([u2(bytes.length), bytes]);
};
const certificate = (der: Buffer) => Buffer.concat([utf('X.509'), u4(der.length), der]);
const byte = (...values: number[]) => Buffer.from(values);

/**
 * A sealed secret key as `ObjectOutputStream.writeObject` writes it:
 * `com.sun.crypto.provider.SealedObjectForKeyProtector` over `javax.crypto.SealedObject`
 * (two byte arrays and two strings), with back references as Java emits them.
 */
export function sealedSecretKey(): Buffer {
  const classDesc = (name: string, fields: Buffer[]) =>
    Buffer.concat([
      byte(0x72),
      utf(name),
      randomBytes(8),
      byte(0x02),
      u2(fields.length),
      ...fields,
    ]);
  const reference = (handle: number) => Buffer.concat([byte(0x71), u4(0x7e0000 + handle)]);
  const end = byte(0x78);
  return Buffer.concat([
    byte(0xac, 0xed, 0x00, 0x05, 0x73),
    classDesc('com.sun.crypto.provider.SealedObjectForKeyProtector', []), // handle 0
    end,
    classDesc('javax.crypto.SealedObject', [
      // handle 1; the type strings are handles 2 and 3
      Buffer.concat([byte(0x5b), utf('encodedParams'), byte(0x74), utf('[B')]),
      Buffer.concat([byte(0x5b), utf('encryptedContent'), reference(2)]),
      Buffer.concat([byte(0x4c), utf('paramsAlg'), byte(0x74), utf('Ljava/lang/String;')]),
      Buffer.concat([byte(0x4c), utf('sealAlg'), reference(3)]),
    ]),
    end,
    byte(0x70), // no further superclass; the object is handle 4
    byte(0x75),
    classDesc('[B', []), // handle 5; the array is handle 6
    end,
    byte(0x70),
    u4(16),
    randomBytes(16),
    byte(0x75),
    reference(5),
    u4(48),
    randomBytes(48),
    byte(0x74),
    utf('PBEWithMD5AndTripleDES'),
    byte(0x74),
    utf('PBEWithMD5AndTripleDES'),
  ]);
}

export function makeJavaStore(
  format: 'jks' | 'jceks',
  password: string,
  entries: readonly JavaEntry[],
): Buffer {
  const parts: Buffer[] = [
    u4(format === 'jks' ? 0xfeedfeed : 0xcececece),
    u4(2),
    u4(entries.length),
  ];
  for (const entry of entries) {
    const head = [utf(entry.alias), randomBytes(2), Buffer.alloc(6)];
    if (entry.kind === 'trusted') parts.push(u4(2), ...head, certificate(entry.der));
    else if (entry.kind === 'secret') parts.push(u4(3), ...head, sealedSecretKey());
    else {
      parts.push(u4(1), ...head, u4(entry.protectedKey.length), entry.protectedKey);
      parts.push(u4(entry.chain.length), ...entry.chain.map(certificate));
    }
  }
  const body = Buffer.concat(parts);
  const digest = createHash('sha1')
    .update(Buffer.from(password, 'utf16le').swap16())
    .update('Mighty Aphrodite', 'utf8')
    .update(body)
    .digest();
  return Buffer.concat([body, digest]);
}

/** A PKCS#12 store with one key and its chain, written by node-forge. */
export function makePkcs12(
  password: string,
  keyPem: string,
  chainPem: readonly string[],
  alias: string,
  algorithm: '3des' | 'aes256' = '3des',
): Buffer {
  const asn1 = forge.pkcs12.toPkcs12Asn1(
    forge.pki.privateKeyFromPem(keyPem),
    chainPem.map((pem) => forge.pki.certificateFromPem(pem)),
    password,
    { algorithm, friendlyName: alias, generateLocalKeyId: true, count: 2048 },
  );
  return Buffer.from(forge.asn1.toDer(asn1).getBytes(), 'binary');
}
