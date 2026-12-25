/**
 * M29 C4 (openspec/changes/m29-ca-signed-by-hand): what a person imports with its private
 * key, read on the gateway: PEM text, or one PKCS#12 file with its password.
 *
 * The sealed text of the command was opened by the caller; this file reads what it held.
 * Everything here is in memory only and only while the command runs: nothing is written to
 * the state folder, a journal, a backup or a log line, and no error carries a parser's
 * words, a byte of the file or the password. Every failure is a SigningRequestError with one
 * fixed code:
 *
 *   import_unreadable    not a payload of the contract; no certificate, or no key, that reads
 *   wrong_password       the password does not open the file or the key (or none was given)
 *   pkcs12_many_keys     the file holds more than one private key
 *   cipher_unsupported   the file or the key is protected in a way this reader does not read
 *   key_not_allowed      a key that is not RSA of 2048 to 4096 bits or EC P-256
 *   key_mismatch         no certificate of the file carries the key's public key
 *
 * The validity of the certificate and the order of its chain are checked by `checkSigned`,
 * as for the signed certificate of a signing request.
 */
import { X509Certificate, createPrivateKey, createPublicKey } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import {
  CERT_HAND_UPLOAD,
  CERT_HAND_UPLOAD_MAX_CERTIFICATES,
  CERT_KEYED_FILE_MAX_BYTES,
  KeyedImportPayloadSchema,
} from '@fivo/protocol';
import forge from 'node-forge';
import { SigningRequestError } from './signing-request';
import { toPem } from './state';

/** A certificate with its chain as PEM text, the certificate first, and its key (PKCS#8). */
export interface KeyedImport {
  certificatesPem: string;
  keyPem: string;
}

const stop = (code: ConstructorParameters<typeof SigningRequestError>[0]): never => {
  throw new SigningRequestError(code);
};

/** RSA of 2048 to 4096 bits, or EC on P-256: the key types a new certificate may have. */
function allowed(key: KeyObject): boolean {
  const details = key.asymmetricKeyDetails;
  if (key.asymmetricKeyType === 'rsa') {
    const bits = details?.modulusLength ?? 0;
    return bits >= 2048 && bits <= 4096;
  }
  return key.asymmetricKeyType === 'ec' && details?.namedCurve === 'prime256v1';
}

const spki = (key: KeyObject): Buffer =>
  (key.type === 'private' ? createPublicKey(key) : key).export({ type: 'spki', format: 'der' });

/**
 * One fixed code for whatever the key parser threw: never its words. A key that is not
 * encrypted and does not read is unreadable. An encrypted one: a cipher the parser names as
 * unknown is `cipher_unsupported`; anything else is the password (a wrong password can fail
 * as a bad decrypt or as bytes that are no key).
 */
function keyFailure(error: unknown, encrypted: boolean): never {
  if (!encrypted) return stop('import_unreadable');
  const code = String((error as { code?: unknown } | null)?.code ?? '');
  const words = error instanceof Error ? error.message : '';
  if (
    /UNKNOWN_CIPHER|UNSUPPORTED_(?:CIPHER|ENCRYPTION|ALGORITHM|PRF)|unknown cipher|unsupported (?:cipher|encryption|algorithm|prf)/i.test(
      `${code} ${words}`,
    )
  ) {
    return stop('cipher_unsupported');
  }
  return stop('wrong_password');
}

function pemKey(text: string, password: string | null): KeyObject {
  // Exactly one block, and it is a private key's: no second key, no other text.
  const blocks = text.match(/-----BEGIN [A-Z0-9 ]+-----/g) ?? [];
  if (blocks.length !== 1 || !/PRIVATE KEY-----$/.test(blocks[0] as string)) {
    return stop('import_unreadable');
  }
  const encrypted = /ENCRYPTED/.test(text.replace(/[A-Za-z0-9+/=]{40,}/g, ''));
  const given = password !== null && password !== '';
  if (encrypted && !given) return stop('wrong_password');
  try {
    return createPrivateKey(given ? { key: text, passphrase: password } : { key: text });
  } catch (error) {
    return keyFailure(error, encrypted);
  }
}

const der = (asn1: forge.asn1.Asn1): Buffer =>
  Buffer.from(forge.asn1.toDer(asn1).getBytes(), 'binary');

/** The one key and every certificate of a PKCS#12 file. */
function pkcs12(bytes: Buffer, password: string): { key: KeyObject; certificates: Buffer[] } {
  if (bytes.length === 0 || bytes.length > CERT_KEYED_FILE_MAX_BYTES) {
    return stop('import_unreadable');
  }
  let file: forge.pkcs12.Pkcs12Pfx;
  try {
    file = forge.pkcs12.pkcs12FromAsn1(
      forge.asn1.fromDer(forge.util.createBuffer(bytes.toString('binary'))),
      true,
      password,
    );
  } catch (error) {
    const words = error instanceof Error ? error.message : '';
    if (/Invalid password/i.test(words)) return stop('wrong_password');
    if (/unsupported|Only password-based/i.test(words)) return stop('cipher_unsupported');
    return stop('import_unreadable');
  }
  const oids = forge.pki.oids as Record<string, string>;
  const bags = (name: string): forge.pkcs12.Bag[] => {
    const oid = oids[name] as string;
    return file.getBags({ bagType: oid })[oid] ?? [];
  };
  const keys = [...bags('keyBag'), ...bags('pkcs8ShroudedKeyBag')];
  if (keys.length > 1) return stop('pkcs12_many_keys');
  const held = keys[0];
  if (held === undefined) return stop('import_unreadable');
  let key: KeyObject;
  try {
    // An RSA key comes parsed; any other comes as its PrivateKeyInfo.
    const info =
      held.key === undefined || held.key === null
        ? (held.asn1 as forge.asn1.Asn1)
        : forge.pki.wrapRsaPrivateKey(forge.pki.privateKeyToAsn1(held.key));
    key = createPrivateKey({ key: der(info), format: 'der', type: 'pkcs8' });
  } catch {
    return stop('import_unreadable');
  }
  const certificates: Buffer[] = [];
  try {
    for (const bag of bags('certBag')) {
      const one =
        bag.cert === undefined || bag.cert === null
          ? bag.asn1
          : forge.pki.certificateToAsn1(bag.cert);
      if (one !== undefined) certificates.push(der(one));
    }
  } catch {
    return stop('import_unreadable');
  }
  return { key, certificates };
}

/**
 * The certificate that carries the key's public key, then whoever issued it, and so on, at
 * most eight: the order `checkSigned` asks for. A certificate of the file that is not on
 * this path is left out.
 */
function ordered(key: KeyObject, ders: readonly Buffer[]): string {
  let all: X509Certificate[];
  try {
    all = ders.map((one) => new X509Certificate(one));
  } catch {
    return stop('import_unreadable');
  }
  if (all.length === 0) return stop('import_unreadable');
  const own = spki(key);
  const leaf = all.find((one) => spki(one.publicKey).equals(own));
  if (leaf === undefined) return stop('key_mismatch');
  const path = [leaf];
  while (path.length < CERT_HAND_UPLOAD_MAX_CERTIFICATES) {
    const last = path[path.length - 1] as X509Certificate;
    if (last.issuer === last.subject) break;
    const next = all.find((one) => !path.includes(one) && last.checkIssued(one));
    if (next === undefined) break;
    path.push(next);
  }
  return path.map((one) => toPem('CERTIFICATE', one.raw)).join('');
}

/**
 * Reads the opened payload of `certificate.import_keyed`. `opened` is emptied before this
 * returns or throws.
 */
export function readKeyedImport(opened: Uint8Array): KeyedImport {
  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(opened));
  } catch {
    value = undefined;
  } finally {
    opened.fill(0);
  }
  const parsed = KeyedImportPayloadSchema.safeParse(value);
  if (!parsed.success) return stop('import_unreadable');
  const payload = parsed.data;
  let key: KeyObject;
  let certificatesPem: string;
  if (payload.format === 'pem') {
    if (!CERT_HAND_UPLOAD.test(payload.certificate_pem)) return stop('import_unreadable');
    key = pemKey(payload.key_pem, payload.password);
    certificatesPem = payload.certificate_pem;
  } else {
    const file = pkcs12(Buffer.from(payload.file_b64, 'base64'), payload.password);
    key = file.key;
    certificatesPem = ordered(key, file.certificates);
  }
  if (!allowed(key)) return stop('key_not_allowed');
  return {
    certificatesPem,
    keyPem: key.export({ type: 'pkcs8', format: 'pem' }) as string,
  };
}
