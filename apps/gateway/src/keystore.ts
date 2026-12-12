/**
 * Keystore readers of the gateway (M13 CC3b, docs/design/m13-compliance-evidence.md): JKS and
 * JCEKS in plain TypeScript, PKCS#12 on node-forge's ASN.1 and PBE code.
 *
 * Certificates only. A private-key entry is counted and its bytes are skipped: nothing here
 * decrypts a key, and no function is given a key password. The store password is used for
 * two things only, the store's integrity digest (or PKCS#12 MAC) and the PKCS#12 envelope
 * around certificate bags; it is a parameter, never kept, never put in a result or an error.
 * Every failure is one of two fixed codes: no message, no path, no bytes of the store.
 */
import { createHash, timingSafeEqual } from 'node:crypto';
import forge from 'node-forge';

export interface StoreEntry {
  alias: string;
  /** The certificate as DER, for `certificateFields`. */
  der: Buffer;
  /** The certificate of a private-key entry (the first of its chain). */
  hasPrivateKey: boolean;
}
export type StoreRead =
  | { ok: true; entries: StoreEntry[]; privateKeyEntries: number }
  | { ok: false; code: 'keystore_format' | 'integrity_check_failed' };

export type StoreFormat = 'jks' | 'jceks' | 'pkcs12';

const JKS_MAGIC = 0xfeedfeed;
const JCEKS_MAGIC = 0xcececece;
/** More entries than any real store holds; a bound for a file that lies about its count. */
const MAX_ENTRIES = 100_000;

/** What the first bytes say the file is; undefined when it is none of the three. */
export function sniffStore(bytes: Buffer): StoreFormat | undefined {
  if (bytes.length < 4) return undefined;
  const magic = bytes.readUInt32BE(0);
  if (magic === JKS_MAGIC) return 'jks';
  if (magic === JCEKS_MAGIC) return 'jceks';
  return bytes[0] === 0x30 ? 'pkcs12' : undefined;
}

/** Reads a store of any of the three formats. Never throws. */
export function readStore(bytes: Buffer, password: string | undefined): StoreRead {
  const format = sniffStore(bytes);
  try {
    if (format === 'jks' || format === 'jceks') return readJavaStore(bytes, password);
    if (format === 'pkcs12') return readPkcs12(bytes, password);
  } catch (error) {
    if (error === INTEGRITY) return { ok: false, code: 'integrity_check_failed' };
  }
  return { ok: false, code: 'keystore_format' };
}

/** Thrown inside the readers and caught in `readStore`: carries nothing. */
const FORMAT = Symbol('keystore_format');
const INTEGRITY = Symbol('integrity_check_failed');

class Reader {
  at = 0;
  constructor(readonly bytes: Buffer) {}
  #need(count: number): number {
    if (!Number.isSafeInteger(count) || count < 0 || this.at + count > this.bytes.length) {
      throw FORMAT;
    }
    const start = this.at;
    this.at += count;
    return start;
  }
  u1 = (): number => this.bytes.readUInt8(this.#need(1));
  u2 = (): number => this.bytes.readUInt16BE(this.#need(2));
  u4 = (): number => this.bytes.readUInt32BE(this.#need(4));
  skip = (count: number): void => void this.#need(count);
  take = (count: number): Buffer => {
    const start = this.#need(count);
    return this.bytes.subarray(start, start + count);
  };
  /** A `DataOutputStream.writeUTF` string. Aliases are read as UTF-8, which covers ASCII. */
  utf = (): string => this.take(this.u2()).toString('utf8');
}

/**
 * JKS and JCEKS: magic, version, count, then entries (tag, alias, date, body) and a SHA-1
 * over the password, a fixed phrase and everything before it. Certificates are stored in
 * clear in both formats.
 */
function readJavaStore(bytes: Buffer, password: string | undefined): StoreRead {
  const reader = new Reader(bytes);
  const jceks = reader.u4() === JCEKS_MAGIC;
  const version = reader.u4();
  if (version !== 1 && version !== 2) throw FORMAT;
  const count = reader.u4();
  if (count > MAX_ENTRIES) throw FORMAT;
  const certificate = (): Buffer => {
    if (version === 2) reader.utf(); // the certificate type, "X.509"
    return reader.take(reader.u4());
  };
  const entries: StoreEntry[] = [];
  let privateKeyEntries = 0;
  for (let i = 0; i < count; i++) {
    const tag = reader.u4();
    const alias = reader.utf();
    reader.skip(8); // the entry's date
    if (tag === 1) {
      // The protected key: stepped over, never read.
      reader.skip(reader.u4());
      privateKeyEntries++;
      const chain = reader.u4();
      if (chain > MAX_ENTRIES) throw FORMAT;
      for (let c = 0; c < chain; c++) {
        entries.push({ alias, der: certificate(), hasPrivateKey: c === 0 });
      }
    } else if (tag === 2) {
      entries.push({ alias, der: certificate(), hasPrivateKey: false });
    } else if (tag === 3 && jceks) {
      // A secret key, as a Java-serialized sealed object with no length: stepped over.
      skipSerialized(reader);
    } else throw FORMAT;
  }
  const signed = bytes.subarray(0, reader.at);
  const digest = reader.take(20);
  if (reader.at !== bytes.length) throw FORMAT;
  if (password !== undefined) {
    const expected = createHash('sha1')
      .update(Buffer.from(password, 'utf16le').swap16())
      .update('Mighty Aphrodite', 'utf8')
      .update(signed)
      .digest();
    if (!timingSafeEqual(expected, digest)) throw INTEGRITY;
  }
  return { ok: true, entries, privateKeyEntries };
}

interface ClassDesc {
  name: string;
  flags: number;
  /** The type letter of each field, in stream order. */
  fields: string[];
  parent: ClassDesc | null;
}
const PRIMITIVE_BYTES: Record<string, number> = { B: 1, Z: 1, C: 2, S: 2, I: 4, F: 4, J: 8, D: 8 };
const HANDLE_BASE = 0x7e0000;

/**
 * Steps over one Java object stream (header and one object): enough of the serialization
 * grammar for a sealed secret key (objects, class descriptions, strings, arrays, back
 * references, block data). Nothing of the object is kept.
 */
function skipSerialized(reader: Reader): void {
  if (reader.u2() !== 0xaced || reader.u2() !== 5) throw FORMAT;
  const handles: (ClassDesc | null)[] = [];
  let budget = 10_000;

  const classDesc = (): ClassDesc | null => {
    const code = reader.u1();
    if (code === 0x70) return null;
    if (code === 0x71) {
      const known = handles[reader.u4() - HANDLE_BASE];
      if (known === undefined || known === null) throw FORMAT;
      return known;
    }
    if (code !== 0x72) throw FORMAT;
    const desc: ClassDesc = { name: reader.utf(), flags: 0, fields: [], parent: null };
    reader.skip(8); // the serial version
    handles.push(desc);
    desc.flags = reader.u1();
    const fields = reader.u2();
    for (let i = 0; i < fields; i++) {
      const type = String.fromCharCode(reader.u1());
      reader.utf(); // the field's name
      if (type === 'L' || type === '[') content(1);
      else if (PRIMITIVE_BYTES[type] === undefined) throw FORMAT;
      desc.fields.push(type);
    }
    annotations(1);
    desc.parent = classDesc();
    return desc;
  };
  /** Contents up to the end-of-block mark. */
  const annotations = (depth: number): void => {
    while (reader.bytes[reader.at] !== 0x78) content(depth);
    reader.skip(1);
  };
  const content = (depth: number): void => {
    if (depth > 32 || --budget < 0) throw FORMAT;
    const code = reader.u1();
    if (code === 0x70) return;
    if (code === 0x71) return reader.skip(4);
    if (code === 0x77) return reader.skip(reader.u1());
    if (code === 0x7a) return reader.skip(reader.u4());
    if (code === 0x74) {
      handles.push(null);
      return reader.skip(reader.u2());
    }
    if (code === 0x7c) {
      handles.push(null);
      if (reader.u4() !== 0) throw FORMAT;
      return reader.skip(reader.u4());
    }
    if (code === 0x75) {
      const desc = classDesc();
      handles.push(null);
      const length = reader.u4();
      const element = desc?.name[1] ?? '';
      const size = PRIMITIVE_BYTES[element];
      if (size !== undefined) return reader.skip(length * size);
      if (element !== 'L' && element !== '[') throw FORMAT;
      for (let i = 0; i < length; i++) content(depth + 1);
      return;
    }
    if (code === 0x73) {
      const chain: ClassDesc[] = [];
      for (let desc = classDesc(); desc !== null; desc = desc.parent) chain.unshift(desc);
      handles.push(null);
      for (const desc of chain) {
        // Serializable classes only (flag 0x02); an externalizable one is not a sealed key.
        if ((desc.flags & 0x02) === 0 || (desc.flags & 0x04) !== 0) throw FORMAT;
        for (const type of desc.fields) {
          const size = PRIMITIVE_BYTES[type];
          if (size === undefined) content(depth + 1);
          else reader.skip(size);
        }
        if ((desc.flags & 0x01) !== 0) annotations(depth + 1);
      }
      return;
    }
    throw FORMAT;
  };
  content(0);
}

const OID = {
  data: '1.2.840.113549.1.7.1',
  encryptedData: '1.2.840.113549.1.7.6',
  keyBag: '1.2.840.113549.1.12.10.1.1',
  shroudedKeyBag: '1.2.840.113549.1.12.10.1.2',
  certBag: '1.2.840.113549.1.12.10.1.3',
  x509Certificate: '1.2.840.113549.1.9.22.1',
  friendlyName: '1.2.840.113549.1.9.20',
  localKeyId: '1.2.840.113549.1.9.21',
} as const;
const MAC_DIGESTS: Record<string, { md: 'sha1' | 'sha256' | 'sha384' | 'sha512'; bytes: number }> =
  {
    '1.3.14.3.2.26': { md: 'sha1', bytes: 20 },
    '2.16.840.1.101.3.4.2.1': { md: 'sha256', bytes: 32 },
    '2.16.840.1.101.3.4.2.2': { md: 'sha384', bytes: 48 },
    '2.16.840.1.101.3.4.2.3': { md: 'sha512', bytes: 64 },
  };

type Asn1 = forge.asn1.Asn1;
/** node-forge's password-based ciphers (PKCS#12 PBE and PBES2); its types leave them out. */
const { pbe } = forge.pki as unknown as {
  pbe: { getCipher(oid: string, params: Asn1, password: string): forge.cipher.BlockCipher };
};
const { Class, Type } = forge.asn1;

const children = (node: Asn1 | undefined): Asn1[] => {
  if (node === undefined || !Array.isArray(node.value)) throw FORMAT;
  return node.value;
};
const child = (node: Asn1 | undefined, index: number): Asn1 => {
  const found = children(node)[index];
  if (found === undefined) throw FORMAT;
  return found;
};
/** The bytes of an octet string, primitive or in parts, as a binary string. */
const octets = (node: Asn1 | undefined): string => {
  if (node === undefined) throw FORMAT;
  if (typeof node.value === 'string') return node.value;
  return node.value.map((part) => octets(part)).join('');
};
const oidOf = (node: Asn1 | undefined): string => {
  if (node === undefined || node.type !== Type.OID || typeof node.value !== 'string') throw FORMAT;
  return forge.asn1.derToOid(node.value);
};
const parseDer = (binary: string): Asn1 =>
  forge.asn1.fromDer(forge.util.createBuffer(binary, 'raw'));

/**
 * PKCS#12, walked bag by bag so that only certificate bags are opened: a key bag (shrouded
 * or not) is counted by its bag id and its value is never decoded or decrypted. The store
 * password checks the MAC and opens the envelope keytool and OpenSSL put around the
 * certificate bags.
 */
function readPkcs12(bytes: Buffer, password: string | undefined): StoreRead {
  const pfx = parseDer(bytes.toString('binary'));
  const authSafe = child(pfx, 1);
  if (oidOf(child(authSafe, 0)) !== OID.data) throw FORMAT;
  const content = octets(child(child(authSafe, 1), 0));

  const macData = children(pfx)[2];
  if (macData !== undefined && password !== undefined) {
    const digestInfo = child(macData, 0);
    const digest = MAC_DIGESTS[oidOf(child(child(digestInfo, 0), 0))];
    if (digest === undefined) throw FORMAT;
    const salt = octets(child(macData, 1));
    const rounds = children(macData)[2];
    const iterations = rounds === undefined ? 1 : forge.asn1.derToInteger(octets(rounds));
    if (!(iterations >= 1 && iterations <= 10_000_000)) throw FORMAT;
    const md = forge.md[digest.md].create();
    const key = forge.pkcs12.generateKey(
      password,
      forge.util.createBuffer(salt, 'raw'),
      3,
      iterations,
      digest.bytes,
      md,
    );
    const hmac = forge.hmac.create();
    hmac.start(forge.md[digest.md].create(), key);
    hmac.update(content);
    const expected = Buffer.from(hmac.getMac().getBytes(), 'binary');
    const stored = Buffer.from(octets(child(digestInfo, 1)), 'binary');
    if (expected.length !== stored.length || !timingSafeEqual(expected, stored)) throw INTEGRITY;
  }

  const entries: StoreEntry[] = [];
  const pending: { alias: string; der: Buffer; keyId: string | undefined }[] = [];
  const keyIds = new Set<string>();
  let privateKeyEntries = 0;
  for (const info of children(parseDer(content))) {
    const kind = oidOf(child(info, 0));
    let safeContents: Asn1;
    if (kind === OID.data) {
      safeContents = parseDer(octets(child(child(info, 1), 0)));
    } else if (kind === OID.encryptedData) {
      const encrypted = child(child(child(info, 1), 0), 1);
      const algorithm = child(encrypted, 1);
      const body = children(encrypted)[2];
      if (body === undefined) continue;
      let cipher: forge.cipher.BlockCipher;
      try {
        cipher = pbe.getCipher(oidOf(child(algorithm, 0)), child(algorithm, 1), password ?? '');
      } catch {
        throw FORMAT;
      }
      cipher.update(forge.util.createBuffer(octets(body), 'raw'));
      // A wrong password shows as bad padding or as bytes that are no bag list.
      if (!cipher.finish()) throw INTEGRITY;
      try {
        safeContents = parseDer(cipher.output.getBytes());
        children(safeContents);
      } catch {
        throw INTEGRITY;
      }
    } else continue;

    for (const bag of children(safeContents)) {
      const bagId = oidOf(child(bag, 0));
      let alias = '';
      let keyId: string | undefined;
      for (const attribute of children(bag)[2]?.value ?? []) {
        if (typeof attribute === 'string') continue;
        const name = oidOf(child(attribute, 0));
        const value = child(child(attribute, 1), 0);
        if (name === OID.friendlyName && value.type === Type.BMPSTRING) {
          // node-forge hands a BMPString over already decoded.
          alias = typeof value.value === 'string' ? value.value : '';
        } else if (name === OID.localKeyId) keyId = octets(value);
      }
      if (bagId === OID.keyBag || bagId === OID.shroudedKeyBag) {
        // Counted by its id. The bag's value is not decoded.
        privateKeyEntries++;
        if (keyId !== undefined) keyIds.add(keyId);
      } else if (bagId === OID.certBag) {
        const certBag = child(child(bag, 1), 0);
        if (oidOf(child(certBag, 0)) !== OID.x509Certificate) continue;
        const wrapped = child(certBag, 1);
        if (wrapped.tagClass !== Class.CONTEXT_SPECIFIC) throw FORMAT;
        const der = Buffer.from(octets(child(wrapped, 0)), 'binary');
        pending.push({ alias, der, keyId });
      }
    }
  }
  for (const { alias, der, keyId } of pending) {
    entries.push({ alias, der, hasPrivateKey: keyId !== undefined && keyIds.has(keyId) });
  }
  return { ok: true, entries, privateKeyEntries };
}
