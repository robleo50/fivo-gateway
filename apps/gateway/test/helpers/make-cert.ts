/**
 * Test certificates, generated at test time (never a real one): a small DER writer and
 * Node's own signing. Enough of X.509 for `crypto.X509Certificate` to read: names, validity,
 * the public key, basic constraints and DNS names.
 */
import { generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import type { KeyObject } from 'node:crypto';

const length = (n: number): Buffer => {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  for (let rest = n; rest > 0; rest = Math.floor(rest / 256)) bytes.unshift(rest % 256);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
};
export const tlv = (tag: number, ...body: Buffer[]): Buffer => {
  const all = Buffer.concat(body);
  return Buffer.concat([Buffer.from([tag]), length(all.length), all]);
};
const seq = (...body: Buffer[]) => tlv(0x30, ...body);
const oid = (dotted: string): Buffer => {
  const parts = dotted.split('.').map(Number);
  const bytes = [(parts[0] as number) * 40 + (parts[1] as number)];
  for (const part of parts.slice(2)) {
    const chunk = [part % 128];
    for (let rest = Math.floor(part / 128); rest > 0; rest = Math.floor(rest / 128)) {
      chunk.unshift(0x80 | (rest % 128));
    }
    bytes.push(...chunk);
  }
  return tlv(0x06, Buffer.from(bytes));
};
const name = (cn: string, org = 'Fivo Test') =>
  seq(
    tlv(0x31, seq(oid('2.5.4.10'), tlv(0x0c, Buffer.from(org)))),
    tlv(0x31, seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(cn)))),
  );
const time = (at: number) => {
  const text = new Date(at).toISOString().replace(/[-:T]/g, '').slice(0, 14) + 'Z';
  return tlv(0x18, Buffer.from(text));
};
const SHA256_RSA = seq(oid('1.2.840.113549.1.1.11'), tlv(0x05));

export interface MadeCert {
  pem: string;
  der: Buffer;
  key: KeyObject;
  /** The private key as PEM: planted in tests to prove it never leaves the gateway. */
  keyPem: string;
  cn: string;
}

export interface CertOptions {
  cn: string;
  notBefore?: number;
  notAfter?: number;
  dns?: string[];
  ca?: boolean;
  /** Signed by this certificate; self-signed without it. */
  issuer?: MadeCert;
  ec?: boolean;
}

export const pemOf = (der: Buffer): string =>
  `-----BEGIN CERTIFICATE-----\n${(der.toString('base64').match(/.{1,64}/g) ?? []).join('\n')}\n-----END CERTIFICATE-----\n`;

export function makeCert(options: CertOptions): MadeCert {
  const pair = options.ec
    ? generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
    : generateKeyPairSync('rsa', { modulusLength: 2048 });
  const now = Date.now();
  const extensions: Buffer[] = [];
  if (options.ca === true) {
    extensions.push(
      seq(
        oid('2.5.29.19'),
        tlv(0x01, Buffer.from([0xff])),
        tlv(0x04, seq(tlv(0x01, Buffer.from([0xff])))),
      ),
    );
  }
  if (options.dns !== undefined && options.dns.length > 0) {
    extensions.push(
      seq(
        oid('2.5.29.17'),
        tlv(0x04, seq(...options.dns.map((dns) => tlv(0x82, Buffer.from(dns))))),
      ),
    );
  }
  const tbs = seq(
    tlv(0xa0, tlv(0x02, Buffer.from([2]))),
    tlv(0x02, Buffer.concat([Buffer.from([0x01]), randomBytes(8)])),
    SHA256_RSA,
    name(options.issuer?.cn ?? options.cn),
    seq(
      time(options.notBefore ?? now - 86_400_000),
      time(options.notAfter ?? now + 365 * 86_400_000),
    ),
    name(options.cn),
    pair.publicKey.export({ type: 'spki', format: 'der' }),
    ...(extensions.length > 0 ? [tlv(0xa3, seq(...extensions))] : []),
  );
  const signer = options.issuer?.key ?? pair.privateKey;
  const signature = sign('sha256', tbs, signer);
  const der = seq(tbs, SHA256_RSA, tlv(0x03, Buffer.from([0]), signature));
  return {
    pem: pemOf(der),
    der,
    key: pair.privateKey,
    keyPem: pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    cn: options.cn,
  };
}
