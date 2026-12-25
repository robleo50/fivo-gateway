/**
 * The state folder: the only place the gateway keeps anything. Private keys are written with
 * file mode 0600 and never leave this machine; on Windows the folder itself is restricted to
 * the service account (SYSTEM) and Administrators.
 */
import { spawnSync } from 'node:child_process';
import { X509Certificate, createPrivateKey, generateKeyPairSync, sign } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import tls from 'node:tls';
import { fromBase64Url } from '@fivo/protocol';

export const FILES = {
  tlsKey: 'tls.key',
  sealingKey: 'sealing.key',
  certificate: 'tls.crt',
  chain: 'chain.pem',
  hubCa: 'hub-ca.pem',
  identity: 'identity.json',
  config: 'config.json',
  queue: 'queue.json',
  seen: 'seen-commands.json',
  log: 'gateway.log',
  /** M13 CC4: the event cursor of the access pass, per engine. Ids only. */
  access: 'access.json',
  /** M32 R1: the record cursor of the plugin pass, per engine: chain, number and hash. */
  plugin: 'plugin.json',
  /** M32 R1: the newest signed rule set per engine, as it arrived. Never parsed here. */
  pluginRules: 'plugin-rules.json',
} as const;

export interface Identity {
  gateway_id: string;
  org_id: string;
  hub_url: string;
  /** Fivo's Ed25519 command-signing public key, pinned at enrollment. */
  command_public_key: string;
  sealing_public_key: string;
  enrolled_at: number;
}

export function defaultStateDir(env: NodeJS.ProcessEnv = process.env): string {
  if (env.FIVO_GATEWAY_STATE) return env.FIVO_GATEWAY_STATE;
  if (process.platform === 'win32') {
    return path.join(env.ProgramData ?? 'C:\\ProgramData', 'Fivo', 'Gateway');
  }
  return '/var/lib/fivo-gateway';
}

export class StateDir {
  constructor(readonly dir: string) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }

  path(name: string): string {
    return path.join(this.dir, name);
  }

  read(name: string): string | undefined {
    try {
      return fs.readFileSync(this.path(name), 'utf8');
    } catch {
      return undefined;
    }
  }

  readJson<T>(name: string): T | undefined {
    const text = this.read(name);
    if (text === undefined) return undefined;
    try {
      return JSON.parse(text) as T;
    } catch {
      return undefined;
    }
  }

  /** Atomic: a crash leaves the old file or the new one, never half of one. */
  write(name: string, text: string, mode = 0o644): void {
    const target = this.path(name);
    const temporary = `${target}.tmp`;
    fs.writeFileSync(temporary, text, { mode });
    fs.renameSync(temporary, target);
  }

  writePrivate(name: string, text: string): void {
    this.write(name, text, 0o600);
  }

  identity(): Identity | undefined {
    return this.readJson<Identity>(FILES.identity);
  }

  /**
   * The intermediates from chain.pem, in order, without the root: what goes on the wire
   * after the leaf. Undefined when chain.pem is missing or holds no intermediate (an older
   * install); the leaf then goes alone.
   */
  intermediates(): string | undefined {
    const blocks =
      this.read(FILES.chain)?.match(
        /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g,
      ) ?? [];
    const kept = blocks.filter((pem) => {
      try {
        const certificate = new X509Certificate(pem);
        // A root is its own issuer. An edge that trusts it has it; one that does not gains
        // nothing from being sent it.
        return !certificate.checkIssued(certificate);
      } catch {
        return false;
      }
    });
    return kept.length === 0 ? undefined : kept.map((pem) => `${pem}\n`).join('');
  }

  /**
   * What the link presents and trusts. Read at every connect, so a renewal is picked up.
   * Presented: tls.crt, then the intermediate(s) from chain.pem, never the root, so an edge
   * that trusts only the root can build the path. The leaf stays first, so the fingerprint
   * the edge forwards is the leaf's.
   */
  tls(): { key: string; cert: string; ca?: string[] } {
    const key = this.read(FILES.tlsKey);
    const cert = this.read(FILES.certificate);
    if (key === undefined || cert === undefined) throw new Error('this gateway is not enrolled');
    const hubCa = this.read(FILES.hubCa);
    return {
      key,
      cert: (cert.endsWith('\n') ? cert : `${cert}\n`) + (this.intermediates() ?? ''),
      ...(hubCa === undefined ? {} : { ca: [...tls.rootCertificates, hubCa] }),
    };
  }

  certificate(): X509Certificate | undefined {
    const cert = this.read(FILES.certificate);
    return cert === undefined ? undefined : new X509Certificate(cert);
  }

  /** The raw X25519 private key, for opening sealed credentials in memory. */
  sealingPrivateKey(): Uint8Array {
    const pem = this.read(FILES.sealingKey);
    if (pem === undefined) throw new Error('this gateway is not enrolled');
    return fromBase64Url(createPrivateKey(pem).export({ format: 'jwk' }).d ?? '');
  }

  /**
   * Windows has no file modes: restrict the folder to SYSTEM and Administrators instead.
   * Only for the default folder, so a folder chosen for a test or a trial stays usable.
   */
  harden(): string | undefined {
    if (process.platform !== 'win32' || this.dir !== defaultStateDir({})) return undefined;
    const grants = ['*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F'];
    const result = spawnSync('icacls', [this.dir, '/inheritance:r', '/grant:r', ...grants]);
    return result.status === 0 ? 'restricted to SYSTEM and Administrators' : 'icacls failed';
  }
}

// --- A PKCS#10 request, written out in DER: node:crypto has no builder for one. ---

export function tlv(tag: number, ...parts: Uint8Array[]): Buffer {
  const body = Buffer.concat(parts);
  let length: Buffer;
  if (body.length < 0x80) length = Buffer.from([body.length]);
  else if (body.length < 0x100) length = Buffer.from([0x81, body.length]);
  else length = Buffer.from([0x82, body.length >> 8, body.length & 0xff]);
  return Buffer.concat([Buffer.from([tag]), length, body]);
}
export const sequence = (...parts: Uint8Array[]): Buffer => tlv(0x30, ...parts);
/** ecdsa-with-SHA256, 1.2.840.10045.4.3.2 */
export const ECDSA_SHA256 = sequence(Buffer.from('06082a8648ce3d040302', 'hex'));
export function commonName(name: string): Buffer {
  return sequence(
    tlv(0x31, sequence(Buffer.from('0603550403', 'hex'), tlv(0x0c, Buffer.from(name)))),
  );
}
export function toPem(label: string, der: Uint8Array): string {
  const body = Buffer.from(der)
    .toString('base64')
    .replace(/(.{64})/g, '$1\n')
    .trimEnd();
  return `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`;
}

export function makeTlsKey(): KeyObject {
  return generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey;
}

/** A certificate request for `key`. Only the public key and a placeholder name go in it. */
export function makeCsr(key: KeyObject, name = 'fivo-gateway'): string {
  const spki = createPublicKeyDer(key);
  const info = sequence(tlv(0x02, Buffer.from([0])), commonName(name), spki, tlv(0xa0));
  const signature = sign('sha256', info, key);
  const der = sequence(info, ECDSA_SHA256, tlv(0x03, Buffer.from([0]), signature));
  return toPem('CERTIFICATE REQUEST', der);
}

function createPublicKeyDer(key: KeyObject): Buffer {
  const jwk = key.export({ format: 'jwk' });
  // An uncompressed P-256 point in its fixed SubjectPublicKeyInfo wrapper.
  const prefix = Buffer.from('3059301306072a8648ce3d020106082a8648ce3d03010703420004', 'hex');
  return Buffer.concat([prefix, fromBase64Url(jwk.x ?? ''), fromBase64Url(jwk.y ?? '')]);
}
