/**
 * The keys of open signing requests (M29 C4, design.md "The request"): the private key a
 * request was made with, kept only sealed in the state folder until its signed certificate
 * is installed, the request is cancelled, or `keep_until` comes.
 *
 * One file per request, `request-key-<request id>.sealed`, mode 0600, written atomically,
 * as a pending renewal pair is (renewal-store.ts): a header in clear with ids and
 * `keep_until`, so the file can be deleted in time without being opened; everything else,
 * the key first of all, sealed with HPKE to this gateway's own sealing key under the purpose
 * `fivo.certificate-request-key.v1`, bound to the organization, the gateway, the engine and
 * the request.
 *
 * A file that cannot be opened is `unreadable`: a fixed word, never a crash. Deletion needs
 * no word from Fivo: `sweep` removes every key whose time has come, and every file older
 * than the longest time a key may be kept, whatever its header says.
 */
import fs from 'node:fs';
import { z } from 'zod';
import {
  CERT_HAND_REQUEST_MAX_DAYS,
  fromBase64Url,
  openRequestKey,
  sealRequestKey,
} from '@fivo/protocol';
import type { StateDir } from './state';

const UUID_TEXT = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
const UUID = new RegExp(`^${UUID_TEXT}$`);
const FILE = new RegExp(`^request-key-(${UUID_TEXT})\\.sealed$`);
const MAX_AGE_MS = CERT_HAND_REQUEST_MAX_DAYS * 86_400_000;

const headerSchema = z.strictObject({
  v: z.literal(1),
  request_id: z.string().regex(UUID),
  engine_id: z.string().regex(UUID),
  /** Epoch milliseconds, hub time. */
  keep_until: z.number().int().positive(),
  enc: z.string().min(1).max(256),
  ct: z.string().min(1).max(200_000),
});

const keptSchema = z.strictObject({
  request_id: z.string().regex(UUID),
  engine_id: z.string().regex(UUID),
  alias: z.string().min(1).max(64),
  key_pem: z.string().min(1),
  /** Public: the request's own text, answered again when the first answer was lost. */
  csr_pem: z.string().min(1),
  public_key_sha256: z.string().regex(/^[0-9a-f]{64}$/),
  key_algorithm: z.enum(['rsa', 'ec']),
  key_size: z.number().int(),
  keep_until: z.number().int().positive(),
  made_at: z.number().int(),
});
/** A kept key, open in memory. `key_pem` never leaves the gateway. */
export type KeptRequestKey = z.infer<typeof keptSchema>;

export interface RequestKeysDeps {
  state: StateDir;
  orgId: string;
  gatewayId: string;
  /** This gateway's own sealing key, public half: base64url of 32 bytes. */
  sealingPublicKey: string;
  /** The raw private half, read when a key is opened and not kept. */
  sealingPrivateKey: () => Uint8Array;
  /** Hub time when it is known, the gateway's own clock otherwise. */
  now: () => number;
}

export class RequestKeys {
  readonly #deps: RequestKeysDeps;

  constructor(deps: RequestKeysDeps) {
    this.#deps = deps;
  }

  #name(requestId: string): string {
    return `request-key-${requestId}.sealed`;
  }

  #binding(engineId: string, requestId: string) {
    return {
      orgId: this.#deps.orgId,
      gatewayId: this.#deps.gatewayId,
      engineId,
      renewalId: requestId,
    };
  }

  /** Seals and writes the key. Never over a file that is there. */
  async put(kept: KeptRequestKey): Promise<void> {
    const checked = keptSchema.parse(kept);
    if (this.#deps.state.read(this.#name(checked.request_id)) !== undefined) {
      throw new Error('request_exists');
    }
    const plain = Buffer.from(JSON.stringify(checked), 'utf8');
    try {
      const sealed = await sealRequestKey(
        fromBase64Url(this.#deps.sealingPublicKey),
        this.#binding(checked.engine_id, checked.request_id),
        plain,
      );
      const header: z.infer<typeof headerSchema> = {
        v: 1,
        request_id: checked.request_id,
        engine_id: checked.engine_id,
        keep_until: checked.keep_until,
        ...sealed,
      };
      this.#deps.state.writePrivate(this.#name(checked.request_id), JSON.stringify(header));
    } finally {
      plain.fill(0);
    }
  }

  /**
   * The kept key of one request of one engine. `missing`: there is no file, or its time has
   * come. `unreadable`: there is one and it does not open as that request's key here.
   */
  async get(
    engineId: string,
    requestId: string,
  ): Promise<KeptRequestKey | 'missing' | 'unreadable'> {
    if (!UUID.test(requestId) || !UUID.test(engineId)) return 'missing';
    const text = this.#deps.state.read(this.#name(requestId));
    if (text === undefined) return 'missing';
    let plain: Uint8Array | undefined;
    try {
      const header = headerSchema.parse(JSON.parse(text));
      if (header.request_id !== requestId || header.engine_id !== engineId) return 'unreadable';
      plain = await openRequestKey(
        this.#deps.sealingPrivateKey(),
        this.#binding(engineId, requestId),
        { enc: header.enc, ct: header.ct },
      );
      const kept = keptSchema.parse(JSON.parse(Buffer.from(plain).toString('utf8')));
      if (kept.request_id !== requestId || kept.engine_id !== engineId) return 'unreadable';
      if (kept.keep_until <= this.#deps.now()) {
        this.delete(requestId);
        return 'missing';
      }
      return kept;
    } catch {
      // One answer for every cause: cut short, edited, sealed for another gateway.
      return 'unreadable';
    } finally {
      plain?.fill(0);
    }
  }

  /** Deletes the key of one request. True when a file was there and is gone. */
  delete(requestId: string): boolean {
    if (!UUID.test(requestId)) return false;
    const target = this.#deps.state.path(this.#name(requestId));
    const had = fs.existsSync(target);
    fs.rmSync(target, { force: true });
    fs.rmSync(`${target}.tmp`, { force: true });
    return had && !fs.existsSync(target);
  }

  /** The requests that have a file here, by its header. An unreadable header: nulls. */
  list(): { requestId: string; engineId: string | null; keepUntil: number | null }[] {
    const out: { requestId: string; engineId: string | null; keepUntil: number | null }[] = [];
    let names: string[];
    try {
      names = fs.readdirSync(this.#deps.state.dir);
    } catch {
      return out;
    }
    for (const name of names) {
      const requestId = FILE.exec(name)?.[1];
      if (requestId === undefined) continue;
      const header = headerSchema.safeParse(this.#deps.state.readJson<unknown>(name));
      const own = header.success && header.data.request_id === requestId;
      out.push({
        requestId,
        engineId: own ? header.data.engine_id : null,
        keepUntil: own ? header.data.keep_until : null,
      });
    }
    return out;
  }

  /**
   * Deletes every key whose `keep_until` has come and every file, readable or not, that is
   * older than the longest keeping time. Needs no link. Returns the ids deleted.
   */
  sweep(): string[] {
    const now = this.#deps.now();
    const gone: string[] = [];
    for (const { requestId, keepUntil } of this.list()) {
      let old: boolean;
      try {
        const written = fs.statSync(this.#deps.state.path(this.#name(requestId))).mtimeMs;
        old = Date.now() - written > MAX_AGE_MS;
      } catch {
        continue;
      }
      if (old || (keepUntil !== null && keepUntil <= now)) {
        if (this.delete(requestId)) gone.push(requestId);
      }
    }
    return gone;
  }
}
