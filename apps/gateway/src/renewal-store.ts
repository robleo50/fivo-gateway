/**
 * Pending renewal pairs (M15, design.md "Prepare"): the new key and certificate of a
 * prepared renewal, kept only sealed in the state folder until they are installed,
 * discarded, or `keep_until` comes.
 *
 * One file per renewal, `renewal-<renewal id>.sealed`, mode 0600, written atomically. Its
 * header (ids and `keep_until`) is in clear so that the file can be deleted in time without
 * being opened; everything else, the key first of all, is sealed with HPKE to this
 * gateway's own sealing key under the purpose `fivo.certificate-renewal.v1`, bound to the
 * organization, the gateway, the engine and the renewal. The sealing key lives in the same
 * folder: this protects a copied file, not a taken host, as with the engine login.
 *
 * A file that cannot be opened (cut, changed, another gateway's, another renewal's) is
 * `unreadable`: a fixed word, never a crash. Deletion needs no word from Fivo: `sweep`
 * removes every pair whose time has come, and every file older than the longest time a pair
 * may be kept (91 days), whatever its header says or fails to say.
 */
import fs from 'node:fs';
import { z } from 'zod';
import {
  CERT_RENEWAL_KEEP_DAYS,
  fromBase64Url,
  openRenewalPair,
  sealRenewalPair,
} from '@fivo/protocol';
import type { StateDir } from './state';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const FILE = /^renewal-([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.sealed$/;
/** A day more than the hub ever asks for: a file older than this goes, whatever it says. */
const MAX_AGE_MS = (CERT_RENEWAL_KEEP_DAYS + 1) * 86_400_000;

const headerSchema = z.strictObject({
  v: z.literal(1),
  renewal_id: z.string().regex(UUID),
  engine_id: z.string().regex(UUID),
  /** Epoch milliseconds, hub time. */
  keep_until: z.number().int().positive(),
  enc: z.string().min(1).max(256),
  ct: z.string().min(1).max(200_000),
});

const pairSchema = z.strictObject({
  renewal_id: z.string().regex(UUID),
  engine_id: z.string().regex(UUID),
  alias: z.string().min(1).max(255),
  old_fingerprint: z.string().regex(/^[0-9a-f]{64}$/),
  new_fingerprint: z.string().regex(/^[0-9a-f]{64}$/),
  certificate_pem: z.string().min(1),
  key_pem: z.string().min(1),
  not_before: z.number().int(),
  not_after: z.number().int(),
  key_algorithm: z.enum(['rsa', 'ec']),
  key_size: z.number().int(),
  keep_until: z.number().int().positive(),
  made_at: z.number().int(),
});
/** A pending pair, open in memory. `key_pem` never leaves the gateway. */
export type PendingPair = z.infer<typeof pairSchema>;

export interface RenewalStoreDeps {
  state: StateDir;
  orgId: string;
  gatewayId: string;
  /** This gateway's own sealing key, public half: base64url of 32 bytes. */
  sealingPublicKey: string;
  /** The raw private half, read when a pair is opened and not kept. */
  sealingPrivateKey: () => Uint8Array;
  /** Hub time when it is known, the gateway's own clock otherwise. */
  now: () => number;
}

export class RenewalStore {
  readonly #deps: RenewalStoreDeps;

  constructor(deps: RenewalStoreDeps) {
    this.#deps = deps;
  }

  #name(renewalId: string): string {
    return `renewal-${renewalId}.sealed`;
  }

  #binding(engineId: string, renewalId: string) {
    return { orgId: this.#deps.orgId, gatewayId: this.#deps.gatewayId, engineId, renewalId };
  }

  /** Seals and writes the pair. One file per renewal: a second write replaces the first. */
  async put(pair: PendingPair): Promise<void> {
    const checked = pairSchema.parse(pair);
    const plain = Buffer.from(JSON.stringify(checked), 'utf8');
    try {
      const sealed = await sealRenewalPair(
        fromBase64Url(this.#deps.sealingPublicKey),
        this.#binding(checked.engine_id, checked.renewal_id),
        plain,
      );
      const header: z.infer<typeof headerSchema> = {
        v: 1,
        renewal_id: checked.renewal_id,
        engine_id: checked.engine_id,
        keep_until: checked.keep_until,
        ...sealed,
      };
      this.#deps.state.writePrivate(this.#name(checked.renewal_id), JSON.stringify(header));
    } finally {
      plain.fill(0);
    }
  }

  /**
   * The pending pair of one renewal of one engine. `missing`: there is no file.
   * `unreadable`: there is one and it does not open as that renewal's pair on this gateway.
   */
  async get(engineId: string, renewalId: string): Promise<PendingPair | 'missing' | 'unreadable'> {
    if (!UUID.test(renewalId) || !UUID.test(engineId)) return 'missing';
    const text = this.#deps.state.read(this.#name(renewalId));
    if (text === undefined) return 'missing';
    let plain: Uint8Array | undefined;
    try {
      const header = headerSchema.parse(JSON.parse(text));
      if (header.renewal_id !== renewalId || header.engine_id !== engineId) return 'unreadable';
      plain = await openRenewalPair(
        this.#deps.sealingPrivateKey(),
        this.#binding(engineId, renewalId),
        { enc: header.enc, ct: header.ct },
      );
      const pair = pairSchema.parse(JSON.parse(Buffer.from(plain).toString('utf8')));
      if (pair.renewal_id !== renewalId || pair.engine_id !== engineId) return 'unreadable';
      return pair;
    } catch {
      // One answer for every cause: cut short, edited, sealed for another gateway.
      return 'unreadable';
    } finally {
      plain?.fill(0);
    }
  }

  /** Deletes the pair of one renewal. True when a file was there. */
  delete(renewalId: string): boolean {
    if (!UUID.test(renewalId)) return false;
    const target = this.#deps.state.path(this.#name(renewalId));
    const had = fs.existsSync(target);
    fs.rmSync(target, { force: true });
    fs.rmSync(`${target}.tmp`, { force: true });
    return had && !fs.existsSync(target);
  }

  /** The renewals that have a file here, by its header. An unreadable header: engine null. */
  list(): { renewalId: string; engineId: string | null; keepUntil: number | null }[] {
    const out: { renewalId: string; engineId: string | null; keepUntil: number | null }[] = [];
    let names: string[];
    try {
      names = fs.readdirSync(this.#deps.state.dir);
    } catch {
      return out;
    }
    for (const name of names) {
      const renewalId = FILE.exec(name)?.[1];
      if (renewalId === undefined) continue;
      const header = headerSchema.safeParse(this.#deps.state.readJson<unknown>(name));
      const own = header.success && header.data.renewal_id === renewalId;
      out.push({
        renewalId,
        engineId: own ? header.data.engine_id : null,
        keepUntil: own ? header.data.keep_until : null,
      });
    }
    return out;
  }

  /**
   * Deletes every pair whose `keep_until` has come and every file, readable or not, that is
   * older than the longest keeping time. Needs no link. Returns the ids deleted.
   */
  sweep(): string[] {
    const now = this.#deps.now();
    const gone: string[] = [];
    for (const { renewalId, keepUntil } of this.list()) {
      let old: boolean;
      try {
        const written = fs.statSync(this.#deps.state.path(this.#name(renewalId))).mtimeMs;
        old = Date.now() - written > MAX_AGE_MS;
      } catch {
        continue;
      }
      // A header that cannot be read has no time of its own: the file is reported as
      // `unreadable` when asked for, and goes by its age.
      if (old || (keepUntil !== null && keepUntil <= now)) {
        if (this.delete(renewalId)) gone.push(renewalId);
      }
    }
    return gone;
  }
}
