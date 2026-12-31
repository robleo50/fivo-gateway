/**
 * The backups of an engine's certificate stores (M15 R3, tasks 4.2 and 4.3; design.md
 * "Install", step 2): both stores whole, as they were read just before an install, with
 * every key. They never leave the gateway and are never named in a result beyond an id.
 *
 * One file per renewal, `store-backup-<renewal id>.sealed`, mode 0600, written atomically.
 * The header (ids, the time, `hold`) is in clear so that old backups can be dropped without
 * being opened; everything else is sealed with HPKE to this gateway's own sealing key under
 * the purpose `fivo.certificate-store-backup.v1`, bound to the organization, the gateway,
 * the engine and the renewal. It opens as nothing else, and nothing else opens as it.
 *
 * Kept: the last 5 per engine. Never dropped, however old: the backup of a renewal whose
 * journal is unfinished (the caller names those) and one marked `hold` (a renewal that
 * ended `rollback_failed`: a person's roll back needs it).
 */
import fs from 'node:fs';
import { z } from 'zod';
import { fromBase64Url, openStoreBackup, sealStoreBackup } from '@fivo/protocol';
import type { StateDir } from './state';

const UUID_TEXT = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
const UUID = new RegExp(`^${UUID_TEXT}$`);
const FILE = new RegExp(`^store-backup-(${UUID_TEXT})\\.sealed$`);
const FINGERPRINT = /^[0-9a-f]{64}$/;

/** How many backups of one engine are kept. */
export const STORE_BACKUPS_KEPT = 5;

const headerSchema = z.strictObject({
  v: z.literal(1),
  renewal_id: z.string().regex(UUID),
  engine_id: z.string().regex(UUID),
  /** Epoch milliseconds, hub time. */
  made_at: z.number().int().positive(),
  /** True: never dropped by `prune`. */
  hold: z.boolean(),
  enc: z.string().min(1).max(256),
  ct: z.string().min(1).max(64_000_000),
});

const entrySchema = z.strictObject({
  alias: z.string().min(1),
  certificate: z.string().min(1),
  key: z.string().min(1).optional(),
});

const backupSchema = z.strictObject({
  renewal_id: z.string().regex(UUID),
  engine_id: z.string().regex(UUID),
  alias: z.string().min(1).max(255),
  /** Null for the backup of a creation (M29 C3a): the alias was in neither store. */
  old_fingerprint: z.string().regex(FINGERPRINT).nullable(),
  new_fingerprint: z.string().regex(FINGERPRINT),
  made_at: z.number().int().positive(),
  local: z.array(entrySchema),
  trusted: z.array(entrySchema),
  /**
   * Written when a roll back failed: the channels that were deployed before. A later roll
   * back of a person finds one of them undeployed and must not say that all is as before.
   */
  deployed_before: z.array(z.string().regex(UUID)).max(4000).optional(),
});
/** A backup, open in memory. Its keys never leave the gateway. */
export type StoreBackup = z.infer<typeof backupSchema>;

export interface StoreBackupsDeps {
  state: StateDir;
  orgId: string;
  gatewayId: string;
  /** This gateway's own sealing key, public half: base64url of 32 bytes. */
  sealingPublicKey: string;
  /** The raw private half, read when a backup is opened and not kept. */
  sealingPrivateKey: () => Uint8Array;
}

export class StoreBackups {
  readonly #deps: StoreBackupsDeps;

  constructor(deps: StoreBackupsDeps) {
    this.#deps = deps;
  }

  #name(renewalId: string): string {
    return `store-backup-${renewalId}.sealed`;
  }

  #binding(engineId: string, renewalId: string) {
    return { orgId: this.#deps.orgId, gatewayId: this.#deps.gatewayId, engineId, renewalId };
  }

  #header(renewalId: string): z.infer<typeof headerSchema> | undefined {
    const parsed = headerSchema.safeParse(
      this.#deps.state.readJson<unknown>(this.#name(renewalId)),
    );
    return parsed.success && parsed.data.renewal_id === renewalId ? parsed.data : undefined;
  }

  /** Seals and writes the backup. One per renewal: a second write replaces the first. */
  async put(backup: StoreBackup): Promise<void> {
    const checked = backupSchema.parse(backup);
    const plain = Buffer.from(JSON.stringify(checked), 'utf8');
    try {
      const sealed = await sealStoreBackup(
        fromBase64Url(this.#deps.sealingPublicKey),
        this.#binding(checked.engine_id, checked.renewal_id),
        plain,
      );
      const header: z.infer<typeof headerSchema> = {
        v: 1,
        renewal_id: checked.renewal_id,
        engine_id: checked.engine_id,
        made_at: checked.made_at,
        hold: false,
        ...sealed,
      };
      this.#deps.state.writePrivate(this.#name(checked.renewal_id), JSON.stringify(header));
    } finally {
      plain.fill(0);
    }
  }

  /**
   * The backup of one renewal of one engine. `missing`: there is no file. `unreadable`:
   * there is one and it does not open as that renewal's backup on this gateway.
   */
  async get(engineId: string, renewalId: string): Promise<StoreBackup | 'missing' | 'unreadable'> {
    if (!UUID.test(renewalId) || !UUID.test(engineId)) return 'missing';
    if (this.#deps.state.read(this.#name(renewalId)) === undefined) return 'missing';
    let plain: Uint8Array | undefined;
    try {
      const header = this.#header(renewalId);
      if (header === undefined || header.engine_id !== engineId) return 'unreadable';
      plain = await openStoreBackup(
        this.#deps.sealingPrivateKey(),
        this.#binding(engineId, renewalId),
        { enc: header.enc, ct: header.ct },
      );
      const backup = backupSchema.parse(JSON.parse(Buffer.from(plain).toString('utf8')));
      if (backup.renewal_id !== renewalId || backup.engine_id !== engineId) return 'unreadable';
      return backup;
    } catch {
      // One answer for every cause: cut short, edited, sealed for another gateway.
      return 'unreadable';
    } finally {
      plain?.fill(0);
    }
  }

  /** Marks a backup as never to be dropped, or frees it again. False: no readable header. */
  setHold(renewalId: string, hold: boolean): boolean {
    if (!UUID.test(renewalId)) return false;
    const header = this.#header(renewalId);
    if (header === undefined) return false;
    if (header.hold !== hold) {
      this.#deps.state.writePrivate(this.#name(renewalId), JSON.stringify({ ...header, hold }));
    }
    return true;
  }

  /** The renewals that have a backup here, by its header. An unreadable header: nulls. */
  list(): { renewalId: string; engineId: string | null; madeAt: number | null; hold: boolean }[] {
    let names: string[];
    try {
      names = fs.readdirSync(this.#deps.state.dir);
    } catch {
      return [];
    }
    const out: ReturnType<StoreBackups['list']> = [];
    for (const name of names) {
      const renewalId = FILE.exec(name)?.[1];
      if (renewalId === undefined) continue;
      const header = this.#header(renewalId);
      out.push({
        renewalId,
        engineId: header?.engine_id ?? null,
        madeAt: header?.made_at ?? null,
        hold: header?.hold ?? false,
      });
    }
    return out;
  }

  /**
   * Drops the backups of one engine beyond the newest 5. A backup marked `hold`, one of a
   * renewal in `unfinished`, and a file whose header cannot be read are never dropped here
   * (the last is somebody's to look at), and none of them counts towards the 5. Returns the
   * ids dropped.
   */
  prune(engineId: string, unfinished: ReadonlySet<string> = new Set()): string[] {
    const free = this.list()
      .filter((one) => one.engineId === engineId && !one.hold && !unfinished.has(one.renewalId))
      .sort((a, b) => (b.madeAt ?? 0) - (a.madeAt ?? 0));
    const gone: string[] = [];
    for (const { renewalId } of free.slice(STORE_BACKUPS_KEPT)) {
      const target = this.#deps.state.path(this.#name(renewalId));
      fs.rmSync(target, { force: true });
      if (!fs.existsSync(target)) gone.push(renewalId);
    }
    return gone;
  }
}
