/**
 * The gateway's own copy of one channel definition, made before `certificate.assign` writes
 * it (M29 C3b; openspec/changes/m29-assign-certificate-person, design.md "One command, not a
 * chain"). It is what the roll back puts back, also after a restart. It never leaves the
 * gateway and is never named in a result beyond the assignment's id. The person's long-term
 * record is the hub's own channel backup, made before the command.
 *
 * One file per assignment, `assign-backup-<assignment id>.sealed`, mode 0600, written
 * atomically, beside the store backups. The header (ids, the time, `hold`) is in clear so
 * that old copies can be dropped without being opened; everything else is sealed with HPKE
 * to this gateway's own sealing key under the purpose `fivo.certificate-assign-backup.v1`,
 * bound to the organization, the gateway, the engine and the assignment.
 *
 * Kept: the last 5 per engine. Never dropped: the copy of an assignment whose journal is
 * unfinished (the caller names those) and one marked `hold` (it ended `rollback_failed`).
 */
import fs from 'node:fs';
import { z } from 'zod';
import {
  BACKUP_LIMITS,
  fromBase64Url,
  openAssignBackup,
  sealAssignBackup,
  tlsAssignmentSchema,
} from '@fivo/protocol';
import type { StateDir } from './state';

const UUID_TEXT = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
const UUID = new RegExp(`^${UUID_TEXT}$`);
const FILE = new RegExp(`^assign-backup-(${UUID_TEXT})\\.sealed$`);

/** How many copies of one engine are kept. */
export const ASSIGN_BACKUPS_KEPT = 5;

const headerSchema = z.strictObject({
  v: z.literal(1),
  assignment_id: z.string().regex(UUID),
  engine_id: z.string().regex(UUID),
  /** Epoch milliseconds, hub time. */
  made_at: z.number().int().positive(),
  /** True: never dropped by `prune`. */
  hold: z.boolean(),
  enc: z.string().min(1).max(256),
  ct: z.string().min(1).max(64_000_000),
});

const backupSchema = z.strictObject({
  assignment_id: z.string().regex(UUID),
  engine_id: z.string().regex(UUID),
  channel_id: z.string().regex(UUID),
  /** The revision the definition was read at. */
  revision: z.number().int().min(0),
  /** The definition as read, whole: the text the roll back puts back. */
  definition: z.string().min(2).max(BACKUP_LIMITS.maxDefinitionBytes),
  /** What was to be written: aliases and options. The roll back builds from it again. */
  tls: tlsAssignmentSchema,
  made_at: z.number().int().positive(),
});
/** A copy, open in memory. */
export type AssignBackup = z.infer<typeof backupSchema>;

export interface AssignBackupsDeps {
  state: StateDir;
  orgId: string;
  gatewayId: string;
  sealingPublicKey: string;
  sealingPrivateKey: () => Uint8Array;
}

export class AssignBackups {
  readonly #deps: AssignBackupsDeps;

  constructor(deps: AssignBackupsDeps) {
    this.#deps = deps;
  }

  #name(assignmentId: string): string {
    return `assign-backup-${assignmentId}.sealed`;
  }

  #binding(engineId: string, assignmentId: string) {
    return {
      orgId: this.#deps.orgId,
      gatewayId: this.#deps.gatewayId,
      engineId,
      renewalId: assignmentId,
    };
  }

  #header(assignmentId: string): z.infer<typeof headerSchema> | undefined {
    const parsed = headerSchema.safeParse(
      this.#deps.state.readJson<unknown>(this.#name(assignmentId)),
    );
    return parsed.success && parsed.data.assignment_id === assignmentId ? parsed.data : undefined;
  }

  /** Seals and writes the copy. One per assignment: a second write replaces the first. */
  async put(backup: AssignBackup): Promise<void> {
    const checked = backupSchema.parse(backup);
    const plain = Buffer.from(JSON.stringify(checked), 'utf8');
    try {
      const sealed = await sealAssignBackup(
        fromBase64Url(this.#deps.sealingPublicKey),
        this.#binding(checked.engine_id, checked.assignment_id),
        plain,
      );
      const header: z.infer<typeof headerSchema> = {
        v: 1,
        assignment_id: checked.assignment_id,
        engine_id: checked.engine_id,
        made_at: checked.made_at,
        hold: false,
        ...sealed,
      };
      this.#deps.state.writePrivate(this.#name(checked.assignment_id), JSON.stringify(header));
    } finally {
      plain.fill(0);
    }
  }

  /** `missing`: no file. `unreadable`: one that does not open as that assignment's copy. */
  async get(
    engineId: string,
    assignmentId: string,
  ): Promise<AssignBackup | 'missing' | 'unreadable'> {
    if (!UUID.test(assignmentId) || !UUID.test(engineId)) return 'missing';
    if (this.#deps.state.read(this.#name(assignmentId)) === undefined) return 'missing';
    let plain: Uint8Array | undefined;
    try {
      const header = this.#header(assignmentId);
      if (header === undefined || header.engine_id !== engineId) return 'unreadable';
      plain = await openAssignBackup(
        this.#deps.sealingPrivateKey(),
        this.#binding(engineId, assignmentId),
        { enc: header.enc, ct: header.ct },
      );
      const backup = backupSchema.parse(JSON.parse(Buffer.from(plain).toString('utf8')));
      if (backup.assignment_id !== assignmentId || backup.engine_id !== engineId) {
        return 'unreadable';
      }
      return backup;
    } catch {
      return 'unreadable';
    } finally {
      plain?.fill(0);
    }
  }

  /** Marks a copy as never to be dropped, or frees it again. False: no readable header. */
  setHold(assignmentId: string, hold: boolean): boolean {
    if (!UUID.test(assignmentId)) return false;
    const header = this.#header(assignmentId);
    if (header === undefined) return false;
    if (header.hold !== hold) {
      this.#deps.state.writePrivate(this.#name(assignmentId), JSON.stringify({ ...header, hold }));
    }
    return true;
  }

  /**
   * Drops the copies of one engine beyond the newest 5. One on hold, one of an assignment in
   * `unfinished` and a file whose header cannot be read are never dropped and do not count.
   */
  prune(engineId: string, unfinished: ReadonlySet<string> = new Set()): string[] {
    let names: string[];
    try {
      names = fs.readdirSync(this.#deps.state.dir);
    } catch {
      return [];
    }
    const free: { id: string; madeAt: number }[] = [];
    for (const name of names) {
      const id = FILE.exec(name)?.[1];
      const header = id === undefined ? undefined : this.#header(id);
      if (id === undefined || header === undefined) continue;
      if (header.engine_id !== engineId || header.hold || unfinished.has(id)) continue;
      free.push({ id, madeAt: header.made_at });
    }
    free.sort((a, b) => b.madeAt - a.madeAt);
    const gone: string[] = [];
    for (const { id } of free.slice(ASSIGN_BACKUPS_KEPT)) {
      const target = this.#deps.state.path(this.#name(id));
      fs.rmSync(target, { force: true });
      if (!fs.existsSync(target)) gone.push(id);
    }
    return gone;
  }
}
