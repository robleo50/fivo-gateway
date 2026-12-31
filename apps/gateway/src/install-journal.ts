/**
 * The journal of an install or a rollback of a certificate renewal (M15 R3, tasks 4.3 and
 * 4.12; design.md "Rollback"). It is written before the first PUT and names the step
 * reached, so that a gateway that starts and finds one unfinished rolls back before it takes
 * any command for that engine, and answers for the interrupted command.
 *
 * One file per engine (one install or rollback runs on an engine at a time),
 * `install-journal-<engine id>.sealed`, mode 0600, written atomically at every step. It holds
 * ids, the alias, fingerprints, the step, the channels with the state each had, and the
 * command id: no PEM and no key (the schema is strict and has no field for one). It is
 * sealed all the same, under a purpose string of its own
 * (`fivo.certificate-install-journal.v1`), bound to the organization, the gateway, the
 * engine and the renewal. The header (engine and renewal id) is in clear.
 *
 * A journal that cannot be read is never deleted here: `read` answers `unreadable`, the
 * caller blocks installs on that engine and logs a fixed code, and a person looks at it.
 */
import fs from 'node:fs';
import { z } from 'zod';
import { fromBase64Url, openInstallJournal, sealInstallJournal } from '@fivo/protocol';
import type { StateDir } from './state';

const UUID_TEXT = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
const UUID = new RegExp(`^${UUID_TEXT}$`);
const FILE = new RegExp(`^install-journal-(${UUID_TEXT})\\.sealed$`);
const FINGERPRINT = /^[0-9a-f]{64}$/;
/** What a probe saw before an assignment: a fingerprint, nothing, or no probe at all. */
const PRESENTED = /^([0-9a-f]{64}|none|not_probed)$/;

/**
 * The steps a journal names, in order. `started`: written, no PUT sent yet. `local_put` and
 * `trusted_put`: that PUT is about to be sent, so from here on the store may have been
 * written. `rollback`: the roll back has begun.
 */
export const INSTALL_JOURNAL_STEPS = [
  'started',
  /** M29 C3b: the PUT of the channel definition of an assignment is about to be sent. */
  'channel_put',
  'local_put',
  'trusted_put',
  'readback',
  'redeploy',
  'verify',
  'rollback',
] as const;
export type InstallJournalStep = (typeof INSTALL_JOURNAL_STEPS)[number];

const headerSchema = z.strictObject({
  v: z.literal(1),
  engine_id: z.string().regex(UUID),
  renewal_id: z.string().regex(UUID),
  enc: z.string().min(1).max(256),
  ct: z.string().min(1).max(2_000_000),
});

const journalSchema = z.strictObject({
  engine_id: z.string().regex(UUID),
  renewal_id: z.string().regex(UUID),
  /** The command that started it: the one the answer is for. */
  command_id: z.string().min(1).max(128),
  /** `create` (M29 C3a): a new entry was being added; `renewal_id` is the creation's id. */
  /**
   * `assign` (M29 C3b): the TLS settings of one connector were being written; `renewal_id`
   * is the assignment's id, `alias` the first alias it names (or `-`), and the two
   * fingerprints are the digests of the connector's TLS settings before and as built.
   */
  /**
   * `hand` (M29 C4): one store was being written by an import of a trusted certificate, a
   * removal or its undo; `renewal_id` is the action's id. At start both stores are put back
   * as the action's backup holds them.
   */
  kind: z.enum(['install', 'rollback', 'create', 'assign', 'hand']),
  alias: z.string().min(1).max(255),
  /** Null for a `create`: nothing was there before. */
  old_fingerprint: z.string().regex(FINGERPRINT).nullable(),
  new_fingerprint: z.string().regex(FINGERPRINT),
  /** Only for an `assign`: ids, fixed words and fingerprints. Never a part of a definition. */
  assign: z
    .strictObject({
      channel_id: z.string().regex(UUID),
      meta_data_id: z.number().int().min(0),
      /** The channel's state before anything. */
      state: z.enum(['STARTED', 'PAUSED', 'STOPPED', 'UNDEPLOYED']),
      presented_before: z.string().regex(PRESENTED),
      /** The fingerprint the listener is to present after it; null when none is assigned. */
      assigned: z.string().regex(FINGERPRINT).nullable(),
      /** M35 F2a: a sender a fix job paused; its roll back does not redeploy it. */
      paused_by_job: z.literal(true).optional(),
    })
    .optional(),
  step: z.enum(INSTALL_JOURNAL_STEPS),
  /** Whether the trusted store is written as well. */
  trusted_changed: z.boolean(),
  /** The deployed channels to redeploy, each with the state it had before anything. */
  channels: z
    .array(
      z.strictObject({
        channel_id: z.string().regex(UUID),
        state: z.enum(['STARTED', 'PAUSED', 'STOPPED']),
        /** True once its redeploy was about to be sent. */
        redeploy_begun: z.boolean(),
        /**
         * What was saved when the command began: the channel's revision (an install's and a
         * person's roll back; an assignment has its sealed copy) and a digest of the code
         * templates linked to it. A channel that is not deployed shows neither, and a roll
         * back deploys one again only when both are the same. Not there (an older gateway's
         * journal, or it could not be read): not known, so it is not deployed.
         */
        revision: z.number().int().min(0).optional(),
        templates: z.string().regex(FINGERPRINT).optional(),
      }),
    )
    .max(2000),
  /** Epoch milliseconds, hub time. */
  started_at: z.number().int().positive(),
  /** When `step` was written, hub time. Tells a PUT that may still land from an old one. */
  step_at: z.number().int().positive().optional(),
});
export type InstallJournal = z.infer<typeof journalSchema>;

export interface InstallJournalsDeps {
  state: StateDir;
  orgId: string;
  gatewayId: string;
  sealingPublicKey: string;
  sealingPrivateKey: () => Uint8Array;
}

export class InstallJournals {
  readonly #deps: InstallJournalsDeps;

  constructor(deps: InstallJournalsDeps) {
    this.#deps = deps;
  }

  #name(engineId: string): string {
    return `install-journal-${engineId}.sealed`;
  }

  #binding(engineId: string, renewalId: string) {
    return { orgId: this.#deps.orgId, gatewayId: this.#deps.gatewayId, engineId, renewalId };
  }

  /** Seals and writes the journal of its engine, in place of the one before. */
  async write(journal: InstallJournal): Promise<void> {
    const checked = journalSchema.parse(journal);
    const sealed = await sealInstallJournal(
      fromBase64Url(this.#deps.sealingPublicKey),
      this.#binding(checked.engine_id, checked.renewal_id),
      Buffer.from(JSON.stringify(checked), 'utf8'),
    );
    const header: z.infer<typeof headerSchema> = {
      v: 1,
      engine_id: checked.engine_id,
      renewal_id: checked.renewal_id,
      ...sealed,
    };
    this.#deps.state.writePrivate(this.#name(checked.engine_id), JSON.stringify(header));
  }

  /**
   * The journal of one engine. `missing`: nothing is unfinished there. `unreadable`: a file
   * is there and does not open as that engine's journal on this gateway.
   */
  async read(engineId: string): Promise<InstallJournal | 'missing' | 'unreadable'> {
    if (!UUID.test(engineId)) return 'missing';
    const text = this.#deps.state.read(this.#name(engineId));
    if (text === undefined) return 'missing';
    try {
      const header = headerSchema.parse(JSON.parse(text));
      if (header.engine_id !== engineId) return 'unreadable';
      const plain = await openInstallJournal(
        this.#deps.sealingPrivateKey(),
        this.#binding(engineId, header.renewal_id),
        { enc: header.enc, ct: header.ct },
      );
      const journal = journalSchema.parse(JSON.parse(Buffer.from(plain).toString('utf8')));
      if (journal.engine_id !== engineId || journal.renewal_id !== header.renewal_id) {
        return 'unreadable';
      }
      return journal;
    } catch {
      return 'unreadable';
    }
  }

  /** Removes the journal of one engine: its install or rollback is finished and answered. */
  remove(engineId: string): void {
    if (!UUID.test(engineId)) return;
    fs.rmSync(this.#deps.state.path(this.#name(engineId)), { force: true });
  }

  /**
   * The engines that have a journal file, with the renewal its clear header names (null when
   * the header cannot be read). Needs no key: used at start and to keep backups.
   */
  list(): { engineId: string; renewalId: string | null }[] {
    let names: string[];
    try {
      names = fs.readdirSync(this.#deps.state.dir);
    } catch {
      return [];
    }
    const out: { engineId: string; renewalId: string | null }[] = [];
    for (const name of names) {
      const engineId = FILE.exec(name)?.[1];
      if (engineId === undefined) continue;
      const header = headerSchema.safeParse(this.#deps.state.readJson<unknown>(name));
      out.push({
        engineId,
        renewalId:
          header.success && header.data.engine_id === engineId ? header.data.renewal_id : null,
      });
    }
    return out;
  }
}
