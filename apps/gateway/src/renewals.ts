/**
 * The renewal commands that change nothing on the engine (M15 R2, openspec/changes/
 * m15-self-signed-cert-renewal, design.md "Commands", "Prepare"):
 *
 *   certificate.prepare_renewal  reads the store, checks the old certificate from the store
 *                                itself, makes the new key and certificate, seals them.
 *   certificate.export_public    answers the new PUBLIC certificate of a pending pair.
 *   certificate.discard_renewal  deletes a pending pair.
 *
 * The order of the checks, after the runner's own (signature; organization, gateway and
 * engine; deadline; replay), each with its refusal:
 *   1. a renewal tool this gateway runs               tool_not_allowed
 *   2. the issuer mark: prepare and discard only with
 *      `issued_by: system`, export only with no mark  tool_not_allowed
 *   3. the arguments, strictly                        bad_args
 * Install and rollback (R3, cert-install.ts) change the engine and have more checks, in this
 * order, each before anything is read:
 *   2. the issuer mark: install only `system`,
 *      rollback only with no mark                     tool_not_allowed
 *   3. the arguments, strictly                        bad_args
 *   4. channel controls on for the engine             controls_disabled
 *   5. an install whose trigger is `automatic`: the
 *      engine's level in the signed config at change
 *      or full                                        agent_level
 *   6. no install or roll back running or unfinished
 *      on the engine (the gateway decides this itself:
 *      a roll back may outlive its command)           renewal_running
 *   7. an install: no gateway update staged or
 *      running here                                   update_running
 * `certificate.create` (M29 C3a) changes the engine's local store: only with no issuer mark
 * (a person's), then 3, 4, 6 and 7 as above; there is no automatic creation.
 * `certificate.assign` (M29 C3b) writes one channel's definition and redeploys it: exactly the
 * checks of a creation, in the same order; the time left is checked first in the run.
 *
 * Secrets: the store's PEM bodies and keys, and the new key, exist only in local variables
 * of `#prepare` and inside renewal-key.ts, and on disk only sealed (renewal-store.ts). A
 * result carries a fingerprint, dates, a key type and a size; the export's carries the one
 * public certificate. A log line carries ids and fixed codes.
 */
import { X509Certificate } from 'node:crypto';
import { KeyedStoreError, rawPluginStores, readKeyedStores } from '@fivo/engine-connector';
import type { EngineSession, KeyedStoreEntry } from '@fivo/engine-connector';
import {
  CERT_ASSIGN_TOOL,
  CERT_LISTENER_HANDSHAKE_TOOL,
  CertListenerHandshakeArgsSchema,
  CERT_CREATE_TOOL,
  CERT_HAND_REQUEST_MAX_DAYS,
  CERT_HAND_TOOLS,
  CERT_RENEWAL_TOOLS,
  CertAssignArgsSchema,
  CertCancelRequestArgsSchema,
  CertCreateArgsSchema,
  CertDiscardRenewalArgsSchema,
  CertExportPublicArgsSchema,
  CertInstallRenewalArgsSchema,
  CertImportKeyedArgsSchema,
  CertImportTrustedArgsSchema,
  CertInstallSignedArgsSchema,
  CertRemoveArgsSchema,
  CertUndoRemoveArgsSchema,
  CertPrepareRenewalArgsSchema,
  CertRequestArgsSchema,
  CertRollbackRenewalArgsSchema,
  READ_LIMITS,
  isCertHandTool,
} from '@fivo/protocol';
import type {
  CertHandAnswer,
  CertHandAnswerCode,
  CommandBody,
  EngineConfig,
  Payload,
  RefusalReason,
} from '@fivo/protocol';
import type { CertInstaller } from './cert-install';
import type { Logger } from './log';
import {
  RenewalKeyError,
  fingerprintOf,
  firstCertificate,
  inspectOld,
  makeRenewalPair,
} from './renewal-key';
import type { PendingPair, RenewalStore } from './renewal-store';
import type { KeptRequestKey, RequestKeys } from './request-keys';
import { makeSigningRequest } from './signing-request';
import { toPem } from './state';

type Outcome = Omit<Payload<'result'>, 'command_id' | 'at'>;

const RUN = [
  CERT_RENEWAL_TOOLS.prepare,
  CERT_RENEWAL_TOOLS.exportPublic,
  CERT_RENEWAL_TOOLS.discard,
] as const;
type RunTool = (typeof RUN)[number];

const ARGS = {
  [CERT_RENEWAL_TOOLS.prepare]: CertPrepareRenewalArgsSchema,
  [CERT_RENEWAL_TOOLS.exportPublic]: CertExportPublicArgsSchema,
  [CERT_RENEWAL_TOOLS.discard]: CertDiscardRenewalArgsSchema,
} as const;

export interface RenewalRunnerDeps {
  session: (engineId: string) => EngineSession | undefined;
  store: RenewalStore;
  now: () => number;
  log: Logger;
  /**
   * M15 R3: the install and roll back runner. Without it `certificate.install_renewal` and
   * `certificate.rollback_renewal` are refused with `tool_not_allowed`.
   */
  installer?: CertInstaller;
  /**
   * M29 C4: the kept keys of open signing requests. Without it the commands by hand are
   * refused with `tool_not_allowed`.
   */
  requestKeys?: RequestKeys;
  /** True while a gateway update is staged or running here. */
  updateOpen?: () => boolean;
  /** Called once an install or roll back is answered: the passes of task 4.6. */
  afterRenewal?: (engineId: string) => void;
}

/** The engine's agent control levels at which Fivo's worker may install by itself. */
const AUTOMATIC_LEVELS: readonly string[] = ['change', 'full'];

export class RenewalRunner {
  readonly #deps: RenewalRunnerDeps;

  constructor(deps: RenewalRunnerDeps) {
    this.#deps = deps;
  }

  /** The checks of the header. Reads nothing of the engine and writes nothing. */
  check(
    tool: string,
    args: Record<string, unknown>,
    issuedBy: CommandBody['issued_by'],
    engine?: EngineConfig,
  ): RefusalReason | undefined {
    // M29 C3a: a new certificate. Only a person's (no issuer mark: never the system's, never
    // an agent's), strict arguments, controls on, one certificate write at a time on the
    // engine, and no gateway update staged or running.
    // M29 C3b: an assignment. The same checks in the same order: it writes one channel and
    // redeploys it, so it is a person's only and never runs beside other certificate work.
    if (tool === CERT_CREATE_TOOL || tool === CERT_ASSIGN_TOOL) {
      const { installer } = this.#deps;
      if (installer === undefined || engine === undefined) return 'tool_not_allowed';
      if (issuedBy !== undefined) return 'tool_not_allowed';
      const schema = tool === CERT_ASSIGN_TOOL ? CertAssignArgsSchema : CertCreateArgsSchema;
      if (!schema.safeParse(args).success) return 'bad_args';
      if (!engine.controls_enabled) return 'controls_disabled';
      if (installer.busy(engine.engine_id) !== undefined) return 'renewal_running';
      if (this.#deps.updateOpen?.() === true) return 'update_running';
      return undefined;
    }
    // M35 F2a: one handshake with one listener. It changes nothing, so it runs beside other
    // certificate work; a person's only (no issuer mark), strict arguments.
    if (tool === CERT_LISTENER_HANDSHAKE_TOOL) {
      if (this.#deps.installer === undefined || engine === undefined) return 'tool_not_allowed';
      if (issuedBy !== undefined) return 'tool_not_allowed';
      if (!CertListenerHandshakeArgsSchema.safeParse(args).success) return 'bad_args';
      return undefined;
    }
    // M29 C4: the commands by hand. A person's only (no issuer mark), strict arguments,
    // controls on. The install of a signed certificate writes the store, so it never runs
    // beside other certificate work or a gateway update; a request and its cancelling write
    // nothing on the engine.
    if (isCertHandTool(tool)) {
      const { installer, requestKeys } = this.#deps;
      if (requestKeys === undefined || engine === undefined) return 'tool_not_allowed';
      if (issuedBy !== undefined) return 'tool_not_allowed';
      const schema =
        tool === CERT_HAND_TOOLS.request
          ? CertRequestArgsSchema
          : tool === CERT_HAND_TOOLS.cancelRequest
            ? CertCancelRequestArgsSchema
            : tool === CERT_HAND_TOOLS.installSigned
              ? CertInstallSignedArgsSchema
              : tool === CERT_HAND_TOOLS.importKeyed
                ? CertImportKeyedArgsSchema
                : tool === CERT_HAND_TOOLS.importTrusted
                  ? CertImportTrustedArgsSchema
                  : tool === CERT_HAND_TOOLS.remove
                    ? CertRemoveArgsSchema
                    : CertUndoRemoveArgsSchema;
      if (!schema.safeParse(args).success) return 'bad_args';
      if (!engine.controls_enabled) return 'controls_disabled';
      // Everything but a request and its cancelling writes the engine's store.
      if (tool !== CERT_HAND_TOOLS.request && tool !== CERT_HAND_TOOLS.cancelRequest) {
        if (installer === undefined) return 'tool_not_allowed';
        if (installer.busy(engine.engine_id) !== undefined) return 'renewal_running';
        if (this.#deps.updateOpen?.() === true) return 'update_running';
      }
      return undefined;
    }
    if (tool === CERT_RENEWAL_TOOLS.install || tool === CERT_RENEWAL_TOOLS.rollback) {
      const { installer } = this.#deps;
      if (installer === undefined || engine === undefined) return 'tool_not_allowed';
      const install = tool === CERT_RENEWAL_TOOLS.install;
      if (install ? issuedBy !== 'system' : issuedBy !== undefined) return 'tool_not_allowed';
      const parsed = install
        ? CertInstallRenewalArgsSchema.safeParse(args)
        : CertRollbackRenewalArgsSchema.safeParse(args);
      if (!parsed.success) return 'bad_args';
      if (!engine.controls_enabled) return 'controls_disabled';
      if (
        install &&
        (parsed.data as { trigger?: string }).trigger === 'automatic' &&
        !AUTOMATIC_LEVELS.includes(engine.agent_control_level)
      ) {
        return 'agent_level';
      }
      if (installer.busy(engine.engine_id) !== undefined) return 'renewal_running';
      if (install && this.#deps.updateOpen?.() === true) return 'update_running';
      return undefined;
    }
    if (!(RUN as readonly string[]).includes(tool)) return 'tool_not_allowed';
    const known = tool as RunTool;
    const person = known === CERT_RENEWAL_TOOLS.exportPublic;
    if (person ? issuedBy !== undefined : issuedBy !== 'system') return 'tool_not_allowed';
    if (!ARGS[known].safeParse(args).success) return 'bad_args';
    return undefined;
  }

  /** Deletes what is due. Called at start, on a timer and before every command. */
  sweep(): void {
    for (const renewalId of this.#deps.store.sweep()) {
      this.#deps.log.info('renewal.pending_deleted', { renewal_id: renewalId, code: 'keep_until' });
    }
    for (const requestId of this.#deps.requestKeys?.sweep() ?? []) {
      this.#deps.log.info('certificate.request_key_deleted', {
        request_id: requestId,
        code: 'keep_until',
      });
    }
  }

  /**
   * Called after the result of a command is in the disk queue. For an install or a roll
   * back: the journal goes, the engine is free again, and the passes of task 4.6 start.
   */
  settled(engineId: string, commandId: string): void {
    if (this.#deps.installer?.settle(engineId, commandId) === true) {
      this.#deps.afterRenewal?.(engineId);
    }
  }

  async run(
    engineId: string,
    tool: string,
    args: Record<string, unknown>,
    command?: { id: string; deadline: number },
  ): Promise<Outcome> {
    this.sweep();
    try {
      if (tool === CERT_CREATE_TOOL) {
        const { installer } = this.#deps;
        if (installer === undefined || command === undefined) {
          return { status: 'refused', reason: 'tool_not_allowed' };
        }
        const parsed = CertCreateArgsSchema.safeParse(args);
        if (!parsed.success) return { status: 'refused', reason: 'bad_args' };
        return await installer.create(engineId, command, parsed.data);
      }
      if (tool === CERT_ASSIGN_TOOL) {
        const { installer } = this.#deps;
        if (installer === undefined || command === undefined) {
          return { status: 'refused', reason: 'tool_not_allowed' };
        }
        const parsed = CertAssignArgsSchema.safeParse(args);
        if (!parsed.success) return { status: 'refused', reason: 'bad_args' };
        return await installer.assign(engineId, command, parsed.data);
      }
      if (tool === CERT_LISTENER_HANDSHAKE_TOOL) {
        const { installer } = this.#deps;
        if (installer === undefined) return { status: 'refused', reason: 'tool_not_allowed' };
        const parsed = CertListenerHandshakeArgsSchema.safeParse(args);
        if (!parsed.success) return { status: 'refused', reason: 'bad_args' };
        return await installer.handshake(engineId, parsed.data);
      }
      if (tool === CERT_HAND_TOOLS.request) return await this.#request(engineId, args);
      if (tool === CERT_HAND_TOOLS.cancelRequest) return await this.#cancelRequest(engineId, args);
      if (
        tool === CERT_HAND_TOOLS.importTrusted ||
        tool === CERT_HAND_TOOLS.remove ||
        tool === CERT_HAND_TOOLS.undoRemove
      ) {
        const { installer } = this.#deps;
        if (installer === undefined || command === undefined) {
          return { status: 'refused', reason: 'tool_not_allowed' };
        }
        if (tool === CERT_HAND_TOOLS.importTrusted) {
          const parsed = CertImportTrustedArgsSchema.safeParse(args);
          if (!parsed.success) return { status: 'refused', reason: 'bad_args' };
          return await installer.importTrusted(engineId, command, parsed.data);
        }
        if (tool === CERT_HAND_TOOLS.remove) {
          const parsed = CertRemoveArgsSchema.safeParse(args);
          if (!parsed.success) return { status: 'refused', reason: 'bad_args' };
          return await installer.remove(engineId, command, parsed.data);
        }
        const parsed = CertUndoRemoveArgsSchema.safeParse(args);
        if (!parsed.success) return { status: 'refused', reason: 'bad_args' };
        return await installer.undoRemove(engineId, command, parsed.data);
      }
      if (tool === CERT_HAND_TOOLS.importKeyed) {
        const { installer } = this.#deps;
        if (installer === undefined || command === undefined) {
          return { status: 'refused', reason: 'tool_not_allowed' };
        }
        const parsed = CertImportKeyedArgsSchema.safeParse(args);
        if (!parsed.success) return { status: 'refused', reason: 'bad_args' };
        return await installer.importKeyed(engineId, command, parsed.data);
      }
      if (tool === CERT_HAND_TOOLS.installSigned) {
        const { installer } = this.#deps;
        if (installer === undefined || command === undefined) {
          return { status: 'refused', reason: 'tool_not_allowed' };
        }
        const parsed = CertInstallSignedArgsSchema.safeParse(args);
        if (!parsed.success) return { status: 'refused', reason: 'bad_args' };
        return await installer.installSigned(engineId, command, parsed.data);
      }
      if (tool === CERT_RENEWAL_TOOLS.install || tool === CERT_RENEWAL_TOOLS.rollback) {
        const { installer } = this.#deps;
        if (installer === undefined || command === undefined) {
          return { status: 'refused', reason: 'tool_not_allowed' };
        }
        if (tool === CERT_RENEWAL_TOOLS.install) {
          const parsed = CertInstallRenewalArgsSchema.safeParse(args);
          if (!parsed.success) return { status: 'refused', reason: 'bad_args' };
          return await installer.install(engineId, command, parsed.data);
        }
        const parsed = CertRollbackRenewalArgsSchema.safeParse(args);
        if (!parsed.success) return { status: 'refused', reason: 'bad_args' };
        return await installer.rollback(engineId, command, parsed.data);
      }
      if (tool === CERT_RENEWAL_TOOLS.prepare) return await this.#prepare(engineId, args);
      if (tool === CERT_RENEWAL_TOOLS.exportPublic) return await this.#export(engineId, args);
      if (tool === CERT_RENEWAL_TOOLS.discard) return this.#discard(args);
      return { status: 'refused', reason: 'tool_not_allowed' };
    } catch (error) {
      // A fixed code only. Nothing of an error's text is kept: it could quote what it read.
      const code =
        error instanceof RenewalKeyError || error instanceof KeyedStoreError
          ? error.code
          : 'engine_error';
      this.#deps.log.warn('renewal.failed', { engine_id: engineId, tool, code });
      return { status: 'failed', reason: code };
    }
  }

  async #prepare(engineId: string, raw: Record<string, unknown>): Promise<Outcome> {
    const parsed = CertPrepareRenewalArgsSchema.safeParse(raw);
    if (!parsed.success) return { status: 'refused', reason: 'bad_args' };
    const args = parsed.data;
    const { store, log } = this.#deps;
    const keepUntil = Date.parse(args.keep_until);

    // The same renewal asked again (its first answer was lost): the pair made then is
    // answered again. A second key is never made for one renewal.
    const kept = await store.get(engineId, args.renewal_id);
    if (kept !== 'missing') {
      if (
        kept !== 'unreadable' &&
        kept.alias === args.alias &&
        kept.old_fingerprint === args.old_fingerprint
      ) {
        log.info('renewal.prepare_repeated', { engine_id: engineId, renewal_id: args.renewal_id });
        return { status: 'ok', data: answerOf(kept) };
      }
      store.delete(args.renewal_id);
    }

    const session = this.#deps.session(engineId);
    if (session === undefined) return { status: 'failed', reason: 'engine_not_ready' };
    // Both stores, with their keys, into this function's memory only.
    const stores = await readKeyedStores(() => rawPluginStores(session, READ_LIMITS));

    // From the store itself, never from Fivo's stored row: exactly one entry has the alias,
    // it holds the fingerprint asked about, and no other alias holds the same certificate.
    const named = stores.local.filter((entry) => entry.alias === args.alias);
    if (named.length === 0) return { status: 'failed', reason: 'alias_not_found' };
    if (named.length > 1) return { status: 'failed', reason: 'alias_ambiguous' };
    const entry = named[0] as KeyedStoreEntry;
    const first = firstCertificate(entry.certificate);
    if (first === undefined) return { status: 'failed', reason: 'certificate_unreadable' };
    if (fingerprintOf(first.certificate) !== args.old_fingerprint) {
      return { status: 'failed', reason: 'fingerprint_mismatch' };
    }
    const shared = stores.local.some((other) => {
      if (other === entry) return false;
      const theirs = firstCertificate(other.certificate);
      return theirs !== undefined && fingerprintOf(theirs.certificate) === args.old_fingerprint;
    });
    if (shared) return { status: 'failed', reason: 'alias_shared' };

    // One certificate, an unencrypted key that is its own, self-signed (renewal-key.ts).
    const old = inspectOld(entry.certificate, entry.key);
    // The length of validity is the old certificate's own, not what the command says.
    if (old.validityDays !== args.validity_days) {
      return { status: 'failed', reason: 'validity_mismatch' };
    }

    const now = this.#deps.now();
    const made = await makeRenewalPair(old, { validityDays: old.validityDays, now });
    const pair: PendingPair = {
      renewal_id: args.renewal_id,
      engine_id: engineId,
      alias: args.alias,
      old_fingerprint: args.old_fingerprint,
      new_fingerprint: made.fingerprint,
      certificate_pem: made.certificatePem,
      key_pem: made.keyPem,
      not_before: made.notBefore,
      not_after: made.notAfter,
      key_algorithm: made.keyAlgorithm,
      key_size: made.keySize,
      keep_until: keepUntil,
      made_at: now,
    };
    // An earlier renewal of the same alias that ended without its discard arriving: its
    // pair goes now, so that one alias never has two pending keys.
    for (const other of store.list()) {
      if (other.renewalId === args.renewal_id || other.engineId !== engineId) continue;
      const theirs = await store.get(engineId, other.renewalId);
      if (theirs !== 'missing' && theirs !== 'unreadable' && theirs.alias === args.alias) {
        store.delete(other.renewalId);
        log.info('renewal.pending_deleted', { renewal_id: other.renewalId, code: 'superseded' });
      }
    }
    try {
      await store.put(pair);
    } catch {
      return { status: 'failed', reason: 'seal_failed' };
    }
    log.info('renewal.prepared', {
      engine_id: engineId,
      renewal_id: args.renewal_id,
      key_algorithm: made.keyAlgorithm,
      key_size: made.keySize,
      validity_days: old.validityDays,
      dropped_extensions: made.droppedExtensions,
    });
    return { status: 'ok', data: answerOf(pair) };
  }

  /**
   * M29 C4: makes the key pair and the signing request, keeps the key sealed, and answers
   * the request's text and the SHA-256 of its public key: both public. Reads and writes
   * nothing on the engine. The same request asked again (its first answer was lost) is
   * answered again from what was kept: a second key is never made for one request.
   */
  async #request(engineId: string, raw: Record<string, unknown>): Promise<Outcome> {
    const parsed = CertRequestArgsSchema.safeParse(raw);
    const keys = this.#deps.requestKeys;
    if (!parsed.success) return { status: 'refused', reason: 'bad_args' };
    if (keys === undefined) return { status: 'refused', reason: 'tool_not_allowed' };
    const args = parsed.data;
    const now = this.#deps.now();
    // Never longer than the gateway's own limit, whatever the command says.
    const keepUntil = Math.min(
      Date.parse(args.keep_until),
      now + CERT_HAND_REQUEST_MAX_DAYS * 86_400_000,
    );
    if (keepUntil <= now) return handFailed('time_short');
    const had = await keys.get(engineId, args.action_id);
    if (had === 'unreadable') return handFailed('request_unreadable');
    if (had !== 'missing') {
      if (had.alias !== args.alias) return handFailed('request_exists');
      this.#deps.log.info('certificate.request_repeated', {
        engine_id: engineId,
        request_id: args.action_id,
      });
      return { status: 'ok', data: handRequested(had) };
    }
    let made;
    try {
      made = await makeSigningRequest(args);
    } catch {
      return handFailed('generation_failed');
    }
    const kept: KeptRequestKey = {
      request_id: args.action_id,
      engine_id: engineId,
      alias: args.alias,
      key_pem: made.keyPem,
      csr_pem: made.csrPem,
      public_key_sha256: made.publicKeySha256,
      key_algorithm: made.keyAlgorithm,
      key_size: made.keySize,
      keep_until: keepUntil,
      made_at: now,
    };
    try {
      await keys.put(kept);
    } catch {
      return handFailed('seal_failed');
    }
    this.#deps.log.info('certificate.request_made', {
      engine_id: engineId,
      request_id: args.action_id,
      key_algorithm: made.keyAlgorithm,
      key_size: made.keySize,
    });
    return { status: 'ok', data: handRequested(kept) };
  }

  /** M29 C4: deletes the kept key of a request. Done also when no key was there. */
  async #cancelRequest(engineId: string, raw: Record<string, unknown>): Promise<Outcome> {
    const parsed = CertCancelRequestArgsSchema.safeParse(raw);
    const keys = this.#deps.requestKeys;
    if (!parsed.success) return { status: 'refused', reason: 'bad_args' };
    if (keys === undefined) return { status: 'refused', reason: 'tool_not_allowed' };
    // Only a key of this engine: another engine's request is not this command's to delete.
    const own = keys
      .list()
      .find((one) => one.requestId === parsed.data.request_id && one.engineId !== engineId);
    if (own !== undefined && own.engineId !== null) return handFailed('request_missing');
    const deleted = keys.delete(parsed.data.request_id);
    this.#deps.log.info('certificate.request_key_deleted', {
      engine_id: engineId,
      request_id: parsed.data.request_id,
      code: deleted ? 'cancelled' : 'not_there',
    });
    const data: CertHandAnswer = {
      status: 'done',
      reason_code: null,
      steps: [],
      request: null,
      certificate: null,
    };
    return { status: 'ok', data };
  }

  async #export(engineId: string, raw: Record<string, unknown>): Promise<Outcome> {
    const parsed = CertExportPublicArgsSchema.safeParse(raw);
    if (!parsed.success) return { status: 'refused', reason: 'bad_args' };
    if ('alias' in parsed.data) return this.#exportStored(engineId, parsed.data);
    const pair = await this.#deps.store.get(engineId, parsed.data.renewal_id);
    if (pair === 'missing') return { status: 'failed', reason: 'pending_missing' };
    if (pair === 'unreadable') return { status: 'failed', reason: 'pending_unreadable' };
    if (pair.new_fingerprint !== parsed.data.new_fingerprint) {
      return { status: 'failed', reason: 'fingerprint_mismatch' };
    }
    // Encoded again from the parsed certificate: exactly one certificate, and whatever
    // else the sealed text held (it holds nothing else) could not ride along.
    let certificate: X509Certificate;
    try {
      certificate = new X509Certificate(pair.certificate_pem);
    } catch {
      return { status: 'failed', reason: 'pending_unreadable' };
    }
    if (fingerprintOf(certificate) !== pair.new_fingerprint) {
      return { status: 'failed', reason: 'pending_unreadable' };
    }
    this.#deps.log.info('renewal.exported', {
      engine_id: engineId,
      renewal_id: parsed.data.renewal_id,
    });
    return { status: 'ok', data: { certificate_pem: toPem('CERTIFICATE', certificate.raw) } };
  }

  /**
   * M35 F2a: the public part of a certificate the engine's local store holds. From the
   * store itself: exactly one entry has the alias, and it is the certificate asked for by
   * its fingerprint; another certificate under the alias is refused. The answer is that one
   * certificate, encoded again from the parsed one: the entry's key, which this read holds
   * in memory beside it, is never part of it.
   */
  async #exportStored(
    engineId: string,
    args: { alias: string; fingerprint: string },
  ): Promise<Outcome> {
    const session = this.#deps.session(engineId);
    if (session === undefined) return { status: 'failed', reason: 'engine_not_ready' };
    const stores = await readKeyedStores(() => rawPluginStores(session, READ_LIMITS));
    const named = stores.local.filter((entry) => entry.alias === args.alias);
    if (named.length === 0) return { status: 'failed', reason: 'alias_not_found' };
    if (named.length > 1) return { status: 'failed', reason: 'alias_ambiguous' };
    const first = firstCertificate((named[0] as KeyedStoreEntry).certificate);
    if (first === undefined) return { status: 'failed', reason: 'certificate_unreadable' };
    if (fingerprintOf(first.certificate) !== args.fingerprint) {
      return { status: 'failed', reason: 'fingerprint_mismatch' };
    }
    this.#deps.log.info('certificate.public_exported', { engine_id: engineId });
    return { status: 'ok', data: { certificate_pem: toPem('CERTIFICATE', first.certificate.raw) } };
  }

  #discard(raw: Record<string, unknown>): Outcome {
    const parsed = CertDiscardRenewalArgsSchema.safeParse(raw);
    if (!parsed.success) return { status: 'refused', reason: 'bad_args' };
    const deleted = this.#deps.store.delete(parsed.data.renewal_id);
    this.#deps.log.info('renewal.pending_deleted', {
      renewal_id: parsed.data.renewal_id,
      code: deleted ? 'discarded' : 'not_there',
    });
    return { status: 'ok', data: { deleted } };
  }
}

/** What a prepare answers: the fingerprint, the dates, the key type and size. */
function answerOf(pair: PendingPair): Record<string, unknown> {
  return {
    new_fingerprint: pair.new_fingerprint,
    not_before: new Date(pair.not_before).toISOString(),
    not_after: new Date(pair.not_after).toISOString(),
    key_algorithm: pair.key_algorithm,
    key_size: pair.key_size,
  };
}

/** A failed action by hand that wrote nothing: a fixed code. */
function handFailed(code: CertHandAnswerCode): Outcome {
  const data: CertHandAnswer = {
    status: 'failed',
    reason_code: code,
    steps: [],
    request: null,
    certificate: null,
  };
  return { status: 'failed', reason: code, data };
}

/** What a request answers: its text and the SHA-256 of its public key. Never the key. */
function handRequested(kept: KeptRequestKey): CertHandAnswer {
  return {
    status: 'done',
    reason_code: null,
    steps: [],
    request: {
      csr_pem: kept.csr_pem,
      public_key_sha256: kept.public_key_sha256,
      key_algorithm: kept.key_algorithm,
      key_size: kept.key_size,
    },
    certificate: null,
  };
}
