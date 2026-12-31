/**
 * The install and the roll back of a certificate renewal (M15 R3, tasks 4.2 to 4.4 and 4.12;
 * openspec/changes/m15-self-signed-cert-renewal, design.md "Install" and "Rollback").
 *
 * An install: pre-check > back up > re-read > build > write > read back > redeploy > verify.
 * Before the first PUT every failure ends `failed` and nothing was written. From the first
 * PUT on every failure rolls back: `rolled_back` with the code of the step that failed, or
 * `rollback_failed`. The roll back is one code path for the automatic one, a person's
 * (`certificate.rollback_renewal`) and the one at start (`recover`).
 *
 * What the plugin does was recorded on 17 Dec 2026 (packages/engine-connector/test/fixtures/
 * novamap-1.0.0/stores.json) and decides several rules here:
 *  - a PUT replaces the whole store, so every entry is sent back as read and compared, by
 *    ALL its certificates and by the key itself, before and after;
 *  - an entry with a chain is damaged or refused by a rewrite, whichever entry it is: any
 *    such entry in a store that is to be written refuses the install (`certificate_chain`);
 *  - below plugin 1.0.7 an EC key makes the PUT fail or the store unwritable afterwards: any
 *    key that is not RSA refuses it (`key_type_unsupported`);
 *  - a PUT with no answer or a timeout may have been written, and may still be written a
 *    moment later: the store is read until it has stayed the same for `settleMs` before
 *    anything is decided. A PUT the plugin answered with an error left the store as it was
 *    in every recording; the store is read all the same.
 *
 * A Java keystore promises no order: stores are compared by alias, never by position.
 *
 * Secrets: PEM bodies and keys live in local variables here and, sealed, in the backup and
 * the pending pair. A result carries a status, fixed codes and step rows; a log line carries
 * ids and fixed codes; the journal carries ids, fingerprints and states.
 */
import { X509Certificate, createHash, createPrivateKey } from 'node:crypto';
import {
  EditError,
  EngineCallError,
  KeyedStoreError,
  ReadError,
  RollbackError,
  applyTlsAssignment,
  certificateFields,
  definitionWriteXml,
  definitionXmlToJson,
  fetchDefinitionTree,
  onlyTlsChanged,
  planTlsAssignment,
  rawPluginStores,
  readConnectorTls,
  readKeyedStores,
  runBackup,
  runDefinitionUpdate,
  storedDiffers,
  tlsAssignmentRule,
} from '@fivo/engine-connector';
import type {
  CertificateStoreWriter,
  DashboardStatus,
  EngineSession,
  KeyedStoreEntry,
  KeyedStores,
  RollbackAnswer,
  StoreWriteEntry,
  TlsTrustFacts,
} from '@fivo/engine-connector';
import { linkedTemplates, templateSet } from '@fivo/engine-connector/code';
import type { TemplateSet } from '@fivo/engine-connector/code';
import {
  BACKUP_LIMITS,
  CERT_ASSIGN_ANSWER_CODES,
  CERT_CREATE_ANSWER_CODES,
  CERT_HAND_ANSWER_CODES,
  READ_LIMITS,
  certAliasKey,
  certAssignTls,
  gatewayReleaseAtLeast,
} from '@fivo/protocol';
import type {
  CertAssignAnswer,
  CertAssignAnswerCode,
  CertAssignArgs,
  CertListenerHandshakeAnswer,
  CertListenerHandshakeArgs,
  TlsProbeOutcome,
  CertAssignChange,
  CertAssignStepCode,
  CertCreateAnswer,
  CertCreateAnswerCode,
  CertCreateArgs,
  CertCreateStepCode,
  CertHandAnswer,
  CertHandAnswerCode,
  CertHandStepCode,
  CertInstallAnswer,
  CertInstallAnswerCode,
  CertInstallRenewalArgs,
  CertImportKeyedArgs,
  Sealed,
  CertImportTrustedArgs,
  CertInstallSignedArgs,
  CertRemoveArgs,
  CertUndoRemoveArgs,
  CertRenewalStepCode,
  CertRollbackRenewalArgs,
  Payload,
} from '@fivo/protocol';
import type { AssignBackup, AssignBackups } from './assign-backups';
import type { InstallJournal, InstallJournals } from './install-journal';
import type { Logger } from './log';
import { makeNewPair } from './new-certificate';
import type { CreatedPair } from './new-certificate';
import type { RenewalStore } from './renewal-store';
import type { RequestKeys } from './request-keys';
import { readKeyedImport } from './keyed-import';
import { SigningRequestError, checkSigned, checkTrusted, issuerNameOf } from './signing-request';
import type { StoreBackup, StoreBackups } from './store-backups';

type Outcome = Omit<Payload<'result'>, 'command_id' | 'at'>;
type StepOutcome = CertInstallAnswer['steps'][number]['outcome'];
type Deployed = 'STARTED' | 'PAUSED' | 'STOPPED';
const DEPLOYED: readonly string[] = ['STARTED', 'PAUSED', 'STOPPED'];

/** The first plugin release that takes an EC key (source read, not run). Below it: RSA only. */
export const PLUGIN_EC_MINIMUM = '1.0.7';
/** Nothing starts writing with less than this to the command's deadline. */
export const WRITE_MIN_LEFT_MS = 15 * 60_000;
/** The forward part stops this long before the deadline and rolls back. */
export const FORWARD_STOP_MS = 10 * 60_000;
/**
 * How long a roll back keeps repeating a read or a status call of an engine that does not
 * answer (a Mirth restart in the middle of an install). Inside the 10 minutes kept above.
 */
export const ROLLBACK_PATIENCE_MS = 8 * 60_000;
/** At start: a journal whose PUT step is younger than this may have a PUT that still lands. */
export const RECENT_PUT_MS = 2 * 60_000;

export interface InstallTiming {
  /** How long a channel between two states is waited for before the first write. */
  transitionMs: number;
  /** How long a control may take to show in the channel's status. */
  controlMs: number;
  /** How long a listener may take to present the certificate after its redeploy. */
  listenerMs: number;
  /** How long senders and unprobed listeners are watched. */
  watchMs: number;
  pollMs: number;
  /** How long a store must stay the same after a PUT with no answer before it is trusted. */
  settleMs: number;
  /** ROLLBACK_PATIENCE_MS; short in tests. */
  patienceMs: number;
}
export const INSTALL_TIMING: InstallTiming = {
  transitionMs: 60_000,
  // A large channel can take minutes to deploy. The deadline still rules the forward part.
  controlMs: 180_000,
  listenerMs: 30_000,
  watchMs: 120_000,
  pollMs: 2_000,
  settleMs: 30_000,
  patienceMs: ROLLBACK_PATIENCE_MS,
};

/** What the runner needs of one channel's saved definition. Never a script, never content. */
export interface InstallChannelFacts {
  initialState: string | null;
  connectors: {
    metaDataId: number;
    kind: 'listener' | 'sender' | 'other';
    /** Where a listener can be probed from this gateway; null when it cannot. */
    host: string | null;
    port: number | null;
  }[];
}

export interface CertInstallerDeps {
  session: (engineId: string) => EngineSession | undefined;
  /** The one sender of the store PUTs of that engine's session (task 4.1). */
  writer: (engineId: string) => CertificateStoreWriter | undefined;
  pending: RenewalStore;
  backups: StoreBackups;
  /**
   * M29 C3b: the sealed copies of a channel definition. Without it `certificate.assign` is
   * refused with `tool_not_allowed`.
   */
  assignBackups?: AssignBackups;
  journals: InstallJournals;
  /**
   * M29 C4: the kept keys of open signing requests. Without it `certificate.install_signed`
   * is refused with `tool_not_allowed`.
   */
  requestKeys?: RequestKeys;
  /**
   * M29 C4: opens the sealed text of `certificate.import_keyed` with this gateway's sealing
   * key, bound to the organization, this gateway, the engine and the action. Throws when it
   * does not open. Without it the command is refused with `tool_not_allowed`.
   */
  openImport?: (engineId: string, actionId: string, sealed: Sealed) => Promise<Uint8Array>;
  channelFacts: (session: EngineSession, channelId: string) => Promise<InstallChannelFacts>;
  /** The certificate plugin's version, or null when it cannot be read. */
  pluginVersion: (session: EngineSession) => Promise<string | null>;
  /** One handshake, no application byte: the fingerprint presented, or null. */
  probe: (host: string, port: number) => Promise<string | null>;
  /**
   * M35 F2a: one handshake with its outcome (the existing probe code: no byte is sent).
   * Without it `certificate.listener_handshake` answers `probe_off`.
   */
  handshake?: (
    host: string,
    port: number,
  ) => Promise<{ outcome: TlsProbeOutcome; leaf: string | null }>;
  /** This gateway's tlsProbe switch. Off: no handshake is made, everything is watched. */
  probeEnabled: () => boolean;
  /** Hub time. */
  now: () => number;
  sleep?: (ms: number) => Promise<void>;
  timing?: Partial<InstallTiming>;
  log: Logger;
}

/** The codes and steps of an install, a roll back and a creation (M29 C3a) together. */
type AnyCode =
  CertInstallAnswerCode | CertCreateAnswerCode | CertAssignAnswerCode | CertHandAnswerCode;
type AnyStep = CertRenewalStepCode | CertCreateStepCode | CertAssignStepCode | CertHandStepCode;

class Stop extends Error {
  constructor(
    readonly code: AnyCode,
    readonly step: AnyStep,
  ) {
    super(code);
  }
}

/** At start: this attempt has sent nothing and the engine does not answer yet. */
class Retry extends Error {}

/**
 * True for a failure that says the engine or its plugin does not answer (yet). A wrong shape
 * is an answer, and so is every refusal with a fixed code of its own.
 */
function away(error: unknown): boolean {
  if (error instanceof Retry) return false;
  if (error instanceof Stop) {
    return error.code === 'engine_unreachable' || error.code === 'plugin_missing';
  }
  if (error instanceof EngineCallError) {
    return error.code !== 'bad_answer' && error.code !== 'server_id_mismatch';
  }
  return true;
}

const RANK: Record<StepOutcome, number> = { skipped: 0, ok: 1, verified_idle: 2, failed: 3 };

/** The step rows of one answer: one row per step code, with the worst outcome. */
class Steps {
  readonly rows: { code: AnyStep; at: string; outcome: StepOutcome }[] = [];
  constructor(readonly now: () => number) {}
  add(code: AnyStep, outcome: StepOutcome): void {
    const at = new Date(this.now()).toISOString();
    const row = this.rows.find((one) => one.code === code);
    if (row === undefined) this.rows.push({ code, at, outcome });
    else {
      row.at = at;
      if (RANK[outcome] > RANK[row.outcome]) row.outcome = outcome;
    }
  }
}

// --- comparing entries ---------------------------------------------------------------------

const CERTIFICATE = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;

/** The SHA-256 of every certificate of an entry, in order; undefined when one cannot be read. */
function printsOf(text: string): string[] | undefined {
  const found = text.match(CERTIFICATE) ?? [];
  if (found.length === 0) return undefined;
  try {
    return found.map((pem) =>
      createHash('sha256').update(new X509Certificate(pem).raw).digest('hex'),
    );
  } catch {
    return undefined;
  }
}

/** The key itself, parsed: its type and a digest of its PKCS#8 form. Never its text. */
function keyOf(text: string | undefined): { type: string; digest: string } | undefined {
  if (text === undefined) return undefined;
  try {
    const key = createPrivateKey(text);
    const der = key.export({ type: 'pkcs8', format: 'der' });
    const digest = createHash('sha256').update(der).digest('hex');
    der.fill(0);
    return { type: key.asymmetricKeyType ?? 'unknown', digest };
  } catch {
    return undefined;
  }
}

interface Seen {
  alias: string;
  prints: string[];
  key: { type: string; digest: string } | undefined;
}

/** An entry as compared. Throws `store_shape_unknown` for one that cannot be read. */
function see(entry: StoreWriteEntry, local: boolean, step: AnyStep): Seen {
  const prints = printsOf(entry.certificate);
  const key = keyOf(entry.key);
  // A local entry always has a key the gateway can parse; a trusted one never has a key.
  if (prints === undefined || (local ? key === undefined : entry.key !== undefined)) {
    throw new Stop('store_shape_unknown', step);
  }
  return { alias: entry.alias, prints, key };
}

const sameSeen = (a: Seen, b: Seen): boolean =>
  a.alias === b.alias &&
  a.prints.length === b.prints.length &&
  a.prints.every((print, index) => print === b.prints[index]) &&
  a.key?.digest === b.key?.digest;

interface SeenStores {
  local: Seen[];
  trusted: Seen[];
}
const seeStores = (
  stores: { local: readonly StoreWriteEntry[]; trusted: readonly StoreWriteEntry[] },
  step: AnyStep,
): SeenStores => ({
  local: stores.local.map((one) => see(one, true, step)),
  trusted: stores.trusted.map((one) => see(one, false, step)),
});

/** The same set of aliases, each exactly once, each equal. The order means nothing. */
function sameList(a: readonly Seen[], b: readonly Seen[]): boolean {
  if (a.length !== b.length) return false;
  const byAlias = new Map(b.map((one) => [one.alias, one]));
  if (byAlias.size !== b.length || new Set(a.map((one) => one.alias)).size !== a.length) {
    return false;
  }
  return a.every((one) => {
    const other = byAlias.get(one.alias);
    return other !== undefined && sameSeen(one, other);
  });
}

const plain = (entries: readonly KeyedStoreEntry[]): StoreWriteEntry[] =>
  entries.map((one) => ({
    alias: one.alias,
    certificate: one.certificate,
    ...(one.key === undefined ? {} : { key: one.key }),
  }));

const asWritten = (
  stores: KeyedStores,
): { local: StoreWriteEntry[]; trusted: StoreWriteEntry[] } => ({
  local: plain(stores.local),
  trusted: plain(stores.trusted),
});

const count = (statistics: readonly { status: string; count: number }[], status: string): number =>
  statistics.find((one) => one.status === status)?.count ?? 0;

/** A digest of the code templates linked to a channel, in no order. Nothing of them is kept. */
const templatesDigest = (set: TemplateSet, channelId: string): string =>
  createHash('sha256')
    .update(
      JSON.stringify(
        linkedTemplates(set, channelId)
          .map((one) => JSON.stringify([one.name, one.type, one.text, [...one.contexts].sort()]))
          .sort(),
      ),
    )
    .digest('hex');

// --- an assignment (M29 C3b) -----------------------------------------------------------------

/** What an assignment's answer carries beside its status, code and steps. Fixed words only. */
interface AssignFacts {
  state: Deployed | 'UNDEPLOYED' | undefined;
  check: CertAssignAnswer['check'];
  before: string;
  after: string;
  revisionAfter: number | null;
  left?: 'paused' | 'stopped' | 'not_deployed';
}

const STATE_WORD = {
  STARTED: 'started',
  PAUSED: 'paused',
  STOPPED: 'stopped',
  UNDEPLOYED: 'not_deployed',
} as const;

/** The codes of a failed roll back that are answered as they are; any other: `rollback_failed`. */
const ASSIGN_ROLLBACK_CODES: readonly string[] = [
  'channel_changed_by_other',
  'changes_not_deployed',
  'backup_missing',
  'backup_unreadable',
];

/**
 * A built definition in the form a read of the engine gives back once the engine stored
 * exactly that: through the XML that is sent and the read side's converter.
 */
function readForm(definition: string, revision: number): string {
  return definitionXmlToJson(
    definitionWriteXml('update-channel', definition, {
      maxBytes: BACKUP_LIMITS.maxDefinitionBytes,
      revision,
    }),
    Number.MAX_SAFE_INTEGER,
  );
}

/**
 * Every certificate a change names, against the stores as just read: the alias holds that
 * fingerprint in the right store (local for one the connector presents, trusted for one it
 * trusts), a presented one with a key the gateway can parse, each valid now. The same
 * reasons, in the same order, as the hub's check of M16. Returns what the rules of the
 * checks need to know about trust.
 */
function checkNamed(
  stores: KeyedStores,
  change: CertAssignChange,
  now: number,
  step: AnyStep,
): TlsTrustFacts {
  const selfSigned = (entry: KeyedStoreEntry): boolean =>
    certificateFields(entry.certificate.match(CERTIFICATE)?.[0] ?? '')?.self_signed === true;
  const find = (store: 'local' | 'trusted', ref: { alias: string; fingerprint: string }) => {
    const held = stores[store].filter((one) => one.alias === ref.alias);
    if (held.length === 0) throw new Stop('certificate_not_found', step);
    const found = held.find((one) => printsOf(one.certificate)?.[0] === ref.fingerprint);
    if (found === undefined) throw new Stop('fingerprint_mismatch', step);
    if (store === 'local' && keyOf(found.key) === undefined) {
      throw new Stop('no_private_key', step);
    }
    // A certificate whose validity cannot be read is not known to be valid.
    const fields = certificateFields(found.certificate.match(CERTIFICATE)?.[0] ?? '');
    if (fields === undefined || fields.not_before === null || now < fields.not_before) {
      throw new Stop('certificate_not_yet_valid', step);
    }
    if (fields.not_after === null || now > fields.not_after) {
      throw new Stop('certificate_expired', step);
    }
    return fields.self_signed;
  };
  for (const presented of [change.server_certificate, change.client_certificate]) {
    if (presented !== undefined) find('local', presented);
  }
  const named = (change.trusted_certificates ?? []).map((ref) => find('trusted', ref));
  return {
    namedSelfSigned: named,
    trustedSelfSigned: (alias) =>
      stores.trusted.some((one) => one.alias === alias && selfSigned(one)),
  };
}

/**
 * One new entry for the local store: a new self-signed certificate (M29 C3a) or the signed
 * certificate of a signing request with its kept key (M29 C4). `#add` writes both alike.
 */
interface AddSpec {
  /** The creation's or the action's id: the backup, the journal and the hold carry it. */
  id: string;
  idField: 'creation_id' | 'action_id';
  alias: string;
  /** True when it is known before anything is read that the key will be no RSA key. */
  ec: boolean;
  /** The step that makes or checks the pair. */
  step: 'generate' | 'check_upload';
  failedEvent: string;
  doneEvent: string;
  /** The certificate and its key, in memory only. Throws a Stop with a fixed code. */
  make: (pluginVersion: string | null) => Promise<CreatedPair>;
  /**
   * M29 C4: when the read back shows ANOTHER entry than the new one changed, the answer
   * says so (`other_entry_changed`) and the roll back puts that entry back from the backup
   * too. A creation (C3a) leaves such an entry as another writer's.
   */
  restoreOthers: boolean;
  /** Called once the entry was written and read back. */
  done?: () => void;
  answer: (
    status: 'done' | 'failed' | 'rolled_back' | 'rollback_failed',
    code: AnyCode | null,
    steps: Steps,
    pair: CreatedPair | null,
  ) => Outcome;
}

type RawStores = { local: unknown; trusted: unknown };

/** What one store shall hold after an action by hand, and the public facts it answers. */
interface PlannedChange {
  store: 'local' | 'trusted';
  entries: StoreWriteEntry[];
  /** The entry that goes (a removal); null when one is added. */
  oldFingerprint: string | null;
  newFingerprint: string;
  certificate: CertHandAnswer['certificate'];
}

interface HandChange {
  id: string;
  alias: string;
  failedEvent: string;
  doneEvent: string;
  /** Throws a Stop with a fixed code. `raw` is the plugin's answer of this very read. */
  plan: (stores: KeyedStores, step: AnyStep, raw: RawStores) => PlannedChange;
}

/**
 * True when the plugin's answer says, for the entry at this alias, whether channels use it:
 * the entry carries a `channelsInUse` field (null when none does, as recorded on 17 Dec
 * 2026). An answer without the field for the entry tells nothing, and is not taken for "no".
 */
function useKnown(store: unknown, alias: string): boolean {
  const list = (store as { list?: unknown } | null)?.list;
  if (typeof list !== 'object' || list === null) return false;
  const inner = Object.values(list as Record<string, unknown>)[0];
  const entries = Array.isArray(inner) ? inner : [inner];
  const found = entries.filter(
    (one): one is Record<string, unknown> =>
      typeof one === 'object' && one !== null && (one as { alias?: unknown }).alias === alias,
  );
  return found.length === 1 && Object.hasOwn(found[0] as object, 'channelsInUse');
}

/** The public facts of one stored certificate, for an answer. Null when it cannot be read. */
function factsOf(pem: string, fingerprint: string): CertHandAnswer['certificate'] {
  try {
    const certificate = new X509Certificate(pem);
    return {
      fingerprint_sha256: fingerprint,
      not_before: new Date(certificate.validFrom).toISOString(),
      not_after: new Date(certificate.validTo).toISOString(),
      chain_length: 0,
      issuer_name: issuerNameOf(certificate),
      self_issued: certificate.issuer === certificate.subject,
    };
  } catch {
    return null;
  }
}

interface Plan {
  channelId: string;
  state: Deployed;
  facts: InstallChannelFacts;
}

interface Run {
  engineId: string;
  session: EngineSession;
  writer: CertificateStoreWriter;
  steps: Steps;
  journal: InstallJournal | undefined;
  /** True once this run may have changed the engine: a PUT that left, or a control. */
  sent: boolean;
  /**
   * M35 F2a: the roll back of an assignment to a sender that a fix job had paused does not
   * redeploy (the channel would start with its old plain settings against a receiver that
   * is encrypted already). The state the channel was left in.
   */
  left?: 'paused' | 'stopped' | 'not_deployed';
}

/** What was saved when the command began, as the journal keeps it (install-journal.ts). */
type Saved = Pick<InstallJournal['channels'][number], 'revision' | 'templates'>;

type RollBackEnd = { code: AnyCode; wrote: boolean } | 'retry' | undefined;
type Patient = <T>(call: () => Promise<T>) => Promise<T>;

export class CertInstaller {
  readonly #deps: CertInstallerDeps;
  readonly #timing: InstallTiming;
  readonly #sleep: (ms: number) => Promise<void>;
  /** Engine id -> the command an install or roll back runs for, until it is settled. */
  readonly #running = new Map<string, string>();
  /** Engines whose journal file is there and did not open at the last try. */
  readonly #unreadable = new Set<string>();
  /** Recovery attempts that run right now. */
  #recovering = 0;

  constructor(deps: CertInstallerDeps) {
    this.#deps = deps;
    this.#timing = { ...INSTALL_TIMING, ...deps.timing };
    this.#sleep = deps.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
  }

  /**
   * Why an install or a roll back may not start on this engine now. `running`: one runs.
   * `unfinished`: a journal is there (until the first recovery try it is taken for readable).
   * `unreadable`: a journal file is there that does not open; it refuses installs and roll
   * backs of certificates on this engine and nothing else. Decided here, not by the hub: a
   * roll back may outlive its command.
   */
  busy(engineId: string): 'running' | 'unfinished' | 'unreadable' | undefined {
    if (this.#running.has(engineId)) return 'running';
    const found = this.#deps.journals.list().find((one) => one.engineId === engineId);
    if (found === undefined) return undefined;
    return found.renewalId === null || this.#unreadable.has(engineId) ? 'unreadable' : 'unfinished';
  }

  /** True while a command that changes this engine (a channel control) must be refused. */
  blocksEngine(engineId: string): boolean {
    const why = this.busy(engineId);
    return why === 'running' || why === 'unfinished';
  }

  /**
   * True while an install, a roll back or a recovery attempt RUNS on this gateway: a gateway
   * update waits for that. A journal that is merely there does not count: it survives a
   * restart by design, and the next start recovers it.
   */
  anyBusy(): boolean {
    return this.#running.size > 0 || this.#recovering > 0;
  }

  /**
   * Called after the result is in the disk queue: the journal goes, and the engine is free.
   * A crash before this repeats the answer at the next start, and the hub settles it once.
   */
  settle(engineId: string, commandId: string): boolean {
    // Only the command that holds the engine: a refused second one settles nothing.
    if (this.#running.get(engineId) !== commandId) return false;
    this.#deps.journals.remove(engineId);
    this.#running.delete(engineId);
    return true;
  }

  async install(
    engineId: string,
    command: { id: string; deadline: number },
    args: CertInstallRenewalArgs,
  ): Promise<Outcome> {
    const steps = new Steps(this.#deps.now);
    if (this.busy(engineId) !== undefined) return { status: 'refused', reason: 'renewal_running' };
    this.#running.set(engineId, command.id);
    const session = this.#deps.session(engineId);
    const writer = this.#deps.writer(engineId);
    if (session === undefined || writer === undefined) {
      return this.#answer('failed', 'engine_unreachable', steps);
    }
    const run: Run = { engineId, session, writer, steps, journal: undefined, sent: false };
    let backup: StoreBackup | undefined;
    let wrote = false;
    let unsettled = false;
    let probed = new Map<string, string | null>();
    try {
      this.#timeLeft(command.deadline, WRITE_MIN_LEFT_MS, 'time_short', 'precheck');
      // 1. Pre-check: nothing is written.
      const pair = await this.#deps.pending.get(engineId, args.renewal_id);
      if (pair === 'missing') throw new Stop('pending_missing', 'precheck');
      if (pair === 'unreadable') throw new Stop('pending_unreadable', 'precheck');
      if (
        pair.alias !== args.alias ||
        pair.old_fingerprint !== args.old_fingerprint ||
        pair.new_fingerprint !== args.new_fingerprint ||
        printsOf(pair.certificate_pem)?.join() !== args.new_fingerprint
      ) {
        throw new Stop('fingerprint_mismatch', 'precheck');
      }
      const first = await this.#read(session, 'precheck');
      const target = this.#locate(first, args, 'precheck');
      const version = await this.#deps.pluginVersion(session).catch(() => null);
      // The stores as read first: the replacement would hide a chain in the alias's own
      // entry or in a trusted twin, and its other certificates would be dropped silently.
      this.#guard(asWritten(first), target.twins.length > 0, version, 'precheck');
      const next = this.#build(first, target, pair, 'precheck');
      this.#guard(next, target.twins.length > 0, version, 'precheck');
      const plans = await this.#plan(session, target.channelNames, 'precheck');
      probed = await this.#probeAll(plans);
      steps.add('precheck', 'ok');

      // 2. Back up both stores whole, sealed.
      backup = {
        renewal_id: args.renewal_id,
        engine_id: engineId,
        alias: args.alias,
        old_fingerprint: args.old_fingerprint,
        new_fingerprint: args.new_fingerprint,
        made_at: this.#deps.now(),
        local: plain(first.local),
        trusted: plain(first.trusted),
      };
      try {
        await this.#deps.backups.put(backup);
        this.#deps.backups.prune(engineId, new Set([args.renewal_id]));
      } catch {
        throw new Stop('backup_failed', 'backup');
      }
      steps.add('backup', 'ok');

      // 3. Re-read: any difference from the backup stops it.
      const second = await this.#read(session, 'reread');
      const before = seeStores(backup, 'reread');
      const again = seeStores(asWritten(second), 'reread');
      const names = this.#locate(second, args, 'reread').channelNames;
      if (
        !sameList(before.local, again.local) ||
        !sameList(before.trusted, again.trusted) ||
        names.join('\n') !== target.channelNames.join('\n')
      ) {
        throw new Stop('store_changed', 'reread');
      }
      steps.add('reread', 'ok');

      // 4. Build from what was just read, with the guardrails once more.
      this.#guard(asWritten(second), target.twins.length > 0, version, 'build');
      const built = this.#build(second, this.#locate(second, args, 'build'), pair, 'build');
      this.#guard(built, target.twins.length > 0, version, 'build');
      const wanted = seeStores(built, 'build');
      steps.add('build', 'ok');

      // 5. The journal, then the local store, then the trusted store if it changed.
      const saved = await this.#saved(session, plans, true);
      this.#timeLeft(command.deadline, WRITE_MIN_LEFT_MS, 'time_short', 'write');
      run.journal = {
        engine_id: engineId,
        renewal_id: args.renewal_id,
        command_id: command.id,
        kind: 'install',
        alias: args.alias,
        old_fingerprint: args.old_fingerprint,
        new_fingerprint: args.new_fingerprint,
        step: 'local_put',
        trusted_changed: target.twins.length > 0,
        channels: plans.map((one) => ({
          channel_id: one.channelId,
          state: one.state,
          redeploy_begun: false,
          ...saved.get(one.channelId),
        })),
        started_at: this.#deps.now(),
        step_at: this.#deps.now(),
      };
      try {
        await this.#deps.journals.write(run.journal);
      } catch {
        run.journal = undefined;
        throw new Stop('backup_failed', 'write');
      }
      const local = await writer.put('local', built.local);
      if (local === 'not_sent') {
        // Nothing reached the engine: nothing to roll back.
        this.#deps.journals.remove(engineId);
        run.journal = undefined;
        throw new Stop('write_failed', 'write');
      }
      wrote = true;
      run.sent = true;
      // No answer: the PUT may still land. The roll back waits for the store to settle.
      unsettled = local === 'uncertain';
      if (local !== 'written') throw new Stop('write_failed', 'write');
      if (target.twins.length > 0) {
        await this.#journal(run, 'trusted_put');
        const trusted = await writer.put('trusted', built.trusted);
        unsettled = trusted === 'uncertain';
        if (trusted !== 'written') throw new Stop('write_failed', 'write');
      }
      steps.add('write', 'ok');

      // 6. Read back: the alias shows the new pair, every other entry is as it was.
      await this.#journal(run, 'readback');
      const third = await this.#read(session, 'readback').catch(() => {
        throw new Stop('readback_failed', 'readback');
      });
      const got = seeStores(asWritten(third), 'readback');
      if (!sameList(wanted.local, got.local) || !sameList(wanted.trusted, got.trusted)) {
        throw new Stop('readback_failed', 'readback');
      }
      steps.add('readback', 'ok');

      // 7. Redeploy, one channel at a time, each back to the state it had.
      await this.#journal(run, 'redeploy');
      for (const plan of plans) {
        this.#timeLeft(command.deadline, FORWARD_STOP_MS, 'redeploy_failed', 'redeploy');
        // An edit saved since the pre-check must not go live with the certificate; a
        // channel somebody undeployed meanwhile is not deployed by a renewal.
        const done = await this.#redeploy(run, plan, 'redeploy_failed', 'redeploy', true);
        if (done === 'changes') throw new Stop('changes_not_deployed', 'redeploy');
        if (done === 'undeployed') throw new Stop('redeploy_failed', 'redeploy');
      }
      steps.add('redeploy', plans.length === 0 ? 'skipped' : 'ok');

      // 8. Verify.
      await this.#journal(run, 'verify');
      const stopAt = command.deadline - FORWARD_STOP_MS;
      const verified = await this.#verify(run, plans, probed, args, stopAt);
      steps.add('verify', verified);
      if (verified === 'failed') throw new Stop('verify_failed', 'verify');
    } catch (error) {
      // An error with no fixed code of its own: before the write the engine did not answer;
      // after it, the step that was running failed.
      const order = ['write', 'readback', 'redeploy', 'verify'] as const;
      const done = order.filter((code) => steps.rows.some((one) => one.code === code)).length;
      const at = order[Math.min(done, order.length - 1)] as (typeof order)[number];
      const stop =
        error instanceof Stop
          ? error
          : wrote
            ? new Stop(`${at}_failed`, at)
            : new Stop('engine_unreachable', steps.rows.length === 0 ? 'precheck' : 'backup');
      if (stop.step !== 'verify' || steps.rows.every((one) => one.code !== 'verify')) {
        steps.add(stop.step, 'failed');
      }
      this.#deps.log.warn('renewal.install_failed', {
        engine_id: engineId,
        renewal_id: args.renewal_id,
        step: stop.step,
        code: stop.code,
      });
      if (!wrote || backup === undefined || run.journal === undefined) {
        return this.#answer('failed', stop.code as CertInstallAnswerCode, steps);
      }
      const back = await this.#rollBack(run, backup, args, {
        mode: 'automatic',
        probed,
        unsettled,
      });
      if (back !== undefined) {
        this.#hold(args.renewal_id, true);
        return this.#answer('rollback_failed', 'rollback_failed', steps);
      }
      return this.#answer('rolled_back', stop.code as CertInstallAnswerCode, steps);
    }
    // Installed: the pending pair goes. Pair and backup stay after anything else.
    this.#deps.pending.delete(args.renewal_id);
    this.#deps.log.info('renewal.installed', { engine_id: engineId, renewal_id: args.renewal_id });
    return this.#answer('installed', null, steps);
  }

  /** A person's roll back of an `installed` or `rollback_failed` renewal. */
  async rollback(
    engineId: string,
    command: { id: string; deadline: number },
    args: CertRollbackRenewalArgs,
  ): Promise<Outcome> {
    const steps = new Steps(this.#deps.now);
    if (this.busy(engineId) !== undefined) return { status: 'refused', reason: 'renewal_running' };
    this.#running.set(engineId, command.id);
    const session = this.#deps.session(engineId);
    const writer = this.#deps.writer(engineId);
    if (session === undefined || writer === undefined) {
      return this.#answer('failed', 'engine_unreachable', steps);
    }
    const backup = await this.#deps.backups.get(engineId, args.renewal_id);
    if (backup === 'missing') return this.#answer('failed', 'backup_missing', steps);
    if (
      backup === 'unreadable' ||
      backup.alias !== args.alias ||
      backup.old_fingerprint !== args.old_fingerprint ||
      backup.new_fingerprint !== args.new_fingerprint
    ) {
      return this.#answer('failed', 'backup_unreadable', steps);
    }
    if (command.deadline - this.#deps.now() < WRITE_MIN_LEFT_MS) {
      return this.#answer('failed', 'time_short', steps);
    }
    const run: Run = { engineId, session, writer, steps, journal: undefined, sent: false };
    const failed = await this.#rollBack(run, backup, args, {
      mode: 'person',
      commandId: command.id,
    });
    if (failed === undefined) {
      this.#hold(args.renewal_id, false);
      return this.#answer('rolled_back', null, steps);
    }
    if (failed === 'retry') return this.#answer('failed', 'engine_unreachable', steps);
    if (failed.wrote) {
      this.#hold(args.renewal_id, true);
      return this.#answer('rollback_failed', 'rollback_failed', steps);
    }
    return this.#answer('failed', failed.code as CertInstallAnswerCode, steps);
  }

  /**
   * At start: the unfinished journal of one engine is rolled back, and the answer is for the
   * interrupted command. `undefined`: nothing is unfinished. `blocked`: the journal cannot
   * be read; it stays, installs on the engine stay refused, and a fixed code is logged.
   * `retry`: the engine does not answer yet; nothing was changed, the caller tries again.
   */
  async recover(
    engineId: string,
  ): Promise<{ commandId: string; outcome: Outcome } | 'blocked' | 'retry' | undefined> {
    if (this.#running.has(engineId)) return 'retry';
    this.#recovering += 1;
    try {
      return await this.#recover(engineId);
    } finally {
      this.#recovering -= 1;
    }
  }

  async #recover(
    engineId: string,
  ): Promise<{ commandId: string; outcome: Outcome } | 'blocked' | 'retry' | undefined> {
    const journal = await this.#deps.journals.read(engineId);
    if (journal === 'missing') {
      this.#unreadable.delete(engineId);
      return undefined;
    }
    if (journal === 'unreadable') {
      this.#unreadable.add(engineId);
      this.#deps.log.error('renewal.journal_unreadable', { engine_id: engineId });
      return 'blocked';
    }
    this.#unreadable.delete(engineId);
    const steps = new Steps(this.#deps.now);
    const session = this.#deps.session(engineId);
    const writer = this.#deps.writer(engineId);
    if (session === undefined || writer === undefined) return 'retry';
    try {
      await session.version();
    } catch {
      return 'retry';
    }
    this.#running.set(engineId, journal.command_id);
    if (journal.kind === 'assign') {
      const run: Run = { engineId, session, writer, steps, journal, sent: false };
      return this.#recoverAssign(run, journal);
    }
    if (journal.kind === 'hand') {
      // M29 C4: an import of a trusted certificate, a removal or an undo that was cut off:
      // both stores go back to what the action's backup holds.
      const run: Run = { engineId, session, writer, steps, journal, sent: false };
      const kept = await this.#deps.backups.get(engineId, journal.renewal_id);
      let code: AnyCode | undefined;
      if (kept === 'missing' || kept === 'unreadable') {
        steps.add('rollback', 'failed');
        code = kept === 'missing' ? 'backup_missing' : 'backup_unreadable';
      } else {
        code = await this.#restoreAll(run, kept, true);
      }
      this.#deps.log.warn('renewal.recovered', {
        engine_id: engineId,
        renewal_id: journal.renewal_id,
        code: code === undefined ? 'rolled_back' : 'rollback_failed',
      });
      if (code !== undefined) this.#hold(journal.renewal_id, true);
      return {
        commandId: journal.command_id,
        outcome:
          code === undefined
            ? this.#answerHand('rolled_back', 'interrupted', steps, null)
            : this.#answerHand('rollback_failed', 'rollback_failed', steps, null),
      };
    }
    const created = journal.kind === 'create';
    const args = {
      renewal_id: journal.renewal_id,
      alias: journal.alias,
      old_fingerprint: journal.old_fingerprint,
      new_fingerprint: journal.new_fingerprint,
      created,
    };
    const run: Run = { engineId, session, writer, steps, journal, sent: false };
    const backup = await this.#deps.backups.get(engineId, journal.renewal_id);
    let failed: RollBackEnd;
    if (backup === 'missing' || backup === 'unreadable') {
      steps.add('rollback', 'failed');
      failed = { code: backup === 'missing' ? 'backup_missing' : 'backup_unreadable', wrote: true };
    } else {
      failed = await this.#rollBack(run, backup, args, { mode: 'recovery' });
    }
    if (failed === 'retry') {
      // Nothing was sent and the journal is as it was: the caller tries again.
      this.#running.delete(engineId);
      return 'retry';
    }
    this.#deps.log.warn('renewal.recovered', {
      engine_id: engineId,
      renewal_id: journal.renewal_id,
      code: failed === undefined ? 'rolled_back' : 'rollback_failed',
    });
    if (failed !== undefined) this.#hold(journal.renewal_id, true);
    // An interrupted install that was rolled back did not do what was asked: `interrupted`.
    // An interrupted roll back of a person that was finished here did: `ok`, no code.
    const outcome = created
      ? failed !== undefined
        ? this.#answerCreate('rollback_failed', 'rollback_failed', steps, null)
        : this.#answerCreate('rolled_back', 'interrupted', steps, null)
      : failed !== undefined
        ? this.#answer('rollback_failed', 'rollback_failed', steps)
        : this.#answer('rolled_back', journal.kind === 'rollback' ? null : 'interrupted', steps);
    return { commandId: journal.command_id, outcome };
  }

  /**
   * M29 C3a: adds ONE new self-signed certificate to the local store, with the discipline of
   * an install: pre-check > generate > back up > re-read > build > write > read back. The
   * trusted store is never written, no channel is touched and nothing is redeployed. Before
   * the PUT every failure ends `failed`; from the PUT on it is rolled back by `#rollBack`,
   * which removes the one entry this creation wrote.
   */
  async create(
    engineId: string,
    command: { id: string; deadline: number },
    args: CertCreateArgs,
  ): Promise<Outcome> {
    const iso = (at: number): string => new Date(at).toISOString();
    return this.#add(engineId, command, {
      id: args.creation_id,
      idField: 'creation_id',
      alias: args.alias,
      ec: args.key_kind === 'ec_p256',
      step: 'generate',
      failedEvent: 'certificate.create_failed',
      restoreOthers: false,
      doneEvent: 'certificate.created',
      make: () => makeNewPair(args, { now: this.#deps.now() }),
      answer: (status, code, steps, pair) =>
        this.#answerCreate(
          status === 'done' ? 'created' : status,
          code,
          steps,
          pair === null
            ? null
            : {
                fingerprint_sha256: pair.fingerprint,
                not_before: iso(pair.notBefore),
                not_after: iso(pair.notAfter),
                key_algorithm: pair.keyAlgorithm,
                key_size: pair.keySize,
              },
        ),
    });
  }

  /**
   * M29 C4: installs the signed certificate of a signing request with the key kept for it,
   * as ONE new entry of the local store, by the same steps as a creation: pre-check > check
   * the upload > back up > re-read > build > write > read back. The upload is refused with a
   * fixed code, and nothing is written, unless its first certificate carries the kept key's
   * public key, is valid now, and every certificate after it issued and signed the one
   * before. Only the first certificate is stored: the plugin damages or refuses an entry
   * with a chain on a rewrite (the header of this file), so the chain is checked, counted
   * and left out. The kept key is deleted once the entry was read back; a failure keeps it.
   */
  async installSigned(
    engineId: string,
    command: { id: string; deadline: number },
    args: CertInstallSignedArgs,
  ): Promise<Outcome> {
    const keys = this.#deps.requestKeys;
    if (keys === undefined) return { status: 'refused', reason: 'tool_not_allowed' };
    const iso = (at: number): string => new Date(at).toISOString();
    const step = 'check_upload';
    let chain = 0;
    let issuer: { name: string | null; self: boolean } = { name: null, self: false };
    return this.#add(engineId, command, {
      id: args.action_id,
      idField: 'action_id',
      alias: args.alias,
      ec: false,
      step,
      failedEvent: 'certificate.install_signed_failed',
      restoreOthers: true,
      doneEvent: 'certificate.signed_installed',
      make: async (version) => {
        const kept = await keys.get(engineId, args.request_id);
        if (kept === 'missing') throw new Stop('request_missing', step);
        if (kept === 'unreadable') throw new Stop('request_unreadable', step);
        if (kept.alias !== args.alias || kept.public_key_sha256 !== args.public_key_sha256) {
          throw new Stop('key_mismatch', step);
        }
        let checked;
        try {
          checked = checkSigned(args.certificate_pem, kept.key_pem, this.#deps.now());
        } catch (error) {
          // A fixed code only: never what a parser said of the file.
          throw new Stop(
            error instanceof SigningRequestError ? error.code : 'upload_unreadable',
            step,
          );
        }
        if (checked.keyAlgorithm !== 'rsa' && !gatewayReleaseAtLeast(version, PLUGIN_EC_MINIMUM)) {
          throw new Stop('key_type_unsupported', step);
        }
        chain = checked.chainLength;
        issuer = { name: checked.issuerName, self: checked.selfIssued };
        return {
          certificatePem: checked.certificatePem,
          keyPem: kept.key_pem,
          fingerprint: checked.fingerprint,
          notBefore: checked.notBefore,
          notAfter: checked.notAfter,
          keyAlgorithm: checked.keyAlgorithm,
          keySize: checked.keySize,
        };
      },
      // The key is in the engine's store now: the gateway keeps no second copy.
      done: () => void keys.delete(args.request_id),
      answer: (status, code, steps, pair) =>
        this.#answerHand(
          status,
          code,
          steps,
          pair === null
            ? null
            : {
                fingerprint_sha256: pair.fingerprint,
                not_before: iso(pair.notBefore),
                not_after: iso(pair.notAfter),
                chain_length: chain,
                issuer_name: issuer.name,
                self_issued: issuer.self,
              },
        ),
    });
  }

  /**
   * M29 C4: imports a certificate with its private key as ONE new entry of the local store,
   * by the same steps as a creation: pre-check > check what was sealed > back up > re-read >
   * build > write > read back, and a roll back from the backup when the write or the read
   * back fails. Before anything is written: the sealed text opens for this engine and this
   * action, it holds one certificate with exactly one private key, the key is the
   * certificate's, of an allowed type and size, the certificate is valid now and its chain
   * is in order; the alias is free and the store is as it was read (the writer's own
   * checks). Only the first certificate is stored, as for a signed certificate.
   *
   * The key is open in memory from the check until this call returns, and nowhere else: the
   * journal holds ids and fingerprints, the backup is the store as it was before, and no
   * log line and no answer carries more than a fixed code and public facts.
   */
  async importKeyed(
    engineId: string,
    command: { id: string; deadline: number },
    args: CertImportKeyedArgs,
  ): Promise<Outcome> {
    const open = this.#deps.openImport;
    if (open === undefined) return { status: 'refused', reason: 'tool_not_allowed' };
    const iso = (at: number): string => new Date(at).toISOString();
    const step = 'check_upload';
    let chain = 0;
    let issuer: { name: string | null; self: boolean } = { name: null, self: false };
    return this.#add(engineId, command, {
      id: args.action_id,
      idField: 'action_id',
      alias: args.alias,
      ec: false,
      step,
      failedEvent: 'certificate.import_keyed_failed',
      restoreOthers: true,
      doneEvent: 'certificate.keyed_imported',
      make: async (version) => {
        let opened: Uint8Array;
        try {
          opened = await open(engineId, args.action_id, args.sealed);
        } catch {
          throw new Stop('seal_unreadable', step);
        }
        let checked;
        let keyPem: string;
        try {
          const read = readKeyedImport(opened);
          keyPem = read.keyPem;
          checked = checkSigned(read.certificatesPem, keyPem, this.#deps.now());
        } catch (error) {
          // A fixed code only: never what a parser said of the file or the key.
          throw new Stop(
            error instanceof SigningRequestError
              ? error.code === 'upload_unreadable' || error.code === 'request_unreadable'
                ? 'import_unreadable'
                : error.code
              : 'import_unreadable',
            step,
          );
        }
        if (checked.keyAlgorithm !== 'rsa' && !gatewayReleaseAtLeast(version, PLUGIN_EC_MINIMUM)) {
          throw new Stop('key_type_unsupported', step);
        }
        chain = checked.chainLength;
        issuer = { name: checked.issuerName, self: checked.selfIssued };
        return {
          certificatePem: checked.certificatePem,
          keyPem,
          fingerprint: checked.fingerprint,
          notBefore: checked.notBefore,
          notAfter: checked.notAfter,
          keyAlgorithm: checked.keyAlgorithm,
          keySize: checked.keySize,
        };
      },
      answer: (status, code, steps, pair) =>
        this.#answerHand(
          status,
          code,
          steps,
          pair === null
            ? null
            : {
                fingerprint_sha256: pair.fingerprint,
                not_before: iso(pair.notBefore),
                not_after: iso(pair.notAfter),
                chain_length: chain,
                issuer_name: issuer.name,
                self_issued: issuer.self,
              },
        ),
    });
  }

  /**
   * M29 C4: one certificate without a key, as ONE new entry of the trusted store. Refused,
   * and nothing written, unless it parses alone and is valid now, and no entry of either
   * store has the alias.
   */
  async importTrusted(
    engineId: string,
    command: { id: string; deadline: number },
    args: CertImportTrustedArgs,
  ): Promise<Outcome> {
    const iso = (at: number): string => new Date(at).toISOString();
    return this.#change(engineId, command, {
      id: args.action_id,
      alias: args.alias,
      failedEvent: 'certificate.import_trusted_failed',
      doneEvent: 'certificate.trusted_imported',
      plan: (stores, step) => {
        const ours = certAliasKey(args.alias);
        if ([...stores.local, ...stores.trusted].some((one) => certAliasKey(one.alias) === ours)) {
          throw new Stop('alias_exists', step);
        }
        // A roll back of the first entry would have to PUT an empty store, which the gate of
        // the connector never sends (storeBodyFits): such an import does not start.
        if (stores.trusted.length === 0) throw new Stop('store_empty', step);
        let checked;
        try {
          checked = checkTrusted(args.certificate_pem, this.#deps.now());
        } catch (error) {
          // A fixed code only: never what a parser said of the file.
          throw new Stop(
            error instanceof SigningRequestError ? error.code : 'upload_unreadable',
            'check_upload',
          );
        }
        return {
          store: 'trusted',
          entries: [
            ...plain(stores.trusted),
            { alias: args.alias, certificate: checked.certificatePem },
          ],
          oldFingerprint: null,
          newFingerprint: checked.fingerprint,
          certificate: {
            fingerprint_sha256: checked.fingerprint,
            not_before: iso(checked.notBefore),
            not_after: iso(checked.notAfter),
            chain_length: 0,
            issuer_name: checked.issuerName,
            self_issued: checked.selfIssued,
          },
        };
      },
    });
  }

  /**
   * M29 C4: one entry of one store goes. Before the backup and again right before the write
   * the LIVE engine is asked: the entry must be there under exactly this alias with exactly
   * this one certificate (`alias_missing`, `alias_changed`), the plugin must say whether a
   * channel uses it (`in_use_unknown` when its answer has no such field for the entry) and
   * must name none (`in_use`). What Fivo has stored about its use is not asked here at all.
   * The backup of this action stays on the gateway: an undo puts the entry back from it.
   */
  async remove(
    engineId: string,
    command: { id: string; deadline: number },
    args: CertRemoveArgs,
  ): Promise<Outcome> {
    return this.#change(engineId, command, {
      id: args.action_id,
      alias: args.alias,
      failedEvent: 'certificate.remove_failed',
      doneEvent: 'certificate.removed',
      plan: (stores, step, raw) => {
        const found = stores[args.store].filter((one) => one.alias === args.alias);
        const entry = found[0];
        if (entry === undefined) throw new Stop('alias_missing', step);
        const prints = printsOf(entry.certificate);
        if (found.length !== 1 || prints === undefined) throw new Stop('store_shape_unknown', step);
        if (prints.length !== 1) throw new Stop('certificate_chain', step);
        if (prints[0] !== args.fingerprint_sha256) throw new Stop('alias_changed', step);
        // The plugin's own word on its use, from this very read. No field: not known.
        if (!useKnown(raw[args.store], args.alias)) throw new Stop('in_use_unknown', step);
        if (entry.channelNames.length > 0) throw new Stop('in_use', step);
        const rest = stores[args.store].filter((one) => one.alias !== args.alias);
        // The gate of the connector never sends an empty store (storeBodyFits).
        if (rest.length === 0) throw new Stop('store_empty', step);
        return {
          store: args.store,
          entries: plain(rest),
          oldFingerprint: args.fingerprint_sha256,
          newFingerprint: args.fingerprint_sha256,
          certificate: factsOf(entry.certificate, args.fingerprint_sha256),
        };
      },
    });
  }

  /**
   * M29 C4: the undo of a removal. The entry is read from the sealed backup of that removal
   * on this gateway (`backup_missing`, `backup_unreadable`) and added again, with its key
   * when it had one, only while neither store has anything at the alias (`alias_exists`:
   * the store changed there since, and nothing is overwritten).
   */
  async undoRemove(
    engineId: string,
    command: { id: string; deadline: number },
    args: CertUndoRemoveArgs,
  ): Promise<Outcome> {
    const kept = await this.#deps.backups.get(engineId, args.remove_id);
    return this.#change(engineId, command, {
      id: args.action_id,
      alias: args.alias,
      failedEvent: 'certificate.undo_remove_failed',
      doneEvent: 'certificate.remove_undone',
      plan: (stores, step) => {
        if (kept === 'missing') throw new Stop('backup_missing', step);
        if (kept === 'unreadable') throw new Stop('backup_unreadable', step);
        const old = kept[args.store].find((one) => one.alias === args.alias);
        const prints = old === undefined ? undefined : printsOf(old.certificate);
        if (
          old === undefined ||
          kept.alias !== args.alias ||
          prints?.join() !== args.fingerprint_sha256
        ) {
          throw new Stop('backup_unreadable', step);
        }
        const ours = certAliasKey(args.alias);
        if ([...stores.local, ...stores.trusted].some((one) => certAliasKey(one.alias) === ours)) {
          throw new Stop('alias_exists', step);
        }
        return {
          store: args.store,
          entries: [...plain(stores[args.store]), old],
          oldFingerprint: null,
          newFingerprint: args.fingerprint_sha256,
          certificate: factsOf(old.certificate, args.fingerprint_sha256),
        };
      },
    });
  }

  /**
   * The one writer of an import of a trusted certificate, a removal and its undo: pre-check
   * > back up > re-read > build > write > read back, one PUT of one store. `plan` looks at
   * the stores as just read and says what that store shall hold; it runs at the pre-check
   * and again on the re-read, right before the write. After the write BOTH stores must be
   * exactly as planned: the written one entry for entry, the other as the backup holds it.
   * Anything else puts both stores back as the backup holds them (`other_entry_changed`
   * when an entry that was not this action's differs).
   */
  async #change(
    engineId: string,
    command: { id: string; deadline: number },
    spec: HandChange,
  ): Promise<Outcome> {
    const steps = new Steps(this.#deps.now);
    if (this.busy(engineId) !== undefined) return { status: 'refused', reason: 'renewal_running' };
    this.#running.set(engineId, command.id);
    const session = this.#deps.session(engineId);
    const writer = this.#deps.writer(engineId);
    if (session === undefined || writer === undefined) {
      return this.#answerHand('failed', 'engine_unreachable', steps, null);
    }
    const run: Run = { engineId, session, writer, steps, journal: undefined, sent: false };
    const look = async (step: AnyStep): Promise<{ stores: KeyedStores; raw: RawStores }> => {
      let raw: RawStores | undefined;
      const stores = await this.#read(session, step, (seen) => (raw = seen));
      if (raw === undefined) throw new Stop('store_shape_unknown', step);
      return { stores, raw };
    };
    let backup: StoreBackup | undefined;
    let planned: PlannedChange | undefined;
    let wrote = false;
    let unsettled = false;
    try {
      this.#timeLeft(command.deadline, WRITE_MIN_LEFT_MS, 'time_short', 'precheck');
      // 1. Pre-check: nothing is written.
      const first = await look('precheck');
      const version = await this.#deps.pluginVersion(session).catch(() => null);
      planned = spec.plan(first.stores, 'precheck', first.raw);
      this.#guard(asWritten(first.stores), planned.store === 'trusted', version, 'precheck');
      steps.add('precheck', 'ok');

      // 2. Back up both stores whole, sealed.
      backup = {
        renewal_id: spec.id,
        engine_id: engineId,
        alias: spec.alias,
        old_fingerprint: planned.oldFingerprint,
        new_fingerprint: planned.newFingerprint,
        made_at: this.#deps.now(),
        local: plain(first.stores.local),
        trusted: plain(first.stores.trusted),
      };
      try {
        await this.#deps.backups.put(backup);
        this.#deps.backups.prune(engineId, new Set([spec.id]));
      } catch {
        throw new Stop('backup_failed', 'backup');
      }
      steps.add('backup', 'ok');

      // 3. Re-read, right before the write: any difference from the backup stops it, and
      // the plan is made again from what the live engine says now (its use among it).
      const second = await look('reread');
      const before = seeStores(backup, 'reread');
      const again = seeStores(asWritten(second.stores), 'reread');
      if (!sameList(before.local, again.local) || !sameList(before.trusted, again.trusted)) {
        throw new Stop('store_changed', 'reread');
      }
      planned = spec.plan(second.stores, 'reread', second.raw);
      steps.add('reread', 'ok');

      // 4. Build: the one store as planned, the other as just read.
      const other = planned.store === 'local' ? 'trusted' : 'local';
      const built = {
        local: planned.store === 'local' ? planned.entries : plain(second.stores.local),
        trusted: planned.store === 'trusted' ? planned.entries : plain(second.stores.trusted),
      };
      this.#guard(built, planned.store === 'trusted', version, 'build');
      const want = seeStores(built, 'build');
      steps.add('build', 'ok');

      // 5. The journal, then the one store: one PUT.
      this.#timeLeft(command.deadline, WRITE_MIN_LEFT_MS, 'time_short', 'write');
      run.journal = {
        engine_id: engineId,
        renewal_id: spec.id,
        command_id: command.id,
        kind: 'hand',
        alias: spec.alias,
        old_fingerprint: planned.oldFingerprint,
        new_fingerprint: planned.newFingerprint,
        step: planned.store === 'local' ? 'local_put' : 'trusted_put',
        trusted_changed: planned.store === 'trusted',
        channels: [],
        started_at: this.#deps.now(),
        step_at: this.#deps.now(),
      };
      try {
        await this.#deps.journals.write(run.journal);
      } catch {
        run.journal = undefined;
        throw new Stop('backup_failed', 'write');
      }
      const put = await writer.put(planned.store, planned.entries);
      if (put === 'not_sent') {
        // Nothing reached the engine: nothing to roll back.
        this.#deps.journals.remove(engineId);
        run.journal = undefined;
        throw new Stop('write_failed', 'write');
      }
      wrote = true;
      run.sent = true;
      unsettled = put === 'uncertain';
      if (put !== 'written') throw new Stop('write_failed', 'write');
      steps.add('write', 'ok');

      // 6. Read back: both stores, every entry by all its certificates and its key.
      await this.#journal(run, 'readback');
      const third = await this.#read(session, 'readback').catch(() => {
        throw new Stop('readback_failed', 'readback');
      });
      const got = seeStores(asWritten(third), 'readback');
      if (!sameList(want[other], got[other])) throw new Stop('other_entry_changed', 'readback');
      // This action's own entry is compared by its alias as a Java keystore compares (the
      // engine may answer it in another case); every other entry by its alias as it was.
      const mine = certAliasKey(spec.alias);
      const own = (list: readonly Seen[]): Seen[] =>
        list.map((one) => (certAliasKey(one.alias) === mine ? { ...one, alias: mine } : one));
      if (!sameList(own(want[planned.store]), own(got[planned.store]))) {
        // An entry that this action did not add or take out and that is not as it was.
        const others = (list: readonly Seen[]): Seen[] =>
          list.filter((one) => certAliasKey(one.alias) !== mine);
        throw new Stop(
          sameList(others(want[planned.store]), others(got[planned.store]))
            ? 'readback_failed'
            : 'other_entry_changed',
          'readback',
        );
      }
      steps.add('readback', 'ok');
    } catch (error) {
      const stop =
        error instanceof Stop
          ? error
          : wrote
            ? new Stop('readback_failed', 'readback')
            : new Stop('engine_unreachable', steps.rows.length === 0 ? 'precheck' : 'backup');
      steps.add(stop.step, 'failed');
      this.#deps.log.warn(spec.failedEvent, {
        engine_id: engineId,
        action_id: spec.id,
        step: stop.step,
        code: stop.code,
      });
      if (!wrote || backup === undefined || run.journal === undefined) {
        return this.#answerHand('failed', stop.code, steps, null);
      }
      const back = await this.#restoreAll(run, backup, unsettled);
      if (back !== undefined) {
        this.#hold(spec.id, true);
        return this.#answerHand('rollback_failed', 'rollback_failed', steps, null);
      }
      return this.#answerHand('rolled_back', stop.code, steps, null);
    }
    this.#deps.log.info(spec.doneEvent, { engine_id: engineId, action_id: spec.id });
    return this.#answerHand('done', null, steps, planned.certificate);
  }

  /**
   * Puts both stores back exactly as a backup holds them: reads (after a PUT with no answer
   * until the store has settled), writes each store that differs once, guarded, and reads
   * back. `undefined`: the stores are as the backup. Otherwise a fixed code.
   */
  async #restoreAll(run: Run, backup: StoreBackup, settle: boolean): Promise<AnyCode | undefined> {
    const { session, writer, steps } = run;
    const limit = Date.now() + this.#timing.patienceMs;
    const once = (): Promise<KeyedStores> => this.#read(session, 'rollback');
    try {
      await this.#journalQuiet(run, 'rollback');
      const now = settle ? await this.#settled(once, limit) : await once();
      const have = seeStores(asWritten(now), 'rollback');
      const wanted = { local: [...backup.local], trusted: [...backup.trusted] };
      const want = seeStores(wanted, 'rollback');
      const localDiffers = !sameList(have.local, want.local);
      const trustedDiffers = !sameList(have.trusted, want.trusted);
      if (localDiffers || trustedDiffers) {
        const version = await this.#deps.pluginVersion(session).catch(() => null);
        this.#guard(wanted, trustedDiffers, version, 'rollback');
        let uncertain = false;
        for (const store of ['local', 'trusted'] as const) {
          if (store === 'local' ? !localDiffers : !trustedDiffers) continue;
          const outcome = await writer.put(store, wanted[store]);
          run.sent = run.sent || outcome !== 'not_sent';
          uncertain = uncertain || outcome === 'uncertain';
        }
        const after = uncertain ? await this.#settled(once, limit) : await once();
        const got = seeStores(asWritten(after), 'rollback');
        if (!sameList(got.local, want.local) || !sameList(got.trusted, want.trusted)) {
          throw new Stop('rollback_failed', 'rollback');
        }
      }
      steps.add('rollback', 'ok');
      return undefined;
    } catch (error) {
      steps.add('rollback', 'failed');
      const code = error instanceof Stop ? error.code : 'rollback_failed';
      this.#deps.log.error('renewal.rollback_failed', {
        engine_id: run.engineId,
        renewal_id: backup.renewal_id,
        code,
      });
      return code;
    }
  }

  /** The answer of an action by hand: a status, a fixed code, step rows and public facts. */
  #answerHand(
    status: CertHandAnswer['status'],
    code: AnyCode | null,
    steps: Steps,
    certificate: CertHandAnswer['certificate'],
  ): Outcome {
    const known = (CERT_HAND_ANSWER_CODES as readonly string[]).includes(code ?? '');
    const reason: CertHandAnswerCode | null =
      status === 'done'
        ? null
        : code !== null && known
          ? (code as CertHandAnswerCode)
          : status === 'failed'
            ? 'engine_unreachable'
            : 'rollback_failed';
    const data: CertHandAnswer = {
      status,
      reason_code: reason,
      steps: steps.rows as CertHandAnswer['steps'],
      request: null,
      certificate,
    };
    return reason === null ? { status: 'ok', data } : { status: 'failed', reason, data };
  }

  /** The one writer of a new local entry (AddSpec). */
  async #add(
    engineId: string,
    command: { id: string; deadline: number },
    spec: AddSpec,
  ): Promise<Outcome> {
    const steps = new Steps(this.#deps.now);
    if (this.busy(engineId) !== undefined) return { status: 'refused', reason: 'renewal_running' };
    this.#running.set(engineId, command.id);
    const session = this.#deps.session(engineId);
    const writer = this.#deps.writer(engineId);
    if (session === undefined || writer === undefined) {
      return spec.answer('failed', 'engine_unreachable', steps, null);
    }
    const run: Run = { engineId, session, writer, steps, journal: undefined, sent: false };
    const ours = certAliasKey(spec.alias);
    const absent = (stores: KeyedStores, step: AnyStep): void => {
      if ([...stores.local, ...stores.trusted].some((one) => certAliasKey(one.alias) === ours)) {
        throw new Stop('alias_exists', step);
      }
    };
    let backup: StoreBackup | undefined;
    let pair: CreatedPair | undefined;
    let wrote = false;
    let unsettled = false;
    try {
      this.#timeLeft(command.deadline, WRITE_MIN_LEFT_MS, 'time_short', 'precheck');
      // 1. Pre-check: nothing is written and no key is made yet.
      const first = await this.#read(session, 'precheck');
      absent(first, 'precheck');
      // A roll back of the first entry would have to PUT an empty store: not something the
      // plugin was recorded taking (stores.json), so such a creation does not start.
      if (first.local.length === 0) throw new Stop('store_empty', 'precheck');
      const version = await this.#deps.pluginVersion(session).catch(() => null);
      this.#guard(asWritten(first), false, version, 'precheck');
      if (spec.ec && !gatewayReleaseAtLeast(version, PLUGIN_EC_MINIMUM)) {
        throw new Stop('key_type_unsupported', 'precheck');
      }
      steps.add('precheck', 'ok');

      // 2. The key pair and the certificate, here and in memory only.
      try {
        pair = await spec.make(version);
      } catch (error) {
        throw error instanceof Stop ? error : new Stop('generation_failed', spec.step);
      }
      steps.add(spec.step, 'ok');

      // 3. Back up both stores whole, sealed.
      backup = {
        renewal_id: spec.id,
        engine_id: engineId,
        alias: spec.alias,
        old_fingerprint: null,
        new_fingerprint: pair.fingerprint,
        made_at: this.#deps.now(),
        local: plain(first.local),
        trusted: plain(first.trusted),
      };
      try {
        await this.#deps.backups.put(backup);
        this.#deps.backups.prune(engineId, new Set([spec.id]));
      } catch {
        throw new Stop('backup_failed', 'backup');
      }
      steps.add('backup', 'ok');

      // 4. Re-read: any difference from the backup stops it, and the alias is looked for again.
      const second = await this.#read(session, 'reread');
      absent(second, 'reread');
      const before = seeStores(backup, 'reread');
      const again = seeStores(asWritten(second), 'reread');
      if (!sameList(before.local, again.local) || !sameList(before.trusted, again.trusted)) {
        throw new Stop('store_changed', 'reread');
      }
      steps.add('reread', 'ok');

      // 5. Build: every local entry as just read, plus the one new entry.
      const added: StoreWriteEntry = {
        alias: spec.alias,
        certificate: pair.certificatePem,
        key: pair.keyPem,
      };
      const built = { local: [...plain(second.local), added], trusted: plain(second.trusted) };
      this.#guard(built, false, version, 'build');
      const mine = see(added, true, 'build');
      if (mine.prints.join() !== pair.fingerprint) throw new Stop('generation_failed', 'build');
      steps.add('build', 'ok');

      // 6. The journal, then the local store: one PUT.
      this.#timeLeft(command.deadline, WRITE_MIN_LEFT_MS, 'time_short', 'write');
      run.journal = {
        engine_id: engineId,
        renewal_id: spec.id,
        command_id: command.id,
        kind: 'create',
        alias: spec.alias,
        old_fingerprint: null,
        new_fingerprint: pair.fingerprint,
        step: 'local_put',
        trusted_changed: false,
        channels: [],
        started_at: this.#deps.now(),
        step_at: this.#deps.now(),
      };
      try {
        await this.#deps.journals.write(run.journal);
      } catch {
        run.journal = undefined;
        throw new Stop('backup_failed', 'write');
      }
      const local = await writer.put('local', built.local);
      if (local === 'not_sent') {
        // Nothing reached the engine: nothing to roll back.
        this.#deps.journals.remove(engineId);
        run.journal = undefined;
        throw new Stop('write_failed', 'write');
      }
      wrote = true;
      run.sent = true;
      unsettled = local === 'uncertain';
      if (local !== 'written') throw new Stop('write_failed', 'write');
      steps.add('write', 'ok');

      // 7. Read back: every old entry as it was, by all its certificates and its key; the
      // new one by its alias (as a Java keystore compares), its fingerprint and its key.
      await this.#journal(run, 'readback');
      const third = await this.#read(session, 'readback').catch(() => {
        throw new Stop('readback_failed', 'readback');
      });
      const got = seeStores(asWritten(third), 'readback');
      const news = got.local.filter((one) => certAliasKey(one.alias) === ours);
      const rest = got.local.filter((one) => certAliasKey(one.alias) !== ours);
      const made = news[0];
      if (
        spec.restoreOthers &&
        (!sameList(before.local, rest) || !sameList(before.trusted, got.trusted))
      ) {
        throw new Stop('other_entry_changed', 'readback');
      }
      if (
        news.length !== 1 ||
        made === undefined ||
        made.prints.join() !== pair.fingerprint ||
        made.key?.digest !== mine.key?.digest ||
        !sameList(before.local, rest) ||
        !sameList(before.trusted, got.trusted)
      ) {
        throw new Stop('readback_failed', 'readback');
      }
      steps.add('readback', 'ok');
    } catch (error) {
      const stop =
        error instanceof Stop
          ? error
          : wrote
            ? new Stop(
                steps.rows.some((one) => one.code === 'write') ? 'readback_failed' : 'write_failed',
                steps.rows.some((one) => one.code === 'write') ? 'readback' : 'write',
              )
            : new Stop('engine_unreachable', steps.rows.length === 0 ? 'precheck' : 'backup');
      steps.add(stop.step, 'failed');
      this.#deps.log.warn(spec.failedEvent, {
        engine_id: engineId,
        [spec.idField]: spec.id,
        step: stop.step,
        code: stop.code,
      });
      if (!wrote || backup === undefined || run.journal === undefined || pair === undefined) {
        return spec.answer('failed', stop.code, steps, null);
      }
      const back = await this.#rollBack(
        run,
        backup,
        {
          renewal_id: spec.id,
          alias: spec.alias,
          old_fingerprint: null,
          new_fingerprint: pair.fingerprint,
          created: true,
          ...(spec.restoreOthers ? { restoreOthers: true } : {}),
        },
        { mode: 'automatic', probed: new Map(), unsettled },
      );
      if (back !== undefined) {
        this.#hold(spec.id, true);
        return spec.answer('rollback_failed', 'rollback_failed', steps, pair ?? null);
      }
      return spec.answer('rolled_back', stop.code, steps, null);
    }
    spec.done?.();
    this.#deps.log.info(spec.doneEvent, {
      engine_id: engineId,
      [spec.idField]: spec.id,
      key_algorithm: pair.keyAlgorithm,
      key_size: pair.keySize,
    });
    return spec.answer('done', null, steps, pair ?? null);
  }

  /** The answer of a creation: a status, a fixed code, step rows and public facts. */
  #answerCreate(
    status: CertCreateAnswer['status'],
    code: AnyCode | null,
    steps: Steps,
    certificate: CertCreateAnswer['certificate'],
  ): Outcome {
    // A code of the shared pieces that a creation's answer has no word for: the state of
    // the engine decides which fixed code stands in.
    const known = (CERT_CREATE_ANSWER_CODES as readonly string[]).includes(code ?? '');
    const reason: CertCreateAnswerCode | null =
      code === null
        ? null
        : known
          ? (code as CertCreateAnswerCode)
          : status === 'failed'
            ? 'engine_unreachable'
            : 'rollback_failed';
    const data: CertCreateAnswer = {
      status,
      reason_code: reason,
      steps: steps.rows as CertCreateAnswer['steps'],
      certificate,
    };
    return status === 'created' && reason === null
      ? { status: 'ok', data }
      : { status: 'failed', reason: reason ?? 'rollback_failed', data };
  }

  // --- an assignment (M29 C3b) ---------------------------------------------------------------

  /**
   * M29 C3b: writes the TLS settings of ONE connector of ONE channel, redeploys the channel
   * when it was deployed, brings it back to the state it had and checks the result:
   * pre-check > back up > re-read > build > write > read back > redeploy > verify. Before
   * the PUT every failure ends `failed`; from the PUT on it is rolled back by
   * `#rollBackAssign`. The PUT is the one of `channel.update` (`runDefinitionUpdate`): the
   * revision is read first, another one sends nothing, one PUT, never retried.
   *
   * Nothing of a definition leaves this function but into the sealed copy: the answer, the
   * journal and the log carry ids, fixed words, fingerprints and a revision.
   */
  async assign(
    engineId: string,
    command: { id: string; deadline: number },
    args: CertAssignArgs,
  ): Promise<Outcome> {
    const steps = new Steps(this.#deps.now);
    const copies = this.#deps.assignBackups;
    if (copies === undefined) return { status: 'refused', reason: 'tool_not_allowed' };
    if (this.busy(engineId) !== undefined) return { status: 'refused', reason: 'renewal_running' };
    this.#running.set(engineId, command.id);
    const facts: AssignFacts = {
      state: undefined,
      check: null,
      before: 'not_probed',
      after: 'not_probed',
      revisionAfter: null,
    };
    const session = this.#deps.session(engineId);
    const writer = this.#deps.writer(engineId);
    if (session === undefined || writer === undefined) {
      return this.#answerAssign('failed', 'engine_unreachable', steps, facts);
    }
    const run: Run = { engineId, session, writer, steps, journal: undefined, sent: false };
    const channelId = args.channel_id;
    const tls = certAssignTls(args.meta_data_id, args.change);
    const assigned = args.change.server_certificate?.fingerprint ?? null;
    let backup: AssignBackup | undefined;
    let wrote = false;
    let unsettled = false;
    try {
      this.#timeLeft(command.deadline, WRITE_MIN_LEFT_MS, 'time_short', 'precheck');
      // 1. Pre-check: nothing is written.
      const version = await this.#deps.pluginVersion(session).catch(() => null);
      if (version === null) throw new Stop('plugin_missing', 'precheck');
      // M35 F2a: a fix job that paused this sender itself says so. For that command alone a
      // paused channel that deploys started is accepted: the redeploy may start it, because
      // the receiver is encrypted already and the new settings are the ones that go live.
      const byJob = args.paused_by_fix_job === true;
      const at = await this.#assignState(session, channelId, 'precheck', byJob);
      const lifted = byJob && at.state === 'PAUSED' && at.facts.initialState === 'STARTED';
      facts.state = at.state;
      const connector = at.facts.connectors.find((one) => one.metaDataId === args.meta_data_id);
      const first = await this.#definition(session, channelId, 'precheck');
      if (first.revision !== args.expected_revision) throw new Stop('channel_changed', 'precheck');
      const plan = this.#tlsPlan(first.definition, tls, 'precheck');
      if (plan.current.digest !== args.settings_digest) {
        throw new Stop('channel_changed', 'precheck');
      }
      const stores = await this.#read(session, 'precheck');
      const trust = checkNamed(stores, args.change, this.#deps.now(), 'precheck');
      const rule = tlsAssignmentRule(plan, tls, trust);
      if (rule !== undefined) throw new Stop(rule, 'precheck');
      // A started listener that can be probed is probed before the change.
      const target =
        at.state === 'STARTED' &&
        this.#deps.probeEnabled() &&
        connector?.kind === 'listener' &&
        connector.host !== null &&
        connector.port !== null
          ? { host: connector.host, port: connector.port }
          : undefined;
      if (target !== undefined) {
        facts.before =
          (await this.#deps.probe(target.host, target.port).catch(() => null)) ?? 'none';
      }
      steps.add('precheck', 'ok');

      // 2. The gateway's own copy of the definition, sealed.
      backup = {
        assignment_id: args.assignment_id,
        engine_id: engineId,
        channel_id: channelId,
        revision: first.revision,
        definition: first.definition,
        tls,
        made_at: this.#deps.now(),
      };
      try {
        await copies.put(backup);
        copies.prune(engineId, new Set([args.assignment_id]));
      } catch {
        throw new Stop('backup_failed', 'backup');
      }
      steps.add('backup', 'ok');

      // 3. Re-read: the definition must be the one of the copy, and every named certificate
      // must still be where and what it was.
      const second = await this.#definition(session, channelId, 'reread');
      if (
        second.revision !== first.revision ||
        storedDiffers('channel', first.definition, second.definition)
      ) {
        throw new Stop('channel_changed', 'reread');
      }
      try {
        checkNamed(await this.#read(session, 'reread'), args.change, this.#deps.now(), 'reread');
      } catch (error) {
        if (error instanceof Stop && !away(error)) throw new Stop('store_changed', 'reread');
        throw error;
      }
      steps.add('reread', 'ok');

      // 4. Build from what was just read, and prove that nothing else changed.
      let built: string;
      let builtDigest: string;
      try {
        built = applyTlsAssignment(second.definition, tls);
        builtDigest = readConnectorTls(readForm(built, second.revision), args.meta_data_id).digest;
      } catch {
        throw new Stop('build_failed', 'build');
      }
      const after = this.#tlsPlan(built, tls, 'build');
      if (
        !onlyTlsChanged(second.definition, built, args.meta_data_id) ||
        JSON.stringify(after.current.settings) !==
          JSON.stringify({ ...plan.after, configured: true })
      ) {
        throw new Stop('build_failed', 'build');
      }
      steps.add('build', 'ok');

      // 5. The journal, then ONE PUT.
      const saved = await this.#saved(
        session,
        at.state === 'UNDEPLOYED' ? [] : [{ channelId }],
        false,
      );
      this.#timeLeft(command.deadline, WRITE_MIN_LEFT_MS, 'time_short', 'write');
      run.journal = {
        engine_id: engineId,
        renewal_id: args.assignment_id,
        command_id: command.id,
        kind: 'assign',
        alias:
          args.change.server_certificate?.alias ??
          args.change.client_certificate?.alias ??
          args.change.trusted_certificates?.[0]?.alias ??
          '-',
        old_fingerprint: args.settings_digest,
        new_fingerprint: builtDigest,
        assign: {
          channel_id: channelId,
          meta_data_id: args.meta_data_id,
          state: at.state,
          presented_before: facts.before,
          assigned,
          ...(lifted ? { paused_by_job: true as const } : {}),
        },
        step: 'channel_put',
        trusted_changed: false,
        channels:
          at.state === 'UNDEPLOYED'
            ? []
            : [
                {
                  channel_id: channelId,
                  state: at.state,
                  redeploy_begun: false,
                  ...saved.get(channelId),
                },
              ],
        started_at: this.#deps.now(),
        step_at: this.#deps.now(),
      };
      try {
        await this.#deps.journals.write(run.journal);
      } catch {
        run.journal = undefined;
        throw new Stop('backup_failed', 'write');
      }
      let put: RollbackAnswer;
      try {
        put = await runDefinitionUpdate(
          session,
          { kind: 'channel', id: channelId },
          built,
          { maxDefinitionBytes: BACKUP_LIMITS.maxDefinitionBytes },
          second.revision,
        );
      } catch (error) {
        // Sent, or not known to be unsent: the roll back reads what the engine holds.
        wrote = true;
        run.sent = true;
        unsettled = true;
        if (error instanceof RollbackError && error.code === 'stored_differs') {
          steps.add('write', 'ok');
          throw new Stop('readback_failed', 'readback');
        }
        throw new Stop('write_failed', 'write');
      }
      if (!put.updated) {
        // Another revision on the engine, or the engine did not take it: nothing was written.
        this.#deps.journals.remove(engineId);
        run.journal = undefined;
        throw new Stop(put.notTaken ?? 'revision_moved', 'write');
      }
      wrote = true;
      run.sent = true;
      steps.add('write', 'ok');

      // 6. Read back (the update's own read back has compared the whole definition): the
      // connector's settings as built, and the revision the engine gave it.
      await this.#journal(run, 'readback');
      const third = await this.#definition(session, channelId, 'readback').catch(() => {
        throw new Stop('readback_failed', 'readback');
      });
      let stored: string | undefined;
      try {
        stored = readConnectorTls(third.definition, args.meta_data_id).digest;
      } catch {
        stored = undefined;
      }
      if (stored !== builtDigest) throw new Stop('readback_failed', 'readback');
      facts.revisionAfter = third.revision;
      steps.add('readback', 'ok');

      if (at.state === 'UNDEPLOYED') {
        // Saved, and not deployed: a channel nobody deployed is not deployed by this.
        steps.add('redeploy', 'skipped');
        steps.add('verify', 'skipped');
        facts.check = 'not_deployed';
        this.#deps.log.info('certificate.assigned', {
          engine_id: engineId,
          assignment_id: args.assignment_id,
          check: facts.check,
        });
        return this.#answerAssign('saved_not_deployed', null, steps, facts);
      }

      // 7. Redeploy, back to the state it had. This command's own save is the one revision
      // above the deployed one; another saved change must not go live with it.
      await this.#journal(run, 'redeploy');
      this.#timeLeft(command.deadline, FORWARD_STOP_MS, 'redeploy_failed', 'redeploy');
      // A sender the job paused comes up as the channel deploys (started) and stays so.
      const comesUp: Deployed = lifted ? 'STARTED' : (at.state as Deployed);
      const plain = { channelId, state: comesUp, facts: at.facts };
      const done = await this.#redeploy(
        run,
        plain,
        'redeploy_failed',
        'redeploy',
        true,
        undefined,
        1,
      );
      if (done === 'changes') throw new Stop('changes_not_deployed', 'redeploy');
      if (done === 'undeployed') throw new Stop('redeploy_failed', 'redeploy');
      steps.add('redeploy', 'ok');

      // 8. Check. A listener that was probed must present the assigned certificate; a
      // sender, and a listener that cannot be probed, is watched as the installer watches.
      await this.#journal(run, 'verify');
      const stopAt = command.deadline - FORWARD_STOP_MS;
      if (target !== undefined && assigned !== null) {
        const until = Date.now() + this.#timing.listenerMs;
        for (;;) {
          const print = await this.#deps.probe(target.host, target.port).catch(() => null);
          facts.after = print ?? 'none';
          if (print === assigned) break;
          if (Date.now() >= until || this.#deps.now() >= stopAt) {
            steps.add('verify', 'failed');
            throw new Stop('verify_failed', 'verify');
          }
          await this.#sleep(this.#timing.pollMs);
        }
        steps.add('verify', 'ok');
        facts.check = 'presented';
      } else {
        const one = {
          channelId,
          state: comesUp,
          facts: {
            initialState: at.facts.initialState,
            // Watched, never probed, each side by its own counter: without an address a
            // listener is not probed.
            connectors:
              connector === undefined || connector.kind === 'other'
                ? []
                : [{ ...connector, host: null, port: null }],
          },
        };
        const print = { old_fingerprint: '', new_fingerprint: '' };
        const verified = await this.#verify(run, [one], new Map(), print, stopAt);
        steps.add('verify', verified);
        if (verified === 'failed') throw new Stop('verify_failed', 'verify');
        facts.check = 'not_probed';
      }
    } catch (error) {
      const order = ['write', 'readback', 'redeploy', 'verify'] as const;
      const done = order.filter((code) => steps.rows.some((one) => one.code === code)).length;
      const at = order[Math.min(done, order.length - 1)] as (typeof order)[number];
      const stop =
        error instanceof Stop
          ? error
          : wrote
            ? new Stop(`${at}_failed`, at)
            : new Stop('engine_unreachable', steps.rows.length === 0 ? 'precheck' : 'backup');
      if (stop.step !== 'verify' || steps.rows.every((one) => one.code !== 'verify')) {
        steps.add(stop.step, 'failed');
      }
      this.#deps.log.warn('certificate.assign_failed', {
        engine_id: engineId,
        assignment_id: args.assignment_id,
        step: stop.step,
        code: stop.code,
      });
      if (!wrote || backup === undefined || run.journal === undefined) {
        return this.#answerAssign('failed', stop.code, steps, facts);
      }
      const back = await this.#rollBackAssign(run, backup, { mode: 'automatic', unsettled });
      if (run.left !== undefined) facts.left = run.left;
      if (back !== undefined && back !== 'retry') {
        this.#hold(args.assignment_id, true, true);
        return this.#answerAssign('rollback_failed', back.code, steps, facts);
      }
      return this.#answerAssign('rolled_back', stop.code, steps, facts);
    }
    this.#deps.log.info('certificate.assigned', {
      engine_id: engineId,
      assignment_id: args.assignment_id,
      check: facts.check,
    });
    return this.#answerAssign('assigned', null, steps, facts);
  }

  /**
   * M35 F2a, `certificate.listener_handshake`: ONE handshake now with the listener of one
   * connector, with the probe's own code (no byte is sent, nothing is written). A listener
   * that does not take the connection yet (it is still starting) is asked again for a short
   * time. The answer: the outcome and the fingerprint of the leaf, never a certificate.
   */
  async handshake(engineId: string, args: CertListenerHandshakeArgs): Promise<Outcome> {
    const session = this.#deps.session(engineId);
    if (session === undefined) return { status: 'failed', reason: 'engine_unreachable' };
    const shake = this.#deps.handshake;
    if (shake === undefined || !this.#deps.probeEnabled()) {
      return { status: 'failed', reason: 'probe_off' };
    }
    let facts: InstallChannelFacts;
    try {
      facts = await this.#deps.channelFacts(session, args.channel_id);
    } catch {
      return { status: 'failed', reason: 'engine_unreachable' };
    }
    const one = facts.connectors.find((c) => c.metaDataId === args.meta_data_id);
    if (one === undefined || one.kind !== 'listener') {
      return { status: 'failed', reason: 'not_a_listener' };
    }
    if (one.host === null || one.port === null) {
      return { status: 'failed', reason: 'listener_address_unknown' };
    }
    const until = Date.now() + this.#timing.listenerMs;
    const waits: readonly string[] = ['refused', 'timeout', 'unreachable'];
    let attempts = 0;
    let seen: { outcome: TlsProbeOutcome; leaf: string | null };
    for (;;) {
      attempts += 1;
      try {
        seen = await shake(one.host, one.port);
      } catch {
        // The probe itself broke: nobody knows what the listener did. No outcome, and a code
        // that does not prove "no handshake was made", so the hub puts nothing back.
        this.#deps.log.warn('certificate.listener_handshake_failed', {
          engine_id: engineId,
          channel_id: args.channel_id,
        });
        return { status: 'failed', reason: 'probe_failed' };
      }
      if (!waits.includes(seen.outcome) || Date.now() >= until || attempts >= 200) break;
      await this.#sleep(this.#timing.pollMs);
    }
    const data: CertListenerHandshakeAnswer = {
      outcome: seen.outcome,
      leaf_fingerprint_sha256: seen.outcome === 'ok' ? seen.leaf : null,
      attempts,
    };
    this.#deps.log.info('certificate.listener_handshake', {
      engine_id: engineId,
      channel_id: args.channel_id,
      outcome: seen.outcome,
    });
    return { status: 'ok', data };
  }

  /** At start: the unfinished assignment of one engine is rolled back and answered. */
  async #recoverAssign(
    run: Run,
    journal: InstallJournal,
  ): Promise<{ commandId: string; outcome: Outcome } | 'retry'> {
    const { engineId, steps } = run;
    const told = journal.assign;
    const facts: AssignFacts = {
      state: told?.state,
      check: null,
      before: told?.presented_before ?? 'not_probed',
      after: 'not_probed',
      revisionAfter: null,
    };
    const backup =
      this.#deps.assignBackups === undefined
        ? 'missing'
        : await this.#deps.assignBackups.get(engineId, journal.renewal_id);
    let failed: RollBackEnd;
    if (backup === 'missing' || backup === 'unreadable' || told === undefined) {
      steps.add('rollback', 'failed');
      failed = { code: backup === 'missing' ? 'backup_missing' : 'backup_unreadable', wrote: true };
    } else {
      failed = await this.#rollBackAssign(run, backup, { mode: 'recovery' });
      if (run.left !== undefined) facts.left = run.left;
    }
    if (failed === 'retry') {
      this.#running.delete(engineId);
      return 'retry';
    }
    this.#deps.log.warn('certificate.assign_recovered', {
      engine_id: engineId,
      assignment_id: journal.renewal_id,
      code: failed === undefined ? 'rolled_back' : failed.code,
    });
    if (failed !== undefined) this.#hold(journal.renewal_id, true, true);
    const outcome =
      failed !== undefined
        ? this.#answerAssign('rollback_failed', failed.code, steps, facts)
        : this.#answerAssign('rolled_back', 'interrupted', steps, facts);
    return { commandId: journal.command_id, outcome };
  }

  /** The answer of an assignment: a status, a fixed code, step rows and fixed words. */
  #answerAssign(
    status: CertAssignAnswer['status'],
    code: AnyCode | null,
    steps: Steps,
    facts: AssignFacts,
  ): Outcome {
    const known = (CERT_ASSIGN_ANSWER_CODES as readonly string[]).includes(code ?? '');
    const reason: CertAssignAnswerCode | null =
      code === null
        ? null
        : status === 'rollback_failed'
          ? ASSIGN_ROLLBACK_CODES.includes(code)
            ? (code as CertAssignAnswerCode)
            : 'rollback_failed'
          : known
            ? (code as CertAssignAnswerCode)
            : status === 'failed'
              ? 'engine_unreachable'
              : 'rollback_failed';
    const data: CertAssignAnswer = {
      status,
      reason_code: reason,
      steps: steps.rows as CertAssignAnswer['steps'],
      channel_state: facts.state === undefined ? null : STATE_WORD[facts.state],
      check: facts.check,
      presented_before: facts.before,
      presented_after: facts.after,
      revision_after: facts.revisionAfter,
      ...(facts.left === undefined ? {} : { left: facts.left }),
    };
    return (status === 'assigned' || status === 'saved_not_deployed') && reason === null
      ? { status: 'ok', data }
      : { status: 'failed', reason: reason ?? 'rollback_failed', data };
  }

  /** One channel's definition and revision, whole, into the caller's memory only. */
  async #definition(
    session: EngineSession,
    channelId: string,
    step: AnyStep,
  ): Promise<{ revision: number; definition: string }> {
    let answer: { revision: number | null; definition: string };
    try {
      answer = await runBackup(
        session,
        'backup.channel',
        { channel_id: channelId },
        { maxDefinitionBytes: BACKUP_LIMITS.maxDefinitionBytes },
      );
    } catch (error) {
      const code = error instanceof ReadError ? error.code : 'engine_error';
      if (code === 'not_found') throw new Stop('channel_unknown', step);
      if (code === 'engine_error') throw new Stop('engine_unreachable', step);
      throw new Stop('definition_unreadable', step);
    }
    if (answer.revision === null) throw new Stop('definition_unreadable', step);
    return { revision: answer.revision, definition: answer.definition };
  }

  /** The plan of an assignment on a definition, with the editor's fixed codes as stops. */
  #tlsPlan(
    definition: string,
    tls: ReturnType<typeof certAssignTls>,
    step: AnyStep,
  ): ReturnType<typeof planTlsAssignment> {
    try {
      return planTlsAssignment(definition, tls);
    } catch (error) {
      const code = error instanceof EditError ? error.code : 'bad_definition';
      if (
        code === 'connector_not_found' ||
        code === 'connector_not_supported' ||
        code === 'wrong_side' ||
        code === 'tls_settings_unknown'
      ) {
        throw new Stop(code, step);
      }
      throw new Stop('definition_unreadable', step);
    }
  }

  /**
   * The channel's state before an assignment, with the refusals of an install's plan: a
   * channel between two states is waited for; saved changes that are not deployed, and a
   * channel a redeploy would start, refuse. A channel that is not deployed stays so.
   */
  async #assignState(
    session: EngineSession,
    channelId: string,
    step: AnyStep,
    pausedByJob = false,
  ): Promise<{ state: Deployed | 'UNDEPLOYED'; facts: InstallChannelFacts }> {
    let status = await session.channelStatus(channelId);
    const until = Date.now() + this.#timing.transitionMs;
    while (
      status !== undefined &&
      status.state !== 'UNDEPLOYED' &&
      !DEPLOYED.includes(status.state)
    ) {
      if (Date.now() >= until) throw new Stop('channel_would_start', step);
      await this.#sleep(this.#timing.pollMs);
      status = await session.channelStatus(channelId);
    }
    const facts = await this.#deps.channelFacts(session, channelId);
    if (status === undefined || status.state === 'UNDEPLOYED') {
      return { state: 'UNDEPLOYED', facts };
    }
    if (status.deployedRevisionDelta !== 0 || status.codeTemplatesChanged === true) {
      throw new Stop('changes_not_deployed', step);
    }
    const state = status.state as Deployed;
    const initial = facts.initialState;
    const stopped = status.connectors.filter((one) => one.state === 'STOPPED');
    const wouldStart =
      (state === 'STOPPED' && initial !== 'STOPPED') ||
      // M35 F2a: lifted only for the assignment of a sender a fix job paused itself, and
      // only for a channel that deploys started. Every other caller is refused as before.
      (state === 'PAUSED' && initial !== 'PAUSED' && !(pausedByJob && initial === 'STARTED')) ||
      (state === 'STARTED' && stopped.length > 0) ||
      (state === 'PAUSED' && stopped.some((one) => one.metaDataId !== 0));
    if (wouldStart) throw new Stop('channel_would_start', step);
    return { state, facts };
  }

  /**
   * The roll back of an assignment. The definition on the engine is read (after an unclear
   * PUT, and at start right after one, until it has stayed the same for `settleMs`). Equal
   * to the copy: nothing is put. Equal to what this assignment built: the copy is PUT once,
   * with the revision just read. Anything else is somebody's save after this command's
   * PUT and is never overwritten. Then the channel is redeployed to the state it had when
   * the forward part had begun to redeploy it, also when that left it undeployed, and a
   * listener probed before must present what it presented then. One the forward part had not
   * begun to redeploy is left alone, and must be in the state it had. Only reading is
   * repeated; never cut off by the deadline.
   */
  async #rollBackAssign(
    run: Run,
    backup: AssignBackup,
    how: { mode: 'automatic'; unsettled: boolean } | { mode: 'recovery' },
  ): Promise<RollBackEnd> {
    const { session, steps, engineId } = run;
    const patienceUntil = Date.now() + this.#timing.patienceMs;
    const read: Patient = async (call) => {
      let wait = this.#timing.pollMs;
      for (;;) {
        try {
          return await call();
        } catch (error) {
          if (!away(error)) throw error;
          if (how.mode === 'recovery' && !run.sent) throw new Retry();
          if (Date.now() >= patienceUntil) throw error;
          await this.#sleep(wait);
          wait = Math.min(wait * 2, 30_000);
        }
      }
    };
    const channelId = backup.channel_id;
    const definition = async (settle: boolean) => {
      const once = () => read(() => this.#definition(session, channelId, 'rollback'));
      let last = await once();
      if (!settle) return last;
      let since = Date.now();
      while (Date.now() - since < this.#timing.settleMs) {
        if (Date.now() >= patienceUntil) throw new Stop('rollback_failed', 'rollback');
        await this.#sleep(Math.min(this.#timing.pollMs, this.#timing.settleMs));
        const next = await once();
        if (next.revision !== last.revision || next.definition !== last.definition) {
          since = Date.now();
        }
        last = next;
      }
      return last;
    };
    try {
      const at = run.journal;
      const unsettled =
        how.mode === 'automatic'
          ? how.unsettled
          : at !== undefined &&
            (at.step === 'channel_put' || at.step === 'rollback') &&
            (at.step_at === undefined || this.#deps.now() - at.step_at < RECENT_PUT_MS);
      if (how.mode === 'automatic') await this.#journalQuiet(run, 'rollback');
      const now = await definition(unsettled);
      const built = readForm(applyTlsAssignment(backup.definition, backup.tls), backup.revision);
      if (storedDiffers('channel', backup.definition, now.definition)) {
        if (storedDiffers('channel', built, now.definition)) {
          throw new Stop('channel_changed_by_other', 'rollback');
        }
        if (how.mode === 'recovery') await this.#journalQuiet(run, 'rollback');
        run.sent = true;
        let put: RollbackAnswer | undefined;
        try {
          put = await runDefinitionUpdate(
            session,
            { kind: 'channel', id: channelId },
            backup.definition,
            { maxDefinitionBytes: BACKUP_LIMITS.maxDefinitionBytes },
            now.revision,
          );
        } catch {
          put = undefined;
        }
        // Not taken, and not because somebody saved: the old settings are not back.
        if (put?.notTaken !== undefined) throw new Stop('rollback_failed', 'rollback');
        // The channel changed between the read and the PUT: somebody saved.
        if (put?.updated === false) throw new Stop('channel_changed_by_other', 'rollback');
        if (put === undefined) {
          // No clear answer: what the engine holds once it has settled decides.
          const got = await definition(true);
          if (storedDiffers('channel', backup.definition, got.definition)) {
            throw new Stop('rollback_failed', 'rollback');
          }
        }
      }
      // The channel is redeployed only when the forward part had begun to: otherwise the
      // deployed channel never ran the new settings.
      const begun = (at?.channels ?? []).find((one) => one.redeploy_begun);
      if (at?.assign?.paused_by_job === true) {
        // M35 F2a: a sender a fix job paused. Its definition is as before now, and it must
        // not run with those plain settings against a receiver that is encrypted already,
        // not even for a second: no redeploy. A channel the forward part had started is
        // paused (it runs the new settings until then); the answer says how it was left.
        let seen = (await read(() => session.channelStatus(channelId)))?.state ?? 'UNDEPLOYED';
        if (seen !== 'PAUSED' && seen !== 'STOPPED' && seen !== 'UNDEPLOYED') {
          const paused = await this.#control(run, 'pause', channelId, (s) => s === 'PAUSED');
          if (!paused) throw new Stop('rollback_failed', 'rollback');
          seen = 'PAUSED';
        }
        run.left = seen === 'PAUSED' ? 'paused' : seen === 'STOPPED' ? 'stopped' : 'not_deployed';
      } else if (begun !== undefined) {
        const plan = { channelId, state: begun.state };
        // Undeployed: deployed again only with the definition of the copy, read once more
        // now, and with the code templates it had.
        const same = async (): Promise<boolean> => {
          const held = await definition(false);
          if (storedDiffers('channel', backup.definition, held.definition)) {
            throw new Stop('channel_changed_by_other', 'rollback');
          }
          return this.#sameTemplates(session, channelId, begun, read);
        };
        const done = await this.#redeploy(
          run,
          plan,
          'rollback_failed',
          'rollback',
          false,
          read,
          2,
          same,
        );
        if (done !== 'done') throw new Stop('changes_not_deployed', 'rollback');
        const told = at?.assign;
        if (told !== undefined && this.#deps.probeEnabled()) {
          const before = told.presented_before;
          const facts = await read(() => this.#deps.channelFacts(session, channelId));
          const one = facts.connectors.find((c) => c.metaDataId === told.meta_data_id);
          if (
            before !== 'not_probed' &&
            one?.kind === 'listener' &&
            one.host !== null &&
            one.port !== null
          ) {
            const until = Date.now() + this.#timing.listenerMs;
            for (;;) {
              const print = await this.#deps.probe(one.host, one.port).catch(() => null);
              const fits =
                before === 'none'
                  ? told.assigned === null || print !== told.assigned
                  : print === before;
              if (fits) break;
              if (Date.now() >= until) throw new Stop('rollback_failed', 'rollback');
              await this.#sleep(this.#timing.pollMs);
            }
          }
        }
      } else {
        for (const one of at?.channels ?? []) {
          if (!(await this.#asItWas(run, one.channel_id, one.state, read))) {
            throw new Stop('rollback_failed', 'rollback');
          }
        }
      }
      steps.add('rollback', 'ok');
      return undefined;
    } catch (error) {
      if (error instanceof Retry) return 'retry';
      steps.add('rollback', 'failed');
      const code = error instanceof Stop ? error.code : 'rollback_failed';
      this.#deps.log.error('certificate.assign_rollback_failed', {
        engine_id: engineId,
        assignment_id: backup.assignment_id,
        code,
      });
      return { code, wrote: true };
    }
  }

  // --- pieces ------------------------------------------------------------------------------

  #answer(
    status: CertInstallAnswer['status'],
    code: CertInstallAnswerCode | null,
    steps: Steps,
  ): Outcome {
    const data: CertInstallAnswer = {
      status,
      reason_code: code,
      steps: steps.rows as CertInstallAnswer['steps'],
    };
    const reached = code === null && (status === 'installed' || status === 'rolled_back');
    return reached
      ? { status: 'ok', data }
      : { status: 'failed', reason: code ?? 'rollback_failed', data };
  }

  #timeLeft(deadline: number, needed: number, code: AnyCode, step: AnyStep): void {
    if (deadline - this.#deps.now() < needed) throw new Stop(code, step);
  }

  async #journal(run: Run, step: InstallJournal['step']): Promise<void> {
    if (run.journal === undefined) return;
    run.journal = { ...run.journal, step, step_at: this.#deps.now() };
    await this.#deps.journals.write(run.journal);
  }

  /** A journal write of a roll back that must go on: a full disk must not stop it. */
  async #journalQuiet(run: Run, step: InstallJournal['step']): Promise<void> {
    try {
      await this.#journal(run, step);
    } catch {
      this.#deps.log.error('renewal.journal_write_failed', { engine_id: run.engineId });
    }
  }

  /** Marks the backup. A failure here never replaces the answer. */
  #hold(renewalId: string, hold: boolean, assign = false): void {
    try {
      if (assign) this.#deps.assignBackups?.setHold(renewalId, hold);
      else this.#deps.backups.setHold(renewalId, hold);
    } catch {
      this.#deps.log.error('renewal.hold_failed', { renewal_id: renewalId });
    }
  }

  /**
   * Reads the stores until they have been the same for `settleMs`: after a PUT with no
   * answer the engine may still write. Gives up at `limit` (local clock).
   */
  async #settled(read: () => Promise<KeyedStores>, limit: number): Promise<KeyedStores> {
    const mark = (stores: KeyedStores): string => {
      const seen = seeStores(asWritten(stores), 'rollback');
      const line = (one: Seen): string =>
        `${one.alias} ${one.prints.join()} ${one.key?.digest ?? ''}`;
      return JSON.stringify([seen.local.map(line).sort(), seen.trusted.map(line).sort()]);
    };
    let last = await read();
    let key = mark(last);
    let since = Date.now();
    while (Date.now() - since < this.#timing.settleMs) {
      if (Date.now() >= limit) throw new Stop('rollback_failed', 'rollback');
      await this.#sleep(Math.min(this.#timing.pollMs, this.#timing.settleMs));
      last = await read();
      const next = mark(last);
      if (next !== key) {
        key = next;
        since = Date.now();
      }
    }
    return last;
  }

  async #read(
    session: EngineSession,
    step: AnyStep,
    raw?: (seen: RawStores) => void,
  ): Promise<KeyedStores> {
    try {
      return await readKeyedStores(async () => {
        const seen = await rawPluginStores(session, READ_LIMITS);
        raw?.(seen);
        return seen;
      });
    } catch (error) {
      const code = error instanceof KeyedStoreError ? error.code : 'engine_error';
      if (code === 'plugin_missing') throw new Stop('plugin_missing', step);
      if (code === 'engine_error') throw new Stop('engine_unreachable', step);
      throw new Stop('store_shape_unknown', step);
    }
  }

  /** The alias's entry, the trusted entries that hold the old certificate, and the channels. */
  #locate(
    stores: KeyedStores,
    args: { alias: string; old_fingerprint: string },
    step: CertRenewalStepCode,
  ): { index: number; twins: number[]; channelNames: string[] } {
    const named = stores.local.flatMap((one, index) => (one.alias === args.alias ? [index] : []));
    if (named.length === 0) throw new Stop('alias_not_found', step);
    if (named.length > 1) throw new Stop('alias_ambiguous', step);
    const index = named[0] as number;
    const holds = (entry: KeyedStoreEntry): boolean =>
      printsOf(entry.certificate)?.includes(args.old_fingerprint) === true;
    if (
      printsOf((stores.local[index] as KeyedStoreEntry).certificate)?.[0] !== args.old_fingerprint
    ) {
      throw new Stop('fingerprint_mismatch', step);
    }
    if (stores.local.some((one, at) => at !== index && holds(one))) {
      throw new Stop('alias_shared', step);
    }
    const twins = stores.trusted.flatMap((one, at) => (holds(one) ? [at] : []));
    // The channels the plugin names for the alias, and for every trusted entry replaced: a
    // sender that trusts the old certificate would refuse the new one until it is redeployed.
    const channelNames = [
      ...new Set([
        ...(stores.local[index] as KeyedStoreEntry).channelNames,
        ...twins.flatMap((at) => (stores.trusted[at] as KeyedStoreEntry).channelNames),
      ]),
    ].sort();
    return { index, twins, channelNames };
  }

  /** Every entry as read, with the alias's pair and the twins' certificate replaced. */
  #build(
    stores: KeyedStores,
    target: { index: number; twins: number[] },
    pair: { certificate_pem: string; key_pem: string },
    step: CertRenewalStepCode,
  ): { local: StoreWriteEntry[]; trusted: StoreWriteEntry[] } {
    const local = plain(stores.local).map((one, index) =>
      index === target.index
        ? { alias: one.alias, certificate: pair.certificate_pem, key: pair.key_pem }
        : one,
    );
    const trusted = plain(stores.trusted).map((one, index) =>
      target.twins.includes(index) ? { alias: one.alias, certificate: pair.certificate_pem } : one,
    );
    const whole =
      local.length === stores.local.length &&
      trusted.length === stores.trusted.length &&
      local.every((one, index) => one.alias === stores.local[index]?.alias) &&
      trusted.every((one, index) => one.alias === stores.trusted[index]?.alias) &&
      [...local, ...trusted].every((one) => one.alias !== '' && one.certificate !== '') &&
      local.every((one) => typeof one.key === 'string' && one.key !== '');
    if (!whole) throw new Stop('store_shape_unknown', step);
    return { local, trusted };
  }

  /**
   * Refusals before the first write, over every entry of every store that will be written:
   * a chain (the plugin damages or refuses it), and a key that is not RSA where the plugin
   * is below 1.0.7 or its version cannot be read.
   */
  #guard(
    next: { local: readonly StoreWriteEntry[]; trusted: readonly StoreWriteEntry[] },
    trustedWritten: boolean,
    version: string | null,
    step: AnyStep,
  ): void {
    const seen = seeStores(next, step);
    const written = trustedWritten ? [...seen.local, ...seen.trusted] : seen.local;
    if (written.some((one) => one.prints.length > 1)) throw new Stop('certificate_chain', step);
    const ecTaken = gatewayReleaseAtLeast(version, PLUGIN_EC_MINIMUM);
    if (!ecTaken && seen.local.some((one) => one.key?.type !== 'rsa')) {
      throw new Stop('key_type_unsupported', step);
    }
  }

  /**
   * The channels to redeploy, each exactly one channel of the engine, with the checks that
   * refuse before any write. An undeployed channel is left out: it stays undeployed.
   */
  async #plan(
    session: EngineSession,
    names: readonly string[],
    step: CertRenewalStepCode,
  ): Promise<Plan[]> {
    if (names.length === 0) return [];
    let statuses = await session.channelStatuses();
    const plans: Plan[] = [];
    for (const name of names) {
      const found = statuses.filter((one) => one.name === name);
      if (found.length !== 1) throw new Stop('channel_unknown', step);
      let status = found[0] as DashboardStatus;
      if (status.state === 'UNDEPLOYED') continue;
      // Between two states: wait for it, at most a minute.
      const until = Date.now() + this.#timing.transitionMs;
      while (!DEPLOYED.includes(status.state)) {
        if (Date.now() >= until) throw new Stop('channel_would_start', step);
        await this.#sleep(this.#timing.pollMs);
        statuses = await session.channelStatuses();
        const again = statuses.find((one) => one.channelId === status.channelId);
        if (again === undefined) throw new Stop('channel_unknown', step);
        if (again.state === 'UNDEPLOYED') break;
        status = again;
      }
      if (status.state === 'UNDEPLOYED' || !DEPLOYED.includes(status.state)) continue;
      // A redeploy puts the saved definition live: somebody's unfinished edit must not go
      // into production with a certificate.
      if (status.deployedRevisionDelta !== 0 || status.codeTemplatesChanged === true) {
        throw new Stop('changes_not_deployed', step);
      }
      const state = status.state as Deployed;
      const facts = await this.#deps.channelFacts(session, status.channelId);
      const initial = facts.initialState;
      const stopped = status.connectors.filter((one) => one.state === 'STOPPED');
      const wouldStart =
        // Stopped: only a channel that deploys stopped stays as it is. One that deploys
        // paused would send what is queued.
        (state === 'STOPPED' && initial !== 'STOPPED') ||
        // Paused: one that deploys started would start; one that deploys stopped could
        // only be paused again by starting it first.
        (state === 'PAUSED' && initial !== 'PAUSED') ||
        // A connector stopped on its own: a redeploy would start it. The stopped source
        // of a paused channel is normal.
        (state === 'STARTED' && stopped.length > 0) ||
        (state === 'PAUSED' && stopped.some((one) => one.metaDataId !== 0));
      if (wouldStart) throw new Stop('channel_would_start', step);
      plans.push({ channelId: status.channelId, state, facts });
    }
    return plans;
  }

  /** One handshake per listener, before the write. Key: `channelId:metaDataId`. */
  async #probeAll(plans: readonly Plan[]): Promise<Map<string, string | null>> {
    const out = new Map<string, string | null>();
    if (!this.#deps.probeEnabled()) return out;
    for (const plan of plans) {
      for (const one of plan.facts.connectors) {
        if (one.kind !== 'listener' || one.host === null || one.port === null) continue;
        const print = await this.#deps.probe(one.host, one.port).catch(() => null);
        out.set(`${plan.channelId}:${one.metaDataId}`, print);
      }
    }
    return out;
  }

  /**
   * What is saved for these channels now: the revision (when asked for) and a digest of the
   * linked code templates. What cannot be read is left out: not known, never a guess. Read
   * before the forward part checks each channel for saved changes, so what passes that check
   * is what ran.
   */
  async #saved(
    session: EngineSession,
    channels: readonly { channelId: string }[],
    revisions: boolean,
  ): Promise<Map<string, Saved>> {
    const out = new Map<string, Saved>();
    if (channels.length === 0) return out;
    const set = await this.#templateSet(session).catch(() => undefined);
    for (const { channelId } of channels) {
      const revision = revisions
        ? await session
            .channelRevision(channelId, BACKUP_LIMITS.maxDefinitionBytes)
            .catch(() => undefined)
        : undefined;
      out.set(channelId, {
        ...(revision === undefined ? {} : { revision }),
        ...(set === undefined ? {} : { templates: templatesDigest(set, channelId) }),
      });
    }
    return out;
  }

  /** The engine's code templates and libraries; undefined for an answer that is not such. */
  async #templateSet(session: EngineSession): Promise<TemplateSet | undefined> {
    const tree = (key: 'codeTemplateLibraries' | 'codeTemplates') =>
      fetchDefinitionTree(session, key, {}, READ_LIMITS.maxDefinitionBytes);
    try {
      return templateSet(await tree('codeTemplateLibraries'), await tree('codeTemplates'));
    } catch (error) {
      if (error instanceof ReadError && error.code !== 'engine_error') return undefined;
      throw error;
    }
  }

  /** True only when the linked code templates are known to be the ones of `saved`. */
  async #sameTemplates(
    session: EngineSession,
    channelId: string,
    saved: Saved,
    read: Patient,
  ): Promise<boolean> {
    if (saved.templates === undefined) return false;
    const set = await read(() => this.#templateSet(session));
    return set !== undefined && templatesDigest(set, channelId) === saved.templates;
  }

  /** True only when nobody is known to have saved the channel or its templates since `saved`. */
  async #sameSaved(
    session: EngineSession,
    channelId: string,
    saved: Saved,
    read: Patient,
  ): Promise<boolean> {
    if (saved.revision === undefined) return false;
    const revision = await read(() =>
      session.channelRevision(channelId, BACKUP_LIMITS.maxDefinitionBytes),
    );
    return (
      revision === saved.revision && (await this.#sameTemplates(session, channelId, saved, read))
    );
  }

  /**
   * True when a channel this command did not touch is in the state it had. One between two
   * states is waited for; nothing is sent.
   */
  async #asItWas(run: Run, channelId: string, state: Deployed, read: Patient): Promise<boolean> {
    const until = Date.now() + this.#timing.transitionMs;
    for (;;) {
      const seen = (await read(() => run.session.channelStatus(channelId)))?.state ?? 'UNDEPLOYED';
      if (seen === state) return true;
      if (seen === 'UNDEPLOYED' || DEPLOYED.includes(seen) || Date.now() >= until) return false;
      await this.#sleep(this.#timing.pollMs);
    }
  }

  /** Sends one control once, then reads the status until `done` or the time is up. */
  async #control(
    run: Run,
    action: 'start' | 'resume' | 'pause' | 'stop',
    channelId: string,
    done: (state: string) => boolean,
  ): Promise<boolean> {
    // A control that fails or times out is not a failure yet: the status decides.
    run.sent = true;
    await run.session.control(action, channelId).catch(() => undefined);
    const until = Date.now() + this.#timing.controlMs;
    for (;;) {
      const state = await run.session
        .channelStatus(channelId)
        .then((status) => status?.state ?? 'UNDEPLOYED')
        .catch(() => '');
      if (done(state)) return true;
      if (Date.now() >= until) return false;
      await this.#sleep(this.#timing.pollMs);
    }
  }

  /**
   * Redeploys one channel and brings it back to the state it had. Its status is read right
   * before: `undeployed` (somebody undeployed it) and `changes` (a saved change that is not
   * deployed: a redeploy would put it live) send nothing. With `again` (a roll back, for a
   * channel this command itself had begun to redeploy) an undeployed channel is deployed when
   * `again` says that what is saved is what ran before; else the answer is `changes`.
   */
  async #redeploy(
    run: Run,
    plan: { channelId: string; state: Deployed },
    code: CertInstallAnswerCode,
    step: CertRenewalStepCode,
    journaled: boolean,
    read: Patient = (call) => call(),
    /**
     * M29 C3b: how many saved revisions above the deployed one are this command's own (its
     * PUT, and the PUT of its roll back). 0 everywhere else: any saved change refuses.
     */
    ownSaves = 0,
    again?: () => Promise<boolean>,
  ): Promise<'done' | 'undeployed' | 'changes'> {
    const { session } = run;
    const id = plan.channelId;
    const status = await read(() => session.channelStatus(id));
    if (status === undefined || status.state === 'UNDEPLOYED') {
      if (again === undefined) return 'undeployed';
      if (!(await again())) return 'changes';
    } else {
      const delta = status.deployedRevisionDelta;
      if (
        (delta !== 0 && !(delta > 0 && delta <= ownSaves)) ||
        status.codeTemplatesChanged === true
      ) {
        return 'changes';
      }
    }
    if (journaled && run.journal !== undefined) {
      run.journal = {
        ...run.journal,
        channels: run.journal.channels.map((one) =>
          one.channel_id === plan.channelId ? { ...one, redeploy_begun: true } : one,
        ),
      };
      await this.#deps.journals.write(run.journal);
    }
    // The deployment time tells a redeploy that happened from one that did not: a control
    // with no answer leaves a deployed channel looking exactly as before, and so does a
    // control that timed out while the engine still deploys. Both are waited for.
    const before = status?.deployedDate?.time;
    run.sent = true;
    await session.control('deploy', id).catch(() => undefined);
    const until = Date.now() + this.#timing.controlMs;
    let now: string;
    for (;;) {
      const seen = await session.channelStatus(id).catch(() => undefined);
      now = seen?.state ?? '';
      const at = seen?.deployedDate?.time;
      if (DEPLOYED.includes(now) && at !== undefined && at !== before) break;
      if (Date.now() >= until) throw new Stop(code, step);
      await this.#sleep(this.#timing.pollMs);
    }
    if (now === plan.state) return 'done';
    const is = (state: Deployed) => (seen: string) => seen === state;
    let ok: boolean;
    if (plan.state === 'STARTED') {
      ok = await this.#control(run, now === 'PAUSED' ? 'resume' : 'start', id, is('STARTED'));
    } else if (plan.state === 'STOPPED') {
      ok = await this.#control(run, 'stop', id, is('STOPPED'));
    } else {
      // Paused again. A channel that came up stopped is started first (only at a roll back:
      // an install refuses such a channel before any write).
      ok = now === 'STOPPED' ? await this.#control(run, 'start', id, is('STARTED')) : true;
      ok = ok && (await this.#control(run, 'pause', id, is('PAUSED')));
    }
    if (!ok) throw new Stop(code, step);
    return 'done';
  }

  /** True when the engine says the channel is not deployed; false also when it says nothing. */
  #isOff(session: EngineSession, channelId: string): Promise<boolean> {
    return session.channelStatus(channelId).then(
      (status) => status === undefined || status.state === 'UNDEPLOYED',
      () => false,
    );
  }

  /** After a roll back that failed: its backup names the channels that were deployed. */
  async #keepDeployed(backup: StoreBackup, journal: InstallJournal | undefined): Promise<void> {
    const ids = [
      ...new Set([
        ...(backup.deployed_before ?? []),
        ...(journal?.channels ?? []).map((one) => one.channel_id),
      ]),
    ];
    if (ids.length === 0) return;
    try {
      await this.#deps.backups.put({ ...backup, deployed_before: ids });
    } catch {
      this.#deps.log.error('renewal.hold_failed', { renewal_id: backup.renewal_id });
    }
  }

  /**
   * After the redeploys. A listener that presented the old certificate must present the new
   * one; one that presented another does not use this alias and must present the new one or
   * the same as before. Listeners that could not be probed and every sender are watched,
   * all at the same time. A message passed when a sender SENT it or a listener RECEIVED it:
   * a sender's RECEIVED also rises with each message that only joins its queue.
   */
  async #verify(
    run: Run,
    plans: readonly Plan[],
    probed: ReadonlyMap<string, string | null>,
    args: { old_fingerprint: string; new_fingerprint: string },
    stopAt: number,
  ): Promise<StepOutcome> {
    if (plans.length === 0) return 'skipped';
    const { session } = run;
    const watched = new Map<string, 'SENT' | 'RECEIVED'>();
    const listeners: { host: string; port: number; before: string }[] = [];
    for (const plan of plans) {
      for (const one of plan.facts.connectors) {
        const key = `${plan.channelId}:${one.metaDataId}`;
        const before = probed.get(key) ?? null;
        if (one.kind === 'listener' && before !== null && one.host !== null && one.port !== null) {
          listeners.push({ host: one.host, port: one.port, before });
        } else if (one.kind !== 'other') {
          watched.set(key, one.kind === 'listener' ? 'RECEIVED' : 'SENT');
        }
      }
    }
    // The first reading of the watch is taken after the last redeploy.
    const first = watched.size === 0 ? [] : await session.channelStatuses();
    const watchUntil = Date.now() + this.#timing.watchMs;
    const until = Date.now() + this.#timing.listenerMs;
    for (const one of listeners) {
      const fits = (print: string | null): boolean =>
        print === args.new_fingerprint ||
        (one.before !== args.old_fingerprint && print === one.before);
      for (;;) {
        if (fits(await this.#deps.probe(one.host, one.port).catch(() => null))) break;
        if (Date.now() >= until || this.#deps.now() >= stopAt) return 'failed';
        await this.#sleep(this.#timing.pollMs);
      }
    }
    if (watched.size === 0) return 'ok';
    const connectorsOf = (statuses: readonly DashboardStatus[]) => {
      const out = new Map<string, { passed: number; error: number; queued: number }>();
      for (const status of statuses) {
        if (status.state === 'UNDEPLOYED') continue;
        for (const one of status.connectors) {
          const key = `${status.channelId}:${one.metaDataId}`;
          const passes = watched.get(key);
          if (passes === undefined) continue;
          out.set(key, {
            passed: count(one.statistics, passes),
            error: count(one.statistics, 'ERROR'),
            queued: one.queued,
          });
        }
      }
      return out;
    };
    const start = connectorsOf(first);
    let idle: boolean;
    for (;;) {
      const over = Date.now() >= watchUntil;
      const now = connectorsOf(await session.channelStatuses());
      idle = true;
      for (const key of watched.keys()) {
        const a = start.get(key);
        const b = now.get(key);
        // No longer deployed, or an error more: at once.
        if (a === undefined || b === undefined) return 'failed';
        if (b.error > a.error) return 'failed';
        // A queue that grew while nothing was sent: a sender with a queue shows a refused TLS
        // connection as queued, not as an error. Only at the end of the watch: one reading
        // can catch a healthy sender between "queued" and "sent".
        if (over && b.queued > a.queued && b.passed <= a.passed) return 'failed';
        if (b.passed > a.passed) idle = false;
      }
      if (over) break;
      if (this.#deps.now() >= stopAt) return 'failed';
      await this.#sleep(Math.min(this.#timing.pollMs, Math.max(0, watchUntil - Date.now())));
    }
    return idle ? 'verified_idle' : 'ok';
  }

  /**
   * The roll back. Puts the backup's entries back in place of the ones this renewal wrote,
   * puts back what the backup had and the store has lost, keeps what someone added. When
   * the store already equals that, no PUT is sent; a PUT is sent once. Only reading is
   * repeated: an engine that does not answer is asked again with growing waits for
   * `patienceMs`. Never cut off by the deadline.
   *
   * `undefined`: rolled back. `retry` (at start only): nothing was sent and the engine does
   * not answer yet. Otherwise the code, and whether anything may have been written.
   */
  async #rollBack(
    run: Run,
    backup: StoreBackup,
    args: {
      renewal_id: string;
      alias: string;
      /** Null for a creation: nothing was there before. */
      old_fingerprint: string | null;
      new_fingerprint: string;
      /** M29 C3a: the entry was added, not replaced: the roll back removes it. */
      created?: boolean;
      /** M29 C4: every entry of the backup that differs now is put back, not only ours. */
      restoreOthers?: boolean;
    },
    how:
      | { mode: 'automatic'; probed: ReadonlyMap<string, string | null>; unsettled: boolean }
      | { mode: 'recovery' }
      | { mode: 'person'; commandId: string },
  ): Promise<RollBackEnd> {
    const { session, writer, steps, engineId } = run;
    /** True once a channel is known not to be as it was, whatever this roll back sent. */
    let astray = false;
    const patienceUntil = Date.now() + this.#timing.patienceMs;
    const read: Patient = async (call) => {
      let wait = this.#timing.pollMs;
      for (;;) {
        try {
          return await call();
        } catch (error) {
          if (!away(error)) throw error;
          if (how.mode === 'recovery' && !run.sent) throw new Retry();
          if (Date.now() >= patienceUntil) throw error;
          await this.#sleep(wait);
          wait = Math.min(wait * 2, 30_000);
        }
      }
    };
    const stores = (settle: boolean): Promise<KeyedStores> => {
      const once = (): Promise<KeyedStores> => read(() => this.#read(session, 'rollback'));
      return settle ? this.#settled(once, patienceUntil) : once();
    };
    try {
      // At start the journal is left as it is until something is sent: its step and time
      // say whether a PUT of the interrupted run may still land.
      if (how.mode === 'automatic') await this.#journalQuiet(run, 'rollback');
      const at = run.journal;
      const unsettled =
        how.mode === 'automatic'
          ? how.unsettled
          : how.mode === 'recovery' &&
            at !== undefined &&
            (at.step === 'local_put' || at.step === 'trusted_put' || at.step === 'rollback') &&
            (at.step_at === undefined || this.#deps.now() - at.step_at < RECENT_PUT_MS);
      const now = await stores(unsettled);
      const current = asWritten(now);
      const kept = seeStores(backup, 'rollback');
      const put = (
        store: 'local' | 'trusted',
        isOurs: (alias: string) => boolean,
      ): StoreWriteEntry[] => {
        const out = current[store].map((one) => {
          const old = backup[store].find((entry) => entry.alias === one.alias);
          if (old !== undefined && !isOurs(one.alias) && args.restoreOthers === true) {
            const was = kept[store].find((entry) => entry.alias === one.alias) as Seen;
            const same =
              printsOf(one.certificate)?.join() === was.prints.join() &&
              keyOf(one.key)?.digest === was.key?.digest;
            return same ? one : old;
          }
          if (old === undefined || !isOurs(one.alias)) return one;
          const prints = printsOf(one.certificate);
          const before = kept[store].find((entry) => entry.alias === one.alias) as Seen;
          if (prints?.join() === before.prints.join()) return one;
          if (prints?.join() === args.new_fingerprint) return old;
          // A third certificate under an alias this renewal wrote: not ours to replace.
          throw new Stop('alias_changed', 'rollback');
        });
        for (const old of backup[store]) {
          if (!out.some((one) => one.alias === old.alias)) out.push(old);
        }
        // A creation: the one entry it added goes, and only that one. The same alias (as a
        // Java keystore compares) with the new certificate, and nothing of it in the backup.
        // The alias with another certificate is somebody else's entry and stays.
        if (args.created === true && store === 'local') {
          const ours = certAliasKey(args.alias);
          return out.filter(
            (one) =>
              certAliasKey(one.alias) !== ours ||
              backup.local.some((old) => old.alias === one.alias) ||
              printsOf(one.certificate)?.join() !== args.new_fingerprint,
          );
        }
        return out;
      };
      const twins = new Set(
        kept.trusted
          .filter(
            (one) => args.old_fingerprint !== null && one.prints.includes(args.old_fingerprint),
          )
          .map((one) => one.alias),
      );
      const wanted = {
        local: put('local', (alias) => alias === args.alias),
        trusted: put('trusted', (alias) => twins.has(alias)),
      };
      const have = seeStores(current, 'rollback');
      const want = seeStores(wanted, 'rollback');
      const localDiffers = !sameList(have.local, want.local);
      const trustedDiffers = !sameList(have.trusted, want.trusted);

      // Every PUT is guarded, in every mode: an entry with a chain (or an EC key below
      // 1.0.7) that came in meanwhile would be damaged by a rewrite. Nothing is written.
      if (localDiffers || trustedDiffers) {
        // A version that cannot be read is taken for an old plugin: RSA keys only.
        const version = await this.#deps.pluginVersion(session).catch(() => null);
        this.#guard(wanted, trustedDiffers, version, 'rollback');
      }

      // The channels to redeploy. Automatic and at start: those the install had begun to
      // redeploy, back to the state the journal holds. A person's: those the plugin names
      // now, with the checks of an install before anything is written.
      let channels: {
        channelId: string;
        state: Deployed;
        facts?: InstallChannelFacts;
        saved: Saved;
      }[];
      if (how.mode === 'person') {
        const names = new Set<string>();
        for (const one of now.local)
          if (one.alias === args.alias) one.channelNames.forEach((n) => names.add(n));
        for (const one of now.trusted)
          if (twins.has(one.alias)) one.channelNames.forEach((n) => names.add(n));
        const plans = await read(() => this.#plan(session, [...names].sort(), 'rollback'));
        const saved = await this.#saved(session, plans, true);
        channels = plans.map((one) => ({ ...one, saved: saved.get(one.channelId) ?? {} }));
        run.journal = {
          engine_id: engineId,
          renewal_id: args.renewal_id,
          command_id: how.commandId,
          kind: 'rollback',
          alias: args.alias,
          old_fingerprint: args.old_fingerprint,
          new_fingerprint: args.new_fingerprint,
          step: 'rollback',
          trusted_changed: trustedDiffers,
          // A person's roll back that is interrupted redeploys every one of them at start.
          channels: channels.map((one) => ({
            channel_id: one.channelId,
            state: one.state,
            redeploy_begun: true,
            ...one.saved,
          })),
          started_at: this.#deps.now(),
          step_at: this.#deps.now(),
        };
        try {
          await this.#deps.journals.write(run.journal);
        } catch {
          // Nothing was sent: without a journal a person's roll back does not start.
          run.journal = undefined;
          throw new Stop('rollback_failed', 'rollback');
        }
      } else {
        channels = (run.journal?.channels ?? [])
          .filter((one) => one.redeploy_begun)
          .map((one) => ({ channelId: one.channel_id, state: one.state, saved: one }));
      }

      // Each PUT once. Whatever it answers, the read back below decides; after a PUT with
      // no answer only once the store has settled.
      if (localDiffers || trustedDiffers) {
        if (how.mode !== 'person') await this.#journalQuiet(run, 'rollback');
        let uncertain = false;
        for (const store of ['local', 'trusted'] as const) {
          if (store === 'local' ? !localDiffers : !trustedDiffers) continue;
          const outcome = await writer.put(store, wanted[store]);
          run.sent = run.sent || outcome !== 'not_sent';
          uncertain = uncertain || outcome === 'uncertain';
        }
        const got = seeStores(asWritten(await stores(uncertain)), 'rollback');
        if (!sameList(got.local, want.local) || !sameList(got.trusted, want.trusted)) {
          throw new Stop('rollback_failed', 'rollback');
        }
      }
      // A channel this command had begun to redeploy and that is undeployed now is deployed
      // again, once: a deploy that fails leaves it so (Mirth 4.5.2), and the engine does not
      // tell that from a person's undeploy. One with a saved change that is not deployed is
      // NOT redeployed: the others are, and a person decides. One that fails does not keep
      // the others from being tried.
      const redeployed: typeof channels = [];
      let held = false;
      for (const one of channels) {
        // A person's roll back begins with its own first deploy, here.
        let begun = how.mode !== 'person';
        for (;;) {
          try {
            const done = await this.#redeploy(
              run,
              one,
              'rollback_failed',
              'rollback',
              false,
              read,
              0,
              begun ? () => this.#sameSaved(session, one.channelId, one.saved, read) : undefined,
            );
            if (done === 'done') redeployed.push(one);
            else if (done === 'changes') held = true;
            else astray = true;
          } catch (error) {
            if (error instanceof Retry) throw error;
            if (!begun && (await this.#isOff(session, one.channelId))) {
              begun = true;
              continue;
            }
            astray = true;
          }
          break;
        }
      }
      // A channel that is not redeployed here is never passed over in silence: one the
      // install had not begun with, and one an earlier roll back that failed left undeployed.
      const own = new Set(channels.map((one) => one.channelId));
      if (how.mode !== 'person') {
        for (const one of run.journal?.channels ?? []) {
          if (own.has(one.channel_id)) continue;
          own.add(one.channel_id);
          if (!(await this.#asItWas(run, one.channel_id, one.state, read))) astray = true;
        }
      }
      for (const id of backup.deployed_before ?? []) {
        if (own.has(id)) continue;
        const status = await read(() => session.channelStatus(id));
        if (status === undefined || status.state === 'UNDEPLOYED') astray = true;
      }
      // A listener that presented the old certificate before the install must present it
      // again; where nothing was probed (a person's, at start) it must not present the new.
      if (this.#deps.probeEnabled()) {
        for (const one of redeployed) {
          const facts =
            one.facts ?? (await read(() => this.#deps.channelFacts(session, one.channelId)));
          for (const at of facts.connectors) {
            if (at.kind !== 'listener' || at.host === null || at.port === null) continue;
            const before =
              how.mode === 'automatic'
                ? how.probed.get(`${one.channelId}:${at.metaDataId}`)
                : undefined;
            const until = Date.now() + this.#timing.listenerMs;
            for (;;) {
              const print = await this.#deps.probe(at.host, at.port).catch(() => null);
              const fits =
                before === args.old_fingerprint
                  ? print === args.old_fingerprint
                  : print !== args.new_fingerprint;
              if (fits) break;
              if (Date.now() >= until) throw new Stop('rollback_failed', 'rollback');
              await this.#sleep(this.#timing.pollMs);
            }
          }
        }
      }
      if (held) {
        this.#deps.log.warn('renewal.rollback_channel_held', {
          engine_id: engineId,
          renewal_id: args.renewal_id,
          code: 'changes_not_deployed',
        });
        throw new Stop('changes_not_deployed', 'rollback');
      }
      if (astray) throw new Stop('rollback_failed', 'rollback');
      steps.add('rollback', 'ok');
      return undefined;
    } catch (error) {
      if (error instanceof Retry) return 'retry';
      steps.add('rollback', 'failed');
      const code =
        error instanceof Stop
          ? error.code
          : how.mode === 'person' && !run.sent && away(error)
            ? 'engine_unreachable'
            : 'rollback_failed';
      this.#deps.log.error('renewal.rollback_failed', {
        engine_id: engineId,
        renewal_id: args.renewal_id,
        code,
      });
      // After an install wrote, the engine is not as it was whatever this roll back sent.
      const wrote = run.sent || astray || how.mode !== 'person';
      if (wrote) await this.#keepDeployed(backup, run.journal);
      return { code, wrote };
    }
  }
}
