/**
 * The certificate pass (M13 CC3, docs/design/m13-compliance-evidence.md): with the inventory
 * sync, at most every six hours per engine.
 *
 * Sources: the engine's certificate plugin (NovaMap TLS Manager, two read-only GETs on the
 * runtime allow-list) and, where a host scan is given, the engine keystore and the Java
 * trust store on this host. Every certificate is parsed here into metadata; the PEM, a
 * private key and a keystore password never leave the functions that read them. What is
 * sent is checked against the strict pass schema and cut into `certificates` frames. Only
 * ids, counts and fixed codes are logged: never a name, never a value.
 */
import { readPluginCertificates } from '@fivo/engine-connector';
import type { CertificateFields, EngineSession } from '@fivo/engine-connector';
import {
  CERTIFICATES_INTERVAL_MS,
  CERTIFICATES_MAX,
  KEYSTORE_SCAN_CODE_BEFORE,
  READ_LIMITS,
  ownershipOfSource,
  splitCertificates,
} from '@fivo/protocol';
import type {
  CertificatePass,
  KeystoreScanCode,
  KeystoreScanState,
  PassCertificate,
  Payload,
} from '@fivo/protocol';
import type { Logger } from './log';

/** What one keystore read gives: metadata and counts, nothing else. */
export interface StoreScan {
  state: KeystoreScanState;
  code: KeystoreScanCode | null;
  certificates: { alias: string; fields: CertificateFields; hasPrivateKey: boolean }[];
  /** Private-key entries: counted, never opened. */
  privateKeyEntries: number;
  unparsed: number;
}
export interface HostScan {
  keystore: StoreScan;
  truststore: StoreScan;
}
export const noScan = (
  state: KeystoreScanState,
  code: KeystoreScanCode | null = null,
): StoreScan => ({
  state,
  code,
  certificates: [],
  privateKeyEntries: 0,
  unparsed: 0,
});

export interface CertificateDeps {
  send: (payload: Payload<'certificates'>) => Promise<boolean>;
  now: () => number;
  log: Logger;
  /** The keystore scan of the engine's host. Without it both stores read as `off`. */
  scan?: (engineId: string) => Promise<HostScan>;
  /**
   * M13 CC2: the leaf certificates the TLS probe saw (source `handshake`). Undefined until
   * a probe pass was made: the pass then says nothing about handshake certificates.
   */
  handshake?: (
    engineId: string,
  ) => { state: 'ok' | 'none'; certificates: PassCertificate[] } | undefined;
  intervalMs?: number;
}

interface EngineMemory {
  sentAt: number | undefined;
  pass: number;
  /** The hub of this link refused a pass with a newer scan code: it gets the older words. */
  olderWords: boolean;
  /** The last pass sent, kept only while it carries a newer scan code: metadata, no key. */
  newerPass: CertificatePass | undefined;
}

/** The pass in the words of a hub that does not know the newer scan codes. */
const inOlderWords = (pass: CertificatePass): CertificatePass => {
  const older = (code: KeystoreScanCode | null) =>
    code === null ? null : (KEYSTORE_SCAN_CODE_BEFORE[code] ?? code);
  return {
    ...pass,
    keystore_scan_code: older(pass.keystore_scan_code),
    truststore_scan_code: older(pass.truststore_scan_code),
  };
};
const hasNewerWords = (pass: CertificatePass): boolean =>
  [pass.keystore_scan_code, pass.truststore_scan_code].some(
    (code) => code !== null && KEYSTORE_SCAN_CODE_BEFORE[code] !== undefined,
  );

export class CertificateSync {
  readonly #deps: CertificateDeps;
  readonly #engines = new Map<string, EngineMemory>();

  constructor(deps: CertificateDeps) {
    this.#deps = deps;
  }

  /** The next inventory pass sends the certificates again (of one engine, or of all). */
  forget(engineId?: string): void {
    for (const [id, memory] of this.#engines) {
      if (engineId === undefined || engineId === id) memory.sentAt = undefined;
    }
  }

  /**
   * The hub did not store a pass. A hub of before the newer scan codes refuses the whole pass
   * for one of them, so that pass goes again at once, once, in the older words, and the
   * passes after it do too until the link is new. A pass that had no newer code was refused
   * for another cause, and so is one that is refused in the older words as well: nothing is
   * sent now, the next inventory pass sends it again, as ever.
   */
  async rejected(engineId?: string): Promise<void> {
    const memory = engineId === undefined ? undefined : this.#engines.get(engineId);
    const pass = memory?.newerPass;
    if (engineId === undefined || memory === undefined || pass === undefined) {
      return this.forget(engineId);
    }
    memory.newerPass = undefined;
    memory.olderWords = true;
    this.#deps.log.warn('certificates.older_words', { engine_id: engineId });
    for (const frame of splitCertificates(inOlderWords(pass), ++memory.pass)) {
      if (!(await this.#deps.send(frame))) return this.forget(engineId);
    }
  }

  /**
   * A new link may be another build of the hub: an engine that got the older words is read
   * and sent again with the codes as they are.
   */
  linkUp(): void {
    for (const memory of this.#engines.values()) {
      memory.newerPass = undefined;
      if (!memory.olderWords) continue;
      memory.olderWords = false;
      memory.sentAt = undefined;
    }
  }

  /**
   * One pass, when the last one sent is older than the interval. `channels` is the
   * inventory list of the same sync: the plugin names channels, the hub stores their ids.
   */
  async run(
    engineId: string,
    session: EngineSession,
    channels: readonly { channel_id: string; name: string }[],
  ): Promise<void> {
    const { log, now, send } = this.#deps;
    const memory: EngineMemory = this.#engines.get(engineId) ?? {
      sentAt: undefined,
      pass: 0,
      olderWords: false,
      newerPass: undefined,
    };
    this.#engines.set(engineId, memory);
    const startedAt = now();
    const interval = this.#deps.intervalMs ?? CERTIFICATES_INTERVAL_MS;
    if (memory.sentAt !== undefined && startedAt - memory.sentAt < interval) return;

    const byName = new Map<string, string>();
    for (const channel of channels) {
      if (!byName.has(channel.name)) byName.set(channel.name, channel.channel_id);
    }
    const certificates: PassCertificate[] = [];
    let plugin: CertificatePass['plugin'];
    let unparsed = 0;
    let unmatched = 0;
    try {
      const read = await readPluginCertificates(session, READ_LIMITS, byName);
      plugin = read.installed ? 'ok' : 'not_installed';
      unparsed += read.unparsed;
      unmatched += read.unmatched_channels;
      for (const { store, ...cert } of read.certificates) {
        const source = store === 'local' ? 'novamap_local' : 'novamap_trusted';
        certificates.push({ source, ownership: ownershipOfSource(source), ...cert });
      }
    } catch {
      plugin = 'failed';
    }

    let host: HostScan = { keystore: noScan('off'), truststore: noScan('off') };
    if (this.#deps.scan !== undefined) {
      try {
        host = await this.#deps.scan(engineId);
      } catch {
        // A scan never throws a message outward: a fixed word, and the pass is not complete.
        host = { keystore: noScan('failed'), truststore: noScan('failed') };
      }
    }
    for (const [source, scan] of [
      ['engine_keystore', host.keystore],
      ['java_truststore', host.truststore],
    ] as const) {
      unparsed += scan.unparsed;
      for (const entry of scan.certificates) {
        certificates.push({
          source,
          ownership: ownershipOfSource(source),
          alias: entry.alias.slice(0, 255),
          ...entry.fields,
          has_private_key: entry.hasPrivateKey,
          channel_ids: [],
        });
      }
    }
    const handshake = this.#deps.handshake?.(engineId);
    if (handshake !== undefined) certificates.push(...handshake.certificates);
    const complete =
      plugin !== 'failed' &&
      host.keystore.state !== 'failed' &&
      host.truststore.state !== 'failed' &&
      certificates.length <= CERTIFICATES_MAX;

    const read: CertificatePass = {
      engine_id: engineId,
      taken_at: startedAt,
      complete,
      plugin,
      keystore_scan: host.keystore.state,
      keystore_scan_code: host.keystore.code,
      truststore_scan: host.truststore.state,
      truststore_scan_code: host.truststore.code,
      ...(handshake === undefined ? {} : { handshake: handshake.state }),
      private_key_entries: host.keystore.privateKeyEntries + host.truststore.privateKeyEntries,
      unparsed,
      unmatched_channels: unmatched,
      certificates: certificates.slice(0, CERTIFICATES_MAX),
    };
    const pass = memory.olderWords ? inOlderWords(read) : read;
    let frames: Payload<'certificates'>[];
    try {
      frames = splitCertificates(pass, ++memory.pass);
    } catch {
      return log.warn('certificates.failed', { engine_id: engineId, code: 'bad_certificates' });
    }
    // Before the first frame: the hub's refusal can come while the last one is being sent.
    memory.newerPass = hasNewerWords(pass) ? pass : undefined;
    for (const frame of frames) {
      // The link is down, or went down: the next inventory pass tries again.
      if (!(await send(frame))) return;
    }
    memory.sentAt = startedAt;
    log.info('certificates.sent', {
      engine_id: engineId,
      certificates: Math.min(certificates.length, CERTIFICATES_MAX),
      complete,
      plugin,
      keystore_scan: pass.keystore_scan,
      keystore_scan_code: pass.keystore_scan_code,
      truststore_scan: pass.truststore_scan,
      truststore_scan_code: pass.truststore_scan_code,
      private_key_entries: pass.private_key_entries,
      unparsed,
      unmatched_channels: unmatched,
      parts: frames.length,
    });
  }
}
