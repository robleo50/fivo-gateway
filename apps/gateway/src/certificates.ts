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

export class CertificateSync {
  readonly #deps: CertificateDeps;
  readonly #engines = new Map<string, { sentAt: number | undefined; pass: number }>();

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
   * One pass, when the last one sent is older than the interval. `channels` is the
   * inventory list of the same sync: the plugin names channels, the hub stores their ids.
   */
  async run(
    engineId: string,
    session: EngineSession,
    channels: readonly { channel_id: string; name: string }[],
  ): Promise<void> {
    const { log, now, send } = this.#deps;
    const memory = this.#engines.get(engineId) ?? { sentAt: undefined, pass: 0 };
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

    let frames: Payload<'certificates'>[];
    try {
      frames = splitCertificates(
        {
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
        },
        ++memory.pass,
      );
    } catch {
      return log.warn('certificates.failed', { engine_id: engineId, code: 'bad_certificates' });
    }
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
      keystore_scan: host.keystore.state,
      keystore_scan_code: host.keystore.code,
      truststore_scan: host.truststore.state,
      truststore_scan_code: host.truststore.code,
      private_key_entries: host.keystore.privateKeyEntries + host.truststore.privateKeyEntries,
      unparsed,
      unmatched_channels: unmatched,
      parts: frames.length,
    });
  }
}
