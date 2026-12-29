/**
 * What the install and roll back runner (cert-install.ts) reads of an engine besides the
 * certificate stores, each through calls the gateway already makes (M15 R3):
 *  - a channel's initial state and its connectors, from the inventory's own reader (the
 *    definition is parsed into facts and dropped; no script, no content);
 *  - the certificate plugin's version, from the engine's plugin list;
 *  - the certificate a listener presents, with the probe's handshake (no application byte).
 */
import { inventoryReader, readChannelFacts, runRead } from '@fivo/engine-connector';
import type { EngineSession } from '@fivo/engine-connector';
import {
  READ_LIMITS,
  TLS_PROBE_LISTENER_TRANSPORTS,
  TLS_PROBE_SENDER_TRANSPORTS,
} from '@fivo/protocol';
import type { TlsProbeOutcome } from '@fivo/protocol';
import type { InstallChannelFacts } from './cert-install';
import { probeEndpoint, targetsOf } from './tls-probe';
import type { ProbeConnector } from './tls-probe';

/** The connectors of one channel as the runner needs them. Pure: for tests too. */
export function installFactsOf(
  channelId: string,
  initialState: unknown,
  connectors: readonly ProbeConnector[],
  engineHost: string | undefined,
): InstallChannelFacts {
  const targets =
    engineHost === undefined
      ? []
      : targetsOf({ channel_id: channelId, enabled: null, connectors }, engineHost);
  return {
    initialState: typeof initialState === 'string' ? initialState : null,
    connectors: connectors.map((one) => {
      const transport = typeof one.transport_name === 'string' ? one.transport_name : '';
      const listener = TLS_PROBE_LISTENER_TRANSPORTS.includes(transport);
      const target = targets.find(
        (at) => at.meta_data_id === one.meta_data_id && at.direction === 'listener',
      );
      return {
        metaDataId: one.meta_data_id,
        kind: listener
          ? ('listener' as const)
          : TLS_PROBE_SENDER_TRANSPORTS.includes(transport)
            ? ('sender' as const)
            : ('other' as const),
        host: listener ? (target?.host ?? null) : null,
        port: listener ? (target?.port ?? null) : null,
      };
    }),
  };
}

export async function readInstallChannelFacts(
  session: EngineSession,
  channelId: string,
  engineHost: string | undefined,
): Promise<InstallChannelFacts> {
  const facts = await readChannelFacts(inventoryReader(session, READ_LIMITS, true), channelId);
  if (facts === undefined) throw new Error('bad_answer');
  const connectors = (facts as { connectors?: unknown }).connectors;
  return installFactsOf(
    channelId,
    (facts as { initial_state?: unknown }).initial_state,
    Array.isArray(connectors) ? (connectors as ProbeConnector[]) : [],
    engineHost,
  );
}

/**
 * The version of the certificate plugin, from the engine's plugin list: the one plugin whose
 * name says TLS Manager. Null when there is none, more than one, or no version: the runner
 * then takes the plugin for an old one and writes RSA keys only. Recorded on the test engine
 * on 17 Dec 2026: the plugin list names it "TLS Manager" with pluginVersion "1.0.0"
 * (pluginMetaData.name and .pluginVersion). A name this does not match errs to the safe side.
 */
export async function readPluginVersion(session: EngineSession): Promise<string | null> {
  const answer = await runRead(session, 'read.extensions', {}, READ_LIMITS);
  const plugins = Array.isArray(answer.plugins) ? (answer.plugins as unknown[]) : [];
  const found = plugins.filter((one) =>
    /tls[\s_-]*manager/i.test(String((one as { name?: unknown }).name ?? '')),
  );
  const version = found.length === 1 ? (found[0] as { version?: unknown }).version : null;
  return typeof version === 'string' && /^\d{1,5}\.\d{1,5}\.\d{1,5}$/.test(version)
    ? version
    : null;
}

/** The SHA-256 of the certificate an endpoint presents, lower-case hex, or null. */
/**
 * M35 F2a: one handshake with its outcome and the leaf's fingerprint, for
 * `certificate.listener_handshake`. The probe's own code: no byte is sent.
 */
export async function probeHandshake(
  host: string,
  port: number,
): Promise<{ outcome: TlsProbeOutcome; leaf: string | null }> {
  const seen = await probeEndpoint(host, port);
  const hex = (seen.leaf?.fingerprint_sha256 ?? '').replace(/:/g, '').toLowerCase();
  return { outcome: seen.outcome, leaf: /^[0-9a-f]{64}$/.test(hex) ? hex : null };
}

export async function probeFingerprint(host: string, port: number): Promise<string | null> {
  const print = (await probeEndpoint(host, port)).leaf?.fingerprint_sha256;
  if (typeof print !== 'string') return null;
  const hex = print.replace(/:/g, '').toLowerCase();
  return /^[0-9a-f]{64}$/.test(hex) ? hex : null;
}
