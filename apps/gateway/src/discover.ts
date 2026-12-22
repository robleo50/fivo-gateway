/**
 * `gateway.discover_engine` (M8g): the gateway finds a Mirth engine on its own network that
 * is not in its config yet. The signed command names the id the engine will get, its address
 * and a login sealed to this gateway with that id bound in.
 *
 * Checks, after the runner's first four (signature, organization and gateway, deadline, not
 * replayed): the arguments have the fixed shape, and the port is 443 or 8000 to 9999. Fivo
 * checks the same port rule before it signs; the gateway does not rely on that.
 *
 * Then: open the sealed login (a blob sealed for another organization, gateway or engine id
 * does not open: `bad_args`), read the engine's certificate, log in pinned to it, read the
 * server id and the version, log out; 60 s at most. The answer is those three values or one
 * fixed code. The login is opened in memory, used once and not kept.
 *
 * Logged: the command id, the engine id and the result code. Never the address, the user
 * name, the password or anything the host answered.
 */
import { DiscoverError, discoverEngine } from '@fivo/engine-connector';
import {
  discoverEngineArgsSchema,
  discoveryPort,
  isDiscoveryPort,
  openCredentials,
} from '@fivo/protocol';
import type { Payload, RefusalReason } from '@fivo/protocol';
import type { Logger } from './log';

export const DISCOVER_CAP_MS = 60_000;

export interface DiscovererOptions {
  orgId: string;
  gatewayId: string;
  /** The gateway's X25519 private key, read when a command needs it. */
  sealingKey: () => Uint8Array;
  log: Logger;
  /** The cap on one discovery. Default 60 s. */
  capMs?: number;
  /** Tests only: a local fake listens on a port the system chose. */
  portAllowed?: (port: number) => boolean;
  /** Tests only. */
  discover?: typeof discoverEngine;
}

type Outcome = Omit<Payload<'result'>, 'command_id' | 'at'>;

export class Discoverer {
  readonly #options: DiscovererOptions;

  constructor(options: DiscovererOptions) {
    this.#options = options;
  }

  /** The refusal for these arguments, or undefined when the discovery may run. */
  check(args: Record<string, unknown>): RefusalReason | undefined {
    const parsed = discoverEngineArgsSchema.safeParse(args);
    if (!parsed.success) return 'bad_args';
    const port = discoveryPort(parsed.data.base_url);
    const allowed = this.#options.portAllowed ?? isDiscoveryPort;
    if (port === undefined || !allowed(port)) return 'bad_args';
    return undefined;
  }

  async run(args: Record<string, unknown>, commandId: string): Promise<Outcome> {
    const { log, orgId, gatewayId } = this.#options;
    const parsed = discoverEngineArgsSchema.safeParse(args);
    if (!parsed.success) return { status: 'refused', reason: 'bad_args' };
    const { engine_id: engineId, base_url: baseUrl, credentials: sealed } = parsed.data;
    const finish = (outcome: Outcome): Outcome => {
      log.info('discover.finished', {
        command_id: commandId,
        engine_id: engineId,
        code: outcome.status === 'ok' ? 'ok' : (outcome.reason ?? outcome.status),
      });
      return outcome;
    };
    let credentials: { username: string; password: string };
    try {
      credentials = await openCredentials(
        this.#options.sealingKey(),
        { orgId, gatewayId, engineId },
        sealed,
      );
    } catch {
      // Not sealed for this organization, this gateway and this engine id (or not a login).
      return finish({ status: 'refused', reason: 'bad_args' });
    }
    try {
      const found = await (this.#options.discover ?? discoverEngine)({
        baseUrl,
        credentials,
        timeoutMs: this.#options.capMs ?? DISCOVER_CAP_MS,
      });
      return finish({
        status: 'ok',
        // M22 O1: the family evidence read on the engine; Fivo stores `oie` only for `oie`.
        data: {
          fingerprint: found.fingerprint,
          server_id: found.serverId,
          version: found.version,
          family: found.family,
        },
      });
    } catch (error) {
      // A fixed code only. Anything unexpected reads as "no Mirth answered".
      const code = error instanceof DiscoverError ? error.code : 'not_mirth';
      return finish({ status: 'failed', reason: code });
    }
  }
}
