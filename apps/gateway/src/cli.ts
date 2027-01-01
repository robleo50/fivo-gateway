/**
 * `fivo-gateway`: run, enroll, status, diagnose, rotate-cert, seal-credentials,
 * support-bundle, second-look, goodbye, version.
 */
import dns from 'node:dns/promises';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import tls from 'node:tls';
import { PinMismatchError, connectPinned, parseTarget } from '@fivo/engine-connector';
import {
  ENGINE_DATABASE_SETUP_SQL,
  SUPPORTING_DATABASES_NOT_RELEASED_SENTENCE,
  SUPPORTING_DATABASES_RELEASED,
  SUPPORTING_DATABASE_REMOVE_SQL,
  SUPPORTING_DATABASE_SETUP_SQL,
  buildSha,
  configBodySchema,
} from '@fivo/protocol';
import type { ConfigBody } from '@fivo/protocol';
import {
  RECOVERY_REFUSED_LINE,
  RecoveryRefused,
  certificateExpired,
  enroll,
  recoverCertificate,
  renewCertificate,
  sayGoodbye,
} from './enroll';
import { CodeRefusal, readEnrollmentCode } from './enroll-code';
import { Gateway } from './gateway';
import { fileLogger } from './log';
import { describeProxy, openTunnel, proxyFor } from './proxy';
import type { ProxyChoice } from './proxy';
import { runSealPrompt } from './seal-prompt';
import type { TerminalInput } from './seal-prompt';
import { runSecondLookCommand } from './second-look/command';
import { PROCESS_COMMAND } from './second-look/contract';
import { runProcess } from './second-look/process';
import { FILES, StateDir, defaultStateDir } from './state';

export const VERSION = '0.1.1';

/**
 * M30 L6 is not released (supporting-databases-release.ts): its commands are not in the help.
 * The two that only take away (`supporting-database-remove-script`, `second-look remove`) and
 * `second-look status` still run; the setup script and `second-look install` are refused.
 */
const SCRIPTS_HELP = SUPPORTING_DATABASES_RELEASED
  ? `
  fivo-gateway supporting-database-setup-script
                                           print the first script for a database beside
                                           the engine (a login without a table right)
  fivo-gateway supporting-database-remove-script
                                           print the script that removes it all again`
  : '';
const SECOND_LOOK_HELP = SUPPORTING_DATABASES_RELEASED
  ? `
  fivo-gateway second-look install <folder> | install --download | status | remove
                                           the optional local AI model that looks for names
                                           in code words (README, "The second look")`
  : '';

const USAGE = `fivo-gateway ${VERSION}

  fivo-gateway run                         start the gateway (the default)
  fivo-gateway enroll --url <fivo> [--ca <pem file>]
                                           enroll with the one-time code: asked for at a
                                           prompt (hidden), or one line read from standard
                                           input when it is piped
  fivo-gateway enroll <code> --url <fivo> [--ca <pem file>]
                                           the older form; prefer the prompt: a code on the
                                           command line shows in the process list and history
  fivo-gateway status [--json]             what the running gateway reports
  fivo-gateway diagnose                    DNS, proxy, TLS to Fivo, reach and pin of each engine
  fivo-gateway rotate-cert                 renew the client certificate now; when it has
                                           expired, recover it by proof of its key
  fivo-gateway seal-credentials --engine <engine id>
                                           seal an engine login typed at the prompt
  fivo-gateway database-setup-script       print the optional script for a limited login on the
                                           engine's own database${SCRIPTS_HELP}
  fivo-gateway support-bundle [--out <file>]
  fivo-gateway goodbye [--state-removed]   tell Fivo this gateway is being uninstalled (the
                                           uninstallers run it); it never revokes anything${SECOND_LOOK_HELP}
  fivo-gateway version

Environment: FIVO_GATEWAY_STATE (state folder), FIVO_GATEWAY_STATUS_PORT (default 8377),
FIVO_GATEWAY_STATUS_LAN=1 (status page on the LAN instead of 127.0.0.1 only),
FIVO_GATEWAY_KEYSTORE_SCAN=0 (no keystore scan of the engine's host).`;

/** What `goodbye` prints: one line either way (the uninstallers show it as it is). */
export const GOODBYE_TOLD =
  'Fivo was told: this gateway is removed from its host. Revoke it on the Gateways page.';
export const GOODBYE_NOT_TOLD = 'Fivo was not told; revoke the gateway on the Gateways page.';

export interface CliIo {
  env: NodeJS.ProcessEnv;
  out: (line: string) => void;
  /** Standard error, written as given: the prompts of `seal-credentials` and `enroll`. */
  err?: (text: string) => void;
  /** Where `seal-credentials` reads the login and `enroll` reads the one-time code. */
  stdin?: TerminalInput;
  /** Tests only: the time limit of `goodbye` (10 seconds when left out). */
  goodbyeTimeoutMs?: number;
}

function flag(args: string[], name: string): string | undefined {
  const at = args.indexOf(name);
  return at === -1 ? undefined : args[at + 1];
}

function statusPort(env: NodeJS.ProcessEnv): number {
  const port = Number(env.FIVO_GATEWAY_STATUS_PORT ?? 8377);
  if (!Number.isInteger(port) || port < 0 || port > 65535)
    throw new Error('bad FIVO_GATEWAY_STATUS_PORT');
  return port;
}

/** The config on disk, unverified: enough for diagnose and the bundle, which only read it. */
function storedConfig(state: StateDir): ConfigBody | undefined {
  const stored = state.readJson<{ body?: unknown }>(FILES.config);
  const parsed = configBodySchema.safeParse(stored?.body);
  return parsed.success ? parsed.data : undefined;
}

function fetchStatus(port: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const request = http.get(
      { host: '127.0.0.1', port, path: '/status.json', timeout: 5000 },
      (response) => {
        const chunks: Buffer[] = [];
        response.on('data', (chunk: Buffer) => chunks.push(chunk));
        response.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
      },
    );
    request.on('timeout', () => request.destroy(new Error('timeout')));
    request.on('error', reject);
  });
}

async function diagnose(state: StateDir, io: CliIo): Promise<number> {
  const identity = state.identity();
  if (identity === undefined) {
    io.out('FAIL  not enrolled: run `fivo-gateway enroll --url <fivo>`');
    return 1;
  }
  let failures = 0;
  const report = (ok: boolean, text: string): void => {
    if (!ok) failures++;
    io.out(`${ok ? 'ok  ' : 'FAIL'}  ${text}`);
  };
  const hub = new URL(identity.hub_url);
  try {
    const found = await dns.lookup(hub.hostname);
    report(true, `DNS: ${hub.hostname} resolves (${found.address})`);
  } catch {
    report(false, `DNS: ${hub.hostname} does not resolve`);
  }
  // Which proxy the link to Fivo uses. The address is printed without its credentials.
  let proxy: ProxyChoice | undefined;
  let tunnel: net.Socket | undefined;
  try {
    proxy = proxyFor(identity.hub_url, io.env);
    if (proxy === undefined) {
      const set = ['HTTPS_PROXY', 'https_proxy'].some((name) => io.env[name]);
      io.out(
        set
          ? 'ok    proxy: NO_PROXY excludes the Fivo address; the gateway connects directly'
          : 'ok    proxy: HTTPS_PROXY is not set; the gateway connects directly',
      );
    } else {
      tunnel = await openTunnel(proxy.url, hub.hostname, Number(hub.port || 443), 10_000);
      report(true, `proxy: using ${describeProxy(proxy)}; it opened a tunnel to Fivo`);
    }
  } catch (error) {
    report(
      false,
      proxy === undefined
        ? `proxy: ${(error as Error).message}`
        : `proxy: using ${describeProxy(proxy)}; ${(error as Error).message}`,
    );
  }
  if (proxy !== undefined && tunnel === undefined) return 1;
  await new Promise<void>((resolve) => {
    const material = state.tls();
    const socket = tls.connect(
      {
        // Through a proxy, TLS runs inside the tunnel; the host still names whose
        // certificate is expected.
        host: hub.hostname,
        port: Number(hub.port || 443),
        ...(tunnel === undefined ? {} : { socket: tunnel }),
        // A server name is only for DNS names: Node refuses an IP address here.
        ...(net.isIP(hub.hostname) === 0 ? { servername: hub.hostname } : {}),
        ...material,
        timeout: 10_000,
      },
      () => {
        report(
          true,
          `TLS to Fivo: ${socket.getProtocol() ?? 'connected'}, server certificate trusted`,
        );
        socket.destroy();
        resolve();
      },
    );
    socket.on('timeout', () => socket.destroy(new Error('timeout')));
    socket.on('error', (error: NodeJS.ErrnoException) => {
      report(false, `TLS to Fivo: ${error.code ?? error.message}`);
      resolve();
    });
  });
  const days = Math.floor(
    (new Date(state.certificate()?.validTo ?? 0).getTime() - Date.now()) / 86_400_000,
  );
  report(days > 0, `client certificate: ${days} days left`);
  for (const engine of storedConfig(state)?.engines ?? []) {
    try {
      const socket = await connectPinned({
        ...parseTarget(engine.base_url),
        fingerprint: engine.fingerprint,
        timeoutMs: 10_000,
      });
      socket.destroy();
      report(true, `engine ${engine.engine_id}: reachable, certificate matches the pin`);
    } catch (error) {
      const pin = error instanceof PinMismatchError;
      report(
        false,
        `engine ${engine.engine_id}: ${pin ? 'certificate does NOT match the pin' : 'not reachable'}`,
      );
    }
  }
  return failures === 0 ? 0 : 1;
}

/** Logs and config for customer IT to send: no secrets, no channel names, no message content. */
export function supportBundle(state: StateDir, liveStatus: unknown): Record<string, unknown> {
  const identity = state.identity();
  const config = storedConfig(state);
  const log = (state.read(FILES.log) ?? '').split('\n').filter(Boolean).slice(-2000);
  return {
    created_at: new Date().toISOString(),
    version: VERSION,
    platform: `${process.platform} ${process.arch}, node ${process.version}`,
    identity: identity && {
      gateway_id: identity.gateway_id,
      org_id: identity.org_id,
      hub_url: identity.hub_url,
    },
    certificate_expires_at: state.certificate()?.validTo ?? null,
    status: liveStatus,
    config: config && {
      seq: config.seq,
      heartbeat_interval_s: config.heartbeat_interval_s,
      engines: config.engines.map((engine) => ({
        engine_id: engine.engine_id,
        base_url: engine.base_url,
        fingerprint: engine.fingerprint,
        poll_interval_s: engine.poll_interval_s,
        controls_enabled: engine.controls_enabled,
        credentials: engine.credentials === null ? 'absent' : 'present (sealed, not included)',
      })),
    },
    queue_bytes: fs.existsSync(state.path(FILES.queue))
      ? fs.statSync(state.path(FILES.queue)).size
      : 0,
    log,
  };
}

/** Runs one CLI command and returns the exit code. `run` returns only on a signal. */
/** Every flag `enroll` reads: args[1] is the code unless it is one of these. */
const ENROLL_FLAGS = new Set(['--url', '--ca', '--json']);

export async function runCli(args: string[], io: CliIo): Promise<number> {
  const command = args[0] ?? 'run';
  if (command === 'version' || command === '--version') {
    io.out(`${VERSION} (${buildSha(io.env)})`);
    return 0;
  }
  if (command === 'help' || command === '--help') {
    io.out(USAGE);
    return 0;
  }
  if (command === 'goodbye') {
    // Best effort and always exit code 0: an uninstall never stops because Fivo could not be
    // told. One try, 10 seconds. The reason for a failure is not printed: one fixed line.
    let told: boolean;
    try {
      const dir = defaultStateDir(io.env);
      // Never made here: a machine with no state folder has no gateway to speak for.
      if (!fs.existsSync(dir)) throw new Error('no state folder');
      await sayGoodbye(new StateDir(dir), {
        stateRemoved: args.includes('--state-removed'),
        env: io.env,
        ...(io.goodbyeTimeoutMs === undefined ? {} : { timeoutMs: io.goodbyeTimeoutMs }),
      });
      told = true;
    } catch {
      told = false;
    }
    io.out(told ? GOODBYE_TOLD : GOODBYE_NOT_TOLD);
    return 0;
  }
  // M30 L6b: the gateway starts itself with this for one second look. It has no state folder,
  // no login and no network. Not in the usage text: it is no command for a person.
  if (command === PROCESS_COMMAND) return runProcess(args[1]);
  const state = new StateDir(defaultStateDir(io.env));
  switch (command) {
    case 'run': {
      const gateway = new Gateway({
        state,
        version: VERSION,
        // In the image BUILD_SHA is set from the build label and /healthz reports it, as the
        // api, worker and web do. Without it (the Windows executable) /healthz keeps the version.
        ...(io.env.BUILD_SHA?.trim() ? { build: buildSha(io.env) } : {}),
        log: fileLogger(state, io.out),
        env: io.env,
        statusPort: statusPort(io.env),
        statusLan: io.env.FIVO_GATEWAY_STATUS_LAN === '1',
      });
      await gateway.start();
      await new Promise<void>((resolve) => {
        process.once('SIGINT', resolve);
        process.once('SIGTERM', resolve);
      });
      await gateway.stop();
      return 0;
    }
    case 'enroll': {
      const usage = 'usage: fivo-gateway enroll [<code>] --url <fivo> [--ca <pem file>]';
      const url = flag(args, '--url');
      // The code is args[1] unless that is one of the flags this command reads: a code may start
      // with '-' or '--' (base64url has '-'), so it is not told from a flag by its first character.
      const positional = args[1] !== undefined && !ENROLL_FLAGS.has(args[1]);
      if (url === undefined || url.startsWith('--') || (!positional && io.stdin === undefined)) {
        io.out(usage);
        return 2;
      }
      const err = io.err ?? ((text: string) => void process.stderr.write(text));
      if (state.identity() !== undefined) {
        // Said before the code is asked for, so a code is never typed for nothing.
        throw new Error('this gateway is already enrolled; use a new state folder to enroll again');
      }
      let token: string;
      if (positional) token = args[1] ?? '';
      else {
        try {
          // The code comes from standard input: typed at a hidden prompt, or one piped line.
          token = await readEnrollmentCode(io.stdin as TerminalInput, err);
        } catch (error) {
          err(
            `${error instanceof CodeRefusal ? error.message : 'the enrollment code could not be read'}\n`,
          );
          return 2;
        }
      }
      const caFile = flag(args, '--ca');
      const identity = await enroll(state, {
        env: io.env,
        token,
        url,
        ...(caFile === undefined ? {} : { caFile }),
      });
      io.out(
        `enrolled as gateway ${identity.gateway_id}; keys and certificate are in ${state.dir}`,
      );
      return 0;
    }
    case 'status': {
      let text: string;
      try {
        text = await fetchStatus(statusPort(io.env));
      } catch {
        io.out('the gateway is not running on this machine (no answer from its status page)');
        return 1;
      }
      if (args.includes('--json')) io.out(text);
      else {
        const status = JSON.parse(text) as ReturnType<Gateway['status']>;
        io.out(`version ${status.version}, gateway ${status.gateway_id}`);
        io.out(
          `link: ${status.link.state} ${status.link.transport ?? ''}, last heartbeat ${status.link.last_heartbeat_at ?? 'none'}`,
        );
        io.out(
          `certificate expires ${status.certificate.expires_at ?? 'unknown'}; queued messages: ${status.queue.waiting}`,
        );
        for (const engine of status.engines) {
          io.out(
            `engine ${engine.engine_id}: ${engine.answering ? 'answering' : `not answering (${engine.code})`}`,
          );
        }
      }
      return 0;
    }
    case 'diagnose':
      return diagnose(state, io);
    case 'rotate-cert': {
      if (certificateExpired(state)) {
        // M12 D: an expired certificate cannot renew (the edge refuses it). It is recovered
        // by proof of its key, in two requests that carry no client certificate.
        try {
          const recovered = await recoverCertificate(state, io.env);
          io.out(
            `the certificate had expired; Fivo issued a new one after proof of the old key. It expires ${recovered.toISOString()}. The running gateway uses it at its next connect.`,
          );
          return 0;
        } catch (error) {
          if (!(error instanceof RecoveryRefused)) throw error;
          io.out(RECOVERY_REFUSED_LINE);
          return 1;
        }
      }
      const expires = await renewCertificate(state, io.env);
      io.out(
        `new certificate stored; it expires ${expires.toISOString()}. The running gateway uses it at its next connect.`,
      );
      return 0;
    }
    // M30 L3: the optional script that makes a login limited to the health columns (since M40
    // Fivo is set up with a login that may read everything). Text only: it needs no state folder, no link and no login.
    case 'database-setup-script':
      io.out(ENGINE_DATABASE_SETUP_SQL);
      return 0;
    case 'second-look':
      return runSecondLookCommand(args.slice(1), state.dir, io);
    // M30 L6: the first and the last script of a database beside an engine. The one between
    // them is made by Fivo from the confirmed columns.
    case 'supporting-database-setup-script':
      if (!SUPPORTING_DATABASES_RELEASED) {
        io.out(SUPPORTING_DATABASES_NOT_RELEASED_SENTENCE);
        return 1;
      }
      io.out(SUPPORTING_DATABASE_SETUP_SQL);
      return 0;
    case 'supporting-database-remove-script':
      io.out(SUPPORTING_DATABASE_REMOVE_SQL);
      return 0;
    case 'seal-credentials':
      return runSealPrompt(args.slice(1), state, {
        out: io.out,
        err: io.err ?? ((text) => void process.stderr.write(text)),
        stdin: io.stdin ?? process.stdin,
      });
    case 'support-bundle': {
      const live = await fetchStatus(statusPort(io.env)).then(
        (text) => JSON.parse(text) as unknown,
        () => null,
      );
      const out = flag(args, '--out') ?? `fivo-gateway-support-${Date.now()}.json`;
      fs.writeFileSync(out, JSON.stringify(supportBundle(state, live), null, 2));
      io.out(`wrote ${out}: logs and settings, without keys, passwords, channel names or messages`);
      return 0;
    }
    default:
      io.out(USAGE);
      return 2;
  }
}
