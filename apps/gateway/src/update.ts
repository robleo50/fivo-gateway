/**
 * `gateway.update` (M8f): the gateway fetches one installer of a newer release, checks it
 * against the SHA-256 in the signed command, stages it in `<state>/update/` and hands it to
 * the privileged updater. The gateway itself never runs the installer.
 *
 * What can be fetched is fixed here, not in the command: only
 *   https://github.com/robleo50/fivo-gateway/releases/download/<version>/<installer>
 * over https, following redirects only to GitHub's release-asset hosts, at most 1 MB, through
 * the same proxy settings as the link. The command chooses the version (newer only), one of
 * two installer names, and the hash the file must have.
 *
 * Hand-over:
 *   Linux (systemd)   writes <state>/update/request.json; the root-owned path unit
 *                     fivo-gateway-update.path sees it and runs update-runner.sh. Root
 *                     trusts nothing this process can write: the runner takes only the
 *                     version from the request, downloads the installer itself and checks
 *                     it against the release's SHA256SUMS. The download and check here make
 *                     the answer to Fivo informative; root never runs the staged file.
 *   Windows service   writes the same request, then registers and starts the one-time
 *                     scheduled task "Fivo Gateway Update" (SYSTEM) running update-runner.ps1
 *                     from the install folder. A task, not a child process: stopping the
 *                     service ends its children.
 */
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import {
  UPDATABLE_INSTALL_KINDS,
  gatewayUpdateArgsSchema,
  isNewerGatewayVersion,
  parseGatewayVersion,
} from '@fivo/protocol';
import type { Payload, RefusalReason } from '@fivo/protocol';
import { HOST_FILES, ROOT_SWITCH, installKind, remoteUpdateAllowed } from './host';
import type { Logger } from './log';
import { agentFor } from './proxy';
import type { StateDir } from './state';

/** Where releases come from. Fixed: nothing in a command or the environment changes it. */
export interface ReleaseSource {
  /** `<base>/<version>/<installer>` is the download address. */
  base: string;
  /** The hosts a download may start at or be redirected to. */
  hosts: readonly string[];
  /** Tests only: a local fake release server speaks plain http. */
  allowHttp?: boolean;
}

export const GITHUB_RELEASES: ReleaseSource = {
  base: 'https://github.com/robleo50/fivo-gateway/releases/download',
  hosts: ['github.com', 'objects.githubusercontent.com', 'release-assets.githubusercontent.com'],
};

export const MAX_INSTALLER_BYTES = 1024 * 1024;
export const UPDATE_TASK_NAME = 'Fivo Gateway Update';
/** A request the updater never took is replaced after this long. */
const STALE_REQUEST_MS = 30 * 60_000;
const MAX_REDIRECTS = 5;

export class DownloadError extends Error {
  constructor(readonly code: 'download_refused' | 'download_failed' | 'too_large') {
    super(code);
  }
}

type Env = Record<string, string | undefined>;

function allowed(url: URL, source: ReleaseSource): boolean {
  const scheme =
    url.protocol === 'https:' || (source.allowHttp === true && url.protocol === 'http:');
  return (
    scheme && url.username === '' && url.password === '' && source.hosts.includes(url.hostname)
  );
}

function getOnce(
  url: URL,
  env: Env,
  timeoutMs: number,
  maxBytes: number,
): Promise<{ redirect: string } | { body: Buffer }> {
  return new Promise((resolve, reject) => {
    const secure = url.protocol === 'https:';
    const agent = secure ? agentFor(url.href, env) : undefined;
    const request = (secure ? https : http).get(
      url,
      {
        timeout: timeoutMs,
        headers: { 'User-Agent': 'fivo-gateway', Accept: 'application/octet-stream' },
        ...(agent === undefined ? {} : { agent }),
      },
      (response) => {
        const status = response.statusCode ?? 0;
        if ([301, 302, 303, 307, 308].includes(status)) {
          response.resume();
          const location = response.headers.location;
          if (typeof location !== 'string') return reject(new DownloadError('download_failed'));
          return resolve({ redirect: location });
        }
        if (status !== 200) {
          response.resume();
          return reject(new DownloadError('download_failed'));
        }
        if (Number(response.headers['content-length'] ?? 0) > maxBytes) {
          request.destroy();
          return reject(new DownloadError('too_large'));
        }
        const chunks: Buffer[] = [];
        let size = 0;
        response.on('data', (chunk: Buffer) => {
          size += chunk.length;
          if (size > maxBytes) {
            request.destroy();
            return reject(new DownloadError('too_large'));
          }
          chunks.push(chunk);
        });
        response.on('end', () => resolve({ body: Buffer.concat(chunks) }));
        response.on('error', () => reject(new DownloadError('download_failed')));
      },
    );
    request.on('timeout', () => request.destroy(new DownloadError('download_failed')));
    request.on('error', (error) =>
      reject(error instanceof DownloadError ? error : new DownloadError('download_failed')),
    );
  });
}

/** Downloads one release file. Every hop, the first included, must be an allowed address. */
export async function downloadRelease(
  source: ReleaseSource,
  version: string,
  name: string,
  env: Env = process.env,
  timeoutMs = 60_000,
): Promise<Buffer> {
  let url = new URL(`${source.base}/${version}/${name}`);
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    if (!allowed(url, source)) throw new DownloadError('download_refused');
    const answer = await getOnce(url, env, timeoutMs, MAX_INSTALLER_BYTES);
    if ('body' in answer) return answer.body;
    try {
      url = new URL(answer.redirect, url);
    } catch {
      throw new DownloadError('download_failed');
    }
  }
  throw new DownloadError('download_failed');
}

export interface UpdateRequest {
  version: string;
  installer: string;
  sha256: string;
  requested_at: number;
}

export type UpdateOutcome = Omit<Payload<'result'>, 'command_id' | 'at'>;

export interface UpdaterOptions {
  state: StateDir;
  /** The running version, such as `0.1.1`. */
  version: string;
  log: Logger;
  now?: () => number;
  env?: Env;
  platform?: NodeJS.Platform;
  /** Windows: the folder that holds update-runner.ps1. Defaults to the executable's folder. */
  installDir?: string;
  /** Test seam: root's switch file. Production reads the fixed path of this platform. */
  rootSwitch?: string | undefined;
  /** Test seam: a local fake release server. Production always uses GITHUB_RELEASES. */
  source?: ReleaseSource;
  /** Test seam: runs one program and resolves with its exit code. Windows hand-over only. */
  run?: (program: string, args: string[]) => Promise<number>;
}

function runProgram(program: string, args: string[]): Promise<number> {
  return new Promise((resolve) => {
    const child = spawn(program, args, { stdio: 'ignore', windowsHide: true });
    child.once('error', () => resolve(-1));
    child.once('exit', (code) => resolve(code ?? -1));
  });
}

export class Updater {
  readonly #options: UpdaterOptions;
  #busy = false;

  constructor(options: UpdaterOptions) {
    this.#options = options;
  }

  get #platform(): NodeJS.Platform {
    return this.#options.platform ?? process.platform;
  }

  /**
   * The checks of `gateway.update`, after signature, addressee, deadline and replay, in this
   * order: the local switch, a strictly newer version, an install kind with an updater, and
   * the installer that belongs to this platform. Undefined when the update may run.
   */
  check(args: Record<string, unknown>): RefusalReason | undefined {
    const { state, version } = this.#options;
    const rootSwitch = 'rootSwitch' in this.#options ? this.#options.rootSwitch : ROOT_SWITCH;
    if (!remoteUpdateAllowed(state, rootSwitch)) return 'update_disabled';
    const wanted = typeof args.version === 'string' ? args.version : '';
    if (
      !/^gateway-v\d{1,5}\.\d{1,5}\.\d{1,5}$/.test(wanted) ||
      parseGatewayVersion(wanted) === undefined ||
      !isNewerGatewayVersion(wanted, version)
    ) {
      return 'not_newer';
    }
    const kind = installKind(state);
    const platform = this.#platform;
    if (!UPDATABLE_INSTALL_KINDS.includes(kind)) return 'update_unsupported';
    if (kind === 'systemd' && platform !== 'linux') return 'update_unsupported';
    if (kind === 'windows-service' && platform !== 'win32') return 'update_unsupported';
    const parsed = gatewayUpdateArgsSchema.safeParse(args);
    if (!parsed.success) return 'bad_args';
    if (parsed.data.installer !== (platform === 'win32' ? 'install.ps1' : 'install.sh')) {
      return 'bad_args';
    }
    return undefined;
  }

  /** Downloads, checks, stages and hands over. Call only after `check` returned undefined. */
  async run(args: Record<string, unknown>): Promise<UpdateOutcome> {
    const { state, log } = this.#options;
    const now = this.#options.now ?? Date.now;
    const failed = (reason: string): UpdateOutcome => {
      log.warn('update.failed', { reason });
      return { status: 'failed', reason };
    };
    const parsed = gatewayUpdateArgsSchema.safeParse(args);
    if (!parsed.success) return failed('bad_args');
    const { version, installer, sha256 } = parsed.data;
    const pending = state.readJson<Partial<UpdateRequest>>(HOST_FILES.request);
    const fresh =
      typeof pending?.requested_at === 'number' && now() - pending.requested_at < STALE_REQUEST_MS;
    if (this.#busy || fresh) return failed('update_in_progress');
    this.#busy = true;
    const staged = state.path(path.join(HOST_FILES.updateDir, installer));
    try {
      fs.mkdirSync(state.path(HOST_FILES.updateDir), { recursive: true, mode: 0o700 });
      fs.rmSync(staged, { force: true });
      let body: Buffer;
      try {
        body = await downloadRelease(
          this.#options.source ?? GITHUB_RELEASES,
          version,
          installer,
          this.#options.env,
        );
      } catch (error) {
        return failed(error instanceof DownloadError ? error.code : 'download_failed');
      }
      fs.writeFileSync(staged, body, { mode: 0o600 });
      // What is checked is the file as it lies on disk: the one the updater will run.
      const actual = createHash('sha256').update(fs.readFileSync(staged)).digest('hex');
      if (actual !== sha256) {
        fs.rmSync(staged, { force: true });
        return failed('hash_mismatch');
      }
      const request: UpdateRequest = { version, installer, sha256, requested_at: now() };
      log.info('update.staged', { version, installer });
      // On Linux this file appearing is what starts the updater (the path unit watches it).
      state.write(HOST_FILES.request, JSON.stringify(request), 0o600);
      if (this.#platform === 'win32' && !(await this.#startWindowsTask())) {
        fs.rmSync(state.path(HOST_FILES.request), { force: true });
        fs.rmSync(staged, { force: true });
        return failed('handover_failed');
      }
      return { status: 'ok', data: { staged_version: version } };
    } catch {
      fs.rmSync(staged, { force: true });
      return failed('staging_failed');
    } finally {
      this.#busy = false;
    }
  }

  /**
   * Registers the one-time task as SYSTEM and starts it. The start time given to /Create is
   * only a formality of `/SC ONCE`: the task is started by /Run, and the runner removes it.
   */
  async #startWindowsTask(): Promise<boolean> {
    const run = this.#options.run ?? runProgram;
    const installDir = this.#options.installDir ?? path.dirname(process.execPath);
    const runner = path.win32.join(installDir, 'update-runner.ps1');
    if (/["%]/.test(runner)) return false;
    const action = `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "${runner}"`;
    const created = await run('schtasks.exe', [
      '/Create',
      '/TN',
      UPDATE_TASK_NAME,
      '/TR',
      action,
      '/SC',
      'ONCE',
      '/ST',
      '00:00',
      '/RU',
      'SYSTEM',
      '/RL',
      'HIGHEST',
      '/F',
    ]);
    if (created !== 0) return false;
    return (await run('schtasks.exe', ['/Run', '/TN', UPDATE_TASK_NAME])) === 0;
  }
}

/**
 * M15 R3: `gateway.update` beside the install and roll back of a certificate. An update
 * restarts the gateway, so none is accepted while an install or roll back runs or is
 * unfinished here (`renewal_running`), and `open` tells the renewal runner that an update is
 * staged or running, so that no install starts then. `open` goes back to false only when
 * the update did not stage: a staged one ends with a restart.
 */
export class GuardedUpdate {
  open = false;
  readonly #updater: Pick<Updater, 'check' | 'run'>;
  readonly #renewalBusy: () => boolean;

  constructor(updater: Pick<Updater, 'check' | 'run'>, renewalBusy: () => boolean) {
    this.#updater = updater;
    this.#renewalBusy = renewalBusy;
  }

  check(args: Record<string, unknown>): RefusalReason | undefined {
    return this.#renewalBusy() ? 'renewal_running' : this.#updater.check(args);
  }

  async run(args: Record<string, unknown>): Promise<UpdateOutcome> {
    // Set before the first await: an install checked after this line is refused.
    this.open = true;
    try {
      const outcome = await this.#updater.run(args);
      if (outcome.status !== 'ok') this.open = false;
      return outcome;
    } catch (error) {
      this.open = false;
      throw error;
    }
  }
}
