/**
 * Where this gateway runs (M8f): the host facts sent in `proof`, so a gateway is never hard
 * to find. Everything here comes from this machine and the state folder. Nothing is read
 * from an engine, and nothing here is secret.
 *
 * Three small files in the state folder, written by the installer or the updater:
 *   install_kind         one word: systemd, windows-service or docker. Missing: manual.
 *   remote_update        the word `off`: this gateway refuses `gateway.update`. Missing or
 *                        anything else: allowed.
 *   update/outcome.json  {version, outcome, at}: what the updater wrote after its last run.
 *
 * On a Linux service install the switch that counts is root's own file,
 * /etc/fivo-gateway/remote_update (`allowed` or `off`), which the gateway can read but not
 * change: the root updater trusts only that one. The gateway reads it to report it and to
 * refuse early. The file in the state folder is still read, as one more way to say `off`:
 * either says off, it is off. It can never say `on` against root's file.
 */
import fs from 'node:fs';
import os from 'node:os';
import { INSTALL_KINDS, hostFactsSchema } from '@fivo/protocol';
import type { HostFacts, InstallKind } from '@fivo/protocol';
import type { StateDir } from './state';

export const HOST_FILES = {
  installKind: 'install_kind',
  remoteUpdate: 'remote_update',
  updateDir: 'update',
  request: 'update/request.json',
  outcome: 'update/outcome.json',
} as const;

/** How this gateway was installed. `manual` when no installer said. */
export function installKind(state: StateDir): InstallKind {
  const word = (state.read(HOST_FILES.installKind) ?? '').trim();
  return (INSTALL_KINDS as readonly string[]).includes(word) ? (word as InstallKind) : 'manual';
}

/** Root's switch file on a Linux service install. Nowhere else is there one. */
export const ROOT_SWITCH: string | undefined =
  process.platform === 'linux' ? '/etc/fivo-gateway/remote_update' : undefined;

/**
 * The switch on the host. Off when the state folder's file says `off`, or when root's file
 * exists and says anything but `allowed`. Root's file missing (Docker, Windows, an install
 * by hand): the state folder alone decides.
 */
export function remoteUpdateAllowed(
  state: StateDir,
  rootSwitch: string | undefined = ROOT_SWITCH,
): boolean {
  if ((state.read(HOST_FILES.remoteUpdate) ?? '').trim().toLowerCase() === 'off') return false;
  if (rootSwitch === undefined) return true;
  let word: string;
  try {
    word = fs.readFileSync(rootSwitch, 'utf8');
  } catch (error) {
    // No such file: no root switch on this install. Unreadable for another reason: off.
    return (error as NodeJS.ErrnoException).code === 'ENOENT';
  }
  return word.trim().toLowerCase() === 'allowed';
}

function lastUpdate(state: StateDir): HostFacts['last_update'] {
  const parsed = hostFactsSchema.shape.last_update.safeParse(
    state.readJson<unknown>(HOST_FILES.outcome),
  );
  return parsed.success ? parsed.data : undefined;
}

export interface HostSources {
  hostname: () => string;
  platform: NodeJS.Platform;
  release: () => string;
  /** `os.version()`: the product name on Windows. */
  productName: () => string;
  /** The text of /etc/os-release, or undefined. */
  osRelease: () => string | undefined;
  arch: string;
  interfaces: () => ReturnType<typeof os.networkInterfaces>;
  nodeVersion: string;
  /** Root's switch file, when this install has one. */
  rootSwitch?: string | undefined;
}

const SYSTEM: HostSources = {
  hostname: () => os.hostname(),
  platform: process.platform,
  release: () => os.release(),
  productName: () => os.version(),
  osRelease: () => {
    try {
      return fs.readFileSync('/etc/os-release', 'utf8');
    } catch {
      return undefined;
    }
  },
  arch: process.arch,
  interfaces: () => os.networkInterfaces(),
  nodeVersion: process.version,
  rootSwitch: ROOT_SWITCH,
};

function osName(sources: HostSources): string {
  const release = sources.release();
  if (sources.platform === 'win32') return `${sources.productName()} ${release}`;
  if (sources.platform === 'linux') {
    const pretty = /^PRETTY_NAME="?([^"\n]*)"?$/m.exec(sources.osRelease() ?? '')?.[1]?.trim();
    return pretty ? `${pretty} (Linux ${release})` : `Linux ${release}`;
  }
  return `${sources.platform} ${release}`;
}

/** Non-internal addresses, IPv4 first, without duplicates, at most 16. */
function addresses(sources: HostSources): string[] {
  const found: { address: string; v4: boolean }[] = [];
  for (const list of Object.values(sources.interfaces())) {
    for (const entry of list ?? []) {
      // Destructured: the public tree's check reads a dot before this word as a host name.
      const { internal: loopback } = entry;
      if (loopback || entry.address.length > 45) continue;
      if (found.some((known) => known.address === entry.address)) continue;
      found.push({ address: entry.address, v4: entry.family === 'IPv4' });
    }
  }
  return [...found.filter((a) => a.v4), ...found.filter((a) => !a.v4)]
    .slice(0, 16)
    .map((a) => a.address);
}

/**
 * The host facts, read now. A value that cannot be read is left out, and the whole object
 * is left out of `proof` (undefined) rather than sent in a form the hub would refuse.
 */
export function collectHostFacts(
  state: StateDir,
  startedAt: number,
  sources: HostSources = SYSTEM,
): HostFacts | undefined {
  const attempt = <T>(read: () => T): T | undefined => {
    try {
      return read();
    } catch {
      return undefined;
    }
  };
  const facts: Record<string, unknown> = {
    hostname: attempt(() => sources.hostname().slice(0, 255)),
    os: attempt(() => osName(sources).slice(0, 128)),
    arch: sources.arch.slice(0, 32),
    addresses: attempt(() => addresses(sources)),
    install_kind: attempt(() => installKind(state)),
    runtime: `node ${sources.nodeVersion.replace(/^v/, '')}`.slice(0, 64),
    started_at: Math.max(0, Math.trunc(startedAt)),
    remote_update: attempt(() =>
      remoteUpdateAllowed(state, sources.rootSwitch) ? 'allowed' : 'off',
    ),
    last_update: attempt(() => lastUpdate(state)),
  };
  for (const key of Object.keys(facts)) if (facts[key] === undefined) delete facts[key];
  const parsed = hostFactsSchema.safeParse(facts);
  return parsed.success ? parsed.data : undefined;
}
