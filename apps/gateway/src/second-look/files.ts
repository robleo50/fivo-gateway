/**
 * The files of the second look (M30 L6b): a model and its tokenizer, which a customer installs
 * on purpose. They live in the gateway's state folder and are in no image, no executable and no
 * repository. Their SHA-256 values are fixed here: a file is checked while it is installed, and
 * again on the very bytes the process loads.
 */
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import path from 'node:path';
import type { Readable } from 'node:stream';
import { agentFor } from '../proxy';

export interface PinnedFile {
  /** The name in the state folder, and in the folder `install <path>` is given. */
  name: string;
  /** Where the publisher keeps it, below `ORIGIN`. */
  source: string;
  bytes: number;
  sha256: string;
}

export const MODEL_FILE = 'model_quint8.onnx';
export const TOKENIZER_FILE = 'tokenizer.json';

/** The one address `--download` asks: the publisher's repository at one fixed commit. */
export const ORIGIN =
  'https://huggingface.co/knowledgator/gliner-pii-base-v1.0/resolve/5401231a6168725c3e8c7255a8992d6160db4f3d/';

export const PINNED_FILES: readonly PinnedFile[] = [
  {
    name: MODEL_FILE,
    source: 'onnx/model_quint8.onnx',
    bytes: 196_757_174,
    sha256: '0514c8fd86d0513ce5351a3267f132b57d5bcd8f99a90d43cde1228092881d19',
  },
  {
    name: TOKENIZER_FILE,
    source: 'tokenizer.json',
    bytes: 8_649_232,
    sha256: 'ee028763434d18611c1c36356ea1d050e90a9fa94ede57fac48b39f85f818ad1',
  },
];

export function secondLookFolder(stateDir: string): string {
  return path.join(stateDir, 'second-look');
}

export function digestOf(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

/** Whether every file is there. Whether it is the right one is checked where it is loaded. */
export function filesPresent(folder: string): boolean {
  return PINNED_FILES.every((file) => fs.existsSync(path.join(folder, file.name)));
}

export type FileState = 'ok' | 'missing' | 'differs';

async function digestOfFile(file: string): Promise<string> {
  const hash = createHash('sha256');
  for await (const chunk of fs.createReadStream(file)) hash.update(chunk as Buffer);
  return hash.digest('hex');
}

export async function fileStates(
  folder: string,
  pins: readonly PinnedFile[] = PINNED_FILES,
): Promise<{ name: string; state: FileState }[]> {
  const states: { name: string; state: FileState }[] = [];
  for (const pin of pins) {
    const file = path.join(folder, pin.name);
    let state: FileState = 'missing';
    if (fs.existsSync(file)) {
      const same =
        fs.statSync(file).size === pin.bytes && (await digestOfFile(file)) === pin.sha256;
      state = same ? 'ok' : 'differs';
    }
    states.push({ name: pin.name, state });
  }
  return states;
}

/** A refusal whose message is fixed text and file names, safe to print. */
export class InstallRefusal extends Error {}

const partOf = (folder: string, pin: PinnedFile): string => path.join(folder, `${pin.name}.part`);

/** Writes the stream next to the final name and checks size and digest of what was written. */
async function store(source: Readable, target: string, pin: PinnedFile): Promise<void> {
  const hash = createHash('sha256');
  let bytes = 0;
  const handle = await fs.promises.open(target, 'w', 0o600);
  try {
    for await (const chunk of source as AsyncIterable<Buffer>) {
      bytes += chunk.length;
      if (bytes > pin.bytes) break;
      hash.update(chunk);
      await handle.writeFile(chunk);
    }
    await handle.sync();
  } finally {
    await handle.close();
  }
  if (bytes !== pin.bytes || hash.digest('hex') !== pin.sha256) {
    throw new InstallRefusal(`${pin.name} is not the expected file (size or SHA-256 differs)`);
  }
}

/**
 * All files or none: each is written beside its final name and checked, and only then do they
 * take their places. A refused file leaves what was installed before as it was.
 */
async function installFrom(
  folder: string,
  pins: readonly PinnedFile[],
  open: (pin: PinnedFile) => Promise<Readable>,
): Promise<void> {
  fs.mkdirSync(folder, { recursive: true, mode: 0o700 });
  try {
    for (const pin of pins) {
      const source = await open(pin);
      try {
        await store(source, partOf(folder, pin), pin);
      } finally {
        source.destroy();
      }
    }
    for (const pin of pins) fs.renameSync(partOf(folder, pin), path.join(folder, pin.name));
  } finally {
    for (const pin of pins) fs.rmSync(partOf(folder, pin), { force: true });
  }
}

/** From a folder with the files, side by side or laid out as the publisher does. */
export async function installFromFolder(
  from: string,
  folder: string,
  pins: readonly PinnedFile[] = PINNED_FILES,
): Promise<void> {
  const found = pins.map((pin) => {
    const file = [path.join(from, pin.name), path.join(from, pin.source)].find((candidate) =>
      fs.existsSync(candidate),
    );
    if (file === undefined) throw new InstallRefusal(`${pin.name} is not in that folder`);
    return [pin.name, file] as const;
  });
  const files = new Map(found);
  await installFrom(folder, pins, (pin) =>
    Promise.resolve(fs.createReadStream(files.get(pin.name) ?? '')),
  );
}

const MAX_REDIRECTS = 5;
const SILENCE_MS = 30_000;

/** GET over https only, through HTTPS_PROXY when it is set, as the link to Fivo does. */
function get(
  address: URL,
  env: NodeJS.ProcessEnv,
  ca: string | undefined,
  redirects = MAX_REDIRECTS,
): Promise<Readable> {
  return new Promise((resolve, reject) => {
    if (address.protocol !== 'https:') {
      reject(new InstallRefusal('the download was sent to an address that is not https'));
      return;
    }
    const agent = agentFor(address.href, env);
    const request = https.get(
      address,
      {
        // Nothing about this gateway or its owner is sent.
        headers: { 'User-Agent': 'fivo-gateway' },
        timeout: SILENCE_MS,
        ...(agent === undefined ? {} : { agent }),
        ...(ca === undefined ? {} : { ca }),
      },
      (response) => {
        const status = response.statusCode ?? 0;
        const location = response.headers.location;
        if (status >= 300 && status < 400 && location !== undefined) {
          response.resume();
          if (redirects === 0) reject(new InstallRefusal('the download was redirected too often'));
          else get(new URL(location, address), env, ca, redirects - 1).then(resolve, reject);
          return;
        }
        if (status !== 200) {
          response.resume();
          reject(new InstallRefusal(`the download address answered ${status}`));
          return;
        }
        resolve(response);
      },
    );
    request.on('timeout', () =>
      request.destroy(new InstallRefusal('the download address went silent')),
    );
    request.on('error', (error: NodeJS.ErrnoException) =>
      reject(
        error instanceof InstallRefusal
          ? error
          : new InstallRefusal(`the download address cannot be reached (${error.code ?? 'error'})`),
      ),
    );
  });
}

export async function installFromOrigin(
  folder: string,
  env: NodeJS.ProcessEnv,
  /** Tests only: a server of their own instead of the pinned one. */
  test: { origin?: string; ca?: string; pins?: readonly PinnedFile[] } = {},
): Promise<void> {
  const origin = test.origin ?? ORIGIN;
  await installFrom(folder, test.pins ?? PINNED_FILES, (pin) =>
    get(new URL(pin.source, origin), env, test.ca),
  );
}

/** Deletes the pinned files and nothing else; the folder only when it is then empty. */
export function removeFiles(folder: string, pins: readonly PinnedFile[] = PINNED_FILES): boolean {
  let removed = false;
  for (const pin of pins) {
    const file = path.join(folder, pin.name);
    if (fs.existsSync(file)) removed = true;
    fs.rmSync(file, { force: true });
    fs.rmSync(partOf(folder, pin), { force: true });
  }
  try {
    fs.rmdirSync(folder);
  } catch {
    // Not there, or it holds something this program did not put in.
  }
  return removed;
}
