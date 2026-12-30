/**
 * `fivo-gateway second-look install <folder> | install --download | status | remove`.
 */
import fs from 'node:fs';
import {
  SUPPORTING_DATABASES_NOT_RELEASED_SENTENCE,
  SUPPORTING_DATABASES_RELEASED,
} from '@fivo/protocol';
import {
  InstallRefusal,
  ORIGIN,
  PINNED_FILES,
  fileStates,
  installFromFolder,
  installFromOrigin,
  removeFiles,
  secondLookFolder,
} from './files';
import { secondLook } from './second-look';

export const SECOND_LOOK_USAGE = `usage: fivo-gateway second-look install <folder>     from files brought to this machine
       fivo-gateway second-look install --download  from ${new URL(ORIGIN).host}
       fivo-gateway second-look status
       fivo-gateway second-look remove`;

const megabytes = Math.round(PINNED_FILES.reduce((sum, file) => sum + file.bytes, 0) / 1_000_000);

export async function runSecondLookCommand(
  args: string[],
  stateDir: string,
  io: { env: NodeJS.ProcessEnv; out: (line: string) => void },
): Promise<number> {
  const folder = secondLookFolder(stateDir);
  const [action, from, ...rest] = args;
  if (rest.length > 0) {
    io.out(SECOND_LOOK_USAGE);
    return 2;
  }
  if (action === 'install' && from !== undefined) {
    // The model serves the screen of a supporting database only, which is not released:
    // nothing is downloaded, copied or started. `status` and `remove` still work.
    if (!SUPPORTING_DATABASES_RELEASED) {
      io.out(SUPPORTING_DATABASES_NOT_RELEASED_SENTENCE);
      return 1;
    }
    try {
      if (from === '--download') {
        io.out(`downloading ${megabytes} MB from ${ORIGIN}`);
        await installFromOrigin(folder, io.env);
      } else if (from.startsWith('--')) {
        io.out(SECOND_LOOK_USAGE);
        return 2;
      } else {
        if (!fs.existsSync(from)) throw new InstallRefusal('that folder does not exist');
        await installFromFolder(from, folder);
      }
    } catch (error) {
      const reason =
        error instanceof InstallRefusal
          ? error.message
          : `the files could not be written (${(error as NodeJS.ErrnoException).code ?? 'error'})`;
      io.out(`not installed: ${reason}`);
      return 1;
    }
    io.out(`installed in ${folder}: every file has the expected SHA-256`);
    // One real look at made-up words: a machine with too little memory says so now, not in the
    // middle of a screen.
    const look = await secondLook([['Kristopher'], ['blue']], { folder });
    const runs = look.outcome === 'read' && look.lists[0]?.blocked === true;
    io.out(
      runs
        ? 'it runs on this machine'
        : `it does not run on this machine (${look.outcome === 'failed' ? look.code : look.outcome}); it needs about 1.1 GB of free memory`,
    );
    return runs ? 0 : 1;
  }
  if (action === 'status' && from === undefined) {
    const states = await fileStates(folder);
    for (const file of states) io.out(`${file.name}: ${file.state}`);
    const ready = states.every((file) => file.state === 'ok');
    const none = states.every((file) => file.state === 'missing');
    io.out(
      ready
        ? 'the second look is installed'
        : none
          ? 'the second look is not installed'
          : 'the second look does not run: install it again',
    );
    return ready ? 0 : 1;
  }
  if (action === 'remove' && from === undefined) {
    io.out(removeFiles(folder) ? 'removed' : 'nothing to remove');
    return 0;
  }
  io.out(SECOND_LOOK_USAGE);
  return 2;
}
