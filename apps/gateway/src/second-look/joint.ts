import type { Logger } from '../log';
import type { SecondLook } from '../supporting-database-screen';
import { secondLookFolder } from './files';
import { secondLook } from './second-look';
import type { SecondLookOptions } from './second-look';

/**
 * M30 L6 part C: the second look as a screen uses it. The model's files are in the state
 * folder; without them the answer is `not_available`. Only `read` is a look that took place: a
 * limit, a second look at the same time, a crash or no answer in the time given is `failed`.
 * The log holds the fixed code, never a word.
 */
export function secondLookOf(
  stateDir: string,
  log: Logger,
  options: Pick<SecondLookOptions, 'program'> = {},
): SecondLook {
  return async (columns, timeoutMs) => {
    const result = await secondLook(columns, {
      ...options,
      folder: secondLookFolder(stateDir),
      timeoutMs,
    });
    if (result.outcome === 'read') {
      return { status: 'done', blocked: result.lists.map((list) => list.blocked) };
    }
    if (result.outcome === 'not_available') return { status: 'not_available' };
    log.warn('supporting_database.second_look_failed', { code: result.code });
    return { status: 'failed' };
  };
}
