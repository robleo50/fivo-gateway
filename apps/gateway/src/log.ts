/**
 * The gateway log: JSON lines in the state folder. A line is an event name and flat fields
 * (ids, codes, counts). Channel names, engine answers, message content and secrets are never
 * passed in; callers log channel ids only.
 */
import fs from 'node:fs';
import { FILES } from './state';
import type { StateDir } from './state';

export type LogFields = Record<string, string | number | boolean | null | undefined>;
export interface Logger {
  info(event: string, fields?: LogFields): void;
  warn(event: string, fields?: LogFields): void;
  error(event: string, fields?: LogFields): void;
}

const MAX_BYTES = 5 * 1024 * 1024;

export function fileLogger(state: StateDir, echo?: (line: string) => void): Logger {
  const file = state.path(FILES.log);
  const write = (level: string, event: string, fields: LogFields = {}): void => {
    const line = JSON.stringify({ at: new Date().toISOString(), level, event, ...fields });
    try {
      if (fs.existsSync(file) && fs.statSync(file).size > MAX_BYTES)
        fs.renameSync(file, `${file}.1`);
      fs.appendFileSync(file, `${line}\n`, { mode: 0o600 });
    } catch {
      // A full disk must not stop the gateway.
    }
    echo?.(line);
  };
  return {
    info: (event, fields) => write('info', event, fields),
    warn: (event, fields) => write('warn', event, fields),
    error: (event, fields) => write('error', event, fields),
  };
}
