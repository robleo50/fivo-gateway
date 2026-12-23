/**
 * M10 AC5: the backup read on the gateway. One GET from the backup catalogue (read-calls.ts),
 * through the session and therefore the allow-list. The answer is kept whole (it is what a
 * person restores, AC6): the engine's XML converted to the engine's own JSON text (M20,
 * definition-read.ts; the same bytes its JSON form holds). It is only checked to be the definition that was asked for,
 * and its revision is read. Nothing here masks, logs or keeps it. Errors carry a fixed code,
 * never engine text.
 */
import { BACKUP_CATALOGUE } from '../read-calls';
import type { BackupName } from '../read-calls';
import { SettingsError, readSettings } from '../engine-settings';
import { runServerSettingsBackup } from '../server-settings';
import { runEngineAlertBackup } from '../engine-alerts';
import { channelOf } from './channel';
import { fetchChannelDefinition, fetchDefinition } from './definition-read';
import { int, str, unwrap } from './mirth-json';
import { ReadError } from './run';
import type { ReadTransport } from './run';

export interface BackupLimits {
  maxDefinitionBytes: number;
}

export interface BackupAnswer {
  kind:
    | 'channel'
    | 'code_template'
    | 'global_scripts'
    | 'configuration_map'
    | 'server_settings'
    | 'engine_alert';
  /** M20 U8a: empty for an engine's kinds; the gateway puts the engine's id there. */
  id: string;
  revision: number | null;
  definition: string;
}

/**
 * Reads one definition whole. `args` must already be checked against the command's strict
 * schema (a UUID). Throws ReadError: not_found (404, or an answer for another id),
 * answer_too_large, bad_answer (not JSON, or not a definition), engine_error.
 */
export async function runBackup(
  transport: ReadTransport,
  name: BackupName,
  args: Record<string, unknown>,
  limits: BackupLimits,
): Promise<BackupAnswer> {
  // M20 U8c: the six named server settings. No id, no revision, no mail field.
  if (name === 'backup.server_settings') {
    const definition = await runServerSettingsBackup(transport, {
      maxAnswerBytes: limits.maxDefinitionBytes,
    });
    return { kind: 'server_settings', id: '', revision: null, definition };
  }
  // M20 U8c: one engine alert, its whole XML. The id is the engine's id of the alert.
  if (name === 'backup.engine_alert') {
    const id = String(args.engine_alert_id).toLowerCase();
    const definition = await runEngineAlertBackup(transport, id, {
      maxAnswerBytes: limits.maxDefinitionBytes,
    });
    return { kind: 'engine_alert', id, revision: null, definition };
  }
  // M20 U8a: an engine's global scripts or configuration map. No id, no revision.
  if (name === 'backup.global_scripts' || name === 'backup.configuration_map') {
    const kind = name === 'backup.global_scripts' ? 'global_scripts' : 'configuration_map';
    try {
      const definition = await readSettings(transport, kind, limits);
      return { kind, id: '', revision: null, definition };
    } catch (error) {
      if (error instanceof SettingsError) {
        throw new ReadError(
          error.code === 'not_found' ||
            error.code === 'answer_too_large' ||
            error.code === 'engine_error'
            ? error.code
            : 'bad_answer',
        );
      }
      throw error;
    }
  }
  const channel = name === 'backup.channel';
  const id = String(channel ? args.channel_id : args.code_template_id).toLowerCase();
  let parsed: unknown;
  let definition: string;
  if (channel) {
    // M20: read as XML and converted; never the engine's JSON form.
    const read = await fetchChannelDefinition(transport, id, limits.maxDefinitionBytes);
    if (read.kind !== 'ok') throw new ReadError('not_found');
    ({ value: parsed, json: definition } = read);
  } else {
    // M20: read as XML and converted, as a channel is.
    const [key] = BACKUP_CATALOGUE['backup.code_template'];
    const read = await fetchDefinition(
      transport,
      key,
      { codeTemplateId: id },
      limits.maxDefinitionBytes,
    );
    if (read.kind !== 'ok') throw new ReadError('not_found');
    ({ value: parsed, json: definition } = read);
  }
  const inner = channel ? channelOf(parsed) : unwrap(parsed);
  const answeredId = str(inner.id, 64)?.toLowerCase() ?? null;
  if (answeredId === null) throw new ReadError('bad_answer');
  // The engine answered for another definition: never store it under this id.
  if (answeredId !== id) throw new ReadError('not_found');
  const revision = int(inner.revision);
  return {
    kind: channel ? 'channel' : 'code_template',
    id,
    revision: revision !== null && revision >= 0 ? revision : null,
    definition,
  };
}
