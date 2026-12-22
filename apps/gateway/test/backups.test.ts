import { matchReadCall } from '@fivo/engine-connector';
import type { EngineSession } from '@fivo/engine-connector';
import { makeEnvelope } from '@fivo/protocol';
import type { EngineConfig } from '@fivo/protocol';
import { describe, expect, it } from 'vitest';
import { BackupRunner, diskCopyOf } from '../src/backups';
import type { Logger } from '../src/log';
import { channelAnswer } from '../../../packages/engine-connector/test/helpers/definition-xml';

// M10 AC5 on the gateway: the backup commands' checks, the whole definition in result.data,
// nothing of it in a log line, and never on the disk queue. Made-up data only.

const CHANNEL = '0a0b0c0d-1e2f-4a5b-8c6d-7e8f90a1b2c3';
const PLANTED = 'Fake-Conn-Pw-7781';
const body = JSON.stringify({
  channel: {
    id: CHANNEL,
    name: 'Made-up',
    revision: 7,
    sourceConnector: { properties: { password: PLANTED } },
  },
});

const lines: string[] = [];
const log = {
  info: (event: string, fields?: unknown) => lines.push(`${event} ${JSON.stringify(fields ?? {})}`),
  warn: (event: string, fields?: unknown) => lines.push(`${event} ${JSON.stringify(fields ?? {})}`),
  error: (event: string, fields?: unknown) =>
    lines.push(`${event} ${JSON.stringify(fields ?? {})}`),
} as unknown as Logger;

const session = (answer: { status: number; body: string }, calls: unknown[] = []) =>
  ({
    call: async (spec: unknown) => {
      calls.push(spec);
      // M20: a channel is read as XML; the bodies here are its JSON form.
      return { ...answer, body: channelAnswer(answer.body) };
    },
  }) as unknown as EngineSession;

const engine = (level: string, controls = false) =>
  ({ agent_control_level: level, controls_enabled: controls }) as unknown as EngineConfig;

describe('backup commands on the gateway', () => {
  it('checks for an agent: agent control above off, strict arguments', () => {
    const runner = new BackupRunner({ session: () => undefined, log });
    const args = { channel_id: CHANNEL };
    expect(runner.check(engine('off'), 'backup.channel', args, 'agent')).toBe('agent_control_off');
    // Controls on do not stand in for the agent level.
    expect(runner.check(engine('off', true), 'backup.channel', args, 'agent')).toBe(
      'agent_control_off',
    );
    expect(
      runner.check(engine('operate'), 'backup.channel', { channel_id: 'not-a-uuid' }, 'agent'),
    ).toBe('bad_args');
    expect(
      runner.check(engine('operate'), 'backup.channel', { channel_id: CHANNEL, extra: 1 }, 'agent'),
    ).toBe('bad_args');
    expect(runner.check(engine('operate'), 'backup.channel', args, 'agent')).toBeUndefined();
    expect(
      runner.check(
        engine('operate'),
        'backup.code_template',
        { code_template_id: CHANNEL },
        'agent',
      ),
    ).toBeUndefined();
  });

  it('checks the inventory sync’s backup (issued_by system) like an agent’s: agent control above off', () => {
    const runner = new BackupRunner({ session: () => undefined, log });
    const args = { channel_id: CHANNEL };
    expect(runner.check(engine('off'), 'backup.channel', args, 'system')).toBe('agent_control_off');
    // Controls on do not stand in for the agent level.
    expect(runner.check(engine('off', true), 'backup.channel', args, 'system')).toBe(
      'agent_control_off',
    );
    expect(runner.check(engine('operate'), 'backup.channel', args, 'system')).toBeUndefined();
    expect(
      runner.check(engine('operate'), 'backup.channel', { channel_id: 'not-a-uuid' }, 'system'),
    ).toBe('bad_args');
  });

  it('a person’s backup works at agent level off: it needs controls on, not an agent level', () => {
    const runner = new BackupRunner({ session: () => undefined, log });
    const args = { channel_id: CHANNEL };
    // No `issued_by` marker: a person.
    expect(runner.check(engine('off', true), 'backup.channel', args)).toBeUndefined();
    expect(runner.check(engine('off', true), 'backup.channel', args, undefined)).toBeUndefined();
    // Controls off: refused, whatever the agent level.
    expect(runner.check(engine('off', false), 'backup.channel', args)).toBe('controls_disabled');
    expect(runner.check(engine('full', false), 'backup.channel', args)).toBe('controls_disabled');
    expect(runner.check(engine('off', true), 'backup.channel', { channel_id: 'nope' })).toBe(
      'bad_args',
    );
  });

  it('answers the whole definition in result.data, logs none of it, and keeps it off the disk queue', async () => {
    lines.length = 0;
    const calls: unknown[] = [];
    const runner = new BackupRunner({ session: () => session({ status: 200, body }, calls), log });
    const outcome = await runner.run('e1', 'backup.channel', { channel_id: CHANNEL });
    expect(outcome).toEqual({
      status: 'ok',
      data: { kind: 'channel', id: CHANNEL, revision: 7, definition: body },
    });
    expect(calls).toEqual([{ method: 'GET', path: `/api/channels/${CHANNEL}` }]);
    // The call is one the generated allow-list already holds; no new path.
    expect(matchReadCall({ method: 'GET', path: `/api/channels/${CHANNEL}` })).toBeDefined();
    expect(lines.join('\n')).not.toContain(PLANTED);

    const envelope = makeEnvelope('result', { command_id: 'c1', ...outcome, at: 1 }, 1);
    const copy = diskCopyOf(envelope);
    expect(copy.payload).toEqual({
      command_id: 'c1',
      status: 'failed',
      reason: 'backup_not_delivered',
      at: 1,
    });
    expect(JSON.stringify(copy)).not.toContain(PLANTED);
    const read = makeEnvelope(
      'result',
      { command_id: 'c2', status: 'ok', data: { state: 'STARTED' }, at: 1 },
      1,
    );
    expect(diskCopyOf(read)).toBe(read);
  });

  it('fails with fixed codes: 404, an answer for another id, too large, not JSON', async () => {
    lines.length = 0;
    const cases: [{ status: number; body: string }, string][] = [
      [{ status: 404, body: '' }, 'not_found'],
      [
        { status: 200, body: body.replace(CHANNEL, '99999999-9999-4999-8999-999999999999') },
        'not_found',
      ],
      [
        {
          status: 200,
          body: `{"channel":{"id":"${CHANNEL}","x":"${'a'.repeat(3 * 1024 * 1024)}"}}`,
        },
        'answer_too_large',
      ],
      [{ status: 200, body: `<channel>${PLANTED}</channel>` }, 'bad_answer'],
      [{ status: 500, body: PLANTED }, 'engine_error'],
    ];
    for (const [answer, reason] of cases) {
      const runner = new BackupRunner({ session: () => session(answer), log });
      expect(await runner.run('e1', 'backup.channel', { channel_id: CHANNEL }), reason).toEqual({
        status: 'failed',
        reason,
      });
    }
    expect(lines.join('\n')).not.toContain(PLANTED);
  });
});
