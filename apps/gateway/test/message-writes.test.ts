import { describe, expect, it } from 'vitest';
import type { EngineConfig, MessageWriteCommand } from '@fivo/protocol';
import { MESSAGE_WRITE_COMMANDS } from '@fivo/protocol';
import { MessageWriteRunner } from '../src/message-writes';

// M20 U7b: the gateway's own checks of a message write, on its signed config alone. The
// writes themselves run end to end in apps/api/test/message-writes-e2e.test.ts.

const CH = '11111111-2222-4333-8444-555555555555';
const lines: unknown[][] = [];
const log = {
  info: (...line: unknown[]) => void lines.push(line),
  warn: (...line: unknown[]) => void lines.push(line),
  error: (...line: unknown[]) => void lines.push(line),
} as never;
const runner = new MessageWriteRunner({ session: () => undefined, log });
const engine = (over: Record<string, unknown> = {}) =>
  ({
    engine_id: 'e',
    controls_enabled: true,
    sensitive_reads: ['message_content'],
    ...over,
  }) as unknown as EngineConfig;
const ARGS: Record<MessageWriteCommand, Record<string, unknown>> = {
  'messages.plan': { channel_id: CH, count: false },
  'messages.reprocess': { channel_id: CH, message_id: 7, replace: false },
  'messages.remove': { channel_id: CH, message_id: 7 },
  'messages.remove_all': { channel_id: CH, restart_running: false, clear_statistics: true },
  'messages.send': { channel_id: CH, text: 'made-up' },
  'messages.import': { channel_id: CH, xml: '<message><messageId>4</messageId></message>' },
};

describe('message write checks on the gateway', () => {
  it.each(MESSAGE_WRITE_COMMANDS)('%s: a person, controls on, content on', (command) => {
    expect(runner.check(engine(), command, ARGS[command])).toBeUndefined();
    // Never an agent's and never the system's, whatever the config says.
    expect(runner.check(engine(), command, ARGS[command], 'agent')).toBe('tool_not_allowed');
    expect(runner.check(engine(), command, ARGS[command], 'system')).toBe('tool_not_allowed');
    expect(runner.check(engine({ controls_enabled: false }), command, ARGS[command])).toBe(
      'controls_disabled',
    );
    expect(runner.check(engine({ sensitive_reads: [] }), command, ARGS[command])).toBe(
      'read_not_enabled',
    );
    expect(runner.check(engine({ sensitive_reads: ['server_log'] }), command, ARGS[command])).toBe(
      'read_not_enabled',
    );
    expect(runner.check(engine(), command, { ...ARGS[command], path: '/api/users' })).toBe(
      'bad_args',
    );
  });

  it.each<[string, MessageWriteCommand, Record<string, unknown>]>([
    [
      'a bulk remove without its count',
      'messages.remove',
      { channel_id: CH, filter: { status: 'ERROR' } },
    ],
    [
      'a bulk remove with no filter field',
      'messages.remove',
      { channel_id: CH, filter: {}, expected_count: 3 },
    ],
    [
      'a count above the cap',
      'messages.remove',
      { channel_id: CH, filter: { status: 'ERROR' }, expected_count: 1001 },
    ],
    [
      'one message and a filter at once',
      'messages.reprocess',
      {
        channel_id: CH,
        message_id: 7,
        filter: { status: 'ERROR' },
        expected_count: 1,
        replace: false,
      },
    ],
    [
      'a content search as a filter',
      'messages.remove',
      { channel_id: CH, filter: { text_search: 'x' }, expected_count: 1 },
    ],
    [
      'the source as a destination',
      'messages.reprocess',
      { channel_id: CH, message_id: 7, replace: false, destinations: [0] },
    ],
    ['an empty text', 'messages.send', { channel_id: CH, text: '' }],
    ['a text with a lone surrogate', 'messages.send', { channel_id: CH, text: 'a\ud800b' }],
    ['a text with a NUL', 'messages.send', { channel_id: CH, text: 'a\u0000b' }],
    [
      'a text over the limit',
      'messages.send',
      { channel_id: CH, text: 'x'.repeat(256 * 1024 + 1) },
    ],
    ['a send that overwrites', 'messages.send', { channel_id: CH, text: 'x', overwrite: true }],
  ])('refuses %s as bad arguments', (_name, command, args) => {
    expect(runner.check(engine(), command, args)).toBe('bad_args');
  });

  it.each<[string, string]>([
    ['a DOCTYPE', '<!DOCTYPE message><message></message>'],
    ['an entity declaration', '<message><!ENTITY x SYSTEM "file:///made-up"></message>'],
    ['a wrong root', '<list></list>'],
    ['a bare carriage return', '<message>plain\rwords</message>'],
    ['a reference above U+FFFF', '<message>&#x1F44D;</message>'],
    ['more than 256 KiB', `<message>${'plain words '.repeat(22_000)}</message>`],
    ['a path instead of a message', '/made-up/folder'],
  ])('M20 U7c: an import with %s is refused before anything runs', (_name, xml) => {
    expect(runner.check(engine(), 'messages.import', { channel_id: CH, xml })).toBe('bad_args');
  });

  it('M20 U7c: an import takes a channel and one message, nothing else', () => {
    const xml = '<message><messageId>4</messageId></message>';
    for (const more of [{ path: '/made-up' }, { file: 'made-up.xml' }, { overwrite: true }]) {
      expect(runner.check(engine(), 'messages.import', { channel_id: CH, xml, ...more })).toBe(
        'bad_args',
      );
    }
  });

  it('without a session nothing is sent, and the log line names no argument', async () => {
    lines.length = 0;
    const outcome = await runner.run(
      'e',
      'messages.send',
      { channel_id: CH, text: 'FIVO-MADE-UP-TEXT' },
      'c1',
    );
    expect(outcome).toEqual({ status: 'failed', reason: 'engine_not_ready' });
    expect(JSON.stringify(lines)).not.toContain('FIVO-MADE-UP-TEXT');
    expect(JSON.stringify(lines)).toContain('engine_not_ready');
  });
});
