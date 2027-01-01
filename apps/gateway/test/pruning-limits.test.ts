import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  PRUNING_LIMIT_ENDS,
  PRUNING_LIMIT_MAY_HAVE_CHANGED,
  pruningLimitFailure,
  pruningLimitResultSchema,
} from '@fivo/protocol';
import type { EngineConfig, Payload } from '@fivo/protocol';
import { generateSigningKeyPair, signBody } from '@fivo/protocol/signing';
import type { EngineSession } from '@fivo/engine-connector';
import {
  LIMITS_ENDS as ENDS,
  LimitsEngine,
  PLANTED,
  LIMITS_CHANNEL as ID,
  limitsChannel as channel,
} from '../../../packages/engine-connector/test/helpers/limits-engine';
import type {
  Json,
  LimitsEngineHooks,
} from '../../../packages/engine-connector/test/helpers/limits-engine';
import { CommandRunner } from '../src/commands';
import { StateDir } from '../src/state';

// M40 slice 4, tasks 1.2 and 1.3 (openspec/changes/m40-pruning-limit): the third form of
// `channel.update` as the gateway takes it. A made-up engine that keeps a channel's metadata apart.

const NOW = Date.parse('2026-12-31T15:00:00Z');
const keys = generateSigningKeyPair();
const folders: string[] = [];
afterEach(() => {
  for (const dir of folders.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

const args = (change: Json = {}): Json => ({
  channel_id: ID,
  limits: {
    expected_revision: 4,
    was: { message_days: 30, content_days: 30 },
    prune_errored: false,
    set: { message_days: 60, content_days: 14 },
    ...change,
  },
});

/** The form of before the field: refused, never read as "not known". */
const withoutErrored = (): Json => {
  const given = args();
  delete given.limits.prune_errored;
  return given;
};

function gateway(
  options: { hooks?: LimitsEngineHooks; start?: Json; config?: Json; session?: false } = {},
) {
  const engine = new LimitsEngine(options.start ?? channel(), options.hooks);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-gw-limits-'));
  folders.push(dir);
  const results: Payload<'result'>[] = [];
  const lines: string[] = [];
  const log = (event: string, fields?: unknown) =>
    void lines.push(`${event} ${JSON.stringify(fields ?? {})}`);
  let polled = 0;
  const runner = new CommandRunner({
    orgId: 'org-1',
    gatewayId: 'gw-1',
    commandKey: keys.publicKey,
    state: new StateDir(dir),
    engine: () =>
      ({
        engine_id: 'eng-1',
        controls_enabled: true,
        agent_control_level: 'full',
        ai_channel_changes: 'open',
        ...options.config,
      }) as unknown as EngineConfig,
    session: () => (options.session === false ? undefined : (engine as unknown as EngineSession)),
    hubNow: () => NOW,
    progress: () => undefined,
    result: (payload) => void results.push(payload),
    readStatus: () => Promise.resolve({}),
    afterControl: () => (polled += 1),
    log: { info: log, warn: log, error: log },
  });
  const send = async (given: Json, issuedBy?: string): Promise<Payload<'result'>> => {
    await runner.handle(
      signBody(
        'command',
        {
          id: randomUUID(),
          org_id: 'org-1',
          gateway_id: 'gw-1',
          engine_id: 'eng-1',
          tool: 'channel.update',
          args: given,
          issued_at: NOW,
          deadline: NOW + 60_000,
          ...(issuedBy === undefined ? {} : { issued_by: issuedBy }),
        },
        keys.privateKey,
      ),
    );
    const result = results.at(-1);
    if (result === undefined) throw new Error('no result');
    // Numbers and fixed codes: nothing of the definition in a result, a log line or on disk.
    const disk = fs.readdirSync(dir).map((name) => fs.readFileSync(path.join(dir, name), 'utf8'));
    for (const text of [JSON.stringify(result), ...lines, ...disk]) {
      expect(text).not.toContain(PLANTED);
    }
    return result;
  };
  return { engine, send, lines, polled: () => polled };
}

describe('a person’s change of the pruning limits on the gateway', () => {
  it('done: the engine holds the limits, the result carries them with the revisions', async () => {
    const g = gateway();
    const result = await g.send(args());
    expect(result).toMatchObject({
      status: 'ok',
      data: {
        pruning_limits: {
          held: { message_days: 60, content_days: 14 },
          revision_before: 4,
          revision_after: 4,
        },
      },
    });
    expect(pruningLimitResultSchema.parse(result.data)).toEqual(result.data);
    expect(g.engine.limits).toEqual([60, 14]);
    expect(g.polled()).toBe(1);
  });

  it.each(ENDS)('%s', async (code, options) => {
    const g = gateway(options);
    const before = JSON.stringify(g.engine.limits);
    const result = await g.send(args());
    expect(result).toMatchObject({ status: 'failed', reason: code });
    expect(pruningLimitResultSchema.safeParse(result.data).success).toBe(true);
    // "Nothing was saved" is said only where the engine took nothing.
    const words = pruningLimitFailure(code);
    expect(words.includes('Nothing was saved')).toBe(
      !PRUNING_LIMIT_MAY_HAVE_CHANGED.includes(code),
    );
    if (words.includes('Nothing was saved')) {
      expect(JSON.stringify(g.engine.limits)).toBe(before);
    }
  });

  it('"prune errored messages" in the frame is compared with the engine; null is not', async () => {
    const start = channel({ pruneErroredMessages: true });
    const g = gateway({ start });
    expect(await g.send(args())).toMatchObject({
      status: 'failed',
      reason: 'limits_moved',
      data: { pruning_limits: { held: { message_days: 30, content_days: 30 } } },
    });
    expect(g.engine.calls.map((call) => call.method)).toEqual(['GET']);
    for (const value of [true, null]) {
      const control = gateway({ start });
      expect(await control.send(args({ prune_errored: value }))).toMatchObject({ status: 'ok' });
      expect(control.engine.puts).toHaveLength(1);
    }
  });

  it('engine_not_ready without a session; and the table of the ends has no other code', async () => {
    const result = await gateway({ session: false }).send(args());
    expect(result).toMatchObject({ status: 'failed', reason: 'engine_not_ready' });
    // These two come from the writer of the XML; no read of an engine gives a definition that
    // makes them, so they are proven where the writer is (definition-write.test.ts).
    const seen = [
      ...ENDS.map(([code]) => code),
      'engine_not_ready',
      'forbidden_character',
      'definition_too_large',
    ];
    expect(Object.keys(PRUNING_LIMIT_ENDS).sort()).toEqual(seen.sort());
  });

  it('refuses an agent’s and the system’s frame with limits: nothing is read or written', async () => {
    for (const issuer of ['agent', 'system']) {
      for (const given of [args(), { ...args(), definition: '{}', expected_revision: 4 }]) {
        const g = gateway();
        expect(await g.send(given, issuer)).toMatchObject({
          status: 'refused',
          reason: 'tool_not_allowed',
        });
        expect(g.engine.calls).toEqual([]);
      }
    }
  });

  it('refuses while controls are off', async () => {
    const g = gateway({ config: { controls_enabled: false } });
    expect(await g.send(args())).toMatchObject({ status: 'refused', reason: 'controls_disabled' });
    expect(g.engine.calls).toEqual([]);
  });

  const save = {
    channel_id: ID,
    definition: JSON.stringify({ channel: channel() }),
    expected_revision: 4,
    restore_masks: true,
  };
  it.each<[string, Json]>([
    ['a save with limits', { ...save, limits: args().limits }],
    ['limits with an expected revision of a save', { ...args(), expected_revision: 4 }],
    ['limits with a definition', { ...args(), definition: save.definition }],
    ['one more key', args({ override: true })],
    ['no days before', args({ was: null })],
    ['no word of "prune errored messages"', withoutErrored()],
    ['no change', args({ set: { message_days: 30, content_days: 30 } })],
    ['0 days', args({ set: { message_days: 0, content_days: null } })],
    ['3,651 days', args({ set: { message_days: 3651, content_days: 30 } })],
    ['half a day', args({ set: { message_days: 1.5, content_days: 1 } })],
    ['content above messages', args({ set: { message_days: 30, content_days: 60 } })],
    ['no message limit any more', args({ set: { message_days: null, content_days: 30 } })],
    ['no limits object', { channel_id: ID, limits: null }],
  ])('refuses %s as bad_args: no form is read as the other', async (_what, given) => {
    const g = gateway();
    expect(await g.send(given)).toMatchObject({ status: 'refused', reason: 'bad_args' });
    expect(g.engine.calls).toEqual([]);
  });

  it('a save without limits is still a save', async () => {
    const g = gateway();
    const result = await g.send(save);
    // The definition is the held one but for its fake password, which a person may type.
    expect(result).toMatchObject({ status: 'ok', data: { revision_before: 4, restored: 0 } });
    expect(result.data).not.toHaveProperty('pruning_limits');
  });
});
