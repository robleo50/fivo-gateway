/**
 * M32 R1b (openspec change engine-plugin-watch, task 2.1): the engine plugin's contract as
 * schemas, the chain check on the exact text, the rule set's signing context, the two frames,
 * the config switch and the feature. Made-up data only.
 */
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  ENGINE_READS,
  GATEWAY_FEATURES_NOT_RELEASED,
  PLUGIN_LIMITS,
  PLUGIN_READS,
  PLUGIN_REJECTED,
  READ_COMMANDS,
  READ_REFUSAL_REASONS,
  configBodySchema,
  engineConfigSchema,
  gatewayFeatureMinimum,
  makeEnvelope,
  parseEnvelope,
  parsePluginRecordLine,
  pluginAckPayloadSchema,
  pluginPayloadSchema,
  pluginRecordsAnswerSchema,
  pluginRuleSetSchema,
  pluginRulesPayloadSchema,
  pluginRulesReasonOf,
  pluginStatusSchema,
  readArgsGatewayFeature,
  readArgsSchemas,
  readEntry,
  readHoldsFreeText,
  readResultSchemas,
  safeReadResult,
  splitPluginRecords,
} from '../src/index';
import {
  RULES_SIGNING_CONTEXT,
  checkPluginHead,
  checkPluginRecords,
  generateSigningKeyPair,
  pluginGapIsPruning,
  pluginGenesisHash,
  pluginRecordHash,
  pluginStartCursor,
  signBody,
  signRulesText,
  verifyBody,
  verifyRulesText,
} from '../src/signing';

const sha = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex');
const CH = '0c000000-0000-4000-8000-00000000c00a';
const SERVER = '0e000000-0000-4000-8000-00000000e001';
const HASH = 'a'.repeat(64);
const STATUS = {
  format: 1,
  plugin_version: '1.0.0',
  engine_version: '4.7.0',
  server_id: SERVER,
  guard: 'watch',
  lineage: 'on',
  rules: { version: 3, received_at: 10 },
  record: { chain_id: 'chain-1', first: 1, last: 9, last_hash: HASH, lost: 0 },
  started_at: 5,
};

/** A chain of lines as a plugin would hold it. */
function chain(lines: string[], chainId = 'chain-1') {
  let hash = pluginGenesisHash(chainId);
  return lines.map((line) => {
    hash = pluginRecordHash(hash, line);
    return { line, hash };
  });
}
const line = (n: number, more: Record<string, unknown> = {}): string =>
  JSON.stringify({ n, t: 100 + n, k: 'deploy', user: 1, system: false, channel: CH, ...more });

describe('the contract as schemas', () => {
  it('reads the status, drops what the contract does not name, and knows watch only', () => {
    expect(pluginStatusSchema.parse({ ...STATUS, host: 'made-up' })).toEqual(STATUS);
    expect(pluginStatusSchema.parse({ ...STATUS, rules: null }).rules).toBeNull();
    for (const bad of [
      { ...STATUS, guard: 'refuse' },
      { ...STATUS, format: 2 },
      { ...STATUS, lineage: 'yes' },
      { ...STATUS, server_id: 'engine one' },
      { ...STATUS, record: { ...STATUS.record, chain_id: 'a chain' } },
      { ...STATUS, record: { ...STATUS.record, last_hash: 'ABC' } },
    ]) {
      expect(pluginStatusSchema.safeParse(bad).success).toBe(false);
    }
    // The frame to the hub is strict: nothing else can ride in it.
    const frame = {
      part: 'state',
      engine_id: 'eng-1',
      taken_at: 1,
      turn: 'turn-0001',
      turn_end: true,
      plugin: 'present',
      code: null,
    };
    expect(pluginPayloadSchema.safeParse({ ...frame, status: STATUS }).success).toBe(true);
    expect(
      pluginPayloadSchema.safeParse({ ...frame, status: { ...STATUS, host: 'made-up' } }).success,
    ).toBe(false);
  });

  it('reads a record line strictly by kind', () => {
    const kinds: Record<string, Record<string, unknown>> = {
      start: { plugin: '1.0.0', engine: '4.5.2', guard: 'watch', lineage: 'on' },
      save: {
        user: null,
        system: true,
        channel: CH,
        revision: 4,
        new: false,
        hits: [{ code: 'outside_no_tls', connector: 2 }],
      },
      deploy: { user: 1, system: false, channel: CH },
      event: { user: 1, action: 'login', ok: false, channel: null },
      rules: { version: 2, accepted: false, reason: 'old_version' },
      guard_error: { hook: 'channel_save', error: 'java.lang.IllegalStateException' },
      lost: { count: 3 },
      switch: { on: false },
    };
    for (const [k, fields] of Object.entries(kinds)) {
      const text = JSON.stringify({ n: 7, t: 1, k, ...fields });
      expect(parsePluginRecordLine(text), k).toMatchObject({ n: 7, record: { k, ...fields } });
      // One more field, or one less: not this kind.
      expect(
        parsePluginRecordLine(JSON.stringify({ n: 7, t: 1, k, ...fields, name: 'x' })),
        k,
      ).toEqual({ n: 7, record: undefined });
      const less = { ...fields };
      delete less[Object.keys(fields)[0] as string];
      expect(parsePluginRecordLine(JSON.stringify({ n: 7, t: 1, k, ...less })).record, k).toBe(
        undefined,
      );
    }
    expect(parsePluginRecordLine('{"n":7,"t":1,"k":"refuse"}')).toEqual({
      n: 7,
      record: undefined,
    });
    expect(parsePluginRecordLine('not json')).toEqual({ n: undefined, record: undefined });
    expect(parsePluginRecordLine('{"n":0,"t":1,"k":"lost","count":1}').n).toBeUndefined();
    // A rule about the whole channel names no connector.
    const wholeChannel = { ...kinds.save, hits: [{ code: 'retention_short', connector: null }] };
    expect(
      parsePluginRecordLine(JSON.stringify({ n: 1, t: 1, k: 'save', ...wholeChannel })).record,
    ).toMatchObject({ hits: [{ code: 'retention_short', connector: null }] });
    const unknownRule = { ...kinds.save, hits: [{ code: 'made_up_rule', connector: 1 }] };
    expect(
      parsePluginRecordLine(JSON.stringify({ n: 1, t: 1, k: 'save', ...unknownRule })).record,
    ).toBeUndefined();
    const long = JSON.stringify({ n: 2, t: 1, k: 'lost', count: 1 }).replace(
      '{',
      `{${' '.repeat(PLUGIN_LIMITS.maxLineChars)}`,
    );
    expect(parsePluginRecordLine(long)).toEqual({ n: 2, record: undefined });
  });

  it('knows the rule set with the mode watch and no other', () => {
    const set = {
      format: 1,
      version: 1,
      server_id: SERVER,
      issued_at: 1,
      mode: 'watch',
      rules: { outside_no_tls: 'on', address_at_run_time: 'off' },
      inside: ['198.51.100.0/24', '.example.invalid'],
      approved: [{ channel_id: null, host: 'partner.example.invalid', port: 6661 }],
      channels: { [CH]: { phi: true } },
      min_prune_days: 30,
    };
    expect(pluginRuleSetSchema.safeParse(set).success).toBe(true);
    for (const mode of ['refuse', 'enforce', 'off', '']) {
      expect(pluginRuleSetSchema.safeParse({ ...set, mode }).success, mode).toBe(false);
    }
    expect(pluginRuleSetSchema.safeParse({ ...set, rules: { made_up: 'on' } }).success).toBe(false);
    expect(pluginRulesReasonOf('old_version')).toBe('old_version');
    expect(pluginRulesReasonOf('Zimbleton said no')).toBe('other');
    expect(pluginRulesReasonOf(undefined)).toBe('other');
  });

  it('has the two frames, the config switch and the feature as a placeholder', () => {
    const records = {
      part: 'records',
      engine_id: 'eng-1',
      taken_at: 1,
      turn: 'turn-0001',
      turn_end: false,
      chain_id: 'chain-1',
      after: 0,
      after_hash: null,
      records: [
        { n: 1, hash: HASH, line: line(1) },
        { n: 2, hash: HASH, unknown: true },
      ],
      last: 2,
    };
    expect(parseEnvelope(makeEnvelope('plugin', records as never, 5)).payload).toEqual(records);
    for (const bad of [
      { ...records, records: [{ n: 1, hash: HASH, line: line(1), unknown: true }] },
      { ...records, records: [{ n: 1, hash: HASH }] },
      { ...records, records: [] },
      { ...records, note: 'x' },
      { ...records, part: 'lines' },
    ]) {
      expect(pluginPayloadSchema.safeParse(bad).success).toBe(false);
    }
    // Every part names its turn and says whether it is the turn's last one.
    const noTurn: Record<string, unknown> = { ...records };
    delete noTurn.turn;
    const noEnd: Record<string, unknown> = { ...records };
    delete noEnd.turn_end;
    expect(pluginPayloadSchema.safeParse(noTurn).success).toBe(false);
    expect(pluginPayloadSchema.safeParse(noEnd).success).toBe(false);
    // The hub's answer to a stored turn, and its refusal, both name the turn.
    const ack = { engine_id: 'eng-1', turn: 'turn-0001' };
    expect(parseEnvelope(makeEnvelope('plugin_ack', ack, 5)).payload).toEqual(ack);
    expect(pluginAckPayloadSchema.safeParse({ engine_id: 'eng-1' }).success).toBe(false);
    expect(pluginAckPayloadSchema.safeParse({ ...ack, stored: 3 }).success).toBe(false);
    const refusal = { code: PLUGIN_REJECTED, message: 'not stored', ...ack };
    expect(parseEnvelope(makeEnvelope('error', refusal, 5)).payload).toEqual(refusal);
    const rules = { engine_id: 'eng-1', version: 2, text: '{"format":1}', sig: 'A'.repeat(86) };
    expect(parseEnvelope(makeEnvelope('plugin_rules', rules, 5)).payload).toEqual(rules);
    expect(pluginRulesPayloadSchema.safeParse({ ...rules, sig: 'short' }).success).toBe(false);
    expect(pluginRulesPayloadSchema.safeParse({ ...rules, mode: 'refuse' }).success).toBe(false);
    // The switch: absent is off, and a config without it reads as it did.
    const engine = {
      engine_id: 'eng-1',
      base_url: 'https://engine.example.invalid:8443',
      fingerprint: Array.from({ length: 32 }, () => 'AB').join(':'),
      server_id: SERVER,
    };
    expect(engineConfigSchema.parse(engine)).not.toHaveProperty('engine_plugin');
    expect(engineConfigSchema.parse({ ...engine, engine_plugin: true }).engine_plugin).toBe(true);
    expect(configBodySchema.shape.engines).toBeDefined();
    // gateway-v0.1.47, the release the M32 gate publishes; in the label like every feature.
    expect(gatewayFeatureMinimum('engine_plugin')).toBe('0.1.47');
    expect(GATEWAY_FEATURES_NOT_RELEASED).not.toContain('engine_plugin');
    // The contract's schemas stay usable in a browser: no node module in this file.
    const source = fs.readFileSync(new URL('../src/engine-plugin.ts', import.meta.url), 'utf8');
    expect(source).not.toMatch(/from 'node:|Buffer\./);
  });
});

describe('the chain check on the exact text', () => {
  it('hashes as the contract says', () => {
    expect(pluginGenesisHash('chain-1')).toBe(sha('fivo.record.v1\nchain-1'));
    expect(pluginRecordHash(HASH, '{"n":1}')).toBe(sha(`${HASH}\n{"n":1}`));
    // The text as it is: the same JSON written another way is another hash.
    expect(pluginRecordHash(HASH, '{"n": 1}')).not.toBe(pluginRecordHash(HASH, '{"n":1}'));
    expect(pluginStartCursor('chain-1', 1)).toEqual({
      chain_id: 'chain-1',
      n: 0,
      hash: pluginGenesisHash('chain-1'),
    });
    expect(pluginStartCursor('chain-1', 41)).toEqual({ chain_id: 'chain-1', n: 40, hash: null });
  });

  it('takes a good chain whole and says each fault with numbers and where it goes on', () => {
    const good = chain([1, 2, 3, 4, 5].map((n) => line(n)));
    const start = pluginStartCursor('chain-1', 1);
    const whole = checkPluginRecords(start, good);
    expect(whole.steps).toHaveLength(1);
    expect(whole.cursor).toEqual({ chain_id: 'chain-1', n: 5, hash: good[4]?.hash });
    expect(
      pluginRecordsAnswerSchema.safeParse({
        chain_id: 'chain-1',
        records: good,
        last: 5,
        last_hash: good[4]?.hash,
      }).success,
    ).toBe(true);

    const codes = (records: { line: string; hash: string }[]) =>
      checkPluginRecords(start, records).steps.map((step) =>
        step.kind === 'fault'
          ? `${step.fault.code} n=${step.fault.n} expected=${step.fault.expected} resume_after=${step.fault.resume_after}`
          : `records ${step.records.map((r) => r.n).join(',')} after=${step.after} hash=${step.after_hash === null ? 'none' : 'kept'}`,
      );
    // A wrong hash: the line of record 3 was changed.
    const wrong = good.map((r, i) => (i === 2 ? { ...r, line: line(3, { user: 9 }) } : r));
    expect(codes(wrong)).toEqual([
      'records 1,2 after=0 hash=kept',
      'wrong_hash n=3 expected=3 resume_after=3',
      'records 4,5 after=3 hash=kept',
    ]);
    // A gap: record 3 is gone.
    expect(codes(good.filter((_r, i) => i !== 2))).toEqual([
      'records 1,2 after=0 hash=kept',
      'gap n=4 expected=3 resume_after=3',
      'records 4,5 after=3 hash=none',
    ]);
    // A repeated number.
    expect(codes([good[0], good[1], good[1], good[2]] as typeof good)).toEqual([
      'records 1,2 after=0 hash=kept',
      'repeat n=2 expected=3 resume_after=2',
      'records 3 after=2 hash=kept',
    ]);
    // Never quiet and never thrown, whatever comes.
    expect(() =>
      checkPluginRecords(start, [
        { line: '', hash: HASH },
        { line: '[]', hash: HASH },
      ]),
    ).not.toThrow();
  });

  it('compares the end of the chain with what was kept', () => {
    const kept = { chain_id: 'chain-1', n: 9, hash: HASH };
    const head = STATUS.record;
    expect(checkPluginHead(kept, head)).toEqual({ cursor: kept, fault: undefined });
    expect(checkPluginHead(undefined, head).fault).toBeUndefined();
    expect(checkPluginHead(kept, { ...head, last_hash: 'b'.repeat(64) }).fault).toMatchObject({
      code: 'rewritten',
      n: 9,
      expected: 9,
      resume_after: 9,
    });
    expect(checkPluginHead(kept, { ...head, last: 4 }).fault).toMatchObject({
      code: 'rewritten',
      n: 4,
      expected: 9,
      resume_after: 4,
    });
    const other = checkPluginHead(kept, { ...head, chain_id: 'chain-2', first: 1, last: 2 });
    expect(other.fault).toMatchObject({
      code: 'new_chain',
      chain_id: 'chain-1',
      new_chain_id: 'chain-2',
      n: 9,
      resume_after: 0,
    });
    expect(other.cursor.hash).toBe(pluginGenesisHash('chain-2'));
    // More records than were kept is no fault.
    expect(
      checkPluginHead(kept, { ...head, last: 12, last_hash: 'c'.repeat(64) }).fault,
    ).toBeUndefined();
  });

  it('splits records into frames by count and by the bytes of their lines', () => {
    const wide = (n: number) => line(n, { channel: CH }).padEnd(7000, ' ');
    const records = chain(Array.from({ length: 120 }, (_u, i) => wide(i + 1)));
    const step = checkPluginRecords(pluginStartCursor('chain-1', 1), records).steps[0];
    if (step?.kind !== 'records') throw new Error('no records');
    const frames = splitPluginRecords(step);
    expect(frames.length).toBeGreaterThan(2);
    expect(frames.flatMap((f) => f.records.map((r) => r.n))).toEqual(
      Array.from({ length: 120 }, (_u, i) => i + 1),
    );
    for (const [index, frame] of frames.entries()) {
      const bytes = frame.records.reduce((sum, r) => sum + ('line' in r ? r.line.length : 0), 0);
      expect(bytes).toBeLessThanOrEqual(PLUGIN_LIMITS.frameLineBytes);
      // Each frame says the record before its first one, so the hub can hash on.
      const before = frames[index - 1]?.records.at(-1);
      if (before !== undefined) {
        expect(frame).toMatchObject({ after: before.n, after_hash: before.hash });
      }
    }
  });
});

describe('R1d: the size cap, the pruned record and lost hops', () => {
  const CHAIN = 'made-up-chain-r1d';
  /** A made-up chain of events with one `pruned` record at number `prunedAt`. */
  const chain = (count: number, prunedAt: number, prunedLast: number, reason = 'cap') => {
    const records: { n: number; line: string; hash: string }[] = [];
    let previous = pluginGenesisHash(CHAIN);
    for (let n = 1; n <= count; n++) {
      const line =
        n === prunedAt
          ? JSON.stringify({
              n,
              t: 1_800_000_000_000 + n,
              k: 'pruned',
              last: prunedLast,
              hash: records[prunedLast - 1]?.hash,
              reason,
            })
          : `{"n":${n},"t":${1_800_000_000_000 + n},"k":"event","user":1,"action":"message_view","ok":true,"channel":null}`;
      previous = pluginRecordHash(previous, line);
      records.push({ n, line, hash: previous });
    }
    return records;
  };

  it('reads a status with lineage_lost and one without it', () => {
    expect(pluginStatusSchema.parse({ ...STATUS, lineage_lost: 3 }).lineage_lost).toBe(3);
    expect(pluginStatusSchema.parse(STATUS).lineage_lost).toBeUndefined();
    expect(pluginStatusSchema.safeParse({ ...STATUS, lineage_lost: -1 }).success).toBe(false);
    expect(pluginStatusSchema.safeParse({ ...STATUS, lineage_lost: 'many' }).success).toBe(false);
    // the state frame is strict and takes both
    const frame = { engine_id: 'e1', taken_at: 1, turn: 'turn-0001', turn_end: true };
    for (const status of [STATUS, { ...STATUS, lineage_lost: 0 }])
      expect(
        pluginPayloadSchema.safeParse({
          ...frame,
          part: 'state',
          plugin: 'present',
          code: null,
          status,
        }).success,
      ).toBe(true);
  });

  it('reads a pruned record strictly', () => {
    const line = `{"n":9,"t":1800000000009,"k":"pruned","last":7,"hash":"${HASH}","reason":"cap"}`;
    expect(parsePluginRecordLine(line).record).toEqual({
      n: 9,
      t: 1_800_000_000_009,
      k: 'pruned',
      last: 7,
      hash: HASH,
      reason: 'cap',
    });
    expect(parsePluginRecordLine(line.replace('"cap"', '"days"')).record?.k).toBe('pruned');
    for (const bad of [
      line.replace('"cap"', '"full"'),
      line.replace('"last":7', '"last":0'),
      line.replace(HASH, 'abc'),
      line.replace('}', ',"file":"x"}'),
      line.replace(',"reason":"cap"', ''),
    ])
      expect(parsePluginRecordLine(bad), bad).toEqual({ n: 9, record: undefined });
  });

  it('a cap prune before collection is a gap that the pruned record explains', () => {
    // The plugin held 1 to 12, pruned 1 to 7 and wrote record 10 about it. The collector stood at 3.
    const all = chain(12, 10, 7);
    const held = all.slice(7);
    const cursor = { chain_id: CHAIN, n: 3, hash: all[2]!.hash };
    const head = { chain_id: CHAIN, first: 8, last: 12, last_hash: all[11]!.hash };
    expect(checkPluginHead(cursor, head).fault).toBeUndefined();
    const checked = checkPluginRecords(cursor, held);
    expect(checked.steps).toEqual([
      {
        kind: 'fault',
        fault: {
          code: 'gap',
          chain_id: CHAIN,
          n: 8,
          expected: 4,
          new_chain_id: null,
          resume_after: 7,
        },
      },
      {
        kind: 'records',
        chain_id: CHAIN,
        after: 7,
        after_hash: null,
        records: held.map((r) => ({ n: r.n, hash: r.hash, line: r.line })),
      },
    ]);
    expect(checked.cursor).toEqual({ chain_id: CHAIN, n: 12, hash: all[11]!.hash });
    const gap = checked.steps[0] as { kind: 'fault'; fault: { n: number | null } };
    const pruned = parsePluginRecordLine(all[9]!.line).record as { last: number; hash: string };
    expect(pruned).toMatchObject({ k: 'pruned', last: 7, hash: all[6]!.hash, reason: 'cap' });
    expect(pluginGapIsPruning(gap.fault, pruned, held[0]!)).toBe(true);

    // A deleted file: the same hole and no record that explains it.
    expect(pluginGapIsPruning(gap.fault, { last: 6, hash: all[5]!.hash }, held[0]!)).toBe(false);
    expect(pluginGapIsPruning(gap.fault, { last: 7, hash: HASH }, held[0]!)).toBe(false);
    expect(pluginGapIsPruning({ n: null }, pruned, held[0]!)).toBe(false);
    // A day deleted from the middle (4 to 7 gone, 1 to 3 still there): a gap, and the pruned
    // record of an earlier pruning does not fit it.
    const middle = checkPluginRecords(pluginStartCursor(CHAIN, 1), [...all.slice(0, 3), ...held]);
    expect(middle.steps.filter((s) => s.kind === 'fault')).toHaveLength(1);
    expect(pluginGapIsPruning({ n: 8 }, { last: 3, hash: all[2]!.hash }, held[0]!)).toBe(false);
  });

  it('a cap prune after collection is no fault at all', () => {
    const all = chain(12, 10, 7);
    // the collector already has 1 to 9; what went (1 to 7) is below its cursor
    const cursor = { chain_id: CHAIN, n: 9, hash: all[8]!.hash };
    const head = { chain_id: CHAIN, first: 8, last: 12, last_hash: all[11]!.hash };
    expect(checkPluginHead(cursor, head).fault).toBeUndefined();
    const checked = checkPluginRecords(cursor, all.slice(9));
    expect(checked.steps).toHaveLength(1);
    expect(checked.steps[0]).toMatchObject({ kind: 'records', after: 9, after_hash: all[8]!.hash });
    // the pruned record names a hash the collector holds: record 7 as it was collected
    const pruned = parsePluginRecordLine(all[9]!.line).record as { last: number; hash: string };
    expect(pruned.hash).toBe(all[pruned.last - 1]!.hash);
    // a first collection of a chain whose start was pruned: no fault, taken on its own hash
    expect(checkPluginHead(undefined, head)).toEqual({
      cursor: { chain_id: CHAIN, n: 7, hash: null },
      fault: undefined,
    });
  });
});

describe('the signing context of a rule set', () => {
  it('signs the exact text under fivo.rules.v1 and nothing else verifies', () => {
    const { publicKey, privateKey } = generateSigningKeyPair();
    const text = '{ "format":1, "version":2 }';
    const sig = signRulesText(text, privateKey);
    expect(RULES_SIGNING_CONTEXT).toBe('fivo.rules.v1');
    expect(sig).toMatch(/^[A-Za-z0-9_-]{86}$/);
    expect(verifyRulesText(text, sig, publicKey)).toBe(true);
    // The same JSON written another way is another text.
    expect(verifyRulesText('{"format":1,"version":2}', sig, publicKey)).toBe(false);
    expect(verifyRulesText(text, sig, generateSigningKeyPair().publicKey)).toBe(false);
    expect(verifyRulesText(text, 'not a signature', publicKey)).toBe(false);
    // A signed config or command is not a rule set, and a rule set is neither.
    const body = { format: 1, version: 2 };
    for (const context of ['config', 'command'] as const) {
      expect(
        verifyRulesText(JSON.stringify(body), signBody(context, body, privateKey).sig, publicKey),
      ).toBe(false);
      expect(
        verifyBody(context, body, signRulesText(JSON.stringify(body), privateKey), publicKey),
      ).toBe(false);
    }
  });
});

describe('read.message_lineage in the protocol', () => {
  it('is a read of the gateway behind the tool fivo_message_lineage, tied to the feature', () => {
    expect(READ_COMMANDS).toContain('read.message_lineage');
    expect(PLUGIN_READS.map((entry) => entry.command)).toEqual(['read.message_lineage']);
    expect(ENGINE_READS.find((entry) => entry.command === 'read.message_lineage')).toMatchObject({
      tool: 'fivo_message_lineage',
      tier: 0,
      minGatewayFeature: 'engine_plugin',
    });
    expect(READ_COMMANDS.filter((command) => command === 'read.message_lineage')).toHaveLength(1);
    expect(readEntry('read.message_lineage')).toMatchObject({ tier: 0 });
    expect(readArgsGatewayFeature('read.message_lineage')).toBe('engine_plugin');
    expect(READ_REFUSAL_REASONS).toEqual(
      expect.arrayContaining(['plugin_absent', 'lineage_off', 'lineage_taken']),
    );
    const args = readArgsSchemas['read.message_lineage'];
    expect(args.parse({ channel_id: CH, message_id: 5, direction: 'next' })).toMatchObject({
      limit: PLUGIN_LIMITS.defaultHops,
    });
    for (const bad of [
      { channel_id: CH, message_id: 5 },
      { channel_id: CH, message_id: 5, direction: 'next', limit: 201 },
      { channel_id: CH, message_id: 5, direction: 'next', content: true },
    ]) {
      expect(args.safeParse(bad).success).toBe(false);
    }
  });

  it('answers ids and numbers only, and the agent data filter leaves them as they are', () => {
    const hop = {
      source_channel_id: CH,
      source_message_id: 5,
      target_channel_id: CH.replace('c00a', 'c00b'),
      target_message_id: 9,
      at: 1_800_000_000_000,
      kind: 'script',
    };
    const answer = {
      direction: 'next',
      hops: [hop, { ...hop, source_channel_id: null, source_message_id: null }],
      complete: true,
    };
    const schema = readResultSchemas['read.message_lineage'];
    expect(schema.safeParse(answer).success).toBe(true);
    expect(schema.safeParse({ ...answer, hops: [{ ...hop, channel_name: 'x' }] }).success).toBe(
      false,
    );
    expect(schema.safeParse({ ...answer, hops: [{ ...hop, kind: 'made up' }] }).success).toBe(
      false,
    );
    const safe = safeReadResult('read.message_lineage', answer);
    expect(safe.value).toEqual(answer);
    expect(safe.unlisted).toEqual([]);
    expect(readHoldsFreeText('read.message_lineage')).toBe(false);
  });
});

describe('the lines the plugin of s/m32-r1a-plugin writes (read from its source at ef3e7555)', () => {
  // No fixture folder was on that branch yet; these are the texts its FivoCore, RecordStore and
  // RulesKeeper build, with made-up values.
  const lines = [
    '{"n":1,"t":1800000000001,"k":"start","plugin":"1.0.0","engine":"4.5.2","guard":"watch","lineage":"on"}',
    `{"n":2,"t":1800000000002,"k":"save","user":2,"system":false,"channel":"${CH}","revision":7,"new":false,"hits":[]}`,
    `{"n":3,"t":1800000000003,"k":"save","user":null,"system":true,"channel":"${CH}","revision":8,"new":true,"hits":[{"code":"broken_route","connector":1}]}`,
    `{"n":4,"t":1800000000004,"k":"deploy","user":2,"system":false,"channel":"${CH}"}`,
    '{"n":5,"t":1800000000005,"k":"event","user":2,"action":"settings_change","ok":true,"channel":null}',
    '{"n":6,"t":1800000000006,"k":"rules","version":null,"accepted":false,"reason":"stored_bad_signature"}',
    '{"n":7,"t":1800000000007,"k":"rules","version":3,"accepted":true,"reason":null}',
    '{"n":8,"t":1800000000008,"k":"guard_error","hook":"save_check","error":"java.lang.IllegalStateException"}',
    '{"n":9,"t":1800000000009,"k":"lost","count":4}',
    '{"n":10,"t":1800000000010,"k":"switch","on":false}',
  ];

  it('reads every kind as known, and its answers to a rule set as fixed codes', () => {
    for (const [index, text] of lines.entries()) {
      expect(parsePluginRecordLine(text).record?.n, text).toBe(index + 1);
    }
    const checked = checkPluginRecords(pluginStartCursor('chain-1', 1), chain(lines));
    expect(checked.steps).toHaveLength(1);
    expect(checked.steps[0]).toMatchObject({ kind: 'records' });
    for (const reason of [
      'bad_request',
      'bad_signature',
      'wrong_server',
      'bad_mode',
      'bad_format',
      'too_large',
      'old_version',
      'no_key',
    ]) {
      expect(pluginRulesReasonOf(reason)).toBe(reason);
    }
  });
});
