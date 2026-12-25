import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import v8 from 'node:v8';
import vm from 'node:vm';
import { afterEach, describe, expect, it } from 'vitest';
import {
  GATEWAY_FEATURES_NOT_RELEASED,
  gatewayFeatureMinimum,
  STAND_IN_PATTERN,
  readEntry,
  readResultSchemas,
  safeReadResult,
} from '@fivo/protocol';
import type { EngineConfig, ReadCommand } from '@fivo/protocol';
import type { Logger } from '../src/log';
import { ReadRunner } from '../src/reads';
import { ViewGrant } from '../src/safe-view-reads';
import { StateDir } from '../src/state';
import { STAND_IN_FILES, StandInTable } from '../src/stand-in-table';
import {
  CH_A,
  CH_B,
  FakeContentEngine,
  NEEDLES,
  PERSON,
  csv,
  fhir,
  found,
  hl7,
  json,
  xml,
} from './helpers/safe-view-engine';
import type { StoredMessage } from './helpers/safe-view-engine';

// M30 L4a part 2 (openspec/changes/m30-safe-view): read.message_view and read.message_trace on
// the gateway, through its own read runner, the real allow-list and the real stand-in table.
// Every patient, number and address is made up. Each "is not there" has a control beside it.

const folders: string[] = [];
afterEach(() => {
  for (const dir of folders.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

const engine = (sensitive: string[] = [], level = 'operate') =>
  ({
    engine_id: 'engine-1',
    kind: 'mirth',
    base_url: 'https://engine.example.test:8443',
    fingerprint: Array.from({ length: 32 }, () => 'AB').join(':'),
    server_id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
    poll_interval_s: 60,
    controls_enabled: false,
    agent_control_level: level,
    sensitive_reads: sensitive,
    credentials: null,
  }) as EngineConfig;

const one = (content: string, dataType: string): StoredMessage => [{ raw: { content, dataType } }];
const FORMATS: [number, string, string, string][] = [
  [1, 'hl7v2', hl7(), 'HL7V2'],
  [2, 'json', json(), 'JSON'],
  [3, 'fhir', fhir(), 'FHIR'],
  [4, 'xml', xml(), 'XML'],
  [5, 'csv', csv(), 'DELIMITED'],
];

function setup(options: { now?: () => number; grant?: boolean; table?: boolean } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-safe-view-'));
  folders.push(dir);
  const lines: string[] = [];
  const write = (event: string, fields?: object): void =>
    void lines.push(JSON.stringify({ event, ...fields }));
  const log: Logger = { info: write, warn: write, error: write };
  const state = new StateDir(dir);
  const now = options.now ?? (() => 1765400000000);
  const table = new StandInTable(state, log, { now });
  const fake = new FakeContentEngine();
  for (const [id, , text, type] of FORMATS) fake.put(CH_A, id, one(text, type));
  const grant = new ViewGrant();
  if (options.grant !== false) {
    fake.granted = () => (grant.active('engine-1') ? ['message_content'] : []);
  }
  const seen: WeakRef<object>[] = [];
  const kept: object[] = [];
  const runner = new ReadRunner({
    session: () => fake.session(),
    log,
    now,
    ...(options.table === false ? {} : { standIns: table }),
    viewGrant: grant,
    contentSeen: (content) => void seen.push(new WeakRef(content)),
  });
  const read = (command: ReadCommand, args: Record<string, unknown>, by: string | null = 'agent') =>
    runner.run('engine-1', command, args, by ?? undefined);
  return { dir, state, lines, table, fake, grant, runner, read, seen, kept };
}

/** Every stand-in of an answer. */
const standIns = (value: unknown): string[] =>
  JSON.stringify(value).match(/\b[A-Z]{3}-[0-9A-Z]{8}\b/g) ?? [];

describe('read.message_view and read.message_trace: registration and checks', () => {
  it('both are tier 2, not sensitive, and need the safe_view feature, released as gateway-v0.1.45', () => {
    for (const command of ['read.message_view', 'read.message_trace'] as const) {
      const entry = readEntry(command);
      expect(entry).toMatchObject({ tier: 2, minGatewayFeature: 'safe_view' });
      expect(entry.sensitive).toBeUndefined();
    }
    expect(GATEWAY_FEATURES_NOT_RELEASED).not.toContain('safe_view');
    expect(gatewayFeatureMinimum('safe_view')).toBe('0.1.45');
  });

  it('refused with agent control off, without a table, and for a real number in place of a stand-in', () => {
    const { runner } = setup();
    const view = { channel_id: CH_A, message_id: 1 };
    // The control: the same read is let through above off, with no content switch.
    expect(runner.check(engine([], 'operate'), 'read.message_view', view, 'agent')).toBeUndefined();
    expect(runner.check(engine([], 'off'), 'read.message_view', view, 'agent')).toBe(
      'agent_control_off',
    );
    expect(setup({ table: false }).runner.check(engine(), 'read.message_view', view, 'agent')).toBe(
      'read_not_enabled',
    );
    const trace = (stand_in: string) =>
      runner.check(engine(), 'read.message_trace', { channel_id: CH_A, stand_in }, 'agent');
    expect(trace('ORD-7K2M9QXA')).toBeUndefined();
    for (const real of [PERSON.order, PERSON.mrn, PERSON.ssn, 'ORD-7K2M9QX', 'ord-7k2m9qxa']) {
      expect(trace(real), 'a real number').toBe('bad_args');
    }
    // The content read itself stays closed for an agent, whatever the switch says.
    expect(runner.check(engine(['message_content']), 'read.message_content', view, 'agent')).toBe(
      'read_not_enabled',
    );
  });
});

describe('read.message_view: no detail leaves the gateway', () => {
  it('every format, content switch off: no made-up detail in the answer or a log line; all of them in what the engine gave', async () => {
    const { read, lines, fake, grant } = setup();
    const answers: string[] = [];
    for (const [id, format] of FORMATS) {
      const outcome = await read('read.message_view', { channel_id: CH_A, message_id: id });
      expect(outcome.status, `${format} ${String(outcome.reason)}`).toBe('ok');
      // The api's two checks, on what leaves: the strict schema, then the L1 filter.
      const checked = readResultSchemas['read.message_view'].safeParse(outcome.data);
      expect(checked.success, format).toBe(true);
      const again = safeReadResult('read.message_view', outcome.data as Record<string, unknown>);
      expect(again.unlisted, format).toEqual([]);
      expect(again.value, format).toEqual(outcome.data);
      const text = JSON.stringify(outcome);
      answers.push(text);
      const view = (
        outcome.data as {
          connectors: { view: { stages: { view: { readable: boolean; format: string } }[] } }[];
        }
      ).connectors[0]?.view.stages[0]?.view;
      expect(view, format).toMatchObject({ readable: true, format });
      expect(found(text), format).toEqual([]);
    }
    expect(found(lines.join('\n'))).toEqual([]);
    // The control: the engine did hand every detail to the gateway in these same reads.
    expect(found(fake.bodies.join('\n')).sort()).toEqual([...NEEDLES].sort());
    expect(fake.calls.filter((call) => call.id === 'read-message-content')).toHaveLength(5);
    // The answers hold stand-ins and made-up values, so they are not empty shells.
    expect(standIns(answers.join('')).length).toBeGreaterThan(10);
    expect(answers.join('')).toContain('made_up');
    // The log names the read and its ids, nothing else.
    expect(lines.filter((line) => line.includes('read.message_view'))).toHaveLength(5);
    expect(lines.join('')).not.toMatch(/[A-Z]{3}-[0-9A-Z]{8}/);
    expect(grant.active('engine-1')).toBe(false);
  });

  it('the control with the view out of the path: the content read of a named person holds the details', async () => {
    const { read, fake } = setup();
    fake.sensitive = ['message_content'];
    const outcome = await read('read.message_content', { channel_id: CH_A, message_id: 1 }, null);
    expect(outcome.status).toBe('ok');
    expect(found(JSON.stringify(outcome)).length).toBeGreaterThan(25);
  });

  it('the engine’s content calls are open only while a view is built: closed before, after, and without the grant', async () => {
    const { read, grant } = setup();
    const args = { channel_id: CH_A, message_id: 1 };
    // Before and after: the same call for a content read is refused by the allow-list.
    expect((await read('read.message_content', args, null)).status).toBe('failed');
    expect((await read('read.message_view', args)).status).toBe('ok');
    expect(grant.active('engine-1')).toBe(false);
    expect((await read('read.message_content', args, null)).status).toBe('failed');
    // A view that fails closes it too.
    expect((await read('read.message_view', { channel_id: CH_A, message_id: 404 })).status).toBe(
      'failed',
    );
    expect(grant.active('engine-1')).toBe(false);
    // Without the grant nothing is shown at all: the read fails, it does not fall back.
    const closed = setup({ grant: false });
    const outcome = await closed.read('read.message_view', args);
    expect(outcome.status).toBe('failed');
    expect(found(JSON.stringify(outcome))).toEqual([]);
  });

  it('an encrypted stage, an unknown format and a wanted stage: hidden whole, or left out', async () => {
    const { read, fake } = setup();
    fake.put(CH_A, 9, [
      {
        raw: { content: hl7(), dataType: 'HL7V2' },
        encoded: { content: `{enc}${PERSON.family}`, dataType: 'HL7V2', encrypted: true },
        sent: { content: `${PERSON.family} ${PERSON.given} ${PERSON.phone}`, dataType: 'RAW' },
      },
    ]);
    const all = await read('read.message_view', { channel_id: CH_A, message_id: 9 });
    const stages = (
      all.data as {
        connectors: { view: { stages: { stage: string; view: { readable: boolean } }[] } }[];
      }
    ).connectors[0]?.view.stages;
    expect(stages?.map((stage) => [stage.stage, stage.view.readable])).toEqual([
      ['raw', true],
      ['encoded', false],
      ['sent', false],
    ]);
    expect(found(JSON.stringify(all))).toEqual([]);
    const some = await read('read.message_view', {
      channel_id: CH_A,
      message_id: 9,
      stages: ['sent'],
    });
    expect(JSON.stringify(some.data)).not.toContain('"raw"');
  });

  it('two messages that differ only in hidden values give answers that differ in stand-ins and made-up values only', async () => {
    const { read, fake } = setup();
    const other = {
      ...PERSON,
      family: 'Abernethwy',
      given: 'Jo',
      street: '9 Elm Row',
      phone: '(555) 019-0002',
      mrn: 'MRN1',
      ssn: '601-22-9034',
      result: '142',
      birth: '20010101',
    };
    fake.put(CH_B, 1, one(hl7(PERSON), 'HL7V2'));
    fake.put(CH_B, 2, one(hl7(other), 'HL7V2'));
    const shape = async (id: number): Promise<string> => {
      const outcome = await read('read.message_view', { channel_id: CH_B, message_id: id });
      return JSON.stringify(outcome.data, (key, value: unknown) =>
        key === 'message_id'
          ? 0
          : typeof value === 'object' && value !== null && 'shown' in value
            ? (value as { shown: string }).shown === 'stand_in' ||
              (value as { shown: string }).shown === 'made_up'
              ? { ...(value as object), value: '*' }
              : value
            : value,
      );
    };
    const [first, second] = [await shape(1), await shape(2)];
    expect(second).toEqual(first);
    // The control: without the masking of stand-ins the two answers do differ.
    const raw = async (id: number) =>
      JSON.stringify((await read('read.message_view', { channel_id: CH_B, message_id: id })).data);
    expect(await raw(2)).not.toEqual((await raw(1)).replace('"message_id":1', '"message_id":2'));
  });

  it('a planted mapping fault is found from the answer alone', async () => {
    const { read, fake } = setup();
    const good = hl7();
    // The channel's transformer swaps the family and given name and drops the birth date.
    const bad = good
      .replace(`${PERSON.family}^${PERSON.given}^^^^^L`, `${PERSON.given}^${PERSON.family}^^^^^L`)
      .replace(`|${PERSON.birth}|F||2106-3`, '||F||2106-3');
    fake.put(CH_A, 20, [
      { raw: { content: good, dataType: 'HL7V2' }, encoded: { content: bad, dataType: 'HL7V2' } },
    ]);
    fake.put(CH_A, 21, [
      { raw: { content: good, dataType: 'HL7V2' }, encoded: { content: good, dataType: 'HL7V2' } },
    ]);
    const between = async (id: number) =>
      (
        (await read('read.message_view', { channel_id: CH_A, message_id: id })).data as {
          connectors: {
            view: { between: { code: string; place: { segment: string; field: number } }[] };
          }[];
        }
      ).connectors[0]?.view.between.map((b) => `${b.code} ${b.place.segment}-${b.place.field}`);
    const faults = await between(20);
    expect(faults).toContain('value_moved PID-5');
    expect(faults).toContain('value_lost PID-7');
    // The control: the same message mapped correctly has no fault between its stages.
    expect(await between(21)).toEqual([]);
  });
});

describe('read.message_trace', () => {
  it('a made-up order is traced by its stand-in across two channels; the real number is in no answer or log', async () => {
    const { read, fake, lines } = setup();
    const next = { ...PERSON, order: 'ORD5550001', accession: 'AC10000001' };
    fake.put(CH_B, 7, one(hl7(), 'HL7V2'));
    fake.put(CH_B, 8, one(hl7(next), 'HL7V2'));
    fake.put(CH_A, 30, one(hl7(next), 'HL7V2'));
    const view = await read('read.message_view', { channel_id: CH_A, message_id: 1 });
    const fields = (
      view.data as {
        connectors: {
          view: {
            stages: {
              view: {
                segments: {
                  name: string;
                  fields: { field: number; value: { value?: string } }[];
                }[];
              };
            }[];
          };
        }[];
      }
    ).connectors[0]?.view.stages[0]?.view.segments.find(
      (segment) => segment.name === 'OBR',
    )?.fields;
    const order = fields?.find((field) => field.field === 2)?.value.value ?? '';
    expect(order).toMatch(/^ORD-/);
    const trace = async (channel: string, stand_in: string, more: object = {}) =>
      read('read.message_trace', { channel_id: channel, stand_in, limit: 20, ...more });
    const a = await trace(CH_A, order);
    const b = await trace(CH_B, order);
    // CH_A holds the order in messages 1, 2, 4 and 5 (the FHIR patient has no order); CH_B in 7.
    expect(a.data).toEqual({ channel_id: CH_A, message_ids: [5, 4, 2, 1], more: false });
    expect(b.data).toEqual({ channel_id: CH_B, message_ids: [7], more: false });
    // Resolved on the gateway only: the engine was asked for the real number (the control),
    // and neither it nor the stand-in is in a log line.
    const searches = fake.calls.filter((call) => call.id === 'read-message-search');
    expect(searches.map((call) => call.query.textSearch)).toEqual([PERSON.order, PERSON.order]);
    expect(found(JSON.stringify([a, b]) + lines.join('\n'))).toEqual([]);
    expect(lines.join('\n')).not.toContain(order);
    // Bounded in time: the range sent is never longer than 31 days, 7 without one.
    const day = 86_400_000;
    const span = (call: { query: Readonly<Record<string, string>> }) =>
      (Date.parse(String(call.query.endDate)) - Date.parse(String(call.query.startDate))) / day;
    expect(span(searches[0] as never)).toBeCloseTo(7, 3);
    await trace(CH_A, order, {
      received_from: '2020-01-01T00:00:00Z',
      received_to: '2026-12-01T00:00:00Z',
    });
    const last = fake.calls.filter((call) => call.id === 'read-message-search').at(-1);
    expect(span(last as never)).toBeCloseTo(31, 3);

    // A stand-in nobody was given, and one without a hit: the same answer but for nothing.
    const unknown = await trace(CH_B, 'ORD-22222222');
    const accession = fields?.find((field) => field.field === 3)?.value.value ?? '';
    fake.channels.get(CH_B)?.delete(7);
    const noHit = await trace(CH_B, accession);
    expect(accession).toMatch(STAND_IN_PATTERN);
    expect(noHit).toEqual(unknown);
    expect(unknown.data).toEqual({ channel_id: CH_B, message_ids: [], more: false });
  });
});

describe('what the chat could not see', () => {
  it('the table is not written for every view: at most once a minute, and a stop writes the rest', async () => {
    let clock = 1765400000000;
    const { read, fake, state, table } = setup({ now: () => clock });
    const file = path.join(state.dir, STAND_IN_FILES.table);
    let writes = 0;
    const before = state.write.bind(state);
    state.write = (name: string, text: string, mode?: number) => {
      if (name === STAND_IN_FILES.table) writes++;
      before(name, text, mode);
    };
    for (let n = 0; n < 120; n++) {
      fake.put(
        CH_B,
        100 + n,
        one(hl7({ ...PERSON, mrn: `MRN77${n}00`, order: `ORD88${n}00` }), 'HL7V2'),
      );
      const outcome = await read('read.message_view', { channel_id: CH_B, message_id: 100 + n });
      expect(outcome.status).toBe('ok');
      clock += 400; // 120 views in 48 seconds
    }
    // The control: every view made new stand-ins, so every view changed the table.
    expect(table.size).toBeGreaterThan(240);
    expect(writes).toBe(1);
    expect(fs.existsSync(file)).toBe(true);
    // What a crash now would lose is younger than a minute: after the minute it is on disk.
    clock += 60_000;
    await read('read.message_view', { channel_id: CH_B, message_id: 100 });
    table.saveSoon();
    expect(writes).toBe(2);
    const size = table.size;
    // A stop writes what is pending, and a new start has all of it.
    fake.put(CH_B, 999, one(hl7({ ...PERSON, mrn: 'MRN9990001' }), 'HL7V2'));
    await read('read.message_view', { channel_id: CH_B, message_id: 999 });
    expect(writes).toBe(2);
    table.close();
    expect(writes).toBe(3);
    const reopened = new StandInTable(
      state,
      { info() {}, warn() {}, error() {} },
      { now: () => clock },
    );
    expect(reopened.size).toBe(table.size);
    expect(reopened.size).toBeGreaterThan(size);
  });

  it('a write cut off halfway leaves the old table whole; a damaged file means new stand-ins, never an error', () => {
    const { state, table, dir } = setup();
    const quiet: Logger = { info() {}, warn() {}, error() {} };
    const first = table.standIn('order', PERSON.order);
    table.save();
    const file = path.join(dir, STAND_IN_FILES.table);
    const whole = fs.readFileSync(file);
    // A second write that dies before its rename: half of a new table in the temporary file.
    table.standIn('order', 'ORD0000002');
    const real = fs.renameSync;
    let cut = 0;
    fs.renameSync = ((from: fs.PathLike, to: fs.PathLike) => {
      if (String(to) === file) {
        cut++;
        fs.truncateSync(from, Math.floor(fs.statSync(from).size / 2));
        throw new Error('made-up power cut');
      }
      real(from, to);
    }) as typeof fs.renameSync;
    try {
      table.save();
    } finally {
      fs.renameSync = real;
    }
    // The control: the write was tried and cut.
    expect(cut).toBe(1);
    expect(fs.readFileSync(file).equals(whole)).toBe(true);
    const afterCut = new StandInTable(state, quiet, { now: () => 1765400000000 });
    expect(afterCut.standIn('order', PERSON.order)).toBe(first);
    expect(afterCut.size).toBe(1);
    // A file that is half old and half new cannot be read as a table: it fails its tag whole.
    const half = Buffer.concat([
      whole.subarray(0, whole.length / 2),
      Buffer.from(whole)
        .reverse()
        .subarray(0, whole.length / 2),
    ]);
    fs.writeFileSync(file, half);
    const damaged = new StandInTable(state, quiet, { now: () => 1765400000000 });
    expect(damaged.size).toBe(0);
    const fresh = damaged.standIn('order', PERSON.order);
    expect(fresh).toMatch(STAND_IN_PATTERN);
    expect(fresh).not.toBe(first);
  });

  it('the content is dropped when the answer is built: nothing holds the record after the read', async () => {
    v8.setFlagsFromString('--expose-gc');
    const gc = vm.runInNewContext('gc') as () => void;
    const { read, seen, kept, runner } = setup();
    // The control: a record that something still holds survives the same collection.
    const held = setup();
    (held.runner as unknown as { hold: object[] }).hold = held.kept;
    const heldRunner = new ReadRunner({
      session: () => held.fake.session(),
      log: { info() {}, warn() {}, error() {} },
      standIns: held.table,
      contentSeen: (content) => {
        held.kept.push(content);
        held.seen.push(new WeakRef(content));
      },
    });
    held.fake.sensitive = ['message_content'];
    const args = { channel_id: CH_A, message_id: 1 };
    const outcome = await read('read.message_view', args);
    await heldRunner.run('engine-1', 'read.message_view', args, 'agent');
    expect(outcome.status).toBe('ok');
    expect(seen).toHaveLength(1);
    expect(held.seen).toHaveLength(1);
    for (let n = 0; n < 10 && seen[0]?.deref() !== undefined; n++) {
      await new Promise((resolve) => setTimeout(resolve, 20));
      gc();
    }
    expect(seen[0]?.deref(), 'the content record of the read').toBeUndefined();
    expect(held.seen[0]?.deref(), 'the control').toBeDefined();
    // The answer is still here and whole: it holds no reference into the content.
    expect(JSON.stringify(outcome.data).length).toBeGreaterThan(500);
    expect(kept).toHaveLength(0);
    expect(runner).toBeDefined();
  });
});
