import { createDecipheriv } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { STAND_IN_PATTERN, buildMessageView } from '@fivo/protocol';
import type { MessageView, RandomInt } from '@fivo/protocol';
import { supportBundle } from '../src/cli';
import type { Logger } from '../src/log';
import { StateDir } from '../src/state';
import { STAND_IN_FILES, StandInTable } from '../src/stand-in-table';

// M30 L4a (openspec/changes/m30-safe-view): the stand-in table of the gateway. Every number
// is made up. Each "is not there" check has a positive control beside it.

const folders: string[] = [];
afterEach(() => {
  for (const dir of folders.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});
function setup(): { state: StateDir; log: Logger; lines: string[] } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fivo-stand-ins-'));
  folders.push(dir);
  const lines: string[] = [];
  const write = (event: string, fields?: object): void =>
    void lines.push(JSON.stringify({ event, ...fields }));
  return { state: new StateDir(dir), log: { info: write, warn: write, error: write }, lines };
}
const DAY = 86_400_000;
const REAL = 'MRN8840127';
/** The table as only the holder of the key can read it. */
function opened(state: StateDir): string {
  const key = Buffer.from(state.read(STAND_IN_FILES.key) ?? '', 'base64');
  const file = Buffer.from(state.read(STAND_IN_FILES.table) ?? '', 'base64');
  const decipher = createDecipheriv('aes-256-gcm', key, file.subarray(4, 16));
  decipher.setAAD(file.subarray(0, 4));
  decipher.setAuthTag(file.subarray(16, 32));
  return Buffer.concat([decipher.update(file.subarray(32)), decipher.final()]).toString('utf8');
}
/** A random source that plays a script, then counts up: for the collision check. */
const scripted = (script: number[]): RandomInt => {
  let i = 0;
  return (below) => (script[i] ?? i) % (i++, below);
};

describe('the stand-in table', () => {
  it('gives the same real value of a kind the same random stand-in, on every restart', () => {
    const { state, log } = setup();
    const table = new StandInTable(state, log);
    const first = table.standIn('patient', REAL);
    expect(first).toMatch(STAND_IN_PATTERN);
    expect(first.startsWith('PAT-')).toBe(true);
    expect(table.standIn('patient', REAL)).toBe(first);
    expect(table.standIn('visit', REAL)).not.toBe(first);
    expect(table.standIn('patient', 'MRN8840128')).not.toBe(first);
    expect(first.toLowerCase()).not.toContain('8840127');
    table.save();
    const again = new StandInTable(state, log);
    expect(again.standIn('patient', REAL)).toBe(first);
    expect(again.resolve(first)).toEqual({ kind: 'patient', real: REAL });
    // Unknown and "not a stand-in" are the same answer.
    expect(again.resolve('PAT-00000000')).toBeUndefined();
    expect(again.resolve(REAL)).toBeUndefined();
  });

  it('is never calculated from the real value: the random source alone decides', () => {
    const made = [REAL, 'X', 'a much longer made-up number 000111222'].map((real) => {
      const { state, log } = setup();
      return new StandInTable(state, log, { random: scripted([3, 1, 4, 1, 5, 9, 2, 6]) }).standIn(
        'order',
        real,
      );
    });
    expect(new Set(made).size).toBe(1);
    expect(made[0]).toBe('ORD-31415926');
  });

  it('checks a new stand-in against the ones in use, and fails without showing a value', () => {
    const { state, log } = setup();
    const zeros = Array.from({ length: 16 }, () => 0);
    const table = new StandInTable(state, log, {
      random: scripted([...zeros, 1, 1, 1, 1, 1, 1, 1, 1]),
    });
    expect(table.standIn('claim', 'CLM20261177')).toBe('CLM-00000000');
    expect(table.standIn('claim', 'CLM20261178')).toBe('CLM-11111111');
    // A random source that never gives a free one: an error, and the view hides everything.
    const stuck = new StandInTable(setup().state, log, { random: () => 0 });
    stuck.standIn('patient', 'A');
    expect(() => stuck.standIn('patient', 'B')).toThrow('no free stand-in');
    const view = buildMessageView(
      'MSH|^~\\&|A|B|C|D|20261103||ADT^A01|1|P|2.5\rEVN|A01\rPID|1||A~B||ZIMBLETON^QUORVATH',
      { now: Date.now, random: () => 0, standIns: stuck },
    );
    expect(view).toEqual({ readable: false, format: 'hl7v2', reason: 'failed' });
  });

  it('is encrypted on disk, with the file mode of the other secret files, and padded', () => {
    const { state, log } = setup();
    const table = new StandInTable(state, log);
    const standIn = table.standIn('patient', REAL);
    table.save();
    const onDisk = fs.readFileSync(state.path(STAND_IN_FILES.table));
    const forms = [REAL, Buffer.from(REAL).toString('base64'), standIn, 'patient'];
    for (const form of forms) expect(onDisk.includes(form)).toBe(false);
    expect(onDisk.includes(Buffer.from(REAL))).toBe(false);
    expect(Buffer.from(onDisk.toString('utf8'), 'base64').includes(Buffer.from(REAL))).toBe(false);
    // Positive control: with the key the table holds the value and its stand-in.
    expect(opened(state)).toContain(REAL);
    expect(opened(state)).toContain(standIn);
    const sizeOfOne = onDisk.length;
    for (let i = 0; i < 300; i++) table.standIn('accession', `ACC-77129${i}`);
    table.save();
    // 301 entries and one entry are the same size on disk: one block of 64 KiB.
    expect(fs.statSync(state.path(STAND_IN_FILES.table)).size).toBe(sizeOfOne);
    const modes = [STAND_IN_FILES.key, STAND_IN_FILES.table].map(
      (name) => fs.statSync(state.path(name)).mode & 0o777,
    );
    // Windows has no file modes: there the state folder itself is restricted (StateDir.harden).
    if (process.platform !== 'win32') expect(modes).toEqual([0o600, 0o600]);
    // eslint-disable-next-line no-console
    console.log(
      `\n--- the link table on disk ---\n${STAND_IN_FILES.table}: ${sizeOfOne} bytes, mode ${modes[1]?.toString(8)} (${process.platform}), starts: ${onDisk.subarray(0, 72).toString('utf8')}...\n${STAND_IN_FILES.key}: mode ${modes[0]?.toString(8)}, 32 random bytes (not printed)`,
    );
  });

  it('a lost or damaged table or key means new stand-ins, never a failure', () => {
    const damage: ((state: StateDir) => void)[] = [
      (state) => fs.rmSync(state.path(STAND_IN_FILES.table)),
      (state) => fs.rmSync(state.path(STAND_IN_FILES.key)),
      (state) => fs.writeFileSync(state.path(STAND_IN_FILES.table), `not a table ${REAL}`),
      (state) => {
        const file = Buffer.from(state.read(STAND_IN_FILES.table) ?? '', 'base64');
        file[40] = (file[40] ?? 0) ^ 1;
        fs.writeFileSync(state.path(STAND_IN_FILES.table), file.toString('base64'));
      },
      (state) => fs.writeFileSync(state.path(STAND_IN_FILES.key), 'short'),
    ];
    for (const [i, hurt] of damage.entries()) {
      const { state, log, lines } = setup();
      const before = new StandInTable(state, log);
      const first = before.standIn('patient', REAL);
      before.save();
      hurt(state);
      const after = new StandInTable(state, log);
      expect(after.size, `damage ${i}`).toBe(0);
      const second = after.standIn('patient', REAL);
      expect(second, `damage ${i}`).toMatch(STAND_IN_PATTERN);
      expect(second, `damage ${i}`).not.toBe(first);
      after.save();
      expect(new StandInTable(state, log).standIn('patient', REAL)).toBe(second);
      expect(lines.join('\n')).not.toContain(REAL);
    }
  });

  it('drops an entry that was not used for 90 days and stays under its size limit', () => {
    const { state, log } = setup();
    let now = 20_000 * DAY;
    const table = new StandInTable(state, log, { now: () => now, maxEntries: 50 });
    const old = table.standIn('patient', REAL);
    const kept = table.standIn('visit', 'V55019283');
    now += 60 * DAY;
    expect(table.standIn('visit', 'V55019283')).toBe(kept);
    now += 31 * DAY;
    table.save();
    expect(opened(state)).not.toContain(REAL);
    expect(opened(state)).toContain('V55019283');
    const later = new StandInTable(state, log, { now: () => now, maxEntries: 50 });
    expect(later.resolve(old)).toBeUndefined();
    expect(later.standIn('visit', 'V55019283')).toBe(kept);
    expect(later.standIn('patient', REAL)).not.toBe(old);
    for (let i = 0; i < 400; i++) later.standIn('order', `ORD44902${i}`);
    expect(later.size).toBeLessThanOrEqual(50);
    expect(later.size).toBeGreaterThan(40);
  });

  it('is in no log line and in no support bundle', () => {
    const { state, log, lines } = setup();
    const table = new StandInTable(state, log);
    const standIn = table.standIn('patient', REAL);
    table.save();
    fs.writeFileSync(state.path(STAND_IN_FILES.table), 'damaged');
    new StandInTable(state, log).save();
    const bundle = JSON.stringify(supportBundle(state, null));
    for (const text of [bundle, lines.join('\n')]) {
      expect(text).not.toContain(REAL);
      expect(text).not.toContain(standIn);
    }
    // Positive control: the damage was logged, by its event name alone.
    expect(lines).toEqual(['{"event":"stand_ins.table_not_read"}']);
    expect(bundle).toContain('created_at');
  });

  it('a made-up order is traced by its stand-in across two channels', () => {
    const { state, log } = setup();
    const table = new StandInTable(state, log);
    const deps = {
      now: Date.now,
      random: (below: number) => Math.floor(Math.random() * below),
      standIns: table,
    };
    const head = (type: string): string => `MSH|^~\\&|A|B|C|D|20261103||${type}|1|P|2.5\r`;
    // Two made-up channels: one takes the order, the other the result of the same order.
    const order = `${head('ORM^O01')}PID|1||${REAL}||ZIMBLETON^QUORVATH\rORC|NW|ORD4490217`;
    const result = `${head('ORU^R01')}PID|1||${REAL}||ZIMBLETON^QUORVATH\rOBR|1|ORD4490217|ACC-7712904|2345-7^Glucose^LN`;
    const other = `${head('ORU^R01')}PID|1||MRN0000001||TREVANWICK^ODALYS\rOBR|1|ORD0000001|ACC-0000001|2345-7^Glucose^LN`;
    const standInOf = (view: MessageView, segment: string): string => {
      if (!view.readable || view.format !== 'hl7v2') throw new Error('not read');
      const value = view.segments
        .find((s) => s.name === segment)
        ?.fields.find((f) => f.field === 2)?.value;
      if (value?.shown !== 'stand_in') throw new Error('no stand-in');
      return value.value;
    };
    const seen = standInOf(buildMessageView(order, deps), 'ORC');
    table.save();
    expect(seen).toMatch(/^ORD-/);
    expect(standInOf(buildMessageView(result, deps), 'OBR')).toBe(seen);
    expect(standInOf(buildMessageView(other, deps), 'OBR')).not.toBe(seen);
    // The search runs on the gateway with the real number; the agent never has it.
    const real = table.resolve(seen)?.real ?? '';
    const channels = { orders: [order], results: [result, other] };
    const hits = Object.entries(channels).flatMap(([channel, messages]) =>
      messages.flatMap((text, id) => (text.includes(`|${real}`) ? [`${channel}/${id}`] : [])),
    );
    expect(hits).toEqual(['orders/0', 'results/0']);
    expect(
      JSON.stringify([buildMessageView(order, deps), buildMessageView(result, deps)]),
    ).not.toContain('4490217');
  });
});
