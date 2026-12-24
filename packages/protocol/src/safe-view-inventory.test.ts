import { describe, expect, it } from 'vitest';
import { CONTENT_READS, ENGINE_READS, READ_COMMANDS, readResultSchemas } from './engine-reads';
import { GATEWAY_FEATURES_NOT_RELEASED, gatewayFeatureMinimum } from './gateway-labels';
import { AGENT_DATA_FILTER_FEATURE, SAFE_KINDS } from './safe-view';
import { stringLeaves } from './safe-view-answer';
import {
  SAFE_VIEW_INVENTORY,
  readHoldsFreeText,
  readJsonSchema,
  safeReadResult,
} from './safe-view-inventory';
import { leaksIn, plantedSample } from './safe-view-plants';

// M30 L1: the inventory and the leak test over every read command of the gateway. The
// patients are made up (safe-view-plants.ts).

/** The counts of this run, for the report: a line of the test output. */
const print = (text: string): void => {
  process.stdout.write(`${text}\n`);
};

describe('the inventory of the agent data filter: the read commands', () => {
  it('lists every open string field of every read, and nothing that is not there', () => {
    for (const command of READ_COMMANDS) {
      const leaves = stringLeaves(readJsonSchema(command));
      const listed = SAFE_VIEW_INVENTORY[command];
      expect(listed, `${command} is not in the inventory`).toBeDefined();
      const open = [...leaves].filter(([, leaf]) => leaf === 'free').map(([path]) => path);
      expect(
        open.filter((path) => listed?.[path] === undefined),
        `${command}: not listed`,
      ).toEqual([]);
      expect(
        Object.keys(listed ?? {}).filter(
          (path) => leaves.get(path) === undefined || leaves.get(path) === 'node',
        ),
        `${command}: stale`,
      ).toEqual([]);
      for (const kind of Object.values(listed ?? {})) expect(SAFE_KINDS).toContain(kind);
    }
  });

  it('shows no planted detail in the answer of any read an agent issued', () => {
    const rows: Record<string, { planted: number; leaksWithout: number; leaksWith: number }> = {};
    let valid = 0;
    for (const command of READ_COMMANDS) {
      const kinds = SAFE_VIEW_INVENTORY[command] ?? {};
      const { value, planted } = plantedSample(readJsonSchema(command), (path) => kinds[path]);
      // Without the filter the plants are there: the test can fail.
      const without = leaksIn(JSON.stringify(value)).length;
      const safe = safeReadResult(command, value);
      const leaks = leaksIn(JSON.stringify(safe.value));
      rows[command] = { planted, leaksWithout: without, leaksWith: leaks.length };
      expect(leaks, command).toEqual([]);
      expect(safe.unlisted, command).toEqual([]);
      if (planted > 0) expect(without, `${command}: nothing to find`).toBeGreaterThan(0);
      // Filtering twice changes nothing: the api runs the same filter on the same answer.
      expect(safeReadResult(command, safe.value).value).toEqual(safe.value);
      // A valid answer stays valid for the strict schema where the sample is one.
      // (Only the reads an agent has a tool for: a person's read is never filtered.)
      const agents = ENGINE_READS.some((entry) => entry.command === command);
      if (
        agents &&
        !CONTENT_READS.includes(command) &&
        readResultSchemas[command].safeParse(value).success
      ) {
        valid++;
        expect(readResultSchemas[command].safeParse(safe.value).success, command).toBe(true);
      }
    }
    for (const [name, row] of Object.entries(rows)) print(`${name} ${JSON.stringify(row)}`);
    print(`answers still valid for their strict schema after the filter: ${valid}`);
    expect(Object.values(rows).filter((row) => row.planted > 0).length).toBeGreaterThan(15);
  });

  it('hides a string that is in no list', () => {
    const safe = safeReadResult('read.global_scripts', { made_up_field: 'Quorvath Zimbleton' });
    expect(JSON.stringify(safe.value)).not.toContain('Quorvath');
    expect(safe.unlisted.length).toBe(1);
    // Nor a key no schema names.
    expect(JSON.stringify(safeReadResult('read.global_scripts', { Zimbleton: 1 }).value)).toBe(
      '{"[[hidden:text]]":1}',
    );
  });

  it('names the gateway feature, released as gateway-v0.1.41 at the M30 gate of L1', () => {
    expect(gatewayFeatureMinimum(AGENT_DATA_FILTER_FEATURE)).toBe('0.1.41');
    expect(GATEWAY_FEATURES_NOT_RELEASED).not.toContain(AGENT_DATA_FILTER_FEATURE);
    expect(readHoldsFreeText('read.channel_code')).toBe(true);
  });
});
