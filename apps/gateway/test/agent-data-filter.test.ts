/**
 * M30 L1: the agent data filter on the gateway. A read an agent issued leaves through the
 * filter; a person's read leaves byte for byte as before; an issuer this release does not
 * know counts as an agent. The engine's answer is replaced by a planted one (made-up
 * patients, packages/protocol/src/safe-view-plants.ts) for every read an agent has a tool for.
 */
import { describe, expect, it, vi } from 'vitest';
import { runRead } from '@fivo/engine-connector';
import type { EngineSession } from '@fivo/engine-connector';
import {
  CONTENT_READS,
  ENGINE_READS,
  SAFE_VIEW_INVENTORY,
  readArgsSchemas,
  readJsonSchema,
  readResultSchemas,
} from '@fivo/protocol';
import { z } from 'zod';
import type { Logger } from '../src/log';
import { ReadRunner } from '../src/reads';
import { leaksIn, plantedSample } from '../../../packages/protocol/src/safe-view-plants';

vi.mock(import('@fivo/engine-connector'), async (original) => ({
  ...(await original()),
  runRead: vi.fn(),
}));

const ENGINE = '00000000-0000-4000-8000-0000000000e1';

/** The counts of this run, for the report: a line of the test output. */
const print = (text: string): void => {
  process.stdout.write(`${text}\n`);
};

describe('the agent data filter on the gateway', () => {
  it('filters an agent’s read, not a person’s, and logs no planted detail', async () => {
    const lines: string[] = [];
    const note = (event: string, fields?: unknown): void => {
      lines.push(JSON.stringify([event, fields]));
    };
    const log = { info: note, warn: note, error: note, debug: note } as unknown as Logger;
    const runner = new ReadRunner({ session: () => ({}) as EngineSession, log });
    const rows: Record<
      string,
      { planted: number; person: number; agent: number; unknownIssuer: number }
    > = {};

    for (const { command } of ENGINE_READS) {
      if (CONTENT_READS.includes(command)) continue;
      const kinds = SAFE_VIEW_INVENTORY[command] ?? {};
      const { value, planted } = plantedSample(readJsonSchema(command), (path) => kinds[path]);
      const args = plantedSample(
        z.toJSONSchema(readArgsSchemas[command], { io: 'input', unrepresentable: 'any' }),
        () => undefined,
      ).value as Record<string, unknown>;
      // Only a sample the strict schemas take reaches the filter through the runner.
      if (!readResultSchemas[command].safeParse(value).success) continue;
      if (!readArgsSchemas[command].safeParse(args).success) continue;
      vi.mocked(runRead).mockResolvedValue(value as Record<string, unknown>);

      const person = await runner.run(ENGINE, command, args);
      expect(person.status, command).toBe('ok');
      // A person's answer: the same bytes as the engine connector built.
      expect(JSON.stringify(person.data)).toBe(
        JSON.stringify(readResultSchemas[command].parse(value)),
      );

      const agent = await runner.run(ENGINE, command, args, 'agent');
      const unknown = await runner.run(ENGINE, command, args, 'somebody_new');
      for (const outcome of [agent, unknown]) {
        // Still an answer, or a fixed failure code: never the planted text.
        expect(leaksIn(JSON.stringify(outcome)), command).toEqual([]);
      }
      expect(JSON.stringify(unknown)).toBe(JSON.stringify(agent));
      rows[command] = {
        planted,
        person: leaksIn(JSON.stringify(person)).length,
        agent: leaksIn(JSON.stringify(agent)).length,
        unknownIssuer: leaksIn(JSON.stringify(unknown)).length,
      };
      if (planted > 0) expect(rows[command]?.person, command).toBeGreaterThan(0);
    }
    for (const [name, row] of Object.entries(rows)) print(`${name} ${JSON.stringify(row)}`);
    expect(Object.keys(rows).length).toBeGreaterThanOrEqual(10);
    expect(leaksIn(lines.join('\n'))).toEqual([]);
  });
});
