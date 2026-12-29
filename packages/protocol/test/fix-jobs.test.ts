import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  FIX_JOB_CODES,
  FIX_JOB_END_STATES,
  FIX_JOB_KINDS,
  FIX_JOB_STATES,
  FIX_STEP_KINDS,
  FIX_STEP_STATES,
  FIX_STEP_TOOLS,
  FixJobSchema,
  FixJobStepSchema,
  fixPutBackFailedKey,
  isFixJobEnd,
} from '../src/index';

// M35 F2a (topology-secure-connection task 1.3). Made-up data only.

const ID = (n: number): string => `00000000-0000-7000-8000-0000000000${String(n).padStart(2, '0')}`;
const AT = '2026-01-05T10:00:00.000Z';

const step = {
  id: ID(3),
  number: 1,
  kind: 'backup',
  put_back: false,
  engine_id: ID(1),
  channel_row_id: ID(2),
  tool: 'backup.channel',
  state: 'pending',
  command_id: null,
  answer_code: null,
  issued_at: null,
  finished_at: null,
};
const job = {
  id: ID(4),
  kind: 'secure_connection',
  state: 'proposed',
  direction: 'forward',
  end: { engine_id: ID(1), channel_row_id: ID(2), meta_data_id: 0, revision: 3 },
  other_end: { engine_id: ID(1), channel_row_id: ID(5), meta_data_id: 1, revision: 4 },
  shown_digest: 'ab'.repeat(32),
  proposed: null,
  proposed_renewal: null,
  proposed_by_agent_id: null,
  opened_by_user_id: ID(6),
  confirmed_by_user_id: null,
  reason: 'Made-up reason',
  approval_reason: null,
  approval_reference: null,
  end_code: null,
  settled_by_user_id: null,
  settled_at: null,
  created_at: AT,
  confirmed_at: null,
  finished_at: null,
  paused_by_job: null,
  steps: [step],
};

describe('fix jobs (protocol)', () => {
  it('reads a job and its steps', () => {
    expect(FixJobSchema.parse(job).steps).toHaveLength(1);
  });

  it('has no field for a definition, a key or a certificate body, and refuses one', () => {
    const fields = [...Object.keys(FixJobSchema.shape), ...Object.keys(FixJobStepSchema.shape)];
    for (const field of fields) {
      expect(field).not.toMatch(/definition|xml|pem|key|secret|password|body|arguments/i);
    }
    for (const extra of ['definition', 'certificate_pem', 'private_key', 'arguments']) {
      expect(FixJobSchema.safeParse({ ...job, [extra]: 'made-up' }).success, extra).toBe(false);
      expect(FixJobStepSchema.safeParse({ ...step, [extra]: 'made-up' }).success, extra).toBe(
        false,
      );
    }
  });

  it('refuses a word outside the fixed lists', () => {
    expect(FixJobSchema.safeParse({ ...job, kind: 'made_up_kind' }).success).toBe(false);
    expect(FixJobSchema.safeParse({ ...job, state: 'made_up_state' }).success).toBe(false);
    expect(FixJobStepSchema.safeParse({ ...step, state: 'made_up' }).success).toBe(false);
    expect(FixJobStepSchema.safeParse({ ...step, tool: 'channel.delete' }).success).toBe(false);
    expect(FixJobStepSchema.safeParse({ ...step, answer_code: 'Not A Code' }).success).toBe(false);
  });

  it('every fixed word is a fixed word, once', () => {
    for (const list of [
      FIX_JOB_KINDS,
      FIX_JOB_STATES,
      FIX_STEP_STATES,
      FIX_STEP_KINDS,
      FIX_JOB_CODES,
    ] as const) {
      expect(new Set(list).size).toBe(list.length);
      for (const word of list) expect(word).toMatch(/^[a-z][a-z0-9_]{0,63}$/);
    }
    expect(FIX_JOB_STATES.filter((state) => isFixJobEnd(state))).toEqual([...FIX_JOB_END_STATES]);
    expect(isFixJobEnd('needs_person')).toBe(false);
  });

  it('holds the same lists as migration 0171', async () => {
    const sql = await readFile(
      path.join(import.meta.dirname, '../../../db/migrations/0171_fix_jobs.sql'),
      'utf8',
    );
    const listAfter = (marker: string): string[] => {
      const from = sql.indexOf(marker);
      expect(from, marker).toBeGreaterThan(-1);
      const open = sql.indexOf('(', sql.indexOf(' IN ', from));
      return [...sql.slice(open, sql.indexOf(')', open)).matchAll(/'([a-z_.]+)'/g)].map(
        (found) => found[1] as string,
      );
    };
    expect(listAfter('kind                   text NOT NULL CHECK (kind IN')).toEqual([
      ...FIX_JOB_KINDS,
    ]);
    expect(listAfter('state                  text NOT NULL CHECK (state IN')).toEqual([
      ...FIX_JOB_STATES,
    ]);
    expect(listAfter('state            text NOT NULL CHECK (state IN')).toEqual([
      ...FIX_STEP_STATES,
    ]);
    expect(listAfter('tool             text CHECK (tool IN')).toEqual([...FIX_STEP_TOOLS]);
    // The worker's branch of commands_user_issue names the same tools.
    expect(listAfter('AND gateway_id IS NULL\n      AND tool IN')).toEqual([...FIX_STEP_TOOLS]);
  });

  it('builds the alert key 0171 checks', () => {
    expect(fixPutBackFailedKey(ID(1), ID(4))).toBe(`fix_put_back_failed:${ID(1)}:${ID(4)}`);
  });
});
