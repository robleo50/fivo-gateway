/**
 * M40, slice 1: when a pass over an engine's own database starts. Fake timers; no database: the
 * sealed login is the gate each pass waits at, and a pass without a login ends `no_login`, which
 * is one of the failures that make the wait longer.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { engineConfigSchema } from '@fivo/protocol';
import type { DatabaseLogin, EngineConfig, EngineDatabasePass } from '@fivo/protocol';
import { EngineDatabaseSync, passOffsetMs } from '../src/engine-database-pass';

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const INTERVAL = 5 * MINUTE;
const SOON = 5_000;
/** An engine whose own offset is far from the start, so "within seconds" cannot be luck. */
const ENGINE = 'made-up-engine-1';

const engine = (host = 'localhost'): EngineConfig =>
  engineConfigSchema.parse({
    engine_id: ENGINE,
    base_url: 'https://engine.example.test:8443',
    fingerprint: Array.from({ length: 32 }, () => 'AB').join(':'),
    server_id: 'made-up-server',
    agent_control_level: 'operate',
    database: {
      kind: 'engine',
      system: 'postgres',
      host,
      port: 5432,
      database: 'made_up',
      tls: { mode: 'verify' },
      credentials: { enc: 'AA', ct: 'AA' },
    },
  });

describe('the timer of the engine database pass', () => {
  /** Passes and reads that asked for the login, and those that wait there now. */
  let asked: number;
  let waiting: (() => void)[];
  let held: boolean;
  let most: number;
  let sent: EngineDatabasePass[];
  let sync: EngineDatabaseSync;

  beforeEach(() => {
    vi.useFakeTimers();
    [asked, waiting, held, most, sent] = [0, [], false, 0, []];
    sync = new EngineDatabaseSync({
      login: () => {
        asked += 1;
        if (!held) return Promise.resolve(undefined);
        return new Promise<DatabaseLogin | undefined>((resolve) => {
          waiting.push(() => resolve(undefined));
          most = Math.max(most, waiting.length);
        });
      },
      send: (pass) => {
        sent.push(pass);
        return Promise.resolve(true);
      },
      now: () => Date.now(),
      log: { info: () => undefined, warn: () => undefined, error: () => undefined },
    });
  });
  afterEach(() => {
    sync.stop();
    expect(vi.getTimerCount()).toBe(0);
    vi.useRealTimers();
  });
  const release = async (): Promise<void> => {
    held = false;
    for (const go of waiting.splice(0)) go();
    await vi.advanceTimersByTimeAsync(0);
  };
  const oneTimer = (): void => expect(vi.getTimerCount()).toBe(1);

  it('at the start of the gateway an engine begins at its own offset', async () => {
    const offset = passOffsetMs(ENGINE, INTERVAL);
    expect(offset).toBeGreaterThan(4 * SOON);
    sync.configure([engine()]);
    oneTimer();
    await vi.advanceTimersByTimeAsync(offset - 1);
    expect(sent).toHaveLength(0);
    await vi.advanceTimersByTimeAsync(1);
    expect(sent).toHaveLength(1);
    oneTimer();
  });

  it('a corrected connection is tried within seconds after waits of an hour, with the hourly set', async () => {
    sync.configure([engine()]);
    await vi.advanceTimersByTimeAsync(6 * HOUR);
    expect(sync.backoffOf(ENGINE)).toBe(11);
    const before = sent.length;
    // Control: the wait is long, and the same config again does not end it.
    sync.configure([engine()]);
    await vi.advanceTimersByTimeAsync(SOON);
    expect(sent).toHaveLength(before);
    sync.configure([engine('127.0.0.1')]);
    oneTimer();
    await vi.advanceTimersByTimeAsync(SOON);
    expect(sent).toHaveLength(before + 1);
    expect(sent.at(-1)?.sets).toEqual(['fast', 'slow']);
    // The next one comes after its own wait (this pass failed too: two intervals), not before.
    oneTimer();
    await vi.advanceTimersByTimeAsync(2 * INTERVAL - SOON);
    expect(sent).toHaveLength(before + 1);
    await vi.advanceTimersByTimeAsync(SOON);
    expect(sent).toHaveLength(before + 2);
  });

  it('a connection set for the first time long after the start begins within seconds', async () => {
    sync.configure([]);
    await vi.advanceTimersByTimeAsync(9 * HOUR);
    expect(vi.getTimerCount()).toBe(0);
    sync.configure([engine()]);
    oneTimer();
    await vi.advanceTimersByTimeAsync(SOON);
    expect(sent).toHaveLength(1);
    oneTimer();
  });

  it('a change during a pass: that pass is dropped and sets no wait, the changed one follows, one timer', async () => {
    held = true;
    sync.configure([engine()]);
    await vi.advanceTimersByTimeAsync(INTERVAL);
    expect(asked).toBe(1);
    sync.configure([engine('127.0.0.1')]);
    // The soon timer finds the pass still running, again and again: never a second connection.
    await vi.advanceTimersByTimeAsync(30_000);
    expect(asked).toBe(1);
    oneTimer();
    await release();
    expect(sent).toHaveLength(0);
    expect(sync.backoffOf(ENGINE)).toBe(0);
    oneTimer();
    await vi.advanceTimersByTimeAsync(SOON);
    expect(asked).toBe(2);
    expect(sent).toHaveLength(1);
    expect(sent[0]?.sets).toEqual(['fast', 'slow']);
    oneTimer();
    expect(most).toBe(1);
  });

  it('changed twice at once: one timer and one pass', async () => {
    sync.configure([engine()]);
    sync.configure([engine('127.0.0.1')]);
    sync.configure([engine('127.0.0.2')]);
    oneTimer();
    await vi.advanceTimersByTimeAsync(SOON);
    expect(sent).toHaveLength(1);
    oneTimer();
  });

  it('removed during a pass: nothing is sent and no timer is left', async () => {
    held = true;
    sync.configure([engine()]);
    await vi.advanceTimersByTimeAsync(INTERVAL);
    expect(asked).toBe(1);
    sync.configure([]);
    await release();
    expect(sent).toHaveLength(0);
    expect(vi.getTimerCount()).toBe(0);
    await vi.advanceTimersByTimeAsync(3 * HOUR);
    expect(asked).toBe(1);
  });

  it('removed and set again during a pass: the old one is dropped, one connection at a time', async () => {
    held = true;
    sync.configure([engine()]);
    await vi.advanceTimersByTimeAsync(INTERVAL);
    sync.configure([]);
    sync.configure([engine('127.0.0.1')]);
    await vi.advanceTimersByTimeAsync(20_000);
    expect(asked).toBe(1);
    oneTimer();
    await release();
    expect(sent).toHaveLength(0);
    await vi.advanceTimersByTimeAsync(SOON);
    expect(sent).toHaveLength(1);
    oneTimer();
    expect(most).toBe(1);
  });

  it('changed while a live read runs: the pass starts within seconds after it', async () => {
    sync.configure([engine()]);
    held = true;
    const read = sync.read(engine(), { recipe: 'reachable' });
    await vi.advanceTimersByTimeAsync(0);
    expect(asked).toBe(1);
    sync.configure([engine('127.0.0.1')]);
    await vi.advanceTimersByTimeAsync(20_000);
    expect(asked).toBe(1);
    oneTimer();
    await release();
    expect(await read).toMatchObject({ status: 'ok' });
    await vi.advanceTimersByTimeAsync(SOON);
    expect(sent).toHaveLength(1);
    oneTimer();
  });
});
