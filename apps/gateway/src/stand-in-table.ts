/**
 * M30 L4a: the stand-in table. It links a real patient, visit, accession, order, account,
 * insurance, policy or claim number, or a doctor's number, to the random stand-in an agent
 * sees for it. The same real value of the same kind gives the same stand-in on every channel
 * and engine of this gateway.
 *
 * The table lives in the state folder of this host and nowhere else: never in a log line, a
 * support bundle, a backup that is sent up, a frame or an audit row. Two files, mode 0600
 * like the gateway's other secret files:
 * - `stand-ins.key`: 32 random bytes, made here, never sent anywhere;
 * - `stand-ins.enc`: the table, AES-256-GCM under that key, padded to whole blocks of 64 KiB
 *   so its size gives away only a coarse count of entries.
 *
 * Bounded: at most `maxEntries`; an entry that was not used for 90 days is dropped. A table
 * or a key that is lost, damaged or written by another version is treated as empty: the next
 * views get new stand-ins. No failure here ever shows a real value, and a write that fails
 * never stops the gateway.
 */
import { createCipheriv, createDecipheriv, randomBytes, randomInt } from 'node:crypto';
import { z } from 'zod';
import {
  STAND_IN_KINDS,
  STAND_IN_MAX_REAL_LENGTH,
  makeStandIn,
  standInKindOf,
} from '@fivo/protocol';
import type { RandomInt, StandInKind, StandIns } from '@fivo/protocol';
import type { Logger } from './log';
import type { StateDir } from './state';

export const STAND_IN_FILES = { key: 'stand-ins.key', table: 'stand-ins.enc' } as const;
export const STAND_IN_TABLE_LIMITS = {
  maxEntries: 100_000,
  unusedDays: 90,
  padBytes: 65_536,
  /** The table is written at most this often. */
  flushMs: 60_000,
} as const;

const MAGIC = Buffer.from('FSI1');
const DAY_MS = 86_400_000;

interface Entry {
  kind: StandInKind;
  real: string;
  standIn: string;
  /** The day it was last used, in days since 1970 (UTC). */
  day: number;
}

const fileSchema = z.strictObject({
  v: z.literal(1),
  entries: z.array(
    z.tuple([
      z.enum(STAND_IN_KINDS),
      z.string().min(1).max(STAND_IN_MAX_REAL_LENGTH),
      z.string(),
      z.number().int().nonnegative(),
    ]),
  ),
});

export interface StandInTableOptions {
  now?: () => number;
  random?: RandomInt;
  maxEntries?: number;
  flushMs?: number;
}

export class StandInTable implements StandIns {
  readonly #state: StateDir;
  readonly #log: Logger;
  readonly #now: () => number;
  readonly #random: RandomInt;
  readonly #maxEntries: number;
  readonly #byReal = new Map<string, Entry>();
  readonly #byStandIn = new Map<string, Entry>();
  #key: Buffer;
  #dirty = false;
  #lastWrite = -Infinity;
  #timer: ReturnType<typeof setTimeout> | undefined;
  readonly #flushMs: number;
  #writeFailed = false;

  constructor(state: StateDir, log: Logger, options: StandInTableOptions = {}) {
    this.#state = state;
    this.#log = log;
    this.#now = options.now ?? Date.now;
    this.#random = options.random ?? ((below) => randomInt(below));
    this.#maxEntries = options.maxEntries ?? STAND_IN_TABLE_LIMITS.maxEntries;
    this.#flushMs = options.flushMs ?? STAND_IN_TABLE_LIMITS.flushMs;
    this.#key = this.#loadKey();
    this.#load();
  }

  get size(): number {
    return this.#byReal.size;
  }

  #today(): number {
    return Math.floor(this.#now() / DAY_MS);
  }

  #loadKey(): Buffer {
    const stored = Buffer.from(this.#state.read(STAND_IN_FILES.key)?.trim() ?? '', 'base64');
    if (stored.length === 32) return stored;
    // No key or a damaged one: a new key. The old table cannot be read and starts empty.
    const key = randomBytes(32);
    try {
      this.#state.writePrivate(STAND_IN_FILES.key, `${key.toString('base64')}\n`);
    } catch {
      this.#failed();
    }
    return key;
  }

  #load(): void {
    const text = this.#state.read(STAND_IN_FILES.table);
    if (text === undefined) return;
    try {
      const file = Buffer.from(text.trim(), 'base64');
      if (file.length < 32 || !file.subarray(0, 4).equals(MAGIC)) throw new Error('not a table');
      const decipher = createDecipheriv('aes-256-gcm', this.#key, file.subarray(4, 16));
      decipher.setAAD(MAGIC);
      decipher.setAuthTag(file.subarray(16, 32));
      const plain = Buffer.concat([decipher.update(file.subarray(32)), decipher.final()]);
      const stored = fileSchema.parse(JSON.parse(plain.toString('utf8')));
      const oldest = this.#today() - STAND_IN_TABLE_LIMITS.unusedDays;
      for (const [kind, real, standIn, day] of stored.entries) {
        if (day < oldest) {
          this.#dirty = true;
          continue;
        }
        if (standInKindOf(standIn) !== kind || this.#byStandIn.has(standIn)) continue;
        this.#add({ kind, real, standIn, day });
      }
    } catch {
      // Never the reason, which could quote the file: the event name alone.
      this.#byReal.clear();
      this.#byStandIn.clear();
      this.#log.warn('stand_ins.table_not_read');
    }
  }

  #add(entry: Entry): void {
    this.#byReal.set(`${entry.kind}\u0000${entry.real}`, entry);
    this.#byStandIn.set(entry.standIn, entry);
  }

  #drop(entry: Entry): void {
    this.#byReal.delete(`${entry.kind}\u0000${entry.real}`);
    this.#byStandIn.delete(entry.standIn);
  }

  #failed(): void {
    if (!this.#writeFailed) this.#log.warn('stand_ins.state_not_written');
    this.#writeFailed = true;
  }

  /**
   * The stand-in of a real value: the one it has, or a new random one. The caller's doubt (nine digits
   * that can be a Social Security number) changes nothing here: every caller of L4a gets the
   * stand-in. L4b must hide such an entry before it shows a real number to a connection.
   */
  standIn(kind: StandInKind, real: string): string {
    if (real.length === 0 || real.length > STAND_IN_MAX_REAL_LENGTH) {
      throw new Error('not an identifier');
    }
    const today = this.#today();
    const known = this.#byReal.get(`${kind}\u0000${real}`);
    if (known) {
      if (known.day !== today) {
        known.day = today;
        this.#dirty = true;
      }
      return known.standIn;
    }
    // Random, then checked against every stand-in in use. Never made from `real`.
    let made = makeStandIn(kind, this.#random);
    for (let tries = 0; this.#byStandIn.has(made); tries++) {
      if (tries >= 16) throw new Error('no free stand-in');
      made = makeStandIn(kind, this.#random);
    }
    this.#add({ kind, real, standIn: made, day: today });
    this.#dirty = true;
    if (this.#byReal.size > this.#maxEntries) this.#evict();
    return made;
  }

  /** Over the limit: the entries that were unused the longest go, a tenth at a time. */
  #evict(): void {
    const byAge = [...this.#byReal.values()].sort((a, b) => a.day - b.day);
    const excess = this.#byReal.size - this.#maxEntries + Math.floor(this.#maxEntries / 10);
    for (const entry of byAge.slice(0, Math.max(excess, 1))) this.#drop(entry);
  }

  /**
   * The real value a stand-in stands for, for a search on this gateway. Undefined for a text
   * that is no stand-in and for one this table does not hold: the caller answers both alike.
   * The result never leaves this process.
   */
  resolve(standIn: string): { kind: StandInKind; real: string } | undefined {
    const entry = this.#byStandIn.get(standIn);
    if (!entry) return undefined;
    const today = this.#today();
    if (entry.day !== today) {
      entry.day = today;
      this.#dirty = true;
    }
    return { kind: entry.kind, real: entry.real };
  }

  /**
   * Call after a view is built. The table is written whole, so it is not written for every
   * view: at most once in `flushMs` (a minute). The first change after a quiet minute is
   * written at once; later ones wait for the rest of the minute. A crash loses at most the
   * stand-ins of the last minute: those numbers get new stand-ins, nothing else.
   */
  saveSoon(): void {
    if (!this.#dirty) return;
    const wait = this.#lastWrite + this.#flushMs - this.#now();
    if (wait <= 0) {
      if (this.#timer !== undefined) clearTimeout(this.#timer);
      this.#timer = undefined;
      this.save();
      return;
    }
    if (this.#timer !== undefined) return;
    this.#timer = setTimeout(() => {
      this.#timer = undefined;
      this.save();
    }, wait);
    // A pending write never keeps the gateway's process alive; `close` writes it at a stop.
    this.#timer.unref();
  }

  /** Writes what is pending. Call when the gateway stops. */
  close(): void {
    if (this.#timer !== undefined) clearTimeout(this.#timer);
    this.#timer = undefined;
    this.save();
  }

  /**
   * Writes the table now, when it changed. The write is whole and atomic (`StateDir.write`:
   * a temporary file, then a rename), so a write that is cut off halfway leaves the old
   * table; a table is never half old and half new. A file that is damaged all the same
   * fails its authentication tag and is treated as empty.
   */
  save(): void {
    if (!this.#dirty) return;
    this.#lastWrite = this.#now();
    const oldest = this.#today() - STAND_IN_TABLE_LIMITS.unusedDays;
    for (const entry of [...this.#byReal.values()]) if (entry.day < oldest) this.#drop(entry);
    try {
      const entries = [...this.#byReal.values()].map((e) => [e.kind, e.real, e.standIn, e.day]);
      const json = Buffer.from(JSON.stringify({ v: 1, entries }), 'utf8');
      const pad = STAND_IN_TABLE_LIMITS.padBytes;
      // Padded with spaces, which JSON allows after the value.
      const plain = Buffer.alloc(Math.ceil((json.length + 1) / pad) * pad, 0x20);
      json.copy(plain);
      const iv = randomBytes(12);
      const cipher = createCipheriv('aes-256-gcm', this.#key, iv);
      cipher.setAAD(MAGIC);
      const sealed = Buffer.concat([cipher.update(plain), cipher.final()]);
      const file = Buffer.concat([MAGIC, iv, cipher.getAuthTag(), sealed]);
      this.#state.writePrivate(STAND_IN_FILES.table, `${file.toString('base64')}\n`);
      this.#dirty = false;
      this.#writeFailed = false;
    } catch {
      // A full disk must not stop the gateway: the table in memory still serves.
      this.#failed();
    }
  }
}
