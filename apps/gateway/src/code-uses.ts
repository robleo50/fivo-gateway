/**
 * The code pass (M35 O2, openspec/changes/topology-script-reader, task 2.2): what the code of
 * each channel reads and writes, for the `code_uses` frame.
 *
 * It starts after a facts pass that was sent, only for an engine whose signed config has
 * `code_uses`, and is not waited for: no facts pass, poll or command stands behind it. One call
 * at a time, at most CODE_CHANNELS_PER_PASS definitions per pass. The parsing and the reading are
 * done in pieces of a few milliseconds, and the event loop gets its turn between them. A first read of a big engine is spread over its passes.
 *
 * A channel is read when it was never read, when its change key, a linked code template, a
 * global script or a value of the configuration map its code asked for has changed, and once a
 * day. What was there is compared as digests with a salt of this process. They stay in memory: a
 * digest of a short script or value can be guessed, so none is sent, logged or kept on disk.
 *
 * A changed template shows in the metadata the facts pass has read. The global scripts and the
 * configuration map have none: they are read when a channel is due, and otherwise once an hour.
 *
 * The definition, the templates, the scripts and the map live in the memory of one pass. What is
 * sent went through the reader's own check and the strict schema. Logged: the engine's id,
 * counts and fixed codes; never a name, a value or an error's text.
 */
import { createHmac, randomBytes } from 'node:crypto';
import { setImmediate as nextTurn } from 'node:timers/promises';
import { ReadError, fetchDefinitionTree } from '@fivo/engine-connector';
import type { EngineSession } from '@fivo/engine-connector';
import {
  CODE_READER_VERSION,
  channelCodeInPieces,
  channelCodeOf,
  configurationValues,
  globalScripts,
  linkedTemplates,
  templateSet,
} from '@fivo/engine-connector/code';
import type { SharedCode, TemplateSet } from '@fivo/engine-connector/code';
import { CODE_READER_RELEASED, READ_LIMITS, codeItem, splitCodeItems } from '@fivo/protocol';
import type { CodeChannelFailure, CodeItem, EngineConfig, Payload } from '@fivo/protocol';
import { FAILED_RETRY_MS, FULL_REFRESH_MS } from './inventory';
import type { Logger } from './log';

/** The most channels of one engine whose code one pass reads. */
export const CODE_CHANNELS_PER_PASS = 25;
/** With no channel due, the global scripts and the configuration map are looked at this often. */
export const SHARED_CHECK_MS = 60 * 60 * 1000;

type Template = SharedCode['templates'][number];

/** Gives the event loop back when the work since the last turn took this long. */
const TURN_MS = 8;
function turns(): () => Promise<void> {
  let since = performance.now();
  return async () => {
    if (performance.now() - since < TURN_MS) return;
    await nextTurn();
    since = performance.now();
  };
}

/** What a channel was read with. Digests only; the keys of the map are names the code asks for. */
interface ReadWith {
  key: string;
  templates: string;
  globals: string;
  configurationKeys: readonly string[];
  /** Undefined: the map could not be read then. */
  configuration: string | undefined;
  at: number;
}

interface Memory {
  read: Map<string, ReadWith>;
  /** As the facts pass counts: a quick retry once, then once an hour for the same change key. */
  failing: Map<string, { key: string; count: number; at: number }>;
  /** The metadata of the libraries and templates, as a digest, when they were last read. */
  libraries: string | undefined;
  sharedAt: number;
  /** The last pass left channels for the next one. */
  more: boolean;
  /** The channels of the last pass, for a hub that did not store them all. */
  last: readonly string[];
  busy: boolean;
}

/** What the facts pass read of the engine. */
export interface CodePassList {
  changeKeys: ReadonlyMap<string, string>;
  /** Metadata of the libraries and the templates; null when it could not be read. */
  libraries: unknown;
  templates: unknown;
}

export interface CodeUsesDeps {
  send: (payload: Payload<'code_uses'>) => Promise<boolean>;
  now: () => number;
  log: Logger;
}

const FAILURES: Readonly<Record<string, CodeChannelFailure>> = {
  answer_too_large: 'too_large',
  bad_answer: 'bad_answer',
};
/** A fixed word of the frame for any fault: never the error's text. */
const failureOf = (error: unknown): CodeChannelFailure =>
  (error instanceof ReadError ? FAILURES[error.code] : undefined) ?? 'engine_error';

interface Shared {
  set: TemplateSet;
  globals: NonNullable<ReturnType<typeof globalScripts>>;
  globalsDigest: string;
  values: Map<string, string> | undefined;
}

export class CodeUsesSync {
  readonly #deps: CodeUsesDeps;
  readonly #engines = new Map<string, Memory>();
  readonly #salt = randomBytes(32);

  constructor(deps: CodeUsesDeps) {
    this.#deps = deps;
  }

  /** The engines whose config has the switch. What is remembered of one that stays is kept. */
  configure(engines: readonly EngineConfig[]): void {
    // Not released (D-279): no engine is read, whatever a config says.
    const asked = CODE_READER_RELEASED ? engines.filter((one) => one.code_uses === true) : [];
    const on = new Set(asked.map((one) => one.engine_id));
    for (const id of [...this.#engines.keys()]) if (!on.has(id)) this.#engines.delete(id);
    for (const id of on) {
      if (this.#engines.has(id)) continue;
      this.#engines.set(id, {
        read: new Map(),
        failing: new Map(),
        libraries: undefined,
        sharedAt: 0,
        more: false,
        last: [],
        busy: false,
      });
    }
  }

  stop(): void {
    this.#engines.clear();
  }

  /**
   * The hub did not store all of the last pass. Its channels are read again in an hour, not at the
   * next pass: an item the hub refuses would be refused again.
   */
  refused(engineId: string | undefined): void {
    const memory = engineId === undefined ? undefined : this.#engines.get(engineId);
    if (memory === undefined) return;
    const at = this.#deps.now() - FULL_REFRESH_MS + FAILED_RETRY_MS;
    for (const id of memory.last) {
      const read = memory.read.get(id);
      if (read !== undefined) read.at = Math.min(read.at, at);
    }
    memory.last = [];
  }

  /** A new link: what the last pass sent may have been lost with the old one. It is read again. */
  linkUp(): void {
    for (const memory of this.#engines.values()) {
      for (const id of memory.last) memory.read.delete(id);
      memory.last = [];
    }
  }

  /** One pass. While one of the same engine runs, nothing: the next facts pass starts another. */
  async run(engineId: string, session: EngineSession, list: CodePassList): Promise<void> {
    const memory = this.#engines.get(engineId);
    if (memory === undefined || memory.busy) return;
    memory.busy = true;
    try {
      await this.#run(engineId, memory, session, list);
    } catch {
      this.#deps.log.warn('code_uses.failed', { engine_id: engineId, code: 'internal' });
    } finally {
      memory.busy = false;
    }
  }

  readonly #digest = (value: unknown): string =>
    createHmac('sha256', this.#salt).update(JSON.stringify(value)).digest('base64');

  /** The templates, the global scripts and the map, once per pass. Throws when a needed one fails. */
  async #shared(session: EngineSession): Promise<Shared> {
    const read = (key: 'codeTemplateLibraries' | 'codeTemplates' | 'globalScripts') =>
      fetchDefinitionTree(session, key, {}, READ_LIMITS.maxDefinitionBytes, nextTurn);
    const set = templateSet(await read('codeTemplateLibraries'), await read('codeTemplates'));
    const globals = globalScripts(await read('globalScripts'));
    if (set === undefined || globals === undefined) throw new ReadError('bad_answer');
    let values: Map<string, string> | undefined;
    try {
      values = configurationValues(
        await fetchDefinitionTree(
          session,
          'configurationMap',
          {},
          READ_LIMITS.maxAnswerBytes,
          nextTurn,
        ),
      );
    } catch {
      // Without the map the pass goes on: what a script takes from it is then not known.
    }
    return { set, globals, globalsDigest: this.#digest(globals), values };
  }

  async #run(
    engineId: string,
    memory: Memory,
    session: EngineSession,
    { changeKeys, libraries, templates }: CodePassList,
  ): Promise<void> {
    const { log, now, send } = this.#deps;
    const startedAt = now();
    for (const known of [memory.read, memory.failing]) {
      for (const id of [...known.keys()]) if (!changeKeys.has(id)) known.delete(id);
    }
    let waiting = 0;
    /** Channels that may be read now: not one that failed twice and waits for its hour. */
    const open = [...changeKeys].filter(([id, key]) => {
      const failed = memory.failing.get(id);
      const waits =
        failed !== undefined &&
        failed.key === key &&
        failed.count >= 2 &&
        startedAt - failed.at < FAILED_RETRY_MS;
      if (waits) waiting += 1;
      return !waits;
    });
    const isDue = (id: string, key: string): boolean => {
      const read = memory.read.get(id);
      return read === undefined || read.key !== key || startedAt - read.at >= FULL_REFRESH_MS;
    };
    const metadata =
      libraries === null || templates === null
        ? memory.libraries
        : this.#digest([libraries, templates]);
    const isSharedDue =
      memory.more ||
      metadata !== memory.libraries ||
      startedAt - memory.sharedAt >= SHARED_CHECK_MS ||
      open.some(([id, key]) => isDue(id, key));
    if (open.length === 0 || !isSharedDue) return;

    let shared: Shared | undefined;
    try {
      shared = await this.#shared(session);
    } catch (error) {
      log.warn('code_uses.shared_failed', { engine_id: engineId, code: failureOf(error) });
    }
    const digests = new Map<Template, string>();
    const templatesDigest = (linked: readonly Template[]): string =>
      this.#digest(
        linked.map((one) => {
          const known = digests.get(one) ?? this.#digest(one);
          digests.set(one, known);
          return known;
        }),
      );
    const valuesDigest = (keys: readonly string[]): string | undefined => {
      const values = shared?.values;
      return values && this.#digest(keys.map((key) => values.get(key) ?? null));
    };
    const hasNewShared = (id: string): boolean => {
      const read = memory.read.get(id);
      if (read === undefined || shared === undefined) return false;
      if (read.globals !== shared.globalsDigest) return true;
      if (read.templates !== templatesDigest(linkedTemplates(shared.set, id))) return true;
      // A map that cannot be read now says nothing about a change of it.
      return (
        read.configurationKeys.length > 0 &&
        shared.values !== undefined &&
        read.configuration !== valuesDigest(read.configurationKeys)
      );
    };
    const found: { id: string; key: string; at: number }[] = [];
    const turn = turns();
    for (const [id, key] of open) {
      if (isDue(id, key) || hasNewShared(id)) {
        found.push({ id, key, at: memory.read.get(id)?.at ?? -Infinity });
      }
      await turn();
    }
    const due = found.sort((a, b) => (a.at === b.at ? 0 : a.at - b.at));
    const batch = due.slice(0, CODE_CHANNELS_PER_PASS);

    const items: CodeItem[] = [];
    const read = new Map<string, ReadWith>();
    const failed = new Map<string, string>();
    let slowestMs = 0;
    for (const { id, key } of batch) {
      let reason: CodeChannelFailure = 'shared_code';
      try {
        if (shared === undefined) throw new ReadError('bad_answer');
        reason = 'engine_error';
        const tree = await fetchDefinitionTree(
          session,
          'channel',
          { channelId: id },
          READ_LIMITS.maxDefinitionBytes,
          nextTurn,
        ).catch((error: unknown) => {
          reason = failureOf(error);
          throw error;
        });
        reason = 'bad_answer';
        await nextTurn();
        const begun = performance.now();
        const { values, set, globals, globalsDigest } = shared;
        const linked = linkedTemplates(set, id);
        const asked = new Set<string>();
        const code =
          tree &&
          channelCodeOf(tree, {
            templates: linked,
            globalScripts: globals,
            configuration: (name) => {
              asked.add(name);
              return values?.get(name);
            },
          });
        if (code === undefined || code.channelId !== id.toLowerCase()) {
          throw new ReadError('bad_answer');
        }
        const head = {
          channel_id: id,
          revision: code.revision,
          reader_version: CODE_READER_VERSION,
        };
        await nextTurn();
        const work = channelCodeInPieces(code);
        let step = work.next();
        while (step.done !== true) {
          await turn();
          step = work.next();
        }
        await nextTurn();
        items.push(codeItem(head, step.value));
        const configurationKeys = [...asked].sort();
        read.set(id, {
          key,
          templates: templatesDigest(linked),
          globals: globalsDigest,
          configurationKeys,
          configuration: valuesDigest(configurationKeys),
          at: startedAt,
        });
        slowestMs = Math.max(slowestMs, performance.now() - begun);
      } catch {
        // This channel is read again later; the others still go out.
        failed.set(id, key);
        items.push({
          state: 'not_read',
          channel_id: id,
          reader_version: CODE_READER_VERSION,
          reason,
        });
      }
      // The switch went off, the engine left the config, or the gateway stops.
      if (this.#engines.get(engineId) !== memory) return;
      await nextTurn();
    }

    const frames = splitCodeItems(engineId, items);
    memory.last = batch.map((one) => one.id);
    for (const frame of frames) {
      // The link is down: what did not go out is not remembered, and is read again.
      if (this.#engines.get(engineId) !== memory || !(await send(frame))) {
        memory.more = true;
        return;
      }
      for (const { channel_id: id } of frame.items as CodeItem[]) {
        const readWith = read.get(id);
        if (readWith !== undefined) {
          memory.read.set(id, readWith);
          memory.failing.delete(id);
          continue;
        }
        const key = failed.get(id) ?? '';
        const before = memory.failing.get(id);
        memory.read.delete(id);
        memory.failing.set(id, {
          key,
          count: before?.key === key ? before.count + 1 : 1,
          at: startedAt,
        });
      }
    }
    memory.more = due.length > batch.length;
    if (shared !== undefined) {
      memory.sharedAt = startedAt;
      memory.libraries = metadata;
    }
    if (failed.size > 0 || waiting > 0) {
      log.warn('code_uses.channels_failed', { engine_id: engineId, failed: failed.size, waiting });
    }
    if (batch.length > 0) {
      log.info('code_uses.sent', {
        engine_id: engineId,
        channels: read.size,
        failed: failed.size,
        left: due.length - batch.length,
        parts: frames.length,
        slowest_ms: Math.round(slowestMs),
      });
    }
  }
}
