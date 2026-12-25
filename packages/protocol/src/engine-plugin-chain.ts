/**
 * M32 R1 (openspec change engine-plugin-watch): the parts of the engine plugin's contract
 * that need node:crypto: the record chain's hashes and its check, and the signature over a
 * rule set's exact text. Exported with `@fivo/protocol/signing`; the gateway and the hub run
 * the same check (the hub checks again what the gateway checked).
 */
import { createHash, sign, verify } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { fromBase64Url, toBase64Url } from './canonical';
import { parsePluginRecordLine } from './engine-plugin';
import type { PluginCheckStep, PluginCursor, PluginFault } from './engine-plugin';

const sha256 = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex');

/** The previous hash of a chain's first line. */
export const pluginGenesisHash = (chainId: string): string => sha256(`fivo.record.v1\n${chainId}`);

/** `hash = sha256_hex(previous_hash + "\n" + line)`, over the text as it is. */
export const pluginRecordHash = (previousHash: string, line: string): string =>
  sha256(`${previousHash}\n${line}`);

/** The cursor of a chain nothing was taken of yet: just below its first record. */
export function pluginStartCursor(chainId: string, first: number): PluginCursor {
  const n = Math.max(0, first - 1);
  return { chain_id: chainId, n, hash: n === 0 ? pluginGenesisHash(chainId) : null };
}

/**
 * Compares the cursor with what the plugin says of its chain's end (`status.record`, or the
 * head of a `records` answer). Undefined cursor: a first collection, no fault.
 */
export function checkPluginHead(
  cursor: PluginCursor | undefined,
  head: { chain_id: string; first: number; last: number; last_hash: string },
): { cursor: PluginCursor; fault: PluginFault | undefined } {
  if (cursor === undefined) {
    return { cursor: pluginStartCursor(head.chain_id, head.first), fault: undefined };
  }
  if (cursor.chain_id !== head.chain_id) {
    const next = pluginStartCursor(head.chain_id, head.first);
    return {
      cursor: next,
      fault: {
        code: 'new_chain',
        chain_id: cursor.chain_id,
        n: cursor.n,
        expected: null,
        new_chain_id: head.chain_id,
        resume_after: next.n,
      },
    };
  }
  const rewritten =
    head.last < cursor.n ||
    (head.last === cursor.n && cursor.hash !== null && cursor.hash !== head.last_hash);
  if (!rewritten) return { cursor, fault: undefined };
  return {
    cursor: { chain_id: head.chain_id, n: head.last, hash: head.last_hash },
    fault: {
      code: 'rewritten',
      chain_id: head.chain_id,
      n: head.last,
      expected: cursor.n,
      new_chain_id: null,
      resume_after: head.last,
    },
  };
}

/**
 * Checks the records of one answer against the cursor, on the exact text of each line. The
 * answer's chain must be the cursor's (`checkPluginHead` first). Never throws and never
 * stops early: after a fault it goes on from the point the fault states.
 */
export function checkPluginRecords(
  cursor: PluginCursor,
  records: readonly { line: string; hash: string }[],
): { cursor: PluginCursor; steps: PluginCheckStep[] } {
  const steps: PluginCheckStep[] = [];
  let at: PluginCursor = cursor;
  let open: Extract<PluginCheckStep, { kind: 'records' }> | undefined;
  const fault = (found: Omit<PluginFault, 'chain_id' | 'new_chain_id'>): void => {
    open = undefined;
    steps.push({ kind: 'fault', fault: { ...found, chain_id: at.chain_id, new_chain_id: null } });
  };
  for (const { line, hash } of records) {
    const read = parsePluginRecordLine(line);
    const expected = at.n + 1;
    // A line that names no number is the next one by its place.
    const n = read.n ?? expected;
    if (n < expected) {
      fault({ code: 'repeat', n, expected, resume_after: at.n });
      continue;
    }
    if (n > expected) {
      fault({ code: 'gap', n, expected, resume_after: n - 1 });
      at = { chain_id: at.chain_id, n: n - 1, hash: null };
    }
    if (at.hash !== null && pluginRecordHash(at.hash, line) !== hash) {
      fault({ code: 'wrong_hash', n, expected: n, resume_after: n });
      at = { chain_id: at.chain_id, n, hash };
      continue;
    }
    if (open === undefined) {
      open = {
        kind: 'records',
        chain_id: at.chain_id,
        after: at.n,
        after_hash: at.hash,
        records: [],
      };
      steps.push(open);
    }
    open.records.push(
      read.record === undefined || read.n === undefined
        ? { n, hash, unknown: true }
        : { n, hash, line },
    );
    at = { chain_id: at.chain_id, n, hash };
  }
  return { cursor: at, steps };
}

/**
 * Tells a hole the plugin made itself from a deleted file (R1d). The plugin prunes whole days,
 * the oldest first, and then writes a `pruned` record with the last number that went and that
 * record's hash. A collector that was behind sees a `gap` first (`n` is the first record that
 * came) and the `pruned` record later in the same chain. The gap is the plugin's own pruning
 * only when that record says the numbers ended just below `n`, and the record `n` hashes on
 * from the hash it names. A file somebody deleted has no such record: nobody can write one
 * into the chain without rewriting every hash after it.
 */
export function pluginGapIsPruning(
  gap: { n: number | null },
  pruned: { last: number; hash: string },
  first: { line: string; hash: string },
): boolean {
  return (
    gap.n !== null &&
    pruned.last === gap.n - 1 &&
    pluginRecordHash(pruned.hash, first.line) === first.hash
  );
}

// ---- the signed rule set --------------------------------------------------------------------

/** The first line of what a rule set's signature covers: `"fivo.rules.v1\n" + text`. */
export const RULES_SIGNING_CONTEXT = 'fivo.rules.v1';
const rulesBytes = (text: string): Buffer =>
  Buffer.from(`${RULES_SIGNING_CONTEXT}\n${text}`, 'utf8');

/** Hub and tests only: signs the exact text with the command signing key. Base64url. */
export function signRulesText(text: string, privateKey: KeyObject): string {
  return toBase64Url(sign(null, rulesBytes(text), privateKey));
}

/** True only for an Ed25519 key and a signature over exactly this text. */
export function verifyRulesText(text: string, sig: string, publicKey: KeyObject): boolean {
  try {
    if (publicKey.asymmetricKeyType !== 'ed25519') return false;
    const signature = fromBase64Url(sig);
    if (signature.length !== 64) return false;
    return verify(null, rulesBytes(text), publicKey, signature);
  } catch {
    return false;
  }
}
