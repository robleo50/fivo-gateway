import { createHmac, randomBytes } from 'node:crypto';
import type { StateDir } from './state';

/**
 * M38 C1b: the digest an agent gets with a read. The digest of the masked text is made before
 * the agent data filter, so with it alone an agent could try short texts until one fits what
 * the filter hid. An agent gets it keyed by a secret of this gateway instead: the same text
 * gives the same digest, so the change check before a write works as it did, and nobody
 * without the key can try a guess. A person's digest is not changed.
 */
export const AGENT_DIGEST_KEY_FILE = 'agent-digests.key';

/** The key of this gateway: made at the first use, kept in the state folder, never sent. */
export function agentDigestKey(state: Pick<StateDir, 'read' | 'writePrivate'>): Buffer {
  const stored = Buffer.from(state.read(AGENT_DIGEST_KEY_FILE)?.trim() ?? '', 'base64');
  if (stored.length === 32) return stored;
  const made = randomBytes(32);
  try {
    state.writePrivate(AGENT_DIGEST_KEY_FILE, `${made.toString('base64')}\n`);
  } catch {
    // Kept in memory: after a restart an older digest no longer fits and the agent reads again.
  }
  return made;
}

/** `place` is the read, the engine and what of it was read: a digest fits its own place alone. */
export const agentDigest = (key: Buffer, place: readonly string[], digest: string): string =>
  createHmac('sha256', key)
    .update(JSON.stringify([...place, digest]), 'utf8')
    .digest('hex');
