import { describe, expect, it } from 'vitest';
import {
  AGENT_TOOL_TIERS,
  AI_CHANNEL_CHANGE_TOOLS,
  AI_CHANNEL_STATES,
  AI_OTHER_CHANGE_TIER_TOOLS,
  aiChannelRefusal,
  aiChannelState,
  configBodySchema,
} from '../src/index';

// M38 C1a: the one list of the tools that change a channel, and the one rule both the api and
// the gateway ask. The database's own list is compared in packages/db/test
// (ai-channel-changes-rls.test.ts).

describe('AI channel changes', () => {
  it('every tier 3 and tier 4 tool is in exactly one of the two lists', () => {
    const high = Object.entries(AGENT_TOOL_TIERS)
      .filter(([, tier]) => tier >= 3)
      .map(([tool]) => tool)
      .sort();
    const listed = [...AI_CHANNEL_CHANGE_TOOLS, ...AI_OTHER_CHANGE_TIER_TOOLS];
    // A new tool of these tiers fails here until somebody says which list it belongs to.
    expect([...listed].sort()).toEqual(high);
    expect(new Set(listed).size).toBe(listed.length);
    process.stdout.write(
      `[m38-c1a] channel changes: ${AI_CHANNEL_CHANGE_TOOLS.join(', ')}\n` +
        `[m38-c1a] other tier 3 and 4 tools: ${AI_OTHER_CHANGE_TIER_TOOLS.join(', ')}\n`,
    );
  });

  it('the state: No stops every engine, then only a test engine is open', () => {
    expect(aiChannelState({ allowed: true, customerEngine: false })).toBe('open');
    expect(aiChannelState({ allowed: true, customerEngine: true })).toBe('locked');
    expect(aiChannelState({ allowed: false, customerEngine: false })).toBe('off');
    expect(aiChannelState({ allowed: false, customerEngine: true })).toBe('off');
  });

  it('refuses each tool unless open; a missing state counts as locked; other tools pass', () => {
    for (const tool of AI_CHANNEL_CHANGE_TOOLS) {
      expect(aiChannelRefusal('open', tool)).toBeNull();
      expect(aiChannelRefusal('off', tool)).toBe('ai_channel_changes_off');
      expect(aiChannelRefusal('locked', tool)).toBe('channel_locked');
      expect(aiChannelRefusal(undefined, tool)).toBe('channel_locked');
    }
    const rest = Object.keys(AGENT_TOOL_TIERS).filter(
      (tool) => !(AI_CHANNEL_CHANGE_TOOLS as readonly string[]).includes(tool),
    );
    for (const tool of [...rest, 'backup.channel']) {
      for (const state of [...AI_CHANNEL_STATES, undefined]) {
        expect(aiChannelRefusal(state, tool), tool).toBeNull();
      }
    }
  });

  it('the engine configuration takes the three words and no other, and may leave it out', () => {
    const engine = configBodySchema.shape.engines.element.shape.ai_channel_changes;
    for (const state of [...AI_CHANNEL_STATES, undefined]) {
      expect(engine.safeParse(state).success).toBe(true);
    }
    expect(engine.safeParse('yes').success).toBe(false);
  });
});
