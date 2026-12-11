import { describe, expect, it } from 'vitest';
import {
  agentToolTier,
  ceilingAllows,
  ceilingStepAllowed,
  commandBodySchema,
  engineConfigSchema,
  engineLevelAllows,
  REFUSAL_REASONS,
} from '../src/index';

// M10 slice AC1b: the level, ceiling and tier rules both the api and the gateway apply.

describe('agent control rules', () => {
  it('tiers: reads are 0, channel controls 1, anything else has none', () => {
    expect(agentToolTier('engine.read_status')).toBe(0);
    expect(agentToolTier('channel.stop')).toBe(1);
    expect(agentToolTier('channel.delete')).toBeUndefined();
    // M10 AC6b1: three tier 3 tools and the one tier 4 tool; nothing else above tier 1.
    expect(agentToolTier('channel.set_enabled')).toBe(3);
    expect(agentToolTier('channel.set_initial_state')).toBe(3);
    expect(agentToolTier('message.reprocess')).toBe(3);
    expect(agentToolTier('channel.clear_statistics')).toBe(4);
    for (const level of ['off', 'operate']) {
      expect(engineLevelAllows(level, 'channel.set_enabled'), level).toBe(false);
      expect(ceilingAllows(level === 'off' ? 'read' : level, 'message.reprocess'), level).toBe(
        false,
      );
    }
    expect(engineLevelAllows('change', 'channel.set_initial_state')).toBe(true);
    expect(engineLevelAllows('change', 'channel.clear_statistics')).toBe(false);
    expect(ceilingAllows('change', 'channel.clear_statistics')).toBe(false);
    expect(engineLevelAllows('full', 'channel.clear_statistics')).toBe(true);
    expect(ceilingAllows('full', 'channel.clear_statistics')).toBe(true);
    // M10 AC6b2a: the two updates are tier 3.
    expect(agentToolTier('channel.update')).toBe(3);
    expect(agentToolTier('code_template.update')).toBe(3);
    // M10 AC6b2b: the import of a new channel is tier 3.
    expect(agentToolTier('channel.import')).toBe(3);
    expect(engineLevelAllows('operate', 'channel.import')).toBe(false);
    expect(ceilingAllows('change', 'channel.import')).toBe(true);
    expect(agentToolTier('channel.rollback')).toBeUndefined();
    expect(agentToolTier('gateway.update')).toBeUndefined();
    expect(agentToolTier('toString')).toBeUndefined();
  });

  it('engine level: off allows nothing, operate up to tier 1; unknown levels and tools never', () => {
    expect(engineLevelAllows('off', 'engine.read_status')).toBe(false);
    expect(engineLevelAllows('off', 'channel.stop')).toBe(false);
    for (const level of ['operate', 'change', 'full']) {
      expect(engineLevelAllows(level, 'engine.read_status')).toBe(true);
      expect(engineLevelAllows(level, 'channel.stop')).toBe(true);
      expect(engineLevelAllows(level, 'channel.delete')).toBe(false);
    }
    expect(engineLevelAllows('everything', 'channel.stop')).toBe(false);
    expect(engineLevelAllows(undefined, 'channel.stop')).toBe(false);
  });

  it('agent ceiling: read allows tier 0 only; operate and above allow tier 1', () => {
    expect(ceilingAllows('read', 'engine.read_status')).toBe(true);
    expect(ceilingAllows('read', 'channel.stop')).toBe(false);
    expect(ceilingAllows('operate', 'channel.stop')).toBe(true);
    expect(ceilingAllows('admin', 'channel.stop')).toBe(false);
  });

  it('a ceiling is raised one level at a time and lowered to any level', () => {
    expect(ceilingStepAllowed('read', 'operate')).toBe(true);
    expect(ceilingStepAllowed('read', 'change')).toBe(false);
    expect(ceilingStepAllowed('operate', 'full')).toBe(false);
    expect(ceilingStepAllowed('full', 'read')).toBe(true);
    expect(ceilingStepAllowed('read', 'read')).toBe(true);
    expect(ceilingStepAllowed('read', 'root')).toBe(false);
  });

  it('wire: the level defaults to off in a config; issued_by is agent or absent', () => {
    const engine = {
      engine_id: 'eng-1',
      base_url: 'https://engine.example.invalid:8443',
      fingerprint: Array.from({ length: 32 }, () => 'AB').join(':'),
      server_id: 'made-up',
    };
    expect(engineConfigSchema.parse(engine).agent_control_level).toBe('off');
    expect(engineConfigSchema.safeParse({ ...engine, agent_control_level: 'all' }).success).toBe(
      false,
    );
    const body = {
      id: 'cmd-1',
      org_id: 'org-1',
      gateway_id: 'gw-1',
      engine_id: 'eng-1',
      tool: 'channel.stop',
      issued_at: 1,
      deadline: 2,
    };
    expect(commandBodySchema.parse(body).issued_by).toBeUndefined();
    expect(commandBodySchema.parse({ ...body, issued_by: 'agent' }).issued_by).toBe('agent');
    expect(commandBodySchema.safeParse({ ...body, issued_by: 'person' }).success).toBe(false);
    expect(REFUSAL_REASONS).toContain('agent_level');
  });
});
