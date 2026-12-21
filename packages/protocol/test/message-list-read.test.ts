import { describe, expect, it } from 'vitest';
import {
  ENGINE_READS,
  ENGINE_READ_ERRORS,
  ENGINE_READ_TOOL_TEXT,
  EngineReadToolInputSchemas,
  EngineReadToolOutputSchemas,
  READ_COMMANDS,
  engineReadCommand,
  readArgsSchemas,
  readGatewayTooOld,
} from '../src/index';

// M20 U6: the protocol entry of read.message_list. Made-up ids only.

const ENGINE = '00000000-0000-7000-8000-0000000000e1';
const ROW = '00000000-0000-7000-8000-0000000000c1';

describe('read.message_list in the protocol', () => {
  it('is one tier 0 entry with its tool, input, output and text', () => {
    expect(READ_COMMANDS).toContain('read.message_list');
    expect(ENGINE_READS.find((e) => e.tool === 'fivo_list_messages')).toMatchObject({
      command: 'read.message_list',
      tier: 0,
    });
    expect(engineReadCommand('fivo_list_messages')).toBe('read.message_list');
    expect(EngineReadToolInputSchemas.fivo_list_messages).toBeDefined();
    expect(EngineReadToolOutputSchemas.fivo_list_messages).toBeDefined();
    expect(ENGINE_READ_TOOL_TEXT.fivo_list_messages?.description).toContain('0.1.21');
    expect(ENGINE_READ_ERRORS.gateway_too_old).toMatch(/too old/);
  });

  it('the tool input takes system-field filters only', () => {
    const input = EngineReadToolInputSchemas.fivo_list_messages!;
    expect(
      input.safeParse({
        engineId: ENGINE,
        channelRowId: ROW,
        status: 'SENT',
        metaDataId: 1,
        receivedFrom: '2026-12-01T00:00:00Z',
        receivedTo: '2026-12-02T00:00:00Z',
        minMessageId: 1,
        maxMessageId: 9,
        limit: 100,
        offset: 0,
      }).success,
    ).toBe(true);
    for (const extra of [
      { textSearch: 'x' },
      { content: 'x' },
      { metaDataSearch: 'x' },
      { limit: 101 },
      { status: 'ALL' },
    ]) {
      expect(input.safeParse({ engineId: ENGINE, channelRowId: ROW, ...extra }).success).toBe(
        false,
      );
    }
  });

  it('defaults the page to 50 from offset 0', () => {
    const parsed = readArgsSchemas['read.message_list'].parse({ channel_id: ROW.toUpperCase() });
    expect(parsed).toEqual({ channel_id: ROW, limit: 50, offset: 0 });
  });

  it('readGatewayTooOld: below 0.1.21 or not three numbers; M10 reads never', () => {
    for (const version of ['0.1.20', '0.0.99', 'test-1', '', null, undefined, 21]) {
      expect(readGatewayTooOld('read.message_list', version), String(version)).toBe(true);
    }
    for (const version of ['0.1.21', 'gateway-v0.1.21', '0.1.30', '0.2.0', '1.0.0']) {
      expect(readGatewayTooOld('read.message_list', version), version).toBe(false);
    }
    for (const version of ['0.1.1', 'test-1', null]) {
      expect(readGatewayTooOld('read.message_counts', version)).toBe(false);
      expect(readGatewayTooOld('read.error_messages', version)).toBe(false);
    }
  });
});
