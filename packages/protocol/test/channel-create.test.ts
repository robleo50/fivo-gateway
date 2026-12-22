import { describe, expect, it } from 'vitest';
import {
  CHANNEL_CREATE_REASONS,
  ChannelCreateReviewRequestSchema,
  channelCreateArgsSchema,
  channelCreateReason,
  channelNameProblem,
  describeChannel,
  holdsSampleMessage,
  isPreparedChannel,
  maskedPlaces,
  prepareChannel,
  withoutSampleMessages,
} from '../src/index';

// M20 U5c: the parts of a person's create both sides run. Every value is made up.

const ID = '0a000000-0000-4000-8000-0000000000d1';
const OLD = '0a000000-0000-4000-8000-0000000000d2';
const MASK = '__FIVO_MASKED__';
const channel = (over: Record<string, unknown> = {}) => ({
  id: OLD,
  name: 'Made-up old',
  revision: 12,
  deployScript: 'return;\n// two lines',
  sourceConnector: {
    metaDataId: 0,
    name: 'sourceConnector',
    transportName: 'TCP Listener',
    properties: { listenerConnectorProperties: { host: '0.0.0.0', port: 6661 } },
    transformer: {
      inboundTemplate: { '@encoding': 'base64', $: MASK },
      elements: { step: [{ sequenceNumber: 0, name: 'Made-up step', script: 'var a = 1;' }] },
    },
  },
  destinationConnectors: {
    connector: {
      metaDataId: 1,
      name: 'Out',
      transportName: 'HTTP Sender',
      enabled: false,
      properties: { password: MASK },
    },
  },
  properties: { initialState: 'STARTED', messageStorageMode: 'DEVELOPMENT' },
  exportData: {
    metadata: { enabled: true, userId: 3, pruningSettings: { archiveEnabled: true } },
    codeTemplateLibraries: { made: 'up' },
    dependentIds: ['x'],
  },
  ...over,
});
const text = (value: unknown) => JSON.stringify({ channel: value });

describe('prepareChannel', () => {
  it('gives the new id and name, revision 0, stopped and disabled, and drops the export data', () => {
    const prepared = prepareChannel(text(channel()), { channelId: ID, name: 'Made-up new' })!;
    const made = (JSON.parse(prepared) as { channel: ReturnType<typeof channel> }).channel;
    expect(made).toMatchObject({
      id: ID,
      name: 'Made-up new',
      revision: 0,
      properties: { initialState: 'STOPPED', messageStorageMode: 'DEVELOPMENT' },
    });
    expect(made.exportData).toEqual({
      metadata: { enabled: false, pruningSettings: { archiveEnabled: true } },
    });
    expect(prepared).not.toContain(OLD);
    expect(isPreparedChannel(prepared, { channelId: ID, name: 'Made-up new' })).toBe(true);
    expect(isPreparedChannel(prepared, { channelId: OLD, name: 'Made-up new' })).toBe(false);
    expect(isPreparedChannel(text(channel()), { channelId: OLD, name: 'Made-up old' })).toBe(false);
  });

  it('is null for anything that is not one channel', () => {
    for (const wrong of [
      'x',
      '[]',
      'null',
      '{}',
      text([channel(), channel()]),
      '{"list":{"channel":[]}}',
    ]) {
      expect(prepareChannel(wrong, { channelId: ID, name: 'n' }), wrong.slice(0, 20)).toBeNull();
    }
  });
});

describe('sample messages', () => {
  const at = (inboundTemplate: unknown) =>
    channel({ sourceConnector: { transformer: { inboundTemplate } } });
  it('finds one in every form, and takes an empty or masked one as none', () => {
    for (const none of [
      null,
      '',
      MASK,
      { '@encoding': 'base64', $: MASK },
      { '@encoding': 'base64' },
    ]) {
      expect(holdsSampleMessage(at(none)), JSON.stringify(none)).toBe(false);
    }
    for (const some of [
      'MADE-UP',
      7,
      { '@encoding': 'base64', $: 'TUFERQ==' },
      { other: '' },
      ['MADE-UP'],
    ]) {
      expect(holdsSampleMessage(at(some)), JSON.stringify(some)).toBe(true);
    }
  });
  it('takes them out and counts them', () => {
    const { value, removed } = withoutSampleMessages(at({ '@encoding': 'base64', $: 'TUFERQ==' }));
    expect(removed).toBe(1);
    expect(JSON.stringify(value)).not.toMatch(/inboundTemplate|TUFERQ/);
    expect(withoutSampleMessages(at('')).removed).toBe(0);
  });
});

describe('what a definition holds', () => {
  it('names connectors, ports and scripts, and every masked place', () => {
    const { connectors, scripts } = describeChannel(text(channel()));
    expect(connectors).toEqual([
      {
        metaDataId: 0,
        name: 'sourceConnector',
        type: 'TCP Listener',
        enabled: true,
        listensOn: '6661',
      },
      { metaDataId: 1, name: 'Out', type: 'HTTP Sender', enabled: false, listensOn: null },
    ]);
    expect(scripts.map((s) => [s.label, s.lines])).toEqual([
      ['Deploy script', 2],
      ['Source: Made-up step', 1],
    ]);
    expect(maskedPlaces(text(channel())).map((p) => [p.metaDataId, p.keys.join('.')])).toEqual([
      [0, 'transformer.inboundTemplate.$'],
      [1, 'properties.password'],
    ]);
  });
});

describe('names, reasons and the two strict schemas', () => {
  it('has OIE’s name rule', () => {
    expect(channelNameProblem('Made-up_1 ok')).toBeNull();
    expect(channelNameProblem('  ')).toBe('name_missing');
    expect(channelNameProblem('x'.repeat(41))).toBe('name_too_long');
    expect(channelNameProblem('a/b')).toBe('name_characters');
  });
  it('says "nothing was created" only where that is certain', () => {
    for (const [code, reason] of Object.entries(CHANNEL_CREATE_REASONS)) {
      const { text: said, mayExist } = channelCreateReason(code);
      expect(/nothing was created/i.test(said), code).toBe(!mayExist);
      expect(said).toBe(reason.text);
    }
    for (const unknown of ['', 'made_up_code', 'toString']) {
      expect(channelCreateReason(unknown)).toMatchObject({ mayExist: true });
    }
  });
  it('never reads an agent’s import frame as a person’s create, or a source without a clone', () => {
    const frame = { channel_id: ID, name: 'n', definition: '{}', stopped: true };
    expect(channelCreateArgsSchema.safeParse(frame).success).toBe(true);
    for (const wrong of [
      { channel_id: ID, definition: '{}' },
      { ...frame, stopped: false },
      { ...frame, override: true },
    ]) {
      expect(channelCreateArgsSchema.safeParse(wrong).success).toBe(false);
    }
    const body = { kind: 'new', name: 'n', definition: '{}' };
    const source = { channelRowId: ID, expectedRevision: 1 };
    expect(ChannelCreateReviewRequestSchema.safeParse(body).success).toBe(true);
    expect(ChannelCreateReviewRequestSchema.safeParse({ ...body, source }).success).toBe(false);
    expect(ChannelCreateReviewRequestSchema.safeParse({ ...body, kind: 'clone' }).success).toBe(
      false,
    );
    expect(
      ChannelCreateReviewRequestSchema.safeParse({ ...body, kind: 'clone', source }).success,
    ).toBe(true);
  });
});
