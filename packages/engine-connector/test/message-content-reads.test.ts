/**
 * M20 U7a: `read.message_content`, `read.message_attachment` and the content search of
 * `read.message_list` on the made-up answers of Mirth 4.0.1 and 4.5.2
 * (fixtures/message-content, synthetic, no engine read). Every call goes through the runtime
 * allow-list with content turned on; with it off none can be sent.
 */
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { ReadError, RuntimeAllowList, RuntimeAllowListError, runRead } from '../src/index';
import type { ReadName, RequestSpec } from '../src/index';

/** The gateway's limits (@fivo/protocol READ_LIMITS and CONTENT_LIMITS), as numbers. */
const READ_LIMITS = {
  maxPage: 100,
  maxItems: 2000,
  maxCodeChars: 64 * 1024,
  maxTextChars: 500,
  maxContentChars: 32 * 1024,
  maxAnswerBytes: 4 * 1024 * 1024,
  maxDefinitionBytes: 16 * 1024 * 1024,
};
const CONTENT_ANSWER_BYTES = 16 * 1024 * 1024;

const CH = '11111111-2222-4333-8444-555555555555';
const VERSIONS = ['4.0.1', '4.5.2'] as const;

const fixture = (version: string) =>
  JSON.parse(
    fs.readFileSync(
      path.join(import.meta.dirname, 'fixtures', 'message-content', `mirth-${version}.json`),
      'utf8',
    ),
  ) as { calls: Record<string, { status: number; body: unknown }> };

function transport(version: string, sensitive: string[] = ['message_content'], override?: string) {
  const allow = new RuntimeAllowList({ sensitiveReads: () => sensitive });
  const calls: { id: string; spec: RequestSpec }[] = [];
  const answers = fixture(version).calls;
  return {
    calls,
    call: async (spec: RequestSpec) => {
      const entry = allow.check(spec);
      calls.push({ id: entry.id, spec });
      if (override !== undefined) return { status: 200, body: override };
      const found = answers[entry.id];
      if (found === undefined) return { status: 404, body: '' };
      return { status: found.status, body: JSON.stringify(found.body) };
    },
  };
}

const LIMITS = {
  ...READ_LIMITS,
  maxDefinitionReadBytes: READ_LIMITS.maxDefinitionBytes,
  maxContentAnswerBytes: CONTENT_ANSWER_BYTES,
};

async function read(
  version: string,
  command: ReadName,
  args: Record<string, unknown>,
  options: { limits?: Partial<typeof LIMITS>; override?: string } = {},
) {
  const t = transport(version, ['message_content'], options.override);
  const built = await runRead(t, command, args, { ...LIMITS, ...options.limits });
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- test reads nested fields freely
  return { data: built as Record<string, any>, calls: t.calls };
}

describe.each(VERSIONS)('message content reads on made-up Mirth %s answers', (version) => {
  it('read.message_content: every connector, every stored stage with its data type, the maps, the errors and the attachment list', async () => {
    const { data, calls } = await read(version, 'read.message_content', {
      channel_id: CH,
      message_id: 42,
    });
    // One content call (no metaDataId: every connector) and the attachment list, ids only.
    expect(calls.map((c) => c.id)).toEqual(['read-message-content', 'read-message-attachments']);
    expect(calls[0]?.spec.query).toBeUndefined();
    expect(calls[1]?.spec.query).toEqual({ includeContent: 'false' });
    expect(data).toMatchObject({
      channel_id: CH,
      message_id: 42,
      processed: true,
      original_id: 40,
      import_id: null,
    });
    const [source, destination] = data.connectors;
    expect(source.meta_data_id).toBe(0);
    expect(source.stages.map((s: { stage: string }) => s.stage)).toEqual([
      'raw',
      'processed_raw',
      'transformed',
      'encoded',
      'response',
    ]);
    expect(source.stages[0]).toMatchObject({ data_type: 'HL7V2', encrypted: false });
    expect(source.stages[0].content).toContain('FAKE-CTRL-0001');
    expect(source.maps.source).toEqual([
      { key: 'FAKE-SOURCE-KEY', value: 'FAKE-SOURCE-VALUE' },
      ...(version === '4.5.2'
        ? [{ key: 'FAKE-NUMBER', value: '7' }]
        : [{ key: 'FAKE-NUMBER', value: '7' }]),
    ]);
    expect(source.maps.connector).toEqual([]);
    expect(source.maps.channel).toEqual([{ key: 'FAKE-CHANNEL-KEY', value: 'FAKE-CHANNEL-VALUE' }]);
    expect(source.errors).toEqual({
      processing: null,
      postprocessor: 'FAKE-POSTPROCESSOR-ERROR',
      response: null,
    });
    expect(destination).toMatchObject({
      meta_data_id: 1,
      connector: 'FAKE destination',
      status: 'ERROR',
      send_attempts: 3,
      error_code: 1,
      sent_at: 1765390000200,
      response_at: 1765390000300,
    });
    expect(destination.stages.map((s: { stage: string }) => s.stage)).toEqual([
      'raw',
      'transformed',
      'encoded',
      'sent',
      'response',
      'response_transformed',
      'processed_response',
    ]);
    expect(destination.errors.processing).toContain('FAKE-PROCESSING-ERROR');
    expect(data.attachments).toEqual([
      { id: 'made-up-att-1', type: 'text/plain', size_bytes: null },
      { id: 'made-up-att-2', type: 'application/pdf', size_bytes: null },
    ]);
    // The attachment bytes are never read by the content read.
    expect(JSON.stringify(data)).not.toContain(
      Buffer.from('FAKE-ATTACHMENT-BYTES').toString('base64').slice(0, 12),
    );
  });

  it('read.message_content with meta_data_id: that connector only', async () => {
    const { data, calls } = await read(version, 'read.message_content', {
      channel_id: CH,
      message_id: 42,
      meta_data_id: 1,
    });
    expect(calls[0]?.spec.query).toEqual({ metaDataId: '1' });
    expect(data.connectors.map((c: { meta_data_id: number }) => c.meta_data_id)).toEqual([1]);
  });

  it('read.message_attachment: one attachment, its bytes in base64 and their size', async () => {
    const { data, calls } = await read(version, 'read.message_attachment', {
      channel_id: CH,
      message_id: 42,
      attachment_id: 'made-up-att-1',
    });
    expect(calls.map((c) => c.id)).toEqual(['read-message-attachment']);
    expect(calls[0]?.spec.path).toBe(`/api/channels/${CH}/messages/42/attachments/made-up-att-1`);
    expect(Buffer.from(data.content_base64, 'base64').toString()).toBe(
      'FAKE-ATTACHMENT-BYTES made up',
    );
    expect(data.size_bytes).toBe(Buffer.byteLength('FAKE-ATTACHMENT-BYTES made up'));
    expect(data).toMatchObject({ attachment_id: 'made-up-att-1', type: 'text/plain' });
  });

  it('an answer over the content limit is content_too_large, nothing cut', async () => {
    await expect(
      read(
        version,
        'read.message_content',
        { channel_id: CH, message_id: 42 },
        {
          limits: { maxContentAnswerBytes: 100 },
        },
      ),
    ).rejects.toMatchObject({ code: 'content_too_large' });
    await expect(
      read(
        version,
        'read.message_attachment',
        {
          channel_id: CH,
          message_id: 42,
          attachment_id: 'made-up-att-1',
        },
        { limits: { maxContentAnswerBytes: 10 } },
      ),
    ).rejects.toBeInstanceOf(ReadError);
  });

  it('a message the engine does not have is not_found', async () => {
    await expect(
      read(version, 'read.message_content', { channel_id: CH, message_id: 42 }, { override: '' }),
    ).rejects.toMatchObject({ code: 'not_found' });
  });

  it('read.message_list with a content search sends Mirth’s search keys, one value each, and answers metadata only', async () => {
    const { data, calls } = await read(version, 'read.message_list', {
      channel_id: CH,
      limit: 10,
      offset: 0,
      text_search: 'FAKE-TERM',
      text_search_regex: true,
      content_search: {
        types: ['raw', 'sent', 'channel_map', 'processing_error'],
        text: 'FAKE-TEXT',
      },
      metadata_search: { column: 'FAKE_COLUMN', operator: 'CONTAINS', value: 'FAKE-VALUE' },
    });
    expect(calls.map((c) => c.id)).toEqual(['read-message-search']);
    expect(calls[0]?.spec.query).toEqual({
      offset: '0',
      limit: '11',
      includeContent: 'false',
      textSearch: 'FAKE-TERM',
      textSearchRegex: 'true',
      rawContentSearch: 'FAKE-TEXT',
      sentContentSearch: 'FAKE-TEXT',
      channelMapContentSearch: 'FAKE-TEXT',
      processingErrorContentSearch: 'FAKE-TEXT',
      metaDataSearch: 'FAKE_COLUMN CONTAINS FAKE-VALUE',
    });
    expect(data.messages).toHaveLength(1);
    // Metadata only: the hit's content never reaches the answer.
    expect(JSON.stringify(data)).not.toContain('FAKE-SEARCH-HIT-CONTENT');
  });
});

describe('message content calls with content off for the engine', () => {
  it('none can be sent: the allow-list refuses every content call and the search call', async () => {
    for (const [command, args] of [
      ['read.message_content', { channel_id: CH, message_id: 42 }],
      [
        'read.message_attachment',
        { channel_id: CH, message_id: 42, attachment_id: 'made-up-att-1' },
      ],
      ['read.message_list', { channel_id: CH, text_search: 'FAKE-TERM' }],
    ] as const) {
      const t = transport('4.5.2', []);
      await expect(runRead(t, command, args, LIMITS)).rejects.toBeInstanceOf(RuntimeAllowListError);
      expect(t.calls).toEqual([]);
    }
  });
});
