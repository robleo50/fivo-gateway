import { describe, expect, it } from 'vitest';
import { EditError, applyChannelEdits, applyTemplateEdit } from '../src/edits';
import { channelCode } from '../src/reads/channel';
import { RollbackError, runDefinitionUpdate } from '../src/rollback';
import { RuntimeAllowList, RuntimeAllowListError } from '../src/runtime-allowlist';
import type { RequestSpec } from '../src/allowlist';
import { definitionXmlToJson } from '../src/reads/definition-xml';
import { definitionXmlOf } from './helpers/definition-xml';

// M10 AC6b2a: an agent's code edits written into a stored definition, and the one runner of
// every definition write. Every name, id, script and password here is made up.

const ID = '11111111-2222-4333-8444-555555555555';
const TEMPLATE = '33333333-2222-4333-8444-555555555555';
const PASS_A = 'made-up-planted-source-pass-4410';
const PASS_B = 'made-up-planted-dest-pass-4411';
const LIMITS = { maxCodeChars: 100_000, maxTextChars: 1000 };

const channel = () => ({
  channel: {
    id: ID,
    name: 'Made-up Clinic Alpha Inbound',
    revision: 3,
    deployScript: '// old deploy',
    undeployScript: '// old undeploy',
    preprocessingScript: 'return message;',
    postprocessingScript: 'return;',
    sourceConnector: {
      name: 'Source',
      properties: { host: '0.0.0.0', password: PASS_A },
      filter: { elements: [{ name: 'rule', sequenceNumber: 0, script: 'return true;' }] },
      transformer: {
        elements: {
          'com.mirth.connect.plugins.javascriptstep.JavaScriptStep': [
            { name: 'second', sequenceNumber: 1, script: '// step two' },
            { name: 'first', sequenceNumber: 0, script: '// step one' },
          ],
          'com.mirth.connect.plugins.mapper.MapperStep': {
            name: 'mapped',
            sequenceNumber: 2,
            variable: 'made_up',
            mapping: "msg['x']",
          },
        },
      },
    },
    destinationConnectors: {
      connector: [
        {
          metaDataId: 1,
          name: 'Dest',
          properties: { password: PASS_B, script: '// dest script' },
          responseTransformer: { elements: [] },
        },
      ],
    },
  },
});
const text = () => JSON.stringify(channel());

function codeOf(error: unknown): string {
  return error instanceof EditError || error instanceof RollbackError ? error.code : 'other';
}
function thrown(run: () => unknown): string {
  try {
    run();
  } catch (error) {
    return codeOf(error);
  }
  return 'none';
}

describe('applyChannelEdits', () => {
  it('writes each edit where the read side reads it, and nothing else changes', () => {
    const edits = [
      { script: 'deploy', code: '// new deploy' },
      { script: 'transformer_step', metaDataId: 0, step: 1, code: '// new step two' },
      { script: 'filter_rule', metaDataId: 0, step: 0, code: 'return false;' },
      { script: 'connector_script', metaDataId: 1, code: '// new dest script' },
    ];
    const made = JSON.parse(applyChannelEdits(text(), edits)) as ReturnType<typeof channel>;
    // The same address reads back the code that was written.
    for (const edit of edits) {
      const read = channelCode(
        made,
        { script: edit.script, meta_data_id: edit.metaDataId, step: edit.step },
        LIMITS,
      );
      expect(read?.code, edit.script).toBe(edit.code);
    }
    // Only the addressed code differs: put the old code back and it is the old definition.
    const steps =
      made.channel.sourceConnector.transformer.elements[
        'com.mirth.connect.plugins.javascriptstep.JavaScriptStep'
      ];
    expect(steps[0]?.script).toBe('// new step two');
    expect(steps[1]?.script).toBe('// step one');
    made.channel.deployScript = '// old deploy';
    steps[0]!.script = '// step two';
    made.channel.sourceConnector.filter.elements[0]!.script = 'return true;';
    made.channel.destinationConnectors.connector[0]!.properties.script = '// dest script';
    expect(made).toEqual(channel());
    // Planted passwords arrive unchanged.
    const again = applyChannelEdits(text(), edits);
    expect(again).toContain(PASS_A);
    expect(again).toContain(PASS_B);
  });

  it('fails with a fixed code for an address that does not exist or holds no script', () => {
    const missing = [
      { script: 'transformer_step', metaDataId: 0, step: 9, code: 'x' },
      { script: 'transformer_step', metaDataId: 7, step: 0, code: 'x' },
      { script: 'filter_rule', metaDataId: 1, step: 0, code: 'x' },
      { script: 'response_transformer_step', metaDataId: 1, step: 0, code: 'x' },
      { script: 'connector_script', metaDataId: 0, code: 'x' },
    ];
    for (const edit of missing) {
      expect(
        thrown(() => applyChannelEdits(text(), [edit])),
        JSON.stringify(edit),
      ).toBe('edit_target_missing');
    }
    // A mapper-style step: its code is only composed for display, there is no script to write.
    expect(
      thrown(() =>
        applyChannelEdits(text(), [
          { script: 'transformer_step', metaDataId: 0, step: 2, code: 'x' },
        ]),
      ),
    ).toBe('edit_target_not_code');
    expect(thrown(() => applyChannelEdits('not json', []))).toBe('bad_definition');
    // No error carries code or any part of the definition.
    try {
      applyChannelEdits(text(), [{ script: 'filter_rule', metaDataId: 9, step: 0, code: 'MARK' }]);
    } catch (error) {
      expect(String(error)).not.toContain('MARK');
      expect(String(error)).not.toContain(PASS_A);
    }
  });
});

describe('applyTemplateEdit', () => {
  it('replaces the code only', () => {
    const before = {
      codeTemplate: {
        id: TEMPLATE,
        name: 'made-up',
        revision: 2,
        properties: { type: 'FUNCTION', code: 'old' },
      },
    };
    const made = JSON.parse(applyTemplateEdit(JSON.stringify(before), 'new code'));
    expect(made.codeTemplate.properties.code).toBe('new code');
    made.codeTemplate.properties.code = 'old';
    expect(made).toEqual(before);
    expect(
      thrown(() => applyTemplateEdit(JSON.stringify({ codeTemplate: { id: TEMPLATE } }), 'x')),
    ).toBe('edit_target_not_code');
  });
});

describe('runDefinitionUpdate for a code template', () => {
  const stored = (revision: number) =>
    JSON.stringify({ codeTemplate: { id: TEMPLATE, revision, properties: { code: 'new' } } });
  function transport(revision: number, put: { status: number; body: string }) {
    const calls: RequestSpec[] = [];
    return {
      calls,
      call: (request: RequestSpec) => {
        // Every call is one the gateway's gate allows.
        new RuntimeAllowList().check(request);
        calls.push(request);
        return Promise.resolve(
          request.method === 'GET'
            ? {
                status: 200,
                // M20: a template is read as XML. The read after the PUT finds what was sent.
                body: definitionXmlOf(JSON.parse(stored(revision))),
              }
            : put,
        );
      },
    };
  }
  const run = (t: ReturnType<typeof transport>, expected: number) =>
    runDefinitionUpdate(
      t as never,
      { kind: 'code_template', id: TEMPLATE },
      stored(1),
      { maxDefinitionBytes: 1_000_000 },
      expected,
    );

  it('reads the revision, then PUTs once with no query and the revision just read', async () => {
    const t = transport(5, { status: 200, body: '{"boolean":true}' });
    expect(await run(t, 5)).toEqual({ updated: true, revision: 5 });
    // M20: the PUT is XML, and the template is read once more after it.
    expect(t.calls.map((c) => `${c.method} ${c.path}`)).toEqual([
      `GET /api/codeTemplates/${TEMPLATE}`,
      `PUT /api/codeTemplates/${TEMPLATE}`,
      `GET /api/codeTemplates/${TEMPLATE}`,
    ]);
    const put = t.calls[1];
    expect(put?.query ?? {}).toEqual({});
    expect(put?.body?.kind).toBe('code-template-xml');
    expect(JSON.parse(definitionXmlToJson(put?.body?.text ?? '', 1e6)).codeTemplate.revision).toBe(
      5,
    );
  });

  it('sends nothing for a stale revision; the engine’s false and 409 are conflicts', async () => {
    const stale = transport(6, { status: 200, body: '{"boolean":true}' });
    expect(await run(stale, 5)).toEqual({ updated: false, revision: 6 });
    expect(stale.calls.filter((c) => c.method === 'PUT')).toEqual([]);
    expect((await run(transport(5, { status: 200, body: '{"boolean":false}' }), 5)).updated).toBe(
      false,
    );
    expect((await run(transport(5, { status: 409, body: 'made-up engine text' }), 5)).updated).toBe(
      false,
    );
    // M20 U8b: after a 5xx the engine may have stored it: never "nothing was saved".
    await expect(
      run(transport(5, { status: 500, body: 'made-up engine text' }), 5),
    ).rejects.toThrow(/^rollback: save_unverified$/);
    await expect(
      run(transport(5, { status: 400, body: 'made-up engine text' }), 5),
    ).rejects.toThrow(/^rollback: engine_error$/);
  });

  it('never overwrites another template', async () => {
    const t = transport(5, { status: 200, body: '{"boolean":true}' });
    await expect(
      runDefinitionUpdate(
        t as never,
        { kind: 'code_template', id: ID },
        stored(1),
        { maxDefinitionBytes: 1_000_000 },
        5,
      ),
    ).rejects.toThrow(/bad_definition/);
    expect(t.calls).toEqual([]);
  });
});

describe('the runtime allow-list entry of the code template update', () => {
  const gate = new RuntimeAllowList();
  const body = { kind: 'code-template-xml' as const, text: '<codeTemplate/>' };
  const path = `/api/codeTemplates/${TEMPLATE}`;
  it('allows the PUT with no query and refuses every other form', () => {
    expect(gate.check({ method: 'PUT', path, body }).id).toBe('update-code-template');
    const refused: RequestSpec[] = [
      { method: 'PUT', path, body, query: { override: 'true' } },
      { method: 'PUT', path, body, query: { override: 'false' } },
      { method: 'PUT', path },
      {
        method: 'PUT',
        path,
        body: { kind: 'channel-json' as unknown as 'channel-xml', text: '{}' },
      },
      { method: 'PUT', path: '/api/codeTemplates/not-a-uuid', body },
      { method: 'PUT', path: '/api/codeTemplates', body },
      { method: 'DELETE', path },
      { method: 'POST', path, body },
      { method: 'PUT', path: `/api/channels/${ID}`, body },
    ];
    for (const request of refused) {
      expect(() => gate.check(request), JSON.stringify(request)).toThrow(RuntimeAllowListError);
    }
  });
});
