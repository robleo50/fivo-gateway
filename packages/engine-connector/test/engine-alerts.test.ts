import { describe, expect, it } from 'vitest';
import type { RequestSpec } from '../src/allowlist';
import type { ReadTransport } from '../src/reads/run';
import { ReadError } from '../src/reads/errors';
import { RuntimeAllowList, RuntimeAllowListError } from '../src/runtime-allowlist';
import {
  engineAlertBodyFits,
  EngineAlertError,
  engineAlertOfXml,
  engineAlertSha256,
  mergeEngineAlertXml,
  parseEngineAlertBackup,
  runEngineAlertBackup,
  runEngineAlertCreate,
  runEngineAlertRead,
  runEngineAlertRollback,
  runEngineAlertSetEnabled,
  runEngineAlertUpdate,
} from '../src/engine-alerts';
import type { EngineAlertValue } from '../src/engine-alerts';

// M20 U8c, slice 4: one engine alert on the gateway's side. A fake engine behind the real
// allow-list. The alert's text is what a Mirth 4.5.2 answered for a made-up alert (22 Dec
// 2026), with an element planted that no model knows. Every value is made up.

const LIMITS = { maxAnswerBytes: 1024 * 1024 };
const ID = '11111111-2222-4333-8444-555555555555';
const OTHER_ID = '99999999-2222-4333-8444-555555555555';
const CH1 = 'aaaaaaaa-0000-4000-8000-000000000001';
const CH2 = 'aaaaaaaa-0000-4000-8000-000000000002';
const CH3 = 'aaaaaaaa-0000-4000-8000-000000000003';
const PLANTED = `  <properties>
    <entry>
      <string>planted key</string>
      <string>planted value kept</string>
    </entry>
  </properties>
  <laterVersionThing kept="yes"><inner>an element no model knows</inner></laterVersionThing>`;

const alertXml = (
  id = ID,
  name = 'Night watch é',
  enabled = false,
): string => `<alertModel version="4.5.2">
  <id>${id}</id>
  <name>${name}</name>
  <enabled>${enabled}</enabled>
  <trigger class="defaultTrigger" version="4.5.2">
    <alertChannels version="4.5.2">
      <newChannelSource>true</newChannelSource>
      <newChannelDestination>false</newChannelDestination>
      <enabledChannels>
        <string>${CH1}</string>
      </enabledChannels>
      <disabledChannels>
        <string>${CH2}</string>
      </disabledChannels>
      <partialChannels>
        <entry>
          <string>${CH3}</string>
          <alertConnectors>
            <enabledConnectors>
              <null/>
              <int>0</int>
              <int>2</int>
            </enabledConnectors>
            <disabledConnectors>
              <int>1</int>
            </disabledConnectors>
          </alertConnectors>
        </entry>
      </partialChannels>
    </alertChannels>
    <errorEventTypes>
      <errorEventType>ANY</errorEventType>
      <errorEventType>FILTER</errorEventType>
    </errorEventTypes>
    <regex>made up pattern &amp; more</regex>
  </trigger>
  <actionGroups>
    <alertActionGroup version="4.5.2">
      <actions>
        <alertAction version="4.5.2">
          <protocol>Email</protocol>
          <recipient>first.person@example.test</recipient>
        </alertAction>
        <alertAction version="4.5.2">
          <protocol>User</protocol>
          <recipient>1</recipient>
        </alertAction>
      </actions>
      <subject>made up subject</subject>
      <template>line one
line two</template>
    </alertActionGroup>
  </actionGroups>
${PLANTED}
</alertModel>`;

const CONTENT: EngineAlertValue = {
  name: 'Night watch é',
  channels: {
    new_channel_source: true,
    new_channel_destination: false,
    enabled: [CH1],
    disabled: [CH2],
    partial: [{ channel_id: CH3, enabled_connectors: [null, 0, 2], disabled_connectors: [1] }],
  },
  error_types: ['ANY', 'FILTER'],
  pattern: 'made up pattern & more',
  actions: [
    { kind: 'Email', recipient: 'first.person@example.test' },
    { kind: 'User', recipient: '1' },
  ],
  subject: 'made up subject',
  body: 'line one\nline two',
};

type Fault =
  | 'none'
  | 'status_400'
  | 'status_500'
  | 'no_answer'
  | 'question_marks'
  | 'drops_properties'
  | 'read_back_fails'
  | 'switch_renames';

class FakeEngine implements ReadTransport {
  readonly alerts = new Map<string, string>([[ID, alertXml()]]);
  readonly calls: RequestSpec[] = [];
  /** Every write that reached the engine: method, path and the exact body. */
  readonly writes: { method: string; path: string; body: string | undefined }[] = [];
  fault: Fault = 'none';
  failReads = false;
  readonly #gate = new RuntimeAllowList();

  async call(spec: RequestSpec): Promise<{ status: number; body: string }> {
    // The real gate: what it refuses never reaches the engine.
    this.#gate.check(spec);
    this.calls.push(spec);
    const one = /^\/api\/alerts\/([0-9a-f-]{36})(\/_enable|\/_disable)?$/.exec(spec.path);
    if (spec.method === 'GET') {
      if (this.failReads) return { status: 503, body: '' };
      if (spec.path === '/api/server/version') return { status: 200, body: '4.5.2' };
      if (spec.path === '/api/alerts') {
        return { status: 200, body: `<list>\n${[...this.alerts.values()].join('\n')}\n</list>` };
      }
      const held = one ? this.alerts.get(one[1] as string) : undefined;
      return held === undefined ? { status: 404, body: '' } : { status: 200, body: held };
    }
    this.writes.push({ method: spec.method, path: spec.path, body: spec.body?.text });
    if (this.fault === 'status_400') return { status: 400, body: 'made up refusal text' };
    if (this.fault === 'status_500') return { status: 500, body: 'made up fault text' };
    if (one?.[2] !== undefined) {
      const held = this.alerts.get(one[1] as string);
      if (held === undefined) return { status: 404, body: '' };
      let next = held.replace(
        /<enabled>\w+<\/enabled>/,
        `<enabled>${one[2] === '/_enable'}</enabled>`,
      );
      if (this.fault === 'switch_renames') next = next.replace(/<name>[^<]*</, '<name>renamed<');
      this.alerts.set(one[1] as string, next);
      return { status: 204, body: '' };
    }
    // As the engine: the alert of the body's id is written, whatever the path says (A4).
    let body = spec.body?.text ?? '';
    const id = /<id>([^<]+)<\/id>/.exec(body)?.[1] as string;
    const name = /<name>([^<]*)<\/name>/.exec(body)?.[1];
    for (const [otherId, other] of this.alerts) {
      if (otherId !== id && /<name>([^<]*)<\/name>/.exec(other)?.[1] === name) {
        return { status: 500, body: 'An alert with that name already exists.' };
      }
    }
    // eslint-disable-next-line no-control-regex
    if (this.fault === 'question_marks') body = body.replace(/[^\x00-\x7f]/g, '?');
    if (this.fault === 'drops_properties')
      body = body.replace(/<properties>[^]*<\/properties>/, '<properties/>');
    this.alerts.set(id, body);
    if (this.fault === 'read_back_fails') this.failReads = true;
    if (this.fault === 'no_answer') throw new Error('socket hang up');
    return { status: 204, body: '' };
  }
}

const expectedOf = (engine: FakeEngine, id = ID) => {
  const xml = engine.alerts.get(id) as string;
  return { sha256: engineAlertSha256(xml), viewSha256: engineAlertOfXml(xml).digest };
};
const code = async (run: Promise<unknown>): Promise<string> =>
  run.then(
    () => 'no error',
    (error: unknown) =>
      error instanceof EngineAlertError
        ? [error.code, ...error.fields].join(' ')
        : error instanceof ReadError
          ? `read ${error.code}`
          : String(error),
  );

describe('read.engine_alert and its backup (task 4.1)', () => {
  it('answers the named fields, the count of properties and a digest; never a property', async () => {
    const engine = new FakeEngine();
    const read = await runEngineAlertRead(engine, ID, LIMITS);
    expect(read).toMatchObject({
      id: ID,
      name: 'Night watch é',
      enabled: false,
      editable: true,
      reason: null,
      content: CONTENT,
      properties_kept: 1,
    });
    expect(read.digest).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify(read)).not.toMatch(/planted|no model knows/);
    // The view digest does not move when only a property does; the full digest does.
    const moved = alertXml().replace('planted value kept', 'another value');
    expect(engineAlertOfXml(moved).digest).toBe(read.digest);
    expect(engineAlertSha256(moved)).not.toBe(engineAlertSha256(alertXml()));
    const backup = parseEngineAlertBackup(await runEngineAlertBackup(engine, ID, LIMITS));
    expect(backup).toEqual({ id: ID, xml: alertXml() });
    expect(await code(runEngineAlertRead(engine, OTHER_ID, LIMITS))).toBe('read not_found');
  });

  it('an alert of another shape answers editable false with its reason', () => {
    const trigger = alertXml().replace('class="defaultTrigger"', 'class="somePluginTrigger"');
    expect(engineAlertOfXml(trigger)).toMatchObject({
      editable: false,
      reason: 'other_trigger',
      content: null,
      properties_kept: 1,
    });
    const group = /<alertActionGroup[^]*<\/alertActionGroup>/.exec(alertXml())?.[0] as string;
    const two = alertXml().replace(group, `${group}${group}`);
    expect(engineAlertOfXml(two)).toMatchObject({ editable: false, reason: 'action_groups' });
    const odd = alertXml().replace('<protocol>User</protocol>', '<protocol>Pager</protocol>');
    expect(engineAlertOfXml(odd)).toMatchObject({ editable: false, reason: 'other_shape' });
    for (const bad of ['<!DOCTYPE a>' + alertXml(), '<?xml version="1.0"?>' + alertXml(), '<a/>']) {
      expect(() => engineAlertOfXml(bad)).toThrow(EngineAlertError);
    }
  });
});

describe('the gate (task 4.3)', () => {
  const gate = new RuntimeAllowList();
  const body = (text: string) => ({ kind: 'engine-alert-xml' as const, text });
  it('lets the four writes and the read through, and no DELETE on any alert path', () => {
    expect(
      gate.check({ method: 'PUT', path: `/api/alerts/${ID}`, body: body(alertXml()) }).id,
    ).toBe('update-engine-alert');
    expect(gate.check({ method: 'POST', path: '/api/alerts', body: body(alertXml()) }).id).toBe(
      'create-engine-alert',
    );
    expect(gate.check({ method: 'POST', path: `/api/alerts/${ID}/_enable` }).id).toBe(
      'enable-engine-alert',
    );
    expect(gate.check({ method: 'POST', path: `/api/alerts/${ID}/_disable` }).id).toBe(
      'disable-engine-alert',
    );
    expect(gate.check({ method: 'GET', path: `/api/alerts/${ID}` }).id).toBe('read-alert-xml');
    expect(gate.check({ method: 'GET', path: '/api/alerts', accept: 'application/xml' }).id).toBe(
      'read-alerts-xml',
    );
    const refused: RequestSpec[] = [
      { method: 'DELETE', path: `/api/alerts/${ID}` } as unknown as RequestSpec,
      { method: 'DELETE', path: '/api/alerts' } as unknown as RequestSpec,
      { method: 'DELETE', path: `/api/alerts/${ID}/_enable` } as unknown as RequestSpec,
      // The id of the path is not the id of the body (A4).
      { method: 'PUT', path: `/api/alerts/${OTHER_ID}`, body: body(alertXml()) },
      // Not XML: the engine's JSON form loses characters (A10).
      {
        method: 'PUT',
        path: `/api/alerts/${ID}`,
        body: { kind: 'channel-xml', text: alertXml() },
      } as RequestSpec,
      { method: 'PUT', path: `/api/alerts/${ID}` },
      { method: 'POST', path: '/api/alerts', body: body(`<!DOCTYPE alertModel>${alertXml()}`) },
      {
        method: 'POST',
        path: '/api/alerts',
        body: body(`<!DOCTYPE a [<!ENTITY e "x">]>${alertXml()}`),
      },
      { method: 'POST', path: '/api/alerts', body: body('{"alertModel":{}}') },
      { method: 'POST', path: '/api/alerts', query: { override: 'true' }, body: body(alertXml()) },
      { method: 'POST', path: `/api/alerts/${ID}/_enable`, body: body(alertXml()) },
      { method: 'POST', path: '/api/alerts/not-an-id/_enable' },
    ];
    for (const spec of refused) expect(() => gate.check(spec)).toThrow(RuntimeAllowListError);
    expect(engineAlertBodyFits(alertXml(), `/api/alerts/${ID}`)).toBe(true);
  });
});

describe('the merge (task 4.4)', () => {
  it('a new name: the body is the engine’s own text with one element changed, byte for byte', async () => {
    const engine = new FakeEngine();
    const before = engine.alerts.get(ID) as string;
    let sent = '';
    const answer = await runEngineAlertUpdate(
      engine,
      ID,
      { ...CONTENT, name: 'Night watch für Zoë' },
      expectedOf(engine),
      LIMITS,
      { onBody: (xml) => (sent = xml) },
    );
    const after = engine.alerts.get(ID) as string;
    process.stdout.write(
      `--- the engine's XML before\n${before}\n--- the body sent\n${sent}\n--- the XML read back\n${after}\n`,
    );
    expect(sent).toBe(
      before.replace('<name>Night watch é</name>', '<name>Night watch für Zoë</name>'),
    );
    expect(engine.writes).toEqual([{ method: 'PUT', path: `/api/alerts/${ID}`, body: sent }]);
    // Every other byte: what stands before and after the one element is the engine's own.
    const at = before.indexOf('<name>');
    const end = before.indexOf('</name>') + '</name>'.length;
    expect(Buffer.from(sent.slice(0, at))).toEqual(Buffer.from(before.slice(0, at)));
    expect(Buffer.from(sent.slice(sent.indexOf('</name>') + 7))).toEqual(
      Buffer.from(before.slice(end)),
    );
    expect(sent).toContain(PLANTED);
    expect(after).toBe(sent);
    expect(answer).toEqual({ updated: true, viewSha256: engineAlertOfXml(after).digest });
  });

  it('every named field changed: the properties and the unknown element go back unchanged', async () => {
    const engine = new FakeEngine();
    engine.alerts.set(ID, alertXml(ID, 'Night watch é', true));
    const wanted: EngineAlertValue = {
      name: 'Day watch',
      channels: {
        new_channel_source: true,
        new_channel_destination: true,
        enabled: [],
        disabled: [],
        partial: [],
      },
      error_types: ['ANY'],
      pattern: '',
      actions: [
        { kind: 'Email', recipient: 'second.person@example.test' },
        { kind: 'Channel', recipient: CH2 },
      ],
      subject: 'a new <subject> & more',
      body: 'first\r\nsecond',
    };
    let sent = '';
    await runEngineAlertUpdate(engine, ID, wanted, expectedOf(engine), LIMITS, {
      onBody: (xml) => (sent = xml),
    });
    expect(sent).toContain(PLANTED);
    // An update never changes the switch.
    expect(sent).toContain('<enabled>true</enabled>');
    expect(engineAlertOfXml(sent)).toMatchObject({
      enabled: true,
      content: wanted,
      properties_kept: 1,
    });
    // A field the engine has no element for goes in before its parent's close tag.
    const bare = alertXml()
      .replace(/\s*<regex>[^<]*<\/regex>/, '')
      .replace(/\s*<subject>[^<]*<\/subject>/, '');
    const filled = mergeEngineAlertXml(bare, {
      ...CONTENT,
      pattern: 'new pattern',
      subject: 'new subject',
    });
    expect(filled).toContain('<regex>new pattern</regex></trigger>');
    expect(filled).toContain('<subject>new subject</subject></alertActionGroup>');
    expect(mergeEngineAlertXml(bare, { ...CONTENT, pattern: '', subject: '' })).toBe(bare);
  });
});

describe('update, switch and create with a fake engine (task 4.5)', () => {
  const renamed = { ...CONTENT, name: 'Night watch für Zoë' };

  it('a name that is taken, an id that exists on create, and a create that is always off', async () => {
    const engine = new FakeEngine();
    engine.alerts.set(OTHER_ID, alertXml(OTHER_ID, 'Taken name'));
    expect(
      await code(
        runEngineAlertUpdate(
          engine,
          ID,
          { ...CONTENT, name: 'taken NAME' },
          expectedOf(engine),
          LIMITS,
        ),
      ),
    ).toBe('name_taken');
    expect(await code(runEngineAlertCreate(engine, ID, renamed, LIMITS))).toBe('alert_exists');
    const NEW = '22222222-2222-4333-8444-555555555555';
    expect(
      await code(runEngineAlertCreate(engine, NEW, { ...CONTENT, name: 'Taken name' }, LIMITS)),
    ).toBe('name_taken');
    expect(engine.writes).toEqual([]);
    let sent = '';
    const made = await runEngineAlertCreate(engine, NEW, renamed, LIMITS, {
      onBody: (xml) => (sent = xml),
    });
    expect(engine.writes).toEqual([{ method: 'POST', path: '/api/alerts', body: sent }]);
    expect(sent).toContain(`<alertModel version="4.5.2"><id>${NEW}</id>`);
    expect(sent).toContain('<enabled>false</enabled>');
    expect(engineAlertOfXml(sent)).toMatchObject({
      id: NEW,
      enabled: false,
      content: renamed,
      properties_kept: 0,
    });
    expect(made.updated).toBe(true);
  });

  it('moved: another state than the backup’s or the one edited from, and nothing is sent', async () => {
    const engine = new FakeEngine();
    const expected = expectedOf(engine);
    engine.alerts.set(ID, alertXml().replace('planted value kept', 'changed behind the back'));
    expect(await runEngineAlertUpdate(engine, ID, renamed, expected, LIMITS)).toEqual({
      updated: false,
    });
    expect(await runEngineAlertSetEnabled(engine, ID, true, expected, LIMITS)).toEqual({
      updated: false,
    });
    engine.alerts.set(ID, alertXml(ID, 'Renamed on the engine'));
    expect(await runEngineAlertUpdate(engine, ID, renamed, expected, LIMITS)).toEqual({
      updated: false,
    });
    expect(engine.writes).toEqual([]);
    engine.alerts.delete(ID);
    expect(await code(runEngineAlertUpdate(engine, ID, renamed, expected, LIMITS))).toBe(
      'not_found',
    );
  });

  it('every end of a write', async () => {
    const ends: [Fault, string][] = [
      ['none', 'no error'],
      ['status_400', 'engine_error'],
      ['status_500', 'save_unverified'],
      ['no_answer', 'save_unverified'],
      ['question_marks', 'stored_differs name'],
      ['drops_properties', 'stored_differs other'],
      ['read_back_fails', 'save_unverified'],
    ];
    for (const [fault, end] of ends) {
      const engine = new FakeEngine();
      engine.fault = fault;
      expect([
        fault,
        await code(runEngineAlertUpdate(engine, ID, renamed, expectedOf(engine), LIMITS)),
      ]).toEqual([fault, end]);
      expect(engine.writes).toHaveLength(1);
    }
    const engine = new FakeEngine();
    expect(
      await code(
        runEngineAlertUpdate(
          engine,
          ID,
          { ...CONTENT, subject: 'a\u0001b' },
          expectedOf(engine),
          LIMITS,
        ),
      ),
    ).toBe('forbidden_character');
    expect(
      await code(
        runEngineAlertUpdate(
          engine,
          ID,
          { ...CONTENT, extra: 1 } as never,
          expectedOf(engine),
          LIMITS,
        ),
      ),
    ).toBe('bad_definition');
    expect(engine.calls).toEqual([]);
  });

  it('the switch is the engine’s own call and changes nothing else', async () => {
    const engine = new FakeEngine();
    const on = await runEngineAlertSetEnabled(engine, ID, true, expectedOf(engine), LIMITS);
    expect(engine.writes).toEqual([
      { method: 'POST', path: `/api/alerts/${ID}/_enable`, body: undefined },
    ]);
    expect(engine.alerts.get(ID)).toBe(alertXml(ID, 'Night watch é', true));
    expect(on.viewSha256).toBe(engineAlertOfXml(alertXml(ID, 'Night watch é', true)).digest);
    await runEngineAlertSetEnabled(engine, ID, false, expectedOf(engine), LIMITS);
    expect(engine.writes[1]?.path).toBe(`/api/alerts/${ID}/_disable`);
    expect(engine.alerts.get(ID)).toBe(alertXml());
    engine.fault = 'switch_renames';
    expect(await code(runEngineAlertSetEnabled(engine, ID, true, expectedOf(engine), LIMITS))).toBe(
      'stored_differs name',
    );
    // An alert of another shape: never switched on, and switched off with the same proof.
    const odd = new FakeEngine();
    const shape = (enabled: boolean) =>
      alertXml(ID, 'Odd one', enabled).replace(
        'class="defaultTrigger"',
        'class="somePluginTrigger"',
      );
    odd.alerts.set(ID, shape(false));
    expect(await code(runEngineAlertSetEnabled(odd, ID, true, expectedOf(odd), LIMITS))).toBe(
      'alert_not_editable',
    );
    expect(await code(runEngineAlertUpdate(odd, ID, renamed, expectedOf(odd), LIMITS))).toBe(
      'alert_not_editable',
    );
    expect(odd.writes).toEqual([]);
    odd.alerts.set(ID, shape(true));
    expect((await runEngineAlertSetEnabled(odd, ID, false, expectedOf(odd), LIMITS)).updated).toBe(
      true,
    );
    expect(odd.alerts.get(ID)).toBe(shape(false));
  });
});

describe('rollback (task 4.6)', () => {
  it('of an update and of a switch: the stored text goes back whole, under the same id', async () => {
    const engine = new FakeEngine();
    const backup = await runEngineAlertBackup(engine, ID, LIMITS);
    await runEngineAlertUpdate(
      engine,
      ID,
      { ...CONTENT, name: 'Changed', pattern: '' },
      expectedOf(engine),
      LIMITS,
    );
    await runEngineAlertSetEnabled(engine, ID, true, expectedOf(engine), LIMITS);
    expect(engine.alerts.get(ID)).not.toBe(alertXml());
    const pre = expectedOf(engine).sha256;
    expect(await runEngineAlertRollback(engine, ID, backup, 'f'.repeat(64), LIMITS)).toEqual({
      updated: false,
    });
    const back = await runEngineAlertRollback(engine, ID, backup, pre, LIMITS);
    expect(engine.writes.at(-1)).toEqual({
      method: 'PUT',
      path: `/api/alerts/${ID}`,
      body: alertXml(),
    });
    expect(engine.alerts.get(ID)).toBe(alertXml());
    expect(back).toEqual({ updated: true, viewSha256: engineAlertOfXml(alertXml()).digest });
    // A backup of another alert, or one that is not a backup, is never written.
    expect(await code(runEngineAlertRollback(engine, OTHER_ID, backup, pre, LIMITS))).toBe(
      'bad_definition',
    );
    expect(await code(runEngineAlertRollback(engine, ID, '{"engineAlert":{}}', pre, LIMITS))).toBe(
      'bad_definition',
    );
    engine.fault = 'question_marks';
    await runEngineAlertSetEnabled(engine, ID, true, expectedOf(engine), LIMITS);
    expect(
      await code(runEngineAlertRollback(engine, ID, backup, expectedOf(engine).sha256, LIMITS)),
    ).toBe('stored_differs name');
  });
});
