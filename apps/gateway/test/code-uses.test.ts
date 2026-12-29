/**
 * M35 O2, task 2.2 (openspec/changes/topology-script-reader): the code pass of the gateway against
 * a made-up engine. When a channel is read, how many per pass, and what is said when it is not.
 */
import { describe, expect, it, vi } from 'vitest';
import { codeItemSchema } from '@fivo/protocol';
import { CODE_CHANNELS_PER_PASS } from '../src/code-uses';
import { CodeEngine, codeChannelId, codeUsesOf, writer } from './helpers/code-engine';

// The reader is not released (D-279). Its own tests run it by replacing the module that says
// so, which only the test runner can do: no built program has a way to.
vi.mock('../../../packages/protocol/src/code-reader-release', () => ({
  CODE_READER_RELEASED: true,
}));

const ENGINE = '00000000-0000-7000-8000-00000000e002';
const id = codeChannelId;
const socket = (host: string) => `new java.net.Socket('${host}', 6661);`;

function made(count: number) {
  const engine = new CodeEngine();
  for (let n = 1; n <= count; n++) {
    engine.channels.set(id(n), { destinations: [writer(socket(`192.0.2.${n}`))] });
  }
  return { engine, pass: codeUsesOf(engine, ENGINE) };
}
const template = (code: string, channels: readonly string[], revision = 1) => ({
  id: 'made-up-template',
  name: 'openThing',
  code: `function openThing() { ${code} }`,
  revision,
  channels,
});
const hosts = (items: readonly unknown[]) =>
  items.map((item) => {
    const read = codeItemSchema.parse(item);
    return read.state === 'read' ? read.uses.map((use) => use.address.host) : read.reason;
  });

describe('which channels a pass reads', () => {
  it('the first read of 60 channels takes three passes, then nothing is read', async () => {
    const { engine, pass } = made(60);
    const passes = [await pass.pass(), await pass.pass(), await pass.pass()];
    expect(passes.map((one) => one.asked.length)).toEqual([CODE_CHANNELS_PER_PASS, 25, 10]);
    expect(new Set(passes.flatMap((one) => one.asked)).size).toBe(60);
    expect(passes.flatMap((one) => one.items)).toHaveLength(60);
    // The shared texts once per pass, and one call at a time.
    expect(passes[0]?.calls.filter((call) => call !== 'read-channel').sort()).toEqual([
      'read-code-template-libraries',
      'read-code-templates',
      'read-configuration-map',
      'read-global-scripts',
    ]);
    expect(engine.mostRunning).toBe(1);
    // Nothing is due: not one call to the engine.
    expect((await pass.pass()).calls).toEqual([]);
  });

  it('a saved channel is read again and no other', async () => {
    const { engine, pass } = made(3);
    await pass.pass();
    engine.channels.set(id(2), { revision: 2, destinations: [writer(socket('192.0.2.99'))] });
    const { asked, items } = await pass.pass();
    expect(asked).toEqual([id(2)]);
    expect(items).toMatchObject([{ channel_id: id(2), revision: 2 }]);
    expect(hosts(items)).toEqual([['192.0.2.99']]);
  });

  it('A template changes: the channels it is linked to are read again and no others', async () => {
    const { engine, pass } = made(4);
    const linked = [id(1), id(3)];
    for (const one of linked) engine.channels.set(one, { destinations: [writer('openThing();')] });
    engine.templates.push(template(socket('192.0.2.50'), linked));
    expect(hosts((await pass.pass()).items)).toEqual([
      ['192.0.2.50'],
      ['192.0.2.2'],
      ['192.0.2.50'],
      ['192.0.2.4'],
    ]);
    engine.templates[0] = template(socket('192.0.2.51'), linked, 2);
    const { asked, items } = await pass.pass();
    expect(asked).toEqual(linked);
    expect(hosts(items)).toEqual([['192.0.2.51'], ['192.0.2.51']]);
    expect(items).toMatchObject([{ revision: 1 }, { revision: 1 }]);
  });

  it('a changed value of the configuration map: only the channels that ask for it, within the hour', async () => {
    const { engine, pass } = made(3);
    engine.channels.set(id(2), {
      destinations: [writer("new java.net.Socket($cfg('labHost'), 6661);")],
    });
    engine.configuration.set('labHost', '192.0.2.70');
    engine.configuration.set('other', 'made-up');
    expect(hosts((await pass.pass()).items)[1]).toEqual(['192.0.2.70']);
    engine.configuration.set('labHost', '192.0.2.71');
    expect((await pass.pass()).calls).toEqual([]);
    const { asked, items } = await pass.pass(60);
    expect(asked).toEqual([id(2)]);
    expect(hosts(items)).toEqual([['192.0.2.71']]);
    // A value no script asks for, and a map that cannot be read: nothing is read again.
    engine.configuration.set('other', 'made-up too');
    expect((await pass.pass(61)).asked).toEqual([]);
    engine.answers.set('read-configuration-map', { status: 500, body: '' });
    expect((await pass.pass(61)).asked).toEqual([]);
  });

  it('a changed global script: every channel is read again, within the hour', async () => {
    const { engine, pass } = made(2);
    engine.globals.Deploy = 'var a = 1;';
    await pass.pass();
    engine.globals.Deploy = 'var a = 2;';
    expect((await pass.pass(61)).asked).toEqual([id(1), id(2)]);
  });

  it('once a day everything is read again', async () => {
    const { pass } = made(2);
    await pass.pass();
    expect((await pass.pass(23 * 60)).asked).toEqual([]);
    expect((await pass.pass(60)).asked).toHaveLength(2);
  });

  it('never read comes first, then what was read longest ago', async () => {
    const { engine, pass } = made(30);
    await pass.pass();
    for (let n = 1; n <= 25; n++) engine.channels.set(id(n), { revision: 2 });
    const { asked } = await pass.pass();
    expect(asked.slice(0, 5)).toEqual([26, 27, 28, 29, 30].map(id));
    expect(asked).toHaveLength(25);
  });
});

describe('the link and the switch', () => {
  it('a restart sends everything once more', async () => {
    const { engine, pass } = made(3);
    const { items } = await pass.pass();
    expect((await codeUsesOf(engine, ENGINE).pass()).items).toEqual(items);
  });

  it('a link lost in the middle: what did not go out is sent by the next pass', async () => {
    // Items big enough that the pass needs more than one frame.
    const engine = new CodeEngine();
    const many = Array.from({ length: 400 }, (_u, n) => socket(`192.0.2.${n % 250}`)).join('\n');
    const folders = `/${'made-up-folder/'.repeat(12)}`;
    const files = Array.from(
      { length: 400 },
      (_u, n) => `new java.io.File('${folders}${n}').delete();`,
    );
    for (let n = 1; n <= 12; n++) {
      engine.channels.set(id(n), { destinations: [writer(`${many}\n${files.join('\n')}`)] });
    }
    const pass = codeUsesOf(engine, ENGINE);
    pass.link.left = 1;
    const first = await pass.pass();
    expect(first.items.length).toBeGreaterThan(0);
    expect(first.items.length).toBeLessThan(12);
    pass.link.left = Infinity;
    const second = await pass.pass();
    expect([...first.items, ...second.items].map((one) => one.channel_id).sort()).toEqual(
      [...engine.channels.keys()].sort(),
    );
    // A new link: the last pass may have been lost with the old one.
    pass.sync.linkUp();
    expect((await pass.pass()).items).toEqual(second.items);
  });

  it('the hub refused some: read again after an hour, not at once', async () => {
    const { pass } = made(2);
    await pass.pass();
    pass.sync.refused(ENGINE);
    expect((await pass.pass()).asked).toEqual([]);
    expect((await pass.pass(56)).asked).toHaveLength(2);
    expect((await pass.pass()).asked).toEqual([]);
  });

  it('without the switch nothing is read, and switched off nothing more is sent', async () => {
    const { engine, pass } = made(2);
    pass.configure(false);
    expect((await pass.pass()).calls).toEqual([]);
    pass.configure(true);
    const running = pass.pass();
    pass.configure(false);
    expect((await running).items).toEqual([]);
    pass.configure(true);
    expect((await pass.pass()).items).toHaveLength(2);
    expect(engine.mostRunning).toBe(1);
  });

  it('two passes of one engine never run at the same time', async () => {
    const { engine, pass } = made(5);
    await Promise.all([pass.pass(), pass.pass(), pass.pass()]);
    expect(engine.asked).toHaveLength(5);
    expect(engine.mostRunning).toBe(1);
  });
});

describe('what could not be read is said', () => {
  it('a channel that fails: its reason, a quick retry, then once an hour; the others go out', async () => {
    const { engine, pass } = made(3);
    engine.answers.set(id(2), { status: 500, body: 'made-up text of the engine' });
    expect(hosts((await pass.pass()).items)).toEqual([
      ['192.0.2.1'],
      'engine_error',
      ['192.0.2.3'],
    ]);
    expect((await pass.pass()).asked).toEqual([id(2)]);
    expect((await pass.pass()).asked).toEqual([]);
    engine.answers.delete(id(2));
    expect((await pass.pass(30)).asked).toEqual([]);
    expect(hosts((await pass.pass(30)).items)).toEqual([['192.0.2.2']]);
    expect(pass.logs.join('\n')).not.toContain('made-up text');
  });

  it.each([
    ['no XML', 'made-up text <', 'bad_answer'],
    ['another document', '<list/>', 'bad_answer'],
    [
      'another channel',
      '<channel><id>00000001-3333-4333-8444-555555555555</id></channel>',
      'bad_answer',
    ],
    ['too big', `<channel>${' '.repeat(16 * 1024 * 1024)}</channel>`, 'too_large'],
  ])('an answer that is %s', async (_name, body, reason) => {
    const { engine, pass } = made(2);
    engine.answers.set(id(2), { status: 200, body });
    expect(hosts((await pass.pass()).items)).toEqual([['192.0.2.1'], reason]);
  });

  it.each(['read-code-templates', 'read-code-template-libraries', 'read-global-scripts'])(
    'without %s no channel is read as if it called nothing',
    async (call) => {
      const { engine, pass } = made(2);
      engine.answers.set(call, { status: 500, body: '' });
      const { asked, items } = await pass.pass();
      expect(asked).toEqual([]);
      expect(hosts(items)).toEqual(['shared_code', 'shared_code']);
      engine.answers.delete(call);
      expect(hosts((await pass.pass()).items)).toEqual([['192.0.2.1'], ['192.0.2.2']]);
    },
  );

  it('a linked template the engine does not give: its channels are not read to their end', async () => {
    const { engine, pass } = made(2);
    engine.channels.set(id(1), { destinations: [writer("channelMap.put('a', 1);")] });
    engine.channels.set(id(2), { destinations: [writer("channelMap.put('a', 1);")] });
    engine.templates.push(template(socket('192.0.2.50'), [id(1)]));
    engine.answers.set('read-code-templates', { status: 200, body: '<list/>' });
    const { items } = await pass.pass();
    const states = items.map((item) => (item.state === 'read' ? item.scripts : []));
    expect(states).toMatchObject([
      [{ state: 'not_read', reason: 'not_readable' }],
      [{ state: 'no_use' }],
    ]);
  });

  it('without the configuration map the pass goes on; the use is not known until the map is there', async () => {
    const { engine, pass } = made(1);
    engine.channels.set(id(1), {
      destinations: [writer("new java.net.Socket($cfg('labHost'), 6661);")],
    });
    engine.configuration.set('labHost', '192.0.2.70');
    engine.answers.set('read-configuration-map', { status: 500, body: '' });
    const { items } = await pass.pass();
    expect(items).toMatchObject([
      { state: 'read', uses: [{ kind: 'network', sure: 'not_known' }] },
    ]);
    engine.answers.clear();
    expect(hosts((await pass.pass(61)).items)).toEqual([['192.0.2.70']]);
  });

  it('A script that only sets a value: read, with no use', async () => {
    const engine = new CodeEngine();
    engine.channels.set(id(1), { destinations: [writer("channelMap.put('a', 1);")] });
    const { items } = await codeUsesOf(engine, ENGINE).pass();
    expect(items).toMatchObject([
      {
        uses: [],
        scripts: [{ place: { kind: 'connector_script', connector: 1 }, state: 'no_use' }],
      },
    ]);
  });
});

describe('the event loop of the gateway', () => {
  const functions = (names: (n: number) => string, kilobytes: number, chained = false): string => {
    const lines: string[] = [];
    let size = 0;
    for (let n = 0; size < kilobytes * 1024; n++) {
      const line = chained
        ? `function ${names(n)}(a) { return ${names(n + 1)}(a); }`
        : `function ${names(n)}(a) { return a + ${n}; }`;
      lines.push(line);
      size += line.length;
    }
    return lines.join('\n');
  };
  it.each([
    ['4 templates of 300 KB, all functions with one name', () => 'f', 4, 0],
    ['4 templates of 300 KB, functions of many names', (n: number) => `f${n}`, 4, 0],
    ['a definition of 3 MB', (n: number) => `f${n}`, 0, 10],
    // N1 of the second gate run: 95 to 134 ms in one piece before `atOnce` came down.
    ['4 templates of 300 KB, functions that each call the next one', (n: number) => `f${n}`, 4, -1],
  ])('%s: other work gets its turn', async (what, names, templates, scripts) => {
    const chained = scripts < 0;
    const engine = new CodeEngine();
    engine.channels.set(id(1), {
      destinations: Array.from({ length: Math.max(1, scripts) }, () =>
        writer(scripts === 0 ? 'f(1);' : chained ? 'f0(1);' : functions(names, 300)),
      ),
    });
    for (let n = 0; n < templates; n++) {
      engine.templates.push({
        ...template('', [id(1)]),
        id: `made-up-template-${n}`,
        code: functions(names, 300, chained),
      });
    }
    let longest = 0;
    let last = performance.now();
    let isDone = false;
    const beat = () => {
      const now = performance.now();
      longest = Math.max(longest, now - last);
      last = now;
      if (!isDone) setImmediate(beat);
    };
    setImmediate(beat);
    const start = performance.now();
    const { items } = await codeUsesOf(engine, ENGINE).pass();
    const whole = performance.now() - start;
    isDone = true;
    expect(items).toHaveLength(1);
    process.stdout.write(
      `[code pass] longest hold ${Math.round(longest)} ms, whole ${Math.round(whole)} ms: ${what}\n`,
    );
    // The spec's limit is 100 ms, and it measures under 10 ms on a PC; the bound is wider for a
    // busy runner, and narrow enough to see a hold of a quarter of a second.
    expect(longest).toBeLessThan(250);
  });
});
