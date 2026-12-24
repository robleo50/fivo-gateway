import { describe, expect, it } from 'vitest';
import {
  HIDDEN_PREFIX,
  SAFE_VIEW_LIMITS,
  hiddenMark,
  holdsHiddenMark,
  restoreHidden,
  safeText,
} from './safe-view';
import { PLANTS, SHOWN_IN_A_NAME, leaksIn, plantCode, plantForms } from './safe-view-plants';

// M30 L1: the agent data filter. Every patient here is made up (safe-view-plants.ts).

const KINDS = ['code', 'text', 'name', 'label', 'host'] as const;

describe('the agent data filter', () => {
  it('shows no planted detail, in any form, in any kind of field', () => {
    for (const [n, plant] of PLANTS.entries()) {
      for (const kind of ['text', 'name', 'label', 'host'] as const) {
        for (const form of plantForms(plant)) {
          const shown = safeText(`Result for ${form} received on channel ADT inbound`, kind).text;
          // The one recorded limit: a person's name in words, in the name of a thing.
          const limit = kind === 'name' && SHOWN_IN_A_NAME.includes(form);
          expect(leaksIn(shown), `${plant.detail} as ${kind}: ${shown}`).toEqual(
            limit ? ['quorvath', 'zimbleton'] : [],
          );
          // The plant alone, as the whole field.
          if (!limit) expect(leaksIn(safeText(form, kind).text), `${form} as ${kind}`).toEqual([]);
        }
      }
      // Pasted into code with no quotes: a line that is not code is hidden.
      const pasted = safeText(
        `var m = 1;\nResult for ${plant.value} received\nreturn m;`,
        'code',
      ).text;
      expect(leaksIn(pasted), `${plant.detail} pasted: ${pasted}`).toEqual([]);
      const code = safeText(plantCode(plant, n), 'code').text;
      expect(leaksIn(code), `${plant.detail} in code: ${code}`).toEqual([]);
      // The code itself stays.
      expect(code).toContain(`var v${n} = `);
      expect(code).toContain('logger.info(');
    }
  });

  it('keeps code, HL7 and FHIR paths, type names and listed words', () => {
    const code = [
      "var name = msg['PID']['PID.5']['PID.5.1'].toString(); // family name of the patient",
      "if (msg['MSH']['MSH.9']['MSH.9.1'].toString() == 'ADT' && type == 'A01') {",
      "  channelMap.put('messageType', 'ADT^A01');",
      "  var given = bundle.entry[0].resource.name[0].given; var path = 'Patient.name.given';",
      "  logger.error('send failed, retry ' + 3);",
      '}',
    ].join('\n');
    expect(safeText(code, 'code').text).toBe(code);
    expect(safeText('Channel ADT inbound stopped: connection refused', 'text').text).toBe(
      'Channel ADT inbound stopped: connection refused',
    );
  });

  it('gives the kind and nothing else: never a length, never a part', () => {
    expect(safeText("var a = 'Quorvath';", 'code').text).toBe("var a = '[[hidden:text]]';");
    expect(safeText("var a = 'Quorvath Zimbleton of Velmstead';", 'code').text).toBe(
      "var a = '[[hidden:text]]';",
    );
    expect(safeText('call 555-010-4477 now', 'text').text).toBe('call [[hidden:phone]] now');
    expect(safeText('born 1947-03-29', 'text').text).toBe('[[hidden:text]]');
    expect(safeText('sent on 2026-11-03 to quorvath@example.invalid', 'text').text).toBe(
      'sent on [[hidden:date]] to [[hidden:email]]',
    );
    expect(safeText('var mrn = 8840127;', 'code').text).toBe('var mrn = [[hidden:number]];');
    // One marker for a run, however many words it hides.
    expect(safeText('for Quorvath', 'text').text).toBe(
      safeText('for Quorvath T Zimbleton', 'text').text,
    );
  });

  it('shows the words of a name of a thing and hides only the part shaped like a personal detail', () => {
    const shown = (name: string): string => safeText(name, 'name').text;
    expect(shown('ADT Inbound v2')).toBe('ADT Inbound v2');
    expect(shown('QUEST_RESULTS_IN')).toBe('QUEST_RESULTS_IN');
    expect(shown('Cerner_ORM_Inbound_6661')).toBe('Cerner_ORM_Inbound_6661');
    expect(shown('Epic ADT to Copia')).toBe('Epic ADT to Copia');
    expect(shown('ADT Inbound Zimbleton 8840127')).toBe('ADT Inbound Zimbleton [[hidden:number]]');
    expect(shown('Results MRN8840127 feed')).toBe('Results [[hidden:number]] feed');
    expect(shown('Lab results 93 years')).toBe('Lab results [[hidden:number]] years');
    expect(shown('Fax to +1 555 010 4478')).toBe('Fax to [[hidden:phone]]');
    expect(shown('Lab (555) 010-4477 out')).toBe('Lab [[hidden:phone]] out');
    expect(shown('ORU 555.010.4477')).toBe('ORU [[hidden:phone]]');
    expect(shown('Alerts to quorvath@example.invalid')).toBe('Alerts to [[hidden:email]]');
    expect(shown('Born 1947-03-29 feed')).toBe('Born [[hidden:date]] feed');
    expect(shown('Sent 03/29/1947')).toBe('Sent [[hidden:date]]');
    expect(shown('Visit 19470329 ORU')).toBe('Visit [[hidden:date]] ORU');
    expect(shown('Visit 470329 ORU')).toBe('Visit [[hidden:number]] ORU');
    expect(shown('Seen 29 March 1947')).toBe('Seen [[hidden:date]]');
    expect(shown('Home 4417 Marrowgate Crescent, Velmstead, OH 44999 feed')).toBe(
      'Home [[hidden:text]] feed',
    );
    // An id is never cut, whatever stands in it.
    const id = '3f0c2b7e-9d4a-4c1e-8b5f-2a6d77788899';
    for (const kind of ['name', 'label', 'text', 'host'] as const) {
      expect(safeText(id, kind).text).toBe(id);
    }
    expect(shown(`Copy of ${id}`)).toBe(`Copy of ${id}`);
    // Pasted HL7, XML, JSON or base64 is not a name: the strict rule.
    expect(shown('PID|1||Zimbleton^Quorvath')).not.toMatch(/zimbleton|quorvath/i);
    expect(shown('<name>Quorvath</name>')).not.toMatch(/quorvath/i);
    expect(shown('{"family": "Zimbleton"}')).not.toMatch(/zimbleton/i);
    expect(shown('ADT UXVvcnZhdGggWmltYmxldG9u')).toBe('ADT [[hidden:text]]');
    expect(shown('ADT UXVvcnZhdGg=')).toBe('ADT [[hidden:text]]');
    expect(shown('Quorvath\nZimbleton')).not.toMatch(/quorvath|zimbleton/i);
  });

  it('keeps the strict rule for a label: a map key, a username, a state', () => {
    expect(safeText('ADT Inbound Zimbleton 8840127', 'label').text).toBe(
      'ADT Inbound [[hidden:text]]',
    );
    expect(safeText('qzimbleton', 'label').text).toBe('[[hidden:text]]');
    expect(safeText('Lab results 93 years', 'label').text).not.toContain('93');
    expect(safeText('STARTED', 'label').text).toBe('STARTED');
  });

  it('gives a name the same result on a second pass, whatever it holds', () => {
    // A made-up alphabet of pieces that meet in every order.
    const pieces = [
      'ADT',
      ' ',
      '_',
      '-',
      '.',
      '/',
      '(',
      ')',
      '+',
      '12',
      '555',
      '0104477',
      '1947',
      '03',
      '29',
      'years',
      'St',
      'Road',
      '4417',
      '44999',
      '@',
      'example.invalid',
      'Zimbleton',
      '%20',
      '^',
      '|',
      ':',
      '=',
      'UXVvcnZhdGg',
      '[[hidden:text]]',
      '[[hidden:date]]',
      ',',
      'OH',
      'mar',
      '://',
    ];
    let seed = 7;
    const next = (): number => (seed = (seed * 1103515245 + 12345) & 0x7fffffff);
    for (let round = 0; round < 4000; round++) {
      let name = '';
      for (let n = 1 + (next() % 9); n > 0; n--) name += pieces[next() % pieces.length];
      const once = safeText(name, 'name').text;
      expect(safeText(once, 'name').text, name).toBe(once);
      if (!holdsHiddenMark(name)) expect(restoreHidden(once, name, 'name'), name).toBe(name);
    }
  });

  it('is the same after a second pass, and leaves the secret mask alone', () => {
    for (const [n, plant] of PLANTS.entries()) {
      const once = safeText(plantCode(plant, n), 'code').text;
      expect(safeText(once, 'code').text).toBe(once);
      const text = safeText(`note ${plant.value} end`, 'text').text;
      expect(safeText(text, 'text').text).toBe(text);
    }
    const masked = "var password = '***masked***'; var url = '__FIVO_MASKED__';";
    expect(safeText(masked, 'code').text).toBe(masked);
  });

  it('hides an identifier that holds six digits or a date, and puts it back on a save', () => {
    const current =
      'var Zimbleton_Alma_19610312 = 1;\nvar visit_03_12_1961 = 2;\nvar step12345 = 3;';
    const view = safeText(current, 'code').text;
    expect(view).toBe('var [[hidden:number]] = 1;\nvar [[hidden:date]] = 2;\nvar step12345 = 3;');
    expect(safeText(view, 'code').text).toBe(view);
    // A save restores it on an unchanged line, and is refused when the line changed.
    expect(restoreHidden(view.replace('= 3', '= 4'), current, 'code')).toBe(
      current.replace('= 3', '= 4'),
    );
    expect(restoreHidden(view.replace('= 1', '= 9'), current, 'code')).toBeUndefined();
    expect(
      restoreHidden(`${view}\nvar copy = [[hidden:number]];`, current, 'code'),
    ).toBeUndefined();
    // The recorded limit: a person's name used as an identifier is code and is shown.
    expect(safeText('var Zimbleton_Quorvath = 1;', 'code').text).toBe(
      'var Zimbleton_Quorvath = 1;',
    );
    expect(leaksIn(safeText('var Zimbleton_Quorvath = 1;', 'code').text)).toEqual([
      'quorvath',
      'zimbleton',
    ]);
  });

  it('hides text it does not understand as code', () => {
    // A literal that does not end, and two words side by side: neither is code.
    expect(safeText("var a = 'Quorvath\nZimbleton", 'code').text).toBe(
      'var a = [[hidden:unchecked]]',
    );
    expect(leaksIn(safeText('var re = x / 2; Quorvath Zimbleton', 'code').text)).toEqual([]);
    expect(
      leaksIn(
        safeText('var x = <patient><name>Quorvath</name><id>8840127</id></patient>;', 'code').text,
      ),
    ).toEqual([]);
    expect(leaksIn(safeText('var re = /Quorvath|Zimbleton/i;', 'code').text)).toEqual([]);
    expect(leaksIn(safeText('var s = "\\x51uorvath \\u005aimbleton";', 'code').text)).toEqual([]);
  });

  it('filters a whole definition and fails closed on one that does not close', () => {
    const definition =
      '<channel version="4.5.2"><id>3f0c2b7e-9d4a-4c1e-8b5f-2a6d7e8f9a0b</id><name>ADT Zimbleton 8840127</name>' +
      '<description>For Quorvath, call 555-010-4477</description><port>6661</port>' +
      '<script>var a = &quot;Quorvath&quot;; // MRN8840127\nreturn true;</script></channel>';
    const shown = safeText(definition, 'definition').text;
    // The channel's own name shows its words (the recorded limit); nothing else does.
    expect(leaksIn(shown)).toEqual(['zimbleton']);
    expect(shown).toContain('<name>ADT Zimbleton [[hidden:number]]</name>');
    // A <name> that is not of a channel, a connector, a template or a library: a label.
    expect(
      safeText('<channel><step><name>Zimbleton</name></step></channel>', 'definition').text,
    ).toBe('<channel><step><name>[[hidden:text]]</name></step></channel>');
    expect(shown).toContain('<port>6661</port>');
    expect(shown).toContain('return true;');
    expect(shown).toContain('3f0c2b7e-9d4a-4c1e-8b5f-2a6d7e8f9a0b');
    expect(safeText('<channel><name>Quorvath', 'definition')).toEqual({
      text: hiddenMark('unchecked'),
      hidden: 1,
      failed: true,
    });
  });

  it('fails closed on a text over the limit, on a time-out and on any error', () => {
    const big = `'${'a'.repeat(SAFE_VIEW_LIMITS.maxChars)}'`;
    expect(safeText(big, 'code')).toEqual({
      text: hiddenMark('unchecked'),
      hidden: 1,
      failed: true,
    });
    let time = 0;
    const slow = (): number => (time += SAFE_VIEW_LIMITS.maxMs);
    expect(safeText(`Quorvath ${'word '.repeat(2000)}`, 'text', slow)).toEqual({
      text: hiddenMark('unchecked'),
      hidden: 1,
      failed: true,
    });
    const broken = (): number => {
      throw new Error('made-up failure');
    };
    expect(safeText('Quorvath', 'text', broken).text).toBe(hiddenMark('unchecked'));
  });

  it('stays fast on long hostile input', () => {
    const n = 200_000;
    const hostile = [
      'a'.repeat(n),
      '\\'.repeat(n),
      `'${'\\'.repeat(n)}`,
      '/'.repeat(n),
      '/['.repeat(n / 2),
      '<a '.repeat(n / 3),
      '<a>'.repeat(n / 3),
      '{'.repeat(n),
      'aA'.repeat(n / 2),
      'A'.repeat(n) + 'a',
      '1-'.repeat(n / 2),
      'a@'.repeat(n / 2),
      '[[hidden:'.repeat(n / 9),
      `${'"a" + '.repeat(n / 6)}"a"`,
      '2026-'.repeat(n / 5),
      ' x'.repeat(n / 2),
      '/*'.repeat(n / 2),
      '`${'.repeat(n / 3),
    ];
    for (const input of hostile) {
      for (const kind of [...KINDS, 'definition'] as const) {
        const started = performance.now();
        const shown = safeText(input, kind);
        const took = performance.now() - started;
        // Far below the time-out: the work grows with the length, not faster.
        expect(took, `${kind} ${input.slice(0, 12)}`).toBeLessThan(1_500);
        expect(shown.failed && took > SAFE_VIEW_LIMITS.maxMs).toBe(false);
      }
    }
  });
});

describe('a save of text that holds a marker', () => {
  const current = [
    "var site = 'Velmstead'; // call Quorvath on 555-010-4477",
    "var type = 'ADT';",
    'var mrn = 8840127;',
    "channelMap.put('site', site);",
  ].join('\n');
  const view = safeText(current, 'code').text;

  it('shows markers and puts every one back when nothing changed', () => {
    expect(holdsHiddenMark(view)).toBe(true);
    expect(leaksIn(view)).toEqual([]);
    expect(restoreHidden(view, current, 'code')).toBe(current);
  });

  it('puts the hidden text back at its place when another line changed', () => {
    const edited = view.replace("var type = 'ADT';", "var type = 'ORU';\nvar added = true;");
    expect(restoreHidden(edited, current, 'code')).toBe(
      current.replace("var type = 'ADT';", "var type = 'ORU';\nvar added = true;"),
    );
    // A line with hidden text may be taken out.
    const shorter = view.split('\n').slice(1).join('\n');
    expect(restoreHidden(shorter, current, 'code')).toBe(current.split('\n').slice(1).join('\n'));
  });

  it('refuses a marker on a new or changed line, a copied one and a broken one', () => {
    expect(
      restoreHidden(`${view}\nlogger.info('[[hidden:text]]');`, current, 'code'),
    ).toBeUndefined();
    expect(restoreHidden(view.replace('var site', 'var place'), current, 'code')).toBeUndefined();
    expect(restoreHidden(`${view}\nvar mrn = [[hidden:number]];`, current, 'code')).toBeUndefined();
    expect(restoreHidden(`${view}\n// ${HIDDEN_PREFIX}text`, current, 'code')).toBeUndefined();
    expect(restoreHidden("var x = '[[hidden:text]]';", 'var x = 1;', 'code')).toBeUndefined();
  });

  it('leaves a text without a marker as it is', () => {
    expect(restoreHidden('var x = 1;', current, 'code')).toBe('var x = 1;');
  });
});
