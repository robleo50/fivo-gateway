/**
 * M38 C0b: the kinds of a connector's settings: `html` and `template` (markup), `folder`,
 * `sql`, `setting` and `setting_name`. The patients are made up (safe-view-plants.ts).
 */
import { describe, expect, it } from 'vitest';
import { hiddenMark, safeText } from '../src/safe-view';
import type { SafeKind } from '../src/safe-view';
import { safeAnswer, safeScope } from '../src/safe-view-answer';
import { PLANTS, leaksIn, plantCode, plantForms } from '../src/safe-view-plants';

const html = (text: string): string => safeText(text, 'html').text;
const T = hiddenMark('text');
const N = hiddenMark('number');

/** A small seeded source, so that a failure can be run again. */
function seeded(seed: number): (below: number) => number {
  let state = seed;
  return (below) => {
    state = (state * 1_103_515_245 + 12_345) & 0x7fffffff;
    return state % below;
  };
}

/** Each place of HTML and CSS a value can stand in. */
const PLACES: ((value: string) => string)[] = [
  (v) => v,
  (v) => `<p>${v}</p>`,
  (v) => `<td class="a">Patient name: ${v}</td><td>\${name}</td>`,
  (v) => `<p title="${v}">x</p>`,
  (v) => `<p title='${v}' id=${v.replace(/\s/g, '')}>x</p>`,
  (v) => `<p title=${v}>x</p>`,
  (v) => `<a href="https://example.invalid/${encodeURIComponent(v)}">report</a>`,
  (v) => `<img src="data:image/png;base64,${v}">`,
  (v) => `<!-- ${v} -->`,
  (v) => `<!${v}>`,
  (v) => `<?${v}?>`,
  (v) => `<![CDATA[${v}]]>`,
  (v) => `<${v}>`,
  (v) => `<div ${v}>`,
  (v) => `</${v}>`,
  (v) => `<p style="color: ${v}">x</p>`,
  (v) => `<p style="font-family: '${v}'; margin: 1px">x</p>`,
  (v) => `<td width="${v}" bgcolor="${v}">x</td>`,
  (v) => `<style>/* ${v} */ .a { content: "${v}"; background: url(${v}) }</style>`,
  (v) => `<style>${v} { margin: ${v}; }</style>`,
  (v) => `<script>${plantCode({ detail: 'made up', value: v, atoms: [] }, 1)}</script>`,
  (v) => `\${'${v}'}`,
  (v) => `<b>${v}`,
  (v) => `<p title="${v}`,
  (v) => `<style>${v}`,
];

describe('a template with markup', () => {
  it('shows no planted detail at any place, in any form, and is the same after a second pass', () => {
    let texts = 0;
    for (const plant of PLANTS) {
      for (const form of plantForms(plant)) {
        for (const place of PLACES) {
          const text = place(form);
          for (const kind of ['html', 'template'] as const) {
            const safe = safeText(text, kind);
            expect(leaksIn(safe.text), text).toEqual([]);
            expect(safe.failed).toBe(false);
            expect(safeText(safe.text, kind).text, text).toBe(safe.text);
            texts++;
          }
        }
      }
    }
    expect(texts).toBeGreaterThan(6_000);
  });

  it('keeps tags, attribute names, CSS, references and listed words', () => {
    const kept = [
      '<!DOCTYPE html>',
      '<html><head><style type="text/css">',
      'body { font-family: Arial, sans-serif; font-size: 10pt; margin: 0.5in }',
      '.header td, h1 { border-bottom: 1px solid #333333; color: #fff; padding: 2px 4px }',
      '</style></head><body>',
      '<table width="100%" cellpadding="2" border="0"><tr><td colspan="2" align="center">',
      '<b>Patient name:</b>&nbsp;${patient.name}</td><td>${date.get("yyyy-MM-dd")}</td></tr></table>',
      '<br/><p style="text-align: right; line-height: 1.5">Order results</p></body></html>',
    ].join('\n');
    expect(html(kept)).toBe(kept);
    const template = '{"id": "${message.id}", "type": "${type}"}';
    expect(safeText(template, 'template')).toEqual({ text: template, hidden: 0, failed: false });
  });

  it('hides other text, numbers and embedded images, and says how many', () => {
    expect(html('<p>Zimbleton Clinic</p>')).toBe(`<p>${T} Clinic</p>`);
    expect(html('<p>Room 12</p>')).toBe(`<p>Room ${N}</p>`);
    expect(html('<p style="width: 4417px; margin: 5px">x</p>')).toContain(
      `width: ${T}; margin: 5px`,
    );
    expect(html('<i style="margin: 555 010 447">')).not.toMatch(/\d/);
    expect(html('<i style="color: #884012">')).not.toMatch(/\d/);
    expect(html('<img src="data:image/png;base64,iVBORw0KGgo=" width="20">')).toBe(
      `<img src="${T}" width="20">`,
    );
    expect(html('<p>text</p><p title="open')).toBe('<p>text</p><p title=[[hidden:unchecked]]');
    expect(safeText('<p>Quorvath</p><p>Zimbleton</p>', 'html').hidden).toBe(2);
  });

  it('never throws and never leaks on markup cut and mixed at random', () => {
    const next = seeded(38);
    const pieces = [
      '<',
      '>',
      '"',
      "'",
      '=',
      '${',
      '}',
      '{',
      ';',
      ':',
      '&',
      '&nbsp;',
      '<!--',
      '-->',
      '<style>',
      '</style>',
      '<script>',
      '</script>',
      '<p ',
      'style=',
      '/*',
      '*/',
      'url(',
      ')',
      ' ',
      '\n',
      '[[',
      T,
      '***masked***',
      '<![CDATA[',
      ']]>',
      '/',
      '#',
      '1',
      'margin',
      'Patient',
    ];
    for (let run = 0; run < 4_000; run++) {
      const plant = PLANTS[next(PLANTS.length)]?.value ?? '';
      let text = '';
      const size = 1 + next(12);
      const at = next(size);
      for (let i = 0; i < size; i++) {
        text += pieces[next(pieces.length)];
        if (i === at) text += ` ${plant} `;
      }
      const safe = safeText(text, 'html');
      expect(leaksIn(safe.text), text).toEqual([]);
      expect(safeText(safe.text, 'html').text, text).toBe(safe.text);
    }
  });

  it('stays fast on long hostile input', () => {
    const size = 400_000;
    for (const piece of [
      '<',
      '<a',
      '<a ',
      '<a b=',
      '<a b="',
      '"',
      "'",
      '${',
      '${a',
      '&',
      '&nbsp;',
      '<!--',
      '<style>',
      '<style>/*',
      '<style>url(',
      '<p style="1 ">',
      '1 ',
      ';',
      '{',
      '[[hidden:',
      '***',
      '<script>/',
    ]) {
      const started = performance.now();
      const safe = safeText(piece.repeat(Math.floor(size / piece.length)), 'html');
      expect(performance.now() - started, piece).toBeLessThan(3_000);
      expect(typeof safe.text).toBe('string');
    }
  });
});

describe('the other kinds of a setting', () => {
  it('shows nothing the rule it stands for hides', () => {
    for (const plant of PLANTS) {
      for (const form of plantForms(plant)) {
        expect(safeText(form, 'folder')).toEqual(safeText(form, 'host'));
        expect(safeText(form, 'sql')).toEqual(safeText(form, 'label'));
        for (const kind of ['folder', 'sql', 'setting', 'setting_name'] as const)
          expect(leaksIn(safeText(form, kind).text), form).toEqual([]);
      }
    }
    expect(safeText("SELECT id FROM zimbleton WHERE name = 'Quorvath'", 'sql').text).toBe(
      `SELECT id FROM ${T} WHERE name = ${T}`,
    );
  });

  it('shows a value the engine offers, a time plan and a property name whole', () => {
    const same = (kind: SafeKind, values: string[]) => {
      for (const value of values) expect(safeText(value, kind).text, value).toBe(value);
    };
    same('setting', [
      'AFTER_PROCESSING',
      'MOVE',
      'UTF-8',
      'application/json',
      '\\r',
      '1C0D',
      '15',
      'd1',
      '0 0/15 2-4 * * ?',
      '0 30 6 ? * MON-FRI',
      '0 0 0 1 1 ? 2030',
      'us-east-1',
      'application/.*(?<!json|xml)$|image/.*|video/.*|audio/.*',
    ]);
    same('setting_name', ['pollConnectorProperties.pollingFrequency', 'moveToDirectory']);
    for (const value of [
      '0 0 2 * * 555',
      '555 010 4477 1 2 ?',
      '03 29 1947 1 1 ?',
      '78 05 11 20 1 ?',
    ])
      expect(safeText(value, 'setting').text, value).not.toBe(value);
    expect(safeText('schemeProperties.zimbleton', 'setting_name').text).toBe(T);
  });

  it('cuts a lengthened text outside a mask word, and counts the markers of an answer', () => {
    const scope = safeScope(
      { a: 'text', hidden_markers: 'fixed' },
      new Map([
        ['a', 'free' as const],
        ['hidden_markers', 'node' as const],
      ]),
      new Map([['a', 24]]),
    );
    const once = safeAnswer({ a: 'Quorvath ***masked***', hidden_markers: 0 }, scope);
    expect(once.value).toEqual({ a: `${T} `, hidden_markers: 1 });
    expect(safeAnswer(once.value, scope).value).toEqual(once.value);
  });
});
