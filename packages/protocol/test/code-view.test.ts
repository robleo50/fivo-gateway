import { describe, expect, it, vi } from 'vitest';
import {
  CODE_VIEWS,
  CODE_VIEW_OPENED,
  codeViewOf,
  codeViewOpens,
  narrowerCodeView,
  widensCodeView,
} from '../src/code-view';
import type { CodeView } from '../src/code-view';
import { SAFE_VIEW_INVENTORY, readJsonSchema, safeReadResult } from '../src/safe-view-inventory';
import { SAFE_VIEW_LIMITS, restoreHidden, safeText } from '../src/safe-view';
import type { SafeKind } from '../src/safe-view';
import { stringLeaves } from '../src/safe-view-answer';
import { PLANTS, leaksIn, needles } from '../src/safe-view-plants';
import type { ReadCommand } from '../src/engine-reads';

// M38 C1b: the code view, once it is released. Today it is not (D-282, code-view-off.test.ts); this
// file replaces the module that says so, which only the test runner can do. Every name, number
// and message here is made up.
vi.mock('../src/code-view-release', () => ({ CODE_VIEW_RELEASED: true }));

const at = (text: string, kind: SafeKind, view: CodeView) =>
  safeText(text, kind, () => 0, view).text;
const say = (line: string): void => void process.stdout.write(`${line}\n`);

/** The kinds an open view changes, each with a frame that puts a text in a place of that kind. */
const PLACES: { kind: SafeKind; name: string; put: (text: string) => string }[] = [
  { kind: 'code', name: 'literal', put: (t) => `var a = ${JSON.stringify(t)};` },
  {
    kind: 'code',
    name: 'literal in a call',
    put: (t) => `if (msg['PID']['PID.3'].toString() == ${JSON.stringify(t)}) return true;`,
  },
  { kind: 'code', name: 'line comment', put: (t) => `var a = 1; // ${t.replace(/\s/g, ' ')}` },
  { kind: 'code', name: 'block comment', put: (t) => `/* ${t} */ var a = 1;` },
  { kind: 'sql', name: 'SQL string', put: (t) => `SELECT A_B FROM T_X WHERE C_D = '${t}'` },
  {
    kind: 'sql',
    name: 'SQL comment',
    put: (t) => `SELECT A_B FROM T_X -- ${t.replace(/\s/g, ' ')}`,
  },
  { kind: 'folder', name: 'folder', put: (t) => `/in/${t}/out` },
  { kind: 'label', name: 'label', put: (t) => t },
  { kind: 'setting_name', name: 'setting name', put: (t) => t },
  { kind: 'html', name: 'text of HTML', put: (t) => `<p>Zq ${t}</p>` },
  { kind: 'html', name: 'HTML comment', put: (t) => `<p>\${a}</p><!-- ${t} -->` },
  {
    kind: 'html',
    name: 'HTML attribute',
    put: (t) => `<p title="${t.replace(/"/g, '')}">\${a}</p>`,
  },
  { kind: 'template', name: 'message template', put: (t) => `<a><b>\${x}</b><c>${t}</c></a>` },
];

/** What always stays hidden, beside the made-up patients of the leak tests of M30. */
const ALWAYS: { what: string; text: string; atoms: string[] }[] = [
  { what: 'date in words', text: 'March 29, 1947', atoms: ['march 29', '1947'] },
  { what: 'date, six digits', text: '032947', atoms: ['032947'] },
  { what: 'date with spaces', text: '29 / 03 / 1947', atoms: ['1947'] },
  { what: 'phone with points', text: '555.010.4477', atoms: ['4477'] },
  { what: 'SSN cut by spaces', text: '078 05 1120', atoms: ['1120'] },
  { what: 'seven digits', text: '8840127', atoms: ['8840127'] },
  { what: 'digits cut by commas', text: '884,01,27', atoms: ['884'] },
  { what: 'name, last first', text: 'Zimbleton, Quorvath', atoms: ['zimbleton', 'quorvath'] },
  { what: 'name, capitals', text: 'ZIMBLETON,QUORVATH', atoms: ['zimbleton', 'quorvath'] },
  { what: 'name, initial', text: 'Q. Zimbleton', atoms: ['zimbleton'] },
  { what: 'name, middle initial', text: 'Quorvath T. Zimbleton', atoms: ['zimbleton'] },
  { what: 'name, particle', text: 'Quorvath de la Zimbleton', atoms: ['zimbleton'] },
  { what: 'name, title', text: 'Dr. Zimbleton', atoms: ['zimbleton'] },
  { what: 'HL7 segment', text: 'NK1|1|ZIMBLETON', atoms: ['zimbleton'] },
  { what: 'HL7 components', text: 'ZIMBLETON^Q', atoms: ['zimbleton'] },
  { what: 'XML with a value', text: '<nm>Zimbleton</nm>', atoms: ['zimbleton'] },
  { what: 'JSON with a value', text: '{"nm": "Zimbleton"}', atoms: ['zimbleton'] },
  { what: 'embedded image', text: 'data:image/png;base64,iVBORw0KGgoAAAA', atoms: ['ivborw0kggo'] },
  { what: 'base64, 64 characters', text: 'QmFz'.repeat(16), atoms: ['qmfzqmfz'] },
  { what: 'percent codes', text: 'Zimbleton%2C%20Quorvath', atoms: ['zimbleton'] },
  { what: 'numeric entities', text: '&#90;imbleton', atoms: ['imbleton'] },
  {
    what: 'full-width digits',
    text: '\uff18\uff18\uff14\uff10\uff11\uff12\uff17',
    atoms: ['\uff18\uff18'],
  },
  { what: 'zero-width sign in a number', text: '884\u200b0127', atoms: ['0127'] },
  { what: 'key', text: 'aB3dE5fG7hJ9kL1mN3pQ', atoms: ['ab3de5'] },
];

/** What an open view is for. */
const USEFUL: { kind: SafeKind; text: string; needs: string[] }[] = [
  {
    kind: 'code',
    text: "var codes = ['85025', '80053', 'GLUX', 'ZQ-HBA1C'];\nif (code == 'VELMGLU') queue = 'VELM_IN';",
    needs: ['85025', '80053', 'GLUX', 'ZQ-HBA1C', 'VELMGLU', 'VELM_IN'],
  },
  {
    kind: 'code',
    text: 'var sql = "SELECT ORDNO, TESTCD FROM dbo.LABORD WHERE STATCD = \'Q\' AND SITECD = ?"; var port = 6661;',
    needs: ['ORDNO, TESTCD', 'dbo.LABORD', 'STATCD', 'SITECD', '6661'],
  },
  {
    kind: 'sql',
    text: "SELECT o.ORDNO, o.TESTCD\nFROM dbo.LABORD o\nWHERE o.STATCD = 'Q' AND o.SITECD = ${siteCd}",
    needs: ['ORDNO', 'TESTCD', 'dbo.LABORD', 'STATCD', 'SITECD', "'Q'"],
  },
  { kind: 'folder', text: '\\\\labsrv\\velm\\oru_in', needs: ['labsrv', 'velm', 'oru_in'] },
  { kind: 'folder', text: 'ORUX_*_${count}.hl7', needs: ['ORUX_*'] },
  { kind: 'label', text: 'X-Velm-Route', needs: ['X-Velm-Route'] },
  {
    kind: 'html',
    text: '<table><tr><th>Analyte</th><td>${v}</td></tr></table><p>Velmstead assay GLUX 85025</p>',
    needs: ['Analyte', 'Velmstead assay GLUX 85025'],
  },
  {
    kind: 'template',
    text: '{"velmOrder": "${o}", "assay": "${t}"}',
    needs: ['velmOrder', 'assay'],
  },
];

/** The pieces of `text` a view shows, in order; each must stand in what a wider view shows. */
function shownIn(narrow: string, wide: string): boolean {
  let from = 0;
  for (const piece of narrow.split(/\[\[hidden:[a-z]+\]\]/)) {
    const found = wide.indexOf(piece, from);
    if (found < 0) return false;
    from = found + piece.length;
  }
  return true;
}

describe('the words of the setting', () => {
  it('orders the three views and reads anything unknown as closed', () => {
    expect(narrowerCodeView('code', 'code_and_comments')).toBe('code');
    expect(narrowerCodeView('code', 'closed')).toBe('closed');
    expect(widensCodeView('closed', 'code')).toBe(true);
    expect(widensCodeView('code_and_comments', 'code')).toBe(false);
    expect(codeViewOf('everything')).toBe('closed');
    expect(codeViewOf(undefined)).toBe('closed');
  });

  it('opens only fields that exist, of the kinds that have an open rule', () => {
    const kinds = new Set<string>();
    for (const [read, paths] of Object.entries(CODE_VIEW_OPENED)) {
      const leaves = stringLeaves(readJsonSchema(read as ReadCommand));
      for (const path of paths) {
        expect(leaves.has(path), `${read} ${path}`).toBe(true);
        const kind = SAFE_VIEW_INVENTORY[read]?.[path];
        kinds.add(kind ?? 'none');
        const tool = read.replace('read.', 'fivo_get_');
        expect(SAFE_VIEW_INVENTORY[tool]?.[`result.${path}`], `${tool} ${path}`).toBe(kind);
        expect(codeViewOpens(tool)).toContain(`result.${path}`);
      }
      say(`[m38-c1b] opened | ${read} | ${paths.join(', ')}`);
    }
    expect([...kinds].sort()).toEqual([
      'code',
      'folder',
      'html',
      'label',
      'setting_name',
      'sql',
      'template',
    ]);
    // Not on the list: nothing is opened.
    for (const closed of [
      'fivo_get_channel_definition',
      'read.channel_definition',
      'fivo_compare_backups',
      'fivo_get_channel_map',
      'fivo_get_global_map',
      'fivo_get_server_log',
      'fivo_get_channel_details',
      'read.message_view',
    ])
      expect(codeViewOpens(closed)).toEqual([]);
  });
});

describe('what an open view shows', () => {
  it('shows test codes, tables, columns, folders and words of a template', () => {
    for (const { kind, text, needs } of USEFUL) {
      const closed = at(text, kind, 'closed');
      expect(
        needs.some((need) => !closed.includes(need)),
        text,
      ).toBe(true);
      for (const view of ['code', 'code_and_comments'] as const) {
        const shown = at(text, kind, view);
        expect(at(shown, kind, view), 'a second pass').toBe(shown);
        for (const need of needs) expect(shown, `${kind} ${view}`).toContain(need);
      }
    }
  });

  it('shows a comment in position 2 alone', () => {
    const code = '// velm quirk: GLUX goes to zq\nvar a = 1; /* zq velm */';
    expect(at(code, 'code', 'code')).toBe(at(code, 'code', 'closed'));
    expect(at(code, 'code', 'code')).not.toContain('quirk');
    expect(at(code, 'code', 'code_and_comments')).toBe(code);
    const sql = 'SELECT ORDNO FROM LABORD -- velm quirk\n/* zq velm */ WHERE SITECD = 1';
    expect(at(sql, 'sql', 'code')).toContain('LABORD');
    expect(at(sql, 'sql', 'code')).not.toMatch(/quirk|zq velm/);
    expect(at(sql, 'sql', 'code_and_comments')).toBe(sql);
    const html = '<!-- velm quirk --><p>Velm</p>';
    expect(at(html, 'html', 'code')).not.toContain('quirk');
    expect(at(html, 'html', 'code_and_comments')).toBe(html);
    const inLiteral = 'var s = "SELECT ORDNO FROM LABORD /* velm quirk */";';
    expect(at(inLiteral, 'code', 'code')).not.toContain('quirk');
    expect(at(inLiteral, 'code', 'code_and_comments')).toBe(inLiteral);
  });

  it('hides a value that is cut in literals, by tags or by signs', () => {
    for (const view of ['code', 'code_and_comments'] as const) {
      expect(at('var a = "078-05" + "-1120";', 'code', view)).not.toMatch(/078|1120/);
      expect(at('var a = "Zimble" + "ton, Quor" + \'vath\';', 'code', view)).not.toMatch(
        /Zimble|vath/,
      );
      expect(at('var a = [1078, 5112];', 'code', view)).not.toMatch(/1078|5112/);
      expect(at('<td>078</td><td>05</td><td>1120</td>', 'html', view)).not.toMatch(/078|1120/);
      expect(at('<b>Quorvath</b> <i>Zimbleton</i>', 'html', view)).not.toMatch(
        /Quorvath|Zimbleton/,
      );
      expect(at('var a = "\\x5aimbleton";', 'code', view)).not.toContain('imbleton');
    }
  });

  it('never shows what always stays hidden, in any opened place, in either position', () => {
    const plants = [
      ...PLANTS.map(({ detail, value, atoms }) => ({
        what: detail,
        text: value,
        atoms: [...atoms],
      })),
      ...ALWAYS,
    ];
    for (const { what, text, atoms } of plants) {
      const row: string[] = [];
      for (const place of PLACES) {
        for (const view of CODE_VIEWS) {
          const shown = at(place.put(text), place.kind, view).toLowerCase();
          // The closed rule may show a piece that is a word of its list; an open view adds none.
          const closed = at(place.put(text), place.kind, 'closed').toLowerCase();
          const leaks = atoms.filter(
            (atom) => shown.includes(atom.toLowerCase()) && !closed.includes(atom.toLowerCase()),
          );
          if (leaks.length > 0) row.push(`${place.name} ${view}`);
        }
      }
      say(`[m38-c1b] leak | ${what} | ${row.length === 0 ? 'none' : row.join('; ')}`);
      expect(row, `${what}: ${text}`).toEqual([]);
    }
  });
});

describe('each view against the others', () => {
  // A small random source with a fixed start: the same texts on every run.
  const random = (seed: number) => () => {
    seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648;
    return seed / 2_147_483_648;
  };
  const SECRET = '***masked***';
  const PIECES = [
    ...PLANTS.map(({ value }) => value),
    ...ALWAYS.map(({ text }) => text),
    'GLUX',
    '85025',
    '2345-7',
    'Zorb',
    'dbo.LABORD',
    'SELECT ORDNO FROM LABORD',
    "WHERE A = 'Q'",
    '-- zorb',
    '/* zq */',
    '// zorb quirk\n',
    '<b>',
    '</b>',
    '<p class="zq">',
    '<!-- zorb -->',
    '${ordNo}',
    "${date.get('yyyyMMdd')}",
    "'",
    '"',
    '`',
    '\\',
    '\n',
    ' + ',
    '+',
    ',',
    ';',
    '(',
    ')',
    '{',
    '}',
    '[',
    ']',
    '|',
    '^',
    '=',
    ' ',
    ' ',
    ' ',
    '1',
    '42',
    '6661',
    '1078',
    'var a =',
    'return',
    'msg',
    'if (',
    '/ab+c/',
    '&amp;',
    '&#65;',
    '%AB',
    '\\\\srv\\in',
    'order',
    'patient',
    SECRET,
  ];
  const KINDS = ['code', 'sql', 'folder', 'label', 'setting_name', 'template', 'html'] as const;

  it('position 1 shows all that closed shows, position 2 all that position 1 shows; none shows a plant', () => {
    const next = random(Number(process.env.CODE_VIEW_SEED ?? 38));
    const list = needles();
    let more = 0;
    for (let n = 0; n < 6_000; n++) {
      const text = Array.from(
        { length: 1 + Math.floor(next() * 9) },
        () => PIECES[Math.floor(next() * PIECES.length)],
      ).join([' ', ';', '\n', ' ( '][n % 4]);
      for (const kind of KINDS) {
        const [closed = '', one = '', two = ''] = CODE_VIEWS.map((view) => at(text, kind, view));
        expect(shownIn(closed, one), `${kind} closed in 1: ${JSON.stringify(text)}`).toBe(true);
        expect(shownIn(one, two), `${kind} 1 in 2: ${JSON.stringify(text)}`).toBe(true);
        if (one !== closed) more++;
        for (const view of CODE_VIEWS) {
          const first = at(text, kind, view);
          // The filter runs on the gateway and again in the api: a second pass shows nothing
          // more, and changes nothing. (Text that is no code gets markers outside quotes, which
          // a second pass reads as code: so it was before the code view.)
          const again = at(first, kind, view);
          expect(
            leaksIn(again, list).filter((leak) => !leaksIn(first, list).includes(leak)),
          ).toEqual([]);
          if (kind === 'folder' || kind === 'label' || kind === 'setting_name')
            expect(again, `${kind} ${view} twice: ${JSON.stringify(text)}`).toBe(first);
          // A narrower second pass shows nothing the closed view of the whole would not name.
          if (view !== 'closed') {
            // Outside the quotes of SQL two words are names of columns (the recorded limit); the
            // places test above has the names inside quotes and comments.
            const extra = leaksIn(
              first,
              kind === 'sql' ? list.filter((atom) => /\d/.test(atom)) : list,
            ).filter((leak) => !closed.toLowerCase().includes(leak));
            expect(extra, `${kind} ${view}: ${JSON.stringify(text)}`).toEqual([]);
          }
        }
      }
    }
    expect(more).toBeGreaterThan(2_000);
  });

  it('puts back an unchanged edit whole, in the view it was read in', () => {
    const next = random(7);
    for (let n = 0; n < 1_500; n++) {
      const text = Array.from(
        { length: 1 + Math.floor(next() * 9) },
        () => PIECES[Math.floor(next() * PIECES.length)],
      ).join(' ');
      if (text.includes('[[hidden:')) continue;
      for (const view of CODE_VIEWS)
        expect(
          restoreHidden(at(text, 'code', view), text, 'code', () => 0, view),
          `${view}: ${JSON.stringify(text)}`,
        ).toBe(text);
    }
  });

  it('gives the same markers for a field whether or not the view is named closed', () => {
    const read = {
      channel_id: '00000000-0000-4000-8000-000000000001',
      code: 'var a = "Velm GLUX";',
    };
    expect(safeReadResult('read.channel_code', read)).toEqual(
      safeReadResult('read.channel_code', read, () => 0, 'closed'),
    );
  });

  it('reads a large hostile text in time or hides it', () => {
    for (const unit of ['"a" + ', "'", '<b', 'A, ', '1 ', 'Zq Zq ', '-- ', '${', '{a:', 'a@']) {
      for (const kind of KINDS) {
        const started = performance.now();
        safeText(
          unit.repeat(Math.floor(200_000 / unit.length)),
          kind,
          Date.now,
          'code_and_comments',
        );
        const took = performance.now() - started;
        if (took > 1_000)
          say(`[m38-c1b] slow | ${JSON.stringify(unit)} ${kind} ${Math.round(took)} ms`);
        expect(took, `${unit} ${kind}`).toBeLessThan(5_000);
      }
    }
  });
});

describe('one script, one statement and one template, as an agent sees them', () => {
  it.each([
    [
      'filter script',
      'code',
      "// Velm quirk: GLUX is sent twice\nvar t = msg['OBR']['OBR.4']['OBR.4.1'].toString();\nif (t == 'GLUX' || t == '85025') return true;\nvar who = 'Zimbleton, Quorvath'; // asked by Quorvath Zimbleton 03/29/2026\nreturn false;",
    ],
    [
      'SQL text',
      'sql',
      "SELECT ORDNO, TESTCD FROM dbo.LABORD -- velm quirk\nWHERE SITECD = 'VELM' AND PATNM = 'ZIMBLETON,QUORVATH' AND MRN = 8840127",
    ],
    [
      'template',
      'html',
      '<!-- velm layout --><h1>Velmstead assay report</h1><p>Call (555) 010-4477</p><td>${testName}</td>',
    ],
  ] as const)('%s', (name, kind, text) => {
    for (const view of CODE_VIEWS) {
      const shown = at(text, kind, view);
      say(`[m38-c1b] sample | ${name} | ${view}\n${shown}`);
      expect(shown).not.toMatch(/Zimbleton|Quorvath|8840127|010-4477/i);
    }
  });
});

// Fix round 1: common names, each only ever beside a made-up word.

const FIRST_NAMES = (
  'James Mary Robert Patricia John Jennifer Michael Linda David Elizabeth William Barbara Richard Susan ' +
  'Joseph Jessica Thomas Sarah Charles Karen Christopher Lisa Daniel Nancy Matthew Betty Anthony Sandra ' +
  'Mark Margaret Donald Ashley Steven Kimberly Andrew Emily Paul Donna Joshua Michelle Kenneth Carol ' +
  'Kevin Amanda Brian Melissa Timothy Deborah Ronald Stephanie George Rebecca Jason Sharon Edward Laura ' +
  'Jeffrey Cynthia Ryan Dorothy Jacob Amy Gary Kathleen Nicholas Angela Eric Shirley Jonathan Emma ' +
  'Stephen Brenda Larry Pamela Justin Nicole Scott Anna Brandon Samantha Benjamin Katherine Frank ' +
  'Christine Maria Marcus Martin Martha Julia Julie Julian Janet Jane Janice Maya Grace Rose April June ' +
  'May Faith Hope Will Max'
).split(' ');
const SURNAMES = (
  'Smith Johnson Williams Brown Jones Garcia Miller Davis Rodriguez Martinez Hernandez Lopez Gonzalez ' +
  'Wilson Anderson Thomas Taylor Moore Jackson Martin Lee Perez Thompson White Harris Sanchez Clark ' +
  'Ramirez Lewis Robinson Walker Young Allen King Wright Scott Torres Nguyen Hill Flores Green Adams ' +
  'Nelson Baker Hall Rivera Campbell Mitchell Carter Roberts Gomez Phillips Evans Turner Diaz Parker ' +
  'Cruz Edwards Collins Reyes Stewart Morris Morales Murphy Cook Rogers Gutierrez Ortiz Morgan Cooper ' +
  'Marquez Gray Cross Case Page Field Small Post Ward Day Price Wood Long Banks Best Love'
).split(' ');
const MADE_UP = 'Zzyqwv';

/** The places of a name; `put` gets the two words in the order and case of a written form. */
const NAME_PLACES: {
  name: string;
  kind: SafeKind;
  put: (a: string, gap: string, b: string) => string;
}[] = [
  { name: 'literal', kind: 'code', put: (a, g, b) => `var a = "${a}${g}${b}";` },
  { name: 'comment', kind: 'code', put: (a, g, b) => `var a = 1; // ${a}${g}${b}` },
  { name: 'SQL comment', kind: 'sql', put: (a, g, b) => `SELECT A_B FROM T_X -- ${a}${g}${b}` },
  { name: 'template text', kind: 'html', put: (a, g, b) => `<p>${a}${g}${b}</p>` },
  { name: 'cut by a tag', kind: 'html', put: (a, g, b) => `<p>${a}${g}<b>${b}</b></p>` },
];

/** The names of a list that stay in an answer, in some place, form or position. */
function namesLeft(names: string[], isFirst: boolean): { tried: number; left: string[] } {
  const left = new Set<string>();
  let tried = 0;
  for (const name of names) {
    const [first, last] = isFirst ? [name, MADE_UP] : [MADE_UP, name];
    const forms = [
      [first, ' ', last],
      [last.toUpperCase(), ', ', first.toUpperCase()],
      [last, ', ', first],
    ] as const;
    for (const place of NAME_PLACES)
      for (const [a, gap, b] of forms)
        for (const view of ['code', 'code_and_comments'] as const) {
          tried++;
          const shown = at(place.put(a, gap, b), place.kind, view);
          if (new RegExp(`\\b(?:${name}|${MADE_UP})\\b`, 'i').test(shown)) left.add(name);
        }
  }
  return { tried, left: [...left].sort() };
}

describe('common names in an open view', () => {
  // The names that are also words of the filter or of SQL. design.md names the same ones.
  it.each([
    ['first names', FIRST_NAMES, true, 100, ['Max']],
    ['surnames', SURNAMES, false, 80, ['Case', 'Cross', 'Day', 'Field', 'Post', 'Small', 'Ward']],
  ])('%s', (what, names, isFirst, atLeast, expected) => {
    expect(new Set(names).size).toBeGreaterThanOrEqual(atLeast);
    const { tried, left } = namesLeft([...new Set(names)], isFirst);
    say(
      `[m38-c1b] names | ${what} | ${new Set(names).size} names | ${tried} tried | ` +
        `${left.length} names left: ${left.join(', ') || 'none'}`,
    );
    expect(left).toEqual(expected);
  });
});

it('hides a month, CSS or HTML word as a name beside an initial or a title', () => {
  for (const name of ['Maria', 'White', 'Page'])
    for (const text of [`M. ${name}`, `${name}, M`, `Dr. ${name}`, `Patient: ${name}`])
      for (const view of ['code', 'code_and_comments'] as const)
        expect(at(`var a = "${text}";`, 'code', view), text).not.toContain(name);
});

/** The quickest of up to three runs, so that a busy machine does not fail a time test. */
function quickest(run: () => unknown, enough: number): number {
  let best = Infinity;
  for (let n = 0; n < 3 && best >= enough; n++) {
    const started = performance.now();
    run();
    best = Math.min(best, performance.now() - started);
  }
  return best;
}

const longLiteral = (unit: string): string =>
  `"${unit.repeat(Math.ceil(19_000 / unit.length)).slice(0, 19_000)}"`;

describe('the time of an open view', () => {
  const UNITS = ['a', 'a1', 'QUJDx', 'xaxx+'];

  it.each(UNITS)('reads a literal of 19,000 characters of %s quickly', (unit) => {
    const script = `var s = ${longLiteral(unit)};`;
    const took = quickest(() => safeText(script, 'code', Date.now, 'code'), 150);
    say(`[m38-c1b] time | one literal of ${unit} | ${Math.round(took)} ms`);
    expect(took).toBeLessThan(150);
  });

  it.each(UNITS)(
    'stops a script of 100 such literals of %s at the limit',
    (unit) => {
      const script = `var s = ${longLiteral(unit)};\n`.repeat(100);
      const limit = SAFE_VIEW_LIMITS.maxMs + 500;
      const took = quickest(() => safeText(script, 'code', Date.now, 'code'), limit);
      say(`[m38-c1b] time | 100 literals of ${unit} | ${Math.round(took)} ms`);
      expect(took).toBeLessThan(limit);
    },
    600_000,
  );

  it.each([
    ['code', 'var a = "Velm GLUX";'],
    ['code', 'var a = 1; // velm quirk'],
    ['code', 'var a = /Velm GLUX/;'],
    ['sql', 'SELECT ORDNO\nFROM LABORD'],
    ['html', '<p title="Velm">Velm</p>'],
    ['template', '<a><c>${x}</c></a>'],
    ['folder', '/in/velm/out'],
  ] as const)('hides a %s field whole that runs out of time: %s', (kind, text) => {
    // The first call sets the end; every later one is past it.
    let calls = 0;
    const late = () => (calls++ === 0 ? 0 : SAFE_VIEW_LIMITS.maxMs + 1);
    const answer = safeText(text, kind, late, 'code_and_comments');
    expect(answer.text).toBe('[[hidden:unchecked]]');
    expect(answer.failed).toBe(true);
  });
});
