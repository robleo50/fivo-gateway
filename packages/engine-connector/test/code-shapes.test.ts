import { describe, expect, it } from 'vitest';
import { connectionString, folder, webAddress } from '../src/code/shapes';
import type { ShapeReader } from '../src/code/shapes';
import { checkedResult, looksPersonal } from '../src/code/result';
import type { CodeUse } from '../src/code';

// M35 O2: what of an address may leave, form by form. `usr`, `usr2` and everything with `pw`
// stand for a login: none of them may be in a result.

const read = (shape: ShapeReader, text: string): string => {
  const result = shape(text, () => false);
  if ('need' in result) return 'need';
  const p = result.parts;
  const where = [
    p.scheme === undefined ? '' : `${p.scheme}://`,
    p.host ?? '',
    p.instance === undefined ? '' : `\\${p.instance}`,
    p.port === undefined ? '' : `:${p.port}`,
    p.database === undefined ? '' : `/${p.database}`,
    p.path ?? p.folder ?? '',
  ].join('');
  const miss = result.miss !== undefined && 'reason' in result.miss ? result.miss.reason : '';
  return [where, miss].filter((part) => part !== '').join(' ');
};

describe('a connection string', () => {
  it.each([
    ['jdbc:postgresql://192.0.2.10:5432/results', '192.0.2.10:5432/results'],
    ['jdbc:postgresql://192.0.2.10/results?user=usr&password=pw&ssl=true', '192.0.2.10/results'],
    ['jdbc:postgresql://192.0.2.10/results?password=pw@x/y;z?w', 'not_read'],
    ['jdbc:postgresql://db.example.invalid:5432/', 'db.example.invalid:5432 not_read'],
    ['jdbc:postgresql://[::1]:5432/results', '::1:5432/results'],
    ['jdbc:mysql://usr:pw@192.0.2.10:3306/results?useSSL=false', '192.0.2.10:3306/results'],
    ['jdbc:mysql://usr:p@pw@192.0.2.10:3306/results', '192.0.2.10:3306/results'],
    ['jdbc:mariadb://192.0.2.10:3306/results?user=usr', '192.0.2.10:3306/results'],
    [
      'jdbc:sqlserver://192.0.2.10:1433;databaseName=results;user=usr;password=pw',
      '192.0.2.10:1433/results',
    ],
    [
      'jdbc:sqlserver://192.0.2.10;user=usr;password=pw;database=results;encrypt=true',
      '192.0.2.10/results',
    ],
    ['jdbc:sqlserver://192.0.2.10\\LAB:1433;DatabaseName=results', '192.0.2.10\\LAB:1433/results'],
    [
      'jdbc:sqlserver://192.0.2.10;instanceName=LAB;databaseName=results',
      '192.0.2.10\\LAB/results',
    ],
    [
      'jdbc:sqlserver://;serverName=192.0.2.10;portNumber=1433;databaseName=results',
      '192.0.2.10:1433/results',
    ],
    [
      'jdbc:sqlserver://192.0.2.10;password={pw;databaseName=pw2};databaseName=results',
      '192.0.2.10/results',
    ],
    [
      'jdbc:sqlserver://192.0.2.10;password={pw}}x;databaseName=pw2};databaseName=results',
      '192.0.2.10/results',
    ],
    ['jdbc:sqlserver://192.0.2.10;password=pw@/?x;databaseName=results', 'not_read'],
    ['jdbc:sqlserver://192.0.2.10:1433;user=usr;password=pw', '192.0.2.10:1433 not_read'],
    [
      'jdbc:jtds:sqlserver://192.0.2.10:1433/results;instance=LAB;user=usr;password=pw',
      '192.0.2.10\\LAB:1433/results',
    ],
    ['jdbc:oracle:thin:@192.0.2.10:1521:LAB', '192.0.2.10:1521/LAB'],
    ['jdbc:oracle:thin:usr/pw@192.0.2.10:1521:LAB', '192.0.2.10:1521/LAB'],
    ['jdbc:oracle:thin:usr/p@w/x@192.0.2.10:1521:LAB', '192.0.2.10:1521/LAB'],
    [
      'jdbc:oracle:thin:@//192.0.2.10:1521/lab.example.invalid',
      '192.0.2.10:1521/lab.example.invalid',
    ],
    ['jdbc:oracle:thin:usr/pw@//192.0.2.10:1521/lab', '192.0.2.10:1521/lab'],
    ['jdbc:oracle:thin:usr/pw?;x@192.0.2.10:1521/lab', '192.0.2.10:1521/lab'],
    [
      'jdbc:oracle:thin:usr/pw@(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=192.0.2.10)(PORT=1521))(CONNECT_DATA=(SERVICE_NAME=lab)))',
      '192.0.2.10:1521/lab',
    ],
    [
      'jdbc:oracle:thin:@(description=(address=(host = 192.0.2.10)(port = 1521))(connect_data=(sid = LAB)))',
      '192.0.2.10:1521/LAB',
    ],
    ['jdbc:db2://192.0.2.10:50000/results:user=usr;password=pw;', '192.0.2.10:50000/results'],
    ['jdbc:db2://192.0.2.10:50000/results', '192.0.2.10:50000/results'],
  ])('%s', (text, expected) => {
    expect(read(connectionString, text)).toBe(expected);
  });

  it.each([
    // a form that is not known
    'jdbc:informix-sqli://192.0.2.10:1526/results:INFORMIXSERVER=lab;user=usr;password=pw',
    'jdbc:somedb://usr:pw@192.0.2.10/results',
    'jdbc:h2:tcp://192.0.2.10/results;USER=usr;PASSWORD=pw',
    'jdbc:oracle:thin:@LABDB',
    'jdbc:oracle:thin:usr/pw@LABDB',
    'jdbc:oracle:thin:@(DESCRIPTION=(ADDRESS=(HOST=192.0.2.10)(PORT=1))(ADDRESS=(HOST=192.0.2.11)(PORT=1))(CONNECT_DATA=(SID=x)))',
    'jdbc:mysql://192.0.2.10,192.0.2.11/results',
    'usr/pw',
    'pw',
    // a password with the characters that end a part: what looks like a host is the login
    'jdbc:postgresql://usr:5/pw@192.0.2.10:5432/results',
    'jdbc:mysql://usr:1?pw@192.0.2.10/results',
    'jdbc:mysql://usr:1/pw?x@192.0.2.10/results',
    'jdbc:mysql://usr:1;pw@192.0.2.10/results',
    'jdbc:mysql://usr:1#pw@192.0.2.10/results',
    'jdbc:db2://usr:1/pw@192.0.2.10:50000/results',
    'jdbc:sqlserver://192.0.2.10;password=pw;databaseName=pw2;databaseName=results',
    'jdbc:sqlserver://192.0.2.10;password={pw;databaseName=results',
    'jdbc:sqlserver://usr:pw@192.0.2.10;databaseName=results',
    'jdbc:oracle:thin:@192.0.2.10:1521/lab?a=usr@pw:1:x',
  ])('nothing is guessed: %s', (text) => {
    expect(read(connectionString, text)).toBe('not_read');
  });
});

describe('a web address', () => {
  it.each([
    ['https://api.example.invalid/v1/orders?key=pw#usr', 'https://api.example.invalid/v1/orders'],
    ['https://usr:pw@api.example.invalid:8443/v1', 'https://api.example.invalid:8443/v1'],
    ['https://usr:p@w@api.example.invalid/v1', 'https://api.example.invalid/v1'],
    ['http://192.0.2.5', 'http://192.0.2.5'],
    ['http://192.0.2.5/a;jsessionid=pw', 'http://192.0.2.5/a'],
    ['http://192.0.2.5/a?mail=usr@example.invalid', 'not_read'],
    ['https://usr:5/pw@api.example.invalid/v1', 'not_read'],
    ['https://usr:5?pw@api.example.invalid/v1', 'not_read'],
    ['ldap://192.0.2.5/x', 'not_read'],
    // a part of a path that may be a person or a key
    ['http://192.0.2.5/patients/123456789/labs', 'http://192.0.2.5/patients not_shown'],
    ['http://192.0.2.5/born/1980-01-02', 'http://192.0.2.5/born not_shown'],
    ['http://192.0.2.5/born/01-02-1980', 'http://192.0.2.5/born not_shown'],
    ['http://192.0.2.5/ssn/123-45-6789', 'http://192.0.2.5/ssn not_shown'],
    ['http://192.0.2.5/hook/a1b2c3d4e5f6g7h8i9', 'http://192.0.2.5/hook not_shown'],
    ['http://192.0.2.5/who/DOE%5EJOHN', 'http://192.0.2.5/who not_shown'],
  ])('%s', (text, expected) => {
    expect(read(webAddress, text)).toBe(expected);
  });
});

describe('a folder', () => {
  it.each([
    ['/data/out/a.txt', '/data/out'],
    ['a.txt', 'not_read'],
    ['out/a.txt', 'out'],
    ['/a.txt', '/'],
    ['D:\\lab\\out\\a.txt', 'D:/lab/out'],
    ['file:///data/out/a.txt', '/data/out'],
    ['/data/123456789/a.txt', '/data not_shown'],
    ['sftp://usr:pw@files.example.invalid:22/out/a.txt', 'sftp://files.example.invalid:22/out'],
    ['smb://usr:5/pw@files.example.invalid/share/a.txt', 'not_read'],
  ])('%s', (text, expected) => {
    expect(read(folder(false), text)).toBe(expected);
  });
});

describe('the exit', () => {
  const use = (more: Partial<CodeUse>): CodeUse => ({
    place: { kind: 'connector_script', connector: 1 },
    line: 1,
    on: true,
    kind: 'database',
    operation: 'read',
    address: {},
    tables: [],
    tablesNotKnown: 0,
    sure: 'found',
    oneOf: false,
    ...more,
  });
  const exit = (one: CodeUse) =>
    checkedResult({
      scripts: [],
      uses: [one],
      dropped: { values: 0, uses: 0, tables: 0, alternatives: 0 },
    });

  it('drops and counts what does not fit, and never cuts it', () => {
    const long = 'x'.repeat(300);
    for (const address of [
      { host: long },
      { host: 'a b' },
      { host: 'usr@192.0.2.1' },
      { database: "x'; drop" },
      { database: long },
      { database: 'mrn_123456789' },
      { path: '/a?b=c' },
      { path: '/patients/19800102' },
      { folder: '/data/{x}' },
      { channel: 'a<b' },
      { channelId: 'x' },
      { scheme: 'usr' },
      { port: 70_000 },
      { instance: 'a b' },
    ]) {
      const result = exit(use({ address }));
      expect(result.uses[0]).toMatchObject({ address: {}, sure: 'not_known', reason: 'not_shown' });
      expect(result.dropped.values).toBe(1);
    }
  });
  it('a table, a template and a variable', () => {
    const result = exit(
      use({
        place: { kind: 'connector_script', connector: 1, template: 'a\nb' },
        tables: ['patient', "x'y", 'p_123456789'],
        sure: 'not_known',
        reason: 'variable_not_found',
        variable: 'a b',
      }),
    );
    expect(result.uses[0]).toMatchObject({ tables: ['patient'], tablesNotKnown: 2 });
    expect(result.uses[0]).not.toHaveProperty('variable');
    expect(result.uses[0]).not.toHaveProperty('line');
    expect(result.dropped.values).toBe(4);
  });
  it('a field nobody listed does not come through', () => {
    const result = exit({ ...use({}), debug: 'text' } as CodeUse);
    expect(JSON.stringify(result)).not.toContain('text');
  });
  it('at most 50 tables, the rest is counted', () => {
    const tables = Array.from({ length: 60 }, (_, i) => `t${i}`);
    const result = exit(use({ tables }));
    expect(result.uses[0]?.tables).toHaveLength(50);
    expect(result.dropped.tables).toBe(10);
  });
  it('names that are only names', () => {
    for (const name of ['v1', 'orders', 'order_2024', 'results-prod', 'fhir', 'lab2']) {
      expect(looksPersonal(name)).toBe(false);
    }
  });
});
