import { describe, expect, it } from 'vitest';
import { readCodeUses } from '../src/code';
import type { AddressParts } from '../src/code';
import { writer } from './code-uses.helpers';

// M35 O2, fix round 2: tables, databases and folders are names of the set-up and must come out,
// written as people write them. All made up, in the style of real ones.

const only = (code: string, configuration?: (key: string) => string) => {
  const more = configuration === undefined ? {} : { configuration };
  const [use] = readCodeUses(writer(code, more)).uses;
  if (use === undefined) throw new Error('no use');
  return use;
};
const js = (path: string): string => path.replaceAll('\\', '\\\\');
const database = (name: string): AddressParts =>
  only(`java.sql.DriverManager.getConnection('jdbc:sqlserver://192.0.2.5;databaseName=${name}');`)
    .address;
const folderOf = (path: string): AddressParts =>
  only(`FileUtil.write('${js(path)}', false, 'x');`).address;

describe('names that must come out', () => {
  it.each([
    ...['tblOrders', 'OrdersTbl', 'PGxResults', 'lkpProviders', 'trnOrders', 'PtDemographics'],
    ...['AccnQueue', 'XrefLOINC', 'QBenchOrders', 'stgOrders', 'HL7_OUT', 'vw_RsltHdr', 'tmpQ1'],
    ...['dbo.PtVisits', 'LIS.dbo.LabRslts', 'ORDHDR', 'x12_Claims', 'sp_InsRslt', 'usrRptCfg'],
    ...['laborderresultsarchive', 'T_ORD_DTL_HIST', 'Orders2024', 'icd10Xref', 'MstrPtIdx'],
  ])('table %s', (name) => {
    const use = only(`$('c').executeQuery('select a from ${name}');`);
    expect([use.tables, use.tablesNotKnown]).toEqual([[name.toLowerCase()], 0]);
  });
  it('a quoted name keeps its letter case, and a procedure is a name too', () => {
    // [name] and @a are SQL Server's: they are read only where the connection says so.
    const open =
      "var c = DatabaseConnectionFactory.createDatabaseConnection('com.microsoft.sqlserver.jdbc.SQLServerDriver', 'jdbc:sqlserver://192.0.2.5:1433;databaseName=lab', u, p);";
    const quoted = only(`${open} c.executeQuery('select a from [LIS].[dbo].[PatientOrders2024]');`);
    expect(quoted.tables).toEqual(['LIS.dbo.PatientOrders2024']);
    const call = only(`${open} c.executeUpdate('exec dbo.uspUpdRsltQ @a = 1');`);
    const unknown = only("$('c').executeQuery('select a from [LIS].[dbo].[PatientOrders2024]');");
    expect([unknown.tables, unknown.tablesNotKnown]).toEqual([[], 1]);
    expect([call.operation, call.tables]).toEqual(['call', ['dbo.uspupdrsltq']]);
  });
  it.each([
    ...['PGxResults', 'LISPRD', 'QBenchDW', 'srvlis2019', 'MrthDb01', 'IntfEng_Tst', 'XchgHub'],
    ...['labdb_v2'],
  ])('database %s', (name) => {
    expect(database(name)).toEqual({ host: '192.0.2.5', database: name });
  });
  it('an instance', () => {
    const code =
      "java.sql.DriverManager.getConnection('jdbc:sqlserver://192.0.2.5;instanceName=SQL2019STD;databaseName=lab');";
    expect(only(code).address.instance).toBe('SQL2019STD');
  });
  it.each([
    ['C:\\QS Files\\ANALYZER-6300C V7 DEV\\IN\\a.txt', 'C:/QS Files/ANALYZER-6300C V7 DEV/IN'],
    ['D:/Lab Data/PGx Rslts/a.txt', 'D:/Lab Data/PGx Rslts'],
    ['/mnt/lisdrop/ORU_Out/a.hl7', '/mnt/lisdrop/ORU_Out'],
    ['/var/spool/qbnch/in/a.hl7', '/var/spool/qbnch/in'],
    ['E:/Intf/XrefLOINC/a.csv', 'E:/Intf/XrefLOINC'],
    ['C:/Mirth Files/LCMS 8060/Done/a.txt', 'C:/Mirth Files/LCMS 8060/Done'],
    ['/data/PtDemogr/2024/a.txt', '/data/PtDemogr/2024'],
    ['F:/Rpts_PDF/Clnt Copies/a.pdf', 'F:/Rpts_PDF/Clnt Copies'],
  ])('folder %s', (path, folder) => {
    expect(folderOf(path)).toEqual({ folder });
  });
  it('a network share with spaces', () => {
    expect(folderOf('\\\\192.0.2.5\\Lab Share\\QS Files\\a.txt')).toEqual({
      scheme: 'smb',
      host: '192.0.2.5',
      folder: '/Lab Share/QS Files',
    });
  });
  it('a part held in a variable whose value the script writes out', () => {
    expect(
      only("var d = 'QS Files'; FileUtil.write('C:/' + d + '/IN/a.txt', false, 'x');").address,
    ).toEqual({ folder: 'C:/QS Files/IN' });
  });
});

describe('what must not come out', () => {
  const NOT = [
    ...['MRN12345', 'doe_jane_1980_01_02', 'doe_jane_19800102', 'doe_2_3_80', 'doe_2jan1980'],
    ...['doe_jan_2_1980', '3f2b8c1e-9a4d-4e6f-8b7a-1c2d3e4f5a6b', 'A1B2C3D4E5F6'],
    ...['q7Rt2LkP9xWz4VbN8mHc3JdF6sGy5TqA', 'a1b2c3', 'abcdefgh12abcdefgh34', 'pt_555_12_3456'],
  ];
  it.each(NOT)('%s as a table, a database, a folder', (name) => {
    const table = only(`$('c').executeQuery('select a from [${name}]');`);
    expect([table.tables, table.tablesNotKnown]).toEqual([[], 1]);
    expect(database(name)).toEqual({ host: '192.0.2.5' });
    expect(folderOf(`C:/QS Files/${name}/IN/a.txt`)).toEqual({ folder: 'C:/QS Files', cut: true });
  });
  it.each([
    'DOE JANE 2 JAN 1980',
    'Doe Jane 01 02 1980',
    'IN -user usr',
    'IN password pw',
    'IN  two',
    'x'.repeat(65),
  ])('folder part %s', (part) => {
    expect(folderOf(`C:/QS Files/${part}/a.txt`)).toEqual({ folder: 'C:/QS Files', cut: true });
  });
  it('a part the configuration map gave must be words, and nothing behind it is said', () => {
    const map = (): string => 'C:/Lab/xkqvjzwpbt';
    expect(only("FileUtil.write($cfg('d') + '/QS Files/a.txt', false, 'x');", map).address).toEqual(
      { folder: 'C:/Lab', cut: true },
    );
    expect(
      only("FileUtil.write($cfg('d') + '/QS Files/a.txt', false, 'x');", () => 'C:/Lab').address,
    ).toEqual({ folder: 'C:/Lab/QS Files' });
  });
  it('a web path and a host label keep the strict rule', () => {
    expect(only("new HttpGet('https://api.example.invalid/v1/PGxResults');").address).toEqual({
      scheme: 'https',
      host: 'api.example.invalid',
      path: '/v1',
      cut: true,
    });
    expect(only("new java.net.Socket('xkqvjzwpbt.example.invalid', 1);").address).toEqual({
      port: 1,
    });
  });
});
