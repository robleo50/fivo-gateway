/**
 * M30 L6: split tables and computed columns, each with the verdict Fivo owes every column. ONE
 * table: the test builds it in a real PostgreSQL, asks the screener's function and the gateway's
 * screen, and holds both to it, before and after a restore. Made-up data.
 *
 * The class this closes: evidence that stands on another table than the one asked for (a key or a
 * comment of a part or of an inheriting table) was not looked at, and the column was cleared.
 */
const COLS = `st text, en sp_kind, n integer, b boolean, at timestamptz DEFAULT now(), k integer`;
const FILL = `SELECT (ARRAY['UP','DOWN'])[1 + g % 2], (ARRAY['HI','LO'])[1 + g % 2]::sp_kind, g % 3,
  g % 2 = 0, now(), g % 4 FROM generate_series(1, 400) g`;
/** What a key to people's surnames holds: letters that no list of names knows. */
const PEOPLE = `SELECT (ARRAY['ZQAB','ZQCD'])[1 + g % 2], g % 4 FROM generate_series(1, 400) g`;
const CODES = `SELECT (ARRAY['UP','DOWN'])[1 + g % 2] FROM generate_series(1, 400) g`;

/** `far` is a foreign server the test makes before. `SCREENER`: the screener's role. */
export const SPLIT_CASES_SQL = `
  CREATE TYPE sp_kind AS ENUM ('HI', 'LO');
  CREATE TYPE sp_patient_ward AS ENUM ('NORTH', 'SOUTH');
  CREATE TYPE sp_place AS ENUM ('NORTH', 'SOUTH');
  COMMENT ON TYPE sp_place IS 'where the patient lives';
  CREATE TABLE sp_folk (surname text PRIMARY KEY);
  INSERT INTO sp_folk VALUES ('ZQAB'), ('ZQCD');

  -- Controls: the same columns on an ordinary table, and an ordinary key to a harmless table.
  CREATE TABLE sp_plain (${COLS}); INSERT INTO sp_plain ${FILL};
  CREATE TABLE sp_codes (code text PRIMARY KEY CHECK (code IN ('UP', 'DOWN')));
  INSERT INTO sp_codes VALUES ('UP'), ('DOWN');
  CREATE TABLE sp_keyed (st text REFERENCES sp_codes); INSERT INTO sp_keyed ${CODES};

  -- Divided by range, list and hash, two levels deep, and with no part yet.
  CREATE TABLE sp_range (${COLS}) PARTITION BY RANGE (k);
  CREATE TABLE sp_range_1 PARTITION OF sp_range FOR VALUES FROM (0) TO (2);
  CREATE TABLE sp_range_2 PARTITION OF sp_range FOR VALUES FROM (2) TO (9);
  INSERT INTO sp_range ${FILL};
  CREATE TABLE sp_list (${COLS}) PARTITION BY LIST (k);
  CREATE TABLE sp_list_1 PARTITION OF sp_list DEFAULT; INSERT INTO sp_list ${FILL};
  CREATE TABLE sp_hash (${COLS}) PARTITION BY HASH (k);
  CREATE TABLE sp_hash_1 PARTITION OF sp_hash FOR VALUES WITH (MODULUS 1, REMAINDER 0);
  INSERT INTO sp_hash ${FILL};
  CREATE TABLE sp_deep (${COLS}) PARTITION BY LIST (k);
  CREATE TABLE sp_deep_1 PARTITION OF sp_deep DEFAULT PARTITION BY HASH (n);
  CREATE TABLE sp_deep_1_1 PARTITION OF sp_deep_1 FOR VALUES WITH (MODULUS 1, REMAINDER 0);
  INSERT INTO sp_deep ${FILL};
  CREATE TABLE sp_none (${COLS}) PARTITION BY RANGE (k);
  CREATE TABLE sp_up (${COLS}); INSERT INTO sp_up ${FILL};
  CREATE TABLE sp_down () INHERITS (sp_up); INSERT INTO sp_down ${FILL};

  -- The evidence stands on a part or an inheriting table alone: a key to surnames, a comment.
  CREATE TABLE sp_key (st text, k integer) PARTITION BY LIST (k);
  CREATE TABLE sp_key_1 PARTITION OF sp_key DEFAULT;
  ALTER TABLE sp_key_1 ADD FOREIGN KEY (st) REFERENCES sp_folk; INSERT INTO sp_key ${PEOPLE};
  CREATE TABLE sp_ikey (st text, k integer);
  CREATE TABLE sp_ikey_1 () INHERITS (sp_ikey);
  ALTER TABLE sp_ikey_1 ADD FOREIGN KEY (st) REFERENCES sp_folk; INSERT INTO sp_ikey_1 ${PEOPLE};
  CREATE TABLE sp_said (st text, k integer) PARTITION BY LIST (k);
  CREATE TABLE sp_said_1 PARTITION OF sp_said DEFAULT;
  COMMENT ON COLUMN sp_said_1.st IS 'patient last name'; INSERT INTO sp_said ${PEOPLE};
  CREATE TABLE sp_isaid (st text, k integer);
  CREATE TABLE sp_isaid_1 () INHERITS (sp_isaid);
  COMMENT ON COLUMN sp_isaid_1.st IS 'patient last name'; INSERT INTO sp_isaid_1 ${PEOPLE};

  -- Ordinary tables tied by a key: to a divided table, to one part, to an inheriting table and to
  -- the one above it, from a part, and over two steps. The words by themselves are harmless.
  CREATE TABLE sp_whole (st text PRIMARY KEY) PARTITION BY LIST (st);
  CREATE TABLE sp_whole_1 PARTITION OF sp_whole DEFAULT; INSERT INTO sp_whole VALUES ('UP'), ('DOWN');
  CREATE TABLE sp_to_whole (st text REFERENCES sp_whole); INSERT INTO sp_to_whole ${CODES};
  CREATE TABLE sp_to_part (st text REFERENCES sp_whole_1); INSERT INTO sp_to_part ${CODES};
  CREATE TABLE sp_top (st text PRIMARY KEY CHECK (st IN ('UP', 'DOWN')), b boolean UNIQUE);
  CREATE TABLE sp_low (PRIMARY KEY (st)) INHERITS (sp_top);
  INSERT INTO sp_top VALUES ('UP', true), ('DOWN', false); INSERT INTO sp_low VALUES ('UP'), ('DOWN');
  COMMENT ON COLUMN sp_low.st IS 'patient last name';
  CREATE TABLE sp_to_top (st text REFERENCES sp_top, b boolean REFERENCES sp_top (b));
  INSERT INTO sp_to_top SELECT (ARRAY['UP','DOWN'])[1 + g % 2], g % 2 = 0 FROM generate_series(1, 400) g;
  CREATE TABLE sp_to_low (st text REFERENCES sp_low); INSERT INTO sp_to_low ${CODES};
  CREATE TABLE sp_look (code text PRIMARY KEY CHECK (code IN ('UP', 'DOWN')));
  INSERT INTO sp_look VALUES ('UP'), ('DOWN');
  CREATE TABLE sp_from (st text, k integer) PARTITION BY LIST (k);
  CREATE TABLE sp_from_1 PARTITION OF sp_from DEFAULT;
  ALTER TABLE sp_from_1 ADD FOREIGN KEY (st) REFERENCES sp_look;
  CREATE TABLE sp_two (st text REFERENCES sp_look); INSERT INTO sp_two ${CODES};

  -- Taken out again: ordinary tables, judged by their own keys and comments.
  CREATE TABLE sp_out (st text, k integer) PARTITION BY LIST (k);
  CREATE TABLE sp_out_ok PARTITION OF sp_out FOR VALUES IN (0);
  CREATE TABLE sp_out_key PARTITION OF sp_out FOR VALUES IN (1);
  CREATE TABLE sp_out_said PARTITION OF sp_out FOR VALUES IN (2);
  ALTER TABLE sp_out_key ADD FOREIGN KEY (st) REFERENCES sp_folk;
  COMMENT ON COLUMN sp_out_said.st IS 'patient last name';
  ALTER TABLE sp_out DETACH PARTITION sp_out_ok;
  ALTER TABLE sp_out DETACH PARTITION sp_out_key;
  ALTER TABLE sp_out DETACH PARTITION sp_out_said;
  INSERT INTO sp_out_ok ${PEOPLE}; INSERT INTO sp_out_key ${PEOPLE}; INSERT INTO sp_out_said ${PEOPLE};
  CREATE TABLE sp_was_up (st text); INSERT INTO sp_was_up ${CODES};
  CREATE TABLE sp_was_down () INHERITS (sp_was_up); INSERT INTO sp_was_down ${CODES};
  ALTER TABLE sp_was_down NO INHERIT sp_was_up;

  -- Split, and also in the way for another reason: split is said, whatever else is.
  CREATE TABLE sp_rls (st text, k integer) PARTITION BY LIST (k);
  CREATE TABLE sp_rls_1 PARTITION OF sp_rls DEFAULT; INSERT INTO sp_rls ${PEOPLE};
  ALTER TABLE sp_rls ENABLE ROW LEVEL SECURITY; ALTER TABLE sp_rls_1 ENABLE ROW LEVEL SECURITY;
  CREATE TABLE sp_far (st text, k integer) PARTITION BY LIST (k);
  CREATE FOREIGN TABLE sp_far_1 PARTITION OF sp_far DEFAULT SERVER far;
  CREATE TABLE sp_shut (st text, k integer) PARTITION BY LIST (k);
  CREATE TABLE sp_shut_1 PARTITION OF sp_shut DEFAULT; INSERT INTO sp_shut ${PEOPLE};

  -- Computed from another column, whose name the computed one does not carry.
  CREATE TABLE sp_made (patient_last text, st text GENERATED ALWAYS AS (upper(patient_last)) STORED);
  INSERT INTO sp_made SELECT (ARRAY['zqab','zqcd'])[1 + g % 2] FROM generate_series(1, 400) g;
  CREATE TABLE sp_calm (a text, st text GENERATED ALWAYS AS (upper(a)) STORED,
    b boolean GENERATED ALWAYS AS (a = 'up') STORED);
  INSERT INTO sp_calm SELECT (ARRAY['up','down'])[1 + g % 2] FROM generate_series(1, 400) g;

  -- An enumeration whose own name or comment speaks of people.
  CREATE TABLE sp_typed (st sp_patient_ward, en sp_place, ok sp_kind);
  INSERT INTO sp_typed SELECT 'NORTH', 'SOUTH', 'HI' FROM generate_series(1, 400)`;

const SPLIT = 'split_table';
const all = (reason: string): Record<string, string> => ({
  st: reason,
  en: reason,
  n: reason,
  b: reason,
  at: reason,
  k: reason,
});
const two = { st: SPLIT, k: SPLIT };

/** By table: the one reason of each column. */
export const SPLIT_CASES: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  sp_plain: {
    st: 'shape',
    en: 'enumeration',
    n: 'shape',
    b: 'yes_no',
    at: 'database_time',
    k: 'shape',
  },
  sp_codes: { code: 'check_rule' },
  sp_keyed: { st: 'shape' },
  sp_range: all(SPLIT),
  sp_range_1: all(SPLIT),
  sp_list: all(SPLIT),
  sp_hash: all(SPLIT),
  sp_deep: all(SPLIT),
  sp_deep_1: all(SPLIT),
  sp_deep_1_1: all(SPLIT),
  sp_none: all(SPLIT),
  sp_up: all(SPLIT),
  sp_down: all(SPLIT),
  sp_key: two,
  sp_key_1: two,
  sp_ikey: two,
  sp_ikey_1: two,
  sp_said: two,
  sp_said_1: two,
  sp_isaid: two,
  sp_isaid_1: two,
  sp_whole: { st: SPLIT },
  sp_to_whole: { st: 'key_link' },
  sp_to_part: { st: 'key_link' },
  sp_top: { st: SPLIT, b: SPLIT },
  sp_low: { st: SPLIT, b: SPLIT },
  sp_to_top: { st: 'key_link', b: 'key_link' },
  sp_to_low: { st: 'key_link' },
  sp_look: { code: 'key_link' },
  sp_from: two,
  sp_two: { st: 'key_link' },
  sp_out: two,
  sp_out_ok: { st: 'shape', k: 'shape' },
  sp_out_key: { st: 'key_link', k: 'shape' },
  sp_out_said: { st: 'listed_comment', k: 'shape' },
  sp_was_up: { st: 'shape' },
  sp_was_down: { st: 'shape' },
  sp_rls: two,
  sp_rls_1: two,
  sp_far: two,
  sp_shut: two,
  sp_shut_1: two,
  sp_made: { patient_last: 'listed_name', st: 'type_not_tested' },
  sp_calm: { a: 'shape', st: 'type_not_tested', b: 'type_not_tested' },
  sp_typed: { st: 'listed_name', en: 'listed_comment', ok: 'enumeration' },
};
export const SPLIT_CASE_DROP = `DROP TABLE ${Object.keys(SPLIT_CASES).join(', ')}, sp_folk CASCADE;
  DROP TYPE sp_kind, sp_patient_ward, sp_place`;
/** The reasons that clear a column with words, and those that clear one without. */
export const WORD_REASONS: readonly string[] = ['shape', 'enumeration', 'check_rule'];
export const PLAIN_REASONS: readonly string[] = ['yes_no', 'database_time'];
