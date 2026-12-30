/**
 * M30 L6: the scripts a customer's database administrator runs on a supporting database, and
 * what the gateway holds the result to.
 *
 *   1. SUPPORTING_DATABASE_SETUP_SQL: a login that reads no table, the role that owns the
 *      screener, and the screener's two functions.
 *   2. supportingDatabaseGrantSql: SELECT on exactly the columns the approved counts use.
 *   3. SUPPORTING_DATABASE_REMOVE_SQL: takes everything away again.
 *
 * None holds a password. The bodies of the two functions are made here from the lists of
 * supporting-database-words.ts; the gateway compares a digest of what is stored with them.
 *
 * What the functions rest on:
 *   - They run as `fivo_screener`: no sign-in, no superuser, member of nothing, SELECT alone.
 *   - `search_path` is fixed, so no function, operator or type of the customer is found by name.
 *     A value becomes text through its type's own output function (`concat`), never through a
 *     cast: a cast from an enumeration to text can be the customer's own function.
 *   - A caller chooses a table and a column by number and nothing else: no text, no condition,
 *     no limit. The sample is the same for the same data (`REPEATABLE`), so asking again gives
 *     no new draw.
 *   - `column_words` decides itself, from one reading of the values it would return.
 */
import {
  SCREENER_PERSONAL_PATTERN,
  SCREENER_VALUE_PATTERNS,
  valuePatternsOf,
} from './supporting-database-words';
import { SCREENER_RULES } from './supporting-databases';
import type { GrantedColumn } from './supporting-databases';

/** The schema and the role, one name for both. */
export const SCREENER_NAME = 'fivo_screener';
export const SUPPORTING_DATABASE_DEFAULT_LOGIN = 'fivo_reader_ext';
export const SCREENER_FUNCTION_SETTINGS = [
  'search_path=pg_catalog, pg_temp',
  'standard_conforming_strings=on',
  'quote_all_identifiers=off',
] as const;

const LOGIN_PATTERN = /^[a-z_][a-z0-9_]{0,62}$/;
const NAME_CHECK = '^[a-z_][a-z0-9_]{0,62}$';

/** Built-in types whose values the screener reads; an enumeration is the only other one. */
export const SCREENED_TYPES = [
  'text',
  'varchar',
  'bpchar',
  'int2',
  'int4',
  'int8',
  'bool',
  'date',
  'timestamp',
  'timestamptz',
  'time',
  'timetz',
] as const;

/** Every column tied to one by keys, in both directions, with itself. `$1`, `$2`: the column. */
export const linkedColumnsSql = (table: string, column: string): string => `
    WITH RECURSIVE linked(rel, att) AS (
      SELECT ${table}, ${column}
      UNION
      SELECT k.to_rel, k.to_att
      FROM linked JOIN (
        SELECT c.conrelid AS from_rel, u.a AS from_att, c.confrelid AS to_rel, u.b AS to_att
          FROM pg_catalog.pg_constraint c, LATERAL unnest(c.conkey, c.confkey) AS u(a, b)
          WHERE c.contype = 'f' AND c.conparentid = 0
        UNION ALL
        SELECT c.confrelid, u.b, c.conrelid, u.a
          FROM pg_catalog.pg_constraint c, LATERAL unnest(c.conkey, c.confkey) AS u(a, b)
          WHERE c.contype = 'f' AND c.conparentid = 0
      ) k ON k.from_rel = linked.rel AND k.from_att = linked.att)
    SELECT rel, att FROM linked LIMIT ${SCREENER_RULES.maxLinks + 2}`;

/**
 * True for a split table: divided (also with no part yet), a part, or tied to another table by
 * inheritance, as the upper or the lower one. Its keys, comments, rules and indexes can stand on
 * another table than the one asked for, so nothing of it is cleared or counted. The one test for
 * the function, the screen and the counts. `relhassubclass` is not asked: it can be stale.
 */
export const splitTableSql = (table: string): string =>
  `(EXISTS (SELECT 1 FROM pg_catalog.pg_class sc WHERE sc.oid = ${table} AND sc.relkind = 'p')
        OR EXISTS (SELECT 1 FROM pg_catalog.pg_inherits si
          WHERE si.inhparent = ${table} OR si.inhrelid = ${table}))`;

const literal = (text: string): string => `'${text.replaceAll("'", "''")}'`;
const PATTERN_ORDER = ['digits', 'date', 'ssn', 'phone', 'address', 'name', 'words'] as const;

const declarations = `
  c_digits constant text := ${literal(SCREENER_VALUE_PATTERNS.digits)};
  c_date constant text := ${literal(SCREENER_VALUE_PATTERNS.date)};
  c_ssn constant text := ${literal(SCREENER_VALUE_PATTERNS.ssn)};
  c_phone constant text := ${literal(SCREENER_VALUE_PATTERNS.phone)};
  c_address constant text := ${literal(SCREENER_VALUE_PATTERNS.address)};
  c_name constant text := ${literal(SCREENER_VALUE_PATTERNS.name)};
  c_words constant text := ${literal(SCREENER_VALUE_PATTERNS.words)};
  r_table oid;
  r_column smallint;
  v_state integer;
  v_column text;
  v_kind "char";
  v_type_id oid;
  v_type text;
  v_computed boolean;
  v_hides boolean;
  v_foreign boolean;
  v_pages numeric;
  v_from text;
  v_raw text;
  v_sample text;
  v_estimate numeric;
  v_rows bigint;
  v_filled bigint;
  v_different bigint;
  v_rarest bigint;
  v_longest integer;
  v_digits bigint;
  v_dates bigint;
  v_ssns bigint;
  v_phones bigint;
  v_addresses bigint;
  v_names bigint;
  v_several bigint;
  v_values text[];`;

/**
 * Which column this is, and whether it may be read at all. `v_state`: 0 yes, 1 no right (the
 * setup script has to run again), 2 row security, 3 a part on another server, 4 a type that is
 * not tested or a column computed from others, 5 not a column of an ordinary or divided table
 * outside the system schemas, 6 a column of a split table: asked first, before the right.
 */
const guard = (screener: string): string => `
    v_state := 0;
    v_column := NULL;
    SELECT a.attname, t.typtype, t.oid,
        CASE WHEN tn.nspname = 'pg_catalog' THEN t.typname END, a.attgenerated <> ''
      INTO v_column, v_kind, v_type_id, v_type, v_computed
      FROM pg_catalog.pg_attribute a
      JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      JOIN pg_catalog.pg_type t ON t.oid = a.atttypid
      JOIN pg_catalog.pg_namespace tn ON tn.oid = t.typnamespace
      WHERE a.attrelid = r_table AND a.attnum = r_column AND a.attnum > 0 AND NOT a.attisdropped
        AND c.relkind IN ('r', 'p') AND c.relpersistence <> 't'
        AND n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
        AND n.nspname <> '${screener}';
    IF v_column IS NULL THEN
      v_state := 5;
    ELSIF ${splitTableSql('r_table')} THEN
      v_state := 6;
    ELSIF NOT has_column_privilege(r_table, r_column, 'SELECT') THEN
      v_state := 1;
    ELSIF v_computed OR (v_kind <> 'e' AND (v_type IS NULL OR v_type NOT IN (
        ${SCREENED_TYPES.map((type) => `'${type}'`).join(', ')}))) THEN
      v_state := 4;
    ELSE
      WITH RECURSIVE tree(rel) AS (
        SELECT r_table
        UNION
        SELECT i.inhrelid FROM pg_catalog.pg_inherits i JOIN tree ON i.inhparent = tree.rel)
      SELECT bool_or(c.relrowsecurity), bool_or(c.relkind = 'f'),
          sum(CASE WHEN c.relkind = 'r' THEN pg_relation_size(c.oid) ELSE 0 END) / 8192
        INTO v_hides, v_foreign, v_pages
        FROM tree JOIN pg_catalog.pg_class c ON c.oid = tree.rel;
      IF v_hides THEN
        v_state := 2;
      ELSIF v_foreign THEN
        v_state := 3;
      END IF;
    END IF;`;

/**
 * Reads the sample and counts. The first statement holds the table's lock until the caller's
 * transaction ends; after it the name still has to be the table's. At most
 * ${SCREENER_RULES.sampleRows} pages and rows are kept, spread over the table: a first look at
 * about 20 pages says how full they are.
 */
const sample = (values: string): string => `
      v_from := concat(r_table::regclass);
      EXECUTE 'SELECT 1 FROM ' || v_from || ' LIMIT 0';
      IF to_regclass(v_from) IS DISTINCT FROM r_table::regclass THEN
        RAISE EXCEPTION 'the table changed' USING ERRCODE = '55000';
      END IF;
      v_raw := CASE WHEN v_type IN ('text', 'varchar', 'bpchar')
        THEN format('x.%I::text', v_column) ELSE format('concat(x.%I)', v_column) END;
      v_sample := '';
      IF v_pages > 20 THEN
        EXECUTE format('SELECT count(*) FROM %s AS x TABLESAMPLE SYSTEM (%s) REPEATABLE (1)',
          v_from, round(2000 / v_pages, 6)) INTO v_rows;
        v_estimate := greatest(v_rows, 1) * v_pages / 20;
        v_sample := format(' TABLESAMPLE SYSTEM (%s) REPEATABLE (1)', round(least(100,
          ${SCREENER_RULES.sampleRows * 110} / v_estimate, ${SCREENER_RULES.sampleRows * 100} / v_pages), 6));
      END IF;
      EXECUTE 'WITH s AS (SELECT ' || v_raw || ' AS raw FROM ' || v_from || ' AS x' || v_sample || '
          ORDER BY hashtext(concat(x.tableoid, x.ctid)) LIMIT ${SCREENER_RULES.sampleRows}),
        t AS (SELECT nullif(left(s.raw, 96) COLLATE "C", '''') AS v,
          CASE WHEN octet_length(s.raw) > 96 THEN ${SCREENER_RULES.maxLength + 1}
            ELSE least(char_length(s.raw), ${SCREENER_RULES.maxLength + 1}) END AS len FROM s),
        g AS (SELECT v, count(*) AS n, max(len) AS len FROM t WHERE v IS NOT NULL GROUP BY v),
        m AS (SELECT g.*, ${PATTERN_ORDER.map((_, i) => `v ~* $${i + 1} AS p${i + 1}`).join(', ')} FROM g)
        SELECT (SELECT count(*) FROM s), coalesce(sum(n), 0), count(*), coalesce(min(n), 0),
          coalesce(max(len), 0),
          ${PATTERN_ORDER.map((_, i) => `coalesce(sum(n) FILTER (WHERE p${i + 1}), 0)`).join(', ')},
          ${values}
        FROM m'
        INTO v_rows, v_filled, v_different, v_rarest, v_longest, v_digits, v_dates, v_ssns,
          v_phones, v_addresses, v_names, v_several, v_values
        USING c_digits, c_date, c_ssn, c_phone, c_address, c_name, c_words;`;

/** Numbers about one column. Nothing in it is a value. */
export const screenerFactsBody = (screener: string = SCREENER_NAME): string => `
#variable_conflict use_variable
DECLARE${declarations}
BEGIN
    r_table := p_table;
    r_column := p_column;
${guard(screener)}
    state := v_state;
    IF v_state = 0 THEN
${sample('NULL::text[]')}
      rows_seen := v_rows;
      filled := v_filled;
      IF v_filled >= ${SCREENER_RULES.minRowsPerValue} THEN
        different := v_different;
        rarest := v_rarest;
        longest := v_longest;
        digits := v_digits;
        dates := v_dates;
        ssns := v_ssns;
        phones := v_phones;
        addresses := v_addresses;
        names := v_names;
        several_words := v_several;
      END IF;
    END IF;
    RETURN NEXT;
END
`;

/**
 * A check rule is read in full or not at all. These are all the forms Fivo reads: a list of
 * words (or of whole numbers) of one column, as PostgreSQL itself prints it, from the first
 * letter of the definition to its last. A text column with a rule in any other form is blocked:
 * a form is added here to clear more columns, never to make one safe.
 *
 *   1. text:           CHECK ((c = ANY (ARRAY['A'::text, 'B'::text])))
 *   2. character(n):   CHECK ((c = ANY (ARRAY['A'::bpchar, 'B'::bpchar])))
 *   3. varchar:        CHECK (((c)::text = ANY ((ARRAY['A'::character varying, ...])::text[])))
 *   4. varchar, after pg_dump and a restore:
 *                      CHECK (((c)::text = ANY (ARRAY[('A'::character varying)::text, ...])))
 *   5. whole numbers:  CHECK ((n = ANY (ARRAY[1, 2]))), or with (1)::bigint
 *
 * A word is everything between two quotes, a quote inside it written twice. A backslash is in
 * no word Fivo reads: how it is printed depends on a setting of the session.
 */
const RULE_WORD = "'((?:[^'\\\\]|'')*)'";
const RULE_NUMBER = '([(][0-9]{1,4}[)]::bigint|[0-9]{1,4})';
interface RuleForm {
  types: readonly string[];
  open: string;
  middle: string;
  close: string;
  /** One entry of the list; its first group is the word. */
  item: string;
  /** Blanks at the end of a word are padding (character(n)). */
  padded?: true;
  numbers?: true;
}
export const RULE_FORMS: readonly RuleForm[] = [
  {
    types: ['text'],
    open: 'CHECK ((',
    middle: ' = ANY (ARRAY[',
    close: '])))',
    item: `${RULE_WORD}::text`,
  },
  {
    types: ['bpchar'],
    open: 'CHECK ((',
    middle: ' = ANY (ARRAY[',
    close: '])))',
    item: `${RULE_WORD}::bpchar`,
    padded: true,
  },
  {
    types: ['varchar'],
    open: 'CHECK (((',
    middle: ')::text = ANY ((ARRAY[',
    close: '])::text[])))',
    item: `${RULE_WORD}::character varying`,
  },
  {
    types: ['varchar'],
    open: 'CHECK (((',
    middle: ')::text = ANY (ARRAY[',
    close: '])))',
    item: `[(]${RULE_WORD}::character varying[)]::text`,
  },
  {
    types: ['int2', 'int4', 'int8'],
    open: 'CHECK ((',
    middle: ' = ANY (ARRAY[',
    close: '])))',
    item: RULE_NUMBER,
    numbers: true,
  },
];
/** The types whose values a rule can change the writing of: for them an unread rule blocks. */
export const RULE_TEXT_TYPES = ['text', 'varchar', 'bpchar'] as const;
const TEXT_TYPES = RULE_TEXT_TYPES.map((type) => `'${type}'`).join(', ');

/**
 * Every check rule that names a column: on its table and on every table below it, also a rule
 * of several columns or of the whole row, one that is not validated and one that is not shared
 * with the tables below. `plain`: validated, shared, of this one column. `own`: on the table
 * itself. The column of a table below is found by its name: its number can be another one.
 */
export const namingRulesSql = (table: string, columnName: string): string => `
      WITH RECURSIVE tree(rel) AS (
        SELECT ${table}::oid
        UNION
        SELECT i.inhrelid FROM pg_catalog.pg_inherits i JOIN tree ON i.inhparent = tree.rel)
      SELECT pg_catalog.pg_get_constraintdef(k.oid) AS def,
          k.convalidated AND NOT k.connoinherit AND k.conkey = ARRAY[b.attnum] AS plain,
          k.conrelid = ${table}::oid AS own
        FROM tree
        JOIN pg_catalog.pg_attribute b ON b.attrelid = tree.rel AND b.attname = ${columnName}
          AND b.attnum > 0 AND NOT b.attisdropped
        JOIN pg_catalog.pg_constraint k ON k.conrelid = tree.rel AND k.contype = 'c'
          AND (b.attnum = ANY (k.conkey) OR 0 = ANY (k.conkey))`;

/** True for a column whose collation takes words that differ as equal. */
export const foldsSql = (table: string, column: string): string =>
  `EXISTS (SELECT 1 FROM pg_catalog.pg_attribute fa JOIN pg_catalog.pg_collation fl
        ON fl.oid = fa.attcollation WHERE fa.attrelid = ${table} AND fa.attnum = ${column}
        AND NOT fl.collisdeterministic)`;

/** One form, inside the function: `v_found` gets the words when the whole definition is it. */
const readForm = (form: RuleForm): string => `
          IF v_found IS NULL AND v_type IN (${form.types.map((type) => `'${type}'`).join(', ')}) THEN
            v_raw := '${form.open}' || quote_ident(v_column) || '${form.middle}';
            IF length(v_def) > length(v_raw) + ${form.close.length}
                AND left(v_def, length(v_raw)) = v_raw
                AND right(v_def, ${form.close.length}) = '${form.close}' THEN
              v_list := substr(v_def, length(v_raw) + 1,
                length(v_def) - length(v_raw) - ${form.close.length});
              IF v_list ~ ${literal(`^${form.item}(, ${form.item})*$`)} THEN
                ${
                  form.numbers === true
                    ? `SELECT array_agg(DISTINCT w COLLATE "C") INTO v_found FROM unnest(
                    string_to_array(translate(replace(v_list, '::bigint', ''), '()', ''), ', ')) w;`
                    : `SELECT array_agg(DISTINCT (${form.padded === true ? 'rtrim(w)' : 'w'}) COLLATE "C")
                  INTO v_found FROM regexp_matches(v_list, ${literal(form.item)}, 'g') m,
                    LATERAL replace(m[1], '''''', '''') w;`
                }
              END IF;
            END IF;
          END IF;`;

const isPersonal = (text: string): string =>
  `translate(regexp_replace(${text}, '([a-z0-9])([A-Z])', '\\1_\\2', 'g'),
        'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz') COLLATE "C" ~ c_personal`;

/**
 * The words of a column that passes every rule, else NULL. The column and every column tied to
 * it by keys have to pass, by their name, their comment, their rule or their values.
 */
export const screenerWordsBody = (screener: string = SCREENER_NAME): string => `
#variable_conflict use_variable
DECLARE${declarations}
  c_personal constant text := ${literal(SCREENER_PERSONAL_PATTERN)};
  v_tied integer := 0;
  v_rule text[];
  v_def text;
  v_plain boolean;
  v_own boolean;
  v_list text;
  v_found text[];
  v_words text[];
  v_answer text[];
BEGIN
  FOR r_table, r_column IN ${linkedColumnsSql('p_table', 'p_column')}
  LOOP
    v_tied := v_tied + 1;
    IF v_tied > ${SCREENER_RULES.maxLinks + 1} THEN
      RETURN NULL;
    END IF;
${guard(screener)}
    IF v_state <> 0 THEN
      RETURN NULL;
    END IF;
    IF ${isPersonal('v_column')}
      OR ${isPersonal("coalesce(col_description(r_table, r_column), '')")} THEN
      RETURN NULL;
    END IF;
    -- The name and the comment of an enumeration speak of its words as those of the column do.
    IF v_kind = 'e' AND EXISTS (SELECT 1 FROM pg_catalog.pg_type et WHERE et.oid = v_type_id
        AND (${isPersonal('concat(et.typname)')}
          OR ${isPersonal("coalesce(obj_description(et.oid, 'pg_type'), '')")})) THEN
      RETURN NULL;
    END IF;
    IF v_type = 'bool' THEN
      CONTINUE;
    END IF;
    IF v_type IN ('date', 'timestamp', 'timestamptz', 'time', 'timetz') THEN
      RETURN NULL;
    END IF;

    -- The database's own list of words: an enumeration, or a check of this one column.
    v_rule := NULL;
    IF v_kind = 'e' THEN
      SELECT array_agg(concat(e.enumlabel) ORDER BY concat(e.enumlabel) COLLATE "C") INTO v_rule
        FROM pg_catalog.pg_enum e WHERE e.enumtypid = v_type_id;
    ELSE
      -- A column that takes words that differ as equal is counted by nobody the way its owner
      -- counts it: blocked by itself, with or without a rule.
      IF v_type IN (${TEXT_TYPES}) AND ${foldsSql('r_table', 'r_column')} THEN
        RETURN NULL;
      END IF;
      FOR v_def, v_plain, v_own IN ${namingRulesSql('r_table', 'v_column')}
      LOOP
        v_found := NULL;
        IF v_plain THEN${RULE_FORMS.map(readForm).join('')}
        END IF;
        IF v_type IN (${TEXT_TYPES}) THEN
          -- A rule that is not read in full blocks the column before any sample. So does a word
          -- that ends in a blank: in a character(n) alone it is padding, and was cut above.
          IF v_found IS NULL OR EXISTS (SELECT 1 FROM unnest(v_found) w WHERE right(w, 1) = ' ') THEN
            RETURN NULL;
          END IF;
        ELSIF v_found IS NULL OR NOT v_own THEN
          -- A rule cannot change how a whole number is written: one that is not read is no list.
          CONTINUE;
        END IF;
        -- Several rules of the table itself: a value passes each, so the list is what all allow.
        IF v_own AND v_rule IS NULL THEN
          v_rule := v_found;
        ELSIF v_own THEN
          SELECT coalesce(array_agg(w ORDER BY w COLLATE "C"), ARRAY[]::text[]) INTO v_rule
            FROM unnest(v_rule) w WHERE w COLLATE "C" = ANY (v_found);
        END IF;
      END LOOP;
    END IF;

    IF cardinality(v_rule) BETWEEN 1 AND ${SCREENER_RULES.maxDifferent} THEN
      IF EXISTS (SELECT 1 FROM unnest(v_rule) w WHERE w = '' OR char_length(w) > 63
          OR w COLLATE "C" ~ '[^ -~]' OR w COLLATE "C" ~* c_digits OR w COLLATE "C" ~* c_date
          OR w COLLATE "C" ~* c_ssn OR w COLLATE "C" ~* c_phone OR w COLLATE "C" ~* c_address
          OR w COLLATE "C" ~* c_name) THEN
        RETURN NULL;
      END IF;
      v_words := v_rule;
    ELSE
${sample(
  `array_agg(v ORDER BY v) FILTER (WHERE n >= ${SCREENER_RULES.minRowsPerValue} AND len <= ${SCREENER_RULES.maxLength})`,
)}
      IF v_filled < ${SCREENER_RULES.minFilled} OR v_different > ${SCREENER_RULES.maxDifferent}
          OR v_rarest < ${SCREENER_RULES.minRowsPerValue} OR v_longest > ${SCREENER_RULES.maxLength}
          OR v_digits + v_dates + v_ssns + v_phones + v_addresses + v_names + v_several > 0 THEN
        RETURN NULL;
      END IF;
      v_words := v_values;
    END IF;
    IF r_table = p_table AND r_column = p_column THEN
      v_answer := v_words;
    END IF;
  END LOOP;
  RETURN v_answer;
END
`;

/** What PostgreSQL answers for the two functions as the script makes them. */
export const SCREENER_FUNCTIONS = [
  {
    name: 'column_facts',
    args: 'p_table oid, p_column smallint',
    result:
      'TABLE(state integer, rows_seen integer, filled integer, different integer, ' +
      'rarest integer, longest integer, digits integer, dates integer, ssns integer, ' +
      'phones integer, addresses integer, names integer, several_words integer)',
    body: screenerFactsBody,
  },
  {
    name: 'column_words',
    args: 'p_table oid, p_column smallint',
    result: 'text[]',
    body: screenerWordsBody,
  },
] as const;

// ---------------------------------------------------------------------------------------------
// The gateway's reading of a rule: the same forms, for its own decision

/**
 * The words a check rule allows, or undefined when it is not, in full, one of the forms of a
 * column of this type (`typname`). Blanks at the end are cut from a `character(n)` word alone,
 * where they are padding. A word that still ends in a blank blocks its column (`ruleIsExact`).
 */
export function ruleWords(
  type: string,
  quotedColumn: string,
  definition: string,
): string[] | undefined {
  for (const form of RULE_FORMS) {
    if (!form.types.includes(type)) continue;
    const start = `${form.open}${quotedColumn}${form.middle}`;
    if (definition.length <= start.length + form.close.length) continue;
    if (!definition.startsWith(start) || !definition.endsWith(form.close)) continue;
    const list = definition.slice(start.length, definition.length - form.close.length);
    if (!new RegExp(`^${form.item}(, ${form.item})*$`).test(list)) continue;
    if (form.numbers === true) {
      return [...new Set(list.replaceAll('::bigint', '').replace(/[()]/g, '').split(', '))];
    }
    return [
      ...new Set(
        [...list.matchAll(new RegExp(form.item, 'g'))].map((m) => {
          const word = (m[1] as string).replaceAll("''", "'");
          return form.padded === true ? word.replace(/ +$/, '') : word;
        }),
      ),
    ];
  }
  return undefined;
}

/** False when a word of a check rule ends in a blank: the rule then blocks its column. */
export const ruleIsExact = (words: readonly string[]): boolean =>
  !words.some((word) => word.endsWith(' '));

/** A rule as `namingRulesSql` gives it. */
export interface NamingRule {
  def: string;
  plain: boolean;
  own: boolean;
}

/**
 * What the check rules that name a column say, as the function decides it.
 *   - `rule_not_read`: a text column with a rule that is not read in full. It blocks.
 *   - `blank_at_end`: every rule is read, and a word ends in a blank. It blocks.
 *   - `read`: nothing blocks. `words` is the list that every rule of the table itself allows;
 *     undefined when the table has no rule that is a list.
 */
export type RulesReading =
  | { state: 'read'; words: string[] | undefined }
  | { state: 'rule_not_read' }
  | { state: 'blank_at_end' };

export function readRules(
  type: string,
  quotedColumn: string,
  rules: readonly NamingRule[],
): RulesReading {
  const strict = (RULE_TEXT_TYPES as readonly string[]).includes(type);
  let words: string[] | undefined;
  let blank = false;
  for (const rule of rules) {
    const found = rule.plain ? ruleWords(type, quotedColumn, rule.def) : undefined;
    if (found === undefined) {
      if (strict) return { state: 'rule_not_read' };
      continue;
    }
    if (strict && !ruleIsExact(found)) blank = true;
    if (!rule.own) continue;
    words = words === undefined ? found : words.filter((word) => found.includes(word));
  }
  if (blank) return { state: 'blank_at_end' };
  return { state: 'read', words: words === undefined ? undefined : [...words].sort() };
}

/**
 * True when every word of a rule is one Fivo knows letter for letter: not empty, at most 63
 * characters, printable ASCII. A rule with any other word is not read in full.
 */
export const ruleWordsAreWords = (words: readonly string[]): boolean =>
  words.every((word) => word.length > 0 && word.length <= 63 && !/[^ -~]/.test(word));

/** True when the words of a rule may stand as a code list, as the function decides it. */
export const ruleWordsPass = (words: readonly string[]): boolean =>
  words.every(
    (word) =>
      word.length > 0 &&
      word.length <= 63 &&
      !/[^ -~]/.test(word) &&
      valuePatternsOf(word).every((pattern) => pattern === 'words'),
  );

// ---------------------------------------------------------------------------------------------
// Script 1

/** Takes back every membership and every right of a role in this database, in every schema. */
const takeBack = (role: string): string => `
  FOR v_name IN SELECT r.rolname FROM pg_catalog.pg_auth_members m
      JOIN pg_catalog.pg_roles r ON r.oid = m.roleid
      JOIN pg_catalog.pg_roles me ON me.oid = m.member WHERE me.rolname = ${role} LOOP
    EXECUTE format('REVOKE %I FROM %I', v_name, ${role});
  END LOOP;
  FOR v_name IN SELECT r.rolname FROM pg_catalog.pg_auth_members m
      JOIN pg_catalog.pg_roles r ON r.oid = m.member
      JOIN pg_catalog.pg_roles me ON me.oid = m.roleid WHERE me.rolname = ${role} LOOP
    EXECUTE format('REVOKE %I FROM %I', ${role}, v_name);
  END LOOP;
  FOR v_name IN SELECT n.nspname FROM pg_catalog.pg_namespace n
      WHERE n.nspname !~ '^pg_' AND n.nspname NOT IN ('information_schema', '${SCREENER_NAME}') LOOP
    EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA %I FROM %I', v_name, ${role});
    EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA %I FROM %I', v_name, ${role});
    EXECUTE format('REVOKE ALL ON ALL FUNCTIONS IN SCHEMA %I FROM %I', v_name, ${role});
    EXECUTE format('REVOKE ALL ON SCHEMA %I FROM %I', v_name, ${role});
  END LOOP;
  EXECUTE format('REVOKE ALL ON DATABASE %I FROM %I', current_database(), ${role});`;

/** Objects a role owns in this database, beyond the screener's own schema and functions. */
const ownedCount = (role: string): string => `
  SELECT (SELECT count(*) FROM pg_catalog.pg_class WHERE relowner = ${role})
       + (SELECT count(*) FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n
            ON n.oid = p.pronamespace WHERE p.proowner = ${role} AND NOT (n.nspname = '${SCREENER_NAME}'
            AND n.nspowner = ${role} AND p.proname IN ('column_facts', 'column_words')))
       + (SELECT count(*) FROM pg_catalog.pg_namespace WHERE nspowner = ${role} AND nspname <> '${SCREENER_NAME}')
       + (SELECT count(*) FROM pg_catalog.pg_type WHERE typowner = ${role})
       + (SELECT count(*) FROM pg_catalog.pg_database WHERE datdba = ${role})
       + (SELECT count(*) FROM pg_catalog.pg_default_acl d, LATERAL aclexplode(d.defaclacl) a
            WHERE a.grantee = ${role} OR d.defaclrole = ${role})
    INTO v_count;`;

const createFunction = (fn: (typeof SCREENER_FUNCTIONS)[number]): string => `
  DROP FUNCTION IF EXISTS ${SCREENER_NAME}.${fn.name}(oid, smallint);
  EXECUTE $make$
    CREATE FUNCTION ${SCREENER_NAME}.${fn.name}(${fn.args})
    RETURNS ${fn.result}
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
    SET standard_conforming_strings = on
    SET quote_all_identifiers = off
    AS $body$${fn.body()}$body$
  $make$;
  REVOKE ALL ON FUNCTION ${SCREENER_NAME}.${fn.name}(oid, smallint) FROM PUBLIC;
  ALTER FUNCTION ${SCREENER_NAME}.${fn.name}(oid, smallint) OWNER TO ${SCREENER_NAME};
  EXECUTE format('GRANT EXECUTE ON FUNCTION ${SCREENER_NAME}.${fn.name}(oid, smallint) TO %I', v_login);`;

/** Script 1. One transaction: it finishes whole or changes nothing. */
export const SUPPORTING_DATABASE_SETUP_SQL = `-- Fivo: a login that reads no table, and the screener, for a database beside the engine.
--
-- Run as a superuser, connected to THAT database (psql, pgAdmin or DBeaver). It can be run
-- again at any time and gives the same rights again. Run it again when tables were added: until
-- then the screener answers "not granted" for them. After it, run the second script again: this
-- one takes back the columns the second one granted.
--
-- What it does:
--   * makes (or adopts) the login named below: no superuser, owns nothing, creates nothing,
--     member of no role, 2 connections at most, read-only, short time limits. It gets NO right
--     on any table;
--   * makes the role ${SCREENER_NAME}: it cannot sign in, is no superuser, bypasses no row
--     security, and may SELECT from the tables of the schemas named below;
--   * makes two functions that run as ${SCREENER_NAME} and that only the login may call.
--     column_facts returns numbers about a column. column_words returns the short code words of
--     a column that passes every rule, and nothing for any other column.
--
-- It holds NO password. Set one yourself afterwards and give it to Fivo's connection form:
--     \\password ${SUPPORTING_DATABASE_DEFAULT_LOGIN}
--
-- Settings (change the values, not the names). The schemas are a JSON list of their names:
SELECT set_config('fivo.login', '${SUPPORTING_DATABASE_DEFAULT_LOGIN}', false);
SELECT set_config('fivo.schemas', '["public"]', false);

DO $fivo$
DECLARE
  v_login text := current_setting('fivo.login');
  v_schemas text[];
  v_name text;
  v_table record;
  v_oid oid;
  v_screener oid;
  v_count bigint;
  v_tables integer := 0;
BEGIN
  PERFORM set_config('search_path', 'pg_catalog, pg_temp', true);
  IF v_login !~ '${NAME_CHECK}' THEN
    RAISE EXCEPTION 'Fivo setup: the login name must be lower-case letters, digits and _';
  END IF;
  IF v_login = '${SCREENER_NAME}' OR v_login = current_user OR v_login = session_user THEN
    RAISE EXCEPTION 'Fivo setup: the login must not be ${SCREENER_NAME} or the role that runs this script';
  END IF;
  SELECT array_agg(x) INTO v_schemas FROM jsonb_array_elements_text(current_setting('fivo.schemas')::jsonb) x;
  IF v_schemas IS NULL THEN
    RAISE EXCEPTION 'Fivo setup: name at least one schema';
  END IF;
  FOREACH v_name IN ARRAY v_schemas LOOP
    IF v_name ~ '^pg_' OR v_name IN ('information_schema', '${SCREENER_NAME}')
        OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = v_name) THEN
      RAISE EXCEPTION 'Fivo setup: there is no schema % whose tables can be screened', v_name;
    END IF;
  END LOOP;

  -- 1. The two roles: made or adopted, with every attribute off. Neither may own anything.
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = '${SCREENER_NAME}') THEN
    CREATE ROLE ${SCREENER_NAME};
  END IF;
  ALTER ROLE ${SCREENER_NAME} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = v_login) THEN
    EXECUTE format('CREATE ROLE %I', v_login);
  END IF;
  EXECUTE format('ALTER ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 2', v_login);
  EXECUTE format('ALTER ROLE %I SET default_transaction_read_only = on', v_login);
  EXECUTE format('ALTER ROLE %I SET statement_timeout = %L', v_login, '5s');
  EXECUTE format('ALTER ROLE %I SET lock_timeout = %L', v_login, '1s');
  EXECUTE format('ALTER ROLE %I SET idle_in_transaction_session_timeout = %L', v_login, '10s');
  EXECUTE format('ALTER ROLE %I SET max_parallel_workers_per_gather = 0', v_login);
  IF current_setting('server_version_num')::integer >= 140000 THEN
    EXECUTE format('ALTER ROLE %I SET idle_session_timeout = %L', v_login, '60s');
  END IF;
  SELECT oid INTO v_oid FROM pg_catalog.pg_roles WHERE rolname = v_login;
  SELECT oid INTO v_screener FROM pg_catalog.pg_roles WHERE rolname = '${SCREENER_NAME}';
${ownedCount('v_oid')}
  IF v_count > 0 THEN
    RAISE EXCEPTION 'Fivo setup: the login % owns % object(s) or default privileges name it. An administrator removes that, or chooses a new login name', v_login, v_count;
  END IF;
${ownedCount('v_screener')}
  IF v_count > 0 THEN
    RAISE EXCEPTION 'Fivo setup: the role ${SCREENER_NAME} owns % object(s) that are not the screener''s, or default privileges name it. An administrator removes that first', v_count;
  END IF;

  -- 2. Take back everything both hold in this database.
${takeBack('v_login')}
${takeBack(`'${SCREENER_NAME}'`)}
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), v_login);

  -- 3. The schema of the two functions. It holds nothing else.
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = '${SCREENER_NAME}') THEN
    CREATE SCHEMA ${SCREENER_NAME} AUTHORIZATION ${SCREENER_NAME};
  END IF;
  SELECT (SELECT count(*) FROM pg_catalog.pg_class c WHERE c.relnamespace = n.oid)
       + (SELECT count(*) FROM pg_catalog.pg_type t WHERE t.typnamespace = n.oid)
       + (SELECT count(*) FROM pg_catalog.pg_operator o WHERE o.oprnamespace = n.oid)
       + (SELECT count(*) FROM pg_catalog.pg_proc p WHERE p.pronamespace = n.oid
            AND p.proname NOT IN ('column_facts', 'column_words'))
       + (CASE WHEN n.nspowner = v_screener THEN 0 ELSE 1 END)
    INTO v_count FROM pg_catalog.pg_namespace n WHERE n.nspname = '${SCREENER_NAME}';
  IF v_count > 0 THEN
    RAISE EXCEPTION 'Fivo setup: the schema ${SCREENER_NAME} is not the screener''s own. An administrator looks at it first';
  END IF;
  REVOKE ALL ON SCHEMA ${SCREENER_NAME} FROM PUBLIC;
  EXECUTE format('REVOKE ALL ON SCHEMA ${SCREENER_NAME} FROM %I', v_login);
  EXECUTE format('GRANT USAGE ON SCHEMA ${SCREENER_NAME} TO %I', v_login);
${SCREENER_FUNCTIONS.map(createFunction).join('\n')}

  -- 4. The screener reads the ordinary and divided tables of the named schemas.
  FOR v_table IN SELECT n.nspname, c.relname FROM pg_catalog.pg_class c
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = ANY (v_schemas) AND c.relkind IN ('r', 'p') LOOP
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO ${SCREENER_NAME}', v_table.nspname);
    EXECUTE format('GRANT SELECT ON TABLE %I.%I TO ${SCREENER_NAME}', v_table.nspname, v_table.relname);
    v_tables := v_tables + 1;
  END LOOP;

  -- 5. A right of PUBLIC is the login's too, and Fivo refuses a login that can read more.
  SELECT count(*) INTO v_count FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relkind IN ('r', 'v', 'm', 'f', 'p') AND n.nspname !~ '^pg_'
      AND n.nspname <> 'information_schema'
      AND (has_table_privilege(v_oid, c.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')
        OR has_any_column_privilege(v_oid, c.oid, 'SELECT, INSERT, UPDATE, REFERENCES'));
  IF v_count > 0 THEN
    RAISE WARNING 'Fivo setup: every login of this server, so this one too, has a right on % table(s) or view(s) through PUBLIC. Fivo refuses the login until that is taken back', v_count;
  END IF;
  RAISE NOTICE 'Fivo setup: login % is ready; the screener reads % table(s). Set the login''s password now; this script holds none.', v_login, v_tables;
END
$fivo$;
`;

// ---------------------------------------------------------------------------------------------
// Script 2

/**
 * The names as JSON with nothing in it but letters, digits, `_`, blanks and JSON's own signs:
 * every other character is written as `\\uXXXX`. No name can end the text it stands in, start a
 * comment or be a variable of psql.
 */
const safeJson = (columns: readonly GrantedColumn[]): string =>
  `[${columns
    .map(
      (column) =>
        `[${[column.schema, column.table, column.column]
          .map(
            (name) =>
              `"${name.replace(/[^A-Za-z0-9_ ]/g, (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, '0')}`)}"`,
          )
          .join(', ')}]`,
    )
    .join(',\n   ')}]`;

/** Script 2: exactly these columns, and nothing else, for the login. */
export function supportingDatabaseGrantSql(
  columns: readonly GrantedColumn[],
  login: string = SUPPORTING_DATABASE_DEFAULT_LOGIN,
): string {
  if (!LOGIN_PATTERN.test(login)) throw new Error('not a login name');
  return `-- Fivo: the columns the approved counts read.
--
-- Run as a superuser, connected to the same database as the first script. It takes back every
-- right the login ${login} holds on a table and grants SELECT on the columns below, and on
-- nothing else. Run it again whenever Fivo shows a new list, or after the first script.
-- Characters other than letters, digits and _ are written as \\uXXXX.
DO $fivo$
DECLARE
  v_login constant text := '${login}';
  v_list constant jsonb := $list$
  ${safeJson(columns)}
  $list$;
  v_name text;
  v_item jsonb;
BEGIN
  PERFORM set_config('search_path', 'pg_catalog, pg_temp', true);
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = v_login) THEN
    RAISE EXCEPTION 'Fivo setup: there is no login %. Run the first script first', v_login;
  END IF;
  FOR v_name IN SELECT n.nspname FROM pg_catalog.pg_namespace n
      WHERE n.nspname !~ '^pg_' AND n.nspname NOT IN ('information_schema', '${SCREENER_NAME}') LOOP
    EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA %I FROM %I', v_name, v_login);
    EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA %I FROM %I', v_name, v_login);
    EXECUTE format('REVOKE ALL ON SCHEMA %I FROM %I', v_name, v_login);
  END LOOP;
  FOR v_item IN SELECT x FROM jsonb_array_elements(v_list) x LOOP
    IF NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid
        WHERE n.nspname = (v_item ->> 0) AND c.relname = (v_item ->> 1) AND a.attname = (v_item ->> 2)
          AND c.relkind IN ('r', 'p') AND a.attnum > 0 AND NOT a.attisdropped
          AND n.nspname !~ '^pg_' AND n.nspname NOT IN ('information_schema', '${SCREENER_NAME}')) THEN
      RAISE EXCEPTION 'Fivo setup: there is no column %.%.%. Nothing was changed', v_item ->> 0, v_item ->> 1, v_item ->> 2;
    END IF;
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', v_item ->> 0, v_login);
    EXECUTE format('GRANT SELECT (%I) ON TABLE %I.%I TO %I', v_item ->> 2, v_item ->> 0, v_item ->> 1, v_login);
  END LOOP;
  RAISE NOTICE 'Fivo setup: login % reads % column(s).', v_login, jsonb_array_length(v_list);
END
$fivo$;
`;
}

// ---------------------------------------------------------------------------------------------
// The removal

/** Takes away the functions, the schema, the rights and the two roles. */
export const SUPPORTING_DATABASE_REMOVE_SQL = `-- Fivo: removes everything the two scripts made in this database.
--
-- Run as a superuser, connected to that database. It drops the two functions, their schema and
-- both roles. No table is touched. A role that another database of this server still uses stays,
-- and the script says so: run it there too.
SELECT set_config('fivo.login', '${SUPPORTING_DATABASE_DEFAULT_LOGIN}', false);

DO $fivo$
DECLARE
  v_login text := current_setting('fivo.login');
  v_role text;
  v_name text;
BEGIN
  PERFORM set_config('search_path', 'pg_catalog, pg_temp', true);
  IF v_login = current_user OR v_login = session_user THEN
    RAISE EXCEPTION 'Fivo removal: the login must not be the role that runs this script';
  END IF;
  DROP FUNCTION IF EXISTS ${SCREENER_NAME}.column_facts(oid, smallint);
  DROP FUNCTION IF EXISTS ${SCREENER_NAME}.column_words(oid, smallint);
  DROP SCHEMA IF EXISTS ${SCREENER_NAME};
  FOREACH v_role IN ARRAY ARRAY[v_login, '${SCREENER_NAME}'] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = v_role) THEN
      CONTINUE;
    END IF;
${takeBack('v_role')}
    BEGIN
      EXECUTE format('DROP ROLE %I', v_role);
      RAISE NOTICE 'Fivo removal: the role % is gone', v_role;
    EXCEPTION WHEN dependent_objects_still_exist THEN
      RAISE WARNING 'Fivo removal: the role % still has rights or objects, here or in another database of this server, and stays', v_role;
    END;
  END LOOP;
END
$fivo$;
`;
