import { describe, expect, it } from 'vitest';
import {
  CHECK_RULE_SECTIONS,
  COMPLIANCE_RULES,
  COMPLIANCE_RULE_STATUSES,
  COMPLIANCE_RULE_STATUS_WORDS,
  FindingRuleSchema,
  findingRulesOf,
  rulesOfCheck,
} from '../src/index';
import type { ComplianceRuleList } from '../src/index';

// M25 K2 (openspec change compliance-rule-mapping): the rule list and the mapping from a
// check to the sections it gives evidence for. The real list is checked for its form only;
// the order and the frozen values are checked on made-up rules. No test reads today's date.

const made: ComplianceRuleList = [
  {
    id: 'made_benchmark',
    name: 'Made-up benchmark',
    status: 'benchmark',
    statusCheckedOn: '2026-01-03',
    source: 'https://rules.example.invalid/benchmark',
    appliesTo: 'Somebody else.',
  },
  {
    id: 'made_proposed',
    name: 'Made-up proposal',
    status: 'proposed',
    statusCheckedOn: '2026-01-02',
    source: 'https://rules.example.invalid/proposal',
    appliesTo: 'Nobody yet.',
  },
  {
    id: 'made_in_force',
    name: 'Made-up rule',
    status: 'in_force',
    statusCheckedOn: '2026-01-01',
    source: 'https://rules.example.invalid/rule',
    appliesTo: 'Everybody.',
  },
];
const madeMapping = {
  'made.check': [
    { ruleId: 'made_benchmark', section: 'B.1' },
    { ruleId: 'made_proposed', section: 'P.2' },
    { ruleId: 'made_proposed', section: 'P.1' },
    { ruleId: 'made_in_force', section: 'F.1' },
    { ruleId: 'not_on_the_list', section: 'X.1' },
  ],
};

describe('the rule list', () => {
  it('gives every rule an id, a name, a status, a date, a source and a scope', () => {
    expect(COMPLIANCE_RULES.length).toBeGreaterThan(0);
    for (const rule of COMPLIANCE_RULES) {
      expect(rule.id).toMatch(/^[a-z][a-z0-9_]{2,63}$/);
      expect(rule.name.trim().length).toBeGreaterThan(5);
      expect(COMPLIANCE_RULE_STATUSES).toContain(rule.status);
      expect(rule.statusCheckedOn).toMatch(/^\d{4}-\d{2}-\d{2}$/);
      // A real calendar day, not only the right shape.
      expect(new Date(`${rule.statusCheckedOn}T00:00:00Z`).toISOString().slice(0, 10)).toBe(
        rule.statusCheckedOn,
      );
      expect(rule.source).toMatch(/^https:\/\/\S+$/);
      expect(rule.appliesTo.trim().length).toBeGreaterThan(10);
      expect(rule.appliesTo.trim().endsWith('.')).toBe(true);
    }
    const ids = COMPLIANCE_RULES.map((rule) => rule.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it('reads its sources in a primary place only', () => {
    const hosts = COMPLIANCE_RULES.map((rule) => new URL(rule.source).host);
    for (const host of hosts) {
      expect(['www.ecfr.gov', 'www.govinfo.gov', 'regs.health.ny.gov']).toContain(host);
    }
  });

  it('maps only to rules on the list, and holds no rule that no check uses', () => {
    const ids = new Set(COMPLIANCE_RULES.map((rule) => rule.id));
    const used = new Set<string>();
    for (const [checkId, sections] of Object.entries(CHECK_RULE_SECTIONS)) {
      expect(sections.length, checkId).toBeGreaterThan(0);
      const seen = new Set<string>();
      for (const entry of sections) {
        expect(ids.has(entry.ruleId), `${checkId} -> ${entry.ruleId}`).toBe(true);
        expect(entry.section.trim(), checkId).not.toBe('');
        const key = `${entry.ruleId} ${entry.section}`;
        expect(seen.has(key), `${checkId} twice ${key}`).toBe(false);
        seen.add(key);
        used.add(entry.ruleId);
      }
    }
    expect([...ids].filter((id) => !used.has(id))).toEqual([]);
  });

  it('has words for every status, and none of them reads as law unless it is in force', () => {
    expect(COMPLIANCE_RULE_STATUS_WORDS).toEqual({
      in_force: 'In force',
      proposed: 'Proposed, not in force',
      benchmark: 'Benchmark, not binding',
    });
  });

  it('never says that a rule is met', () => {
    const text = JSON.stringify([COMPLIANCE_RULES, COMPLIANCE_RULE_STATUS_WORDS]);
    expect(text).not.toMatch(/\b(met|satisf\w*|fulfil\w*|compl(y|ies|ied|iant|iance))\b/i);
  });
});

describe('rulesOfCheck', () => {
  it('orders in force, proposed, benchmark, then the list, then the mapping', () => {
    expect(rulesOfCheck('made.check', made, madeMapping).map((r) => [r.status, r.section])).toEqual(
      [
        ['in_force', 'F.1'],
        ['proposed', 'P.2'],
        ['proposed', 'P.1'],
        ['benchmark', 'B.1'],
      ],
    );
  });

  it('carries the name, status, date, scope and source of the rule beside each section', () => {
    expect(rulesOfCheck('made.check', made, madeMapping)[1]).toEqual({
      ruleId: 'made_proposed',
      name: 'Made-up proposal',
      section: 'P.2',
      status: 'proposed',
      statusCheckedOn: '2026-01-02',
      appliesTo: 'Nobody yet.',
      source: 'https://rules.example.invalid/proposal',
    });
  });

  it('answers an empty list for a check id it does not know', () => {
    expect(rulesOfCheck('gone.check')).toEqual([]);
    expect(rulesOfCheck('constructor')).toEqual([]);
    expect(findingRulesOf('gone.check')).toEqual([]);
  });

  it('answers a finding its rules without the source, in the shape of the contract', () => {
    const rules = findingRulesOf('tls.plaintext_phi');
    expect(rules.length).toBeGreaterThan(1);
    for (const rule of rules) expect(FindingRuleSchema.safeParse(rule).success).toBe(true);
    expect(rules[0]).toMatchObject({ ruleId: 'hipaa_security_rule', status: 'in_force' });
    expect(rules.some((rule) => rule.status === 'proposed')).toBe(true);
  });

  it('reads a status that changed in the list', () => {
    const later = made.map((rule) =>
      rule.id === 'made_proposed'
        ? { ...rule, status: 'in_force' as const, statusCheckedOn: '2027-03-01' }
        : rule,
    );
    expect(rulesOfCheck('made.check', later, madeMapping).map((r) => [r.ruleId, r.status])).toEqual(
      [
        ['made_proposed', 'in_force'],
        ['made_proposed', 'in_force'],
        ['made_in_force', 'in_force'],
        ['made_benchmark', 'benchmark'],
      ],
    );
  });
});
