import { z } from 'zod';

/**
 * M25 K2: the rules the compliance checks give evidence for, and which sections each check
 * names. A file in the repo, maintained by Fivo and changed only by a PR, so that no wrong
 * status reaches a customer's report without a review: there is no live lookup of a law
 * anywhere.
 *
 * What a mapping says: this check gives evidence for that section. Nothing more. Nothing here
 * says that a rule is met, and a section is never shown without its rule's name and status:
 * the same section number can mean different things in the rule in force and in a proposal
 * (164.312(b) is audit controls today and encryption in the proposed update).
 *
 * Rules for an entry:
 * - The status and every mapped section were read in a primary source (the eCFR, the Federal
 *   Register, govinfo, reginfo, congress.gov or a state's own site). Never a law firm, a
 *   vendor or a news page.
 * - `statusCheckedOn` is the day the copy of the source that was read was current, never a
 *   later one. No test fails on that date: a scheduled review reads the statuses again.
 * - Three statuses only. A bill that is waiting and a rule that is proposed are both
 *   `proposed`. A `benchmark` binds something else (certified health IT), not an engine.
 * - A rule no check gives evidence for is not on the list.
 */
export const COMPLIANCE_RULE_STATUSES = ['in_force', 'proposed', 'benchmark'] as const;
export type ComplianceRuleStatus = (typeof COMPLIANCE_RULE_STATUSES)[number];

/** The status in words, the same on the screen, in the PDF and in the CSV. */
export const COMPLIANCE_RULE_STATUS_WORDS: Record<ComplianceRuleStatus, string> = {
  in_force: 'In force',
  proposed: 'Proposed, not in force',
  benchmark: 'Benchmark, not binding',
};

/** What a pack built before the rule mapping existed says in its place. */
export const EVIDENCE_NO_RULE_MAPPING_NOTE =
  'This pack holds no rule mapping: it was built before Fivo recorded the rules of each check.';

export interface ComplianceRule {
  /** A stable code: it never changes once a pack or a client has seen it. */
  id: string;
  name: string;
  status: ComplianceRuleStatus;
  /** YYYY-MM-DD: the day the source copy the status was read in was current. */
  statusCheckedOn: string;
  /** The address of the primary source. */
  source: string;
  /** One short sentence: whom the rule is about. */
  appliesTo: string;
}

export type ComplianceRuleList = readonly ComplianceRule[];

export const COMPLIANCE_RULES: ComplianceRuleList = [
  {
    id: 'hipaa_security_rule',
    name: 'HIPAA Security Rule (45 CFR part 164 subpart C)',
    status: 'in_force',
    statusCheckedOn: '2026-12-21',
    source: 'https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-C',
    appliesTo: 'Covered entities and business associates under HIPAA.',
  },
  {
    id: 'ny_hospital_cybersecurity',
    name: 'New York hospital cybersecurity requirements (10 NYCRR 405.46)',
    status: 'in_force',
    statusCheckedOn: '2026-12-22',
    source: 'https://regs.health.ny.gov/content/section-40546-hospital-cybersecurity-requirements',
    appliesTo:
      'General hospitals licensed under article 28 of the New York Public Health Law only.',
  },
  {
    id: 'hipaa_security_rule_update',
    name: 'HIPAA Security Rule update (proposed rule, RIN 0945-AA22, 90 FR 898)',
    status: 'proposed',
    statusCheckedOn: '2026-12-22',
    source: 'https://www.govinfo.gov/content/pkg/FR-2025-01-06/html/2024-30983.htm',
    appliesTo:
      'Covered entities and business associates under HIPAA, only if a final rule is published and takes effect.',
  },
  {
    id: 'hccra_s3315',
    name: 'Health Care Cybersecurity and Resiliency Act of 2026 (S.3315, a bill)',
    status: 'proposed',
    statusCheckedOn: '2026-10-07',
    source: 'https://www.govinfo.gov/content/pkg/BILLS-119s3315es/xhtml/BILLS-119s3315es.html',
    appliesTo:
      'Covered entities, business associates and other health sector entities, only if the bill becomes law and the regulations it orders are made.',
  },
  {
    id: 'onc_ehr_audit_criteria',
    name: 'EHR certification audit criteria (45 CFR 170.315(d))',
    status: 'benchmark',
    statusCheckedOn: '2026-12-21',
    source:
      'https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-D/part-170/subpart-C/section-170.315',
    appliesTo:
      'Health IT presented for certification under the ONC program; it does not bind an integration engine.',
  },
];

/** One section of one rule a check gives evidence for. */
export interface CheckRuleSection {
  ruleId: string;
  section: string;
}

const hipaa = (section: string): CheckRuleSection => ({ ruleId: 'hipaa_security_rule', section });
const update = (section: string): CheckRuleSection => ({
  ruleId: 'hipaa_security_rule_update',
  section,
});
const bill = (section: string): CheckRuleSection => ({ ruleId: 'hccra_s3315', section });
const ehr = (section: string): CheckRuleSection => ({ ruleId: 'onc_ehr_audit_criteria', section });
const newYork = (section: string): CheckRuleSection => ({
  ruleId: 'ny_hospital_cybersecurity',
  section,
});

/** The proposed update's encryption specification and the bill's encryption practice. */
const PROPOSED_ENCRYPTION = [update('164.312(b)(2)'), bill('section 8(a)(2)')];
/** The proposed update's patch management standard and its technical control. */
const PROPOSED_PATCHING = [update('164.308(a)(4)'), update('164.312(h)(2)(iv)')];

/**
 * Check id -> the sections it gives evidence for. Every check of the catalogue
 * (`packages/domain/src/compliance/checks.ts`) has an entry, and its `hipaa` text is among
 * the sections of `hipaa_security_rule` here: the catalogue's tests hold both.
 *
 * Left without a proposed section on purpose, because the proposed text does not clearly
 * fit the fact the check reads: `cert.expired_unused`, `engine.login_notification_off`
 * (the proposal's log-in paragraph is about suspending access after failed attempts) and
 * `tls.plaintext` (a channel a person classified as carrying no PHI).
 */
export const CHECK_RULE_SECTIONS: Readonly<Record<string, readonly CheckRuleSection[]>> = {
  'access.failed_login_burst': [hipaa('164.308(a)(5)(ii)(C)'), update('164.312(a)(2)(v)')],
  'access.default_admin': [hipaa('164.312(a)(2)(i)'), update('164.312(a)(2)(i)')],
  'access.shared_account': [hipaa('164.312(a)(2)(i)'), update('164.312(a)(2)(i)')],
  'access.dormant_account': [hipaa('164.308(a)(3)(ii)(C)'), update('164.308(a)(9)(ii)(C)')],
  'access.after_hours': [hipaa('164.308(a)(1)(ii)(D)'), update('164.308(a)(7)')],
  'access.event_retention_short': [
    hipaa('164.316(b)(2)(i)'),
    newYork('405.46(g)(2)'),
    update('164.312(d)(2)(iii)'),
    ehr('170.315(d)(2)(iv)'),
    ehr('170.315(d)(10)(iii)'),
  ],
  'engine.gateway_uses_admin': [hipaa('164.308(a)(4)(ii)(B)'), update('164.312(a)(2)(ii)')],
  'access.mfa_not_reported': [
    hipaa('164.312(d)'),
    newYork('405.46(k)'),
    update('164.312(f)(2)(ii)'),
    bill('section 8(a)(1)'),
  ],
  'cert.expiring': [hipaa('164.312(e)(2)'), update('164.312(g)')],
  'cert.expired': [hipaa('164.312(e)(2)'), update('164.312(g)')],
  'cert.expired_unused': [hipaa('164.308(a)(1)(ii)(B)')],
  'cert.weak_key': [hipaa('164.312(e)(2)(ii)'), ...PROPOSED_ENCRYPTION],
  'cert.inventory_partial': [hipaa('164.310(d)(1)'), update('164.308(a)(1)(ii)(A)')],
  'cert.renewal_blocked': [hipaa('164.312(e)(2)'), update('164.312(g)')],
  'cert.renewal_unknown_trust': [hipaa('164.312(e)(2)'), update('164.312(g)')],
  'engine.encryption_key_short': [hipaa('164.312(a)(2)(iv)'), ...PROPOSED_ENCRYPTION],
  'engine.export_unencrypted': [hipaa('164.312(a)(2)(iv)'), ...PROPOSED_ENCRYPTION],
  'engine.properties_unencrypted': [hipaa('164.312(a)(2)(iv)'), ...PROPOSED_ENCRYPTION],
  'engine.smtp_plaintext': [hipaa('164.312(e)(1)'), ...PROPOSED_ENCRYPTION],
  'engine.auto_logoff_off': [hipaa('164.312(a)(2)(iii)'), update('164.312(a)(2)(iv)')],
  'engine.login_notification_off': [hipaa('164.308(a)(5)(ii)(C)')],
  'tls.plaintext_phi': [hipaa('164.312(e)(1)'), ...PROPOSED_ENCRYPTION],
  'tls.plaintext': [hipaa('164.312(e)(1)')],
  'tls.old_version': [hipaa('164.312(e)(2)(ii)'), ...PROPOSED_ENCRYPTION],
  'tls.weak_cipher': [hipaa('164.312(e)(2)(ii)'), ...PROPOSED_ENCRYPTION],
  'tls.config_mismatch': [hipaa('164.312(e)(1)'), ...PROPOSED_ENCRYPTION],
  'tls.chain_invalid': [hipaa('164.312(e)(2)'), ...PROPOSED_ENCRYPTION],
  'tls.admin_plain_http': [hipaa('164.312(e)(1)'), ...PROPOSED_ENCRYPTION],
  'engine.unsupported_version': [hipaa('164.308(a)(1)(ii)(B)'), ...PROPOSED_PATCHING],
  'engine.known_flaw': [hipaa('164.308(a)(1)(ii)(B)'), ...PROPOSED_PATCHING],
  // M32 R1c: the engine plugin's record. Audit controls for the record itself; the review of
  // system activity for what the record shows; transmission security for the two rules about
  // encryption on the way. Only sections of the rule in force: no proposed rule is claimed.
  'plugin.chain_broken': [hipaa('164.312(b)')],
  'plugin.gone': [hipaa('164.312(b)')],
  'plugin.records_lost': [hipaa('164.312(b)')],
  'plugin.guard_off': [hipaa('164.312(b)')],
  'plugin.changed_outside': [hipaa('164.308(a)(1)(ii)(D)')],
  'plugin.event_flood': [hipaa('164.308(a)(1)(ii)(D)')],
  'plugin.rule_hit.outside_no_tls': [hipaa('164.312(e)(1)')],
  // Ended (D-266); kept for the findings and the evidence packs of before.
  'plugin.rule_hit.new_outside_address': [hipaa('164.308(a)(1)(ii)(D)')],
  'plugin.rule_hit.tls_checks_off': [hipaa('164.312(e)(1)')],
  'plugin.rule_hit.retention_short': [hipaa('164.308(a)(1)(ii)(D)')],
  'plugin.rule_hit.broken_route': [hipaa('164.308(a)(1)(ii)(D)')],
  'plugin.rule_hit.address_at_run_time': [hipaa('164.308(a)(1)(ii)(D)')],
  // M30 L3, M40: the login Fivo's gateway reads the engine's database with holds rights the
  // gateway refuses, to write or administer (access control, 164.312(a)(1)). No proposed section is mapped.
  'database.login_too_wide': [hipaa('164.312(a)(1)')],
  // The operational checks of M30 L3 (`dbhealth.*`) are not here on purpose: they give
  // evidence for no rule.
};

const Day = z.string().regex(/^\d{4}-\d{2}-\d{2}$/);

/** A rule of a finding, as the people's routes and the tools answer it. */
export const FindingRuleSchema = z.strictObject({
  ruleId: z.string().max(64),
  name: z.string().max(200),
  section: z.string().max(128),
  status: z.enum(COMPLIANCE_RULE_STATUSES),
  /** The day the rule's status was last read in its source. */
  statusCheckedOn: Day,
  appliesTo: z.string().max(300),
});
export type FindingRule = z.infer<typeof FindingRuleSchema>;

/** A rule section of a check with the rule's source: one row of a pack's `checkRules`. */
export interface CheckRule extends FindingRule {
  source: string;
}

const STATUS_ORDER: Record<ComplianceRuleStatus, number> = {
  in_force: 0,
  proposed: 1,
  benchmark: 2,
};

/**
 * The rules of one check, in a fixed order: in force, proposed, benchmark, then the order of
 * the list, then the order of the mapping. A check id the mapping does not know (a check
 * that left the catalogue) answers an empty list. A mapping to a rule that is not on the
 * list is left out: a section never stands without its rule's name and status.
 */
export function rulesOfCheck(
  checkId: string,
  rules: ComplianceRuleList = COMPLIANCE_RULES,
  mapping: Readonly<Record<string, readonly CheckRuleSection[]>> = CHECK_RULE_SECTIONS,
): CheckRule[] {
  const sections = Object.hasOwn(mapping, checkId) ? (mapping[checkId] ?? []) : [];
  return sections
    .flatMap((entry, at) => {
      const position = rules.findIndex((rule) => rule.id === entry.ruleId);
      const rule = rules[position];
      return rule === undefined ? [] : [{ entry, at, position, rule }];
    })
    .sort(
      (a, b) =>
        STATUS_ORDER[a.rule.status] - STATUS_ORDER[b.rule.status] ||
        a.position - b.position ||
        a.at - b.at,
    )
    .map(({ entry, rule }) => ({
      ruleId: rule.id,
      name: rule.name,
      section: entry.section,
      status: rule.status,
      statusCheckedOn: rule.statusCheckedOn,
      appliesTo: rule.appliesTo,
      source: rule.source,
    }));
}

/** The same, without the source: what a finding answers. */
export function findingRulesOf(
  checkId: string,
  rules: ComplianceRuleList = COMPLIANCE_RULES,
): FindingRule[] {
  return rulesOfCheck(checkId, rules).map((rule) => ({
    ruleId: rule.ruleId,
    name: rule.name,
    section: rule.section,
    status: rule.status,
    statusCheckedOn: rule.statusCheckedOn,
    appliesTo: rule.appliesTo,
  }));
}
