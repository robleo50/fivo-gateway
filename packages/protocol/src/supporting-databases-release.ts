/**
 * Whether the databases beside an engine (supporting databases, M30 L6) can be used: no, for
 * every organization, engine and gateway (openspec/changes/m30-supporting-databases). Six gate
 * rounds each found another fault in what a login's self-test and a count say of the customer's
 * database, so the feature is switched off and redesigned
 * (openspec/changes/supporting-databases-redesign), not patched again.
 *
 * This constant is the only thing that decides it. No environment value, stored row, admin,
 * agent or gateway version opens the feature: the hub's routes and an agent's tools answer one
 * fixed refusal, the hub puts no database in a gateway's config and sends none of the four
 * reads, the gateway takes none and opens no login, and no screen shows it. The engine's own
 * database (M30 L3, engine-database.ts) is another feature and stays on.
 *
 * There is no function that changes it. The tests of the feature's own code replace this module
 * (`vi.mock`), which no built program can do.
 */
export const SUPPORTING_DATABASES_RELEASED: boolean = false;
