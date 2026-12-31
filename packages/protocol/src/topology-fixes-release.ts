/**
 * Whether a fix can be started from the Topology map (M35 F2a "Secure this connection", M35
 * F3a "Renew without breaking the senders"): no, for every organization, engine, person and
 * agent (openspec/changes/topology-fixes-off, D-287). The job over two engines guessed when an
 * answer was missing, and passed a check although an engine was not read.
 *
 * This constant is the only thing that decides it. No environment value, stored row, admin,
 * agent or gateway version opens the feature: a preview, a confirmation, an approval and an
 * agent's proposal answer one fixed refusal, `fivo_plan_fix` is in no tool list, and no screen
 * offers a fix. A job that was open before goes on until it ends or is put back: the worker's
 * pass, reading again, Continue, Put back and Decline do not ask this constant. The switch
 * "changes from the map" of an engine (M35 F1) is another thing and stays.
 *
 * There is no function that changes it. The tests of the feature's own code replace this module
 * (`vi.mock`), which no built program can do.
 */
export const TOPOLOGY_FIXES_RELEASED: boolean = false;
