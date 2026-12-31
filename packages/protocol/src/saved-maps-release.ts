/**
 * Whether Fivo saves which map each engine has, once a day, and shows it (M35 step 5, D-288;
 * openspec/changes/topology-stored-map). On since 31 December 2026, for the nights
 * of its proof (openspec/changes/topology-stored-map-proof): a night that was not saved cannot
 * be made up later.
 *
 * This constant is the only thing that decides it, for every organization and engine: the
 * worker's pass that saves, the alert `topology_map_not_saved` and its rule, the date box of the
 * page, the day of `fivo_topology_map`, the routes of a day and the lines of the evidence pack.
 * Off: no row is saved, no alert is raised, nothing shows a date and a pack has the format it had
 * before. What was saved while it was on stays stored.
 *
 * No environment value, row, admin or agent changes it. The tests of the feature replace this
 * module (`vi.mock`), which no built program can do.
 */
export const SAVED_MAPS_RELEASED: boolean = true;
