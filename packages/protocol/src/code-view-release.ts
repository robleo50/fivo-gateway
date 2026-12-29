/**
 * Whether an agent's code view (M38 C1b, code-view.ts) can be open: no, for every organization
 * (D-282, openspec/changes/m38-code-view). The filter of an open view showed names and dates cut
 * by a line end, a tag or an entity. That was the second fault of this kind in it, so it is
 * switched off and redesigned (openspec/changes/m38-code-view-redesign), not patched again.
 *
 * This constant is the only thing that decides it. No environment value, stored row, admin,
 * agent or gateway version opens a view: the filter reads every view as closed, nobody can open
 * one, the hub sends none, the gateway takes none, and no screen offers one.
 *
 * There is no function that changes it. The tests of the open view replace this module
 * (`vi.mock`), which no built program can do.
 */
export const CODE_VIEW_RELEASED: boolean = false;
