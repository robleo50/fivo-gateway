/**
 * Whether Fivo reads what channel code uses (the script reader of M35 O2): no, for every engine
 * (D-279, openspec/changes/script-reader-off). The reader is redesigned first.
 *
 * This constant is the only thing that decides it. No environment value, engine id, stored row
 * or gateway version turns the reader on: the hub asks no gateway for it and refuses its frame,
 * the gateway starts no pass, and no answer is made from a stored row. `CODE_USES_OFF` can only
 * stop the reader, once it is released.
 *
 * There is no function that changes it. The tests of the reader's own code replace this module
 * (`vi.mock`), which no built program can do.
 */
export const CODE_READER_RELEASED: boolean = false;
