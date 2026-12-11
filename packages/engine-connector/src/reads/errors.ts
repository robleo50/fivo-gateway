/** Why a read failed: a fixed code, never engine text. */
export type ReadErrorCode =
  'not_found' | 'answer_too_large' | 'bad_answer' | 'engine_error' | 'not_installed';

export class ReadError extends Error {
  constructor(readonly code: ReadErrorCode) {
    super(`read failed: ${code}`);
    this.name = 'ReadError';
  }
}
