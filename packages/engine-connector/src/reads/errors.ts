/** Why a read failed: a fixed code, never engine text. */
export type ReadErrorCode =
  | 'not_found'
  | 'answer_too_large'
  | 'bad_answer'
  | 'engine_error'
  | 'not_installed'
  // M20 U3a: `read.channel_definition` only.
  | 'definition_too_large'
  // M20 U7a: `read.message_content` and `read.message_attachment` only.
  | 'content_too_large';

export class ReadError extends Error {
  constructor(readonly code: ReadErrorCode) {
    super(`read failed: ${code}`);
    this.name = 'ReadError';
  }
}
