/**
 * Secret masking for the read tools (M10 AC2a). Runs on the gateway, before anything leaves
 * it. The field lists already drop every field that is a secret by name (connector passwords
 * and user names, SMTP settings, configuration map values, private keys); this module masks
 * what can hide inside text the tools do return: script and template code, descriptions,
 * comments and log lines.
 *
 * Masked, in code and text:
 * - a string literal on the same line as, and after, a name that sounds secret (password,
 *   passwd, pwd, secret, token, apikey, api_key, auth, credential, private_key, bearer, ...);
 * - a literal or word that is itself credential-shaped: `Bearer x`, `Basic x`, a JWT, a PEM
 *   block, a URL with a user part, inline `user/password@` credentials (Oracle JDBC),
 *   `password=x` style pairs, and long high-entropy runs.
 * The mask is a fixed word, so the length of the secret is not given away either.
 */
export const MASK = '***masked***';

/**
 * M30 L1: how every hidden-text marker of the agent data filter starts. The same as
 * @fivo/protocol HIDDEN_PREFIX (this package does not depend on it; a test compares them).
 * Nothing here ever writes a text that holds it to an engine.
 */
export const HIDDEN_PREFIX = '[[hidden:';

/**
 * M30 L1: the agent data filter, handed in by the caller (the gateway, the hub). `restore`
 * puts the engine's text back at each marker of an agent's text, given the view the read
 * filtered, and answers undefined when it cannot; `show` is the filter itself.
 */
export interface HiddenText {
  restore: (
    edited: string,
    view: string,
    kind: 'code' | 'text' | 'name' | 'label',
  ) => string | undefined;
  show: (text: string, kind: 'code' | 'text' | 'name' | 'label') => string;
}

const SECRET_NAME =
  /(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|apikey|auth(?:orization)?|credential|private[_-]?key|access[_-]?key|client[_-]?secret|bearer|sas|signature)/i;

/** A JavaScript or Java-ish string literal: '...', "..." or `...` (one line). */
const LITERAL = /(['"`])((?:\\.|(?!\1)[^\\\n])*)\1/g;

const PEM =
  /-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)-----[\s\S]*?-----END [A-Z0-9 ]*-----/g;
const JWT = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const AUTH_SCHEME = /\b(Bearer|Basic|Digest)\s+[A-Za-z0-9._~+/=-]{6,}/gi;
const URL_USER = /\b([a-z][a-z0-9+.-]{1,20}:\/\/)[^\s:@/'"`]+(?::[^\s@/'"`]*)?@/gi;
/** Inline credentials without `://`, as in Oracle's `jdbc:oracle:thin:user/password@host`. */
const INLINE_USER = /:[^\s:/@'"`]+\/[^\s@'"`]+@/g;
const PAIR =
  /\b((?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|auth|key|sig|signature|sas|client[_-]?secret)\s*[=:]\s*)([^\s&;,'"`]+)/gi;

function entropyLooksSecret(text: string): boolean {
  if (text.length < 24 || /\s/.test(text)) return false;
  if (!/^[A-Za-z0-9+/=_-]+$/.test(text)) return false;
  const classes =
    Number(/[a-z]/.test(text)) + Number(/[A-Z]/.test(text)) + Number(/[0-9]/.test(text));
  return classes >= 2 && !/^[0-9a-f]{8}-[0-9a-f]{4}-/i.test(text);
}

export interface Masked {
  text: string;
  masked: number;
}

/** Masks credential-shaped pieces anywhere in a text. */
/** `mask` is the word put in place (MASK unless a caller names its own). */
export function maskText(input: string, mask: string = MASK): Masked {
  let masked = 0;
  const count = (replacement: string) => () => {
    masked++;
    return replacement;
  };
  let text = input.replace(PEM, count(mask));
  text = text.replace(JWT, count(mask));
  text = text.replace(AUTH_SCHEME, (_all, scheme: string) => {
    masked++;
    return `${scheme} ${mask}`;
  });
  text = text.replace(URL_USER, (_all, scheme: string) => {
    masked++;
    return `${scheme}${mask}@`;
  });
  text = text.replace(INLINE_USER, () => {
    masked++;
    return `:${mask}@`;
  });
  text = text.replace(PAIR, (_all, head: string) => {
    masked++;
    return `${head}${mask}`;
  });
  return { text, masked };
}

/**
 * Masks script or template code: every literal after a secret-sounding name on its line,
 * every credential-shaped literal, then `maskText` over the whole.
 */
export function maskCode(input: string, mask: string = MASK): Masked {
  let masked = 0;
  const lines = input.split('\n').map((line) => {
    const nameAt = line.search(SECRET_NAME);
    return line.replace(LITERAL, (literal: string, quote: string, body: string, at: number) => {
      if (body.length === 0 || body === mask) return literal;
      const afterName = nameAt >= 0 && at > nameAt;
      if (afterName || entropyLooksSecret(body)) {
        masked++;
        return `${quote}${mask}${quote}`;
      }
      return literal;
    });
  });
  const rest = maskText(lines.join('\n'), mask);
  return { text: rest.text, masked: masked + rest.masked };
}

/** Cuts text to `max` characters. */
export function cut(text: string, max: number): { text: string; truncated: boolean } {
  return text.length <= max
    ? { text, truncated: false }
    : { text: text.slice(0, max), truncated: true };
}

/** Code for a result: masked, then cut. */
export function codeField(
  code: unknown,
  max: number,
): {
  code: string;
  masked: number;
  truncated: boolean;
} {
  const { text, masked } = maskCode(typeof code === 'string' ? code : '');
  const { text: cutText, truncated } = cut(text, max);
  return { code: cutText, masked, truncated };
}

/** Free text for a result (a description, a comment, a log line): masked, then cut. */
export function textField(value: unknown, max: number): { text: string; masked: number } {
  if (typeof value !== 'string') return { text: '', masked: 0 };
  const { text, masked } = maskText(value);
  return { text: cut(text, max).text, masked };
}
