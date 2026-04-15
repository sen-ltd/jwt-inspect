// Output formatters. `text` is colorized ANSI for humans; `json` is
// machine-readable so people can pipe this into `jq`. Colors are hand-rolled
// to keep the dep count at zero and to respect NO_COLOR.

import type { DecodedJwt } from './decoder.js';
import { humanizeSeconds, secondsUntil } from './decoder.js';

export interface FormatOptions {
  color: boolean;
  nowSeconds: number;
  /** when verification was attempted, this is the outcome; null = not attempted */
  verified: { ok: boolean; message: string } | null;
}

const esc = '\x1b[';
const RESET = `${esc}0m`;
const DIM = `${esc}2m`;
const BOLD = `${esc}1m`;
const CYAN = `${esc}36m`;
const YELLOW = `${esc}33m`;
const GREEN = `${esc}32m`;
const RED = `${esc}31m`;
const MAGENTA = `${esc}35m`;

function paint(on: boolean, code: string, s: string): string {
  return on ? `${code}${s}${RESET}` : s;
}

/** lightweight JSON colorizer — keys cyan, strings green, numbers yellow, bool/null magenta. */
export function colorizeJson(value: unknown, color: boolean, indent = 2): string {
  const raw = JSON.stringify(value, null, indent);
  if (!color) return raw;
  // This is a token-level pass, not a real parser. It only needs to handle
  // the output of JSON.stringify, which is very restricted.
  return raw.replace(
    /("(?:\\.|[^"\\])*")(\s*:)?|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)|\b(true|false|null)\b/g,
    (_m, str, colon, num, lit) => {
      if (str !== undefined) {
        if (colon) return `${paint(true, CYAN, str)}${colon}`;
        return paint(true, GREEN, str);
      }
      if (num !== undefined) return paint(true, YELLOW, num);
      if (lit !== undefined) return paint(true, MAGENTA, lit);
      return _m;
    },
  );
}

export function formatText(jwt: DecodedJwt, opts: FormatOptions): string {
  const lines: string[] = [];
  const B = (s: string) => paint(opts.color, BOLD, s);
  const D = (s: string) => paint(opts.color, DIM, s);

  lines.push(B('Header'));
  lines.push(colorizeJson(jwt.header, opts.color));
  lines.push('');
  lines.push(B('Payload'));
  lines.push(colorizeJson(jwt.payload, opts.color));
  lines.push('');
  lines.push(B('Signature'));
  lines.push(
    D(
      jwt.signature === ''
        ? '(empty — alg:none)'
        : `${jwt.signature}  (${jwt.signatureBytes.length} bytes)`,
    ),
  );

  // Computed fields
  const computed: string[] = [];
  const exp = jwt.payload.exp;
  if (typeof exp === 'number') {
    const until = secondsUntil(exp, opts.nowSeconds * 1000);
    const h = humanizeSeconds(until);
    const label =
      until > 0
        ? paint(opts.color, GREEN, `expires in ${h}`)
        : paint(opts.color, RED, `EXPIRED ${humanizeSeconds(-until)} ago`);
    computed.push(`  exp  ${exp}  ${label}`);
  }
  const iat = jwt.payload.iat;
  if (typeof iat === 'number') {
    const ago = Math.floor(opts.nowSeconds) - iat;
    computed.push(`  iat  ${iat}  ${D(`issued ${humanizeSeconds(ago)} ago`)}`);
  }
  const nbf = jwt.payload.nbf;
  if (typeof nbf === 'number') {
    const until = secondsUntil(nbf, opts.nowSeconds * 1000);
    const label =
      until <= 0
        ? paint(opts.color, GREEN, 'active')
        : paint(opts.color, YELLOW, `not yet valid (${humanizeSeconds(until)})`);
    computed.push(`  nbf  ${nbf}  ${label}`);
  }
  if (computed.length > 0) {
    lines.push('');
    lines.push(B('Times'));
    lines.push(...computed);
  }

  if (opts.verified !== null) {
    lines.push('');
    lines.push(B('Verification'));
    const mark = opts.verified.ok
      ? paint(opts.color, GREEN, '\u2713')
      : paint(opts.color, RED, '\u2717');
    lines.push(`  ${mark} ${opts.verified.message}`);
  }
  return lines.join('\n');
}

export function formatJson(jwt: DecodedJwt, opts: FormatOptions): string {
  const exp = typeof jwt.payload.exp === 'number' ? jwt.payload.exp : null;
  const expiresIn =
    exp !== null ? secondsUntil(exp, opts.nowSeconds * 1000) : null;
  const out = {
    header: jwt.header,
    payload: jwt.payload,
    signature: {
      b64url: jwt.signature,
      bytes: jwt.signatureBytes.length,
    },
    signing_input: jwt.signingInput,
    expires_in: expiresIn,
    expired: expiresIn === null ? null : expiresIn <= 0,
    verified:
      opts.verified === null
        ? null
        : { ok: opts.verified.ok, message: opts.verified.message },
  };
  return JSON.stringify(out, null, 2);
}
