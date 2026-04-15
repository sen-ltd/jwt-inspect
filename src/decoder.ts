// Parse a compact-serialized JWT (RFC 7519) into its three parts.
// A JWT is `<headerB64url>.<payloadB64url>.<signatureB64url>` — we do not
// touch the signature bytes here; that is the verifier's job. Decode is
// deliberately lax: if a claim we do not recognize is present we leave it
// alone; if the header is not a JSON object we raise.

import { base64urlDecode, base64urlDecodeToString } from './base64url.js';

export interface JwtHeader {
  alg: string;
  typ?: string;
  kid?: string;
  [k: string]: unknown;
}

export interface JwtPayload {
  iss?: string;
  sub?: string;
  aud?: string | string[];
  exp?: number;
  nbf?: number;
  iat?: number;
  jti?: string;
  [k: string]: unknown;
}

export interface DecodedJwt {
  header: JwtHeader;
  payload: JwtPayload;
  /** base64url signature segment, exactly as it appeared in the token */
  signature: string;
  /** raw signature bytes (may be empty for `alg: none`) */
  signatureBytes: Buffer;
  /** the "signing input": `<headerB64url>.<payloadB64url>` — what gets signed */
  signingInput: string;
  /** original string we parsed */
  raw: string;
}

export class JwtParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'JwtParseError';
  }
}

export function decode(token: string): DecodedJwt {
  const trimmed = token.trim();
  if (trimmed.length === 0) {
    throw new JwtParseError('empty token');
  }
  const parts = trimmed.split('.');
  if (parts.length !== 3) {
    throw new JwtParseError(
      `expected 3 segments separated by ".", got ${parts.length}`,
    );
  }
  const [h, p, s] = parts as [string, string, string];

  let header: JwtHeader;
  try {
    const parsed = JSON.parse(base64urlDecodeToString(h));
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('header is not a JSON object');
    }
    header = parsed as JwtHeader;
  } catch (e) {
    throw new JwtParseError(
      `header: ${e instanceof Error ? e.message : String(e)}`,
    );
  }
  if (typeof header.alg !== 'string') {
    throw new JwtParseError('header: missing or non-string "alg"');
  }

  let payload: JwtPayload;
  try {
    const parsed = JSON.parse(base64urlDecodeToString(p));
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('payload is not a JSON object');
    }
    payload = parsed as JwtPayload;
  } catch (e) {
    throw new JwtParseError(
      `payload: ${e instanceof Error ? e.message : String(e)}`,
    );
  }

  let signatureBytes: Buffer;
  try {
    signatureBytes = s === '' ? Buffer.alloc(0) : base64urlDecode(s);
  } catch (e) {
    throw new JwtParseError(
      `signature: ${e instanceof Error ? e.message : String(e)}`,
    );
  }

  return {
    header,
    payload,
    signature: s,
    signatureBytes,
    signingInput: `${h}.${p}`,
    raw: trimmed,
  };
}

/** seconds-since-epoch helpers used by the formatter for `exp`/`iat`/`nbf`. */
export function secondsUntil(target: number, now: number): number {
  return target - Math.floor(now / 1000);
}

export function humanizeSeconds(secs: number): string {
  const abs = Math.abs(secs);
  const sign = secs < 0 ? '-' : '';
  if (abs < 60) return `${sign}${abs}s`;
  if (abs < 3600) return `${sign}${Math.floor(abs / 60)}m${abs % 60}s`;
  if (abs < 86400) {
    const h = Math.floor(abs / 3600);
    const m = Math.floor((abs % 3600) / 60);
    return `${sign}${h}h${m}m`;
  }
  const d = Math.floor(abs / 86400);
  const h = Math.floor((abs % 86400) / 3600);
  return `${sign}${d}d${h}h`;
}
