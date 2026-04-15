// base64url — RFC 7515 §2, Appendix C. No padding, `+`→`-`, `/`→`_`.
// Implemented from scratch to keep the dependency count at zero. Node's
// Buffer can do base64, and we only need to rewrite the three characters
// that differ and handle the missing padding on decode.

export function base64urlEncode(input: Uint8Array | string): string {
  const buf =
    typeof input === 'string' ? Buffer.from(input, 'utf8') : Buffer.from(input);
  return buf
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

export function base64urlDecode(input: string): Buffer {
  if (!/^[A-Za-z0-9_-]*$/.test(input)) {
    throw new Error('invalid base64url: contains non-base64url characters');
  }
  // re-add padding to a multiple of 4
  const pad = input.length % 4;
  const padded =
    pad === 0 ? input : pad === 2 ? input + '==' : pad === 3 ? input + '=' : (() => {
      throw new Error('invalid base64url: length');
    })();
  const b64 = padded.replace(/-/g, '+').replace(/_/g, '/');
  return Buffer.from(b64, 'base64');
}

export function base64urlDecodeToString(input: string): string {
  return base64urlDecode(input).toString('utf8');
}
