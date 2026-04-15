import { describe, it, expect } from 'vitest';
import {
  base64urlDecode,
  base64urlDecodeToString,
  base64urlEncode,
} from '../src/base64url.js';

describe('base64url', () => {
  it('encodes ascii without padding', () => {
    expect(base64urlEncode('hello')).toBe('aGVsbG8');
  });

  it('replaces + and / with - and _', () => {
    // 0xfb 0xff -> base64 "+/8=" -> base64url "-_8"
    expect(base64urlEncode(Buffer.from([0xfb, 0xff]))).toBe('-_8');
  });

  it('round-trips random-ish binary', () => {
    const samples = [
      Buffer.from([]),
      Buffer.from([0]),
      Buffer.from('The quick brown fox jumps over the lazy dog'),
      Buffer.from([0x00, 0xff, 0xfb, 0x01, 0x7f, 0x80]),
    ];
    for (const s of samples) {
      const round = base64urlDecode(base64urlEncode(s));
      expect(round.equals(s)).toBe(true);
    }
  });

  it('decodes the canonical JWT header', () => {
    // {"alg":"HS256","typ":"JWT"}
    expect(
      base64urlDecodeToString('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9'),
    ).toBe('{"alg":"HS256","typ":"JWT"}');
  });

  it('rejects non-base64url characters', () => {
    expect(() => base64urlDecode('abc!')).toThrow(/invalid base64url/);
    expect(() => base64urlDecode('a b')).toThrow(/invalid base64url/);
  });
});
