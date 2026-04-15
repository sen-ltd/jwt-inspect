import { describe, it, expect } from 'vitest';
import {
  decode,
  humanizeSeconds,
  JwtParseError,
  secondsUntil,
} from '../src/decoder.js';

// The canonical jwt.io example token, HS256 with secret "your-256-bit-secret".
const EXAMPLE =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.' +
  'eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.' +
  'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';

describe('decoder', () => {
  it('parses a valid token into header/payload/signature', () => {
    const r = decode(EXAMPLE);
    expect(r.header.alg).toBe('HS256');
    expect(r.header.typ).toBe('JWT');
    expect(r.payload.sub).toBe('1234567890');
    expect(r.payload.name).toBe('John Doe');
    expect(r.payload.iat).toBe(1516239022);
    expect(r.signatureBytes.length).toBe(32);
    expect(r.signingInput.split('.')).toHaveLength(2);
  });

  it('rejects a token that does not have three segments', () => {
    expect(() => decode('one.two')).toThrow(JwtParseError);
    expect(() => decode('')).toThrow(JwtParseError);
    expect(() => decode('a.b.c.d')).toThrow(JwtParseError);
  });

  it('rejects a header that is not valid json', () => {
    // "zzz" is valid base64url but decodes to binary garbage
    expect(() => decode('zzz.zzz.zzz')).toThrow(JwtParseError);
  });

  it('rejects a header that is not a json object', () => {
    // base64url("42") . base64url("{}") . ""
    expect(() => decode('NDI.e30.')).toThrow(/header/);
  });

  it('rejects a header without an alg', () => {
    // {"typ":"JWT"}
    const h = 'eyJ0eXAiOiJKV1QifQ';
    const p = 'e30'; // {}
    expect(() => decode(`${h}.${p}.`)).toThrow(/alg/);
  });

  it('accepts an empty signature (alg:none shape)', () => {
    // {"alg":"none"}
    const h = 'eyJhbGciOiJub25lIn0';
    const p = 'e30';
    const r = decode(`${h}.${p}.`);
    expect(r.header.alg).toBe('none');
    expect(r.signatureBytes.length).toBe(0);
  });
});

describe('time helpers', () => {
  it('secondsUntil computes positive and negative deltas', () => {
    expect(secondsUntil(2_000, 1_000 * 1_000)).toBe(1_000);
    expect(secondsUntil(500, 1_000 * 1_000)).toBe(-500);
  });

  it('humanizeSeconds formats ranges', () => {
    expect(humanizeSeconds(5)).toBe('5s');
    expect(humanizeSeconds(65)).toBe('1m5s');
    expect(humanizeSeconds(3_600)).toBe('1h0m');
    expect(humanizeSeconds(90_061)).toMatch(/^1d/);
    expect(humanizeSeconds(-30)).toBe('-30s');
  });
});
