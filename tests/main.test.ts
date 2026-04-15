import { describe, it, expect } from 'vitest';
import { Readable } from 'node:stream';
import { createHmac, createSign, generateKeyPairSync } from 'node:crypto';
import { base64urlEncode } from '../src/base64url.js';
import { main, type RunIO } from '../src/main.js';

class Sink {
  chunks: string[] = [];
  write(s: string): boolean {
    this.chunks.push(s);
    return true;
  }
  text(): string {
    return this.chunks.join('');
  }
  // minimal stream shape
  on() {
    return this;
  }
  once() {
    return this;
  }
  emit() {
    return true;
  }
}

function makeIO(argv: string[], extra: Partial<RunIO> = {}): RunIO & {
  stdout: Sink;
  stderr: Sink;
} {
  const stdout = new Sink();
  const stderr = new Sink();
  return {
    argv,
    env: { NO_COLOR: '1' },
    stdout: stdout as unknown as NodeJS.WritableStream,
    stderr: stderr as unknown as NodeJS.WritableStream,
    now: () => 1_700_000_000_000,
    ...extra,
  } as RunIO & { stdout: Sink; stderr: Sink };
}

function hs256(payload: object, secret: string): string {
  const header = { alg: 'HS256', typ: 'JWT' };
  const h = base64urlEncode(JSON.stringify(header));
  const p = base64urlEncode(JSON.stringify(payload));
  const input = `${h}.${p}`;
  const sig = createHmac('sha256', secret).update(input).digest();
  return `${input}.${base64urlEncode(sig)}`;
}

describe('main — CLI', () => {
  it('prints help with --help and exits 0', async () => {
    const io = makeIO(['--help']);
    const code = await main(io);
    expect(code).toBe(0);
    expect((io.stdout as unknown as Sink).text()).toMatch(/jwt-inspect/);
  });

  it('prints the version with -V', async () => {
    const io = makeIO(['-V']);
    const code = await main(io);
    expect(code).toBe(0);
    expect((io.stdout as unknown as Sink).text().trim()).toMatch(/^\d+\.\d+\.\d+/);
  });

  it('decodes a valid token in text mode', async () => {
    const token = hs256({ sub: 'u1', iat: 1_700_000_000 - 60 }, 'topsecret');
    const io = makeIO([token]);
    const code = await main(io);
    expect(code).toBe(0);
    const out = (io.stdout as unknown as Sink).text();
    expect(out).toContain('Header');
    expect(out).toContain('Payload');
    expect(out).toContain('"sub": "u1"');
  });

  it('--format json yields machine-parseable output', async () => {
    const token = hs256({ sub: 'u1' }, 'topsecret');
    const io = makeIO([token, '--format', 'json']);
    const code = await main(io);
    expect(code).toBe(0);
    const parsed = JSON.parse((io.stdout as unknown as Sink).text()) as {
      header: { alg: string };
    };
    expect(parsed.header.alg).toBe('HS256');
  });

  it('verifies HS256 with the right secret (exit 0)', async () => {
    const token = hs256({ sub: 'u1' }, 'topsecret');
    const io = makeIO([token, '--verify', '--secret', 'topsecret', '--format', 'json']);
    const code = await main(io);
    expect(code).toBe(0);
    const parsed = JSON.parse((io.stdout as unknown as Sink).text()) as {
      verified: { ok: boolean };
    };
    expect(parsed.verified.ok).toBe(true);
  });

  it('fails verify with wrong secret (exit 1)', async () => {
    const token = hs256({ sub: 'u1' }, 'topsecret');
    const io = makeIO([token, '--verify', '--secret', 'nope']);
    const code = await main(io);
    expect(code).toBe(1);
  });

  it('returns exit 1 for a parse error', async () => {
    const io = makeIO(['notajwt']);
    const code = await main(io);
    expect(code).toBe(1);
    expect((io.stderr as unknown as Sink).text()).toMatch(/parse error/);
  });

  it('returns exit 2 on bad flags', async () => {
    const io = makeIO(['--nope']);
    const code = await main(io);
    expect(code).toBe(2);
  });

  it('refuses alg:none on --verify', async () => {
    const h = base64urlEncode(JSON.stringify({ alg: 'none', typ: 'JWT' }));
    const p = base64urlEncode(JSON.stringify({ sub: 'attacker' }));
    const token = `${h}.${p}.`;
    const io = makeIO([token, '--verify', '--secret', 'anything', '--format', 'json']);
    const code = await main(io);
    expect(code).toBe(1);
    const parsed = JSON.parse((io.stdout as unknown as Sink).text()) as {
      verified: { ok: boolean; message: string };
    };
    expect(parsed.verified.ok).toBe(false);
    expect(parsed.verified.message).toMatch(/none/);
  });

  it('--alg enforces the allowlist (alg-confusion defense)', async () => {
    const token = hs256({ sub: 'u1' }, 'topsecret');
    const io = makeIO([
      token,
      '--verify',
      '--secret',
      'topsecret',
      '--alg',
      'RS256',
      '--format',
      'json',
    ]);
    const code = await main(io);
    expect(code).toBe(1);
    const parsed = JSON.parse((io.stdout as unknown as Sink).text()) as {
      verified: { ok: boolean; message: string };
    };
    expect(parsed.verified.ok).toBe(false);
    expect(parsed.verified.message).toMatch(/allowed list/);
  });

  it('reads a token from stdin when argv is "-"', async () => {
    const token = hs256({ sub: 'u1' }, 'topsecret');
    const stdin = Readable.from([token + '\n']);
    const io = makeIO(['-'], { stdin: stdin as unknown as NodeJS.ReadableStream });
    const code = await main(io);
    expect(code).toBe(0);
    expect((io.stdout as unknown as Sink).text()).toContain('"sub": "u1"');
  });

  it('reads a token from the clipboard shim', async () => {
    const token = hs256({ sub: 'u1' }, 'topsecret');
    const io = makeIO(['--clipboard'], { readClipboard: () => token });
    const code = await main(io);
    expect(code).toBe(0);
  });

  it('verifies RS256 end-to-end by reading a public key file', async () => {
    const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const header = { alg: 'RS256', typ: 'JWT' };
    const payload = { sub: 'rsa' };
    const h = base64urlEncode(JSON.stringify(header));
    const p = base64urlEncode(JSON.stringify(payload));
    const input = `${h}.${p}`;
    const signer = createSign('RSA-SHA256');
    signer.update(input);
    signer.end();
    const sig = signer.sign(privateKey);
    const token = `${input}.${base64urlEncode(sig)}`;
    const pem = publicKey.export({ type: 'spki', format: 'pem' }) as string;

    const io = makeIO([
      token,
      '--verify',
      '--public-key',
      '/fake/pub.pem',
      '--format',
      'json',
    ], {
      readFile: () => Buffer.from(pem),
    });
    const code = await main(io);
    expect(code).toBe(0);
    const parsed = JSON.parse((io.stdout as unknown as Sink).text()) as {
      verified: { ok: boolean };
    };
    expect(parsed.verified.ok).toBe(true);
  });
});
