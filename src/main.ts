#!/usr/bin/env node
// CLI entry point. All IO is injectable so tests can drive the same code
// path a real `node dist/main.js <token>` would.

import { readFileSync } from 'node:fs';
import { decode, JwtParseError } from './decoder.js';
import { formatJson, formatText } from './formatters.js';
import {
  HMAC_ALGS,
  SUPPORTED_ALGS,
  verify,
  VerifyError,
  type VerifyAlg,
} from './verifier.js';
import { readClipboard, ClipboardError } from './clipboard.js';

export interface RunIO {
  argv: string[];
  env: NodeJS.ProcessEnv;
  stdout: NodeJS.WritableStream;
  stderr: NodeJS.WritableStream;
  stdin?: NodeJS.ReadableStream;
  now?: () => number; // ms since epoch
  /** for tests: override the clipboard reader */
  readClipboard?: () => string;
  /** for tests: override filesystem reads (public key files) */
  readFile?: (path: string) => Buffer;
}

interface ParsedArgs {
  token: string | null;
  fromStdin: boolean;
  fromClipboard: boolean;
  format: 'text' | 'json';
  color: boolean | null; // null = auto
  verify: boolean;
  secret: string | null;
  publicKeyPath: string | null;
  forceAlg: VerifyAlg | null;
  strict: boolean;
  help: boolean;
  version: boolean;
}

const VERSION = '0.1.0';

const HELP = `jwt-inspect ${VERSION} — decode and verify JWTs with zero deps.

Usage:
  jwt-inspect <token>
  jwt-inspect -                       read token from stdin
  jwt-inspect --clipboard             read token from system clipboard

Output:
  --format text|json    default: text (colorized)
  --no-color            disable ANSI color (also: NO_COLOR=1)

Verification:
  --verify              verify the signature (exit 1 if invalid)
  --secret <str>        HMAC secret  (HS256/HS384/HS512)
  --public-key <file>   PEM public key  (RS256/384/512, ES256/384, EdDSA)
  --alg <ALG>           force-declare expected alg (allowlist of one)
  --strict              refuse weak/suspicious choices (short secrets, etc.)

Exit codes:
  0 ok  (and if --verify, signature valid)
  1 parse error, verification failed, or runtime error
  2 bad command-line arguments

Supported algs: ${SUPPORTED_ALGS.join(', ')}
`;

function parseArgs(argv: string[]): { ok: true; args: ParsedArgs } | { ok: false; error: string } {
  const a: ParsedArgs = {
    token: null,
    fromStdin: false,
    fromClipboard: false,
    format: 'text',
    color: null,
    verify: false,
    secret: null,
    publicKeyPath: null,
    forceAlg: null,
    strict: false,
    help: false,
    version: false,
  };
  const positional: string[] = [];
  let i = 0;
  while (i < argv.length) {
    const cur = argv[i] as string;
    const next = (): string => {
      const v = argv[i + 1];
      if (v == null) throw new Error(`${cur} needs a value`);
      i += 1;
      return v;
    };
    try {
      switch (cur) {
        case '-h':
        case '--help':
          a.help = true;
          break;
        case '-V':
        case '--version':
          a.version = true;
          break;
        case '--format': {
          const v = next();
          if (v !== 'text' && v !== 'json') {
            return { ok: false, error: `--format must be text|json, got "${v}"` };
          }
          a.format = v;
          break;
        }
        case '--no-color':
          a.color = false;
          break;
        case '--color':
          a.color = true;
          break;
        case '--clipboard':
          a.fromClipboard = true;
          break;
        case '--verify':
          a.verify = true;
          break;
        case '--secret':
          a.secret = next();
          break;
        case '--public-key':
          a.publicKeyPath = next();
          break;
        case '--alg': {
          const v = next();
          if (!SUPPORTED_ALGS.includes(v as VerifyAlg)) {
            return {
              ok: false,
              error: `--alg must be one of ${SUPPORTED_ALGS.join(', ')}`,
            };
          }
          a.forceAlg = v as VerifyAlg;
          break;
        }
        case '--strict':
          a.strict = true;
          break;
        case '-':
          a.fromStdin = true;
          break;
        default:
          if (cur.startsWith('--')) {
            return { ok: false, error: `unknown flag: ${cur}` };
          }
          positional.push(cur);
      }
    } catch (e) {
      return { ok: false, error: e instanceof Error ? e.message : String(e) };
    }
    i += 1;
  }
  if (positional.length > 1) {
    return { ok: false, error: `expected one token, got ${positional.length}` };
  }
  if (positional.length === 1) {
    a.token = positional[0] as string;
  }
  return { ok: true, args: a };
}

async function readAll(stream: NodeJS.ReadableStream): Promise<string> {
  const chunks: Buffer[] = [];
  return new Promise((resolve, reject) => {
    stream.on('data', (c: Buffer | string) =>
      chunks.push(typeof c === 'string' ? Buffer.from(c) : c),
    );
    stream.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    stream.on('error', reject);
  });
}

export async function main(io: RunIO): Promise<number> {
  const parsed = parseArgs(io.argv);
  if (!parsed.ok) {
    io.stderr.write(`error: ${parsed.error}\n`);
    io.stderr.write('try --help\n');
    return 2;
  }
  const args = parsed.args;
  if (args.help) {
    io.stdout.write(HELP);
    return 0;
  }
  if (args.version) {
    io.stdout.write(`${VERSION}\n`);
    return 0;
  }

  // Resolve the token
  let token: string;
  try {
    if (args.fromClipboard) {
      token = (io.readClipboard ?? readClipboard)();
    } else if (args.fromStdin) {
      if (!io.stdin) {
        io.stderr.write('error: no stdin available\n');
        return 2;
      }
      token = (await readAll(io.stdin)).trim();
    } else if (args.token !== null) {
      token = args.token;
    } else {
      io.stderr.write('error: no token provided (pass one, use `-`, or --clipboard)\n');
      return 2;
    }
  } catch (e) {
    if (e instanceof ClipboardError) {
      io.stderr.write(`error: ${e.message}\n`);
      return 1;
    }
    io.stderr.write(`error: ${e instanceof Error ? e.message : String(e)}\n`);
    return 1;
  }

  // Decode
  let decoded;
  try {
    decoded = decode(token);
  } catch (e) {
    if (e instanceof JwtParseError) {
      io.stderr.write(`parse error: ${e.message}\n`);
      return 1;
    }
    throw e;
  }

  // Color detection
  const color =
    args.color !== null
      ? args.color
      : io.env.NO_COLOR == null && args.format === 'text' && isTty(io.stdout);

  // Verify (if asked)
  let verifyResult: { ok: boolean; message: string } | null = null;
  if (args.verify) {
    try {
      const allowedAlgs: VerifyAlg[] | undefined = args.forceAlg
        ? [args.forceAlg]
        : undefined;

      let publicKey: Buffer | undefined;
      if (args.publicKeyPath) {
        publicKey = (io.readFile ?? readFileSync)(args.publicKeyPath);
      }

      const ok = verify(decoded, {
        secret: args.secret ?? undefined,
        publicKey,
        allowedAlgs,
        strict: args.strict,
      });
      verifyResult = ok
        ? { ok: true, message: `signature valid (alg=${decoded.header.alg})` }
        : {
            ok: false,
            message: `signature invalid (wrong key? expected alg=${decoded.header.alg})`,
          };
      // strict heuristic: warn (and fail) when alg is HS* with no allowlist
      if (
        args.strict &&
        allowedAlgs == null &&
        HMAC_ALGS.includes(decoded.header.alg as VerifyAlg)
      ) {
        io.stderr.write(
          'warning: --strict without --alg; an attacker could alg-confuse HS<->RS.\n',
        );
      }
    } catch (e) {
      if (e instanceof VerifyError) {
        verifyResult = { ok: false, message: e.message };
      } else {
        verifyResult = {
          ok: false,
          message: e instanceof Error ? e.message : String(e),
        };
      }
    }
  }

  const formatOpts = {
    color,
    nowSeconds: Math.floor((io.now ? io.now() : Date.now()) / 1000),
    verified: verifyResult,
  };
  const out =
    args.format === 'json'
      ? formatJson(decoded, formatOpts)
      : formatText(decoded, formatOpts);
  io.stdout.write(out + '\n');

  if (args.verify && (verifyResult === null || !verifyResult.ok)) {
    return 1;
  }
  return 0;
}

function isTty(stream: NodeJS.WritableStream): boolean {
  return Boolean((stream as unknown as { isTTY?: boolean }).isTTY);
}

// Entry point when invoked as a script
const isDirect =
  import.meta.url === `file://${process.argv[1]}` ||
  process.argv[1]?.endsWith('/main.js') === true ||
  process.argv[1]?.endsWith('\\main.js') === true;
if (isDirect) {
  main({
    argv: process.argv.slice(2),
    env: process.env,
    stdout: process.stdout,
    stderr: process.stderr,
    stdin: process.stdin,
  }).then(
    (code) => process.exit(code),
    (err) => {
      process.stderr.write(`fatal: ${err instanceof Error ? err.stack ?? err.message : String(err)}\n`);
      process.exit(1);
    },
  );
}
