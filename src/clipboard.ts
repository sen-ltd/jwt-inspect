// Optional clipboard reader. macOS has `pbpaste` preinstalled; Linux needs
// `xclip` or `wl-paste`. We shell out with spawnSync for simplicity — a
// single blocking read on startup is fine.

import { spawnSync } from 'node:child_process';

export class ClipboardError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ClipboardError';
  }
}

interface Runner {
  (cmd: string, args: string[]): { status: number | null; stdout: Buffer; error?: Error };
}

const defaultRunner: Runner = (cmd, args) => {
  const r = spawnSync(cmd, args, { encoding: 'buffer' });
  return { status: r.status, stdout: r.stdout ?? Buffer.alloc(0), error: r.error };
};

export function readClipboard(
  platform: NodeJS.Platform = process.platform,
  runner: Runner = defaultRunner,
): string {
  const tries: Array<[string, string[]]> =
    platform === 'darwin'
      ? [['pbpaste', []]]
      : platform === 'win32'
      ? [['powershell.exe', ['-NoProfile', '-Command', 'Get-Clipboard']]]
      : [
          ['wl-paste', ['--no-newline']],
          ['xclip', ['-selection', 'clipboard', '-o']],
          ['xsel', ['--clipboard', '--output']],
        ];

  const failures: string[] = [];
  for (const [cmd, args] of tries) {
    const r = runner(cmd, args);
    if (r.error || r.status !== 0) {
      failures.push(`${cmd}: ${r.error?.message ?? `exit ${r.status}`}`);
      continue;
    }
    return r.stdout.toString('utf8').trim();
  }
  throw new ClipboardError(
    `could not read clipboard (${platform}): tried ${failures.join('; ')}`,
  );
}
