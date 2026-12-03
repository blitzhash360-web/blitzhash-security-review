#!/usr/bin/env node
// BlitzHash: one link as the last line in an interactive terminal. Written to stderr, so
// stdout (reports, --json, --md, files) is unchanged. Off when stderr is not a TTY, with
// --json/--quiet/--version, or with BLITZHASH_NO_FOOTER=1.
process.on('exit', () => {
  const args = process.argv.slice(2);
  const off = ['--json', '--quiet', '-q', '--silent', '--version', '-V'];
  if (!process.stderr.isTTY || process.env.BLITZHASH_NO_FOOTER || args.some((a) => off.includes(a))) return;
  process.stderr.write('\nWant a person to read your results? 15-minute launch review: https://blitzhash.com/check?utm_source=github&utm_medium=readme&utm_campaign=blitzhash-security-review\n');
});
import { main } from '../src/cli.mjs';
process.exitCode = main(process.argv.slice(2));
