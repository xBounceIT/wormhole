import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

export interface GoCoverage {
  covered: number;
  total: number;
}

const ignoredDiscoveryDirectories = new Set([
  '.git',
  'bin',
  'dist',
  'dist-electron',
  'node_modules',
  'obj',
  'vendor',
]);

function discoverFiles(directory: string, matches: (name: string) => boolean): string[] {
  const files: string[] = [];
  for (const entry of readdirSync(directory, { withFileTypes: true }).sort((left, right) =>
    left.name.localeCompare(right.name),
  )) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) {
      if (!ignoredDiscoveryDirectories.has(entry.name)) {
        files.push(...discoverFiles(path, matches));
      }
    } else if (entry.isFile() && matches(entry.name)) {
      files.push(path);
    }
  }
  return files;
}

export function discoverTypeScriptTests(repositoryRoot: string): string[] {
  return discoverFiles(join(repositoryRoot, 'tests'), (name) => /\.test\.(?:mjs|ts)$/.test(name));
}

export function discoverGoModules(repositoryRoot: string): string[] {
  return discoverFiles(join(repositoryRoot, 'tools'), (name) => name === 'go.mod').map(dirname);
}

// Tests that mount real Chromium/React, own BrowserWindows/V8 profiling, or
// explicitly bypass Node coverage for cross-process platform contracts. Keep
// whole files here so their platform cases cannot silently skip under coverage.
const integrationFiles = new Set([
  'auth-prompt.test.ts',
  'auth-session.test.ts',
  'bitwarden-operation-dialog.test.ts',
  'bitwarden-popup-lifecycle.test.ts',
  'bitwarden-startup.test.ts',
  'crash-diagnostics.test.ts',
  'forcepoint-editor.test.ts',
  'fortinet-ipsec-secret.test.ts',
  'mcp-approval-ui.test.ts',
  'mcp-approval.test.ts',
  'mremote-import-dialog.test.ts',
  'quick-connect-state.test.ts',
  'rdp-canvas-surface.test.ts',
  'runtime-bitwarden-unlock.test.ts',
  'runtime-diagnostics.test.ts',
  'session-close.test.ts',
  'session-tab-state.test.ts',
  'settings-dialog.test.ts',
  'sftp-pane.test.ts',
  'sftp-session.test.ts',
  'sidebar-layout.test.ts',
  'smb-protocol.test.ts',
  'ssh-certificate-ui.test.ts',
  'ssh-certificate.test.ts',
  'ssh-tunnel-editor.test.ts',
  'startup-failure.test.ts',
  'terminal-clipboard.test.ts',
  'tree-tooltip.test.ts',
  'tunnel-auth.test.ts',
  'tunnel-route-order.test.ts',
  'tunnels-page.test.ts',
  'update-notification.test.ts',
  'web-browser-native.test.ts',
  'web-browser-routing.test.ts',
  'web-browser.test.ts',
  'web-surface.test.ts',
  'xterm-terminal.test.ts',
]);

export function partitionTypeScriptTests(repositoryRoot: string) {
  const unit: string[] = [];
  const integration: string[] = [];
  for (const file of discoverTypeScriptTests(repositoryRoot)) {
    const name = relative(join(repositoryRoot, 'tests'), file).replaceAll('\\', '/');
    (integrationFiles.has(name) ? integration : unit).push(file);
  }
  return { unit, integration };
}

function run(command: string, args: string[], cwd: string, env = process.env): void {
  const result = spawnSync(command, args, { cwd, env, stdio: 'inherit' });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    throw new Error(`${basename(command)} exited with status ${result.status ?? 'unknown'}`);
  }
}

export function runTypeScriptTests(
  repositoryRoot: string,
  lane: 'unit' | 'integration',
  coverage = false,
): void {
  const tests = partitionTypeScriptTests(repositoryRoot)[lane];
  if (tests.length === 0) {
    if (lane === 'unit') throw new Error('No TypeScript or JavaScript unit tests were found.');
    return;
  }

  const instrument = lane === 'unit' && coverage;
  console.log(`
${lane === 'unit' ? 'Node unit' : 'Renderer and platform integration'}: ${tests.length} files`);
  if (instrument) console.log('TypeScript loaded-module coverage (unit tests only):');
  // Electron fixtures own real windows and, in some cases, a V8 profiler.
  // Never run those fixtures as instrumentation-side substitutes or in parallel.
  // Node propagates a parent's V8 coverage directory into spawned processes
  // unless explicitly overridden. Own our report directory and always opt
  // native fixtures out, including when invoked by another test runner.
  const directory = instrument ? mkdtempSync(join(tmpdir(), 'wormhole-node-coverage-')) : null;
  try {
    run(
      process.execPath,
      [
        '--experimental-strip-types',
        `--test-concurrency=${lane === 'integration' ? 1 : 4}`,
        ...(instrument
          ? [
              '--experimental-test-coverage',
              '--test-coverage-include=src/**/*.ts',
              '--test-coverage-include=electron/**/*.ts',
              '--test-coverage-include=scripts/**/*.ts',
              '--test-coverage-include=scripts/**/*.mjs',
            ]
          : []),
        '--test',
        ...tests,
      ],
      repositoryRoot,
      directory || lane === 'integration'
        ? { ...process.env, NODE_V8_COVERAGE: directory ?? '' }
        : process.env,
    );
  } finally {
    if (directory) rmSync(directory, { recursive: true, force: true });
  }
}

export function parseGoCoverage(contents: string): GoCoverage {
  const lines = contents.split(/\r?\n/);
  if (!/^mode: (?:atomic|count|set)$/.test(lines[0] ?? '')) {
    throw new Error('Go coverage profile has an invalid header.');
  }

  let covered = 0;
  let total = 0;
  for (const line of lines.slice(1)) {
    if (line.trim() === '') {
      continue;
    }
    const match = /^.+:\d+\.\d+,\d+\.\d+\s+(\d+)\s+(\d+)$/.exec(line);
    if (!match) {
      throw new Error(`Go coverage profile contains an invalid block: ${line}`);
    }

    const statements = Number(match[1]);
    const executions = Number(match[2]);
    if (!Number.isSafeInteger(statements) || !Number.isSafeInteger(executions)) {
      throw new Error(`Go coverage profile contains invalid counters: ${line}`);
    }
    total += statements;
    if (!Number.isSafeInteger(total)) {
      throw new Error('Go coverage statement total exceeds the safe integer range.');
    }
    if (executions > 0) {
      covered += statements;
    }
  }

  if (total === 0) {
    throw new Error('Go coverage profile contains no statements.');
  }
  return { covered, total };
}

export function runGoTests(
  repositoryRoot: string,
  coverage = false,
  runCommand: typeof run = run,
): void {
  const goModules = discoverGoModules(repositoryRoot);
  if (goModules.length === 0) throw new Error('No Go modules were found.');
  // Unlike arbitrary vendored dependencies, Wormhole maintains these tests.
  const ipsec = join(repositoryRoot, 'tools', 'vendor', 'go-ipsec');
  if (existsSync(join(ipsec, 'go.mod'))) goModules.push(ipsec);
  const credentialReader = join(repositoryRoot, 'tools', 'wormhole-credential-reader');
  const readerIndex = goModules.indexOf(credentialReader);
  if (process.platform !== 'win32' && readerIndex !== -1) {
    goModules.splice(readerIndex, 1);
    console.log(
      'Windows credential reader: not executable on this host; Windows CI runs its tests.',
    );
  }
  const temporaryDirectory = coverage ? mkdtempSync(join(tmpdir(), 'wormhole-coverage-')) : null;
  let covered = 0;
  let total = 0;
  let completeReport = true;

  console.log(`
Go tests: ${goModules.length} modules plus the patched SMB contract when present`);
  try {
    for (const [index, modulePath] of goModules.entries()) {
      const profile = temporaryDirectory && join(temporaryDirectory, `module-${index}.out`);
      runCommand(
        'go',
        ['test', '-timeout=10m', './...', ...(profile ? [`-coverprofile=${profile}`] : [])],
        modulePath,
      );
      if (profile) {
        try {
          const results = parseGoCoverage(readFileSync(profile, 'utf8'));
          covered += results.covered;
          total += results.total;
          console.log(
            `  ${basename(modulePath)}: ${((100 * results.covered) / results.total).toFixed(2)}% ` +
              `(${results.covered}/${results.total})`,
          );
        } catch (error) {
          completeReport = false;
          console.warn(`Coverage unavailable for ${basename(modulePath)}: ${String(error)}`);
        }
      }
    }
    const backend = join(repositoryRoot, 'tools', 'wormhole-backend');
    if (goModules.includes(backend)) {
      // The replacement module is outside ./...; run only its Wormhole contract tests.
      runCommand(
        'go',
        ['test', '-timeout=10m', 'github.com/cloudsoda/go-smb2', '-run', 'TestWormhole'],
        backend,
      );
    }
  } finally {
    if (temporaryDirectory) rmSync(temporaryDirectory, { recursive: true, force: true });
  }

  if (coverage && total > 0) {
    const label = completeReport ? 'aggregate' : 'aggregate (partial)';
    console.log(`  ${label}: ${((100 * covered) / total).toFixed(2)}% (${covered}/${total})`);
  }
}

export function runGoCoverage(repositoryRoot: string, runCommand: typeof run = run): void {
  runGoTests(repositoryRoot, true, runCommand);
}

export function main(repositoryRoot = resolve(import.meta.dirname, '..')): void {
  runTypeScriptTests(repositoryRoot, 'unit', true);
  runTypeScriptTests(repositoryRoot, 'integration');
  runGoCoverage(repositoryRoot);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const root = resolve(import.meta.dirname, '..');
    const [, , lane, option, ...extra] = process.argv;
    if ((option && option !== '--coverage') || extra.length)
      throw new Error('Unknown test option.');
    if (!lane && !option) main(root);
    else if (lane === 'unit') runTypeScriptTests(root, lane, option === '--coverage');
    else if (lane === 'integration' && !option) runTypeScriptTests(root, lane);
    else if (lane === 'go') runGoTests(root, option === '--coverage');
    else throw new Error('Expected unit, integration, or go.');
  } catch (error) {
    console.error(error instanceof Error ? error.message : 'Test execution failed.');
    process.exitCode = 1;
  }
}
