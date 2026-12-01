import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

export const coverageThreshold = 80;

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
  'sealed-route-retirement-native.test.ts',
  'sealed-ssh-native.test.ts',
  'sealed-vnc-native.test.ts',
  'session-close.test.ts',
  'session-tab-state.test.ts',
  'settings-dialog.test.ts',
  'sftp-pane.test.ts',
  'sftp-session.test.ts',
  'shared-workspace.test.ts',
  'sidebar-layout.test.ts',
  'smb-protocol.test.ts',
  'ssh-certificate-ui.test.ts',
  'ssh-certificate.test.ts',
  'ssh-tunnel-editor.test.ts',
  'startup-failure.test.ts',
  'terminal-clipboard.test.ts',
  'tree-tooltip.test.ts',
  'tunnel-auth.test.ts',
  'tunnel-capabilities.test.ts',
  'tunnel-route-order.test.ts',
  'tunnels-page.test.ts',
  'update-notification.test.ts',
  'vault-bitwarden-cli-unlock.test.ts',
  'vault-bitwarden-endpoint-native.test.ts',
  'vault-bitwarden-settings.test.ts',
  'vault-bitwarden-transfer-native.test.ts',
  'vault-client.test.ts',
  'vault-connection-editor.test.ts',
  'vault-create-native.test.ts',
  'vault-create-screen.test.ts',
  'vault-credentials-screen.test.ts',
  'vault-enrollment.test.ts',
  'vault-hello-settings.test.ts',
  'vault-host.test.ts',
  'vault-legacy-startup.test.ts',
  'vault-linux-clipboard-native.test.ts',
  'vault-migration-boot-native.test.ts',
  'vault-migration-browser-paths.test.ts',
  'vault-migration-panel.test.ts',
  'vault-migration-setup-native.test.ts',
  'vault-migration-setup.test.ts',
  'vault-native.test.ts',
  'vault-notes-screen.test.ts',
  'vault-os-migration-native.test.ts',
  'vault-os-migration.test.ts',
  'vault-preload.test.ts',
  'vault-process-exit-native.test.ts',
  'vault-process-owners.test.ts',
  'vault-protection-ipc.test.ts',
  'vault-protection-notice.test.ts',
  'vault-quick-target-native.test.ts',
  'vault-rdp-credentials-native.test.ts',
  'vault-rdp-credentials-screen.test.ts',
  'vault-reauth-screen.test.ts',
  'vault-root-enrollment-native.test.ts',
  'vault-root-enrollment.test.ts',
  'vault-root-rotation-native.test.ts',
  'vault-shared-enrollment-postgres.test.ts',
  'vault-shared-initial-native.test.ts',
  'vault-shared-join.test.ts',
  'vault-shared-screen.test.ts',
  'vault-shared-setup-postgres.test.ts',
  'vault-shared-setup-screen.test.ts',
  'vault-shared-unlock.test.ts',
  'vault-ssh-credentials-screen.test.ts',
  'vault-ssh-manual-native.test.ts',
  'vault-startup.test.ts',
  'vault-tunnel-authentication-native.test.ts',
  'vault-tunnel-authentication-screen.test.ts',
  'vault-tunnel-authentication-wiring.test.ts',
  'vault-tunnel-browser-native.test.ts',
  'vault-tunnel-cookie-native.test.ts',
  'vault-tunnel-fallback.test.ts',
  'vault-tunnel-fields.test.ts',
  'vault-tunnel-preload.test.ts',
  'vault-tunnel-screen.test.ts',
  'vault-unlock-screen.test.ts',
  'vault-unprotected.test.ts',
  'vault-upgrade.test.ts',
  'vault-vnc-password-native.test.ts',
  'vault-vnc-password-screen.test.ts',
  'vault-vpn-browser-native.test.ts',
  'vault-vpn-browser-session-native.test.ts',
  'vault-vpn-browser-session.test.ts',
  'vault-vpn-sso-transfer-native.test.ts',
  'vault-vpn-storage-driver-native.test.ts',
  'vault-vpn-storage-native.test.ts',
  'vault-web-native.test.ts',
  'vnc-surface.test.ts',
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

interface Shard {
  index: number;
  count: number;
}

export function parseTestShard(value: string): Shard {
  const match = /^(\d+)\/(\d+)$/.exec(value);
  if (!match) throw new Error('Expected a test shard in the form index/count.');
  const index = Number(match[1]);
  const count = Number(match[2]);
  if (
    !Number.isSafeInteger(index) ||
    !Number.isSafeInteger(count) ||
    index < 1 ||
    index > count ||
    count > 32
  ) {
    throw new Error('Test shard index must be between 1 and the shard count (max 32).');
  }
  return { index, count };
}

// Relative Windows CI durations in seconds; unknown files still run, with a
// conservative default weight. Keep each whole file on one serial runner.
const integrationWeights: Readonly<Record<string, number>> = {
  'sftp-session.test.ts': 50,
  'sidebar-layout.test.ts': 50,
  'auth-prompt.test.ts': 43,
  'web-browser-routing.test.ts': 28,
  'settings-dialog.test.ts': 25,
  'rdp-canvas-surface.test.ts': 16,
  'xterm-terminal.test.ts': 16,
  'forcepoint-editor.test.ts': 14,
  'tree-tooltip.test.ts': 13,
  'web-surface.test.ts': 13,
  'ssh-certificate-ui.test.ts': 13,
  'tunnels-page.test.ts': 10,
  'bitwarden-operation-dialog.test.ts': 7,
  'quick-connect-state.test.ts': 6,
  'terminal-clipboard.test.ts': 3,
  'update-notification.test.ts': 3,
  'sftp-pane.test.ts': 3,
};

const unitWeights: Readonly<Record<string, number>> = {
  'ovpn-mbedtls-compat.test.mjs': 75,
  'dev-runtime-cache.test.ts': 35,
  'release-packaging.test.mjs': 20,
  'test-coverage.test.ts': 16,
  'codeql-workflow.test.ts': 8,
  'rdp-canvas-build.test.mjs': 8,
};

export function selectTestShard(
  tests: string[],
  shard: Shard,
  weight: (name: string) => number,
): string[] {
  const bins = Array.from({ length: shard.count }, () => ({ cost: 0, tests: [] as string[] }));
  for (const name of tests.toSorted((a, b) => weight(b) - weight(a) || a.localeCompare(b))) {
    const next = bins.reduce((lightest, bin) => (bin.cost < lightest.cost ? bin : lightest));
    next.tests.push(name);
    next.cost += weight(name);
  }
  const selected = new Set(bins[shard.index - 1]?.tests);
  return tests.filter((name) => selected.has(name));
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
  shard?: Shard,
): void {
  const discovered = partitionTypeScriptTests(repositoryRoot)[lane];
  const weights = lane === 'integration' ? integrationWeights : unitWeights;
  const defaultWeight = lane === 'integration' ? 2 : 1;
  const tests = shard
    ? selectTestShard(discovered, shard, (path) => weights[basename(path)] ?? defaultWeight)
    : discovered;
  if (tests.length === 0) {
    if (lane === 'unit') throw new Error('No TypeScript or JavaScript unit tests were found.');
    return;
  }

  const instrument = lane === 'unit' && coverage;
  console.log(`
${lane === 'unit' ? 'Node unit' : 'Renderer and platform integration'}: ${tests.length} files`);
  if (instrument) console.log('TypeScript loaded-module coverage (unit tests only):');
  if (shard) console.log(`Shard ${shard.index}/${shard.count}`);
  // Electron fixtures own real windows and, in some cases, a V8 profiler.
  // Never run those fixtures as instrumentation-side substitutes or in parallel.
  // Node propagates a parent's V8 coverage directory into spawned processes
  // unless explicitly overridden. Own our report directory and always opt
  // native fixtures out, including when invoked by another test runner. Each
  // CI shard still runs one file at a time on its own isolated runner.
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

export function parseGoCoverage(
  contents: string,
  visit?: (position: string, statements: number, executed: boolean) => void,
): GoCoverage {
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
    const match = /^(.+:\d+\.\d+,\d+\.\d+)\s+(\d+)\s+(\d+)$/.exec(line);
    if (!match) {
      throw new Error(`Go coverage profile contains an invalid block: ${line}`);
    }

    const statements = Number(match[2]);
    const executions = Number(match[3]);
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
    visit?.(match[1], statements, executions > 0);
  }

  if (total === 0) {
    throw new Error('Go coverage profile contains no statements.');
  }
  return { covered, total };
}

// All inputs come from the same checkout. Include OS-specific files and count
// a portable statement once if any runner executed its block.
export function mergeGoCoverage(profiles: readonly string[]): string {
  if (profiles.length === 0) throw new Error('No Go coverage profiles to merge.');
  const blocks = new Map<string, { statements: number; executed: boolean }>();
  for (const profile of profiles) {
    parseGoCoverage(profile, (position, statements, executed) => {
      const previous = blocks.get(position);
      if (previous && previous.statements !== statements) {
        throw new Error(`Inconsistent Go statement counts at ${position}`);
      }
      blocks.set(position, { statements, executed: executed || previous?.executed === true });
    });
  }
  const lines = ['mode: set'];
  for (const position of [...blocks.keys()].sort()) {
    const { statements, executed } = blocks.get(position)!;
    lines.push(`${position} ${statements} ${Number(executed)}`);
  }
  return lines.join('\n') + '\n';
}

export function mergeVaultCoverageMatrix(directory: string): string {
  const runners = readdirSync(directory);
  const profiles: string[] = [];
  for (const os of ['Linux', 'Windows', 'macOS']) {
    const native = runners.filter((name) => name.startsWith(`vault-go-${os}-`));
    if (native.length === 0) throw new Error(`Missing vault coverage from ${os}`);
    const files = ['vault.coverage', 'vault-entry.coverage'];
    if (os === 'Linux')
      files.push(...[16, 17, 18].map((major) => `vault-postgres-${major}.coverage`));
    if (os === 'Windows') files.push('vault-postgres.coverage', 'vault-desktop.coverage');
    for (const runner of native) {
      for (const file of files) profiles.push(readFileSync(join(directory, runner, file), 'utf8'));
    }
  }
  return mergeGoCoverage(profiles);
}

export function meetsCoverageThreshold(coverage: GoCoverage, threshold: number): boolean {
  if (
    !Number.isSafeInteger(coverage.covered) ||
    !Number.isSafeInteger(coverage.total) ||
    coverage.covered < 0 ||
    coverage.total <= 0 ||
    coverage.covered > coverage.total ||
    !Number.isFinite(threshold) ||
    threshold < 0 ||
    threshold > 100
  ) {
    throw new Error('Coverage totals and threshold must be valid.');
  }
  return coverage.covered * 100 >= coverage.total * threshold;
}

export function parseGoTestList(output: string): string[] {
  return output.split(/\r?\n/).filter((line) => /^(?:Test|Fuzz|Example)[A-Za-z0-9_]*$/.test(line));
}

function captureGo(cwd: string, args: string[]): string {
  const result = spawnSync('go', args, {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(`Go ${args[0]} failed with status ${result.status}.`);
  return result.stdout.trim();
}

function goTestList(cwd: string, coverage: boolean): string[] {
  const tests = parseGoTestList(
    captureGo(cwd, ['test', '-list=.', ...(coverage ? ['-cover'] : []), '.']),
  );
  if (!tests.length) throw new Error('No backend Go tests discovered.');
  return tests;
}

const backendTestWeights: Readonly<Record<string, number>> = {
  TestOwnedHelperSurvivesOnlyWhileBackendIsAlive: 10,
};

type GoLane = 'backend' | 'sidecars' | 'ipsec';

export function runGoTests(
  repositoryRoot: string,
  coverage = false,
  runCommand: typeof run = run,
  lane?: GoLane,
  shard?: Shard,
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
  const backend = join(repositoryRoot, 'tools', 'wormhole-backend');
  const selectedModules = goModules.filter((path) => {
    if (lane === 'backend') return path === backend;
    if (lane === 'ipsec') return path === ipsec;
    if (lane === 'sidecars') return path !== backend && path !== ipsec;
    return true;
  });
  if (shard && lane !== 'backend') throw new Error('Only the backend Go lane is sharded.');
  if (lane && selectedModules.length === 0) throw new Error(`No Go modules in the ${lane} lane.`);
  const temporaryDirectory = coverage ? mkdtempSync(join(tmpdir(), 'wormhole-coverage-')) : null;
  let covered = 0;
  let total = 0;
  let completeReport = true;

  console.log(`
Go tests: ${selectedModules.length} modules${shard ? `, shard ${shard.index}/${shard.count}` : ''}`);
  try {
    const check = (modulePath: string, args: string[], label: string) => {
      const profile = temporaryDirectory && join(temporaryDirectory, `${label}.out`);
      runCommand(
        'go',
        [
          'test',
          ...(modulePath === backend ? ['-count=1', '-timeout=35m'] : ['-timeout=10m']),
          ...args,
          ...(lane && modulePath !== backend ? ['-count=1'] : []),
          ...(lane === 'backend' ? ['-v'] : []),
          ...(profile ? [`-coverprofile=${profile}`] : []),
        ],
        modulePath,
      );
      if (profile) {
        try {
          const results = parseGoCoverage(readFileSync(profile, 'utf8'));
          covered += results.covered;
          total += results.total;
          console.log(
            `  ${label}: ${((100 * results.covered) / results.total).toFixed(2)}% ` +
              `(${results.covered}/${results.total})`,
          );
        } catch (error) {
          completeReport = false;
          console.warn(`Coverage unavailable for ${label}: ${String(error)}`);
        }
      }
    };
    for (const modulePath of selectedModules) {
      const name = basename(modulePath);
      if (!shard) {
        check(modulePath, ['./...'], name);
        continue;
      }
      const mainShard = selectTestShard(
        goTestList(modulePath, coverage),
        shard,
        (name) => backendTestWeights[name] ?? 1,
      );
      if (!mainShard.length) throw new Error('Backend Go shard did not select tests.');
      // Go’s test names are identifiers, so this exact regex needs no escaping.
      check(modulePath, ['.', `-run=^(${mainShard.join('|')})$`], name);
      if (shard.index === 1) {
        // Keep subpackage names independent of the root-package filter.
        const root = captureGo(modulePath, ['list', '.']);
        const packages = captureGo(modulePath, ['list', './...'])
          .split(/\r?\n/)
          .filter((pkg) => pkg !== root);
        if (packages.length) check(modulePath, packages, `${name}-subpackages`);
      }
    }
    if ((!lane && goModules.includes(backend)) || lane === 'sidecars') {
      // The replacement module is outside ./...; run only its Wormhole contract tests.
      runCommand(
        'go',
        [
          'test',
          '-timeout=10m',
          'github.com/cloudsoda/go-smb2',
          '-run',
          'TestWormhole',
          ...(lane ? ['-count=1'] : []),
        ],
        backend,
      );
    }
  } finally {
    if (temporaryDirectory) rmSync(temporaryDirectory, { recursive: true, force: true });
  }

  if (coverage && total > 0) {
    const label = shard ? 'current shard' : completeReport ? 'aggregate' : 'aggregate (partial)';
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
    else if (lane === 'unit' || (lane === 'integration' && !option)) {
      const shard = process.env.WORMHOLE_TEST_SHARD;
      runTypeScriptTests(
        root,
        lane,
        option === '--coverage',
        shard === undefined ? undefined : parseTestShard(shard),
      );
    } else if (lane === 'go') {
      const group = process.env.WORMHOLE_GO_TEST_LANE;
      if (group !== undefined && group !== 'backend' && group !== 'sidecars' && group !== 'ipsec') {
        throw new Error('Expected backend, sidecars, or ipsec for WORMHOLE_GO_TEST_LANE.');
      }
      const shard = process.env.WORMHOLE_TEST_SHARD;
      runGoTests(
        root,
        option === '--coverage',
        run,
        group,
        shard === undefined ? undefined : parseTestShard(shard),
      );
    } else throw new Error('Expected unit, integration, or go.');
  } catch (error) {
    console.error(error instanceof Error ? error.message : 'Test execution failed.');
    process.exitCode = 1;
  }
}
