import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  cancelUnifiedRun,
  probeAgentMatrix,
} from './agent-matrix.mjs';
import { DEFAULT_LEDGER_DIR, RunLedger } from './ledger.mjs';
import { stopPeerTask } from './peer-dispatch.mjs';
import {
  DEFAULT_PLUGIN_DIR,
  MAIN_ORCA_PORT,
  collectPrivateSecretAuditValues,
  getDaemonStatus,
  getOctalMode,
  inspectMainOrcaProcess,
  resolveDaemonPaths,
  scrubSecrets,
  startDaemon,
  stopDaemon,
  withDaemonLifecycle,
  writePrivateJsonAtomic,
} from './orcad-daemon.mjs';
import {
  DEFAULT_SANDBOX_ROOT,
  SecurityError,
  assertSafePath,
  getAllowlistRoots,
  protectWindowsState,
} from './security.mjs';
import { isManagedWindowsLauncher, renderWindowsLauncher } from './windows-launcher.mjs';

const HOME = os.homedir();
const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(MODULE_DIR, '..');
const MANAGED_COPY_MARKER = '.nami-orca-managed.json';

export function isOwnedPluginManifest(file, pluginId = 'orca-driver') {
  const stat = fs.lstatSync(file, { throwIfNoEntry: false });
  if (!stat?.isFile() || stat.isSymbolicLink() || stat.nlink !== 1) return false;
  try {
    const installed = JSON.parse(fs.readFileSync(file, 'utf8'));
    return installed.id === pluginId && installed.installedBy === 'nami-orca-bridge';
  } catch { return false; }
}

export function isInstalledByCheckout(pluginDir, repoRoot) {
  const owner = path.join(pluginDir, '.nami-orca-install.json');
  const manifest = path.join(pluginDir, 'plugin-manifest.json');
  try {
    const stat = fs.lstatSync(owner, { throwIfNoEntry: false });
    const actual = fs.realpathSync(repoRoot);
    if (stat) {
      if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1) return false;
      const marker = JSON.parse(fs.readFileSync(owner, 'utf8'));
      return marker.managedBy === 'nami-orca-bridge' &&
        fs.realpathSync(marker.repoRoot) === actual && fs.realpathSync(marker.pluginDir) === fs.realpathSync(pluginDir);
    }
    if (!isOwnedPluginManifest(manifest)) return false;
    const installed = JSON.parse(fs.readFileSync(manifest, 'utf8'));
    return fs.realpathSync(installed.install?.repoRoot || path.join(pluginDir, 'repo')) === actual;
  } catch { return false; }
}

function preflightEnableMount(source, target) {
  const stat = fs.lstatSync(target, { throwIfNoEntry: false });
  if (!stat) return;
  const inspection = inspectSymlink(source, target);
  if (!inspection.mounted) throw new Error(`Refusing to overwrite foreign plugin mount: ${target}`);
}

function isOwnedWindowsCopy(source, target) {
  if (process.platform !== 'win32' || !fs.lstatSync(target, { throwIfNoEntry: false })?.isDirectory()) return false;
  const marker = path.join(target, MANAGED_COPY_MARKER);
  if (!fs.lstatSync(marker, { throwIfNoEntry: false })?.isFile()) return false;
  try {
    const parsed = JSON.parse(fs.readFileSync(marker, 'utf8'));
    return parsed.managedBy === 'nami-orca-bridge' && path.resolve(parsed.source) === path.resolve(source);
  } catch { return false; }
}

export function resolveDefaultSkillTargets(homeDir = os.homedir()) {
  const targets = [path.join(homeDir, '.namiwork', 'skills', 'nami-orca-orchestrator')];
  const harnessRoot = path.join(homeDir, '.namiwork', 'runtime', 'nami-harness');
  if (fs.existsSync(harnessRoot)) {
    targets.unshift(path.join(harnessRoot, 'skills', 'nami-orca-orchestrator'));
  }
  return targets;
}

export const DEFAULT_SKILL_TARGETS = resolveDefaultSkillTargets(HOME);
export const DEFAULT_MCP_BIN_TARGET = path.join(
  HOME,
  '.local',
  'bin',
  process.platform === 'win32' ? 'nami-orca-mcp.ps1' : 'nami-orca-mcp'
);
export const DEFAULT_CLI_BIN_TARGET = path.join(
  HOME,
  '.local',
  'bin',
  process.platform === 'win32' ? 'nami-orca.ps1' : 'nami-orca'
);

function expandHomeString(value, homeDir = os.homedir()) {
  if (typeof value !== 'string') return value;
  if (value === '~') return homeDir;
  if (value.startsWith('~/')) return path.join(homeDir, value.slice(2));
  return value;
}

export function expandManifestPaths(manifest, homeDir = os.homedir(), daemonPaths = null) {
  if (Array.isArray(manifest)) return manifest.map((v) => expandManifestPaths(v, homeDir));
  if (manifest && typeof manifest === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(manifest)) {
      out[k] = expandManifestPaths(v, homeDir);
    }
    if (daemonPaths) {
      const { userDataDir, stateDir, stateFile, runtimeBin, entryScript } = daemonPaths;
      out.daemon = { ...out.daemon, userDataDir, stateDir, stateFile, runtimePath: runtimeBin, entryScript };
      out.ui = { ...out.ui, liveHtml: path.join(stateDir, 'plugin-console.live.html'), missionBoardRuntimeHtml: path.join(stateDir, 'mission-board.html') };
    }
    return out;
  }
  return expandHomeString(manifest, homeDir);
}

export function resolvePluginPaths(options = {}) {
  const repoRoot = options.repoRoot ? path.resolve(options.repoRoot) : REPO_ROOT;
  const daemonPaths = resolveDaemonPaths({
    pluginDir: options.pluginDir || DEFAULT_PLUGIN_DIR,
    userDataDir: options.userDataDir,
    stateDir: options.pluginStateDir || options.stateDir,
    stateFile: options.daemonStateFile,
    runtimeBin: options.runtimeBin,
    entryScript: options.entryScript,
  });

  const manifestSource = path.join(repoRoot, 'plugin-manifest.json');
  const installedManifestPath = path.join(daemonPaths.pluginDir, 'plugin-manifest.json');
  const repoLinkPath = path.join(daemonPaths.pluginDir, 'repo');
  const pluginStateFile = path.join(daemonPaths.stateDir, 'plugin-state.json');
  const skillSource = path.join(repoRoot, 'skills', 'nami-orca-orchestrator');
  const skillTargets = Array.isArray(options.skillTargets)
    ? options.skillTargets.map((p) => path.resolve(p))
    : resolveDefaultSkillTargets(os.homedir());
  const mcpBinSource = path.join(repoRoot, 'bin', 'nami-orca-mcp.mjs');
  const mcpBinTarget = options.mcpBinTarget
    ? path.resolve(options.mcpBinTarget)
    : DEFAULT_MCP_BIN_TARGET;
  const cliBinSource = path.join(repoRoot, 'bin', 'nami-orca.mjs');
  const cliBinTarget = options.cliBinTarget
    ? path.resolve(options.cliBinTarget)
    : DEFAULT_CLI_BIN_TARGET;
  const ledgerDir = options.ledgerDir
    ? path.resolve(options.ledgerDir)
    : DEFAULT_LEDGER_DIR;

  return {
    repoRoot,
    daemonPaths,
    manifestSource,
    installedManifestPath,
    repoLinkPath,
    pluginStateFile,
    skillSource,
    skillTargets,
    mcpBinSource,
    mcpBinTarget,
    cliBinSource,
    cliBinTarget,
    ledgerDir,
    allowlistRoots: options.allowlistRoots || null,
  };
}

export function readPluginManifest(options = {}) {
  const { manifestSource } = resolvePluginPaths(options);
  if (!fs.existsSync(manifestSource)) {
    throw new Error(`plugin-manifest.json not found at ${manifestSource}`);
  }
  return JSON.parse(fs.readFileSync(manifestSource, 'utf8'));
}

function readPluginStateRaw(pluginStateFile) {
  if (!fs.existsSync(pluginStateFile)) return null;
  try {
    return JSON.parse(fs.readFileSync(pluginStateFile, 'utf8'));
  } catch {
    return null;
  }
}

function ensureSymlink(source, target) {
  fs.mkdirSync(path.dirname(target), { recursive: true });
  const resolvedSource = path.resolve(source);
  const isWinLauncher = process.platform === 'win32' && /\.ps1$/i.test(target);
  if (isOwnedWindowsCopy(source, target)) {
    return { target, source: resolvedSource, mounted: true, action: 'unchanged', method: 'managed-copy' };
  }

  if (isWinLauncher) {
    const validate = () => {
      const stat = fs.lstatSync(target, { throwIfNoEntry: false });
      if (stat && (!stat.isFile() || !isManagedWindowsLauncher(fs.readFileSync(target, 'utf8'), source, target))) {
        throw new Error(`Refusing to overwrite non-managed wrapper: ${target}`);
      }
    };
    validate();
    const tmp = `${target}.tmp.${process.pid}.${crypto.randomBytes(4).toString('hex')}`;
    try {
      fs.writeFileSync(tmp, renderWindowsLauncher(resolvedSource), { encoding: 'utf8', flag: 'wx' });
      validate();
      fs.renameSync(tmp, target);
    } finally { try { fs.unlinkSync(tmp); } catch {} }
    const legacy = target.replace(/\.ps1$/i, '.cmd');
    if (fs.lstatSync(legacy, { throwIfNoEntry: false })?.isFile() &&
        isManagedWindowsLauncher(fs.readFileSync(legacy, 'utf8'), source, legacy)) fs.unlinkSync(legacy);
    return { target, source: resolvedSource, mounted: true, action: 'written' };
  }

  try {
    const stat = fs.lstatSync(target);
    if (stat.isSymbolicLink()) {
      const currentLink = fs.readlinkSync(target);
      const resolvedCurrent = path.resolve(path.dirname(target), currentLink);
      if (resolvedCurrent === resolvedSource) {
        return { target, source: resolvedSource, mounted: true, action: 'unchanged' };
      }
      throw new Error(`Refusing to overwrite foreign plugin mount: ${target}`);
    } else {
      throw new Error(`Refusing to overwrite non-symlink target: ${target}`);
    }
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
  }
  const isDir = fs.existsSync(resolvedSource) && fs.statSync(resolvedSource).isDirectory();
  fs.symlinkSync(resolvedSource, target, process.platform === 'win32' && isDir ? 'junction' : undefined);
  return { target, source: resolvedSource, mounted: true, action: 'linked' };
}

function removeSymlink(target, source) {
  try {
    const stat = fs.lstatSync(target);
    if (isOwnedWindowsCopy(source, target)) {
      fs.rmSync(target, { recursive: true });
      return { target, removed: true, reason: 'removed_managed_copy' };
    }
    if (!stat.isSymbolicLink()) {
      return { target, removed: false, reason: 'not_a_symlink' };
    }
    const actual = path.resolve(path.dirname(target), fs.readlinkSync(target));
    if (actual !== path.resolve(source)) return { target, removed: false, reason: 'points_elsewhere' };
    fs.unlinkSync(target);
    return { target, removed: true, reason: 'unlinked' };
  } catch (err) {
    if (err?.code === 'ENOENT') {
      return { target, removed: true, reason: 'already_absent' };
    }
    throw err;
  }
}

function inspectSymlink(source, target) {
  const resolvedSource = path.resolve(source);
  try {
    const stat = fs.lstatSync(target);
    if (isOwnedWindowsCopy(source, target)) {
      return { target, expectedSource: resolvedSource, actualSource: resolvedSource, mounted: true, isSymlink: false, pointsToSource: true };
    }
    if (process.platform === 'win32' && stat.isFile() && /\.ps1$/i.test(target)) {
      const content = fs.readFileSync(target, 'utf8');
      const managed = isManagedWindowsLauncher(content, resolvedSource, target);
      return {
        target,
        expectedSource: resolvedSource,
        actualSource: managed ? resolvedSource : null,
        mounted: managed && fs.existsSync(resolvedSource),
        isSymlink: false,
        isManagedWrapper: managed,
        pointsToSource: managed,
      };
    }
    if (!stat.isSymbolicLink()) {
      return { target, expectedSource: resolvedSource, mounted: false, isSymlink: false, pointsToSource: false };
    }
    const raw = fs.readlinkSync(target);
    const resolvedCurrent = path.resolve(path.dirname(target), raw);
    const existsTarget = fs.existsSync(resolvedCurrent);
    return {
      target,
      expectedSource: resolvedSource,
      actualSource: resolvedCurrent,
      mounted: existsTarget && resolvedCurrent === resolvedSource,
      isSymlink: true,
      pointsToSource: resolvedCurrent === resolvedSource,
    };
  } catch {
    return { target, expectedSource: resolvedSource, mounted: false, isSymlink: false, pointsToSource: false };
  }
}

function inspectAllMounts(paths) {
  const skills = paths.skillTargets.map((t) => inspectSymlink(paths.skillSource, t));
  const mcpBin = inspectSymlink(paths.mcpBinSource, paths.mcpBinTarget);
  const cliBin = inspectSymlink(paths.cliBinSource, paths.cliBinTarget);
  return {
    skills,
    mcpBin,
    cliBin,
    allSkillsMounted: skills.every((s) => s.mounted),
    allMounted: skills.every((s) => s.mounted) && mcpBin.mounted && cliBin.mounted,
  };
}

export function summarizeRecentRuns(ledger, limit = 10) {
  const rawRuns = ledger.list(limit);
  let completed = 0;
  let failed = 0;
  let cancelled = 0;
  let running = 0;
  let elapsedSum = 0;
  let elapsedCount = 0;
  let maxStopElapsedMs = null;
  let tamperDetectedCount = 0;

  const runs = rawRuns.map((r) => {
    const st = String(r.status || 'unknown');
    if (st === 'completed') completed += 1;
    else if (st === 'cancelled' || st === 'stopped') cancelled += 1;
    else if (st === 'running' || st === 'starting' || st === 'queued' || st === 'running_maker' || st === 'running_checker') {
      running += 1;
    } else {
      failed += 1;
    }

    const totalElapsed =
      typeof r.elapsedMs === 'number'
        ? r.elapsedMs
        : (r.maker?.elapsedMs || 0) + (r.checker?.elapsedMs || 0) || null;
    if (typeof totalElapsed === 'number' && totalElapsed >= 0) {
      elapsedSum += totalElapsed;
      elapsedCount += 1;
    }

    if (typeof r.stopElapsedMs === 'number') {
      maxStopElapsedMs = maxStopElapsedMs === null ? r.stopElapsedMs : Math.max(maxStopElapsedMs, r.stopElapsedMs);
    }

    const tamperDetected = Boolean(r.integrity?.tamperDetected);
    if (tamperDetected) tamperDetectedCount += 1;

    const firstArtifact = Array.isArray(r.artifacts) && r.artifacts.length > 0 ? r.artifacts[0] : null;
    const events = Array.isArray(r.events) ? r.events : [];
    const eventTrail =
      events.length > 0
        ? events.map((e) => e.type)
        : st === 'completed'
          ? ['queued', 'running', 'completed']
          : st === 'stopped' || st === 'cancelled'
            ? ['queued', 'running', 'cancelled']
            : ['queued', 'running', st];

    return {
      bridgeRunId: r.bridgeRunId,
      type: r.type || 'dispatch',
      agent: r.agent || (r.maker?.agent ? `${r.maker.agent}+${r.checker?.agent || 'checker'}` : 'unknown'),
      status: st,
      verdict: r.verdict || (st === 'completed' ? 'PASS' : st === 'cancelled' || st === 'stopped' ? 'CANCELLED' : 'FAIL'),
      elapsedMs: totalElapsed,
      stopElapsedMs: r.stopElapsedMs ?? null,
      createdAt: r.createdAt || r.updatedAt || null,
      updatedAt: r.updatedAt || null,
      readOnly: Boolean(r.readOnly || r.checker?.readOnlyEnforced),
      tamperDetected,
      artifactBytes: firstArtifact?.bytes ?? null,
      artifactSha256Short: firstArtifact?.sha256 ? String(firstArtifact.sha256).slice(0, 12) : null,
      eventTrail,
    };
  });

  const terminalCount = completed + failed + cancelled;
  const nonCancelledTerminal = completed + failed;
  const successRate =
    nonCancelledTerminal > 0
      ? Number((completed / nonCancelledTerminal).toFixed(4))
      : terminalCount > 0
        ? 1
        : 1;

  return {
    total: runs.length,
    completed,
    failed,
    cancelled,
    running,
    successRate,
    successRatePct: `${Math.round(successRate * 100)}%`,
    avgElapsedMs: elapsedCount > 0 ? Math.round(elapsedSum / elapsedCount) : 0,
    maxStopElapsedMs,
    tamperDetectedCount,
    runs,
  };
}

export async function enablePlugin(options = {}) {
  const paths = resolvePluginPaths(options);
  return withDaemonLifecycle(paths.daemonPaths, () => enableUnderLease(options, paths));
}

async function enableUnderLease(options, paths) {
  const manifest = readPluginManifest(options);
  const installed = paths.installedManifestPath;
  if (fs.lstatSync(installed, { throwIfNoEntry: false }) && !isOwnedPluginManifest(installed, manifest.id)) {
    throw new Error('Refusing to overwrite an unowned installed manifest.');
  }
  for (const [source, target] of [
    [paths.repoRoot, paths.repoLinkPath],
    ...paths.skillTargets.map((target) => [paths.skillSource, target]),
    [paths.mcpBinSource, paths.mcpBinTarget], [paths.cliBinSource, paths.cliBinTarget],
  ]) preflightEnableMount(source, target);
  for (const file of [paths.daemonPaths.runtimeBin, paths.daemonPaths.entryScript].filter(Boolean)) {
    if (!fs.statSync(file, { throwIfNoEntry: false })?.isFile()) throw new Error(`Headless Orca runtime component not found at ${file}`);
  }

  // 1. Install / refresh ~/.namiwork/plugins/orca-driver/
  fs.mkdirSync(paths.daemonPaths.pluginDir, { recursive: true, mode: 0o700 });
  for (const dir of [paths.daemonPaths.userDataDir, paths.daemonPaths.stateDir]) {
    const existed = fs.existsSync(dir);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    protectWindowsState(dir, { repair: !existed });
  }
  fs.chmodSync(paths.daemonPaths.stateDir, 0o700);

  const manifestTmp = `${installed}.tmp.${crypto.randomBytes(12).toString('hex')}`;
  const renderedManifest = expandManifestPaths(manifest, os.homedir(), paths.daemonPaths);
  renderedManifest.installedBy = 'nami-orca-bridge';
  renderedManifest.install = {
    ...(renderedManifest.install || {}),
    repoRoot: paths.repoRoot,
    pluginDir: paths.daemonPaths.pluginDir,
    manifestTarget: paths.installedManifestPath,
    skillTargets: paths.skillTargets,
    cliBinTarget: paths.cliBinTarget,
    mcpBinTarget: paths.mcpBinTarget,
  };
  renderedManifest.mcp = {
    ...(renderedManifest.mcp || {}),
    command: process.execPath,
    args: [path.resolve(paths.mcpBinSource)],
    wrapperCommand: paths.mcpBinTarget,
  };
  try {
    fs.writeFileSync(manifestTmp, JSON.stringify(renderedManifest, null, 2) + '\n', { encoding: 'utf8', mode: 0o644, flag: 'wx' });
    if (fs.lstatSync(installed, { throwIfNoEntry: false }) && !isOwnedPluginManifest(installed, manifest.id)) {
      throw new Error('Installed manifest changed ownership during enable.');
    }
    fs.renameSync(manifestTmp, installed);
  } finally {
    if (fs.existsSync(manifestTmp)) fs.unlinkSync(manifestTmp);
  }
  ensureSymlink(paths.repoRoot, paths.repoLinkPath);

  // 2. Ensure executable bits on CLI/MCP entrypoints and mount Skill & MCP symlinks
  for (const binFile of [paths.cliBinSource, paths.mcpBinSource]) {
    if (fs.existsSync(binFile)) {
      fs.chmodSync(binFile, 0o755);
    }
  }
  const mountedSkills = paths.skillTargets.map((target) => ensureSymlink(paths.skillSource, target));
  const mountedMcpBin = ensureSymlink(paths.mcpBinSource, paths.mcpBinTarget);
  const mountedCliBin = ensureSymlink(paths.cliBinSource, paths.cliBinTarget);

  // 3. Start and probe isolated headless orcad daemon (idempotent)
  const daemon = await startDaemon({
    pluginDir: paths.daemonPaths.pluginDir,
    userDataDir: paths.daemonPaths.userDataDir,
    stateDir: paths.daemonPaths.stateDir,
    stateFile: paths.daemonPaths.stateFile,
    runtimeBin: paths.daemonPaths.runtimeBin,
    entryScript: paths.daemonPaths.entryScript,
    startTimeoutMs: options.startTimeoutMs,
  });

  // 4. Persist private plugin-state.json (0600)
  const now = new Date().toISOString();
  const prevState = readPluginStateRaw(paths.pluginStateFile) || {};
  writePrivateJsonAtomic(paths.pluginStateFile, {
    schemaVersion: '1.0.0',
    pluginId: manifest.id,
    version: manifest.version,
    enabled: Boolean(daemon.ok && daemon.running && daemon.healthy),
    enabledAt: prevState.enabled ? prevState.enabledAt || now : now,
    updatedAt: now,
    repoRoot: paths.repoRoot,
    manifestInstalledPath: paths.installedManifestPath,
    skillsMounted: mountedSkills.every((s) => s.mounted),
    mcpLinked: mountedMcpBin.mounted,
  });

  const enabled = Boolean(daemon.ok && daemon.running && daemon.healthy);
  if (enabled) (options.ledger || new RunLedger(paths.ledgerDir)).setLaunchAvailability(true);
  return scrubSecrets({
    ok: enabled,
    action: 'enable',
    enabled: Boolean(daemon.ok && daemon.running && daemon.healthy),
    pluginId: manifest.id,
    version: manifest.version,
    manifestInstalledPath: paths.installedManifestPath,
    pluginStateFileMode: getOctalMode(paths.pluginStateFile),
    daemon,
    mounts: {
      skills: mountedSkills,
      mcpBin: mountedMcpBin,
      cliBin: mountedCliBin,
    },
    credentialsRedacted: true,
    checkedAt: new Date().toISOString(),
  });
}

export async function disablePlugin(options = {}) {
  const paths = resolvePluginPaths(options);
  return withDaemonLifecycle(paths.daemonPaths, () => disableUnderLease(options, paths));
}

export async function drainPluginRuns(ledger, peerOptions = {}) {
  ledger.setLaunchAvailability(false);
  const results = [];
  for (const record of ledger.list(null)) {
    const remote = record.peerBinding || (record.node && record.node !== 'local');
    if (remote && record.terminalClosed === true) continue;
    const result = remote
      ? await stopPeerTask({ ...peerOptions, ledger, bridgeRunId: record.bridgeRunId, maxWaitMs: 4500 })
      : await cancelUnifiedRun(ledger, record.bridgeRunId, 4000);
    if (!result.alreadyTerminal) results.push(result);
  }
  return results;
}

async function disableUnderLease(options, paths) {
  const started = Date.now();
  const manifest = readPluginManifest(options);
  if (!isInstalledByCheckout(paths.daemonPaths.pluginDir, paths.repoRoot)) {
    throw new SecurityError('Refusing to disable an installation from another checkout or without verified ownership.', 'PLUGIN_INSTALLATION_UNOWNED');
  }
  const ledger = options.ledger || new RunLedger(paths.ledgerDir);
  const stoppedRuns = await drainPluginRuns(ledger, {
    pluginDir: paths.daemonPaths.pluginDir, pluginStateDir: paths.daemonPaths.stateDir,
    peersFile: options.peersFile, orcaBin: options.orcaBin,
  });

  // 2. Gracefully stop isolated headless orcad (<= 3000ms, never touching main Orca.app)
  const daemonStop = await stopDaemon({
    pluginDir: paths.daemonPaths.pluginDir,
    userDataDir: paths.daemonPaths.userDataDir,
    stateDir: paths.daemonPaths.stateDir,
    stateFile: paths.daemonPaths.stateFile,
    runtimeBin: paths.daemonPaths.runtimeBin,
    entryScript: paths.daemonPaths.entryScript,
    maxWaitMs: options.maxStopWaitMs || 2800,
  });

  if (!daemonStop.ok || stoppedRuns.some((run) => !run.stopped)) {
    return scrubSecrets({
      ok: false, action: 'disable', enabled: true, pluginId: manifest.id,
      version: manifest.version, stoppedRuns, daemonStop,
      mainOrcaUntouched: daemonStop.mainOrcaUntouched,
      elapsedMs: Date.now() - started,
    });
  }

  const unmountedSkills = paths.skillTargets.map((target) => removeSymlink(target, paths.skillSource));
  const elapsedMs = Date.now() - started;

  // 5. Persist disabled state (0600)
  if (fs.existsSync(paths.daemonPaths.stateDir) || fs.existsSync(paths.daemonPaths.pluginDir)) {
    const now = new Date().toISOString();
    writePrivateJsonAtomic(paths.pluginStateFile, {
      schemaVersion: '1.0.0',
      pluginId: manifest.id,
      version: manifest.version,
      enabled: false,
      disabledAt: now,
      lastDisableElapsedMs: elapsedMs,
      updatedAt: now,
      repoRoot: paths.repoRoot,
      manifestInstalledPath: paths.installedManifestPath,
      skillsMounted: false,
    });
  }

  const allSkillsRemoved = unmountedSkills.every((s) => s.removed);
  const allRunsStopped = stoppedRuns.every((r) => r.stopped);

  return scrubSecrets({
    ok: Boolean(daemonStop.ok && allSkillsRemoved && allRunsStopped),
    action: 'disable',
    enabled: false,
    pluginId: manifest.id,
    version: manifest.version,
    stoppedRuns,
    daemonStop,
    unmountedSkills,
    orphanCount: daemonStop.orphanCount,
    mainOrcaUntouched: daemonStop.mainOrcaUntouched,
    mainOrcaPid: daemonStop.mainOrcaPid,
    elapsedMs,
    checkedAt: new Date().toISOString(),
  });
}

export async function getPluginStatus(options = {}) {
  const paths = resolvePluginPaths(options);
  const manifest = readPluginManifest(options);
  const ledger = options.ledger || new RunLedger(paths.ledgerDir, { create: false });

  const pluginState = readPluginStateRaw(paths.pluginStateFile);
  const daemonOpts = {
    pluginDir: paths.daemonPaths.pluginDir,
    userDataDir: paths.daemonPaths.userDataDir,
    stateDir: paths.daemonPaths.stateDir,
    stateFile: paths.daemonPaths.stateFile,
    runtimeBin: paths.daemonPaths.runtimeBin,
    entryScript: paths.daemonPaths.entryScript,
  };

  const [daemon, agentMatrix] = await Promise.all([
    getDaemonStatus(daemonOpts),
    probeAgentMatrix(),
  ]);

  const mounts = inspectAllMounts(paths);
  const recentRuns = summarizeRecentRuns(ledger, 10);
  const allowlistRoots = getAllowlistRoots(paths.allowlistRoots || undefined);

  const manifestInstalled = fs.existsSync(paths.installedManifestPath);
  const enabled = Boolean(pluginState?.enabled && daemon.running && mounts.allSkillsMounted);

  return scrubSecrets({
    ok: true,
    pluginId: manifest.id,
    displayName: manifest.displayName,
    version: manifest.version,
    enabled,
    persistedEnabledFlag: Boolean(pluginState?.enabled),
    enabledAt: pluginState?.enabledAt || null,
    disabledAt: pluginState?.disabledAt || null,
    manifestInstalled,
    manifestInstalledPath: paths.installedManifestPath,
    pluginDir: paths.daemonPaths.pluginDir,
    daemon,
    mounts,
    security: {
      enforcement: 'canonical-realpath-allowlist',
      defaultSandboxRoot: DEFAULT_SANDBOX_ROOT,
      allowlistRoots,
      stateFileMode: daemon.stateFileMode,
      stateDirMode: daemon.stateDirMode,
      stateFileStrict0600: daemon.stateFileMode === '0600',
      checkerReadOnly: true,
      emergencyStopMaxMs: 5000,
      daemonStopMaxMs: 3000,
      hardDenyVectors: ['~/.ssh', '~/.namiwork', '/etc', '.env', 'symlink_escape'],
      credentialsRedacted: true,
    },
    agentMatrix,
    recentRuns,
    checkedAt: new Date().toISOString(),
  });
}

function runGuardrailSelfCheck(allowlistRoots) {
  const probes = [
    { name: '~/.ssh', target: '~/.ssh' },
    { name: '~/.namiwork', target: '~/.namiwork' },
    { name: '/etc', target: '/etc' },
    { name: '.env', target: path.join(allowlistRoots[0] || DEFAULT_SANDBOX_ROOT, '.env') },
    { name: 'outside_root', target: '/tmp/nami-orca-outside-probe' },
  ];
  let blocked = 0;
  for (const p of probes) {
    try {
      assertSafePath(p.target, { allowlistRoots });
    } catch (err) {
      if (err instanceof SecurityError) {
        blocked += 1;
      }
    }
  }
  return {
    passed: blocked === probes.length,
    blocked,
    total: probes.length,
  };
}

export async function runPluginDoctor(options = {}) {
  const paths = resolvePluginPaths(options);
  const status = await getPluginStatus(options);
  const daemonOpts = {
    pluginDir: paths.daemonPaths.pluginDir,
    userDataDir: paths.daemonPaths.userDataDir,
    stateDir: paths.daemonPaths.stateDir,
    stateFile: paths.daemonPaths.stateFile,
  };

  const mainOrca = await inspectMainOrcaProcess();
  const privateSecrets = collectPrivateSecretAuditValues(daemonOpts);
  const serializedStatus = JSON.stringify(status);
  const leakedSecretsCount = privateSecrets.filter((s) => serializedStatus.includes(s)).length;

  const guardrailProbe = runGuardrailSelfCheck(status.security.allowlistRoots);

  const checks = [
    {
      id: 'manifest_installed',
      label: '插件包清单已安装至隔离插件目录',
      passed: status.manifestInstalled,
      detail: status.manifestInstalledPath,
    },
    {
      id: 'plugin_enabled',
      label: '插件一键开关已处于启用态',
      passed: status.enabled,
      detail: status.enabled ? 'enabled' : 'disabled',
    },
    {
      id: 'orcad_daemon_healthy',
      label: '无头 orcad 守护进程运行且 TCP/WS 探活通过',
      passed: Boolean(status.daemon.running && status.daemon.healthy),
      detail: status.daemon.running
        ? `pid=${status.daemon.pid} ${status.daemon.host}:${status.daemon.port} ws=${status.daemon.wsProbeStatusCode}`
        : 'not_running',
    },
    {
      id: 'main_orca_zero_conflict',
      label: '与主 Orca.app（6768 端口及默认 profile）零冲突隔离',
      passed: Boolean(
        status.daemon.isolatedFromMainOrca &&
          status.daemon.port !== MAIN_ORCA_PORT &&
          (!status.daemon.pid || !mainOrca.mainOrcaPid || status.daemon.pid !== mainOrca.mainOrcaPid)
      ),
      detail: `headlessPort=${status.daemon.port ?? 'none'} vs mainOrcaPort=${mainOrca.mainOrcaPort} (mainPid=${mainOrca.mainOrcaPid ?? 'none'})`,
    },
    {
      id: 'state_file_permissions_0600',
      label: process.platform === 'win32' ? '私有状态文件和目录的 Windows ACL' : '私有状态文件 daemon.json 权限严格为 0600',
      passed: status.daemon.statePermissionsVerified,
      detail: process.platform === 'win32'
        ? `privateAclVerified=${status.daemon.statePermissionsVerified}`
        : `fileMode=${status.daemon.stateFileMode ?? 'missing'} dirMode=${status.daemon.stateDirMode ?? 'missing'}`,
    },
    {
      id: 'secret_redaction_clean',
      label: '脱敏审计：公开输出零 pairing/token 敏感凭据泄露',
      passed: leakedSecretsCount === 0,
      detail: `auditedSecrets=${privateSecrets.length} leaked=${leakedSecretsCount}`,
    },
    {
      id: 'skills_and_mcp_mounted',
      label: 'Skill 双目录软链与 MCP/CLI 入口已挂载',
      passed: status.mounts.allMounted,
      detail: `skills=${status.mounts.skills.filter((s) => s.mounted).length}/${status.mounts.skills.length} mcp=${status.mounts.mcpBin.mounted} cli=${status.mounts.cliBin.mounted}`,
    },
    {
      id: 'security_guardrail_active',
      label: 'realpath 白名单护栏 5/5 敏感路径拦截自检',
      passed: guardrailProbe.passed,
      detail: `${guardrailProbe.blocked}/${guardrailProbe.total} blocked`,
    },
    {
      id: 'agent_matrix_100pct',
      label: '四大主力 Agent（Codex/Claude/Antigravity/Cursor）100% 识别',
      passed: status.agentMatrix.identifiedCount === 4 && status.agentMatrix.identificationRate === 1,
      detail: `identified=${status.agentMatrix.identifiedCount}/4 ready=${status.agentMatrix.readyCount}/4`,
    },
    {
      id: 'recent_runs_integrity',
      label: '最近 10 次任务台账无 SHA-256 篡改记录',
      passed: status.recentRuns.tamperDetectedCount === 0,
      detail: `runs=${status.recentRuns.total} successRate=${status.recentRuns.successRatePct} tamper=${status.recentRuns.tamperDetectedCount}`,
    },
  ];

  const passCount = checks.filter((c) => c.passed).length;
  const healthy = passCount === checks.length;

  return scrubSecrets({
    ok: healthy,
    healthy,
    pluginId: status.pluginId,
    version: status.version,
    passCount,
    totalChecks: checks.length,
    checks,
    status,
    checkedAt: new Date().toISOString(),
  });
}
