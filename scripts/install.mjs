#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DEFAULT_LEDGER_DIR, RunLedger } from '../src/ledger.mjs';
import {
  resolveDaemonPaths,
  getOctalMode,
  stopDaemon,
  withDaemonLifecycle,
} from '../src/orcad-daemon.mjs';
import {
  enablePlugin,
  drainPluginRuns,
  isOwnedPluginManifest,
  isInstalledByCheckout,
  expandManifestPaths,
  resolveDefaultSkillTargets,
  runPluginDoctor,
} from '../src/plugin-controller.mjs';
import { protectWindowsState } from '../src/security.mjs';
import { isManagedWindowsLauncher, renderWindowsLauncher } from '../src/windows-launcher.mjs';

const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(MODULE_DIR, '..');
const COPY_MARKER_FILE = '.nami-orca-managed.json';
const INSTALL_OWNER_MARKER = '.nami-orca-install.json';

function parseArgs(argv) {
  const flags = {
    uninstall: false,
    purge: false,
    noEnable: false,
    json: false,
    help: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const tok = argv[i];
    if (tok === '--uninstall' || tok === 'uninstall') flags.uninstall = true;
    else if (tok === '--purge') flags.purge = true;
    else if (tok === '--no-enable' || tok === '--skip-daemon') flags.noEnable = true;
    else if (tok === '--json') flags.json = true;
    else if (tok === '--help' || tok === '-h') flags.help = true;
  }
  return flags;
}

function checkNodeVersion() {
  const major = Number(process.versions.node.split('.')[0]);
  if (!Number.isFinite(major) || major < 20) {
    throw new Error(`Node.js >= 20.0.0 is required (detected v${process.versions.node}).`);
  }
  return process.versions.node;
}

function resolveInstallLayout() {
  const homeDir = os.homedir();
  const isWin = process.platform === 'win32';
  const { pluginDir, stateDir, userDataDir, runtimeBin, entryScript } = resolveDaemonPaths();
  const sandboxDir = path.resolve(
    process.env.NAMI_ORCA_SANDBOX_ROOT || path.join(homeDir, 'Developer', 'nami-orca-bridge-sandbox')
  );
  const localBinDir = path.join(homeDir, '.local', 'bin');
  const skillSource = path.join(REPO_ROOT, 'skills', 'nami-orca-orchestrator');
  const skillTargets = resolveDefaultSkillTargets(homeDir);
  const cliSource = path.join(REPO_ROOT, 'bin', 'nami-orca.mjs');
  const mcpSource = path.join(REPO_ROOT, 'bin', 'nami-orca-mcp.mjs');
  const cliTarget = path.join(localBinDir, isWin ? 'nami-orca.ps1' : 'nami-orca');
  const mcpTarget = path.join(localBinDir, isWin ? 'nami-orca-mcp.ps1' : 'nami-orca-mcp');

  return {
    homeDir,
    isWin,
    platform: process.platform,
    repoRoot: REPO_ROOT,
    pluginDir,
    stateDir,
    userDataDir,
    sandboxDir,
    localBinDir,
    manifestSource: path.join(REPO_ROOT, 'plugin-manifest.json'),
    manifestTarget: path.join(pluginDir, 'plugin-manifest.json'),
    repoLinkTarget: path.join(pluginDir, 'repo'),
    skillSource,
    skillTargets,
    cliSource,
    mcpSource,
    cliTarget,
    mcpTarget,
    orcadRuntimeBin: runtimeBin,
    orcadEntryScript: entryScript,
  };
}

function safeChmod(targetPath, mode) {
  if (process.platform === 'win32') return;
  try {
    fs.chmodSync(targetPath, mode);
  } catch {
    // ignore on filesystems that disallow chmod
  }
}

function isOwnedManagedCopyDir(target, expectedSource) {
  const markerFile = path.join(target, COPY_MARKER_FILE);
  if (!fs.existsSync(markerFile)) return false;
  try {
    if (fs.lstatSync(markerFile).isSymbolicLink()) return false;
    const marker = JSON.parse(fs.readFileSync(markerFile, 'utf8'));
    return (
      marker?.managedBy === 'nami-orca-bridge' &&
      typeof marker?.source === 'string' &&
      path.resolve(marker.source) === path.resolve(expectedSource)
    );
  } catch {
    return false;
  }
}

function preflightMountDirectory(source, target) {
  const resolvedSource = path.resolve(source);
  try {
    const stat = fs.lstatSync(target);
    if (stat.isSymbolicLink()) {
      const current = path.resolve(path.dirname(target), fs.readlinkSync(target));
      if (current === resolvedSource) return;
      throw new Error(`Refusing to overwrite symlink pointing to foreign target "${current}": ${target}`);
    }
    if (stat.isDirectory() && isOwnedManagedCopyDir(target, resolvedSource)) {
      return;
    }
    throw new Error(`Refusing to overwrite existing non-managed directory: ${target}`);
  } catch (err) {
    if (err?.code === 'ENOENT') return;
    throw err;
  }
}

function preflightBinaryEntrypoint(source, target, isWin) {
  const resolvedSource = path.resolve(source);
  try {
    const stat = fs.lstatSync(target);
    if (isWin) {
      if (!stat.isFile()) {
        throw new Error(`Refusing to overwrite non-file binary target: ${target}`);
      }
      const existing = fs.readFileSync(target, 'utf8');
      if (!isManagedWindowsLauncher(existing, resolvedSource, target)) {
        throw new Error(`Refusing to overwrite non-managed file: ${target}`);
      }
      return;
    }
    if (stat.isSymbolicLink()) {
      const current = path.resolve(path.dirname(target), fs.readlinkSync(target));
      if (current === resolvedSource) return;
      throw new Error(`Refusing to overwrite symlink pointing to foreign binary "${current}": ${target}`);
    }
    throw new Error(`Refusing to overwrite existing non-symlink binary: ${target}`);
  } catch (err) {
    if (err?.code === 'ENOENT') return;
    throw err;
  }
}

function mountDirectory(source, target, isWin) {
  preflightMountDirectory(source, target);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  const resolvedSource = path.resolve(source);

  try {
    const stat = fs.lstatSync(target);
    if (stat.isSymbolicLink()) {
      return { target, source: resolvedSource, method: isWin ? 'junction' : 'symlink', action: 'unchanged' };
    }
    if (stat.isDirectory() && isOwnedManagedCopyDir(target, resolvedSource)) {
      fs.rmSync(target, { recursive: true, force: true });
    }
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
  }

  try {
    fs.symlinkSync(resolvedSource, target, isWin ? 'junction' : undefined);
    return { target, source: resolvedSource, method: isWin ? 'junction' : 'symlink', action: 'linked' };
  } catch (err) {
    if (!isWin) throw err;
    // Windows fallback when junctions are restricted: copy skill directory with managed marker
    fs.cpSync(resolvedSource, target, { recursive: true });
    fs.writeFileSync(
      path.join(target, COPY_MARKER_FILE),
      JSON.stringify({ managedBy: 'nami-orca-bridge', source: resolvedSource, installedAt: new Date().toISOString() }, null, 2) + '\n',
      'utf8'
    );
    return { target, source: resolvedSource, method: 'copy', action: 'copied' };
  }
}

function unmountDirectory(target, expectedSource) {
  const resolvedExpected = path.resolve(expectedSource);
  try {
    const stat = fs.lstatSync(target);
    if (stat.isSymbolicLink()) {
      const current = path.resolve(path.dirname(target), fs.readlinkSync(target));
      if (current !== resolvedExpected) {
        return { target, removed: false, reason: 'points_elsewhere' };
      }
      fs.unlinkSync(target);
      return { target, removed: true, reason: 'unlinked' };
    }
    if (stat.isDirectory() && fs.existsSync(path.join(target, COPY_MARKER_FILE))) {
      if (!isOwnedManagedCopyDir(target, resolvedExpected)) {
        return { target, removed: false, reason: 'marker_unowned_or_source_mismatch' };
      }
      fs.rmSync(target, { recursive: true, force: true });
      return { target, removed: true, reason: 'removed_managed_copy' };
    }
    return { target, removed: false, reason: 'not_managed' };
  } catch (err) {
    if (err?.code === 'ENOENT') return { target, removed: true, reason: 'already_absent' };
    throw err;
  }
}

function installBinaryEntrypoint(source, target, isWin) {
  preflightBinaryEntrypoint(source, target, isWin);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  const resolvedSource = path.resolve(source);
  safeChmod(resolvedSource, 0o755);

  if (isWin) {
    const tmp = `${target}.tmp.${process.pid}.${crypto.randomBytes(4).toString('hex')}`;
    try {
      fs.writeFileSync(tmp, renderWindowsLauncher(resolvedSource), { encoding: 'utf8', flag: 'wx' });
      preflightBinaryEntrypoint(source, target, true);
      fs.renameSync(tmp, target);
    } finally { try { fs.unlinkSync(tmp); } catch {} }
    removeBinaryEntrypoint(target.replace(/\.ps1$/i, '.cmd'), source, true);
    return { target, source: resolvedSource, method: 'powershell-launcher', action: 'written' };
  }

  try {
    const stat = fs.lstatSync(target);
    if (stat.isSymbolicLink()) {
      return { target, source: resolvedSource, method: 'symlink', action: 'unchanged' };
    }
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
  }

  fs.symlinkSync(resolvedSource, target);
  return { target, source: resolvedSource, method: 'symlink', action: 'linked' };
}

function removeBinaryEntrypoint(target, expectedSource, isWin) {
  const resolvedExpected = path.resolve(expectedSource);
  try {
    const stat = fs.lstatSync(target);
    if (isWin) {
      if (!stat.isFile()) return { target, removed: false, reason: 'not_a_file' };
      const content = fs.readFileSync(target, 'utf8');
      if (!isManagedWindowsLauncher(content, resolvedExpected, target)) {
        return { target, removed: false, reason: 'not_managed' };
      }
      fs.unlinkSync(target);
      return { target, removed: true, reason: 'removed_shim' };
    }
    if (!stat.isSymbolicLink()) {
      return { target, removed: false, reason: 'not_a_symlink' };
    }
    const current = path.resolve(path.dirname(target), fs.readlinkSync(target));
    if (current !== resolvedExpected) {
      return { target, removed: false, reason: 'points_elsewhere' };
    }
    fs.unlinkSync(target);
    return { target, removed: true, reason: 'unlinked' };
  } catch (err) {
    if (err?.code === 'ENOENT') return { target, removed: true, reason: 'already_absent' };
    throw err;
  }
}

function isDirInPath(dir) {
  const target = path.resolve(dir);
  const raw = process.env.PATH || '';
  const parts = raw.split(path.delimiter).filter(Boolean);
  return parts.some((p) => {
    try {
      return process.platform === 'win32'
        ? path.resolve(p).toLowerCase() === target.toLowerCase()
        : path.resolve(p) === target;
    } catch {
      return false;
    }
  });
}

function detectHeadlessOrcad(layout) {
  const runtimeExists = fs.existsSync(layout.orcadRuntimeBin);
  const entryExists = !layout.orcadEntryScript || fs.existsSync(layout.orcadEntryScript);
  return {
    available: runtimeExists && entryExists,
    runtimeExists,
    entryExists,
    runtimeBin: layout.orcadRuntimeBin,
    entryScript: layout.orcadEntryScript,
  };
}

function inspectPluginDirOwnership(layout) {
  if (!fs.existsSync(layout.pluginDir)) {
    return { exists: false, isSymlink: false, empty: true, owned: false, manifestOwned: false };
  }
  const dirStat = fs.lstatSync(layout.pluginDir);
  if (dirStat.isSymbolicLink()) {
    return { exists: true, isSymlink: true, empty: false, owned: false, manifestOwned: false };
  }
  if (!dirStat.isDirectory()) {
    return { exists: true, isSymlink: false, empty: false, owned: false, manifestOwned: false };
  }
  const entries = fs.readdirSync(layout.pluginDir);
  const empty = entries.length === 0;

  let markerOwned = false;
  const ownerMarkerPath = path.join(layout.pluginDir, INSTALL_OWNER_MARKER);
  if (fs.existsSync(ownerMarkerPath) && !fs.lstatSync(ownerMarkerPath).isSymbolicLink()) {
    try {
      const marker = JSON.parse(fs.readFileSync(ownerMarkerPath, 'utf8'));
      const realDir = fs.realpathSync(layout.pluginDir);
      const markerDir = marker?.pluginDir && fs.existsSync(marker.pluginDir) ? fs.realpathSync(marker.pluginDir) : marker?.pluginDir;
      markerOwned = marker?.managedBy === 'nami-orca-bridge' && (!markerDir || markerDir === realDir);
    } catch {
      markerOwned = false;
    }
  }

  const manifestOwned = isOwnedPluginManifest(layout.manifestTarget);

  return {
    exists: true,
    isSymlink: false,
    empty,
    owned: isInstalledByCheckout(layout.pluginDir, layout.repoRoot) && (markerOwned || manifestOwned),
    markerOwned,
    manifestOwned,
  };
}

async function runInstall(flags) {
  const nodeVersion = checkNodeVersion();
  const layout = resolveInstallLayout();
  return withDaemonLifecycle(layout, () => installUnderLease(flags, layout, nodeVersion));
}

async function installUnderLease(flags, layout, nodeVersion) {
  if (!fs.existsSync(layout.manifestSource)) {
    throw new Error(`plugin-manifest.json not found at ${layout.manifestSource}`);
  }

  // 0. Check pre-existing pluginDir / manifestTarget ownership BEFORE any side effect
  const ownership = inspectPluginDirOwnership(layout);
  if (ownership.isSymlink) {
    throw new Error(`Refusing to install into symlinked pluginDir: ${layout.pluginDir}`);
  }
  if (ownership.exists && !ownership.empty && !ownership.owned) {
    throw new Error(
      `Refusing to install into pre-existing unowned directory: ${layout.pluginDir}`
    );
  }
  if (fs.existsSync(layout.manifestTarget)) {
    if (fs.lstatSync(layout.manifestTarget).isSymbolicLink() || !ownership.manifestOwned) {
      throw new Error(
        `Refusing to overwrite pre-existing unowned manifest: ${layout.manifestTarget}`
      );
    }
  }

  // Preflight EVERY mount and binary entrypoint BEFORE writing any manifest, marker, or directory!
  preflightMountDirectory(layout.repoRoot, layout.repoLinkTarget);
  for (const target of layout.skillTargets) {
    preflightMountDirectory(layout.skillSource, target);
  }
  preflightBinaryEntrypoint(layout.cliSource, layout.cliTarget, layout.isWin);
  preflightBinaryEntrypoint(layout.mcpSource, layout.mcpTarget, layout.isWin);

  // 1. Create isolated plugin directories & default sandbox
  fs.mkdirSync(layout.pluginDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(layout.userDataDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(layout.stateDir, { recursive: true, mode: 0o700 });
  safeChmod(layout.pluginDir, 0o700);
  safeChmod(layout.userDataDir, 0o700);
  safeChmod(layout.stateDir, 0o700);
  for (const directory of [layout.stateDir, layout.userDataDir]) protectWindowsState(directory, { repair: true });
  for (const name of ['daemon.json', 'plugin-state.json', 'peers.json', 'orcad.stdout.log', 'orcad.stderr.log']) {
    protectWindowsState(path.join(layout.stateDir, name), { repair: true });
  }
  fs.mkdirSync(layout.sandboxDir, { recursive: true });

  // 2. Render machine-specific plugin-manifest.json (atomic write) + ownership marker + repo link
  const rawManifest = JSON.parse(fs.readFileSync(layout.manifestSource, 'utf8'));
  const expandedManifest = expandManifestPaths(rawManifest, layout.homeDir, resolveDaemonPaths({
    ...layout, runtimeBin: layout.orcadRuntimeBin, entryScript: layout.orcadEntryScript,
  }));
  expandedManifest.installedBy = 'nami-orca-bridge';
  expandedManifest.install = {
    ...(expandedManifest.install || {}),
    repoRoot: layout.repoRoot,
    pluginDir: layout.pluginDir,
    manifestTarget: layout.manifestTarget,
    skillTargets: layout.skillTargets,
    cliBinTarget: layout.cliTarget,
    mcpBinTarget: layout.mcpTarget,
  };
  expandedManifest.mcp = {
    ...(expandedManifest.mcp || {}),
    command: process.execPath,
    args: [path.resolve(layout.mcpSource)],
    wrapperCommand: layout.mcpTarget,
  };

  const manifestTmp = `${layout.manifestTarget}.tmp.${process.pid}`;
  fs.writeFileSync(manifestTmp, JSON.stringify(expandedManifest, null, 2) + '\n', {
    encoding: 'utf8',
    mode: 0o644,
  });
  fs.renameSync(manifestTmp, layout.manifestTarget);

  const ownerMarkerPath = path.join(layout.pluginDir, INSTALL_OWNER_MARKER);
  const ownerTmp = `${ownerMarkerPath}.tmp.${process.pid}`;
  fs.writeFileSync(
    ownerTmp,
    JSON.stringify(
      {
        managedBy: 'nami-orca-bridge',
        pluginId: rawManifest.id || 'orca-driver',
        version: rawManifest.version,
        repoRoot: layout.repoRoot,
        pluginDir: layout.pluginDir,
        installedAt: new Date().toISOString(),
      },
      null,
      2
    ) + '\n',
    { encoding: 'utf8', mode: 0o600 }
  );
  safeChmod(ownerTmp, 0o600);
  fs.renameSync(ownerTmp, ownerMarkerPath);
  safeChmod(ownerMarkerPath, 0o600);

  const repoMount = mountDirectory(layout.repoRoot, layout.repoLinkTarget, layout.isWin);

  // 3. Mount Skill directories & CLI / MCP entrypoints
  const skillMounts = layout.skillTargets.map((target) =>
    mountDirectory(layout.skillSource, target, layout.isWin)
  );
  const cliMount = installBinaryEntrypoint(layout.cliSource, layout.cliTarget, layout.isWin);
  const mcpMount = installBinaryEntrypoint(layout.mcpSource, layout.mcpTarget, layout.isWin);

  // 4. Detect Orca headless orcad; auto-enable & doctor if present, degrade gracefully otherwise
  const orcad = detectHeadlessOrcad(layout);
  let enableResult = null;
  let doctorResult = null;
  let mode = 'cli-and-mcp-ready';
  let orcaInstallHint = null;

  if (orcad.available && !flags.noEnable) {
    const pluginOpts = {
      repoRoot: layout.repoRoot,
      pluginDir: layout.pluginDir,
      userDataDir: layout.userDataDir,
      pluginStateDir: layout.stateDir,
      skillTargets: layout.skillTargets,
      cliBinTarget: layout.cliTarget,
      mcpBinTarget: layout.mcpTarget,
      runtimeBin: layout.orcadRuntimeBin,
      entryScript: layout.orcadEntryScript,
    };
    enableResult = await enablePlugin(pluginOpts);
    doctorResult = await runPluginDoctor(pluginOpts);
    mode = doctorResult.healthy ? 'full-headless-orcad-healthy' : 'headless-orcad-enabled-check-warnings';
  } else if (!orcad.available) {
    orcaInstallHint =
      '未检测到本机 Orca 无头服务端。本机 CLI/MCP 调度、Agent 矩阵与 Mission Board 已可直接运行。安装 Orca 桌面端后可重新运行安装器。安装说明 https://orca.dev/docs/install';
  } else {
    mode = 'installed-daemon-skipped';
  }
  if (!enableResult && fs.existsSync(DEFAULT_LEDGER_DIR)) new RunLedger().setLaunchAvailability(true);

  const localBinInPath = isDirInPath(layout.localBinDir);
  const pathHint = localBinInPath
    ? null
    : layout.isWin
      ? `请将 ${layout.localBinDir} 加入用户环境变量 PATH，然后重启终端即可直接使用 nami-orca。`
      : `请将 export PATH="$HOME/.local/bin:$PATH" 加入 ~/.zshrc 或 ~/.bashrc 后重新加载终端。`;

  const summary = {
    ok: !doctorResult || doctorResult.healthy === true,
    action: 'install',
    version: rawManifest.version,
    nodeVersion,
    platform: layout.platform,
    mode,
    pluginDir: layout.pluginDir,
    stateDir: layout.stateDir,
    stateDirMode: layout.isWin ? 'win32-acl' : getOctalMode(layout.stateDir),
    userDataDir: layout.userDataDir,
    sandboxDir: layout.sandboxDir,
    manifestTarget: layout.manifestTarget,
    mounts: {
      repo: repoMount,
      skills: skillMounts,
      cli: cliMount,
      mcp: mcpMount,
    },
    localBinInPath,
    pathHint,
    orcad: {
      available: orcad.available,
      enabled: Boolean(enableResult?.enabled),
      daemonPort: enableResult?.daemon?.port ?? null,
      doctorHealthy: doctorResult ? Boolean(doctorResult.healthy) : null,
      doctorPassCount: doctorResult?.passCount ?? null,
      doctorTotalChecks: doctorResult?.totalChecks ?? null,
    },
    orcaInstallHint,
    nextSteps: [
      `${layout.isWin ? 'nami-orca.ps1' : 'nami-orca'} matrix --json`,
      `${layout.isWin ? 'nami-orca.ps1' : 'nami-orca'} mesh status --json`,
      `${layout.isWin ? 'nami-orca.ps1' : 'nami-orca'} board render --json`,
    ],
  };

  if (flags.json) {
    console.log(JSON.stringify(summary, null, 2));
    if (!summary.ok) process.exitCode = 1;
    return;
  }

  console.log(`\n${summary.ok ? '✅ 安装完成' : '⚠️ Orca 启用未通过体检'} · nami-orca-bridge v${summary.version} (${summary.platform} / Node v${nodeVersion})`);
  console.log(`   - 插件目录: ${layout.pluginDir}`);
  console.log(`   - 私有状态目录: ${layout.stateDir} (权限: ${summary.stateDirMode})`);
  console.log(`   - 默认沙箱目录: ${layout.sandboxDir}`);
  console.log(`   - Skill 挂载: ${skillMounts.map((s) => `${s.target} (${s.action})`).join(', ')}`);
  console.log(`   - CLI 入口: ${cliMount.target} (${cliMount.action})`);
  console.log(`   - MCP 入口: ${mcpMount.target} (${mcpMount.action})`);
  if (orcad.available && !flags.noEnable) {
    console.log(
      `   - 无头 orcad: ${enableResult?.enabled ? '已启动隔离实例' : '启动未就绪'} | Doctor: ${doctorResult?.passCount ?? 0}/${doctorResult?.totalChecks ?? 0} ${doctorResult?.healthy ? 'PASS' : 'WARN'}`
    );
  } else if (orcaInstallHint) {
    console.log(`\nℹ️  ${orcaInstallHint}`);
  }
  if (pathHint) {
    console.log(`\n💡 PATH 提示: ${pathHint}`);
  }
  console.log('\n🚀 快速验证命令:');
  for (const step of summary.nextSteps) {
    console.log(`   ${step}`);
  }
  console.log('');
  if (!summary.ok) process.exitCode = 1;
}

async function runUninstall(flags) {
  checkNodeVersion();
  const layout = resolveInstallLayout();
  return withDaemonLifecycle(layout, () => uninstallUnderLease(flags, layout));
}

async function uninstallUnderLease(flags, layout) {
  // 0. Perform ALL ownership and --purge target preflight validations BEFORE any side effect
  const ownership = inspectPluginDirOwnership(layout);
  if (ownership.isSymlink) {
    throw new Error(`Refusing to uninstall from symlinked pluginDir: ${layout.pluginDir}`);
  }
  if (ownership.exists && !ownership.empty && !ownership.owned) {
    throw new Error(
      `Refusing to uninstall: "${layout.pluginDir}" is not owned by nami-orca-bridge.`
    );
  }
  if (flags.purge && ownership.exists) {
    const realPlugin = fs.realpathSync(layout.pluginDir);
    const realHome = fs.realpathSync(layout.homeDir);
    const realRepo = fs.realpathSync(layout.repoRoot);
    const isSafeTarget =
      ownership.markerOwned &&
      !fs.lstatSync(layout.pluginDir).isSymbolicLink() &&
      realPlugin !== realHome &&
      realPlugin !== path.parse(realPlugin).root &&
      !realRepo.startsWith(realPlugin + path.sep) &&
      realRepo !== realPlugin &&
      (path.basename(realPlugin) === 'orca-driver' ||
        realPlugin.includes(`${path.sep}.namiwork${path.sep}plugins${path.sep}`));
    if (!isSafeTarget) {
      throw new Error(
        `Refusing to --purge "${layout.pluginDir}": missing nami-orca-bridge ownership marker or unsafe target path.`
      );
    }
  }

  // 1. Stop isolated headless orcad ONLY if pluginDir is owned by nami-orca-bridge
  let daemonStop = null;
  const daemonStateFile = path.join(layout.stateDir, 'daemon.json');
  if (ownership.owned) {
    const runs = await drainPluginRuns(new RunLedger(), { pluginDir: layout.pluginDir, pluginStateDir: layout.stateDir });
    if (runs.some((run) => !run.stopped)) throw new Error('A bridge task could not be confirmed stopped. Installation and recovery state were preserved.');
    daemonStop = await stopDaemon({
      pluginDir: layout.pluginDir,
      userDataDir: layout.userDataDir,
      stateDir: layout.stateDir,
      stateFile: daemonStateFile,
      runtimeBin: layout.orcadRuntimeBin,
      entryScript: layout.orcadEntryScript,
      maxWaitMs: 2800,
    });
    if (!daemonStop.ok || !daemonStop.stopped) {
      throw new Error('The isolated Orca daemon could not be confirmed stopped. The installation and recovery state were preserved.');
    }
  }

  // 2. Remove managed Skill mounts, repo link, CLI/MCP entrypoints, and strictly owned manifest
  const removedSkills = layout.skillTargets.map((target) =>
    unmountDirectory(target, layout.skillSource)
  );
  const removedRepoLink = ownership.owned
    ? unmountDirectory(layout.repoLinkTarget, layout.repoRoot)
    : { target: layout.repoLinkTarget, removed: false, reason: 'plugin_dir_not_owned' };
  const removedCli = removeBinaryEntrypoint(layout.cliTarget, layout.cliSource, layout.isWin);
  const removedMcp = removeBinaryEntrypoint(layout.mcpTarget, layout.mcpSource, layout.isWin);
  if (layout.isWin) {
    removeBinaryEntrypoint(layout.cliTarget.replace(/\.ps1$/i, '.cmd'), layout.cliSource, true);
    removeBinaryEntrypoint(layout.mcpTarget.replace(/\.ps1$/i, '.cmd'), layout.mcpSource, true);
  }

  let removedManifest = false;
  if (
    fs.existsSync(layout.manifestTarget) &&
    !fs.lstatSync(layout.manifestTarget).isSymbolicLink() &&
    ownership.manifestOwned
  ) {
    fs.unlinkSync(layout.manifestTarget);
    removedManifest = true;
  }

  let purgedPluginDir = false;
  if (flags.purge && ownership.exists) {
    fs.rmSync(layout.pluginDir, { recursive: true, force: true });
    purgedPluginDir = true;
  }

  const summary = {
    ok: true,
    action: 'uninstall',
    platform: layout.platform,
    daemonStopped: daemonStop ? Boolean(daemonStop.ok) : true,
    mainOrcaUntouched: daemonStop ? daemonStop.mainOrcaUntouched : true,
    removed: {
      skills: removedSkills,
      repoLink: removedRepoLink,
      cli: removedCli,
      mcp: removedMcp,
      manifest: removedManifest,
      purgedPluginDir,
    },
    preservedDataHint: purgedPluginDir
      ? null
      : `隔离状态目录与 user-data 已保留在 ${layout.pluginDir}；如需彻底删除请追加 --purge。`,
  };

  if (flags.json) {
    console.log(JSON.stringify(summary, null, 2));
    return;
  }

  console.log(`\n🧹 nami-orca-bridge 卸载完成 (${layout.platform})`);
  console.log(`   - CLI 移除: ${removedCli.target} (${removedCli.reason})`);
  console.log(`   - MCP 移除: ${removedMcp.target} (${removedMcp.reason})`);
  console.log(`   - Skill 移除: ${removedSkills.map((s) => `${s.target} (${s.reason})`).join(', ')}`);
  if (summary.preservedDataHint) {
    console.log(`   - ${summary.preservedDataHint}`);
  }
  console.log('');
}

function printHelp() {
  console.log(`nami-orca-bridge 跨平台零依赖安装器 (macOS / Linux / Windows)

用法:
  node scripts/install.mjs [选项]

选项:
  --uninstall       卸载 Skill 挂载、CLI/MCP 入口并优雅停止隔离无头 orcad（不触碰主 Orca.app）
  --purge           配合 --uninstall 一并删除插件私有 state 与 user-data 目录
  --no-enable       仅安装目录、Skill 与 CLI/MCP，不自动拉起无头 orcad
  --json            以 JSON 格式输出安装/卸载结果
  -h, --help        显示帮助
`);
}

async function main() {
  const flags = parseArgs(process.argv.slice(2));
  if (flags.help) {
    printHelp();
    return;
  }
  if (flags.uninstall) {
    await runUninstall(flags);
  } else {
    await runInstall(flags);
  }
}

main().catch((err) => {
  console.error(JSON.stringify({ ok: false, error: err?.message || String(err) }));
  process.exit(1);
});
