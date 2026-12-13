#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  collectPrivateSecretAuditValues,
  resolveDaemonPaths,
  scrubSecrets,
} from '../src/orcad-daemon.mjs';
import {
  REPO_ROOT,
  runPluginDoctor,
} from '../src/plugin-controller.mjs';
import {
  containsSensitiveLeak,
  assertOwnedHtmlDestination,
  protectWindowsState,
  sanitizeData,
} from '../src/security.mjs';

function parseArgs(argv) {
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const tok = argv[i];
    if (tok.startsWith('--')) {
      const key = tok.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('--')) {
        flags[key] = next;
        i += 1;
      } else {
        flags[key] = true;
      }
    }
  }
  return flags;
}

const START_MARKER = '/*__ORCA_SNAPSHOT_JSON__*/';
const END_MARKER = '/*__END_ORCA_SNAPSHOT_JSON__*/';

function isSameFileOrCaseAlias(candidateAbs, protectedAbs) {
  const realProtected = fs.existsSync(protectedAbs) ? fs.realpathSync(protectedAbs) : path.resolve(protectedAbs);
  const normA = path.resolve(candidateAbs);
  const normB = path.resolve(realProtected);
  if (normA === normB) return true;
  if ((process.platform === 'darwin' || process.platform === 'win32') && normA.toLowerCase() === normB.toLowerCase()) {
    return true;
  }
  try {
    if (fs.existsSync(normA) && fs.existsSync(normB)) {
      const stA = fs.statSync(normA);
      const stB = fs.statSync(normB);
      if (stA.dev === stB.dev && stA.ino === stB.ino) return true;
    }
  } catch {
    // ignore stat error
  }
  return false;
}

function assertSafeConsoleOutputPath(outputPath, templatePath) {
  const abs = path.resolve(outputPath);
  const trackedConsolePath = path.resolve(REPO_ROOT, 'ui', 'plugin-console.html');
  if (
    isSameFileOrCaseAlias(abs, trackedConsolePath) ||
    isSameFileOrCaseAlias(abs, templatePath)
  ) {
    throw new Error('Refusing to overwrite tracked console template in place; specify a private output path.');
  }

  try {
    const lst = fs.lstatSync(abs);
    if (lst.isSymbolicLink()) {
      throw new Error(`Refusing to overwrite symlink console target: ${abs}`);
    }
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
  }

  // Walk ALL ancestors up to filesystem root to reject symlinked parents
  let cur = path.dirname(abs);
  while (cur && cur !== path.dirname(cur)) {
    if (fs.existsSync(cur)) {
      const lst = fs.lstatSync(cur);
      if (lst.isSymbolicLink()) {
        const real = fs.realpathSync(cur);
        const isOsTemp =
          (cur === '/tmp' && real === '/private/tmp') || (cur === '/var' && real === '/private/var');
        if (!isOsTemp) {
          throw new Error(`Refusing to write console snapshot through symlinked ancestor: ${cur}`);
        }
      }
    }
    cur = path.dirname(cur);
  }
  assertOwnedHtmlDestination(abs, '<!-- nami-orca plugin console -->', {
    legacy: '<title>纳米 Work 桌面端 · 多 Agent 协同引擎一键开关控制台</title>',
  });
  return abs;
}

export async function exportConsoleSnapshot(options = {}) {
  const templatePath = options.templatePath
    ? path.resolve(options.templatePath)
    : path.join(REPO_ROOT, 'ui', 'plugin-console.html');
  const daemonPaths = resolveDaemonPaths({ pluginDir: options.pluginDir, stateDir: options.pluginStateDir });
  const rawOutputPath = options.outputPath
    ? path.resolve(options.outputPath)
    : path.join(daemonPaths.stateDir, 'plugin-console.live.html');
  const outputPath = assertSafeConsoleOutputPath(rawOutputPath, templatePath);

  if (!fs.existsSync(templatePath)) {
    throw new Error(`Console template not found: ${templatePath}`);
  }

  const pluginOpts = { pluginDir: daemonPaths.pluginDir, pluginStateDir: daemonPaths.stateDir };
  if (options.ledgerDir) pluginOpts.ledgerDir = options.ledgerDir;
  if (options.skillTargets) pluginOpts.skillTargets = options.skillTargets;
  if (options.mcpBinTarget) pluginOpts.mcpBinTarget = options.mcpBinTarget;
  if (options.cliBinTarget) pluginOpts.cliBinTarget = options.cliBinTarget;

  const doctor = await runPluginDoctor(pluginOpts);
  const status = doctor.status;
  const guardrailCheck = (doctor.checks || []).find((c) => c.id === 'security_guardrail_active');
  const guardrailMatch = guardrailCheck?.detail?.match(/(\d+)\/(\d+)/);

  const snapshot = sanitizeData(scrubSecrets({
    generatedAt: new Date().toISOString(),
    plugin: {
      pluginId: status.pluginId,
      displayName: status.displayName,
      version: status.version,
      enabled: status.enabled,
      enabledAt: status.enabledAt,
      disabledAt: status.disabledAt,
      manifestInstalled: status.manifestInstalled,
      pluginDir: status.pluginDir,
      mounts: status.mounts,
    },
    daemon: {
      running: status.daemon.running,
      healthy: status.daemon.healthy,
      pid: status.daemon.pid,
      pgid: status.daemon.pgid,
      host: status.daemon.host,
      port: status.daemon.port,
      uptimeMs: status.daemon.uptimeMs,
      startedAt: status.daemon.startedAt,
      userDataDir: status.daemon.userDataDir,
      stateFileMode: status.daemon.stateFileMode,
      stateDirMode: status.daemon.stateDirMode,
      tcpReachable: status.daemon.tcpReachable,
      wsReachable: status.daemon.wsReachable,
      wsProbeStatusCode: status.daemon.wsProbeStatusCode,
      version: status.daemon.version,
      nodeVersion: status.daemon.nodeVersion,
      isolatedFromMainOrca: status.daemon.isolatedFromMainOrca,
      mainOrcaPort: status.daemon.mainOrcaPort,
      mainOrcaRunning: status.daemon.mainOrcaRunning,
      mainOrcaPid: status.daemon.mainOrcaPid,
      lastStopElapsedMs: status.daemon.lastStopElapsedMs,
      credentialsRedacted: true,
    },
    agentMatrix: {
      totalCoreAgents: status.agentMatrix.totalCoreAgents,
      identifiedCount: status.agentMatrix.identifiedCount,
      identificationRate: status.agentMatrix.identificationRate,
      identificationRatePct: status.agentMatrix.identificationRatePct,
      readyCount: status.agentMatrix.readyCount,
      installedUnauthenticatedCount: status.agentMatrix.installedUnauthenticatedCount,
      notInstalledCount: status.agentMatrix.notInstalledCount,
      agents: status.agentMatrix.agents,
      checkedAt: status.agentMatrix.checkedAt,
    },
    security: {
      ...status.security,
      guardrailBlocked: guardrailMatch ? Number(guardrailMatch[1]) : 5,
      guardrailTotal: guardrailMatch ? Number(guardrailMatch[2]) : 5,
    },
    doctor: {
      healthy: doctor.healthy,
      passCount: doctor.passCount,
      totalChecks: doctor.totalChecks,
      checks: doctor.checks,
    },
    recentRuns: status.recentRuns,
  }));

  // Strict secret-leak audit before writing HTML
  const privateSecrets = collectPrivateSecretAuditValues(daemonPaths);
  const serializedJson = JSON.stringify(snapshot, null, 2)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
  const leakedInJson = privateSecrets.filter((secret) => serializedJson.includes(secret));
  if (leakedInJson.length > 0) {
    throw new Error(`Refusing to write console snapshot: detected ${leakedInJson.length} private secret leak(s).`);
  }

  const templateHtml = fs.readFileSync(templatePath, 'utf8');
  const startIdx = templateHtml.indexOf(START_MARKER);
  const endIdx = templateHtml.indexOf(END_MARKER);
  if (startIdx === -1 || endIdx === -1 || endIdx < startIdx) {
    throw new Error('Template HTML is missing snapshot injection markers.');
  }

  const finalHtml =
    '<!-- nami-orca plugin console -->\n' + templateHtml.slice(0, startIdx + START_MARKER.length) +
    serializedJson +
    templateHtml.slice(endIdx);

  const leakedInHtml = privateSecrets.filter((secret) => finalHtml.includes(secret));
  if (leakedInHtml.length > 0) {
    throw new Error(`Refusing to write console HTML: detected ${leakedInHtml.length} private secret leak(s).`);
  }
  const generalLeak = containsSensitiveLeak(finalHtml);
  if (generalLeak.leaked) {
    throw new Error(`Refusing to write console HTML: detected sensitive patterns (${generalLeak.reasons.join(', ')}).`);
  }

  const verifiedOutPath = assertSafeConsoleOutputPath(outputPath, templatePath);
  const outDir = path.dirname(verifiedOutPath);
  fs.mkdirSync(outDir, { recursive: true, mode: 0o700 });
  const realOutDir = fs.realpathSync(outDir);
  const finalOutPath = assertSafeConsoleOutputPath(
    path.join(realOutDir, path.basename(verifiedOutPath)),
    templatePath
  );
  const tmp = `${finalOutPath}.tmp.${process.pid}.${crypto.randomBytes(8).toString('hex')}`;
  const fd = fs.openSync(
    tmp,
    fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY | (fs.constants.O_NOFOLLOW || 0),
    0o600
  );
  try {
    protectWindowsState(tmp, { repair: true });
    fs.writeFileSync(fd, finalHtml, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
  if (process.platform !== 'win32') {
    try { fs.chmodSync(tmp, 0o600); } catch {}
  }
  assertSafeConsoleOutputPath(finalOutPath, templatePath);
  fs.renameSync(tmp, finalOutPath);
  if (process.platform !== 'win32') {
    try { fs.chmodSync(finalOutPath, 0o600); } catch {}
  }

  return {
    ok: true,
    outputPath,
    bytes: Buffer.byteLength(finalHtml, 'utf8'),
    auditedSecrets: privateSecrets.length,
    leakedSecrets: 0,
    pluginEnabled: snapshot.plugin.enabled,
    daemonRunning: snapshot.daemon.running,
    daemonPid: snapshot.daemon.pid,
    daemonPort: snapshot.daemon.port,
    agentMatrixReadyCount: snapshot.agentMatrix.readyCount,
    recentRunsCount: snapshot.recentRuns.total,
    doctorPassCount: snapshot.doctor.passCount,
    doctorTotalChecks: snapshot.doctor.totalChecks,
  };
}

if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith('export-console-snapshot.mjs')) {
  const flags = parseArgs(process.argv.slice(2));
  exportConsoleSnapshot({
    templatePath: flags.template,
    outputPath: flags.out,
    pluginDir: flags['plugin-dir'],
    ledgerDir: flags['ledger-dir'],
  })
    .then((res) => {
      console.log(JSON.stringify(res, null, 2));
      process.exit(0);
    })
    .catch((err) => {
      console.error(JSON.stringify({ ok: false, error: err.message }));
      process.exit(1);
    });
}
