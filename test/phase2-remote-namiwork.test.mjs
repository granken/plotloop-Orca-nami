import assert from 'node:assert/strict';
import fs from 'node:fs';
import { setTimeout as delay } from 'node:timers/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { probeOrcaEnvironmentNode, resolveOrcaEnvMeta, resolvePeerConnection } from '../src/mesh-manager.mjs';
import { resolveDefaultMissionBoardPath } from '../src/mission-board.mjs';
import { dispatchPeerTask, stopPeerTask } from '../src/peer-dispatch.mjs';
import { RunLedger } from '../src/ledger.mjs';
import { assertSafeRemoteCwd } from '../src/security.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FIXTURE = path.join(REPO_ROOT, 'test', 'fixtures', 'fake-orca.mjs');
const REMOTE_CWD = 'C:\\Users\\dev';

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function installFakeOrca() {
  // Do not mutate tracked fixture permissions; fixture is committed with 0755 mode.
  return FIXTURE;
}

function readOrcaLog(logFile) {
  if (!fs.existsSync(logFile)) return [];
  return fs
    .readFileSync(logFile, 'utf8')
    .split('\n')
    .filter(Boolean)
    .map((line) => JSON.parse(line));
}

async function withFakeMode(mode, logFile, fn) {
  const prevMode = process.env.FAKE_ORCA_MODE;
  const prevLog = process.env.FAKE_ORCA_LOG;
  process.env.FAKE_ORCA_MODE = mode;
  process.env.FAKE_ORCA_LOG = logFile;
  try {
    return await fn();
  } finally {
    if (prevMode === undefined) delete process.env.FAKE_ORCA_MODE;
    else process.env.FAKE_ORCA_MODE = prevMode;
    if (prevLog === undefined) delete process.env.FAKE_ORCA_LOG;
    else process.env.FAKE_ORCA_LOG = prevLog;
  }
}

test('1. Remote orca-env NamiWork readiness comes from a real remote namiwork CLI probe', async () => {
  const tempRoot = makeTempDir('nami-orca-remote-nw-found-');
  const binPath = installFakeOrca();
  const logFile = path.join(tempRoot, 'orca.log');

  try {
    const node = await withFakeMode('probe-found', logFile, () =>
      probeOrcaEnvironmentNode(
        binPath,
        { id: 'env-win', name: 'WIN-NODE', endpoint: 'ws://127.0.0.1:16769' },
        6000,
        { remoteNamiWorkCacheTtlMs: 0, remoteNamiWorkProbeTimeoutMs: 6000 }
      )
    );

    assert.equal(node.online, true);
    assert.equal(node.platform, 'win32');
    assert.equal(node.namiworkRosterAgent, false, 'Orca agent roster has no namiwork entry');
    assert.equal(node.namiwork.installed, true);
    assert.equal(node.namiwork.ready, true);
    assert.equal(node.namiwork.version, '1.0.0');
    assert.equal(node.namiwork.probeNote, 'remote_namiwork_cli_probed');
    assert.match(node.namiwork.binaryPath, /namiwork\.exe$/);

    const log = readOrcaLog(logFile);
    const createCall = log.find((entry) => entry.argv.includes('create'));
    assert.ok(createCall, 'probe must create a remote terminal');
    const command = createCall.argv[createCall.argv.indexOf('--command') + 1];
    assert.match(command, /^cmd\.exe \/c "/, 'Windows probe must avoid PowerShell (Group Policy can block it)');
    assert.match(command, /where namiwork\.exe/);
    assert.match(command, /if errorlevel 1 .* else .*namiwork\.exe --version/);
    assert.equal(command.includes('-EncodedCommand'), false);
    assert.ok(
      log.some((entry) => entry.argv.includes('close')),
      'probe terminal must always be closed'
    );
  } finally {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
});

test('2. Remote node without namiwork CLI reports installed=false with an explicit probe note', async () => {
  const tempRoot = makeTempDir('nami-orca-remote-nw-missing-');
  const binPath = installFakeOrca();
  const logFile = path.join(tempRoot, 'orca.log');

  try {
    const node = await withFakeMode('probe-missing', logFile, () =>
      probeOrcaEnvironmentNode(
        binPath,
        { id: 'env-win', name: 'WIN-NODE', endpoint: 'ws://127.0.0.1:16769' },
        6000,
        { remoteNamiWorkCacheTtlMs: 0, remoteNamiWorkProbeTimeoutMs: 6000 }
      )
    );

    assert.equal(node.online, true);
    assert.equal(node.namiwork.installed, false);
    assert.equal(node.namiwork.ready, false);
    assert.equal(node.namiwork.probeNote, 'remote_namiwork_cli_missing');
    assert.equal(node.agents.find((agent) => agent.id === 'namiwork')?.installed, false);
  } finally {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
});

test('JSON terminal close cannot override an unusable successful terminal list', async (t) => {
  const root = makeTempDir('nami-orca-probe-cleanup-');
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const logFile = path.join(root, 'orca.log');
  const node = await withFakeMode('probe-malformed-list', logFile, () =>
    probeOrcaEnvironmentNode(installFakeOrca(), { id: 'sample-peer', name: 'Sample Peer' }, 6000,
      { remoteNamiWorkCacheTtlMs: 0, remoteNamiWorkProbeTimeoutMs: 6000 }));
  assert.equal(node.namiwork.ready, false);
  assert.match(node.namiwork.probeNote, /remote_probe_cleanup_unverified/);
});

test('2b. Echoed probe command alone never counts as a successful probe', async () => {
  const tempRoot = makeTempDir('nami-orca-remote-nw-echo-');
  const binPath = installFakeOrca();
  const logFile = path.join(tempRoot, 'orca.log');

  try {
    const node = await withFakeMode('probe-timeout', logFile, () =>
      probeOrcaEnvironmentNode(
        binPath,
        { id: 'env-win', name: 'WIN-NODE', endpoint: 'ws://127.0.0.1:16769' },
        6000,
        { remoteNamiWorkCacheTtlMs: 0, remoteNamiWorkProbeTimeoutMs: 2500 }
      )
    );

    assert.equal(node.namiwork.installed, false);
    assert.equal(node.namiwork.ready, false);
    assert.match(node.namiwork.probeNote, /^remote_namiwork_probe_unavailable:/);
  } finally {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
});

test('2c. Windows probe with FOUND + version error reports installed=true, ready=false and does not cache as ready', async () => {
  const tempRoot = makeTempDir('nami-orca-remote-nw-vererr-');
  const binPath = installFakeOrca();
  const logFile = path.join(tempRoot, 'orca.log');

  try {
    const first = await withFakeMode('probe-version-fail', logFile, () =>
      probeOrcaEnvironmentNode(
        binPath,
        { id: 'env-win-vererr', name: 'WIN-NODE-VERERR', endpoint: 'ws://127.0.0.1:16769' },
        6000,
        { remoteNamiWorkCacheTtlMs: 120000, remoteNamiWorkProbeTimeoutMs: 6000 }
      )
    );

    assert.equal(first.namiwork.installed, true);
    assert.equal(first.namiwork.ready, false, 'version failure must leave readiness unverified');
    assert.equal(first.namiwork.version, null);
    assert.match(first.namiwork.binaryPath, /namiwork\.exe$/);
    assert.equal(first.namiwork.probeNote, 'remote_namiwork_cli_version_failed');

    const second = await withFakeMode('probe-found', logFile, () =>
      probeOrcaEnvironmentNode(
        binPath,
        { id: 'env-win-vererr', name: 'WIN-NODE-VERERR', endpoint: 'ws://127.0.0.1:16769' },
        6000,
        { remoteNamiWorkCacheTtlMs: 120000, remoteNamiWorkProbeTimeoutMs: 6000 }
      )
    );
    assert.equal(second.namiwork.ready, true, 'recovery after version error must not be blocked by cache');
  } finally {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
});

test('2d. Ambiguous DONE-only output and transient terminal_create_failed are NOT cached', async () => {
  const tempRoot = makeTempDir('nami-orca-remote-nw-nocache-');
  const binPath = installFakeOrca();
  const logFile = path.join(tempRoot, 'orca.log');

  try {
    const ambig = await withFakeMode('probe-done-only', logFile, () =>
      probeOrcaEnvironmentNode(
        binPath,
        { id: 'env-win-ambig', name: 'WIN-NODE-AMBIG', endpoint: 'ws://127.0.0.1:16769' },
        6000,
        { remoteNamiWorkCacheTtlMs: 120000, remoteNamiWorkProbeTimeoutMs: 6000 }
      )
    );
    assert.equal(ambig.namiwork.installed, false);
    assert.equal(ambig.namiwork.probeNote, 'remote_namiwork_probe_unavailable:remote_probe_ambiguous');

    const recoveredAmbig = await withFakeMode('probe-found', logFile, () =>
      probeOrcaEnvironmentNode(
        binPath,
        { id: 'env-win-ambig', name: 'WIN-NODE-AMBIG', endpoint: 'ws://127.0.0.1:16769' },
        6000,
        { remoteNamiWorkCacheTtlMs: 120000, remoteNamiWorkProbeTimeoutMs: 6000 }
      )
    );
    assert.equal(recoveredAmbig.namiwork.ready, true, 'ambiguous probe must not poison cache');

    const first = await withFakeMode('probe-create-fail', logFile, () =>
      probeOrcaEnvironmentNode(
        binPath,
        { id: 'env-win-nocache', name: 'WIN-NODE-NOCACHE', endpoint: 'ws://127.0.0.1:16769' },
        6000,
        { remoteNamiWorkCacheTtlMs: 120000, remoteNamiWorkProbeTimeoutMs: 6000 }
      )
    );
    assert.equal(first.namiwork.installed, false);
    assert.equal(first.namiwork.probeNote, 'remote_namiwork_probe_unavailable:remote_terminal_create_failed');

    const second = await withFakeMode('probe-found', logFile, () =>
      probeOrcaEnvironmentNode(
        binPath,
        { id: 'env-win-nocache', name: 'WIN-NODE-NOCACHE', endpoint: 'ws://127.0.0.1:16769' },
        6000,
        { remoteNamiWorkCacheTtlMs: 120000, remoteNamiWorkProbeTimeoutMs: 6000 }
      )
    );
    assert.equal(second.namiwork.installed, true, 'retry after transient failure must not hit stale negative cache');
    assert.equal(second.namiwork.ready, true);
    assert.equal(second.namiwork.probeNote, 'remote_namiwork_cli_probed');
  } finally {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
});

test('2e. resolveOrcaEnvMeta does NOT cache failed repo list lookups', async () => {
  const tempRoot = makeTempDir('nami-orca-repo-nocache-');
  const binPath = installFakeOrca();
  const logFile = path.join(tempRoot, 'orca.log');

  try {
    const failed = await withFakeMode('repo-fail', logFile, () =>
      resolveOrcaEnvMeta(binPath, 'WIN-REPO-RETRY', { remoteEnvMetaCacheTtlMs: 120000 })
    );
    assert.equal(failed.platform, 'unknown');
    assert.equal(failed.defaultCwd, null);

    const recovered = await withFakeMode('probe-found', logFile, () =>
      resolveOrcaEnvMeta(binPath, 'WIN-REPO-RETRY', { remoteEnvMetaCacheTtlMs: 120000 })
    );
    assert.equal(recovered.platform, 'win32', 'failed repo lookup must not be cached');
    assert.equal(recovered.defaultCwd, REMOTE_CWD);
  } finally {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
});

test('3. resolvePeerConnection infers remote platform and default cwd for paired Orca environments', async () => {
  const tempRoot = makeTempDir('nami-orca-remote-conn-');
  const binPath = installFakeOrca();
  const logFile = path.join(tempRoot, 'orca.log');

  try {
    const conn = await withFakeMode('probe-found', logFile, () =>
      resolvePeerConnection('WIN-NODE', {
        orcaBin: binPath,
        peersFile: path.join(tempRoot, 'peers.json'),
        remoteEnvMetaCacheTtlMs: 0,
      })
    );

    assert.equal(conn.source, 'orca-env');
    assert.equal(conn.platform, 'win32');
    assert.equal(conn.defaultCwd, REMOTE_CWD);
    assert.equal(
      assertSafeRemoteCwd(conn.defaultCwd, { platform: conn.platform, isLocal: false }),
      REMOTE_CWD,
      'Windows remote cwd must pass validation once platform is known'
    );
    assert.throws(
      () => assertSafeRemoteCwd(REMOTE_CWD, { platform: 'unknown', isLocal: false }),
      /POSIX cwd must be an absolute path/
    );
  } finally {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
});

test('4. Cross-node Windows dispatch uses Base64 JSON data (immune to typographic quotes), per-run exit marker, and fails closed on missing exit status', async () => {
  const tempRoot = makeTempDir('nami-orca-remote-dispatch-');
  const binPath = installFakeOrca();
  const logFile = path.join(tempRoot, 'orca.log');

  try {
    const hostilePrompt = "ping \u2019; Start-Process calc.exe; ' $(whoami) `id`";
    const result = await withFakeMode('dispatch', logFile, () =>
      dispatchPeerTask({
        node: 'WIN-NODE',
        target: 'namiwork',
        prompt: hostilePrompt,
        readOnly: true,
        timeoutSec: 20,
        orcaBin: binPath,
        peersFile: path.join(tempRoot, 'peers.json'),
        stateDir: path.join(tempRoot, 'ledger'),
        onBoardRefresh: null,
      })
    );

    assert.equal(result.ok, true);
    assert.equal(result.status, 'completed');
    assert.equal(result.node, 'WIN-NODE');
    assert.equal(result.workspace, REMOTE_CWD);
    assert.equal(result.modelMeta.actual, 'deepseek-flash');
    // Remote Windows read-only run on non-existent local C:\Users\dev must honestly report unverified_remote_fs
    assert.equal(result.integrity.verified, false);
    assert.equal(result.integrity.unchanged, null);
    assert.equal(result.integrity.verificationStatus, 'unverified_remote_fs');

    const log = readOrcaLog(logFile);
    const createCall = log.find((entry) => entry.argv.includes('create'));
    assert.ok(createCall, 'dispatch must create a remote terminal');
    const command = createCall.argv[createCall.argv.indexOf('--command') + 1];
    const encMatch = command.match(/-EncodedCommand ([A-Za-z0-9+/=]+)$/);
    assert.ok(encMatch, 'Windows dispatch must use PowerShell -EncodedCommand');
    const decodedScript = Buffer.from(encMatch[1], 'base64').toString('utf16le');
    assert.equal(decodedScript.includes('Start-Process'), false, 'prompt must never appear as raw PowerShell source');
    assert.equal(decodedScript.includes('\u2019'), false, 'typographic apostrophes must never appear in PowerShell source');
    assert.match(decodedScript, /Set-Location -LiteralPath \$rcwd -ErrorAction Stop/);
    const jsonB64Match = decodedScript.match(/FromBase64String\('([A-Za-z0-9+/=]+)'\)/);
    assert.ok(jsonB64Match, 'PowerShell runner must decode Base64 JSON payload');
    const payload = JSON.parse(Buffer.from(jsonB64Match[1], 'base64').toString('utf8'));
    assert.equal(payload.cwd, REMOTE_CWD);
    assert.equal(payload.allowedRoot, REMOTE_CWD);
    assert.ok(payload.args.includes(hostilePrompt), 'prompt preserved verbatim as JSON data');
    assert.equal(payload.args.includes('--workspace'), false, 'read-only namiwork must not pass --workspace');
    assert.match(payload.exitMarker, /^__NAMI_ORCA_EXIT_[0-9a-f]{16}__$/);
    const foregroundLedger = new RunLedger(path.join(tempRoot, 'ledger'));
    const foregroundCleanupDeadline = Date.now() + 3500;
    while (foregroundLedger.get(result.bridgeRunId).terminalClosed !== true && Date.now() < foregroundCleanupDeadline) await delay(50);
    assert.equal(foregroundLedger.get(result.bridgeRunId).terminalClosed, true, 'dispatch terminal must be closed');

    // Missing exit status must fail closed (never treated as exitCode 0)
    const missingExit = await withFakeMode('dispatch-missing-exit', logFile, () =>
      dispatchPeerTask({
        node: 'WIN-NODE',
        target: 'namiwork',
        prompt: 'ping',
        readOnly: true,
        timeoutSec: 20,
        orcaBin: binPath,
        peersFile: path.join(tempRoot, 'peers.json'),
        stateDir: path.join(tempRoot, 'ledger'),
        onBoardRefresh: null,
      })
    );
    assert.equal(missingExit.ok, false);
    assert.equal(missingExit.status, 'failed');
    assert.equal(missingExit.exitCode, null);

    // Remote stop where BOTH terminal close and terminal list fail must return stop_failed (never cancelled)
    const bgRun = await withFakeMode('dispatch-background', logFile, () =>
      dispatchPeerTask({
        node: 'WIN-NODE',
        target: 'namiwork',
        prompt: 'bg task',
        readOnly: true,
        background: true,
        timeoutSec: 20,
        orcaBin: binPath,
        peersFile: path.join(tempRoot, 'peers.json'),
        stateDir: path.join(tempRoot, 'ledger'),
        onBoardRefresh: null,
      })
    );
    assert.equal(bgRun.ok, true);
    const stopFail = await withFakeMode('stop-fail', logFile, () =>
      stopPeerTask({
        bridgeRunId: bgRun.bridgeRunId,
        orcaBin: binPath,
        peersFile: path.join(tempRoot, 'peers.json'),
        stateDir: path.join(tempRoot, 'ledger'),
      })
    );
    assert.equal(stopFail.ok, false, 'unverified stop must fail closed');
    assert.equal(stopFail.stopped, false);
    assert.equal(stopFail.status, 'stop_failed');

    const ledger = new RunLedger(path.join(tempRoot, 'ledger'));
    const calls = readOrcaLog(logFile).length;
    const prelaunchTimeout = await withFakeMode('dispatch-background', logFile, () =>
      dispatchPeerTask({
        node: 'WIN-NODE', target: 'namiwork', prompt: 'prelaunch deadline fixture',
        timeoutSec: 0.001, orcaBin: binPath, ledger,
        peersFile: path.join(tempRoot, 'peers.json'),
      })
    );
    assert.equal(prelaunchTimeout.status, 'timeout');
    assert.ok(readOrcaLog(logFile).slice(calls).every(({ argv }) => !(argv.includes('terminal') && argv.includes('create'))));

    const secondRepo = await withFakeMode('dispatch', logFile, () =>
      dispatchPeerTask({
        node: 'WIN-NODE', target: 'namiwork', prompt: 'second repo fixture', cwd: 'C:\\Workspaces\\sample',
        timeoutSec: 4, orcaBin: binPath, ledger, peersFile: path.join(tempRoot, 'peers.json'),
      })
    );
    assert.equal(secondRepo.ok, true);
    assert.equal(secondRepo.worktreeSelector, 'folder:repo-sample');

    const slowClose = await withFakeMode('dispatch-slow-close', logFile, () =>
      dispatchPeerTask({
        node: 'WIN-NODE', target: 'namiwork', prompt: 'completed before closure',
        timeoutSec: 1, orcaBin: binPath, ledger, peersFile: path.join(tempRoot, 'peers.json'),
      })
    );
    assert.equal(slowClose.status, 'completed');
    assert.equal(slowClose.cleanupPending, true);
    const closureDeadline = Date.now() + 3500;
    while (ledger.get(slowClose.bridgeRunId).terminalClosed !== true && Date.now() < closureDeadline) await delay(50);
    assert.equal(ledger.get(slowClose.bridgeRunId).terminalClosed, true);
    const timeoutRun = await withFakeMode('dispatch-background', logFile, () =>
      dispatchPeerTask({
        node: 'WIN-NODE', target: 'namiwork', prompt: 'deadline fixture',
        background: true, timeoutSec: 1, orcaBin: binPath, ledger,
        peersFile: path.join(tempRoot, 'peers.json'),
      })
    );
    assert.equal(timeoutRun.ok, true);
    const until = Date.now() + 6000;
    while (ledger.get(timeoutRun.bridgeRunId).terminalClosed !== true && Date.now() < until) await delay(50);
    const stopped = ledger.get(timeoutRun.bridgeRunId);
    assert.equal(stopped.status, 'timeout');
    assert.equal(stopped.terminalClosed, true);

    await withFakeMode('dispatch-delay-create', logFile, async () => {
      const pending = dispatchPeerTask({
        node: 'WIN-NODE', target: 'namiwork', prompt: 'late terminal fixture',
        timeoutSec: 4, orcaBin: binPath, ledger, peersFile: path.join(tempRoot, 'peers.json'),
      });
      const expires = Date.now() + 2500;
      let creating;
      while (!creating && Date.now() < expires) {
        creating = ledger.list(null).find((record) => record.terminalCreatePending && !record.stopRequested);
        if (!creating) await delay(15);
      }
      assert.ok(creating);
      const queuedStop = await stopPeerTask({ bridgeRunId: creating.bridgeRunId, orcaBin: binPath, ledger });
      assert.equal(queuedStop.pending, true);
      await pending;
      const final = ledger.get(creating.bridgeRunId);
      assert.equal(final.status, 'cancelled');
      assert.equal(final.terminalClosed, true);
    });

    await withFakeMode('dispatch-no-create-reply', logFile, async () => {
      const pending = dispatchPeerTask({
        node: 'WIN-NODE', target: 'namiwork', prompt: 'uncertain terminal fixture',
        timeoutSec: 1.4, orcaBin: binPath, ledger, peersFile: path.join(tempRoot, 'peers.json'),
      });
      const expires = Date.now() + 1000;
      let creating;
      while (!creating && Date.now() < expires) {
        creating = ledger.list(null).find((r) => r.terminalCreatePending && !r.stopRequested);
        if (!creating) await delay(15);
      }
      assert.ok(creating);
      assert.equal((await stopPeerTask({ bridgeRunId: creating.bridgeRunId, orcaBin: binPath, ledger })).pending, true);
      await pending;
      const recoveryDeadline = Date.now() + 5500;
      while (ledger.get(creating.bridgeRunId).terminalClosed !== true && Date.now() < recoveryDeadline) await delay(50);
      assert.equal(ledger.get(creating.bridgeRunId).status, 'cancelled');
      assert.equal(ledger.get(creating.bridgeRunId).terminalClosed, true);
    });

    const automatic = await withFakeMode('dispatch-create-without-handle', logFile, () =>
      dispatchPeerTask({
        node: 'WIN-NODE', target: 'namiwork', prompt: 'automatic recovery fixture',
        timeoutSec: 5, orcaBin: binPath, ledger, peersFile: path.join(tempRoot, 'peers.json'),
      })
    );
    assert.equal(automatic.status, 'failed');
    assert.equal(automatic.terminalClosed, true);
    assert.equal(Boolean(automatic.stopRequested), false);
  } finally {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
});

test('5. Default runtime Mission Board path lives in private plugin state dir, never overwriting repo ui/mission-board.html', () => {
  const repoUiBoard = path.join(REPO_ROOT, 'ui', 'mission-board.html');
  const defaultPath = resolveDefaultMissionBoardPath();
  assert.notEqual(defaultPath, repoUiBoard);
  assert.ok(defaultPath.endsWith(path.join('state', 'mission-board.html')));

  const customStateDir = path.join(os.tmpdir(), 'custom-orca-driver-state');
  assert.equal(
    resolveDefaultMissionBoardPath({ pluginStateDir: customStateDir }),
    path.resolve(customStateDir, 'mission-board.html')
  );
});
