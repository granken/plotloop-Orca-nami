import fs from 'node:fs';
import path from 'node:path';
import {
  CORE_AGENT_IDS,
  createEventRecorder,
  dispatchUnifiedStream,
  probeAgentMatrix,
} from './agent-matrix.mjs';
import {
  handOffDetachedRun,
  observeLaunchTree,
  probeOrcaFleet,
  spawnAgentRun,
  terminateLaunchTree,
} from './executors.mjs';
import {
  DEFAULT_LEDGER_DIR,
  RunLedger,
  TERMINAL_RUN_STATUSES,
  hasStopIntent,
  newBridgeRunId,
  sha256ArtifactNoFollow,
} from './ledger.mjs';
import {
  addPeer,
  listPeers,
  probeMeshTopology,
  probeSinglePeer,
  removePeer,
} from './mesh-manager.mjs';
import {
  DEFAULT_MISSION_BOARD_PATH,
  renderMissionBoard,
  resolveDefaultMissionBoardPath,
} from './mission-board.mjs';
import {
  compareDirectorySnapshots,
  dispatchPeerTask,
  snapshotDirectoryHashes,
  stopPeerTask,
} from './peer-dispatch.mjs';
import {
  queryPeerHistory,
} from './peer-history.mjs';
import {
  disablePlugin,
  enablePlugin,
  getPluginStatus,
  runPluginDoctor,
} from './plugin-controller.mjs';
import {
  DEFAULT_SANDBOX_ROOT,
  SecurityError,
  assertSafeArtifact,
  assertSafePath,
  sanitizeData,
  sanitizeString,
} from './security.mjs';

export function createBridge(options = {}) {
  const stateDir = options.stateDir || DEFAULT_LEDGER_DIR;
  const ledger = new RunLedger(stateDir, { create: !options.observeOnly });
  const allowlistRoots = options.allowlistRoots || null;
  const pluginOptions = options.pluginOptions || {};
  const peersFile = options.peersFile || null;
  const missionBoardPath =
    options.missionBoardPath || resolveDefaultMissionBoardPath(pluginOptions);
  const allowCustomBoardOut = options.allowCustomBoardOut !== false;
  const autoRefreshBoard = options.autoRefreshBoard !== false;
  const includeOrcaEnvs = options.includeOrcaEnvs;
  const probeTimeoutMs = options.probeTimeoutMs;
  const orcaBin = options.orcaBin || null;
  const namiworkBin = options.namiworkBin || null;

  function secOpts() {
    return allowlistRoots ? { allowlistRoots } : {};
  }

  function meshOpts(overrides = {}) {
    return {
      peersFile: overrides.peersFile ?? peersFile,
      pluginDir: overrides.pluginDir ?? pluginOptions.pluginDir,
      pluginStateDir: overrides.pluginStateDir ?? pluginOptions.pluginStateDir,
      orcaBin: overrides.orcaBin ?? orcaBin,
      namiworkBin: overrides.namiworkBin ?? namiworkBin,
      includeOrcaEnvs: overrides.includeOrcaEnvs ?? includeOrcaEnvs,
      probeTimeoutMs: overrides.probeTimeoutMs ?? probeTimeoutMs,
      ...overrides,
    };
  }

  function scheduleMissionBoardRefresh() {
    if (!autoRefreshBoard) return {};
    void handOffDetachedRun({
      stateDir, method: 'board', boardOptions: { ...meshOpts(), outPath: missionBoardPath },
    }, 2500).catch(() => {});
    return { boardRefreshScheduled: true, boardOutputPath: missionBoardPath };
  }

  function errorPayload(err) {
    if (err instanceof SecurityError) {
      return {
        ok: false,
        errorCode: err.code,
        error: err.message,
        details: err.details,
      };
    }
    return {
      ok: false,
      errorCode: 'BRIDGE_ERROR',
      error: err?.message || String(err),
    };
  }

  async function orca_fleet_status() {
    const [fleet, matrix] = await Promise.all([probeOrcaFleet(), probeAgentMatrix()]);
    const byId = new Map();

    for (const agent of matrix.agents) {
      byId.set(agent.id, {
        id: agent.id,
        name: agent.displayName,
        default: agent.isDefaultInOrca,
        orcaManaged: agent.orcaManaged,
        available: agent.status === 'ready',
        status: agent.status,
        installed: agent.installed,
        authenticated: agent.authenticated,
        binaryPath: agent.binaryPath,
        version: agent.version,
        recommendedRole: agent.recommendedRole,
        nonInteractiveMode: agent.nonInteractiveMode,
        capabilities: agent.capabilities,
      });
    }

    for (const oa of fleet.agents || []) {
      if (!byId.has(oa.id)) {
        byId.set(oa.id, oa);
      }
    }

    return {
      ok: true,
      orcaBin: matrix.orcaBin || fleet.orcaBin,
      orcaAvailable: matrix.orcaAvailable || fleet.orcaAvailable,
      orcaRuntimeId: matrix.orcaRuntimeId || fleet.orcaRuntimeId,
      agents: [...byId.values()],
      coreAgentSummary: {
        total: CORE_AGENT_IDS.length,
        identifiedCount: matrix.identifiedCount,
        readyCount: matrix.readyCount,
        identificationRate: matrix.identificationRate,
        identificationRatePct: matrix.identificationRatePct,
      },
      defaultSandboxRoot: DEFAULT_SANDBOX_ROOT,
      checkedAt: new Date().toISOString(),
    };
  }

  async function orca_agent_matrix() {
    try {
      return await probeAgentMatrix();
    } catch (err) {
      return errorPayload(err);
    }
  }

  async function orca_plugin_enable(opts = {}) {
    try {
      return await enablePlugin({
        ...pluginOptions,
        ...opts,
        ledger,
        allowlistRoots: allowlistRoots || pluginOptions.allowlistRoots || null,
      });
    } catch (err) {
      return errorPayload(err);
    }
  }

  async function orca_plugin_disable(opts = {}) {
    try {
      return await disablePlugin({
        ...pluginOptions,
        ...opts,
        ledger,
        allowlistRoots: allowlistRoots || pluginOptions.allowlistRoots || null,
      });
    } catch (err) {
      return errorPayload(err);
    }
  }

  async function orca_plugin_status(opts = {}) {
    try {
      return await getPluginStatus({
        ...pluginOptions,
        ...opts,
        ledger,
        allowlistRoots: allowlistRoots || pluginOptions.allowlistRoots || null,
      });
    } catch (err) {
      return errorPayload(err);
    }
  }

  async function orca_plugin_doctor(opts = {}) {
    try {
      return await runPluginDoctor({
        ...pluginOptions,
        ...opts,
        ledger,
        allowlistRoots: allowlistRoots || pluginOptions.allowlistRoots || null,
      });
    } catch (err) {
      return errorPayload(err);
    }
  }

  async function orca_dispatch_agent({
    agent,
    workspace = DEFAULT_SANDBOX_ROOT,
    prompt,
    readOnly = false,
    artifactPaths = [],
    model = null,
    timeoutSec = 300,
    background = false,
  } = {}) {
    try {
      return await dispatchUnifiedStream({
        ledger,
        agent,
        workspace,
        prompt,
        readOnly: Boolean(readOnly),
        artifactPaths,
        model,
        timeoutSec,
        background: Boolean(background),
        allowlistRoots,
        allowTestAgents: Boolean(options.allowTestAgents),
      });
    } catch (err) {
      return errorPayload(err);
    }
  }

  async function orca_query_run({ bridgeRunId } = {}) {
    try {
      if (!bridgeRunId) throw new Error('bridgeRunId is required.');
      const record = ledger.get(bridgeRunId);
      if (!record) {
        return { ok: false, errorCode: 'RUN_NOT_FOUND', error: `Run "${bridgeRunId}" not found.` };
      }

      // Purely observational query: never mutate ledger status or treat remote runs (pid=null) as exited.
      const isLocalRun = (!record.node || record.node === 'local') && !record.terminalHandle &&
        !['orca-env', 'custom-peer'].includes(record.peerSource);
      const liveness = isLocalRun && !record.terminalHandle
        ? await observeLaunchTree(record)
        : { leader: null, tree: null };
      let safeWorkspace = null;
      if (isLocalRun && record.workspace) {
        try { safeWorkspace = assertSafePath(record.workspace, { ...secOpts(), requireExists: true }); }
        catch {}
      }
      const refreshedArtifacts = (record.artifacts || []).map((a) => {
        const shouldRevalidateLocally = Boolean(a?.path && isLocalRun);
        if (shouldRevalidateLocally) {
          if (!safeWorkspace) {
            return { path: a.path, verified: false, revalidationFailed: true, verificationError: 'workspace_missing' };
          }
          try {
            const fresh = sha256ArtifactNoFollow(a.path, safeWorkspace, secOpts());
            if (
              a.sha256 &&
              (fresh.sha256 !== a.sha256 || (Number.isInteger(a.bytes) && fresh.bytes !== a.bytes))
            ) {
              return {
                path: fresh.path,
                bytes: a.bytes ?? null,
                sha256: a.sha256,
                currentBytes: fresh.bytes,
                currentSha256: fresh.sha256,
                locallyHashed: true,
                verified: false,
                tampered: true,
                revalidationFailed: true,
                verificationError: 'artifact_digest_mismatch',
              };
            }
            return { ...fresh, verified: true };
          } catch (revalErr) {
            return {
              path: a.path,
              verified: false,
              revalidationFailed: true,
              verificationError: revalErr?.code === 'ENOENT' ? 'artifact_missing' : sanitizeString(revalErr?.message || 'revalidation_failed'),
            };
          }
        }
        return a && typeof a === 'object' ? { ...a, locallyHashed: false, verified: false } : a;
      });

      return sanitizeData({
        ok: true,
        ...record,
        processLeaderAlive: liveness.leader,
        processAlive: liveness.tree,
        recordedProcessAlive: record.processAlive ?? null,
        artifacts: refreshedArtifacts,
      });
    } catch (err) {
      return errorPayload(err);
    }
  }

  async function orca_ask_followup({
    bridgeRunId,
    prompt,
    readOnly = null,
    timeoutSec = 240,
  } = {}) {
    try {
      if (!bridgeRunId) throw new Error('bridgeRunId is required.');
      if (!prompt) throw new Error('prompt is required.');
      const record = ledger.get(bridgeRunId);
      if (!record) {
        return { ok: false, errorCode: 'RUN_NOT_FOUND', error: `Run "${bridgeRunId}" not found.` };
      }
      if ((record.node && record.node !== 'local') || record.terminalHandle ||
          ['orca-env', 'custom-peer'].includes(record.peerSource)) {
        return { ok: false, errorCode: 'REMOTE_FOLLOWUP_UNSUPPORTED', error: 'Remote sessions require a peer-bound resume route.' };
      }
      if (!record.dispatchId) {
        return {
          ok: false,
          errorCode: 'NO_DISPATCH_ID',
          error: `Run "${bridgeRunId}" has no resumable agent session ID.`,
        };
      }

      const canonicalWorkspace = assertSafePath(record.workspace, secOpts());
      const effectiveReadOnly = readOnly === null ? Boolean(record.readOnly) : Boolean(readOnly);

      const followupRunId = newBridgeRunId('followup');
      const createdAt = new Date().toISOString();
      const events = createEventRecorder();
      events.push('queued', { phase: 'followup', agent: record.agent });
      ledger.save({
        bridgeRunId: followupRunId,
        parentRunId: bridgeRunId,
        type: 'followup',
        agent: record.agent,
        workspace: canonicalWorkspace,
        readOnly: effectiveReadOnly,
        dispatchId: record.dispatchId,
        status: 'queued',
        createdAt,
        events: events.list(),
      });
      ledger.update(bridgeRunId, (cur) => ({
        followupRunIds: [...(cur?.followupRunIds || []), followupRunId],
      }), { allowOverwriteTerminal: true });

      let execRes;
      try {
        const followup = {
          ledger,
          agent: record.agent,
          prompt,
          workspace: canonicalWorkspace,
          readOnly: effectiveReadOnly,
          resumeId: record.dispatchId,
          timeoutSec,
        };
        execRes = ['claude', 'cursor'].includes(record.agent)
          ? await dispatchUnifiedStream({ ...followup, existingRunId: followupRunId, allowlistRoots })
          : await spawnAgentRun({ ...followup, bridgeRunId: followupRunId });
      } catch (error) {
        ledger.update(followupRunId, { status: 'failed', error: sanitizeString(error.message) });
        throw error;
      }

      const safeMessage = sanitizeString(execRes.message || '');
      events.push(execRes.status === 'completed' ? 'completed' : 'failed', {
        phase: 'followup', elapsedMs: execRes.elapsedMs,
      });
      const updated = ledger.update(followupRunId, (cur) => {
        if (!cur || (cur.launchId && cur.launchId !== execRes.launchId)) return null;
        return {
          status: execRes.status,
          dispatchId: execRes.dispatchId || record.dispatchId,
          elapsedMs: execRes.elapsedMs,
          processAlive: execRes.cleanup?.stopped ? false : null,
          processCleanup: execRes.cleanup || null,
          message: safeMessage,
          events: events.list(),
        };
      });
      ledger.update(bridgeRunId, (cur) => {
        if (!cur || hasStopIntent(cur)) return null;
        return {
          followups: [...(cur.followups || []), {
            bridgeRunId: followupRunId,
            at: createdAt,
            promptLength: String(prompt).length,
            status: updated.status,
            dispatchId: updated.dispatchId,
            elapsedMs: execRes.elapsedMs,
            message: safeMessage,
          }],
        };
      }, { allowOverwriteTerminal: true });

      return sanitizeData({
        ok: updated.status === 'completed',
        bridgeRunId: followupRunId,
        parentRunId: bridgeRunId,
        agent: record.agent,
        dispatchId: updated.dispatchId,
        status: updated.status,
        elapsedMs: execRes.elapsedMs,
        message: safeMessage,
      });
    } catch (err) {
      return errorPayload(err);
    }
  }

  async function orca_stop_run({ bridgeRunId, maxWaitMs = 4500 } = {}) {
    try {
      return await stopPeerTask({
        ledger,
        stateDir,
        bridgeRunId,
        maxWaitMs,
        localStoppedStatus: 'stopped',
        peersFile,
        pluginDir: pluginOptions.pluginDir || null,
        pluginStateDir: pluginOptions.pluginStateDir || null,
        orcaBin,
      });
    } catch (err) {
      return errorPayload(err);
    }
  }

  async function orca_maker_checker_pipeline({
    workspace = DEFAULT_SANDBOX_ROOT,
    artifactPath = null,
    artifact = 'index.html',
    makerPrompt,
    checkerPrompt = null,
    makerAgent = 'codex',
    checkerAgent = 'antigravity',
    makerModel = null,
    checkerModel = null,
    timeoutSec = 360,
  } = {}) {
    try {
      if (!makerPrompt) throw new Error('makerPrompt is required.');
      const requestedArtifact = artifactPath || artifact || 'index.html';

      const canonicalWorkspace = assertSafePath(workspace, secOpts());
      fs.mkdirSync(canonicalWorkspace, { recursive: true });
      const canonicalArtifact = assertSafeArtifact(canonicalWorkspace, requestedArtifact, secOpts());
      const relArtifact = path.relative(canonicalWorkspace, canonicalArtifact);
      const artifactRevision = () => {
        const stat = fs.lstatSync(canonicalArtifact, { bigint: true, throwIfNoEntry: false });
        return stat?.isFile() ? `${stat.dev}:${stat.ino}:${stat.size}:${stat.ctimeNs}:${stat.mtimeNs}` : null;
      };
      const originalArtifact = artifactRevision();

      const bridgeRunId = newBridgeRunId('mc');
      const recorder = createEventRecorder();
      recorder.push('queued', {
        type: 'maker-checker',
        makerAgent,
        checkerAgent,
        artifact: relArtifact,
      });
      recorder.push('progress', { phase: 'maker_preparing', agent: makerAgent });

      let record = ledger.save({
        bridgeRunId,
        type: 'maker-checker',
        workspace: canonicalWorkspace,
        artifactPath: canonicalArtifact,
        status: 'queued_maker',
        createdAt: new Date().toISOString(),
        maker: null,
        checker: null,
        verdict: 'PENDING',
        events: recorder.list(),
        artifacts: [],
      });

      let makerRes;
      try {
        makerRes = await spawnAgentRun({
          bridgeRunId,
          agent: makerAgent,
          prompt: makerPrompt,
          workspace: canonicalWorkspace,
          readOnly: false,
          model: makerModel,
          timeoutSec,
          detachedWait: true,
          ledger,
          runningStatus: 'running_maker',
        });
      } catch {
        makerRes = { status: 'failed', elapsedMs: 0 };
      }

      const afterMaker = ledger.getLocked(bridgeRunId);
      if (!afterMaker || hasStopIntent(afterMaker) || TERMINAL_RUN_STATUSES.has(afterMaker.status)) {
        return sanitizeData({ ok: false, ...afterMaker });
      }
      let makerCleanup = makerRes.cleanup || null;
      if (afterMaker.launchId || makerRes.status === 'completed') {
        const cleanup = afterMaker.launchId
          ? await terminateLaunchTree(afterMaker.pid, afterMaker.pgid, 4000, {
            bridgeRunId: afterMaker.launchId, jobStateFile: afterMaker.jobStateFile,
          })
          : { stopped: false, signal: 'LAUNCH_IDENTITY_MISSING' };
        if (!cleanup.stopped) {
          const pending = ledger.update(bridgeRunId, {
            status: makerRes.status === 'timeout' ? 'timeout' : 'maker_failed', verdict: 'FAIL', processAlive: true,
            errorCode: 'MAKER_PROCESS_TREE_UNVERIFIED', processCleanup: cleanup,
          });
          return sanitizeData({ ok: false, ...pending });
        }
        makerCleanup = cleanup;
        ledger.update(bridgeRunId, (cur) => (
          cur?.launchId === afterMaker.launchId ? { processCleanup: cleanup, processAlive: false } : null
        ));
      }
      if (makerRes.status !== 'completed') {
        recorder.push('failed', { phase: 'maker', status: makerRes.status, elapsedMs: makerRes.elapsedMs });
        record = ledger.update(
          bridgeRunId,
          (cur) => cur?.launchId !== afterMaker.launchId ? null : ({
            ...(cur || record),
            status: makerRes.status === 'timeout' ? 'timeout' : 'maker_failed',
            processCleanup: makerCleanup,
            processAlive: makerCleanup ? !makerCleanup.stopped : null,
            maker: {
              agent: makerAgent,
              dispatchId: makerRes.dispatchId,
              status: makerRes.status,
              processCleanup: makerCleanup,
              elapsedMs: makerRes.elapsedMs,
              message: sanitizeString(makerRes.message || ''),
              hasStderr: Boolean(makerRes.hasStderr),
            },
            verdict: 'FAIL',
            events: recorder.list(),
          }),
          { allowOverwriteTerminal: false }
        );
        return sanitizeData({ ok: false, ...record, ...scheduleMissionBoardRefresh() });
      }

      const failMakerInspection = () => {
        recorder.push('failed', { phase: 'maker', reason: 'artifact_verification_failed' });
        record = ledger.update(bridgeRunId, {
          status: 'failed', verdict: 'FAIL', errorCode: 'MAKER_ARTIFACT_VERIFICATION_FAILED',
          processCleanup: makerCleanup, processAlive: !makerCleanup.stopped, events: recorder.list(),
        });
        return sanitizeData({ ok: false, ...record, ...scheduleMissionBoardRefresh() });
      };
      let makerArtifact;
      try { makerArtifact = artifactRevision(); } catch { return failMakerInspection(); }
      if (!makerArtifact || makerArtifact === originalArtifact) {
        recorder.push('failed', { phase: 'maker', reason: 'artifact_missing' });
        record = ledger.update(
          bridgeRunId,
          (cur) => ({
            ...(cur || record),
            status: 'failed',
            errorCode: 'ARTIFACT_MISSING',
            maker: {
              agent: makerAgent,
              dispatchId: makerRes.dispatchId,
              status: makerRes.status,
              elapsedMs: makerRes.elapsedMs,
              message: sanitizeString(makerRes.message || ''),
            },
            verdict: 'FAIL',
            events: recorder.list(),
          }),
          { allowOverwriteTerminal: false }
        );
        return sanitizeData({
          ok: false,
          errorCode: 'ARTIFACT_MISSING',
          error: `Maker completed without creating or updating the expected artifact "${relArtifact}".`,
          ...record,
          ...scheduleMissionBoardRefresh(),
        });
      }

      let beforeInfo;
      try { beforeInfo = sha256ArtifactNoFollow(canonicalArtifact, canonicalWorkspace, secOpts()); }
      catch { return failMakerInspection(); }
      const beforeDirSnapshot = await snapshotDirectoryHashes(canonicalWorkspace);
      recorder.push('progress', {
        phase: 'maker_completed',
        agent: makerAgent,
        artifactBytes: beforeInfo.bytes,
        beforeSha256: beforeInfo.sha256.slice(0, 12),
      });

      record = ledger.update(
        bridgeRunId,
        (cur) => ({
          ...(cur || record),
          status: 'queued_checker',
          maker: {
            agent: makerAgent,
            dispatchId: makerRes.dispatchId,
            status: makerRes.status,
            elapsedMs: makerRes.elapsedMs,
            usage: makerRes.usage || null,
            message: sanitizeString(makerRes.message || ''),
          },
          events: recorder.list(),
          artifacts: [beforeInfo],
        }),
        { allowOverwriteTerminal: false }
      );
      if (hasStopIntent(record) || TERMINAL_RUN_STATUSES.has(String(record.status || ''))) {
        return sanitizeData({ ok: false, ...record });
      }

      // Step 2: Independent Read-Only Checker (Antigravity --mode plan --sandbox)
      const effectiveCheckerPrompt = [
          checkerPrompt || '',
          `You are an INDEPENDENT READ-ONLY CHECKER reviewing "${relArtifact}" inside "${canonicalWorkspace}".`,
          `Expected file SHA-256 computed by bridge before review: ${beforeInfo.sha256} (${beforeInfo.bytes} bytes).`,
          'STRICT RULES: Do NOT create, edit, or modify ANY file, and do NOT invoke shell/command tools (headless read-only mode denies shell execution; inspect the file via read-only file reading only while the bridge independently verifies pre/post SHA-256).',
          'Verify:',
          '1. HTML/CSS/JS syntax validity (zero syntax errors, balanced tags, clean inline scripts).',
          '2. Responsive layout safety at both 1280px desktop and 390px mobile viewports (no horizontal overflow risk).',
          '3. All required content sections and dark/light theme support are present and functional.',
          '4. Confirm file integrity matches the SHA-256 above.',
          'Respond with a single JSON object containing verdict, sha256Verified, sha256, checks, issues, and summary. For checks, use objects with name and passed (boolean), one each for syntax, layout, and content.',
        ].join('\n');

      let checkerRes;
      try {
        checkerRes = await spawnAgentRun({
          bridgeRunId,
          agent: checkerAgent,
          prompt: effectiveCheckerPrompt,
          workspace: canonicalWorkspace,
          readOnly: true,
          model: checkerModel,
          timeoutSec,
          detachedWait: true,
          ledger,
          runningStatus: 'running_checker',
        });
      } catch {
        checkerRes = { status: 'failed', elapsedMs: 0 };
      }

      const afterChecker = ledger.getLocked(bridgeRunId);
      if (!afterChecker || hasStopIntent(afterChecker) || TERMINAL_RUN_STATUSES.has(afterChecker.status)) {
        return sanitizeData({ ok: false, ...afterChecker });
      }
      const checkerCleanup = afterChecker.launchId
        ? await terminateLaunchTree(afterChecker.pid, afterChecker.pgid, 4000, {
          bridgeRunId: afterChecker.launchId, jobStateFile: afterChecker.jobStateFile,
        })
        : { stopped: false, signal: 'LAUNCH_IDENTITY_MISSING' };
      if (checkerRes.status === 'timeout' || !checkerCleanup.stopped) {
        const timedOut = ledger.update(bridgeRunId, {
          status: checkerRes.status === 'timeout' ? 'timeout' : 'failed',
          verdict: 'FAIL',
          processCleanup: checkerCleanup,
          processAlive: !checkerCleanup.stopped,
          checker: {
            agent: checkerAgent,
            dispatchId: checkerRes.dispatchId,
            status: checkerRes.status === 'timeout' ? 'timeout' : 'failed',
            elapsedMs: checkerRes.elapsedMs,
            processCleanup: checkerCleanup,
          },
        });
        return sanitizeData({ ok: false, ...timedOut });
      }
      let afterInfo = null;
      try { afterInfo = sha256ArtifactNoFollow(canonicalArtifact, canonicalWorkspace, secOpts()); }
      catch { recorder.push('failed', { phase: 'checker_integrity', reason: 'artifact_missing_or_unreadable' }); }
      const afterDirSnapshot = await snapshotDirectoryHashes(canonicalWorkspace, 5000, beforeDirSnapshot);
      const dirComparison = compareDirectorySnapshots(beforeDirSnapshot, afterDirSnapshot);
      const artifactUnchanged =
        Boolean(afterInfo && beforeInfo.sha256 === afterInfo.sha256 && beforeInfo.bytes === afterInfo.bytes);
      const unchanged = Boolean(
        artifactUnchanged && dirComparison.verified && dirComparison.unchanged && !dirComparison.tamperDetected
      );

      const tamperDetected = dirComparison.tamperDetected || Boolean(afterInfo && !artifactUnchanged);
      let parsedVerdict = 'FAIL';
      let checkerReceipt = null;
      if (checkerRes.status === 'completed' && unchanged) {
        const text = (checkerRes.message || '').trim().replace(/^```(?:json)?\s*([\s\S]*?)\s*```$/i, '$1');
        let receipt;
        try { receipt = JSON.parse(text); } catch {}
        if (['PASS', 'FAIL'].includes(receipt?.verdict) && typeof receipt.sha256Verified === 'boolean' &&
            receipt.sha256 === beforeInfo.sha256 && Array.isArray(receipt.checks) &&
            Array.isArray(receipt.issues) && typeof receipt.summary === 'string') {
          checkerReceipt = sanitizeData(receipt);
          const required = ['syntax', 'layout', 'content'];
          if (receipt.verdict === 'PASS' && receipt.sha256Verified && receipt.checks.length === required.length &&
              required.every((name) => receipt.checks.some((check) => check?.name === name && check.passed === true))) {
            parsedVerdict = 'PASS';
          }
        }
      }
      if (!unchanged) {
        parsedVerdict = 'FAIL';
      }

      recorder.push(parsedVerdict === 'PASS' && unchanged ? 'completed' : 'failed', {
        phase: 'checker_completed',
        agent: checkerAgent,
        verdict: parsedVerdict,
        tamperDetected,
        elapsedMs: checkerRes.elapsedMs,
      });

      record = ledger.update(
        bridgeRunId,
        (cur) => ({
          ...(cur || record),
          status: parsedVerdict === 'PASS' ? 'completed' : 'failed',
          processCleanup: checkerCleanup,
          processAlive: !checkerCleanup.stopped,
          maker: cur?.maker || record.maker,
          checker: {
            receipt: checkerReceipt,
            agent: checkerAgent,
            readOnlyEnforced: true,
            dispatchId: checkerRes.dispatchId,
            status: checkerRes.status,
            processCleanup: checkerCleanup,
            elapsedMs: checkerRes.elapsedMs,
            usage: checkerRes.usage || null,
            message: sanitizeString(checkerRes.message || ''),
          },
          integrity: {
            unchanged,
            artifactUnchanged,
            directoryUnchanged: dirComparison.unchanged,
            directoryCheck: dirComparison,
            beforeSha256: beforeInfo.sha256,
            afterSha256: afterInfo?.sha256 ?? null,
            beforeBytes: beforeInfo.bytes,
            afterBytes: afterInfo?.bytes ?? null,
            tamperDetected,
          },
          verdict: parsedVerdict,
          events: recorder.list(),
          artifacts: afterInfo ? [afterInfo] : [],
        }),
        { allowOverwriteTerminal: false }
      );

      return sanitizeData({
        ok: record.verdict === 'PASS' && unchanged,
        bridgeRunId: record.bridgeRunId,
        maker: record.maker,
        checker: record.checker,
        integrity: record.integrity,
        verdict: record.verdict,
        events: record.events,
        artifacts: record.artifacts,
        ...scheduleMissionBoardRefresh(),
      });
    } catch (err) {
      return errorPayload(err);
    }
  }

  // ---- Phase 2: Multi-Node Mesh, Cross-Node History, Dispatch/Stop, Mission Board ----

  async function orca_mesh_topology({
    includeOrcaEnvs: includeEnvs,
    probeTimeoutMs: timeoutOverride,
    probeRemoteNamiWork,
  } = {}) {
    try {
      // Never accept executable/file path overrides from callers; bind strictly from startup options.
      return await probeMeshTopology(
        meshOpts({
          ...(includeEnvs !== undefined ? { includeOrcaEnvs: Boolean(includeEnvs) } : {}),
          ...(typeof timeoutOverride === 'number' && Number.isFinite(timeoutOverride)
            ? { probeTimeoutMs: Math.min(Math.max(timeoutOverride, 500), 15000) }
            : {}),
          ...(probeRemoteNamiWork !== undefined
            ? { probeRemoteNamiWork: Boolean(probeRemoteNamiWork) }
            : {}),
        })
      );
    } catch (err) {
      return errorPayload(err);
    }
  }

  async function orca_peer_list() {
    try {
      return listPeers(meshOpts());
    } catch (err) {
      return errorPayload(err);
    }
  }

  async function orca_peer_add(peerInput = {}) {
    try {
      return addPeer(peerInput, meshOpts());
    } catch (err) {
      return errorPayload(err);
    }
  }

  async function orca_peer_remove({ name } = {}) {
    try {
      return removePeer(name, meshOpts());
    } catch (err) {
      return errorPayload(err);
    }
  }

  async function orca_peer_probe({ node, name } = {}) {
    try {
      return await probeSinglePeer(node || name || 'all', meshOpts());
    } catch (err) {
      return errorPayload(err);
    }
  }

  async function nami_peer_history({ node = 'local', limit = 20, query = '' } = {}) {
    try {
      return await queryPeerHistory({
        ...meshOpts(),
        ledger,
        stateDir,
        node,
        limit,
        query,
      });
    } catch (err) {
      return errorPayload(err);
    }
  }

  async function nami_peer_dispatch({
    node = 'local',
    target,
    prompt,
    cwd = DEFAULT_SANDBOX_ROOT,
    readOnly = false,
    model = null,
    artifactPaths = [],
    timeoutSec = 240,
    background = false,
    testCommandOverride = null,
  } = {}) {
    try {
      // Executable paths (orcaBin / namiworkBin) are resolved strictly from trusted startup options.
      return await dispatchPeerTask({
        ledger,
        stateDir,
        node,
        target,
        prompt,
        cwd,
        readOnly: Boolean(readOnly),
        model,
        artifactPaths,
        timeoutSec,
        background: Boolean(background),
        allowlistRoots,
        allowTestAgents: Boolean(options.allowTestAgents),
        peersFile,
        pluginDir: pluginOptions.pluginDir || null,
        pluginStateDir: pluginOptions.pluginStateDir || null,
        orcaBin,
        namiworkBin,
        testCommandOverride: options.allowTestAgents ? testCommandOverride : null,
        boardOptions: autoRefreshBoard ? { ...meshOpts(), outPath: missionBoardPath } : null,
      });
    } catch (err) {
      return errorPayload(err);
    }
  }

  async function nami_peer_stop({ bridgeRunId, run, maxWaitMs = 4500 } = {}) {
    try {
      return await stopPeerTask({
        ledger,
        stateDir,
        bridgeRunId: bridgeRunId || run,
        maxWaitMs,
        peersFile,
        pluginDir: pluginOptions.pluginDir || null,
        pluginStateDir: pluginOptions.pluginStateDir || null,
        orcaBin,
      });
    } catch (err) {
      return errorPayload(err);
    }
  }

  async function orca_render_mission_board({
    out,
    outPath,
    historyLimit = 50,
    includeOrcaEnvs: includeEnvs,
    probeRemoteNamiWork,
  } = {}) {
    try {
      const requestedOut = allowCustomBoardOut ? outPath || out || missionBoardPath : missionBoardPath;
      return await renderMissionBoard({
        ...meshOpts({
          ...(includeEnvs !== undefined ? { includeOrcaEnvs: Boolean(includeEnvs) } : {}),
          ...(probeRemoteNamiWork !== undefined ? { probeRemoteNamiWork: Boolean(probeRemoteNamiWork) } : {}),
        }),
        ledger,
        stateDir,
        outPath: requestedOut,
        historyLimit,
      });
    } catch (err) {
      return errorPayload(err);
    }
  }

  return {
    ledger,
    orca_fleet_status,
    orca_agent_matrix,
    orca_plugin_enable,
    orca_plugin_disable,
    orca_plugin_status,
    orca_plugin_doctor,
    orca_dispatch_agent,
    orca_query_run,
    orca_ask_followup,
    orca_stop_run,
    orca_maker_checker_pipeline,
    orca_mesh_topology,
    orca_peer_list,
    orca_peer_add,
    orca_peer_remove,
    orca_peer_probe,
    nami_peer_history,
    nami_peer_dispatch,
    nami_peer_stop,
    orca_render_mission_board,
  };
}
