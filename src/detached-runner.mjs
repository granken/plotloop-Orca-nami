import { setTimeout as delay } from 'node:timers/promises';
import { RunLedger, TERMINAL_RUN_STATUSES } from './ledger.mjs';
import { cancelUnifiedRun } from './agent-matrix.mjs';
import { observeLaunchTree } from './executors.mjs';
import { runRemotePeerDispatch } from './peer-dispatch.mjs';

process.once('message', async ({ stateDir, method, args, boardOptions }) => {
  let acknowledged = false;
  const acknowledge = (accepted, result) => {
    if (acknowledged) return;
    acknowledged = true;
    if (process.connected) process.send({ accepted, result }, () => {});
  };
  try {
    const ledger = new RunLedger(stateDir);
    if (method === 'remote' || method === 'remote-background') {
      const result = await runRemotePeerDispatch({
        ...args, ledger, background: false,
        onAttached: method === 'remote-background' ? (record) => acknowledge(true, record) : null,
        onOutcome: method === 'remote' ? (record) => acknowledge(true, record) : null,
      });
      acknowledge(true, result);
    } else if (method === 'board') {
      acknowledge(true);
    } else if (method === 'local-timeout') {
      const { bridgeRunId, launchId, deadline } = args;
      acknowledge(true);
      for (;;) {
        const record = ledger.get(bridgeRunId);
        if (!record || record.launchId !== launchId || record.processCleanup?.stopped) break;
        if (TERMINAL_RUN_STATUSES.has(record.status)) {
          const observed = await observeLaunchTree(record);
          if (observed.tree === false) {
            ledger.update(bridgeRunId, (current) => current?.launchId === launchId && !current.stopRequested
              ? { processCleanup: { stopped: true, signal: 'NONE', alreadyExited: true }, processAlive: false } : null,
              { allowOverwriteTerminal: true });
            break;
          }
        }
        const remaining = deadline - Date.now();
        if (remaining <= 0) {
          await cancelUnifiedRun(ledger, bridgeRunId, 4500, 'timeout');
          break;
        }
        await delay(Math.min(remaining, 500));
      }
    }
    if (boardOptions) {
      const { renderMissionBoard } = await import('./mission-board.mjs');
      await renderMissionBoard({ ...boardOptions, ledger, stateDir });
    }
  } catch {
    acknowledge(false);
    process.exitCode = 1;
  } finally {
    if (process.connected && !acknowledged) process.disconnect();
  }
});
