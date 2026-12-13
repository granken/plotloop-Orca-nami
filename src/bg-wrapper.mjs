#!/usr/bin/env node
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import { RunLedger } from './ledger.mjs';
import { sanitizeString } from './security.mjs';

const specFile = process.argv[2];
if (!specFile) {
  process.exit(2);
}

let spec = null;
try {
  spec = JSON.parse(fs.readFileSync(specFile, 'utf8'));
} catch (err) {
  try {
    process.stdout.write(`${JSON.stringify({ ok: false, error: sanitizeString(err?.message || 'spec_read_failed') })}\n`);
  } catch {
    // ignore
  }
  process.exit(2);
} finally {
  try {
    fs.unlinkSync(specFile);
  } catch {
    // ignore cleanup error
  }
}

const { bridgeRunId, stateDir, cwd, command, args = [], startedAt, executionDeadline } = spec || {};
if (!bridgeRunId || !stateDir || !command || !Number.isSafeInteger(startedAt) ||
    !Number.isSafeInteger(executionDeadline) || executionDeadline <= startedAt) {
  process.stdout.write(`${JSON.stringify({ ok: false, error: 'invalid_bg_spec' })}\n`);
  process.exit(2);
}

const ledger = new RunLedger(stateDir);
const launchId = process.env.NAMI_ORCA_BRIDGE_RUN_ID;
let child;
let ackSent = false;
const sendAck = (payload) => {
  if (ackSent) return;
  ackSent = true;
  try {
    process.stdout.write(`${JSON.stringify(payload)}\n`);
    process.stdout.end();
  } catch {
    // ignore broken pipe after parent disconnects
  }
};

try {
  ledger.withLaunchAdmission(() => ledger.update(bridgeRunId, (current) => {
    if (!launchId || current?.launchId !== launchId || (process.platform !== 'win32' && current.pid !== process.pid)) return null;
    if (current.executionDeadline !== executionDeadline) return null;
    if (Date.now() >= executionDeadline) return { status: 'timeout', eventStatus: 'failed', completedAtMs: Date.now() };
    child = spawn(command, args, { cwd, env: process.env, stdio: 'ignore' });
    child.on('error', () => {});
    return null;
  }));
} catch (error) {
  if (error?.code !== 'PLUGIN_LAUNCH_DISABLED') throw error;
}
if (!child) {
  sendAck({ ok: false, error: 'cancelled_before_launch' });
  process.exitCode = 2;
} else {
  const settleExit = (code, signal, error = null) => {
    const completedAtMs = Date.now();
    ledger.update(bridgeRunId, (current) => {
      if (current?.launchId !== launchId || current.executionDeadline !== executionDeadline) return null;
      const status = completedAtMs >= executionDeadline ? 'timeout' : code === 0 ? 'completed' : 'failed';
      return {
        status,
        eventStatus: status === 'completed' ? 'completed' : 'failed',
        executionDeadline,
        completedAtMs,
        exitCode: code ?? null,
        signal: signal ?? null,
        ...(error ? { error } : {}),
        elapsedMs: completedAtMs - startedAt,
        processAlive: null,
      };
    });
  };
  const forwardSignal = (sig) => {
    try {
      child.kill(sig);
    } catch {
      // ignore
    }
  };
  process.on('SIGTERM', () => forwardSignal('SIGTERM'));
  process.on('SIGINT', () => forwardSignal('SIGINT'));

  child.once('spawn', () => {
    sendAck({ ok: true, childPid: child.pid });
  });

  child.once('error', (err) => {
    const safeMsg = sanitizeString(err?.message || 'spawn_failed');
    sendAck({ ok: false, error: safeMsg });
    settleExit(null, null, safeMsg);
    process.exitCode = 1;
  });

  child.once('close', (code, signal) => {
    settleExit(code, signal);
    process.exitCode = code ?? (signal ? 1 : 0);
  });
}
