import { spawn } from 'node:child_process';
import fs from 'node:fs';

const jobSpec = JSON.parse(Buffer.from(process.env.NAMI_ORCA_JOB_SPEC, 'base64').toString('utf8'));
delete process.env.NAMI_ORCA_JOB_SPEC;
delete process.env.NAMI_ORCA_JOB_NODE;
const receiptFile = process.env.NAMI_ORCA_JOB_LEADER_FILE;
const launchId = process.env.NAMI_ORCA_JOB_LAUNCH_ID;
delete process.env.NAMI_ORCA_JOB_LEADER_FILE;
delete process.env.NAMI_ORCA_JOB_LAUNCH_ID;

const child = spawn(jobSpec.command, jobSpec.args, {
  shell: false,
  stdio: 'inherit',
  windowsHide: true,
});
child.once('error', () => { process.exitCode = 1; });
child.once('exit', (code) => {
  process.exitCode = code ?? 1;
  try {
    fs.writeFileSync(receiptFile, JSON.stringify({ launchId, code: process.exitCode }), { flag: 'wx', mode: 0o600 });
  } catch {
    // The supervisor still owns and verifies the Job if the leader receipt is unavailable.
  }
});
