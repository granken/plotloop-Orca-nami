import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import {
  getActiveChild,
  getProcessStartTime,
  isProcessAlive,
  isProcessGroupAlive,
  isRunnableWindowsAgent,
  bufferChildStartup,
  handOffDetachedRun,
  launchRecordedChild,
  spawnManagedProcess,
  resolveCrossPlatformSpawn,
  resolveOrcaCommand,
  terminateLaunchTree,
  terminateProcessTree,
  waitForBgWrapperAck,
  waitForChildSpawn,
  waitForManagedAdmission,
} from './executors.mjs';
import { TERMINAL_RUN_STATUSES, hasStopIntent, newBridgeRunId, sha256ArtifactNoFollow } from './ledger.mjs';
import { resolveOrcaBin } from './orca-installation.mjs';
import { SecurityError, assertSafeArtifact, assertSafePath, sanitizeData, sanitizeString } from './security.mjs';

const BG_WRAPPER_PATH = path.join(path.dirname(fileURLToPath(import.meta.url)), 'bg-wrapper.mjs');

const execFileAsync = promisify(execFile);

export const CORE_AGENT_IDS = ['codex', 'claude', 'antigravity', 'cursor'];
export const STREAM_EVENT_TYPES = ['queued', 'running', 'progress', 'completed', 'cancelled', 'failed'];

const HOME = os.homedir();

function buildExpandedPath() {
  const extras =
    process.platform === 'win32'
      ? [
          path.join(HOME, '.local', 'bin'),
          path.join(HOME, '.bun', 'bin'),
          path.join(HOME, '.claude', 'local', 'bin'),
          path.join(HOME, '.cursor', 'bin'),
          path.join(HOME, '.antigravity', 'antigravity', 'bin'),
        ]
      : [
          path.join(HOME, '.local', 'bin'),
          '/opt/homebrew/bin',
          '/usr/local/bin',
          '/Applications/Orca.app/Contents/Resources/bin',
          path.join(HOME, '.bun', 'bin'),
          path.join(HOME, '.namiwork', 'runtime', 'darwin-arm64', 'managed', 'claude', 'node_modules', '.bin'),
          path.join(HOME, '.claude', 'local', 'bin'),
          path.join(HOME, '.claude', 'local'),
          '/Applications/Cursor.app/Contents/Resources/app/bin',
          path.join(HOME, '.cursor', 'bin'),
          path.join(HOME, '.antigravity', 'antigravity', 'bin'),
        ];
  const existing = (process.env.PATH || '').split(path.delimiter).filter(Boolean);
  return [...new Set([...extras, ...existing])].join(path.delimiter);
}

function isExecutableFile(filePath) {
  try {
    if (!filePath || !fs.existsSync(filePath)) return false;
    const st = fs.statSync(filePath);
    if (!st.isFile()) return false;
    if (process.platform !== 'win32') {
      fs.accessSync(filePath, fs.constants.X_OK);
    }
    return true;
  } catch {
    return false;
  }
}

async function resolveFirstExecutable(candidates, pathNames = []) {
  for (const candidate of candidates) {
    if (isExecutableFile(candidate) && (process.platform !== 'win32' || isRunnableWindowsAgent(candidate))) {
      return candidate;
    }
  }
  const env = { ...process.env, PATH: buildExpandedPath() };
  const locator = process.platform === 'win32' ? 'where' : 'which';
  for (const name of pathNames) {
    try {
      const { stdout } = await execFileAsync(locator, [name], { timeout: 2500, env });
      const lines = stdout
        .trim()
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
      const ordered =
        process.platform === 'win32'
          ? [
              ...lines.filter((l) => /\.exe$/i.test(l)),
              ...lines.filter((l) => /\.(cmd|bat)$/i.test(l)),
            ]
          : lines;
      for (const resolved of ordered) {
        if (isExecutableFile(resolved) && (process.platform !== 'win32' || isRunnableWindowsAgent(resolved))) return resolved;
      }
    } catch {
      // continue
    }
  }
  return null;
}

async function execProbe(binPath, args = ['--version'], timeout = 4500, resolveCommand = resolveCrossPlatformSpawn) {
  if (!binPath) return { ok: false, stdout: '', stderr: '', code: null };
  try {
    const resolved = resolveCommand(binPath, args);
    const { stdout, stderr } = await execFileAsync(resolved.command, resolved.args, {
      timeout,
      env: { ...process.env, PATH: buildExpandedPath() },
    });
    return { ok: true, stdout: (stdout || '').trim(), stderr: (stderr || '').trim(), code: 0 };
  } catch (err) {
    return {
      ok: false,
      stdout: (err?.stdout || '').toString().trim(),
      stderr: (err?.stderr || '').toString().trim(),
      code: typeof err?.code === 'number' ? err.code : 1,
    };
  }
}

function firstCleanLine(text) {
  if (!text) return null;
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (line) return line.slice(0, 120);
  }
  return null;
}

async function probeOrcaInstalledList() {
  const orcaBin = resolveOrcaBin();

  if (!orcaBin) {
    return { orcaBin: null, orcaAvailable: false, orcaRuntimeId: null, byId: new Map() };
  }

  const res = await execProbe(orcaBin, ['agent', 'installed', '--json'], 6000, resolveOrcaCommand);
  if (res.ok && res.stdout) {
    try {
      const parsed = JSON.parse(res.stdout);
      if (parsed?.ok && Array.isArray(parsed?.result?.agents)) {
        const byId = new Map();
        for (const a of parsed.result.agents) {
          byId.set(a.id, a);
        }
        return {
          orcaBin,
          orcaAvailable: true,
          orcaRuntimeId: parsed?._meta?.runtimeId || null,
          byId,
        };
      }
    } catch {
      // fall through
    }
  }
  return { orcaBin, orcaAvailable: false, orcaRuntimeId: null, byId: new Map() };
}

async function probeCodex(orcaMeta) {
  const binaryPath = await resolveFirstExecutable(
    [
      path.join(HOME, '.local', 'bin', 'codex'),
      '/opt/homebrew/bin/codex',
      '/usr/local/bin/codex',
      '/Applications/Orca.app/Contents/Resources/bin/codex',
    ],
    ['codex']
  );

  const capabilities = [
    'code_generation',
    'workspace_write',
    'read_only_sandbox',
    'jsonl_streaming',
    'session_resume',
    'maker_role',
  ];

  if (!binaryPath) {
    return {
      id: 'codex',
      displayName: 'Codex',
      aliases: ['codex'],
      status: 'not_installed',
      installed: false,
      authenticated: false,
      executableReady: false,
      binaryPath: null,
      version: null,
      authSource: 'none',
      orcaManaged: Boolean(orcaMeta),
      isDefaultInOrca: Boolean(orcaMeta?.default),
      recommendedRole: 'maker-coder',
      nonInteractiveMode: 'codex exec --json -s workspace-write',
      capabilities,
    };
  }

  const ver = await execProbe(binaryPath, ['--version'], 4000);
  const version = firstCleanLine(ver.stdout || ver.stderr);
  const executableReady = Boolean(ver.ok && version);

  let authenticated = false;
  let authSource = 'unauthenticated';
  const loginRes = await execProbe(binaryPath, ['login', 'status'], 4500);
  const combinedLogin = `${loginRes.stdout}\n${loginRes.stderr}`;
  if (loginRes.ok && /logged\s*in/i.test(combinedLogin)) {
    authenticated = true;
    authSource = 'cli_login_status';
  } else if (
    fs.existsSync(path.join(HOME, '.codex', 'auth.json')) ||
    Boolean(process.env.OPENAI_API_KEY)
  ) {
    authenticated = true;
    authSource = process.env.OPENAI_API_KEY ? 'env_api_key' : 'local_auth_file';
  }

  const status = executableReady && authenticated ? 'ready' : 'installed_unauthenticated';

  return {
    id: 'codex',
    displayName: 'Codex',
    aliases: ['codex'],
    status,
    installed: true,
    authenticated,
    executableReady,
    binaryPath,
    version,
    authSource,
    orcaManaged: Boolean(orcaMeta),
    isDefaultInOrca: Boolean(orcaMeta?.default),
    recommendedRole: 'maker-coder',
    nonInteractiveMode: 'codex exec --json -s workspace-write',
    capabilities,
  };
}

async function probeClaude(orcaMeta) {
  const binaryPath = await resolveFirstExecutable(
    [
      path.join(HOME, '.local', 'bin', 'claude'),
      '/opt/homebrew/bin/claude',
      '/usr/local/bin/claude',
      path.join(HOME, '.claude', 'local', 'bin', 'claude'),
      path.join(HOME, '.claude', 'local', 'claude'),
      path.join(HOME, '.namiwork', 'runtime', 'darwin-arm64', 'managed', 'claude', 'node_modules', '.bin', 'claude'),
      path.join(HOME, '.bun', 'bin', 'claude'),
    ],
    ['claude']
  );

  const capabilities = [
    'code_generation',
    'workspace_write',
    'read_only_plan',
    'stream_json',
    'session_resume',
    'maker_or_checker',
  ];

  if (!binaryPath) {
    return {
      id: 'claude',
      displayName: 'Claude Code',
      aliases: ['claude', 'claude-code'],
      status: 'not_installed',
      installed: false,
      authenticated: false,
      executableReady: false,
      binaryPath: null,
      version: null,
      authSource: 'none',
      orcaManaged: Boolean(orcaMeta),
      isDefaultInOrca: Boolean(orcaMeta?.default),
      recommendedRole: 'maker-or-architect',
      nonInteractiveMode: 'claude -p --output-format stream-json --verbose',
      capabilities,
    };
  }

  const ver = await execProbe(binaryPath, ['--version'], 4500);
  const version = firstCleanLine(ver.stdout || ver.stderr);
  const executableReady = Boolean(ver.ok && version);

  let authenticated = false;
  let authSource = 'unauthenticated';
  const authRes = await execProbe(binaryPath, ['auth', 'status'], 5000);
  if (authRes.stdout) {
    try {
      const parsed = JSON.parse(authRes.stdout);
      if (parsed?.loggedIn === true) {
        authenticated = true;
        authSource = parsed.authMethod ? `cli_${parsed.authMethod}` : 'cli_auth_status';
      }
    } catch {
      if (/logged\s*in/i.test(authRes.stdout)) {
        authenticated = true;
        authSource = 'cli_auth_status';
      }
    }
  }
  if (!authenticated) {
    if (process.env.ANTHROPIC_API_KEY) {
      authenticated = true;
      authSource = 'env_api_key';
    } else if (fs.existsSync(path.join(HOME, '.claude', '.credentials.json'))) {
      authenticated = true;
      authSource = 'local_credentials_file';
    }
  }

  const status = executableReady && authenticated ? 'ready' : 'installed_unauthenticated';

  return {
    id: 'claude',
    displayName: 'Claude Code',
    aliases: ['claude', 'claude-code'],
    status,
    installed: true,
    authenticated,
    executableReady,
    binaryPath,
    version,
    authSource,
    orcaManaged: Boolean(orcaMeta),
    isDefaultInOrca: Boolean(orcaMeta?.default),
    recommendedRole: 'maker-or-architect',
    nonInteractiveMode: 'claude -p --output-format stream-json --verbose',
    capabilities,
  };
}

async function probeAntigravity(orcaMeta) {
  const binaryPath = await resolveFirstExecutable(
    [
      path.join(HOME, '.local', 'bin', 'agy'),
      '/opt/homebrew/bin/agy',
      '/usr/local/bin/agy',
      path.join(HOME, '.antigravity', 'antigravity', 'bin', 'agy'),
      path.join(HOME, '.local', 'bin', 'antigravity'),
    ],
    ['agy', 'antigravity']
  );

  const capabilities = [
    'independent_review',
    'read_only_plan',
    'sandbox_enforcement',
    'json_streaming',
    'conversation_resume',
    'checker_role',
  ];

  if (!binaryPath) {
    return {
      id: 'antigravity',
      displayName: 'Antigravity',
      aliases: ['agy', 'antigravity'],
      status: 'not_installed',
      installed: false,
      authenticated: false,
      executableReady: false,
      binaryPath: null,
      version: null,
      authSource: 'none',
      orcaManaged: Boolean(orcaMeta),
      isDefaultInOrca: Boolean(orcaMeta?.default),
      recommendedRole: 'checker-reviewer',
      nonInteractiveMode: 'agy -p --mode plan --sandbox --output-format json',
      capabilities,
    };
  }

  const ver = await execProbe(binaryPath, ['--version'], 4000);
  const version = firstCleanLine(ver.stdout || ver.stderr);
  const executableReady = Boolean(ver.ok && version);

  let authenticated = false;
  let authSource = 'unauthenticated';
  const hasGeminiDir =
    fs.existsSync(path.join(HOME, '.gemini', 'antigravity')) ||
    fs.existsSync(path.join(HOME, '.gemini', 'oauth_creds.json')) ||
    fs.existsSync(path.join(HOME, '.gemini'));
  if (hasGeminiDir || Boolean(orcaMeta)) {
    authenticated = true;
    authSource = hasGeminiDir ? 'local_gemini_profile' : 'orca_managed_profile';
  }

  const status = executableReady && authenticated ? 'ready' : 'installed_unauthenticated';

  return {
    id: 'antigravity',
    displayName: 'Antigravity',
    aliases: ['agy', 'antigravity'],
    status,
    installed: true,
    authenticated,
    executableReady,
    binaryPath,
    version,
    authSource,
    orcaManaged: Boolean(orcaMeta),
    isDefaultInOrca: Boolean(orcaMeta?.default),
    recommendedRole: 'checker-reviewer',
    nonInteractiveMode: 'agy -p --mode plan --sandbox --output-format json',
    capabilities,
  };
}

function cursorHelpSupportsValue(help, option, value) {
  let section = false;
  for (const line of help.split(/\r?\n/)) {
    const declaration = line.match(/^[ \t]*(?:-[A-Za-z],[ \t]*)?(--[A-Za-z][A-Za-z-]*)(?:[ =]<[A-Za-z0-9_-]+>)?(?:[ \t]{2,}.*)?[ \t]*$/);
    if (declaration) section = declaration[1] === option;
    else if (/^\s*-\S/.test(line) || !/^[ \t]+\S/.test(line)) section = false;
    const choices = line.match(/^[ \t]+(?:(?:possible|allowed|valid) )?(?:choices|values):[ \t]*([A-Za-z0-9_-]+(?:[ \t]*[,|][ \t]*[A-Za-z0-9_-]+)*)[ \t]*$/i)?.[1] ||
      line.match(/^[ \t]+(?:[^\[\]\n]|\[[^\[\]\n]*\])*\[(?:possible|allowed|valid) (?:choices|values):[ \t]*([A-Za-z0-9_-]+(?:[ \t]*[,|][ \t]*[A-Za-z0-9_-]+)*)\][ \t]*$/i)?.[1];
    if (section && choices?.split(/[^A-Za-z0-9_-]+/).includes(value)) return true;
  }
  return false;
}

async function probeCursor(orcaMeta) {
  // The desktop launcher does not provide the headless agent command.
  const binaryPath = await resolveFirstExecutable(
    [
      path.join(HOME, '.local', 'bin', 'cursor-agent'),
      path.join(HOME, '.local', 'bin', 'agent'),
      '/opt/homebrew/bin/cursor-agent',
      '/usr/local/bin/cursor-agent',
      path.join(HOME, '.cursor', 'bin', 'cursor-agent'),
    ],
    ['cursor-agent', 'agent']
  );

  const capabilities = [
    'code_generation',
    'read_only_plan',
    'stream_json',
    'session_resume',
    'ide_agent',
  ];

  if (!binaryPath) {
    return {
      id: 'cursor',
      displayName: 'Cursor',
      aliases: ['cursor-agent', 'agent', 'cursor'],
      status: 'not_installed',
      installed: false,
      authenticated: false,
      executableReady: false,
      binaryPath: null,
      version: null,
      authSource: 'none',
      orcaManaged: Boolean(orcaMeta),
      isDefaultInOrca: Boolean(orcaMeta?.default),
      recommendedRole: 'ide-agent',
      nonInteractiveMode: 'cursor-agent -p --output-format stream-json',
      capabilities,
    };
  }

  const [ver, help] = await Promise.all([
    execProbe(binaryPath, ['--version'], 4500),
    execProbe(binaryPath, ['--help'], 4500),
  ]);
  const versionRaw = firstCleanLine(ver.stdout || ver.stderr);
  const version = versionRaw && !/^Error:/i.test(versionRaw) ? versionRaw : null;
  const helpText = `${help.stdout}\n${help.stderr}`.replace(/\r\n?/g, '\n');
  const executableReady = Boolean(ver.ok && version && help.ok &&
    /^[ \t]*-p[ \t]*,[ \t]*--(?:print|single)(?:[ \t]*\[?<[^<>\r\n]+>\]?)?(?:[ \t]{2,}.*)?[ \t]*$/m.test(helpText) && cursorHelpSupportsValue(helpText, '--output-format', 'stream-json'));
  const readOnlyReady = executableReady && cursorHelpSupportsValue(helpText, '--mode', 'plan');

  let authenticated = false;
  let authSource = 'unauthenticated';
  const baseName = path.basename(binaryPath).toLowerCase().replace(/\.exe$/, '');
  if (baseName === 'cursor-agent' || baseName === 'agent') {
    const statusRes = await execProbe(binaryPath, ['status'], 5000);
    const out = `${statusRes.stdout}\n${statusRes.stderr}`;
    if (statusRes.ok && /logged\s*in/i.test(out)) {
      authenticated = true;
      authSource = 'cli_login_status';
    }
  }
  if (!authenticated) {
    if (process.env.CURSOR_API_KEY) {
      authenticated = true;
      authSource = 'env_api_key';
    } else if (
      fs.existsSync(path.join(HOME, '.cursor', 'auth.json')) ||
      fs.existsSync(path.join(HOME, '.config', 'cursor', 'auth.json'))
    ) {
      authSource = 'local_auth_file_unverified';
    }
  }

  const status = executableReady && authenticated ? 'ready' : 'installed_unauthenticated';

  return {
    id: 'cursor',
    displayName: 'Cursor',
    aliases: ['cursor-agent', 'agent', 'cursor'],
    status,
    installed: true,
    authenticated,
    executableReady,
    readOnlyReady,
    binaryPath,
    version,
    authSource,
    orcaManaged: Boolean(orcaMeta),
    isDefaultInOrca: Boolean(orcaMeta?.default),
    recommendedRole: 'ide-agent',
    nonInteractiveMode: 'cursor-agent -p --output-format stream-json',
    capabilities,
  };
}

/**
 * Probe all 4 core agents (codex, claude, antigravity, cursor) with 100% deterministic classification.
 */
export async function probeAgentMatrix() {
  const orcaInfo = await probeOrcaInstalledList();
  const [codex, claude, antigravity, cursor] = await Promise.all([
    probeCodex(orcaInfo.byId.get('codex') || null),
    probeClaude(orcaInfo.byId.get('claude') || null),
    probeAntigravity(orcaInfo.byId.get('antigravity') || null),
    probeCursor(orcaInfo.byId.get('cursor') || null),
  ]);

  const agents = [codex, claude, antigravity, cursor];
  const validStatuses = new Set(['ready', 'installed_unauthenticated', 'not_installed']);
  const identifiedCount = agents.filter((a) => validStatuses.has(a.status)).length;
  const readyCount = agents.filter((a) => a.status === 'ready').length;
  const installedUnauthenticatedCount = agents.filter(
    (a) => a.status === 'installed_unauthenticated'
  ).length;
  const notInstalledCount = agents.filter((a) => a.status === 'not_installed').length;

  return {
    ok: true,
    totalCoreAgents: CORE_AGENT_IDS.length,
    identifiedCount,
    identificationRate: Number((identifiedCount / CORE_AGENT_IDS.length).toFixed(4)),
    identificationRatePct: `${Math.round((identifiedCount / CORE_AGENT_IDS.length) * 100)}%`,
    readyCount,
    installedUnauthenticatedCount,
    notInstalledCount,
    orcaBin: orcaInfo.orcaBin,
    orcaAvailable: orcaInfo.orcaAvailable,
    orcaRuntimeId: orcaInfo.orcaRuntimeId,
    agents,
    checkedAt: new Date().toISOString(),
  };
}

export function normalizeAgentId(agent) {
  const raw = String(agent || '').trim().toLowerCase();
  if (raw === 'codex') return 'codex';
  if (raw === 'claude' || raw === 'claude-code') return 'claude';
  if (raw === 'antigravity' || raw === 'agy') return 'antigravity';
  if (raw === 'cursor' || raw === 'cursor-agent' || raw === 'agent') return 'cursor';
  return raw;
}

function buildStreamCommand(normalizedAgent, { prompt, workspace, readOnly, resumeId, model, timeoutSec, binPath }) {
  if (normalizedAgent === 'codex') {
    const cmd = binPath || 'codex';
    const sandbox = readOnly ? 'read-only' : 'workspace-write';
    if (resumeId && readOnly) {
      throw new SecurityError(
        'Codex resume does not support enforcing read-only sandbox; start a fresh read-only run instead.',
        'READ_ONLY_RESUME_UNSUPPORTED'
      );
    }
    const args = resumeId
      ? ['exec', 'resume', resumeId, '--json', '--', prompt]
      : ['exec', '-C', workspace, '--skip-git-repo-check', '-s', sandbox, '--json', ...(model ? ['-m', model] : []), '--', prompt];
    return { cmd, args };
  }
  if (normalizedAgent === 'claude') {
    const cmd = binPath || 'claude';
    const args = ['-p', prompt, '--output-format', 'stream-json', '--verbose'];
    if (readOnly) args.push('--permission-mode', 'plan');
    if (resumeId) args.push('--resume', resumeId);
    if (model) args.push('--model', model);
    return { cmd, args };
  }
  if (normalizedAgent === 'antigravity') {
    const cmd = binPath || 'agy';
    const mode = readOnly ? 'plan' : 'accept-edits';
    const args = ['-p', prompt, '--mode', mode, '--sandbox', '--output-format', 'json', '--print-timeout', `${timeoutSec}s`];
    if (resumeId) args.push('--conversation', resumeId);
    if (model) args.push('--model', model);
    return { cmd, args };
  }
  if (normalizedAgent === 'cursor') {
    const cmd = binPath || 'cursor-agent';
    const args = ['-p', prompt, '--output-format', 'stream-json'];
    if (readOnly) args.push('--mode', 'plan');
    if (resumeId) args.push('--resume', resumeId);
    if (model) args.push('--model', model);
    return { cmd, args };
  }
  if (normalizedAgent === 'sleep-test') {
    return { cmd: process.execPath, args: ['-e', 'console.log(JSON.stringify({type:"progress",step:"sleeping"})); setInterval(() => {}, 1000);'] };
  }
  if (normalizedAgent === 'mock-stream-test') {
    return {
      cmd: process.execPath,
      args: [
        '-e',
        [
          'const prompt = process.argv[1] || "";',
          'console.log(JSON.stringify({type:"progress",step:"analyzing",percent:35}));',
          'setTimeout(() => {',
          '  console.log(JSON.stringify({type:"progress",step:"synthesizing",percent:80}));',
          '  setTimeout(() => {',
          '    console.log(JSON.stringify({type:"result",session_id:"mock_sess_001",message:"OK: " + prompt.slice(0, 60)}));',
          '  }, 60);',
          '}, 60);',
        ].join(' '),
        prompt || 'smoke',
      ],
    };
  }
  throw new Error(`Unsupported agent "${normalizedAgent}". Supported: codex, claude, antigravity, cursor.`);
}

function parseStreamLine(normalizedAgent, line) {
  const trimmed = line.trim();
  if (!trimmed.startsWith('{')) return null;
  try {
    const ev = JSON.parse(trimmed);
    const out = { rawType: ev.type || 'event', dispatchId: null, message: null, progressSummary: null, usage: null };
    if (normalizedAgent === 'codex') {
      if (ev.type === 'thread.started' && ev.thread_id) out.dispatchId = ev.thread_id;
      if (ev.type === 'item.completed' && ev.item?.type === 'agent_message' && typeof ev.item.text === 'string') {
        out.message = ev.item.text;
      }
      if (ev.type === 'turn.completed' && ev.usage) out.usage = ev.usage;
      out.progressSummary = ev.type || 'codex_event';
      return out;
    }
    if (normalizedAgent === 'claude' || normalizedAgent === 'cursor') {
      if (ev.session_id) out.dispatchId = ev.session_id;
      if (ev.chat_id) out.dispatchId = ev.chat_id;
      if (typeof ev.result === 'string') out.message = ev.result;
      if (typeof ev.message === 'string') out.message = ev.message;
      if (ev.usage) out.usage = ev.usage;
      out.progressSummary = ev.subtype ? `${ev.type}:${ev.subtype}` : ev.type || 'stream_event';
      return out;
    }
    if (normalizedAgent === 'antigravity') {
      if (ev.conversation_id) out.dispatchId = ev.conversation_id;
      if (typeof ev.response === 'string') out.message = ev.response;
      if (ev.usage) out.usage = ev.usage;
      out.progressSummary = ev.status || ev.type || 'agy_event';
      return out;
    }
    if (ev.session_id) out.dispatchId = ev.session_id;
    if (typeof ev.message === 'string') out.message = ev.message;
    out.progressSummary = ev.step || ev.type || 'progress';
    return out;
  } catch {
    return null;
  }
}

export function createEventRecorder(initialEvents = []) {
  const events = Array.isArray(initialEvents) ? [...initialEvents] : [];
  return {
    push(type, detail = {}) {
      if (!STREAM_EVENT_TYPES.includes(type)) {
        throw new Error(`Invalid stream event type: ${type}`);
      }
      const entry = {
        seq: events.length + 1,
        type,
        at: new Date().toISOString(),
        ...detail,
      };
      events.push(entry);
      return entry;
    },
    list() {
      return [...events];
    },
  };
}

/**
 * Unified streaming dispatcher across all 4 core agents with realpath allowlist,
 * ledger `events[]` recording (`queued -> running -> progress -> completed | cancelled | failed`),
 * pre/post SHA-256 tamper verification, and <= 5000ms emergency cancellation.
 */
export async function dispatchUnifiedStream({
  ledger,
  existingRunId = null,
  agent,
  workspace,
  prompt,
  readOnly = false,
  artifactPaths = [],
  resumeId = null,
  model = null,
  timeoutSec = 300,
  background = false,
  allowlistRoots = null,
  allowTestAgents = false,
  onEvent = null,
} = {}) {
  if (!ledger) throw new Error('ledger is required');
  const normalizedAgent = normalizeAgentId(agent);
  if (!normalizedAgent) throw new Error('agent is required (codex | claude | antigravity | cursor).');
  if (!prompt && normalizedAgent !== 'sleep-test' && normalizedAgent !== 'mock-stream-test') {
    throw new Error('prompt is required.');
  }
  if ((normalizedAgent === 'sleep-test' || normalizedAgent === 'mock-stream-test') && !allowTestAgents) {
    throw new SecurityError('Test agents are only enabled in automated test runs.', 'TEST_AGENT_DISABLED');
  }

  const secOpts = allowlistRoots ? { allowlistRoots } : {};
  const canonicalWorkspace = assertSafePath(workspace, secOpts);
  fs.mkdirSync(canonicalWorkspace, { recursive: true });

  // Validate each requested artifact while preserving the un-canonicalized workspace path
  // so an in-workspace symlink cannot be silently reduced to its referent before post-run O_NOFOLLOW inspection.
  const validatedArtifacts = (artifactPaths || []).map((p) => {
    assertSafeArtifact(canonicalWorkspace, p, secOpts);
    return path.isAbsolute(p) ? path.resolve(p) : path.resolve(canonicalWorkspace, p);
  });

  // Capture pre-run SHA-256 snapshots for existing artifacts without following symlinks
  const beforeSnapshots = new Map();
  for (const ap of validatedArtifacts) {
    const st = fs.lstatSync(ap, { throwIfNoEntry: false });
    if (st) {
      beforeSnapshots.set(ap, sha256ArtifactNoFollow(ap, canonicalWorkspace, secOpts));
    }
  }

  // Resolve real binary path if this is one of the 4 core agents
  let binPath = null;
  if (CORE_AGENT_IDS.includes(normalizedAgent)) {
    const matrix = await probeAgentMatrix();
    const match = matrix.agents.find((a) => a.id === normalizedAgent);
    if (!match || !match.installed || !match.binaryPath) {
      throw new Error(`Agent "${normalizedAgent}" is not installed on this host.`);
    }
    if (normalizedAgent === 'cursor' && (!match.executableReady || (readOnly && !match.readOnlyReady))) {
      throw new Error('The installed Cursor command does not expose the headless options required by this dispatch.');
    }
    binPath = match.binaryPath;
  }

  const bridgeRunId = existingRunId || newBridgeRunId('run');
  const recorder = createEventRecorder();
  const emit = (type, detail = {}) => {
    const ev = recorder.push(type, detail);
    if (typeof onEvent === 'function') {
      try {
        onEvent(ev);
      } catch {
        // ignore observer errors
      }
    }
    return ev;
  };

  emit('queued', {
    agent: normalizedAgent,
    workspace: canonicalWorkspace,
    readOnly: Boolean(readOnly),
  });

  const initialRun = {
    bridgeRunId,
    type: 'dispatch',
    agent: normalizedAgent,
    workspace: canonicalWorkspace,
    readOnly: Boolean(readOnly),
    status: 'queued',
    pid: null,
    pgid: null,
    dispatchId: null,
    createdAt: new Date().toISOString(),
    events: recorder.list(),
    artifacts: [],
  };
  let record = existingRunId
    ? ledger.update(bridgeRunId, (current) => current ? { ...initialRun, ...current, events: recorder.list() } : null)
    : ledger.save(initialRun);
  if (!record || hasStopIntent(record) || TERMINAL_RUN_STATUSES.has(record.status)) return sanitizeData({ ok: false, ...record });

  const { cmd, args } = buildStreamCommand(normalizedAgent, {
    prompt: prompt || '',
    workspace: canonicalWorkspace,
    readOnly: Boolean(readOnly),
    resumeId,
    model,
    timeoutSec,
    binPath,
  });

  const startedAt = Date.now();
  const executionDeadline = startedAt + timeoutSec * 1000;
  const resolvedSpawn = resolveCrossPlatformSpawn(cmd, args);
  let launchCmd = resolvedSpawn.command;
  let launchArgs = resolvedSpawn.args;
  let bgSpecFile = null;
  let launchId = null;
  let jobStateFile = null;
  let startup = null;
  let child = null;

  try {
    if (background) {
      // Wrap detached background jobs with absolute state/spec paths so normal exit persists after CLI exits
      const absStateDir = path.resolve(ledger.stateDir);
      bgSpecFile = path.resolve(
        absStateDir,
        `.bg-${bridgeRunId}-${crypto.randomBytes(6).toString('hex')}.json`
      );
      const fd = fs.openSync(
        bgSpecFile,
        fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY | (fs.constants.O_NOFOLLOW || 0),
        0o600
      );
      try {
        fs.writeFileSync(
          fd,
          JSON.stringify({
            bridgeRunId,
            stateDir: absStateDir,
            cwd: canonicalWorkspace,
            command: resolvedSpawn.command,
            args: resolvedSpawn.args,
            startedAt,
            executionDeadline,
          }),
          'utf8'
        );
      } finally {
        fs.closeSync(fd);
      }
      launchCmd = process.execPath;
      launchArgs = [BG_WRAPPER_PATH, bgSpecFile];
    }

    const launch = launchRecordedChild(ledger, bridgeRunId, (id, recoveryFile) => spawnManagedProcess(launchCmd, launchArgs, {
      cwd: canonicalWorkspace,
      env: { ...process.env, PATH: buildExpandedPath(), NAMI_ORCA_BRIDGE_RUN_ID: id },
      detached: process.platform !== 'win32',
      stdio: background ? ['ignore', 'pipe', 'ignore'] : ['ignore', 'pipe', 'pipe'],
    }, id, recoveryFile), { status: 'running', command: path.basename(cmd), ...(background ? { executionDeadline } : {}) });
    ({ child, launchId, jobStateFile } = launch);
    record = launch.record || record;
    if (!child) {
      if (bgSpecFile) fs.unlinkSync(bgSpecFile);
      return sanitizeData({ ok: false, ...record });
    }

    startup = bufferChildStartup(child, background);
    const backgroundAck = background ? waitForBgWrapperAck(child, 6500) : null;
    backgroundAck?.catch(() => {});
    await waitForChildSpawn(child);
    await waitForManagedAdmission(child, launchId, jobStateFile);
    if (background) {
      await backgroundAck;
      child.stdout?.destroy();
      await handOffDetachedRun({
        stateDir: ledger.stateDir, method: 'local-timeout',
        args: { bridgeRunId, launchId, deadline: executionDeadline },
      }, 2500);
    }
  } catch (spawnErr) {
    const spawned = spawnErr.childToStop || child;
    if (spawned?.pid) {
      await terminateProcessTree(spawned.pid, spawned.pid, 3000, {
        activeChild: spawned, bridgeRunId: spawnErr.launchId || launchId,
        jobStateFile: spawnErr.jobStateFile || jobStateFile,
      });
    }
    if (bgSpecFile) {
      try { fs.unlinkSync(bgSpecFile); } catch {}
    }
    emit('failed', { reason: 'spawn_failed', error: sanitizeString(spawnErr?.message || String(spawnErr)) });
    record = ledger.update(bridgeRunId, () => ({
      ...record,
      status: 'failed',
      elapsedMs: Date.now() - startedAt,
      error: sanitizeString(spawnErr?.message || String(spawnErr)),
      events: recorder.list(),
    }));
    return sanitizeData({
      ok: false,
      errorCode: 'SPAWN_FAILED',
      ...record,
    });
  }
  const pid = child.pid;
  const pgid = pid;
  emit('running', { pid, pgid, command: path.basename(cmd) });

  // Attach stream & close observers IMMEDIATELY before awaiting getProcessStartTime so fast exits are never missed
  let stdout = '';
  let stderr = '';
  let lineBuf = '';
  let dispatchId = resumeId || null;
  let lastMessage = '';
  let usage = null;
  let progressEventsRecorded = 0;
  let earlyClose = startup.exit;
  let resolveClose = null;
  const closePromise = new Promise((resolve) => {
    resolveClose = resolve;
  });

  if (!background) {
    child.stdout?.on('data', (chunk) => {
      const text = chunk.toString('utf8');
      stdout += text;
      lineBuf += text;
      let nl;
      while ((nl = lineBuf.indexOf('\n')) !== -1) {
        const line = lineBuf.slice(0, nl);
        lineBuf = lineBuf.slice(nl + 1);
        const parsed = parseStreamLine(normalizedAgent, line);
        if (parsed) {
          if (parsed.dispatchId) dispatchId = parsed.dispatchId;
          if (parsed.message) lastMessage = parsed.message;
          if (parsed.usage) usage = parsed.usage;
          if (progressEventsRecorded < 25) {
            progressEventsRecorded += 1;
            emit('progress', { detail: parsed.progressSummary });
          }
        }
      }
    });
    child.stderr?.on('data', (chunk) => {
      stderr += chunk.toString('utf8');
    });
    child.once('close', (code, signal) => {
      if (!earlyClose) {
        earlyClose = { code, signal };
        resolveClose(earlyClose);
      }
    });
  } else {
    child.once('exit', (code, signal) => {
      const completedAtMs = Date.now();
      ledger.update(
        bridgeRunId,
        (cur) => {
          if (!cur || cur.launchId !== launchId) return null;
          const effectiveDeadline = cur.executionDeadline ?? (startedAt + timeoutSec * 1000);
          const status = completedAtMs >= effectiveDeadline ? 'timeout' : code === 0 ? 'completed' : 'failed';
          return {
            ...cur,
            status,
            eventStatus: status === 'completed' ? 'completed' : 'failed',
            executionDeadline: effectiveDeadline,
            completedAtMs,
            exitCode: code ?? null,
            signal: signal ?? null,
            elapsedMs: completedAtMs - startedAt,
            processAlive: false,
          };
        },
        { allowOverwriteTerminal: false }
      );
    });
  }

  startup.replay();
  const processStartTime = await getProcessStartTime(pid);

  record = ledger.update(bridgeRunId, (current) => (
    current?.launchId === launchId ? { ...current, status: 'running', launchState: 'admitted', processStartTime, events: recorder.list() } : null
  ));
  if (record?.launchId !== launchId || hasStopIntent(record) || TERMINAL_RUN_STATUSES.has(record.status)) {
    return sanitizeData({ ok: background && record?.status === 'completed', ...record });
  }


  if (background) {
    child.unref();
    return sanitizeData({
      ok: true,
      ...record,
    });
  }

  const result = await new Promise((resolve) => {
    let settled = false;
    let timingOut = false;
    const finish = (val) => {
      if (settled || (timingOut && !val.timedOut)) return;
      settled = true;
      clearTimeout(timer);
      resolve(val);
    };
    const timer = setTimeout(async () => {
      timingOut = true;
      const cleanup = await terminateLaunchTree(pid, pgid, 4500, {
        activeChild: child, bridgeRunId: launchId, jobStateFile,
      });
      finish({ code: null, signal: 'TIMEOUT', timedOut: true, cleanup });
    }, timeoutSec * 1000);

    if (earlyClose) {
      finish({ code: earlyClose.code, signal: earlyClose.signal, timedOut: false });
      return;
    }

    child.once('error', (err) => {
      finish({ code: 1, signal: null, error: err.message, timedOut: false });
    });

    closePromise.then((res) => {
      finish({ code: res.code, signal: res.signal, timedOut: false });
    });
  });

  if (!result.cleanup) result.cleanup = await terminateLaunchTree(pid, pgid, 4500, {
    activeChild: child, bridgeRunId: launchId, jobStateFile,
  });
  if (!result.cleanup.stopped) {
    emit('failed', { reason: 'launch_exit_unverified' });
    record = ledger.update(bridgeRunId, {
      status: result.timedOut ? 'timeout' : 'failed', errorCode: 'LAUNCH_EXIT_UNVERIFIED',
      processCleanup: result.cleanup, processAlive: null, events: recorder.list(),
    });
    return sanitizeData({ ok: false, ...record });
  }

  // Process any final trailing line
  if (lineBuf.trim()) {
    const parsed = parseStreamLine(normalizedAgent, lineBuf);
    if (parsed) {
      if (parsed.dispatchId) dispatchId = parsed.dispatchId;
      if (parsed.message) lastMessage = parsed.message;
      if (parsed.usage) usage = parsed.usage;
    }
  }

  const elapsedMs = Date.now() - startedAt;

  // Check if externally cancelled/stopped while waiting
  const persistedNow = ledger.get(bridgeRunId);
  const wasCancelled =
    persistedNow?.status === 'cancelled' ||
    persistedNow?.status === 'stopped' ||
    result.signal === 'SIGTERM' ||
    result.signal === 'SIGKILL';

  // Compute post-run artifacts & SHA-256 tamper verification with O_NOFOLLOW re-validation
  const artifacts = [];
  let tamperDetected = false;
  let artifactVerificationFailed = false;
  const integrityChecks = [];
  for (const ap of validatedArtifacts) {
    const before = beforeSnapshots.get(ap);
    try {
      const after = sha256ArtifactNoFollow(ap, canonicalWorkspace, secOpts);
      artifacts.push(after);
      if (before) {
        const unchanged = before.sha256 === after.sha256 && before.bytes === after.bytes;
        if (readOnly && !unchanged) tamperDetected = true;
        integrityChecks.push({
          path: ap,
          beforeSha256: before.sha256,
          afterSha256: after.sha256,
          verified: true,
          unchanged,
        });
      }
    } catch (error) {
      const deleted = error?.code === 'ENOENT' && Boolean(before);
      if (deleted && readOnly) tamperDetected = true;
      artifactVerificationFailed = true;
      integrityChecks.push({ path: ap, beforeSha256: before?.sha256 ?? null,
        verified: deleted, unchanged: deleted ? false : null, deleted,
        errorCode: error?.code === 'ENOENT' ? 'ARTIFACT_MISSING' : 'ARTIFACT_VERIFICATION_FAILED' });
    }
  }

  let terminalStatus;
  if (wasCancelled) {
    terminalStatus = 'cancelled';
  } else if (result.timedOut || result.code !== 0 || tamperDetected || artifactVerificationFailed) {
    terminalStatus = result.timedOut ? 'timeout' : 'failed';
  } else {
    terminalStatus = 'completed';
  }

  emit(terminalStatus === 'timeout' ? 'failed' : terminalStatus, {
    ...(terminalStatus === 'timeout' ? { reason: 'timeout' } : {}),
    exitCode: result.code ?? null,
    signal: result.signal ?? null,
    elapsedMs,
    tamperDetected,
    ...(artifactVerificationFailed ? { errorCode: 'ARTIFACT_VERIFICATION_FAILED' } : {}),
  });

  const safeMessage = sanitizeString(
    lastMessage || (terminalStatus === 'completed' ? stdout.trim().slice(-2000) : '')
  );
  record = ledger.update(
    bridgeRunId,
    (cur) => ({
      ...(cur || record),
      status: terminalStatus,
      pid,
      pgid,
      processStartTime,
      dispatchId,
      exitCode: result.code ?? null,
      signal: result.signal ?? null,
      processCleanup: result.cleanup || null,
      processAlive: result.cleanup ? !result.cleanup.stopped : false,
      elapsedMs,
      message: safeMessage,
      usage,
      ...(artifactVerificationFailed ? { errorCode: 'ARTIFACT_VERIFICATION_FAILED' } : {}),
      integrity: {
        readOnlyEnforced: Boolean(readOnly),
        tamperDetected,
        unchanged: integrityChecks.length && !artifactVerificationFailed
          ? integrityChecks.every((check) => check.unchanged === true) : null,
        scope: 'tracked-artifacts',
        checks: integrityChecks,
      },
      events: recorder.list(),
      artifacts,
    }),
    { allowOverwriteTerminal: false }
  );

  return sanitizeData({
    ok: record.status === 'completed',
    ...record,
  });
}

export async function cancelUnifiedRun(ledger, bridgeRunId, maxWaitMs = 4500, stoppedStatus = 'cancelled', stopDeadline = null) {
  const started = Date.now();
  const automaticTimeout = stoppedStatus === "timeout";
  const deadline = stopDeadline ?? (started + maxWaitMs);
  // Atomically record stop intent under the SAME ledger lock used for PID publication so no concurrent
  // maker/checker/local launch can publish a new PID after stop intent is recorded.
  let snapshot = null;
  let cancelledBeforeLaunch = false;
  let alreadyTerminalNoTree = false;
  ledger.update(
    bridgeRunId,
    (cur) => {
      if (!cur || (automaticTimeout && cur.stopRequested) || cur.terminalHandle || (cur.node && cur.node !== 'local')) return null;
      snapshot = cur;
      const activeChildNow = getActiveChild(bridgeRunId);
      const hasTreeNow = Boolean(
        activeChildNow ||
          (cur.pid && isProcessAlive(cur.pid)) ||
          (cur.pgid && isProcessGroupAlive(cur.pgid)) ||
          (cur.launchId && !cur.processCleanup?.stopped)
      );
      if (TERMINAL_RUN_STATUSES.has(String(cur.status || '')) && !hasTreeNow) {
        alreadyTerminalNoTree = true;
        return null;
      }
      if (!cur.pid && !cur.pgid && !activeChildNow && !cur.terminalHandle && !cur.launchId) {
        cancelledBeforeLaunch = true;
        const rec = createEventRecorder(cur.events || []);
        const eventStatus = automaticTimeout ? "failed" : "cancelled";
        rec.push(eventStatus, { reason: automaticTimeout ? "execution_timeout" : "cancelled_before_launch" });
        return {
          ...cur,
          status: automaticTimeout ? 'timeout' : 'cancelled',
          eventStatus,
          ...(automaticTimeout ? { timeoutRequestedAt: new Date().toISOString() } : { stopRequested: true }),
          stoppedAt: new Date().toISOString(),
          stopElapsedMs: Date.now() - started,
          stopSignal: automaticTimeout ? 'TIMEOUT_BEFORE_LAUNCH' : 'CANCELLED_BEFORE_LAUNCH',
          processAlive: false,
          events: rec.list(),
        };
      }
      return {
        ...cur,
        status: TERMINAL_RUN_STATUSES.has(String(cur.status || '')) ? cur.status : 'stopping',
        ...(automaticTimeout
          ? { timeoutRequestedAt: cur.timeoutRequestedAt || new Date().toISOString() }
          : { stopRequested: true, stopRequestedAt: cur.stopRequestedAt || new Date().toISOString() }),
      };
    },
    { allowOverwriteTerminal: true, deadline }
  );

  if (!snapshot) {
    return { ok: false, errorCode: 'RUN_NOT_FOUND', error: `Run "${bridgeRunId}" not found.` };
  }
  if (alreadyTerminalNoTree) {
    return sanitizeData({
      ok: true,
      bridgeRunId,
      pid: snapshot.pid ?? null,
      stopped: true,
      alreadyTerminal: true,
      elapsedMs: 0,
      signal: 'NONE',
      status: snapshot.status,
      eventStatus: snapshot.eventStatus || 'cancelled',
      events: snapshot.events || [],
    });
  }
  if (cancelledBeforeLaunch) {
    const latest = ledger.get(bridgeRunId) || snapshot;
    return sanitizeData({
      ok: true,
      bridgeRunId,
      pid: null,
      stopped: true,
      elapsedMs: Date.now() - started,
      signal: latest.stopSignal,
      status: latest.status,
      eventStatus: latest.eventStatus,
      events: latest.events || [],
    });
  }

  let target = snapshot;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const activeChild = getActiveChild(bridgeRunId);
    const targetPid = target.pid || activeChild?.pid || null;
    const targetPgid = target.pgid || targetPid;
    const term = await terminateLaunchTree(targetPid, targetPgid, maxWaitMs, {
      activeChild,
      bridgeRunId: target.launchId || bridgeRunId,
      jobStateFile: target.jobStateFile,
      deadline: deadline - 150,
    });
    const stillAlive = !term.stopped && !term.alreadyExited;
    let applied = false;
    const updated = ledger.update(
      bridgeRunId,
      (cur) => {
        if (!cur || cur.pid !== target.pid || cur.pgid !== target.pgid ||
            cur.launchId !== target.launchId || cur.terminalHandle !== target.terminalHandle) {
          return null;
        }
        if (cur.status === stoppedStatus && stillAlive) return null;
        if (automaticTimeout && cur.stopRequested) return null;
        const preserveOutcome = automaticTimeout && TERMINAL_RUN_STATUSES.has(cur.status);
        const eventStatus = stillAlive || automaticTimeout ? "failed" : "cancelled";
        const reason = automaticTimeout
          ? (stillAlive ? "timeout_cleanup_unverified" : "execution_timeout")
          : (stillAlive ? "stop_timeout" : term.pidReused ? "pid_already_reused_no_signal" : "emergency_stop");
        const recorder = createEventRecorder(cur.events || []);
        recorder.push(preserveOutcome ? 'progress' : eventStatus, { signal: term.signal, elapsedMs: term.elapsedMs, stoppedPid: targetPid, reason });
        applied = true;
        return {
          ...cur,
          status: preserveOutcome ? cur.status : stillAlive && !automaticTimeout ? 'stop_failed' : stoppedStatus,
          eventStatus: preserveOutcome ? cur.eventStatus : eventStatus,
          ...(automaticTimeout ? {} : { stopRequested: true }),
          stoppedAt: new Date().toISOString(),
          stopElapsedMs: Date.now() - started,
          stopSignal: term.signal,
          stoppedPid: targetPid,
          processAlive: stillAlive,
          processCleanup: term,
          events: recorder.list(),
        };
      },
      { allowOverwriteTerminal: true, deadline }
    );

    if (applied || updated?.status === stoppedStatus) {
      return sanitizeData({
        ok: automaticTimeout ? !stillAlive : updated.status === stoppedStatus,
        bridgeRunId,
        pid: updated.stoppedPid ?? targetPid,
        stopped: automaticTimeout ? !stillAlive : updated.status === stoppedStatus,
        elapsedMs: Date.now() - started,
        signal: updated.stopSignal,
        status: updated.status,
        eventStatus: updated.eventStatus,
        events: updated.events,
      });
    }
    if (!updated || updated.terminalHandle || Date.now() >= deadline) break;
    target = updated;
  }
  return { ok: false, bridgeRunId, stopped: false, errorCode: 'STOP_TARGET_CHANGED' };
}
