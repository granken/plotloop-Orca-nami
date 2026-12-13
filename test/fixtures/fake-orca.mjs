#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';

const args = process.argv.slice(2);
const mode = process.env.FAKE_ORCA_MODE || 'probe-found';
const logFile = process.env.FAKE_ORCA_LOG || '';
const has = (word) => args.includes(word);
const valueOf = (flag) => (has(flag) ? args[args.indexOf(flag) + 1] : null);

if (logFile) {
  fs.appendFileSync(logFile, JSON.stringify({ argv: args }) + '\n', 'utf8');
}

const emit = (result, ok = true) => {
  process.stdout.write(JSON.stringify({ id: 'fake', ok, result }));
};

const REPO_PATH = 'C:\\Users\\dev';
const markerStateFile = logFile ? `${logFile}.marker` : null;
const titleStateFile = logFile ? `${logFile}.title` : null;
const ambiguousCreate = ['dispatch-no-create-reply', 'dispatch-create-without-handle'].includes(mode);

function extractExitMarkerFromCommand(cmd) {
  const str = String(cmd || '');
  const encMatch = str.match(/-EncodedCommand\s+([A-Za-z0-9+/=]+)/);
  if (encMatch) {
    try {
      const script = Buffer.from(encMatch[1], 'base64').toString('utf16le');
      const b64Match = script.match(/FromBase64String\('([A-Za-z0-9+/=]+)'\)/);
      if (b64Match) {
        const payload = JSON.parse(Buffer.from(b64Match[1], 'base64').toString('utf8'));
        if (payload?.exitMarker) return String(payload.exitMarker);
      }
    } catch {
      // fall through
    }
  }
  const direct = str.match(/__NAMI_ORCA_EXIT_[0-9a-f]+__/);
  return direct ? direct[0] : '__NAMI_ORCA_EXIT__';
}

if (has('environment') && has('list')) {
  emit({
    environments: [
      {
        id: 'env-win',
        name: 'WIN-NODE',
        runtimeId: 'rt-win',
        endpoints: [{ endpoint: 'ws://127.0.0.1:16769' }],
      },
    ],
  });
} else if (has('repo') && has('list')) {
  if (mode === 'repo-fail') {
    process.stdout.write(
      JSON.stringify({ id: 'fake', ok: false, error: { code: 'repo_list_failed', message: 'transient repo error' } })
    );
  } else {
    emit({
      repos: [
        { id: 'repo-win', path: REPO_PATH, displayName: '~', kind: 'folder' },
        { id: 'repo-sample', path: 'C:\\Workspaces\\sample', displayName: 'sample', kind: 'folder' },
      ],
      _meta: { runtimeId: 'rt-win' },
    });
  }
} else if (has('agent') && has('installed')) {
  emit({ agents: [{ id: 'codex', name: 'Codex', default: false },
    ...(mode === 'probe-missing' ? [{ id: 'namiwork', name: 'NamiWork', default: false }] : [])] });
} else if (has('worktree') && has('list')) {
  emit({
    worktrees: [
      { id: `repo-win::${REPO_PATH}`, repoId: 'repo-win', path: REPO_PATH, identity: 'wt-win' },
    ],
  });
} else if (has('terminal') && has('create')) {
  if (mode === 'probe-create-fail') {
    process.stdout.write(
      JSON.stringify({ id: 'fake', ok: false, error: { code: 'terminal_unavailable', message: 'transient create error' } })
    );
  } else {
    const cmd = valueOf('--command') || '';
    if (markerStateFile) {
      fs.writeFileSync(markerStateFile, extractExitMarkerFromCommand(cmd), 'utf8');
    }
    if (mode === 'dispatch-delay-create') await new Promise((resolve) => setTimeout(resolve, 350));
    if (ambiguousCreate && titleStateFile) {
      const visibleDelay = mode === 'dispatch-no-create-reply' ? 1650 : 400;
      fs.writeFileSync(titleStateFile, JSON.stringify({ title: valueOf('--title') || '', visibleAt: Date.now() + visibleDelay }));
      if (mode === 'dispatch-no-create-reply') await new Promise((resolve) => setTimeout(resolve, 3000));
    }
    emit({ terminal: mode === 'dispatch-create-without-handle' ? {} : {
      handle: 'term_fake_1', title: valueOf('--title'), processId: 1, hostPlatform: 'win32',
    } });
  }
} else if (has('terminal') && has('read')) {
  const probeCmd =
    'cmd.exe /c "where namiwork && (echo NAMI_ORCA_NW_FOUND & (namiwork --version || echo NAMI_ORCA_NW_VER_ERR)) || echo NAMI_ORCA_NW_MISSING & echo NAMI_ORCA_NW_DONE"';
  const activeMarker =
    markerStateFile && fs.existsSync(markerStateFile)
      ? fs.readFileSync(markerStateFile, 'utf8').trim()
      : '__NAMI_ORCA_EXIT__';

  let tail;
  let status = 'running';
  if (mode === 'dispatch' || mode === 'dispatch-slow-close') {
    tail = [
      '{"status":"completed","final_answer":"OK","run_id":"run-fake","session_id":"sess-fake","model":{"actual":"deepseek-flash","requested":"auto"}}',
      `${activeMarker}:0`,
    ];
  } else if (mode === 'dispatch-background') {
    tail = ['task still running'];
  } else if (mode === 'dispatch-missing-exit') {
    status = 'exited';
    tail = ['shell exited unexpectedly without emitting completion marker'];
  } else if (mode === 'probe-missing') {
    tail = [
      probeCmd,
      'INFO: Could not find files for the given pattern(s).',
      'NAMI_ORCA_NW_MISSING',
      'NAMI_ORCA_NW_DONE',
    ];
  } else if (mode === 'probe-done-only') {
    tail = [probeCmd, 'NAMI_ORCA_NW_DONE'];
  } else if (mode === 'probe-version-fail') {
    tail = [
      probeCmd,
      `${REPO_PATH}\\AppData\\Roaming\\Namiwork\\namiwork.exe`,
      'NAMI_ORCA_NW_FOUND',
      'NAMI_ORCA_NW_VER_ERR',
      'NAMI_ORCA_NW_DONE',
    ];
  } else if (mode === 'probe-timeout') {
    tail = [probeCmd, 'still waiting'];
  } else {
    tail = [
      probeCmd,
      `NAMI_ORCA_NW_PATH:${REPO_PATH}\\AppData\\Roaming\\Namiwork\\namiwork.exe`,
      'NAMI_ORCA_NW_FOUND',
      'namiwork 1.0.0',
      'NAMI_ORCA_NW_DONE',
    ];
  }
  emit({ terminal: { handle: valueOf('--terminal') || 'term_fake_1', status, tail } });
} else if (has('terminal') && has('close')) {
  if (mode === 'probe-malformed-list') {
    emit({ closed: true });
  } else if (mode === 'stop-fail') {
    process.stdout.write(
      JSON.stringify({ id: 'fake', ok: false, error: { code: 'close_failed', message: 'network unreachable' } })
    );
  } else {
    if (mode === 'dispatch-slow-close') await new Promise((resolve) => setTimeout(resolve, 1150));
    if (ambiguousCreate && titleStateFile && fs.existsSync(titleStateFile)) fs.unlinkSync(titleStateFile);
    emit({ close: { handle: valueOf('--terminal') || 'term_fake_1', ptyKilled: true } });
  }
} else if (has('terminal') && has('list')) {
  if (mode === 'probe-malformed-list') {
    emit({ terminals: [{ id: 'duplicate' }, { handle: 'duplicate' }] });
  } else if (mode === 'stop-fail') {
    process.stdout.write(
      JSON.stringify({ id: 'fake', ok: false, error: { code: 'list_failed', message: 'network unreachable' } })
    );
  } else if (ambiguousCreate && titleStateFile && fs.existsSync(titleStateFile)) {
    const evidence = JSON.parse(fs.readFileSync(titleStateFile, 'utf8'));
    emit({ terminals: Date.now() >= evidence.visibleAt
      ? [{ handle: 'term_fake_1', title: evidence.title, status: 'running' }] : [] });
  } else {
    emit({ terminals: [] });
  }
} else if (has('terminal') && has('send')) {
  emit({ sent: true });
} else {
  process.stdout.write(
    JSON.stringify({ id: 'fake', ok: false, error: { code: 'unknown_command', message: args.join(' ') } })
  );
}
