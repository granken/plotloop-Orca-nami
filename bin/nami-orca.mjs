#!/usr/bin/env node
import { createBridge } from '../src/bridge-core.mjs';

function parseArgs(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const tok = argv[i];
    if (tok.startsWith('--')) {
      const eqIdx = tok.indexOf('=');
      if (eqIdx > 2) {
        const key = tok.slice(2, eqIdx);
        const val = tok.slice(eqIdx + 1);
        if (flags[key] !== undefined) {
          flags[key] = Array.isArray(flags[key]) ? [...flags[key], val] : [flags[key], val];
        } else {
          flags[key] = val;
        }
        continue;
      }
      const key = tok.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('--')) {
        if (flags[key] !== undefined) {
          flags[key] = Array.isArray(flags[key]) ? [...flags[key], next] : [flags[key], next];
        } else {
          flags[key] = next;
        }
        i += 1;
      } else {
        flags[key] = true;
      }
    } else {
      positional.push(tok);
    }
  }
  return { positional, flags };
}

function usage() {
  console.log(`nami-orca - NamiWork <-> Orca Multi-Node & Multi-Agent Bridge CLI (v0.3.0)

Commands:
  plugin <enable|disable|status|doctor> [--json]
      One-click desktop plugin lifecycle controller for isolated headless orcad,
      Skill/MCP mounting, 0600 secret hygiene, main Orca.app zero-conflict check,
      4-agent matrix, and recent-10 stability diagnostics.

  matrix [--json]
      Auto-detect all 4 core agents (codex, claude, antigravity, cursor) with
      real versions, auth readiness, capabilities, and 4/4 classification.

  fleet [--json]
      Probe local Orca-managed agents and 4-core-agent availability.

  dispatch --agent <codex|claude|antigravity|cursor> --workspace <dir> --prompt <text> [--read-only] [--artifact <relPath>] [--model <id>] [--timeout <sec>] [--background]
      Dispatch a single agent run inside an allowlisted workspace with unified
      streaming events (queued -> running -> progress -> completed|cancelled|failed).

  query --run-id <bridgeRunId>
      Query persisted ledger status, event trail, liveness, and SHA-256 artifact hashes.

  followup --run-id <bridgeRunId> --prompt <text> [--read-only] [--timeout <sec>]
      Send a multi-turn follow-up to an existing agent run via its native session ID.

  stop --run-id <bridgeRunId>
      Stop a running child process tree within <= 5 seconds and confirm termination.

  pipeline --workspace <dir> --artifact <relPath> --maker-prompt <text> [--checker-prompt <text>] [--maker-agent codex] [--checker-agent antigravity] [--timeout <sec>]
      Run Maker-Checker separation pipeline: Maker creates artifact -> SHA-256 ->
      Independent read-only Checker audits -> SHA-256 tamper verification.

  mesh status [--json]
      Discover local node, paired Orca environments, and 0600 custom headless orcad peers
      with online status, latency, NamiWork readiness, and Agent Capability Profiles.
      Remote NamiWork readiness is verified by probing the remote namiwork CLI;
      pass --no-remote-namiwork-probe to skip that probe.

  peer list [--json]
  peer add --name <name> [--endpoint <ws://...>] [--pairing-code <orca://pair...>] [--pairing-code-ref <file:...|env:...>] [--platform <darwin|win32|linux>] [--orcad-user-data <dir>] [--default-cwd <dir>] [--notes <text>] [--json]
  peer remove [--name <name> | <name>] [--json]
  peer probe [--node <name> | <name>] [--json]
  peer history [--node <local|peer|all>] [--limit <n>] [--query <kw>] [--json]
  peer dispatch --node <local|peer> --target <namiwork|codex|claude|antigravity|cursor> --prompt <text> [--cwd <sandbox>] [--read-only] [--model <id>] [--artifact <relPath>] [--timeout <sec>] [--background] [--json]
  peer stop --run <runId> [--max-wait-ms <ms>] [--json]
      Manage 0600 custom peer nodes, query sanitized cross-node NamiWork & ledger history,
      dispatch injection-safe cross-node tasks, and stop runs within <= 5 seconds.

  board render [--out <html_path>] [--history-limit <n>] [--json]
      Render the zero-external-dependency multi-node & multi-agent Mission Board HTML
      (default: ~/.namiwork/plugins/orca-driver/state/mission-board.html or $ORCA_DRIVER_STATE_DIR/mission-board.html)
      with dark/light theme and 0 secret leaks.
`);
}

async function main() {
  const { positional, flags } = parseArgs(process.argv.slice(2));
  const cmd = positional[0];
  if (!cmd || cmd === 'help' || flags.help || flags.h) {
    usage();
    process.exit(0);
  }

  const bridge = createBridge({
    observeOnly: cmd === 'plugin' && ['status', 'doctor'].includes(positional[1]),
    ...(flags['peers-file'] ? { peersFile: String(flags['peers-file']) } : {}),
    ...(flags['state-dir'] ? { stateDir: String(flags['state-dir']) } : {}),
  });
  let result;

  if (cmd === 'plugin') {
    const sub = positional[1];
    if (sub === 'enable') {
      result = await bridge.orca_plugin_enable();
    } else if (sub === 'disable') {
      result = await bridge.orca_plugin_disable();
    } else if (sub === 'status') {
      result = await bridge.orca_plugin_status();
    } else if (sub === 'doctor') {
      result = await bridge.orca_plugin_doctor();
    } else {
      console.error(
        JSON.stringify({
          ok: false,
          errorCode: 'UNKNOWN_PLUGIN_ACTION',
          error: `Unknown plugin action: ${sub || '(missing)'}. Expected enable | disable | status | doctor.`,
        })
      );
      process.exit(2);
    }
  } else if (cmd === 'matrix' || cmd === 'agents' || cmd === 'orca_agent_matrix') {
    result = await bridge.orca_agent_matrix();
  } else if (cmd === 'fleet' || cmd === 'orca_fleet_status') {
    result = await bridge.orca_fleet_status();
  } else if (cmd === 'dispatch' || cmd === 'orca_dispatch_agent') {
    const artifactPaths = flags.artifact
      ? Array.isArray(flags.artifact)
        ? flags.artifact
        : [flags.artifact]
      : [];
    result = await bridge.orca_dispatch_agent({
      agent: flags.agent,
      workspace: flags.workspace,
      prompt: flags.prompt,
      readOnly: Boolean(flags['read-only']),
      artifactPaths,
      model: flags.model || null,
      timeoutSec: flags.timeout ? Number(flags.timeout) : 300,
      background: Boolean(flags.background),
    });
  } else if (cmd === 'query' || cmd === 'orca_query_run') {
    result = await bridge.orca_query_run({ bridgeRunId: flags['run-id'] || positional[1] });
  } else if (cmd === 'followup' || cmd === 'orca_ask_followup') {
    result = await bridge.orca_ask_followup({
      bridgeRunId: flags['run-id'] || positional[1],
      prompt: flags.prompt,
      readOnly: flags['read-only'] !== undefined ? Boolean(flags['read-only']) : null,
      timeoutSec: flags.timeout ? Number(flags.timeout) : 240,
    });
  } else if (cmd === 'stop' || cmd === 'orca_stop_run') {
    result = await bridge.orca_stop_run({
      bridgeRunId: flags['run-id'] || positional[1],
      maxWaitMs: flags['max-wait-ms'] ? Number(flags['max-wait-ms']) : 4500,
    });
  } else if (cmd === 'pipeline' || cmd === 'orca_maker_checker_pipeline') {
    result = await bridge.orca_maker_checker_pipeline({
      workspace: flags.workspace,
      artifact: flags.artifact || 'index.html',
      makerPrompt: flags['maker-prompt'],
      checkerPrompt: flags['checker-prompt'] || null,
      makerAgent: flags['maker-agent'] || 'codex',
      checkerAgent: flags['checker-agent'] || 'antigravity',
      makerModel: flags['maker-model'] || null,
      checkerModel: flags['checker-model'] || null,
      timeoutSec: flags.timeout ? Number(flags.timeout) : 360,
    });
  } else if (cmd === 'mesh' || cmd === 'orca_mesh_topology') {
    const sub = cmd === 'mesh' ? positional[1] || 'status' : 'status';
    if (sub === 'status') {
      result = await bridge.orca_mesh_topology({
        ...(flags['no-orca-envs'] ? { includeOrcaEnvs: false } : {}),
        ...(flags['no-remote-namiwork-probe'] ? { probeRemoteNamiWork: false } : {}),
        ...(flags['timeout-ms'] ? { probeTimeoutMs: Number(flags['timeout-ms']) } : {}),
      });
    } else {
      console.error(
        JSON.stringify({
          ok: false,
          errorCode: 'UNKNOWN_MESH_ACTION',
          error: `Unknown mesh action: ${sub}. Expected status.`,
        })
      );
      process.exit(2);
    }
  } else if (cmd === 'peer') {
    const sub = positional[1];
    if (sub === 'list') {
      result = await bridge.orca_peer_list();
    } else if (sub === 'add') {
      result = await bridge.orca_peer_add({
        name: flags.name || positional[2],
        endpoint: flags.endpoint || null,
        pairingCode: flags['pairing-code'] || null,
        pairingCodeRef: flags['pairing-code-ref'] || null,
        platform: flags.platform || process.platform,
        orcadUserData: flags['orcad-user-data'] || null,
        defaultCwd: flags['default-cwd'] || flags.cwd || null,
        notes: flags.notes || null,
      });
    } else if (sub === 'remove' || sub === 'rm') {
      result = await bridge.orca_peer_remove({
        name: flags.name || positional[2],
      });
    } else if (sub === 'probe') {
      result = await bridge.orca_peer_probe({
        node: flags.node || flags.name || positional[2] || 'all',
        ...(flags['no-remote-namiwork-probe'] ? { probeRemoteNamiWork: false } : {}),
      });
    } else if (sub === 'history') {
      result = await bridge.nami_peer_history({
        node: flags.node || 'local',
        limit: flags.limit ? Number(flags.limit) : 20,
        query: flags.query || '',
      });
    } else if (sub === 'dispatch') {
      const artifactPaths = flags.artifact
        ? Array.isArray(flags.artifact)
          ? flags.artifact
          : [flags.artifact]
        : [];
      result = await bridge.nami_peer_dispatch({
        node: flags.node || 'local',
        target: flags.target,
        prompt: flags.prompt,
        cwd: flags.cwd || flags.workspace,
        readOnly: Boolean(flags['read-only']),
        model: flags.model || null,
        artifactPaths,
        timeoutSec: flags.timeout ? Number(flags.timeout) : 240,
        background: Boolean(flags.background),
      });
    } else if (sub === 'stop') {
      result = await bridge.nami_peer_stop({
        bridgeRunId: flags.run || flags['run-id'] || positional[2],
        maxWaitMs: flags['max-wait-ms'] ? Number(flags['max-wait-ms']) : 4500,
      });
    } else {
      console.error(
        JSON.stringify({
          ok: false,
          errorCode: 'UNKNOWN_PEER_ACTION',
          error: `Unknown peer action: ${sub || '(missing)'}. Expected list | add | remove | probe | history | dispatch | stop.`,
        })
      );
      process.exit(2);
    }
  } else if (cmd === 'board' || cmd === 'orca_render_mission_board') {
    const sub = cmd === 'board' ? positional[1] || 'render' : 'render';
    if (sub === 'render') {
      result = await bridge.orca_render_mission_board({
        out: flags.out || flags['out-path'] || undefined,
        historyLimit: flags['history-limit'] ? Number(flags['history-limit']) : 50,
      });
    } else {
      console.error(
        JSON.stringify({
          ok: false,
          errorCode: 'UNKNOWN_BOARD_ACTION',
          error: `Unknown board action: ${sub}. Expected render.`,
        })
      );
      process.exit(2);
    }
  } else {
    console.error(JSON.stringify({ ok: false, errorCode: 'UNKNOWN_COMMAND', error: `Unknown command: ${cmd}` }));
    process.exit(2);
  }

  console.log(JSON.stringify(result, null, 2));
  process.exitCode = result.ok ? 0 : 1;
}

main().catch((err) => {
  console.error(JSON.stringify({ ok: false, errorCode: 'FATAL', error: err.message }));
  process.exit(1);
});
