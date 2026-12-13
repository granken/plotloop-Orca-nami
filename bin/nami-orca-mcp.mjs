#!/usr/bin/env node
import { createBridge } from '../src/bridge-core.mjs';
import { sanitizeData, sanitizeString } from '../src/security.mjs';

const SERVER_INFO = {
  name: 'nami-orca-bridge',
  version: '0.3.1',
};

const PROTOCOL_VERSION = '2024-11-05';
const MAX_BUFFER_BYTES = 2 * 1024 * 1024;
const MAX_CONCURRENT_CALLS = 16;
const MAX_CONCURRENT_STOPS = 4;

const TOOLS = [
  {
    name: 'orca_fleet_status',
    description: 'Probe local Orca-managed coding/review agents (codex, claude, antigravity, cursor, etc.) and report availability.',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: 'orca_dispatch_agent',
    description: 'Dispatch a single agent (codex, claude, antigravity, or cursor) inside an allowlisted sandbox workspace with unified streaming events.',
    inputSchema: {
      type: 'object',
      required: ['agent', 'workspace', 'prompt'],
      properties: {
        agent: { type: 'string', enum: ['codex', 'claude', 'antigravity', 'cursor'] },
        workspace: { type: 'string' },
        prompt: { type: 'string' },
        readOnly: { type: 'boolean', default: false },
        artifactPaths: { type: 'array', items: { type: 'string' } },
        model: { type: 'string' },
        timeoutSec: { type: 'number', default: 300 },
        background: { type: 'boolean', default: false },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'orca_query_run',
    description: 'Query a bridge run status, unified streaming events, and verified SHA-256 artifact hashes (purely read-only observation).',
    inputSchema: {
      type: 'object',
      required: ['bridgeRunId'],
      properties: {
        bridgeRunId: { type: 'string' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'orca_ask_followup',
    description: 'Resume an existing agent session by bridgeRunId to ask a follow-up question or request revisions.',
    inputSchema: {
      type: 'object',
      required: ['bridgeRunId', 'prompt'],
      properties: {
        bridgeRunId: { type: 'string' },
        prompt: { type: 'string' },
        readOnly: { type: 'boolean' },
        timeoutSec: { type: 'number', default: 240 },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'orca_stop_run',
    description: 'Emergency stop a running agent process tree within <= 5 seconds.',
    inputSchema: {
      type: 'object',
      required: ['bridgeRunId'],
      properties: {
        bridgeRunId: { type: 'string' },
        maxWaitMs: { type: 'number', default: 4500 },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'orca_maker_checker_pipeline',
    description: 'Run Maker-Checker separation pipeline: Maker builds artifact -> directory + artifact SHA-256 snapshot -> Independent read-only Checker audits -> tamper verification.',
    inputSchema: {
      type: 'object',
      required: ['workspace', 'makerPrompt'],
      properties: {
        workspace: { type: 'string' },
        artifactPath: { type: 'string', default: 'index.html' },
        makerAgent: { type: 'string', enum: ['codex', 'antigravity'], default: 'codex' },
        checkerAgent: { type: 'string', enum: ['antigravity', 'codex'], default: 'antigravity' },
        makerPrompt: { type: 'string' },
        checkerPrompt: { type: 'string' },
        makerModel: { type: 'string' },
        checkerModel: { type: 'string' },
        timeoutSec: { type: 'number', default: 300 },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'orca_plugin_status',
    description: 'Inspect isolated headless orcad plugin status (enabled state, loopback port, 0600 secret permissions, Skill/MCP mounts, and main Orca.app isolation). Never leaks secrets.',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: 'orca_agent_matrix',
    description: 'Auto-detect the 4 core local agents (Codex, Claude Code, Antigravity, Cursor) with versions, auth status, capabilities, and recommended roles.',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: 'orca_mesh_topology',
    description: 'Discover multi-node Orca Mesh topology (local node, paired Orca environments, and 0600 custom headless orcad peers) with online status, latency, NamiWork readiness, and Agent Capability Profiles.',
    inputSchema: {
      type: 'object',
      properties: {
        includeOrcaEnvs: { type: 'boolean', default: true },
        probeTimeoutMs: { type: 'number', default: 3000 },
        probeRemoteNamiWork: { type: 'boolean', default: true },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'nami_peer_history',
    description: 'Query sanitized read-only NamiWork session and bridge execution history across local, a specific peer node, or all nodes.',
    inputSchema: {
      type: 'object',
      properties: {
        node: { type: 'string', default: 'local' },
        limit: { type: 'number', default: 20 },
        query: { type: 'string', default: '' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'nami_peer_dispatch',
    description: 'Dispatch an injection-safe task to local or remote peer NamiWork or Agent (codex | claude | antigravity | cursor) with workspace allowlist checks and automatic Mission Board refresh.',
    inputSchema: {
      type: 'object',
      required: ['target', 'prompt'],
      properties: {
        node: { type: 'string', default: 'local' },
        target: { type: 'string', enum: ['namiwork', 'codex', 'claude', 'antigravity', 'cursor'] },
        prompt: { type: 'string' },
        cwd: { type: 'string' },
        readOnly: { type: 'boolean', default: false },
        model: { type: 'string' },
        artifactPaths: { type: 'array', items: { type: 'string' } },
        timeoutSec: { type: 'number', default: 240 },
        background: { type: 'boolean', default: false },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'nami_peer_stop',
    description: 'Emergency stop a running local or cross-node peer task within <= 5 seconds.',
    inputSchema: {
      type: 'object',
      properties: {
        bridgeRunId: { type: 'string' },
        run: { type: 'string' },
        maxWaitMs: { type: 'number', default: 4500 },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'orca_render_mission_board',
    description: 'Render the zero-external-dependency, dark/light responsive multi-node & multi-agent Mission Board HTML into the fixed private plugin state directory with strict secret-leak auditing.',
    inputSchema: {
      type: 'object',
      properties: {
        historyLimit: { type: 'number', default: 50 },
        includeOrcaEnvs: { type: 'boolean', default: true },
        probeRemoteNamiWork: { type: 'boolean', default: true },
      },
      additionalProperties: false,
    },
  },
];

const TOOL_MAP = new Map(TOOLS.map((t) => [t.name, t]));

// MCP server enforces fixed service-owned board destination and disables test-agent overrides
const bridge = createBridge({
  allowCustomBoardOut: false,
  allowTestAgents: false,
});

function isPlainObject(val) {
  return Boolean(val && typeof val === 'object' && !Array.isArray(val));
}

function validateAndPickToolArgs(tool, rawArgs) {
  if (rawArgs !== undefined && !isPlainObject(rawArgs)) {
    return { ok: false, error: 'Tool arguments must be a JSON object.' };
  }
  const input = rawArgs || {};
  const schema = tool.inputSchema || { properties: {}, additionalProperties: false };
  const props = schema.properties || {};
  const required = Array.isArray(schema.required) ? schema.required : [];

  for (const key of Object.keys(input)) {
    if (!Object.hasOwn(props, key)) {
      return { ok: false, error: `Unknown argument "${key}" is not allowed for tool "${tool.name}".` };
    }
  }
  for (const reqKey of required) {
    if (input[reqKey] === undefined || input[reqKey] === null || input[reqKey] === '') {
      return { ok: false, error: `Missing required argument "${reqKey}" for tool "${tool.name}".` };
    }
  }

  const picked = {};
  for (const [key, spec] of Object.entries(props)) {
    if (!Object.hasOwn(input, key) || input[key] === undefined) continue;
    const val = input[key];
    if (spec.type === 'string') {
      if (typeof val !== 'string') {
        return { ok: false, error: `Argument "${key}" must be a string.` };
      }
      if (Array.isArray(spec.enum) && !spec.enum.includes(val)) {
        return { ok: false, error: `Argument "${key}" must be one of: ${spec.enum.join(', ')}.` };
      }
    } else if (spec.type === 'boolean') {
      if (typeof val !== 'boolean') {
        return { ok: false, error: `Argument "${key}" must be a boolean.` };
      }
    } else if (spec.type === 'number') {
      if (typeof val !== 'number' || !Number.isFinite(val)) {
        return { ok: false, error: `Argument "${key}" must be a finite number.` };
      }
    } else if (spec.type === 'array') {
      if (!Array.isArray(val)) {
        return { ok: false, error: `Argument "${key}" must be an array.` };
      }
      if (spec.items?.type === 'string' && !val.every((el) => typeof el === 'string')) {
        return { ok: false, error: `Argument "${key}" must be an array of strings.` };
      }
    }
    picked[key] = val;
  }

  return { ok: true, args: picked };
}

function writeMessage(msg) {
  // MCP 2024-11-05 stdio transport: newline-delimited JSON-RPC frames
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}

let activeCalls = 0;
let activeStops = 0;
let stdinEnded = false;
let exiting = false;

function maybeExitOnDrain() {
  if (stdinEnded && activeCalls === 0 && activeStops === 0 && !exiting) {
    exiting = true;
    // Flush any buffered stdout replies before terminating
    process.stdout.write('', () => {
      process.exit(0);
    });
  }
}

function isValidRpcId(id) {
  return typeof id === 'string' || (typeof id === 'number' && Number.isFinite(id)) || id === null;
}

async function handleRequest(msg) {
  if (!isPlainObject(msg) || msg.jsonrpc !== '2.0') {
    const replyId = isPlainObject(msg) && Object.hasOwn(msg, 'id') && isValidRpcId(msg.id) ? msg.id : null;
    writeMessage({
      jsonrpc: '2.0',
      id: replyId,
      error: { code: -32600, message: 'Invalid Request: expected JSON-RPC 2.0 object.' },
    });
    return;
  }

  const hasId = Object.hasOwn(msg, 'id') && msg.id !== undefined;
  if (hasId && !isValidRpcId(msg.id)) {
    writeMessage({
      jsonrpc: '2.0',
      id: null,
      error: { code: -32600, message: 'Invalid Request: id must be a string, finite number, or null.' },
    });
    return;
  }

  const { id, method, params } = msg;
  if (typeof method !== 'string' || !method) {
    if (hasId) {
      writeMessage({
        jsonrpc: '2.0',
        id,
        error: { code: -32600, message: 'Invalid Request: missing string method.' },
      });
    }
    return;
  }

  // Notifications have no id and MUST NOT receive a response per JSON-RPC 2.0
  if (!hasId) {
    return;
  }

  if (method === 'initialize') {
    writeMessage({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
      },
    });
    return;
  }

  if (method === 'ping') {
    writeMessage({ jsonrpc: '2.0', id, result: {} });
    return;
  }

  if (method === 'tools/list') {
    writeMessage({
      jsonrpc: '2.0',
      id,
      result: { tools: TOOLS },
    });
    return;
  }

  if (method === 'tools/call') {
    if (!isPlainObject(params)) {
      writeMessage({
        jsonrpc: '2.0',
        id,
        error: { code: -32602, message: 'Invalid params: expected object.' },
      });
      return;
    }
    const toolName = params.name;
    const tool = typeof toolName === 'string' ? TOOL_MAP.get(toolName) : null;
    const fn = tool && Object.hasOwn(bridge, tool.name) ? bridge[tool.name] : null;
    if (!tool || typeof fn !== 'function') {
      writeMessage({
        jsonrpc: '2.0',
        id,
        error: { code: -32601, message: `Unknown tool: ${sanitizeString(String(toolName || ''))}` },
      });
      return;
    }

    const validation = validateAndPickToolArgs(tool, params.arguments);
    if (!validation.ok) {
      const errPayload = sanitizeData({
        ok: false,
        errorCode: 'INVALID_TOOL_ARGUMENTS',
        error: validation.error,
      });
      writeMessage({
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(errPayload, null, 2) }],
          structuredContent: errPayload,
          isError: true,
        },
      });
      return;
    }

    const isStop = tool.name === 'orca_stop_run' || tool.name === 'nami_peer_stop';
    const limit = isStop ? MAX_CONCURRENT_STOPS : MAX_CONCURRENT_CALLS;
    if ((isStop ? activeStops : activeCalls) >= limit) {
      const busyPayload = {
        ok: false,
        errorCode: 'TOO_MANY_CONCURRENT_CALLS',
        error: `Concurrency limit (${limit}) exceeded.`,
      };
      writeMessage({
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(busyPayload, null, 2) }],
          structuredContent: busyPayload,
          isError: true,
        },
      });
      return;
    }

    if (isStop) activeStops += 1;
    else activeCalls += 1;
    try {
      const rawResult = await fn(validation.args);
      const safeResult = sanitizeData(rawResult);
      writeMessage({
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(safeResult, null, 2) }],
          structuredContent: safeResult,
          isError: !safeResult?.ok,
        },
      });
    } catch (err) {
      const safeErr = sanitizeData({
        ok: false,
        error: sanitizeString(err?.message || String(err)),
      });
      writeMessage({
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(safeErr) }],
          structuredContent: safeErr,
          isError: true,
        },
      });
    } finally {
      if (isStop) activeStops -= 1;
      else activeCalls -= 1;
      maybeExitOnDrain();
    }
    return;
  }

  writeMessage({
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${sanitizeString(method)}` },
  });
}

function dispatchParsedMessage(msg) {
  Promise.resolve()
    .then(() => handleRequest(msg))
    .catch((err) => {
      const safeId = isPlainObject(msg) && isValidRpcId(msg.id) ? msg.id : null;
      writeMessage({
        jsonrpc: '2.0',
        id: safeId,
        error: { code: -32603, message: sanitizeString(err?.message || 'Internal error') },
      });
    })
    .finally(() => {
      maybeExitOnDrain();
    });
}

let buffer = Buffer.alloc(0);
let discardingOversizedLine = false;

function drainBuffer() {
  while (buffer.length > 0) {
    if (discardingOversizedLine) {
      const nlIdx = buffer.indexOf('\n');
      if (nlIdx === -1) {
        buffer = Buffer.alloc(0);
        return;
      }
      buffer = buffer.subarray(nlIdx + 1);
      discardingOversizedLine = false;
      continue;
    }

    const nlIdx = buffer.indexOf('\n');
    if (nlIdx === -1) {
      if (buffer.length > MAX_BUFFER_BYTES) {
        buffer = Buffer.alloc(0);
        discardingOversizedLine = true;
        writeMessage({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: `Message exceeds max frame size (${MAX_BUFFER_BYTES} bytes).` },
        });
      }
      return;
    }

    if (nlIdx > MAX_BUFFER_BYTES) {
      buffer = buffer.subarray(nlIdx + 1);
      writeMessage({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: `Message exceeds max frame size (${MAX_BUFFER_BYTES} bytes).` },
      });
      continue;
    }

    const lineBuf = buffer.subarray(0, nlIdx);
    buffer = buffer.subarray(nlIdx + 1);
    const line = lineBuf.toString('utf8').trim();
    if (!line) continue;
    try {
      const msg = JSON.parse(line);
      dispatchParsedMessage(msg);
    } catch (err) {
      writeMessage({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: sanitizeString(err?.message || 'Parse error') },
      });
    }
  }
}

process.stdin.on('data', (chunk) => {
  buffer = Buffer.concat([buffer, chunk]);
  drainBuffer();
});

process.stdin.on('end', () => {
  stdinEnded = true;
  maybeExitOnDrain();
});
