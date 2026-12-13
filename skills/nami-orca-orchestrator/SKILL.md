---
name: nami-orca-orchestrator
description: 通过本机 `nami-orca` 插件控制器、CLI 与 stdio MCP（v0.3.1，13 个工具）安全编排无头隔离 `orcad` 守护进程、四大主力 Agent（Codex / Claude Code / Antigravity / Cursor）及多节点 Orca Mesh 跨端协同，支持插件一键启停体检、100% 矩阵识别、统一流式调度、「创审分离」交付、跨端节点管理与历史检索、跨端 NamiWork / Agent 派单与 5 秒急停，以及零外部依赖的可视化 Mission Board 看板渲染。当用户要求启停多 Agent 协同插件、查看多节点 Mesh 拓扑、跨端派单或查询历史、渲染协同看板，或在沙箱内执行创审分离开发审查时触发。
---

# Nami-Orca Multi-Agent Orchestrator（`orca-driver` 插件 v0.3.1）

本机已部署 `nami-orca`（`~/.local/bin/nami-orca`）与 stdio MCP 服务 `nami-orca-mcp`（`~/.local/bin/nami-orca-mcp`），由插件清单 `plugin-manifest.json`（插件 ID `orca-driver`，版本 `0.3.1`）统一纳管隔离无头 `orcad` 守护进程、四大主力 Agent 协同矩阵、多节点 Orca Mesh 跨端调度与可视化任务看板。

## 安全护栏与隔离红线（强制）
- **无头 `orcad` 进程隔离**：仅使用 `ORCA_USER_DATA=~/.namiwork/plugins/orca-driver/user-data` 与 `--bind 127.0.0.1 --refuse-public --port 0 --json`，严禁触碰或停止主 `Orca.app`（`6768` 端口及默认 profile）。
- **零凭据泄露**：任何 pairing code / token / Cookie 仅以 `0600` 权限保存在 `~/.namiwork/plugins/orca-driver/state/daemon.json` 与 `peers.json`，绝不输出到 stdout、CLI JSON、日志、HTML 看板或 Git 文件；所有输出与 HTML 看板均经过统一脱敏与泄露审计。
- **白名单与防注入护栏**：所有文件操作受 `realpath` 白名单限制（默认沙箱 `~/Developer/nami-orca-bridge-sandbox`，可通过 `NAMI_ORCA_SANDBOX_ROOT` 覆盖），硬性拦截 `~/.ssh`、`~/.aws`、`~/.gnupg`、`~/.xiaona`、`~/.namiwork`、`/etc`、`.env`、`.key`、`.pem` 与符号链接逃逸；跨端命令统一采用 POSIX 单引号转义或 PowerShell UTF-16LE `-EncodedCommand` 编码防注入。
- **创审分离与急停**：Checker 及 `--read-only` 跨端任务强制只读执行，桥接层自动比对目录前后 SHA-256；守护进程关停 `<= 3s`，本机及跨端任务急停 `<= 5s`。

## 一、插件一键开关生命周期命令

1. **一键启用（拉起隔离无头 `orcad` + 挂载 Skill/MCP 软链）**
   ```bash
   nami-orca plugin enable --json
   ```
2. **一键查看插件状态（脱敏 JSON）**
   ```bash
   nami-orca plugin status --json
   ```
3. **一键全面体检（10 项指标：隔离无冲突、`0600` 权限、脱敏审计、白名单护栏、4/4 Agent 矩阵、最近 10 次任务稳定性）**
   ```bash
   nami-orca plugin doctor --json
   ```
4. **一键停用（终止在途子任务 + `<= 3s` 关停无头 `orcad` + 卸载 Skill 软链 + 核验 0 孤儿进程）**
   ```bash
   nami-orca plugin disable --json
   ```

## 二、四大主力 Agent 矩阵与统一流式调度命令

1. **四大主力 Agent 100% 自动探测（`orca_agent_matrix`）**
   ```bash
   nami-orca matrix --json
   ```
2. **查看本机 Orca 舰队总览（`orca_fleet_status`）**
   ```bash
   nami-orca fleet
   ```
3. **创审分离流水线（`orca_maker_checker_pipeline`，推荐首选）**
   ```bash
   nami-orca pipeline \
     --workspace ~/Developer/nami-orca-bridge-sandbox \
     --artifact index.html \
     --maker-prompt '<给主创 Agent 的开发需求>' \
     --checker-prompt '<可选：给独立只读审查方的检查清单>'
   ```
4. **单 Agent 流式派单（`orca_dispatch_agent`，支持 `codex | claude | antigravity | cursor`）**
   ```bash
   nami-orca dispatch --agent codex --workspace ~/Developer/nami-orca-bridge-sandbox --prompt '<任务>' --artifact index.html
   ```
   台账自动记录 `events[]` 生命周期：`queued -> running -> progress -> completed | cancelled | failed`。
5. **查询运行台账与产物哈希（`orca_query_run`）**
   ```bash
   nami-orca query --run-id <bridgeRunId>
   ```
6. **多轮追问（`orca_ask_followup`）**
   ```bash
   nami-orca followup --run-id <bridgeRunId> --prompt '<追问内容>'
   ```
7. **5 秒急停（`orca_stop_run`）**
   ```bash
   nami-orca stop --run-id <bridgeRunId>
   ```

## 三、多节点 Mesh 拓扑、跨端协同与可视化看板（Phase 2）

1. **多节点 Mesh 拓扑探测（`orca_mesh_topology`）**
   ```bash
   nami-orca mesh status --json
   ```
   自动汇总本机节点、已配对 Orca 远端环境与 `0600` 自定义无头 `orcad` 节点，输出在线状态、延迟、NamiWork 就绪态及各节点 Agent 能力画像。
   - 远端节点的 NamiWork 就绪态由**真实探测远端 `namiwork` CLI** 得出（在远端 Orca 终端里执行固定只读探测命令，读完即关闭终端），
     不再依赖 Orca `agent installed` 名册里是否有 `namiwork` 条目；结果体现在 `namiwork.installed/ready/binaryPath/version/probeNote`，
     `namiworkRosterAgent` 保留名册口径供对照。Windows 探测走 `cmd.exe /c`（组策略可能封禁 `powershell.exe`）。
   - 探测结果按节点缓存 120 秒；`--no-remote-namiwork-probe` 可跳过远端探测（只按名册判定）。
2. **自定义 Peer 节点注册与探活（`0600` 凭据引用）**
   ```bash
   nami-orca peer list --json
   nami-orca peer add --name <nodeName> --endpoint <ws://...> --pairing-code-ref <file:/path/to/daemon.json|env:VAR> [--platform <darwin|win32|linux>] [--default-cwd <dir>] --json
   nami-orca peer probe [--node <nodeName>] --json
   nami-orca peer remove --name <nodeName> --json
   ```
3. **跨端纳米 Work 会话与执行台账只读检索（`nami_peer_history`）**
   ```bash
   nami-orca peer history --node <local|peerName|all> --limit 20 [--query '<关键词>'] --json
   ```
4. **跨端安全派单（`nami_peer_dispatch`，支持 `namiwork | codex | claude | antigravity | cursor`）**
   ```bash
   nami-orca peer dispatch \
     --node <local|peerName> \
     --target <namiwork|codex|claude|antigravity|cursor> \
     --prompt '<任务说明>' \
     --cwd ~/Developer/nami-orca-bridge-sandbox \
     [--read-only] [--model <id>] [--artifact <relPath>] [--timeout 240] [--background] --json
   ```
   前台派单完成后自动刷新可视化任务看板，并校验模型零降级元数据（`modelMeta`）与只读目录 SHA-256 完整性。
   - 远端 Orca 环境节点的 `platform` 由该节点已注册仓库路径推断（`C:\...` → `win32`、`/Users/...` → `darwin`），Windows 路径不再被当作 POSIX 拒绝；
     未显式传 `--cwd` 时自动使用该节点自己的默认工作区（首个已注册仓库路径），因为本机沙箱路径在远端并不存在。
   - Windows 远端派单仍使用 PowerShell `-EncodedCommand` 编码；若目标机封禁了 `powershell.exe`，派单会失败（就绪探测不受影响）。
5. **跨端 5 秒急停（`nami_peer_stop`）**
   ```bash
   nami-orca peer stop --run <bridgeRunId> [--max-wait-ms 4500] --json
   ```
6. **可视化任务看板渲染（`orca_render_mission_board`）**
   ```bash
   nami-orca board render [--out ~/.namiwork/plugins/orca-driver/state/mission-board.html] [--history-limit 50] --json
   ```
   生成零外部 CDN 依赖的单文件响应式 HTML（默认输出到插件私有状态目录 `~/.namiwork/plugins/orca-driver/state/mission-board.html`，可通过 `ORCA_DRIVER_STATE_DIR` 或 `--out` 覆盖，不污染仓库内的 `ui/mission-board.html` 示例模板），内置深浅色切换与严格零泄露审计，包含四大视图：
   - **Mesh Topology**：多节点拓扑连通性、延迟与来源状态；
   - **Capability Atlas**：Nami Pro / Nami Max / Codex / Claude / Antigravity / Cursor 能力图谱；
   - **Swimlane**：跨节点任务流式泳道与事件时间线；
   - **跨端纳米 Work 会话与执行台账检索**：支持跨节点历史聚合检索与状态过滤。

## 四、Stdio MCP 工具清单（共 13 个）
- **Phase 0 / Phase 1（8 个）**：`orca_fleet_status`、`orca_dispatch_agent`、`orca_query_run`、`orca_ask_followup`、`orca_stop_run`、`orca_maker_checker_pipeline`、`orca_plugin_status`、`orca_agent_matrix`。
- **Phase 2（5 个）**：`orca_mesh_topology`、`nami_peer_history`、`nami_peer_dispatch`、`nami_peer_stop`、`orca_render_mission_board`。

## 输出要求
调用插件控制、跨端协同或看板渲染命令完成后，务必基于脱敏 JSON 准确汇报关键运行态指标（如 `enabled`、`daemon.pid`/`port`/`stateFileMode`、`agentMatrix.identificationRatePct`、`summary.onlineNodes`、`bridgeRunId`、`node`/`target`/`terminalHandle`、`verdict`、`artifacts[].sha256`、`integrity.unchanged`、`boardOutputPath`、`leakedSecrets`），绝不输出任何敏感凭据。
