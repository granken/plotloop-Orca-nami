# nami-orca-bridge（`orca-driver` 插件 v0.3.1）

零外部依赖的纯 Node.js ESM 桥接与桌面插件控制器：让**纳米 Work（小纳）**用一句自然语言，安全编排本机与跨电脑的 **Codex / Claude Code / Antigravity / Cursor / 纳米 Work** 多 Agent 协同、隔离无头 `orcad` 守护进程、「创审分离（Maker-Checker）」交付流水线，以及零外部 CDN 的可视化任务指挥看板（Mission Board）。

---

## 这是什么

> **一句话**：对纳米 Work（小纳）说一句话，就能让你电脑上、甚至另一台电脑上的 Codex / Claude Code / Antigravity / Cursor 一起干活，并且互相检查。

**解决的问题**

- 手里有好几个 Agent、好几台电脑，每个都要手动切换、复制粘贴任务，进度散落各处。
- 让 Agent 自己写、自己审，容易放过问题；想要「一个写、另一个独立审」，却缺少可信的流程。
- 担心 Agent 乱读乱写：密钥目录、`.env`、符号链接绕过，都是真实风险。

**怎么解决**

1. **统一调度**：通过 CLI 和 13 个 MCP 工具，让小纳或任何 MCP 客户端派发、查询、续问、急停各类 Agent 任务，本机与已配对的远端电脑用同一套命令。
2. **创审分离**：主创 Agent 产出 → 自动计算 SHA-256 → 另一个只读 Agent 独立审查 → 再次核验目录摘要，防止「审查期间产物被改」。
3. **安全默认**：沙箱白名单、敏感目录硬拦截、凭据 `0600` 隔离、输出自动脱敏、5 秒内急停；隔离的无头 `orcad`，不影响你正在用的 Orca。
4. **一眼看清**：单文件、零 CDN 的 Mission Board，展示各节点、各 Agent 的能力和任务进展。

**适合谁**：已经在用 Orca 和纳米 Work，想让多个 Agent、多台电脑协同交付的个人和团队。只有一台电脑、没有 Orca 也能装，会进入「CLI + MCP 就绪模式」。

**不是什么**：它不替代 Orca 或纳米 Work，只是它们之间的桥；零外部 npm 依赖，不上传任何数据。

---

## 极速上手：两种一键安装方式

前置环境：**Node.js >= 20.0.0**（检查命令：`node -v`）。

### 方式 A：发一句话给「纳米 Work（小纳）」自动安装（推荐，零门槛）

直接把下面这段话复制发给本机纳米 Work（小纳），小纳会自动克隆仓库、执行跨平台安装脚本并汇报体检结果：

> 帮我把这个开源多 Agent 协同插件仓库 `https://github.com/granken/plotloop-Orca-nami` 安装到本机用户目录下的 `Developer/nami-orca-bridge`。进入仓库，运行 `node scripts/install.mjs --json`，然后用 `node bin/nami-orca.mjs` 分别执行 `plugin status --json`、`plugin doctor --json` 和 `matrix --json`。告诉我安装状态、已识别的本机 Agent，以及下一条可以运行的命令。

*(如果小纳提示 `~/.local/bin` 尚未加入 `PATH`，按小纳返回的一行提示配置后重启终端即可。)*

### 方式 B：终端一行命令安装（macOS / Linux / Windows）

#### macOS / Linux
```bash
git clone 'https://github.com/granken/plotloop-Orca-nami.git' "$HOME/Developer/nami-orca-bridge" && cd "$HOME/Developer/nami-orca-bridge" && bash ./install.sh
```

#### Windows（PowerShell）
```powershell
$dest = Join-Path $HOME 'Developer\nami-orca-bridge'; git clone 'https://github.com/granken/plotloop-Orca-nami.git' $dest; if ($LASTEXITCODE -eq 0) { Set-Location -ErrorAction Stop $dest; node ./scripts/install.mjs }
```

安装后的入口为 `nami-orca.ps1` 与 `nami-orca-mcp.ps1`。在其他终端可从仓库执行 `node bin/nami-orca.mjs`。

#### 跨平台通用（任意终端）
```bash
npm run install:plugin
```

#### 卸载（安全保留用户数据；如需彻底清空可追加 `--purge`）
```bash
# macOS / Linux
bash ./install.sh --uninstall

# Windows PowerShell
.\install.ps1 --uninstall

# 或跨平台通用
npm run uninstall:plugin
```

> **说明**：如果未检测到 Orca 的无头运行时，安装器会提示并进入「CLI + MCP 就绪模式」。已安装且通过体检的本机 Agent 仍可使用，Orca 节点与终端工具需要相应运行时。

---

## 核心能力一览

- **零外部 npm 依赖**：仅使用 Node.js >= 20 标准库，无需 `npm install`，clone 即可直接安装与运行。
- **隔离无头 `orcad` 守护进程**：使用专属 `ORCA_USER_DATA=~/.namiwork/plugins/orca-driver/user-data` 与 `--bind 127.0.0.1 --refuse-public --port 0 --json`，主 Orca 与插件使用独立的用户数据目录和监听端口。
- **四大主力 Agent 矩阵 + 多端 Mesh 互通**：自动探测本机与远端节点的 `Codex`、`Claude Code`、`Antigravity`、`Cursor` 以及远端真实 `namiwork` CLI（支持 macOS、Linux 和 Windows）。
- **创审分离（Maker-Checker）+ 防篡改校验**：主创 Agent 写代码/产物 → 自动计算 SHA-256 → 独立只读审查 Agent 质检 → 二次核验扫描范围内的目录摘要。
- **纵深安全护栏**：`realpath` 沙箱白名单防符号链接逃逸、硬拦截 `~/.ssh` / `~/.aws` / `~/.gnupg` / `~/.namiwork` / `/etc` / `.env` / `*.key` / `*.pem`、凭据 `0600` 隔离存储、POSIX 单引号与 PowerShell Base64 `-EncodedCommand` 防注入、输出与 HTML 看板的凭据检测、本机和跨端急停。
- **零 CDN 可视化指挥看板（Mission Board）**：默认输出到插件私有状态目录 `~/.namiwork/plugins/orca-driver/state/mission-board.html`（不污染 Git 仓库），支持深浅色切换与桌面/移动端响应式预览。仓库内 [`ui/mission-board.html`](ui/mission-board.html) 为 100% 虚构示例预览页。

---

## 安装后 30 秒验证

```bash
# 1. 查看本机 4 大主力 Agent 识别矩阵
nami-orca matrix --json

# 2. 查看多节点 Mesh 拓扑（本机 + 已配对 Orca 环境 + 自定义 Peer）
nami-orca mesh status --json

# 3. 渲染可视化任务看板到插件私有状态目录（不会修改仓库文件）
nami-orca board render --json
```

如已安装 Orca 桌面端，可进一步运行一键全面体检（10 项安全与健康指标）：

```bash
nami-orca plugin doctor --json
```

---

## MCP 工具清单（共 13 个 stdio 工具）

MCP 使用标准 JSON-RPC stdio。在 Windows 的 MCP 客户端中，将已安装 `plugin-manifest.json` 的 `mcp.command` 和 `mcp.args` 直接填入服务器配置。macOS 和 Linux 也可直接运行 `~/.local/bin/nami-orca-mcp`。

| 分类 | 工具名称 | 说明 |
|---|---|---|
| 插件与矩阵 | `orca_plugin_status` | 查看隔离无头 `orcad` 守护进程、Skill/MCP 挂载与 10 项体检状态 |
| 插件与矩阵 | `orca_agent_matrix` | 自动探测本机 Codex / Claude Code / Antigravity / Cursor 就绪态 |
| 本机编排 | `orca_fleet_status` | 探查本机 Orca 舰队与可用执行器 |
| 本机编排 | `orca_dispatch_agent` | 在受控沙箱内向指定 Agent 派发单任务（含统一事件流 `events[]`） |
| 本机编排 | `orca_maker_checker_pipeline` | 启动「主创编码 + SHA-256 锁定 + 独立只读质检」创审分离流水线 |
| 本机编排 | `orca_query_run` | 查询运行台账、产物哈希与事件轨迹 |
| 本机编排 | `orca_ask_followup` | 续问本机 Agent 的原会话 |
| 本机编排 | `orca_stop_run` | `<= 5s` 优雅/强制急停运行中的任务进程树 |
| 多端 Mesh | `orca_mesh_topology` | 汇总本机 + 已配对 Orca 环境 + 自定义 `0600` Peer 拓扑与能力画像 |
| 多端 Mesh | `nami_peer_history` | 跨节点只读检索脱敏后的纳米 Work 会话与执行台账 |
| 多端 Mesh | `nami_peer_dispatch` | 跨节点安全派发 `namiwork / codex / claude / antigravity / cursor` 任务 |
| 多端 Mesh | `nami_peer_stop` | `<= 5s` 跨节点急停远端终端与进程 |
| 可视化看板 | `orca_render_mission_board` | 渲染零 CDN 深浅色响应式 Mission Board HTML 并执行零泄露审计 |

---

## 多电脑协同（Orca Mesh）使用指南

支持两种多机互联方式，均自动发现并统一展示在 `nami-orca mesh status --json` 与 Mission Board 中：

### 方式 1：直接使用 Orca 已配对环境（推荐）
在 Orca 中完成两台电脑配对后，无需额外配置，`nami-orca` 会自动发现远端节点、根据远端仓库路径自动推断操作系统（`darwin` / `win32` / `linux`）和默认工作目录，并实时探测远端是否安装了 `namiwork` CLI：

```bash
# 查看跨机拓扑（含远端 namiwork CLI 真实探测结果）
nami-orca mesh status --json

# 派发只读任务到远端节点（未传 --cwd 时自动使用远端节点默认工作区）
nami-orca peer dispatch \
  --node <远端节点名> \
  --target namiwork \
  --prompt '检查当前工作区环境并输出摘要' \
  --read-only --json

# 跨节点只读检索历史记录
nami-orca peer history --node all --limit 20 --json
```

### 方式 2：手动注册自定义无头 `orcad` Peer（`0600` 凭据隔离）
```bash
# 推荐使用文件引用或环境变量引用，避免在终端历史中留下明文 pairing code
nami-orca peer add \
  --name studio-mac \
  --endpoint ws://127.0.0.1:16768 \
  --pairing-code-ref file:/path/to/daemon.json \
  --platform darwin \
  --default-cwd /Users/dev/sandbox \
  --json

nami-orca peer probe --node studio-mac --json
```

---

## 可视化任务指挥看板（Mission Board）

执行以下命令会在插件私有状态目录生成零外部 CDN 依赖的单文件 HTML（内置暗黑/浅色主题切换、能力图谱筛选、泳道流向与跨端历史检索）：

```bash
nami-orca board render --json
# 默认输出：~/.namiwork/plugins/orca-driver/state/mission-board.html
# 可通过环境变量 ORCA_DRIVER_STATE_DIR 或参数 --out <path> 自定义输出路径
```

直接用浏览器打开输出的 `mission-board.html` 即可查看。每次 `peer dispatch` 前台任务完成也会自动刷新该私有状态看板，**绝不污染 Git 仓库内的 [`ui/mission-board.html`](ui/mission-board.html) 示例文件**。

---

## 环境变量与目录约定

| 环境变量 | 默认值 | 用途 |
|---|---|---|
| `ORCA_DRIVER_PLUGIN_DIR` | `~/.namiwork/plugins/orca-driver` | 插件安装根目录 |
| `ORCA_DRIVER_STATE_DIR` | `~/.namiwork/plugins/orca-driver/state` | 私有状态目录（`0700`），存放 `daemon.json`、`peers.json` 与默认运行时 `mission-board.html` |
| `NAMI_ORCA_SANDBOX_ROOT` | `~/Developer/nami-orca-bridge-sandbox` | 默认允许读写的沙箱白名单根目录 |
| `NAMI_ORCA_STATE_DIR` | 私有状态目录下的 `bridge-ledger` | 执行台账目录。老版本台账可用此变量指定原来的 `<repo>/.bridge-state` |
| `ORCAD_RUNTIME_BIN` / `ORCAD_ENTRY_SCRIPT` | 自动查找安装包的无头组件 | 自定义运行时和入口。独立 `orcad` 可执行文件只需设置运行时路径 |
| `ORCA_APP_RESOURCES_DIR` | 按系统和 CLI 安装位置查找 | 指定 Orca 的 `resources` 目录，可用于自定义安装或已解包的 AppImage |

---

## 开发与测试

```bash
# 离线零外部依赖发布门禁测试（安全护栏、MCP 闭环 Schema、跨平台 PowerShell Base64、远程探针、隔离 HOME 安装卸载）
npm test

# 本机实机联调测试（需已安装 Orca.app 与本机 Codex / Antigravity 等 Agent）
npm run test:live
```

## License

[MIT](LICENSE)
