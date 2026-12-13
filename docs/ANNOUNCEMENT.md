# plotloop · Orca × 纳米 Work：让小纳一句话调度多机多 Agent

## 一句话定位

对纳米 Work（小纳）说一句话，就能让你电脑上、甚至另一台电脑上的 Codex、Claude Code、Antigravity、Cursor 一起干活，并且互相检查。

## 三个亮点

1. **多机多 Agent，一套命令**：本机和 Orca 已配对的远端电脑（macOS、Windows、Linux）统一探测、统一派发、统一急停，也提供 13 个 MCP 工具给任何 MCP 客户端使用。
2. **创审分离**：一个 Agent 写，另一个只读 Agent 独立审查，中间用 SHA-256 锁定产物，防止审查期间被改动。
3. **安全默认 + 可视化**：沙箱白名单、敏感目录硬拦截、凭据隔离、输出脱敏；单文件零 CDN 的 Mission Board 一眼看清各节点与任务进展。

## 怎么装（任选其一）

**发给小纳一句话：**

> 帮我把这个开源多 Agent 协同插件仓库 `https://github.com/granken/plotloop-Orca-nami` 安装到本机用户目录下的 `Developer/nami-orca-bridge`。进入仓库，运行 `node scripts/install.mjs --json`，然后用 `node bin/nami-orca.mjs` 分别执行 `plugin status --json`、`plugin doctor --json` 和 `matrix --json`。告诉我安装状态、已识别的本机 Agent，以及下一条可以运行的命令。

**macOS / Linux：**

```bash
git clone 'https://github.com/granken/plotloop-Orca-nami.git' "$HOME/Developer/nami-orca-bridge" && cd "$HOME/Developer/nami-orca-bridge" && bash ./install.sh
```

**Windows（PowerShell）：**

```powershell
$dest = Join-Path $HOME 'Developer\nami-orca-bridge'; git clone 'https://github.com/granken/plotloop-Orca-nami.git' $dest; if ($LASTEXITCODE -eq 0) { Set-Location -ErrorAction Stop $dest; node ./scripts/install.mjs }
```

前置环境：Node.js 20 或更高。安装后运行 `nami-orca plugin doctor --json` 做体检。

## 适用场景

- 让两个不同模型的 Agent 一写一审，交付更可靠的代码或文档。
- 在一台电脑上调度另一台电脑上的 Agent（如 Mac 派活给 Windows 上的 Codex）。
- 团队想统一查看各节点、各 Agent 的能力和进展。

## 注意事项

- 目前在 macOS 和 Windows 上做过真机验证；Linux 为兼容支持。
- 没有安装 Orca 时进入「CLI + MCP 就绪模式」，本机 Agent 仍可使用，Orca 节点和终端工具需要对应运行时。
- 零外部依赖，不上传任何数据；凭据仅以 `0600` 权限保存在本机。

## 许可证

MIT
