#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if ! command -v node >/dev/null 2>&1; then
  echo "❌ 未检测到 Node.js，请先安装 Node.js >= 20.0.0（https://nodejs.org/）后重试。" >&2
  exit 1
fi

NODE_MAJOR="$(node -p "Number(process.versions.node.split('.')[0])" 2>/dev/null || echo 0)"
if [ "$NODE_MAJOR" -lt 20 ]; then
  echo "❌ 当前 Node.js 版本过低（$(node -v)），需要 Node.js >= 20.0.0。" >&2
  exit 1
fi

exec node "$SCRIPT_DIR/scripts/install.mjs" "$@"
