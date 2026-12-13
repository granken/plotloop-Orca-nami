param(
  [Parameter(ValueFromRemainingArguments = $true)]
  [string[]]$InstallerArgs
)

$ErrorActionPreference = 'Stop'
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

$nodeCmd = Get-Command node -ErrorAction SilentlyContinue
if (-not $nodeCmd) {
  Write-Error "未检测到 Node.js，请先安装 Node.js >= 20.0.0（https://nodejs.org/）后重试。"
  exit 1
}

$nodeMajor = [int](& node -p "Number(process.versions.node.split('.')[0])")
if ($nodeMajor -lt 20) {
  $nodeVer = & node -v
  Write-Error "当前 Node.js 版本过低 ($nodeVer)，需要 Node.js >= 20.0.0。"
  exit 1
}

& node (Join-Path $ScriptDir "scripts\install.mjs") @InstallerArgs
exit $LASTEXITCODE
