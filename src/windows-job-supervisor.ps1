param(
  [Parameter(Mandatory=$true)][ValidateSet('run','stop','observe')][string]$Action,
  [Parameter(Mandatory=$true)][ValidatePattern('^[a-zA-Z0-9_-]{1,128}$')][string]$LaunchId,
  [Parameter(Mandatory=$true)][string]$StateFile,
  [int]$SupervisorPid,
  [int]$Port,
  [long]$Deadline
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$OutputEncoding = [Console]::OutputEncoding
$jobName = 'Local\NamiOrcaBridge_' + $LaunchId
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class NamiJob {
    [StructLayout(LayoutKind.Sequential)]
    struct BasicLimits {
        public long PerProcessTime, PerJobTime;
        public uint Flags;
        public UIntPtr MinWorkingSet, MaxWorkingSet;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass, SchedulingClass;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct ExtendedLimits {
        public BasicLimits Basic;
        public ulong ReadOps, WriteOps, OtherOps, ReadBytes, WriteBytes, OtherBytes;
        public UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Accounting {
        public long UserTime, KernelTime, PeriodUserTime, PeriodKernelTime;
        public uint PageFaults, TotalProcesses, ActiveProcesses, TerminatedProcesses;
    }

    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    public static extern IntPtr CreateJobObject(IntPtr attributes, string name);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    public static extern IntPtr OpenJobObject(uint access, bool inherit, string name);
    [DllImport("kernel32.dll")]
    public static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool SetInformationJobObject(IntPtr job, int kind, ref ExtendedLimits limits, uint size);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool QueryInformationJobObject(IntPtr job, int kind, out Accounting accounting, uint size, IntPtr returned);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool TerminateJobObject(IntPtr job, uint exitCode);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool IsProcessInJob(IntPtr process, IntPtr job, out bool member);
    [DllImport("kernel32.dll")]
    public static extern bool CloseHandle(IntPtr handle);

    public static bool Configure(IntPtr job) {
        var limits = new ExtendedLimits();
        limits.Basic.Flags = 0x2000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        return SetInformationJobObject(job, 9, ref limits, (uint)Marshal.SizeOf(typeof(ExtendedLimits)));
    }
    public static bool? HasMember(IntPtr job, int pid) {
        if (pid <= 0) return null;
        var process = OpenProcess(0x1000, false, pid);
        if (process == IntPtr.Zero) return Marshal.GetLastWin32Error() == 87 ? (bool?)false : null;
        try {
            bool member;
            return IsProcessInJob(process, job, out member) ? (bool?)member : null;
        } finally { CloseHandle(process); }
    }
    public static uint CountProcesses(IntPtr job) {
        Accounting data;
        if (!QueryInformationJobObject(job, 1, out data, (uint)Marshal.SizeOf(typeof(Accounting)), IntPtr.Zero))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        return data.ActiveProcesses;
    }
}
'@

function Write-JobReceipt([string]$Kind, [string]$Value = $LaunchId) {
  $dest = $StateFile + '.' + $Kind
  if ([IO.File]::Exists($dest)) {
    if ($Kind -ne 'admission' -and [IO.File]::ReadAllText($dest) -cne $Value) { throw 'Windows Job receipt identity mismatch.' }
    return
  }
  $tmp = $dest + '.' + [Guid]::NewGuid().ToString('N')
  try {
    [IO.File]::WriteAllText($tmp, $Value, [Text.UTF8Encoding]::new($false))
    try { [IO.File]::Move($tmp, $dest) }
    catch [IO.IOException] {
      if (-not [IO.File]::Exists($dest) -or ($Kind -ne 'admission' -and [IO.File]::ReadAllText($dest) -cne $Value)) { throw }
    }
  } finally {
    if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) }
  }
}

if ($Action -eq 'run') {
  $job = [NamiJob]::CreateJobObject([IntPtr]::Zero, $jobName)
  $createError = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
  if ($job -eq [IntPtr]::Zero -or $createError -eq 183) {
    if ($job -ne [IntPtr]::Zero) { [void][NamiJob]::CloseHandle($job) }
    throw 'Could not create a unique Windows Job Object.'
  }
  if (-not [NamiJob]::Configure($job) -or -not [NamiJob]::AssignProcessToJobObject($job, [NamiJob]::GetCurrentProcess())) {
    [void][NamiJob]::CloseHandle($job)
    throw 'Could not attach the supervisor to the Windows Job Object.'
  }
  $admitted = ${LaunchId} + ':admitted:' + $PID + ':' + ([Diagnostics.Process]::GetCurrentProcess()).SessionId
  Write-JobReceipt 'admission' $admitted
  if ([IO.File]::ReadAllText($StateFile + '.admission') -cne $admitted) {
    exit 2
  }
  # Keep the handle open until this supervisor exits. The Node runner receives
  # the executable and all caller arguments through encoded environment data.
  & $env:NAMI_ORCA_JOB_NODE (Join-Path $PSScriptRoot 'windows-job-runner.mjs')
  $runnerExit = $LASTEXITCODE
  # The only remaining member must be this supervisor. The process stays
  # stoppable if the runner left descendants that have not yet exited.
  while ([NamiJob]::CountProcesses($job) -gt 1) { Start-Sleep -Milliseconds 40 }
  exit $runnerExit
}

if ($Action -eq 'stop') {
  if (([DateTimeOffset]::UtcNow).ToUnixTimeMilliseconds() -ge $Deadline) { exit 2 }
  Write-JobReceipt 'admission' (${LaunchId} + ':cancelled')
}
if (-not [IO.File]::Exists($StateFile + '.admission')) {
  if ($Action -eq 'observe') { Write-Output '{"leader":null,"tree":null}'; exit 0 }
  throw 'Missing Windows Job admission state.'
}
$admission = [IO.File]::ReadAllText($StateFile + '.admission')
if ($admission -ceq (${LaunchId} + ':cancelled')) {
  # The receipt blocks a pending admission. Its presence alone cannot establish
  # absence if the original admission record was lost while the job was live.
  $cancelledJob = [NamiJob]::OpenJobObject(4, $false, $jobName)
  $cancelledOpenError = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
  $jobAbsent = $cancelledJob -eq [IntPtr]::Zero -and $cancelledOpenError -eq 2
  if ($cancelledJob -ne [IntPtr]::Zero) {
    try { $jobAbsent = [NamiJob]::CountProcesses($cancelledJob) -eq 0 }
    finally { [void][NamiJob]::CloseHandle($cancelledJob) }
  }
  $supervisorAbsent = $SupervisorPid -le 0 -or -not (Get-Process -Id $SupervisorPid -ErrorAction SilentlyContinue)
  if ($jobAbsent -and $supervisorAbsent) {
    if ($Action -eq 'observe') { Write-Output '{"leader":false,"tree":false}' }
    else { Write-JobReceipt 'stopped'; Write-Output '{"stopped":true,"alreadyStopped":true}' }
  } elseif ($Action -eq 'observe') { Write-Output '{"leader":null,"tree":null}' }
  else { throw 'Cannot verify Windows Job absence without its admission evidence.' }
  exit 0
}
$admissionPattern = '^' + [regex]::Escape($LaunchId) + ':admitted:([1-9][0-9]*):([0-9]+)$'
$admissionMatch = [regex]::Match($admission, $admissionPattern)
if (-not $admissionMatch.Success) { throw 'Unknown Windows Job admission state.' }
$admittedPid = [int]$admissionMatch.Groups[1].Value
$admittedSession = [int]$admissionMatch.Groups[2].Value
if (($SupervisorPid -gt 0 -and $SupervisorPid -ne $admittedPid) -or
    ($admittedSession -ne ([Diagnostics.Process]::GetCurrentProcess()).SessionId)) {
  throw 'Windows Job admission does not match the supervisor and logon session.'
}

if ($Action -eq 'observe') {
  $job = [NamiJob]::OpenJobObject(4, $false, $jobName)
  $openError = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
  if ($job -eq [IntPtr]::Zero) {
    if ($openError -eq 2 -and -not (Get-Process -Id $admittedPid -ErrorAction SilentlyContinue)) {
      Write-Output '{"leader":false,"tree":false}'
    } else {
      Write-Output '{"leader":null,"tree":null}'
    }
  } else {
    try {
      $leader = $null
      $tree = $null
      $listener = $null
      try { $leader = [NamiJob]::HasMember($job, $admittedPid) } catch {}
      try { $tree = [NamiJob]::CountProcesses($job) -gt 0 } catch {}
      if ($Port -gt 0) {
        try {
          $endpoints = @(Get-NetTCPConnection -State Listen -LocalPort $Port -LocalAddress '127.0.0.1')
          if ($endpoints.Count -gt 0) {
            $listener = @($endpoints | Where-Object { [NamiJob]::HasMember($job, $_.OwningProcess) -ne $true }).Count -eq 0
          }
        } catch {}
      }
      @{ leader = $leader; tree = $tree; listener = $listener } | ConvertTo-Json -Compress
    } finally { [void][NamiJob]::CloseHandle($job) }
  }
  exit 0
}

do {
  if (([DateTimeOffset]::UtcNow).ToUnixTimeMilliseconds() -ge $Deadline) { exit 2 }
  $job = [NamiJob]::OpenJobObject(0x000C, $false, $jobName) # QUERY | TERMINATE
  $openError = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
  if ($job -ne [IntPtr]::Zero) {
    try {
      $active = [NamiJob]::CountProcesses($job)
      if ($active -eq 0 -and ([DateTimeOffset]::UtcNow).ToUnixTimeMilliseconds() -lt $Deadline) {
        Write-JobReceipt 'stopped'
        Write-Output '{"stopped":true,"alreadyStopped":true}'
        exit 0
      }
      if ($active -gt 0 -and ([DateTimeOffset]::UtcNow).ToUnixTimeMilliseconds() -lt $Deadline) {
        if (-not [NamiJob]::TerminateJobObject($job, 130)) { throw 'Windows Job Object termination failed.' }
        do {
          if (([DateTimeOffset]::UtcNow).ToUnixTimeMilliseconds() -ge $Deadline) { exit 2 }
          if ([NamiJob]::CountProcesses($job) -eq 0) {
            Write-JobReceipt 'stopped'
            Write-Output '{"stopped":true,"alreadyStopped":false}'
            exit 0
          }
          $remaining = $Deadline - ([DateTimeOffset]::UtcNow).ToUnixTimeMilliseconds()
          if ($remaining -gt 0) { Start-Sleep -Milliseconds ([Math]::Min(20, $remaining)) }
        } while (([DateTimeOffset]::UtcNow).ToUnixTimeMilliseconds() -lt $Deadline)
        exit 2
      }
    } finally { [void][NamiJob]::CloseHandle($job) }
  } elseif ($openError -eq 2 -and -not (Get-Process -Id $admittedPid -ErrorAction SilentlyContinue)) {
    # In the creating session a named, admitted job disappears only after it is destroyed.
    # https://learn.microsoft.com/en-us/windows/win32/api/jobapi2/nf-jobapi2-createjobobjectw
    Write-JobReceipt 'stopped'
    Write-Output '{"stopped":true,"alreadyStopped":true}'
    exit 0
  } elseif ($openError -ne 2) {
    throw 'Could not open the recorded Windows Job Object.'
  }
  $remaining = $Deadline - ([DateTimeOffset]::UtcNow).ToUnixTimeMilliseconds()
  if ($remaining -gt 0) { Start-Sleep -Milliseconds ([Math]::Min(20, $remaining)) }
} while (([DateTimeOffset]::UtcNow).ToUnixTimeMilliseconds() -lt $Deadline)
exit 2
