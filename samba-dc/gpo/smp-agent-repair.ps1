# SMP baseline startup script (written by samba-dc/gpo.py; do not edit: SMP replaces it).
# Makes sure the SMP agent service ("SMPAgent") exists and runs:
#   - running: nothing to do;
#   - installed but stopped (or disabled): start it;
#   - missing, or installed but its program file is gone (e.g. the power failed in the
#     moment an update swaps the files): download smp-agent.exe from the SMP server (https,
#     certificate checked as usual, nothing is switched off) and run
#     `smp-agent.exe install --server <server>`. The install keeps the identity the PC
#     already has, if the folder still holds it.
# Log: C:\Program Files\SMP\gpo\agent-repair.log
param(
    [Parameter(Mandatory = $true)][string]$Server
)
$ErrorActionPreference = 'Stop'
$serviceName = 'SMPAgent'

# Under Program Files, where only administrators can create folders (anyone can in ProgramData,
# and a folder made there in advance, or a link in it, would send this SYSTEM script's writes and
# deletes wherever its maker wanted). A folder that is a link (junction, symbolic link) is not used.
$logDir = Join-Path $env:ProgramFiles 'SMP\gpo'
function Test-PlainDir([string[]]$paths) {
    foreach ($p in $paths) {
        $item = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
        if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $false }
    }
    return $true
}
$logFile = Join-Path $logDir 'agent-repair.log'
function Write-Log([string]$text) {
    try {
        if (-not (Test-PlainDir @((Split-Path $logDir -Parent), $logDir, $logFile))) { return }
        New-Item -ItemType Directory -Force -Path $logDir | Out-Null
        if ((Test-Path $logFile) -and ((Get-Item $logFile).Length -gt 262144)) {
            Move-Item -Force $logFile "$logFile.old"
        }
        Add-Content -Path $logFile -Value ('{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $text)
    } catch { }
}

# The program of a service: '"C:\Program Files\SMP\smp-agent.exe" service' -> C:\Program Files\SMP\smp-agent.exe
function Get-ServiceProgram([string]$commandLine) {
    $line = $commandLine.Trim()
    if ($line.StartsWith('"')) { return $line.Substring(1).Split('"')[0] }
    return $line.Split(' ')[0]
}

$work = Join-Path $logDir 'download'
try {
    $svc = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -ne 'Running') {
        $program = Get-ServiceProgram (Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'").PathName
        if ($program -and -not (Test-Path -LiteralPath $program -PathType Leaf)) {
            Write-Log "the agent service's program $program is missing: installing it again"
            $svc = $null
        }
    }
    if ($svc) {
        if ($svc.Status -eq 'Running') { exit 0 }
        $wmi = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'"
        if ($wmi.StartMode -eq 'Disabled') {
            Set-Service -Name $serviceName -StartupType Automatic
            Write-Log 'the agent service was disabled: set to automatic'
        }
        Start-Service -Name $serviceName
        Write-Log "the agent service was $($svc.Status): started"
        exit 0
    }

    Write-Log "the agent service or its program is missing: installing it from $Server"
    # TLS 1.2 at least (Windows PowerShell 5.1 may default to older); the certificate is always checked
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    if (-not (Test-PlainDir @((Split-Path $logDir -Parent), $logDir, $work))) { throw "$logDir or a folder in it is a link: not used" }
    if (Test-Path $work) { Remove-Item -Recurse -Force $work }
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    $exe = Join-Path $work 'smp-agent.exe'
    Invoke-WebRequest -Uri ($Server.TrimEnd('/') + '/downloads/smp-agent.exe') -OutFile $exe -UseBasicParsing -TimeoutSec 180
    $head = [IO.File]::ReadAllBytes($exe) | Select-Object -First 2
    if ((Get-Item $exe).Length -lt 1MB -or $head[0] -ne 0x4D -or $head[1] -ne 0x5A) {
        throw 'the downloaded file is not a Windows program'
    }
    # The install asks questions on the console; an empty file as input answers them "skip".
    $empty = Join-Path $work 'empty.txt'
    New-Item -ItemType File -Force -Path $empty | Out-Null
    $proc = Start-Process -FilePath $exe -ArgumentList @('install', '--server', $Server) -Wait -PassThru -NoNewWindow `
        -RedirectStandardInput $empty -RedirectStandardOutput (Join-Path $work 'out.txt') -RedirectStandardError (Join-Path $work 'err.txt')
    $text = ((Get-Content -ErrorAction SilentlyContinue (Join-Path $work 'out.txt')) + (Get-Content -ErrorAction SilentlyContinue (Join-Path $work 'err.txt'))) -join ' | '
    if ($proc.ExitCode -ne 0) { throw "smp-agent install exited with $($proc.ExitCode): $text" }
    Write-Log "the agent was installed: $text"
} catch {
    Write-Log "agent repair failed: $($_.Exception.Message)"
} finally {
    if ((Test-Path $work) -and (Test-PlainDir @((Split-Path $logDir -Parent), $logDir, $work))) { Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue }
}
exit 0
