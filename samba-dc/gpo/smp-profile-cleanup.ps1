# SMP baseline startup script (written by samba-dc/gpo.py; do not edit: SMP replaces it).
# Deletes stale local profiles: STUDENTS not used for -MaxAgeDays days (0 = this rule is off),
# and GUESTS (-GuestsOu) whatever their age (a backstop: the agent wipes a guest's profile at
# logoff; this catches what a crash or power cut left behind).
#
# A profile is deleted only when ALL of these hold:
#   - it is not loaded (nobody is logged on with it) and not a system profile;
#   - its SID is a domain SID that the domain resolves RIGHT NOW (computer account, ADSI), and
#     that account is currently below -StudentsOu (OU=Students,...) or -GuestsOu (OU=Guests,...).
#     Staff, disabled users, local accounts and every SID that cannot be resolved (no connection
#     to the domain controller, deleted account) are never touched;
#   - students only: the newest of the signs of use we can read (the profile's own load and unload
#     times, the last-use time Windows keeps) is older than the limit; no readable sign = kept.
# Log: C:\ProgramData\SMP\gpo\profile-cleanup.log
param(
    [Parameter(Mandatory = $true)][ValidateRange(0, 3650)][int]$MaxAgeDays,
    [string]$StudentsOu = '',
    [string]$GuestsOu = ''
)
$ErrorActionPreference = 'Stop'

$logDir = Join-Path $env:ProgramData 'SMP\gpo'
$logFile = Join-Path $logDir 'profile-cleanup.log'
function Write-Log([string]$text) {
    try {
        New-Item -ItemType Directory -Force -Path $logDir | Out-Null
        if ((Test-Path $logFile) -and ((Get-Item $logFile).Length -gt 262144)) {
            Move-Item -Force $logFile "$logFile.old"
        }
        Add-Content -Path $logFile -Value ('{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $text)
    } catch { }
}

function Get-FileTimeFromProfileList($key, [string]$name) {
    $high = $key.GetValue("${name}High")
    $low = $key.GetValue("${name}Low")
    if ($null -eq $high -or $null -eq $low) { return $null }
    try {
        # the registry hands out DWORDs as signed integers: reinterpret them as unsigned
        $lowU = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int32]$low), 0)
        $highU = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int32]$high), 0)
        $ticks = ([int64]$highU * 4294967296) + [int64]$lowU
        if ($ticks -le 0) { return $null }
        return [DateTime]::FromFileTime($ticks)
    } catch { return $null }
}

try {
    $cutoff = (Get-Date).AddDays(-$MaxAgeDays)
    $usersRoot = (Join-Path $env:SystemDrive 'Users') + '\'
    $suffix = ',' + $StudentsOu
    $guestSuffix = ',' + $GuestsOu
    $studentsOn = ($MaxAgeDays -gt 0) -and $StudentsOu
    $deleted = 0
    $profiles = Get-CimInstance -ClassName Win32_UserProfile | Where-Object { -not $_.Special -and -not $_.Loaded }
    foreach ($p in $profiles) {
        $sid = [string]$p.SID
        try {
            if ($sid -notmatch '^S-1-5-21-\d+-\d+-\d+-\d+$') { continue }
            if (-not ([string]$p.LocalPath).StartsWith($usersRoot, [StringComparison]::OrdinalIgnoreCase)) { continue }

            # which kind of account it is NOW (resolution failure = skip)
            $dn = $null
            try {
                $entry = [adsi]"LDAP://<SID=$sid>"
                $dn = [string]$entry.Properties['distinguishedName'][0]
            } catch { $dn = $null }
            if (-not $dn) { continue }
            $guest = $GuestsOu -and $dn.EndsWith($guestSuffix, [StringComparison]::OrdinalIgnoreCase)
            $student = $studentsOn -and $dn.EndsWith($suffix, [StringComparison]::OrdinalIgnoreCase)
            if (-not $guest -and -not $student) { continue }

            # newest sign of use (a guest's profile goes whatever its age: only for the log)
            $seen = @()
            if ($p.LastUseTime) { $seen += [DateTime]$p.LastUseTime }
            $key = Get-Item -LiteralPath "Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid" -ErrorAction SilentlyContinue
            if ($key) {
                foreach ($n in 'LocalProfileLoadTime', 'LocalProfileUnloadTime') {
                    $t = Get-FileTimeFromProfileList $key $n
                    if ($t) { $seen += $t }
                }
            }
            $last = $null
            if ($seen.Count -gt 0) { $last = ($seen | Sort-Object -Descending | Select-Object -First 1) }
            if (-not $guest) {
                if (-not $last -or $last -gt $cutoff) { continue }
            }

            Remove-CimInstance -InputObject $p
            $deleted++
            $lastText = if ($last) { $last.ToString('yyyy-MM-dd') } else { 'unknown' }
            $kind = if ($guest) { 'guest' } else { 'student' }
            Write-Log "deleted the $kind profile $($p.LocalPath) ($sid), last used $lastText"
        } catch {
            Write-Log "kept the profile of ${sid}: $($_.Exception.Message)"
        }
    }
    Write-Log "profile cleanup finished: $deleted deleted (students: limit $MaxAgeDays days, 0 = off)"
} catch {
    Write-Log "profile cleanup failed: $($_.Exception.Message)"
}
exit 0
