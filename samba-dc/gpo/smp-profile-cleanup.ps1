# SMP baseline startup script (written by samba-dc/gpo.py; do not edit: SMP replaces it).
# Deletes stale local profiles: STUDENTS not used for -MaxAgeDays days (0 = this rule is off),
# GUESTS (-GuestsOu) whatever their age (a backstop: the agent wipes a guest's profile at
# logoff; this catches what a crash or power cut left behind), and the profiles of users DELETED
# in SMP whatever their age (-DisabledOu: the directory sync keeps a deleted user's account there,
# disabled, until the retention period ends; a PC that starts in that time removes the profile).
# A PC that stayed off for that whole period still has the profile once the account is gone for
# good (purged): -PurgedSidsFile is the list of the SIDs of the users purged lately (one per line,
# from the SMP server, put next to this script by gpo.py), and such a profile is removed then.
#
# A profile is deleted only when ALL of these hold:
#   - it is not loaded (nobody is logged on with it) and not a system profile;
#   - its SID is a domain SID that the domain resolves RIGHT NOW (computer account, ADSI), and
#     that account is currently below -StudentsOu (OU=Students,...) or -GuestsOu (OU=Guests,...),
#     or it is a disabled account below -DisabledOu whose description is the sync's "deleted in SMP
#     on <date>". Staff, users who are only disabled, local accounts and every SID that cannot be
#     resolved (no connection to the domain controller, an account purged already that is not on
#     the list) are never touched. OR, for a purged user: the SID is on the -PurgedSidsFile list AND
#     the domain answers RIGHT NOW that it has no account with that SID (a search of the computer's
#     domain that finds nothing; an error, such as no connection to the domain controller, keeps it);
#   - students only: the newest of the signs of use we can read (the profile's own load and unload
#     times, the last-use time Windows keeps) is older than the limit; no readable sign = kept.
# Log: C:\Program Files\SMP\gpo\profile-cleanup.log
param(
    [Parameter(Mandatory = $true)][ValidateRange(0, 3650)][int]$MaxAgeDays,
    [string]$StudentsOu = '',
    [string]$GuestsOu = '',
    [string]$DisabledOu = '',
    [string]$PurgedSidsFile = ''
)
$ErrorActionPreference = 'Stop'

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
$logFile = Join-Path $logDir 'profile-cleanup.log'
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

# $true only when the computer's domain answered a search for this SID and found no account (also
# not a deleted one in the recycle bin: those are not returned). Any error: $false (keep the profile).
function Test-AccountGone([string]$sid) {
    try {
        $searcher = New-Object System.DirectoryServices.DirectorySearcher
        $searcher.Filter = "(objectSid=$sid)"   # $sid is checked against the SID format before
        $searcher.SearchScope = [System.DirectoryServices.SearchScope]::Subtree
        [void]$searcher.PropertiesToLoad.Add('distinguishedName')
        return ($null -eq $searcher.FindOne())
    } catch { return $false }
}

try {
    $cutoff = (Get-Date).AddDays(-$MaxAgeDays)
    # the SIDs of the users purged lately (only lines in the SID format count; an unreadable list = none)
    $purged = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    if ($PurgedSidsFile) {
        try {
            foreach ($line in [IO.File]::ReadAllLines($PurgedSidsFile)) {
                $s = $line.Trim()
                if ($purged.Count -lt 5000 -and $s -cmatch '^S-1-5-21-[0-9]{1,10}-[0-9]{1,10}-[0-9]{1,10}-[0-9]{1,10}$') {
                    [void]$purged.Add($s)
                }
            }
        } catch {
            Write-Log "cannot read the list of purged users ${PurgedSidsFile}: $($_.Exception.Message)"
        }
    }
    $usersRoot = (Join-Path $env:SystemDrive 'Users') + '\'
    $suffix = ',' + $StudentsOu
    $guestSuffix = ',' + $GuestsOu
    $disabledSuffix = ',' + $DisabledOu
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
            $entry = $null
            try {
                $entry = [adsi]"LDAP://<SID=$sid>"
                $dn = [string]$entry.Properties['distinguishedName'][0]
            } catch { $dn = $null }
            $purgedUser = $false
            if (-not $dn) {
                if (-not $purged.Contains($sid)) { continue }
                if (-not (Test-AccountGone $sid)) { continue }
                $purgedUser = $true
                $dn = ''
            }
            $guest = $GuestsOu -and $dn.EndsWith($guestSuffix, [StringComparison]::OrdinalIgnoreCase)
            $student = $studentsOn -and $dn.EndsWith($suffix, [StringComparison]::OrdinalIgnoreCase)
            $gone = $false
            if ($DisabledOu -and $dn.EndsWith($disabledSuffix, [StringComparison]::OrdinalIgnoreCase)) {
                $uac = 0
                try { $uac = [int]$entry.Properties['userAccountControl'][0] } catch { $uac = 0 }
                $desc = ''
                try { $desc = [string]$entry.Properties['description'][0] } catch { $desc = '' }
                $gone = (($uac -band 2) -ne 0) -and $desc.StartsWith('deleted in SMP on ', [StringComparison]::Ordinal)
            }
            if (-not $guest -and -not $student -and -not $gone -and -not $purgedUser) { continue }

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
            if (-not $guest -and -not $gone -and -not $purgedUser) {
                if (-not $last -or $last -gt $cutoff) { continue }
            }

            Remove-CimInstance -InputObject $p
            $deleted++
            $lastText = if ($last) { $last.ToString('yyyy-MM-dd') } else { 'unknown' }
            $kind = if ($purgedUser) { 'purged user''s' } elseif ($gone) { 'deleted user''s' } elseif ($guest) { 'guest' } else { 'student' }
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
