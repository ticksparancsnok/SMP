#!/usr/bin/env bash
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# Monitoring and alerts for a hosting setup (docs/hosting.md): run it every minute or two from a systemd timer on
# the VPS running frps and/or on a host running school stacks. It runs the checks listed in a small config file
# (tools/monitor.conf.example), and tells you when one STARTS failing and when it is OK again, never on every run:
# the state of each check is kept in a state file.
#
#   tools/monitor.sh [run] [--config FILE] [-v]   run all checks once; alerts on state changes; exits 1 while any check
#                                                 fails (0 when all are fine, 2 for a bad configuration)
#   tools/monitor.sh --status [--config FILE]     the state of each check as of the last run
#   tools/monitor.sh --test-alert [--config FILE] send one test message through the configured alert channels
#   tools/monitor.sh --install-timer [--config FILE]   install (or refresh) the schedule: a systemd timer, else a file
#                                                 in /etc/cron.d; needs root. --remove-timer removes it.
#
# The config file: --config, else $SMP_MONITOR_CONF, else /etc/smp-monitor.conf. Never sourced: one setting or check per
# line, `#` comments. Checks (NAME is a short label, letters digits . _ -):
#   url     NAME URL [CODE]           the URL answers HTTP CODE (default 200) within 10 s; the certificate is verified
#   tcp     NAME HOST PORT            a TCP connection opens
#   udp     NAME HOST PORT            nothing answers "port unreachable" (UDP gives no reply: this is only a hint; needs nc)
#   process NAME PROCESS              a process with exactly this name runs (e.g. frps)
#   service NAME UNIT                 the systemd unit is active (e.g. frps)
#   stack   NAME FOLDER               every service of the SMP stack in FOLDER (docker compose config --services: the
#                                     profiles and COMPOSE_FILE of its .env) has a container that runs and is healthy
#   disk    NAME PATH MIN_FREE_PCT    at least MIN_FREE_PCT % of the file system of PATH is free
#   backup  NAME FOLDER MAX_HOURS     the newest complete scheduled backup (FOLDER/backups/scheduled, tools/backup.sh) is
#                                     at most MAX_HOURS old and not dated in the future (a clock that was wrong), and
#                                     the last run (its .last-run file) neither failed, nor failed to copy it off the
#                                     server, nor left out a domain controller that wasn't running
#   cert    NAME HOST PORT MIN_DAYS   the TLS certificate HOST:PORT serves has at least MIN_DAYS days left
# Settings: host, state_dir, interval, confirm, webhook_url, webhook_field, webhook_header, email_to, email_from.
#
# Test hooks: SMP_SYSTEMD_DIR, SMP_CRON_DIR (where the files go), SMP_MONITOR_NO_SYSTEMCTL=1 (no systemctl calls),
# SMP_MONITOR_SCHEDULER=systemd|cron|none (instead of detecting), SMP_MONITOR_SENDMAIL (the sendmail program).
set -euo pipefail
# [A-Za-z0-9] in the checks below means ASCII only: in a UTF-8 locale bash's ranges also take é, ａ or ٣.
unset LC_ALL; export LC_COLLATE=C

if [ -t 1 ]; then R=$'\e[31m' Y=$'\e[33m' N=$'\e[0m'; else R="" Y="" N=""; fi
say()  { printf '%s\n' "$*"; }
warn() { printf '%s%s%s\n' "$Y" "$*" "$N" >&2; }
die()  { printf '%serror:%s %s\n' "$R" "$N" "$*" >&2; exit 2; }

here=$(cd "$(dirname "$0")" && pwd -P)

# ------------------------------------------------------------------ the configuration
conf=""
declare -A SET=()          # settings
C_TYPE=() C_NAME=() C_ARGS=()   # the checks, in the order of the file
valid_name() { [[ $1 =~ ^[A-Za-z0-9._-]{1,64}$ ]]; }
is_num() { [[ $1 =~ ^[0-9]{1,6}$ ]]; }
is_portn() { [[ $1 =~ ^[0-9]{1,5}$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }
is_host() { [[ $1 =~ ^[A-Za-z0-9.:_-]+$ ]]; }

# shellcheck disable=SC2015  # (`A && B || die`: die ends the script, so C never runs after a true A)
load_config() {
    local line key rest n=0 w names=" "
    [ -n "$conf" ] || conf=${SMP_MONITOR_CONF:-/etc/smp-monitor.conf}
    [ -f "$conf" ] && [ -r "$conf" ] || die "can't read the config file $conf (copy tools/monitor.conf.example there)"
    SET=([host]="$(hostname 2>/dev/null || echo host)" [state_dir]=/var/lib/smp-monitor [interval]=2 [confirm]=1 [webhook_field]=text)
    C_TYPE=() C_NAME=() C_ARGS=()
    while IFS= read -r line || [ -n "$line" ]; do
        n=$((n + 1))
        line=${line%%#*}
        line=${line//$'\r'/}
        read -r key rest <<<"$line" || true
        [ -n "$key" ] || continue
        rest=${rest%"${rest##*[![:space:]]}"}
        case $key in
            host | state_dir | interval | confirm | webhook_url | webhook_field | webhook_header | email_to | email_from)
                [ -n "$rest" ] || die "$conf line $n: $key needs a value"
                SET[$key]=$rest
                ;;
            url | tcp | udp | process | service | stack | disk | backup | cert)
                read -r -a w <<<"$rest"
                valid_name "${w[0]:-}" || die "$conf line $n: $key needs a name first (letters, digits . _ -): $rest"
                case $names in *" ${w[0]} "*) die "$conf line $n: the name ${w[0]} is used twice" ;; esac
                names="$names${w[0]} "
                case $key in
                    url) [ ${#w[@]} -ge 2 ] && [ ${#w[@]} -le 3 ] && [[ ${w[1]} =~ ^https?://[^[:space:]]+$ ]] && { [ ${#w[@]} -eq 2 ] || [[ ${w[2]} =~ ^[1-5][0-9][0-9]$ ]]; } || die "$conf line $n: url NAME http(s)://... [CODE]" ;;
                    tcp | udp) [ ${#w[@]} -eq 3 ] && is_host "${w[1]}" && is_portn "${w[2]}" || die "$conf line $n: $key NAME HOST PORT" ;;
                    process | service) [ ${#w[@]} -eq 2 ] && [[ ${w[1]} =~ ^[A-Za-z0-9@:._-]+$ ]] || die "$conf line $n: $key NAME $([ "$key" = process ] && echo PROCESS || echo UNIT)" ;;
                    stack) [ ${#w[@]} -eq 2 ] && [[ ${w[1]} == /* ]] || die "$conf line $n: stack NAME /absolute/folder (the folder with docker-compose.yml)" ;;
                    disk) [ ${#w[@]} -eq 3 ] && [[ ${w[1]} == /* ]] && is_num "${w[2]}" && [ "${w[2]}" -le 100 ] || die "$conf line $n: disk NAME /path MIN_FREE_PERCENT" ;;
                    backup) [ ${#w[@]} -eq 3 ] && [[ ${w[1]} == /* ]] && is_num "${w[2]}" || die "$conf line $n: backup NAME /absolute/folder MAX_HOURS" ;;
                    cert) [ ${#w[@]} -eq 4 ] && is_host "${w[1]}" && is_portn "${w[2]}" && is_num "${w[3]}" || die "$conf line $n: cert NAME HOST PORT MIN_DAYS" ;;
                esac
                C_TYPE+=("$key") C_NAME+=("${w[0]}") C_ARGS+=("${w[*]:1}")
                ;;
            *) die "$conf line $n: unknown setting or check \"$key\" (see tools/monitor.conf.example)" ;;
        esac
    done <"$conf"
    is_num "${SET[interval]}" && [ "${SET[interval]}" -ge 1 ] && [ "${SET[interval]}" -le 59 ] || die "interval must be 1-59 (minutes)"
    is_num "${SET[confirm]}" && [ "${SET[confirm]}" -ge 1 ] || die "confirm must be a whole number, 1 or more"
    [ -z "${SET[webhook_url]:-}" ] || [[ ${SET[webhook_url]} =~ ^https?://[^[:space:]\"]+$ ]] || die "webhook_url must be an http(s) URL"
    [[ ${SET[webhook_field]} =~ ^[A-Za-z0-9_.-]+$ ]] || die "webhook_field: a JSON field name, or the word plain for a plain-text body"
    [ -z "${SET[email_to]:-}" ] || [[ ${SET[email_to]} =~ ^[A-Za-z0-9._%+@,-]+$ ]] || die "email_to: one or more addresses, comma separated, no spaces"
    [ -z "${SET[email_from]:-}" ] || [[ ${SET[email_from]} =~ ^[A-Za-z0-9._%+@-]+$ ]] || die "email_from must be one address"
    return 0
}

# ------------------------------------------------------------------ the checks
# Each sets MSG (what to tell) and returns 0 (fine) or 1 (failing).
TMPF=""
MSG=""
check_url() {
    local url=$1 want=${2:-200} code
    if ! code=$(curl -sS -o /dev/null -m 10 -w '%{http_code}' "$url" 2>"$TMPF"); then
        MSG="$url: $(tr '\n' ' ' <"$TMPF" | cut -c1-200)"
        return 1
    fi
    if [ "$code" != "$want" ]; then MSG="$url answered $code, expected $want"; return 1; fi
    MSG="$url answered $code"
}
# shellcheck disable=SC2016  # ($0 and $1 are for the inner bash, on purpose)
check_tcp() {
    if timeout 5 bash -c 'exec 3<>"/dev/tcp/$0/$1"' "$1" "$2" 2>/dev/null; then MSG="$1:$2 accepts connections"; else MSG="$1:$2 (tcp) does not answer"; return 1; fi
}
check_udp() {
    command -v nc >/dev/null 2>&1 || { MSG="nc is not installed: the udp check can't run"; return 1; }
    if nc -z -u -w 3 "$1" "$2" >/dev/null 2>&1; then MSG="$1:$2 (udp) gave no 'port unreachable' (UDP: not proof that something listens)"; else MSG="$1:$2 (udp) refused: 'port unreachable' or no route"; return 1; fi
}
check_process() {
    command -v pgrep >/dev/null 2>&1 || { MSG="pgrep is not installed"; return 1; }
    if pgrep -x "$1" >/dev/null 2>&1; then MSG="process $1 runs"; else MSG="process $1 is not running"; return 1; fi
}
check_service() {
    local st
    command -v systemctl >/dev/null 2>&1 || { MSG="systemctl is not available"; return 1; }
    st=$(systemctl is-active "$1" 2>/dev/null || true)
    if [ "$st" = active ]; then MSG="service $1 is active"; else MSG="service $1 is ${st:-unknown}"; return 1; fi
}
check_stack() {
    local out services bad="" n=0 svc state health
    command -v docker >/dev/null 2>&1 || { MSG="docker is not installed"; return 1; }
    [ -f "$1/docker-compose.yml" ] || { MSG="$1 has no docker-compose.yml"; return 1; }
    if ! out=$(cd "$1" && timeout 60 docker compose ps -a --format '{{.Service}} {{.State}} {{.Health}}' </dev/null 2>"$TMPF"); then
        MSG="docker compose ps in $1 failed: $(tr '\n' ' ' <"$TMPF" | cut -c1-200)"
        return 1
    fi
    # Every service the stack is configured with: one whose container is gone entirely (removed, never created) is
    # not in `ps` at all.
    if ! services=$(cd "$1" && timeout 60 docker compose config --services </dev/null 2>"$TMPF"); then
        MSG="docker compose config in $1 failed: $(tr '\n' ' ' <"$TMPF" | cut -c1-200)"
        return 1
    fi
    while read -r svc; do
        [ -n "$svc" ] || continue
        grep -q "^$svc " <<<"$out" || bad="$bad $svc(missing)"
    done <<<"$services"
    while read -r svc state health; do
        [ -n "$svc" ] || continue
        n=$((n + 1))
        if [ "$state" != running ] || { [ -n "$health" ] && [ "$health" != healthy ]; }; then bad="$bad $svc($state${health:+/$health})"; fi
    done <<<"$out"
    if [ $n = 0 ]; then MSG="no containers in $1 (stack down?)"; return 1; fi
    if [ -n "$bad" ]; then MSG="$1:$bad"; return 1; fi
    MSG="$1: $n containers running and healthy"
}
check_disk() {
    local used free
    used=$(df -P "$1" 2>/dev/null | awk 'NR==2 {gsub("%", "", $5); print $5}')
    [[ $used =~ ^[0-9]+$ ]] || { MSG="can't read the disk usage of $1"; return 1; }
    free=$((100 - used))
    if [ "$free" -lt "$2" ]; then MSG="$1: only $free% free (minimum $2%)"; return 1; fi
    MSG="$1: $free% free"
}
check_backup() {
    local d n newest="" ts age
    for d in "$1"/backups/scheduled/[0-9]*/; do
        d=${d%/}
        n=${d##*/}
        [[ $n =~ ^[0-9]{8}-[0-9]{6}$ ]] && [ -s "$d/database.smpbackup" ] && newest=$n  # (the glob is sorted: the last wins)
    done
    [ -n "$newest" ] || { MSG="no complete scheduled backup in $1/backups/scheduled"; return 1; }
    ts=$(date -d "${newest:0:4}-${newest:4:2}-${newest:6:2} ${newest:9:2}:${newest:11:2}:${newest:13:2}" +%s 2>/dev/null) || { MSG="can't read the date of backup $newest"; return 1; }
    age=$(($(date +%s) - ts))
    # (an hour of slack: names are local time, and the clock goes back an hour in autumn)
    if [ "$age" -lt -3600 ]; then
        MSG="newest backup of $1 ($newest) is dated $(((-age) / 3600)) h in the future: the clock was or is wrong; newer backups sort before it, so this check can't see them (move it aside once the clock is right)"
        return 1
    fi
    age=$((age / 3600))
    [ "$age" -ge 0 ] || age=0
    if [ "$age" -gt "$2" ]; then MSG="newest backup of $1 is $age h old ($newest; maximum $2 h)"; return 1; fi
    # The last run's outcome (tools/backup.sh writes it): a failed copy off the server, or a domain controller left out,
    # still leaves a fresh backup here.
    local last=$1/backups/scheduled/.last-run at result remote skipped message
    if [ -f "$last" ]; then
        at=$(sed -n 's/^at=//p' "$last" | tail -n 1)
        result=$(sed -n 's/^result=//p' "$last" | tail -n 1)
        remote=$(sed -n 's/^remote=//p' "$last" | tail -n 1)
        skipped=$(sed -n 's/^skipped=//p' "$last" | tail -n 1)
        message=$(sed -n 's/^message=//p' "$last" | tail -n 1 | cut -c1-200)
        if [ -n "$skipped" ]; then MSG="the last backup of $1 ($at) left out what wasn't running: $skipped"; return 1; fi
        if [ "$remote" = failed ]; then MSG="the last backup of $1 ($at) was NOT copied off the server: ${message:-see journalctl -u 'smp-backup-*'}"; return 1; fi
        if [ "$result" = failed ]; then MSG="the last backup run of $1 ($at) failed: ${message:-see journalctl -u 'smp-backup-*'}"; return 1; fi
    fi
    MSG="newest backup of $1: $age h old${remote:+, copy off the server: $remote}"
}
check_cert() {
    local end ts left
    command -v openssl >/dev/null 2>&1 || { MSG="openssl is not installed"; return 1; }
    end=$(echo | timeout 15 openssl s_client -connect "$1:$2" -servername "$1" 2>/dev/null | openssl x509 -noout -enddate 2>/dev/null | sed -n 's/^notAfter=//p')
    [ -n "$end" ] || { MSG="no TLS certificate from $1:$2"; return 1; }
    ts=$(date -d "$end" +%s 2>/dev/null) || { MSG="can't read the certificate date \"$end\""; return 1; }
    left=$(((ts - $(date +%s)) / 86400))
    if [ "$left" -lt "$3" ]; then MSG="the certificate of $1:$2 has $left days left (minimum $3)"; return 1; fi
    MSG="the certificate of $1:$2 has $left days left"
}

run_check() {  # run_check TYPE "ARGS": the arguments were validated as plain words (and are split without globbing)
    local t=$1 a=()
    read -r -a a <<<"$2"
    "check_$t" "${a[@]}"
}

# ------------------------------------------------------------------ alerts
json_escape() {
    local s=$1
    s=${s//\\/\\\\}
    s=${s//\"/\\\"}
    s=${s//$'\n'/\\n}
    s=${s//$'\r'/}
    s=${s//$'\t'/\\t}
    printf '%s' "$s"
}
send_webhook() {  # send_webhook TEXT
    local url=${SET[webhook_url]} field=${SET[webhook_field]} body cfg hdr=${SET[webhook_header]:-}
    local ctype=application/json
    body=$(mktemp)
    cfg=$(mktemp)  # curl's own config: the URL (often a secret) and the header stay out of the process list
    {
        printf 'url = "%s"\n' "$url"
        printf 'request = "POST"\n'
        printf 'max-time = 20\n'
        printf 'silent\nshow-error\nfail\n'
        printf 'data-binary = "@%s"\n' "$body"
        if [ "$field" = plain ]; then ctype=text/plain; fi
        printf 'header = "Content-Type: %s"\n' "$ctype"
        [ -z "$hdr" ] || printf 'header = "%s"\n' "${hdr//\"/}"
    } >"$cfg"
    if [ "$field" = plain ]; then printf '%s' "$1" >"$body"; else printf '{"%s":"%s"}' "$field" "$(json_escape "$1")" >"$body"; fi
    if curl -K "$cfg" -o /dev/null 2>"$TMPF"; then rm -f "$body" "$cfg"; return 0; fi
    warn "webhook failed: $(tr '\n' ' ' <"$TMPF" | cut -c1-200)"
    rm -f "$body" "$cfg"
    return 1
}
send_email() {  # send_email SUBJECT TEXT
    local sm=${SMP_MONITOR_SENDMAIL:-}
    [ -n "$sm" ] || sm=$(command -v sendmail 2>/dev/null || true)
    [ -n "$sm" ] || [ ! -x /usr/sbin/sendmail ] || sm=/usr/sbin/sendmail
    [ -n "$sm" ] || { warn "email_to is set but there is no sendmail on this host"; return 1; }
    {
        printf 'To: %s\n' "${SET[email_to]}"
        [ -z "${SET[email_from]:-}" ] || printf 'From: %s\n' "${SET[email_from]}"
        printf 'Subject: %s\nContent-Type: text/plain; charset=UTF-8\n\n%s\n' "$1" "$2"
    } | "$sm" -t || { warn "sendmail failed"; return 1; }
}
have_channel() { [ -n "${SET[webhook_url]:-}" ] || [ -n "${SET[email_to]:-}" ]; }
# alert SUBJECT TEXT: through every configured channel; returns 0 when at least one took it (or none is configured)
alert() {
    local ok=no any=no
    if [ -n "${SET[webhook_url]:-}" ]; then any=yes; ! send_webhook "$2" || ok=yes; fi
    if [ -n "${SET[email_to]:-}" ]; then any=yes; ! send_email "$1" "$2" || ok=yes; fi
    [ $any = no ] || [ $ok = yes ]
}

# ------------------------------------------------------------------ state
# state_dir/state, one line per check: name|status|consecutive failures|alerted (1: a failure was announced)|since|message
declare -A P_STATUS=() P_FAILS=() P_ALERTED=() P_SINCE=()
read_state() {
    local name status fails alerted since msg
    P_STATUS=() P_FAILS=() P_ALERTED=() P_SINCE=()
    [ -f "${SET[state_dir]}/state" ] || return 0
    while IFS='|' read -r name status fails alerted since msg; do
        [ -n "$name" ] || continue
        P_STATUS[$name]=$status P_FAILS[$name]=${fails:-0} P_ALERTED[$name]=${alerted:-0} P_SINCE[$name]=${since:-0}
    done <"${SET[state_dir]}/state"
}
duration() {  # duration SECONDS -> "5 min" / "2 h 10 min"
    local m=$(($1 / 60))
    if [ $m -lt 1 ]; then printf 'under a minute'; elif [ $m -lt 120 ]; then printf '%d min' $m; else printf '%d h %d min' $((m / 60)) $((m % 60)); fi
}

run_all() {  # run_all VERBOSE
    local verbose=$1 i name type now status fails alerted since failing=0 text="" subject="" pend_alert=() pend_recover=()
    local -A N_STATUS=() N_FAILS=() N_ALERTED=() N_SINCE=() N_MSG=()
    [ ${#C_NAME[@]} -gt 0 ] || die "$conf has no checks"
    mkdir -p "${SET[state_dir]}" 2>/dev/null && [ -w "${SET[state_dir]}" ] || die "can't write to the state folder ${SET[state_dir]} (state_dir; run as root, or choose another)"
    command -v flock >/dev/null 2>&1 || die "flock is missing (util-linux)"
    exec 9>>"${SET[state_dir]}/lock"
    flock -n 9 || { say "another run is in progress: skipping this one"; return 0; }
    read_state
    now=$(date +%s)
    for i in "${!C_NAME[@]}"; do
        name=${C_NAME[$i]} type=${C_TYPE[$i]}
        MSG=""
        if run_check "$type" "${C_ARGS[$i]}"; then status=OK; else status=FAIL; fi
        MSG=${MSG//|/\/}
        MSG=${MSG//$'\n'/ }
        N_MSG[$name]=$MSG
        fails=${P_FAILS[$name]:-0} alerted=${P_ALERTED[$name]:-0} since=${P_SINCE[$name]:-$now}
        [ "${P_STATUS[$name]:-}" = $status ] || since=$now
        if [ $status = FAIL ]; then
            failing=$((failing + 1))
            fails=$((fails + 1))
            if [ "$alerted" = 0 ] && [ $fails -ge "${SET[confirm]}" ]; then pend_alert+=("$name"); fi
            say "${R}FAIL${N} $name: $MSG"
        else
            if [ "$alerted" = 1 ]; then pend_recover+=("$name"); fi
            fails=0
            [ "$verbose" = no ] || say "ok   $name: $MSG"
        fi
        N_STATUS[$name]=$status N_FAILS[$name]=$fails N_ALERTED[$name]=$alerted N_SINCE[$name]=$since
    done
    # One message per run, however many checks changed (a dead VPS fails every school at once).
    for name in "${pend_alert[@]}"; do text="${text}FAIL $name: ${N_MSG[$name]}"$'\n'; done
    for name in "${pend_recover[@]}"; do text="${text}OK again $name: ${N_MSG[$name]} (was failing for $(duration $((now - ${P_SINCE[$name]:-$now}))))"$'\n'; done
    if [ -n "$text" ]; then
        if [ ${#pend_alert[@]} -gt 0 ]; then subject="[${SET[host]}] ${#pend_alert[@]} check(s) failing"; else subject="[${SET[host]}] recovered"; fi
        text="[${SET[host]}] $(date '+%Y-%m-%d %H:%M')"$'\n'"${text%$'\n'}"
        if alert "$subject" "$text"; then
            for name in "${pend_alert[@]}"; do N_ALERTED[$name]=1; done
            for name in "${pend_recover[@]}"; do N_ALERTED[$name]=0; done
            if have_channel; then say "alert sent: $subject"; else say "(no alert channel configured: webhook_url / email_to) $subject"; fi
        else
            warn "the alert could not be sent through any channel: it is tried again at the next run"
        fi
    fi
    {
        for name in "${C_NAME[@]}"; do
            printf '%s|%s|%s|%s|%s|%s\n' "$name" "${N_STATUS[$name]}" "${N_FAILS[$name]}" "${N_ALERTED[$name]}" "${N_SINCE[$name]}" "${N_MSG[$name]}"
        done
    } >"${SET[state_dir]}/state.new" && mv -f "${SET[state_dir]}/state.new" "${SET[state_dir]}/state"
    [ $failing = 0 ]
}

show_status() {
    local name status fails alerted since msg now any=no
    [ -f "${SET[state_dir]}/state" ] || { say "no state yet (no run so far): ${SET[state_dir]}/state"; return 0; }
    now=$(date +%s)
    while IFS='|' read -r name status fails alerted since msg; do
        [ -n "$name" ] || continue
        any=yes
        printf '%-5s %-28s %s (for %s%s)\n' "$status" "$name" "$msg" "$(duration $((now - since)))" "$([ "$alerted" = 1 ] && echo ', alerted')"
    done <"${SET[state_dir]}/state"
    [ $any = yes ] || say "the state file is empty"
}

# ------------------------------------------------------------------ the schedule
systemd_dir() { printf '%s' "${SMP_SYSTEMD_DIR:-/etc/systemd/system}"; }
cron_dir() { printf '%s' "${SMP_CRON_DIR:-/etc/cron.d}"; }
ctl() { [ -n "${SMP_MONITOR_NO_SYSTEMCTL:-}" ] || systemctl "$@"; }
scheduler() {
    case ${SMP_MONITOR_SCHEDULER:-} in systemd | cron | none) printf '%s' "$SMP_MONITOR_SCHEDULER"; return ;; esac
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then printf systemd
    elif [ -d "$(cron_dir)" ]; then printf cron
    else printf none; fi
}
UNIT=smp-monitor
remove_timer() {
    local d f gone=no
    d=$(systemd_dir)
    if [ -e "$d/$UNIT.timer" ] || [ -e "$d/$UNIT.service" ]; then
        ctl disable --now "$UNIT.timer" >/dev/null 2>&1 || true
        for f in "$d/$UNIT.timer" "$d/$UNIT.service"; do rm -f -- "$f" || die "can't remove $f (run as root)"; done
        ctl daemon-reload || true
        gone=yes
    fi
    f=$(cron_dir)/$UNIT
    if [ -e "$f" ]; then rm -f -- "$f" || die "can't remove $f (run as root)"; gone=yes; fi
    if [ $gone = yes ]; then say "the monitoring schedule was removed ($UNIT)"; else say "no monitoring schedule was installed ($UNIT)"; fi
}
install_timer() {
    local d kind iv=${SET[interval]} abs
    abs=$(cd "$(dirname "$conf")" && pwd -P)/$(basename "$conf")
    case $here$abs in *[!A-Za-z0-9_./+@:,=-]*) die "can't schedule: the paths ($here, $abs) have spaces or special characters" ;; esac
    kind=$(scheduler)
    case $kind in
        systemd)
            d=$(systemd_dir)
            mkdir -p "$d" 2>/dev/null && [ -w "$d" ] || die "can't write to $d: run this as root (sudo)"
            (
                umask 022
                cat >"$d/$UNIT.service" <<EOF
# Written by tools/monitor.sh --install-timer; removed by --remove-timer.
[Unit]
Description=SMP monitoring checks ($abs)

[Service]
Type=oneshot
ExecStart=$here/monitor.sh run --config $abs
# a failing check is reported by the alerts, not by a failed unit
SuccessExitStatus=1
TimeoutStartSec=300
Nice=10
EOF
                cat >"$d/$UNIT.timer" <<EOF
# Written by tools/monitor.sh --install-timer; removed by --remove-timer.
[Unit]
Description=SMP monitoring checks, every $iv min

[Timer]
OnBootSec=1min
OnUnitActiveSec=${iv}min
AccuracySec=10s

[Install]
WantedBy=timers.target
EOF
            ) || die "can't write the timer files in $d"
            rm -f -- "$(cron_dir)/$UNIT" 2>/dev/null || true
            ctl daemon-reload
            ctl enable "$UNIT.timer" >/dev/null 2>&1 || die "can't enable $UNIT.timer"
            ctl restart "$UNIT.timer" || die "can't start $UNIT.timer"
            say "monitoring every $iv min (systemd: $UNIT.timer; journalctl -u $UNIT.service)"
            ;;
        cron)
            d=$(cron_dir)
            [ -d "$d" ] && [ -w "$d" ] || die "can't write to $d: run this as root (sudo)"
            (
                umask 022
                cat >"$d/$UNIT" <<EOF
# Written by tools/monitor.sh --install-timer; removed by --remove-timer.
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
*/$iv * * * * root $here/monitor.sh run --config $abs 2>&1 | logger -t $UNIT
EOF
            ) || die "can't write $d/$UNIT"
            say "monitoring every $iv min (cron: $d/$UNIT; the log: logger tag $UNIT)"
            ;;
        *) die "no schedule installed: this host has neither systemd nor /etc/cron.d. Run $here/monitor.sh run --config $abs from your own scheduler" ;;
    esac
}

# ------------------------------------------------------------------ main
usage() { sed -n '/^# Monitoring and alerts/,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; }

main() {
    local action=run verbose=no
    while [ $# -gt 0 ]; do
        case $1 in
            run) action=run ;;
            --status) action=status ;;
            --test-alert) action=testalert ;;
            --install-timer) action=install ;;
            --remove-timer) action=remove ;;
            -v | --verbose) verbose=yes ;;
            --config) [ $# -ge 2 ] && [ -n "$2" ] || die "--config needs a file"; conf=$2; shift ;;
            -h | --help) usage; exit 0 ;;
            *) die "unknown option: $1 (see --help)" ;;
        esac
        shift
    done
    if [ $action = remove ]; then remove_timer; return 0; fi
    load_config
    TMPF=$(mktemp)
    trap 'rm -f -- "$TMPF"' EXIT
    case $action in
        run) run_all "$verbose" ;;
        status) show_status ;;
        install) install_timer ;;
        testalert)
            have_channel || die "no alert channel is configured (webhook_url and/or email_to)"
            alert "[${SET[host]}] test alert" "[${SET[host]}] test alert from tools/monitor.sh: if you read this, alerts work." || die "the test alert could not be sent (see above)"
            say "test alert sent"
            ;;
    esac
}

# Sourced (the tests do that): only the helpers above are wanted.
if [ -n "${BASH_SOURCE[0]:-}" ] && [ "${BASH_SOURCE[0]}" != "$0" ]; then return 0; fi
main "$@"
