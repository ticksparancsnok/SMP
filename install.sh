#!/usr/bin/env bash
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# SMP installer: first-time setup, and safe to re-run (it checks the configuration and
# rebuilds what is installed; newer versions are installed with ./upgrade.sh).
#
#   curl -fsSLO https://raw.githubusercontent.com/ticksparancsnok/SMP/main/install.sh
#   bash install.sh                  installs into this folder (empty, or --dir /opt/smp)
#   bash install.sh --help           options: another branch/tag, your own download, ...
#
# 0. gets SMP: downloads the latest GitHub release (--ref main: the unreleased code; or
#    --download-url) and unpacks it here, then continues with the installer that came
#    with it. Not in a git checkout (its files are used as they are), and not where SMP
#    is already installed (there it only says if ./upgrade.sh has something newer).
# 1. creates .env with random secrets (or checks the existing one), and works out
#    SMP's addresses (for nginx and its certificate) and the DNS sinkhole address.
#    A new .env also asks how SMP is reached: school network only (local, the default),
#    or also over the internet through a VPS running frps (hybrid / online)
#    It also offers (default no) a Samba AD domain controller for Windows logon: the domain
#    name, who may reach it, and its address; the Administrator password is generated
#    into the file secrets/ad_admin_password (not .env). The DC creates the domain by
#    itself on its first start; the installer waits until it is healthy
#    It also asks how often to back up (off, hourly, daily or weekly; default daily) and
#    for how many days to keep the backups (default 14); see tools/backup.sh
# 2. builds and starts the containers (nginx in front, HTTPS with a self-signed
#    certificate unless nginx/certs/ holds a real one) and waits until all is up.
#    The server image also compiles the Windows agent, offered at
#    https://<smp>/downloads/smp-agent.exe
# 3. on first setup: asks for the school name and the admin username, creates them,
#    and prints the admin's one-time password (changed at first sign-in)
# 4. installs (or refreshes, from .env) the timer that makes the scheduled backups:
#    tools/backup.sh --install-timer. A timer that can't be installed is only a warning.
#
# `bash install.sh --replica-dc` is another job: it sets up a SECOND domain controller on another host of
# the school's network (docker-compose.dc-replica.yml), in a folder with no .env yet. See --help.
#
# Answers can also be piped in (one per line), e.g. for automated test installs
# (`bash install.sh < answers`, not `curl ... | bash`: the script itself would be stdin).
#
# Fully unattended: `bash install.sh --answers FILE`.
# FILE holds KEY=VALUE lines (# comments), the same keys the installer writes into .env, and every
# question of a NEW .env is answered from it (see --help); nothing is read from stdin. A required
# answer that is missing, or one that is invalid, stops the installer and names the key.
set -euo pipefail
# [A-Za-z0-9] in the checks below means ASCII only: in a UTF-8 locale bash's ranges also take é, ａ or ٣.
unset LC_ALL; export LC_COLLATE=C

if [ -t 1 ]; then B=$'\e[1m' R=$'\e[31m' G=$'\e[32m' Y=$'\e[33m' N=$'\e[0m'; else B="" R="" G="" Y="" N=""; fi
say()  { printf '%s\n' "$*"; }
step() { printf '\n%s==> %s%s\n' "$B" "$*" "$N"; }
warn() { printf '%s%s%s\n' "$Y" "$*" "$N"; }
die()  { printf '%serror:%s %s\n' "$R" "$N" "$*" >&2; exit 1; }

# --answers FILE: the questions below are answered from the file instead of the keyboard. ANS holds
# its KEY=VALUE lines; ANS_KEYS says which key answers which question (by the variable the answer
# goes to). Questions with an answer key of their own that is missing: the default, or an error
# naming the key. Asking the same question twice (a loop after a refused answer) is an error too,
# or the loop would never end.
ANSWERS=""
declare -A ANS=() ANS_ASKED=()
declare -A ANS_KEYS=(
    [ACC_MODE]=SMP_ACCESS_MODE [ACC_HOST]=SMP_PUBLIC_HOSTNAME [ACC_ROUTE]=SMP_PUBLIC_ROUTE [ACC_FRP_ADDR]=SMP_FRP_SERVER_ADDR
    [ACC_FRP_PORT]=SMP_FRP_SERVER_PORT [ACC_FRP_TOKEN]=SMP_FRP_TOKEN [ca_path]=SMP_FRP_CA_FILE
    [ACC_FRP_TLS_NAME]=SMP_FRP_TLS_SERVER_NAME [ACC_CERT_MODE]=SMP_CERT_MODE [ACC_EMAIL]=SMP_ACME_EMAIL
    [ACC_CF_TOKEN]=CLOUDFLARE_API_TOKEN [DC_DOMAIN]=SMP_AD_DOMAIN [DC_NETBIOS]=SMP_AD_NETBIOS
    [DC_LAN]=SMP_DC_LAN_ACCESS [DC_ALLOW]=SMP_DC_LAN_ALLOW [DC_IP]=SMP_DC_IP
    [DC_MODE]=SMP_DC_MODE [EXT_ENC]=SMP_EXT_DC_ENCRYPTION [EXT_TLS_NAME]=SMP_EXT_DC_TLS_NAME [EXT_CA]=SMP_EXT_DC_CA_FILE
    [EXT_USER]=SMP_EXT_DC_BIND_USER [EXT_PASS]=SMP_EXT_DC_BIND_PASSWORD
    [EXT_STUDENTS]=SMP_EXT_DC_STUDENT_GROUP [EXT_STAFF]=SMP_EXT_DC_STAFF_GROUP [EXT_JOIN_OU]=SMP_EXT_DC_COMPUTERS_OU
    [BK_INTERVAL]=SMP_BACKUP_INTERVAL [BK_KEEP]=SMP_BACKUP_KEEP_DAYS
    [extra]=SMP_EXTRA_SERVER_NAMES [sinkhole]=SMP_SINKHOLE_IP [school]=SMP_SCHOOL_NAME [admin]=SMP_ADMIN_USERNAME
    [FILES_KIND]=SMP_FILES_STORE_KIND [FILES_ADDR]=SMP_FILES_STORE_ADDR [FILES_USER]=SMP_FILES_SMB_USER
    [FILES_PASS]=SMP_FILES_SMB_PASSWORD [FILES_OPTS]=SMP_FILES_MOUNT_OPTIONS
    [RD_NAME]=SMP_DC_NAME [RD_PRIMARY]=SMP_DC_PRIMARY_IP [RD_PRIMARY_HOST]=SMP_DC_PRIMARY_HOST [RD_HOST]=SMP_DC_HOST_ADDR
    [RD_PASS]=SMP_AD_ADMIN_PASSWORD
)
ANS_OPTIONAL=" ca_path ACC_FRP_TLS_NAME EXT_CA EXT_STUDENTS EXT_STAFF FILES_OPTS "  # questions an empty answer is fine for: no key = empty
# Not questions: settings of the stack that are written into .env as they are (checked when loaded)
ANS_SETTINGS=(SMP_DOCKER_SUBNET SMP_HTTP_PORT SMP_HTTPS_PORT SMP_DNS_PORT SMP_WG_PORT SMP_WG_SUBNET SMP_WG_PUBLIC_UDP_PORT SMP_PUBLIC_PORT SMP_DB_PORT SMP_BIND_ADDR SMP_ACME_STAGING)
ANS_YESNO=(SMP_FRP_TLS_VERIFY SMP_DOMAIN_JOIN SMP_EXT_DC_JOIN)  # the yes/no questions that have a key (the domain controller's is SMP_DC_MODE / SMP_AD_DOMAIN)

ans_ask() {  # ans_ask VAR "question" [default] [secret]: the same contract as ask
    local key=${ANS_KEYS[$1]:-} v
    [ -n "$key" ] || die "the question \"$2\" can't be answered with --answers"
    [ -z "${ANS_ASKED[$1]:-}" ] || die "--answers: the answer for $key was refused (see above): correct it in $ANSWERS"
    ANS_ASKED[$1]=1
    if [[ -v ANS[$key] ]]; then
        v=${ANS[$key]:-${3:-}}
    elif [ -n "${3:-}" ] || [[ $ANS_OPTIONAL == *" $1 "* ]]; then
        v=${3:-}
    else
        die "--answers: $key is missing (it answers: $2)"
    fi
    printf -v "$1" '%s' "$v"
    if [ -n "${4:-}" ]; then say "  $2: (from $key, not shown)"; else say "  $2: $v"; fi
}
ans_yesno() {  # ans_yesno KEY DEFAULT(y|n) -> exit status 0 for yes
    local v=""
    [[ ! -v ANS[$1] ]] || v=${ANS[$1],,}
    case $v in
        true | yes | y | 1) return 0 ;;
        false | no | n | 0) return 1 ;;
        "") [ "$2" = y ] ;;
        *) die "--answers: $1 must be yes or no (got \"${ANS[$1]}\")" ;;
    esac
}

# Going back (setup_ask sets BACK_OK): a typed "<" makes ask / ask_secret / yesno return 2. PREV holds the earlier answers
# of the sections: they come back pre-filled and editable (secrets never; yes/no: as the default). Kept per question, so an
# answer never turns up at another one. ASKED: the questions of this pass; one asked again was refused, so it starts empty.
# SECTION_ASKED counts the answers of a section.
BACK_OK="" SECTION_ASKED=0 KEYS_BOUND=""
declare -A PREV=() ASKED=()
line_keys() {  # at a terminal: word keys for `read -e` (bound once; all quiet, the shell isn't interactive)
    [ -z "$KEYS_BOUND" ] || return 0
    KEYS_BOUND=1
    bind '"\e[1;5D": backward-word' 2>/dev/null || true
    bind '"\e[1;5C": forward-word' 2>/dev/null || true
    bind '"\e[3;5~": kill-word' 2>/dev/null || true
    # Ctrl+Backspace sends ^H: only where a plain Backspace sends ^? (PuTTY in ^H mode would delete whole words)
    [[ $(stty -a 2>/dev/null) != *"erase = ^?"* ]] || bind '"\C-h": backward-kill-word' 2>/dev/null || true
}
ask() {  # ask VAR "question" [default]; dies if input ends with no default (no endless loops)
    [ -z "$ANSWERS" ] || { ans_ask "$@"; return; }
    local reply="" ed=() k="$1|$2|${3:-}"
    [ ! -t 0 ] || { line_keys; ed=(-e); }
    [ -z "${ASKED[$k]:-}" ] || PREV[$k]=""
    ASKED[$k]=1
    [ -z "$BACK_OK" ] || [ -z "${PREV[$k]:-}" ] || ed+=(-i "${PREV[$k]}")
    if ! read -r ${ed[@]+"${ed[@]}"} -p "$2${3:+ [$3]}: " reply && [ -z "$reply" ] && [ -z "${3:-}" ]; then
        printf '\n' >&2
        die "no answer to \"$2\" (input ended)"
    fi
    # shortcut: a pre-filled answer plus "<" also goes back (no answer here ends in "<"); an exact "<" is the contract
    [ -z "$BACK_OK" ] || [[ $reply != *'<' ]] || return 2
    SECTION_ASKED=$((SECTION_ASKED + 1))
    printf -v "$1" '%s' "${reply:-${3:-}}"
    [ -z "$BACK_OK" ] || PREV[$k]=${!1}
}
dc() { docker compose "$@" </dev/null; }  # docker must never eat the answers on stdin
yesno() {  # yesno "question" y|n [ANSWERS_KEY]  -> exit status 0 for yes (with --answers: from the file, else the default)
    [ -z "$ANSWERS" ] || { ans_yesno "${3:-NONE}" "$2"; return; }
    local reply="" hint="y/N" ed=() k="yn:${3:-$1}" def=$2
    [ -z "$BACK_OK" ] || def=${PREV[$k]:-$2}  # not pre-filled: "n" typed after a "y" would read "yn"
    [ "$def" = y ] && hint="Y/n"
    [ ! -t 0 ] || { line_keys; ed=(-e); }
    read -r ${ed[@]+"${ed[@]}"} -p "$1 [$hint]: " reply || true
    [ -z "$BACK_OK" ] || [[ $reply != *'<' ]] || return 2
    SECTION_ASKED=$((SECTION_ASKED + 1))
    reply=${reply:-$def}
    if [[ $reply =~ ^[Yy] ]]; then [ -z "$BACK_OK" ] || PREV[$k]=y; return 0; fi
    [ -z "$BACK_OK" ] || PREV[$k]=n
    return 1
}
secret() { head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n'; }  # 43 url-safe chars
env_get() { sed -n "s/^$1=//p" .env | tail -n 1; }                            # never `source` .env
env_set() {  # env_set KEY value  (values here never contain "|" or newlines)
    if grep -q "^$1=" .env; then sed -i "s|^$1=.*|$1=$2|" .env; else env_nl; printf '%s=%s\n' "$1" "$2" >> .env; fi
}
key_ok() { local k=$1; [ ${#k} -ge 32 ] && [ "$(printf '%s' "$k" | fold -w1 | sort -u | wc -l)" -ge 10 ]; }
is_ipv4() {  # four numbers 0-255: 300.1.1.1 would be saved, and docker compose then can't publish its ports
    [[ $1 =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    local o
    for o in "${BASH_REMATCH[@]:1}"; do [ $((10#$o)) -le 255 ] || return 1; done
}
is_name() {  # a host name, or an IPv4 address (only digits and dots: it must be a valid address, not 10.1.1)
    [[ $1 =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || return 1
    [[ $1 == *[!0-9.]* ]] || is_ipv4 "$1"
}
is_username() {  # the server's rule for a new username (server/smp/core/usernames.py): `smp bootstrap` refuses any other
    [[ $1 =~ ^[A-Za-z0-9._-]{1,64}$ ]] || return 1
    [[ $1 != .* && $1 != *. && $1 != *..* ]] || return 1
    case ${1,,} in administrator | guest | krbtgt | defaultaccount) return 1 ;; esac  # built-in domain accounts
}
add_name() {  # add_name LIST NAME -> LIST with NAME appended once (comma separated)
    case ",$1," in *",$2,"*) printf '%s' "$1" ;; *) printf '%s' "${1:+$1,}$2" ;; esac
}

# ------------------------------------------------------------------ access mode
# local = the school network only; hybrid / online = also a public route (frp through a VPS, or direct).
# Asked once, on a FRESH .env only; an existing .env is never asked anything new.
env_nl() { [ ! -s .env ] || [ -z "$(tail -c 1 .env)" ] || printf '\n' >> .env; }  # end the last line before appending
ask_secret() {  # ask_secret VAR "question": like ask, without echo; dies if input ends
    [ -z "$ANSWERS" ] || { ans_ask "$1" "$2" "" secret; return; }
    local reply=""
    if ! read -r -s -p "$2: " reply && [ -z "$reply" ]; then
        printf '\n' >&2
        die "no answer to \"$2\" (input ended)"
    fi
    [ ! -t 0 ] || printf '\n' >&2  # the typed answer wasn't echoed, so end the line here
    [ -z "$BACK_OK" ] || [ "$reply" != "<" ] || return 2
    SECTION_ASKED=$((SECTION_ASKED + 1))
    printf -v "$1" '%s' "$reply"
}
is_public_name() { is_name "$1" && ! is_ipv4 "$1" && [[ $1 == *.* ]]; }
is_port() { [[ $1 =~ ^[1-9][0-9]{0,4}$ ]] && [ "$1" -le 65535 ]; }
is_secret() { [[ $1 =~ ^[A-Za-z0-9._~:@/+=-]+$ ]]; }  # what .env, sed and docker compose pass through unchanged
trim() {  # trim "  text \r" -> text: leading and trailing whitespace, a pasted CR included
    local s=$1
    s=${s#"${s%%[![:space:]]*}"}
    printf '%s' "${s%"${s##*[![:space:]]}"}"
}
# ca_check FILE: succeeds when FILE is a readable PEM CA certificate (never a key); else says why not.
ca_check() {
    local f=$1
    if [ ! -f "$f" ] || [ ! -r "$f" ]; then warn "cannot read the file: $f"; return 1; fi
    if [ "$(wc -c < "$f")" -gt 65536 ]; then warn "that file is too large for a certificate: $f"; return 1; fi
    if grep -q 'PRIVATE KEY' "$f"; then warn "$f holds a private key: give the CA CERTIFICATE (ca.crt), never a key"; return 1; fi
    if command -v openssl >/dev/null 2>&1; then
        openssl x509 -in "$f" -noout >/dev/null 2>&1 || { warn "not a PEM certificate: $f"; return 1; }
    else
        grep -q -e '-----BEGIN CERTIFICATE-----' "$f" || { warn "not a PEM certificate (no BEGIN CERTIFICATE line): $f"; return 1; }
    fi
}
# ca_to_b64 FILE: the PEM CA certificate in FILE as one line of base64 in ACC_FRP_CA_B64; else says why not.
# It lands in .env: a certificate is public, a private key must never get there.
ca_to_b64() {
    ca_check "$1" || return 1
    ACC_FRP_CA_B64=$(base64 < "$1" | tr -d '\n\r')
}
is_email() { [[ $1 =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]]; }

# access_ask: asks the access questions, answers in ACC_* (nothing is written yet)
access_ask() {
    ACC_MODE=local ACC_HOST="" ACC_ROUTE=frp ACC_FRP_ADDR="" ACC_FRP_PORT=7000 ACC_FRP_TOKEN=""
    ACC_FRP_VERIFY=false ACC_FRP_CA_B64="" ACC_FRP_TLS_NAME=""
    local ca_path="" yn
    ACC_CERT_MODE=manual ACC_EMAIL="" ACC_CF_TOKEN=""
    say ""
    say "How will people reach SMP?"
    say "  local   the school network only (nothing is exposed to the internet)"
    say "  hybrid  the school network first, with a public route over the internet as the fallback"
    say "  online  the public route over the internet"
    say "hybrid and online need a VPS running frps (frp's server; see the docs), or a public address of this server's own."
    while :; do
        ask ACC_MODE "Access mode (local, hybrid or online)" local || return 2
        ACC_MODE=${ACC_MODE,,}
        case $ACC_MODE in local | hybrid | online) break ;; esac
        warn "type local, hybrid or online"
    done
    [ "$ACC_MODE" != local ] || return 0

    while :; do
        ask ACC_HOST "Public hostname people use from outside, e.g. smp.iskola.hu" || return 2
        ACC_HOST=${ACC_HOST,,}
        is_public_name "$ACC_HOST" && break
        warn "not a valid public hostname: $ACC_HOST (a DNS name like smp.iskola.hu: no address, no https://)"
    done
    say ""
    say "The public route: how $ACC_HOST reaches this server."
    say "  frp     through a VPS running frps (this server needs no public address; docs/frps-vps.md)"
    say "  direct  this server is reachable itself: a public address of its own, or the router forwards"
    say "          TCP 443 (or another port: SMP_PUBLIC_PORT in .env) and the WireGuard UDP port for the device tunnel to it"
    while :; do
        ask ACC_ROUTE "Public route (frp or direct)" frp || return 2
        ACC_ROUTE=${ACC_ROUTE,,}
        case $ACC_ROUTE in frp | direct) break ;; esac
        warn "type frp or direct"
    done
    if [ "$ACC_ROUTE" = direct ]; then
        say "Point $ACC_HOST's DNS at that public address and forward ONLY TCP 443 -> this host's HTTPS port and"
        say "the WireGuard UDP port (SMP_WG_PORT, default 51820; only for the device tunnel). Never forward 53 or 80."
        say "If the router forwards another public port instead of 443, set SMP_PUBLIC_PORT=<that port> in .env: PCs then use $ACC_HOST:<port>."
    else
        while :; do
            ask ACC_FRP_ADDR "frp server address (the VPS: its hostname or IP address)" || return 2
            is_name "$ACC_FRP_ADDR" && break
            warn "not a valid hostname or IP address: $ACC_FRP_ADDR"
        done
        while :; do
            ask ACC_FRP_PORT "frp server port" 7000 || return 2
            is_port "$ACC_FRP_PORT" && break
            warn "not a port number (1-65535): $ACC_FRP_PORT"
        done
        while :; do
            ask_secret ACC_FRP_TOKEN "Paste the frps token (auth.token in frps.toml on the VPS; ask its administrator if someone else runs it) (not shown, kept in .env)" || return 2
            ACC_FRP_TOKEN=$(trim "$ACC_FRP_TOKEN")
            is_secret "$ACC_FRP_TOKEN" && break
            warn "use letters, digits and . _ ~ : @ / + = - only (e.g. one made with: openssl rand -hex 32)"
        done

        say ""
        say "frpc encrypts the link to frps either way; checking frps's certificate also proves it is YOUR frps"
        say "(see docs/frps-vps.md, section 3, to give frps a certificate). It can be switched on later in .env."
        yn=0; yesno "Verify the frps certificate? (recommended once frps has a certificate you can name; default n)" n SMP_FRP_TLS_VERIFY || yn=$?
        [ $yn -ne 2 ] || return 2
        if [ $yn -eq 0 ]; then
            ACC_FRP_VERIFY=true
            while :; do
                ask ca_path "CA certificate file (PEM) that signed frps's certificate, e.g. ca.crt; empty = the system's trusted CAs (a public certificate)" || return 2
                ca_path=$(trim "$ca_path")
                ca_path=${ca_path/#\~\//$HOME/}
                [ -n "$ca_path" ] || break
                ca_to_b64 "$ca_path" && break
            done
            # Asked for a host name too: frps's certificate may be for another name (frpc checks this one).
            while :; do
                ask ACC_FRP_TLS_NAME "Name in frps's certificate (empty = the address $ACC_FRP_ADDR itself, which must then be in the certificate)" || return 2
                ACC_FRP_TLS_NAME=$(trim "$ACC_FRP_TLS_NAME")
                [ -z "$ACC_FRP_TLS_NAME" ] || is_name "$ACC_FRP_TLS_NAME" && break
                warn "not a valid host name: $ACC_FRP_TLS_NAME"
            done
        elif [ -n "$ANSWERS" ] && [ -n "${ANS[SMP_FRP_TLS_SERVER_NAME]:-}" ]; then
            warn "--answers: SMP_FRP_TLS_SERVER_NAME is ignored: SMP_FRP_TLS_VERIFY is not yes, frps's certificate is not checked"
        fi
    fi

    say ""
    say "The certificate for $ACC_HOST must be one browsers and the PCs trust (self-signed won't do):"
    say "  manual      you put fullchain.pem and privkey.pem into nginx/certs/ yourself"
    say "  letsencrypt Let's Encrypt issues and renews it automatically (DNS challenge through Cloudflare:"
    say "              the domain's DNS must be at Cloudflare)"
    while :; do
        ask ACC_CERT_MODE "Certificate (manual or letsencrypt)" manual || return 2
        ACC_CERT_MODE=${ACC_CERT_MODE,,}
        case $ACC_CERT_MODE in
            manual) break ;;
            letsencrypt | letsencrypt-cloudflare) ACC_CERT_MODE=letsencrypt-cloudflare; break ;;
        esac
        warn "type manual or letsencrypt"
    done
    [ "$ACC_CERT_MODE" = letsencrypt-cloudflare ] || return 0

    say ""
    say "Let's Encrypt needs an e-mail address (expiry notices: your own) and a Cloudflare API token."
    say "If someone else runs the domain's DNS, they give you the token. To create it yourself: in Cloudflare"
    say "(My Profile -> API Tokens), with two permissions only: Zone - Zone - Read and Zone - DNS - Edit, limited to"
    say "the single zone of $ACC_HOST. Don't use the Global API Key or a broader token: it is stored in this server's"
    say ".env (chmod 600)."
    while :; do
        ask ACC_EMAIL "E-mail address for Let's Encrypt" || return 2
        is_email "$ACC_EMAIL" && break
        warn "not a valid e-mail address: $ACC_EMAIL"
    done
    while :; do
        ask_secret ACC_CF_TOKEN "Cloudflare API token (not shown, kept in .env)" || return 2
        is_secret "$ACC_CF_TOKEN" && break
        warn "that doesn't look like a Cloudflare API token (letters, digits and . _ ~ : @ / + = - only)"
    done
}

# access_save: writes the answers of access_ask into .env (which is chmod 600 by then).
# COMPOSE_PROFILES makes `docker compose up -d` start frpc (and acme) by itself; local and direct leave frpc out.
access_save() {
    local profiles=""
    env_nl
    env_set SMP_ACCESS_MODE "$ACC_MODE"
    [ "$ACC_MODE" != local ] || return 0
    env_set SMP_PUBLIC_HOSTNAME "$ACC_HOST"
    env_set SMP_PUBLIC_ROUTE "$ACC_ROUTE"
    if [ "$ACC_ROUTE" = frp ]; then
        profiles=frp
        env_set SMP_FRP_SERVER_ADDR "$ACC_FRP_ADDR"
        env_set SMP_FRP_SERVER_PORT "$ACC_FRP_PORT"
        env_set SMP_FRP_TOKEN "$ACC_FRP_TOKEN"
    fi
    if [ "$ACC_FRP_VERIFY" = true ]; then
        env_set SMP_FRP_TLS_VERIFY true
        [ -z "$ACC_FRP_CA_B64" ] || env_set SMP_FRP_CA_B64 "$ACC_FRP_CA_B64"
        [ -z "$ACC_FRP_TLS_NAME" ] || env_set SMP_FRP_TLS_SERVER_NAME "$ACC_FRP_TLS_NAME"
    fi
    env_set SMP_CERT_MODE "$ACC_CERT_MODE"
    if [ "$ACC_CERT_MODE" = letsencrypt-cloudflare ]; then
        env_set SMP_ACME_EMAIL "$ACC_EMAIL"
        env_set CLOUDFLARE_API_TOKEN "$ACC_CF_TOKEN"
        env_set SMP_CERT_RELOAD 1
        profiles=$(add_name "$profiles" acme)
    fi
    [ -z "$profiles" ] || env_set COMPOSE_PROFILES "$profiles"
}

# ------------------------------------------------------------------ Windows domain controller
# An optional Samba AD domain controller (compose service samba-dc, profile "domain"). Asked once,
# on a FRESH .env only, like the access mode; an existing .env's DC keys are never asked or changed.
# The container provisions the domain by itself on its first start, from the keys written here.
is_ad_domain() {  # is_ad_domain NAME [local_ok]: a DNS name of at least 2 labels (each 1-63 of a-z 0-9 -), at most 253 characters, no trailing dot, not .local (unless local_ok)
    local d=$1 l
    [ ${#d} -le 253 ] && [[ $d == *.* ]] && [[ $d != *. ]] || return 1
    [[ $d != *.local ]] || [ -n "${2:-}" ] || return 1  # .local is mDNS's: it breaks Kerberos and DNS on Windows and Linux
    local IFS=.
    # shellcheck disable=SC2086  # (splitting on the dots is the point)
    for l in $d; do
        [[ $l =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || return 1
    done
    [[ ${d##*.} =~ ^[0-9]+$ ]] && return 1  # an address, not a name
    return 0
}
is_netbios() { [[ $1 =~ ^[A-Z0-9]([A-Z0-9-]{0,13}[A-Z0-9])?$ ]] && [[ ! $1 =~ ^[0-9]+$ ]]; }  # 1-15, upper case, not all digits
netbios_from() {  # netbios_from AD_DOMAIN -> a NetBIOS name from its first useful label (ad.smp.iskola.hu -> ISKOLA)
    local l n labels=() i=0
    IFS=. read -ra labels <<<"$1"
    l=${labels[0]}
    # "ad" and "smp" are only the usual prefixes; the school's own name follows (the last label, the TLD, never counts)
    while [ $i -lt $((${#labels[@]} - 2)) ] && { [ "$l" = ad ] || [ "$l" = smp ]; }; do i=$((i + 1)); l=${labels[$i]}; done
    n=$(printf '%s' "${l^^}" | tr -cd 'A-Z0-9-')
    n=${n:0:15}
    n=${n#"${n%%[!-]*}"}; n=${n%"${n##*[!-]}"}  # no hyphen at either end
    if [ -z "$n" ] || [[ $n =~ ^[0-9]+$ ]]; then n=SCHOOL${n:0:9}; fi
    printf '%s' "$n"
}
gen_ad_password() {  # 24 random letters and digits, with at least one upper case, lower case and digit (AD complexity)
    local p
    while :; do
        # (the whole stream is read first: cutting a pipe short would fail under pipefail)
        p=$(head -c 512 /dev/urandom | tr -dc 'A-Za-z0-9')
        p=${p:0:24}
        if [ ${#p} = 24 ] && [[ $p =~ [A-Z] ]] && [[ $p =~ [a-z] ]] && [[ $p =~ [0-9] ]]; then printf '%s' "$p"; return 0; fi
    done
}
ip_to_int() {  # ip_to_int A.B.C.D -> the address as a number; fails for a bad address
    local a b c d
    is_ipv4 "$1" || return 1
    IFS=. read -r a b c d <<<"$1"
    [ $((10#$a)) -le 255 ] && [ $((10#$b)) -le 255 ] && [ $((10#$c)) -le 255 ] && [ $((10#$d)) -le 255 ] || return 1
    printf '%s' $(((10#$a << 24) + (10#$b << 16) + (10#$c << 8) + 10#$d))
}
is_cidr() { [[ $1 =~ ^[0-9.]+/[0-9]{1,2}$ ]] && ip_to_int "${1%/*}" >/dev/null && [ "${1#*/}" -le 32 ]; }
ip_in_cidr() {  # ip_in_cidr IP CIDR
    local ip net bits mask
    ip=$(ip_to_int "$1") && net=$(ip_to_int "${2%/*}") || return 1
    bits=${2#*/}
    mask=$(((0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF))
    [ $((ip & mask)) = $((net & mask)) ]
}
dc_ip_default() {  # dc_ip_default CIDR -> the second address after the network's own: 10.77.0.0/16 -> 10.77.0.2 (the gateway has .1)
    local net bits mask n
    is_cidr "$1" || return 1
    bits=${1#*/}
    [ "$bits" -le 29 ] || return 1
    net=$(ip_to_int "${1%/*}")
    mask=$(((0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF))
    n=$(((net & mask) + 2))
    printf '%d.%d.%d.%d' $((n >> 24 & 255)) $((n >> 16 & 255)) $((n >> 8 & 255)) $((n & 255))
}
top_addr() {  # top_addr CIDR N -> the Nth address below the broadcast address: 172.31.255.0/24 1 -> 172.31.255.254
    local net bits mask n
    is_cidr "$1" || return 1
    bits=${1#*/}
    [ "$bits" -le 29 ] || return 1
    net=$(ip_to_int "${1%/*}")
    mask=$(((0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF))
    n=$(((net & mask | (~mask & 0xFFFFFFFF)) - $2))
    printf '%d.%d.%d.%d' $((n >> 24 & 255)) $((n >> 16 & 255)) $((n >> 8 & 255)) $((n & 255))
}
is_ip_list() {  # comma separated IPv4 addresses / CIDRs, at least one
    local x any=no
    [[ $1 != ,* && $1 != *, && $1 != *,,* ]] || return 1
    for x in ${1//,/ }; do
        if [[ $x == */* ]]; then is_cidr "$x" || return 1; else ip_to_int "$x" >/dev/null || return 1; fi
        any=yes
    done
    [ $any = yes ]
}
dc_env_or() {  # dc_env_or KEY DEFAULT: the .env value, or DEFAULT (a fresh .env doesn't exist yet: its values are the defaults)
    local v=""
    if [ -f .env ]; then v=$(env_get "$1"); elif [ -n "$ANSWERS" ] && [[ -v ANS[$1] ]]; then v=${ANS[$1]}; fi
    printf '%s' "${v:-$2}"
}
# dc_ask_ip EXCLUDE: asks for the DC's extra LAN address (answer in DC_IP); not EXCLUDE (this server's own address
# or the sinkhole's: both would be on port 53), and not inside the docker network
dc_ask_ip() {
    local exclude=$1 addrs
    while :; do
        ask DC_IP "The domain controller's own LAN IPv4 address (an extra address of this server)" || return 2
        if ! ip_to_int "$DC_IP" >/dev/null; then warn "not an IPv4 address: $DC_IP"; continue; fi
        if [ "$DC_IP" = "$exclude" ]; then warn "$DC_IP is this server's own address (DNS sinkhole): the DC needs a different one"; continue; fi
        if ip_in_cidr "$DC_IP" "$(dc_env_or SMP_DOCKER_SUBNET 172.31.255.0/24)"; then warn "$DC_IP is inside SMP's docker network (SMP_DOCKER_SUBNET)"; continue; fi
        break
    done
    if command -v ip >/dev/null 2>&1; then
        addrs=$(ip -4 -o addr show 2>/dev/null || true)
        if ! grep -qE "inet ${DC_IP//./\\.}/" <<<"$addrs"; then
            warn "$DC_IP is not an address of this server yet (ip -4 addr doesn't show it). Add it to the network interface"
            warn "permanently (e.g. in /etc/network/interfaces or netplan), or the PCs on the LAN can't reach the DC; SMP_DC_IP in .env."
        fi
    fi
}

# dc_ip_check: with SMP_DC_LAN_ACCESS on / allowlist the PCs reach the DC at SMP_DC_IP on the LAN, so it must be an
# address of this host. The DC still starts without it (net.ipv4.ip_nonlocal_bind, see nonlocal_bind), but nobody
# answers ARP for the address and every domain logon fails. Run after every start; only a warning (an upgrade must work).
dc_ip_check() {
    local ip addrs
    case $(env_get SMP_DC_LAN_ACCESS) in on | allowlist) ;; *) return 0 ;; esac
    ip=$(env_get SMP_DC_IP)
    command -v ip >/dev/null 2>&1 && [ -n "$ip" ] || return 0
    addrs=$(ip -o -4 addr 2>/dev/null || true)
    [ -n "$addrs" ] || return 0  # (can't tell)
    ! grep -qE "inet ${ip//./\\.}/" <<<"$addrs" || return 0
    warn ""
    warn "WARNING: the domain controller's address SMP_DC_IP=$ip is not an address of this server (ip -4 addr doesn't show it)."
    warn "The DC is running, but nothing on this network answers for $ip: the PCs on the LAN can't reach the domain controller"
    warn "and every domain logon fails (\"the domain isn't available\"). Add $ip to this server's LAN interface permanently"
    warn "(e.g. in /etc/network/interfaces or netplan), or correct SMP_DC_IP in .env; then run: docker compose up -d samba-dc"
    warn ""
}

# dc_ask_external: the questions for a domain controller the school already has (answers in DC_DOMAIN / DC_IP and
# EXT_*; nothing is written yet). SMP only reads it over LDAP: it never provisions or changes that domain.
dc_ask_external() {
    DC_EXT=yes EXT_ENC=ldaps EXT_TLS_NAME="" EXT_CA="" EXT_USER="" EXT_PASS="" EXT_STUDENTS="" EXT_STAFF="" EXT_JOIN=no EXT_JOIN_OU=""
    say ""
    say "The external domain controller: the school's own (Windows Server AD or compatible). SMP reads its users"
    say "and groups over LDAP with a read-only account. It needs the DC's address and a certificate SMP can check."
    while :; do
        ask DC_DOMAIN "AD domain name of that domain (e.g. school.lan)" || return 2
        DC_DOMAIN=$(trim "${DC_DOMAIN,,}")
        if ! is_ad_domain "$DC_DOMAIN" local_ok; then  # an existing domain: .local is accepted (SMP's own DC refuses it)
            warn "not a valid domain name: $DC_DOMAIN (2 or more labels of letters, digits and -, e.g. school.lan)"
            continue
        fi
        if [ "$DC_DOMAIN" = "${ACC_HOST:-}" ] || [ "$DC_DOMAIN" = "${host_fqdn:-}" ]; then
            warn "that is the name of SMP / this server itself: give the domain's own name"
            continue
        fi
        [[ $DC_DOMAIN != *.local ]] || warn "$DC_DOMAIN ends in .local, which clashes with mDNS: the PCs must use the DC's DNS (set the DNS upstream in Settings) for it to work"
        break
    done
    ext_dc_ask_ip "${lan:-}" || return 2
    while :; do
        ask EXT_ENC "Encryption of the LDAP connection: ldaps (TLS on port 636) or starttls (port 389)" ldaps || return 2
        EXT_ENC=$(trim "${EXT_ENC,,}")
        case $EXT_ENC in ldaps | starttls) break ;; esac
        warn "type ldaps or starttls"
    done
    while :; do
        ask EXT_TLS_NAME "The DC's DNS host name, as in its certificate (e.g. dc1.$DC_DOMAIN)" || return 2
        EXT_TLS_NAME=$(trim "${EXT_TLS_NAME,,}")
        is_name "$EXT_TLS_NAME" && ! is_ipv4 "$EXT_TLS_NAME" && break
        warn "not a valid host name: $EXT_TLS_NAME"
    done
    while :; do
        ask EXT_CA "CA certificate file (PEM) that signed the DC's certificate; empty = the system's trusted CAs" || return 2
        EXT_CA=$(trim "$EXT_CA")
        EXT_CA=${EXT_CA/#\~\//$HOME/}
        [ -n "$EXT_CA" ] || break
        ca_check "$EXT_CA" && break
    done
    while :; do
        ask EXT_USER "Read-only bind account (e.g. smp-read@$DC_DOMAIN, or its DN)" || return 2
        EXT_USER=$(trim "$EXT_USER")
        case $EXT_USER in '' | *[\|\&\\\$\#\"\'\`]*) ;; *) break ;; esac
        warn "empty, or has a character that .env can't hold (| & \\ \$ # quotes)"
    done
    while :; do
        ask_secret EXT_PASS "The bind account's password (not shown, kept in secrets/ext_dc/bind_password)" || return 2
        [ -n "$EXT_PASS" ] && break
        warn "the password is empty"
    done
    say ""
    say "Which AD groups are the students and the staff: their members (nested groups included) become SMP students"
    say "and teachers. A group's name (sAMAccountName) or its full DN; empty = map it later in Settings -> Directory."
    local g var yn
    for g in "EXT_STUDENTS|students" "EXT_STAFF|staff"; do
        var=${g%%|*}
        while :; do
            ask "$var" "AD group of the ${g#*|}, or empty" || return 2
            printf -v "$var" %s "$(trim "${!var}")"
            case ${!var} in *[\|\&\\\$\#\"\'\`]*) ;; *) break ;; esac
            warn "has a character that .env can't hold (| & \\ \$ # quotes)"
        done
    done
    say ""
    say "SMP can also join the PCs to this domain: it then creates, removes and resets their computer accounts in ONE OU"
    say "of the domain, with the bind account's delegated rights (nothing else in the domain). Not yet tested against a real Windows DC."
    yn=0; yesno "Let SMP join PCs to this domain? (needs the bind account's delegated rights on one OU, see docs/domain-controller.md)" n SMP_EXT_DC_JOIN || yn=$?
    [ $yn -ne 2 ] || return 2
    if [ $yn -eq 0 ]; then
        EXT_JOIN=yes
        while :; do
            ask EXT_JOIN_OU "The OU for the computer accounts, as a full DN (e.g. OU=SMP Computers,DC=${DC_DOMAIN//./,DC=})" || return 2
            EXT_JOIN_OU=$(trim "$EXT_JOIN_OU")
            case ${EXT_JOIN_OU^^} in *[\|\&\\\$\#\"\'\`]*) warn "has a character that .env can't hold (| & \\ \$ # quotes)"; continue ;; esac
            [[ ${EXT_JOIN_OU^^} == OU=* && ${EXT_JOIN_OU^^} == *DC=* ]] && break
            warn "a full DN of an OU is needed: it starts with OU= and has the domain's DC= parts"
        done
        say ""
        say "SMP changes this domain only in that OU. Before the first join, delegate the rights to the bind account and put it"
        say "into Protected Users: the PowerShell snippet is in docs/domain-controller.md (External domain controller). Group policies (GPO) are not available."
    else
        say ""
        say "SMP never changes this domain. Domain join and group policies (GPO) are not available."
    fi
    say "If the PCs must use the DC's DNS, set the DNS upstream in Settings."
}
# ext_dc_ask_ip EXCLUDE: the external DC's IPv4 address in DC_IP; never EXCLUDE (this server's own: the DNS sinkhole's)
ext_dc_ask_ip() {
    while :; do
        ask DC_IP "The external domain controller's IPv4 address (the PCs use it as the DNS server of the domain)" || return 2
        DC_IP=$(trim "$DC_IP")
        if ! ip_to_int "$DC_IP" >/dev/null; then warn "not an IPv4 address: $DC_IP"; continue; fi
        [ "$DC_IP" != "$1" ] || { warn "$DC_IP is this server's own address: the external DC is another machine"; continue; }
        break
    done
}

# dc_ask: the questions, answers in DC_* (nothing is written yet). Needs ACC_MODE / ACC_HOST from access_ask.
# DC_MODE: samba (SMP's own DC, DC_ON=yes), external (a DC the school has, DC_EXT=yes, only for local / hybrid) or none.
dc_ask() {
    DC_ON=no DC_EXT=no DC_MODE=none DC_DOMAIN="" DC_NETBIOS="" DC_IP="" DC_LAN=off DC_ALLOW=""
    local def="" subnet d ext_ok=yes
    [ "${ACC_MODE:-local}" != online ] || ext_ok=no
    say ""
    say "SMP can run a Windows domain controller (Samba AD) for the school's PCs: domain accounts and logon."
    if [ -n "$ANSWERS" ] && [[ ! -v ANS[SMP_DC_MODE] ]]; then  # --answers without SMP_DC_MODE: the DC is wanted when SMP_AD_DOMAIN is given
        [ -z "${ANS[SMP_AD_DOMAIN]:-}" ] || DC_MODE=samba
    else
        say "  1  yes: SMP's own domain controller (Samba AD)"
        [ $ext_ok = no ] || say "  2  no: connect to an EXTERNAL domain controller the school already has (Windows AD or compatible)"
        say "  3  no domain controller"
        while :; do
            ask DC_MODE "Windows domain controller (1, 2 or 3)" 3 || return 2
            case ${DC_MODE,,} in
                1 | samba | y | yes) DC_MODE=samba ;;
                2 | external)
                    if [ $ext_ok = no ]; then warn "an external domain controller is for the school-network-only and hybrid access modes (not online)"; continue; fi
                    DC_MODE=external ;;
                3 | none | n | no | "") DC_MODE=none ;;
                *) warn "type 1, 2 or 3"; continue ;;
            esac
            break
        done
    fi
    case $DC_MODE in
        none) return 0 ;;
        external) dc_ask_external; return ;;
    esac
    DC_ON=yes
    say ""
    say "The domain name must be a subdomain of a name the school owns (e.g. ad.iskola.hu), never .local,"
    say "and different from the name people use to open SMP (the PCs send the whole domain to the DC)."
    [ -z "${ACC_HOST:-}" ] || def=ad.$ACC_HOST
    while :; do
        ask DC_DOMAIN "AD domain name" "$def" || return 2
        DC_DOMAIN=$(trim "${DC_DOMAIN,,}")
        if ! is_ad_domain "$DC_DOMAIN"; then
            warn "not a valid domain name: $DC_DOMAIN (2 or more labels of letters, digits and -, e.g. ad.iskola.hu; not .local)"
            continue
        fi
        if [ "$DC_DOMAIN" = "${ACC_HOST:-}" ] || [ "$DC_DOMAIN" = "${host_fqdn:-}" ]; then
            warn "that is the name of SMP / this server itself: the domain needs its own, e.g. ad.$DC_DOMAIN"
            continue
        fi
        break
    done
    def=$(netbios_from "$DC_DOMAIN")
    while :; do
        ask DC_NETBIOS "NetBIOS (short) domain name, up to 15 letters/digits/-" "$def" || return 2
        DC_NETBIOS=$(trim "${DC_NETBIOS^^}")
        is_netbios "$DC_NETBIOS" && break
        warn "not valid: $DC_NETBIOS (1-15 characters A-Z 0-9 -, not only digits)"
    done

    say ""
    say "Who on the school network may reach the DC? (PCs outside it always use the tunnel.)"
    say "  off        only through the tunnel; nothing on the LAN can reach it (the default with a public route)"
    say "  allowlist  also the addresses you list (printers, Linux machines, admin tests), never a student or guest network"
    say "  on         everything on the school network (the default for a school-network-only install: the LAN must be trusted)"
    def=off
    [ "$ACC_MODE" != local ] || def=on
    while :; do
        ask DC_LAN "LAN access to the DC (off, allowlist or on)" "$def" || return 2
        DC_LAN=${DC_LAN,,}
        case $DC_LAN in off | allowlist | on) break ;; esac
        warn "type off, allowlist or on"
    done
    if [ "$DC_LAN" = allowlist ]; then
        while :; do
            ask DC_ALLOW "Addresses allowed to reach the DC (IPv4 addresses or CIDR ranges, comma separated)" || return 2
            DC_ALLOW=$(trim "${DC_ALLOW// /}")
            is_ip_list "$DC_ALLOW" && break
            warn "not a list of IPv4 addresses / ranges like 192.168.1.50,192.168.2.0/24: $DC_ALLOW"
        done
    fi
    if [ "$DC_LAN" = off ]; then
        # Inside the tunnel's network (the gateway has the first address); read from .env so a customised subnet is respected.
        subnet=$(dc_env_or SMP_WG_SUBNET 10.77.0.0/16)
        DC_IP=$(dc_ip_default "$subnet") || die "SMP_WG_SUBNET ($subnet) is not a usable IPv4 range (e.g. 10.77.0.0/16)"
        d=$(dc_env_or SMP_DOCKER_SUBNET 172.31.255.0/24)
        ! ip_in_cidr "$DC_IP" "$d" || die "the DC's tunnel address $DC_IP is inside SMP_DOCKER_SUBNET ($d): change SMP_WG_SUBNET or SMP_DOCKER_SUBNET"
    else
        say ""
        say "On the LAN the DC needs an address of its own: an EXTRA IPv4 address of this server (not ${lan:-its main one}, which"
        say "the DNS sinkhole uses). Add it to the server's network interface permanently (e.g. in /etc/network/interfaces or netplan)."
        dc_ask_ip "${lan:-}" || return 2
    fi
}

write_secret() {  # write_secret NAME VALUE -> secrets/NAME (the folder mode 700, the file 600, no newline at the end)
    mkdir -p secrets && chmod 700 secrets
    if ! { (umask 077 && printf '%s' "$2" >"secrets/$1") && chmod 600 "secrets/$1"; }; then die "can't write secrets/$1"; fi
}

# env_secrets: the secrets of .env that read-only containers get as files (docker-compose.yml `secrets:`: Compose can
# only mount a file into those, not copy a value from .env), written from .env at every run, so .env stays the place
# to set them: secrets/dns_sync_token (server and DNS sinkhole), frp_token (frpc), cloudflare_api_token (acme); empty
# when the setting is. Mode 644 inside the 700 folder: the server reads it as uid 10001, the others as a root without
# capabilities. Rewritten in place, so a running container's mount sees the new value at its next start.
env_secrets() {
    local pair name value
    { mkdir -p secrets && chmod 700 secrets; } || die "can't create secrets/"
    for pair in dns_sync_token=SMP_DNS_SYNC_TOKEN frp_token=SMP_FRP_TOKEN cloudflare_api_token=CLOUDFLARE_API_TOKEN; do
        name=${pair%%=*}
        value=$(env_get "${pair#*=}")
        case $value in \"*\" | \'*\') value=${value:1:${#value}-2} ;; esac  # quoted in .env: compose drops the quotes
        { printf '%s' "$value" >"secrets/$name" && chmod 644 "secrets/$name"; } || die "can't write secrets/$name"
    done
}

# dc_save_external: the external DC's connection into .env, its bind password (and CA) into secrets/ext_dc/. That
# folder is mounted read-only into the server by docker-compose.ext-dc.yml (COMPOSE_FILE, /run/ext_dc): the server runs
# as uid 10001, so the files are world-readable, behind secrets/ (mode 700). A folder, not single files: a missing file would become a directory.
dc_save_external() {
    local url=ldaps://$DC_IP
    [ "$EXT_ENC" = ldaps ] || url=ldap://$DC_IP
    env_nl
    mkdir -p secrets/ext_dc && chmod 755 secrets/ext_dc
    write_secret ext_dc/bind_password "$EXT_PASS"
    chmod 644 secrets/ext_dc/bind_password
    if [ -n "$EXT_CA" ]; then
        # shellcheck disable=SC2015  # die if either the copy or the chmod fails
        cp "$EXT_CA" secrets/ext_dc/ca.pem && chmod 644 secrets/ext_dc/ca.pem || die "can't write secrets/ext_dc/ca.pem"
    fi
    local compose=docker-compose.yml:docker-compose.ext-dc.yml  # the join helper is opt-in: the file is left out (or removed again) on "no"
    [ "${EXT_JOIN:-no}" != yes ] || compose+=:docker-compose.ext-join.yml
    env_set COMPOSE_FILE "$compose"
    env_set SMP_DC_MODE external
    env_set SMP_AD_DOMAIN "$DC_DOMAIN"
    env_set SMP_DC_IP "$DC_IP"
    env_set SMP_EXT_DC_URL "$url"
    env_set SMP_EXT_DC_TLS_NAME "$EXT_TLS_NAME"
    env_set SMP_EXT_DC_CA_FILE "${EXT_CA:+/run/ext_dc/ca.pem}"
    env_set SMP_EXT_DC_BIND_USER "$EXT_USER"
    [ -z "$EXT_STUDENTS" ] || env_set SMP_EXT_DC_STUDENT_GROUP "$EXT_STUDENTS"
    [ -z "$EXT_STAFF" ] || env_set SMP_EXT_DC_STAFF_GROUP "$EXT_STAFF"
    env_set SMP_EXT_DC_BIND_PASSWORD_FILE /run/ext_dc/bind_password
    if [ "${EXT_JOIN:-no}" = yes ]; then
        env_set SMP_EXT_DC_JOIN on
        env_set SMP_EXT_DC_COMPUTERS_OU "$EXT_JOIN_OU"
    else
        env_set SMP_EXT_DC_JOIN off
    fi
}

# dc_save: writes the answers of dc_ask into .env (and the Administrator password into secrets/) (after access_save: COMPOSE_PROFILES keeps its profiles).
dc_save() {
    [ "${DC_EXT:-no}" != yes ] || { dc_save_external; return; }
    [ "$DC_ON" = yes ] || return 0
    local profiles
    env_nl
    env_set SMP_AD_DOMAIN "$DC_DOMAIN"
    env_set SMP_AD_NETBIOS "$DC_NETBIOS"
    # Generated, never asked: only the DC's first provisioning uses it. A file (compose passes it as a secret), not
    # .env and not an environment variable: `docker inspect` doesn't show it. upgrade.sh never touches secrets/.
    write_secret ad_admin_password "$(gen_ad_password)"
    env_set SMP_DC_IP "$DC_IP"
    env_set SMP_DC_LAN_ACCESS "$DC_LAN"
    [ "$DC_LAN" != allowlist ] || env_set SMP_DC_LAN_ALLOW "$DC_ALLOW"
    profiles=$(add_name "$(env_get COMPOSE_PROFILES)" domain)
    # Off: the DC is only reachable through the tunnel, so the gateway must run. On / allowlist: the DC gets its LAN
    # address from the extra compose file (compose reads COMPOSE_FILE from .env: every docker compose call runs in this folder).
    if [ "$DC_LAN" = off ]; then
        profiles=$(add_name "$profiles" tunnel)
    else
        env_set COMPOSE_FILE docker-compose.yml:docker-compose.dc-lan.yml
    fi
    env_set COMPOSE_PROFILES "$profiles"
}

# dc_wait: waits (up to 10 minutes: Samba may convert its database on the first start of a new version, as upgrade.sh's
# replica wait allows) for the samba-dc container to run healthy; dc_ok = yes / no, state = the last one seen
dc_wait() {
    local cid
    dc_ok=no state=""
    for _ in $(seq 1 300); do
        cid=$(dc ps -q samba-dc 2>/dev/null || true)
        state=""
        [ -z "$cid" ] || state=$(docker inspect -f '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$cid" 2>/dev/null </dev/null || true)
        case $state in
            "running healthy" | "running none") dc_ok=yes; break ;;
            exited* | dead*) break ;;  # (a restarting one is waited for until the end)
        esac
        sleep 2
    done
}

# ------------------------------------------------------------------ second domain controller (--replica-dc)
# A replica of the school's domain controller on ANOTHER host of its network, from docker-compose.dc-replica.yml, in
# a folder with no .env (a copy of SMP: nothing but the replica runs there). Asked like the questions above.
is_dc_name() { [[ $1 =~ ^[a-z0-9]([a-z0-9-]{0,13}[a-z0-9])?$ ]] && [ "$1" != dc ]; }  # the computer name; "dc" is the first DC's
replica_dc_install() {  # replica_dc_install THIS_HOSTS_MAIN_ADDRESS
    local lan_main=$1 def access allow subnet
    step "Second domain controller (replica)"
    [ ! -e .env ] || die "$PWD/.env exists: a replica is set up in a folder of its own (a copy of SMP with no .env on the replica's host), not where SMP runs"
    [ -f docker-compose.dc-replica.yml ] || die "docker-compose.dc-replica.yml is missing in $PWD (this SMP has no replica support)"
    say "The replica joins the school's existing domain: it needs the first domain controller's address and the"
    say "domain Administrator's CURRENT password (secrets/ad_admin_password there, if it was not changed in the domain)."
    while :; do
        ask DC_DOMAIN "AD domain name (the existing domain, e.g. ad.iskola.hu)"
        DC_DOMAIN=$(trim "${DC_DOMAIN,,}")
        is_ad_domain "$DC_DOMAIN" && break
        warn "not a valid domain name: $DC_DOMAIN (2 or more labels of letters, digits and -, e.g. ad.iskola.hu; not .local)"
    done
    def=$(netbios_from "$DC_DOMAIN")
    while :; do
        ask DC_NETBIOS "NetBIOS (short) domain name, as in the domain" "$def"
        DC_NETBIOS=$(trim "${DC_NETBIOS^^}")
        is_netbios "$DC_NETBIOS" && break
        warn "not valid: $DC_NETBIOS (1-15 characters A-Z 0-9 -, not only digits)"
    done
    while :; do
        ask RD_HOST "This host's main LAN IPv4 address (the one its packets leave with)" "$lan_main"
        RD_HOST=$(trim "$RD_HOST")
        ip_to_int "$RD_HOST" >/dev/null && break
        warn "not an IPv4 address: $RD_HOST"
    done
    say "The replica needs an address of its own on the school network: an EXTRA IPv4 address of this host (not $RD_HOST)."
    dc_ask_ip "$RD_HOST"
    while :; do
        ask RD_NAME "The replica's computer name (not dc: that is the first one's)" dc2
        RD_NAME=$(trim "${RD_NAME,,}")
        is_dc_name "$RD_NAME" && break
        warn "not valid: $RD_NAME (1-15 characters a-z 0-9 -, not dc)"
    done
    while :; do
        ask RD_PRIMARY "The first domain controller's own LAN IPv4 address (SMP_DC_IP in the first host's .env)"
        RD_PRIMARY=$(trim "$RD_PRIMARY")
        if ! ip_to_int "$RD_PRIMARY" >/dev/null; then warn "not an IPv4 address: $RD_PRIMARY"; continue; fi
        [ "$RD_PRIMARY" != "$DC_IP" ] && break
        warn "that is this replica's own address"
    done
    while :; do
        ask RD_PRIMARY_HOST "The first domain controller's HOST: its main LAN IPv4 address (behind Docker's NAT its packets come from it)"
        RD_PRIMARY_HOST=$(trim "$RD_PRIMARY_HOST")
        if ! ip_to_int "$RD_PRIMARY_HOST" >/dev/null; then warn "not an IPv4 address: $RD_PRIMARY_HOST"; continue; fi
        [ "$RD_PRIMARY_HOST" != "$RD_HOST" ] && break
        warn "that is this host's own address"
    done
    while :; do
        ask_secret RD_PASS "The domain Administrator's current password (not shown, kept in secrets/ad_admin_password)"
        [ -n "$RD_PASS" ] && break
        warn "the password is empty"
    done
    # Who on the LAN may reach it: on, unless --answers says allowlist (no question: the first DC's choice is the usual one)
    access=${ANS[SMP_DC_LAN_ACCESS]:-on} allow=${ANS[SMP_DC_LAN_ALLOW]:-} subnet=${ANS[SMP_DOCKER_SUBNET]:-}
    case $access in on) ;; allowlist) is_ip_list "$allow" || die "--answers: SMP_DC_LAN_ALLOW is not a list of IPv4 addresses / ranges: $allow" ;; *) die "--answers: SMP_DC_LAN_ACCESS must be on or allowlist for a replica (got \"$access\")" ;; esac

    printf '# the second domain controller (written by install.sh --replica-dc)\n' >.env
    chmod 600 .env
    env_set SMP_DC_ROLE replica
    env_set SMP_DC_NAME "$RD_NAME"
    env_set SMP_AD_DOMAIN "$DC_DOMAIN"
    env_set SMP_AD_NETBIOS "$DC_NETBIOS"
    env_set SMP_DC_IP "$DC_IP"
    env_set SMP_DC_PRIMARY_IP "$RD_PRIMARY"
    env_set SMP_DC_PEERS "$RD_PRIMARY_HOST,$RD_PRIMARY"
    env_set SMP_DC_LAN_ACCESS "$access"
    [ "$access" != allowlist ] || env_set SMP_DC_LAN_ALLOW "$allow"
    [ -z "$subnet" ] || env_set SMP_DOCKER_SUBNET "$subnet"
    env_set COMPOSE_FILE docker-compose.dc-replica.yml
    write_secret ad_admin_password "$RD_PASS"
    say "created .env and secrets/ad_admin_password (mode 600)"

    step "Building and starting the replica (it joins the domain: allow a few minutes)"
    nonlocal_bind
    dc up -d --build || die "building / starting the replica failed (see above); fix the cause, then run: docker compose up -d --build"
    dc_wait
    if [ $dc_ok != yes ]; then
        warn "The replica did not become healthy (state: ${state:-not created})."
        dc logs --no-log-prefix --tail 30 samba-dc 2>/dev/null || true
        die "see: docker compose logs samba-dc (is the first DC reachable at $RD_PRIMARY, and the password right?), then run: docker compose up -d"
    fi
    say "${G}the replica $RD_NAME is up${N} at $DC_IP (domain $DC_DOMAIN)"
    dc_ip_check
    step "Now, on the first domain controller's host ($RD_PRIMARY_HOST)"
    say "1. in its .env set (add both addresses to the list if it has one already):"
    say "     SMP_DC_PEERS=$RD_HOST,$DC_IP"
    say "   and recreate its domain controller:  docker compose up -d samba-dc"
    say "2. in the .env of the SMP server (the stack with the web portal; the same host, if it is the one) set:"
    say "     SMP_DC2_IP=$DC_IP"
    say "   (a further replica: after a comma, e.g. SMP_DC2_IP=<the first replica's address>,$DC_IP; at most 3 replicas)"
    say "   Other replicas, if any: add $RD_HOST,$DC_IP to their SMP_DC_PEERS too and recreate their samba-dc."
    say "   and recreate the server:  docker compose up -d server"
    say "The school's PCs on the LAN then get $DC_IP as their second domain DNS server."
}

# ------------------------------------------------------------------ scheduled backups
# Asked once, on a FRESH .env only, like the questions above. An .env without these keys means daily / 14 days
# (tools/backup.sh). They are applied by tools/backup.sh --install-timer, which every run of this installer does.
is_backup_interval() { case $1 in off | hourly | daily | weekly) return 0 ;; *) return 1 ;; esac; }
is_days() { [[ $1 =~ ^[1-9][0-9]{0,3}$ ]]; }

# backup_ask: the questions, answers in BK_INTERVAL / BK_KEEP (nothing is written yet)
backup_ask() {
    BK_INTERVAL=daily BK_KEEP=14
    say ""
    say "SMP can back itself up on a schedule (encrypted, into backups/scheduled/ in this folder):"
    say "the database, and the domain controller if you set one up."
    while :; do
        ask BK_INTERVAL "Scheduled backups (off, hourly, daily or weekly)" daily || return 2
        BK_INTERVAL=${BK_INTERVAL,,}
        is_backup_interval "$BK_INTERVAL" && break
        warn "type off, hourly, daily or weekly"
    done
    [ "$BK_INTERVAL" != off ] || return 0
    while :; do
        ask BK_KEEP "Keep the backups for how many days (the newest one is always kept)" 14 || return 2
        is_days "$BK_KEEP" && break
        warn "not a number of days (a whole number, 1 or more): $BK_KEEP"
    done
}

backup_save() {
    env_nl
    env_set SMP_BACKUP_INTERVAL "$BK_INTERVAL"
    env_set SMP_BACKUP_KEEP_DAYS "$BK_KEEP"
}

# ------------------------------------------------------------------ the users' files (My files)
# Asked once, on a FRESH .env only: on this server (the filesdata volume) or on a file server. The file server is
# set up by tools/files-storage.sh's files_store_setup after the build (files_setup: the volume, the store's marker
# and the server's own check, then .env); later moves, both ways, are that tool's (docs/operations.md).
is_files_kind() { case $1 in local | nfs | smb | path) return 0 ;; *) return 1 ;; esac; }

# files_ask: the questions, answers in FILES_KIND / FILES_ADDR / FILES_USER / FILES_PASS / FILES_OPTS (nothing written)
files_ask() {
    FILES_KIND=local FILES_ADDR="" FILES_USER="" FILES_PASS="" FILES_OPTS=""
    say ""
    say "Every user gets a folder of their own (My files). Its files are kept on this server, or on a file server:"
    say "  local: on this server (a Docker volume)"
    say "  nfs:   an NFS export, e.g. nas.school.lan:/export/smp (writable by uid 10001)"
    say "  smb:   an SMB share, e.g. //nas.school.lan/smp (SMB 3, encrypted)"
    say "  path:  a folder this server mounts itself, e.g. /mnt/smp-files (writable by uid 10001)"
    say "It can be moved later with tools/files-storage.sh."
    while :; do
        ask FILES_KIND "Users' files (local, nfs, smb or path)" local || return 2
        FILES_KIND=${FILES_KIND,,}
        is_files_kind "$FILES_KIND" && break
        warn "type local, nfs, smb or path"
    done
    case $FILES_KIND in
        local) return 0 ;;
        nfs) ask FILES_ADDR "The NFS export (HOST:/EXPORT)" || return 2 ;;
        smb)
            ask FILES_ADDR "The SMB share (//HOST/SHARE)" || return 2
            ask FILES_USER "The account on the file server" || return 2
            ask_secret FILES_PASS "Its password (not shown; kept only in the Docker volume's options, not in .env)" || return 2
            ;;
        path) ask FILES_ADDR "The folder on this server (where the share is mounted)" || return 2 ;;
    esac
    [ "$FILES_KIND" = path ] || ask FILES_OPTS "Extra mount options (comma separated, Enter for none)" "-" || return 2
    [ "$FILES_OPTS" != - ] || FILES_OPTS=""
    # checked now, before anything is written (the same checks as the tool's)
    (source tools/files-storage.sh && fs_check_args "$FILES_KIND" "$FILES_ADDR" "$FILES_USER" "$FILES_PASS" "$FILES_OPTS") \
        || die "the file server's answers were refused (see above): run ./install.sh again"
}

# setup_ask: the fresh-install questions. At a terminal "<" goes back: it restarts the section, or goes to the previous one
# at a section's first question. The sections only ask and check (nothing is written until *_save).
# Side effect: a function called in an `||` context runs with errexit off, so a failing command inside a section carries on.
setup_ask() {
    local sections=(access_ask dc_ask backup_ask files_ask) i=0 rc
    [ -n "$ANSWERS" ] || [ ! -t 0 ] || { BACK_OK=1; say "Typed a wrong answer? Type < and press Enter to go back."; }
    while [ $i -lt ${#sections[@]} ]; do
        SECTION_ASKED=0 rc=0 ASKED=()
        "${sections[i]}" || rc=$?
        if [ $rc -eq 2 ]; then  # only 2 means back: a section may end with any other status
            [ "$SECTION_ASKED" -gt 0 ] || [ $i -eq 0 ] || i=$((i - 1))
            continue
        fi
        i=$((i + 1))
    done
    BACK_OK=""
}

# files_save: the answers into .env (not the password): files_setup reads them, also when a run stopped before it
files_save() {
    [ "$FILES_KIND" != local ] || return 0
    env_nl
    env_set SMP_FILES_STORE_KIND "$FILES_KIND"
    env_set SMP_FILES_STORE_ADDR "$FILES_ADDR"
    [ -z "$FILES_USER" ] || env_set SMP_FILES_SMB_USER "$FILES_USER"
    [ -z "$FILES_OPTS" ] || env_set SMP_FILES_MOUNT_OPTIONS "$FILES_OPTS"
}

# files_setup: after the build, before the containers start (the store must exist when the server mounts it). Only
# while .env names a file server that isn't set up yet (SMP_FILES_STORE_KIND without SMP_FILES_VOLUME).
files_setup() {
    local kind addr stopped=""
    [ -z "${NET_DOWN:-}" ] || stopped=" SMP is stopped until then."
    kind=$(env_get SMP_FILES_STORE_KIND)
    addr=$(env_get SMP_FILES_STORE_ADDR)
    case $kind in nfs | smb | path) ;; *) return 0 ;; esac
    [ -z "$(env_get SMP_FILES_VOLUME)" ] || return 0
    step "Setting up the file server for the users' files ($addr)"
    if [ "$kind" = smb ] && [ -z "${FILES_PASS:-}" ]; then  # a run after one that stopped: asked again, never stored
        ask_secret FILES_PASS "Password of $(env_get SMP_FILES_SMB_USER) on $addr (not shown; kept only in the Docker volume's options)"
    fi
    # (in a subshell: its errors end it, not the installer, which says what to do next)
    # shellcheck source=tools/files-storage.sh
    if ! (source tools/files-storage.sh && files_store_setup "$kind" "$addr" "$(env_get SMP_FILES_SMB_USER)" "${FILES_PASS:-}" "$(env_get SMP_FILES_MOUNT_OPTIONS)"); then
        die "the file server can't hold the users' files (see above). Fix it and run ./install.sh again; or keep the files on this server: delete the SMP_FILES_STORE_KIND line in .env and run ./install.sh again.$stopped"
    fi
    FILES_PASS=""
}

# ------------------------------------------------------------------ --answers: the file and the plain settings
# answers_load FILE: reads the KEY=VALUE lines into ANS (never sourced). Dies on anything it doesn't
# understand: a mistyped key would otherwise silently fall back to a default.
answers_load() {
    local f=$1 line key val k known
    [ -f "$f" ] && [ -r "$f" ] || die "--answers: can't read $f"
    while IFS= read -r line || [ -n "$line" ]; do
        line=$(trim "$line")
        case $line in '' | '#'*) continue ;; esac
        [[ $line == *=* ]] || die "--answers: not a KEY=VALUE line: $line"
        key=$(trim "${line%%=*}")
        val=$(trim "${line#*=}")
        known=no
        for k in "${ANS_KEYS[@]}" "${ANS_SETTINGS[@]}" "${ANS_YESNO[@]}"; do [ "$k" != "$key" ] || known=yes; done
        [ $known = yes ] || die "--answers: unknown key $key in $f (the keys: $(printf '%s ' "${ANS_KEYS[@]}" "${ANS_SETTINGS[@]}" "${ANS_YESNO[@]}" | tr ' ' '\n' | sort -u | tr '\n' ' '))"
        case $key in
            SMP_DOCKER_SUBNET | SMP_WG_SUBNET) is_cidr "$val" || die "--answers: $key is not an IPv4 range like 172.31.255.0/24: $val" ;;
            SMP_HTTP_PORT | SMP_HTTPS_PORT | SMP_DNS_PORT | SMP_WG_PORT | SMP_DB_PORT) is_port "$val" || die "--answers: $key is not a port number: $val" ;;
            SMP_PUBLIC_PORT | SMP_WG_PUBLIC_UDP_PORT) [ -z "$val" ] || is_port "$val" || die "--answers: $key is not a port number: $val" ;;
            SMP_BIND_ADDR) is_ipv4 "$val" || die "--answers: $key is not an IPv4 address: $val" ;;
            SMP_ACME_STAGING) [[ $val =~ ^[01]$ ]] || die "--answers: $key must be 0 or 1: $val" ;;
            SMP_DC_MODE) case ${val,,} in samba | external | none | "") ;; *) die "--answers: $key must be samba, external or none: $val" ;; esac ;;
        esac
        ANS[$key]=$val
    done <"$f"
}

# answers_save: the settings of the stack that are no questions (ports, subnets) into .env
answers_save() {
    local k
    [ -n "$ANSWERS" ] || return 0
    env_nl
    for k in "${ANS_SETTINGS[@]}"; do
        if [[ -v ANS[$k] ]] && [ -n "${ANS[$k]}" ]; then env_set "$k" "${ANS[$k]}"; fi
    done
}

# The public route's HTTPS port as the PCs must write it: ":port", or nothing for 443 (SMP_PUBLIC_PORT; no question for it: the
# router's/VPS's port is not something the installer can see, so it is an --answers key or a line in .env).
public_port_suffix() { local p; p=$(env_get SMP_PUBLIC_PORT); [ -z "$p" ] || [ "$p" = 443 ] || printf ':%s' "$p"; }
# pc_server LAN_ADDRESS: the address PCs use for the server: the public name (with its port) on a hybrid/online install, else LAN_ADDRESS.
pc_server() {
    local mode host; mode=$(env_get SMP_ACCESS_MODE); host=$(env_get SMP_PUBLIC_HOSTNAME)
    if { [ "$mode" = hybrid ] || [ "$mode" = online ]; } && [ -n "$host" ]; then printf '%s%s' "$host" "$(public_port_suffix)"; else printf '%s' "$1"; fi
}
# url_port NAME -> ":port" (or nothing) to put after NAME; status 1 if NAME can't be reached that way. SMP_HTTPS_PORT is the port
# published on THIS host. The public name is reached on SMP_PUBLIC_PORT (default 443: frp, or the router's forward); and a stack bound
# to 127.x answers on this host only, not on the host's own names and addresses.
url_port() {
    local https_port bind_addr; https_port=$(env_get SMP_HTTPS_PORT); https_port=${https_port:-443}; bind_addr=$(env_get SMP_BIND_ADDR)
    if [ "$(env_get SMP_ACCESS_MODE)" != local ] && [ "$1" = "$(env_get SMP_PUBLIC_HOSTNAME)" ]; then public_port_suffix; return 0; fi
    case $1 in *'*'*) return 1 ;; esac  # a wildcard (SMP_CERT_NAMES) is no address
    case $bind_addr in 127.*) case $1 in localhost|127.0.0.1) ;; *) return 1 ;; esac ;; esac
    [ "$https_port" = 443 ] || printf ':%s' "$https_port"
}
# first_lan_name: the first of SMP's names (the global `names`, SMP_SERVER_NAMES) that PCs can reach, with its port: the summary's
# first address; localhost when there is no other. Never a one-word host name: the school's DNS (the sinkhole) can't answer it,
# so Windows asks the LAN instead (LLMNR, NetBIOS), where any machine can answer for it.
first_lan_name() {
    local n p
    for n in ${names//,/ }; do
        case $n in localhost|127.0.0.1) continue ;; esac
        [[ $n == *.* ]] || continue  # a one-word host name (an IPv4 address has dots)
        if p=$(url_port "$n"); then printf '%s%s' "$n" "$p"; return 0; fi
    done
    printf 'localhost%s' "$(url_port localhost)"
}
# policies_seed JOIN: first-time setup only, after the domain controller is healthy (a re-run or an upgrade never gets here):
# with JOIN=yes the whole-school Agent DNS and Domain join policies, and in any case a Tunnel policy when the PCs reach the
# DC only through the tunnel (SMP_DC_LAN_ACCESS off). `smp policies-seed` makes none of a kind the school already has. The
# tunnel's endpoints need no seeding: they come from .env.
policies_seed() {
    local args=() what="" out
    [ "$1" != yes ] || { args+=(--domain-join); what="an Agent DNS and a Domain join policy"; }
    case $(env_get SMP_DC_LAN_ACCESS) in on | allowlist) ;; *) args+=(--tunnel); what="${what:+$what and }a Tunnel policy" ;; esac
    [ ${#args[@]} -gt 0 ] || return 0
    if out=$(dc exec -T server smp policies-seed "${args[@]}" 2>&1); then
        say "$out"
    else
        warn "the policies were not created ($out): in Policies, make $what and assign them to the whole school (or run: docker compose exec server smp policies-seed ${args[*]})"
    fi
}

# Sourced (the tests do that): only the helpers above are wanted, not an installation.
# route_check: after the start, in frp mode: did frps accept the route, and does it answer through the VPS? (the call: see below)
frpc_last() {  # frpc_last LOG REGEX -> the newest line of LOG that matches (frpc retries and repeats itself)
    grep -E "$2" <<<"$1" | tail -n 1 || true
}
route_check() {
    local log="" https_line="" wg_line="" login_line="" host addr port ip="" code=0 rc=0 resolved i
    host=$(env_get SMP_PUBLIC_HOSTNAME) addr=$(env_get SMP_FRP_SERVER_ADDR)
    port=$(env_get SMP_PUBLIC_PORT); port=${port:-443}
    # Wait for a verdict on the HTTPS proxy, about 45 s at most (frpc started a while ago, with the rest).
    for i in $(seq 1 15); do
        log=$(dc logs --no-log-prefix ${frpc_since:+--since "$frpc_since"} frpc 2>/dev/null || true)
        https_line=$(frpc_last "$log" '\[smp-https[^]]*\] start (proxy success|error)')
        case $https_line in *'start proxy success'*) break ;; esac
        if grep -q 'smp-frpc: NOT STARTED' <<<"$log"; then break; fi
        if [ -n "$https_line" ] && [ "$i" -ge 3 ]; then break; fi  # a refusal is repeated: a few looks are enough
        sleep 3
    done
    login_line=$(frpc_last "$log" 'login to (the )?server|connect to server error')
    case $https_line in
        *'start proxy success'*) say "frps accepted the route for $host" ;;
        *'already exists'*)
            warn "frpc logged in, but frps refused the route: ${https_line##*start error: }"
            warn "Another client on that frps uses the same proxy name, so it serves the same name $host: another install"
            warn "of this school (an older or a test one) is still connected. Stop that one, or ask the frps administrator."
            return 1 ;;
        *'router config conflict'*)
            warn "frpc logged in, but another client on that frps already holds the name $host (router config conflict)."
            warn "Only one client can hold a name: ask the frps administrator which one it is."
            return 1 ;;
        *'start error'*)
            warn "frpc logged in, but frps refused the route: ${https_line##*start error: }"
            return 1 ;;
        *)
            if grep -q 'smp-frpc: NOT STARTED' <<<"$log"; then
                warn "frpc is not running: $(frpc_last "$log" 'smp-frpc: NOT STARTED' | sed 's/^smp-frpc: NOT STARTED: //')"
                warn "Fix it in .env, then run: ./install.sh --local"
            elif [[ $login_line == *token* ]]; then  # v0.72.0: "connect to server error: token in login doesn't match ..."
                warn "frps refused frpc's token: ${login_line##*error: }"
                warn "SMP_FRP_TOKEN in .env must be frps.toml's auth.token. Fix it, then: ./install.sh --local"
            elif [[ $login_line == *'connect to server error'* ]]; then
                warn "frpc can't reach frps at $addr:$(env_get SMP_FRP_SERVER_PORT): ${login_line##*connect to server error: }"
                warn "Check the address and the port, and that the VPS's firewalls let this school's address in."
            elif [[ $login_line == *failed* ]]; then
                warn "frps refused frpc's login: ${login_line##*failed: }"
                warn "Most often the token (SMP_FRP_TOKEN in .env) isn't the one in frps.toml. Fix it, then: ./install.sh --local"
            else
                warn "frpc hasn't reported a working route yet. Check later: docker compose logs frpc"
                warn "(\"login to server success\", then \"start proxy success\")"
            fi
            return 1 ;;
    esac
    if [ -n "$(env_get SMP_WG_PUBLIC_UDP_PORT)" ]; then
        wg_line=$(frpc_last "$log" '\[smp-wireguard[^]]*\] start (proxy success|error)')
        case $wg_line in
            *'start proxy success'*) say "frps accepted the device tunnel's UDP port $(env_get SMP_WG_PUBLIC_UDP_PORT)" ;;
            *'start error'*) warn "frps refused the device tunnel's UDP port: ${wg_line##*start error: } (allowPorts in frps.toml?)" ;;
        esac
    fi
    # The whole path, as a PC outside the school sees it: the VPS's address, with the real name (SNI).
    if is_ipv4 "$addr"; then ip=$addr; else ip=$(getent ahostsv4 "$addr" 2>/dev/null | awk 'NR == 1 { print $1 }' || true); fi
    if ! command -v curl >/dev/null || [ -z "$ip" ]; then
        say "To check the whole route, open from a machine outside the school: https://$host$(public_port_suffix)/"
        return 0
    fi
    curl -sS -o /dev/null --max-time 10 --resolve "$host:$port:$ip" "https://$host:$port/healthz" 2>/dev/null || code=$?
    case $code in
        0) say "${G}the public route works${N}: https://$host$(public_port_suffix)/ answers through the VPS ($ip)" ;;
        60)
            warn "https://$host$(public_port_suffix)/ answers through the VPS, but with a certificate browsers don't trust (yet)."
            if [ "$(env_get SMP_CERT_MODE)" = letsencrypt-cloudflare ]; then
                warn "Let's Encrypt is probably still issuing it (a minute or two). Check: docker compose logs acme"
                warn "(\"installed the certificate\" = done)"
            else
                warn "Put a trusted certificate into nginx/certs/, then: docker compose restart nginx"
            fi ;;
        *)
            warn "frps accepted the route, but https://$host:$port/ through the VPS ($ip) didn't answer from here (curl error $code)."
            warn "On the VPS: frps.toml's vhostHTTPSPort must be $port, and TCP $port open in both of its firewalls."
            rc=1 ;;
    esac
    # The DNS record. This server may get the LAN address on purpose (split DNS): then it is only a hint.
    resolved=$(getent ahostsv4 "$host" 2>/dev/null | awk '{ print $1 }' | sort -u | tr '\n' ' ' || true)
    case " $resolved" in
        *" $ip "*) ;;
        " ") warn "$host doesn't resolve from this server: its DNS record must point at the VPS ($ip), \"DNS only\"." ;;
        *) warn "From this server, $host resolves to ${resolved% }, not to the VPS ($ip). Fine if the school's DNS answers the"
           warn "LAN address on purpose; on the internet the record must point at the VPS, \"DNS only\"." ;;
    esac
    return $rc
}

# ------------------------------------------------------------------ PostgreSQL
# PostgreSQL 19, in the volume dbdata (docker-compose.yml, db). Builds up to 1.1.3 C ran PostgreSQL 17 in the volume
# pgdata; this version doesn't read that one (pg_old_refuse): such an install is set up fresh and a backup restored.
PG_VOLUME=dbdata
PG_OLD_VOLUME=pgdata

pg_old_refuse() {  # stops when the only database here is the old PostgreSQL 17 one (an empty one would start instead)
    docker volume inspect "${project}_$PG_OLD_VOLUME" >/dev/null 2>&1 </dev/null || return 0
    docker volume inspect "${project}_$PG_VOLUME" >/dev/null 2>&1 </dev/null && return 0
    die "this install's database is PostgreSQL 17 (the volume ${project}_$PG_OLD_VOLUME), which this version doesn't read. With the version that runs it, make a backup (tools/backup.sh) and keep it and .env; then remove the volume (docker volume rm ${project}_$PG_OLD_VOLUME), run this version's ./install.sh and restore the backup (tools/backup.sh --restore)"
}

if [ -n "${BASH_SOURCE[0]:-}" ] && [ "${BASH_SOURCE[0]}" != "$0" ]; then return 0; fi

# The DNS filter (and a DC with LAN access) bind port 53 on this host's LAN address. At boot Docker can
# start before DHCP has set that address; the bind then fails and Docker never retries, so the filter
# stays down until someone starts it by hand. Binding an address the host doesn't have yet avoids that.
nonlocal_bind() {
    local f=/etc/sysctl.d/90-smp.conf
    [ -f $f ] && [ "$(sysctl -n net.ipv4.ip_nonlocal_bind 2>/dev/null)" = 1 ] && return 0
    if [ "$(id -u)" = 0 ] && printf '# SMP (install.sh): Docker may start before this host has its LAN address\nnet.ipv4.ip_nonlocal_bind = 1\n' > $f \
        && sysctl -q -p $f >/dev/null; then
        say "set net.ipv4.ip_nonlocal_bind = 1 ($f): the DNS filter starts even if the network comes up late at boot"
    else
        warn "Couldn't set net.ipv4.ip_nonlocal_bind (needs root). Without it the DNS filter may not start after a reboot."
        warn "As root: echo 'net.ipv4.ip_nonlocal_bind = 1' > $f && sysctl -p $f"
    fi
}

# ------------------------------------------------------------------ getting SMP
# Where SMP is downloaded from. A modified SMP served elsewhere: --download-url, or change
# these (keep the AGPL attribution, see NOTICE).
SMP_REPO_URL=https://github.com/ticksparancsnok/SMP
# Without --ref / --download-url the newest GitHub release is downloaded (latest_release_tag); main when there is none.
SMP_LATEST_RELEASE_API=https://api.github.com/repos/ticksparancsnok/SMP/releases/latest
SMP_FALLBACK_REF=main
# Re-run where SMP is installed and a newer version exists: nothing is rebuilt, the
# admin is sent to ./upgrade.sh. Its own status, so scripts can tell it from a failure (1).
EXIT_NEWER_AVAILABLE=3

usage() {
    cat <<EOF
Usage: install.sh [options]

Installs SMP into a folder: downloads the newest version, sets it up, builds and starts it.
Run again where SMP is installed, it first checks GitHub for a newer version: if there is
one it stops (exit status $EXIT_NEWER_AVAILABLE, nothing rebuilt) and points to ./upgrade.sh;
otherwise it checks the configuration and rebuilds. Scripts that only want a rebuild,
without the check: ./install.sh --local.

  --dir DIR            install into DIR (default: the folder this script is in)
  --ref REF            a branch or tag of $SMP_REPO_URL (default: the latest release; --ref $SMP_FALLBACK_REF is the
                       newest, unreleased code)
  --download-url URL   download this .tar.gz of SMP instead (e.g. a modified SMP)
  --sha256 HASH        refuse the download unless its SHA-256 is HASH
  --local              don't download: install the SMP files already in the folder
  --fetch DIR          only download and unpack SMP into DIR (used by upgrade.sh)
  --replica-dc         set up a SECOND domain controller (a replica of the school's) on this host, which must
                       be another host of the school's network, in a folder with no .env (docs/domain-controller.md);
                       asks for the domain, this host's addresses, the first DC's addresses and the domain
                       Administrator's password, then prints what to change on the first DC's host
  --answers FILE       unattended: answer every question of a NEW .env from FILE (nothing is read
                       from stdin). KEY=VALUE lines, # comments; the keys are .env's. Missing
                       required answers or invalid ones stop the installer, naming the key.
  -h, --help           this help

--answers keys (those marked * are required when the question is asked):
  SMP_ACCESS_MODE (local)  SMP_PUBLIC_HOSTNAME*  SMP_PUBLIC_ROUTE (frp, or direct)  SMP_FRP_SERVER_ADDR*  SMP_FRP_SERVER_PORT (7000)
  SMP_FRP_TOKEN*  SMP_FRP_TLS_VERIFY (no)  SMP_FRP_CA_FILE  SMP_FRP_TLS_SERVER_NAME
  SMP_CERT_MODE (manual)  SMP_ACME_EMAIL*  CLOUDFLARE_API_TOKEN*     (the public route: hybrid, online)
  SMP_DC_MODE (samba, external or none; absent: samba when SMP_AD_DOMAIN is given, else none)
  SMP_AD_DOMAIN*  SMP_AD_NETBIOS  SMP_DC_LAN_ACCESS  SMP_DC_LAN_ALLOW*  SMP_DC_IP*   (SMP's own domain controller; * where that applies)
  with SMP_DC_MODE=external (local or hybrid only): SMP_AD_DOMAIN*  SMP_DC_IP*  SMP_EXT_DC_ENCRYPTION (ldaps, or starttls)
  SMP_EXT_DC_TLS_NAME*  SMP_EXT_DC_CA_FILE (empty: the system CAs)  SMP_EXT_DC_BIND_USER*  SMP_EXT_DC_BIND_PASSWORD*
  SMP_EXT_DC_STUDENT_GROUP  SMP_EXT_DC_STAFF_GROUP (the AD groups that are students / staff; sAMAccountName or DN; empty: map them in Settings later)
  SMP_EXT_DC_JOIN (no)  SMP_EXT_DC_COMPUTERS_OU*  (yes: SMP joins PCs to that domain; the OU's full DN, e.g. OU=SMP Computers,DC=school,DC=lan; * when yes)
  with --replica-dc: SMP_AD_DOMAIN*  SMP_AD_NETBIOS  SMP_DC_HOST_ADDR (this host's main address)  SMP_DC_IP*  SMP_DC_NAME (dc2)
  SMP_DC_PRIMARY_IP*  SMP_DC_PRIMARY_HOST*  SMP_AD_ADMIN_PASSWORD*  SMP_DC_LAN_ACCESS (on)  SMP_DC_LAN_ALLOW  SMP_DOCKER_SUBNET
  SMP_BACKUP_INTERVAL (daily)  SMP_BACKUP_KEEP_DAYS (14)  SMP_EXTRA_SERVER_NAMES  SMP_SINKHOLE_IP
  SMP_SCHOOL_NAME*  SMP_ADMIN_USERNAME (admin)             (the first-time setup)
  SMP_DOMAIN_JOIN (yes)   with SMP's own domain controller, first-time setup: create the whole-school Agent DNS and Domain join policies
  written into .env as given: $(printf '%s ' "${ANS_SETTINGS[@]}")
The generated secrets (database, secret key, backup key, the domain's Administrator password) are
generated as always. An existing .env is never changed by it.
EOF
}

local_files=no
target=""
answers_file=""
ref=""  # empty: the latest release
download_url=""
sha256=""
fetch_to=""
replica_dc=""
while [ $# -gt 0 ]; do
    case $1 in
        --local) local_files=yes ;;
        --replica-dc) replica_dc=yes ;;
        --dir | --ref | --download-url | --sha256 | --fetch | --answers)
            [ $# -ge 2 ] && [ -n "$2" ] || die "$1 needs a value (see --help)"
            case $1 in
                --dir) target=$2 ;;
                --ref) ref=$2 ;;
                --download-url) download_url=$2 ;;
                --sha256) sha256=$2 ;;
                --fetch) fetch_to=$2 ;;
                --answers) answers_file=$2 ;;
            esac
            shift
            ;;
        -h | --help) usage; exit 0 ;;
        *) die "unknown option: $1 (see --help)" ;;
    esac
    shift
done
here=$(cd "$(dirname "$0")" && pwd)
target=${target:-$here}
if [ -n "$answers_file" ]; then
    # (absolute: the installer changes folders and starts itself again from the unpacked release)
    case $answers_file in /*) ;; *) answers_file=$PWD/$answers_file ;; esac
    [ -z "$fetch_to" ] || die "--answers does not go with --fetch"
    ANSWERS=$answers_file
    answers_load "$ANSWERS"
    exec </dev/null  # nothing below may wait for the keyboard
fi
[ -z "$replica_dc" ] || [ -z "$fetch_to" ] || die "--replica-dc does not go with --fetch"

# latest_release_tag: prints the tag of GitHub's latest release (vX.Y.Z), or nothing when there is none, GitHub
# can't be reached or the answer isn't a plain tag. A plain, unauthenticated GET; JSON read with sed (no jq on hosts).
latest_release_tag() {
    local body="" tag
    if command -v curl >/dev/null; then
        body=$(curl -fsSL --connect-timeout 5 --max-time 15 --max-filesize 1000000 -A smp-installer \
            -H 'Accept: application/vnd.github+json' "$SMP_LATEST_RELEASE_API" 2>/dev/null) || return 0
    elif command -v wget >/dev/null; then
        body=$(wget -q -T 15 -t 1 -U smp-installer -O - "$SMP_LATEST_RELEASE_API" 2>/dev/null) || return 0
    fi
    tag=$(printf '%s\n' "$body" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)
    [[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] && printf '%s\n' "$tag"
    return 0
}

# fetch_release DEST: downloads SMP and unpacks it into DEST (which must not exist yet).
# Prints why and returns 1 when that fails or the download isn't an SMP release.
fetch_release() {
    local dest=$1 tmp root entries url=$download_url
    if [ -z "$url" ]; then
        if [ -z "$ref" ]; then
            ref=$(latest_release_tag)
            if [ -n "$ref" ]; then
                say "using the latest release, $ref"
            else
                ref=$SMP_FALLBACK_REF
                warn "no GitHub release found (or GitHub can't be reached): using the $ref branch (--ref chooses another)"
            fi
        fi
        url=$SMP_REPO_URL/archive/$ref.tar.gz
    fi
    command -v tar >/dev/null || { warn "tar is not installed"; return 1; }
    tmp=$(mktemp -d "${TMPDIR:-/tmp}/smp-download.XXXXXX")
    say "downloading $url"
    if command -v curl >/dev/null; then
        curl -fsSL --retry 3 --max-filesize 500000000 -o "$tmp/smp.tar.gz" "$url" || { warn "download failed: $url"; rm -rf "$tmp"; return 1; }
    elif command -v wget >/dev/null; then
        wget -q -O "$tmp/smp.tar.gz" "$url" || { warn "download failed: $url"; rm -rf "$tmp"; return 1; }
    else
        warn "neither curl nor wget is installed"; rm -rf "$tmp"; return 1
    fi
    if [ -n "$sha256" ] && ! printf '%s  %s\n' "$sha256" "$tmp/smp.tar.gz" | sha256sum -c --quiet - >/dev/null 2>&1; then
        warn "the download's SHA-256 is $(sha256sum "$tmp/smp.tar.gz" | cut -d' ' -f1), not $sha256"
        rm -rf "$tmp"; return 1
    fi
    mkdir "$tmp/x"
    tar -xzf "$tmp/smp.tar.gz" -C "$tmp/x" --no-same-owner || { warn "the download isn't a .tar.gz archive"; rm -rf "$tmp"; return 1; }
    # GitHub's archives hold one folder (SMP-main/); take what's in it.
    root=$tmp/x
    entries=$(find "$tmp/x" -mindepth 1 -maxdepth 1 | wc -l)
    if [ "$entries" = 1 ] && [ -d "$(find "$tmp/x" -mindepth 1 -maxdepth 1)" ]; then
        root=$(find "$tmp/x" -mindepth 1 -maxdepth 1)
    fi
    if [ ! -f "$root/Version.toml" ] || [ ! -f "$root/tools/release.sh" ]; then
        warn "the download is not an SMP release this installer can use (no Version.toml / tools/release.sh)"
        rm -rf "$tmp"; return 1
    fi
    mkdir -p "$(dirname "$dest")"
    mv "$root" "$dest"
    rm -rf "$tmp"
    # Checked with this installer's own scripts when it has them (an installed SMP: upgrade.sh's download, the check
    # for a newer version), so nothing of the download runs before upgrade.sh has asked; a lone install.sh has none.
    local tools=$dest/tools
    [ ! -f "$here/tools/release.sh" ] || [ ! -f "$here/tools/version.sh" ] || tools=$here/tools
    # shellcheck source=tools/release.sh
    source "$tools/release.sh"
    smp_check_release "$dest" || { rm -rf "$dest"; return 1; }
    sh "$tools/version.sh" release "$dest/Version.toml" >/dev/null || { rm -rf "$dest"; return 1; }
}

if [ -n "$fetch_to" ]; then  # upgrade.sh: download only
    [ ! -e "$fetch_to" ] || die "--fetch: $fetch_to already exists"
    fetch_release "$fetch_to" || die "couldn't download SMP"
    exit 0
fi

# An upgrade that was cut off (upgrade.sh keeps this file while it runs): building now would finish it without the
# rollback it may need. upgrade.sh runs this installer itself with SMP_UPGRADE_RUNNING=1.
if [ -f "$target/backups/.upgrade-in-progress" ] && [ -z "${SMP_UPGRADE_RUNNING:-}" ]; then
    die "an upgrade in $target did not finish ($(head -n 1 "$target/backups/.upgrade-in-progress")): run ./upgrade.sh --rollback there first. (If you finished it by hand and SMP works, delete backups/.upgrade-in-progress.)"
fi

if [ $local_files = no ]; then
    step "Getting SMP"
    if [ -e "$target/.git" ]; then
        say "$target is a git checkout: installing its files as they are (update them with git)"
    elif [ -f "$target/Version.toml" ] && [ -f "$target/docker-compose.yml" ]; then
        # SMP is here already: this run checks and rebuilds it. A newer version is
        # upgrade.sh's job (it shows what changes and keeps the replaced files).
        installed=$(sh "$target/tools/version.sh" release "$target/Version.toml" 2>/dev/null || true)
        say "SMP ${installed:-(unknown version)} is installed in $target; checking for a newer one"
        work=$(mktemp -d "${TMPDIR:-/tmp}/smp-check.XXXXXX")
        if fetch_release "$work/smp"; then
            # (the installed version.sh: only read the download)
            offered=$(sh "$target/tools/version.sh" release "$work/smp/Version.toml" 2>/dev/null || true)
            newer=$(sh "$target/tools/version.sh" --compare "${installed:-0.0.0}" "$offered" 2>/dev/null || true)
            rm -rf "$work"
            if [ "$newer" = lt ]; then
                say "SMP $offered is available."
                say "  ./upgrade.sh          installs it (shows what changes first, keeps the replaced files)"
                say "  ./install.sh --local  rebuilds the installed $installed as it is"
                exit "$EXIT_NEWER_AVAILABLE"
            fi
            say "that is the newest one (${offered:-unknown version}); rebuilding what is installed"
        else
            rm -rf "$work"
            warn "couldn't check for a newer version; rebuilding what is installed"
        fi
    else
        mkdir -p "$target"
        target=$(cd "$target" && pwd)
        # Only into a fresh folder: anything else there could be overwritten.
        others=$(find "$target" -mindepth 1 -maxdepth 1 ! -name install.sh ! -name upgrade.sh ! -name '*.cmd' ! -name .env ! -name nginx -printf '%f ' 2>/dev/null)
        if [ -n "$others" ]; then
            die "$target isn't empty (${others% }): install into an empty folder, e.g. bash install.sh --dir /opt/smp"
        fi
        work=$(mktemp -d "${TMPDIR:-/tmp}/smp-install.XXXXXX")
        fetch_release "$work/smp" || { rm -rf "$work"; die "couldn't download SMP (see above); --download-url / --ref choose another source"; }
        # shellcheck source=tools/release.sh
        source "$work/smp/tools/release.sh"
        smp_plan "$work/smp" "$target" "$work/plan" || { rm -rf "$work"; die "couldn't unpack SMP"; }
        smp_apply "$work/smp" "$target" "$work/plan" || { rm -rf "$work"; die "couldn't copy SMP into $target"; }
        say "SMP $(sh "$work/smp/tools/version.sh" release "$work/smp/Version.toml") unpacked into $target"
        rm -rf "$work"
    fi
    # Continue with the installer of the files being installed (maybe newer than this one).
    exec bash "$target/install.sh" --local --dir "$target" ${ANSWERS:+--answers "$ANSWERS"} ${replica_dc:+--replica-dc}
fi
[ -f "$target/docker-compose.yml" ] && [ -f "$target/.env.example" ] || die "$target has no SMP files (run without --local to download them)"
cd "$target"

# ------------------------------------------------------------------ prerequisites
step "Checking prerequisites"
command -v docker >/dev/null || die "docker is not installed"
docker compose version </dev/null >/dev/null 2>&1 || die "the docker compose plugin is missing"
docker info </dev/null >/dev/null 2>&1 || die "can't talk to the docker daemon (is it running? are you in the docker group?)"
# Without buildx, docker builds with its legacy builder: one stage after the other, not in
# parallel, so the server image takes ~1.5x as long (the agent, Python and the web UI in turn).
if ! docker buildx version </dev/null >/dev/null 2>&1; then
    warn "docker buildx is not installed: the build works, but slower (its stages run one by one)."
    warn "  Install it for faster builds: Debian/Ubuntu (Docker's repository): sudo apt install docker-buildx-plugin;"
    warn "  Arch: sudo pacman -S docker-buildx; Fedora: sudo dnf install docker-buildx-plugin"
fi
[ -f .env.example ] || die ".env.example not found (run this from the SMP directory)"
project=$(dc config --no-interpolate 2>/dev/null | sed -n 's/^name: //p' | head -n 1)
project=${project:-smp}
volume="${project}_$PG_VOLUME"
db_exists=no
docker volume inspect "$volume" >/dev/null 2>&1 && db_exists=yes
pg_old_refuse
lan=$(hostname -I 2>/dev/null | awk '{print $1}' || true)
[ -n "$lan" ] || lan=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' || true)
# Windows (install.cmd, Git's bash): no ip / hostname -I there; the address of the adapter with the default gateway
[ -n "$lan" ] || ! command -v powershell.exe >/dev/null || lan=$(powershell.exe -NoProfile -Command '(Get-NetIPConfiguration | Where-Object IPv4DefaultGateway | Select-Object -First 1).IPv4Address.IPAddress' 2>/dev/null | tr -d '\r' | head -n 1 || true)
host_short=$(hostname 2>/dev/null || true)
host_fqdn=$(hostname -f 2>/dev/null || true)
say "docker OK; database volume $volume: $([ $db_exists = yes ] && echo exists || echo "not created yet"); LAN address: ${lan:-unknown}"
if [ -n "$replica_dc" ]; then replica_dc_install "$lan"; exit 0; fi

# ------------------------------------------------------------------ .env: secrets
step "Configuration (.env)"
if [ ! -f .env ]; then
    if [ $db_exists = yes ]; then
        warn "There is an existing SMP database ($volume), but no .env file."
        say  "The .env holds the database password and the secret key, and a new one won't"
        say  "match the existing database (the server would refuse to start). Either:"
        say  "  - restore your old .env next to install.sh and run ./install.sh again, or"
        say  "  - start over: this DELETES ALL SMP DATA (users, settings, audit log)."
        answer=""
        [ -z "$ANSWERS" ] || die "stopped: --answers never deletes an existing database; restore the .env, or remove the database yourself (docker volume rm $volume)"
        ask answer "Type DELETE to start over, or press Enter to stop"
        [ "$answer" = DELETE ] || die "stopped; restore your .env and run ./install.sh again"
        ids=$(docker ps -aq --filter "volume=$volume" </dev/null)
        # shellcheck disable=SC2086  # split on purpose: one argument per container id
        [ -n "$ids" ] && docker rm -f $ids >/dev/null
        docker volume rm "$volume" >/dev/null
        db_exists=no
        say "old database removed"
    fi
    # Asked before .env exists: if this is interrupted, the next run asks again.
    setup_ask
    cp .env.example .env
    chmod 600 .env  # holds the secrets (and the frp / Cloudflare tokens): readable by its owner only
    env_set SMP_DB_PASSWORD "$(secret)"
    env_set SMP_SECRET_KEY "$(secret)"
    env_set SMP_DNS_SYNC_TOKEN "$(secret)"
    env_set SMP_BACKUP_KEY "$(secret)"
    env_set SMP_DNS_SINKHOLE_URL "http://dns-sinkhole:8080"
    access_save
    dc_save
    backup_save
    files_save
    answers_save
    say "created .env with new random secrets (keep a copy away from this server: without it the database and its backups can't be opened)"
    [ "${DC_ON:-no}" != yes ] || say "the domain's Administrator password is in secrets/ad_admin_password (keep a copy away from this server too)"
else
    say "using the existing .env"
    chmod 600 .env  # holds the secrets: a hand-made one may be readable by everyone
    # With the domain on, compose needs secrets/ad_admin_password to exist (an empty file is fine once
    # the DC is provisioned). Builds before it kept the password in .env: move it into the file.
    if [[ ,$(env_get COMPOSE_PROFILES), == *,domain,* ]] && [ ! -f secrets/ad_admin_password ]; then
        write_secret ad_admin_password "$(env_get SMP_AD_ADMIN_PASSWORD)"
        sed -i '/^SMP_AD_ADMIN_PASSWORD=/d' .env
        say "the domain's Administrator password file is secrets/ad_admin_password"
    fi
    if ! key_ok "$(env_get SMP_SECRET_KEY)"; then
        warn "SMP_SECRET_KEY in .env is missing, too short or a placeholder (the server refuses to start with it)."
        yesno "Generate a new random one?" y || die "set SMP_SECRET_KEY in .env (at least 32 random characters) and run again"
        env_set SMP_SECRET_KEY "$(secret)"
    fi
    if [ -z "$(env_get SMP_DNS_SYNC_TOKEN)" ]; then
        env_set SMP_DNS_SYNC_TOKEN "$(secret)"
        say "generated SMP_DNS_SYNC_TOKEN"
    fi
    # Only when missing: replacing it would make every existing backup unreadable.
    if [ -z "$(env_get SMP_BACKUP_KEY)" ]; then
        env_set SMP_BACKUP_KEY "$(secret)"
        say "generated SMP_BACKUP_KEY (encrypts the database backups ./upgrade.sh makes)"
    elif ! key_ok "$(env_get SMP_BACKUP_KEY)"; then
        die "SMP_BACKUP_KEY in .env is too short or a placeholder: set it to at least 32 random characters (existing backups need the key they were made with)"
    fi
    if [ -z "$(env_get SMP_DB_PASSWORD)" ] || [ "$(env_get SMP_DB_PASSWORD)" = change-me ]; then
        [ $db_exists = yes ] && die "SMP_DB_PASSWORD in .env is empty/placeholder but a database exists: put its original password back"
        env_set SMP_DB_PASSWORD "$(secret)"
        say "generated SMP_DB_PASSWORD"
    fi
fi
# nginx serves SMP over HTTPS, so the session cookie is always HTTPS-only.
if [ "$(env_get SMP_COOKIE_SECURE)" != true ]; then
    env_set SMP_COOKIE_SECURE true
    say "SMP_COOKIE_SECURE=true (nginx serves SMP over HTTPS now)"
fi
# nginx and frpc get fixed addresses in SMP's docker network, the last two below its broadcast address: the
# server believes X-Forwarded-For only from nginx, and nginx a PROXY-protocol header only from frpc, not from
# the rest of the network (which holds the Docker host's own address, the gateway). Set at every run (upgrades
# too), so they follow SMP_DOCKER_SUBNET. Without them (an older .env, compose run by hand) the whole network is trusted.
docker_subnet=$(env_get SMP_DOCKER_SUBNET)
if nginx_ip=$(top_addr "${docker_subnet:-172.31.255.0/24}" 1) && frpc_ip=$(top_addr "${docker_subnet:-172.31.255.0/24}" 2); then
    [ "$(env_get SMP_NGINX_IP)" = "$nginx_ip" ] || env_set SMP_NGINX_IP "$nginx_ip"
    [ "$(env_get SMP_FRPC_IP)" = "$frpc_ip" ] || env_set SMP_FRPC_IP "$frpc_ip"
else
    warn "SMP_DOCKER_SUBNET=$docker_subnet is not an IPv4 range of /29 or more: nginx and frpc get no fixed address, and the server trusts forwarded client addresses from the whole docker network"
    sed -i '/^SMP_NGINX_IP=/d; /^SMP_FRPC_IP=/d' .env
fi

# ------------------------------------------------------------------ .env: addresses
step "Addresses"
names=$(env_get SMP_SERVER_NAMES)
if [ -z "$names" ]; then
    names="localhost,127.0.0.1"
    for n in "$host_short" "$host_fqdn" "$lan"; do
        [ -n "$n" ] && is_name "$n" && names=$(add_name "$names" "$n")
    done
    # the public hostname (hybrid / online) is one of SMP's own names too
    public_host=$(env_get SMP_PUBLIC_HOSTNAME)
    if [ "$(env_get SMP_ACCESS_MODE)" != local ] && [ -n "$public_host" ]; then
        names=$(add_name "$names" "$public_host")
    fi
    say "SMP will answer to: ${names//,/, }"
    say "Requests for any other name are treated as blocked sites (they get the block page)."
    while :; do
        extra=""
        ask extra "Other names people type to reach SMP, e.g. smp.iskola.hu (comma separated, Enter for none)" "-"
        [ "$extra" = "-" ] && break
        ok=yes
        for n in ${extra//,/ }; do
            if is_name "$n"; then names=$(add_name "$names" "$n"); else warn "not a valid name: $n"; ok=no; fi
        done
        [ $ok = yes ] && break
    done
    env_set SMP_SERVER_NAMES "$names"
else
    say "SMP answers to (SMP_SERVER_NAMES in .env): ${names//,/, }"
fi

sinkhole=$(env_get SMP_SINKHOLE_IP)
if [ -z "$sinkhole" ]; then
    say "The school's computers will use this server's LAN address as their DNS server,"
    say "and blocked sites resolve to it (nginx shows the block page there). Give the"
    say "server a fixed address (e.g. a DHCP reservation), or the clients lose DNS when it changes."
    while :; do
        ask sinkhole "This server's LAN IPv4 address" "${lan:-127.0.0.1}"
        is_ipv4 "$sinkhole" && break
        warn "not an IPv4 address: $sinkhole"
    done
    if [[ $sinkhole == 127.* ]] && [ "$(env_get SMP_ACCESS_MODE)" != online ]; then
        warn "$sinkhole is this server's loopback address: the school's computers can't use it as their DNS server,"
        warn "so they get no DNS from SMP. Put the LAN address in SMP_SINKHOLE_IP in .env and run ./install.sh again."
    fi
    env_set SMP_SINKHOLE_IP "$sinkhole"
    # A new DC's LAN address must not be the sinkhole's (both answer on port 53); the sinkhole is only known now.
    if [ "${DC_ON:-no}" = yes ] && [ "$DC_LAN" != off ] && [ "$DC_IP" = "$sinkhole" ]; then
        warn "The DC's address $DC_IP is the DNS sinkhole's address: the DC needs a different one."
        dc_ask_ip "$sinkhole"
        env_set SMP_DC_IP "$DC_IP"
    fi
    if [ "${DC_EXT:-no}" = yes ] && [ "$DC_IP" = "$sinkhole" ]; then  # an external DC is another machine
        warn "The external DC's address $DC_IP is the DNS sinkhole's address (this server)."
        ext_dc_ask_ip "$sinkhole"
        env_set SMP_DC_IP "$DC_IP"
    fi
else
    say "DNS / block page address (SMP_SINKHOLE_IP in .env): $sinkhole"
fi
dns_port=$(env_get SMP_DNS_PORT)
dns_port=${dns_port:-53}

# Port 53 must be free on that address (unless our own DNS container already holds it).
# A program listening on all addresses (0.0.0.0 / [::]) or on this one blocks it;
# systemd-resolved's usual 127.0.0.53 / 127.0.0.54 doesn't.
if command -v ss >/dev/null && [ -z "$(dc ps -q dns-sinkhole 2>/dev/null)" ]; then
    taken=$(ss -H -ln -u -t "sport = :$dns_port" 2>/dev/null | awk '{print $5}' \
        | grep -E "^(0\.0\.0\.0|\*|\[::\]|${sinkhole//./\\.}):$dns_port$" | sort -u | tr '\n' ' ' || true)
    if [ -n "$taken" ]; then
        warn "Port $dns_port on $sinkhole is already in use by another program (listening on: $taken)."
        say  "SMP's DNS needs it, because Windows clients can only use port 53. Stop that program"
        say  "(often dnsmasq, bind/named, or a DNS server enabled for the whole network), or for a"
        say  "test machine set SMP_DNS_PORT=1053 in .env. Then run ./install.sh again."
        die "port $dns_port is taken on $sinkhole"
    fi
fi
mkdir -p nginx/certs
env_secrets

# ------------------------------------------------------------------ start
subnet=$(env_get SMP_DOCKER_SUBNET)
subnet=${subnet:-172.31.255.0/24}
current=$(docker network inspect "${project}_default" -f '{{range .IPAM.Config}}{{.Subnet}}{{end}}' 2>/dev/null </dev/null || true)

# Building and starting are separate steps, so a failure says which one it was: a build
# fails on downloads (no internet, DNS, proxy), starting fails on ports in use.
if [ -f tools/preflight.sh ]; then
    # shellcheck source=tools/preflight.sh
    source tools/preflight.sh
    if ! smp_check_registries; then
        warn "Docker can't reach the package registries above right now. Parts of SMP that changed"
        warn "since the last build can't be built without them (check this server's DNS, firewall or proxy)."
    fi
fi
# frpc: the newer of the version in docker-compose.yml and the one tools/frpc-update.sh put into .env.
if [ -f tools/frpc-update.sh ]; then
    bash tools/frpc-update.sh --reconcile || warn "couldn't compare SMP_FRPC_IMAGE in .env with docker-compose.yml's frpc (see above): frpc stays on the one in .env"
fi
# The address PCs use for the server, compiled into the Windows agent (a build argument of the server image: `install` without
# --server uses it, the install window shows it). Written on every run, so a change of access mode changes the next build.
env_set SMP_AGENT_SERVER "$(pc_server "$(first_lan_name)")"
step "Building the containers (the first build compiles the Windows agent too: allow 5-10 minutes, more on a small machine)"
# The server image (the Windows agent, Rust) first, then the rest: one large compile at a time, so a
# small machine doesn't run out of memory (the compilers size their jobs to it: tools/build-jobs.sh).
if ! { dc build server && dc build; }; then
    die "building failed (see above). Most often a download during the build (\"Could not find a version\", \"timed out\", \"Temporary failure in name resolution\"): this server can't reach the package registries (PyPI, npm, Rust crates, Go modules); check its DNS, firewall or proxy, then run ./install.sh again. SMP as it was keeps running."
fi
if [ -n "$current" ] && [ "$current" != "$subnet" ]; then  # only now: a failed build must leave SMP running
    say "recreating the docker network with subnet $subnet (was ${current}); data is kept"
    dc down >/dev/null
    NET_DOWN=1  # files_setup says so when it stops
fi
files_setup
step "Starting the containers"
nonlocal_bind
# A server container that isn't running (stopped by the last try, or in a restart loop) is made anew: `up -d` would start
# the old one, which still has the secrets it was made with even when .env was corrected since.
if [ -n "$(dc ps -aq server 2>/dev/null)" ] && [ -z "$(dc ps -q --status running server 2>/dev/null)" ]; then
    dc rm -sf server >/dev/null 2>&1 || true
fi
running_before=$(dc ps -q --status running 2>/dev/null || true)  # container ids: which ones `up -d` leaves as they are
up_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)  # the server's log is judged from here, not by what an earlier start printed
if ! dc up -d; then
    die "starting the containers failed (see above). If a port is already in use on this machine: SMP_HTTP_PORT / SMP_HTTPS_PORT (80/443) and SMP_DNS_PORT (53) in .env, then run ./install.sh again"
fi
# These run a script from a bind mount (./wg, ./frpc/entrypoint.sh, ./acme/entrypoint.sh), not from the image, and
# only read it at container start: `up -d` leaves an unchanged container running on the old ones after an upgrade.
# (nginx, server, dns-sinkhole and samba-dc are built into their images: `build` + `up -d` already replace them.)
# wg: a restart costs the PCs a few seconds of tunnel. frpc: the public route is down for a few seconds. acme:
# nothing (it only checks the certificate again, and renews it when 30 days or less are left). Only containers that
# were running before `up -d` and that it left alone: one it just created already has the new files (and acme may be
# getting the first certificate of a fresh install right now).
frpc_since=""  # route_check reads frpc's log from here: the restarted one's verdict, not the old run's
for svc in wg frpc acme; do
    cid=$(dc ps -q --status running "$svc" 2>/dev/null || true)
    if [ -z "$cid" ] || ! grep -qx "$cid" <<<"$running_before"; then continue; fi
    [ "$svc" != frpc ] || frpc_since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    dc restart "$svc" >/dev/null || warn "$svc did not restart: run docker compose restart $svc"
done

step "Waiting for the server"
health='import urllib.request; urllib.request.urlopen("http://127.0.0.1:8000/healthz", timeout=2)'
started=no
for _ in $(seq 1 90); do
    if dc exec -T server python -c "$health" >/dev/null 2>&1; then
        started=yes
        break
    fi
    if grep -q "SMP can't start" < <(dc logs --no-log-prefix --since "$up_at" server 2>/dev/null); then
        break
    fi
    sleep 2
done
if [ $started != yes ]; then
    printf '\n%sThe server did not start.%s\n' "$R" "$N"
    report=$(dc logs --no-log-prefix --since "$up_at" server 2>/dev/null | sed -n "/SMP can't start/,/^=====/p" | tail -n 40)
    if [ -n "$report" ]; then say "$report"; else dc logs --no-log-prefix --tail 40 server; fi
    dc stop server >/dev/null 2>&1 || true  # don't leave it in a restart loop
    die "fix the problem above, then run ./install.sh again (server container stopped)"
fi
say "${G}server is up${N}"

proxied=no
for _ in $(seq 1 30); do
    if dc exec -T nginx wget -q -O /dev/null --no-check-certificate --header "Host: localhost" https://127.0.0.1/healthz >/dev/null 2>&1; then
        proxied=yes
        break
    fi
    sleep 2
done
if [ $proxied != yes ]; then
    dc logs --no-log-prefix --tail 30 nginx
    die "nginx doesn't pass requests to the server (log above)"
fi
say "${G}nginx is up${N} ($(dc logs --no-log-prefix nginx 2>/dev/null | sed -n 's/^smp: //p' | tail -n 1))"

# ------------------------------------------------------------------ first-time setup
status=$(dc exec -T server smp status) || die "the server can't reach its database: $status"
school=$(sed -n 's/^school_name=//p' <<<"$status")
created=no join_pcs=no
if [ "$(sed -n 's/^bootstrapped=//p' <<<"$status")" = yes ]; then
    step "Already set up for: $school"
    say "nothing else to do (containers rebuilt and migrated)"
else
    step "First-time setup"
    school=""
    while [ -z "$school" ]; do ask school "School name (shown in the portal)"; done
    while :; do
        ask admin "Administrator username" admin
        is_username "$admin" && break
        warn "use 1-64 letters, digits and . _ - (no spaces, accents or @), not starting or ending with a dot, no two dots" \
            "in a row; not administrator, guest, krbtgt or defaultaccount (built-in domain accounts)"
    done
    out=$(dc exec -T server smp bootstrap --otp --machine --org-name "$school" --admin-username "$admin") \
        || die "creating the school/admin failed: $out"
    admin=$(sed -n 's/^SMP_ADMIN_USERNAME=//p' <<<"$out")
    otp=$(sed -n 's/^SMP_ADMIN_OTP=//p' <<<"$out")
    until=$(sed -n 's/^SMP_ADMIN_OTP_VALID_UNTIL=//p' <<<"$out")
    created=yes
    # With SMP's own domain controller (the "domain" profile): offer the policies that join the PCs. Made below, once the
    # DC is healthy (the first start takes minutes, so the question is asked now, with the others).
    if [[ ,$(env_get COMPOSE_PROFILES), == *,domain,* ]] \
        && yesno "Join the PCs to the domain automatically? (creates the Agent DNS and Domain join policies for the whole school)" y SMP_DOMAIN_JOIN; then
        join_pcs=yes
    fi
fi

# The DNS container keeps its lists on a volume, but a new or emptied volume (or a
# restored database) needs them pushed again; the server only pushes on changes.
if sync=$(dc exec -T server smp dns-sync 2>&1); then
    say "$sync"
else
    warn "couldn't send the DNS lists to the sinkhole yet; they go out with the next blocklist change ($sync)"
fi

# ------------------------------------------------------------------ domain controller
# Waited for last: its first start creates the domain (a minute or two) while the questions above are answered.
# Not a reason to stop here: SMP itself is up, and the first-time admin password is shown below only once.
dc_on=no dc_ok=yes
services=$(dc config --services 2>/dev/null || true)
if grep -qx samba-dc <<<"$services"; then
    dc_on=yes dc_ok=no
    step "Waiting for the domain controller (the first start creates the domain: allow a few minutes)"
    dc_wait
    if [ $dc_ok = yes ]; then
        say "${G}domain controller is up${N}"
    else
        warn "The domain controller did not become healthy (state: ${state:-not created}). The rest of SMP is up."
        dc logs --no-log-prefix --tail 30 samba-dc 2>/dev/null || true
        warn "See: docker compose logs samba-dc   (fix the cause, then run ./install.sh again)"
    fi
    dc_ip_check
fi

# First-time setup only, and only with a healthy DC: the policies the chosen features need.
if [ $created = yes ] && [ $dc_on = yes ]; then
    if [ $dc_ok = yes ]; then
        step "Creating the policies the domain controller needs"
        policies_seed $join_pcs
    else
        warn "The domain controller is not healthy, so no policies were created for it. Once it is, make them in Policies and assign them to the whole school: Agent DNS and Domain join to join the PCs, and Tunnel when the DC has no LAN access (or run: docker compose exec server smp policies-seed --domain-join --tunnel)."
    fi
fi

# ------------------------------------------------------------------ public route (frp)
# frpc can log in to frps and still not be routed (a proxy name or hostname another client holds), and nothing
# else would say so: read what frpc reports, then ask for /healthz through the VPS's address, as a PC outside
# the school would. Never a reason to stop: SMP is up on the LAN either way.
route_ok=no
if [ "$(env_get SMP_ACCESS_MODE)" != local ] && [ "$(env_get SMP_PUBLIC_ROUTE)" != direct ] \
    && grep -qx frpc <<<"$(dc config --services 2>/dev/null || true)"; then
    step "Checking the public route"
    if route_check; then route_ok=yes; fi
fi

# ------------------------------------------------------------------ scheduled backups
# (Re)applies SMP_BACKUP_INTERVAL from .env: the systemd timer, or a cron file. Not a reason to stop: SMP itself is up.
backups_ok=yes
if [ -f tools/backup.sh ]; then
    step "Scheduled backups"
    bash tools/backup.sh --install-timer || { backups_ok=no; warn "The scheduled backups are NOT set up (see above). SMP works; fix it, then run ./install.sh again or: tools/backup.sh --install-timer (as root)."; }
else
    backups_ok=no
fi
if ! command -v bzip2 >/dev/null && grep -qx samba-dc <<<"$(dc config --services 2>/dev/null || true)"; then
    warn "bzip2 is not installed: the domain controller can't be backed up, so backups and ./upgrade.sh will fail."
    warn "  Install it: Debian/Ubuntu: sudo apt install bzip2; Fedora: sudo dnf install bzip2; Arch: sudo pacman -S bzip2"
fi

# ------------------------------------------------------------------ frpc updates
# With the frp route: frpc follows frp's releases, as the VPS's frps does (docs/frps-vps.md, "Automatic updates").
# Without it (nothing is said then), or with SMP_FRPC_UPDATE=off, this removes the timer. Not a reason to stop either.
if [ -f tools/frpc-update.sh ]; then
    [[ ,$(env_get COMPOSE_PROFILES), != *,frp,* ]] || step "Automatic frpc updates"
    bash tools/frpc-update.sh --install-timer || warn "The automatic frpc updates are NOT set up (see above). SMP works; fix it, then run: tools/frpc-update.sh --install-timer (as root)."
fi

# ------------------------------------------------------------------ summary
access_mode=$(env_get SMP_ACCESS_MODE)
public_host=$(env_get SMP_PUBLIC_HOSTNAME)
step "Done"
say "School:      $school"
say "Version:     SMP $(sh tools/version.sh release)"
say "Open SMP:    https://localhost$(url_port localhost)/"
for n in ${names//,/ }; do
    case $n in localhost|127.0.0.1) continue ;; esac
    if p=$(url_port "$n"); then say "             https://$n$p/"; fi
done
say ""
pc_addr=$(env_get SMP_AGENT_SERVER)  # what was built into the agent (see "Building the containers"): the public name on hybrid/online, else the first LAN name
say "PC agent:    https://$pc_addr/downloads/smp-agent.exe   (Windows 10/11; built with this server)"
say "             on each PC, as administrator: smp-agent.exe install --server $pc_addr"
case $pc_addr in
    localhost* | 127.*)
        warn "             SMP_SERVER_NAMES has no address the PCs can use (only localhost or one-word host names): add this"
        warn "             server's LAN IP address to SMP_SERVER_NAMES in .env and run ./install.sh again (the agent is built for it)" ;;
esac
say "             (also in SMP: Devices -> Agent for Windows)"
say ""
if [ "$dns_port" = 53 ]; then
    say "DNS server:  $sinkhole   (give this to the school's computers as their only DNS server)"
    say "             Easiest: hand it out via the school's DHCP (DNS server option) instead of"
    say "             setting each PC. Don't add a public DNS as secondary: clients would use it"
    say "             to get around the filter."
else
    warn "DNS server:  $sinkhole port $dns_port (test setting: clients need port 53; set SMP_DNS_PORT=53 in .env)"
fi
cert_mode=$(env_get SMP_CERT_MODE)
if [ "$access_mode" = hybrid ] || [ "$access_mode" = online ]; then
    say ""
    public_port=$(env_get SMP_PUBLIC_PORT)
    say "Public route ($access_mode): https://$public_host$(public_port_suffix)/"
    say "             online PCs: smp-agent.exe install --server $public_host$(public_port_suffix)"
    if [ "$(env_get SMP_PUBLIC_ROUTE)" = direct ]; then
        say "             direct (no frp): the DNS name $public_host points to this server's public address, which"
        say "             forwards TCP ${public_port:-443} here (and UDP $(env_get SMP_WG_PORT | grep . || echo 51820) for the device tunnel); nothing else"
    else
        say "             frpc (container) connects this server to frps at $(env_get SMP_FRP_SERVER_ADDR):$(env_get SMP_FRP_SERVER_PORT)"
        if [ $route_ok = yes ]; then
            say "             checked: frps routes $public_host here (see \"Checking the public route\" above)"
        else
            warn "             NOT confirmed working (see \"Checking the public route\" above). Check: docker compose logs frpc"
            say "             (\"login to server success\", then \"start proxy success\"); on the VPS: frps is running with the same token,"
            say "             its port $(env_get SMP_FRP_SERVER_PORT) and TCP ${public_port:-443} are open in the firewall, and the DNS name $public_host points to the VPS"
        fi
        [ -z "$public_port" ] || [ "$public_port" = 443 ] || say "             (${public_port}: frps.toml's vhostHTTPSPort on the VPS must be $public_port; frpc itself doesn't use SMP_PUBLIC_PORT)"
        # The device tunnel (and a DC without LAN access) needs a UDP port on the VPS too; the installer doesn't ask for it.
        if [[ ,$(env_get COMPOSE_PROFILES), == *,tunnel,* ]] && [ -z "$(env_get SMP_WG_PUBLIC_UDP_PORT)" ]; then
            warn "             TO DO: PCs outside the school can't reach the device tunnel$([ $dc_on = yes ] && echo " or the domain controller") yet."
            warn "             Pick a free UDP port on the VPS, allow it in frps.toml (allowPorts) and the VPS's firewalls,"
            warn "             set SMP_WG_PUBLIC_UDP_PORT=<that port> in .env, then: docker compose up -d frpc  (docs/frps-vps.md)"
        fi
    fi
    if [ "$cert_mode" = letsencrypt-cloudflare ]; then
        say "             the certificate is issued and renewed by the acme container (a minute or two after the start);"
        say "             follow it with: docker compose logs -f acme   (Ctrl+C stops watching; SMP keeps running)"
    else
        say "             the certificate for $public_host: put a trusted one (not self-signed) into nginx/certs/"
    fi
fi
if [ $dc_on = yes ]; then
    dc_ip=$(env_get SMP_DC_IP)
    wg_port=$(env_get SMP_WG_PORT)
    say ""
    say "Domain:      $(env_get SMP_AD_DOMAIN) (NetBIOS $(env_get SMP_AD_NETBIOS)), domain controller at $dc_ip"
    say "             Administrator password: in the file secrets/ad_admin_password (the domain's Administrator: a break-glass"
    say "             account for emergencies, not for daily use; keep a copy away from this server)"
    case $(env_get SMP_DC_LAN_ACCESS) in
        on) say "             PCs on the school network reach it directly at $dc_ip; PCs elsewhere through the tunnel" ;;
        allowlist) say "             only through the tunnel, and from the LAN addresses in SMP_DC_LAN_ALLOW: $(env_get SMP_DC_LAN_ALLOW)" ;;
        *) if [ "$(env_get SMP_PUBLIC_ROUTE)" = frp ] && [ "$access_mode" != local ]; then
               say "             PCs reach it only through the tunnel (WireGuard gateway: UDP port ${wg_port:-51820} on the LAN, and"
               say "             $(env_get SMP_WG_PUBLIC_UDP_PORT | grep . || echo "SMP_WG_PUBLIC_UDP_PORT, not set yet,") on the VPS); nothing on the LAN can"
           else
               say "             PCs reach it only through the tunnel (WireGuard gateway, UDP port ${wg_port:-51820}); nothing on the LAN can"
           fi ;;
    esac
elif [ "$(env_get SMP_DC_MODE)" = external ]; then
    say ""
    say "Domain:      $(env_get SMP_AD_DOMAIN), external DC $(env_get SMP_EXT_DC_URL) (at $(env_get SMP_DC_IP)), read with $(env_get SMP_EXT_DC_BIND_USER)"
    if [ "$(env_get SMP_EXT_DC_JOIN)" = on ]; then
        say "             SMP joins PCs to it, in $(env_get SMP_EXT_DC_COMPUTERS_OU) only (the bind account needs the delegated rights, docs/domain-controller.md)"
        say "             set the student and staff groups in Settings -> Directory"
    else
        say "             SMP never changes that domain: set the student and staff groups in Settings -> Directory"
    fi
fi
bk_interval=$(env_get SMP_BACKUP_INTERVAL)
bk_keep=$(env_get SMP_BACKUP_KEEP_DAYS)
say ""
if [ "${bk_interval:-daily}" = off ]; then
    say "Backups:     off (SMP_BACKUP_INTERVAL=off in .env; set hourly, daily or weekly and run ./install.sh to switch them on)"
elif [ $backups_ok = yes ]; then
    say "Backups:     ${bk_interval:-daily}, kept ${bk_keep:-14} days, encrypted, in $PWD/backups/scheduled/"
    say "             list: tools/backup.sh --list   restore: tools/backup.sh --restore backups/scheduled/<time>"
    say "             keep .env and secrets/ safe away from this server: a backup only opens with the SMP_BACKUP_KEY in .env"
else
    warn "Backups:     NOT scheduled (see the warning above)"
fi
if [ "$cert_mode" != letsencrypt-cloudflare ] && grep -qs "SMP self-signed" <(dc exec -T nginx openssl x509 -in /etc/nginx/certs/fullchain.pem -noout -subject 2>/dev/null); then
    say ""
    warn "The certificate is self-signed: browsers warn once per device; accept it to continue."
    say  "For a real one, put fullchain.pem + privkey.pem into nginx/certs/ and run: docker compose restart nginx"
fi
if [ $created = yes ]; then
    printf '\n%s  Administrator:       %s%s\n' "$B" "$admin" "$N"
    printf '%s  One-time password:   %s%s\n' "$B" "$otp" "$N"
    say "  valid until:         $until"
    say ""
    say "Sign in with these; SMP then asks you to choose your own password."
    say "The one-time password is shown only here (and in Users -> Export -> Login details until it's used)."
fi
# The summary is out; a DC that did not start is still a failed install. upgrade.sh is told that only the DC failed
# (SMP_INSTALL_STATUS: a file it reads): SMP itself already serves users, so it doesn't go back and lose their work.
if [ $dc_ok != yes ]; then
    [ -z "${SMP_INSTALL_STATUS:-}" ] || printf 'dc-not-healthy\n' >"$SMP_INSTALL_STATUS"
    exit 1
fi
