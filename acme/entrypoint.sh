#!/bin/sh
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# Entry point of the opt-in `acme` service (docker compose --profile acme up -d).
# Gets and renews a Let's Encrypt certificate for SMP_PUBLIC_HOSTNAME with lego, using the
# DNS-01 challenge through Cloudflare (no inbound port needed), and installs it as
# nginx/certs/fullchain.pem + privkey.pem, which nginx serves (SMP_CERT_RELOAD=1 makes
# nginx pick up a renewed one without a restart).
#
#  - Only runs when SMP_CERT_MODE=letsencrypt-cloudflare: that is the explicit consent to
#    replace whatever certificate is in nginx/certs/ (including nginx's self-signed one).
#  - All ACME state (account key, certificate lineage) lives in nginx/certs/acme/, which
#    ./upgrade.sh and tools/release.sh never touch. Keys are mode 600.
#  - Issues when there is no certificate yet, then checks for renewal every 12 hours
#    (lego renews when 30 days or less are left). A failed attempt is retried after 1 hour.
#  - The Cloudflare token (CLOUDFLARE_API_TOKEN in .env) arrives as the file CF_DNS_API_TOKEN_FILE (a compose
#    secret, not in `docker inspect`, secrets/cloudflare_api_token, written from .env by install.sh; lego reads it),
#    or as CF_DNS_API_TOKEN from an older compose file;
#    it needs Zone:Read and DNS:Edit on the zone of the hostname, nothing else.
#  - SMP_ACME_STAGING=1 is a DRY RUN: it requests a certificate from Let's Encrypt's staging
#    CA (state in nginx/certs/acme-staging/) to test the Cloudflare token and the DNS
#    challenge, and reports success or failure, but NEVER installs it: a staging certificate
#    is untrusted, and PCs that are already enrolled would refuse the server (they pin the
#    certificate they saw and trust OS-trusted ones, nothing else). Set it to 0 for the real one.
#  - Several units on one stack (hosted, `*.smp.tools`): SMP_CERT_NAMES lists the names the
#    certificate covers, comma or space separated, e.g. `*.smp.tools,smp.tools`. A wildcard
#    (`*.base.tld`, one label deep; it does not cover `base.tld` itself) works because this
#    service only uses the DNS-01 challenge. Empty (the default): just SMP_PUBLIC_HOSTNAME,
#    exactly as before. The first name is the certificate's main name and names its files in
#    nginx/certs/acme/certificates/ (`*` becomes `_`). Changing the list issues a new certificate.
#  - lego v5: a state written by lego v4 (account key in accounts/<CA>/<email>/keys/) is moved to
#    v5's layout once, with `lego migrate`, so the same Let's Encrypt account is kept.
#  - Tests/troubleshooting: SMP_ACME_ONCE=1 does one cycle and exits (its exit status is
#    the result); SMP_ACME_LEGO overrides the lego binary.
set -eu
set -f  # names may hold `*`: never let the shell expand it as a file pattern

certs=/etc/nginx/certs
lego=${SMP_ACME_LEGO:-/lego}
okfile=/run/acme/ok
say() { echo "smp-acme: $*"; }

# A configuration problem is not a crash: say what is wrong, then wait (restarting would
# only repeat the message). `docker compose ps` shows the container unhealthy meanwhile.
# Fix .env, then `./install.sh --local` writes the token's file again and restarts it.
misconfigured() {
    while :; do
        echo "smp-acme: NOT STARTED: $*" >&2
        echo "smp-acme: fix .env, then run: ./install.sh --local" >&2
        [ "${SMP_ACME_ONCE:-0}" = 1 ] && exit 1
        sleep 3600
    done
}

mode=${SMP_CERT_MODE:-manual}
host=${SMP_PUBLIC_HOSTNAME:-}
names=$(printf '%s' "${SMP_CERT_NAMES:-}" | tr ',' ' ' | tr -s ' \t' ' ' | sed 's/^ //; s/ $//')
email=${SMP_ACME_EMAIL:-}
staging=${SMP_ACME_STAGING:-0}

[ "$mode" = letsencrypt-cloudflare ] \
    || misconfigured "SMP_CERT_MODE is '$mode', not 'letsencrypt-cloudflare': leaving the certificates in nginx/certs/ alone"
[ -n "$host$names" ] || misconfigured "SMP_PUBLIC_HOSTNAME (the name to get a certificate for) is not set"
[ -n "$email" ] || misconfigured "SMP_ACME_EMAIL (Let's Encrypt's contact address) is not set"
if [ -n "${CF_DNS_API_TOKEN:-}" ]; then
    unset CF_DNS_API_TOKEN_FILE  # (lego refuses both)
else
    [ -n "${CF_DNS_API_TOKEN_FILE:-}" ] && [ -s "$CF_DNS_API_TOKEN_FILE" ] \
        || misconfigured "CLOUDFLARE_API_TOKEN (DNS edit rights on the zone) is not set"
fi
# The names on the certificate: SMP_CERT_NAMES, else the one SMP_PUBLIC_HOSTNAME.
if [ -z "$names" ]; then
    case $host in
        *[!A-Za-z0-9.-]* | .* | *. | *..*) misconfigured "SMP_PUBLIC_HOSTNAME must be one plain host name (no wildcard, no spaces; for a wildcard use SMP_CERT_NAMES)" ;;
        *.*) ;;
        *) misconfigured "SMP_PUBLIC_HOSTNAME '$host' is not a full domain name" ;;
    esac
    names=$host
fi
domain_args=""
for n in $names; do
    plain=${n#\*.}  # a wildcard is `*.` + a plain name, nothing else
    case $plain in
        *[!A-Za-z0-9.-]* | .* | *. | *..* | -*) misconfigured "SMP_CERT_NAMES: '$n' is not a host name or a wildcard like *.example.org" ;;
        *.*) ;;
        *) misconfigured "SMP_CERT_NAMES: '$n' is not a full domain name (a wildcard needs a base of at least two labels, *.example.org)" ;;
    esac
    domain_args="$domain_args --domains $n"
done
main=${names%% *}
case $email in
    *[!A-Za-z0-9.@_+-]* | @* | *@ | *@*@*) misconfigured "SMP_ACME_EMAIL '$email' is not an e-mail address" ;;
    *@*.*) ;;
    *) misconfigured "SMP_ACME_EMAIL '$email' is not an e-mail address" ;;
esac

umask 077
if [ "$staging" = 1 ]; then
    server=https://acme-staging-v02.api.letsencrypt.org/directory
    state=$certs/acme-staging
    say "SMP_ACME_STAGING=1: DRY RUN against Let's Encrypt STAGING. This tests the token and the DNS challenge only; the staging certificate is NOT installed, nginx/certs/ stays as it is. Set SMP_ACME_STAGING=0 to get the real certificate."
else
    server=https://acme-v02.api.letsencrypt.org/directory
    state=$certs/acme
fi
mkdir -p "$state" /run/acme
chmod 700 "$state"
# lego names the files after the main name, with `*` written as `_`.
lineage=$state/certificates/$(printf '%s' "$main" | sed 's/\*/_/g')
namesfile=$state/names  # the names the lineage was issued for (a lineage without it: the main name only)

# `lego run` with the common options: it issues, or with --renew-* renews. Runs in the background
# so SIGTERM (docker stop) works. disable-rns: wait for Cloudflare's own name servers only, as lego v4
# did; the host's resolver (a school's DNS, a caching 1.1.1.1) may serve the old TXT record for minutes.
trap 'say "stopping"; exit 0' TERM INT
run_lego() {
    # shellcheck disable=SC2086  # $domain_args is split on purpose (globbing is off: set -f)
    "$lego" run --path "$state" --server "$server" --email "$email" --accept-tos \
        $domain_args --dns cloudflare --dns.propagation.disable-rns --key-type ec256 "$@" &
    wait $!
}

# A lego v4 state: move it to v5's layout (same account, same certificate files). migrate asks
# for a Y and writes a .yml note into its working directory: run it in the tmpfs, drop the note.
if find "$state/accounts" -path '*/keys/*.key' 2>/dev/null | grep -q .; then
    say "moving the ACME state in nginx/certs/$(basename "$state")/ to lego v5's layout"
    mkdir -p /run/acme/migrate
    (cd /run/acme/migrate && echo Y | "$lego" migrate --path "$state") \
        || say "WARNING: lego migrate failed; lego v5 registers a new Let's Encrypt account instead" >&2
    rm -rf /run/acme/migrate
fi

# Copy the lineage to nginx/certs/ when it differs from what is there. Temp files in the
# same directory, so each rename is atomic and the pair is swapped back to back.
install_cert() {
    if cmp -s "$lineage.crt" "$certs/fullchain.pem" && cmp -s "$lineage.key" "$certs/privkey.pem"; then
        say "nginx/certs/ already holds this certificate"
        return 0
    fi
    {
        cp "$lineage.key" "$certs/.privkey.pem.new" \
            && cp "$lineage.crt" "$certs/.fullchain.pem.new" \
            && chmod 600 "$certs/.privkey.pem.new" \
            && chmod 644 "$certs/.fullchain.pem.new" \
            && mv -f "$certs/.privkey.pem.new" "$certs/privkey.pem" \
            && mv -f "$certs/.fullchain.pem.new" "$certs/fullchain.pem"
    } || { say "could not write nginx/certs/ (permissions?)"; return 1; }
    say "installed the certificate for $names as nginx/certs/fullchain.pem + privkey.pem"
}

cycle() {
    stored=$main
    [ ! -s "$namesfile" ] || stored=$(cat "$namesfile")
    if [ -s "$lineage.crt" ] && [ -s "$lineage.key" ] && [ "$stored" != "$names" ]; then
        say "SMP_CERT_NAMES changed ($stored -> $names): requesting a new certificate"
        run_lego --renew-force --no-random-sleep || return 1
        printf '%s' "$names" > "$namesfile"
    elif [ -s "$lineage.crt" ] && [ -s "$lineage.key" ]; then
        say "checking whether the certificate for $names needs renewing"
        run_lego --renew-days 30 || return 1
    else
        say "no certificate for $names yet: requesting one from Let's Encrypt (DNS-01 via Cloudflare, this takes a minute or two)"
        run_lego || return 1
        printf '%s' "$names" > "$namesfile"
    fi
    [ -s "$lineage.crt" ] && [ -s "$lineage.key" ] || { say "lego produced no certificate"; return 1; }
    if [ "$staging" = 1 ]; then
        say "dry run succeeded: the token and the DNS challenge work. The staging certificate was NOT installed. Set SMP_ACME_STAGING=0 for the real certificate."
        return 0
    fi
    install_cert
}

say "certificate for $names, CA: $server, state: nginx/certs/$(basename "$state")/"
while :; do
    rm -f "$okfile"
    if cycle; then
        touch "$okfile"
        wait_s=43200
        say "OK; next check in 12 hours"
    else
        wait_s=3600
        say "ERROR: could not get or renew the certificate (see the lego output above); retrying in 1 hour. The certificate in nginx/certs/ is unchanged." >&2
    fi
    [ "${SMP_ACME_ONCE:-0}" = 1 ] && { [ -f "$okfile" ]; exit $?; }
    sleep "${SMP_ACME_INTERVAL:-$wait_s}" &
    wait $!
done
