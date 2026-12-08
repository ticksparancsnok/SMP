#!/bin/sh
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# The TLS files nginx needs besides nginx/certs/, in /run/smp-tls: inside the container
# only, never in nginx/certs/ (so never on the host, in git or in a backup of it). Runs
# at start, after 15-smp-certificate.sh, and again from 90-smp-cert-reload.sh before
# nginx reloads a changed certificate.
#
#   nameless/  a self-signed certificate that names nothing of SMP's (CN "invalid", no
#              subjectAltName). The 443 default server shows it to every client that asks
#              for a name SMP doesn't serve: blocked sites (the DNS sinkhole points them
#              here) and anyone probing. The browser warns either way; it only no longer
#              learns SMP's names from the certificate.
#   smp/       a copy of nginx/certs/ for clients that ask for no name at all: browsers on
#              https://<address>, PC agents enrolled with an address (they pinned SMP's
#              certificate). The default server picks its certificate per connection, so the
#              worker processes (user nginx), not the root master, read these files: a
#              copy they may read, rather than opening up nginx/certs/privkey.pem.
#   hsts.conf  Strict-Transport-Security for the portal (snippets/security-headers.conf),
#              only while nginx/certs/ holds a certificate that verifies against the public
#              CA list: Let's Encrypt, a bought one. Self-signed, a school's own CA, an
#              expired or a test (staging) certificate: no HSTS, or browsers would refuse to
#              let users past the warning for up to a year.
set -eu
src=/etc/nginx/certs
dst=/run/smp-tls
cas=/etc/ssl/certs/ca-certificates.crt
# How long browsers keep insisting on HTTPS (SMP_HSTS_MAX_AGE, seconds; .env.example). A week by default: long
# enough to cover weekends, short enough that a school that falls back to a self-signed certificate
# (a failed renewal, a move to local mode) locks its users out for days, not a year. 0: no HSTS.
# No includeSubDomains (other hosts of the domain aren't SMP's).
hsts_max_age=${SMP_HSTS_MAX_AGE:-604800}
case $hsts_max_age in
    ''|*[!0-9]*)
        echo "smp: SMP_HSTS_MAX_AGE='$hsts_max_age' is not a number of seconds; using a week (604800)" >&2
        hsts_max_age=604800 ;;
esac
hsts_max_age=$(printf '%s' "$hsts_max_age" | sed 's/^0*\([0-9]\)/\1/')  # no leading zeros

umask 027
mkdir -p "$dst/nameless" "$dst/smp"
chown root:nginx "$dst" "$dst/nameless" "$dst/smp"
chmod 750 "$dst" "$dst/nameless" "$dst/smp"

# put SRC DEST: replace DEST with SRC readable by the nginx workers (group nginx), in one step
put() {
    cp "$1" "$2.new"
    chown root:nginx "$2.new"
    chmod 640 "$2.new"
    mv -f "$2.new" "$2"
}

# --- nameless: made once per container (a new one a day before it would expire)
n=$dst/nameless
if ! openssl x509 -in "$n/fullchain.pem" -noout -checkend 86400 >/dev/null 2>&1; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
        -subj "/CN=invalid" -keyout "$n/privkey.new" -out "$n/fullchain.new" >/dev/null 2>&1
    put "$n/privkey.new" "$n/privkey.pem"
    put "$n/fullchain.new" "$n/fullchain.pem"
    rm -f "$n/privkey.new" "$n/fullchain.new"
    echo "smp: created the certificate for names SMP doesn't serve (it names none of SMP's)"
fi

# --- smp: only a pair that belongs together (a renewal may be half written)
crt_pub=$(openssl x509 -in "$src/fullchain.pem" -noout -pubkey 2>/dev/null || true)
key_pub=$(openssl pkey -in "$src/privkey.pem" -pubout 2>/dev/null || true)
if [ -n "$crt_pub" ] && [ "$crt_pub" = "$key_pub" ]; then
    put "$src/privkey.pem" "$dst/smp/privkey.pem"
    put "$src/fullchain.pem" "$dst/smp/fullchain.pem"
else
    echo "smp: nginx/certs/fullchain.pem and privkey.pem don't belong together; clients without SNI keep the previous copy" >&2
fi

# --- hsts.conf: the leaf certificate, with the rest of fullchain.pem as intermediates
leaf=$dst/leaf.pem
openssl x509 -in "$src/fullchain.pem" -out "$leaf" 2>/dev/null || : > "$leaf"
if [ "$hsts_max_age" = 0 ]; then
    printf '%s\n' "# Written by entrypoint.d/17-smp-tls-files.sh: no HSTS, SMP_HSTS_MAX_AGE=0." > "$dst/hsts.new"
    hsts=disabled
elif [ -s "$leaf" ] && openssl verify -CAfile "$cas" -untrusted "$src/fullchain.pem" -purpose sslserver "$leaf" >/dev/null 2>&1; then
    printf '%s\n%s\n' \
        "# Written by entrypoint.d/17-smp-tls-files.sh: nginx/certs/ holds a publicly trusted certificate." \
        "add_header Strict-Transport-Security \"max-age=$hsts_max_age\" always;" > "$dst/hsts.new"
    hsts=on
else
    printf '%s\n' "# Written by entrypoint.d/17-smp-tls-files.sh: no HSTS, nginx/certs/ holds no publicly trusted certificate." \
        > "$dst/hsts.new"
    hsts=off
fi
rm -f "$leaf"
mv -f "$dst/hsts.new" "$dst/hsts.conf"
if [ $hsts = on ]; then
    echo "smp: HSTS on for $hsts_max_age seconds (nginx/certs/ holds a publicly trusted certificate; SMP_HSTS_MAX_AGE)"
elif [ $hsts = disabled ]; then
    echo "smp: no HSTS (SMP_HSTS_MAX_AGE=0)"
else
    echo "smp: no HSTS (nginx/certs/ holds a self-signed or not publicly trusted certificate)"
fi
