#!/bin/sh
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# A self-signed certificate for SMP's names, so HTTPS works out of the box.
#  - nginx/certs/ (mounted at /etc/nginx/certs) holds fullchain.pem + privkey.pem.
#  - A certificate someone put there (issuer != subject) is never touched.
#  - Our own self-signed one is created once, for SMP_SERVER_NAMES, and then kept: the PC
#    agents trust exactly that certificate, so a new one would cut every installed agent off.
#    When the names in it are not SMP_SERVER_NAMES (in any order) the old one is still used and
#    a warning says how to replace it: delete fullchain.pem and privkey.pem in nginx/certs/ and
#    restart nginx (then run `smp-agent.exe install` again on every PC). The certificate itself
#    is compared, not only the hidden .self-signed-names file next to it. A wildcard name
#    (*.example.org) goes into the certificate as it is; it does
#    not cover example.org itself, so list that name too if it is used.
#  - A name of only digits and dots must be an IPv4 address (192.168.1.300 or 10.1.1 is left
#    out with a warning, not handed to openssl).
set -eu
set -f  # a name may be a wildcard (*.example.org): never let the shell expand it as a file pattern
dir=/etc/nginx/certs
crt=$dir/fullchain.pem
key=$dir/privkey.pem
marker=$dir/.self-signed-names

# is_ipv4 TEXT: four numbers 0-255 separated by dots
is_ipv4() {
    echo "$1" | awk -F. 'NF != 4 { exit 1 } { for (i = 1; i <= 4; i++) if ($i !~ /^[0-9]+$/ || length($i) > 3 || $i + 0 > 255) exit 1 }'
}
names=""
for n in $SMP_NGINX_SERVER_NAMES; do
    case $n in
        *[!0-9.]*) ;;
        *) if ! is_ipv4 "$n"; then
               echo "smp: WARNING: '$n' in SMP_SERVER_NAMES looks like an IP address but isn't one: left out of the certificate" >&2
               continue
           fi ;;
    esac
    names="${names:+$names }$n"
done
[ -n "$names" ] || names=localhost

# The names a certificate is for, one per line, sorted, as openssl prints them ("DNS:<name>", "IP Address:<address>").
cert_names() {
    openssl x509 -in "$1" -noout -ext subjectAltName 2>/dev/null | sed '1d' | tr ',' '\n' | sed 's/^ *//; s/ *$//' | grep . | sort -u
}
# The same for SMP_SERVER_NAMES (an address without leading zeros, the way openssl prints it).
wanted_names() {
    for n in $names; do
        case $n in
            *[!0-9.]*) echo "DNS:$n" ;;
            *) echo "IP Address:$(echo "$n" | awk -F. '{ for (i = 1; i <= NF; i++) printf "%s%d", (i > 1 ? "." : ""), $i }')" ;;
        esac
    done | sort -u
}

if [ -s "$crt" ] && [ -s "$key" ]; then
    issuer=$(openssl x509 -in "$crt" -noout -issuer 2>/dev/null | sed 's/^issuer=//')
    subject=$(openssl x509 -in "$crt" -noout -subject 2>/dev/null | sed 's/^subject=//')
    if [ "$issuer" != "$subject" ]; then
        echo "smp: using the certificate in nginx/certs ($subject)"
        exit 0
    fi
    if [ "$(cert_names "$crt")" = "$(wanted_names)" ]; then
        # (older versions only read this file: after a rollback they keep the certificate too)
        [ -f "$marker" ] && [ "$(cat "$marker")" = "$names" ] || printf '%s' "$names" > "$marker"
        echo "smp: self-signed certificate is up to date"
        exit 0
    fi
    # Never replaced by itself: the PC agents pinned this one.
    echo "smp: WARNING: SMP_SERVER_NAMES changed, but the self-signed certificate is kept (it is for:" \
        "$(cert_names "$crt" | sed 's/^[^:]*://' | tr '\n' ' ' | sed 's/ $//')). The PC agents trust exactly this certificate;" \
        "a new one would cut every installed agent off. To make one for the new names, delete fullchain.pem" \
        "and privkey.pem in nginx/certs/, restart nginx, and run 'smp-agent.exe install' again on every PC." >&2
    exit 0
fi

# Half a pair: a certificate being copied here, or one of the two misnamed. Making a new pair would overwrite it.
if [ -s "$crt" ] || [ -s "$key" ]; then
    if [ -s "$crt" ]; then have=fullchain.pem lacks=privkey.pem; else have=privkey.pem lacks=fullchain.pem; fi
    echo "smp: ERROR: nginx/certs/ has $have but no $lacks (or it is empty). Put the matching $lacks next to it, or" \
        "delete $have too to get a new self-signed certificate, then restart nginx." >&2
    exit 1
fi

san=""
for n in $names; do
    case $n in
        *[!0-9.]*) san="$san,DNS:$n" ;;
        *) san="$san,IP:$n" ;;
    esac
done
first=${names%% *}
if ! err=$(openssl req -x509 -newkey rsa:2048 -nodes -days 825 -subj "/CN=$first/O=SMP self-signed" \
    -addext "subjectAltName=${san#,}" -keyout "$key.new" -out "$crt.new" 2>&1); then
    rm -f "$key.new" "$crt.new"
    echo "smp: could not create the self-signed certificate for: $names" >&2
    echo "$err" >&2
    exit 1
fi
chmod 600 "$key.new"
mv -f "$key.new" "$key"
mv -f "$crt.new" "$crt"
printf '%s' "$names" > "$marker"
echo "smp: created a self-signed certificate for: $names"
