# shellcheck shell=bash
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# Checks before building; sourced (bash) by install.sh and upgrade.sh.
#
#   smp_check_registries   can a container (like the build's) reach the package
#                          registries a rebuild downloads from? Prints what it can't
#                          reach and returns 1 if anything is unreachable.
#
# Why: a rebuild downloads whatever changed since the last build (Python packages from
# PyPI, also setuptools itself for every server build; npm packages for the web UI;
# Rust crates for the agent, and the Wintun DLL for its tunnel: without it the agent is
# built with no tunnel; Go modules for the DNS filter). Without internet access
# (DNS, firewall, proxy) the build fails halfway; upgrade.sh checks first, so it stops
# before changing anything instead of failing and rolling back.

SMP_CHECK_IMAGE=python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d  # the server's base image: already here after a build

smp_check_registries() {
    if ! docker image inspect "$SMP_CHECK_IMAGE" >/dev/null 2>&1 \
        && ! docker pull -q "$SMP_CHECK_IMAGE" </dev/null >/dev/null 2>&1; then
        echo "  can't download $SMP_CHECK_IMAGE from Docker Hub either" >&2
        return 1
    fi
    # Any HTTP answer counts (even 404): the point is that the name resolves and a
    # connection gets through, from a container on Docker's network like the build's.
    docker run --rm -i "$SMP_CHECK_IMAGE" python - <<'EOF'
import sys
import urllib.error
import urllib.request

REGISTRIES = [
    ("Python packages (PyPI)", "https://pypi.org/simple/setuptools/"),
    ("Python package files", "https://files.pythonhosted.org/"),
    ("npm packages (web UI)", "https://registry.npmjs.org/"),
    ("Rust crates (agent)", "https://index.crates.io/config.json"),
    ("Rust crate files", "https://static.crates.io/"),
    ("Go modules (DNS filter)", "https://proxy.golang.org/"),
    ("Wintun (agent tunnel)", "https://www.wintun.net/"),
]
failed = 0
for name, url in REGISTRIES:
    try:
        urllib.request.urlopen(urllib.request.Request(url, method="HEAD"), timeout=15)
    except urllib.error.HTTPError:
        pass  # it answered: reachable
    except Exception as e:  # noqa: BLE001 - name resolution, connection, TLS, timeout
        print(f"  {name}: {url} is not reachable ({getattr(e, 'reason', e)})")
        failed += 1
sys.exit(1 if failed else 0)
EOF
}
