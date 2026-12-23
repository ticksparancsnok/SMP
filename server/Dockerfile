# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE
# Build context is the repository root (see docker-compose.yml):
#   docker build -f server/Dockerfile .

# ---- versions: each build stage gets only its own section of Version.toml, so a stage is
# rebuilt when its own version changes, not on every release (the agent takes minutes)
FROM python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d AS versions
COPY Version.toml tools/version.sh /v/
RUN for s in WEBUI agent; do \
        v=$(sh /v/version.sh "$s" /v/Version.toml) || exit 1; \
        printf '[%s]\nversion = "%s"\n' "$s" "$v" > "/v/$s.toml"; \
    done

# ---- web UI
FROM node:26-alpine@sha256:86e5f875d14818ce8131f24a3e8936c20694140045b8f03b645e60534852424e AS ui
WORKDIR /ui
COPY WEBUI/package.json WEBUI/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY WEBUI/ ./
# vite.config.ts compiles in [WEBUI] of ../Version.toml (here: /Version.toml)
COPY --from=versions /v/WEBUI.toml /Version.toml
# Only the bundle (vite build), not `npm run build`: its type check (vue-tsc) takes 4/5 of the time
# and runs in CI (webui.yml) before a release.
RUN nice -n 10 node_modules/.bin/vite build

# ---- Windows agent (Rust, cross-compiled here; SMP offers it at /downloads/smp-agent.exe)
# Same toolchain as agent/Dockerfile.build: keep the two versions in step.
FROM rust:1.100.1-slim-trixie@sha256:bdf548b9314415469f081d13981d641e7720fb716ca288af2006993cdf8fd819 AS agent
# mingw links the exe; curl and unzip fetch Wintun (1b below). One apt-get: one package index.
RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc-mingw-w64-x86-64 ca-certificates curl unzip \
 && rm -rf /var/lib/apt/lists/* \
 && rustup target add x86_64-pc-windows-gnu
WORKDIR /agent
# Compile jobs sized to the free memory (~1 GB each; tools/build-jobs.sh), at low CPU priority
# (nice): a small machine stays usable while the agent builds. SMP_BUILD_JOBS overrides the count.
ARG SMP_BUILD_JOBS=
COPY tools/build-jobs.sh /build-jobs.sh
# 1) The dependencies, with an empty main.rs: Docker keeps this layer until
#    Cargo.toml / Cargo.lock change, so later builds compile only SMP's own code.
#    (Cargo warns "unused dependency" here: expected, main.rs is empty.)
COPY agent/Cargo.toml agent/Cargo.lock ./
COPY agent/.cargo ./.cargo
COPY agent/smp-agent/Cargo.toml ./smp-agent/
RUN mkdir smp-agent/src && echo 'fn main() {}' > smp-agent/src/main.rs \
 && nice -n 10 cargo build --release --locked --target x86_64-pc-windows-gnu -j "$(sh /build-jobs.sh 1024)" \
 && rm -r smp-agent/src
# 1b) The prebuilt Wintun driver DLL for the agent's device tunnel: downloaded from
#     wintun.net at the pinned version, checked against the pinned SHA-256 and embedded
#     unmodified (tools/fetch-wintun.sh, THIRD-PARTY.md). Not committed to the repository.
#     If the download or the check fails (no internet, wintun.net down), the build fails:
#     a layer without it would stay cached across upgrades, and PCs that got an agent
#     without the tunnel would never be offered the same version with it. Only with
#     SMP_AGENT_NO_TUNNEL=1 (.env) does the build go on WITHOUT it: the agent then runs
#     as ever and its tunnel reports "wintun not available" and stays off.
ARG SMP_AGENT_NO_TUNNEL=
COPY tools/fetch-wintun.sh /fetch-wintun.sh
RUN if sh /fetch-wintun.sh /agent/smp-agent/vendor/wintun; then :; \
    elif [ "$SMP_AGENT_NO_TUNNEL" = 1 ]; then \
        echo "WARNING: wintun.dll could not be fetched: this agent is built WITHOUT the device tunnel (SMP_AGENT_NO_TUNNEL=1)" >&2; \
    else \
        echo "error: wintun.dll could not be fetched (see above; is www.wintun.net reachable?). Try again later, or set" \
             "SMP_AGENT_NO_TUNNEL=1 in .env to build the agent without the device tunnel (tools/fetch-wintun.sh)" >&2; \
        exit 1; \
    fi
# 2) The agent itself. Its version is [agent] of Version.toml: build.rs reads
#    ../../Version.toml (here: /Version.toml, only the [agent] section), and the Devices
#    page shows the same value from smp-agent.version.
# The server's address the agent is built for (install.sh's SMP_AGENT_SERVER: build.rs reads it from the
# environment, where a build argument is visible to RUN); empty: an agent that asks. Declared here, after the
# dependency layer, so changing it rebuilds only the agent's own code.
ARG SMP_AGENT_SERVER=
COPY agent/smp-agent ./smp-agent
COPY --from=versions /v/agent.toml /Version.toml
COPY tools/version.sh /
RUN touch smp-agent/src/main.rs \
 && nice -n 10 cargo build --release --locked --target x86_64-pc-windows-gnu -j "$(sh /build-jobs.sh 1024)" \
 && mkdir /out \
 && cp target/x86_64-pc-windows-gnu/release/smp-agent.exe /out/ \
 && sh /version.sh agent /Version.toml > /out/smp-agent.version

# ---- the server's Python dependencies: the exact versions in server/uv.lock, with their hashes.
# --locked: a uv.lock that no longer matches pyproject.toml fails the build ("run `uv lock`").
# The sources are here only for that check (SMP's version is dynamic, so uv builds its metadata to
# compare); while the lock is current, requirements.txt stays the same and the server stage below
# keeps its dependency layer. uv itself comes from PyPI (the build needs PyPI anyway), pinned.
FROM python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d AS pydeps
ENV PIP_NO_CACHE_DIR=1 PIP_ROOT_USER_ACTION=ignore PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_RETRIES=10 PIP_DEFAULT_TIMEOUT=60 UV_NO_CACHE=1
RUN pip install --quiet uv==0.13.13
WORKDIR /p
COPY server/pyproject.toml server/uv.lock Version.toml ./
COPY server/smp ./smp
RUN SMP_VERSION_FILE=/p/Version.toml uv export --locked --no-emit-project --format requirements.txt -o requirements.txt

# ---- the dependencies installed, into /install: python-ldap comes as source only and is compiled
# against OpenLDAP's libldap here, so the compiler and the headers stay out of the server image.
# Hashes are checked as below (for python-ldap: of its source archive).
# Installed with uv (from stage pydeps), not pip: it downloads in parallel, ~2.5x as fast. Bytecode
# compiled in advance (--compile-bytecode), as pip does: the server image doesn't write any.
FROM python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d AS pybuild
ENV UV_NO_CACHE=1 UV_PYTHON_DOWNLOADS=never UV_HTTP_RETRIES=10 UV_HTTP_TIMEOUT=60
RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc libc6-dev libldap-dev libsasl2-dev \
 && rm -rf /var/lib/apt/lists/*
COPY --from=pydeps /usr/local/bin/uv /usr/local/bin/uv
COPY --from=pydeps /p/requirements.txt /tmp/requirements.txt
RUN uv pip install --quiet --system --compile-bytecode --require-hashes --prefix=/install -r /tmp/requirements.txt

# ---- server
FROM python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d
# PIP_RETRIES / PIP_DEFAULT_TIMEOUT: a slow or briefly unreachable PyPI (school networks)
# doesn't fail the build at once; pip also downloads setuptools for every build here.
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    PIP_ROOT_USER_ACTION=ignore PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_RETRIES=10 PIP_DEFAULT_TIMEOUT=60
WORKDIR /app

# 1) The dependencies, each at its locked version and checked against its hash (stage pybuild): an
#    image installs what was tested, not whatever PyPI has that day. Kept as a layer until uv.lock
#    changes. libldap2 (with libsasl2-2): the OpenLDAP library python-ldap was compiled against.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libldap2 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=pybuild /install /usr/local

# 2) SMP itself, without fetching anything else (--no-deps); pip check fails the build if an
#    installed package's requirements are not met.
COPY server/pyproject.toml Version.toml ./
COPY server/smp ./smp
# smp/version.py reads [server] (and the others) from here, when installing and at runtime
ENV SMP_VERSION_FILE=/app/Version.toml
RUN pip install --quiet --no-deps . && pip check && useradd --no-create-home --shell /usr/sbin/nologin --uid 10001 smp \
 && mkdir -p /app/data/software /app/data/files /wg-shared && chown smp:smp /app/data/software /app/data/files /wg-shared
# ^ software installers and users' own files (volumes in docker-compose.yml): a new volume takes this folder's owner.
#   /wg-shared: the volume shared with the `wg` gateway (peers.json, status.json; profile `tunnel`)
COPY --from=ui /ui/dist /app/ui
COPY --from=agent /out /app/downloads
ENV SMP_UI_DIR=/app/ui SMP_AGENT_DOWNLOAD_DIR=/app/downloads
USER smp

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz')"
# preflight: explains a wrong .env (secret key, database password) in plain words
# instead of a fast restart loop with a traceback. Migrations are idempotent; running
# them on start keeps upgrades a one-step affair.
CMD ["sh", "-c", "smp preflight && smp migrate && exec smp serve --host 0.0.0.0 --port 8000"]
