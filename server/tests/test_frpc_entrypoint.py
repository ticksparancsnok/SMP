# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""frpc/entrypoint.sh: the frpc configuration it renders from the environment, without Docker.

SMP_FRPC_DRY_RUN=1 prints the configuration (token hidden) instead of starting frpc, and a stub
`frpc` on PATH stands in for `frpc verify`."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
ENTRYPOINT = ROOT / "frpc" / "entrypoint.sh"
SH = shutil.which("sh") or "sh"
pytestmark = pytest.mark.skipif(shutil.which("sh") is None, reason="needs sh")

BASE = {"SMP_FRP_SERVER_ADDR": "203.0.113.10", "SMP_FRP_TOKEN": "s3cret-token", "SMP_PUBLIC_HOSTNAME": "smp.iskola.hu"}


def render(tmp_path: Path, **env: str) -> subprocess.CompletedProcess[str]:
    stub = tmp_path / "bin"
    stub.mkdir(exist_ok=True)
    (stub / "frpc").write_text("#!/bin/sh\nexit 0\n")
    (stub / "frpc").chmod(0o755)
    return subprocess.run(
        [SH, str(ENTRYPOINT)],
        env={"PATH": f"{stub}:{os.environ.get('PATH', '/usr/bin:/bin')}", "SMP_FRPC_DRY_RUN": "1",
             "SMP_FRPC_CONF": str(tmp_path / "frpc.toml"), **BASE, **env},
        capture_output=True, text=True, timeout=30,
    )


def names(conf: str) -> list[str]:
    return [line.split("=", 1)[1].strip().strip('"') for line in conf.splitlines() if line.startswith("name = ")]


def test_proxy_is_named_after_the_hostname(tmp_path: Path) -> None:
    r = render(tmp_path)
    assert r.returncode == 0, r.stderr
    assert names(r.stdout) == ["smp-https-smp.iskola.hu"]
    assert 'customDomains = ["smp.iskola.hu"]' in r.stdout
    assert "s3cret-token" not in r.stdout  # the dry run hides it


def test_two_host_names_get_different_proxy_names(tmp_path: Path) -> None:
    # frps accepts each proxy name once: two stacks on one frps must never share one
    a = render(tmp_path, SMP_PUBLIC_HOSTNAME="a.smp.tools")
    b = render(tmp_path, SMP_PUBLIC_HOSTNAME="b.smp.tools")
    assert a.returncode == b.returncode == 0
    assert set(names(a.stdout)).isdisjoint(names(b.stdout))


def test_udp_proxy_is_named_after_the_hostname_too(tmp_path: Path) -> None:
    r = render(tmp_path, SMP_WG_PUBLIC_UDP_PORT="7002")
    assert r.returncode == 0, r.stderr
    assert names(r.stdout) == ["smp-https-smp.iskola.hu", "smp-wireguard-smp.iskola.hu"]
    assert "remotePort = 7002" in r.stdout


@pytest.mark.parametrize(("domains", "name"), [
    ("*.smp.tools,smp.tools", "smp-https-wildcard.smp.tools"),  # no `*` in a proxy name
    ("smp.tools *.smp.tools", "smp-https-smp.tools"),
    ("  other.example.org ,smp.iskola.hu", "smp-https-other.example.org"),  # the first listed name
])
def test_several_names_take_the_first_one(tmp_path: Path, domains: str, name: str) -> None:
    r = render(tmp_path, SMP_FRP_DOMAINS=domains)
    assert r.returncode == 0, r.stderr
    assert names(r.stdout) == [name]


@pytest.mark.parametrize(("env", "says"), [
    ({"SMP_PUBLIC_HOSTNAME": "bad name"}, "SMP_PUBLIC_HOSTNAME must be one plain host name"),
    ({"SMP_PUBLIC_HOSTNAME": "", "SMP_FRP_DOMAINS": ""}, "SMP_PUBLIC_HOSTNAME (the public name PCs connect to) is not set"),
    ({"SMP_FRP_DOMAINS": "*.*.smp.tools"}, "is not a host name or a wildcard"),
    ({"SMP_FRP_TOKEN": ""}, "SMP_FRP_TOKEN (the shared secret of frps) is not set"),
])
def test_bad_settings_are_refused(tmp_path: Path, env: dict[str, str], says: str) -> None:
    r = render(tmp_path, **env)
    assert r.returncode == 1
    assert "smp-frpc: NOT STARTED" in r.stderr and says in r.stderr


def test_the_token_comes_from_the_secret_file(tmp_path: Path) -> None:
    (tmp_path / "frp_token").write_text("file-token")
    r = render(tmp_path, SMP_FRP_TOKEN="", SMP_FRP_TOKEN_FILE=str(tmp_path / "frp_token"))
    assert r.returncode == 0, r.stderr
    assert 'auth.token = "file-token"' in (tmp_path / "frpc.toml").read_text()
    # an empty file (no SMP_FRP_TOKEN in .env) is no token
    (tmp_path / "frp_token").write_text("")
    r = render(tmp_path, SMP_FRP_TOKEN="", SMP_FRP_TOKEN_FILE=str(tmp_path / "frp_token"))
    assert r.returncode == 1 and "SMP_FRP_TOKEN (the shared secret of frps) is not set" in r.stderr


# /proc/net/tcp as frpc sees it: "sl local_address rem_address st ..."; port 7000 is 1B58, state 01 = ESTABLISHED.
TCP_HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"


def health(tmp_path: Path, tcp: str, *, running: bool = True, port: str = "7000") -> int:
    stub = tmp_path / "hbin"
    stub.mkdir(exist_ok=True)
    (stub / "pidof").write_text(f"#!/bin/sh\nexit {0 if running else 1}\n")
    (stub / "pidof").chmod(0o755)
    net = tmp_path / "net"
    net.mkdir(exist_ok=True)
    (net / "tcp").write_text(TCP_HEADER + tcp)
    (net / "tcp6").write_text(TCP_HEADER)
    return subprocess.run(
        [SH, str(ENTRYPOINT), "--health"],
        env={"PATH": f"{stub}:{os.environ.get('PATH', '/usr/bin:/bin')}", "SMP_FRPC_PROC_NET": str(net), "SMP_FRP_SERVER_PORT": port},
        capture_output=True, text=True, timeout=30,
    ).returncode


LOGGED_IN = "   0: 05FF1FAC:A1B2 0A7100CB:1B58 01 00000000:00000000 00:00000000 00000000     0        0 1 1\n"
TO_NGINX = "   1: 05FF1FAC:A1B4 02FF1FAC:20FB 01 00000000:00000000 00:00000000 00000000     0        0 2 1\n"
CLOSING = "   2: 05FF1FAC:A1B6 0A7100CB:1B58 06 00000000:00000000 00:00000000 00000000     0        0 3 1\n"


def test_healthy_only_while_frpc_runs_and_is_connected_to_frps(tmp_path: Path) -> None:
    assert health(tmp_path, LOGGED_IN + TO_NGINX) == 0
    assert health(tmp_path, LOGGED_IN, running=False) != 0  # e.g. the entrypoint waits on a configuration error
    assert health(tmp_path, TO_NGINX + CLOSING) != 0  # login refused or frps unreachable: no connection to its port
    assert health(tmp_path, LOGGED_IN, port="7001") != 0  # another port is not frps
    assert health(tmp_path, TO_NGINX.replace("20FB", "1F41"), port="8001") == 0  # SMP_FRP_SERVER_PORT is read
