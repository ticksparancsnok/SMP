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


def test_two_schools_get_different_names(tmp_path: Path) -> None:
    # frps accepts each proxy name once: two schools on one frps must never share one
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
