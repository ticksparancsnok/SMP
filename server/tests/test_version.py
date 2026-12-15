# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Version.toml is the only place SMP's versions are written (no database needed here).

Checks its format, that the line-based reader the Docker builds use (tools/version.sh)
agrees with a real TOML parser, and that no component got a version of its own back."""

import json
import re
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

import smp
from smp import version
from smp.core.core_module import CoreModule

ROOT = Path(__file__).resolve().parents[2]
VERSION_TOML = ROOT / "Version.toml"


def test_version_toml_is_valid_and_complete():
    versions = version.load(VERSION_TOML)
    assert set(versions) == set(version.SECTIONS)
    for section, value in versions.items():
        assert version.VERSION_RE.match(value), (section, value)


# Built with the release, so they carry its number (Version.toml explains the letters).
FOLLOW_THE_RELEASE = ("server", "WEBUI", "agent")


def test_components_carry_the_release_number():
    versions = version.load(VERSION_TOML)
    release_match = version.VERSION_RE.match(versions["release"])
    assert release_match is not None
    release = release_match.groups()[:3]
    for section in FOLLOW_THE_RELEASE:
        section_match = version.VERSION_RE.match(versions[section])
        assert section_match is not None
        number = section_match.groups()[:3]
        assert number == release, (
            f'[{section}] is {versions[section]!r} but [release] is {versions["release"]!r}: '
            "components built with the release carry its number (only the letter counts development)"
        )


def test_status_compares_with_the_release(tmp_path):
    f = tmp_path / "Version.toml"
    values = {"server": "1.0.3", "WEBUI": "1.0.3 B", "agent": "1.0.2 C", "Site-blocker": "0.9.0", "release": "1.0.3"}
    f.write_text("".join(f'[{s}] # comment\nname = "x"\nversion = "{v}"\n\n' for s, v in values.items()))
    out = subprocess.run(["sh", str(ROOT / "tools" / "version.sh"), "--status", str(f)],
                         capture_output=True, text=True, check=True).stdout
    lines = {line.split()[0]: line for line in out.splitlines()}
    assert "up to date" in lines["server"]
    assert "ahead" in lines["WEBUI"]
    assert "behind" in lines["agent"]
    assert "own versioning" in lines["Site-blocker"]


def test_every_module_reports_the_server_version():
    from smp.modules import all_modules

    assert {m.version for m in all_modules()} == {version.SERVER_VERSION}


def test_server_reports_the_server_section():
    server = tomllib.loads(VERSION_TOML.read_text())["server"]["version"]
    assert smp.__version__ == version.SERVER_VERSION == server
    assert CoreModule.version == server  # the sidebar shows this one


@pytest.mark.skipif(shutil.which("sh") is None or shutil.which("awk") is None, reason="needs sh + awk")
@pytest.mark.parametrize("section", version.SECTIONS)
def test_shell_reader_agrees_with_toml(section):
    expected = tomllib.loads(VERSION_TOML.read_text())[section]["version"]
    out = subprocess.run(["sh", str(ROOT / "tools" / "version.sh"), section, str(VERSION_TOML)],
                         capture_output=True, text=True, check=True)
    assert out.stdout == expected + "\n"


def test_shell_reader_fails_for_unknown_section():
    if shutil.which("sh") is None:
        pytest.skip("needs sh")
    out = subprocess.run(["sh", str(ROOT / "tools" / "version.sh"), "nope", str(VERSION_TOML)],
                         capture_output=True, text=True)
    assert out.returncode != 0 and out.stdout == "" and "[nope]" in out.stderr


@pytest.mark.parametrize(
    ("value", "pep440"),
    [("1.0.2", "1.0.2"), ("1.0.2 C", "1.0.2+c"), ("10.20.30 A", "10.20.30+a")],
)
def test_pep440(value, pep440):
    assert version.pep440(value) == pep440


@pytest.mark.parametrize("bad", ["1.0", "1.0.2C", "1.0.2 c", "1.0.2  C", "v1.0.2", "1.0.2 AB", ""])
def test_bad_versions_are_refused(tmp_path, bad):
    # the Site-blocker's version line, whatever it holds now (a fixed old value stops matching on the next bump)
    text, replaced = re.subn(
        r'(\[Site-blocker\][^\[]*?\nversion = )"[^"]*"', lambda m: f'{m.group(1)}"{bad}"', VERSION_TOML.read_text(), count=1
    )
    assert replaced == 1  # the Site-blocker line was replaced
    f = tmp_path / "Version.toml"
    f.write_text(text)
    with pytest.raises(ValueError, match=r"\[Site-blocker\]"):
        version.load(f)


def test_missing_section_is_refused(tmp_path):
    f = tmp_path / "Version.toml"
    f.write_text('[server]\nversion = "1.0.0"\n')
    with pytest.raises(ValueError, match=r"\[WEBUI\] has no version"):
        version.load(f)


def test_smp_version_file_overrides_the_search(tmp_path, monkeypatch):
    f = tmp_path / "elsewhere.toml"
    monkeypatch.setenv("SMP_VERSION_FILE", str(f))
    assert version.version_file() == f


def test_no_component_keeps_its_own_version():
    """Each of these used to hold a copy that drifted from the others."""
    pyproject = tomllib.loads((ROOT / "server" / "pyproject.toml").read_text())
    assert "version" not in pyproject["project"] and "version" in pyproject["project"]["dynamic"]
    assert "version" not in json.loads((ROOT / "WEBUI" / "package.json").read_text())
    assert "version" not in tomllib.loads((ROOT / "agent" / "Cargo.toml").read_text())["workspace"]["package"]
    assert "version" not in tomllib.loads((ROOT / "agent" / "smp-agent" / "Cargo.toml").read_text())["package"]
    assert "__version__ = " not in (ROOT / "server" / "smp" / "__init__.py").read_text()


def test_sort_key_orders_like_version_sh():
    ordered = ["1.0.2", "1.0.2 A", "1.0.2 B", "1.0.3", "1.1.0", "2.0.0"]
    assert sorted(ordered, key=version.sort_key) == ordered
    with pytest.raises(ValueError, match="not like"):
        version.sort_key("1.0")
