# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""install.sh's fresh-install questions: going back with "<" at a terminal (setup_ask), without Docker.

The terminal tests give bash a pty as stdin (readline, earlier answers pre-filled); piped answers must
keep working as before: there "<" is just an answer."""

import os
import pty
import select
import shutil
import subprocess
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
INSTALL_SH = ROOT / "install.sh"

BASH = shutil.which("bash") or "bash"
pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")

CTRL_U = "\x15"  # readline appends to a pre-filled answer: clear the line first to replace it
SHOW = "declare -p ACC_MODE DC_MODE BK_INTERVAL BK_KEEP FILES_KIND"


def drive(cwd: Path, steps: list[tuple[str, str]]) -> str:
    """Runs setup_ask on a pty; for each (prompt, text) waits for the prompt, then types text. Returns the output."""
    master, slave = pty.openpty()
    proc = subprocess.Popen(
        [BASH, "-c", f"source {INSTALL_SH}\nsetup_ask\n{SHOW}"],
        cwd=cwd,
        stdin=slave,
        stdout=slave,
        stderr=slave,
        env={**os.environ, "TERM": "xterm"},
        close_fds=True,
    )
    os.close(slave)
    out, start, deadline = "", 0, time.monotonic() + 30
    try:
        for prompt, text in steps:
            while prompt not in out[start:]:
                assert time.monotonic() < deadline, f"no {prompt!r} in {out[start:]!r}"
                if select.select([master], [], [], 0.2)[0]:
                    out += os.read(master, 4096).decode(errors="replace")
            start = out.index(prompt, start) + len(prompt)
            os.write(master, (text + "\n").encode())
        while time.monotonic() < deadline:  # to the end of the output (EIO: bash has closed the pty)
            try:
                if select.select([master], [], [], 0.2)[0]:
                    chunk = os.read(master, 4096)
                    out += chunk.decode(errors="replace")
            except OSError:
                break
            if proc.poll() is not None and not select.select([master], [], [], 0)[0]:
                break
        proc.wait(timeout=10)
    finally:
        if proc.poll() is None:
            proc.kill()
        os.close(master)
    return out


def test_back_at_a_sections_first_question_goes_to_the_previous_section(tmp_path: Path) -> None:
    out = drive(
        tmp_path,
        [
            ("(local, hybrid or online) [local]: ", "local"),
            ("(1, 2 or 3) [3]: ", "<"),
            ("(local, hybrid or online) [local]: ", ""),  # the earlier answer comes back pre-filled: Enter accepts it
            ("(1, 2 or 3) [3]: ", "3"),
            ("(off, hourly, daily or weekly) [daily]: ", "daily"),
            ("how many days (the newest one is always kept) [14]: ", ""),
            ("(local, nfs, smb or path) [local]: ", "local"),
        ],
    )
    assert "Type < and press Enter to go back" in out
    assert 'ACC_MODE="local"' in out and 'DC_MODE="none"' in out and 'FILES_KIND="local"' in out


def test_back_in_the_middle_restarts_the_section_with_the_earlier_answers(tmp_path: Path) -> None:
    out = drive(
        tmp_path,
        [
            ("(local, hybrid or online) [local]: ", "local"),
            ("(1, 2 or 3) [3]: ", "3"),
            ("(off, hourly, daily or weekly) [daily]: ", "weekly"),
            ("how many days (the newest one is always kept) [14]: ", "<"),
            ("(off, hourly, daily or weekly) [daily]: ", ""),  # pre-filled "weekly"
            ("how many days (the newest one is always kept) [14]: ", CTRL_U + "30"),
            ("(local, nfs, smb or path) [local]: ", "local"),
        ],
    )
    assert 'BK_INTERVAL="weekly"' in out and 'BK_KEEP="30"' in out


def piped(cwd: Path, answers: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [BASH, "-c", f"source {INSTALL_SH}\nsetup_ask\n{SHOW}"],
        cwd=cwd,
        input=answers,
        capture_output=True,
        text=True,
        timeout=30,
    )


def test_piped_input_keeps_back_off(tmp_path: Path) -> None:
    r = piped(tmp_path, "<\nlocal\n3\ndaily\n14\nlocal\n")
    assert r.returncode == 0, r.stderr
    assert "type local, hybrid or online" in r.stdout
    assert "go back" not in r.stdout
    assert 'ACC_MODE="local"' in r.stdout and 'BK_KEEP="14"' in r.stdout


def test_a_refused_answer_is_not_put_in_front_of_the_next(tmp_path: Path) -> None:
    out = drive(
        tmp_path,
        [
            ("(local, hybrid or online) [local]: ", "locall"),  # refused: asked again, on an empty line
            ("(local, hybrid or online) [local]: ", "local"),
            ("(1, 2 or 3) [3]: ", "1"),
            ("AD domain name: ", "school"),
            ("AD domain name: ", "<"),  # not pre-filled after going back either
            ("(1, 2 or 3) [3]: ", CTRL_U + "3"),
            ("(off, hourly, daily or weekly) [daily]: ", "off"),
            ("(local, nfs, smb or path) [local]: ", "local"),
        ],
    )
    assert "not a valid domain name: school " in out
    assert 'ACC_MODE="local"' in out and 'DC_MODE="none"' in out


def yesno_twice(cwd: Path, first: str, second: str) -> str:
    """Answers a yes/no question, goes back over it, and answers it again."""
    ask = 'yesno "Sure?" n KEY; echo "exit=$?"'
    master, slave = pty.openpty()
    proc = subprocess.Popen([BASH, "-c", f"source {INSTALL_SH}\nset +e\nBACK_OK=1\n{ask}\n{ask}"], cwd=cwd, stdin=slave, stdout=slave,
                            stderr=slave, env={**os.environ, "TERM": "xterm"}, close_fds=True)
    os.close(slave)
    out, deadline = "", time.monotonic() + 30
    try:
        for n, text in enumerate((first, second), 1):
            while out.count("]: ") < n:
                assert time.monotonic() < deadline, out
                if select.select([master], [], [], 0.2)[0]:
                    out += os.read(master, 4096).decode(errors="replace")
            os.write(master, (text + "\n").encode())
        while out.count("exit=") < 2:
            assert time.monotonic() < deadline, out
            if select.select([master], [], [], 0.2)[0]:
                out += os.read(master, 4096).decode(errors="replace")
    finally:
        proc.kill()
        proc.wait()
        os.close(master)
    return out


@pytest.mark.parametrize("first, second, code", [("y", "n", 1), ("n", "y", 0), ("y", "", 0), ("n", "", 1)])
def test_an_earlier_yes_or_no_is_the_default_not_typed_text(tmp_path: Path, first: str, second: str, code: int) -> None:
    out = yesno_twice(tmp_path, first, second)
    assert f"[{'Y/n' if first == 'y' else 'y/N'}]: " in out.split("exit=")[1]
    assert out.split("exit=")[2].startswith(str(code))
