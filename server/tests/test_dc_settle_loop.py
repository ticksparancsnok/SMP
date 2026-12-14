# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""samba-dc/lib.sh gpo_watch: the loop that settles the baseline Group Policy again, without Docker.

gpo_sig, gpo_settle and gpo_sleep are replaced by stubs: a script of checksums (one per pass, the last one repeats),
a script of settle results, and a sleep that logs its argument and ends the loop after PASSES passes."""

import shutil
import subprocess
from pathlib import Path

import pytest

LIB = Path(__file__).resolve().parents[2] / "samba-dc" / "lib.sh"
SH = shutil.which("dash") or shutil.which("sh") or "sh"
pytestmark = pytest.mark.skipif(shutil.which("sh") is None, reason="needs sh")


def watch(tmp_path: Path, baseline_rc: int, sigs: list[str], rcs: list[int], passes: int) -> tuple[list[str], list[str], str]:
    """Returns (the sleeps, the settle calls, what the loop printed)."""
    (tmp_path / "sigs").write_text("\n".join(sigs) + "\n")
    (tmp_path / "rcs").write_text("\n".join(map(str, rcs)) + "\n")
    script = f"""
. {LIB}
pop() {{ f=$1; v=$(head -n1 "$f"); [ "$(wc -l <"$f")" -le 1 ] || sed -i 1d "$f"; printf '%s' "$v"; }}
gpo_sig() {{ pop {tmp_path}/sigs; }}
gpo_settle() {{ echo "$1" >>{tmp_path}/settles; echo "settle said $(head -n1 {tmp_path}/rcs)"; rc=$(pop {tmp_path}/rcs); return "$rc"; }}
gpo_sleep() {{ echo "$1" >>{tmp_path}/sleeps; [ "$(wc -l <{tmp_path}/sleeps)" -lt {passes} ] || exit 0; }}
gpo_watch example.test {baseline_rc}
"""
    r = subprocess.run([SH, "-c", script], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    read = lambda n: (tmp_path / n).read_text().split() if (tmp_path / n).exists() else []  # noqa: E731
    return read("sleeps"), read("settles"), r.stdout


def test_settles_once_per_checksum_change_and_not_when_unchanged(tmp_path: Path) -> None:
    # baseline done (rc 0), baseline checksum a; the passes then see a, b, b, c (the loop ends in the 5th sleep)
    sleeps, settles, _ = watch(tmp_path, 0, ["a", "a", "b", "b", "c"], [0], passes=5)
    assert sleeps == ["30"] * 5
    assert settles == ["example.test"] * 2  # b and c, not a (baseline) nor the repeat of b


def test_an_unsettled_baseline_is_retried_until_it_says_0_then_it_only_watches(tmp_path: Path) -> None:
    # the checksum never changes: only the failed settles run again, at 30 s, and after the 0 none does
    sleeps, settles, out = watch(tmp_path, 1, ["a"], [1, 1, 0], passes=7)
    assert sleeps == ["30"] * 7
    assert len(settles) == 3
    assert out.count("settle said 1") == 1  # an unchanged message is printed once


def test_a_settle_failing_after_success_is_retried_without_a_new_change(tmp_path: Path) -> None:
    sleeps, settles, _ = watch(tmp_path, 0, ["a", "b"], [1, 1, 0], passes=7)
    assert len(settles) == 3  # b changed, the settle failed twice and was repeated, then it said 0 and stopped


def test_a_wrong_setting_ends_the_loop(tmp_path: Path) -> None:
    sleeps, settles, _ = watch(tmp_path, 1, ["a"], [2], passes=9)
    assert sleeps == ["30"] and settles == ["example.test"]


def test_a_settle_that_keeps_failing_goes_to_2_minutes_after_five_tries(tmp_path: Path) -> None:
    sleeps, settles, _ = watch(tmp_path, 1, ["a"], [1], passes=8)
    assert sleeps == ["30"] * 5 + ["120"] * 3
    assert len(settles) == 7
