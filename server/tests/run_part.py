#!/usr/bin/env python3
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""One of CI's parts of the test suite (.github/workflows/server.yml), from server/:

    python tests/run_part.py 3 12     # the third of twelve

Four pytest processes side by side, each with a quarter of the part and a database of its own. `pytest -n 4` would do the
same, but there every process loads the whole server for itself, half of a part's time; here it is loaded once, and the four
are forks of this process. Coverage goes to coverage.PART.PROCESS, that of the loading to coverage.PART.0. Fails when any
of the four fails."""

import os
import sys
import tempfile
from pathlib import Path

import coverage
import pytest

PROCESSES = 4


def load_server(data_file: str) -> None:
    """Import what tests/conftest.py imports first, measured like the tests. Nothing here reads the settings: the
    processes set theirs (the database) afterwards."""
    cov = coverage.Coverage(data_file=data_file)
    cov.start()
    import smp.main
    import smp.modules

    smp.modules.all_modules()
    cov.stop()
    cov.save()


def main(part: int, parts: int) -> int:
    url = os.environ.get("SMP_TEST_DATABASE_URL", "postgresql+asyncpg://smp:smp@127.0.0.1:5432/smp_test")
    sys.path.insert(0, os.getcwd())
    load_server(f"coverage.{part}.0")
    with tempfile.TemporaryDirectory() as logs:
        pids = []
        for i in range(1, PROCESSES + 1):
            if pid := os.fork():
                pids.append(pid)
                continue
            code = 1
            try:
                log = os.open(f"{logs}/{i}", os.O_WRONLY | os.O_CREAT)
                os.dup2(log, 1)
                os.dup2(log, 2)
                os.environ.update(
                    SMP_TEST_SHARD=f"{(part - 1) * PROCESSES + i}/{parts * PROCESSES}",
                    SMP_TEST_DATABASE_URL=f"{url}_{i}",
                    COVERAGE_FILE=f"coverage.{part}.{i}",
                )
                code = int(pytest.main(["-n", "0", "--cov", "--cov-report=", "--durations=5"]))
                sys.stdout.flush()
            finally:
                os._exit(code)
        codes = [os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) for pid in pids]
        for i in range(1, PROCESSES + 1):
            print(Path(f"{logs}/{i}").read_text())
    print("exit codes:", *codes)
    return int(any(codes))


if __name__ == "__main__":
    sys.exit(main(int(sys.argv[1]), int(sys.argv[2])))
