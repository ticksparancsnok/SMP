# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""conftest.py makes password hashing cheap for the tests, so the settings the server runs with are checked here, in a
process that has not seen conftest.py."""

import subprocess
import sys

from argon2 import extract_parameters
from argon2.low_level import Type


def test_the_server_hashes_passwords_with_the_real_settings():
    code = (
        "from smp.core.security import hash_password, hash_otps, _DUMMY_HASH\n"
        "print(hash_password('x')); print(_DUMMY_HASH); print(hash_otps(['x'])[0])"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout.split()
    assert len(out) == 3
    params = [extract_parameters(password_hash) for password_hash in out]
    assert all(p.type is Type.ID for p in params)
    for p in params[:2]:  # passwords people choose, and the stand-in for an account that has none
        assert p.memory_cost >= 64 * 1024 and p.time_cost >= 3
    assert params[2].memory_cost >= 16 * 1024  # one-time passwords: random, so lighter
