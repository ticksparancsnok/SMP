# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The rule for a new username (roadmap O5), one place for the API, the XLSX import and
the bootstrap CLI.

Letters A-Z a-z (no accents), digits and `. _ -`; 1 to 64 characters; not starting or
ending with a dot, and no `..`. No `@`: in the domain a user logs on as
`<username>@<AD domain>` (the userPrincipalName), and a second `@` would make that
ambiguous. Names over 20 characters are fine; the directory gives them a generated
short Windows logon name.

The rule applies only where a username is created. Users that exist already keep
their name, and logging in never checks it.
"""

import re

USERNAME_MAX_LENGTH = 64
# Accounts every Samba/Windows domain already has: an SMP user of that name could never get a domain account.
BUILTIN_ACCOUNTS = frozenset({"administrator", "guest", "krbtgt", "defaultaccount"})
USERNAME_RE = re.compile(rf"[A-Za-z0-9._-]{{1,{USERNAME_MAX_LENGTH}}}")


def check_username(name: str) -> None:
    """Raise ValueError (English reason, no mention of the name) unless `name` is a valid new username."""
    if not name:
        raise ValueError("the username is empty")
    if len(name) > USERNAME_MAX_LENGTH:
        raise ValueError(f"at most {USERNAME_MAX_LENGTH} characters")
    if not USERNAME_RE.fullmatch(name):
        raise ValueError("only letters, digits and . _ - are allowed (no accents, spaces or @)")
    if name.startswith(".") or name.endswith("."):
        raise ValueError("must not start or end with a dot")
    if ".." in name:
        raise ValueError("must not contain two dots in a row")
    if name.lower() in BUILTIN_ACCOUNTS:
        raise ValueError("reserved: it is a built-in Windows domain account")
