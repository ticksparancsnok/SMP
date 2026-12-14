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

Usernames don't differ by case, as in the domain (Kiss.Peter and kiss.peter are one
account there): a new name may not match an existing one whatever the case, and the
login finds the account whatever case it is typed in (see `username_key`).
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


def username_key(name: str) -> str:
    """What usernames are compared by: without surrounding spaces, whatever the case (in SQL:
    `func.lower(User.username) == username_key(name)`; usernames are ASCII, so Python's and
    Postgres's lower() agree)."""
    return name.strip().lower()


def deleted_user_name(user_id: object) -> str:
    """What stands for a deleted user where a module kept their name as text (who added a DNS entry, who locked a PC):
    a pseudonym made from the start of the user's id, which only the audit log's `core.user.delete` entry maps back to
    the person. It has a space, so no username can ever be the same."""
    return f"deleted user {str(user_id)[:8]}"
