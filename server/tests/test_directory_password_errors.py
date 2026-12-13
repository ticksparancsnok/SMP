# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""What a domain controller's refusal of a password write turns into (directory/passwords.py, the blocking part).
The whole flow against a fake domain: test_directory_passwords.py."""

import pytest

from smp.modules.directory import passwords as pw
from smp.modules.directory.ldapclient import MODIFY_REPLACE, Connection, LdapError
from smp.modules.directory.ldapconn import DirectoryError, encode_password

DN = "CN=anna,OU=SMP,DC=school,DC=example"


class Conn(Connection):
    """A connection that records modifies and answers each with the next of `answers`:
    a result dict (refused), an exception (raised), or None (done)."""

    def __init__(self, *answers) -> None:
        self.answers = list(answers)
        self.modifies: list[tuple[str, dict]] = []
        self.result: dict = {}

    def modify(self, dn, changes):
        self.modifies.append((dn, changes))
        answer = self.answers.pop(0) if self.answers else None
        if isinstance(answer, Exception):
            raise answer
        self.result = answer or {"result": 0, "description": "success"}
        return answer is None


def test_reset_writes_the_password_and_the_flags_in_one_modify():
    """All or nothing: a second modify that failed would leave the new password set for good, unseen by anyone."""
    c = Conn()
    pw._reset(c, DN, "Tavaszi-Szel-42", must_change=True, unlock=True)
    assert c.modifies == [
        (DN, {"unicodePwd": [(MODIFY_REPLACE, [encode_password("Tavaszi-Szel-42")])],
              "pwdLastSet": [(MODIFY_REPLACE, ["0"])], "lockoutTime": [(MODIFY_REPLACE, ["0"])]}),
    ]


def test_own_change_neither_forces_a_change_nor_unlocks():
    c = Conn()
    pw._reset(c, DN, "Tavaszi-Szel-42", must_change=False, unlock=False)
    assert c.modifies == [(DN, {"unicodePwd": [(MODIFY_REPLACE, [encode_password("Tavaszi-Szel-42")])],
                                "pwdLastSet": [(MODIFY_REPLACE, ["-1"])]})]


def test_a_nul_in_the_password_is_refused_before_anything_is_sent():
    c = Conn()
    with pytest.raises(pw.PasswordRejected) as e:
        pw._reset(c, DN, "abc\x00def", must_change=True, unlock=True)
    assert e.value.status == 422 and "NUL" in e.value.reason
    assert c.modifies == []


@pytest.mark.parametrize("rc", [pw.RC_UNWILLING, pw.RC_CONSTRAINT])
def test_policy_refusals_say_the_password_rules_were_not_met(rc):
    c = Conn({"result": rc, "message": "0000052D: Constraint violation"})
    with pytest.raises(pw.PasswordRejected) as e:
        pw._reset(c, DN, "weak", must_change=True, unlock=True)
    assert e.value.code == "directory.password_rejected" and e.value.status == 422
    assert e.value.reason == "0000052D: Constraint violation"
    assert len(c.modifies) == 1


def test_a_vanished_account_is_told_apart_so_the_caller_can_look_it_up_again():
    c = Conn({"result": pw.RC_NO_SUCH_OBJECT, "description": "noSuchObject"})
    with pytest.raises(pw._NoSuchObject):
        pw._reset(c, DN, "Tavaszi-Szel-42", must_change=True, unlock=True)


def test_other_refusals_are_the_directory_being_unavailable():
    c = Conn({"result": pw.RC_INSUFFICIENT_ACCESS, "description": "insufficientAccessRights"})
    with pytest.raises(DirectoryError) as e:
        pw._reset(c, DN, "Tavaszi-Szel-42", must_change=True, unlock=True)
    assert type(e.value) is DirectoryError and e.value.code == "directory.unavailable"
    assert "the password" in e.value.message and "insufficientAccessRights" in e.value.message
    assert len(c.modifies) == 1  # nothing was half done: the one modify was refused as a whole


def test_a_refusal_without_a_text_names_the_result_code():
    c = Conn({"result": 80})
    with pytest.raises(DirectoryError) as e:
        pw._reset(c, DN, "Tavaszi-Szel-42", must_change=True, unlock=True)
    assert e.value.message.endswith(": 80")


def test_a_connection_lost_mid_write_is_the_directory_being_unavailable():
    c = Conn(LdapError("connection reset"))
    with pytest.raises(DirectoryError) as e:
        pw._reset(c, DN, "Tavaszi-Szel-42", must_change=True, unlock=True)
    assert e.value.code == "directory.unavailable" and "cannot reach" in e.value.message
    assert "Tavaszi" not in e.value.message  # the password never ends up in the error (or the log)
