# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""install.sh's access-mode questions (local / hybrid / online), without Docker.

install.sh can be sourced (it then only defines its helpers), so the functions the installer
calls are driven here through bash with piped answers: access_ask (asks), access_save (fresh
.env)."""

import base64
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
INSTALL_SH = ROOT / "install.sh"

BASH = shutil.which("bash") or "bash"  # absolute: a test may run it with a trimmed PATH
pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")

OLD_ENV = "SMP_SECRET_KEY=" + "k" * 40 + "\nSMP_SERVER_NAMES=smp.example.org\n"
# the answers after the token: "" = no to "Verify the frps certificate?"
LE_ANSWERS = ["hybrid", "SMP.Iskola.hu", "", "vps.example.org", "", "tok_en-1.2", "", "letsencrypt", "admin@iskola.hu", "cf-TOKEN_9"]
# A throwaway self-signed CA certificate (its key was discarded): public data, only parsed here.
CA_PEM = """-----BEGIN CERTIFICATE-----
MIIBezCCASCgAwIBAgIUE67kzX8wKye21E/Hsle4aHnizXIwCgYIKoZIzj0EAwIw
IjEgMB4GA1UEAwwXU01QIHRlc3QgQ0EgKHRocm93YXdheSkwIBcNMjYxMTI4MTQ0
MzU0WhgPMjEyNjExMDQxNDQzNTRaMCIxIDAeBgNVBAMMF1NNUCB0ZXN0IENBICh0
aHJvd2F3YXkpMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE+8mfg0/4bPC7S/st
FlYIn9SKzTx/pN7cyDI/cI0UOkxJp0QrtkOwHzT56EIl07XLaImrWIjJxp0m3/6y
osOYLKMyMDAwHQYDVR0OBBYEFIhseKZ6r0MajThN3+wR/sylu8BbMA8GA1UdEwEB
/wQFMAMBAf8wCgYIKoZIzj0EAwIDSQAwRgIhAOkxnZnuQppcaKp5SdoPXJzDHizY
7931fKlZYZGCm08oAiEA/xTNWjcqQMHYYPMPQmX50/jN8kKPpCxvIH7uiA6FHGU=
-----END CERTIFICATE-----
"""
CA_B64 = base64.b64encode(CA_PEM.encode()).decode()
FAKE_PEM = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"  # looks like one, is none


def run(cwd: Path, script: str, answers: list[str] | None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    """Runs `script` in bash after sourcing install.sh, in cwd, answers piped (None: stdin closed)."""
    return subprocess.run(
        [BASH, "-c", f"source {INSTALL_SH}\n{script}"],
        cwd=cwd,
        input=None if answers is None else "".join(a + "\n" for a in answers),
        stdin=subprocess.DEVNULL if answers is None else None,
        capture_output=True,
        text=True,
        timeout=30,
        env=env,
    )


def env_of(cwd: Path) -> dict[str, str]:
    out = {}
    for line in (cwd / ".env").read_text().splitlines():
        key, _, value = line.partition("=")
        out[key] = value
    return out


@pytest.fixture
def fresh(tmp_path: Path) -> Path:
    """A folder with the .env the installer has just created from .env.example (mode 600)."""
    (tmp_path / ".env").write_text("SMP_SECRET_KEY=x\nSMP_SERVER_NAMES=\n")
    (tmp_path / ".env").chmod(0o600)
    return tmp_path


def fresh_flow(cwd: Path, answers: list[str] | None) -> subprocess.CompletedProcess[str]:
    return run(cwd, "access_ask && access_save", answers)


def test_sourcing_has_no_side_effects(tmp_path: Path) -> None:
    r = run(tmp_path, "echo sourced", [])
    assert r.returncode == 0 and r.stdout.strip() == "sourced"
    assert list(tmp_path.iterdir()) == []


def test_running_install_sh_still_runs_it(tmp_path: Path) -> None:
    help_ = subprocess.run(["bash", str(INSTALL_SH), "--help"], capture_output=True, text=True, timeout=30)
    assert help_.returncode == 0 and "Usage: install.sh" in help_.stdout
    bad = subprocess.run(["bash", str(INSTALL_SH), "--nope"], capture_output=True, text=True, timeout=30)
    assert bad.returncode == 1 and "unknown option" in bad.stderr


def test_local_by_enter(fresh: Path) -> None:
    r = fresh_flow(fresh, [""])
    assert r.returncode == 0, r.stderr
    assert env_of(fresh) == {"SMP_SECRET_KEY": "x", "SMP_SERVER_NAMES": "", "SMP_ACCESS_MODE": "local"}


def test_local_explicit_asks_nothing_else(fresh: Path) -> None:
    r = fresh_flow(fresh, ["LOCAL"])  # no more answers: it would die if it asked for anything
    assert r.returncode == 0, r.stderr
    assert "COMPOSE_PROFILES" not in env_of(fresh)
    assert env_of(fresh)["SMP_ACCESS_MODE"] == "local"


def test_stdin_closed_is_local(fresh: Path) -> None:
    r = fresh_flow(fresh, None)
    assert r.returncode == 0, r.stderr
    assert env_of(fresh)["SMP_ACCESS_MODE"] == "local"


def test_hybrid_manual_certificate(fresh: Path) -> None:
    r = fresh_flow(fresh, ["hybrid", "smp.iskola.hu", "", "203.0.113.7", "7001", "s3cret-token", "", "manual"])
    assert r.returncode == 0, r.stderr
    env = env_of(fresh)
    assert env["SMP_ACCESS_MODE"] == "hybrid"
    assert env["SMP_PUBLIC_HOSTNAME"] == "smp.iskola.hu"
    assert env["SMP_FRP_SERVER_ADDR"] == "203.0.113.7"
    assert env["SMP_FRP_SERVER_PORT"] == "7001"
    assert env["SMP_FRP_TOKEN"] == "s3cret-token"
    assert env["SMP_CERT_MODE"] == "manual"
    assert env["COMPOSE_PROFILES"] == "frp"
    assert not {"SMP_CERT_RELOAD", "SMP_ACME_EMAIL", "CLOUDFLARE_API_TOKEN"} & env.keys()
    # not verifying (the default) writes nothing about it: frpc's defaults apply
    assert not {"SMP_FRP_TLS_VERIFY", "SMP_FRP_CA_B64", "SMP_FRP_TLS_SERVER_NAME"} & env.keys()
    assert "checking frps's certificate" in r.stdout  # the explanation before the question
    assert "s3cret-token" not in r.stdout + r.stderr  # the token is never echoed
    assert stat.S_IMODE((fresh / ".env").stat().st_mode) == 0o600


def test_online_letsencrypt(fresh: Path) -> None:
    answers = ["online", "smp.iskola.hu", "", "vps.example.org", "", "tok", "n", "letsencrypt-cloudflare", "a@iskola.hu", "cf-token"]
    r = fresh_flow(fresh, answers)
    assert r.returncode == 0, r.stderr
    env = env_of(fresh)
    assert env["SMP_ACCESS_MODE"] == "online"
    assert env["SMP_FRP_SERVER_PORT"] == "7000"  # the default
    assert env["SMP_CERT_MODE"] == "letsencrypt-cloudflare"
    assert env["SMP_ACME_EMAIL"] == "a@iskola.hu"
    assert env["CLOUDFLARE_API_TOKEN"] == "cf-token"
    assert env["SMP_CERT_RELOAD"] == "1"
    assert env["COMPOSE_PROFILES"] == "frp,acme"
    assert "cf-token" not in r.stdout + r.stderr
    assert "Zone - DNS - Edit" in r.stdout  # says what the token may do
    assert stat.S_IMODE((fresh / ".env").stat().st_mode) == 0o600


def test_direct_route_asks_nothing_about_frp(fresh: Path) -> None:
    r = fresh_flow(fresh, ["online", "smp.iskola.hu", "Direct", "letsencrypt", "a@iskola.hu", "cf-token"])
    assert r.returncode == 0, r.stderr
    env = env_of(fresh)
    assert env["SMP_PUBLIC_ROUTE"] == "direct"
    assert env["COMPOSE_PROFILES"] == "acme"  # no frpc
    assert not [k for k in env if k.startswith("SMP_FRP_")]
    assert "forward ONLY TCP 443" in r.stdout
    (fresh / ".env").write_text("SMP_SECRET_KEY=x\n")
    r = fresh_flow(fresh, ["hybrid", "smp.iskola.hu", "direct", "manual"])
    assert r.returncode == 0, r.stderr
    assert "COMPOSE_PROFILES" not in env_of(fresh)  # neither frpc nor acme


def test_hostname_is_lowercased_and_in_the_names(fresh: Path) -> None:
    r = fresh_flow(fresh, LE_ANSWERS)
    assert r.returncode == 0, r.stderr
    assert env_of(fresh)["SMP_PUBLIC_HOSTNAME"] == "smp.iskola.hu"
    # the Addresses step adds it to SMP_SERVER_NAMES (add_name, once)
    r = run(fresh, 'names=$(add_name "localhost" "$(env_get SMP_PUBLIC_HOSTNAME)"); add_name "$names" smp.iskola.hu', [])
    assert r.stdout == "localhost,smp.iskola.hu"


def test_invalid_answers_are_asked_again(fresh: Path) -> None:
    answers = (
        ["sometimes", "hybrid"]  # mode
        + ["10.0.0.1", "smp", "https://x.hu", "bad name", "smp.iskola.hu"]  # hostname: IP, one label, URL, space
        + ["vpn", "frp"]  # public route
        + ["vps|1", "vps.example.org"]  # frp address
        + ["0", "70000", "x", "7000"]  # port
        + ["bad token&", "a b", "good-token"]  # token
        + ["maybe"]  # verify the frps certificate: anything but y/yes is "no"
        + ["lets", "letsencrypt"]  # certificate
        + ["nobody", "a@b", "me@iskola.hu"]  # e-mail
        + ["tok&en", "cf_token"]  # Cloudflare token
    )
    r = fresh_flow(fresh, answers)
    assert r.returncode == 0, r.stderr
    env = env_of(fresh)
    assert env["SMP_PUBLIC_HOSTNAME"] == "smp.iskola.hu"
    assert env["SMP_FRP_SERVER_ADDR"] == "vps.example.org"
    assert env["SMP_FRP_SERVER_PORT"] == "7000"
    assert env["SMP_FRP_TOKEN"] == "good-token"
    assert env["SMP_ACME_EMAIL"] == "me@iskola.hu"
    assert env["CLOUDFLARE_API_TOKEN"] == "cf_token"


def test_input_ending_midway_dies_and_writes_nothing(fresh: Path) -> None:
    before = (fresh / ".env").read_text()
    r = run(fresh, "access_ask && access_save", ["hybrid", "smp.iskola.hu", ""])  # no frp address
    assert r.returncode != 0
    assert "input ended" in r.stderr
    assert (fresh / ".env").read_text() == before


# ------------------------------------------------------------------ frp token and certificate check
FLOW = ["hybrid", "smp.iskola.hu", "", "vps.example.org", ""]  # up to and including the port
IP_FLOW = ["hybrid", "smp.iskola.hu", "", "203.0.113.7", ""]


def test_token_prompt_names_frps_toml(fresh: Path) -> None:
    r = fresh_flow(fresh, [*FLOW, "tok", "", "manual"])
    assert r.returncode == 0, r.stderr
    # read -p shows a prompt only on a terminal, so the wording is checked in the script itself
    script = INSTALL_SH.read_text()
    assert "Paste the frps token (auth.token in frps.toml on the VPS; ask its administrator if someone else runs it) (not shown, kept in .env)" in script
    assert "Verify the frps certificate? (recommended once frps has a certificate you can name; default n)" in script
    assert "checking frps's certificate" in r.stdout  # the explanation before the question


@pytest.mark.parametrize("pasted", ["  tok-en_1  ", "tok-en_1\r", "\ttok-en_1 \r", "tok-en_1 "])
def test_token_pasted_with_whitespace_is_trimmed(fresh: Path, pasted: str) -> None:
    r = fresh_flow(fresh, [*FLOW, pasted, "", "manual"])
    assert r.returncode == 0, r.stderr
    assert env_of(fresh)["SMP_FRP_TOKEN"] == "tok-en_1"
    assert "tok-en_1" not in r.stdout + r.stderr


def test_token_with_a_space_inside_is_still_refused(fresh: Path) -> None:
    r = fresh_flow(fresh, [*FLOW, " a b ", "good", "", "manual"])
    assert r.returncode == 0, r.stderr
    assert "use letters, digits" in r.stdout
    assert env_of(fresh)["SMP_FRP_TOKEN"] == "good"


@pytest.mark.parametrize("answer", ["", "n", "N", "no", "anything"])
def test_verify_declined_writes_no_tls_settings(fresh: Path, answer: str) -> None:
    r = fresh_flow(fresh, [*FLOW, "tok", answer, "manual"])  # no CA question may follow
    assert r.returncode == 0, r.stderr
    env = env_of(fresh)
    assert not {"SMP_FRP_TLS_VERIFY", "SMP_FRP_CA_B64", "SMP_FRP_TLS_SERVER_NAME"} & env.keys()
    assert env["SMP_CERT_MODE"] == "manual"


def test_verify_with_a_ca_file(fresh: Path) -> None:
    ca = fresh / "ca.crt"
    ca.write_text(CA_PEM)
    r = fresh_flow(fresh, [*FLOW, "tok", "y", str(ca), "", "manual"])  # empty name: the address
    assert r.returncode == 0, r.stderr
    env = env_of(fresh)
    assert env["SMP_FRP_TLS_VERIFY"] == "true"
    assert env["SMP_FRP_CA_B64"] == CA_B64  # one line, decodes back to the file
    assert base64.b64decode(env["SMP_FRP_CA_B64"]).decode() == CA_PEM
    assert "SMP_FRP_TLS_SERVER_NAME" not in env
    assert env["SMP_CERT_MODE"] == "manual"
    assert stat.S_IMODE((fresh / ".env").stat().st_mode) == 0o600


def test_verify_with_the_system_cas_when_the_path_is_empty(fresh: Path) -> None:
    r = fresh_flow(fresh, [*FLOW, "tok", "Y", "", "", "manual"])
    assert r.returncode == 0, r.stderr
    env = env_of(fresh)
    assert env["SMP_FRP_TLS_VERIFY"] == "true"
    assert "SMP_FRP_CA_B64" not in env and "SMP_FRP_TLS_SERVER_NAME" not in env


def test_ca_path_with_a_tilde_and_padding(fresh: Path) -> None:
    (fresh / "ca.crt").write_text(CA_PEM)
    r = run(
        fresh, "access_ask && access_save", [*FLOW, "tok", "yes", "  ~/ca.crt ", "", "manual"], env={**os.environ, "HOME": str(fresh)}
    )
    assert r.returncode == 0, r.stderr
    assert env_of(fresh)["SMP_FRP_CA_B64"] == CA_B64


def test_bad_ca_answers_are_asked_again(fresh: Path) -> None:
    (fresh / "empty.crt").write_text("")
    (fresh / "text.txt").write_text("hello\n")
    (fresh / "key.pem").write_text("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
    (fresh / "both.pem").write_text(CA_PEM + "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n")
    (fresh / "ca.crt").write_text(CA_PEM)
    bad = ["missing.crt", str(fresh), "empty.crt", "text.txt", "key.pem", "both.pem"]
    r = fresh_flow(fresh, [*FLOW, "tok", "y", *bad, "ca.crt", "", "manual"])
    assert r.returncode == 0, r.stderr
    assert r.stdout.count("cannot read the file") == 2  # missing, and a folder
    assert r.stdout.count("holds a private key") == 2
    assert r.stdout.count("not a PEM certificate") == 2  # empty, text
    assert env_of(fresh)["SMP_FRP_CA_B64"] == CA_B64
    assert (
        "AAAA" not in (fresh / ".env").read_text() and "PRIVATE" not in base64.b64decode(env_of(fresh)["SMP_FRP_CA_B64"]).decode()
    )


@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl")
def test_pem_lookalike_is_refused_when_openssl_can_check(fresh: Path) -> None:
    (fresh / "fake.crt").write_text(FAKE_PEM)
    (fresh / "ca.crt").write_text(CA_PEM)
    r = fresh_flow(fresh, [*FLOW, "tok", "y", "fake.crt", "ca.crt", "", "manual"])
    assert r.returncode == 0, r.stderr
    assert "not a PEM certificate: fake.crt" in r.stdout
    assert env_of(fresh)["SMP_FRP_CA_B64"] == CA_B64


def test_without_openssl_the_pem_header_is_checked(fresh: Path, tmp_path_factory: pytest.TempPathFactory) -> None:
    bindir = tmp_path_factory.mktemp("bin")  # only what the prompts need: no openssl on this PATH
    for tool in ("grep", "sed", "base64", "tr", "tail", "wc"):
        found = shutil.which(tool)
        if found is None:
            pytest.skip(f"needs {tool}")
        (bindir / tool).symlink_to(found)
    (fresh / "text.txt").write_text("hello\n")
    (fresh / "ca.crt").write_text(CA_PEM)
    r = run(
        fresh,
        "! command -v openssl >/dev/null && access_ask && access_save",
        [*FLOW, "tok", "y", "text.txt", "ca.crt", "", "manual"],
        env={"PATH": str(bindir), "HOME": str(fresh)},
    )
    assert r.returncode == 0, r.stderr
    assert "no BEGIN CERTIFICATE line" in r.stdout
    assert env_of(fresh)["SMP_FRP_CA_B64"] == CA_B64


def test_ip_address_asks_for_the_certificate_name(fresh: Path) -> None:
    (fresh / "ca.crt").write_text(CA_PEM)
    r = fresh_flow(fresh, [*IP_FLOW, "tok", "y", "ca.crt", "bad name", "Frps.Iskola.hu", "manual"])
    assert r.returncode == 0, r.stderr
    assert "not a valid host name: bad name" in r.stdout
    env = env_of(fresh)
    assert env["SMP_FRP_SERVER_ADDR"] == "203.0.113.7"
    assert env["SMP_FRP_TLS_SERVER_NAME"] == "Frps.Iskola.hu"
    assert env["SMP_FRP_TLS_VERIFY"] == "true"


def test_host_name_address_is_asked_for_the_certificate_name_too(fresh: Path) -> None:
    # frps's certificate may be for another name than the address frpc dials
    r = fresh_flow(fresh, [*FLOW, "tok", "y", "", "frps.iskola.hu", "manual"])
    assert r.returncode == 0, r.stderr
    assert env_of(fresh)["SMP_FRP_TLS_SERVER_NAME"] == "frps.iskola.hu"


def test_ip_address_may_leave_the_name_empty(fresh: Path) -> None:
    r = fresh_flow(fresh, [*IP_FLOW, "tok", "y", "", "", "manual"])  # system CAs, name = the address
    assert r.returncode == 0, r.stderr
    env = env_of(fresh)
    assert env["SMP_FRP_TLS_VERIFY"] == "true"
    assert "SMP_FRP_TLS_SERVER_NAME" not in env


def test_ip_address_without_verify_asks_no_name(fresh: Path) -> None:
    r = fresh_flow(fresh, [*IP_FLOW, "tok", "n", "manual"])
    assert r.returncode == 0, r.stderr
    assert "Name in frps's certificate" not in r.stdout
    assert "SMP_FRP_TLS_SERVER_NAME" not in env_of(fresh)


def test_verify_with_letsencrypt_and_ca(fresh: Path) -> None:
    (fresh / "ca.crt").write_text(CA_PEM)
    r = fresh_flow(fresh, [*FLOW, "tok", "y", "ca.crt", "", "letsencrypt", "a@iskola.hu", "cf-token"])
    assert r.returncode == 0, r.stderr
    env = env_of(fresh)
    assert env["SMP_FRP_CA_B64"] == CA_B64 and env["COMPOSE_PROFILES"] == "frp,acme"
    assert "cf-token" not in r.stdout + r.stderr


def test_local_mode_never_asks_about_certificates(fresh: Path) -> None:
    r = fresh_flow(fresh, ["local"])  # more questions would die: no answers left
    assert r.returncode == 0, r.stderr
    assert "Verify" not in r.stdout
    assert not any(k.startswith("SMP_FRP_") for k in env_of(fresh))


def test_input_ending_at_the_verify_question_means_no(fresh: Path) -> None:
    # piped answers that stop here: yesno takes its default (no)
    r = fresh_flow(fresh, [*FLOW, "tok"])
    assert r.returncode == 0, r.stderr  # the certificate question then has its own default (manual)
    env = env_of(fresh)
    assert env["SMP_FRP_TOKEN"] == "tok" and env["SMP_CERT_MODE"] == "manual"
    assert not {"SMP_FRP_TLS_VERIFY", "SMP_FRP_CA_B64"} & env.keys()


def test_ca_question_dies_when_input_ends_and_writes_nothing(fresh: Path) -> None:
    before = (fresh / ".env").read_text()
    r = fresh_flow(fresh, [*FLOW, "tok", "y"])
    assert r.returncode != 0 and "input ended" in r.stderr
    assert (fresh / ".env").read_text() == before


# ---- scheduled backups (backup_ask / backup_save) and the domain Administrator's secret file

def test_backup_defaults_by_enter(fresh: Path) -> None:
    r = run(fresh, "backup_ask && backup_save", ["", ""])
    assert r.returncode == 0, r.stderr
    assert env_of(fresh)["SMP_BACKUP_INTERVAL"] == "daily" and env_of(fresh)["SMP_BACKUP_KEEP_DAYS"] == "14"


def test_backup_answers_and_invalid_ones_asked_again(fresh: Path) -> None:
    r = run(fresh, "backup_ask && backup_save", ["monthly", "Weekly", "0", "ten", "30"])
    assert r.returncode == 0, r.stderr
    assert env_of(fresh)["SMP_BACKUP_INTERVAL"] == "weekly" and env_of(fresh)["SMP_BACKUP_KEEP_DAYS"] == "30"
    assert r.stdout.count("type off, hourly, daily or weekly") == 1 and r.stdout.count("not a number of days") == 2


def test_backup_off_asks_nothing_more(fresh: Path) -> None:
    r = run(fresh, "backup_ask && backup_save", ["off"])
    assert r.returncode == 0, r.stderr
    assert env_of(fresh)["SMP_BACKUP_INTERVAL"] == "off" and env_of(fresh)["SMP_BACKUP_KEEP_DAYS"] == "14"


def test_backup_stdin_closed_means_the_defaults(fresh: Path) -> None:
    r = run(fresh, "backup_ask && backup_save", None)
    assert r.returncode == 0, r.stderr
    assert env_of(fresh)["SMP_BACKUP_INTERVAL"] == "daily" and env_of(fresh)["SMP_BACKUP_KEEP_DAYS"] == "14"


def test_dc_password_goes_to_a_secret_file_not_to_env(fresh: Path) -> None:
    script = "DC_ON=yes DC_DOMAIN=ad.iskola.hu DC_NETBIOS=ISKOLA DC_IP=10.77.0.2 DC_LAN=off; dc_save"
    r = run(fresh, script, None)
    assert r.returncode == 0, r.stderr
    secret = fresh / "secrets" / "ad_admin_password"
    pw = secret.read_text()
    assert len(pw) == 24 and pw.isalnum() and not pw.isdigit()
    assert stat.S_IMODE(secret.stat().st_mode) == 0o600 and stat.S_IMODE(secret.parent.stat().st_mode) == 0o700
    env = env_of(fresh)
    assert "SMP_AD_ADMIN_PASSWORD" not in env and pw not in (fresh / ".env").read_text()
    assert env["SMP_AD_DOMAIN"] == "ad.iskola.hu" and env["COMPOSE_PROFILES"] == "domain,tunnel"


def test_no_dc_writes_no_secret(fresh: Path) -> None:
    r = run(fresh, "DC_ON=no; dc_save", None)
    assert r.returncode == 0 and not (fresh / "secrets").exists()


def test_single_school_online_still_asks_dc_lan_access(fresh: Path) -> None:
    r = run(fresh, 'ACC_MODE=online ACC_HOST=s.example.org\ndc_ask && echo "LAN=$DC_LAN"', ["y", "", "", ""])
    assert r.returncode == 0, r.stderr
    assert "Who on the school network" in r.stdout and "LAN=off" in r.stdout


# ---- the domain question's third way: an external domain controller (option 2)
EXT_FLOW = 'ACC_MODE={mode} ACC_HOST=smp.iskola.hu {extra}\ndc_ask && echo "EXT=$DC_EXT ON=$DC_ON" && dc_save'


def ext_answers(ca: str = "", password: str = "s3cret pw") -> list[str]:
    # mode 2, domain, IP, encryption (Enter = ldaps), host name, CA, account, password, student group, staff group
    return ["2", "School.LAN", "192.168.1.10", "", "DC1.school.lan", ca, "smp-read@school.lan", password, "", ""]


def test_external_dc_is_offered_only_for_local_and_hybrid(fresh: Path) -> None:
    r = run(fresh, EXT_FLOW.format(mode="online", extra=""), ["2", "3"])  # 2 is refused and asked again, 3 = no DC
    assert r.returncode == 0, r.stderr
    assert "an external domain controller is for" in r.stdout and "EXT=no ON=no" in r.stdout
    assert "EXTERNAL" not in r.stdout
    r = run(fresh, EXT_FLOW.format(mode="hybrid", extra=""), ["3"])
    assert "EXTERNAL domain controller" in r.stdout


@pytest.mark.parametrize("mode", ["local", "hybrid"])
def test_external_dc_writes_the_connection_and_the_secret(fresh: Path, mode: str) -> None:
    r = run(fresh, EXT_FLOW.format(mode=mode, extra=""), ext_answers())
    assert r.returncode == 0, r.stderr
    assert "EXT=yes ON=no" in r.stdout and "SMP never changes this domain" in r.stdout
    env = env_of(fresh)
    assert env["SMP_DC_MODE"] == "external" and env["SMP_AD_DOMAIN"] == "school.lan" and env["SMP_DC_IP"] == "192.168.1.10"
    assert env["SMP_EXT_DC_URL"] == "ldaps://192.168.1.10" and env["SMP_EXT_DC_TLS_NAME"] == "dc1.school.lan"
    assert env["SMP_EXT_DC_CA_FILE"] == "" and env["SMP_EXT_DC_BIND_USER"] == "smp-read@school.lan"
    assert env["SMP_EXT_DC_BIND_PASSWORD_FILE"] == "/run/ext_dc/bind_password"
    assert "COMPOSE_PROFILES" not in env and "SMP_AD_NETBIOS" not in env
    assert env["COMPOSE_FILE"] == "docker-compose.yml:docker-compose.ext-dc.yml"
    assert "s3cret" not in (fresh / ".env").read_text()
    secrets = fresh / "secrets"
    assert (secrets / "ext_dc" / "bind_password").read_text() == "s3cret pw"
    assert not (secrets / "ad_admin_password").exists() and not (secrets / "ext_dc" / "ca.pem").exists()
    assert stat.S_IMODE(secrets.stat().st_mode) == 0o700 and stat.S_IMODE((secrets / "ext_dc").stat().st_mode) == 0o755


def test_external_dc_with_a_ca_and_starttls(fresh: Path) -> None:
    ca = fresh / "ca.crt"
    ca.write_text(CA_PEM)
    answers = ext_answers(str(ca))
    answers[3] = "StartTLS"
    r = run(fresh, EXT_FLOW.format(mode="local", extra=""), answers)
    assert r.returncode == 0, r.stderr
    env = env_of(fresh)
    assert env["SMP_EXT_DC_URL"] == "ldap://192.168.1.10" and env["SMP_EXT_DC_CA_FILE"] == "/run/ext_dc/ca.pem"
    assert (fresh / "secrets" / "ext_dc" / "ca.pem").read_text() == CA_PEM


def test_external_dc_refuses_a_bad_ca_and_asks_again(fresh: Path) -> None:
    bad, key, good = fresh / "bad.crt", fresh / "key.pem", fresh / "ca.crt"
    bad.write_text(FAKE_PEM)
    key.write_text("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
    good.write_text(CA_PEM)
    answers = ext_answers("/nonexistent/ca.crt")
    answers[5:6] = ["/nonexistent/ca.crt", str(bad), str(key), str(good)]
    r = run(fresh, EXT_FLOW.format(mode="local", extra=""), answers)
    assert r.returncode == 0, r.stderr
    assert "cannot read the file" in r.stdout and "not a PEM certificate" in r.stdout and "holds a private key" in r.stdout
    assert (fresh / "secrets" / "ext_dc" / "ca.pem").read_text() == CA_PEM


def test_external_dc_asks_again_on_bad_input(fresh: Path) -> None:
    answers = ["2", "school", "School.LAN", "10.0.0.999", "192.168.1.10", "tls", "ldaps", "1.2.3.4", "dc1.school.lan", "", "a|b", "smp-read", "pw", "Stu|dents", "Students", ""]
    r = run(fresh, EXT_FLOW.format(mode="local", extra=""), answers)
    assert r.returncode == 0, r.stderr
    for text in ("not a valid domain name: school", "not an IPv4 address: 10.0.0.999", "type ldaps or starttls", "not a valid host name: 1.2.3.4", "can't hold"):
        assert text in r.stdout
    assert env_of(fresh)["SMP_EXT_DC_BIND_USER"] == "smp-read"
    env = env_of(fresh)
    assert env["SMP_EXT_DC_STUDENT_GROUP"] == "Students" and "SMP_EXT_DC_STAFF_GROUP" not in env  # empty = not written


def test_dot_local_domain_is_accepted_for_external_but_not_for_samba(fresh: Path) -> None:
    answers = ext_answers()
    answers[1] = "corp.local"
    r = run(fresh, EXT_FLOW.format(mode="local", extra=""), answers)
    assert r.returncode == 0, r.stderr
    assert "not a valid domain name" not in r.stdout and "clashes with mDNS" in r.stdout
    assert env_of(fresh)["SMP_AD_DOMAIN"] == "corp.local"
    r = run(fresh, 'ACC_MODE=local\ndc_ask && echo "DOMAIN=$DC_DOMAIN"', ["1", "corp.local", "ad.iskola.hu", "", "off"])
    assert "not a valid domain name: corp.local" in r.stdout


def test_no_dc_option_writes_nothing(fresh: Path) -> None:
    r = run(fresh, EXT_FLOW.format(mode="local", extra=""), ["3"])
    assert r.returncode == 0 and "EXT=no ON=no" in r.stdout
    assert not (fresh / "secrets").exists() and env_of(fresh) == {"SMP_SECRET_KEY": "x", "SMP_SERVER_NAMES": ""}


def answers_flow(cwd: Path, lines: list[str], mode: str = "local") -> subprocess.CompletedProcess[str]:
    (cwd / "answers.env").write_text("\n".join(lines) + "\n")
    return run(cwd, "ANSWERS=answers.env; answers_load answers.env; " + EXT_FLOW.format(mode=mode, extra=""), None)


EXT_KEYS = ["SMP_DC_MODE=external", "SMP_AD_DOMAIN=school.lan", "SMP_DC_IP=192.168.1.10", "SMP_EXT_DC_TLS_NAME=dc1.school.lan", "SMP_EXT_DC_BIND_USER=smp-read@school.lan", "SMP_EXT_DC_BIND_PASSWORD=pw-1"]


def test_answers_external_dc(fresh: Path) -> None:
    ca = fresh / "ca.crt"
    ca.write_text(CA_PEM)
    r = answers_flow(fresh, [*EXT_KEYS, f"SMP_EXT_DC_CA_FILE={ca}", "SMP_EXT_DC_ENCRYPTION=starttls"])
    assert r.returncode == 0, r.stderr
    env = env_of(fresh)
    assert env["SMP_EXT_DC_URL"] == "ldap://192.168.1.10" and env["SMP_DC_MODE"] == "external"
    assert (fresh / "secrets" / "ext_dc" / "bind_password").read_text() == "pw-1"
    assert "pw-1" not in r.stdout and "SMP_EXT_DC_BIND_PASSWORD, not shown" in r.stdout
    assert "SMP_EXT_DC_STUDENT_GROUP" not in env  # optional: absent = empty


def test_answers_external_dc_groups(fresh: Path) -> None:
    r = answers_flow(fresh, [*EXT_KEYS, "SMP_EXT_DC_STUDENT_GROUP=Students", "SMP_EXT_DC_STAFF_GROUP=CN=Staff,OU=Groups,DC=school,DC=lan"])
    assert r.returncode == 0, r.stderr
    env = env_of(fresh)
    assert env["SMP_EXT_DC_STUDENT_GROUP"] == "Students" and env["SMP_EXT_DC_STAFF_GROUP"] == "CN=Staff,OU=Groups,DC=school,DC=lan"


JOIN_OU = "OU=SMP Computers,DC=school,DC=lan"
JOIN_FILE = "docker-compose.yml:docker-compose.ext-dc.yml:docker-compose.ext-join.yml"


def test_external_dc_join_yes_writes_the_switch_the_ou_and_the_compose_file(fresh: Path) -> None:
    r = run(fresh, EXT_FLOW.format(mode="local", extra=""), [*ext_answers(password="hunter2-pw"), "y", JOIN_OU])
    assert r.returncode == 0, r.stderr
    env = env_of(fresh)
    assert env["SMP_EXT_DC_JOIN"] == "on" and env["SMP_EXT_DC_COMPUTERS_OU"] == JOIN_OU
    assert env["COMPOSE_FILE"] == JOIN_FILE
    assert "docs/domain-controller.md" in r.stdout and "Protected Users" in r.stdout
    assert "SMP never changes this domain" not in r.stdout
    assert "hunter2-pw" not in r.stdout + r.stderr + (fresh / ".env").read_text()


def test_external_dc_join_no_or_unanswered_leaves_the_helper_out(fresh: Path) -> None:
    for extra in (["n"], []):  # an ended stdin is the default, no
        r = run(fresh, EXT_FLOW.format(mode="local", extra=""), [*ext_answers(), *extra])
        assert r.returncode == 0, r.stderr
        env = env_of(fresh)
        assert env["SMP_EXT_DC_JOIN"] == "off" and "SMP_EXT_DC_COMPUTERS_OU" not in env
        assert env["COMPOSE_FILE"] == "docker-compose.yml:docker-compose.ext-dc.yml"
        assert "SMP never changes this domain" in r.stdout


def test_external_dc_join_switching_off_removes_the_override(fresh: Path) -> None:
    with (fresh / ".env").open("a") as f:
        f.write(f"COMPOSE_FILE={JOIN_FILE}\nSMP_EXT_DC_JOIN=on\nSMP_EXT_DC_COMPUTERS_OU={JOIN_OU}\n")
    r = run(fresh, EXT_FLOW.format(mode="local", extra=""), [*ext_answers(), "n"])
    assert r.returncode == 0, r.stderr
    env = env_of(fresh)
    assert env["COMPOSE_FILE"] == "docker-compose.yml:docker-compose.ext-dc.yml" and env["SMP_EXT_DC_JOIN"] == "off"
    r = run(fresh, EXT_FLOW.format(mode="local", extra=""), [*ext_answers(), "y", JOIN_OU])
    assert env_of(fresh)["COMPOSE_FILE"] == JOIN_FILE  # and on again, once


def test_external_dc_join_refuses_a_bad_ou_and_asks_again(fresh: Path) -> None:
    bad = ["", "Computers,DC=school,DC=lan", "OU=SMP Computers", "CN=Computers,DC=school,DC=lan", "OU=A|B,DC=school,DC=lan",
           "OU=A&B,DC=school,DC=lan", "OU=A\\B,DC=school,DC=lan", "OU=A$B,DC=school,DC=lan", "OU=A#B,DC=school,DC=lan",
           'OU=A"B,DC=school,DC=lan', "OU=A'B,DC=school,DC=lan", "OU=A`B,DC=school,DC=lan"]
    good = "ou=SMP Computers,dc=school,dc=lan"  # case does not matter; written as typed
    r = run(fresh, EXT_FLOW.format(mode="local", extra=""), [*ext_answers(), "y", *bad, good])
    assert r.returncode == 0, r.stderr
    assert r.stdout.count("can't hold") == 8 and r.stdout.count("a full DN of an OU is needed") == 4
    assert env_of(fresh)["SMP_EXT_DC_COMPUTERS_OU"] == good


def test_answers_external_dc_join(fresh: Path) -> None:
    r = answers_flow(fresh, [*EXT_KEYS, "SMP_EXT_DC_JOIN=yes", f"SMP_EXT_DC_COMPUTERS_OU={JOIN_OU}"])
    assert r.returncode == 0, r.stderr
    env = env_of(fresh)
    assert env["SMP_EXT_DC_JOIN"] == "on" and env["SMP_EXT_DC_COMPUTERS_OU"] == JOIN_OU and env["COMPOSE_FILE"] == JOIN_FILE
    assert "pw-1" not in r.stdout + r.stderr


def test_answers_external_dc_join_off_by_default_and_errors(fresh: Path) -> None:
    r = answers_flow(fresh, EXT_KEYS)  # absent = no, the OU is never asked
    assert r.returncode == 0, r.stderr
    assert env_of(fresh)["SMP_EXT_DC_JOIN"] == "off" and "SMP_EXT_DC_COMPUTERS_OU" not in env_of(fresh)
    r = answers_flow(fresh, [*EXT_KEYS, "SMP_EXT_DC_JOIN=yes"])
    assert r.returncode != 0 and "SMP_EXT_DC_COMPUTERS_OU is missing" in r.stderr
    r = answers_flow(fresh, [*EXT_KEYS, "SMP_EXT_DC_JOIN=yes", "SMP_EXT_DC_COMPUTERS_OU=OU=a|b,DC=school,DC=lan"])
    assert r.returncode != 0 and "was refused" in r.stderr
    r = answers_flow(fresh, [*EXT_KEYS, "SMP_EXT_DC_JOIN=maybe"])
    assert r.returncode != 0 and "SMP_EXT_DC_JOIN must be yes or no" in r.stderr


def test_answers_external_dc_refused_in_online_mode_and_with_a_missing_key(fresh: Path) -> None:
    r = answers_flow(fresh, EXT_KEYS, mode="online")
    assert r.returncode != 0 and "SMP_DC_MODE" in r.stderr
    r = answers_flow(fresh, [k for k in EXT_KEYS if "BIND_USER" not in k])
    assert r.returncode != 0 and "SMP_EXT_DC_BIND_USER is missing" in r.stderr
    r = answers_flow(fresh, ["SMP_DC_MODE=maybe"])
    assert r.returncode != 0 and "must be samba, external or none" in r.stderr


def test_answers_dc_mode_absent_keeps_the_old_rule(fresh: Path) -> None:
    r = answers_flow(fresh, ["SMP_AD_DOMAIN=ad.iskola.hu", "SMP_DC_LAN_ACCESS=off"])
    assert "EXT=no ON=yes" in r.stdout and r.returncode == 0, r.stderr
    r = answers_flow(fresh, ["SMP_DC_MODE=none", "SMP_AD_DOMAIN=ad.iskola.hu", "SMP_DC_LAN_ACCESS=off"])
    assert "EXT=no ON=no" in r.stdout
    r = answers_flow(fresh, [])
    assert "EXT=no ON=no" in r.stdout


@pytest.mark.parametrize(("env", "lan", "want"), [
    ("SMP_ACCESS_MODE=local\nSMP_PUBLIC_HOSTNAME=smp.iskola.hu\n", "lan.school:8443", "lan.school:8443"),  # a stale name doesn't count
    ("SMP_ACCESS_MODE=hybrid\nSMP_PUBLIC_HOSTNAME=smp.iskola.hu\n", "lan.school", "smp.iskola.hu"),
    ("SMP_ACCESS_MODE=online\nSMP_PUBLIC_HOSTNAME=smp.iskola.hu\nSMP_PUBLIC_PORT=8443\n", "lan.school", "smp.iskola.hu:8443"),
    ("SMP_ACCESS_MODE=hybrid\nSMP_PUBLIC_HOSTNAME=smp.iskola.hu\nSMP_PUBLIC_PORT=443\n", "lan.school", "smp.iskola.hu"),
    ("SMP_ACCESS_MODE=hybrid\n", "lan.school", "lan.school"),
])
def test_pc_server_is_the_public_name_on_hybrid_and_online(tmp_path: Path, env: str, lan: str, want: str) -> None:
    (tmp_path / ".env").write_text(env)
    r = run(tmp_path, f"pc_server {lan}", [])
    assert r.returncode == 0, r.stderr
    assert r.stdout == want


@pytest.mark.parametrize(("env", "names", "want"), [
    ("SMP_ACCESS_MODE=local\n", "localhost,127.0.0.1,lan.school,192.168.1.10", "lan.school"),
    ("SMP_ACCESS_MODE=local\nSMP_HTTPS_PORT=8443\n", "localhost,192.168.1.10", "192.168.1.10:8443"),
    ("SMP_ACCESS_MODE=local\nSMP_PUBLIC_HOSTNAME=smp.iskola.hu\n", "localhost,smp.iskola.hu,192.168.1.10", "smp.iskola.hu"),  # local mode: a name of SMP is a name
    ("SMP_ACCESS_MODE=hybrid\nSMP_PUBLIC_HOSTNAME=smp.iskola.hu\n", "localhost,192.168.1.10,smp.iskola.hu", "smp.iskola.hu"),
    ("SMP_ACCESS_MODE=online\nSMP_PUBLIC_HOSTNAME=smp.iskola.hu\nSMP_PUBLIC_PORT=8443\nSMP_AGENT_SERVER=old\n", "localhost,192.168.1.10", "smp.iskola.hu:8443"),
    ("SMP_ACCESS_MODE=local\n", "localhost,*.base.hu,lan.school", "lan.school"),  # a wildcard is no address
    ("SMP_ACCESS_MODE=local\nSMP_BIND_ADDR=127.0.0.1\n", "localhost,lan.school", "localhost"),  # a stack on 127.x answers here only
])
def test_the_agent_is_built_for_the_address_the_summary_shows(tmp_path: Path, env: str, names: str, want: str) -> None:
    """install.sh writes SMP_AGENT_SERVER (the build argument of the agent) the way it shows PCs the address:
    the public name on hybrid/online, else the first LAN name, with its port; every run, so a mode change counts."""
    (tmp_path / ".env").write_text(env)
    script = f'names="{names}"\nenv_set SMP_AGENT_SERVER "$(pc_server "$(first_lan_name)")"'
    r = run(tmp_path, script, [])
    assert r.returncode == 0, r.stderr
    assert env_of(tmp_path)["SMP_AGENT_SERVER"] == want


def test_install_writes_the_agent_server_before_it_builds() -> None:
    text = INSTALL_SH.read_text()
    assert 0 < text.index('env_set SMP_AGENT_SERVER') < text.index("dc build server")
    compose = (ROOT / "docker-compose.yml").read_text()
    assert "SMP_AGENT_SERVER: ${SMP_AGENT_SERVER:-}" in compose
    assert "ARG SMP_AGENT_SERVER" in (ROOT / "server" / "Dockerfile").read_text()


def test_answers_public_port_must_be_a_port(fresh: Path) -> None:
    r = answers_flow(fresh, ["SMP_PUBLIC_PORT=https"])
    assert r.returncode != 0 and "SMP_PUBLIC_PORT is not a port number" in r.stderr


def test_install_no_longer_seeds_the_tunnel_endpoints(tmp_path: Path) -> None:
    """The endpoints come from .env (the settings only override them): no tunnel_seed helper, no call of `smp tunnel-seed`."""
    r = run(tmp_path, "type tunnel_seed tunnel_seed_args", [])
    assert r.returncode != 0 and "not found" in r.stderr
    assert "tunnel-seed" not in INSTALL_SH.read_text()


# policies_seed with `docker compose exec server smp ...` stubbed: ARGS is what the CLI would be called with.
POLICIES_STUB = r"""
dc() { printf '%s\n' "$*" > dc.args; return "${DC_RC:-0}"; }
policies_seed "${JOIN:-yes}"
"""


@pytest.mark.parametrize(("lan", "join", "expected"), [
    ("off", "yes", "exec -T server smp policies-seed --domain-join --tunnel"),  # the PCs reach the DC only through the tunnel
    ("", "yes", "exec -T server smp policies-seed --domain-join --tunnel"),
    ("on", "yes", "exec -T server smp policies-seed --domain-join"),
    ("allowlist", "yes", "exec -T server smp policies-seed --domain-join"),
    ("off", "no", "exec -T server smp policies-seed --tunnel"),  # no join wanted: the tunnel policy is still needed
    ("on", "no", None),  # nothing to create: the CLI isn't called
])
def test_policies_seed_adds_the_tunnel_policy_without_lan_access_to_the_dc(
    tmp_path: Path, lan: str, join: str, expected: str | None,
) -> None:
    (tmp_path / ".env").write_text(f"SMP_DC_LAN_ACCESS={lan}\n" if lan else "")
    r = run(tmp_path, POLICIES_STUB, None, env={**os.environ, "JOIN": join})
    assert r.returncode == 0, r.stderr
    if expected is None:
        assert not (tmp_path / "dc.args").exists()
    else:
        assert (tmp_path / "dc.args").read_text().strip() == expected


def test_policies_seed_failure_only_warns_and_names_what_to_create(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("SMP_DC_LAN_ACCESS=off\n")
    r = run(tmp_path, POLICIES_STUB, None, env={**os.environ, "DC_RC": "1"})
    assert r.returncode == 0
    out = r.stdout + r.stderr
    assert "policies were not created" in out and "Domain join policy" in out and "Tunnel policy" in out


def test_answers_domain_join_key_is_known_and_yes_no(tmp_path: Path) -> None:
    (tmp_path / "answers.env").write_text("SMP_DOMAIN_JOIN=no\n")
    script = 'ANSWERS=answers.env; answers_load answers.env; yesno "Join?" y SMP_DOMAIN_JOIN && echo YES || echo NO'
    r = run(tmp_path, script, None)
    assert r.returncode == 0 and r.stdout.strip() == "NO", r.stderr
    (tmp_path / "answers.env").write_text("")
    assert run(tmp_path, script, None).stdout.strip() == "YES"  # the default
    (tmp_path / "answers.env").write_text("SMP_DOMAIN_JOIN=maybe\n")
    r = run(tmp_path, script, None)
    assert r.returncode != 0 and "SMP_DOMAIN_JOIN must be yes or no" in r.stderr


# ------------------------------------------------------------------ the public route check (frp)
# route_check reads frpc's log (docker compose logs) and asks for /healthz through the VPS (curl --resolve).
# Both are stubbed here: LOG is frpc's log, CURL curl's exit status, DNS what getent answers for the hostname.
LOGIN = "2026-12-09 10:00:00.000 [I] [client/service.go:389] [a1b2] login to server success, get run id [a1b2]"
HTTPS_OK = "2026-12-09 10:00:00.100 [I] [client/control.go:174] [a1b2] [smp-https-smp.iskola.hu] start proxy success"
ROUTE_ENV = "SMP_ACCESS_MODE=hybrid\nSMP_PUBLIC_HOSTNAME=smp.iskola.hu\nSMP_FRP_SERVER_ADDR=203.0.113.10\nSMP_FRP_SERVER_PORT=7000\n"
ROUTE_STUBS = r"""
sleep() { :; }
dc() { [ "$1" = logs ] && printf '%s\n' "$LOG"; }
curl() { printf '%s\n' "$*" >> curl.args; return "${CURL:-0}"; }
getent() { [ "$2" = smp.iskola.hu ] && [ -n "${DNS:-}" ] && printf '%s STREAM smp.iskola.hu\n' $DNS; return 0; }
if route_check; then echo "ROUTE=ok"; else echo "ROUTE=no"; fi
"""


def route(cwd: Path, log: str, curl: int = 0, dns: str = "203.0.113.10", env: str = ROUTE_ENV) -> str:
    (cwd / ".env").write_text(env)
    r = run(cwd, ROUTE_STUBS, None, env={**os.environ, "LOG": log, "CURL": str(curl), "DNS": dns})
    assert r.returncode == 0, r.stderr
    return r.stdout


def test_route_works_through_the_vps(tmp_path: Path) -> None:
    out = route(tmp_path, f"{LOGIN}\n{HTTPS_OK}")
    assert "the public route works" in out and "ROUTE=ok" in out
    assert "resolves" not in out  # the DNS record points at the VPS: nothing to say
    # the real name, sent to the VPS's address (as a PC outside the school would)
    assert "--resolve smp.iskola.hu:443:203.0.113.10 https://smp.iskola.hu:443/healthz" in (tmp_path / "curl.args").read_text()


def test_route_check_uses_the_public_port(tmp_path: Path) -> None:
    route(tmp_path, f"{LOGIN}\n{HTTPS_OK}", env=ROUTE_ENV + "SMP_PUBLIC_PORT=8443\n")
    assert "--resolve smp.iskola.hu:8443:203.0.113.10 https://smp.iskola.hu:8443/healthz" in (tmp_path / "curl.args").read_text()


def test_proxy_name_taken_is_reported(tmp_path: Path) -> None:
    # what SMP 1.1.1 got on a shared frps (as seen on a real install)
    log = f"{LOGIN}\n2026-12-09 10:00:00.100 [W] [client/control.go:172] [a1b2] [smp-https] start error: proxy [smp-https] already exists"
    out = route(tmp_path, log)
    assert "ROUTE=no" in out
    assert "frps refused the route: proxy [smp-https] already exists" in out
    assert "another install" in out
    assert not (tmp_path / "curl.args").exists()  # no point asking the VPS


def test_a_later_success_wins_over_an_earlier_refusal(tmp_path: Path) -> None:
    log = f"{LOGIN}\nx [W] [smp-https-smp.iskola.hu] start error: proxy [smp-https-smp.iskola.hu] already exists\n{LOGIN}\n{HTTPS_OK}"
    assert "ROUTE=ok" in route(tmp_path, log)


def test_hostname_held_by_another_client(tmp_path: Path) -> None:
    out = route(tmp_path, f"{LOGIN}\nx [W] [a1b2] [smp-https-smp.iskola.hu] start error: router config conflict")
    assert "ROUTE=no" in out and "already holds the name smp.iskola.hu" in out


@pytest.mark.parametrize(("log", "says"), [
    # frp v0.72.0 reports a wrong token as a connect error
    ("x [W] [client/service.go:380] connect to server error: token in login doesn't match token from configuration",
     "frps refused frpc's token"),
    ("x [W] [client/service.go:380] connect to server error: dial tcp 203.0.113.10:7000: i/o timeout",
     "frpc can't reach frps at 203.0.113.10:7000: dial tcp"),
    ("smp-frpc: NOT STARTED: SMP_FRP_TOKEN (the shared secret of frps) is not set",
     "frpc is not running: SMP_FRP_TOKEN (the shared secret of frps) is not set"),
    ("smp-frpc: forwarding https for smp.iskola.hu via 203.0.113.10:7000", "frpc hasn't reported a working route yet"),
    ("", "frpc hasn't reported a working route yet"),
])
def test_frpc_failures_are_explained(tmp_path: Path, log: str, says: str) -> None:
    out = route(tmp_path, log)
    assert "ROUTE=no" in out and says in out


def test_untrusted_certificate_still_counts_as_routed(tmp_path: Path) -> None:
    out = route(tmp_path, f"{LOGIN}\n{HTTPS_OK}", curl=60, env=ROUTE_ENV + "SMP_CERT_MODE=letsencrypt-cloudflare\n")
    assert "ROUTE=ok" in out
    assert "certificate browsers don't trust" in out and "docker compose logs acme" in out


def test_no_answer_through_the_vps_points_at_its_port(tmp_path: Path) -> None:
    out = route(tmp_path, f"{LOGIN}\n{HTTPS_OK}", curl=35)
    assert "ROUTE=no" in out
    assert "frps accepted the route" in out and "vhostHTTPSPort must be 443" in out


@pytest.mark.parametrize(("dns", "says"), [
    ("", "doesn't resolve from this server"),
    ("192.168.1.10", "resolves to 192.168.1.10, not to the VPS (203.0.113.10)"),  # split DNS: only a hint
])
def test_dns_record_hints(tmp_path: Path, dns: str, says: str) -> None:
    out = route(tmp_path, f"{LOGIN}\n{HTTPS_OK}", dns=dns)
    assert says in out and "ROUTE=ok" in out


def test_udp_port_refusal_is_reported(tmp_path: Path) -> None:
    log = f"{LOGIN}\n{HTTPS_OK}\nx [W] [smp-wireguard-smp.iskola.hu] start error: port not allowed"
    out = route(tmp_path, log, env=ROUTE_ENV + "SMP_WG_PUBLIC_UDP_PORT=7002\n")
    assert "refused the device tunnel's UDP port: port not allowed" in out and "ROUTE=ok" in out


# ------------------------------------------------------------------ SMP_DC_IP must be an address of this host (LAN mode)
IP_STUB = r"""
ip() { printf '%s\n' '1: lo    inet 127.0.0.1/8 scope host lo' '2: eth0    inet 192.168.1.5/24 brd 192.168.1.255 scope global eth0' '2: eth0    inet 192.168.1.60/24 scope global secondary eth0'; }
dc_ip_check
"""


@pytest.mark.parametrize(("access", "dc_ip", "warned"), [
    ("on", "192.168.1.60", False),  # a (secondary) address of the host
    ("allowlist", "192.168.1.61", True),
    ("on", "192.168.1.6", True),  # not a prefix match of 192.168.1.60
    ("on", "192.168.1.5", False),
    ("off", "192.168.1.61", False),  # tunnel only: the LAN never needs it
    ("", "192.168.1.61", False),
])
def test_dc_ip_must_be_a_host_address_in_lan_mode(tmp_path: Path, access: str, dc_ip: str, warned: bool) -> None:
    (tmp_path / ".env").write_text(f"SMP_DC_LAN_ACCESS={access}\nSMP_DC_IP={dc_ip}\n")
    r = run(tmp_path, IP_STUB, None)
    assert r.returncode == 0, r.stderr  # only a warning: never fails an upgrade
    assert ("is not an address of this server" in r.stdout) is warned
    if warned:
        assert dc_ip in r.stdout and "logon fails" in r.stdout and "docker compose up -d samba-dc" in r.stdout


@pytest.mark.parametrize(("names", "expected"), [
    # install.sh's own order: the host's short name first, then its full name and the LAN address
    ("localhost,127.0.0.1,srv,srv.school.lan,192.168.1.10", "srv.school.lan"),
    ("localhost,127.0.0.1,srv,192.168.1.10", "192.168.1.10"),
    ("localhost,127.0.0.1,srv,*.units.test", "localhost"),  # never a one-word host name
])
def test_the_agent_command_never_names_a_one_word_host(tmp_path: Path, names: str, expected: str) -> None:
    (tmp_path / ".env").write_text("SMP_ACCESS_MODE=local\n")
    r = run(tmp_path, f'names="{names}"\nfirst_lan_name', [])
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == expected


# ---- PostgreSQL 19 only: an install still on the PostgreSQL 17 volume is refused, never started empty

@pytest.mark.parametrize(("volumes", "refused"), [
    ("smp_pgdata", True),  # only the old database: the new one would start empty
    ("smp_pgdata smp_dbdata", False),  # (an old volume left over beside the database in use)
    ("smp_dbdata", False),
    ("", False),  # a new install
])
def test_an_install_on_postgresql_17_is_refused(tmp_path: Path, volumes: str, refused: bool) -> None:
    docker = f'docker() {{ [ "$1 $2" = "volume inspect" ] && [[ " {volumes} " == *" $3 "* ]]; }}'
    r = run(tmp_path, f"{docker}\nproject=smp\npg_old_refuse && echo went-on", None)
    assert (r.returncode != 0) is refused, r.stderr
    if refused:
        assert "PostgreSQL 17" in r.stderr and "docker volume rm smp_pgdata" in r.stderr and "--restore" in r.stderr
    else:
        assert r.stdout.strip() == "went-on"
