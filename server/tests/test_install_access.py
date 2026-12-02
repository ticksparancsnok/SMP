# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""install.sh's access-mode questions (local / hybrid / online), without Docker.

install.sh can be sourced (it then only defines its helpers), so the functions the installer
calls are driven here through bash with piped answers: access_ask (asks), access_save (fresh
.env) and access_existing_env (an .env from before access modes: never asked anything)."""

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


def test_existing_env_without_the_key_gets_local_silently(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text(OLD_ENV + "COMPOSE_PROFILES=\n")
    r = run(tmp_path, "access_existing_env", [])  # nothing to answer with
    assert r.returncode == 0, r.stderr
    assert r.stdout == "" and r.stderr == ""
    assert (tmp_path / ".env").read_text() == OLD_ENV + "COMPOSE_PROFILES=\nSMP_ACCESS_MODE=local\n"


def test_existing_env_without_the_key_stdin_closed_and_no_final_newline(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text(OLD_ENV.rstrip("\n"))  # must not glue the new line onto the last one
    r = run(tmp_path, "access_existing_env", None)
    assert r.returncode == 0, r.stderr
    assert (tmp_path / ".env").read_text() == OLD_ENV + "SMP_ACCESS_MODE=local\n"


@pytest.mark.parametrize("mode", ["local", "hybrid", "online", ""])
def test_existing_env_with_the_key_is_untouched(tmp_path: Path, mode: str) -> None:
    text = OLD_ENV + f"SMP_ACCESS_MODE={mode}\nCOMPOSE_PROFILES=frp\n"
    (tmp_path / ".env").write_text(text)
    r = run(tmp_path, "access_existing_env", None)
    assert r.returncode == 0, r.stderr
    assert r.stdout == "" and r.stderr == ""
    assert (tmp_path / ".env").read_text() == text


# ------------------------------------------------------------------ frp token and certificate check
FLOW = ["hybrid", "smp.iskola.hu", "", "vps.example.org", ""]  # up to and including the port
IP_FLOW = ["hybrid", "smp.iskola.hu", "", "203.0.113.7", ""]


def test_token_prompt_names_frps_toml(fresh: Path) -> None:
    r = fresh_flow(fresh, [*FLOW, "tok", "", "manual"])
    assert r.returncode == 0, r.stderr
    # read -p shows a prompt only on a terminal, so the wording is checked in the script itself
    script = INSTALL_SH.read_text()
    assert "Paste the frp auth token you set as auth.token in frps.toml on the VPS (not shown, kept in .env)" in script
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
    r = fresh_flow(fresh, [*FLOW, "tok", "y", str(ca), "manual"])  # a host name: the name is not asked
    assert r.returncode == 0, r.stderr
    env = env_of(fresh)
    assert env["SMP_FRP_TLS_VERIFY"] == "true"
    assert env["SMP_FRP_CA_B64"] == CA_B64  # one line, decodes back to the file
    assert base64.b64decode(env["SMP_FRP_CA_B64"]).decode() == CA_PEM
    assert "SMP_FRP_TLS_SERVER_NAME" not in env
    assert env["SMP_CERT_MODE"] == "manual"
    assert stat.S_IMODE((fresh / ".env").stat().st_mode) == 0o600


def test_verify_with_the_system_cas_when_the_path_is_empty(fresh: Path) -> None:
    r = fresh_flow(fresh, [*FLOW, "tok", "Y", "", "manual"])
    assert r.returncode == 0, r.stderr
    env = env_of(fresh)
    assert env["SMP_FRP_TLS_VERIFY"] == "true"
    assert "SMP_FRP_CA_B64" not in env and "SMP_FRP_TLS_SERVER_NAME" not in env


def test_ca_path_with_a_tilde_and_padding(fresh: Path) -> None:
    (fresh / "ca.crt").write_text(CA_PEM)
    r = run(
        fresh, "access_ask && access_save", [*FLOW, "tok", "yes", "  ~/ca.crt ", "manual"], env={**os.environ, "HOME": str(fresh)}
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
    r = fresh_flow(fresh, [*FLOW, "tok", "y", *bad, "ca.crt", "manual"])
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
    r = fresh_flow(fresh, [*FLOW, "tok", "y", "fake.crt", "ca.crt", "manual"])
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
        [*FLOW, "tok", "y", "text.txt", "ca.crt", "manual"],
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
    r = fresh_flow(fresh, [*FLOW, "tok", "y", "ca.crt", "letsencrypt", "a@iskola.hu", "cf-token"])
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


def test_existing_env_is_never_asked_about_the_certificate(tmp_path: Path) -> None:
    text = OLD_ENV + "SMP_ACCESS_MODE=hybrid\nSMP_FRP_SERVER_ADDR=vps.example.org\nSMP_FRP_TOKEN=abc\n"
    (tmp_path / ".env").write_text(text)
    r = run(tmp_path, "access_existing_env", None)
    assert r.returncode == 0, r.stderr
    assert r.stdout == "" and r.stderr == ""
    assert (tmp_path / ".env").read_text() == text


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
