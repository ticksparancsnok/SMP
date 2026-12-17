# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

import os
import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import AliasChoices, Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url

MIN_SECRET_KEY_LENGTH = 32


def _from_file(value: str, path: str) -> str:
    """`value`, or when it is empty and `path` is set, the contents of that file (a Docker secret, stripped): the
    `<SETTING>_FILE` variant of a secret setting. A missing file counts as not set (the setting's own check says so)."""
    if value or not path:
        return value
    try:
        return Path(path).read_text().strip()
    except FileNotFoundError:
        return ""


class Settings(BaseSettings):
    """Process-wide configuration, read from environment variables prefixed with SMP_.

    Per-school (per-org) configuration does NOT belong here; it lives in the
    module_settings table so it can be edited from the portal.
    """

    model_config = SettingsConfigDict(env_prefix="SMP_", env_file=".env", extra="ignore")

    database_url: str = "postgresql+asyncpg://smp:smp@localhost:5432/smp"
    # The password of database_url's user, from a file (the Docker stack's smp_db_password secret): replaces the one in
    # the URL, so the URL in the container's environment holds none.
    database_password_file: str = ""
    db_echo: bool = False

    # Slug `smp bootstrap` gives the school when there is no organization yet. Requests never use
    # it (smp/core/orgs.py).
    default_org: str = "default"

    session_ttl_hours: int = 12
    # A session nobody used for this long ends (a PC left signed in). Background refreshes of an open page don't
    # count as use. 0 = only session_ttl_hours ends it.
    session_idle_minutes: int = 60
    # With cookie_secure the browser gets it as "__Host-<name>": a cookie of that name can only be set by this
    # very host name, never by another host of the same parent domain (smp/core/context.py session_token).
    session_cookie_name: str = "smp_session"
    # Set to false only for local development over plain http.
    cookie_secure: bool = True

    # Login throttling (in memory, per server process; see smp/core/throttle.py).
    # Failed logins are counted per account, from any IP; unknown usernames are
    # throttled exactly like real ones (no enumeration oracle).
    login_max_failures: int = 5  # failed logins for one username ...
    login_lockout_seconds: int = 60  # ... lock it for this long; each lockout in a row doubles it ...
    login_lockout_max_seconds: int = 900  # ... up to this
    login_ip_attempts_per_minute: int = 20  # all login attempts from one IP
    # The domain's own lockout: the same .env values the Samba DC applies (SMP_AD_LOCKOUT_THRESHOLD /
    # SMP_AD_LOCKOUT_MINUTES; for an external DC, set them to that domain's policy). With the directory module
    # SMP's per-account limit is kept tighter (smp/core/throttle.py domain_safe_limits), so SMP locks a name
    # before the domain locks the account, also at the PCs. Threshold 0: the domain never locks.
    ad_lockout_threshold: int = 20
    ad_lockout_minutes: int = 2

    # Device agents: how long a heartbeat may wait for a config change (long-poll).
    # Below nginx's proxy_read_timeout; agents call again right away.
    agent_longpoll_seconds: float = 25.0
    # The school's public host name (e.g. smp.school.hu), the one in the certificate. When
    # set, the install command enrols agents with https://<this name>, which hybrid routing
    # (Device agents: LAN address first, then the public route) needs. Empty = the address
    # the browser used. install.sh writes it (SMP_PUBLIC_HOSTNAME).
    public_hostname: str = ""
    # The HTTPS port the public name is reached on, when the route (VPS or router forward) isn't on 443;
    # only the install command uses it. SMP_PUBLIC_PORT in .env.
    public_port: int = 443
    # Folder with the Windows agent (smp-agent.exe + smp-agent.version) offered at
    # /downloads/smp-agent.exe. The Docker image builds it and sets this.
    agent_download_dir: str | None = None
    # Software deployment: where uploaded installers are kept (a volume in the Docker
    # stack). Unset = uploads are refused (503). See smp/modules/software/storage.py.
    software_dir: str | None = None
    # Largest installer that can be uploaded (bytes). nginx lets bigger bodies through
    # to this server for that one endpoint, so this is the limit that counts.
    software_max_upload_bytes: int = 8 * 1024**3
    # The most the school's installers may use together (bytes); 0 = no limit.
    # shortcut: the old name SMP_SOFTWARE_UNIT_QUOTA_BYTES still works; drop it once no install sets it.
    software_school_quota_bytes: int = Field(0, validation_alias=AliasChoices(
        "SMP_SOFTWARE_SCHOOL_QUOTA_BYTES", "SMP_SOFTWARE_UNIT_QUOTA_BYTES"))
    # Cloud folders (files module): where users' files are kept (a volume in the Docker stack). Unset =
    # uploads are refused (503). The size limits are the module's settings. See smp/modules/files/storage.py.
    files_dir: str | None = None
    # The users' files on another machine (tools/files-storage.sh: an NFS export, an SMB share or a folder the host
    # mounts). The store's id, as its marker file (.smp-files-store) holds it: until the server finds it there the
    # files answer 503 (an unmounted share, another install's store). Unset = the files are on this host (no marker,
    # no check). Kind (nfs, smb, path) and address are only shown in Settings; never a password.
    files_store_id: str | None = None
    files_store_kind: str | None = None
    files_store_addr: str | None = None

    # Reverse proxies whose X-Forwarded-For is trusted (comma separated IPs/CIDRs, "*" = any).
    # Must include the proxy, or every client looks like the proxy's IP to the throttle.
    forwarded_allow_ips: str = "127.0.0.1"

    # How many argon2 hashes may run at once (each uses up to 64 MiB). 0 = half the CPUs.
    hash_concurrency: int = 0

    # Server secret: encrypts one-time passwords at rest so admins can export login
    # slips until they're used. Required: the server refuses to start without it.
    # Generate: python -c "import secrets; print(secrets.token_urlsafe(32))"
    # Prefer SMP_SECRET_KEY_FILE (e.g. a Docker secret, chmod 600) over the env var,
    # and keep it out of database backups: key + DB dump = readable unused OTPs.
    secret_key: str = ""
    secret_key_file: str = ""
    # Key rotation: put the old key(s) here (comma separated) while switching to a new
    # SMP_SECRET_KEY, run `smp reencrypt-otps`, then remove them.
    secret_key_previous: str = ""
    # Encrypts database backups (`smp backup`, upgrade.sh); random, made by install.sh.
    # Only needed where backups are made or restored, not by the running server. Keep a
    # copy away from the server (e.g. a password manager): without it no backup opens.
    backup_key: str = ""
    backup_key_file: str = ""

    @model_validator(mode="after")
    def _read_key_file(self):
        self.secret_key = _from_file(self.secret_key, self.secret_key_file)
        self.backup_key = _from_file(self.backup_key, self.backup_key_file)
        self.dns_sync_token = _from_file(self.dns_sync_token, self.dns_sync_token_file)
        if password := _from_file("", self.database_password_file):
            self.database_url = make_url(self.database_url).set(password=password).render_as_string(hide_password=False)
        return self

    def previous_keys(self) -> list[str]:
        return [k.strip() for k in self.secret_key_previous.split(",") if k.strip()]

    def secret_key_problem(self) -> str | None:
        """Why the configured secret key is unusable, or None if it's fine."""
        if not self.secret_key:
            return "SMP_SECRET_KEY (or SMP_SECRET_KEY_FILE) is not set"
        if len(self.secret_key) < MIN_SECRET_KEY_LENGTH:
            return f"SMP_SECRET_KEY must be at least {MIN_SECRET_KEY_LENGTH} characters"
        if len(set(self.secret_key)) < 10:
            return "SMP_SECRET_KEY looks like a placeholder (too few distinct characters); generate a random one"
        return None

    def backup_key_problem(self) -> str | None:
        """Why the configured backup key is unusable, or None if it's fine."""
        if not self.backup_key:
            return "SMP_BACKUP_KEY (or SMP_BACKUP_KEY_FILE) is not set"
        if len(self.backup_key) < MIN_SECRET_KEY_LENGTH:
            return f"SMP_BACKUP_KEY must be at least {MIN_SECRET_KEY_LENGTH} characters"
        if len(set(self.backup_key)) < 10:
            return "SMP_BACKUP_KEY looks like a placeholder (too few distinct characters); generate a random one"
        return None

    def effective_hash_concurrency(self) -> int:
        return self.hash_concurrency or max(1, (os.cpu_count() or 2) // 2)

    # Comma separated module names; empty means "all registered modules".
    enabled_modules: str = ""

    # Allowed browser origins for CORS (comma separated). Empty = same-origin only.
    cors_origins: str = ""

    # Directory with the built web UI (WEBUI/dist). When set, the server serves it at /
    # so UI and API share one origin. Empty = API only (use the Vite dev server).
    ui_dir: str = ""

    # DNS sinkhole integration. These are process-level deployment settings, not
    # per-school state. Mutations are synchronized from the control plane to the
    # Go CoreDNS service after the database transaction has committed.
    dns_sinkhole_url: str = "http://127.0.0.1:8080"
    dns_sync_token: str = ""
    dns_sync_token_file: str = ""  # (the Docker stack's dns_sync_token secret)
    # Where the sinkhole answers the school's computers: its LAN address and port (the
    # same SMP_SINKHOLE_IP / SMP_DNS_PORT the compose file publishes it on), and its DNS
    # address inside the docker network, which the agent-DNS module (DNS over HTTPS)
    # forwards queries to. Defaults for the agentdns module's settings.
    sinkhole_ip: str = ""
    dns_port: int = 53
    dns_upstream: str = "dns-sinkhole:1053"
    # The Windows domain (Samba AD DC, compose profile "domain"; docs/domain-controller.md):
    # its DNS name and the one address PCs reach the DC at. Both set = agents send the AD
    # zone to the DC, and tunnel PCs may reach it. install.sh writes them.
    ad_domain: str = ""
    dc_ip: str = ""
    # The replica domain controllers (on the school LAN, docs/domain-controller.md "Second domain controller"
    # section B), comma separated: published to the PCs after dc_ip, in this order (agentdns sends at most 4 DCs in
    # all, the agent's limit). Empty = none.
    dc2_ip: str = ""
    # An external domain controller (a Windows AD DC, or another AD-compatible one) instead of the Samba DC. "" or
    # "samba": SMP's own DC (compose profile "domain"). "external": SMP only READS that AD (users and roles come from
    # it) and never writes to it: no OU/user/group/computer push, no passwords, no domain join.
    # SMP_AD_DOMAIN and SMP_DC_IP keep their meaning.
    dc_mode: str = ""
    # ldaps://host[:636], or ldap://host[:389] (StartTLS is then mandatory). Plain LDAP is refused.
    ext_dc_url: str = ""
    # The name the DC's certificate must carry when the URL holds an IP address; empty = the URL's host.
    ext_dc_tls_name: str = ""
    # PEM bundle that signs the DC's certificate; empty = the system's CAs.
    ext_dc_ca_file: str = ""
    # The read-only bind account: a UPN (smp-read@school.lan) or a DN. Its password is in the file below.
    ext_dc_bind_user: str = ""
    ext_dc_bind_password_file: str = ""
    # Search base; empty = made from SMP_AD_DOMAIN (DC=a,DC=b).
    ext_dc_base_dn: str = ""
    # The AD groups (sAMAccountName or DN) that are students / staff, asked by install.sh. Used by the directory sync
    # while the same Settings -> Directory field is empty.
    ext_dc_student_group: str = ""
    ext_dc_staff_group: str = ""
    # Joining PCs to the external domain (SMP_EXT_DC_JOIN=on): SMP asks the helper container (samba-dc/dc-jobs.py
    # serve-external, the same file queue as the Samba DC) for an offline-join blob per PC. SMP writes nothing to the AD
    # itself; the helper makes the computer account in this one flat OU (a full DN below the base DN).
    ext_dc_join: bool = False
    ext_dc_computers_ou: str = ""  # e.g. OU=SMP,OU=Computers,DC=school,DC=lan

    @field_validator("ext_dc_join", mode="before")
    @classmethod
    def _ext_dc_join_empty(cls, v: object) -> object:
        return False if isinstance(v, str) and not v.strip() else v  # compose passes an unset SMP_EXT_DC_JOIN as ""

    @field_validator("dc_mode")
    @classmethod
    def _dc_mode_known(cls, v: str) -> str:
        v = v.strip().lower()
        if v not in ("", "samba", "external"):
            raise ValueError('SMP_DC_MODE must be empty, "samba" or "external"')
        return v

    @property
    def external_dc(self) -> bool:
        return self.dc_mode == "external"

    @property
    def external_join(self) -> bool:
        """SMP joins the PCs to the external domain: opted in, and the OU is usable (else ext_join_problem() says why not)."""
        return self.external_dc and self.ext_dc_join and self.ext_join_problem() is None

    def ext_join_problem(self) -> str | None:
        """Why joining to the external domain is off although SMP_EXT_DC_JOIN is on, or None. Only joining is off then: the
        read-only sync and sign-in go on (a typo in this optional setting must not lock the school out)."""
        if not (self.external_dc and self.ext_dc_join):
            return None
        if not self.ext_dc_computers_ou.strip():
            return "SMP_EXT_DC_JOIN is on but SMP_EXT_DC_COMPUTERS_OU is not set"

        def rdns(dn: str) -> list[str]:  # shortcut: only "\," is understood as an escape, which is all an OU name needs
            return [r.strip().lower() for r in re.split(r"(?<!\\),", dn)]

        ou = rdns(self.ext_dc_computers_ou)
        base = rdns(self.ext_dc_base_dn.strip() or ",".join(f"DC={p}" for p in self.ad_domain.strip().split(".")))
        if (not all(re.fullmatch(r"[a-z][a-z0-9-]*=\S.*", r) for r in ou) or not ou[0].startswith("ou=")
                or len(ou) <= len(base) or ou[-len(base):] != base):
            return "SMP_EXT_DC_COMPUTERS_OU must be the DN of an OU below the domain's base DN, e.g. OU=SMP,OU=Computers,DC=school,DC=lan"
        return None

    def ext_dc_problem(self) -> str | None:
        """Why the external DC settings are unusable, or None if they are fine (also None when the mode is not external)."""
        if not self.external_dc:
            return None
        if not self.ad_domain.strip():
            return "SMP_AD_DOMAIN is not set"
        url = urlsplit(self.ext_dc_url)
        try:
            url.port  # noqa: B018 - a bad port raises here
            # the directory connects to the stripped URL (ldapconn): it must have a host too ("ldaps:// " has none)
            bad_url = url.scheme.lower() not in ("ldaps", "ldap") or not url.hostname or not urlsplit(self.ext_dc_url.strip()).hostname
        except ValueError:
            bad_url = True
        if bad_url:
            return "SMP_EXT_DC_URL must be ldaps://host[:port] or ldap://host[:port] (StartTLS)"
        if not self.ext_dc_bind_user.strip():
            return "SMP_EXT_DC_BIND_USER is not set"
        if not self.ext_dc_bind_password_file or not os.access(self.ext_dc_bind_password_file, os.R_OK):
            return "SMP_EXT_DC_BIND_PASSWORD_FILE is not set or not readable"
        if self.ext_dc_ca_file and not os.access(self.ext_dc_ca_file, os.R_OK):
            return "SMP_EXT_DC_CA_FILE is not readable"
        return None

    def enabled_module_names(self) -> set[str] | None:
        names = {n.strip() for n in self.enabled_modules.split(",") if n.strip()}
        return names or None


@lru_cache
def get_settings() -> Settings:
    return Settings()
