# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# The Samba Active Directory domain controller (compose profile "domain"): Debian's own
# Samba packages, installed here at BUILD time, never at container start. The base image is
# pinned by digest (Debian 13 "trixie", slim); to move to a newer Debian, change the digest
# on purpose and read "Upgrading Samba" in docs/domain-controller.md first. The Samba
# packages are pinned too, to the versions in apt-pins.txt (a newer Samba may convert the domain
# database on its first start, one way, so a rebuild must not bring one by surprise). Security
# fixes arrive when the pins are refreshed on purpose (tools/samba-pins.sh); upgrade.sh backs the
# domain up before it rebuilds. If Debian has dropped a pinned version, apt-install.sh falls back
# to snapshot.debian.org, and fails the build loudly (naming the refresh) if that fails too.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS packages

# samba, samba-ad-dc: the DC (Debian's meta package pulls in the provisioning and the
#   database modules); winbind: wbinfo and the NSS/PAM glue samba-tool expects;
# krb5-user: kinit; chrony: the time service; nftables + iproute2: firewall and routes;
# tdb-tools: tdbbackup, which the backup needs; ldb-tools, ldap-utils, smbclient,
#   bind9-host, bind9-dnsutils (dig, nsupdate: samba_dnsupdate needs it): inspection and the health check; acl + attr: SYSVOL's POSIX ACLs and
#   extended attributes; python3: the backup tool, the provisioning wrapper, the join-queue worker (dc-jobs.py), the status file writer (dc-status.py), the Group Policy tool (gpo.py), the SYSVOL stamp and pull tool (sysvol_sync.py) and the certificate tool (python3-cryptography; samba pulls it in too, named
#   here because tls-cert.py needs it).
# (samba, samba-ad-dc, samba-ad-provision, winbind, smbclient, ldb-tools and tdb-tools are the pinned ones, in apt-pins.txt)
COPY apt-pins.txt apt-install.sh /tmp/smp-apt/
RUN sh /tmp/smp-apt/apt-install.sh /tmp/smp-apt/apt-pins.txt \
        krb5-user chrony nftables iproute2 \
        ldap-utils bind9-host bind9-dnsutils acl attr python3 python3-cryptography \
    && rm -rf /var/lib/apt/lists/* /tmp/smp-apt \
    # the packages' default config and databases: the DC keeps its config in the volume
    && rm -f /etc/samba/smb.conf /etc/krb5.conf /etc/chrony/chrony.conf \
    && rm -rf /var/lib/samba/* /var/cache/samba/* \
    && ln -s /var/lib/samba/etc/smb.conf /etc/samba/smb.conf \
    && ln -s /var/lib/samba/etc/krb5.conf /etc/krb5.conf \
    && mkdir -p /smp

# A stage of its own, so CI can keep it while the files below change (.github/workflows/samba-dc.yml)
FROM packages
COPY lib.sh entrypoint.sh backup-tool.py tls-cert.py dc-jobs.py dc-status.py gpo.py sysvol_sync.py dc-backup dc-restore healthcheck /smp/
# the baseline Group Policy's startup scripts (gpo.py copies them into SYSVOL)
COPY gpo/ /smp/gpo/
RUN chmod 0755 /smp/entrypoint.sh /smp/backup-tool.py /smp/tls-cert.py /smp/dc-jobs.py /smp/dc-status.py /smp/gpo.py /smp/sysvol_sync.py /smp/dc-backup /smp/dc-restore /smp/healthcheck

# The domain lives in this one volume: databases, SYSVOL, smb.conf and krb5.conf.
VOLUME /var/lib/samba
ENTRYPOINT ["/bin/sh", "/smp/entrypoint.sh"]
