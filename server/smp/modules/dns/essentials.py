# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""Names that always resolve in the "allow only" DNS mode (DnsListPolicy.mode), on top of what the policy and the
school allow. Without them a locked-down Windows PC stops updating, can't check certificates, loses the clock and the
network icon, and nobody can sign in with a Microsoft account. Each entry is a domain with its subdomains.

Fixed in code and reviewed by hand, not editable in the UI. Keep it to names the services are documented to use;
an entry that is only a guess does not belong here. Certificate status (CRL/OCSP) hosts are listed one by one on
purpose: the CA's whole domain would also allow its marketing site."""

ESSENTIALS: tuple[str, ...] = (
    # Windows Update, Delivery Optimization and the Microsoft Store (mp.microsoft.com = delivery, catalog, licensing)
    "windowsupdate.com",
    "update.microsoft.com",
    "download.microsoft.com",
    "emdl.ws.microsoft.com",
    "mp.microsoft.com",
    # Defender definitions and SmartScreen
    "definitionupdates.microsoft.com",
    "wdcp.microsoft.com",
    "wdcpalt.microsoft.com",
    "smartscreen.microsoft.com",
    "smartscreen-prod.microsoft.com",
    "go.microsoft.com",  # the fwlink redirector Defender's update links go through
    # Clock and the "is there internet" check behind the network icon
    "time.windows.com",
    "msftconnecttest.com",
    "msftncsi.com",
    # Certificate revocation (CRL / OCSP) and CA certificate downloads
    "crl.microsoft.com",
    "mscrl.microsoft.com",
    "oneocsp.microsoft.com",
    "ocsp.msocsp.com",
    "crl3.digicert.com",
    "crl4.digicert.com",
    "ocsp.digicert.com",
    "cacerts.digicert.com",
    "crl.sectigo.com",
    "crt.sectigo.com",
    "ocsp.sectigo.com",
    "crl.usertrust.com",
    "crt.usertrust.com",
    "ocsp.usertrust.com",
    "crl.comodoca.com",
    "crt.comodoca.com",
    "ocsp.comodoca.com",
    "crl.globalsign.com",
    "crl.globalsign.net",
    "ocsp.globalsign.com",
    "ocsp2.globalsign.com",
    "secure.globalsign.com",
    "o.lencr.org",  # Let's Encrypt OCSP
    "c.lencr.org",  # Let's Encrypt CRL
    "i.lencr.org",  # Let's Encrypt CA certificates
    "crl.godaddy.com",
    "ocsp.godaddy.com",
    "certificates.godaddy.com",
    "crl.starfieldtech.com",
    "ocsp.starfieldtech.com",
    "amazontrust.com",  # Amazon's CA: only its certificate-status hosts live there
    "crl.pki.goog",
    "ocsp.pki.goog",
    "pki.goog",
    "crl.entrust.net",
    "ocsp.entrust.net",
    "ocsp.identrust.com",
    # Microsoft sign-in: Microsoft account and Entra ID (decision 2026-12-13: always allowed)
    "login.microsoftonline.com",
    "login.microsoft.com",
    "login.live.com",
    "login.windows.net",
    "account.live.com",
    "enterpriseregistration.windows.net",  # Entra device registration
    "msftauth.net",  # sign-in page assets (aadcdn.msftauth.net, logincdn.msftauth.net)
    "msauth.net",
    "msauthimages.net",
)
