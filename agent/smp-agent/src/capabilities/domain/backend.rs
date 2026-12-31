// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! What the capability needs from the operating system, as a trait: the Windows
//! implementation is platform/win/domain.rs, other systems get `Unsupported`, tests a
//! fake (fake.rs).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Result;

use super::blob::Secret;
use super::rules::UserSession;

/// What Windows says this PC is a member of.
#[cfg_attr(not(any(windows, test)), allow(dead_code))] // built by the Windows backend
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Membership {
    /// A workgroup, or nothing.
    NotJoined,
    /// A domain: the name as Windows reports it (usually the NetBIOS name).
    Domain(String),
}

/// The state of the secure channel to the domain (the machine account's trust).
#[cfg_attr(not(any(windows, test)), allow(dead_code))] // built by the Windows backend
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    Ok,
    /// Windows says the machine account's password is no longer accepted.
    Broken,
    /// Can't tell (no DC reachable, the service isn't running, ...). Never counts as broken.
    Unknown,
}

pub trait DomainBackend: Send {
    /// False on systems where none of this applies: the capability then does nothing.
    fn available(&self) -> bool {
        true
    }

    /// The Windows edition ("Professional", "Core", ...), if it can be read.
    fn edition(&self) -> Option<String>;

    /// This PC's own (DNS host) name: the one a domain account would be made for.
    fn computer_name(&self) -> Result<String>;

    fn membership(&self) -> Result<Membership>;

    /// Apply the join blob to the running system, in memory (never via a file). The
    /// restart that completes the join is not part of this. The error text is shown on
    /// the Devices page: one English line, nothing secret.
    fn join_offline(&self, blob: &Secret) -> Result<()>;

    /// Leave the domain for the workgroup, locally only: no credentials, and the computer
    /// account in the domain is kept (a later join reuses it). Like a join it takes effect
    /// at the next restart, which is not part of this. The error text is shown on the
    /// Devices page: one English line.
    fn leave(&self) -> Result<()>;

    /// "Always wait for the network at computer startup and logon", so that group
    /// changes apply at the next logon (SyncForegroundPolicy = 1).
    fn wait_for_network_at_logon(&self) -> Result<()>;

    /// The logged-on users' sessions (see rules::UserSession). An error means "can't
    /// tell": the PC is then never restarted.
    fn sessions(&self) -> Result<Vec<UserSession>>;

    /// Local time of day, in minutes after midnight.
    fn local_minute(&self) -> u16;

    /// Time since this boot (a restart resets it; Fast Startup does not).
    fn uptime(&self) -> Option<Duration>;

    /// When this boot began (unix seconds), the same for the whole boot whatever the clock does. None: unknown.
    fn boot_time(&self) -> Option<u64> {
        None
    }

    fn unix_now(&self) -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
    }

    /// Restart Windows as a planned shutdown after `grace`, showing `message`.
    fn restart(&self, grace: Duration, message: &str) -> Result<()>;

    /// Is the secure channel to `domain` still good? (Detection only.)
    fn trust(&self, domain: &str) -> Trust;
}

/// What the secure channel's last status (NETLOGON_INFO_2.netlog2_tc_connection_status, a
/// Win32 error or an NTSTATUS) says. Only the codes that mean "the machine account is not
/// accepted" count as broken; every other error (no DC reachable, RPC down, ...) is just
/// unknown, because a PC away from the school network is not a broken one.
#[cfg(any(windows, test))]
pub fn trust_from_status(status: u32) -> Trust {
    match status {
        0 => Trust::Ok,
        // ERROR_ACCESS_DENIED, ERROR_NO_TRUST_LSA_SECRET, ERROR_NO_TRUST_SAM_ACCOUNT,
        // ERROR_TRUSTED_DOMAIN_FAILURE, ERROR_TRUSTED_RELATIONSHIP_FAILURE
        5 | 1786..=1789 => Trust::Broken,
        // STATUS_ACCESS_DENIED, STATUS_NO_TRUST_LSA_SECRET, STATUS_NO_TRUST_SAM_ACCOUNT,
        // STATUS_TRUSTED_DOMAIN_FAILURE, STATUS_TRUSTED_RELATIONSHIP_FAILURE
        0xC000_0022 | 0xC000_018A..=0xC000_018D => Trust::Broken,
        _ => Trust::Unknown,
    }
}

/// The answer of NETLOGON_CONTROL_TC_VERIFY (NETLOGON_INFO_2). Per Microsoft's
/// I_NetLogonControl2 / NETLOGON_INFO_2 docs, when `flags` has NETLOGON_VERIFY_STATUS_RETURNED
/// (0x80), `pdc_status` (netlog2_pdc_connection_status) holds the result of the verification
/// against a DC and `tc_status` (netlog2_tc_connection_status) the status of the secure
/// channel. A set flag: the verification decides; only if it is fine is the channel status
/// looked at as well. No flag: the verification did not run, so only the channel's cached
/// status is left (as with TC_QUERY). The same conservative classification applies to both.
#[cfg(any(windows, test))]
pub fn trust_from_verify(flags: u32, pdc_status: u32, tc_status: u32) -> Trust {
    const NETLOGON_VERIFY_STATUS_RETURNED: u32 = 0x80;
    if flags & NETLOGON_VERIFY_STATUS_RETURNED == 0 {
        return trust_from_status(tc_status);
    }
    match trust_from_status(pdc_status) {
        Trust::Ok => trust_from_status(tc_status),
        other => other,
    }
}

/// Systems without domains (Linux development machines): the capability is idle.
#[cfg(any(not(windows), test))]
pub struct Unsupported;

#[cfg(any(not(windows), test))]
impl DomainBackend for Unsupported {
    fn available(&self) -> bool {
        false
    }
    fn edition(&self) -> Option<String> {
        None
    }
    fn computer_name(&self) -> Result<String> {
        anyhow::bail!("not supported here")
    }
    fn membership(&self) -> Result<Membership> {
        anyhow::bail!("not supported here")
    }
    fn join_offline(&self, _blob: &Secret) -> Result<()> {
        anyhow::bail!("not supported here")
    }
    fn leave(&self) -> Result<()> {
        anyhow::bail!("not supported here")
    }
    fn wait_for_network_at_logon(&self) -> Result<()> {
        anyhow::bail!("not supported here")
    }
    fn sessions(&self) -> Result<Vec<UserSession>> {
        anyhow::bail!("not supported here")
    }
    fn local_minute(&self) -> u16 {
        0
    }
    fn uptime(&self) -> Option<Duration> {
        None
    }
    fn restart(&self, _grace: Duration, _message: &str) -> Result<()> {
        anyhow::bail!("not supported here")
    }
    fn trust(&self, _domain: &str) -> Trust {
        Trust::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_trust_errors_count_as_broken() {
        assert_eq!(trust_from_status(0), Trust::Ok);
        for broken in [5, 1786, 1787, 1788, 1789, 0xC000_0022, 0xC000_018B] {
            assert_eq!(trust_from_status(broken), Trust::Broken, "{broken:#x}");
        }
        // RPC server unavailable, no logon servers, no such domain, host unreachable
        for unknown in [1722, 1311, 1355, 1219, 0xC000_005E, 0xC000_0236] {
            assert_eq!(trust_from_status(unknown), Trust::Unknown, "{unknown:#x}");
        }
    }
}
