// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Guest accounts: shared accounts with a fixed password, after which the PC must keep nothing of
//! the user. The server's "classroom" section names the directory group of guests as
//! `"guest_group_sid"` (like `staff_group_sid`). An older server doesn't send it: then nothing is
//! recorded, and nothing is ever wiped that wasn't recorded.
//!
//! Recording: while somebody is logged on and a group is known, their own logon token is asked (once per
//! session, platform::console_guest_sid) whether it holds the group. If so, their SID goes into
//! guest-profiles.json ("pending wipe"). Besides that, the section may carry `"guest_sids"`: the SIDs of
//! all guest users of the school. With each wiping pass, a profile found on the PC (platform::
//! installed_profile_sids, the ProfileList) whose SID is in that list is wiped too, even if the agent never
//! saw the session. The list is kept in guest-profiles.json like the group (a boot without the server still
//! wipes); an answer without it clears it. A SID that leaves the list (the guest was deleted on the server)
//! becomes "pending wipe" first, so a profile of it still on the PC is wiped once. Nothing else is ever
//! wiped. The server sends these keys whether or not Monitoring is on for the school (a "classroom" section
//! with `"active": false` while it is off; an older server sent them only while it was on).
//!
//! Wiping (pending.rs, platform::delete_profile = DeleteProfileW): at agent start, shortly after a pending
//! user's session is gone, and every minute while anything is pending. A user who is logged on in any
//! session is never touched; Windows itself refuses to delete a loaded profile. A failure keeps the user
//! pending for the next pass. A PC that reboots with a guest still pending wipes at the service start.
//!
//! shortcut: a guest who logs on while the agent never knew the group (first start with the server
//! unreachable, no saved group) isn't recorded; their profile stays until they are seen as a guest, or
//! until the server's `guest_sids` list names them (below).

pub mod pending;

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::core::capability::Capability;
use pending::Guests;

/// How often the logged-on user is looked at (the answer is cached per session, so this is cheap).
const POLL: Duration = Duration::from_secs(2);
/// Wiping passes while something is pending.
const PASS_EVERY: Duration = Duration::from_secs(60);
/// After a pending user's session ended: Windows needs a moment to unload the profile.
const AFTER_LOGOFF: Duration = Duration::from_secs(10);

/// The group and `guest_sids` the server last said (`pending::config_of`).
type Config = (Option<String>, Vec<String>);

pub struct Guest {
    to_worker: Sender<Config>,
    worker: Option<JoinHandle<()>>,
}

impl Guest {
    pub fn new(state_dir: PathBuf) -> Self {
        let (to_worker, inbox) = mpsc::channel();
        let worker = std::thread::Builder::new()
            .name("guest".into())
            .spawn(move || run(&pending::path_in(&state_dir), &inbox))
            .expect("starting the guest thread");
        Self { to_worker, worker: Some(worker) }
    }
}

impl Capability for Guest {
    fn name(&self) -> &'static str {
        "guest"
    }

    /// The server's classroom module sends the group (see the top of this file).
    fn section(&self) -> &'static str {
        "classroom"
    }

    fn apply_config(&mut self, section: Option<&Value>) {
        let _ = self.to_worker.send(pending::config_of(section));
    }

    fn stop(&mut self) {
        let (closed, _) = mpsc::channel(); // dropping the sender ends the worker's loop
        self.to_worker = closed;
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn run(path: &std::path::Path, inbox: &mpsc::Receiver<Config>) {
    let mut guests = Guests::load(path);
    let save = |guests: &Guests| {
        if let Err(e) = guests.save(path) {
            log::warn!("guest accounts: {e:#}");
        }
    };
    let mut reported = HashSet::new();
    let mut was_on: Vec<String> = vec![];
    let mut next_pass = Instant::now(); // at start
    loop {
        match inbox.recv_timeout(POLL) {
            Ok((group, guest_sids)) => {
                if guests.set_config(group, guest_sids) {
                    save(&guests);
                    next_pass = Instant::now(); // new list: look at once
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        if let Some(sid) = guests.group_sid.as_deref().and_then(crate::platform::console_guest_sid) {
            if guests.record(&sid) {
                log::info!("guest {sid} is logged on: their profile is wiped after the logoff");
                save(&guests);
            }
        }
        if guests.pending.is_empty() && guests.guest_sids.is_empty() {
            continue;
        }
        let Some(logged_on) = crate::platform::logged_on_sids() else {
            log::debug!("guest accounts: can't tell who is logged on; no wiping now");
            continue;
        };
        let now = Instant::now();
        if guests.pending.iter().chain(&guests.guest_sids).any(|sid| was_on.contains(sid) && !logged_on.contains(sid)) {
            next_pass = next_pass.min(now + AFTER_LOGOFF);
        }
        was_on = logged_on;
        if now >= next_pass {
            if pending::wipe_pass(&mut guests, &was_on, crate::platform::delete_profile, &mut reported) {
                save(&guests);
            }
            if !guests.guest_sids.is_empty() {
                if let Some(installed) = crate::platform::installed_profile_sids() {
                    pending::wipe_known_guests(&guests, &installed, &was_on, crate::platform::delete_profile, &mut reported);
                }
            }
            next_pass = now + PASS_EVERY;
        }
    }
}
