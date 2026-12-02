// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Screen monitoring: send pictures of the screen while a teacher watches the room.
//!
//! The server decides everything, in the config section "classroom" (the server
//! module's name). Example while the room is watched:
//!
//!   {"active": true, "interval_s": 5, "width": 480, "quality": 60,
//!    "detail": false, "detail_width": 1600, "detail_interval_s": 2,
//!    "upload_path": "/api/v1/classroom/frames"}
//!
//! and {"active": false} otherwise: then nothing is captured or sent at all.
//! "detail" is true only for the one PC a teacher enlarged; it then also sends a
//! bigger picture, more often.
//!
//! Session guard (core/session_guard.rs): the section may also say which user the
//! decision was made for, `"session_user": "anna"`. While somebody else is logged in
//! (checked right before every capture) nothing is captured or sent: a teacher who just
//! logged on to a watched PC isn't watched in the second or two before the server's new
//! config arrives. No `session_user`: as always.
//!
//! Bandwidth (schools often have 100 Mbps): a 480 px thumbnail is ~15-40 KB, so a
//! watched room of 30 PCs at 5 s is about 1-2 Mbit/s. A screen that didn't change
//! (a test, a document) is confirmed with an empty request instead of the picture.
//!
//! Threads: `apply_config` (called by the main loop) only sends the new config over a
//! channel; a worker thread does the capturing and uploading, so a slow upload never
//! delays heartbeats.

pub mod encode;
pub mod source;

use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::Value;

use crate::core::api::{ApiError, Client, FrameUpload};
use crate::core::capability::Capability;
use crate::core::session_guard::{self, SessionGuard};
use source::ScreenSource;

/// What the server asks for. Missing fields get safe defaults; numbers are clamped
/// so a wrong value can't flood the network.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default)]
pub struct ScreenConfig {
    pub active: bool,
    pub interval_s: u64,
    pub width: u32,
    pub quality: u8,
    pub detail: bool,
    pub detail_width: u32,
    pub detail_interval_s: u64,
    pub upload_path: String,
    /// The user the server's decision was made for (the session guard); None: any user.
    /// Read from the section by `from_section` (a wrong type must not spoil the rest).
    #[serde(skip)]
    pub session_user: Option<String>,
    /// The section's `staff_group_sid` (the guard's offline staff check), validated by `from_section`.
    #[serde(skip)]
    pub staff_group_sid: Option<String>,
}

impl Default for ScreenConfig {
    fn default() -> Self {
        Self {
            active: false,
            interval_s: 5,
            width: 480,
            quality: 60,
            detail: false,
            detail_width: 1600,
            detail_interval_s: 2,
            upload_path: "/api/v1/classroom/frames".into(),
            session_user: None,
            staff_group_sid: None,
        }
    }
}

impl ScreenConfig {
    pub fn from_section(section: Option<&Value>) -> Self {
        let mut c: Self = section.and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default();
        c.session_user = session_guard::session_user_of(section);
        c.staff_group_sid = session_guard::staff_group_sid_of(section);
        c.interval_s = c.interval_s.clamp(1, 300);
        c.detail_interval_s = c.detail_interval_s.clamp(1, 60);
        c.width = c.width.clamp(160, 1280);
        c.detail_width = c.detail_width.clamp(640, 3840);
        c.quality = c.quality.clamp(20, 95);
        if !c.upload_path.starts_with("/api/") {
            c.upload_path = Self::default().upload_path; // only ever upload to our own API
        }
        c
    }
}

enum Message {
    Config(ScreenConfig),
    Stop,
}

pub struct Screen {
    to_worker: Sender<Message>,
    worker: Option<JoinHandle<()>>,
}

impl Screen {
    pub fn new(client: Arc<Client>, source: Box<dyn ScreenSource>) -> Self {
        let (to_worker, inbox) = mpsc::channel();
        let worker = std::thread::Builder::new()
            .name("screen".into())
            .spawn(move || Worker::new(client, source, SessionGuard::real(Duration::ZERO)).run(inbox))
            .expect("starting the screen thread");
        Self { to_worker, worker: Some(worker) }
    }
}

impl Capability for Screen {
    fn name(&self) -> &'static str {
        "classroom"
    }

    fn apply_config(&mut self, section: Option<&Value>) {
        let _ = self.to_worker.send(Message::Config(ScreenConfig::from_section(section)));
    }

    fn stop(&mut self) {
        let _ = self.to_worker.send(Message::Stop);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// One kind of picture ("thumb" or "detail") with its own timer.
struct Stream {
    kind: &'static str,
    next: Instant,
    /// Hash of the last picture the server accepted (None: send a full picture).
    sent_hash: Option<u64>,
    last_error: Option<String>,
}

impl Stream {
    fn new(kind: &'static str) -> Self {
        Self { kind, next: Instant::now(), sent_hash: None, last_error: None }
    }

    fn reset(&mut self) {
        self.next = Instant::now();
        self.sent_hash = None;
    }
}

struct Worker {
    client: Arc<Client>,
    source: Box<dyn ScreenSource>,
    config: ScreenConfig,
    thumb: Stream,
    detail: Stream,
    guard: SessionGuard,
    /// Nothing is sent now because somebody else is logged in (to log it once).
    held: bool,
}

impl Worker {
    fn new(client: Arc<Client>, source: Box<dyn ScreenSource>, guard: SessionGuard) -> Self {
        let config = ScreenConfig::default();
        Self { client, source, config, thumb: Stream::new("thumb"), detail: Stream::new("detail"), guard, held: false }
    }

    fn run(mut self, inbox: Receiver<Message>) {
        self.source.set_indicator(false);
        loop {
            // Sleep until the next picture is due, or until a new config arrives.
            let wait = self.next_due().map(|due| due.saturating_duration_since(Instant::now()));
            let message = match wait {
                Some(wait) => inbox.recv_timeout(wait),
                None => inbox.recv().map_err(|_| RecvTimeoutError::Disconnected),
            };
            match message {
                Ok(Message::Config(config)) => self.reconfigure(config),
                Ok(Message::Stop) | Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => self.send_due(),
            }
        }
        self.source.set_indicator(false);
    }

    fn next_due(&self) -> Option<Instant> {
        match (self.config.active, self.config.detail) {
            (false, _) => None,
            (true, false) => Some(self.thumb.next),
            (true, true) => Some(self.thumb.next.min(self.detail.next)),
        }
    }

    fn reconfigure(&mut self, config: ScreenConfig) {
        if config == self.config {
            return;
        }
        if config.active != self.config.active {
            log::info!("screen monitoring {}", if config.active { "started" } else { "stopped" });
            self.source.set_indicator(config.active);
            self.thumb.reset(); // a viewer just arrived: send right away
        }
        if config.session_user != self.config.session_user {
            self.thumb.reset(); // the decision is for somebody else now: look at once
            self.detail.reset();
        }
        if config.detail && !self.config.detail {
            self.detail.reset(); // just enlarged: the big picture right away
        }
        self.config = config;
    }

    /// The session guard: is somebody else logged in than the user the config is for?
    fn held_off(&mut self) -> bool {
        let held = self.config.active && self.guard.holds_off_for(self.config.session_user.as_deref(), self.config.staff_group_sid.as_deref());
        if held != self.held {
            if held {
                log::info!("another user logged on than monitoring was meant for ({:?}): no pictures", self.config.session_user);
            } else if self.config.active {
                log::info!("monitoring applies to the logged-in user again");
                self.thumb.reset(); // like a viewer who just arrived: a full picture at once
                self.detail.reset();
            }
            self.held = held;
        }
        held
    }

    fn send_due(&mut self) {
        let held = self.held_off();
        let now = Instant::now(); // after held_off(), which may have made the pictures due
        let c = self.config.clone();
        if held {
            // Nothing captured, nothing sent; look again when the pictures are due again.
            if self.thumb.next <= now {
                self.thumb.next = now + Duration::from_secs(c.interval_s);
            }
            if c.detail && self.detail.next <= now {
                self.detail.next = now + Duration::from_secs(c.detail_interval_s);
            }
            return;
        }
        if c.active && self.thumb.next <= now {
            Self::send(&self.client, self.source.as_mut(), &mut self.thumb, &c.upload_path, c.width, c.quality);
            self.thumb.next = now + Duration::from_secs(c.interval_s);
        }
        if c.active && c.detail && self.detail.next <= now {
            Self::send(&self.client, self.source.as_mut(), &mut self.detail, &c.upload_path, c.detail_width, c.quality);
            self.detail.next = now + Duration::from_secs(c.detail_interval_s);
        }
    }

    fn send(client: &Client, source: &mut dyn ScreenSource, stream: &mut Stream, path: &str, width: u32, quality: u8) {
        let result = source.capture(width, quality).map_err(|e| format!("{e:#}")).and_then(|picture| {
            let same = stream.sent_hash == Some(picture.hash);
            let mut upload = FrameUpload {
                kind: stream.kind,
                session: None,
                jpeg: if same { None } else { Some(&picture.jpeg) },
                width: picture.width,
                height: picture.height,
                screen_width: picture.screen_width,
                screen_height: picture.screen_height,
            };
            let mut result = client.put_frame(path, &upload);
            if same && matches!(&result, Err(e) if e.code() == Some("classroom.need_frame")) {
                upload.jpeg = Some(&picture.jpeg); // the server lost it (restart): send it again
                result = client.put_frame(path, &upload);
            }
            match result {
                Ok(()) => {
                    log::debug!("{}: {}", stream.kind, if same { "unchanged".into() } else { format!("{} bytes", picture.jpeg.len()) });
                    stream.sent_hash = Some(picture.hash);
                    Ok(())
                }
                // Nobody watches any more; the new config is on its way. Not an error.
                Err(e) if e.code() == Some("classroom.not_watched") => Ok(()),
                Err(ApiError::Unauthorized) => Err("the server doesn't accept this device".into()),
                Err(e) => Err(e.to_string()),
            }
        });
        // Log a problem once, not every few seconds (e.g. a locked screen can't be captured).
        match result {
            Ok(()) if stream.last_error.is_some() => {
                log::info!("{}: sending pictures again", stream.kind);
                stream.last_error = None;
            }
            Err(e) if stream.last_error.as_ref() != Some(&e) => {
                log::warn!("{}: {e}", stream.kind);
                stream.last_error = Some(e);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_session_user_is_read_from_the_section() {
        let user = |section: Value| ScreenConfig::from_section(Some(&section));
        assert_eq!(user(json!({"active": true})).session_user, None, "an older server");
        assert_eq!(user(json!({"active": true, "session_user": null})).session_user, None);
        let c = user(json!({"active": true, "interval_s": 7, "session_user": "anna"}));
        assert_eq!((c.active, c.interval_s, c.session_user.as_deref()), (true, 7, Some("anna")));
        // a wrong type is no guard, and must not turn monitoring off either
        let c = user(json!({"active": true, "interval_s": 7, "session_user": 5}));
        assert_eq!((c.active, c.interval_s, c.session_user), (true, 7, None));
        assert_eq!(ScreenConfig::from_section(None).session_user, None);
    }

    /// Counts the captures it is asked for (they all fail: nothing needs to be sent).
    struct CountingSource(Arc<std::sync::Mutex<u32>>);
    impl ScreenSource for CountingSource {
        fn capture(&mut self, _: u32, _: u8) -> anyhow::Result<encode::Picture> {
            *self.0.lock().unwrap() += 1;
            anyhow::bail!("no screen in this test")
        }
        fn set_indicator(&mut self, _: bool) {}
    }

    fn worker(captures: &Arc<std::sync::Mutex<u32>>, console: &Arc<std::sync::Mutex<Option<String>>>) -> Worker {
        let client = Arc::new(Client::new("https://smp.example", crate::core::identity::Identity::generate(), None));
        let console = console.clone();
        let guard = SessionGuard::new(Box::new(move || console.lock().unwrap().clone()), Duration::ZERO);
        Worker::new(client, Box::new(CountingSource(captures.clone())), guard)
    }

    #[test]
    fn nothing_is_captured_while_somebody_else_is_logged_in() {
        let captures = Arc::new(std::sync::Mutex::new(0));
        let console = Arc::new(std::sync::Mutex::new(Some("bela".to_string())));
        let mut w = worker(&captures, &console);
        let config = |session_user: Option<&str>| {
            let mut c = ScreenConfig::from_section(Some(&json!({"active": true, "interval_s": 1})));
            c.session_user = session_user.map(str::to_string);
            c
        };

        w.reconfigure(config(Some("anna"))); // decided for anna, bela is logged in
        w.send_due();
        w.send_due();
        assert_eq!(*captures.lock().unwrap(), 0, "no capture, so no upload");
        assert!(w.next_due().unwrap() > Instant::now(), "and it doesn't spin");

        *console.lock().unwrap() = Some("Anna".into()); // anna is back: no new config needed
        w.thumb.next = Instant::now(); // (the next picture is due)
        w.send_due();
        assert_eq!(*captures.lock().unwrap(), 1);

        *console.lock().unwrap() = Some("bela".into());
        w.thumb.next = Instant::now();
        w.send_due();
        assert_eq!(*captures.lock().unwrap(), 1, "held again");

        // a config without session_user (an older server): as before, whoever is logged in
        w.reconfigure(config(None));
        w.send_due();
        assert_eq!(*captures.lock().unwrap(), 2);
    }

    #[test]
    fn config_from_the_server() {
        assert!(!ScreenConfig::from_section(None).active);
        assert!(!ScreenConfig::from_section(Some(&json!({"active": false}))).active);
        let c = ScreenConfig::from_section(Some(&json!({"active": true, "interval_s": 0, "width": 99999, "quality": 5})));
        assert!(c.active);
        assert_eq!((c.interval_s, c.width, c.quality), (1, 1280, 20)); // clamped
        let evil = ScreenConfig::from_section(Some(&json!({"active": true, "upload_path": "https://elsewhere/"})));
        assert_eq!(evil.upload_path, "/api/v1/classroom/frames");
    }
}
