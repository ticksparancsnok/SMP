// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! The "software" section of the config, as the server's software module sends it
//! (server/smp/modules/software/__init__.py, agent_entry):
//!
//!   {"packages": [{"id": "...", "name": "7-Zip", "version": "24.08", "action": "install",
//!                  "kind": "msi", "file_name": "7z2408-x64.msi", "size": 1594368,
//!                  "sha256": "...", "url": "/api/v1/software/agent/packages/<id>",
//!                  "install_args": "", "uninstall_command": "",
//!                  "detection": {"type": "msi", "product_code": null},
//!                  "file_product_code": "{23170F69-40C1-2702-2408-000001000000}",
//!                  "reboot": "never", "success_codes": [], "timeout_s": 3600}],
//!    "status_path": "/api/v1/software/agent/status", "spread_s": 120, "reboot_warning_s": 300}
//!
//! The server already checked all of this; the agent checks the shape again anyway,
//! because it runs what it gets as SYSTEM: a package that doesn't look right is
//! skipped, never half-understood. It is logged, and reported to SMP as failed with the
//! reason (when its id is one SMP can take a report for), so it doesn't show as pending.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Largest installer we download (the server allows 8 GiB by default).
pub const MAX_SIZE: u64 = 16 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SoftwareConfig {
    pub packages: Vec<Package>,
    pub status_path: String,
    #[serde(default)]
    pub spread_s: u64,
    #[serde(default)]
    pub reboot_warning_s: u64,
    /// The packages dropped because they don't look right (reported as failed).
    #[serde(skip)]
    pub skipped: Vec<Skipped>,
}

/// A package this agent won't touch, and why.
#[derive(Debug, Clone, PartialEq)]
pub struct Skipped {
    pub id: String,
    /// The file it is about, if it is a valid SHA-256.
    pub sha256: Option<String>,
    pub action: Action,
    pub why: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Install,
    Remove,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Msi,
    Exe,
}

impl Kind {
    /// The file extension the downloaded installer gets (Windows looks at it).
    pub fn extension(self) -> &'static str {
        match self {
            Kind::Msi => "msi",
            Kind::Exe => "exe",
        }
    }
}

/// When to restart the computer after installing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reboot {
    /// Never; a restart the installer asks for is only reported (reboot_pending).
    Never,
    /// When the installer says it's needed (exit code 3010 or 1641).
    IfRequired,
    /// Always, after a successful installation.
    Always,
}

/// How to tell whether the program is installed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Detection {
    /// Windows Installer knows this product code. None: read it from the .msi file.
    Msi { product_code: Option<String> },
    /// This key under HKEY_LOCAL_MACHINE exists (64- or 32-bit view); with `value`,
    /// that value exists; with `equals` too, its data is exactly that; with `at_least`
    /// instead, its data is a version at least that one (plan::version_at_least), so a
    /// program that updated itself to a newer version still counts as installed.
    Registry {
        key: String,
        value: Option<String>,
        equals: Option<String>,
        /// Left out of the JSON when unset: the package's fingerprint (mod.rs, recipe)
        /// stays what it was before this rule existed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        at_least: Option<String>,
    },
    /// This file exists (%VARIABLES% are expanded); with `min_version`, its version (the
    /// file version in its version resource, as Explorer's Details tab shows it) is at least
    /// that one (plan::file_rule_matches), so an older copy someone put there by hand isn't
    /// taken as the package. An agent from before `min_version` ignores it: file exists.
    File {
        path: String,
        /// Left out of the JSON when unset: the package's fingerprint (mod.rs, recipe)
        /// stays what it was before this rule existed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_version: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Package {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub version: String,
    pub action: Action,
    pub kind: Kind,
    pub size: u64,
    pub sha256: String,
    pub url: String,
    #[serde(default)]
    pub install_args: String,
    #[serde(default)]
    pub uninstall_command: String,
    pub detection: Detection,
    /// .msi: the file's ProductCode as SMP read it at upload (None: an older server, or SMP
    /// couldn't read it: then it's read from the downloaded file, as before). Known without
    /// the file, so a computer asked to remove the package (or one that hasn't got it) doesn't
    /// download the whole installer just for it. Not a detection rule: an older file's code we
    /// recorded is still looked for too. Left out of the JSON when unset: the package's
    /// fingerprint (mod.rs, recipe) stays what it was before SMP sent it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_product_code: Option<String>,
    pub reboot: Reboot,
    #[serde(default)]
    pub success_codes: Vec<i64>,
    pub timeout_s: u64,
}

impl Package {
    /// "7-Zip 24.08" for logs and messages.
    pub fn label(&self) -> String {
        if self.version.is_empty() {
            self.name.clone()
        } else {
            format!("{} {}", self.name, self.version)
        }
    }

    /// Why we won't touch this package, or None if it looks right.
    fn problem(&self) -> Option<&'static str> {
        let one_line = |s: &str| !s.chars().any(char::is_control);
        if !self.url.starts_with("/api/v1/software/agent/packages/") || self.url.contains("..") {
            return Some("not a download from SMP's software module");
        }
        if !hex64(&self.sha256) {
            return Some("no valid SHA-256");
        }
        if self.size == 0 || self.size > MAX_SIZE {
            return Some("an impossible size");
        }
        if !self.id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') || self.id.is_empty() || self.id.len() > 36 {
            return Some("an invalid id"); // it becomes part of file names
        }
        if !one_line(&self.install_args) || !one_line(&self.uninstall_command) {
            return Some("a command line with control characters");
        }
        if self.kind == Kind::Exe && matches!(self.detection, Detection::Msi { .. }) {
            return Some("a product code rule for a program that isn't an .msi");
        }
        if self.file_product_code.as_deref().is_some_and(|c| !guid_like(c)) {
            return Some("an invalid product code"); // it becomes part of msiexec's command line
        }
        if self.action == Action::Remove && self.kind == Kind::Exe && self.uninstall_command.trim().is_empty() {
            return Some("to be removed, but without an uninstall command");
        }
        None
    }
}

fn hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// A product code: {8-4-4-4-12 hex digits}.
fn guid_like(code: &str) -> bool {
    code.len() == 38 && code.starts_with('{') && code.ends_with('}') && uuid_like(&code[1..37])
}

/// A UUID as SMP writes package ids (8-4-4-4-12 hex digits): only for those can a report be sent.
fn uuid_like(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_hexdigit() })
}

impl SoftwareConfig {
    /// From the "software" section; None when there is none (nothing assigned: stay idle,
    /// and leave every program where it is). Packages that don't look right are dropped.
    pub fn from_section(section: Option<&Value>) -> Option<Self> {
        let section = section?;
        let mut config: Self = match serde_json::from_value(section.clone()) {
            Ok(c) => c,
            Err(e) => {
                log::warn!("software: ignoring a config this agent can't read: {e}");
                return None;
            }
        };
        if !config.status_path.starts_with("/api/") {
            log::warn!("software: ignoring a config with status path {:?}", config.status_path);
            return None;
        }
        let mut skipped = Vec::new();
        config.packages.retain(|p| match p.problem() {
            None => true,
            Some(why) => {
                log::warn!("software: skipping package {} ({:?}): {why}", p.label(), p.id);
                if uuid_like(&p.id) {
                    let sha256 = hex64(&p.sha256).then(|| p.sha256.clone());
                    skipped.push(Skipped { id: p.id.clone(), sha256, action: p.action, why });
                }
                false
            }
        });
        config.skipped = skipped;
        config.spread_s = config.spread_s.min(3600);
        config.reboot_warning_s = config.reboot_warning_s.min(3600);
        for p in &mut config.packages {
            p.timeout_s = p.timeout_s.clamp(60, 6 * 3600);
        }
        Some(config)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn package(name: &str, action: &str, kind: &str) -> Value {
        serde_json::json!({
            "id": "0b3e3c8e-5f0e-4a43-9a51-5f7f1b2c0a11", "name": name, "version": "1.0", "action": action,
            "kind": kind, "file_name": format!("x.{kind}"), "size": 1000, "sha256": "ab".repeat(32),
            "url": "/api/v1/software/agent/packages/0b3e3c8e-5f0e-4a43-9a51-5f7f1b2c0a11",
            "install_args": "/S", "uninstall_command": "", "detection": {"type": "msi", "product_code": null},
            "reboot": "if_required", "success_codes": [], "timeout_s": 3600
        })
    }

    pub fn section(packages: Vec<Value>) -> Value {
        serde_json::json!({"packages": packages, "status_path": "/api/v1/software/agent/status",
                           "spread_s": 120, "reboot_warning_s": 300})
    }

    #[test]
    fn reads_the_servers_section() {
        let config = SoftwareConfig::from_section(Some(&section(vec![package("7-Zip", "install", "msi")]))).unwrap();
        let p = &config.packages[0];
        assert_eq!((p.action, p.kind, p.reboot), (Action::Install, Kind::Msi, Reboot::IfRequired));
        assert_eq!(p.detection, Detection::Msi { product_code: None });
        assert_eq!(p.file_product_code, None, "an older server doesn't send it");
        assert_eq!(p.label(), "7-Zip 1.0");
        assert_eq!(SoftwareConfig::from_section(None), None);
        assert_eq!(SoftwareConfig::from_section(Some(&serde_json::json!({"x": 1}))), None);
    }

    #[test]
    fn packages_that_dont_look_right_are_skipped() {
        let mut bad = vec![];
        for (field, value) in [
            ("url", serde_json::json!("https://evil.example/x.msi")),
            ("url", serde_json::json!("/api/v1/software/agent/packages/../../x")),
            ("sha256", serde_json::json!("short")),
            ("size", serde_json::json!(0)),
            ("id", serde_json::json!("..\\..\\windows")),
            ("install_args", serde_json::json!("/S\r\ndel x")),
        ] {
            let mut p = package("bad", "install", "msi");
            p[field] = value;
            bad.push(p);
        }
        let mut exe_without_uninstall = package("bad", "remove", "exe");
        exe_without_uninstall["detection"] = serde_json::json!({"type": "file", "path": "C:\\x.exe"});
        bad.push(exe_without_uninstall);
        bad.push(package("good", "install", "msi"));
        let config = SoftwareConfig::from_section(Some(&section(bad))).unwrap();
        assert_eq!(config.packages.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["good"]);
        // all but the one with the bad id are kept to be reported as failed
        assert_eq!(config.skipped.len(), 6);
        assert!(config.skipped.iter().all(|s| s.id == "0b3e3c8e-5f0e-4a43-9a51-5f7f1b2c0a11"));
        assert_eq!(config.skipped[2].sha256, None, "not a valid SHA-256: no file named");
        assert_eq!(config.skipped[5].why, "to be removed, but without an uninstall command");
        assert_eq!(config.skipped[5].action, Action::Remove);
    }

    #[test]
    fn arguments_with_any_control_character_are_skipped_and_kept_for_the_report() {
        // C1 controls (U+0080-U+009F, e.g. U+0085 "next line" pasted from a document) too
        for args in ["/S\u{85}/D", "/S\u{9b}x", "a\tb"] {
            let mut p = package("Tool", "install", "msi");
            p["install_args"] = args.into();
            let config = SoftwareConfig::from_section(Some(&section(vec![p]))).unwrap();
            assert!(config.packages.is_empty(), "{args:?}");
            assert_eq!(config.skipped[0].why, "a command line with control characters");
            assert_eq!(config.skipped[0].sha256.as_deref(), Some("ab".repeat(32).as_str()));
        }
        assert!(uuid_like("0b3e3c8e-5f0e-4a43-9a51-5f7f1b2c0a11"));
        assert!(!uuid_like("0b3e3c8e5f0e4a439a515f7f1b2c0a11----") && !uuid_like("..\\..\\windows") && !uuid_like(""));
    }

    #[test]
    fn the_files_product_code_from_smp() {
        let code = "{23170F69-40C1-2702-2408-000001000000}";
        let mut with = package("7-Zip", "remove", "msi");
        with["file_product_code"] = code.into();
        let mut bad = package("7-Zip", "remove", "msi");
        bad["file_product_code"] = "{23170F69-40C1-2702-2408-000001000000} /qn REBOOT=Force".into();
        let mut null = package("7-Zip", "remove", "msi");
        null["file_product_code"] = Value::Null;
        let config = SoftwareConfig::from_section(Some(&section(vec![with, bad, null.clone()]))).unwrap();
        assert_eq!(config.packages.len(), 2);
        assert_eq!(config.packages[0].file_product_code.as_deref(), Some(code));
        assert_eq!(config.skipped[0].why, "an invalid product code");
        // unset: written as before it existed (the fingerprint of a package doesn't change)
        let written = serde_json::to_value(&config.packages[1]).unwrap();
        assert!(written.get("file_product_code").is_none());
        assert!(guid_like(code) && !guid_like("23170F69-40C1-2702-2408-000001000000") && !guid_like("{x}"));
    }

    #[test]
    fn detection_rules() {
        let parse = |v: Value| serde_json::from_value::<Detection>(v).unwrap();
        assert_eq!(
            parse(serde_json::json!({"type": "registry", "key": "HKLM\\SOFTWARE\\X", "value": "V", "equals": "1"})),
            Detection::Registry { key: "HKLM\\SOFTWARE\\X".into(), value: Some("V".into()), equals: Some("1".into()), at_least: None }
        );
        assert_eq!(
            parse(serde_json::json!({"type": "registry", "key": "HKLM\\X", "value": "DisplayVersion", "at_least": "24.08"})),
            Detection::Registry { key: "HKLM\\X".into(), value: Some("DisplayVersion".into()), equals: None, at_least: Some("24.08".into()) }
        );
        // an older server's rule (no at_least) reads, and writes back, exactly as before
        let old = serde_json::json!({"type": "registry", "key": "HKLM\\X", "value": "V", "equals": null});
        assert_eq!(serde_json::to_value(parse(old.clone())).unwrap(), old);
        assert_eq!(
            parse(serde_json::json!({"type": "file", "path": "%ProgramFiles%\\X\\x.exe"})),
            Detection::File { path: "%ProgramFiles%\\X\\x.exe".into(), min_version: None }
        );
        assert_eq!(
            parse(serde_json::json!({"type": "file", "path": "C:\\X\\x.exe", "min_version": "3.0.21"})),
            Detection::File { path: "C:\\X\\x.exe".into(), min_version: Some("3.0.21".into()) }
        );
        // a file rule without min_version (absent or null) writes back exactly as before
        let old = serde_json::json!({"type": "file", "path": "C:\\X\\x.exe"});
        assert_eq!(serde_json::to_value(parse(old.clone())).unwrap(), old);
        let null = serde_json::json!({"type": "file", "path": "C:\\X\\x.exe", "min_version": null});
        assert_eq!(serde_json::to_value(parse(null)).unwrap(), old);
    }
}
