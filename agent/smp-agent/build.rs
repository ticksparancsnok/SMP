// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Compiles the agent's version in from Version.toml (the repository root; the only
//! place SMP's versions are written): `env!("SMP_AGENT_VERSION")` = `[agent] version`.
//! SMP_VERSION_FILE overrides where the file is.
//!
//! It also sets the `smp_wintun` cfg when `vendor/wintun/wintun.dll` exists (put there by
//! tools/fetch-wintun.sh, never committed): platform/win/tunnel.rs then embeds it with
//! include_bytes!. Without the file the agent builds as before, minus the tunnel's adapter.
//!
//! The server this agent is built for: `SMP_AGENT_SERVER` (install.sh writes it into .env, compose
//! passes it as a build argument) becomes `SMP_DEFAULT_SERVER`, empty when unset; core/api.rs
//! `built_for_server()` reads it.
//!
//! On Windows targets it also compiles assets/smp.rc (the SMP icon and the manifest) with
//! windres and links it in, so Explorer, the window and the Start-menu entry have the icon.
//!
//! Cargo.toml has no version of its own (Cargo then uses 0.0.0 internally; the crate is
//! never published). Line-based reading, like tools/version.sh, so no TOML crate is needed:
//! keep `version = "..."` on one line under `[agent]`.

use std::path::PathBuf;
use std::{env, fs};

fn main() {
    println!("cargo:rerun-if-env-changed=SMP_VERSION_FILE");
    let path = match env::var_os("SMP_VERSION_FILE") {
        Some(p) => PathBuf::from(p),
        // agent/smp-agent -> repository root
        None => PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("set by cargo")).join("../../Version.toml"),
    };
    println!("cargo:rerun-if-changed={}", path.display());

    let text = fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "can't read {} ({e}): the agent's version comes from Version.toml in the SMP \
             repository root; build inside the repository or set SMP_VERSION_FILE",
            path.display()
        )
    });
    let version = agent_version(&text)
        .unwrap_or_else(|| panic!("{}: no `version = \"...\"` under [agent]", path.display()));
    // The server stores it in a 32-character column; Version.toml's own rules.
    assert!(
        !version.is_empty() && version.len() <= 32 && !version.contains(['"', '\\']),
        "{}: [agent] version {version:?} is not like \"1.0.3\" or \"1.0.3 A\"",
        path.display()
    );
    println!("cargo:rustc-env=SMP_AGENT_VERSION={version}");

    // The address of the server this agent is built for (see the header). Not secret; it goes
    // into the exe as plain text, so refuse anything that can't be part of an address.
    println!("cargo:rerun-if-env-changed=SMP_AGENT_SERVER");
    let server = env::var("SMP_AGENT_SERVER").unwrap_or_default();
    let server = server.trim();
    assert!(
        !server.contains(|c: char| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '\\')),
        "SMP_AGENT_SERVER {server:?} is not like \"192.168.1.10\" or \"smp.school.example:8443\""
    );
    println!("cargo:rustc-env=SMP_DEFAULT_SERVER={server}");

    if env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "windows") {
        embed_resources();
    }

    // The prebuilt Wintun driver DLL (see the header above, and THIRD-PARTY.md).
    println!("cargo:rustc-check-cfg=cfg(smp_wintun)");
    let wintun = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("set by cargo")).join("vendor/wintun/wintun.dll");
    println!("cargo:rerun-if-changed={}", wintun.display());
    if wintun.is_file() {
        println!("cargo:rustc-cfg=smp_wintun");
    } else if env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "windows") {
        println!("cargo:warning=vendor/wintun/wintun.dll not found: this agent has no tunnel adapter (run tools/fetch-wintun.sh first)");
    }
}

/// The icon and the manifest: assets/smp.rc -> an object file with windres (mingw's binutils, which
/// the build images have with the linker), linked into every binary of this crate.
fn embed_resources() {
    let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("set by cargo"));
    let assets = manifest_dir.join("assets");
    for file in ["smp.rc", "smp.ico", "smp.manifest"] {
        println!("cargo:rerun-if-changed={}", assets.join(file).display());
    }
    println!("cargo:rerun-if-env-changed=WINDRES");
    let windres = env::var("WINDRES").unwrap_or_else(|_| "x86_64-w64-mingw32-windres".to_string());
    let object = PathBuf::from(env::var_os("OUT_DIR").expect("set by cargo")).join("smp-resources.o");
    let status = std::process::Command::new(&windres)
        .current_dir(&assets) // the .rc names its files relative to itself
        .args(["--input", "smp.rc", "--output-format=coff", "--output"])
        .arg(&object)
        .status()
        .unwrap_or_else(|e| {
            panic!(
                "can't run {windres} ({e}): the Windows agent's icon and manifest are compiled with windres, which comes \
                 with mingw (apt: binutils-mingw-w64-x86-64, a dependency of gcc-mingw-w64-x86-64); set WINDRES to its path"
            )
        });
    assert!(status.success(), "{windres} failed on assets/smp.rc");
    println!("cargo:rustc-link-arg={}", object.display());
}

/// `version = "..."` of the `[agent]` section; a comment may follow the header.
fn agent_version(text: &str) -> Option<&str> {
    let mut in_agent = false;
    for line in text.lines().map(str::trim) {
        if let Some(header) = line.strip_prefix('[') {
            in_agent = header.split(']').next().map(str::trim) == Some("agent");
        } else if in_agent {
            if let Some(value) = line.strip_prefix("version").map(str::trim_start).and_then(|r| r.strip_prefix('=')) {
                return value.trim().strip_prefix('"')?.split('"').next();
            }
        }
    }
    None
}
