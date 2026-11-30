// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Platform-independent agent core (unit-tested on Linux).
pub mod api;
pub mod capability;
pub mod identity;
pub mod presence;
pub mod route;
pub mod runner;
pub mod session_guard;
pub mod state;
pub mod sysinfo;
pub mod tls;
pub mod update;
pub mod watchdog;
