// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

//! Waiting for a socket without losing what arrives.

use std::io;
use std::os::windows::io::AsRawSocket;
use std::time::Duration;

use windows::Win32::Networking::WinSock::{WSAPoll, POLLRDNORM, SOCKET, WSAPOLLFD};

/// Wait until `socket` has something to read (data, the end, or an error), at most `timeout`; Err(TimedOut) if not.
/// Call it before a read with a read timeout: when that timeout expires Windows cancels the read, and a datagram that
/// arrives at that moment is sometimes lost with it (the read then fails with 997, WSA_IO_PENDING; seen on Windows 11).
/// Waiting here takes nothing off the socket.
pub fn wait_readable(socket: &impl AsRawSocket, timeout: Duration) -> io::Result<()> {
    let mut fds = [WSAPOLLFD { fd: SOCKET(socket.as_raw_socket() as usize), events: POLLRDNORM, revents: Default::default() }];
    let ms = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX).max(1);
    // SAFETY: one entry, ours; the socket is open as long as `socket` is borrowed.
    match unsafe { WSAPoll(fds.as_mut_ptr(), 1, ms) } {
        0 => Err(io::ErrorKind::TimedOut.into()),
        n if n < 0 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}
