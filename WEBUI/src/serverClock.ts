// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// The server's clock, as far as the browser can tell. Times like a device's last_seen_at
// are the server's: compared with this computer's clock, a PC looked offline whenever
// that clock was more than 90 s fast (and offline PCs online when it was slow). Every API
// answer carries the server's time in its Date header; the difference is kept here.
let skewMs = 0

/** Note the server's time from an API answer (its Date header, to the second). */
export function noteServerDate(date: string | null): void {
  const at = date ? Date.parse(date) : NaN
  if (!Number.isNaN(at)) skewMs = at - Date.now()
}

/** Now, by the server's clock (ms since the epoch). Within a second or so. */
export function serverNow(): number {
  return Date.now() + skewMs
}
