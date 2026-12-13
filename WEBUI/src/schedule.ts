// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// Whether a schedule is on at a given moment: the same rule as schedule_active() in
// server/smp/core/policy.py. Windows are {days: [0..6] (0 = Monday), start, end: "HH:MM"}
// in the schedule's own timezone; a window may cross midnight (start > end, e.g.
// 22:00-06:00), and then it belongs to the day it starts on.

interface ScheduleLike {
  timezone: string
  windows: Record<string, unknown>[]
}

const WEEKDAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun']

function hhmm(s: unknown): number | null {
  const m = typeof s === 'string' ? /^(\d{1,2}):(\d{2})$/.exec(s) : null
  return m ? Number(m[1]) * 3600 + Number(m[2]) * 60 : null
}

/** The weekday (0 = Monday) and the second of the day at `at` in `timezone`. */
function localTime(at: number, timezone: string): { wd: number; sec: number } | null {
  try {
    const parts = new Intl.DateTimeFormat('en-US', {
      timeZone: timezone,
      weekday: 'short',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hourCycle: 'h23',
    }).formatToParts(at)
    const part = (type: string) => parts.find((p) => p.type === type)?.value ?? ''
    const wd = WEEKDAYS.indexOf(part('weekday'))
    if (wd < 0) return null
    return { wd, sec: (Number(part('hour')) % 24) * 3600 + Number(part('minute')) * 60 + Number(part('second')) }
  } catch {
    return null // a timezone this browser doesn't know
  }
}

export function scheduleActive(schedule: ScheduleLike, at: number): boolean {
  const local = localTime(at, schedule.timezone)
  if (!local) return false
  const { wd, sec } = local
  for (const w of schedule.windows) {
    const days = Array.isArray(w.days) ? (w.days as number[]) : []
    const start = hhmm(w.start)
    const end = hhmm(w.end)
    if (start === null || end === null) continue
    if (start < end) {
      if (days.includes(wd) && start <= sec && sec < end) return true
    } else if ((days.includes(wd) && sec >= start) || (days.includes((wd + 6) % 7) && sec < end)) {
      return true
    }
  }
  return false
}
