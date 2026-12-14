// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// The schedule rule of server/smp/core/policy.py (schedule_active), in the browser.
import { describe, expect, it } from 'vitest'
import { scheduleActive } from './schedule'

const lessons = { timezone: 'Europe/Budapest', windows: [{ days: [0, 1, 2, 3, 4], start: '08:00', end: '16:00' }] }
const night = { timezone: 'Europe/Budapest', windows: [{ days: [4], start: '22:00', end: '06:00' }] } // Friday night

// 2026-12-14 is a Monday; Budapest is UTC+1 in December.
const at = (iso: string) => Date.parse(iso)

describe('scheduleActive', () => {
  it('is on inside a window, in the schedule timezone', () => {
    expect(scheduleActive(lessons, at('2026-12-14T07:00:00Z'))).toBe(true) // Mon 08:00 local
    expect(scheduleActive(lessons, at('2026-12-14T06:59:59Z'))).toBe(false) // Mon 07:59:59
    expect(scheduleActive(lessons, at('2026-12-14T15:00:00Z'))).toBe(false) // Mon 16:00: end is exclusive
    expect(scheduleActive(lessons, at('2026-12-14T22:00:00Z'))).toBe(false) // Mon 23:00 at night
    expect(scheduleActive(lessons, at('2026-12-19T10:00:00Z'))).toBe(false) // Saturday
  })

  it('lets a window cross midnight, belonging to the day it starts on', () => {
    expect(scheduleActive(night, at('2026-12-18T21:30:00Z'))).toBe(true) // Fri 22:30
    expect(scheduleActive(night, at('2026-12-19T04:00:00Z'))).toBe(true) // Sat 05:00
    expect(scheduleActive(night, at('2026-12-19T05:00:00Z'))).toBe(false) // Sat 06:00
    expect(scheduleActive(night, at('2026-12-14T04:00:00Z'))).toBe(false) // Mon 05:00 (Sunday night isn't in it)
  })

  it('is off for an unknown timezone or a schedule without windows', () => {
    expect(scheduleActive({ timezone: 'Nowhere/Else', windows: lessons.windows }, at('2026-12-14T09:00:00Z'))).toBe(false)
    expect(scheduleActive({ timezone: 'UTC', windows: [] }, at('2026-12-14T09:00:00Z'))).toBe(false)
  })
})
