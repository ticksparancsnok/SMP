// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// "Online" is decided by the server's clock (the Date of its answers), not this computer's.
import { afterEach, describe, expect, it, vi } from 'vitest'
import { isOnline } from './format'
import { noteServerDate } from './serverClock'

afterEach(() => {
  noteServerDate(new Date().toUTCString())
  vi.useRealTimers()
})

describe('isOnline', () => {
  it('uses the server clock when this computer is fast or slow', () => {
    vi.useFakeTimers({ now: Date.parse('2026-12-13T12:05:00Z') }) // 5 minutes fast
    const seen = '2026-12-13T12:00:00Z'
    expect(isOnline(seen)).toBe(false) // before any answer: this computer's clock
    noteServerDate('Sun, 13 Dec 2026 12:00:30 GMT')
    expect(isOnline(seen)).toBe(true)

    vi.setSystemTime(Date.parse('2026-12-13T11:55:00Z')) // 5 minutes slow
    noteServerDate('Sun, 13 Dec 2026 12:03:00 GMT')
    expect(isOnline(seen)).toBe(false)
  })

  it('ignores a missing or broken Date header', () => {
    noteServerDate(null)
    noteServerDate('soon')
    expect(isOnline(new Date().toISOString())).toBe(true)
  })
})
