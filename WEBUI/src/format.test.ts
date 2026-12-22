import { afterEach, describe, expect, it } from 'vitest'
import { locale } from './i18n'
import { clock, describeWindows, fmtBytes, fmtClock, fmtDate, fmtDay, fmtTime, groupLabels, parseClock, parseDay, placeLabels, roleScopeName, roomLabels, targetApplies } from './format'

describe('targetApplies', () => {
  it('computer policies reach rooms, devices and the whole school only', () => {
    for (const kind of ['dns', 'agentdns', 'classroom', 'tunnel', 'domainjoin']) {
      expect(targetApplies(kind, 'group')).toBe(false)
      expect(targetApplies(kind, 'user')).toBe(false)
      expect(targetApplies(kind, 'room')).toBe(true)
      expect(targetApplies(kind, 'device')).toBe(true)
      expect(targetApplies(kind, 'org')).toBe(true)
    }
  })

  it('other kinds and an unchosen policy keep every target', () => {
    expect(targetApplies('software', 'group')).toBe(true)
    expect(targetApplies(undefined, 'user')).toBe(true)
  })
})

describe('room and class labels', () => {
  const rooms = [
    { id: 'r1', name: 'Lab 1', building: 'Main' },
    { id: 'r2', name: 'lab 1', building: 'Annex' },
    { id: 'r3', name: 'Gym', building: 'Main' },
    { id: 'r4', name: 'Lab 1', building: '' },
  ]

  it('names the building only where a name repeats (case and accent form ignored)', () => {
    const labels = roomLabels(rooms)
    expect(labels.get('r1')).toBe('Lab 1 (Main)')
    expect(labels.get('r2')).toBe('lab 1 (Annex)')
    expect(labels.get('r3')).toBe('Gym')
    expect(labels.get('r4')).toBe('Lab 1') // no building: the plain name
    const nfd = placeLabels([{ id: 'a', name: 'Kör', p: 'A' }, { id: 'b', name: 'Ko\u0308r', p: 'B' }], (x) => x.p)
    expect([...nfd.values()]).toEqual(['Kör (A)', 'Ko\u0308r (B)'])
  })

  it('names a class by its buildings, the ones the caller may read', () => {
    const buildings = [
      { id: 'b1', name: 'Main' },
      { id: 'b2', name: 'Annex' },
    ]
    const labels = groupLabels(
      [
        { id: 'g1', name: '10.B', building_ids: ['b1'] },
        { id: 'g2', name: '10.B', building_ids: ['b1', 'b2', 'unknown'] },
        { id: 'g3', name: '9.A', building_ids: ['b2'] },
        { id: 'g4', name: '10.b', building_ids: ['unknown'] },
      ],
      buildings,
    )
    expect(Object.fromEntries(labels)).toEqual({ g1: '10.B (Main)', g2: '10.B (Annex, Main)', g3: '9.A', g4: '10.b' })
  })

  it('a role scoped to a room says which building it is in when needed', () => {
    expect(roleScopeName({ room_id: 'r2' }, [], rooms)).toBe('lab 1 (Annex)')
    expect(roleScopeName({ room_id: 'r3' }, [], rooms)).toBe('Gym')
    expect(roleScopeName({ room_id: 'gone' }, [], rooms)).toBe('')
    expect(roleScopeName({ building_id: 'b' }, [{ id: 'b', name: 'Main' }], rooms)).toBe('Main')
  })
})

describe('fmtBytes', () => {
  afterEach(() => {
    locale.value = 'hu'
  })

  it('writes sizes in the UI language', () => {
    locale.value = 'en'
    expect(fmtBytes(0)).toBe('0 B')
    expect(fmtBytes(512)).toBe('512 B')
    expect(fmtBytes(1536)).toBe('1.5 KB')
    expect(fmtBytes(500 * 1024 ** 2)).toBe('500 MB')
    expect(fmtBytes(25 * 1024 ** 2)).toBe('25 MB')
    locale.value = 'hu'
    expect(fmtBytes(1536)).toBe('1,5 KB')
  })
})

describe('date and time choice', () => {
  afterEach(() => Object.assign(clock, { date: 'ymd', time: '24h' }))

  it('writes a day in the three orders', () => {
    expect(fmtDay('2026-12-22')).toBe('2026-12-22')
    clock.date = 'dmy'
    expect(fmtDay('2026-12-22')).toBe('22.12.2026')
    expect(fmtDay(new Date(2026, 0, 5))).toBe('05.01.2026')
    clock.date = 'mdy'
    expect(fmtDay('2026-12-22')).toBe('12/22/2026')
  })

  it('writes a time in 24 or 12 hours (AM/PM literal)', () => {
    expect(fmtClock('14:05')).toBe('14:05')
    expect(fmtClock(new Date(2026, 11, 22, 9, 3, 7), true)).toBe('09:03:07')
    clock.time = '12h'
    expect(fmtClock('14:05')).toBe('02:05 PM')
    expect(fmtClock('00:30')).toBe('12:30 AM')
    expect(fmtClock('12:00')).toBe('12:00 PM')
    expect(fmtTime(new Date(2026, 11, 22, 14, 5, 9))).toBe('02:05:09 PM')
  })

  it('puts them together in fmtDate and describeWindows', () => {
    clock.date = 'dmy'
    clock.time = '12h'
    expect(fmtDate(new Date(2026, 11, 22, 14, 31).toISOString())).toBe('22.12.2026 02:31 PM')
    expect(fmtDate(null)).toBe('–')
    expect(describeWindows([{ days: [], start: '08:00', end: '15:30' }])).toBe(' 08:00 AM–03:30 PM')
  })

  it('reads a typed day by the chosen order and refuses a day that does not exist', () => {
    expect(parseDay('2026-12-22')).toBe('2026-12-22')
    expect(parseDay('2026-02-30')).toBeNull()
    clock.date = 'dmy'
    expect(parseDay('22.12.2026')).toBe('2026-12-22')
    expect(parseDay('2.1.2026')).toBe('2026-01-02')
    expect(parseDay('2026-12-22')).toBeNull()
    expect(parseDay('31.04.2026')).toBeNull()
    clock.date = 'mdy'
    expect(parseDay('12/22/2026')).toBe('2026-12-22')
    expect(parseDay('22/12/2026')).toBeNull()
    expect(parseDay('')).toBeNull()
    expect(parseDay('12/22/26')).toBeNull()
  })

  it('reads a typed time in the usual spellings', () => {
    for (const [text, want] of [
      ['14:05', '14:05'], ['14.05', '14:05'], ['1405', '14:05'], ['2:05 pm', '14:05'], ['2:05PM', '14:05'],
      ['2pm', '14:00'], ['12 am', '00:00'], ['12 pm', '12:00'], ['12:30 a.m.', '00:30'], ['9', '09:00'], ['0:00', '00:00'],
    ] as const) expect(parseClock(text), text).toBe(want)
    for (const text of ['', '24:00', '14:60', '13pm', '0am', 'noon', '2:5', '14:05 pm']) expect(parseClock(text), text).toBeNull()
  })

  it('round-trips what it writes', () => {
    for (const time of ['24h', '12h'] as const) {
      clock.time = time
      for (const v of ['00:00', '00:59', '11:59', '12:00', '13:00', '23:59']) expect(parseClock(fmtClock(v))).toBe(v)
    }
    for (const date of ['ymd', 'dmy', 'mdy'] as const) {
      clock.date = date
      expect(parseDay(fmtDay('2026-12-22'))).toBe('2026-12-22')
    }
  })
})
