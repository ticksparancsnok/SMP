import { afterEach, describe, expect, it } from 'vitest'
import { locale } from './i18n'
import { fmtBytes, groupLabels, placeLabels, roleScopeName, roomLabels, targetApplies } from './format'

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
