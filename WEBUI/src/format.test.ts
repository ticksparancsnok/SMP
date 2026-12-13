import { describe, expect, it } from 'vitest'
import { targetApplies } from './format'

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
