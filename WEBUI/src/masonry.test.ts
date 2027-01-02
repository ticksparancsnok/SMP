// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

import { describe, expect, it } from 'vitest'
import { columnCount, packCards } from './masonry'

describe('columnCount', () => {
  it('as many columns as fit with their gaps', () => {
    expect(columnCount(11, 871, 280, 16)).toBe(2) // 3 columns need 3 * 280 + 2 * 16 = 872
    expect(columnCount(11, 872, 280, 16)).toBe(3)
  })

  it('never more columns than cards, never none', () => {
    expect(columnCount(2, 2000, 280, 16)).toBe(2)
    expect(columnCount(5, 200, 280, 16)).toBe(1)
  })
})

describe('packCards', () => {
  it('no hole under a short card: the next one of its column starts right after the gap', () => {
    // 1000 alone; 300 alone; 200 and 100 share the third column
    expect(packCards([300, 1000, 200, 100], 3, 16)).toEqual([
      { column: 0, top: 0 },
      { column: 1, top: 0 },
      { column: 2, top: 0 },
      { column: 2, top: 216 },
    ])
  })

  it('a tall card at the end does not make one long column', () => {
    // in order, 900 would go under a 100; the best is 900 | 100 + 100 + 100
    expect(packCards([100, 100, 100, 900], 2, 0)).toEqual([
      { column: 0, top: 0 },
      { column: 0, top: 100 },
      { column: 0, top: 200 },
      { column: 1, top: 0 },
    ])
  })

  it('the first card is at the top left, also when it is the shortest', () => {
    expect(packCards([10, 500, 400], 3, 16)[0]).toEqual({ column: 0, top: 0 })
  })

  it('kept columns: a card that grew only moves the cards below it', () => {
    expect(packCards([500, 100, 50], 2, 10, [0, 1, 0])).toEqual([
      { column: 0, top: 0 },
      { column: 1, top: 0 },
      { column: 0, top: 510 },
    ])
  })
})
