// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

import { describe, expect, it } from 'vitest'
import { TILE_MAX, TILE_MIN, fitTileWidth } from './tileFit'

const R = 16 / 9

describe('fitTileWidth', () => {
  it('one tile in a big area is capped', () => {
    expect(fitTileWidth(1, 1900, 900, R, 80, 12)).toBe(TILE_MAX)
  })

  it('picks the column count that gives the widest tile', () => {
    // 4 tiles in 1000x600: 2 columns -> 2 rows, the height allows (588 / 2 - 80) * 16/9 = 380 px
    // (3 columns: 325, 4 columns: 241)
    expect(fitTileWidth(4, 1000, 600, R, 80, 12)).toBe(380)
  })

  it('more tiles give smaller tiles', () => {
    expect(fitTileWidth(30, 1900, 800, R, 80, 12)).toBeLessThan(fitTileWidth(10, 1900, 800, R, 80, 12))
  })

  it('too many tiles: they fill the width of the columns that fit at the minimum', () => {
    // 362 px holds 2 columns of 120 (and a gap): they grow to (362 - 12) / 2
    expect(fitTileWidth(18, 362, 400, R, 80, 12)).toBe(175)
  })

  it('keeps the given column count (seating plan) and is limited by the width', () => {
    expect(fitTileWidth(12, 1200, 5000, R, 80, 10, 4)).toBe(Math.floor((1200 - 30) / 4))
  })

  it('a fixed grid is limited by the height when the area is short', () => {
    // 3 rows in 500 px: (500 - 20) / 3 - 80 = 80 px of screen -> 142 px wide
    expect(fitTileWidth(12, 1900, 500, R, 80, 10, 4)).toBe(Math.floor(80 * R))
  })

  it('a fixed grid that is too wide keeps the minimum width (it scrolls sideways)', () => {
    expect(fitTileWidth(40, 390, 5000, R, 80, 10, 10)).toBe(TILE_MIN)
  })
})
