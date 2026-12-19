// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// Monitoring: how wide the screen tiles are when they should fill the free area.
export const TILE_MIN = 120 // below this a tile is hard to read or tap: the page scrolls instead
export const TILE_MAX = 640

/**
 * The widest tile (px) with which `count` tiles fit into width x height. A tile is a screen of the given
 * width/height ratio plus a strip (name, user, buttons) of `strip` px. `cols` fixes the column count (seating
 * plan); without it the best count is picked. The result is a whole number inside TILE_MIN..TILE_MAX. When the
 * tiles cannot fit at TILE_MIN the page scrolls (by name: the tiles fill the width of the columns that fit).
 */
export function fitTileWidth(
  count: number, width: number, height: number, ratio: number, strip: number, gap: number, cols?: number,
): number {
  let best = 0
  for (let c = cols ?? 1; c <= (cols ?? Math.max(count, 1)); c++) {
    const rows = Math.ceil(count / c)
    const byWidth = (width - gap * (c - 1)) / c
    const byHeight = ((height - gap * (rows - 1)) / rows - strip) * ratio
    best = Math.max(best, Math.min(byWidth, byHeight))
  }
  best = Math.floor(best)
  if (best < TILE_MIN && !cols) {
    // too many tiles for the area, so the page scrolls: use the full width of the columns that fit
    const c = Math.max(1, Math.floor((width + gap) / (TILE_MIN + gap)))
    best = Math.floor((width - gap * (c - 1)) / c)
  }
  return Math.min(TILE_MAX, Math.max(TILE_MIN, best))
}
