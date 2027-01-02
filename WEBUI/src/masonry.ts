// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// Cards of different heights without holes between them: v-masonry on a `.grid` stacks them in columns of about the
// same length (a plain grid makes every row as tall as its tallest card).
import type { ObjectDirective } from 'vue'

/** How many columns of at least `min` px fit, never more than there are cards. */
export function columnCount(cards: number, width: number, min: number, gap: number): number {
  return Math.max(1, Math.min(cards, Math.floor((width + gap) / (min + gap))))
}

/**
 * The column (from 0) and the top (px) of each card. The tallest cards are given out first, each to the column that is
 * the shortest so far: that leaves the columns about equally long. Then the cards' own order counts: inside a column,
 * and for the columns (by their first card). `keep`: the columns the cards must stay in.
 */
export function packCards(heights: number[], columns: number, gap: number, keep?: number[]): { column: number; top: number }[] {
  let column = keep
  if (!column) {
    const ends = Array<number>(columns).fill(0)
    const given = heights.map(() => 0)
    for (const i of heights.map((_, i) => i).sort((a, b) => heights[b]! - heights[a]!)) {
      given[i] = ends.indexOf(Math.min(...ends))
      ends[given[i]!]! += heights[i]! + gap
    }
    const order = [...new Set(given)] // the columns in the order of their first cards
    column = given.map((c) => order.indexOf(c))
  }
  const ends = Array<number>(columns).fill(0)
  return heights.map((height, i) => {
    const c = column[i]!
    const top = ends[c]!
    ends[c] = top + height + gap
    return { column: c, top }
  })
}

interface Placed { observer: ResizeObserver; columns: number; placed: number[] }
const grids = new WeakMap<HTMLElement, Placed>()

function layout(el: HTMLElement) {
  const state = grids.get(el)
  const cards = [...el.children] as HTMLElement[]
  if (!state || !cards.length || !el.clientWidth) return
  const style = getComputedStyle(el)
  const gap = parseFloat(style.columnGap) || 0
  const columns = columnCount(cards.length, el.clientWidth, parseFloat(style.getPropertyValue('--card-min')) || 280, gap)
  el.style.alignItems = 'start'
  el.style.gridTemplateColumns = `repeat(${columns}, minmax(0, 1fr))`
  // While someone works in a card, a card that grows (an error message, say) only pushes down the ones below it.
  const stay = columns === state.columns && cards.length === state.placed.length && el.contains(document.activeElement)
  const places = packCards(cards.map((c) => c.getBoundingClientRect().height), columns, gap, stay ? state.placed : undefined)
  // All in one grid row, moved down by their margin: the grid is as tall as its longest column by itself.
  places.forEach(({ column, top }, i) => Object.assign(cards[i]!.style, { gridArea: `1 / ${column + 1}`, marginTop: `${top}px` }))
  state.columns = columns
  state.placed = places.map((p) => p.column)
}

// Only the cards are watched: their width follows the grid's. (observe() of a card that is watched already does nothing.)
function watch(el: HTMLElement) {
  for (const card of el.children) grids.get(el)?.observer.observe(card)
}

export const vMasonry: ObjectDirective<HTMLElement> = {
  mounted(el) {
    if (typeof ResizeObserver === 'undefined') return // stays the plain grid
    const observer = new ResizeObserver(() => requestAnimationFrame(() => layout(el)))
    grids.set(el, { observer, columns: 0, placed: [] })
    watch(el)
  },
  updated: watch,
  unmounted(el) {
    grids.get(el)?.observer.disconnect()
    grids.delete(el)
  },
}
