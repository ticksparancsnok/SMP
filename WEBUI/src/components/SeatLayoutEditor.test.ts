// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// The room dialog's seat editor: tap a PC then a cell, fill in order, shrinking drops seats out of range.
import { mount } from '@vue/test-utils'
import { describe, expect, it, vi } from 'vitest'
vi.mock('../i18n', () => ({ t: (k: string) => k }))

import SeatLayoutEditor from './SeatLayoutEditor.vue'

const devices = [
  { id: 'a', hostname: 'pc10' },
  { id: 'b', hostname: 'pc2' },
  { id: 'c', hostname: 'pc1' },
]

function mountEditor(modelValue = { rows: 2, cols: 2, positions: {} as Record<string, [number, number]> }) {
  const w = mount(SeatLayoutEditor, { props: { modelValue, devices } })
  const last = () => (w.emitted('update:modelValue') ?? []).at(-1)![0] as typeof modelValue
  return { w, last }
}

describe('SeatLayoutEditor', () => {
  it('places a tapped PC into the tapped cell', async () => {
    const { w, last } = mountEditor()
    await w.findAll('.pool .pc')[0]!.trigger('click') // pc1 (natural order) is "c"
    await w.get('[data-cell="1,0"]').trigger('click')
    expect(last().positions).toEqual({ c: [1, 0] })
  })

  it('fills the free cells row by row in natural hostname order', async () => {
    const { w, last } = mountEditor({ rows: 2, cols: 2, positions: { b: [0, 0] } })
    await w.get('.fill').trigger('click')
    expect(last().positions).toEqual({ b: [0, 0], c: [0, 1], a: [1, 0] })
  })

  it('drops seats outside a smaller grid', async () => {
    const { w, last } = mountEditor({ rows: 2, cols: 2, positions: { a: [1, 1], b: [0, 0] } })
    await w.findAll('input')[0]!.setValue('1')
    expect(last()).toEqual({ rows: 1, cols: 2, positions: { b: [0, 0] } })
  })
})
