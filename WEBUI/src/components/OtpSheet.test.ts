// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { question } from '../notify'
import OtpSheet from './OtpSheet.vue'

const rows = [
  { name: 'Anna', username: 'anna', otp: 'AAA-111', until: null },
  { name: 'Bela', username: 'bela', otp: 'BBB-222', until: null },
]

afterEach(() => {
  document.body.innerHTML = ''
})

describe('OtpSheet', () => {
  it('shows the passwords, the failures, and one slip per person for printing', () => {
    const w = mount(OtpSheet, { props: { rows, failed: [{ name: 'Cili', error: 'no' }] }, attachTo: document.body })
    const text = document.body.textContent ?? ''
    expect(text).toContain('AAA-111')
    expect(text).toContain('Cili: no')
    expect(document.querySelectorAll('.otp-print .otp-slip')).toHaveLength(2)
    w.unmount()
  })

  it('asks before Escape or a click beside it loses the passwords', async () => {
    const w = mount(OtpSheet, { props: { rows, failed: [], warnings: ['Anna: dc down'] }, attachTo: document.body })
    expect(document.body.textContent).toContain('Anna: dc down')
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))
    expect(w.emitted('close')).toBeUndefined()
    question.current!.answer(false)
    await flushPromises()
    expect(w.emitted('close')).toBeUndefined()
    document.querySelector('.modal-backdrop')!.dispatchEvent(new MouseEvent('mousedown'))
    question.current!.answer(true)
    await flushPromises()
    expect(w.emitted('close')).toHaveLength(1)
    w.unmount()
  })

  it('prints the page on Print', () => {
    const print = vi.spyOn(window, 'print').mockImplementation(() => {})
    const w = mount(OtpSheet, { props: { rows, failed: [] }, attachTo: document.body })
    ;(document.querySelector('.modal-foot button.ghost') as HTMLElement).click()
    expect(print).toHaveBeenCalled()
    w.unmount()
  })
})
