// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// Escape closes only the topmost dialog, and asks first when something was typed into it;
// Tab stays inside the dialog.
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defineComponent, h } from 'vue'
import Modal from './Modal.vue'

const wrappers: VueWrapper[] = []
function open(title: string) {
  const onClose = vi.fn()
  const w = mount(
    defineComponent(() => () => h(Modal, { title, onClose }, () => [h('input', { id: `${title}-a` }), h('button', { id: `${title}-b` }, 'OK')])),
    { attachTo: document.body },
  )
  wrappers.push(w)
  return onClose
}
const escape = () => window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))
const tab = (shiftKey = false) => {
  const e = new KeyboardEvent('keydown', { key: 'Tab', shiftKey, cancelable: true })
  window.dispatchEvent(e)
  return e.defaultPrevented
}

beforeEach(() => {
  vi.stubGlobal('confirm', vi.fn(() => false))
})
afterEach(() => {
  wrappers.splice(0).forEach((w) => w.unmount())
  vi.unstubAllGlobals()
})

describe('Modal', () => {
  it('closes on Escape when nothing was typed', async () => {
    const close = open('one')
    await flushPromises()
    escape()
    expect(close).toHaveBeenCalledOnce()
    expect(confirm).not.toHaveBeenCalled()
  })

  it('asks before Escape throws away what was typed', async () => {
    const close = open('one')
    await flushPromises()
    const input = document.getElementById('one-a') as HTMLInputElement
    input.value = 'half a form'
    input.dispatchEvent(new Event('input', { bubbles: true }))
    escape()
    expect(confirm).toHaveBeenCalledOnce()
    expect(close).not.toHaveBeenCalled() // "Cancel": keeps the dialog
    vi.mocked(confirm).mockReturnValue(true)
    escape()
    expect(close).toHaveBeenCalledOnce()
  })

  it('closes only the topmost of stacked dialogs', async () => {
    const below = open('below')
    const top = open('top')
    await flushPromises()
    escape()
    expect(top).toHaveBeenCalledOnce()
    expect(below).not.toHaveBeenCalled()
  })

  it('keeps Tab inside the dialog', async () => {
    open('one')
    await flushPromises()
    const close = document.querySelector<HTMLElement>('.modal-head button')!
    const last = document.getElementById('one-b')!
    last.focus()
    expect(tab()).toBe(true)
    expect(document.activeElement).toBe(close) // wrapped to the first (the ✕)
    expect(tab(true)).toBe(true)
    expect(document.activeElement).toBe(last)
  })
})
