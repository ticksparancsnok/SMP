// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// A mouse button pressed on the picture and let go beside it must be let go on the PC too.
import { mount } from '@vue/test-utils'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import RemoteControl from './RemoteControl.vue'

const sent: { t: string; b?: number; down?: boolean }[] = []
class FakeSocket {
  static OPEN = 1
  readyState = 1
  send(text: string) {
    sent.push(...(JSON.parse(text).events ?? []))
  }
  close() {}
}

beforeEach(() => {
  sent.length = 0
  vi.useFakeTimers()
  vi.stubGlobal('WebSocket', FakeSocket)
  vi.stubGlobal('URL', Object.assign(URL, { createObjectURL: () => 'blob:x', revokeObjectURL: () => {} }))
})
afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

it('lets a button go that is released outside the picture, once', async () => {
  const wrapper = mount(RemoteControl, {
    props: { device: { id: 'd1', hostname: 'PC1' } } as never,
    global: { stubs: { teleport: true } },
    attachTo: document.body,
  })
  const vm = wrapper.vm as unknown as { $: { setupState: { pictureUrl: string } } }
  vm.$.setupState.pictureUrl = 'blob:x'
  await wrapper.vm.$nextTick()
  const img = wrapper.find('img').element
  Object.defineProperties(img, { naturalWidth: { value: 100 }, naturalHeight: { value: 100 } })
  img.getBoundingClientRect = () => ({ left: 0, top: 0, width: 100, height: 100 }) as DOMRect
  const buttons = () => sent.filter((e) => e.t === 'button').map((e) => [e.b, e.down])

  await wrapper.find('.surface').trigger('mousedown', { button: 0, clientX: 50, clientY: 50 })
  document.body.dispatchEvent(new MouseEvent('mouseup', { button: 0, bubbles: true }))
  vi.advanceTimersByTime(1000)
  expect(buttons()).toEqual([[0, true], [0, false]])

  // on the picture itself: not twice
  await wrapper.find('.surface').trigger('mousedown', { button: 0, clientX: 50, clientY: 50 })
  await wrapper.find('.surface').trigger('mouseup', { button: 0, clientX: 50, clientY: 50 })
  vi.advanceTimersByTime(1000)
  expect(buttons()).toHaveLength(4)
  wrapper.unmount()
})
