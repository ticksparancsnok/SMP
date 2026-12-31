// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

import { flushPromises, mount } from '@vue/test-utils'
import { expect, it, vi } from 'vitest'
import { toasts } from '../notify'
import ShortlinksView from './ShortlinksView.vue'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), patch: vi.fn(), del: vi.fn() }))
vi.mock('../api/client', async (importOriginal) => ({ ...(await importOriginal<typeof import('../api/client')>()), api }))
vi.mock('../session', () => ({ session: { me: { id: 'me', preferences: { page_size: {} } } }, can: () => true, savePreferences: () => {} }))

it('Undo of one link does not bring back another whose delete still waits', async () => {
  const link = (code: string) => ({ id: code, code, title: '', target_url: 'https://example.com', clicks: 0, can_edit: true, disabled: false, expires_at: null })
  api.get.mockResolvedValue([link('aaa'), link('bbb')])
  const wrapper = mount(ShortlinksView)
  await flushPromises()
  const vm = wrapper.vm as unknown as { links: { id: string }[]; remove(l: unknown): void }
  vm.remove(link('aaa'))
  vm.remove(link('bbb'))
  expect(vm.links).toEqual([])
  toasts.find((x) => x.undo)!.undo!()
  await flushPromises()
  expect(vm.links.map((l) => l.id)).toEqual(['aaa'])
  toasts.find((x) => x.undo)!.undo!()
  await flushPromises()
  expect(vm.links.map((l) => l.id)).toEqual(['aaa', 'bbb'])
  wrapper.unmount()
})

it('a double click on Create makes one link', async () => {
  api.get.mockResolvedValue([])
  api.post.mockReset()
  let made: (v: unknown) => void = () => {}
  api.post.mockReturnValue(new Promise((resolve) => (made = resolve)))
  const wrapper = mount(ShortlinksView)
  await flushPromises()
  const vm = wrapper.vm as unknown as { create(): Promise<void> }
  vm.create()
  vm.create()
  made({})
  await flushPromises()
  expect(api.post).toHaveBeenCalledTimes(1)
  wrapper.unmount()
})
