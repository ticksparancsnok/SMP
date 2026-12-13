// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// A slow answer for an older search must not replace the newer one's list.
import { flushPromises, shallowMount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import UsersView from './UsersView.vue'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn(), patch: vi.fn(), del: vi.fn(), download: vi.fn() }))
vi.mock('../api/client', async (importOriginal) => ({ ...(await importOriginal<typeof import('../api/client')>()), api }))
vi.mock('../session', () => ({
  session: { me: null, modules: [] },
  can: () => true,
  canAnywhere: () => false,
  canInBuilding: () => true,
  savePreferences: () => {},
}))

const page = (...names: string[]) => ({
  items: names.map((n) => ({ id: n, username: n, display_name: n, roles: [], groups: [], auth_source: 'local' })),
  total: names.length,
})

let answers: Record<string, (v: unknown) => void>

beforeEach(() => {
  vi.resetAllMocks()
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  answers = {}
  api.get.mockImplementation((path: string, query?: { q?: string }) => {
    if (path !== '/users') return Promise.resolve([])
    return new Promise((res) => (answers[query?.q ?? ''] = res))
  })
})
afterEach(() => {
  vi.useRealTimers()
})

describe('UsersView search', () => {
  it('keeps the newest answer when an older one arrives later', async () => {
    const wrapper = shallowMount(UsersView)
    await flushPromises()
    answers['']!(page('first'))
    await flushPromises()

    await wrapper.find('#usr-f1').setValue('a')
    await vi.advanceTimersByTimeAsync(300)
    await wrapper.find('#usr-f1').setValue('ab')
    await vi.advanceTimersByTimeAsync(300)
    answers['ab']!(page('abel'))
    await flushPromises()
    answers['a']!(page('anna', 'abel')) // the slow, older search
    await flushPromises()

    const vm = wrapper.vm as unknown as { users: { username: string }[]; total: number }
    expect(vm.users.map((u) => u.username)).toEqual(['abel'])
    expect(vm.total).toBe(1)
    wrapper.unmount()
  })
})
