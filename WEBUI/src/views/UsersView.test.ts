// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// A slow answer for an older search must not replace the newer one's list.
import { flushPromises, shallowMount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import UsersView from './UsersView.vue'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn(), patch: vi.fn(), del: vi.fn(), download: vi.fn() }))
vi.mock('../api/client', async (importOriginal) => ({ ...(await importOriginal<typeof import('../api/client')>()), api }))
const notify = vi.hoisted(() => ({ ask: vi.fn(), toast: vi.fn() }))
vi.mock('../notify', () => notify)
vi.mock('vue-router', () => ({ useRoute: () => ({ query: {} }) }))
vi.mock('../session', () => ({
  session: { me: null, modules: [] },
  can: () => true,
  canAnywhere: () => false,
  canInBuilding: () => true,
  savePreferences: () => {},
}))

const page = (...names: string[]) => ({
  items: names.map((n) => ({ id: n, username: n, display_name: n, roles: [], groups: [], auth_source: 'local', can_reset_password: n !== 'locked' })),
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

type Vm = {
  users: { id: string }[]
  selected: Map<string, unknown>
  otpRun: { targets: unknown[]; skipped: number } | null
  sheet: { rows: { username: string; otp: string }[]; failed: { name: string }[] } | null
  groupAdd: { gid: string } | null
  togglePage(): void
  bulkOtp(): void
  runOtp(): Promise<void>
  runGroupAdd(): Promise<void>
  teacherReset(u: unknown): Promise<void>
}

async function mounted(...names: string[]) {
  api.get.mockImplementation((path: string) => Promise.resolve(path === '/users' ? page(...names) : []))
  const wrapper = shallowMount(UsersView)
  await flushPromises()
  return { wrapper, vm: wrapper.vm as unknown as Vm }
}

describe('UsersView bulk actions', () => {
  it('gives new passwords to those selected, skips the locked, lists a failure', async () => {
    const { wrapper, vm } = await mounted('anna', 'bela', 'cili', 'locked')
    api.post.mockImplementation((path: string) =>
      path === '/users/bela/password'
        ? Promise.reject(new Error('boom'))
        : Promise.resolve({ one_time_password: 'otp-' + path, otp_expires_at: null, warnings: [] }),
    )
    vm.togglePage()
    vm.bulkOtp()
    expect(vm.otpRun).toMatchObject({ skipped: 1 })
    expect(vm.otpRun!.targets).toHaveLength(3)
    await vm.runOtp()
    expect(api.post).toHaveBeenCalledTimes(3)
    expect(api.post).toHaveBeenCalledWith('/users/anna/password', {})
    expect(vm.sheet!.rows.map((r) => r.username)).toEqual(['anna', 'cili'])
    expect(vm.sheet!.failed.map((f) => f.name)).toEqual(['bela'])
    expect(vm.selected.size).toBe(0)
    wrapper.unmount()
  })

  it('adds the selected to the members the group already has', async () => {
    const { wrapper, vm } = await mounted('anna', 'bela')
    api.get.mockImplementation((path: string) =>
      Promise.resolve(path === '/groups/g1/members' ? [{ id: 'old' }, { id: 'anna' }] : path === '/users' ? page('anna', 'bela') : []),
    )
    vm.togglePage()
    vm.groupAdd = { gid: 'g1' }
    await vm.runGroupAdd()
    expect(api.put).toHaveBeenCalledWith('/groups/g1/members', ['old', 'anna', 'bela'])
    expect(vm.groupAdd).toBeNull()
    wrapper.unmount()
  })

  it('asks with ask() before a single reset, and does nothing on No', async () => {
    const { wrapper, vm } = await mounted('anna')
    notify.ask.mockResolvedValue(false)
    await vm.teacherReset({ id: 'anna', username: 'anna', display_name: 'Anna' })
    expect(notify.ask).toHaveBeenCalledWith(expect.any(String), { danger: true })
    expect(api.post).not.toHaveBeenCalled()
    wrapper.unmount()
  })
})
