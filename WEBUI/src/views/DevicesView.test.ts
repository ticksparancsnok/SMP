// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// The 10 s refresh and the refresh on becoming visible stop when the page is left,
// also when it is left while the first requests are still being answered.
import { flushPromises, shallowMount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import DevicesView from './DevicesView.vue'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn(), patch: vi.fn(), del: vi.fn() }))
vi.mock('../api/client', async (importOriginal) => ({ ...(await importOriginal<typeof import('../api/client')>()), api }))
vi.mock('../session', () => ({
  session: { me: null, modules: [] },
  can: () => true,
  canAnywhere: () => true,
  canInBuilding: () => true,
  hasModule: () => false,
  savePreferences: () => {},
}))
const ask = vi.hoisted(() => vi.fn())
vi.mock('../notify', () => ({ ask, saved: vi.fn(), toast: vi.fn() }))
const route = vi.hoisted(() => ({ query: {} as Record<string, string> }))
vi.mock('vue-router', () => ({ useRoute: () => route, useRouter: () => ({ replace: vi.fn() }) }))

// The requests onMounted awaits, answered by the test.
let slow: Record<string, (v: unknown) => void>

beforeEach(() => {
  vi.resetAllMocks()
  // not setImmediate: flushPromises() uses it
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] })
  slow = {}
  api.get.mockImplementation((path: string) => {
    if (path === '/agent/download' || path === '/rooms') return new Promise((res) => (slow[path] = res))
    if (path === '/devices') return Promise.resolve({ items: [], total: 0 })
    return Promise.resolve([])
  })
})
afterEach(() => {
  vi.useRealTimers()
})

const deviceLoads = () => api.get.mock.calls.filter(([path]) => path === '/devices').length

/** Mount, leave the page while /agent/download is unanswered, then answer everything. */
async function leaveDuringFirstLoad() {
  const wrapper = shallowMount(DevicesView)
  await flushPromises()
  expect(deviceLoads()).toBe(1)
  expect(slow['/agent/download']).toBeDefined()

  wrapper.unmount()
  const loadsAtUnmount = deviceLoads()
  slow['/agent/download']!(null)
  await flushPromises()
  slow['/rooms']?.([])
  await flushPromises()
  return loadsAtUnmount
}

describe('DevicesView refresh', () => {
  it('drops the slow answer for the filters before', async () => {
    const wrapper = shallowMount(DevicesView)
    await flushPromises()
    slow['/agent/download']!(null)
    await flushPromises()
    slow['/rooms']!([])
    await flushPromises()
    const answers: ((v: unknown) => void)[] = []
    api.get.mockImplementation((path: string) => (path === '/devices' ? new Promise((res) => answers.push(res)) : Promise.resolve([])))
    const pc = (hostname: string) => ({ items: [{ id: hostname, hostname, status: 'active', ip_addresses: [], agent_capabilities: [] }], total: 1 })
    const search = wrapper.find('#dev-filter-q')
    await search.setValue('old')
    await vi.advanceTimersByTimeAsync(1000)
    await search.setValue('new')
    await vi.advanceTimersByTimeAsync(1000)
    expect(answers).toHaveLength(2)
    answers[1]!(pc('NEW-PC'))
    await flushPromises()
    answers[0]!(pc('OLD-PC'))
    await flushPromises()
    expect(wrapper.text()).toContain('NEW-PC')
    expect(wrapper.text()).not.toContain('OLD-PC')
    wrapper.unmount()
  })

  it('stops the 10 s refresh when the page is left during the first requests', async () => {
    const loadsAtUnmount = await leaveDuringFirstLoad()

    await vi.advanceTimersByTimeAsync(35_000)
    await flushPromises()
    expect(deviceLoads()).toBe(loadsAtUnmount)
  })

  it('does not reload on becoming visible after the page was left during the first requests', async () => {
    const loadsAtUnmount = await leaveDuringFirstLoad()

    document.dispatchEvent(new Event('visibilitychange'))
    await flushPromises()
    expect(deviceLoads()).toBe(loadsAtUnmount)
  })
})

describe('DevicesView approve as an existing device', () => {
  it('asks to confirm replacing a PC the server found online', async () => {
    const { ApiError } = await import('../api/client')
    const device = { id: 'd1', hostname: 'PC-01', agent_id: 'old-key', last_seen_at: '2000-01-01T00:00:00Z' }
    api.get.mockImplementation((path: string) => {
      if (path === '/devices') return Promise.resolve({ items: [], total: 0 })
      if (path === '/devices/d1') return Promise.resolve(device)
      return Promise.resolve([])
    })
    const wrapper = shallowMount(DevicesView)
    await flushPromises()
    const vm = wrapper.vm as any
    await vm.openApprove({ id: 'r1', hostname: 'PC-01', suggested_device_id: 'd1', suggested_device_online: false })
    await flushPromises()
    expect(vm.approveForm.as).toBe('existing')
    // offline by this computer's clock (here: very fast), but online by the server's
    expect(vm.chosenOnline).toBe(false)
    api.post.mockRejectedValueOnce(new ApiError(409, 'online', 'agent.device_online', { hostname: 'PC-01' }))
    await vm.approve()
    expect(vm.chosenOnline).toBe(true) // the "replace the online PC" box is shown
    expect(vm.approving).not.toBeNull()

    vm.approveForm.replace_online = true
    api.post.mockResolvedValueOnce({})
    await vm.approve()
    expect(api.post).toHaveBeenLastCalledWith('/agent/join-requests/r1/approve', expect.objectContaining({ device_id: 'd1', replace_online: true }))
    wrapper.unmount()
  })
})

describe('DevicesView select and move', () => {
  const dev = (id: string, room_id: string) => ({ id, hostname: id, room_id, status: 'active' })

  it('moves each selected PC to the room as fixed, only those the person may write', async () => {
    const session = await import('../session')
    vi.spyOn(session, 'can').mockImplementation(((_p: string, room?: string | null) => room !== 'ro') as typeof session.can)
    api.get.mockImplementation((path: string) => {
      if (path === '/devices') return Promise.resolve({ items: [dev('a', 'r1'), dev('b', 'r1'), dev('c', 'ro')], total: 3 })
      return Promise.resolve([])
    })
    api.patch.mockResolvedValue({})
    const wrapper = shallowMount(DevicesView)
    await flushPromises()
    const vm = wrapper.vm as any
    vm.toggleAll()
    expect([...vm.selected.keys()]).toEqual(['a', 'b']) // c is read-only
    vm.openMove()
    vm.moveRoom = 'r2'
    await vm.moveSelected()
    expect(api.patch.mock.calls).toEqual([
      ['/devices/a', { room_id: 'r2', room_mode: 'fixed' }],
      ['/devices/b', { room_id: 'r2', room_mode: 'fixed' }],
    ])
    expect(vm.selected.size).toBe(0)
    wrapper.unmount()
  })

  it('keeps a failed PC selected and lists the error', async () => {
    api.get.mockImplementation((path: string) => Promise.resolve(path === '/devices' ? { items: [dev('a', 'r1')], total: 1 } : []))
    api.patch.mockRejectedValue(new Error('nope'))
    const wrapper = shallowMount(DevicesView)
    await flushPromises()
    const vm = wrapper.vm as any
    vm.toggleAll()
    await vm.moveSelected()
    expect(vm.moveErrors).toHaveLength(1)
    expect(vm.selected.size).toBe(1)
    wrapper.unmount()
  })
})

describe('DevicesView deep link and questions', () => {
  it('starts the search from ?q=', async () => {
    route.query = { q: 'PC-07' }
    const wrapper = shallowMount(DevicesView)
    await flushPromises()
    expect(api.get).toHaveBeenCalledWith('/devices', expect.objectContaining({ q: 'PC-07' }))
    route.query = {}
    wrapper.unmount()
  })

  it('asks (not confirm) before rejecting a join request', async () => {
    ask.mockResolvedValue(false)
    const wrapper = shallowMount(DevicesView)
    await flushPromises()
    await (wrapper.vm as any).reject({ id: 'r1', hostname: 'PC-01' })
    expect(ask).toHaveBeenCalledWith(expect.any(String), { danger: true })
    expect(api.post).not.toHaveBeenCalled()
    wrapper.unmount()
  })
})
