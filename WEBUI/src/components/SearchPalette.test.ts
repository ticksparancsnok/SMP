// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// Ctrl+K opens the search; only permitted endpoints are asked; Enter opens the right page.
import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import SearchPalette from './SearchPalette.vue'

const api = vi.hoisted(() => ({ get: vi.fn() }))
const push = vi.hoisted(() => vi.fn())
const allowed = vi.hoisted(() => ({ perms: new Set<string>() }))
vi.mock('../api/client', async (importOriginal) => ({ ...(await importOriginal<typeof import('../api/client')>()), api }))
vi.mock('../session', () => ({ session: { me: null, modules: [] }, canAnywhere: (p: string) => allowed.perms.has(p) }))
vi.mock('vue-router', () => ({ useRouter: () => ({ push }) }))

const ALL = ['core.users.read', 'core.devices.read', 'core.rooms.read', 'core.policies.read']
let wrapper: ReturnType<typeof mount>

beforeEach(() => {
  vi.resetAllMocks()
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  allowed.perms = new Set(ALL)
  api.get.mockImplementation((path: string) => {
    if (path === '/users') return Promise.resolve({ items: [{ id: 'u1', username: 'anna', display_name: 'Anna K' }], total: 1 })
    if (path === '/devices') return Promise.resolve({ items: [{ id: 'd1', hostname: 'PC-ANNA' }], total: 1 })
    if (path === '/rooms') return Promise.resolve([{ id: 'r1', name: 'Anna lab' }, { id: 'r2', name: 'Gym' }])
    if (path === '/policies') return Promise.resolve([{ id: 'p1', name: 'Anna exam' }])
    return Promise.resolve([])
  })
})
afterEach(() => {
  wrapper?.unmount()
  vi.useRealTimers()
})

async function ctrlK() {
  window.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, cancelable: true }))
  await flushPromises()
}
async function typeQuery(text: string) {
  const input = document.body.querySelector('input')!
  input.value = text
  input.dispatchEvent(new Event('input'))
  await vi.advanceTimersByTimeAsync(200)
  await flushPromises()
}

describe('SearchPalette', () => {
  it('opens on Ctrl+K and waits for 2 letters', async () => {
    wrapper = mount(SearchPalette, { attachTo: document.body })
    await ctrlK()
    expect(document.body.querySelector('input')).not.toBeNull()
    await typeQuery('a')
    expect(api.get.mock.calls.filter(([p]) => p === '/users' || p === '/devices')).toHaveLength(0)
  })

  it('asks only the permitted endpoints', async () => {
    allowed.perms = new Set(['core.rooms.read'])
    wrapper = mount(SearchPalette, { attachTo: document.body })
    await ctrlK()
    await typeQuery('an')
    expect(api.get.mock.calls.map(([p]) => p)).toEqual(['/rooms'])
    expect(document.body.textContent).toContain('Anna lab')
    expect(document.body.textContent).not.toContain('Gym')
  })

  it('Enter opens the highlighted result; arrows move', async () => {
    wrapper = mount(SearchPalette, { attachTo: document.body })
    await ctrlK()
    await typeQuery('anna')
    expect(api.get).toHaveBeenCalledWith('/users', { q: 'anna', limit: 5 })
    const input = document.body.querySelector('input')!
    const key = (k: string) => input.dispatchEvent(new KeyboardEvent('keydown', { key: k, bubbles: true, cancelable: true }))
    key('Enter')
    expect(push).toHaveBeenLastCalledWith({ path: '/users', query: { q: 'anna' } })
    await ctrlK()
    await typeQuery('anna')
    key('ArrowDown')
    key('Enter')
    expect(push).toHaveBeenLastCalledWith({ path: '/devices', query: { q: 'PC-ANNA' } })
    await ctrlK()
    await typeQuery('anna')
    key('ArrowUp') // wraps to the last: the policy
    key('Enter')
    expect(push).toHaveBeenLastCalledWith({ path: '/policies', query: { tab: 'policies', q: 'Anna exam' } })
  })

  it('the newest answer wins', async () => {
    let slow!: (v: unknown) => void
    wrapper = mount(SearchPalette, { attachTo: document.body })
    await ctrlK()
    api.get.mockImplementation((path: string, p?: { q: string }) =>
      path === '/users'
        ? p?.q === 'old'
          ? new Promise((r) => (slow = r))
          : Promise.resolve({ items: [{ id: 'u2', username: 'new', display_name: '' }], total: 1 })
        : Promise.resolve({ items: [], total: 0 }),
    )
    await typeQuery('old')
    await typeQuery('new!')
    slow({ items: [{ id: 'u9', username: 'stale', display_name: '' }], total: 1 })
    await flushPromises()
    expect(document.body.textContent).toContain('new')
    expect(document.body.textContent).not.toContain('stale')
  })
})
