// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// Leaving the page while the room is still loading: the keep-alive that would follow
// the load must not watch the room again (the PCs would send screens to nobody).
import { flushPromises, mount, shallowMount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { ClassroomRoom, ClassroomRoomView } from '../api/types'
import { t } from '../i18n'
import ClassroomView from './ClassroomView.vue'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn(), patch: vi.fn(), del: vi.fn() }))
vi.mock('../api/client', async (importOriginal) => ({ ...(await importOriginal<typeof import('../api/client')>()), api }))

const rooms = [{ id: 'r1', name: 'Room 1' }] as unknown as ClassroomRoom[]
const roomView = { id: 'r1', name: 'Room 1', devices: [], layout: null } as unknown as ClassroomRoomView
let resolveRoom: (v: ClassroomRoomView) => void

beforeEach(() => {
  vi.resetAllMocks()
  localStorage.clear()
  vi.stubGlobal('fetch', vi.fn(() => Promise.resolve(new Response(null, { status: 204 }))))
  api.get.mockImplementation((path: string) => {
    if (path === '/classroom/rooms') return Promise.resolve(rooms)
    if (path === '/classroom/rooms/r1') return new Promise((res) => (resolveRoom = res))
    return Promise.reject(new Error(`unexpected GET ${path}`))
  })
  api.post.mockResolvedValue({ devices: [], interval_s: 5, detail_interval_s: 2 })
})
afterEach(() => {
  vi.unstubAllGlobals()
})

const watchCalls = () => api.post.mock.calls.filter(([path]) => String(path).endsWith('/watch'))

describe('ClassroomView keep-alive', () => {
  it('does not watch the room after the page was left during the first load', async () => {
    localStorage.setItem('smp.classroom.room', 'r1') // the room chosen last time
    const wrapper = shallowMount(ClassroomView)
    await flushPromises()
    expect(api.get).toHaveBeenCalledWith('/classroom/rooms/r1')

    wrapper.unmount()
    resolveRoom(roomView)
    await flushPromises()

    expect(watchCalls()).toEqual([])
  })

  it('does not watch the room after the page was left while the picked room loads', async () => {
    // no room remembered: the first one is picked, and the room watcher loads it
    const wrapper = shallowMount(ClassroomView)
    await flushPromises()
    expect(api.get).toHaveBeenCalledWith('/classroom/rooms/r1')

    wrapper.unmount()
    resolveRoom(roomView)
    await flushPromises()

    expect(watchCalls()).toEqual([])
  })
})

describe('ClassroomView thumbnails and viewer', () => {
  const N = 30
  const pcs = Array.from({ length: N }, (_, i) => ({
    id: `d${i}`,
    hostname: `PC-${String(i).padStart(2, '0')}`,
    display_name: '',
    user: null,
    online: true,
    locked: false,
    can_remote: false,
    controlled_by: null,
    staff_session: false,
    thumb: { at: 1000 + i, age_s: 1, width: 320, height: 180, screen_width: 1920, screen_height: 1080 },
    detail: null,
  }))
  let frameRequests: string[]
  let open: number
  let maxOpen: number

  beforeEach(() => {
    frameRequests = []
    open = 0
    maxOpen = 0
    let n = 0
    // jsdom has no object URLs
    Object.assign(URL, { createObjectURL: () => `blob:thumb-${n++}`, revokeObjectURL: () => {} })
    vi.stubGlobal(
      'fetch',
      vi.fn((url: string) => {
        if (!String(url).includes('/frame')) return Promise.resolve(new Response(null, { status: 204 }))
        frameRequests.push(String(url))
        open++
        maxOpen = Math.max(maxOpen, open)
        return new Promise<Response>((res) =>
          setTimeout(() => {
            open--
            res(new Response('jpeg', { status: 200 }))
          }, 5),
        )
      }),
    )
    api.get.mockImplementation((path: string) => {
      if (path === '/classroom/rooms') return Promise.resolve(rooms)
      if (path === '/classroom/rooms/r1')
        return Promise.resolve({ ...roomView, devices: pcs, layout: { mode: 'auto', rows: 4, cols: 6, positions: {} }, can_lock: false })
      return Promise.reject(new Error(`unexpected GET ${path}`))
    })
    api.post.mockResolvedValue({ devices: pcs, enabled: true, interval_s: 5, detail_interval_s: 2 })
  })

  afterEach(() => {
    Reflect.deleteProperty(URL, 'createObjectURL')
    Reflect.deleteProperty(URL, 'revokeObjectURL')
  })

  it('fetches the thumbnails a few at a time and shows each once it arrived', async () => {
    const wrapper = mount(ClassroomView, { global: { stubs: { RemoteControl: true, Modal: true } } })
    await vi.waitFor(() => expect(frameRequests).toHaveLength(N), { timeout: 4000 })
    await vi.waitFor(() => expect(wrapper.findAll('.screen img')).toHaveLength(N))
    expect(maxOpen).toBeLessThanOrEqual(4)
    expect(wrapper.find('.screen img').attributes('src')).toMatch(/^blob:thumb-/)
    wrapper.unmount()
  })

  it('opens a screen from the keyboard', async () => {
    const wrapper = mount(ClassroomView, { global: { stubs: { RemoteControl: true, Modal: true } }, attachTo: document.body })
    await vi.waitFor(() => expect(wrapper.findAll('figure.screen')).toHaveLength(N))
    const first = wrapper.find('figure.screen')
    expect(first.attributes('tabindex')).toBe('0')
    await first.trigger('keydown', { key: 'Enter' })
    await flushPromises()
    expect(document.querySelector('.viewer h2')?.textContent).toBe('PC-00')
    wrapper.unmount()
  })
})

describe('ClassroomView screen state', () => {
  const pc = (id: string, extra: object) => ({
    id,
    hostname: id,
    display_name: '',
    user: null,
    online: true,
    locked: true,
    can_lock: true,
    can_remote: false,
    controlled_by: null,
    staff_session: false,
    thumb: null,
    detail: null,
    ...extra,
  })
  const pcs = [pc('PC-A', { lock_not_applied: true, foreign_desktop: true }), pc('PC-B', {})]

  beforeEach(() => {
    api.get.mockImplementation((path: string) => {
      if (path === '/classroom/rooms') return Promise.resolve(rooms)
      if (path === '/classroom/rooms/r1')
        return Promise.resolve({ ...roomView, devices: pcs, layout: { mode: 'auto', rows: 4, cols: 6, positions: {} }, can_lock: true })
      return Promise.reject(new Error(`unexpected GET ${path}`))
    })
    api.post.mockResolvedValue({ devices: pcs, enabled: true, interval_s: 5, detail_interval_s: 2 })
  })

  it('marks a PC whose lock is not up and one on another desktop', async () => {
    const wrapper = mount(ClassroomView, { global: { stubs: { RemoteControl: true, Modal: true } } })
    await vi.waitFor(() => expect(wrapper.findAll('figure.screen')).toHaveLength(2))
    const [a, b] = wrapper.findAll('figure.screen')
    expect(a!.find('.lock-badge').text()).toBe('⚠️🔒')
    expect(a!.find('.desktop-badge').exists()).toBe(true)
    expect(b!.find('.lock-badge').text()).toBe('🔒')
    expect(b!.find('.desktop-badge').exists()).toBe(false)
    expect(wrapper.find('.toolbar .badge.danger').exists()).toBe(true) // "1 not locked"
    wrapper.unmount()
  })
})

describe('ClassroomView online only and tile size', () => {
  const pc = (id: string, online: boolean) => ({
    id,
    hostname: id,
    display_name: '',
    user: null,
    online,
    locked: false,
    can_remote: false,
    controlled_by: null,
    staff_session: false,
    thumb: null,
    detail: null,
  })
  const pcs = [pc('PC-A', true), pc('PC-B', false)]
  const mountWith = (layout: object) => {
    api.get.mockImplementation((path: string) => {
      if (path === '/classroom/rooms') return Promise.resolve(rooms)
      if (path === '/classroom/rooms/r1') return Promise.resolve({ ...roomView, devices: pcs, layout, can_lock: false })
      return Promise.reject(new Error(`unexpected GET ${path}`))
    })
    api.post.mockResolvedValue({ devices: pcs, enabled: true, interval_s: 5, detail_interval_s: 2 })
    return mount(ClassroomView, { global: { stubs: { RemoteControl: true, Modal: true } } })
  }
  const onlineOnlyButton = (w: ReturnType<typeof mountWith>) => w.findAll('.toolbar button').find((b) => b.text() === t('classroom.online_only'))

  it('filters by name only', async () => {
    localStorage.setItem('smp.classroom.online_only', '1')
    const wrapper = mountWith({ mode: 'auto', rows: 2, cols: 2, positions: {} })
    await vi.waitFor(() => expect(wrapper.findAll('figure.screen')).toHaveLength(1))
    expect(onlineOnlyButton(wrapper)).toBeDefined()
    wrapper.unmount()
  })

  it('is hidden in the seating plan, which shows every seat and every unplaced PC', async () => {
    localStorage.setItem('smp.classroom.online_only', '1')
    const wrapper = mountWith({ mode: 'grid', rows: 1, cols: 2, positions: { 'PC-A': [0, 0] } })
    await vi.waitFor(() => expect(wrapper.findAll('figure.screen')).toHaveLength(2)) // PC-A seated, PC-B (offline) unplaced
    expect(onlineOnlyButton(wrapper)).toBeUndefined()
    expect(localStorage.getItem('smp.classroom.online_only')).toBe('1') // still remembered
    wrapper.unmount()
  })

  it('remembers the tile size: Fit by default, the slider switches it off, Fit switches it back on', async () => {
    const wrapper = mountWith({ mode: 'auto', rows: 2, cols: 2, positions: {} })
    await vi.waitFor(() => expect(wrapper.findAll('figure.screen')).toHaveLength(2))
    const fit = wrapper.findAll('.zoom button')[0]!
    expect(fit.attributes('aria-pressed')).toBe('true')
    const slider = wrapper.find('.zoom input')
    expect(slider.attributes('aria-label')).toBe(t('classroom.zoom'))

    await slider.setValue('300')
    expect(fit.attributes('aria-pressed')).toBe('false')
    expect(localStorage.getItem('smp.classroom.zoom')).toBe('300')
    expect(wrapper.find('.screen-grid').attributes('style')).toContain('300px')

    await fit.trigger('click')
    expect(fit.attributes('aria-pressed')).toBe('true')
    expect(localStorage.getItem('smp.classroom.zoom')).toBe('fit')
    wrapper.unmount()
  })

  it('starts from the stored tile size', async () => {
    localStorage.setItem('smp.classroom.zoom', '200')
    const wrapper = mountWith({ mode: 'auto', rows: 2, cols: 2, positions: {} })
    await vi.waitFor(() => expect(wrapper.findAll('figure.screen')).toHaveLength(2))
    expect(wrapper.findAll('.zoom button')[0]!.attributes('aria-pressed')).toBe('false')
    expect((wrapper.find('.zoom input').element as HTMLInputElement).value).toBe('200')
    wrapper.unmount()
  })
})
