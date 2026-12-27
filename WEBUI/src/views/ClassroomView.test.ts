// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// Leaving the page while the room is still loading: the keep-alive that would follow
// the load must not watch the room again (the PCs would send screens to nobody).
import { flushPromises, mount, shallowMount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { ClassroomRoom, ClassroomRoomView } from '../api/types'
import { t } from '../i18n'
import { session } from '../session'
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

describe('ClassroomView several rooms', () => {
  const pc = (id: string, extra: object = {}) => ({
    id,
    hostname: id,
    display_name: '',
    user: null,
    online: true,
    locked: false,
    can_lock: true,
    can_remote: false,
    can_power: false,
    can_logoff: false,
    can_open_url: false,
    controlled_by: null,
    staff_session: false,
    lock_not_applied: false,
    foreign_desktop: false,
    thumb: null,
    detail: null,
    ...extra,
  })
  const two = [
    { id: 'r1', name: 'Room 1', building: '', devices: 2, online: 2 },
    { id: 'r2', name: 'Room 2', building: '', devices: 1, online: 1 },
  ] as unknown as ClassroomRoom[]
  let pcsOf: Record<string, ReturnType<typeof pc>[]>
  let combined: object
  let rights: Record<string, object>

  const answerLock = (path: string, body: { device_ids: string[] | null }) => {
    const room = path.split('/')[3]!
    const ids = body.device_ids ?? pcsOf[room]!.map((d) => d.id)
    const lockedNow = path.endsWith('/lock') ? ids : []
    return { locked: lockedNow, skipped: 1, unsupported: 0 }
  }

  beforeEach(() => {
    pcsOf = { r1: [pc('A-1', { locked: true }), pc('A-2')], r2: [pc('B-1', { locked: true })] }
    combined = { layout: { mode: 'auto', rows: 4, cols: 6, positions: {} }, can_edit: true }
    rights = { r1: {}, r2: {} }
    const view = (id: string) => ({
      id,
      name: id === 'r1' ? 'Room 1' : 'Room 2',
      devices: pcsOf[id],
      layout: { mode: 'auto', rows: 4, cols: 6, positions: {} },
      room_layout: null,
      can_edit_layout: true,
      can_lock: true,
      can_control: true,
      can_power: false,
      can_open_url: false,
      lock_message: '',
      lock_default: '',
      params: {},
      ...rights[id],
    })
    api.get.mockImplementation((path: string) => {
      if (path === '/classroom/rooms') return Promise.resolve(two)
      if (path === '/classroom/rooms/r1' || path === '/classroom/rooms/r2') return Promise.resolve(view(path.slice(-2)))
      if (path === '/classroom/layouts?rooms=r1,r2') return Promise.resolve(combined)
      return Promise.reject(new Error(`unexpected GET ${path}`))
    })
    api.post.mockImplementation((path: string, body: { device_ids: string[] | null }) => {
      const m = /^\/classroom\/rooms\/(r\d)\/watch$/.exec(path)
      if (m) return Promise.resolve({ devices: pcsOf[m[1]!], enabled: true, interval_s: 5, detail_interval_s: 2 })
      return Promise.resolve(answerLock(path, body))
    })
  })

  const stubs = { RemoteControl: true, PcActionsDialog: true }
  const mountBoth = () => {
    localStorage.setItem('smp.classroom.rooms', JSON.stringify(['r1', 'r2']))
    return mount(ClassroomView, { global: { stubs }, attachTo: document.body })
  }
  const tiles = (w: ReturnType<typeof mountBoth>) => w.findAll('figure.screen')
  const postsTo = (suffix: string) => api.post.mock.calls.filter(([path]) => String(path).endsWith(suffix))

  it('remembers the shown rooms as a list, and moves the single room of earlier versions into it', async () => {
    localStorage.setItem('smp.classroom.room', 'r2')
    const wrapper = mount(ClassroomView, { global: { stubs } })
    await vi.waitFor(() => expect(tiles(wrapper)).toHaveLength(1))
    expect(api.get).toHaveBeenCalledWith('/classroom/rooms/r2')
    expect(api.get).not.toHaveBeenCalledWith('/classroom/rooms/r1')
    expect(localStorage.getItem('smp.classroom.rooms')).toBe('["r2"]')
    expect(localStorage.getItem('smp.classroom.room')).toBeNull()

    // a click on another room shows only that one; "Several rooms" makes a click add it
    const chips = wrapper.findAll('.room-chips .chip')
    await chips[0]!.trigger('click')
    await vi.waitFor(() => expect(localStorage.getItem('smp.classroom.rooms')).toBe('["r1"]'))
    await wrapper.find('.room-chips > button:not(.chip)').trigger('click')
    await chips[1]!.trigger('click')
    await vi.waitFor(() => expect(localStorage.getItem('smp.classroom.rooms')).toBe('["r1","r2"]'))
    await vi.waitFor(() => expect(tiles(wrapper)).toHaveLength(3))
    expect(chips[0]!.attributes('aria-pressed')).toBe('true')
    wrapper.unmount()
  })

  it('drops remembered rooms that no longer exist, and falls back to the first room', async () => {
    localStorage.setItem('smp.classroom.rooms', JSON.stringify(['gone', 'r2']))
    let wrapper = mount(ClassroomView, { global: { stubs } })
    await vi.waitFor(() => expect(tiles(wrapper)).toHaveLength(1))
    expect(localStorage.getItem('smp.classroom.rooms')).toBe('["r2"]')
    wrapper.unmount()

    localStorage.setItem('smp.classroom.rooms', JSON.stringify(['gone']))
    wrapper = mount(ClassroomView, { global: { stubs } })
    await vi.waitFor(() => expect(tiles(wrapper)).toHaveLength(2))
    expect(localStorage.getItem('smp.classroom.rooms')).toBe('["r1"]')
    wrapper.unmount()
  })

  it('watches every shown room with one session, and stops them all when the page is left', async () => {
    const wrapper = mountBoth()
    await vi.waitFor(() => expect(tiles(wrapper)).toHaveLength(3))
    const watches = postsTo('/watch')
    expect(watches.map(([p]) => p).sort()).toEqual(['/classroom/rooms/r1/watch', '/classroom/rooms/r2/watch'])
    expect(new Set(watches.map(([, b]) => b.session)).size).toBe(1)

    wrapper.unmount()
    const stops = (fetch as unknown as ReturnType<typeof vi.fn>).mock.calls.filter(([, init]) => init?.method === 'DELETE')
    expect(stops.map(([url]) => String(url).split('/watch')[0]!.split('/').pop()).sort()).toEqual(['r1', 'r2'])
  })

  it('loads the combined seating plan of the rooms, and lists each room under its own heading', async () => {
    const wrapper = mountBoth()
    await vi.waitFor(() => expect(tiles(wrapper)).toHaveLength(3))
    expect(api.get).toHaveBeenCalledWith('/classroom/layouts?rooms=r1,r2')
    expect(wrapper.findAll('.room-head').map((h) => h.text())).toEqual(['Room 1', 'Room 2'])
    wrapper.unmount()
  })

  it('saves the combined plan under the rooms key, and resets it there', async () => {
    api.put.mockImplementation((_path: string, body: object) => Promise.resolve(body))
    api.del.mockResolvedValue(undefined)
    vi.stubGlobal('confirm', () => true)
    const wrapper = mountBoth()
    await vi.waitFor(() => expect(tiles(wrapper)).toHaveLength(3))
    const button = (text: string) => wrapper.findAll('.toolbar button').find((b) => b.text() === text)!
    await button(t('classroom.edit_layout')).trigger('click')
    await button(t('common.save')).trigger('click')
    await flushPromises()
    expect(api.put).toHaveBeenCalledWith('/classroom/layouts?rooms=r1,r2', expect.objectContaining({ mode: 'grid' }))

    await button(t('classroom.edit_layout')).trigger('click')
    await button(t('classroom.layout_reset')).trigger('click')
    await flushPromises()
    expect(api.del).toHaveBeenCalledWith('/classroom/layouts?rooms=r1,r2')
    wrapper.unmount()
  })

  it('resets a single room to its prebuilt plan', async () => {
    api.del.mockResolvedValue(undefined)
    vi.stubGlobal('confirm', () => true)
    rights.r1 = { room_layout: { mode: 'grid', rows: 2, cols: 2, positions: {} } }
    localStorage.setItem('smp.classroom.rooms', '["r1"]')
    const wrapper = mount(ClassroomView, { global: { stubs } })
    await vi.waitFor(() => expect(tiles(wrapper)).toHaveLength(2))
    const button = (text: string) => wrapper.findAll('.toolbar button').find((b) => b.text() === text)!
    await button(t('classroom.edit_layout')).trigger('click')
    await button(t('classroom.layout_reset_room')).trigger('click')
    await flushPromises()
    expect(api.del).toHaveBeenCalledWith('/classroom/rooms/r1/layout')
    wrapper.unmount()
  })

  it('unlocks all: one request per room, whole room each', async () => {
    const wrapper = mountBoth()
    await vi.waitFor(() => expect(tiles(wrapper)).toHaveLength(3))
    const unlockAll = wrapper.findAll('.toolbar button').find((b) => b.text() === t('classroom.unlock_all'))!
    await unlockAll.trigger('click')
    await flushPromises()
    expect(postsTo('/unlock').map(([p, b]) => [p, b.device_ids])).toEqual([
      ['/classroom/rooms/r1/unlock', null],
      ['/classroom/rooms/r2/unlock', null],
    ])
    expect(wrapper.findAll('.lock-badge')).toHaveLength(0)
    wrapper.unmount()
  })

  it('keeps the message of a failed unlock when the next keep-alive works', async () => {
    const wrapper = mountBoth()
    await vi.waitFor(() => expect(tiles(wrapper)).toHaveLength(3))
    const works = api.post.getMockImplementation()!
    api.post.mockImplementation((path: string, body: unknown) =>
      path.endsWith('/unlock') ? Promise.reject(new Error('no unlock')) : works(path, body))
    await wrapper.findAll('.toolbar button').find((b) => b.text() === t('classroom.unlock_all'))!.trigger('click')
    await flushPromises()
    const text = wrapper.find('.alert.err').text()
    const before = watchCalls().length
    document.dispatchEvent(new Event('visibilitychange')) // asks at once
    await flushPromises()
    expect(watchCalls().length).toBeGreaterThan(before)
    expect(wrapper.find('.alert.err').text()).toBe(text)
    wrapper.unmount()
  })

  it("one PC's lock goes to its own room, and only that room's PCs change", async () => {
    const wrapper = mountBoth()
    await vi.waitFor(() => expect(tiles(wrapper)).toHaveLength(3))
    // A-1 (room 1) is locked: its unlock answer lists nothing locked in room 1, and B-1 of room 2 stays locked
    await tiles(wrapper)[0]!.find('.lock-toggle').trigger('click')
    await flushPromises()
    expect(postsTo('/unlock').map(([p, b]) => [p, b.device_ids])).toEqual([['/classroom/rooms/r1/unlock', ['A-1']]])
    const badges = tiles(wrapper).map((f) => f.find('.lock-badge').exists())
    expect(badges).toEqual([false, false, true]) // A-1, A-2, B-1
    wrapper.unmount()
  })

  it('acts on the ticked PCs only, and on every PC when none is ticked', async () => {
    const wrapper = mountBoth()
    await vi.waitFor(() => expect(tiles(wrapper)).toHaveLength(3))
    await tiles(wrapper)[2]!.find('.pick input').setValue(true) // B-1
    const unlock = wrapper.findAll('.toolbar button').find((b) => b.text() === t('classroom.unlock_selected', { count: 1 }))!
    await unlock.trigger('click')
    await flushPromises()
    expect(postsTo('/unlock').map(([p, b]) => [p, b.device_ids])).toEqual([['/classroom/rooms/r2/unlock', ['B-1']]])
    wrapper.unmount()
  })

  it('a ticked PC that goes off never turns the lock or unlock into one for every PC', async () => {
    localStorage.setItem('smp.classroom.online_only', '1')
    const wrapper = mountBoth()
    await vi.waitFor(() => expect(tiles(wrapper)).toHaveLength(3))
    const button = (text: string) => wrapper.findAll('.toolbar button').find((b) => b.text() === text)
    await tiles(wrapper)[2]!.find('.pick input').setValue(true) // B-1
    await button(t('classroom.lock_selected', { count: 1 }))!.trigger('click')

    // the next keep-alive says B-1 is off: "online only" hides its tile while the dialog is open
    pcsOf.r2 = [pc('B-1', { online: false, locked: true })]
    document.dispatchEvent(new Event('visibilitychange'))
    await vi.waitFor(() => expect(tiles(wrapper)).toHaveLength(2))
    document.querySelector('form')!.dispatchEvent(new Event('submit', { cancelable: true }))
    await flushPromises()
    expect(postsTo('/lock').map(([p, b]) => [p, b.device_ids])).toEqual([['/classroom/rooms/r2/lock', ['B-1']]])

    expect(button(t('classroom.unlock_all'))).toBeUndefined()
    await button(t('classroom.unlock_selected', { count: 1 }))!.trigger('click')
    await flushPromises()
    expect(postsTo('/unlock').map(([p, b]) => [p, b.device_ids])).toEqual([['/classroom/rooms/r2/unlock', ['B-1']]])
    wrapper.unmount()
  })

  it('a PC that leaves the room while the lock dialog is open does not widen it to the room', async () => {
    const wrapper = mountBoth()
    await vi.waitFor(() => expect(tiles(wrapper)).toHaveLength(3))
    await tiles(wrapper)[1]!.find('.pick input').setValue(true) // A-2
    const lockButton = (count: number) => wrapper.findAll('.toolbar button').find((b) => b.text() === t('classroom.lock_selected', { count }))!
    await lockButton(1).trigger('click')
    pcsOf.r1 = [pc('A-1', { locked: true })]
    document.dispatchEvent(new Event('visibilitychange'))
    await vi.waitFor(() => expect(tiles(wrapper)).toHaveLength(2))
    document.querySelector('form')!.dispatchEvent(new Event('submit', { cancelable: true }))
    await flushPromises()
    expect(postsTo('/lock').map(([p, b]) => [p, b.device_ids])).toEqual([['/classroom/rooms/r1/lock', ['A-2']]]) // the server refuses it

    // with others ticked, the one that left is left out and the others are locked
    pcsOf.r1 = [pc('A-1'), pc('A-2')]
    document.dispatchEvent(new Event('visibilitychange'))
    await vi.waitFor(() => expect(tiles(wrapper)).toHaveLength(3))
    await tiles(wrapper)[0]!.find('.pick input').setValue(true)
    await tiles(wrapper)[1]!.find('.pick input').setValue(true)
    await lockButton(2).trigger('click')
    pcsOf.r1 = [pc('A-1')]
    document.dispatchEvent(new Event('visibilitychange'))
    await vi.waitFor(() => expect(tiles(wrapper)).toHaveLength(2))
    document.querySelector('form')!.dispatchEvent(new Event('submit', { cancelable: true }))
    await flushPromises()
    expect(postsTo('/lock').at(-1)!.map((x) => x.device_ids ?? x)).toEqual(['/classroom/rooms/r1/lock', ['A-1']])
    wrapper.unmount()
  })

  it('keeps a room as it was, ticks included, when its keep-alive fails once', async () => {
    const wrapper = mountBoth()
    await vi.waitFor(() => expect(tiles(wrapper)).toHaveLength(3))
    pcsOf.r1 = [...pcsOf.r1!, pc('A-3')] // came after the page was loaded
    document.dispatchEvent(new Event('visibilitychange'))
    await vi.waitFor(() => expect(tiles(wrapper)).toHaveLength(4))
    await tiles(wrapper)[2]!.find('.pick input').setValue(true)
    const answer = api.post.getMockImplementation()!
    api.post.mockImplementation((path: string, body: never) =>
      path === '/classroom/rooms/r1/watch' ? Promise.reject(new Error('blip')) : answer(path, body))
    document.dispatchEvent(new Event('visibilitychange'))
    await flushPromises()
    await flushPromises()
    expect(wrapper.text()).toContain('blip')
    expect(tiles(wrapper)).toHaveLength(4)
    expect(wrapper.findAll('.toolbar button').some((b) => b.text() === t('classroom.lock_selected', { count: 1 }))).toBe(true)
    wrapper.unmount()
  })

  it('drops a PC that left the room from the open action dialog, and never widens it', async () => {
    rights.r1 = { can_power: true }
    const wrapper = mountBoth()
    await vi.waitFor(() => expect(tiles(wrapper)).toHaveLength(3))
    await wrapper.findAll('.power-items button')[1]!.trigger('click')
    const ids = () => (wrapper.findComponent({ name: 'PcActionsDialog' }).props('targets') as { device: { id: string } }[]).map((x) => x.device.id)
    expect(ids()).toEqual(['A-1', 'A-2'])
    pcsOf.r1 = [pc('A-2'), pc('A-9')] // one left, another came
    document.dispatchEvent(new Event('visibilitychange'))
    await vi.waitFor(() => expect(ids()).toEqual(['A-2']))
    wrapper.unmount()
  })

  it('locks the ticked PCs of both rooms with one message', async () => {
    const wrapper = mountBoth()
    await vi.waitFor(() => expect(tiles(wrapper)).toHaveLength(3))
    await tiles(wrapper)[1]!.find('.pick input').setValue(true) // A-2
    await tiles(wrapper)[2]!.find('.pick input').setValue(true) // B-1
    await wrapper.findAll('.toolbar button').find((b) => b.text() === t('classroom.lock_selected', { count: 2 }))!.trigger('click')
    const text = document.querySelector('textarea') as HTMLTextAreaElement
    text.value = 'Quiet please'
    text.dispatchEvent(new Event('input'))
    document.querySelector('form')!.dispatchEvent(new Event('submit', { cancelable: true }))
    await flushPromises()
    expect(postsTo('/lock').map(([p, b]) => [p, b.device_ids, b.message])).toEqual([
      ['/classroom/rooms/r1/lock', ['A-2'], 'Quiet please'],
      ['/classroom/rooms/r2/lock', ['B-1'], 'Quiet please'],
    ])
    expect(wrapper.find('[role=status]').text()).toContain('2') // 1 skipped per room, added up
    wrapper.unmount()
  })

  it('offers power and link actions only where a room grants them, and passes only those rooms\' PCs', async () => {
    rights.r1 = { can_power: true }
    const wrapper = mountBoth()
    await vi.waitFor(() => expect(tiles(wrapper)).toHaveLength(3))
    expect(wrapper.findAll('.toolbar button').some((b) => b.text() === t('classroom.actions.open_link'))).toBe(false)
    await wrapper.findAll('.power-items button')[1]!.trigger('click')
    const dialog = wrapper.findComponent({ name: 'PcActionsDialog' })
    expect(dialog.props('kind')).toBe('reboot')
    expect((dialog.props('targets') as { roomId: string }[]).map((x) => x.roomId)).toEqual(['r1', 'r1'])
    wrapper.unmount()
  })

  it('does not store an empty plan when the seating plan is chosen: it opens the editor, and says so when nothing is placed', async () => {
    api.put.mockResolvedValue({})
    const wrapper = mountBoth()
    await vi.waitFor(() => expect(tiles(wrapper)).toHaveLength(3))
    const button = (text: string) => wrapper.findAll('.toolbar button').find((b) => b.text() === text)!
    await button(t('classroom.mode_grid')).trigger('click')
    expect(api.put).not.toHaveBeenCalled()
    expect(button(t('common.save'))).toBeDefined() // the editor is open
    wrapper.unmount()

    pcsOf.r1 = [pc('A-1')]
    combined = { layout: { mode: 'grid', rows: 2, cols: 2, positions: {} }, can_edit: true }
    const again = mountBoth()
    await vi.waitFor(() => expect(again.text()).toContain(t('classroom.no_plan')))
    expect(again.find('.seat-grid').exists()).toBe(false)
    again.unmount()
  })

  it('marks the ticked PCs and tells the result of an action, counting the PCs whose agent was left out', async () => {
    rights.r1 = { can_power: true }
    pcsOf.r1 = [pc('A-1', { can_power: true }), pc('A-2')] // A-2: an old agent
    const wrapper = mountBoth()
    await vi.waitFor(() => expect(tiles(wrapper)).toHaveLength(3))
    await tiles(wrapper)[0]!.find('.pick input').setValue(true)
    expect(tiles(wrapper)[0]!.classes()).toContain('picked')
    await tiles(wrapper)[1]!.find('.pick input').setValue(true)
    await wrapper.findAll('.power-items button')[0]!.trigger('click')
    wrapper.findComponent({ name: 'PcActionsDialog' }).vm.$emit('done', { sent: 1, offline: 0, unsupported: 0, skipped: 0 })
    await flushPromises()
    const toast = wrapper.find('.toast')
    expect(toast.classes()).toContain('ok')
    expect(toast.text()).toContain(t('classroom.actions.result', { sent: 1, offline: 0, unsupported: 1, skipped: 0 }))
    wrapper.findComponent({ name: 'PcActionsDialog' }).vm.$emit('done', { sent: 0, offline: 2, unsupported: 0, skipped: 0 })
    await flushPromises()
    expect(wrapper.find('.toast').text()).toContain(t('classroom.actions.result', { sent: 0, offline: 2 }).split('. ')[1]!)
    wrapper.unmount()
  })

  it('turns on the ticked or all offline PCs, per room, and tells the counts and the hint', async () => {
    rights.r1 = { can_power: true }
    pcsOf.r1 = [pc('A-1', { online: false }), pc('A-2')]
    const wrapper = mountBoth()
    await vi.waitFor(() => expect(tiles(wrapper)).toHaveLength(3))
    api.post.mockResolvedValueOnce({ sent: 1, already_on: 0, no_relay: 2, unsupported: 0 })
    await wrapper.findAll('.power-items button')[3]!.trigger('click')
    await flushPromises()
    expect(postsTo('/actions')).toEqual([['/classroom/rooms/r1/actions', { kind: 'wake', device_ids: ['A-1'] }]])
    const toast = wrapper.find('.toast')
    expect(toast.text()).toContain(t('classroom.wake_result', { sent: 1, no_relay: 2 }))
    expect(toast.text()).toContain(t('classroom.wake_hint'))
    wrapper.unmount()
  })

  it('shows the favourite rooms first, stars a room on the account, and ignores unknown ids', async () => {
    session.me = { kind: 'user', preferences: { page_size: {}, favourite_rooms: ['r2', 'gone'] } } as unknown as typeof session.me
    const wrapper = mountBoth()
    await vi.waitFor(() => expect(tiles(wrapper)).toHaveLength(3))
    const chips = () => wrapper.findAll('.room-chips .chip').map((c) => c.text())
    expect(chips()[0]).toContain('Room 2')
    expect(chips()[1]).toContain('Room 1')
    const stars = wrapper.findAll('.room-chips .star')
    expect(stars[0]!.attributes('aria-pressed')).toBe('true')
    await stars[1]!.trigger('click') // Room 1
    expect(session.me?.preferences.favourite_rooms).toEqual(['r2', 'gone', 'r1'])
    wrapper.unmount()
    session.me = null
  })

  it('has no Power menu when no room grants power', async () => {
    const wrapper = mountBoth()
    await vi.waitFor(() => expect(tiles(wrapper)).toHaveLength(3))
    expect(wrapper.find('.power-items').exists()).toBe(false)
    wrapper.unmount()
  })

  describe('remote control on a phone', () => {
    const control = async (phone: boolean) => {
      vi.stubGlobal('matchMedia', () => ({ matches: phone }))
      pcsOf.r1 = [pc('A-1', { can_remote: true })]
      localStorage.setItem('smp.classroom.rooms', '["r1"]')
      const wrapper = mount(ClassroomView, { global: { stubs } })
      await vi.waitFor(() => expect(tiles(wrapper)).toHaveLength(1))
      await wrapper.find(`[aria-label="${t('classroom.control')}"]`).trigger('click')
      return wrapper
    }

    it('says a tablet or computer is needed, and does not open the dialog', async () => {
      const wrapper = await control(true)
      expect(wrapper.find('.toast').text()).toContain(t('classroom.control_phone'))
      expect(wrapper.findComponent({ name: 'RemoteControl' }).exists()).toBe(false)
      wrapper.unmount()
    })

    it('opens it on a bigger screen', async () => {
      const wrapper = await control(false)
      expect(wrapper.findComponent({ name: 'RemoteControl' }).exists()).toBe(true)
      wrapper.unmount()
    })
  })
})
