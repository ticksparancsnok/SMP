// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// The timetable page: a lesson changed "only on this day" never touches the weekly one, and the other way round.
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { BellPeriod, HeldLesson, TimetableWeek } from '../api/types'
import { intlLocale, t } from '../i18n'
import TimetableView from './TimetableView.vue'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn(), patch: vi.fn(), del: vi.fn() }))
const who = vi.hoisted(() => ({ writer: true, me: { id: 'me', username: 'me', display_name: 'Me', roles: [] as { role: string }[] } }))
const query = vi.hoisted(() => ({}) as Record<string, string>)
vi.mock('vue-router', () => ({ useRoute: () => ({ query }), RouterLink: { template: '<a><slot /></a>' } }))
vi.mock('../api/client', async (importOriginal) => ({ ...(await importOriginal<typeof import('../api/client')>()), api }))
vi.mock('../session', () => ({
  session: { me: who.me, modules: [] },
  can: () => who.writer,
  canAnywhere: (perm: string) => who.writer || perm.endsWith('.read'),
  savePreferences: () => {},
}))

const DAYS = ['2026-08-31', '2026-09-01', '2026-09-02', '2026-09-03', '2026-09-04', '2026-09-05', '2026-09-06']
const entry = (over: Partial<HeldLesson> = {}): HeldLesson => ({
  day: DAYS[0]!, cancelled: false, changed: false, note: '', room_id: 'r1', room_name: 'Lab 1', teacher_id: 't1', teacher_name: 'Ann',
  lesson: {
    id: 'l1', group_id: 'g1', group_name: '9.A', subject: 'Maths', teacher_id: 't1', teacher_name: 'Ann', room_id: 'r1',
    room_name: 'Lab 1', weekday: 0, week: 'every', start_time: '08:00', end_time: '08:45', can_write: true,
  },
  ...over,
})
let entries: HeldLesson[]
let off: Record<string, string>
let bells: BellPeriod[]

beforeEach(() => {
  vi.useFakeTimers({ now: new Date('2026-09-01T10:00:00'), toFake: ['Date'] })
  who.writer = true
  who.me.roles = []
  localStorage.clear()
  entries = [entry()]
  off = {}
  bells = []
  delete query.tab
  api.get.mockImplementation(async (path: string) => {
    if (path === '/groups') return [{ id: 'g0', name: 'Choir', kind: 'custom' }, { id: 'g1', name: '9.A', kind: 'class' }]
    if (path === '/rooms') return [{ id: 'r1', name: 'Lab 1' }, { id: 'r2', name: 'Lab 2' }]
    if (path === '/timetable/week')
      return { letter: 'A', days: DAYS.map((day) => ({ day, off: off[day] ?? null })), entries } satisfies TimetableWeek
    if (path === '/timetable/bells') return bells
    if (path === '/users') return { items: [], total: 0 }
    return []
  })
  api.put.mockResolvedValue({ overlaps: [] })
  api.post.mockResolvedValue({ overlaps: [] })
  api.del.mockResolvedValue(undefined)
})
afterEach(() => {
  vi.clearAllMocks()
  vi.useRealTimers()
})

let wrapper: VueWrapper
async function open() {
  const Modal = { template: '<div><slot /></div>' } // the real one teleports out of the wrapper
  wrapper = mount(TimetableView, { global: { stubs: { Modal } } })
  await flushPromises()
}
afterEach(() => wrapper.unmount())
const submit = async () => {
  await wrapper.find('form').trigger('submit')
  await flushPromises()
}

describe('the timetable', () => {
  it('starts with the first class, and shows the weekend only when it has lessons', async () => {
    await open()
    expect(api.get).toHaveBeenCalledWith('/timetable/week', { day: '2026-09-01', group_id: 'g1' })
    expect(wrapper.findAll('.day')).toHaveLength(5)
    expect(wrapper.find('.lesson').text()).toContain('Maths')
  })

  it('starts with their own lessons for who only teaches, who can change none', async () => {
    who.writer = false
    who.me.roles = [{ role: 'teacher' }]
    entries = [entry({ lesson: { ...entry().lesson, can_write: false } })]
    await open()
    expect(api.get).toHaveBeenCalledWith('/timetable/week', { day: '2026-09-01', teacher_id: 'me' })
    expect(wrapper.find('button.lesson').exists()).toBe(false)
    expect(wrapper.text()).not.toContain(t('timetable.new'))
  })

  it('changes one day without touching the weekly lesson', async () => {
    await open()
    await wrapper.find('button.lesson').trigger('click')
    await wrapper.find('#tt-c2').setValue('r2')
    await submit()
    expect(api.put).toHaveBeenCalledExactlyOnceWith('/timetable/lessons/l1/changes/2026-08-31', {
      cancelled: false, room_id: 'r2', teacher_id: null, note: '',
    })
    expect(wrapper.find('form').exists()).toBe(false)
  })

  it('removes the change of a day that is put back to the usual', async () => {
    entries = [entry({ cancelled: true, changed: true })]
    await open()
    await wrapper.find('button.lesson').trigger('click')
    await wrapper.find('#tt-c1').setValue(false)
    await submit()
    expect(api.del).toHaveBeenCalledExactlyOnceWith('/timetable/lessons/l1/changes/2026-08-31')
    expect(api.put).not.toHaveBeenCalled()
  })

  it('changes the weekly lesson from its usual values, not from those of a changed day, and tells the overlaps', async () => {
    entries = [entry({ changed: true, room_id: 'r2', room_name: 'Lab 2' })]
    api.put.mockResolvedValue({ overlaps: [{ same: ['room'], lesson: { ...entry().lesson, id: 'l2', group_name: '9.B' } }] })
    await open()
    await wrapper.find('button.lesson').trigger('click')
    await wrapper.find('input[type="radio"][value="weekly"]').setValue()
    await wrapper.find('#tt-f2').setValue('Physics')
    await submit()
    expect(api.put).toHaveBeenCalledExactlyOnceWith('/timetable/lessons/l1', {
      group_id: 'g1', subject: 'Physics', teacher_id: 't1', room_id: 'r1', weekday: 0, week: 'every', start_time: '08:00', end_time: '08:45',
    })
    expect(wrapper.find('.alert.warn').text()).toContain('9.B')
  })

  const weeksAsked = () => api.get.mock.calls.filter(([path]) => path === '/timetable/week').map(([, q]) => q.day)
  const shown = () => wrapper.find('.week-title strong').text()
  const long = (day: string) =>
    new Date(`${day}T12:00:00`).toLocaleDateString(intlLocale(), { year: 'numeric', month: 'long', day: 'numeric', weekday: 'long' })
  const press = async (label: string) => {
    await wrapper.find(`button[aria-label="${label}"]`).trigger('click')
    await flushPromises()
  }

  it('opens one day from its heading, and remembers that only one day is shown', async () => {
    await open()
    await wrapper.findAll('.day-link')[0]!.trigger('click')
    expect(wrapper.findAll('.day')).toHaveLength(1)
    expect(shown()).toBe(long('2026-08-31'))
    expect(wrapper.find('.lesson').text()).toContain('Maths')

    wrapper.unmount()
    await open()
    expect(wrapper.findAll('.day')).toHaveLength(1)
    expect(shown()).toBe(long('2026-09-01')) // today
    expect(wrapper.find('.lesson').exists()).toBe(false)
  })

  it('steps day by day, through an empty weekend too, and asks the server only for another week', async () => {
    localStorage.setItem('smp.timetable.view', 'day')
    await open()
    await press(t('timetable.previous_day'))
    expect(shown()).toBe(long('2026-08-31'))
    for (let i = 0; i < 6; i++) await press(t('timetable.next_day'))
    expect(shown()).toBe(long('2026-09-06')) // Sunday
    expect(wrapper.find('.day').text()).toBe(t('timetable.no_lessons'))
    expect(weeksAsked()).toEqual(['2026-09-01'])
    await press(t('timetable.next_day'))
    expect(weeksAsked()).toEqual(['2026-09-01', '2026-09-07'])
  })

  it('suggests the day shown for a new lesson', async () => {
    localStorage.setItem('smp.timetable.view', 'day')
    await open()
    for (let i = 0; i < 4; i++) await press(t('timetable.next_day'))
    await wrapper.findAll('button').find((b) => b.text().includes(t('timetable.new')))!.trigger('click')
    expect((wrapper.find('#tt-f3').element as HTMLSelectElement).value).toBe('5') // Saturday
  })

  it('names a day without school', async () => {
    entries = []
    off = { '2026-09-01': 'Trip' }
    await open()
    expect(wrapper.find('.day.off').text()).toContain(t('timetable.no_school', { name: 'Trip' }))
  })

  const PLAN: BellPeriod[] = [
    { number: 1, start_time: '08:00', end_time: '08:45' },
    { number: 2, start_time: '08:55', end_time: '09:40' },
    { number: 3, start_time: '09:55', end_time: '10:40' },
  ]
  const button = (label: string) => wrapper.findAll('button').find((b) => b.text() === label)!
  const options = (id: string) => wrapper.findAll(`${id} option`).map((o) => (o.element as HTMLOptionElement).value)

  it('offers only the periods of the bell plan, and names them on the lessons', async () => {
    bells = PLAN
    await open()
    expect(wrapper.find('.lesson .time').text()).toBe('1. 08:00–08:45')
    await wrapper.find('button.lesson').trigger('click')
    await wrapper.find('input[type="radio"][value="weekly"]').setValue()
    expect(options('#tt-f5')).toEqual(['08:00', '08:55', '09:55'])
    await wrapper.find('#tt-f5').setValue('08:55')
    expect((wrapper.find('#tt-f6').element as HTMLSelectElement).value).toBe('09:40') // one period, until told otherwise
    expect(options('#tt-f6')).toEqual(['09:40', '10:40']) // never before it starts
    await wrapper.find('#tt-f6').setValue('10:40')
    await submit()
    expect(api.put.mock.calls[0]![1]).toMatchObject({ start_time: '08:55', end_time: '10:40' })
  })

  it('shows which lessons a new bell plan moves, and saves it only after that', async () => {
    query.tab = 'calendar'
    bells = PLAN.slice(0, 2)
    await open()
    expect(button(t('common.save'))).toBeUndefined() // nothing is changed yet
    await button(t('timetable.add_period')).trigger('click')
    const plan = [...PLAN.slice(0, 2), { number: 3, start_time: '09:50', end_time: '10:35' }] // the same break again
    const moved = [{ lesson: entry().lesson, start_time: '08:10', end_time: '08:55' }]
    api.put.mockResolvedValue({ bells: plan, moved, unplaced: [] })
    await submit()
    expect(api.put).toHaveBeenCalledExactlyOnceWith('/timetable/bells', { bells: plan, dry_run: true })
    expect(wrapper.find('.lessons').text()).toContain('08:10–08:55')
    await wrapper.findAll('.modal-foot button')[1]!.trigger('click')
    await flushPromises()
    expect(api.put).toHaveBeenLastCalledWith('/timetable/bells', { bells: plan, dry_run: false })
    expect(wrapper.find('.lessons').exists()).toBe(false)
  })

  it('only tells the lessons outside every period, with no way to save', async () => {
    query.tab = 'calendar'
    await open()
    await button(t('timetable.add_period')).trigger('click')
    api.put.mockResolvedValue({ bells: [], moved: [], unplaced: [entry().lesson] })
    await submit()
    expect(wrapper.text()).toContain(t('timetable.bells_unplaced'))
    expect(wrapper.findAll('.modal-foot button')).toHaveLength(1)
    expect(api.put).toHaveBeenCalledTimes(1)
  })
})
