// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// "In effect" follows the assignment's schedule and the clock, while the page stays open.
import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { t } from '../i18n'
import PoliciesView from './PoliciesView.vue'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn(), patch: vi.fn(), del: vi.fn() }))
vi.mock('../api/client', async (importOriginal) => ({ ...(await importOriginal<typeof import('../api/client')>()), api }))
vi.mock('../session', () => ({
  session: { me: null, modules: [] },
  can: () => true,
  canAnywhere: () => true,
  canInBuilding: () => true,
  hasModule: () => true,
}))
const routeQuery = vi.hoisted(() => ({ value: {} as Record<string, string> }))
vi.mock('vue-router', () => ({ useRoute: () => ({ query: routeQuery.value }), RouterLink: { template: '<a><slot /></a>' } }))

const policy = { id: 'p1', kind: 'dns', name: 'Lesson filter', building_id: null, description: '', data: {}, updated_at: '' }
const lessons = {
  id: 's1',
  name: 'Lessons',
  building_id: null,
  timezone: 'Europe/Budapest',
  windows: [{ days: [0, 1, 2, 3, 4], start: '08:00', end: '16:00' }],
}
const base = { policy_id: 'p1', target_type: 'org', target_id: null, priority: 0, label: '', enabled: true, starts_at: null, ends_at: null }

beforeEach(() => {
  routeQuery.value = {}
  vi.resetAllMocks()
  vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval', 'Date'] })
  api.get.mockImplementation((path: string) => {
    if (path === '/policies') return Promise.resolve([policy])
    if (path === '/schedules') return Promise.resolve([lessons])
    if (path === '/policy-assignments')
      return Promise.resolve([
        { ...base, id: 'a1', schedule_id: 's1' },
        { ...base, id: 'a2', schedule_id: null, label: 'exam', ends_at: '2026-12-14T07:30:00Z' },
      ])
    return Promise.resolve([])
  })
})
afterEach(() => {
  vi.useRealTimers()
})

const badges = (w: ReturnType<typeof mount>) => w.findAll('tbody .badge.ok, tbody .badge.closed').map((b) => b.text())

describe('PoliciesView "In effect"', () => {
  it('follows the schedule and the end time', async () => {
    vi.setSystemTime(Date.parse('2026-12-14T07:20:00Z')) // Monday 08:20 in Budapest: a lesson
    const wrapper = mount(PoliciesView, { global: { stubs: { Modal: true, Pager: true, RemotePicker: true, SchemaForm: true } } })
    await flushPromises()
    expect(badges(wrapper)).toEqual([t('policies.in_effect'), t('policies.in_effect')])

    await vi.advanceTimersByTimeAsync(15 * 60_000) // 08:35: the exam override ended
    expect(badges(wrapper)).toEqual([t('policies.in_effect'), t('policies.inactive')])

    vi.setSystemTime(Date.parse('2026-12-14T21:00:00Z')) // 22:00 at night: no lesson
    await vi.advanceTimersByTimeAsync(15_000)
    expect(badges(wrapper)).toEqual([t('policies.inactive'), t('policies.inactive')])
    wrapper.unmount()
  })

  it('asks the server about lessons, for what applies only during them', async () => {
    let lesson_on = true
    api.get.mockImplementation((path: string) =>
      Promise.resolve(
        path === '/policies'
          ? [policy]
          : path === '/policy-assignments'
            ? [{ ...base, id: 'a1', schedule_id: null, during_lessons: true, lesson_group_id: 'g1', lesson_group_name: '9.A', lesson_on }]
            : [],
      ),
    )
    const wrapper = mount(PoliciesView, { global: { stubs: { Modal: true, Pager: true, RemotePicker: true, SchemaForm: true } } })
    await flushPromises()
    expect(badges(wrapper)).toEqual([t('policies.in_effect')])
    expect(wrapper.text()).toContain(t('policies.during_lessons_of', { group: '9.A' }))

    lesson_on = false // the lesson ended
    await vi.advanceTimersByTimeAsync(90_000)
    expect(badges(wrapper)).toEqual([t('policies.inactive')])
    wrapper.unmount()
  })
})

describe('PoliciesView exam preset', () => {
  it('offers only DNS policies', async () => {
    const tunnel = { ...policy, id: 'p2', kind: 'tunnel', name: 'VPN' }
    api.get.mockImplementation((path: string) => Promise.resolve(path === '/policies' ? [tunnel, policy] : []))
    const Modal = { template: '<div><slot /></div>' }
    const wrapper = mount(PoliciesView, { global: { stubs: { Modal, Pager: true, RemotePicker: true, SchemaForm: true } } })
    await flushPromises()
    await wrapper.findAll('button').find((b) => b.text() === t('policies.new_assignment'))!.trigger('click')
    await flushPromises()
    const options = () => wrapper.findAll('#pol-f8 option').map((o) => o.attributes('value'))
    expect(options()).toEqual(['p2', 'p1'])

    await wrapper.findAll('button').find((b) => b.text() === t('policies.exam', { minutes: 45 }))!.trigger('click')
    expect(options()).toEqual(['p1'])
    expect((wrapper.find('#pol-f8').element as HTMLSelectElement).value).toBe('p1')
    wrapper.unmount()
  })
})

describe('PoliciesView policies tab', () => {
  const mountView = async () => {
    routeQuery.value = { tab: 'policies', q: 'lesson' }
    const wrapper = mount(PoliciesView, {
      global: { stubs: { Modal: { template: '<div><slot /></div>' }, Pager: true, RemotePicker: true, SchemaForm: true } },
    })
    await flushPromises()
    return wrapper
  }

  it('copies a policy as a new one with a new name, assignments not copied', async () => {
    api.post.mockResolvedValue({})
    const wrapper = await mountView()
    expect((wrapper.find('input[type=search]').element as HTMLInputElement).value).toBe('lesson') // ?q= link
    await wrapper.findAll('button').find((b) => b.text() === t('common.copy'))!.trigger('click')
    await flushPromises()
    expect((wrapper.find('#pol-f2').element as HTMLInputElement).value).toBe(t('policies.copy_name', { name: policy.name }))
    await wrapper.find('form').trigger('submit')
    await flushPromises()
    expect(api.post).toHaveBeenCalledWith('/policies', expect.objectContaining({ kind: 'dns', building_id: null }))
    expect(api.patch).not.toHaveBeenCalled()
    wrapper.unmount()
  })
})
