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
}))
vi.mock('vue-router', () => ({ useRoute: () => ({ query: {} }), RouterLink: { template: '<a><slot /></a>' } }))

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
})
